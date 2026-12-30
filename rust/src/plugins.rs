//! Standalone headless plugin API backed by `gdk_backend`'s plugin host.
//!
//! Enables UI-free discovery, multi-source loading (disk, in-memory bytes, and
//! remote GDK server installation), and direct programmatic invocation of exposed
//! plugin functions without rendering any UI widgets.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::contracts::plugin::{McpCategoryDefinition, McpToolDefinition, PluginCliDefinition};
use crate::image::check;
use crate::loader::BackendVTable;
use crate::{API_VERSION, Capability, Error, Image, Result, Session, ffi};

/// Exported callable function/tool metadata declared in a plugin's `plugin.json`.
pub type PluginFunction = McpToolDefinition;

/// Execution runtime for a GDK plugin.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum PluginRuntime {
    Luau,
    Native,
}

/// UI-free view of a plugin's `plugin.json` manifest for headless execution.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    pub api_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub runtime: PluginRuntime,
    pub entry: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub publisher: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub organization: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_tools: Vec<PluginFunction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_category: Option<McpCategoryDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli: Option<PluginCliDefinition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbol_servers: Vec<String>,
}

impl PluginManifest {
    /// Construct a minimal manifest suitable for [`PluginManager::load_bytes`].
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        version: impl Into<String>,
        runtime: PluginRuntime,
        entry: impl Into<String>,
    ) -> Self {
        Self {
            api_version: API_VERSION,
            id: id.into(),
            name: name.into(),
            version: version.into(),
            runtime,
            entry: entry.into(),
            publisher: String::new(),
            organization: String::new(),
            description: String::new(),
            capabilities: Vec::new(),
            mcp_tools: Vec::new(),
            mcp_category: None,
            cli: None,
            symbol_servers: Vec::new(),
        }
    }

    /// Declare an exposed callable function/tool on this manifest.
    pub fn with_function(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
    ) -> Self {
        self.mcp_tools.push(PluginFunction {
            name: name.into(),
            description: description.into(),
            input_schema,
            command: None,
            capabilities: Vec::new(),
            is_write: false,
            cli: None,
        });
        self
    }
}

/// UI-free execution context passed to headless plugin function calls.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PluginContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_directory: Option<String>,
}

/// Discovery record returned by [`PluginManager::discover`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredPlugin {
    pub id: Option<String>,
    pub directory: PathBuf,
    pub manifest: Option<PluginManifest>,
    #[serde(default)]
    pub entry_path: Option<PathBuf>,
    pub loaded: bool,
    #[serde(default)]
    pub error: Option<String>,
}

struct HostGuard {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkPluginHost>,
}

// SAFETY: `GdkPluginHost` in `gdk_backend` wraps a `Mutex`-synchronized `PluginHost`.
unsafe impl Send for HostGuard {}
unsafe impl Sync for HostGuard {}

impl Drop for HostGuard {
    fn drop(&mut self) {
        if let Some(free_fn) = self.vtable.plugin_host_free {
            unsafe { free_fn(self.handle.as_ptr()) };
        }
    }
}

/// Standalone headless plugin manager returned by [`crate::Engine::plugins`].
pub struct PluginManager {
    vtable: &'static BackendVTable,
    search_dirs: Option<Vec<PathBuf>>,
    state_dir: Option<PathBuf>,
    host: Option<Arc<HostGuard>>,
    manifests: HashMap<String, PluginManifest>,
}

impl PluginManager {
    pub(crate) fn new(vtable: &'static BackendVTable) -> Self {
        Self {
            vtable,
            search_dirs: None,
            state_dir: None,
            host: None,
            manifests: HashMap::new(),
        }
    }

    /// Override the directories scanned by [`Self::discover`].
    /// Must be called before the first host operation.
    pub fn with_search_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.search_dirs = Some(dirs);
        self
    }

    /// Override the directory where per-plugin JSON state is persisted.
    /// Must be called before the first host operation.
    pub fn with_state_dir(mut self, dir: PathBuf) -> Self {
        self.state_dir = Some(dir);
        self
    }

    fn ensure_host(&mut self) -> Result<Arc<HostGuard>> {
        if let Some(host) = &self.host {
            return Ok(Arc::clone(host));
        }
        let new_fn = self.vtable.plugin_host_new.ok_or(Error::Unsupported)?;
        let search_json = match &self.search_dirs {
            Some(dirs) => {
                let strings: Vec<String> = dirs
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                serde_json::to_vec(&strings).map_err(|_| Error::InvalidRequest)?
            }
            None => Vec::new(),
        };
        let state_str = self
            .state_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let mut raw = std::ptr::null_mut();
        check(unsafe {
            new_fn(
                ffi::Bytes::new(&search_json),
                ffi::Bytes::new(state_str.as_bytes()),
                &mut raw,
            )
        })?;
        let handle = NonNull::new(raw).ok_or(Error::BackendUnavailable)?;
        let guard = Arc::new(HostGuard {
            vtable: self.vtable,
            handle,
        });
        self.host = Some(Arc::clone(&guard));
        Ok(guard)
    }

    /// Scan configured plugin directories for `plugin.json` manifests.
    pub fn discover(&mut self) -> Result<Vec<DiscoveredPlugin>> {
        let host = self.ensure_host()?;
        let discover_fn = self.vtable.plugin_host_discover.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { discover_fn(host.handle.as_ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable, buf)?;
        let items: Vec<DiscoveredPlugin> =
            serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)?;
        for item in &items {
            if item.error.is_none()
                && let Some(manifest) = &item.manifest
            {
                self.manifests.insert(manifest.id.clone(), manifest.clone());
            }
        }
        Ok(items)
    }

    /// Load an unpacked plugin from a local directory containing `plugin.json`.
    pub fn load_dir(&mut self, dir: impl AsRef<Path>) -> Result<PluginHandle> {
        let host = self.ensure_host()?;
        let load_fn = self.vtable.plugin_host_load_dir.ok_or(Error::Unsupported)?;
        let dir_str = dir.as_ref().to_str().ok_or(Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            load_fn(
                host.handle.as_ptr(),
                ffi::Bytes::new(dir_str.as_bytes()),
                &mut buf,
            )
        })?;
        let bytes = take_buffer(self.vtable, buf)?;
        let manifest: PluginManifest =
            serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)?;
        self.manifests.insert(manifest.id.clone(), manifest.clone());
        Ok(PluginHandle { host, manifest })
    }

    /// Load a plugin from an explicit `plugin.json` manifest path.
    pub fn load_manifest(&mut self, path: impl AsRef<Path>) -> Result<PluginHandle> {
        let host = self.ensure_host()?;
        let load_fn = self
            .vtable
            .plugin_host_load_manifest
            .ok_or(Error::Unsupported)?;
        let path_str = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            load_fn(
                host.handle.as_ptr(),
                ffi::Bytes::new(path_str.as_bytes()),
                &mut buf,
            )
        })?;
        let bytes = take_buffer(self.vtable, buf)?;
        let manifest: PluginManifest =
            serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)?;
        self.manifests.insert(manifest.id.clone(), manifest.clone());
        Ok(PluginHandle { host, manifest })
    }

    /// Load a native `cdylib` plugin directly from in-memory bytes (SHA-256 verified
    /// and staged into an isolated cache file).
    pub fn load_bytes(
        &mut self,
        manifest: impl Borrow<PluginManifest>,
        bytes: &[u8],
    ) -> Result<PluginHandle> {
        let host = self.ensure_host()?;
        let load_fn = self
            .vtable
            .plugin_host_load_bytes
            .ok_or(Error::Unsupported)?;
        let manifest_json =
            serde_json::to_vec(manifest.borrow()).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            load_fn(
                host.handle.as_ptr(),
                ffi::Bytes::new(&manifest_json),
                ffi::Bytes::new(bytes),
                &mut buf,
            )
        })?;
        let out_bytes = take_buffer(self.vtable, buf)?;
        let registered: PluginManifest =
            serde_json::from_slice(&out_bytes).map_err(|_| Error::BackendUnavailable)?;
        self.manifests
            .insert(registered.id.clone(), registered.clone());
        Ok(PluginHandle {
            host,
            manifest: registered,
        })
    }

    /// Return a handle to an already-discovered or loaded plugin by ID.
    pub fn get(&mut self, plugin_id: &str) -> Result<PluginHandle> {
        let host = self.ensure_host()?;
        if let Some(manifest) = self.manifests.get(plugin_id).cloned() {
            return Ok(PluginHandle { host, manifest });
        }
        Err(Error::FunctionUnavailable)
    }

    pub(crate) fn raw_host_handle(&mut self) -> Result<*mut ffi::GdkPluginHost> {
        let host = self.ensure_host()?;
        Ok(host.handle.as_ptr())
    }

    /// Download, verify, unpack into `GDK_DATA_DIR/plugins`, and load the latest version
    /// of a plugin from the GDK server (`GDK_API_ORIGIN` or `https://gdk.re`).
    #[cfg(feature = "cloud")]
    pub fn install(&mut self, plugin_id: &str) -> Result<PluginHandle> {
        let origin = std::env::var("GDK_API_ORIGIN")
            .unwrap_or_else(|_| crate::account::DEFAULT_ORIGIN.to_owned());
        self.install_from(&origin, plugin_id, None)
    }

    /// Download, verify, unpack into `GDK_DATA_DIR/plugins`, and load a specific version
    /// of a plugin from the GDK server.
    #[cfg(feature = "cloud")]
    pub fn install_version(&mut self, plugin_id: &str, version: &str) -> Result<PluginHandle> {
        let origin = std::env::var("GDK_API_ORIGIN")
            .unwrap_or_else(|_| crate::account::DEFAULT_ORIGIN.to_owned());
        self.install_from(&origin, plugin_id, Some(version))
    }

    /// Download, SHA-256 verify, unpack into `GDK_DATA_DIR/plugins`, and load a plugin
    /// from an explicit server origin.
    #[cfg(feature = "cloud")]
    pub fn install_from(
        &mut self,
        origin: &str,
        plugin_id: &str,
        version: Option<&str>,
    ) -> Result<PluginHandle> {
        let plugins_root = crate::paths::plugins_dir()?;
        let install_dir =
            cloud_install::download_and_unpack(origin, plugin_id, version, &plugins_root)?;
        self.load_dir(&install_dir)
    }
}

/// Handle to a registered headless plugin supporting UI-free function calls.
#[derive(Clone)]
pub struct PluginHandle {
    host: Arc<HostGuard>,
    manifest: PluginManifest,
}

impl PluginHandle {
    /// Plugin identifier from `plugin.json`.
    pub fn id(&self) -> &str {
        &self.manifest.id
    }

    /// Parsed headless plugin manifest.
    pub fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// Exported callable functions/tools declared by this plugin.
    pub fn functions(&self) -> &[PluginFunction] {
        &self.manifest.mcp_tools
    }

    /// Invoke an exposed plugin function headlessly (zero UI / never triggers `Event::Render`).
    pub fn call(&self, function: &str, args: Value) -> Result<Value> {
        self.call_inner(function, args, None, std::ptr::null())
    }

    /// Invoke an exposed plugin function headlessly with explicit [`PluginContext`].
    pub fn call_with_context(
        &self,
        context: &PluginContext,
        function: &str,
        args: Value,
    ) -> Result<Value> {
        self.call_inner(function, args, Some(context), std::ptr::null())
    }

    /// Invoke an exposed plugin function headlessly against an active analyzed [`Image`].
    pub fn call_on(&self, image: &Image, function: &str, args: Value) -> Result<Value> {
        self.call_inner(function, args, None, image.raw_handle())
    }

    /// Invoke an exposed plugin function headlessly within a [`Session`] and optional [`Image`].
    pub fn call_on_session(
        &self,
        _session: &Session,
        image: Option<&Image>,
        function: &str,
        args: Value,
    ) -> Result<Value> {
        let ptr = image.map_or(std::ptr::null(), Image::raw_handle);
        self.call_inner(function, args, None, ptr)
    }

    /// Return the plugin's current persisted JSON state.
    pub fn state(&self) -> Result<Value> {
        let state_fn = self
            .host
            .vtable
            .plugin_host_state
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            state_fn(
                self.host.handle.as_ptr(),
                ffi::Bytes::new(self.manifest.id.as_bytes()),
                &mut buf,
            )
        })?;
        let bytes = take_buffer(self.host.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Dispatch `Event::Unload` and release the underlying native library.
    pub fn unload(self) -> Result<()> {
        let unload_fn = self
            .host
            .vtable
            .plugin_host_unload
            .ok_or(Error::Unsupported)?;
        check(unsafe {
            unload_fn(
                self.host.handle.as_ptr(),
                ffi::Bytes::new(self.manifest.id.as_bytes()),
                ffi::Bytes::empty(),
            )
        })
    }

    /// Dispatch a raw JSON-encoded plugin lifecycle invocation through `gdk_backend`.
    pub fn dispatch_raw(&self, invocation_json: &[u8]) -> Result<Vec<u8>> {
        let dispatch_fn = self
            .host
            .vtable
            .plugin_host_dispatch
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            dispatch_fn(
                self.host.handle.as_ptr(),
                ffi::Bytes::new(self.manifest.id.as_bytes()),
                ffi::Bytes::new(invocation_json),
                &mut buf,
            )
        })?;
        take_buffer(self.host.vtable, buf)
    }

    /// Dispatch a raw JSON-encoded plugin lifecycle invocation against an analyzed [`Image`].
    ///
    /// When the invocation is an `Event::AnalysisOutput` request for a provider declaring
    /// `AnalysisDataRequirement::HighIl`, the backend populates `snapshot.high_il` on demand.
    pub fn dispatch_raw_on(&self, image: &Image, invocation_json: &[u8]) -> Result<Vec<u8>> {
        let Some(dispatch_fn) = self.host.vtable.plugin_host_dispatch_on_image else {
            return self.dispatch_raw(invocation_json);
        };
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            dispatch_fn(
                self.host.handle.as_ptr(),
                ffi::Bytes::new(self.manifest.id.as_bytes()),
                ffi::Bytes::new(invocation_json),
                image.raw_handle(),
                &mut buf,
            )
        })?;
        take_buffer(self.host.vtable, buf)
    }

    fn call_inner(
        &self,
        function: &str,
        args: Value,
        context: Option<&PluginContext>,
        image: *const ffi::GdkImage,
    ) -> Result<Value> {
        let call_fn = self
            .host
            .vtable
            .plugin_host_call
            .ok_or(Error::Unsupported)?;
        let args_json = serde_json::to_vec(&args).map_err(|_| Error::InvalidRequest)?;
        let ctx_json = match context {
            Some(ctx) => serde_json::to_vec(ctx).map_err(|_| Error::InvalidRequest)?,
            None => Vec::new(),
        };
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            call_fn(
                self.host.handle.as_ptr(),
                ffi::Bytes::new(self.manifest.id.as_bytes()),
                ffi::Bytes::new(function.as_bytes()),
                ffi::Bytes::new(&args_json),
                ffi::Bytes::new(&ctx_json),
                image,
                &mut buf,
            )
        })?;
        let bytes = take_buffer(self.host.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }
}

fn take_buffer(vtable: &BackendVTable, buf: *mut ffi::GdkBuffer) -> Result<Vec<u8>> {
    let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
    let data = unsafe { (vtable.buffer_data)(ptr.as_ptr()) };
    let slice = if data.length == 0 || data.data.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.data, data.length) }
    };
    let owned = slice.to_vec();
    unsafe { (vtable.buffer_free)(ptr.as_ptr()) };
    Ok(owned)
}

#[cfg(feature = "cloud")]
mod cloud_install {
    use std::fs;
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use serde::Deserialize;
    use sha2::{Digest, Sha256};
    use url::Url;

    use super::PluginManifest;
    use crate::{Error, Result};

    const MAX_METADATA_BYTES: usize = 1024 * 1024;
    const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ServerPluginRelease {
        manifest: PluginManifest,
        download_url: String,
        sha256: String,
    }

    fn validate_origin(raw: &str) -> Result<Url> {
        let origin = Url::parse(raw).map_err(|_| Error::InvalidRequest)?;
        let local = cfg!(debug_assertions)
            && origin.scheme() == "http"
            && matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(origin.scheme() == "https" || local)
            || origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
        {
            return Err(Error::InvalidRequest);
        }
        Ok(origin)
    }

    fn is_safe_segment(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 120
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !matches!(value, "." | "..")
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    pub(super) fn download_and_unpack(
        origin: &str,
        plugin_id: &str,
        version: Option<&str>,
        plugins_root: &Path,
    ) -> Result<PathBuf> {
        if !is_safe_segment(plugin_id) {
            return Err(Error::InvalidRequest);
        }
        if let Some(ver) = version
            && !is_safe_segment(ver)
        {
            return Err(Error::InvalidRequest);
        }

        let origin_url = validate_origin(origin)?;
        let mut metadata_url = origin_url
            .join(&format!("/api/v1/plugins/{plugin_id}"))
            .map_err(|_| Error::InvalidRequest)?;
        if let Some(ver) = version {
            metadata_url.query_pairs_mut().append_pair("version", ver);
        }

        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| Error::CloudUnavailable)?;

        let credential = std::env::var("GDK_API_KEY")
            .or_else(|_| std::env::var("GDK_PROJECT_API_KEY"))
            .ok();

        let mut req = http.get(metadata_url);
        if let Some(token) = &credential {
            req = req.bearer_auth(token);
        }
        let resp = req.send().map_err(|_| Error::CloudUnavailable)?;
        match resp.status().as_u16() {
            200..=299 => {}
            401 | 403 => return Err(Error::PermissionDenied),
            404 => return Err(Error::FunctionUnavailable),
            _ => return Err(Error::CloudUnavailable),
        }

        let mut meta_bytes = Vec::new();
        resp.take((MAX_METADATA_BYTES + 1) as u64)
            .read_to_end(&mut meta_bytes)
            .map_err(|_| Error::CloudUnavailable)?;
        if meta_bytes.len() > MAX_METADATA_BYTES {
            return Err(Error::LimitExceeded);
        }

        let release: ServerPluginRelease =
            serde_json::from_slice(&meta_bytes).map_err(|_| Error::CloudUnavailable)?;
        if release.manifest.id != plugin_id || !is_safe_segment(&release.manifest.entry) {
            return Err(Error::InvalidRequest);
        }
        if release.sha256.len() != 64 || !release.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidRequest);
        }

        let download_url = if release.download_url.starts_with('/') {
            origin_url
                .join(&release.download_url)
                .map_err(|_| Error::InvalidRequest)?
        } else {
            validate_origin(&release.download_url)?
        };

        let mut dl_req = http.get(download_url.clone());
        if let Some(token) = &credential
            && download_url.origin() == origin_url.origin()
        {
            dl_req = dl_req.bearer_auth(token);
        }
        let dl_resp = dl_req.send().map_err(|_| Error::CloudUnavailable)?;
        if !dl_resp.status().is_success() {
            return Err(Error::CloudUnavailable);
        }

        let mut payload = Vec::new();
        dl_resp
            .take((MAX_ARTIFACT_BYTES + 1) as u64)
            .read_to_end(&mut payload)
            .map_err(|_| Error::CloudUnavailable)?;
        if payload.len() > MAX_ARTIFACT_BYTES {
            return Err(Error::LimitExceeded);
        }

        let actual_sha = sha256_hex(&payload);
        if !actual_sha.eq_ignore_ascii_case(&release.sha256) {
            return Err(Error::PermissionDenied);
        }

        fs::create_dir_all(plugins_root).map_err(|_| Error::Io)?;
        let target_dir = plugins_root.join(&release.manifest.id);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stage_dir = plugins_root.join(format!(
            ".stage-{}-{}-{nonce}",
            release.manifest.id,
            std::process::id()
        ));
        fs::create_dir_all(&stage_dir).map_err(|_| Error::Io)?;

        let stage_result = (|| -> Result<()> {
            let manifest_bytes = serde_json::to_vec_pretty(&release.manifest)
                .map_err(|_| Error::InvalidRequest)?;
            fs::write(stage_dir.join("plugin.json"), manifest_bytes).map_err(|_| Error::Io)?;
            fs::write(stage_dir.join(&release.manifest.entry), &payload).map_err(|_| Error::Io)?;
            if target_dir.exists() {
                fs::remove_dir_all(&target_dir).map_err(|_| Error::Io)?;
            }
            fs::rename(&stage_dir, &target_dir).map_err(|_| Error::Io)?;
            Ok(())
        })();
        if let Err(err) = stage_result {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }

        Ok(target_dir)
    }
}

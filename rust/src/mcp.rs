//! Headless & desktop Streamable HTTP MCP server bindings backed by `gdk_backend`.

use std::collections::{HashMap, HashSet};
use std::ptr::NonNull;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::image::check;
use crate::loader::BackendVTable;
use crate::{Error, Image, PluginManager, Result, ffi};

pub const DEFAULT_MCP_HOST: &str = "127.0.0.1";
pub const DEFAULT_MCP_PORT: u16 = 47325;

/// Configuration and permission filters for [`McpServer`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct McpSettings {
    pub auto_start: bool,
    pub host: String,
    pub port: u16,
    pub read_only: bool,
    pub disabled_categories: HashSet<String>,
    pub disabled_tools: HashSet<String>,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            auto_start: true,
            host: DEFAULT_MCP_HOST.to_owned(),
            port: DEFAULT_MCP_PORT,
            read_only: false,
            disabled_categories: HashSet::new(),
            disabled_tools: HashSet::new(),
        }
    }
}

impl McpSettings {
    pub fn endpoint(&self) -> String {
        format!("http://{}:{}/mcp", self.host, self.port)
    }

    pub fn is_category_enabled(&self, cat_id: &str) -> bool {
        !self.disabled_categories.contains(cat_id)
    }

    pub fn is_tool_allowed(&self, spec: &McpToolSpec) -> bool {
        if self.read_only && spec.is_write {
            return false;
        }
        if self.disabled_categories.contains(&spec.category_id) {
            return false;
        }
        !self.disabled_tools.contains(&spec.name)
    }
}

/// Metadata for a built-in or plugin-provided MCP tool.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpToolSpec {
    pub name: String,
    pub description: String,
    pub category_id: String,
    pub is_write: bool,
    pub source: String,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub input_schema: Value,
}

/// Telemetry record for a single MCP tool invocation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpCallLogEntry {
    pub tool: String,
    pub status: String,
    pub elapsed_ms: u64,
}

/// Live status snapshot of [`McpServer`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpServerStatus {
    pub running: bool,
    pub endpoint: String,
    pub request_count: u64,
    #[serde(default)]
    pub last_error: Option<String>,
    pub tool_count: usize,
}

/// Active project metadata pushed into [`McpServer`] alongside workspace annotations.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct McpWorkspaceProject {
    pub id: String,
    pub name: String,
    pub path: String,
    pub binaries: Vec<String>,
    pub active_binary: Option<String>,
}

/// User-authored workspace annotations pushed into [`McpServer`].
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct McpWorkspaceAnnotations {
    pub user_renames: HashMap<u64, String>,
    pub comments: HashMap<u64, String>,
    pub signatures: HashMap<u64, String>,
    pub bookmark_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<McpWorkspaceProject>,
}

/// Engine-hosted Streamable HTTP MCP server handle.
pub struct McpServer {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkMcpServer>,
}

// SAFETY: `GdkMcpServer` in `gdk_backend` is internally synchronized.
unsafe impl Send for McpServer {}
unsafe impl Sync for McpServer {}

impl McpServer {
    pub(crate) fn new(vtable: &'static BackendVTable, settings: McpSettings) -> Result<Self> {
        let new_fn = vtable.mcp_server_new.ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(&settings).map_err(|_| Error::InvalidRequest)?;
        let mut raw = std::ptr::null_mut();
        check(unsafe { new_fn(ffi::Bytes::new(&json), &mut raw) })?;
        let handle = NonNull::new(raw).ok_or(Error::BackendUnavailable)?;
        Ok(Self { vtable, handle })
    }

    pub fn start(&self) -> Result<()> {
        let start_fn = self.vtable.mcp_server_start.ok_or(Error::Unsupported)?;
        check(unsafe { start_fn(self.handle.as_ptr()) })
    }

    pub fn stop(&self) -> Result<()> {
        let stop_fn = self.vtable.mcp_server_stop.ok_or(Error::Unsupported)?;
        check(unsafe { stop_fn(self.handle.as_ptr()) })
    }

    pub fn update_settings(&self, settings: &McpSettings) -> Result<()> {
        let update_fn = self
            .vtable
            .mcp_server_update_settings
            .ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(settings).map_err(|_| Error::InvalidRequest)?;
        check(unsafe { update_fn(self.handle.as_ptr(), ffi::Bytes::new(&json)) })
    }

    /// Attach a [`PluginManager`] so all discovered/loaded plugin `mcpTools` are
    /// automatically registered and dispatched by this MCP server.
    pub fn attach_plugins(&self, plugins: &mut PluginManager) -> Result<()> {
        let attach_fn = self
            .vtable
            .mcp_server_attach_plugin_host
            .ok_or(Error::Unsupported)?;
        let host_ptr = plugins.raw_host_handle()?;
        check(unsafe { attach_fn(self.handle.as_ptr(), host_ptr) })
    }

    /// Push the active analyzed [`Image`] and workspace annotations into the MCP server.
    pub fn set_workspace(
        &self,
        image: Option<&Image>,
        annotations: &McpWorkspaceAnnotations,
    ) -> Result<()> {
        let set_fn = self
            .vtable
            .mcp_server_set_workspace
            .ok_or(Error::Unsupported)?;
        let ann_json = serde_json::to_vec(annotations).map_err(|_| Error::InvalidRequest)?;
        let img_ptr = image.map_or(std::ptr::null(), Image::raw_handle);
        check(unsafe { set_fn(self.handle.as_ptr(), img_ptr, ffi::Bytes::new(&ann_json)) })
    }

    /// Register an analyzed [`Image`] in the MCP server's concurrent multi-binary
    /// workspace pool without changing the active UI binary selection.
    /// Returns the SHA-256 `binaryId` assigned to the registered image.
    pub fn register_workspace_image(&self, image: &Image) -> Result<String> {
        let reg_fn = self
            .vtable
            .mcp_server_register_workspace_image
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { reg_fn(self.handle.as_ptr(), image.raw_handle(), &mut buf) })?;
        let bytes = take_buffer(self.vtable, buf)?;
        String::from_utf8(bytes).map_err(|_| Error::BackendUnavailable)
    }

    /// Remove a binary image from the MCP server's concurrent multi-binary
    /// workspace pool by its SHA-256 `binaryId`.
    pub fn unregister_workspace_image(&self, binary_id: &str) -> Result<()> {
        let unreg_fn = self
            .vtable
            .mcp_server_unregister_workspace_image
            .ok_or(Error::Unsupported)?;
        check(unsafe { unreg_fn(self.handle.as_ptr(), ffi::Bytes::new(binary_id.as_bytes())) })
    }

    pub fn status(&self) -> Result<McpServerStatus> {
        let status_fn = self.vtable.mcp_server_status.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { status_fn(self.handle.as_ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    pub fn tools(&self) -> Result<Vec<McpToolSpec>> {
        let tools_fn = self.vtable.mcp_server_tools.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { tools_fn(self.handle.as_ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    pub fn call_log(&self) -> Result<Vec<McpCallLogEntry>> {
        let log_fn = self.vtable.mcp_server_call_log.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { log_fn(self.handle.as_ptr(), &mut buf) })?;
        let bytes = take_buffer(self.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    pub fn call_tool(&self, name: &str, args: Value) -> Result<Value> {
        let call_fn = self.vtable.mcp_server_call_tool.ok_or(Error::Unsupported)?;
        let args_json = serde_json::to_vec(&args).map_err(|_| Error::InvalidRequest)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            call_fn(
                self.handle.as_ptr(),
                ffi::Bytes::new(name.as_bytes()),
                ffi::Bytes::new(&args_json),
                &mut buf,
            )
        })?;
        let bytes = take_buffer(self.vtable, buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    pub(crate) fn raw_handle(&self) -> *mut ffi::GdkMcpServer {
        self.handle.as_ptr()
    }
}

impl Drop for McpServer {
    fn drop(&mut self) {
        if let Some(free_fn) = self.vtable.mcp_server_free {
            unsafe { free_fn(self.handle.as_ptr()) };
        }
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

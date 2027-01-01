//! Live process, module, memory, and pointer-chain runtime API for GDK.
//!
//! Exposed through `gdk-api` ([`crate::Engine::runtime`]) and re-exported by
//! `gdk-plugin-api` so first-party and third-party plugins can inspect live
//! target processes without depending on closed-source backend internals.

#[cfg(any(feature = "native", feature = "link-time"))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "native", feature = "link-time"))]
use serde_json::{Value, json};

#[cfg(any(feature = "native", feature = "link-time"))]
use crate::image::check;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::loader::BackendVTable;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::{Error, Result, ffi};

/// Process attachment and module loading backend mode.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum AttachMode {
    #[default]
    Usermode,
    #[serde(alias = "hypervisor")]
    Supervisor,
}

/// Alias for [`AttachMode`] used in module loading APIs (`LoadType::Usermode`, `LoadType::Supervisor`).
pub type LoadType = AttachMode;

/// Availability and runtime state of the optional GDK+ supervisor backend.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SupervisorStatus {
    /// Whether this linked `gdk_backend` build was compiled with supervisor support.
    pub available_in_build: bool,
    /// Whether the supervisor hypervisor component is currently active.
    pub hypervisor_loaded: bool,
    /// Whether the protected kernel driver component is currently active.
    pub driver_loaded: bool,
}

/// Host runtime capabilities and privilege availability.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeCapabilities {
    pub is_elevated: bool,
    pub is_hypervisor_enabled: bool,
    pub supervisor_enabled: bool,
    pub supported_modes: Vec<AttachMode>,
}

/// Operating system process entry returned by [`RuntimeClient::list_processes`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Currently attached live process record.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttachedProcess {
    pub pid: u32,
    pub mode: AttachMode,
    pub cr3: u64,
    pub image_name: String,
}

/// Previously attached process whose target exited or restarted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaleAttachment {
    pub pid: u32,
    pub image_name: String,
    pub mode: AttachMode,
}

/// Detailed architecture and PEB metadata for an attached process.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessDetails {
    pub pid: u32,
    pub mode: AttachMode,
    pub bitness: u32,
    pub peb: u64,
    pub cr3: u64,
    pub image_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<String>,
}

/// Classified failure category for live process attachment or liveness checks.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ProcessFailureKind {
    NotAttached,
    NoRunningProcess,
    ProcessExited,
    Inaccessible,
    MissingModule,
    BackendError,
}

/// Diagnostic result returned by [`RuntimeClient::diagnose_pid`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessDiagnostic {
    pub pid: u32,
    pub attached: bool,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_kind: Option<ProcessFailureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Mapped PE/ELF section inside a loaded process module.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModuleSectionInfo {
    pub name: String,
    pub address: u64,
    pub mapped_size: u64,
    pub virtual_size: u32,
    pub characteristics: u32,
}

/// Module loaded inside a live process.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModuleInfo {
    pub name: String,
    pub path: String,
    pub base_address: u64,
    pub size: u64,
    #[serde(default)]
    pub sections: Vec<ModuleSectionInfo>,
}

/// Result returned by [`RuntimeClient::load_module`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LoadModuleResult {
    pub pid: u32,
    pub module_base: u64,
    pub path: String,
    pub mode: AttachMode,
}

/// Result returned by [`RuntimeClient::unload_module`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UnloadModuleResult {
    pub pid: u32,
    pub module_base: u64,
    pub unloaded: bool,
    pub calls: u32,
    pub mode: AttachMode,
}

/// Virtual memory region metadata returned by `VirtualQueryEx` / OS region queries.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryRegion {
    pub base_address: u64,
    pub allocation_base: u64,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub region_type: u32,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub kind: String,
}

/// Bounded byte-pattern scan options for [`RuntimeClient::scan_process_memory`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryScanOptions {
    pub pattern: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_address: Option<u64>,
    #[serde(default = "default_max_matches")]
    pub max_matches: usize,
    #[serde(default)]
    pub writable_only: bool,
    #[serde(default)]
    pub executable_only: bool,
}

fn default_max_matches() -> usize {
    256
}

/// Single address match from [`RuntimeClient::scan_process_memory`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MemoryMatch {
    pub address: u64,
    pub region_base: u64,
}

/// One step in a module-relative pointer chain verified against live process memory.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PointerChainHop {
    pub label: String,
    pub offset: u64,
    pub deref: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_type_info_rva: Option<u64>,
}

/// Verification outcome for a single [`PointerChainHop`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PointerChainHopResult {
    pub hop_index: usize,
    pub label: String,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<u64>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Full verification outcome for [`RuntimeClient::verify_pointer_chain`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PointerChainVerification {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_value: Option<String>,
    pub hops: Vec<PointerChainHopResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Bounded pointer classification returned by [`RuntimeClient::inspect_pointers`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PointerInfo {
    pub address: u64,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtti: Option<String>,
    #[serde(default)]
    pub rtti_bases: Vec<String>,
}

/// Safe live-process, module, memory, and pointer-chain client backed by `gdk_backend`.
#[cfg(any(feature = "native", feature = "link-time"))]
#[derive(Clone, Copy)]
pub struct RuntimeClient {
    vtable: &'static BackendVTable,
}

#[cfg(any(feature = "native", feature = "link-time"))]
impl RuntimeClient {
    pub(crate) fn new(vtable: &'static BackendVTable) -> Self {
        Self { vtable }
    }

    fn call_json<T: DeserializeOwned>(&self, method: &str, args: &Value) -> Result<T> {
        let call_fn = self.vtable.runtime_call.ok_or(Error::Unsupported)?;
        let args_bytes = serde_json::to_vec(args).map_err(|_| Error::InvalidRequest)?;
        let mut raw_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            call_fn(
                ffi::Bytes::new(method.as_bytes()),
                ffi::Bytes::new(&args_bytes),
                &mut raw_buf,
            )
        })?;
        let bytes = self.take_buffer(raw_buf)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::BackendUnavailable)
    }

    fn take_buffer(&self, raw: *mut ffi::GdkBuffer) -> Result<Vec<u8>> {
        if raw.is_null() {
            return Ok(Vec::new());
        }
        let slice = unsafe { (self.vtable.buffer_data)(raw) };
        let out = if slice.length == 0 || slice.data.is_null() {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(slice.data, slice.length) }.to_vec()
        };
        unsafe { (self.vtable.buffer_free)(raw) };
        Ok(out)
    }

    pub fn capabilities(&self) -> Result<RuntimeCapabilities> {
        self.call_json("runtime.capabilities", &json!({}))
    }

    /// Query whether supervisor support is compiled into the loaded `gdk_backend`
    /// binary and whether its hypervisor/driver components are active.
    pub fn supervisor_status(&self) -> Result<SupervisorStatus> {
        self.call_json("runtime.supervisor_status", &json!({}))
    }

    pub fn list_processes(&self, mode: AttachMode) -> Result<Vec<ProcessInfo>> {
        self.call_json("runtime.list_processes", &json!({ "mode": mode }))
    }

    pub fn attached_processes(&self) -> Result<Vec<AttachedProcess>> {
        self.call_json("runtime.attached_processes", &json!({}))
    }

    pub fn stale_attachments(&self) -> Result<Vec<StaleAttachment>> {
        self.call_json("runtime.stale_attachments", &json!({}))
    }

    pub fn attach_process(&self, pid: u32, mode: AttachMode) -> Result<AttachedProcess> {
        self.call_json(
            "runtime.attach_process",
            &json!({ "pid": pid, "mode": mode }),
        )
    }

    pub fn detach_process(&self, pid: u32) -> Result<bool> {
        self.call_json("runtime.detach_process", &json!({ "pid": pid }))
    }

    pub fn diagnose_pid(&self, pid: u32) -> Result<ProcessDiagnostic> {
        self.call_json("runtime.diagnose_pid", &json!({ "pid": pid }))
    }

    pub fn process_bitness(&self, pid: u32) -> Result<u32> {
        self.call_json("runtime.process_bitness", &json!({ "pid": pid }))
    }

    pub fn process_details(&self, pid: u32) -> Result<ProcessDetails> {
        self.call_json("runtime.process_details", &json!({ "pid": pid }))
    }

    pub fn process_modules(&self, pid: u32) -> Result<Vec<ModuleInfo>> {
        self.call_json("runtime.process_modules", &json!({ "pid": pid }))
    }

    pub fn require_module(&self, pid: u32, module_name: &str) -> Result<ModuleInfo> {
        self.call_json(
            "runtime.require_module",
            &json!({ "pid": pid, "moduleName": module_name }),
        )
    }

    pub fn load_module(&self, pid: u32, path: &str, mode: LoadType) -> Result<LoadModuleResult> {
        self.call_json(
            "runtime.load_module",
            &json!({ "pid": pid, "path": path, "mode": mode }),
        )
    }

    /// Load a DLL from raw PE bytes into a target process.
    ///
    /// When `mode` is [`LoadType::Supervisor`] and the linked `gdk_backend`
    /// binary was built without supervisor support, returns
    /// [`Error::SupervisorUnavailable`].
    pub fn load_module_bytes(
        &self,
        pid: u32,
        dll_data: &[u8],
        mode: LoadType,
    ) -> Result<LoadModuleResult> {
        self.call_json(
            "runtime.load_module_bytes",
            &json!({
                "pid": pid,
                "dllDataBase64": encode_base64(dll_data),
                "mode": mode,
            }),
        )
    }

    pub fn unload_module(
        &self,
        pid: u32,
        base_address: u64,
        force: bool,
        mode: LoadType,
    ) -> Result<UnloadModuleResult> {
        self.call_json(
            "runtime.unload_module",
            &json!({
                "pid": pid,
                "baseAddress": base_address,
                "force": force,
                "mode": mode,
            }),
        )
    }

    pub fn read_module_headers(&self, pid: u32, base_address: u64) -> Result<Vec<u8>> {
        self.read_process_memory(pid, base_address, 0x1000)
    }

    /// Zero-encoding fast-path live memory read returning raw bytes.
    pub fn read_process_memory(&self, pid: u32, address: u64, size: usize) -> Result<Vec<u8>> {
        let read_fn = self.vtable.runtime_read_memory.ok_or(Error::Unsupported)?;
        let mut raw_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe { read_fn(pid, address, size, &mut raw_buf) })?;
        self.take_buffer(raw_buf)
    }

    pub fn query_memory_region(&self, pid: u32, address: u64) -> Result<MemoryRegion> {
        self.call_json(
            "runtime.query_memory_region",
            &json!({ "pid": pid, "address": address }),
        )
    }

    pub fn enumerate_memory_regions(&self, pid: u32) -> Result<Vec<MemoryRegion>> {
        self.call_json("runtime.enumerate_memory_regions", &json!({ "pid": pid }))
    }

    pub fn scan_process_memory(
        &self,
        pid: u32,
        options: &MemoryScanOptions,
    ) -> Result<Vec<MemoryMatch>> {
        self.call_json(
            "runtime.scan_process_memory",
            &json!({ "pid": pid, "options": options }),
        )
    }

    pub fn cancel_memory_scan(&self) -> Result<()> {
        let _: Value = self.call_json("runtime.cancel_memory_scan", &json!({}))?;
        Ok(())
    }

    pub fn current_scan_generation(&self) -> Result<u64> {
        self.call_json("runtime.current_scan_generation", &json!({}))
    }

    pub fn verify_pointer_chain(
        &self,
        pid: u32,
        module_base: u64,
        hops: &[PointerChainHop],
        value_type: &str,
    ) -> Result<PointerChainVerification> {
        self.call_json(
            "runtime.verify_pointer_chain",
            &json!({
                "pid": pid,
                "moduleBase": module_base,
                "hops": hops,
                "valueType": value_type,
            }),
        )
    }

    pub fn inspect_pointers(&self, pid: u32, addresses: &[u64]) -> Result<Vec<PointerInfo>> {
        self.call_json(
            "runtime.inspect_pointers",
            &json!({ "pid": pid, "addresses": addresses }),
        )
    }
}

/// Encode raw bytes as standard RFC 4648 base64 (used by [`RuntimeClient::load_module_bytes`]).
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode standard RFC 4648 base64 bytes.
pub fn decode_base64(input: &str) -> std::option::Option<Vec<u8>> {
    fn val(b: u8) -> std::option::Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    let last_index = chunks.len().saturating_sub(1);
    for (index, chunk) in chunks.iter().enumerate() {
        let is_last = index == last_index;
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            } else if !is_last {
                return None;
            }
        } else if !is_last || chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_unavailable_error_message_is_clear() {
        assert_eq!(
            crate::Error::SupervisorUnavailable.to_string(),
            "Supervisor backend is not included in this build of GDK"
        );
    }

    #[test]
    fn base64_roundtrip() {
        for sample in [&b""[..], b"M", b"MZ", b"MZ\x90\x00\x03\x00\x00\x00"] {
            let encoded = encode_base64(sample);
            assert_eq!(decode_base64(&encoded).as_deref(), Some(sample));
        }
        for invalid in [
            "not-valid!",
            "abc",
            "AA==AAAA",
            "AAA=AAAA",
            "A===AAAA",
            "====",
            "AA=A",
        ] {
            assert_eq!(
                decode_base64(invalid),
                None,
                "expected None for {invalid:?}"
            );
        }
    }
}

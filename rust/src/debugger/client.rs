//! Global templated debugger client, dynamic native plugin loader (`NativeDebugEngine`),
//! and multi-backend [`DebuggerBackendRegistry`].
//!
//! Any debugger backend — whether an in-process Rust [`DebugEngine`] or a dynamically loaded
//! native plugin DLL/SO/DYLIB (such as `windbg_plugin.dll`, GDB, LLDB, or a custom backend) —
//! is accessed through the exact same templated [`DebuggerClient<E>`] and [`DebugSession`] API.

use std::collections::BTreeMap;
#[cfg(feature = "native")]
use std::path::Path;
use std::sync::Arc;

#[cfg(feature = "native")]
use serde_json::Value;

use super::error::{DebugError, DebugErrorCode, DebugResult};
use super::types::{AttachOptions, EngineMetadata, KernelTransportConfig, TargetConfig};
use super::{DebugEngine, DebugEventSink, DebugSession};

/// Allow `Arc<dyn DebugEngine>` to be used directly as a [`DebugEngine`] with [`DebuggerClient`].
impl DebugEngine for Arc<dyn DebugEngine> {
    fn metadata(&self) -> EngineMetadata {
        (**self).metadata()
    }

    fn connect(
        &self,
        target: TargetConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        (**self).connect(target, sink)
    }
}

/// Global templated debugger client parameterized over any [`DebugEngine`] backend `E`.
///
/// Switching backends (for example from WinDbg to Supervisor, GDB, or a custom plugin)
/// requires only swapping `E` (or using `E = Arc<dyn DebugEngine>` via [`DebuggerBackendRegistry`]);
/// every call site uses the exact same typed methods.
#[derive(Clone)]
pub struct DebuggerClient<E: DebugEngine> {
    engine: E,
}

impl<E: DebugEngine> DebuggerClient<E> {
    /// Wrap any [`DebugEngine`] backend in the global templated client interface.
    pub fn new(engine: E) -> Self {
        Self { engine }
    }

    /// Borrow the underlying backend engine.
    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// Consume the client and return the underlying backend engine.
    pub fn into_inner(self) -> E {
        self.engine
    }

    /// Static engine identity, supported platforms/architectures, and capabilities.
    pub fn metadata(&self) -> EngineMetadata {
        self.engine.metadata()
    }

    /// Connect to, attach to, launch, or open any [`TargetConfig`].
    pub fn connect(
        &self,
        target: TargetConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.connect(target, sink)
    }

    /// Attach to a local process by PID.
    pub fn attach_process(
        &self,
        pid: u32,
        options: AttachOptions,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.attach_process(pid, options, sink)
    }

    /// Launch a new local executable under the debugger.
    pub fn launch_process(
        &self,
        path: &str,
        args: Vec<String>,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.launch_process(path, args, sink)
    }

    /// Connect to a remote debugging server.
    pub fn connect_remote(
        &self,
        uri: &str,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.connect_remote(uri, sink)
    }

    /// Connect to a kernel debugging transport.
    pub fn connect_kernel(
        &self,
        transport: KernelTransportConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.connect_kernel(transport, sink)
    }

    /// Open a crash dump or core file.
    pub fn open_dump(
        &self,
        path: &str,
        symbol_path: Option<String>,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.engine.open_dump(path, symbol_path, sink)
    }
}

/// Registry of available debugger backend plugins (both dynamically loaded native plugins
/// and in-process Rust engines), exposing a uniform active [`DebuggerClient`].
#[derive(Default)]
pub struct DebuggerBackendRegistry {
    backends: BTreeMap<String, Arc<dyn DebugEngine>>,
    active_id: Option<String>,
}

impl DebuggerBackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register any [`DebugEngine`] backend under its [`EngineMetadata::id`].
    pub fn register(&mut self, engine: Arc<dyn DebugEngine>) -> EngineMetadata {
        let meta = engine.metadata();
        let id = meta.id.clone();
        self.backends.insert(id.clone(), engine);
        if self.active_id.is_none() {
            self.active_id = Some(id);
        }
        meta
    }

    /// List metadata for all registered debugger backends.
    pub fn list(&self) -> Vec<EngineMetadata> {
        self.backends.values().map(|e| e.metadata()).collect()
    }

    /// Return the ID of the currently selected debugger backend, if any.
    pub fn active_id(&self) -> Option<&str> {
        self.active_id.as_deref()
    }

    /// Switch the active debugger backend by ID (e.g. `"windbg"`, `"supervisor"`, `"gdb"`).
    pub fn set_active(&mut self, id: &str) -> DebugResult<EngineMetadata> {
        let engine = self.backends.get(id).ok_or_else(|| {
            DebugError::new(
                DebugErrorCode::NotFound,
                format!("debugger backend `{id}` is not registered"),
            )
        })?;
        self.active_id = Some(id.to_owned());
        Ok(engine.metadata())
    }

    /// Obtain a templated [`DebuggerClient`] bound to a specific backend ID.
    pub fn client_for(&self, id: &str) -> DebugResult<DebuggerClient<Arc<dyn DebugEngine>>> {
        let engine = self.backends.get(id).cloned().ok_or_else(|| {
            DebugError::new(
                DebugErrorCode::NotFound,
                format!("debugger backend `{id}` is not registered"),
            )
        })?;
        Ok(DebuggerClient::new(engine))
    }

    /// Obtain a templated [`DebuggerClient`] bound to the active debugger backend.
    pub fn active_client(&self) -> DebugResult<DebuggerClient<Arc<dyn DebugEngine>>> {
        let id = self.active_id.as_deref().ok_or_else(|| {
            DebugError::new(
                DebugErrorCode::EngineUnavailable,
                "no debugger backend is registered",
            )
        })?;
        self.client_for(id)
    }

    /// Dynamically load and register a native debugger backend plugin library (`.dll` / `.so` / `.dylib`).
    #[cfg(feature = "native")]
    pub fn load_native_plugin(
        &mut self,
        library_path: impl AsRef<Path>,
    ) -> DebugResult<EngineMetadata> {
        let engine = NativeDebugEngine::load(library_path)?;
        Ok(self.register(Arc::new(engine)))
    }

    /// Scan a plugins directory for subdirectories containing a `plugin.json` with a
    /// `"debuggerEngine"` descriptor and `"runtime": "native"`, loading each compiled backend.
    #[cfg(feature = "native")]
    pub fn discover_in_dir(&mut self, plugins_root: &Path) -> Vec<EngineMetadata> {
        let mut loaded = Vec::new();
        let Ok(entries) = std::fs::read_dir(plugins_root) else {
            return loaded;
        };
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let manifest_path = dir.join("plugin.json");
            if !manifest_path.is_file() {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(json) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if json.get("debuggerEngine").is_none() {
                continue;
            }
            if json.get("runtime").and_then(Value::as_str) != Some("native") {
                continue;
            }
            let Some(entry_rel) = json.get("entry").and_then(Value::as_str) else {
                continue;
            };
            let candidate_paths = [
                dir.join(entry_rel),
                dir.join("target").join("release").join(entry_rel),
                dir.join("target").join("debug").join(entry_rel),
            ];
            if let Some(lib_path) = candidate_paths.into_iter().find(|p| p.is_file())
                && let Ok(meta) = self.load_native_plugin(&lib_path)
            {
                loaded.push(meta);
            }
        }
        loaded
    }
}

// ---------------------------------------------------------------------------
// Native C ABI v1 host loader (`NativeDebugEngine` / `NativeDebugSession`)
// ---------------------------------------------------------------------------

#[cfg(feature = "native")]
mod native_loader {
    use super::*;
    use crate::debugger::error::status;
    use crate::debugger::ffi::{
        ByteSinkBuffer, DEBUGGER_ENGINE_ABI_VERSION, GdkDebugEngineVTable, GdkDebugEventCallbacks,
        MEMORY_SPACE_PHYSICAL, MEMORY_SPACE_VIRTUAL, SYMBOL_ENGINE_ABI_VERSION,
        SYMBOL_ENGINE_VTABLE_V1,
    };
    use crate::debugger::types::{
        BreakpointInfo, BreakpointSpec, CommandOutput, ContinueOptions, DebugCommand, DebugEvent,
        DebugLogLevel, DebugOutput, DisassembledInstruction, EventFilterSpec, ExpressionResult,
        MemoryAddressSpace, MemoryProtection, MemoryReadResult, MemoryRegion, ModuleInfo,
        RegisterCategory, RegisterValue, RegisterWrite, ResolvedSymbol, SessionSnapshot,
        StackFrame, StepKind, ThreadInfo, parse_address,
    };
    use libloading::Library;
    use serde::de::DeserializeOwned;
    use std::ffi::c_void;

    struct LoadedLibrary {
        _library: Library,
        vtable: *const GdkDebugEngineVTable,
    }

    // SAFETY: `Library` and its static `GdkDebugEngineVTable` outlive all engines and sessions
    // created from it via `Arc<LoadedLibrary>`.
    unsafe impl Send for LoadedLibrary {}
    unsafe impl Sync for LoadedLibrary {}

    /// Dynamically loaded native debugger engine plugin implementing [`DebugEngine`].
    pub struct NativeDebugEngine {
        lib: Arc<LoadedLibrary>,
        engine_ptr: *mut c_void,
        cached_metadata: EngineMetadata,
    }

    // SAFETY: The debugger plugin C ABI guarantees engine handles are thread-safe (`Send + Sync`).
    unsafe impl Send for NativeDebugEngine {}
    unsafe impl Sync for NativeDebugEngine {}

    impl NativeDebugEngine {
        /// Load a native debugger engine plugin from `library_path` (`.dll`, `.so`, or `.dylib`).
        pub fn load(library_path: impl AsRef<Path>) -> DebugResult<Self> {
            let path = library_path.as_ref();
            let library = unsafe { Library::new(path) }.map_err(|err| {
                DebugError::new(
                    DebugErrorCode::EngineUnavailable,
                    format!("failed to load debugger plugin {}: {err}", path.display()),
                )
            })?;

            let abi_version = unsafe {
                let sym: libloading::Symbol<'_, unsafe extern "C" fn() -> u32> =
                    library.get(SYMBOL_ENGINE_ABI_VERSION).map_err(|err| {
                        DebugError::new(
                            DebugErrorCode::EngineUnavailable,
                            format!(
                                "missing gdk_debugger_engine_abi_version in {}: {err}",
                                path.display()
                            ),
                        )
                    })?;
                sym()
            };
            if abi_version != DEBUGGER_ENGINE_ABI_VERSION {
                return Err(DebugError::new(
                    DebugErrorCode::EngineUnavailable,
                    format!(
                        "debugger plugin ABI mismatch: expected v{DEBUGGER_ENGINE_ABI_VERSION}, got v{abi_version}"
                    ),
                ));
            }

            let vtable = unsafe {
                let sym: libloading::Symbol<
                    '_,
                    unsafe extern "C" fn() -> *const GdkDebugEngineVTable,
                > = library.get(SYMBOL_ENGINE_VTABLE_V1).map_err(|err| {
                    DebugError::new(
                        DebugErrorCode::EngineUnavailable,
                        format!(
                            "missing gdk_debugger_engine_vtable_v1 in {}: {err}",
                            path.display()
                        ),
                    )
                })?;
                sym()
            };
            if vtable.is_null() {
                return Err(DebugError::new(
                    DebugErrorCode::EngineUnavailable,
                    "debugger plugin returned null vtable",
                ));
            }

            let mut err_buf = ByteSinkBuffer::new();
            let engine_ptr = unsafe { ((*vtable).create_engine)(&mut err_buf.as_ffi()) };
            if engine_ptr.is_null() {
                let msg = err_buf.into_string_lossy();
                return Err(DebugError::new(
                    DebugErrorCode::EngineUnavailable,
                    if msg.is_empty() {
                        "create_engine returned null".to_owned()
                    } else {
                        msg
                    },
                ));
            }

            let mut out_buf = ByteSinkBuffer::new();
            let mut meta_err = ByteSinkBuffer::new();
            let rc = unsafe {
                ((*vtable).metadata)(engine_ptr, &mut out_buf.as_ffi(), &mut meta_err.as_ffi())
            };
            if rc != status::OK {
                unsafe { ((*vtable).destroy_engine)(engine_ptr) };
                return Err(ffi_status_to_error(rc, meta_err.into_string_lossy()));
            }
            let cached_metadata: EngineMetadata = serde_json::from_slice(&out_buf.into_bytes())
                .map_err(|err| {
                    unsafe { ((*vtable).destroy_engine)(engine_ptr) };
                    DebugError::internal(format!("failed to decode debugger EngineMetadata: {err}"))
                })?;

            let lib = Arc::new(LoadedLibrary {
                _library: library,
                vtable,
            });
            Ok(Self {
                lib,
                engine_ptr,
                cached_metadata,
            })
        }
    }

    impl Drop for NativeDebugEngine {
        fn drop(&mut self) {
            if !self.engine_ptr.is_null() {
                unsafe { ((*self.lib.vtable).destroy_engine)(self.engine_ptr) };
                self.engine_ptr = std::ptr::null_mut();
            }
        }
    }

    impl DebugEngine for NativeDebugEngine {
        fn metadata(&self) -> EngineMetadata {
            self.cached_metadata.clone()
        }

        fn connect(
            &self,
            target: TargetConfig,
            sink: Arc<dyn DebugEventSink>,
        ) -> DebugResult<Box<dyn DebugSession>> {
            let target_json = serde_json::to_vec(&target)
                .map_err(|err| DebugError::invalid_argument(format!("encode target: {err}")))?;
            let sink_box = Box::new(EventSinkBridge { sink });
            let sink_ptr = Box::into_raw(sink_box);
            let callbacks = GdkDebugEventCallbacks {
                abi_version: DEBUGGER_ENGINE_ABI_VERSION,
                struct_size: std::mem::size_of::<GdkDebugEventCallbacks>(),
                user_data: sink_ptr.cast::<c_void>(),
                emit_event: Some(bridge_emit_event),
                emit_output: Some(bridge_emit_output),
                log: Some(bridge_log),
            };
            let mut session_ptr: *mut c_void = std::ptr::null_mut();
            let mut err_buf = ByteSinkBuffer::new();
            let rc = unsafe {
                ((*self.lib.vtable).connect)(
                    self.engine_ptr,
                    target_json.as_ptr(),
                    target_json.len(),
                    &callbacks,
                    &mut session_ptr,
                    &mut err_buf.as_ffi(),
                )
            };
            if rc != status::OK || session_ptr.is_null() {
                // SAFETY: connect failed so the plugin will not invoke callbacks again.
                unsafe { drop(Box::from_raw(sink_ptr)) };
                return Err(ffi_status_to_error(rc, err_buf.into_string_lossy()));
            }
            Ok(Box::new(NativeDebugSession {
                lib: self.lib.clone(),
                session_ptr,
                sink_ptr,
            }))
        }
    }

    struct EventSinkBridge {
        sink: Arc<dyn DebugEventSink>,
    }

    unsafe extern "C" fn bridge_emit_event(user_data: *mut c_void, data: *const u8, len: usize) {
        if user_data.is_null() || data.is_null() || len == 0 {
            return;
        }
        let bridge = unsafe { &*user_data.cast::<EventSinkBridge>() };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        if let Ok(event) = serde_json::from_slice::<DebugEvent>(slice) {
            bridge.sink.emit_event(event);
        }
    }

    unsafe extern "C" fn bridge_emit_output(user_data: *mut c_void, data: *const u8, len: usize) {
        if user_data.is_null() || data.is_null() || len == 0 {
            return;
        }
        let bridge = unsafe { &*user_data.cast::<EventSinkBridge>() };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        if let Ok(output) = serde_json::from_slice::<DebugOutput>(slice) {
            bridge.sink.emit_output(output);
        }
    }

    unsafe extern "C" fn bridge_log(
        user_data: *mut c_void,
        level: u32,
        data: *const u8,
        len: usize,
    ) {
        if user_data.is_null() || data.is_null() {
            return;
        }
        let bridge = unsafe { &*user_data.cast::<EventSinkBridge>() };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        let msg = String::from_utf8_lossy(slice);
        let lvl = match level {
            0 => DebugLogLevel::Trace,
            1 => DebugLogLevel::Debug,
            2 => DebugLogLevel::Info,
            3 => DebugLogLevel::Warn,
            _ => DebugLogLevel::Error,
        };
        bridge.sink.log(lvl, &msg);
    }

    struct NativeDebugSession {
        lib: Arc<LoadedLibrary>,
        session_ptr: *mut c_void,
        sink_ptr: *mut EventSinkBridge,
    }

    // SAFETY: The debugger plugin C ABI guarantees session handles are thread-safe (`Send + Sync`).
    unsafe impl Send for NativeDebugSession {}
    unsafe impl Sync for NativeDebugSession {}

    impl Drop for NativeDebugSession {
        fn drop(&mut self) {
            if !self.session_ptr.is_null() {
                unsafe { ((*self.lib.vtable).destroy_session)(self.session_ptr) };
                self.session_ptr = std::ptr::null_mut();
            }
            if !self.sink_ptr.is_null() {
                // SAFETY: `destroy_session` has returned so the plugin will never invoke callbacks again.
                unsafe { drop(Box::from_raw(self.sink_ptr)) };
                self.sink_ptr = std::ptr::null_mut();
            }
        }
    }

    impl NativeDebugSession {
        fn dispatch<R: DeserializeOwned>(&self, command: DebugCommand) -> DebugResult<R> {
            let cmd_json = serde_json::to_vec(&command)
                .map_err(|err| DebugError::invalid_argument(format!("encode command: {err}")))?;
            let mut out_buf = ByteSinkBuffer::new();
            let mut err_buf = ByteSinkBuffer::new();
            let rc = unsafe {
                ((*self.lib.vtable).dispatch_session)(
                    self.session_ptr,
                    cmd_json.as_ptr(),
                    cmd_json.len(),
                    &mut out_buf.as_ffi(),
                    &mut err_buf.as_ffi(),
                )
            };
            if rc != status::OK {
                return Err(ffi_status_to_error(rc, err_buf.into_string_lossy()));
            }
            serde_json::from_slice(&out_buf.into_bytes()).map_err(|err| {
                DebugError::internal(format!("decode debugger command response: {err}"))
            })
        }

        fn dispatch_unit(&self, command: DebugCommand) -> DebugResult<()> {
            let _: Value = self.dispatch(command)?;
            Ok(())
        }

        fn fast_read(
            &self,
            space: MemoryAddressSpace,
            address: u64,
            size: usize,
        ) -> DebugResult<MemoryReadResult> {
            if let Some(read_fn) = unsafe { (*self.lib.vtable).read_memory } {
                let mut buf = vec![0u8; size];
                let mut bytes_read = 0usize;
                let mut err_buf = ByteSinkBuffer::new();
                let raw_space = match space {
                    MemoryAddressSpace::Virtual => MEMORY_SPACE_VIRTUAL,
                    MemoryAddressSpace::Physical => MEMORY_SPACE_PHYSICAL,
                };
                let rc = unsafe {
                    read_fn(
                        self.session_ptr,
                        raw_space,
                        address,
                        buf.as_mut_ptr(),
                        size,
                        &mut bytes_read,
                        &mut err_buf.as_ffi(),
                    )
                };
                if rc != status::OK {
                    return Err(ffi_status_to_error(rc, err_buf.into_string_lossy()));
                }
                buf.truncate(bytes_read);
                return Ok(MemoryReadResult {
                    address,
                    address_space: space,
                    bytes: buf,
                    partial: bytes_read < size,
                });
            }
            self.dispatch(DebugCommand::ReadMemory {
                address,
                size,
                address_space: space,
            })
        }

        fn fast_write(
            &self,
            space: MemoryAddressSpace,
            address: u64,
            bytes: &[u8],
        ) -> DebugResult<usize> {
            if let Some(write_fn) = unsafe { (*self.lib.vtable).write_memory } {
                let mut written = 0usize;
                let mut err_buf = ByteSinkBuffer::new();
                let raw_space = match space {
                    MemoryAddressSpace::Virtual => MEMORY_SPACE_VIRTUAL,
                    MemoryAddressSpace::Physical => MEMORY_SPACE_PHYSICAL,
                };
                let rc = unsafe {
                    write_fn(
                        self.session_ptr,
                        raw_space,
                        address,
                        bytes.as_ptr(),
                        bytes.len(),
                        &mut written,
                        &mut err_buf.as_ffi(),
                    )
                };
                if rc != status::OK {
                    return Err(ffi_status_to_error(rc, err_buf.into_string_lossy()));
                }
                return Ok(written);
            }
            let val: Value = self.dispatch(DebugCommand::WriteMemory {
                address,
                bytes: bytes.to_vec(),
                address_space: space,
            })?;
            Ok(val
                .get("written")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(bytes.len()))
        }
    }

    impl DebugSession for NativeDebugSession {
        fn state(&self) -> DebugResult<SessionSnapshot> {
            self.dispatch(DebugCommand::State {})
        }

        fn detach(&self) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::Detach {})
        }

        fn terminate(&self) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::Terminate {})
        }

        fn break_execution(&self) -> DebugResult<SessionSnapshot> {
            self.dispatch(DebugCommand::BreakExecution {})
        }

        fn continue_execution(&self, options: ContinueOptions) -> DebugResult<SessionSnapshot> {
            self.dispatch(DebugCommand::ContinueExecution { options })
        }

        fn step(&self, kind: StepKind, thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
            self.dispatch(DebugCommand::Step { kind, thread_id })
        }

        fn wait_event(&self, timeout_ms: Option<u64>) -> DebugResult<Option<DebugEvent>> {
            self.dispatch(DebugCommand::WaitEvent { timeout_ms })
        }

        fn poll_events(&self, max_events: usize) -> DebugResult<Vec<DebugEvent>> {
            self.dispatch(DebugCommand::PollEvents { max_events })
        }

        fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
            self.dispatch(DebugCommand::Execute {
                command: command.to_owned(),
            })
        }

        fn evaluate_expression(
            &self,
            expression: &str,
            thread_id: Option<u64>,
        ) -> DebugResult<ExpressionResult> {
            self.dispatch(DebugCommand::EvaluateExpression {
                expression: expression.to_owned(),
                thread_id,
            })
        }

        fn read_registers(
            &self,
            thread_id: Option<u64>,
            categories: &[RegisterCategory],
        ) -> DebugResult<Vec<RegisterValue>> {
            self.dispatch(DebugCommand::ReadRegisters {
                thread_id,
                categories: categories.to_vec(),
            })
        }

        fn write_register(
            &self,
            thread_id: Option<u64>,
            register: RegisterWrite,
        ) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::WriteRegister {
                thread_id,
                register,
            })
        }

        fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
            self.fast_read(MemoryAddressSpace::Virtual, address, size)
        }

        fn write_memory(&self, address: u64, bytes: &[u8]) -> DebugResult<usize> {
            self.fast_write(MemoryAddressSpace::Virtual, address, bytes)
        }

        fn read_physical_memory(
            &self,
            physical_address: u64,
            size: usize,
        ) -> DebugResult<MemoryReadResult> {
            self.fast_read(MemoryAddressSpace::Physical, physical_address, size)
        }

        fn write_physical_memory(&self, physical_address: u64, bytes: &[u8]) -> DebugResult<usize> {
            self.fast_write(MemoryAddressSpace::Physical, physical_address, bytes)
        }

        fn memory_regions(&self) -> DebugResult<Vec<MemoryRegion>> {
            self.dispatch(DebugCommand::MemoryRegions {})
        }

        fn protect_memory(
            &self,
            address: u64,
            size: usize,
            protection: MemoryProtection,
        ) -> DebugResult<MemoryProtection> {
            self.dispatch(DebugCommand::ProtectMemory {
                address,
                size,
                protection,
            })
        }

        fn allocate_memory(
            &self,
            preferred_address: Option<u64>,
            size: usize,
            protection: MemoryProtection,
        ) -> DebugResult<u64> {
            let val: Value = self.dispatch(DebugCommand::AllocateMemory {
                preferred_address,
                size,
                protection,
            })?;
            let raw = val
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| DebugError::internal("missing address in allocate_memory result"))?;
            parse_address(raw).map_err(DebugError::internal)
        }

        fn free_memory(&self, address: u64, size: usize) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::FreeMemory { address, size })
        }

        fn list_threads(&self) -> DebugResult<Vec<ThreadInfo>> {
            self.dispatch(DebugCommand::ListThreads {})
        }

        fn select_thread(&self, thread_id: u64) -> DebugResult<ThreadInfo> {
            self.dispatch(DebugCommand::SelectThread { thread_id })
        }

        fn suspend_thread(&self, thread_id: u64) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::SuspendThread { thread_id })
        }

        fn resume_thread(&self, thread_id: u64) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::ResumeThread { thread_id })
        }

        fn stack_trace(
            &self,
            thread_id: Option<u64>,
            max_frames: usize,
        ) -> DebugResult<Vec<StackFrame>> {
            self.dispatch(DebugCommand::StackTrace {
                thread_id,
                max_frames,
            })
        }

        fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
            self.dispatch(DebugCommand::ListModules {})
        }

        fn resolve_symbol(&self, expression: &str) -> DebugResult<ResolvedSymbol> {
            self.dispatch(DebugCommand::ResolveSymbol {
                expression: expression.to_owned(),
            })
        }

        fn symbol_at(&self, address: u64) -> DebugResult<Option<ResolvedSymbol>> {
            self.dispatch(DebugCommand::SymbolAt { address })
        }

        fn disassemble(
            &self,
            address: u64,
            count: usize,
        ) -> DebugResult<Vec<DisassembledInstruction>> {
            self.dispatch(DebugCommand::Disassemble { address, count })
        }

        fn add_breakpoint(&self, spec: BreakpointSpec) -> DebugResult<BreakpointInfo> {
            self.dispatch(DebugCommand::AddBreakpoint { spec })
        }

        fn remove_breakpoint(&self, id: u64) -> DebugResult<()> {
            self.dispatch_unit(DebugCommand::RemoveBreakpoint { id })
        }

        fn set_breakpoint_enabled(&self, id: u64, enabled: bool) -> DebugResult<BreakpointInfo> {
            self.dispatch(DebugCommand::SetBreakpointEnabled { id, enabled })
        }

        fn list_breakpoints(&self) -> DebugResult<Vec<BreakpointInfo>> {
            self.dispatch(DebugCommand::ListBreakpoints {})
        }

        fn list_event_filters(&self) -> DebugResult<Vec<EventFilterSpec>> {
            self.dispatch(DebugCommand::ListEventFilters {})
        }

        fn set_event_filter(&self, filter: EventFilterSpec) -> DebugResult<EventFilterSpec> {
            self.dispatch(DebugCommand::SetEventFilter { filter })
        }

        fn custom_request(&self, method: &str, params: Value) -> DebugResult<Value> {
            self.dispatch(DebugCommand::CustomRequest {
                method: method.to_owned(),
                params,
            })
        }
    }

    fn ffi_status_to_error(code: i32, message: String) -> DebugError {
        let err_code = DebugErrorCode::from_status(code);
        let msg = if message.is_empty() {
            format!("debugger plugin returned status {code}")
        } else {
            message
        };
        DebugError::new(err_code, msg)
    }
}

#[cfg(feature = "native")]
pub use native_loader::NativeDebugEngine;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::debugger::{
        Architecture, EngineCapabilities, NoopDebugEventSink, SessionSnapshot, TargetPlatform,
    };

    struct StubEngine {
        id: &'static str,
        name: &'static str,
    }

    struct StubSession {
        engine_id: &'static str,
    }

    impl DebugEngine for StubEngine {
        fn metadata(&self) -> EngineMetadata {
            EngineMetadata {
                id: self.id.into(),
                name: self.name.into(),
                version: "0.1.0".into(),
                description: "stub".into(),
                author: "GDK".into(),
                plugin_id: None,
                platforms: vec![TargetPlatform::Any],
                architectures: vec![Architecture::X86_64],
                capabilities: EngineCapabilities::default(),
            }
        }

        fn connect(
            &self,
            _target: TargetConfig,
            _sink: Arc<dyn DebugEventSink>,
        ) -> DebugResult<Box<dyn DebugSession>> {
            Ok(Box::new(StubSession { engine_id: self.id }))
        }
    }

    impl DebugSession for StubSession {
        fn state(&self) -> DebugResult<SessionSnapshot> {
            Ok(SessionSnapshot::disconnected(self.engine_id))
        }

        fn detach(&self) -> DebugResult<()> {
            Ok(())
        }
    }

    #[test]
    fn templated_client_switches_backends_uniformly() {
        let mut reg = DebuggerBackendRegistry::new();
        reg.register(Arc::new(StubEngine {
            id: "windbg",
            name: "WinDbg",
        }));
        reg.register(Arc::new(StubEngine {
            id: "custom",
            name: "Custom",
        }));

        let sink = Arc::new(NoopDebugEventSink);
        let c1 = reg.active_client().unwrap();
        assert_eq!(c1.metadata().id, "windbg");
        let s1 = c1
            .attach_process(1234, AttachOptions::default(), sink.clone())
            .unwrap();
        assert_eq!(s1.state().unwrap().engine_id, "windbg");

        reg.set_active("custom").unwrap();
        let c2 = reg.active_client().unwrap();
        assert_eq!(c2.metadata().id, "custom");
        let s2 = c2
            .attach_process(1234, AttachOptions::default(), sink)
            .unwrap();
        assert_eq!(s2.state().unwrap().engine_id, "custom");
    }
}

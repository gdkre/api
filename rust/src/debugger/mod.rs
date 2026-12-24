//! Public Debugger Engine interface and native plugin ABI for GDK.
//!
//! First-party engines (such as the Windows WinDbg plugin) and third-party debugger
//! plugins implement [`DebugEngine`] and [`DebugSession`], export the native ABI via
//! [`crate::export_debugger_engine!`], and declare `"runtime": "native"` in `plugin.json`.

pub mod client;
pub mod error;
pub mod ffi;
pub mod types;

#[cfg(feature = "native")]
pub use client::NativeDebugEngine;
pub use client::{DebuggerBackendRegistry, DebuggerClient};
pub use error::{DebugError, DebugErrorCode, DebugResult, status};
pub use ffi::DEBUGGER_ENGINE_ABI_VERSION;
pub use types::{
    Architecture, AttachOptions, BreakpointInfo, BreakpointKind, BreakpointSpec, CommandOutput,
    ContinueOptions, DebugCommand, DebugEvent, DebugEventEnvelope, DebugInspectionTypes,
    DebugLogLevel, DebugOutput, DebugOutputChannel, DebuggerEngineProvider,
    DisassembledInstruction, EngineCapabilities, EngineMetadata, EventFilterAction,
    EventFilterHandling, EventFilterSpec, ExecutionState, ExpressionResult, KernelTransportConfig,
    MemoryAddressSpace, MemoryProtection, MemoryReadResult, MemoryRegion, MemoryRegionKind,
    MemoryState, ModuleInfo, RegisterCategory, RegisterValue, RegisterWrite, ResolvedSymbol,
    SessionSnapshot, StackFrame, StepKind, StopReason, TargetConfig, TargetKind, TargetPlatform,
    ThreadInfo, ThreadState, format_address, parse_address,
};

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Asynchronous event and console output sink supplied by the GDK host to a [`DebugSession`].
pub trait DebugEventSink: Send + Sync {
    /// Deliver a structured debug event to the host event bus.
    fn emit_event(&self, event: DebugEvent);

    /// Deliver a structured debugger/target console output chunk.
    fn emit_output(&self, output: DebugOutput) {
        self.emit_event(DebugEvent::Output { output });
    }

    /// Deliver a diagnostic log line to the host.
    fn log(&self, _level: DebugLogLevel, _message: &str) {}
}

/// No-op event sink used in tests or when no listener is attached.
#[derive(Default)]
pub struct NoopDebugEventSink;

impl DebugEventSink for NoopDebugEventSink {
    fn emit_event(&self, _event: DebugEvent) {}
}

/// Extensible debugger backend provider registered through GDK's plugin host.
///
/// Each [`DebugEngine`] describes its static metadata/capabilities and acts as a factory
/// for live [`DebugSession`] instances targeting local processes, launched executables,
/// remote servers, kernel transports (KDNET / serial / local kernel), or crash dumps.
pub trait DebugEngine: Send + Sync {
    /// Static engine identity, supported platforms/architectures, and capability flags.
    fn metadata(&self) -> EngineMetadata;

    /// Connect to, attach to, launch, or open `target`, returning an active [`DebugSession`].
    fn connect(
        &self,
        target: TargetConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>>;

    /// Convenience helper to attach to a local process by PID.
    fn attach_process(
        &self,
        pid: u32,
        options: AttachOptions,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.connect(TargetConfig::AttachProcess { pid, options }, sink)
    }

    /// Convenience helper to launch a new local process under the debugger.
    fn launch_process(
        &self,
        path: &str,
        args: Vec<String>,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.connect(
            TargetConfig::LaunchProcess {
                path: path.to_owned(),
                args,
                cwd: None,
                env: BTreeMap::new(),
                break_on_entry: true,
                suspended: false,
                extra: Default::default(),
            },
            sink,
        )
    }

    /// Convenience helper to connect to a remote debugging server.
    fn connect_remote(
        &self,
        uri: &str,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.connect(
            TargetConfig::Remote {
                uri: uri.to_owned(),
                options: Default::default(),
            },
            sink,
        )
    }

    /// Convenience helper to connect to a kernel debugging target.
    fn connect_kernel(
        &self,
        transport: KernelTransportConfig,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.connect(
            TargetConfig::Kernel {
                transport,
                options: Default::default(),
            },
            sink,
        )
    }

    /// Convenience helper to open a crash dump or core file.
    fn open_dump(
        &self,
        path: &str,
        symbol_path: Option<String>,
        sink: Arc<dyn DebugEventSink>,
    ) -> DebugResult<Box<dyn DebugSession>> {
        self.connect(
            TargetConfig::DumpFile {
                path: path.to_owned(),
                symbol_path,
                options: Default::default(),
            },
            sink,
        )
    }
}

/// Active debugging session bound to a single target.
///
/// Only [`DebugSession::state`] and [`DebugSession::detach`] are required; all other
/// execution, inspection, memory, symbol, breakpoint, and event-filter methods default to
/// [`DebugError::unsupported`] so plugins can advertise and implement capabilities
/// incrementally.
pub trait DebugSession: Send + Sync {
    // --- Lifecycle ---

    /// Return the current session snapshot including execution state and stop metadata.
    fn state(&self) -> DebugResult<SessionSnapshot>;

    /// Detach cleanly from the target.
    fn detach(&self) -> DebugResult<()>;

    /// Forcefully terminate the active target process.
    fn terminate(&self) -> DebugResult<()> {
        Err(DebugError::unsupported("terminate"))
    }

    // --- Execution control ---

    /// Asynchronously break/interrupt into a running target.
    fn break_execution(&self) -> DebugResult<SessionSnapshot> {
        Err(DebugError::unsupported("break_execution"))
    }

    /// Resume execution of a paused target.
    fn continue_execution(&self, _options: ContinueOptions) -> DebugResult<SessionSnapshot> {
        Err(DebugError::unsupported("continue_execution"))
    }

    /// Step execution according to `kind` on the active or specified thread.
    fn step(&self, _kind: StepKind, _thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        Err(DebugError::unsupported("step"))
    }

    /// Convenience helper for stepping into the next instruction/call.
    fn step_into(&self, thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        self.step(StepKind::Into, thread_id)
    }

    /// Convenience helper for stepping over the next call.
    fn step_over(&self, thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        self.step(StepKind::Over, thread_id)
    }

    /// Convenience helper for stepping out of the current frame.
    fn step_out(&self, thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        self.step(StepKind::Out, thread_id)
    }

    /// Block up to `timeout_ms` waiting for the next debug event.
    fn wait_event(&self, _timeout_ms: Option<u64>) -> DebugResult<Option<DebugEvent>> {
        Err(DebugError::unsupported("wait_event"))
    }

    /// Drain up to `max_events` queued debug events without blocking.
    fn poll_events(&self, _max_events: usize) -> DebugResult<Vec<DebugEvent>> {
        Ok(Vec::new())
    }

    // --- Command console & expression evaluation ---

    /// Execute a native debugger console command (for example WinDbg `!peb`, `lm`, `dt`).
    fn execute(&self, _command: &str) -> DebugResult<CommandOutput> {
        Err(DebugError::unsupported("execute"))
    }

    /// Evaluate a backend-native expression in the active or specified thread context.
    fn evaluate_expression(
        &self,
        _expression: &str,
        _thread_id: Option<u64>,
    ) -> DebugResult<ExpressionResult> {
        Err(DebugError::unsupported("evaluate_expression"))
    }

    // --- Registers ---

    /// Read architectural, vector, debug, or system registers for a thread.
    fn read_registers(
        &self,
        _thread_id: Option<u64>,
        _categories: &[RegisterCategory],
    ) -> DebugResult<Vec<RegisterValue>> {
        Err(DebugError::unsupported("read_registers"))
    }

    /// Write a register value on the active or specified thread.
    fn write_register(&self, _thread_id: Option<u64>, _register: RegisterWrite) -> DebugResult<()> {
        Err(DebugError::unsupported("write_register"))
    }

    // --- Virtual & physical memory ---

    /// Read `size` bytes from target virtual address `address`.
    fn read_memory(&self, _address: u64, _size: usize) -> DebugResult<MemoryReadResult> {
        Err(DebugError::unsupported("read_memory"))
    }

    /// Write `bytes` to target virtual address `address`, returning bytes written.
    fn write_memory(&self, _address: u64, _bytes: &[u8]) -> DebugResult<usize> {
        Err(DebugError::unsupported("write_memory"))
    }

    /// Read `size` bytes from target physical address `physical_address`.
    fn read_physical_memory(
        &self,
        _physical_address: u64,
        _size: usize,
    ) -> DebugResult<MemoryReadResult> {
        Err(DebugError::unsupported("read_physical_memory"))
    }

    /// Write `bytes` to target physical address `physical_address`, returning bytes written.
    fn write_physical_memory(&self, _physical_address: u64, _bytes: &[u8]) -> DebugResult<usize> {
        Err(DebugError::unsupported("write_physical_memory"))
    }

    /// Enumerate virtual memory regions and permissions in the target address space.
    fn memory_regions(&self) -> DebugResult<Vec<MemoryRegion>> {
        Err(DebugError::unsupported("memory_regions"))
    }

    /// Change page protection on `[address, address + size)`, returning previous protection.
    fn protect_memory(
        &self,
        _address: u64,
        _size: usize,
        _protection: MemoryProtection,
    ) -> DebugResult<MemoryProtection> {
        Err(DebugError::unsupported("protect_memory"))
    }

    /// Allocate virtual memory in the target address space, returning its base address.
    fn allocate_memory(
        &self,
        _preferred_address: Option<u64>,
        _size: usize,
        _protection: MemoryProtection,
    ) -> DebugResult<u64> {
        Err(DebugError::unsupported("allocate_memory"))
    }

    /// Release previously allocated virtual memory in the target address space.
    fn free_memory(&self, _address: u64, _size: usize) -> DebugResult<()> {
        Err(DebugError::unsupported("free_memory"))
    }

    // --- Threads & stack unwinding ---

    /// List all threads in the target.
    fn list_threads(&self) -> DebugResult<Vec<ThreadInfo>> {
        Err(DebugError::unsupported("list_threads"))
    }

    /// Select the active thread context.
    fn select_thread(&self, _thread_id: u64) -> DebugResult<ThreadInfo> {
        Err(DebugError::unsupported("select_thread"))
    }

    /// Suspend a thread.
    fn suspend_thread(&self, _thread_id: u64) -> DebugResult<()> {
        Err(DebugError::unsupported("suspend_thread"))
    }

    /// Resume a suspended thread.
    fn resume_thread(&self, _thread_id: u64) -> DebugResult<()> {
        Err(DebugError::unsupported("resume_thread"))
    }

    /// Unwind up to `max_frames` stack frames for the active or specified thread.
    fn stack_trace(
        &self,
        _thread_id: Option<u64>,
        _max_frames: usize,
    ) -> DebugResult<Vec<StackFrame>> {
        Err(DebugError::unsupported("stack_trace"))
    }

    // --- Modules, symbols & disassembly ---

    /// List loaded executable modules, shared libraries, or kernel drivers.
    fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
        Err(DebugError::unsupported("list_modules"))
    }

    /// Resolve a symbol name or `module!symbol` expression to an address.
    fn resolve_symbol(&self, _expression: &str) -> DebugResult<ResolvedSymbol> {
        Err(DebugError::unsupported("resolve_symbol"))
    }

    /// Symbolize an address if a matching symbol is known.
    fn symbol_at(&self, _address: u64) -> DebugResult<Option<ResolvedSymbol>> {
        Err(DebugError::unsupported("symbol_at"))
    }

    /// Disassemble up to `count` instructions starting at `address`.
    fn disassemble(
        &self,
        _address: u64,
        _count: usize,
    ) -> DebugResult<Vec<DisassembledInstruction>> {
        Err(DebugError::unsupported("disassemble"))
    }

    // --- Breakpoints & event filters ---

    /// Install a software breakpoint, hardware breakpoint, or watchpoint.
    fn add_breakpoint(&self, _spec: BreakpointSpec) -> DebugResult<BreakpointInfo> {
        Err(DebugError::unsupported("add_breakpoint"))
    }

    /// Remove an installed breakpoint by ID.
    fn remove_breakpoint(&self, _id: u64) -> DebugResult<()> {
        Err(DebugError::unsupported("remove_breakpoint"))
    }

    /// Enable or disable an installed breakpoint.
    fn set_breakpoint_enabled(&self, _id: u64, _enabled: bool) -> DebugResult<BreakpointInfo> {
        Err(DebugError::unsupported("set_breakpoint_enabled"))
    }

    /// List all installed breakpoints and watchpoints.
    fn list_breakpoints(&self) -> DebugResult<Vec<BreakpointInfo>> {
        Err(DebugError::unsupported("list_breakpoints"))
    }

    /// List configured exception and event filters.
    fn list_event_filters(&self) -> DebugResult<Vec<EventFilterSpec>> {
        Err(DebugError::unsupported("list_event_filters"))
    }

    /// Create or update an exception or event filter rule.
    fn set_event_filter(&self, _filter: EventFilterSpec) -> DebugResult<EventFilterSpec> {
        Err(DebugError::unsupported("set_event_filter"))
    }

    // --- Extension escape hatch ---

    /// Invoke an engine-specific extension method.
    fn custom_request(&self, method: &str, _params: Value) -> DebugResult<Value> {
        Err(DebugError::unsupported(format!("custom_request:{method}")))
    }
}

/// Dispatch a wire-serialized [`DebugCommand`] onto any [`DebugSession`].
pub fn dispatch_session_command<S: DebugSession + ?Sized>(
    session: &S,
    command: DebugCommand,
) -> DebugResult<Value> {
    let encode = |result: Result<Value, serde_json::Error>| {
        result.map_err(|error| DebugError::internal(format!("Serialization failed: {error}")))
    };
    match command {
        DebugCommand::State {} => encode(serde_json::to_value(session.state()?)),
        DebugCommand::Detach {} => {
            session.detach()?;
            Ok(json!({ "ok": true }))
        }
        DebugCommand::Terminate {} => {
            session.terminate()?;
            Ok(json!({ "ok": true }))
        }
        DebugCommand::BreakExecution {} => encode(serde_json::to_value(session.break_execution()?)),
        DebugCommand::ContinueExecution { options } => {
            encode(serde_json::to_value(session.continue_execution(options)?))
        }
        DebugCommand::Step { kind, thread_id } => {
            encode(serde_json::to_value(session.step(kind, thread_id)?))
        }
        DebugCommand::WaitEvent { timeout_ms } => {
            encode(serde_json::to_value(session.wait_event(timeout_ms)?))
        }
        DebugCommand::PollEvents { max_events } => {
            encode(serde_json::to_value(session.poll_events(max_events)?))
        }
        DebugCommand::Execute { command } => {
            encode(serde_json::to_value(session.execute(&command)?))
        }
        DebugCommand::EvaluateExpression {
            expression,
            thread_id,
        } => encode(serde_json::to_value(
            session.evaluate_expression(&expression, thread_id)?,
        )),
        DebugCommand::ReadRegisters {
            thread_id,
            categories,
        } => encode(serde_json::to_value(
            session.read_registers(thread_id, &categories)?,
        )),
        DebugCommand::WriteRegister {
            thread_id,
            register,
        } => {
            session.write_register(thread_id, register)?;
            Ok(json!({ "ok": true }))
        }
        DebugCommand::ReadMemory {
            address,
            size,
            address_space,
        } => {
            let result = match address_space {
                MemoryAddressSpace::Virtual => session.read_memory(address, size)?,
                MemoryAddressSpace::Physical => session.read_physical_memory(address, size)?,
            };
            encode(serde_json::to_value(result))
        }
        DebugCommand::WriteMemory {
            address,
            bytes,
            address_space,
        } => {
            let written = match address_space {
                MemoryAddressSpace::Virtual => session.write_memory(address, &bytes)?,
                MemoryAddressSpace::Physical => session.write_physical_memory(address, &bytes)?,
            };
            Ok(json!({
                "address": format_address(address),
                "addressSpace": address_space,
                "written": written,
            }))
        }
        DebugCommand::MemoryRegions {} => encode(serde_json::to_value(session.memory_regions()?)),
        DebugCommand::ProtectMemory {
            address,
            size,
            protection,
        } => encode(serde_json::to_value(
            session.protect_memory(address, size, protection)?,
        )),
        DebugCommand::AllocateMemory {
            preferred_address,
            size,
            protection,
        } => {
            let base = session.allocate_memory(preferred_address, size, protection)?;
            Ok(json!({
                "address": format_address(base),
                "size": size,
            }))
        }
        DebugCommand::FreeMemory { address, size } => {
            session.free_memory(address, size)?;
            Ok(json!({ "ok": true }))
        }
        DebugCommand::ListThreads {} => encode(serde_json::to_value(session.list_threads()?)),
        DebugCommand::SelectThread { thread_id } => {
            encode(serde_json::to_value(session.select_thread(thread_id)?))
        }
        DebugCommand::SuspendThread { thread_id } => {
            session.suspend_thread(thread_id)?;
            Ok(json!({ "ok": true, "threadId": thread_id }))
        }
        DebugCommand::ResumeThread { thread_id } => {
            session.resume_thread(thread_id)?;
            Ok(json!({ "ok": true, "threadId": thread_id }))
        }
        DebugCommand::StackTrace {
            thread_id,
            max_frames,
        } => encode(serde_json::to_value(
            session.stack_trace(thread_id, max_frames)?,
        )),
        DebugCommand::ListModules {} => encode(serde_json::to_value(session.list_modules()?)),
        DebugCommand::ResolveSymbol { expression } => {
            encode(serde_json::to_value(session.resolve_symbol(&expression)?))
        }
        DebugCommand::SymbolAt { address } => {
            encode(serde_json::to_value(session.symbol_at(address)?))
        }
        DebugCommand::Disassemble { address, count } => {
            encode(serde_json::to_value(session.disassemble(address, count)?))
        }
        DebugCommand::AddBreakpoint { spec } => {
            encode(serde_json::to_value(session.add_breakpoint(spec)?))
        }
        DebugCommand::RemoveBreakpoint { id } => {
            session.remove_breakpoint(id)?;
            Ok(json!({ "ok": true, "id": id }))
        }
        DebugCommand::SetBreakpointEnabled { id, enabled } => encode(serde_json::to_value(
            session.set_breakpoint_enabled(id, enabled)?,
        )),
        DebugCommand::ListBreakpoints {} => {
            encode(serde_json::to_value(session.list_breakpoints()?))
        }
        DebugCommand::ListEventFilters {} => {
            encode(serde_json::to_value(session.list_event_filters()?))
        }
        DebugCommand::SetEventFilter { filter } => {
            encode(serde_json::to_value(session.set_event_filter(filter)?))
        }
        DebugCommand::CustomRequest { method, params } => session.custom_request(&method, params),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockEngine;

    struct MockSession {
        pid: u32,
        virtual_mem: Mutex<Vec<u8>>,
        physical_mem: Mutex<Vec<u8>>,
        filters: Mutex<Vec<EventFilterSpec>>,
        sink: Arc<dyn DebugEventSink>,
    }

    impl DebugEngine for MockEngine {
        fn metadata(&self) -> EngineMetadata {
            EngineMetadata {
                id: "mock.engine".into(),
                name: "Mock Debugger".into(),
                version: "0.1.0".into(),
                description: "In-memory mock debugger engine".into(),
                author: "GDK".into(),
                plugin_id: None,
                platforms: vec![TargetPlatform::Any],
                architectures: vec![Architecture::X86_64],
                capabilities: EngineCapabilities {
                    local_process: true,
                    kernel: true,
                    read_memory: true,
                    write_memory: true,
                    physical_memory: true,
                    read_registers: true,
                    stack_trace: true,
                    modules: true,
                    event_filters: true,
                    raw_command: true,
                    event_stream: true,
                    ..EngineCapabilities::default()
                },
            }
        }

        fn connect(
            &self,
            target: TargetConfig,
            sink: Arc<dyn DebugEventSink>,
        ) -> DebugResult<Box<dyn DebugSession>> {
            let pid = match target {
                TargetConfig::AttachProcess { pid, .. } => pid,
                TargetConfig::Kernel { .. } => 4,
                _ => return Err(DebugError::unsupported("target kind")),
            };
            let session = MockSession {
                pid,
                virtual_mem: Mutex::new(vec![0x48, 0x89, 0xE5, 0xC3]),
                physical_mem: Mutex::new(vec![0x4D, 0x5A, 0x90, 0x00]),
                filters: Mutex::new(vec![EventFilterSpec {
                    id: "av".into(),
                    name: "Access violation".into(),
                    exception_code: Some(0xC000_0005),
                    action: EventFilterAction::Break,
                    handling: EventFilterHandling::NotHandled,
                    command: None,
                    argument: None,
                }]),
                sink: Arc::clone(&sink),
            };
            let snapshot = session.state()?;
            sink.emit_event(DebugEvent::Attached { session: snapshot });
            sink.emit_output(DebugOutput {
                channel: DebugOutputChannel::Debugger,
                text: format!("Attached to mock target pid={pid}"),
                timestamp_ms: None,
            });
            Ok(Box::new(session))
        }
    }

    impl DebugSession for MockSession {
        fn state(&self) -> DebugResult<SessionSnapshot> {
            Ok(SessionSnapshot {
                engine_id: "mock.engine".into(),
                state: ExecutionState::Paused,
                target_kind: TargetKind::LocalProcess,
                pid: Some(self.pid),
                target_name: Some("mock.exe".into()),
                architecture: Architecture::X86_64,
                pointer_size: 8,
                active_thread_id: Some(1),
                stop_reason: Some(StopReason::InitialBreak),
                stop_address: Some(0xFFFF_F800_0000_1000),
                extra: Default::default(),
            })
        }

        fn detach(&self) -> DebugResult<()> {
            self.sink.emit_event(DebugEvent::Detached {});
            Ok(())
        }

        fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
            Ok(CommandOutput {
                output: format!("mock> {command}"),
                exit_code: Some(0),
                structured: None,
            })
        }

        fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
            let mem = self.virtual_mem.lock().unwrap();
            let len = size.min(mem.len());
            Ok(MemoryReadResult {
                address,
                address_space: MemoryAddressSpace::Virtual,
                bytes: mem[..len].to_vec(),
                partial: len < size,
            })
        }

        fn write_memory(&self, _address: u64, bytes: &[u8]) -> DebugResult<usize> {
            let mut mem = self.virtual_mem.lock().unwrap();
            let len = bytes.len().min(mem.len());
            mem[..len].copy_from_slice(&bytes[..len]);
            Ok(len)
        }

        fn read_physical_memory(
            &self,
            physical_address: u64,
            size: usize,
        ) -> DebugResult<MemoryReadResult> {
            let mem = self.physical_mem.lock().unwrap();
            let len = size.min(mem.len());
            Ok(MemoryReadResult {
                address: physical_address,
                address_space: MemoryAddressSpace::Physical,
                bytes: mem[..len].to_vec(),
                partial: len < size,
            })
        }

        fn write_physical_memory(
            &self,
            _physical_address: u64,
            bytes: &[u8],
        ) -> DebugResult<usize> {
            let mut mem = self.physical_mem.lock().unwrap();
            let len = bytes.len().min(mem.len());
            mem[..len].copy_from_slice(&bytes[..len]);
            Ok(len)
        }

        fn list_event_filters(&self) -> DebugResult<Vec<EventFilterSpec>> {
            Ok(self.filters.lock().unwrap().clone())
        }

        fn set_event_filter(&self, filter: EventFilterSpec) -> DebugResult<EventFilterSpec> {
            let mut filters = self.filters.lock().unwrap();
            if let Some(existing) = filters.iter_mut().find(|item| item.id == filter.id) {
                *existing = filter.clone();
            } else {
                filters.push(filter.clone());
            }
            Ok(filter)
        }
    }

    #[test]
    fn kernel_transport_formats_kdnet_and_serial_strings() {
        let kdnet = KernelTransportConfig::Kdnet {
            port: 50000,
            key: "1.2.3.4".into(),
            target_ip: Some("192.0.2.50".into()),
            bus_params: None,
        };
        assert_eq!(
            kdnet.to_connection_string(),
            "net:port=50000,key=1.2.3.4,target=192.0.2.50"
        );

        let pipe = KernelTransportConfig::Serial {
            port: r"\\.\pipe\kd_vm".into(),
            baud_rate: 115_200,
            pipe: true,
            reconnect: true,
            resets: Some(0),
        };
        assert_eq!(
            pipe.to_connection_string(),
            r"com:port=\\.\pipe\kd_vm,baud=115200,pipe,reconnect,resets=0"
        );
    }

    #[test]
    fn base64_codec_roundtrips_all_padding_cases() {
        for input in [
            &[][..],
            &[0x4D][..],
            &[0x4D, 0x5A][..],
            &[0x4D, 0x5A, 0x90][..],
            &[0x00, 0xFF, 0x7F, 0x80, 0xDE, 0xAD, 0xBE, 0xEF][..],
        ] {
            let encoded = types::bytes_b64::encode(input);
            let decoded = types::bytes_b64::decode(&encoded).unwrap();
            assert_eq!(decoded, input);
        }
    }

    #[test]
    fn native_engine_vtable_roundtrips_lifecycle_memory_filters_and_events() {
        let vtable = ffi::vtable_for::<MockEngine>();
        let mut err = ffi::ByteSinkBuffer::new();
        let mut err_sink = err.as_ffi();
        let engine = unsafe { (vtable.create_engine)(&mut err_sink) };
        assert!(!engine.is_null());

        let mut meta_out = ffi::ByteSinkBuffer::new();
        let mut meta_err = ffi::ByteSinkBuffer::new();
        let mut meta_out_sink = meta_out.as_ffi();
        let mut meta_err_sink = meta_err.as_ffi();
        assert_eq!(
            unsafe { (vtable.metadata)(engine, &mut meta_out_sink, &mut meta_err_sink) },
            status::OK
        );
        let meta: EngineMetadata = serde_json::from_slice(&meta_out.into_bytes()).unwrap();
        assert_eq!(meta.id, "mock.engine");
        assert!(meta.capabilities.physical_memory);

        #[derive(Default)]
        struct Captured {
            events: Mutex<Vec<DebugEvent>>,
            outputs: Mutex<Vec<DebugOutput>>,
        }
        let captured = Arc::new(Captured::default());

        unsafe extern "C" fn on_event(
            user_data: *mut std::ffi::c_void,
            data: *const u8,
            len: usize,
        ) {
            let cap = unsafe { &*user_data.cast::<Captured>() };
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let event: DebugEvent = serde_json::from_slice(slice).unwrap();
            cap.events.lock().unwrap().push(event);
        }
        unsafe extern "C" fn on_output(
            user_data: *mut std::ffi::c_void,
            data: *const u8,
            len: usize,
        ) {
            let cap = unsafe { &*user_data.cast::<Captured>() };
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let output: DebugOutput = serde_json::from_slice(slice).unwrap();
            cap.outputs.lock().unwrap().push(output);
        }

        let callbacks = ffi::GdkDebugEventCallbacks {
            abi_version: DEBUGGER_ENGINE_ABI_VERSION,
            struct_size: std::mem::size_of::<ffi::GdkDebugEventCallbacks>(),
            user_data: Arc::as_ptr(&captured) as *mut std::ffi::c_void,
            emit_event: Some(on_event),
            emit_output: Some(on_output),
            log: None,
        };

        let target_bytes = serde_json::to_vec(&TargetConfig::AttachProcess {
            pid: 777,
            options: AttachOptions::default(),
        })
        .unwrap();
        let mut session_ptr = std::ptr::null_mut();
        let mut conn_err = ffi::ByteSinkBuffer::new();
        let mut conn_err_sink = conn_err.as_ffi();
        assert_eq!(
            unsafe {
                (vtable.connect)(
                    engine,
                    target_bytes.as_ptr(),
                    target_bytes.len(),
                    &callbacks,
                    &mut session_ptr,
                    &mut conn_err_sink,
                )
            },
            status::OK
        );
        assert!(!session_ptr.is_null());
        assert_eq!(captured.events.lock().unwrap().len(), 1);
        assert_eq!(captured.outputs.lock().unwrap().len(), 1);

        // Fast physical memory read via FFI slot
        let mut phys_buf = [0u8; 4];
        let mut phys_read = 0usize;
        let mut mem_err = ffi::ByteSinkBuffer::new();
        let mut mem_err_sink = mem_err.as_ffi();
        assert_eq!(
            unsafe {
                (vtable.read_memory.unwrap())(
                    session_ptr,
                    ffi::MEMORY_SPACE_PHYSICAL,
                    0x1000,
                    phys_buf.as_mut_ptr(),
                    phys_buf.len(),
                    &mut phys_read,
                    &mut mem_err_sink,
                )
            },
            status::OK
        );
        assert_eq!(phys_read, 4);
        assert_eq!(phys_buf, [0x4D, 0x5A, 0x90, 0x00]);

        // Dispatch command: listEventFilters
        let cmd_bytes = serde_json::to_vec(&DebugCommand::ListEventFilters {}).unwrap();
        let mut cmd_out = ffi::ByteSinkBuffer::new();
        let mut cmd_err = ffi::ByteSinkBuffer::new();
        let mut cmd_out_sink = cmd_out.as_ffi();
        let mut cmd_err_sink = cmd_err.as_ffi();
        assert_eq!(
            unsafe {
                (vtable.dispatch_session)(
                    session_ptr,
                    cmd_bytes.as_ptr(),
                    cmd_bytes.len(),
                    &mut cmd_out_sink,
                    &mut cmd_err_sink,
                )
            },
            status::OK
        );
        let filters: Vec<EventFilterSpec> = serde_json::from_slice(&cmd_out.into_bytes()).unwrap();
        assert_eq!(filters.len(), 1);
        assert_eq!(filters[0].id, "av");

        // Detach + destroy
        let detach_bytes = serde_json::to_vec(&DebugCommand::Detach {}).unwrap();
        let mut detach_out = ffi::ByteSinkBuffer::new();
        let mut detach_err = ffi::ByteSinkBuffer::new();
        let mut detach_out_sink = detach_out.as_ffi();
        let mut detach_err_sink = detach_err.as_ffi();
        assert_eq!(
            unsafe {
                (vtable.dispatch_session)(
                    session_ptr,
                    detach_bytes.as_ptr(),
                    detach_bytes.len(),
                    &mut detach_out_sink,
                    &mut detach_err_sink,
                )
            },
            status::OK
        );
        assert_eq!(captured.events.lock().unwrap().len(), 2);

        unsafe { (vtable.destroy_session)(session_ptr) };
        unsafe { (vtable.destroy_engine)(engine) };
    }
}

//! Minimal mock native debugger plugin implementing `gdk_api::debugger::DebugEngine`
//! and `DebugSession`.
//!
//! Build as a native shared library without requiring the licensed static analysis DLL:
//!   cargo build --no-default-features --example debugger_plugin
//!
//! Package the compiled `debugger_plugin.dll` (or `.so`/`.dylib`) alongside a `plugin.json`
//! declaring `"runtime": "native"` and `"debuggerEngine": { "id": "mock.debugger", ... }`.

use gdk_api::debugger::{
    Architecture, BreakpointInfo, BreakpointSpec, CommandOutput, ContinueOptions, DebugEngine,
    DebugError, DebugEvent, DebugEventSink, DebugOutput, DebugOutputChannel, DebugResult,
    DebugSession, EngineCapabilities, EngineMetadata, EventFilterAction, EventFilterHandling,
    EventFilterSpec, ExecutionState, MemoryAddressSpace, MemoryReadResult, ModuleInfo,
    RegisterCategory, RegisterValue, RegisterWrite, ResolvedSymbol, SessionSnapshot, StackFrame,
    StepKind, StopReason, TargetConfig, TargetKind, TargetPlatform, ThreadInfo, ThreadState,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const ENGINE_ID: &str = "mock.debugger";

#[derive(Default)]
pub struct MockDebuggerEngine;

struct MockDebugSession {
    target_kind: TargetKind,
    pid: Option<u32>,
    target_name: String,
    state: Mutex<ExecutionState>,
    registers: Mutex<BTreeMap<String, u64>>,
    virtual_memory: Mutex<Vec<u8>>,
    physical_memory: Mutex<Vec<u8>>,
    breakpoints: Mutex<Vec<BreakpointInfo>>,
    filters: Mutex<Vec<EventFilterSpec>>,
    sink: Arc<dyn DebugEventSink>,
}

impl MockDebugSession {
    fn snapshot(&self) -> SessionSnapshot {
        let state = self.state.lock().unwrap().clone();
        let rip = self.registers.lock().unwrap().get("rip").copied();
        SessionSnapshot {
            engine_id: ENGINE_ID.into(),
            state,
            target_kind: self.target_kind,
            pid: self.pid,
            target_name: Some(self.target_name.clone()),
            architecture: Architecture::X86_64,
            pointer_size: 8,
            active_thread_id: Some(1),
            stop_reason: Some(StopReason::InitialBreak),
            stop_address: rip,
            extra: Default::default(),
        }
    }
}

impl DebugEngine for MockDebuggerEngine {
    fn metadata(&self) -> EngineMetadata {
        EngineMetadata {
            id: ENGINE_ID.into(),
            name: "Mock Debugger Engine".into(),
            version: "0.1.0".into(),
            description: "Reference native debugger plugin built with gdk-api.".into(),
            author: "GDK".into(),
            plugin_id: None,
            platforms: vec![TargetPlatform::Any],
            architectures: vec![Architecture::X86_64],
            capabilities: EngineCapabilities {
                local_process: true,
                launch_process: true,
                remote_process: true,
                kernel: true,
                dump_file: true,
                break_on_attach: true,
                async_break: true,
                step_into: true,
                step_over: true,
                step_out: true,
                software_breakpoints: true,
                event_filters: true,
                read_memory: true,
                write_memory: true,
                physical_memory: true,
                read_registers: true,
                write_registers: true,
                threads: true,
                stack_trace: true,
                modules: true,
                symbols: true,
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
        let (target_kind, pid, target_name) = match target {
            TargetConfig::AttachProcess { pid, .. } => {
                (TargetKind::LocalProcess, Some(pid), format!("pid-{pid}"))
            }
            TargetConfig::LaunchProcess { path, .. } => {
                (TargetKind::LocalProcess, Some(1000), path)
            }
            TargetConfig::Remote { uri, .. } => (TargetKind::Remote, None, uri),
            TargetConfig::Kernel { transport, .. } => (
                TargetKind::Kernel,
                Some(4),
                transport.to_connection_string(),
            ),
            TargetConfig::DumpFile { path, .. } => (TargetKind::DumpFile, None, path),
            _ => return Err(DebugError::unsupported("target kind")),
        };

        let mut registers = BTreeMap::new();
        registers.insert("rax".into(), 0x1122_3344_5566_7788);
        registers.insert("rbx".into(), 0x0);
        registers.insert("rsp".into(), 0x0000_0000_0014_FE00);
        registers.insert("rip".into(), 0x0000_0001_4000_1000);

        let session = MockDebugSession {
            target_kind,
            pid,
            target_name: target_name.clone(),
            state: Mutex::new(ExecutionState::Paused),
            registers: Mutex::new(registers),
            virtual_memory: Mutex::new(vec![0x48, 0x89, 0xE5, 0x90, 0xC3, 0xCC, 0xCC, 0xCC]),
            physical_memory: Mutex::new(vec![0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),
            breakpoints: Mutex::new(Vec::new()),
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

        let snapshot = session.snapshot();
        sink.emit_event(DebugEvent::Attached { session: snapshot });
        sink.emit_output(DebugOutput {
            channel: DebugOutputChannel::Debugger,
            text: format!("Connected mock debugger to {target_name}"),
            timestamp_ms: None,
        });
        Ok(Box::new(session))
    }
}

impl DebugSession for MockDebugSession {
    fn state(&self) -> DebugResult<SessionSnapshot> {
        Ok(self.snapshot())
    }

    fn detach(&self) -> DebugResult<()> {
        *self.state.lock().unwrap() = ExecutionState::Disconnected;
        self.sink.emit_event(DebugEvent::Detached {});
        Ok(())
    }

    fn break_execution(&self) -> DebugResult<SessionSnapshot> {
        *self.state.lock().unwrap() = ExecutionState::Paused;
        let snapshot = self.snapshot();
        self.sink.emit_event(DebugEvent::StateChanged {
            session: snapshot.clone(),
        });
        Ok(snapshot)
    }

    fn continue_execution(&self, _options: ContinueOptions) -> DebugResult<SessionSnapshot> {
        *self.state.lock().unwrap() = ExecutionState::Running;
        let snapshot = self.snapshot();
        self.sink.emit_event(DebugEvent::Running {});
        Ok(snapshot)
    }

    fn step(&self, _kind: StepKind, _thread_id: Option<u64>) -> DebugResult<SessionSnapshot> {
        {
            let mut regs = self.registers.lock().unwrap();
            let rip = regs.entry("rip".into()).or_insert(0x1_4000_1000);
            *rip = rip.wrapping_add(1);
        }
        *self.state.lock().unwrap() = ExecutionState::Paused;
        let snapshot = self.snapshot();
        self.sink.emit_event(DebugEvent::SingleStep {
            thread_id: 1,
            address: snapshot.stop_address.unwrap_or(0),
        });
        Ok(snapshot)
    }

    fn execute(&self, command: &str) -> DebugResult<CommandOutput> {
        let output = format!("[mock] {command}");
        self.sink.emit_output(DebugOutput {
            channel: DebugOutputChannel::Debugger,
            text: output.clone(),
            timestamp_ms: None,
        });
        Ok(CommandOutput {
            output,
            exit_code: Some(0),
            structured: None,
        })
    }

    fn read_registers(
        &self,
        _thread_id: Option<u64>,
        _categories: &[RegisterCategory],
    ) -> DebugResult<Vec<RegisterValue>> {
        let regs = self.registers.lock().unwrap();
        Ok(regs
            .iter()
            .map(|(name, value)| {
                RegisterValue::from_u64(name.clone(), RegisterCategory::General, 64, *value)
            })
            .collect())
    }

    fn write_register(&self, _thread_id: Option<u64>, register: RegisterWrite) -> DebugResult<()> {
        let value = register.value_u64.ok_or_else(|| {
            DebugError::invalid_argument("Mock register writes require a valueU64 field")
        })?;
        self.registers
            .lock()
            .unwrap()
            .insert(register.name.to_ascii_lowercase(), value);
        Ok(())
    }

    fn read_memory(&self, address: u64, size: usize) -> DebugResult<MemoryReadResult> {
        let mem = self.virtual_memory.lock().unwrap();
        let len = size.min(mem.len());
        Ok(MemoryReadResult {
            address,
            address_space: MemoryAddressSpace::Virtual,
            bytes: mem[..len].to_vec(),
            partial: len < size,
        })
    }

    fn write_memory(&self, _address: u64, bytes: &[u8]) -> DebugResult<usize> {
        let mut mem = self.virtual_memory.lock().unwrap();
        let len = bytes.len().min(mem.len());
        mem[..len].copy_from_slice(&bytes[..len]);
        Ok(len)
    }

    fn read_physical_memory(
        &self,
        physical_address: u64,
        size: usize,
    ) -> DebugResult<MemoryReadResult> {
        let mem = self.physical_memory.lock().unwrap();
        let len = size.min(mem.len());
        Ok(MemoryReadResult {
            address: physical_address,
            address_space: MemoryAddressSpace::Physical,
            bytes: mem[..len].to_vec(),
            partial: len < size,
        })
    }

    fn write_physical_memory(&self, _physical_address: u64, bytes: &[u8]) -> DebugResult<usize> {
        let mut mem = self.physical_memory.lock().unwrap();
        let len = bytes.len().min(mem.len());
        mem[..len].copy_from_slice(&bytes[..len]);
        Ok(len)
    }

    fn list_threads(&self) -> DebugResult<Vec<ThreadInfo>> {
        let regs = self.registers.lock().unwrap();
        Ok(vec![ThreadInfo {
            id: 1,
            engine_index: Some(0),
            name: Some("main".into()),
            state: ThreadState::Stopped,
            is_current: true,
            instruction_pointer: regs.get("rip").copied(),
            stack_pointer: regs.get("rsp").copied(),
            frame_pointer: None,
            teb_or_tls: None,
            start_address: Some(0x0000_0001_4000_1000),
            suspend_count: Some(0),
        }])
    }

    fn stack_trace(
        &self,
        _thread_id: Option<u64>,
        max_frames: usize,
    ) -> DebugResult<Vec<StackFrame>> {
        if max_frames == 0 {
            return Ok(Vec::new());
        }
        let regs = self.registers.lock().unwrap();
        Ok(vec![StackFrame {
            index: 0,
            instruction_pointer: regs.get("rip").copied().unwrap_or(0x1_4000_1000),
            return_address: Some(0x0000_0001_4000_1100),
            frame_pointer: None,
            stack_pointer: regs.get("rsp").copied(),
            module_name: Some("mock_target".into()),
            symbol_name: Some("main".into()),
            symbol_offset: Some(0),
            source_file: None,
            source_line: None,
        }])
    }

    fn list_modules(&self) -> DebugResult<Vec<ModuleInfo>> {
        Ok(vec![ModuleInfo {
            name: "mock_target".into(),
            path: Some(self.target_name.clone()),
            base: 0x0000_0001_4000_0000,
            size: 0x0002_0000,
            entry_point: Some(0x0000_0001_4000_1000),
            timestamp: None,
            checksum: None,
            symbols_loaded: true,
            symbol_file: None,
        }])
    }

    fn resolve_symbol(&self, expression: &str) -> DebugResult<ResolvedSymbol> {
        if expression == "mock_target!main" || expression == "main" {
            Ok(ResolvedSymbol {
                name: "main".into(),
                module_name: Some("mock_target".into()),
                address: 0x0000_0001_4000_1000,
                offset: 0,
                size: Some(0x40),
            })
        } else {
            Err(DebugError::not_found(format!(
                "Unknown symbol `{expression}`"
            )))
        }
    }

    fn add_breakpoint(&self, spec: BreakpointSpec) -> DebugResult<BreakpointInfo> {
        let mut bps = self.breakpoints.lock().unwrap();
        let id = (bps.len() as u64) + 1;
        let info = BreakpointInfo {
            id,
            address: spec.address,
            symbol: spec.symbol,
            kind: spec.kind,
            size: spec.size,
            enabled: spec.enabled,
            temporary: spec.temporary,
            resolved: spec.address.is_some(),
            hit_count: 0,
            thread_id: spec.thread_id,
            condition: spec.condition,
            command: spec.command,
        };
        bps.push(info.clone());
        Ok(info)
    }

    fn remove_breakpoint(&self, id: u64) -> DebugResult<()> {
        let mut bps = self.breakpoints.lock().unwrap();
        let before = bps.len();
        bps.retain(|bp| bp.id != id);
        if bps.len() == before {
            return Err(DebugError::not_found(format!("Breakpoint {id} not found")));
        }
        Ok(())
    }

    fn set_breakpoint_enabled(&self, id: u64, enabled: bool) -> DebugResult<BreakpointInfo> {
        let mut bps = self.breakpoints.lock().unwrap();
        let bp = bps
            .iter_mut()
            .find(|bp| bp.id == id)
            .ok_or_else(|| DebugError::not_found(format!("Breakpoint {id} not found")))?;
        bp.enabled = enabled;
        Ok(bp.clone())
    }

    fn list_breakpoints(&self) -> DebugResult<Vec<BreakpointInfo>> {
        Ok(self.breakpoints.lock().unwrap().clone())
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

gdk_api::export_debugger_engine!(MockDebuggerEngine);

//! Platform-agnostic contract types for GDK debugger engine plugins.
//!
//! All 64-bit addresses serialize as canonical `0x`-prefixed hexadecimal strings
//! (and accept hex strings, decimal strings, or unsigned integers on deserialization)
//! so full 64-bit kernel and user-mode addresses survive JSON/TypeScript boundaries
//! without floating-point precision loss. Raw byte buffers serialize as standard Base64.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Parse a 64-bit address from a `"0x..."` hex string or decimal string.
pub fn parse_address(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Address cannot be empty".into());
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hexadecimal address `{raw}`"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|_| format!("Invalid decimal address `{raw}`"))
    }
}

/// Format a 64-bit address as a canonical lowercase `0x`-prefixed hexadecimal string.
#[must_use]
pub fn format_address(address: u64) -> String {
    format!("0x{address:x}")
}

/// Serde codec preserving full 64-bit addresses across JSON/TypeScript/FFI boundaries.
pub mod addr {
    use super::{format_address, parse_address};
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_address(*value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        match Value::deserialize(deserializer)? {
            Value::String(text) => parse_address(&text).map_err(serde::de::Error::custom),
            Value::Number(number) => number.as_u64().ok_or_else(|| {
                serde::de::Error::custom("Address must be an unsigned 64-bit integer")
            }),
            _ => Err(serde::de::Error::custom(
                "Address must be a hex/decimal string or unsigned integer",
            )),
        }
    }
}

/// Optional 64-bit address serde codec.
pub mod addr_opt {
    use super::{format_address, parse_address};
    use serde::{Deserialize, Deserializer, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(address) => serializer.serialize_some(&format_address(*address)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        match Option::<Value>::deserialize(deserializer)? {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
            Some(Value::String(text)) => parse_address(&text)
                .map(Some)
                .map_err(serde::de::Error::custom),
            Some(Value::Number(number)) => number.as_u64().map(Some).ok_or_else(|| {
                serde::de::Error::custom("Address must be an unsigned 64-bit integer")
            }),
            Some(_) => Err(serde::de::Error::custom(
                "Optional address must be null, a hex/decimal string, or an unsigned integer",
            )),
        }
    }
}

/// Serde codec for `Vec<u64>` address/parameter lists.
pub mod addr_vec {
    use super::{format_address, parse_address};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_json::Value;

    pub fn serialize<S: Serializer>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
        let encoded: Vec<String> = values.iter().map(|v| format_address(*v)).collect();
        encoded.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u64>, D::Error> {
        let items = Vec::<Value>::deserialize(deserializer)?;
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Value::String(text) => {
                    out.push(parse_address(&text).map_err(serde::de::Error::custom)?);
                }
                Value::Number(number) => {
                    out.push(number.as_u64().ok_or_else(|| {
                        serde::de::Error::custom("Address must be an unsigned 64-bit integer")
                    })?);
                }
                _ => {
                    return Err(serde::de::Error::custom(
                        "Address list entries must be strings or unsigned integers",
                    ));
                }
            }
        }
        Ok(out)
    }
}

/// Dependency-free RFC 4648 standard Base64 serde codec for raw byte buffers.
pub mod bytes_b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    const ENCODE_TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let (chunks, remainder) = input.as_chunks::<3>();
        for chunk in chunks {
            let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
            out.push(ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(ENCODE_TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push(ENCODE_TABLE[(n & 0x3F) as usize] as char);
        }
        match remainder {
            [a] => {
                let n = u32::from(*a) << 16;
                out.push(ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
                out.push('=');
                out.push('=');
            }
            [a, b] => {
                let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                out.push(ENCODE_TABLE[((n >> 18) & 0x3F) as usize] as char);
                out.push(ENCODE_TABLE[((n >> 12) & 0x3F) as usize] as char);
                out.push(ENCODE_TABLE[((n >> 6) & 0x3F) as usize] as char);
                out.push('=');
            }
            _ => {}
        }
        out
    }

    pub fn decode(input: &str) -> Result<Vec<u8>, String> {
        let bytes = input.as_bytes();
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        if !bytes.len().is_multiple_of(4) {
            return Err("Invalid base64 length".into());
        }
        let decode_val = |byte: u8| -> Result<u8, String> {
            match byte {
                b'A'..=b'Z' => Ok(byte - b'A'),
                b'a'..=b'z' => Ok(byte - b'a' + 26),
                b'0'..=b'9' => Ok(byte - b'0' + 52),
                b'+' => Ok(62),
                b'/' => Ok(63),
                _ => Err(format!("Invalid base64 character `{}`", byte as char)),
            }
        };
        let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
        let (chunks, _) = bytes.as_chunks::<4>();
        for (index, chunk) in chunks.iter().enumerate() {
            let is_last = (index + 1) * 4 == bytes.len();
            let a = decode_val(chunk[0])?;
            let b = decode_val(chunk[1])?;
            if chunk[2] == b'=' {
                if !is_last || chunk[3] != b'=' {
                    return Err("Invalid base64 padding".into());
                }
                out.push((a << 2) | (b >> 4));
            } else if chunk[3] == b'=' {
                if !is_last {
                    return Err("Invalid base64 padding".into());
                }
                let c = decode_val(chunk[2])?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            } else {
                let c = decode_val(chunk[2])?;
                let d = decode_val(chunk[3])?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
        Ok(out)
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        decode(&encoded).map_err(serde::de::Error::custom)
    }
}

/// Target operating system or execution environment supported by a debugger engine.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "schema"), derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum TargetPlatform {
    Windows,
    Linux,
    MacOs,
    FreeBsd,
    Android,
    Ios,
    BareMetal,
    Any,
    Other(String),
}

/// CPU architecture reported by a debugger engine or active target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "schema"), derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Architecture {
    X86,
    X86_64,
    Arm32,
    Arm64,
    RiscV32,
    RiscV64,
    Mips32,
    Mips64,
    #[default]
    Unknown,
    Other(String),
}

impl Architecture {
    /// Default pointer width in bytes for this architecture.
    #[must_use]
    pub const fn default_pointer_size(&self) -> u8 {
        match self {
            Self::X86 | Self::Arm32 | Self::RiscV32 | Self::Mips32 => 4,
            Self::X86_64 | Self::Arm64 | Self::RiscV64 | Self::Mips64 => 8,
            Self::Unknown | Self::Other(_) => 8,
        }
    }
}

/// Capability matrix advertised by a [`super::DebugEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EngineCapabilities {
    #[serde(default)]
    pub local_process: bool,
    #[serde(default)]
    pub launch_process: bool,
    #[serde(default)]
    pub remote_process: bool,
    #[serde(default)]
    pub kernel: bool,
    #[serde(default)]
    pub dump_file: bool,
    #[serde(default)]
    pub break_on_attach: bool,
    #[serde(default)]
    pub non_invasive_attach: bool,
    #[serde(default)]
    pub async_break: bool,
    #[serde(default)]
    pub step_into: bool,
    #[serde(default)]
    pub step_over: bool,
    #[serde(default)]
    pub step_out: bool,
    #[serde(default)]
    pub reverse_execution: bool,
    #[serde(default)]
    pub software_breakpoints: bool,
    #[serde(default)]
    pub hardware_breakpoints: bool,
    #[serde(default)]
    pub watchpoints: bool,
    #[serde(default)]
    pub conditional_breakpoints: bool,
    #[serde(default)]
    pub max_hardware_breakpoints: u32,
    #[serde(default)]
    pub event_filters: bool,
    #[serde(default)]
    pub read_memory: bool,
    #[serde(default)]
    pub write_memory: bool,
    #[serde(default)]
    pub physical_memory: bool,
    #[serde(default)]
    pub memory_regions: bool,
    #[serde(default)]
    pub memory_protect: bool,
    #[serde(default)]
    pub memory_allocate: bool,
    #[serde(default)]
    pub read_registers: bool,
    #[serde(default)]
    pub write_registers: bool,
    #[serde(default)]
    pub threads: bool,
    #[serde(default)]
    pub suspend_resume_thread: bool,
    #[serde(default)]
    pub stack_trace: bool,
    #[serde(default)]
    pub modules: bool,
    #[serde(default)]
    pub symbols: bool,
    #[serde(default)]
    pub disassemble: bool,
    #[serde(default)]
    pub exception_handling: bool,
    #[serde(default)]
    pub raw_command: bool,
    #[serde(default)]
    pub expression_eval: bool,
    #[serde(default)]
    pub event_stream: bool,
    /// Optional engine-specific extension capability identifiers
    /// (for example `"windbg.kdnet"`, `"windbg.serial"`, `"hypervisor.ept"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

/// Static identity and capability metadata reported by a [`super::DebugEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EngineMetadata {
    /// Stable unique engine identifier (for example `"windbg"`, `"gdb"`, `"lldb"`).
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Semantic version of the debugger engine plugin.
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
    /// Optional GDK plugin ID that registered this engine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    #[serde(default)]
    pub platforms: Vec<TargetPlatform>,
    #[serde(default)]
    pub architectures: Vec<Architecture>,
    #[serde(default)]
    pub capabilities: EngineCapabilities,
}

/// High-level category of a debug target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum TargetKind {
    #[default]
    None,
    LocalProcess,
    Remote,
    Kernel,
    DumpFile,
}

/// Options applied when attaching to an existing local process.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct AttachOptions {
    #[serde(default = "default_true")]
    pub break_on_attach: bool,
    #[serde(default)]
    pub non_invasive: bool,
    #[serde(default = "default_true")]
    pub detach_on_exit: bool,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

impl Default for AttachOptions {
    fn default() -> Self {
        Self {
            break_on_attach: true,
            non_invasive: false,
            detach_on_exit: true,
            extra: Map::new(),
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_serial_baud() -> u32 {
    115_200
}

/// Kernel debugging transport configuration (KDNET, serial COM / VM named pipe, local kernel, or custom).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "transport", rename_all = "camelCase")]
#[non_exhaustive]
pub enum KernelTransportConfig {
    /// Network kernel debugging (WinDbg KDNET: `net:port=<port>,key=<key>`).
    Kdnet {
        port: u16,
        key: String,
        #[serde(default, rename = "targetIp", skip_serializing_if = "Option::is_none")]
        target_ip: Option<String>,
        #[serde(default, rename = "busParams", skip_serializing_if = "Option::is_none")]
        bus_params: Option<String>,
    },
    /// Serial port or VM named pipe kernel debugging (`com:port=<port>,baud=<baud>[,pipe][,reconnect]`).
    Serial {
        /// Serial port or pipe name (for example `"COM1"` or `"\\\\.\\pipe\\com_1"`).
        port: String,
        #[serde(default = "default_serial_baud", rename = "baudRate")]
        baud_rate: u32,
        /// Set true when connecting over a hypervisor/VMware/Hyper-V named pipe.
        #[serde(default)]
        pipe: bool,
        /// Automatically reconnect when the pipe resets.
        #[serde(default = "default_true")]
        reconnect: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resets: Option<u32>,
    },
    /// Local live kernel inspection on the host OS (`-kl` / `AttachKernel(LOCAL)`).
    LocalKernel {},
    /// Arbitrary backend-specific kernel connection string (for example QEMU GDB stub or hypervisor).
    Custom {
        connection: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        options: BTreeMap<String, Value>,
    },
}

impl KernelTransportConfig {
    /// Format this transport as a WinDbg / DbgEng-compatible kernel connection string.
    #[must_use]
    pub fn to_connection_string(&self) -> String {
        match self {
            Self::Kdnet {
                port,
                key,
                target_ip,
                bus_params,
            } => {
                let mut parts = vec![format!("net:port={port}"), format!("key={key}")];
                if let Some(ip) = target_ip.as_deref().filter(|s| !s.trim().is_empty()) {
                    parts.push(format!("target={}", ip.trim()));
                }
                if let Some(bus) = bus_params.as_deref().filter(|s| !s.trim().is_empty()) {
                    parts.push(format!("busparams={}", bus.trim()));
                }
                parts.join(",")
            }
            Self::Serial {
                port,
                baud_rate,
                pipe,
                reconnect,
                resets,
            } => {
                let mut parts = vec![format!("com:port={port}"), format!("baud={baud_rate}")];
                if *pipe {
                    parts.push("pipe".into());
                }
                if *reconnect {
                    parts.push("reconnect".into());
                }
                if let Some(count) = resets {
                    parts.push(format!("resets={count}"));
                }
                parts.join(",")
            }
            Self::LocalKernel {} => "local".into(),
            Self::Custom { connection, .. } => connection.clone(),
        }
    }
}

/// Target connection descriptor passed to [`super::DebugEngine::connect`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
#[non_exhaustive]
pub enum TargetConfig {
    /// Attach to an existing local OS process by PID.
    AttachProcess {
        pid: u32,
        #[serde(default)]
        options: AttachOptions,
    },
    /// Launch and debug a new local process.
    LaunchProcess {
        path: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default = "default_true", rename = "breakOnEntry")]
        break_on_entry: bool,
        #[serde(default)]
        suspended: bool,
        #[serde(default, skip_serializing_if = "Map::is_empty")]
        extra: Map<String, Value>,
    },
    /// Connect to a remote debug server (for example `tcp:server=...,port=...` or `gdb://host:port`).
    Remote {
        uri: String,
        #[serde(default, skip_serializing_if = "Map::is_empty")]
        options: Map<String, Value>,
    },
    /// Connect to a kernel debugging target over KDNET, serial/named pipe, local kernel, or custom transport.
    Kernel {
        transport: KernelTransportConfig,
        #[serde(default, skip_serializing_if = "Map::is_empty")]
        options: Map<String, Value>,
    },
    /// Open a crash dump, minidump, or core file for post-mortem analysis.
    DumpFile {
        path: String,
        #[serde(
            default,
            rename = "symbolPath",
            skip_serializing_if = "Option::is_none"
        )]
        symbol_path: Option<String>,
        #[serde(default, skip_serializing_if = "Map::is_empty")]
        options: Map<String, Value>,
    },
}

/// Execution state of a debug session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "camelCase")]
#[non_exhaustive]
pub enum ExecutionState {
    #[default]
    Disconnected,
    Running,
    Paused,
    Stepping,
    Exited {
        #[serde(default, rename = "exitCode", skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
    },
    Error {
        message: String,
    },
}

/// Reason why a debugged target stopped execution.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "reason", rename_all = "camelCase")]
#[non_exhaustive]
pub enum StopReason {
    InitialBreak,
    UserBreak,
    Breakpoint {
        #[serde(
            default,
            rename = "breakpointId",
            skip_serializing_if = "Option::is_none"
        )]
        breakpoint_id: Option<u64>,
    },
    SingleStep,
    Exception {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        code: u64,
        name: String,
        #[serde(rename = "firstChance")]
        first_chance: bool,
    },
    Signal {
        signal: i32,
        name: String,
    },
    ModuleEvent {
        #[serde(rename = "moduleName")]
        module_name: String,
    },
    ThreadEvent {
        #[serde(rename = "threadId")]
        thread_id: u64,
    },
    ProcessExited {
        #[serde(default, rename = "exitCode", skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
    },
    Other {
        description: String,
    },
}

/// Point-in-time snapshot of an active or disconnected [`super::DebugSession`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct SessionSnapshot {
    pub engine_id: String,
    pub state: ExecutionState,
    pub target_kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(default)]
    pub architecture: Architecture,
    #[serde(default = "default_pointer_size")]
    pub pointer_size: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_thread_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub stop_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

const fn default_pointer_size() -> u8 {
    8
}

impl SessionSnapshot {
    /// Construct a disconnected snapshot for a given engine ID.
    #[must_use]
    pub fn disconnected(engine_id: impl Into<String>) -> Self {
        Self {
            engine_id: engine_id.into(),
            state: ExecutionState::Disconnected,
            target_kind: TargetKind::None,
            pid: None,
            target_name: None,
            architecture: Architecture::Unknown,
            pointer_size: 8,
            active_thread_id: None,
            stop_reason: None,
            stop_address: None,
            extra: Map::new(),
        }
    }

    /// Whether this session is attached to a live or dump target.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        !matches!(self.state, ExecutionState::Disconnected)
    }
}

/// Options controlling how execution resumes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ContinueOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_exception: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
}

/// Stepping granularity for execution control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase")]
#[non_exhaustive]
pub enum StepKind {
    Into,
    Over,
    Out,
    SingleInstruction,
    UntilAddress {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
}

/// Breakpoint or hardware watchpoint trigger kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum BreakpointKind {
    #[default]
    Software,
    HardwareExecute,
    HardwareWrite,
    HardwareReadWrite,
    HardwareIo,
    MemoryGuard,
}

/// Specification for installing a breakpoint or watchpoint.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BreakpointSpec {
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(default)]
    pub kind: BreakpointKind,
    #[serde(default = "default_bp_size")]
    pub size: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub temporary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_count_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

const fn default_bp_size() -> u32 {
    1
}

impl Default for BreakpointSpec {
    fn default() -> Self {
        Self {
            address: None,
            symbol: None,
            kind: BreakpointKind::Software,
            size: 1,
            enabled: true,
            temporary: false,
            thread_id: None,
            condition: None,
            hit_count_target: None,
            command: None,
        }
    }
}

impl BreakpointSpec {
    #[must_use]
    pub fn software(address: u64) -> Self {
        Self {
            address: Some(address),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn symbol(symbol: impl Into<String>) -> Self {
        Self {
            symbol: Some(symbol.into()),
            ..Self::default()
        }
    }
}

/// Installed breakpoint or watchpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct BreakpointInfo {
    pub id: u64,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub kind: BreakpointKind,
    pub size: u32,
    pub enabled: bool,
    pub temporary: bool,
    pub resolved: bool,
    pub hit_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// Action taken by a debugger engine when a filtered event or exception occurs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EventFilterAction {
    #[default]
    Break,
    SecondChanceBreak,
    Output,
    Ignore,
}

/// Exception handling disposition for an event filter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EventFilterHandling {
    #[default]
    Default,
    Handled,
    NotHandled,
}

/// Exception or target event filter specification (for example WinDbg `sxe`/`sxd`/`sxi` rules).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct EventFilterSpec {
    /// Engine-defined filter key (for example `"av"`, `"ld"`, `"ct"`, or `"0xc0000005"`).
    pub id: String,
    pub name: String,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub exception_code: Option<u64>,
    #[serde(default)]
    pub action: EventFilterAction,
    #[serde(default)]
    pub handling: EventFilterHandling,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<String>,
}

/// Address space targeted by a memory read or write operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum MemoryAddressSpace {
    #[default]
    Virtual,
    Physical,
}

/// Cross-platform page protection flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MemoryProtection {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
    #[serde(default)]
    pub guard: bool,
    #[serde(default)]
    pub copy_on_write: bool,
    #[serde(default)]
    pub raw_flags: u32,
}

/// Virtual memory commit state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum MemoryState {
    Committed,
    Reserved,
    Free,
    #[default]
    Unknown,
}

/// High-level mapping classification for a virtual memory region.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum MemoryRegionKind {
    Image,
    Mapped,
    Private,
    Stack,
    Heap,
    #[default]
    Unknown,
}

/// Virtual memory mapping entry.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MemoryRegion {
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub base: u64,
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub size: u64,
    pub protection: MemoryProtection,
    #[serde(default)]
    pub state: MemoryState,
    #[serde(default)]
    pub kind: MemoryRegionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Result of reading virtual or physical target memory.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MemoryReadResult {
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub address: u64,
    #[serde(default)]
    pub address_space: MemoryAddressSpace,
    #[serde(with = "bytes_b64")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub bytes: Vec<u8>,
    #[serde(default)]
    pub partial: bool,
}

/// Logical register grouping across CPU architectures.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RegisterCategory {
    #[default]
    General,
    Flags,
    Segment,
    Float,
    Vector,
    Debug,
    Control,
    System,
    Other,
}

/// Snapshot of one architectural, vector, debug, or system register.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RegisterValue {
    pub name: String,
    pub category: RegisterCategory,
    pub bit_width: u16,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub value_u64: Option<u64>,
    #[serde(default, with = "bytes_b64")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub raw_bytes: Vec<u8>,
    pub display: String,
}

impl RegisterValue {
    /// Construct a register value from a 64-bit or narrower unsigned integer.
    #[must_use]
    pub fn from_u64(
        name: impl Into<String>,
        category: RegisterCategory,
        bit_width: u16,
        value: u64,
    ) -> Self {
        let byte_len = usize::from(bit_width.div_ceil(8)).min(8);
        let raw_bytes = value.to_le_bytes()[..byte_len].to_vec();
        let hex_digits = usize::from(bit_width.div_ceil(4)).max(1);
        Self {
            name: name.into(),
            category,
            bit_width,
            value_u64: Some(value),
            raw_bytes,
            display: format!("0x{value:0hex_digits$x}"),
        }
    }
}

/// Request to modify a register value.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct RegisterWrite {
    pub name: String,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub value_u64: Option<u64>,
    #[serde(default, with = "bytes_b64", skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub raw_bytes: Vec<u8>,
}

impl RegisterWrite {
    #[must_use]
    pub fn from_u64(name: impl Into<String>, value: u64) -> Self {
        Self {
            name: name.into(),
            value_u64: Some(value),
            raw_bytes: value.to_le_bytes().to_vec(),
        }
    }
}

/// Execution state of an individual thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ThreadState {
    Running,
    Suspended,
    Stopped,
    Terminated,
    #[default]
    Unknown,
}

/// Metadata for a thread in the debugged target.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ThreadInfo {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub state: ThreadState,
    #[serde(default)]
    pub is_current: bool,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub instruction_pointer: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub stack_pointer: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub frame_pointer: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub teb_or_tls: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub start_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspend_count: Option<u32>,
}

/// One unwound frame in a thread call stack.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct StackFrame {
    pub index: u32,
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub instruction_pointer: u64,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub return_address: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub frame_pointer: Option<u64>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub stack_pointer: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub symbol_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_line: Option<u32>,
}

/// Loaded executable module, driver, or shared library in the debugged target.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ModuleInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub base: u64,
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub size: u64,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub entry_point: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<u32>,
    #[serde(default)]
    pub symbols_loaded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_file: Option<String>,
}

/// Symbol lookup or address symbolization result.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ResolvedSymbol {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub address: u64,
    #[serde(default, with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub offset: u64,
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub size: Option<u64>,
}

/// Single disassembled instruction returned by a debugger session.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DisassembledInstruction {
    #[serde(with = "addr")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub address: u64,
    #[serde(default, with = "bytes_b64")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub operands: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

/// Result of executing a native debugger console command.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CommandOutput {
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<Value>,
}

/// Result of evaluating a backend expression.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ExpressionResult {
    #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, schemars(with = "Option<String>"))]
    pub value_u64: Option<u64>,
    pub display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, with = "bytes_b64", skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(test, schemars(with = "String"))]
    pub raw_bytes: Vec<u8>,
}

/// Origin stream for structured debugger text output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DebugOutputChannel {
    #[default]
    Debugger,
    Stdout,
    Stderr,
    DebugString,
    Warning,
    Error,
    Prompt,
}

/// Structured output chunk streamed from a debugger engine or target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DebugOutput {
    #[serde(default)]
    pub channel: DebugOutputChannel,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<u64>,
}

/// Asynchronous structured debug event emitted by a debugger engine or session.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "type", rename_all = "camelCase")]
#[non_exhaustive]
pub enum DebugEvent {
    Attached {
        session: SessionSnapshot,
    },
    Detached {},
    Running {},
    BreakpointHit {
        #[serde(
            default,
            rename = "breakpointId",
            skip_serializing_if = "Option::is_none"
        )]
        breakpoint_id: Option<u64>,
        #[serde(rename = "threadId")]
        thread_id: u64,
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
    SingleStep {
        #[serde(rename = "threadId")]
        thread_id: u64,
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
    Exception {
        #[serde(rename = "threadId")]
        thread_id: u64,
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        code: u64,
        name: String,
        #[serde(rename = "firstChance")]
        first_chance: bool,
        description: String,
        #[serde(default, with = "addr_vec")]
        #[cfg_attr(test, schemars(with = "Vec<String>"))]
        parameters: Vec<u64>,
    },
    Signal {
        #[serde(rename = "threadId")]
        thread_id: u64,
        signal: i32,
        name: String,
        #[serde(default, with = "addr_opt", skip_serializing_if = "Option::is_none")]
        #[cfg_attr(test, schemars(with = "Option<String>"))]
        address: Option<u64>,
        description: String,
    },
    ModuleLoaded {
        module: ModuleInfo,
    },
    ModuleUnloaded {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        base: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    ThreadCreated {
        thread: ThreadInfo,
    },
    ThreadExited {
        #[serde(rename = "threadId")]
        thread_id: u64,
        #[serde(default, rename = "exitCode", skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
    },
    ProcessExited {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(default, rename = "exitCode", skip_serializing_if = "Option::is_none")]
        exit_code: Option<i64>,
    },
    Output {
        output: DebugOutput,
    },
    StateChanged {
        session: SessionSnapshot,
    },
    Custom {
        kind: String,
        payload: Value,
    },
}

/// Sequenced debug event envelope published on the host event bus.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DebugEventEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub engine_id: String,
    pub event: DebugEvent,
}

/// Log severity emitted by debugger engine plugins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
#[repr(u32)]
pub enum DebugLogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl DebugLogLevel {
    #[must_use]
    pub const fn from_u32(value: u32) -> Self {
        match value {
            0 => Self::Trace,
            1 => Self::Debug,
            2 => Self::Info,
            3 => Self::Warn,
            _ => Self::Error,
        }
    }
}

/// Wire-serializable session command dispatched across FFI, IPC, or JSON RPC.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "op", rename_all = "camelCase")]
#[non_exhaustive]
pub enum DebugCommand {
    State {},
    Detach {},
    Terminate {},
    BreakExecution {},
    ContinueExecution {
        #[serde(default)]
        options: ContinueOptions,
    },
    Step {
        kind: StepKind,
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<u64>,
    },
    WaitEvent {
        #[serde(default, rename = "timeoutMs", skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    PollEvents {
        #[serde(default = "default_max_events", rename = "maxEvents")]
        max_events: usize,
    },
    Execute {
        command: String,
    },
    EvaluateExpression {
        expression: String,
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<u64>,
    },
    ReadRegisters {
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<u64>,
        #[serde(default)]
        categories: Vec<RegisterCategory>,
    },
    WriteRegister {
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<u64>,
        register: RegisterWrite,
    },
    ReadMemory {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        size: usize,
        #[serde(default, rename = "addressSpace")]
        address_space: MemoryAddressSpace,
    },
    WriteMemory {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        #[serde(with = "bytes_b64")]
        #[cfg_attr(test, schemars(with = "String"))]
        bytes: Vec<u8>,
        #[serde(default, rename = "addressSpace")]
        address_space: MemoryAddressSpace,
    },
    MemoryRegions {},
    ProtectMemory {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        size: usize,
        protection: MemoryProtection,
    },
    AllocateMemory {
        #[serde(
            default,
            rename = "preferredAddress",
            with = "addr_opt",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(test, schemars(with = "Option<String>"))]
        preferred_address: Option<u64>,
        size: usize,
        protection: MemoryProtection,
    },
    FreeMemory {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        size: usize,
    },
    ListThreads {},
    SelectThread {
        #[serde(rename = "threadId")]
        thread_id: u64,
    },
    SuspendThread {
        #[serde(rename = "threadId")]
        thread_id: u64,
    },
    ResumeThread {
        #[serde(rename = "threadId")]
        thread_id: u64,
    },
    StackTrace {
        #[serde(default, rename = "threadId", skip_serializing_if = "Option::is_none")]
        thread_id: Option<u64>,
        #[serde(default = "default_max_frames", rename = "maxFrames")]
        max_frames: usize,
    },
    ListModules {},
    ResolveSymbol {
        expression: String,
    },
    SymbolAt {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
    Disassemble {
        #[serde(with = "addr")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        #[serde(default = "default_disasm_count")]
        count: usize,
    },
    AddBreakpoint {
        spec: BreakpointSpec,
    },
    RemoveBreakpoint {
        id: u64,
    },
    SetBreakpointEnabled {
        id: u64,
        enabled: bool,
    },
    ListBreakpoints {},
    ListEventFilters {},
    SetEventFilter {
        filter: EventFilterSpec,
    },
    CustomRequest {
        method: String,
        #[serde(default)]
        params: Value,
    },
}

const fn default_max_events() -> usize {
    64
}

const fn default_max_frames() -> usize {
    64
}

const fn default_disasm_count() -> usize {
    32
}

/// Optional debugger engine provider metadata declared in a plugin's `plugin.json` manifest.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "schema"), derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DebuggerEngineProvider {
    /// Stable engine ID registered by this native plugin (for example `"windbg"` or `"mock-debugger"`).
    pub id: String,
    /// Human-readable engine display name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<TargetPlatform>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<Architecture>,
}

/// Aggregate contract schema helper exposing all inspection payload types for TypeScript generation.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct DebugInspectionTypes {
    pub register_value: RegisterValue,
    pub stack_frame: StackFrame,
    pub module_info: ModuleInfo,
    pub breakpoint_spec: BreakpointSpec,
    pub breakpoint_info: BreakpointInfo,
    pub event_filter_spec: EventFilterSpec,
    pub memory_read_result: MemoryReadResult,
    pub memory_region: MemoryRegion,
    pub resolved_symbol: ResolvedSymbol,
    pub disassembled_instruction: DisassembledInstruction,
    pub command_output: CommandOutput,
    pub expression_result: ExpressionResult,
    pub thread_info: ThreadInfo,
    pub event_envelope: DebugEventEnvelope,
}

/// Serialize helper re-exported for downstream crates.
pub fn serialize_hex_u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    addr::serialize(value, serializer)
}

/// Deserialize helper re-exported for downstream crates.
pub fn deserialize_hex_u64<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    addr::deserialize(deserializer)
}

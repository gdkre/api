//! Engine runtime, binary image handles, and flat-slab query views backed by `gdk_backend`.

use std::ffi::c_void;
use std::path::Path;
use std::ptr::NonNull;

use crate::loader::{self, BackendVTable};
use crate::{
    BytePattern, ByteSearchOptions, ByteSearchReport, Error, Function, Instruction, Result, ffi,
};

/// Provider identifier used by direct scripting helpers on [`Image`].
pub const SCRIPT_SYMBOL_PROVIDER_ID: &str = "gdk.script";

pub use crate::overrides::{
    AbiOverride, Architecture, BinaryOverrides, CallingConventionOverride, CompilerHint,
    Endianness, ExternalSymbolLayerInfo, LoaderOverrides, StringScanOptions, SubsystemOverride,
    TypeLibraryRef,
};

/// Custom memory segment specification for raw binary loading or live memory map edits.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RawSegment {
    pub name: String,
    pub va: u64,
    pub virtual_size: u64,
    #[serde(default)]
    pub file_offset: u64,
    #[serde(default)]
    pub file_size: u64,
    #[serde(default = "default_segment_read")]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub execute: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_bytes: Option<Vec<u8>>,
}

const fn default_segment_read() -> bool {
    true
}

/// Supported byte orders for a built-in or plugin-registered architecture.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(tag = "mode", rename_all = "camelCase")]
pub enum ArchEndiannessInfo {
    #[default]
    Little,
    Big,
    BiEndian {
        #[serde(default)]
        default: Endianness,
    },
}

impl ArchEndiannessInfo {
    pub const fn default_endian(self) -> Endianness {
        match self {
            Self::Little => Endianness::Little,
            Self::Big => Endianness::Big,
            Self::BiEndian { default } => default,
        }
    }

    pub const fn supports(self, endian: Endianness) -> bool {
        match self {
            Self::Little => matches!(endian, Endianness::Little),
            Self::Big => matches!(endian, Endianness::Big),
            Self::BiEndian { .. } => true,
        }
    }
}

/// Public metadata for a built-in or plugin-registered CPU architecture.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchitectureInfo {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub bitness: u32,
    #[serde(default)]
    pub endianness: ArchEndiannessInfo,
    pub alignment: u32,
    pub max_instruction_len: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nop_bytes: Vec<u8>,
    pub supports_assembly: bool,
    pub supports_lifting: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pe_machines: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elf_machines: Vec<u16>,
    pub is_builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
}

/// Configuration for loading a raw binary, shellcode blob, or firmware image.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RawBinaryConfig {
    pub architecture: Architecture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_architecture: Option<String>,
    #[serde(default)]
    pub endianness: Endianness,
    pub base_address: u64,
    #[serde(default)]
    pub entry_point: Option<u64>,
    #[serde(default)]
    pub segments: Vec<RawSegment>,
}

/// Intermediate language / decompiler tier requested from [`Image::decompile_function`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ILTier {
    Low,
    LowSsa,
    Med,
    MedSsa,
    High,
    HighSsa,
    PseudoC,
    PseudoCpp,
    PseudoRust,
    SemanticSsa,
}

impl ILTier {
    pub fn to_raw(self) -> ffi::ILTierRaw {
        match self {
            Self::Low => ffi::IL_LOW,
            Self::LowSsa => ffi::IL_LOW_SSA,
            Self::Med => ffi::IL_MED,
            Self::MedSsa => ffi::IL_MED_SSA,
            Self::High => ffi::IL_HIGH,
            Self::HighSsa => ffi::IL_HIGH_SSA,
            Self::PseudoC => ffi::IL_PSEUDO_C,
            Self::PseudoCpp => ffi::IL_PSEUDO_CPP,
            Self::PseudoRust => ffi::IL_PSEUDO_RUST,
            Self::SemanticSsa => ffi::IL_SEMANTIC_SSA,
        }
    }
}

/// Selector identifying a binary section by name, virtual address, or VA range.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SectionSelector {
    Name(String),
    Va(u64),
    Range { start: u64, end: u64 },
}

impl From<&str> for SectionSelector {
    fn from(name: &str) -> Self {
        Self::Name(name.to_string())
    }
}

impl From<String> for SectionSelector {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

impl From<u64> for SectionSelector {
    fn from(va: u64) -> Self {
        Self::Va(va)
    }
}

/// Options passed to [`Image::analyze_with_options`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalysisOptions {
    pub threads: u32,
    pub max_functions: u32,
    pub timeout_secs: u64,
    pub discover_calls: bool,
    pub control_flow: bool,
    pub references: bool,
    pub strings: bool,
    pub pointer_scan: bool,
    pub parse_unwind_info: bool,
    pub demangle_symbols: bool,
    pub fast_function_sizing: bool,
}

impl Default for AnalysisOptions {
    fn default() -> Self {
        Self {
            threads: 4,
            max_functions: 0,
            timeout_secs: 0,
            discover_calls: true,
            control_flow: true,
            references: true,
            strings: true,
            pointer_scan: true,
            parse_unwind_info: true,
            demangle_symbols: true,
            fast_function_sizing: false,
        }
    }
}

impl AnalysisOptions {
    fn to_raw(self) -> ffi::AnalysisOptionsRaw {
        let mut flags = 0u32;
        if self.discover_calls {
            flags |= ffi::ANALYSIS_DISCOVER_CALLS;
        }
        if self.control_flow {
            flags |= ffi::ANALYSIS_CONTROL_FLOW;
        }
        if self.references {
            flags |= ffi::ANALYSIS_REFERENCES;
        }
        if self.strings {
            flags |= ffi::ANALYSIS_STRINGS;
        }
        if self.pointer_scan {
            flags |= ffi::ANALYSIS_POINTER_SCAN;
        }
        if self.parse_unwind_info {
            flags |= ffi::ANALYSIS_PARSE_UNWIND_INFO;
        }
        if self.demangle_symbols {
            flags |= ffi::ANALYSIS_DEMANGLE_SYMBOLS;
        }
        if self.fast_function_sizing {
            flags |= ffi::ANALYSIS_FAST_FUNCTION_SIZING;
        }
        ffi::AnalysisOptionsRaw {
            threads: self.threads,
            max_functions: self.max_functions,
            timeout_secs: self.timeout_secs,
            flags,
        }
    }
}

/// High-level metadata summary for an analyzed [`Image`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageSummary {
    pub image_base: u64,
    pub entry_point: Option<u64>,
    pub bitness: u8,
    pub architecture: Architecture,
    pub function_count: u64,
    pub section_count: u64,
    pub data_finding_count: u64,
}

/// Control-flow edge kind inside a [`Disassembly`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CfgEdgeKind {
    Call,
    FallThrough,
    ConditionalBranch,
    UnconditionalBranch,
    IndirectBranch,
    Return,
}

impl CfgEdgeKind {
    fn from_raw(raw: u32) -> Self {
        match raw {
            ffi::CFG_CALL => Self::Call,
            ffi::CFG_FALL_THROUGH => Self::FallThrough,
            ffi::CFG_CONDITIONAL_BRANCH => Self::ConditionalBranch,
            ffi::CFG_UNCONDITIONAL_BRANCH => Self::UnconditionalBranch,
            ffi::CFG_INDIRECT_BRANCH => Self::IndirectBranch,
            _ => Self::Return,
        }
    }
}

/// Kind of a recovered data finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataFindingKind {
    Import,
    Export,
    String,
    Pointer,
    Other,
}

impl DataFindingKind {
    fn from_raw(raw: u32) -> Self {
        match raw {
            ffi::DATA_IMPORT => Self::Import,
            ffi::DATA_EXPORT => Self::Export,
            ffi::DATA_STRING => Self::String,
            ffi::DATA_POINTER => Self::Pointer,
            _ => Self::Other,
        }
    }
}

/// Direction of a cross-reference returned by [`Image::xrefs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XrefDirection {
    To,
    From,
}

/// Kind of a cross-reference returned by [`Image::xrefs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum XrefKind {
    Call,
    Jump,
    Read,
    Write,
    AddressData,
    Unknown,
}

impl XrefKind {
    fn from_raw(raw: u32) -> Self {
        match raw {
            ffi::XREF_CALL => Self::Call,
            ffi::XREF_JUMP => Self::Jump,
            ffi::XREF_READ => Self::Read,
            ffi::XREF_WRITE => Self::Write,
            ffi::XREF_ADDRESS_DATA => Self::AddressData,
            _ => Self::Unknown,
        }
    }
}

/// Borrowed section metadata from a [`Sections`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct SectionRef<'a> {
    pub name: &'a str,
    pub va: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// Borrowed function metadata from a [`Functions`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct FunctionRef<'a> {
    pub address: u64,
    pub size: u64,
    pub name: &'a str,
    pub is_entry_point: bool,
    pub flags: u32,
}

impl<'a> FunctionRef<'a> {
    #[must_use]
    pub const fn is_thunk(self) -> bool {
        (self.flags & ffi::FUNC_THUNK) != 0
    }
    #[must_use]
    pub const fn is_import(self) -> bool {
        (self.flags & ffi::FUNC_IMPORT) != 0
    }
    #[must_use]
    pub const fn is_export(self) -> bool {
        (self.flags & ffi::FUNC_EXPORT) != 0
    }
    #[must_use]
    pub const fn is_library(self) -> bool {
        (self.flags & ffi::FUNC_LIBRARY) != 0
    }
    #[must_use]
    pub const fn is_crt(self) -> bool {
        (self.flags & ffi::FUNC_CRT) != 0
    }
}

/// Borrowed data finding metadata from a [`DataFindings`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct DataFindingRef<'a> {
    pub address: u64,
    pub size: u64,
    pub target: Option<u64>,
    pub kind: DataFindingKind,
    pub name: &'a str,
    pub value: &'a str,
    pub encoding: &'a str,
}

/// Cross-reference record returned from [`Xrefs`].
#[derive(Clone, Copy, Debug)]
pub struct Xref {
    pub source_va: u64,
    pub target_va: u64,
    pub containing_function: Option<u64>,
    pub direction: XrefDirection,
    pub kind: XrefKind,
}

/// Borrowed instruction from a [`Disassembly`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct InstructionRef<'a> {
    pub address: u64,
    pub bytes: &'a [u8],
    pub mnemonic: &'a str,
    pub operands: &'a str,
}

/// Basic block metadata from a [`Disassembly`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct CfgBlock {
    pub address: u64,
    pub end: u64,
    pub edge_start: usize,
    pub edge_count: usize,
}

/// Control-flow edge metadata from a [`Disassembly`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct CfgEdge {
    pub target: Option<u64>,
    pub kind: CfgEdgeKind,
}

/// Options passed to [`Image::decompile_function`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecompileOptions {
    pub function_name: Option<String>,
    pub use_state_machine_for_irreducible: bool,
    pub show_med_il_header: bool,
    pub show_high_il_variable_comments: bool,
    /// Omit narrowing/truncating integer downcasts (e.g. `(uint32_t)x`, `static_cast<uint32_t>(x)`).
    pub omit_downcasts: bool,
    /// Omit integer widening casts (e.g. `(int64_t)x`, `static_cast<int64_t>(x)`).
    pub omit_widening_casts: bool,
    /// Omit noisy pointer and `uintptr_t` / `(uint8_t*)` casts.
    pub omit_pointer_casts: bool,
    /// Enable human-readable pseudocode beautification (implies omitting downcasts, widening casts, and pointer casts).
    pub beautify: bool,
    /// Emit flat per-basic-block CFG statements and branch/return terminators for Graph View
    /// (filtering synthetic `gdk.call.unwind` blocks in Low IL and bypassing structured AST braces in High IL / Pseudo-C).
    pub cfg_graph: bool,
    /// Emit raw atomic IL micro-ops without presentation-level readability folding
    /// (including `gdk.call.unwind` blocks, dead flag micro-ops, and unfolded temporaries).
    pub raw_mode: bool,
}

/// Borrowed line of decompiled / lifted IL code from a [`Decompilation`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct CodeLineRef<'a> {
    pub address: Option<u64>,
    pub token_start: usize,
    pub token_count: usize,
    pub text: &'a str,
}

/// Borrowed syntax token from a [`Decompilation`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct CodeTokenRef<'a> {
    pub kind: u32,
    pub text: &'a str,
    pub target_address: Option<u64>,
}

/// Identity carried by an emitted type occurrence.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum TypeOccurrenceTarget {
    Type(String),
    Anonymous(String),
}

/// Semantic role of an emitted type occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeOccurrenceRole {
    Definition,
    Reference,
    Base,
    Cast,
    Member,
    Parameter,
    Return,
    Variable,
}

/// Borrowed emitted type occurrence with exact one-based source coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeOccurrenceRef<'a> {
    pub start_line: usize,
    pub end_line: usize,
    pub start_col: usize,
    pub end_col: usize,
    pub target: TypeOccurrenceTarget,
    pub role: TypeOccurrenceRole,
    pub display_name: Option<&'a str>,
}

#[derive(Clone, Copy, Debug)]
pub struct CppXrefRef<'a> {
    pub subject: &'a str,
    pub name: &'a str,
    pub subject_address: Option<u64>,
    pub target_address: Option<u64>,
    pub kind: CppXrefKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CppXrefKind {
    Base,
    Derived,
    Overrides,
    OverriddenBy,
}

/// A runtime-loaded GDK backend (`gdk_backend.dll` / `.so` / `.dylib`).
#[derive(Clone, Copy)]
pub struct Engine {
    vtable: &'static BackendVTable,
}

impl Engine {
    /// Discover and load `gdk_backend` from standard paths and verify its ABI version.
    pub fn load() -> Result<Self> {
        Ok(Self {
            vtable: loader::load_default()?,
        })
    }

    /// Discover and load `gdk_backend`, immediately applying process-wide [`crate::EngineConfig`]
    /// before any storage directories or caches are touched.
    pub fn load_with_config(config: &crate::EngineConfig) -> Result<Self> {
        let engine = Self::load()?;
        engine.configure(config)?;
        Ok(engine)
    }

    /// Discover and load `gdk_backend` in strict zero-disk-write mode
    /// ([`crate::EngineConfig::ephemeral`]).
    pub fn load_ephemeral() -> Result<Self> {
        Self::load_with_config(&crate::EngineConfig::ephemeral())
    }

    /// Load `gdk_backend` from an explicit filesystem path and verify its ABI version.
    pub fn load_from(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            vtable: loader::load_from(path.as_ref())?,
        })
    }

    /// Load `gdk_backend` from an explicit path and immediately apply [`crate::EngineConfig`].
    pub fn load_from_with_config(
        path: impl AsRef<Path>,
        config: &crate::EngineConfig,
    ) -> Result<Self> {
        let engine = Self::load_from(path)?;
        engine.configure(config)?;
        Ok(engine)
    }

    /// Load `gdk_backend` from an explicit path in strict zero-disk-write mode
    /// ([`crate::EngineConfig::ephemeral`]).
    pub fn load_from_ephemeral(path: impl AsRef<Path>) -> Result<Self> {
        Self::load_from_with_config(path, &crate::EngineConfig::ephemeral())
    }

    /// Apply process-wide runtime configuration (storage mode, lift diagnostics, temp staging).
    ///
    /// Standalone applications that do not want `gdk-engine` writing any configs, logs, or
    /// cache files should call this (or [`Engine::load_ephemeral`]) before initializing or
    /// analyzing binaries.
    pub fn configure(&self, config: &crate::EngineConfig) -> Result<()> {
        let f = self.vtable.configure.ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(config).map_err(|_| Error::InvalidRequest)?;
        check(unsafe { f(ffi::Bytes::new(&json)) })
    }

    /// Query the active process-wide [`crate::EngineConfig`] from the loaded backend.
    pub fn config(&self) -> Result<crate::EngineConfig> {
        let f = self.vtable.get_config.ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { f(&mut buf) })?;
        let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let slice = if data.length == 0 || data.data.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(data.data, data.length) }
        };
        let parsed = serde_json::from_slice::<crate::EngineConfig>(slice)
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }

    /// Initialize internal backend state (ensures data directories and loads cached license if present;
    /// skips disk layout creation when configured with [`crate::StorageMode::Ephemeral`]).
    pub fn initialize(&self) -> Result<()> {
        check(unsafe { (self.vtable.initialize)() })
    }

    /// Verify that the loaded backend has a valid license authorization.
    pub fn check_license(&self) -> Result<()> {
        check(unsafe { (self.vtable.check_license)() })
    }

    /// Load and verify a license file from disk into this backend.
    pub fn load_license_from_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
        check(unsafe { (self.vtable.initialize_license)(ffi::Bytes::new(path.as_bytes())) })
    }

    /// Load and verify a license payload from memory into this backend.
    pub fn load_license_from_memory(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > 64 * 1024 {
            return Err(Error::InvalidRequest);
        }
        check(unsafe { (self.vtable.set_host_license)(ffi::Bytes::new(bytes)) })
    }

    /// Load and verify a license from environment variables (`GDK_API_KEY`, `GDK_LICENSE_FILE`,
    /// `GDK_LICENSE_DATA`, or `GDK_LICENSE`).
    pub fn load_license_from_env(&self) -> Result<()> {
        let f = self
            .vtable
            .initialize_license_from_env
            .ok_or(Error::Unsupported)?;
        check(unsafe { f() })
    }

    /// Scan the engine's canonical `licenses` directory and load the first valid cached license.
    pub fn load_cached_license(&self) -> Result<()> {
        let f = self.vtable.load_cached_license.ok_or(Error::Unsupported)?;
        check(unsafe { f() })
    }

    /// Verify, cache into the engine's `licenses` directory, and activate a license file.
    pub fn import_license(&self, path: impl AsRef<Path>) -> Result<crate::LicenseInfo> {
        crate::licensing::import_file(path)
    }

    /// Return verified metadata for the currently active license.
    pub fn license_info(&self) -> Result<crate::LicenseInfo> {
        crate::licensing::info()
    }

    /// Ensure the engine's canonical data directory layout exists.
    pub fn ensure_data_layout(&self) -> Result<()> {
        let f = self.vtable.ensure_data_layout.ok_or(Error::Unsupported)?;
        check(unsafe { f() })
    }

    /// Query one of the engine's canonical data directories.
    pub fn data_dir(&self, kind: crate::DataDirKind) -> Result<std::path::PathBuf> {
        crate::paths::dir(kind)
    }

    /// Persist and activate a custom storage root directory in the engine.
    pub fn set_data_dir(&self, path: impl AsRef<Path>) -> Result<std::path::PathBuf> {
        crate::paths::set_root_dir(path)
    }

    /// Read a binary image from a UTF-8 filesystem path. Analysis is explicit.
    pub fn open(&self, path: impl AsRef<Path>) -> Result<Image> {
        let path = path.as_ref().to_str().ok_or(Error::InvalidRequest)?;
        let mut handle = std::ptr::null_mut();
        check(unsafe { (self.vtable.image_open)(ffi::Bytes::new(path.as_bytes()), &mut handle) })?;
        Image::from_handle(self.vtable, handle)
    }

    /// Copy an in-memory binary image into the backend. The input may then be dropped.
    pub fn from_bytes(&self, bytes: impl AsRef<[u8]>) -> Result<Image> {
        let mut handle = std::ptr::null_mut();
        check(unsafe {
            (self.vtable.image_from_memory)(ffi::Bytes::new(bytes.as_ref()), &mut handle)
        })?;
        Image::from_handle(self.vtable, handle)
    }

    /// Demangle a C++ / Rust / MSVC symbol name using the loaded engine.
    pub fn demangle(&self, name: &str) -> Result<String> {
        let mut buf = std::ptr::null_mut();
        check(unsafe { (self.vtable.demangle)(ffi::Bytes::new(name.as_bytes()), &mut buf) })?;
        let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let result = String::from_utf8_lossy(unsafe { slice_from_bytes(data) }).into_owned();
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        Ok(result)
    }

    /// Create a headless plugin manager backed by this engine's plugin host.
    pub fn plugins(&self) -> crate::plugins::PluginManager {
        crate::plugins::PluginManager::new(self.vtable)
    }

    /// List all built-in and plugin-registered CPU architectures.
    pub fn list_architectures(&self) -> Result<Vec<ArchitectureInfo>> {
        let Some(func) = self.vtable.list_architectures else {
            return Ok(Vec::new());
        };
        let mut buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe { func(&mut buf) })?;
        if buf.is_null() {
            return Ok(Vec::new());
        }
        let raw = unsafe { (self.vtable.buffer_data)(buf) };
        let slice = if raw.data.is_null() || raw.length == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(raw.data, raw.length) }
        };
        let parsed = serde_json::from_slice::<Vec<ArchitectureInfo>>(slice)
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(buf) };
        parsed
    }

    /// Create an engine-hosted Streamable HTTP MCP server with the given settings.
    pub fn mcp_server(&self, settings: crate::mcp::McpSettings) -> Result<crate::mcp::McpServer> {
        crate::mcp::McpServer::new(self.vtable, settings)
    }

    /// Create a backend-hosted GDK agent runtime and swarm orchestrator.
    pub fn agent_runtime(
        &self,
        config: crate::agent::AgentRuntimeConfig,
    ) -> Result<crate::agent::AgentRuntime> {
        crate::agent::AgentRuntime::new(self.vtable, config)
    }

    /// Access live process, module, memory, and pointer-chain runtime operations.
    pub fn runtime(&self) -> crate::runtime::RuntimeClient {
        crate::runtime::RuntimeClient::new(self.vtable)
    }

    /// Access workspace-scoped external symbol ingestion operations.
    pub fn symbols(&self) -> crate::symbols::SymbolsClient {
        crate::symbols::SymbolsClient::new(self.vtable)
    }

    /// Access workspace binaries, plugin data storage, binary attachments, and symbol servers.
    pub fn workspace(&self) -> crate::workspace::WorkspaceClient {
        crate::workspace::WorkspaceClient::new(self.vtable)
    }

    /// Access managed (.NET / CLR) metadata analysis sessions.
    pub fn managed(&self) -> crate::managed::ManagedClient {
        crate::managed::ManagedClient::new(self.vtable)
    }

    /// Access full binary diffing, version snapshot history, and multi-engine function recovery.
    pub fn diff(&self) -> crate::bindiff::DiffClient {
        crate::bindiff::DiffClient::new(self.vtable)
    }
}

/// A locally initialized GDK backend session, usable in a native plugin or executable.
#[derive(Clone, Copy)]
pub struct Session {
    engine: Engine,
}

impl Session {
    /// Connect to an already-authorized backend.
    pub fn new() -> Result<Self> {
        let engine = Engine::load()?;
        engine.check_license()?;
        Ok(Self { engine })
    }

    pub fn engine(&self) -> Engine {
        self.engine
    }

    pub fn open(&self, path: impl AsRef<Path>) -> Result<Image> {
        self.engine.open(path)
    }

    pub fn from_bytes(&self, bytes: impl AsRef<[u8]>) -> Result<Image> {
        self.engine.from_bytes(bytes)
    }

    /// Create a headless plugin manager backed by this session's engine.
    pub fn plugins(&self) -> crate::plugins::PluginManager {
        self.engine.plugins()
    }

    /// Access live process, module, memory, and pointer-chain runtime operations.
    pub fn runtime(&self) -> crate::runtime::RuntimeClient {
        self.engine.runtime()
    }

    /// Access workspace-scoped external symbol ingestion operations.
    pub fn symbols(&self) -> crate::symbols::SymbolsClient {
        self.engine.symbols()
    }

    /// Access workspace binaries, plugin data storage, binary attachments, and symbol servers.
    pub fn workspace(&self) -> crate::workspace::WorkspaceClient {
        self.engine.workspace()
    }

    /// Access managed (.NET / CLR) metadata analysis sessions.
    pub fn managed(&self) -> crate::managed::ManagedClient {
        self.engine.managed()
    }

    /// Access full binary diffing, version snapshot history, and multi-engine function recovery.
    pub fn diff(&self) -> crate::bindiff::DiffClient {
        self.engine.diff()
    }
}

/// An opened binary image in the native backend. Dropping it frees its backend allocation.
///
/// Post-analysis queries (`summary`, `sections`, `functions`, `disassemble_function`,
/// `decompile_function`, `xrefs`) are safe to call concurrently from worker threads.
pub struct Image {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkImage>,
}

// SAFETY: `GdkImage` in `gdk_backend` stores post-analysis state behind `Arc`
// and synchronizes mutation inside `analyze`.
unsafe impl Send for Image {}
unsafe impl Sync for Image {}

impl Image {
    fn from_handle(vtable: &'static BackendVTable, handle: *mut ffi::GdkImage) -> Result<Self> {
        Ok(Self {
            vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    pub(crate) fn raw_handle(&self) -> *const ffi::GdkImage {
        self.handle.as_ptr()
    }

    /// Run local analysis synchronously with default options.
    pub fn analyze(&mut self) -> Result<()> {
        let raw = AnalysisOptions::default().to_raw();
        check(unsafe {
            (self.vtable.image_analyze)(self.handle.as_ptr(), &raw, None, std::ptr::null_mut())
        })
    }

    /// Run local analysis with explicit options and a live phase progress callback.
    pub fn analyze_with_options<F>(
        &mut self,
        options: AnalysisOptions,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        unsafe extern "C" fn trampoline<F: FnMut(&str, u64, u64, &str)>(
            phase: ffi::Bytes,
            completed: u64,
            total: u64,
            unit: ffi::Bytes,
            ctx: *mut c_void,
        ) {
            let cb = unsafe { &mut *ctx.cast::<F>() };
            let phase_str = std::str::from_utf8(unsafe { slice_from_bytes(phase) }).unwrap_or("");
            let unit_str = std::str::from_utf8(unsafe { slice_from_bytes(unit) }).unwrap_or("");
            cb(phase_str, completed, total, unit_str);
        }

        let raw = options.to_raw();
        check(unsafe {
            (self.vtable.image_analyze)(
                self.handle.as_ptr(),
                &raw,
                Some(trampoline::<F>),
                (&mut on_progress as *mut F).cast(),
            )
        })
    }

    /// Analyze only the specified sections while retaining global binary metadata
    /// (headers, all mapped sections, imports, exports, symbols, unwind tables).
    ///
    /// Passing an empty slice (`&[]`) parses headers and global metadata without
    /// decoding or discovering functions in any section.
    pub fn analyze_sections<F>(
        &mut self,
        sections: &[SectionSelector],
        options: AnalysisOptions,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        unsafe extern "C" fn trampoline<F: FnMut(&str, u64, u64, &str)>(
            phase: ffi::Bytes,
            completed: u64,
            total: u64,
            unit: ffi::Bytes,
            ctx: *mut c_void,
        ) {
            let cb = unsafe { &mut *ctx.cast::<F>() };
            let phase_str = std::str::from_utf8(unsafe { slice_from_bytes(phase) }).unwrap_or("");
            let unit_str = std::str::from_utf8(unsafe { slice_from_bytes(unit) }).unwrap_or("");
            cb(phase_str, completed, total, unit_str);
        }

        let func = self
            .vtable
            .image_analyze_sections
            .ok_or(Error::Unsupported)?;
        let json = serde_json::to_vec(sections).map_err(|_| Error::InvalidRequest)?;
        let raw = options.to_raw();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(&json),
                &raw,
                Some(trampoline::<F>),
                (&mut on_progress as *mut F).cast(),
            )
        })
    }

    /// Incrementally analyze a single section (by name, VA, or VA range) and merge newly
    /// discovered functions, CFGs, symbols, strings, and xrefs into the live [`Image`]
    /// without discarding prior analysis.
    pub fn analyze_section<F>(
        &self,
        section: impl Into<SectionSelector>,
        options: AnalysisOptions,
        mut on_progress: F,
    ) -> Result<()>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        unsafe extern "C" fn trampoline<F: FnMut(&str, u64, u64, &str)>(
            phase: ffi::Bytes,
            completed: u64,
            total: u64,
            unit: ffi::Bytes,
            ctx: *mut c_void,
        ) {
            let cb = unsafe { &mut *ctx.cast::<F>() };
            let phase_str = std::str::from_utf8(unsafe { slice_from_bytes(phase) }).unwrap_or("");
            let unit_str = std::str::from_utf8(unsafe { slice_from_bytes(unit) }).unwrap_or("");
            cb(phase_str, completed, total, unit_str);
        }

        let func = self
            .vtable
            .image_analyze_section
            .ok_or(Error::Unsupported)?;
        let selector: SectionSelector = section.into();
        let json = serde_json::to_vec(&selector).map_err(|_| Error::InvalidRequest)?;
        let raw = options.to_raw();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(&json),
                &raw,
                Some(trampoline::<F>),
                (&mut on_progress as *mut F).cast(),
            )
        })
    }

    /// Return high-level image metadata after analysis.
    pub fn summary(&self) -> Result<ImageSummary> {
        let mut raw = ffi::ImageSummaryRaw::default();
        check(unsafe { (self.vtable.image_summary)(self.handle.as_ptr(), &mut raw) })?;
        Ok(ImageSummary {
            image_base: raw.image_base,
            entry_point: (raw.has_entry_point != 0).then_some(raw.entry_point),
            bitness: raw.bitness,
            architecture: Architecture::from_raw(raw.architecture),
            function_count: raw.function_count,
            section_count: raw.section_count,
            data_finding_count: raw.data_finding_count,
        })
    }

    /// Return mapped sections as a zero-copy flat slab.
    pub fn sections(&self) -> Result<Sections> {
        let mut handle = std::ptr::null_mut();
        check(unsafe { (self.vtable.image_sections)(self.handle.as_ptr(), &mut handle) })?;
        Ok(Sections {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Return discovered functions as a zero-copy flat slab.
    pub fn functions_slab(&self) -> Result<Functions> {
        let mut handle = std::ptr::null_mut();
        check(unsafe { (self.vtable.image_functions)(self.handle.as_ptr(), &mut handle) })?;
        Ok(Functions {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Convenience helper returning owned [`Function`] records.
    pub fn functions(&self) -> Result<Vec<Function>> {
        let slab = self.functions_slab()?;
        Ok(slab
            .iter()
            .map(|f| Function {
                address: f.address,
                size: f.size,
                name: f.name.to_string(),
            })
            .collect())
    }

    /// Return recovered imports, exports, strings, and data pointers as a flat slab.
    pub fn data_findings(&self) -> Result<DataFindings> {
        let mut handle = std::ptr::null_mut();
        check(unsafe { (self.vtable.image_data_findings)(self.handle.as_ptr(), &mut handle) })?;
        Ok(DataFindings {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Re-scan readable non-executable data sections for strings using the image's configured
    /// [`StringScanOptions`], replacing all previously discovered strings in the active analysis.
    /// Returns the number of strings discovered.
    pub fn regenerate_strings(&self) -> Result<u64> {
        let Some(f) = self.vtable.image_regenerate_strings else {
            return Err(Error::Unsupported);
        };
        let mut count = 0u64;
        check(unsafe { f(self.handle.as_ptr(), &mut count) })?;
        Ok(count)
    }

    /// Re-scan readable non-executable data sections for strings with explicit encoding and
    /// minimum length options, replacing all previously discovered strings.
    pub fn regenerate_strings_with_options(&self, options: &StringScanOptions) -> Result<u64> {
        let Some(f) = self.vtable.image_regenerate_strings_with_options else {
            return self.regenerate_strings();
        };
        let bytes = serde_json::to_vec(options).map_err(|_| Error::InvalidRequest)?;
        let mut count = 0u64;
        check(unsafe { f(self.handle.as_ptr(), ffi::Bytes::new(&bytes), &mut count) })?;
        Ok(count)
    }

    /// Return incoming and outgoing cross-references for `address` (VA).
    pub fn xrefs(&self, address: u64, limit: u32) -> Result<Xrefs> {
        let mut handle = std::ptr::null_mut();
        check(unsafe {
            (self.vtable.image_xrefs)(self.handle.as_ptr(), address, limit, &mut handle)
        })?;
        Ok(Xrefs {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Disassemble the function containing `address` (VA) into a flat slab with CFG blocks/edges.
    pub fn disassemble_function(&self, address: u64) -> Result<Disassembly> {
        let mut handle = std::ptr::null_mut();
        check(unsafe {
            (self.vtable.image_disassemble_function)(self.handle.as_ptr(), address, &mut handle)
        })?;
        Ok(Disassembly {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Convenience helper returning owned [`Instruction`] records.
    pub fn disassemble(&self, address: u64) -> Result<Vec<Instruction>> {
        let disasm = self.disassemble_function(address)?;
        Ok(disasm
            .instructions()
            .map(|i| Instruction {
                address: i.address,
                bytes: i.bytes.to_vec(),
                mnemonic: i.mnemonic.to_string(),
                operands: i.operands.to_string(),
            })
            .collect())
    }

    /// Lift/decompile the function containing `address` (VA) into a pre-tokenized flat slab.
    pub fn decompile_function(
        &self,
        address: u64,
        tier: ILTier,
        options: &DecompileOptions,
    ) -> Result<Decompilation> {
        let mut handle = std::ptr::null_mut();
        let mut flags = 0u32;
        if options.use_state_machine_for_irreducible {
            flags |= ffi::DECOMPILE_STATE_MACHINE_IRREDUCIBLE;
        }
        if options.show_med_il_header {
            flags |= ffi::DECOMPILE_SHOW_MED_IL_HEADER;
        }
        if options.show_high_il_variable_comments {
            flags |= ffi::DECOMPILE_SHOW_HIGH_IL_VARIABLE_COMMENTS;
        }
        if options.omit_downcasts {
            flags |= ffi::DECOMPILE_OMIT_DOWNCASTS;
        }
        if options.omit_widening_casts {
            flags |= ffi::DECOMPILE_OMIT_WIDENING_CASTS;
        }
        if options.omit_pointer_casts {
            flags |= ffi::DECOMPILE_OMIT_POINTER_CASTS;
        }
        if options.beautify {
            flags |= ffi::DECOMPILE_BEAUTIFY;
        }
        if options.cfg_graph {
            flags |= ffi::DECOMPILE_CFG_GRAPH;
        }
        if options.raw_mode {
            flags |= ffi::DECOMPILE_RAW_IL;
        }
        let raw_opts = ffi::DecompileOptionsRaw {
            function_name: options
                .function_name
                .as_deref()
                .map(|s| ffi::Bytes::new(s.as_bytes()))
                .unwrap_or_else(ffi::Bytes::empty),
            flags,
        };
        check(unsafe {
            (self.vtable.image_decompile_function)(
                self.handle.as_ptr(),
                address,
                tier.to_raw(),
                &raw_opts,
                &mut handle,
            )
        })?;
        Ok(Decompilation {
            vtable: self.vtable,
            handle: NonNull::new(handle).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Lower the function containing `address` (VA) to High IL and return the JSON-encoded
    /// `HighIlSnapshot` payload for custom decompiler language plugins.
    pub fn high_il_snapshot_json(
        &self,
        address: u64,
        options: &DecompileOptions,
    ) -> Result<Vec<u8>> {
        let f = self
            .vtable
            .image_high_il_snapshot
            .ok_or(Error::Unsupported)?;
        let mut flags = 0u32;
        if options.use_state_machine_for_irreducible {
            flags |= ffi::DECOMPILE_STATE_MACHINE_IRREDUCIBLE;
        }
        if options.omit_downcasts {
            flags |= ffi::DECOMPILE_OMIT_DOWNCASTS;
        }
        if options.omit_widening_casts {
            flags |= ffi::DECOMPILE_OMIT_WIDENING_CASTS;
        }
        if options.omit_pointer_casts {
            flags |= ffi::DECOMPILE_OMIT_POINTER_CASTS;
        }
        if options.beautify {
            flags |= ffi::DECOMPILE_BEAUTIFY;
        }
        if options.cfg_graph {
            flags |= ffi::DECOMPILE_CFG_GRAPH;
        }
        if options.raw_mode {
            flags |= ffi::DECOMPILE_RAW_IL;
        }
        let raw_opts = ffi::DecompileOptionsRaw {
            function_name: options
                .function_name
                .as_deref()
                .map(|s| ffi::Bytes::new(s.as_bytes()))
                .unwrap_or_else(ffi::Bytes::empty),
            flags,
        };
        let mut buf = std::ptr::null_mut();
        check(unsafe { f(self.handle.as_ptr(), address, &raw_opts, &mut buf) })?;
        let Some(ptr) = NonNull::new(buf) else {
            return Err(Error::BackendUnavailable);
        };
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let bytes = if data.data.is_null() || data.length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data.data, data.length) }.to_vec()
        };
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        Ok(bytes)
    }

    /// Install canonical type definitions and anonymous identity mappings for this image.
    pub fn set_type_definitions(&self, update_json: &[u8]) -> Result<Vec<u8>> {
        let func = self
            .vtable
            .image_set_type_definitions
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe { func(self.handle.as_ptr(), ffi::Bytes::new(update_json), &mut buf) })?;
        let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let bytes = if data.data.is_null() || data.length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data.data, data.length) }.to_vec()
        };
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        Ok(bytes)
    }

    /// Plan and commit an identity-based anonymous type promotion on the backend.
    pub fn promote_anonymous_type(&self, request_json: &[u8]) -> Result<Vec<u8>> {
        let func = self
            .vtable
            .image_promote_anonymous_type
            .ok_or(Error::Unsupported)?;
        let mut buf = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(request_json),
                &mut buf,
            )
        })?;
        let ptr = NonNull::new(buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let bytes = if data.data.is_null() || data.length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data.data, data.length) }.to_vec()
        };
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        Ok(bytes)
    }

    /// Apply a provider-tagged [`crate::ExternalSymbolBatch`] directly to this image.
    ///
    /// Updates function/global names, signatures, comments, struct layouts, namespaces,
    /// `ClassHierarchyGraph` metadata, and C++ allocator hints while invalidating affected
    /// decompilation caches.
    pub fn apply_external_symbols(
        &self,
        batch: &crate::ExternalSymbolBatch,
        options: &crate::ApplySymbolsOptions,
    ) -> Result<crate::ApplySymbolsReport> {
        let func = self
            .vtable
            .image_apply_external_symbols
            .ok_or(Error::Unsupported)?;
        let batch_bytes = serde_json::to_vec(batch).map_err(|_| Error::InvalidRequest)?;
        let options_bytes = serde_json::to_vec(options).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(&batch_bytes),
                ffi::Bytes::new(&options_bytes),
                &mut out_buf,
            )
        })?;
        let ptr = NonNull::new(out_buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let parsed = serde_json::from_slice(unsafe { slice_from_bytes(data) })
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }

    /// Revert all external symbols, types, hierarchy metadata, and allocator hints owned by
    /// `provider_id` on this image without clobbering user edits.
    pub fn revert_external_symbols(
        &self,
        provider_id: &str,
        affected_rvas: &[u64],
    ) -> Result<crate::RevertSymbolsReport> {
        let func = self
            .vtable
            .image_revert_external_symbols
            .ok_or(Error::Unsupported)?;
        let rvas_bytes = serde_json::to_vec(affected_rvas).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(provider_id.as_bytes()),
                ffi::Bytes::new(&rvas_bytes),
                &mut out_buf,
            )
        })?;
        let ptr = NonNull::new(out_buf).ok_or(Error::BackendUnavailable)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let parsed = serde_json::from_slice(unsafe { slice_from_bytes(data) })
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }

    fn patch_call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        args: &serde_json::Value,
    ) -> Result<T> {
        let func = self.vtable.image_patch_call.ok_or(Error::Unsupported)?;
        let args_bytes = serde_json::to_vec(args).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(method.as_bytes()),
                ffi::Bytes::new(&args_bytes),
                &mut out_buf,
            )
        })?;
        if out_buf.is_null() {
            return serde_json::from_value(serde_json::Value::Null)
                .map_err(|_| Error::BackendUnavailable);
        }
        let data = unsafe { (self.vtable.buffer_data)(out_buf) };
        let parsed = serde_json::from_slice(unsafe { slice_from_bytes(data) })
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(out_buf) };
        parsed
    }

    /// Assemble multi-line assembly at `va` against `available_size`, returning a live preview
    /// with encoded size, overflow flag, NOP padding, and disassembled instructions.
    pub fn assemble_patch(
        &self,
        va: u64,
        available_size: usize,
        source: &str,
    ) -> Result<crate::patch::AssemblePatchPreview> {
        self.patch_call(
            "patch.assemble",
            &serde_json::json!({
                "va": va,
                "availableSize": available_size,
                "source": source,
            }),
        )
    }

    /// Invert a conditional branch instruction (e.g. `jne` -> `je`), returning `None` if the
    /// instruction at `va` is not a supported conditional branch.
    pub fn invert_branch(
        &self,
        va: u64,
        bytes: &[u8],
    ) -> Result<Option<crate::patch::BranchInversion>> {
        self.patch_call(
            "patch.invert_branch",
            &serde_json::json!({
                "va": va,
                "bytes": bytes,
            }),
        )
    }

    /// Disassemble an arbitrary byte slice at `va` using this image's architecture.
    pub fn disassemble_bytes(
        &self,
        va: u64,
        bytes: &[u8],
    ) -> Result<Vec<crate::patch::PatchedInstruction>> {
        self.patch_call(
            "patch.disassemble_bytes",
            &serde_json::json!({
                "va": va,
                "bytes": bytes,
            }),
        )
    }

    /// Apply and record a byte patch on this image, invalidating cached decompilations.
    pub fn apply_patch(
        &self,
        va: u64,
        file_offset: usize,
        new_bytes: &[u8],
        label: &str,
        kind: crate::patch::PatchKind,
    ) -> Result<crate::patch::PatchApplyResult> {
        self.patch_call(
            "patch.apply",
            &serde_json::json!({
                "va": va,
                "fileOffset": file_offset,
                "newBytes": new_bytes,
                "label": label,
                "kind": kind,
            }),
        )
    }

    /// Return all recorded patches for this image in chronological order.
    pub fn list_patches(&self) -> Result<Vec<crate::patch::PatchRecord>> {
        self.patch_call("patch.list", &serde_json::json!({}))
    }

    /// Return before/after hex and disassembly diffs for all recorded patches.
    pub fn patch_diff(&self) -> Result<Vec<crate::patch::PatchDiffEntry>> {
        self.patch_call("patch.diff", &serde_json::json!({}))
    }

    /// Enable or disable an existing patch by ID.
    pub fn toggle_patch(
        &self,
        id: u64,
        enabled: bool,
    ) -> Result<Option<crate::patch::PatchUpdateResult>> {
        self.patch_call(
            "patch.toggle",
            &serde_json::json!({
                "id": id,
                "enabled": enabled,
            }),
        )
    }

    /// Permanently remove a patch from history by ID and return restored bytes/disassembly.
    pub fn revert_patch(&self, id: u64) -> Result<Option<crate::patch::PatchUpdateResult>> {
        self.patch_call("patch.revert", &serde_json::json!({ "id": id }))
    }

    /// Revert all patches on this image.
    pub fn revert_all_patches(&self) -> Result<Vec<crate::patch::PatchRecord>> {
        self.patch_call("patch.revert_all", &serde_json::json!({}))
    }

    /// Export the full binary bytes with all enabled patches applied (and PE checksum updated).
    pub fn export_patched_bytes(&self) -> Result<Vec<u8>> {
        let encoded: String = self.patch_call("patch.export", &serde_json::json!({}))?;
        crate::workspace::decode_base64(&encoded).map_err(|_| Error::BackendUnavailable)
    }

    /// Read bytes from the current image state by file offset.
    ///
    /// Enabled patches are reflected in the returned bytes, matching
    /// [`Image::export_patched_bytes`]. Prefer [`Image::read_bytes_at_va`] when
    /// starting from a virtual address.
    pub fn read_bytes(&self, file_offset: usize, length: usize) -> Result<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = file_offset
            .checked_add(length)
            .ok_or(Error::InvalidRequest)?;
        let bytes = self.export_patched_bytes()?;
        bytes
            .get(file_offset..end)
            .map(<[u8]>::to_vec)
            .ok_or(Error::InvalidRequest)
    }

    /// Map a virtual address to its backing file offset using section metadata.
    pub fn va_to_file_offset(&self, va: u64) -> Result<Option<usize>> {
        let sections = self.sections()?;
        for section in sections.iter() {
            let delta = va.checked_sub(section.va);
            let Some(delta) = delta else {
                continue;
            };
            let mapped_size = section.virtual_size.max(section.raw_size);
            if delta >= mapped_size || delta >= section.raw_size {
                continue;
            }
            let offset = section
                .raw_offset
                .checked_add(delta)
                .ok_or(Error::InvalidRequest)?;
            return usize::try_from(offset)
                .map(Some)
                .map_err(|_| Error::InvalidRequest);
        }
        Ok(None)
    }

    /// Read bytes from the current image state starting at a virtual address.
    pub fn read_bytes_at_va(&self, va: u64, length: usize) -> Result<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let offset = self.va_to_file_offset(va)?.ok_or(Error::InvalidRequest)?;
        self.read_bytes(offset, length)
    }

    /// Searches the live image bytes (including enabled patches) for a byte signature.
    ///
    /// `pattern` accepts IDA-style patterns (`48 8B 05 ?? ?? ?? ??`) and code-style byte
    /// literals (`{ 0x48, 0x8B, 0x05, ?? }` or `"\x48\x8B\x05\x??"`). Use
    /// [`ByteSearchOptions`] to restrict the scan to a virtual-address range (`start`/`end`),
    /// a named `section`, or a `module` (the image file name for the whole binary, or a section
    /// name). With no scope selected the whole binary is scanned.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRequest`] for invalid patterns, empty or mismatched masks,
    /// conflicting scopes, or unmapped address ranges.
    pub fn search_bytes(
        &self,
        pattern: &str,
        options: &ByteSearchOptions,
    ) -> Result<ByteSearchReport> {
        let parsed = match options.mask.as_deref() {
            Some(mask) => BytePattern::parse_with_mask_and_format(pattern, mask, options.format),
            None => BytePattern::parse_with_format(pattern, options.format),
        }
        .map_err(|_| Error::InvalidRequest)?;
        let args = serde_json::json!({
            "atoms": parsed.atoms(),
            "start": options.start,
            "end": options.end,
            "module": options.module,
            "section": options.section,
            "wholeBinary": options.whole_binary,
            "maxHits": options.resolved_max_hits(),
        });
        self.patch_call::<ByteSearchReport>("search.bytes", &args)
    }

    /// Rename a function or global symbol through the external-symbol layer.
    pub fn rename_symbol(
        &self,
        address: u64,
        name: &str,
    ) -> Result<crate::symbols::ApplySymbolsReport> {
        if name.trim().is_empty() {
            return Err(Error::InvalidRequest);
        }
        let rva = self.address_to_rva(address)?;
        let batch = crate::symbols::ExternalSymbolBatch {
            provider_id: SCRIPT_SYMBOL_PROVIDER_ID.to_string(),
            pointer_width: if self.summary()?.bitness <= 32 { 4 } else { 8 },
            functions: vec![crate::symbols::ExternalFunctionSymbol {
                rva,
                name: name.to_string(),
                ..crate::symbols::ExternalFunctionSymbol::default()
            }],
            ..crate::symbols::ExternalSymbolBatch::default()
        };
        self.apply_external_symbols(&batch, &crate::symbols::ApplySymbolsOptions::default())
    }

    /// Attach a comment to an address through the external-symbol layer.
    pub fn set_comment(
        &self,
        address: u64,
        text: &str,
        placement: crate::symbols::CommentPlacement,
    ) -> Result<crate::symbols::ApplySymbolsReport> {
        let rva = self.address_to_rva(address)?;
        let batch = crate::symbols::ExternalSymbolBatch {
            provider_id: SCRIPT_SYMBOL_PROVIDER_ID.to_string(),
            comments: vec![crate::symbols::ExternalComment {
                rva,
                placement,
                text: text.to_string(),
            }],
            ..crate::symbols::ExternalSymbolBatch::default()
        };
        self.apply_external_symbols(&batch, &crate::symbols::ApplySymbolsOptions::default())
    }

    /// Set a C signature on a function through the external-symbol layer.
    pub fn set_function_signature(
        &self,
        address: u64,
        signature: &str,
    ) -> Result<crate::symbols::ApplySymbolsReport> {
        if signature.trim().is_empty() {
            return Err(Error::InvalidRequest);
        }
        let rva = self.address_to_rva(address)?;
        let functions = self.functions_slab()?;
        let name = functions
            .iter()
            .find(|function| function.address == address)
            .map(|function| function.name.to_string())
            .unwrap_or_else(|| format!("sub_{address:x}"));
        let batch = crate::symbols::ExternalSymbolBatch {
            provider_id: SCRIPT_SYMBOL_PROVIDER_ID.to_string(),
            pointer_width: if self.summary()?.bitness <= 32 { 4 } else { 8 },
            functions: vec![crate::symbols::ExternalFunctionSymbol {
                rva,
                name,
                c_signature: Some(signature.to_string()),
                ..crate::symbols::ExternalFunctionSymbol::default()
            }],
            ..crate::symbols::ExternalSymbolBatch::default()
        };
        self.apply_external_symbols(&batch, &crate::symbols::ApplySymbolsOptions::default())
    }

    /// Define struct layouts through the external-symbol layer.
    pub fn define_structs(
        &self,
        structs: &[crate::symbols::ExternalStructDef],
    ) -> Result<crate::symbols::ApplySymbolsReport> {
        if structs.is_empty() {
            return Err(Error::InvalidRequest);
        }
        let batch = crate::symbols::ExternalSymbolBatch {
            provider_id: SCRIPT_SYMBOL_PROVIDER_ID.to_string(),
            structs: structs.to_vec(),
            ..crate::symbols::ExternalSymbolBatch::default()
        };
        self.apply_external_symbols(&batch, &crate::symbols::ApplySymbolsOptions::default())
    }

    fn address_to_rva(&self, address: u64) -> Result<u64> {
        let base = self.summary()?.image_base;
        address.checked_sub(base).ok_or(Error::InvalidRequest)
    }

    /// Analyze this image as a raw binary / shellcode / firmware blob using `config`.
    pub fn analyze_raw_with_options<F>(
        &mut self,
        config: &RawBinaryConfig,
        options: AnalysisOptions,
        mut progress: Option<F>,
    ) -> Result<()>
    where
        F: FnMut(&str, u64, u64, &str),
    {
        let func = self.vtable.image_analyze_raw.ok_or(Error::Unsupported)?;
        let config_bytes = serde_json::to_vec(config).map_err(|_| Error::InvalidRequest)?;
        let raw_opts = options.to_raw();
        if let Some(cb) = progress.as_mut() {
            unsafe extern "C" fn trampoline<F: FnMut(&str, u64, u64, &str)>(
                phase: ffi::Bytes,
                completed: u64,
                total: u64,
                unit: ffi::Bytes,
                ctx: *mut c_void,
            ) {
                let phase_str =
                    std::str::from_utf8(unsafe { slice_from_bytes(phase) }).unwrap_or_default();
                let unit_str =
                    std::str::from_utf8(unsafe { slice_from_bytes(unit) }).unwrap_or_default();
                let cb = unsafe { &mut *ctx.cast::<F>() };
                cb(phase_str, completed, total, unit_str);
            }
            check(unsafe {
                func(
                    self.handle.as_ptr(),
                    ffi::Bytes::new(&config_bytes),
                    &raw_opts,
                    Some(trampoline::<F>),
                    std::ptr::from_mut(cb).cast(),
                )
            })
        } else {
            check(unsafe {
                func(
                    self.handle.as_ptr(),
                    ffi::Bytes::new(&config_bytes),
                    &raw_opts,
                    None,
                    std::ptr::null_mut(),
                )
            })
        }
    }

    /// Rebase all virtual addresses in this analyzed image to `new_base`.
    pub fn rebase(&self, new_base: u64) -> Result<()> {
        let func = self.vtable.image_rebase.ok_or(Error::Unsupported)?;
        check(unsafe { func(self.handle.as_ptr(), new_base) })
    }

    /// Insert, update, or overlay a custom memory segment in this analyzed image.
    pub fn upsert_segment(&self, segment: &RawSegment) -> Result<()> {
        let func = self.vtable.image_upsert_segment.ok_or(Error::Unsupported)?;
        let seg_bytes = serde_json::to_vec(segment).map_err(|_| Error::InvalidRequest)?;
        check(unsafe { func(self.handle.as_ptr(), ffi::Bytes::new(&seg_bytes)) })
    }

    /// Remove a memory segment at `va` from this analyzed image.
    pub fn remove_segment(&self, va: u64) -> Result<()> {
        let func = self.vtable.image_remove_segment.ok_or(Error::Unsupported)?;
        check(unsafe { func(self.handle.as_ptr(), va) })
    }

    /// Add or override the binary's entry point virtual address without re-opening as raw.
    pub fn set_entry_point(&self, va: u64) -> Result<()> {
        let func = self
            .vtable
            .image_set_entry_point
            .ok_or(Error::Unsupported)?;
        check(unsafe { func(self.handle.as_ptr(), va) })
    }

    /// Return the current per-binary overrides (architecture/endianness, entry point, ABI/compiler,
    /// symbol path, loader flags, string scan options, and attached type libraries).
    pub fn binary_overrides(&self) -> Result<BinaryOverrides> {
        let func = self.vtable.image_get_overrides.ok_or(Error::Unsupported)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe { func(self.handle.as_ptr(), &mut raw) })?;
        self.read_json_buffer(raw)
    }

    /// Apply per-binary overrides (architecture/mode/bitness/endianness, entry point, ABI/compiler/
    /// calling convention, loader options, string scan preferences, symbol path, and type libraries).
    pub fn set_binary_overrides(&self, overrides: &BinaryOverrides) -> Result<()> {
        let func = self.vtable.image_set_overrides.ok_or(Error::Unsupported)?;
        let bytes = serde_json::to_vec(overrides).map_err(|_| Error::InvalidRequest)?;
        check(unsafe { func(self.handle.as_ptr(), ffi::Bytes::new(&bytes)) })
    }

    /// List all external symbol layers (PDB, DWARF, MAP, plugin) currently attached to this image.
    pub fn list_external_symbol_layers(&self) -> Result<Vec<ExternalSymbolLayerInfo>> {
        let func = self
            .vtable
            .image_list_external_symbol_layers
            .ok_or(Error::Unsupported)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe { func(self.handle.as_ptr(), &mut raw) })?;
        self.read_json_buffer(raw)
    }

    /// Enable or disable an attached external symbol layer without permanently reverting it.
    pub fn set_external_symbol_layer_enabled(
        &self,
        provider_id: &str,
        enabled: bool,
    ) -> Result<ExternalSymbolLayerInfo> {
        let func = self
            .vtable
            .image_set_external_symbol_layer_enabled
            .ok_or(Error::Unsupported)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                ffi::Bytes::new(provider_id.as_bytes()),
                u8::from(enabled),
                &mut raw,
            )
        })?;
        self.read_json_buffer(raw)
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe { (self.vtable.image_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of section records.
pub struct Sections {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkSections>,
}
unsafe impl Send for Sections {}
unsafe impl Sync for Sections {}

impl Sections {
    pub fn len(&self) -> usize {
        unsafe { (self.vtable.sections_data)(self.handle.as_ptr()).count }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Return the section at `index` in O(1) time, or `None` when out of range.
    pub fn get(&self, index: usize) -> Option<SectionRef<'_>> {
        let data = unsafe { (self.vtable.sections_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        let r = items.get(index)?;
        Some(SectionRef {
            name: r.name.str(arena),
            va: r.va,
            virtual_size: r.virtual_size,
            raw_offset: r.raw_offset,
            raw_size: r.raw_size,
            read: (r.flags & ffi::SECTION_READ) != 0,
            write: (r.flags & ffi::SECTION_WRITE) != 0,
            execute: (r.flags & ffi::SECTION_EXECUTE) != 0,
        })
    }
    pub fn iter(&self) -> impl Iterator<Item = SectionRef<'_>> {
        let data = unsafe { (self.vtable.sections_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| SectionRef {
            name: r.name.str(arena),
            va: r.va,
            virtual_size: r.virtual_size,
            raw_offset: r.raw_offset,
            raw_size: r.raw_size,
            read: (r.flags & ffi::SECTION_READ) != 0,
            write: (r.flags & ffi::SECTION_WRITE) != 0,
            execute: (r.flags & ffi::SECTION_EXECUTE) != 0,
        })
    }
}

impl Drop for Sections {
    fn drop(&mut self) {
        unsafe { (self.vtable.sections_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of function records.
pub struct Functions {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkFunctions>,
}
unsafe impl Send for Functions {}
unsafe impl Sync for Functions {}

impl Functions {
    pub fn len(&self) -> usize {
        unsafe { (self.vtable.functions_data)(self.handle.as_ptr()).count }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Return the function at `index` in O(1) time, or `None` when out of range.
    pub fn get(&self, index: usize) -> Option<FunctionRef<'_>> {
        let data = unsafe { (self.vtable.functions_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        let r = items.get(index)?;
        Some(FunctionRef {
            address: r.address,
            size: r.size,
            name: r.name.str(arena),
            is_entry_point: (r.flags & ffi::FUNC_ENTRY_POINT) != 0,
            flags: r.flags,
        })
    }
    pub fn iter(&self) -> impl Iterator<Item = FunctionRef<'_>> {
        let data = unsafe { (self.vtable.functions_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| FunctionRef {
            address: r.address,
            size: r.size,
            name: r.name.str(arena),
            is_entry_point: (r.flags & ffi::FUNC_ENTRY_POINT) != 0,
            flags: r.flags,
        })
    }
}

impl Drop for Functions {
    fn drop(&mut self) {
        unsafe { (self.vtable.functions_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of data finding records (imports, exports, strings, pointers).
pub struct DataFindings {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkDataFindings>,
}
unsafe impl Send for DataFindings {}
unsafe impl Sync for DataFindings {}

impl DataFindings {
    pub fn len(&self) -> usize {
        unsafe { (self.vtable.data_findings_data)(self.handle.as_ptr()).count }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Return the data finding at `index` in O(1) time, or `None` when out of range.
    pub fn get(&self, index: usize) -> Option<DataFindingRef<'_>> {
        let data = unsafe { (self.vtable.data_findings_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        let r = items.get(index)?;
        Some(DataFindingRef {
            address: r.address,
            size: r.size,
            target: (r.has_target != 0).then_some(r.target),
            kind: DataFindingKind::from_raw(r.kind),
            name: r.name.str(arena),
            value: r.value.str(arena),
            encoding: r.encoding.str(arena),
        })
    }
    pub fn iter(&self) -> impl Iterator<Item = DataFindingRef<'_>> {
        let data = unsafe { (self.vtable.data_findings_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| DataFindingRef {
            address: r.address,
            size: r.size,
            target: (r.has_target != 0).then_some(r.target),
            kind: DataFindingKind::from_raw(r.kind),
            name: r.name.str(arena),
            value: r.value.str(arena),
            encoding: r.encoding.str(arena),
        })
    }
}

impl Drop for DataFindings {
    fn drop(&mut self) {
        unsafe { (self.vtable.data_findings_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of cross-reference records.
pub struct Xrefs {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkXrefs>,
}
unsafe impl Send for Xrefs {}
unsafe impl Sync for Xrefs {}

impl Xrefs {
    pub fn len(&self) -> usize {
        unsafe { (self.vtable.xrefs_data)(self.handle.as_ptr()).count }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn iter(&self) -> impl Iterator<Item = Xref> + '_ {
        let data = unsafe { (self.vtable.xrefs_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.items, data.count) };
        items.iter().map(|r| Xref {
            source_va: r.source_va,
            target_va: r.target_va,
            containing_function: (r.has_containing_function != 0)
                .then_some(r.containing_function_va),
            direction: if r.direction == ffi::XREF_TO {
                XrefDirection::To
            } else {
                XrefDirection::From
            },
            kind: XrefKind::from_raw(r.kind),
        })
    }
}

impl Drop for Xrefs {
    fn drop(&mut self) {
        unsafe { (self.vtable.xrefs_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of function disassembly + CFG blocks & edges.
pub struct Disassembly {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkDisassembly>,
}
unsafe impl Send for Disassembly {}
unsafe impl Sync for Disassembly {}

impl Disassembly {
    pub fn function_address(&self) -> u64 {
        unsafe { (self.vtable.disassembly_data)(self.handle.as_ptr()).function_address }
    }
    pub fn instruction_count(&self) -> usize {
        unsafe { (self.vtable.disassembly_data)(self.handle.as_ptr()).instruction_count }
    }
    pub fn instructions(&self) -> impl Iterator<Item = InstructionRef<'_>> {
        let data = unsafe { (self.vtable.disassembly_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.instructions, data.instruction_count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| InstructionRef {
            address: r.address,
            bytes: r.bytes.slice(arena),
            mnemonic: r.mnemonic.str(arena),
            operands: r.operands.str(arena),
        })
    }
    pub fn blocks(&self) -> impl Iterator<Item = CfgBlock> + '_ {
        let data = unsafe { (self.vtable.disassembly_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.blocks, data.block_count) };
        items.iter().map(|r| CfgBlock {
            address: r.address,
            end: r.end,
            edge_start: r.edge_start as usize,
            edge_count: r.edge_count as usize,
        })
    }
    pub fn edges(&self) -> impl Iterator<Item = CfgEdge> + '_ {
        let data = unsafe { (self.vtable.disassembly_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.edges, data.edge_count) };
        items.iter().map(|r| CfgEdge {
            target: (r.has_target != 0).then_some(r.target),
            kind: CfgEdgeKind::from_raw(r.kind),
        })
    }
}

impl Drop for Disassembly {
    fn drop(&mut self) {
        unsafe { (self.vtable.disassembly_free)(self.handle.as_ptr()) };
    }
}

/// Owned flat-slab of pre-tokenized IL / Pseudo-C decompilation output.
pub struct Decompilation {
    vtable: &'static BackendVTable,
    handle: NonNull<ffi::GdkDecompilation>,
}
unsafe impl Send for Decompilation {}
unsafe impl Sync for Decompilation {}

impl Decompilation {
    pub fn signature(&self) -> Option<&str> {
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        if data.signature.length == 0 {
            return None;
        }
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        Some(data.signature.str(arena))
    }
    pub fn lines(&self) -> impl Iterator<Item = CodeLineRef<'_>> {
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.lines, data.line_count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| CodeLineRef {
            address: (r.has_address != 0).then_some(r.address),
            token_start: r.token_start as usize,
            token_count: r.token_count as usize,
            text: r.text.str(arena),
        })
    }
    pub fn tokens(&self) -> impl Iterator<Item = CodeTokenRef<'_>> {
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let items = unsafe { slice_from_raw(data.tokens, data.token_count) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        items.iter().map(move |r| CodeTokenRef {
            kind: r.kind,
            text: r.text.str(arena),
            target_address: (r.has_target_address != 0).then_some(r.target_address),
        })
    }

    /// Class or namespace identities, in the same order as the syntax tokens.
    pub fn cpp_token_contexts(&self) -> impl Iterator<Item = Option<&str>> {
        let contexts = self.vtable.decompilation_cpp_navigation.map(|read| {
            let data = unsafe { read(self.handle.as_ptr()) };
            unsafe { slice_from_raw(data.token_contexts, data.token_count) }
        });
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        contexts
            .into_iter()
            .flatten()
            .map(move |span| (span.length != 0).then(|| span.str(arena)))
    }

    pub fn cpp_xrefs(&self) -> impl Iterator<Item = CppXrefRef<'_>> {
        let records = self.vtable.decompilation_cpp_navigation.map(|read| {
            let data = unsafe { read(self.handle.as_ptr()) };
            unsafe { slice_from_raw(data.xrefs, data.xref_count) }
        });
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        records.into_iter().flatten().filter_map(move |row| {
            let kind = match row.kind {
                ffi::CPP_XREF_BASE => CppXrefKind::Base,
                ffi::CPP_XREF_DERIVED => CppXrefKind::Derived,
                ffi::CPP_XREF_OVERRIDES => CppXrefKind::Overrides,
                ffi::CPP_XREF_OVERRIDDEN_BY => CppXrefKind::OverriddenBy,
                _ => return None,
            };
            Some(CppXrefRef {
                subject: row.subject.str(arena),
                name: row.name.str(arena),
                subject_address: (row.subject_address != 0).then_some(row.subject_address),
                target_address: (row.target_address != 0).then_some(row.target_address),
                kind,
            })
        })
    }

    /// All native virtual addresses for each line, in source order (populated for Pseudo-C,
    /// Pseudo-C++, and IL tiers).
    pub fn cpp_line_addresses(&self) -> impl Iterator<Item = &[u64]> {
        let data = self
            .vtable
            .decompilation_cpp_navigation
            .map(|read| unsafe { read(self.handle.as_ptr()) });
        let (spans, addresses) = data.map_or((&[][..], &[][..]), |data| unsafe {
            (
                slice_from_raw(data.line_address_spans, data.line_count),
                slice_from_raw(data.addresses, data.address_count),
            )
        });
        spans.iter().map(move |span| {
            let start = span.offset as usize;
            let end = start.saturating_add(span.length as usize);
            addresses.get(start..end).unwrap_or_default()
        })
    }

    /// Alias for `cpp_line_addresses` — returns exact multi-instruction virtual addresses per line
    /// across Pseudo-C, Pseudo-C++, and IL tiers.
    pub fn line_addresses(&self) -> impl Iterator<Item = &[u64]> {
        self.cpp_line_addresses()
    }

    /// All local variable and parameter read/write/declaration/address-taken xrefs in emitted
    /// Pseudo-C / Pseudo-C++.
    pub fn variable_xrefs(&self) -> impl Iterator<Item = VariableXrefRef<'_>> {
        let records = self.vtable.decompilation_variable_xrefs.map(|read| {
            let data = unsafe { read(self.handle.as_ptr()) };
            unsafe { slice_from_raw(data.xrefs, data.xref_count) }
        });
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        records.into_iter().flatten().map(move |row| {
            let access_kind = match row.access_kind {
                ffi::VAR_ACCESS_DECLARATION => VariableAccessKind::Declaration,
                ffi::VAR_ACCESS_WRITE => VariableAccessKind::Write,
                ffi::VAR_ACCESS_READ_WRITE => VariableAccessKind::ReadWrite,
                ffi::VAR_ACCESS_ADDRESS_TAKEN => VariableAccessKind::AddressTaken,
                _ => VariableAccessKind::Read,
            };
            VariableXrefRef {
                variable_name: row.variable_name.str(arena),
                variable_id: row.variable_id,
                is_parameter: row.is_parameter != 0,
                access_kind,
                line: row.line as usize,
                start_col: row.start_col as usize,
                end_col: row.end_col as usize,
                address: (row.has_address != 0).then_some(row.address),
            }
        })
    }

    /// Structured IL token stream (1:1 with `tokens()` for IL tiers).
    pub fn il_tokens(&self) -> impl Iterator<Item = IlTokenRef<'_>> {
        let records = self.vtable.decompilation_il_tokens.map(|read| {
            let data = unsafe { read(self.handle.as_ptr()) };
            unsafe { slice_from_raw(data.tokens, data.token_count) }
        });
        let data = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let arena = unsafe { slice_from_raw(data.arena, data.arena_len) };
        records.into_iter().flatten().map(move |row| IlTokenRef {
            kind: row.kind,
            flags: row.flags,
            text: row.text.str(arena),
            value: row.value,
            id: row.id,
            aux: row.aux,
            width: row.width,
            detail: (row.detail.length != 0).then(|| row.detail.str(arena)),
        })
    }

    /// Emitted type occurrences with exact spans and stable or anonymous identities.
    ///
    /// This is an optional, explicitly versioned sidecar: older backends simply yield an
    /// empty iterator.
    pub fn type_occurrences(&self) -> impl Iterator<Item = TypeOccurrenceRef<'_>> {
        let data = self
            .vtable
            .decompilation_type_occurrences
            .map(|read| unsafe { read(self.handle.as_ptr()) })
            .filter(|data| data.version == ffi::TYPE_OCCURRENCE_SIDECAR_VERSION);
        let slab = unsafe { (self.vtable.decompilation_data)(self.handle.as_ptr()) };
        let arena = unsafe { slice_from_raw(slab.arena, slab.arena_len) };
        data.into_iter().flat_map(move |data| {
            let records = if data.occurrence_count == 0 || data.occurrences.is_null() {
                &[][..]
            } else {
                unsafe { slice_from_raw(data.occurrences, data.occurrence_count) }
            };
            records.iter().filter_map(move |row| {
                let target = match row.target_kind {
                    ffi::TYPE_OCCURRENCE_TARGET_TYPE => {
                        TypeOccurrenceTarget::Type(row.target.str(arena).to_string())
                    }
                    ffi::TYPE_OCCURRENCE_TARGET_ANONYMOUS => {
                        TypeOccurrenceTarget::Anonymous(row.target.str(arena).to_string())
                    }
                    _ => return None,
                };
                let role = match row.role {
                    ffi::TYPE_ROLE_DEFINITION => TypeOccurrenceRole::Definition,
                    ffi::TYPE_ROLE_REFERENCE => TypeOccurrenceRole::Reference,
                    ffi::TYPE_ROLE_BASE => TypeOccurrenceRole::Base,
                    ffi::TYPE_ROLE_CAST => TypeOccurrenceRole::Cast,
                    ffi::TYPE_ROLE_MEMBER => TypeOccurrenceRole::Member,
                    ffi::TYPE_ROLE_PARAMETER => TypeOccurrenceRole::Parameter,
                    ffi::TYPE_ROLE_RETURN => TypeOccurrenceRole::Return,
                    ffi::TYPE_ROLE_VARIABLE => TypeOccurrenceRole::Variable,
                    _ => TypeOccurrenceRole::Reference,
                };
                Some(TypeOccurrenceRef {
                    start_line: row.start_line as usize,
                    end_line: row.end_line as usize,
                    start_col: row.start_col as usize,
                    end_col: row.end_col as usize,
                    target,
                    role,
                    display_name: (row.display_name.length != 0)
                        .then(|| row.display_name.str(arena)),
                })
            })
        })
    }

    /// JSON-encoded anonymous aggregate graph referenced by anonymous occurrences.
    pub fn anonymous_types_json(&self) -> Option<Vec<u8>> {
        let func = self.vtable.decompilation_anonymous_types_json?;
        let mut buf = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), &mut buf) };
        if status != ffi::OK {
            return None;
        }
        let ptr = NonNull::new(buf)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let bytes = if data.data.is_null() || data.length == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data.data, data.length) }.to_vec()
        };
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        Some(bytes)
    }

    /// Machine-level lifting diagnostics (`complete`, `unsupported_count`, `validation_status`),
    /// when reported by the backend for this decompilation / IL output.
    pub fn lift_diagnostics(&self) -> Option<ffi::LiftDiagnostics> {
        let func = self.vtable.decompilation_diagnostics?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), &mut out_buf) };
        if status != ffi::OK {
            return None;
        }
        let ptr = NonNull::new(out_buf)?;
        let data = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let parsed = serde_json::from_slice(unsafe { slice_from_bytes(data) }).ok();
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }
}

pub use crate::ffi::{
    CallSiteSignatureOverride, FunctionDecompileOverrides, IlTokenKind, VariableAccessKind,
    VariableMergeOverride, VariableSplitOverride,
};

/// Borrowed structured IL token from a [`Decompilation`] flat slab.
#[derive(Clone, Copy, Debug)]
pub struct IlTokenRef<'a> {
    pub kind: u32,
    pub flags: u32,
    pub text: &'a str,
    pub value: u64,
    pub id: u32,
    pub aux: u32,
    pub width: u16,
    pub detail: Option<&'a str>,
}

impl<'a> IlTokenRef<'a> {
    /// Convert this borrowed FFI record into a typed [`IlTokenKind`].
    pub fn to_kind(self) -> Option<IlTokenKind> {
        let has_target = (self.flags & ffi::IL_TOKEN_FLAG_HAS_TARGET) != 0;
        let is_write = (self.flags & ffi::IL_TOKEN_FLAG_IS_WRITE) != 0;
        let is_def = (self.flags & ffi::IL_TOKEN_FLAG_IS_DEF) != 0;
        let has_def_line = (self.flags & ffi::IL_TOKEN_FLAG_HAS_DEF_LINE) != 0;
        match self.kind {
            ffi::IL_TOKEN_FUNCTION => Some(IlTokenKind::Function {
                addr: self.value,
                name: self.text.to_owned(),
            }),
            ffi::IL_TOKEN_DATA_SYMBOL => Some(IlTokenKind::DataSymbol {
                addr: self.value,
                name: self.text.to_owned(),
            }),
            ffi::IL_TOKEN_STRING_LITERAL => Some(IlTokenKind::StringLiteral {
                addr: self.value,
                preview: self.detail.unwrap_or(self.text).to_owned(),
            }),
            ffi::IL_TOKEN_BLOCK_LABEL => Some(IlTokenKind::BlockLabel {
                block_id: self.id,
                target_va: has_target.then_some(self.value),
                name: self.text.to_owned(),
            }),
            ffi::IL_TOKEN_ADDRESS => Some(IlTokenKind::Address { addr: self.value }),
            ffi::IL_TOKEN_REGISTER => Some(IlTokenKind::Register {
                name: self.text.to_owned(),
                width: self.width,
            }),
            ffi::IL_TOKEN_LOCAL_VAR => Some(IlTokenKind::LocalVar {
                id: self.id,
                name: self.text.to_owned(),
                data_type: self.detail.map(str::to_owned),
                is_write,
            }),
            ffi::IL_TOKEN_SSA_VALUE => Some(IlTokenKind::SsaValue {
                id: self.id,
                def_line: has_def_line.then_some(self.aux),
                is_def,
            }),
            ffi::IL_TOKEN_IMMEDIATE => Some(IlTokenKind::Immediate {
                value: self.value,
                width: self.width,
                operand_key: self.id,
            }),
            ffi::IL_TOKEN_KEYWORD => Some(IlTokenKind::Keyword),
            ffi::IL_TOKEN_OPERATOR => Some(IlTokenKind::Operator),
            ffi::IL_TOKEN_TYPE => Some(IlTokenKind::Type),
            ffi::IL_TOKEN_COMMENT => Some(IlTokenKind::Comment),
            ffi::IL_TOKEN_PUNCTUATION => Some(IlTokenKind::Punctuation),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct VariableXrefRef<'a> {
    pub variable_name: &'a str,
    pub variable_id: u32,
    pub is_parameter: bool,
    pub access_kind: VariableAccessKind,
    /// 1-based line number in emitted Pseudo-C / Pseudo-C++.
    pub line: usize,
    /// 1-based start character column.
    pub start_col: usize,
    /// 1-based inclusive end character column.
    pub end_col: usize,
    pub address: Option<u64>,
}

/// Summary returned after creating, resizing, splitting, or re-analyzing a function.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FunctionEditResult {
    pub address: u64,
    pub end: u64,
    pub size: u64,
    pub name: String,
    pub block_count: usize,
    pub instruction_count: usize,
}

impl Image {
    /// Apply or clear interactive per-function decompiler overrides (variable splits/merges,
    /// local variable retypes/renames, and forced call-site signatures) and invalidate cached
    /// decompilations for `func_address`.
    pub fn set_function_overrides(
        &self,
        func_address: u64,
        overrides: &FunctionDecompileOverrides,
    ) -> Result<()> {
        let Some(setter) = self.vtable.image_set_function_overrides else {
            return Err(Error::Unsupported);
        };
        let json = serde_json::to_vec(overrides).map_err(|_| Error::InvalidRequest)?;
        let status = unsafe { setter(self.handle.as_ptr(), func_address, ffi::Bytes::new(&json)) };
        check(status)
    }

    /// Compare this analyzed image against another analyzed image using multi-pass
    /// structural and semantic function matching (symbol names, CFG topology,
    /// normalized Low-IL hashes, string/import references, call graph, and mnemonic n-grams).
    pub fn diff_against(
        &self,
        secondary: &Image,
        options: &crate::BinaryDiffOptions,
    ) -> Result<crate::BinaryDiffReport> {
        let func = self.vtable.image_diff.ok_or(Error::Unsupported)?;
        let opts_json = serde_json::to_vec(options).map_err(|_| Error::InvalidRequest)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                secondary.handle.as_ptr(),
                ffi::Bytes::new(&opts_json),
                &mut raw,
            )
        })?;
        self.read_json_buffer(raw)
    }

    /// Match basic blocks between a function in this image and a function in `secondary`
    /// for side-by-side CFG diffing.
    pub fn diff_function_cfg(
        &self,
        primary_addr: Option<u64>,
        secondary: &Image,
        secondary_addr: Option<u64>,
    ) -> Result<crate::FunctionCfgDiff> {
        let func = self
            .vtable
            .image_diff_function_cfg
            .ok_or(Error::Unsupported)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                self.handle.as_ptr(),
                primary_addr.unwrap_or(0),
                primary_addr.is_some(),
                secondary.handle.as_ptr(),
                secondary_addr.unwrap_or(0),
                secondary_addr.is_some(),
                &mut raw,
            )
        })?;
        self.read_json_buffer(raw)
    }

    /// Execute a Signature, Fuzzy Hash, or YARA operation on this analyzed image
    /// and return the updated panel snapshot.
    pub fn signatures_op(
        &self,
        request: &crate::SignatureOpRequest,
    ) -> Result<crate::SignaturePanelSnapshot> {
        let func = self.vtable.image_signatures_op.ok_or(Error::Unsupported)?;
        let req_json = serde_json::to_vec(request).map_err(|_| Error::InvalidRequest)?;
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe { func(self.handle.as_ptr(), ffi::Bytes::new(&req_json), &mut raw) })?;
        self.read_json_buffer(raw)
    }

    fn read_json_buffer<T: serde::de::DeserializeOwned>(
        &self,
        raw: *mut ffi::GdkBuffer,
    ) -> Result<T> {
        let Some(ptr) = NonNull::new(raw) else {
            return Err(Error::BackendUnavailable);
        };
        let bytes = unsafe { (self.vtable.buffer_data)(ptr.as_ptr()) };
        let parsed = serde_json::from_slice(unsafe { slice_from_bytes(bytes) })
            .map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(ptr.as_ptr()) };
        parsed
    }

    /// Disassemble an arbitrary VA range (executable or data section).
    pub fn disassemble_range(
        &self,
        address: u64,
        max_bytes: usize,
        max_instructions: usize,
    ) -> Result<Disassembly> {
        let Some(func) = self.vtable.image_disassemble_range else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkDisassembly = std::ptr::null_mut();
        let status = unsafe {
            func(
                self.handle.as_ptr(),
                address,
                max_bytes,
                max_instructions,
                &mut raw,
            )
        };
        check(status)?;
        Ok(Disassembly {
            vtable: self.vtable,
            handle: NonNull::new(raw).ok_or(Error::BackendUnavailable)?,
        })
    }

    /// Create or update a function at `address` and run local CFG analysis.
    pub fn define_function(
        &self,
        address: u64,
        explicit_end: Option<u64>,
    ) -> Result<FunctionEditResult> {
        let Some(func) = self.vtable.image_define_function else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe {
            func(
                self.handle.as_ptr(),
                address,
                explicit_end.unwrap_or(0),
                &mut raw,
            )
        };
        check(status)?;
        self.read_json_buffer(raw)
    }

    /// Undefine the function at or containing `address`, returning the removed function's entry VA.
    pub fn undefine_function(&self, address: u64) -> Result<u64> {
        let Some(func) = self.vtable.image_undefine_function else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), address, &mut raw) };
        check(status)?;
        #[derive(serde::Deserialize)]
        struct UndefResult {
            address: u64,
        }
        let res: UndefResult = self.read_json_buffer(raw)?;
        Ok(res.address)
    }

    /// Extend or shrink the function at or containing `func_address` to `new_end` and re-run local
    /// analysis.
    pub fn resize_function(&self, func_address: u64, new_end: u64) -> Result<FunctionEditResult> {
        let Some(func) = self.vtable.image_resize_function else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), func_address, new_end, &mut raw) };
        check(status)?;
        self.read_json_buffer(raw)
    }

    /// Split the function containing `split_address` into two functions and re-run local analysis.
    pub fn split_function(
        &self,
        func_address: u64,
        split_address: u64,
    ) -> Result<(FunctionEditResult, FunctionEditResult)> {
        let Some(func) = self.vtable.image_split_function else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), func_address, split_address, &mut raw) };
        check(status)?;
        #[derive(serde::Deserialize)]
        struct SplitResult {
            first: FunctionEditResult,
            second: FunctionEditResult,
        }
        let res: SplitResult = self.read_json_buffer(raw)?;
        Ok((res.first, res.second))
    }

    /// Re-run local CFG analysis on the function at or containing `address`.
    pub fn reanalyze_function(&self, address: u64) -> Result<FunctionEditResult> {
        let Some(func) = self.vtable.image_reanalyze_function else {
            return Err(Error::Unsupported);
        };
        let mut raw: *mut ffi::GdkBuffer = std::ptr::null_mut();
        let status = unsafe { func(self.handle.as_ptr(), address, &mut raw) };
        check(status)?;
        self.read_json_buffer(raw)
    }
}

impl Drop for Decompilation {
    fn drop(&mut self) {
        unsafe { (self.vtable.decompilation_free)(self.handle.as_ptr()) };
    }
}

unsafe fn slice_from_raw<'a, T>(ptr: *const T, len: usize) -> &'a [T] {
    if len == 0 || ptr.is_null() {
        return &[];
    }
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

unsafe fn slice_from_bytes<'a>(value: ffi::Bytes) -> &'a [u8] {
    unsafe { slice_from_raw(value.data, value.length) }
}

pub(crate) fn check(status: ffi::Status) -> Result<()> {
    match status {
        ffi::OK => Ok(()),
        ffi::INVALID_ARGUMENT => Err(Error::InvalidRequest),
        ffi::LICENSE_REQUIRED => Err(Error::LicenseRequired),
        ffi::IO_ERROR => Err(Error::Io),
        ffi::INVALID_BINARY => Err(Error::InvalidBinary),
        ffi::ANALYSIS_REQUIRED => Err(Error::AnalysisRequired),
        ffi::FUNCTION_UNAVAILABLE => Err(Error::FunctionUnavailable),
        ffi::PERMISSION_DENIED => Err(Error::PermissionDenied),
        ffi::UNSUPPORTED => Err(Error::Unsupported),
        ffi::SUPERVISOR_UNAVAILABLE => Err(Error::SupervisorUnavailable),
        _ => Err(Error::BackendUnavailable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analysis_options_to_raw_maps_all_flags() {
        let raw_default = AnalysisOptions::default().to_raw();
        assert_eq!(raw_default.threads, 4);
        assert_eq!(raw_default.max_functions, 0);
        assert_eq!(raw_default.timeout_secs, 0);
        assert_eq!(
            raw_default.flags,
            ffi::ANALYSIS_DISCOVER_CALLS
                | ffi::ANALYSIS_CONTROL_FLOW
                | ffi::ANALYSIS_REFERENCES
                | ffi::ANALYSIS_STRINGS
                | ffi::ANALYSIS_POINTER_SCAN
                | ffi::ANALYSIS_PARSE_UNWIND_INFO
                | ffi::ANALYSIS_DEMANGLE_SYMBOLS
        );

        let raw_fast = AnalysisOptions {
            threads: 8,
            max_functions: 500,
            timeout_secs: 30,
            discover_calls: false,
            control_flow: false,
            references: false,
            strings: false,
            pointer_scan: false,
            parse_unwind_info: false,
            demangle_symbols: false,
            fast_function_sizing: true,
        }
        .to_raw();
        assert_eq!(raw_fast.threads, 8);
        assert_eq!(raw_fast.max_functions, 500);
        assert_eq!(raw_fast.timeout_secs, 30);
        assert_eq!(raw_fast.flags, ffi::ANALYSIS_FAST_FUNCTION_SIZING);
    }

    #[test]
    fn il_tier_to_raw_maps_all_variants() {
        assert_eq!(ILTier::Low.to_raw(), ffi::IL_LOW);
        assert_eq!(ILTier::LowSsa.to_raw(), ffi::IL_LOW_SSA);
        assert_eq!(ILTier::Med.to_raw(), ffi::IL_MED);
        assert_eq!(ILTier::MedSsa.to_raw(), ffi::IL_MED_SSA);
        assert_eq!(ILTier::High.to_raw(), ffi::IL_HIGH);
        assert_eq!(ILTier::HighSsa.to_raw(), ffi::IL_HIGH_SSA);
        assert_eq!(ILTier::PseudoC.to_raw(), ffi::IL_PSEUDO_C);
        assert_eq!(ILTier::PseudoCpp.to_raw(), ffi::IL_PSEUDO_CPP);
        assert_eq!(ILTier::PseudoRust.to_raw(), ffi::IL_PSEUDO_RUST);
        assert_eq!(ILTier::SemanticSsa.to_raw(), ffi::IL_SEMANTIC_SSA);
    }

    #[test]
    fn check_maps_every_ffi_status_code() {
        assert_eq!(check(ffi::OK), Ok(()));
        assert_eq!(check(ffi::INVALID_ARGUMENT), Err(Error::InvalidRequest));
        assert_eq!(check(ffi::LICENSE_REQUIRED), Err(Error::LicenseRequired));
        assert_eq!(check(ffi::IO_ERROR), Err(Error::Io));
        assert_eq!(check(ffi::INVALID_BINARY), Err(Error::InvalidBinary));
        assert_eq!(check(ffi::ANALYSIS_REQUIRED), Err(Error::AnalysisRequired));
        assert_eq!(
            check(ffi::FUNCTION_UNAVAILABLE),
            Err(Error::FunctionUnavailable)
        );
        assert_eq!(check(ffi::PERMISSION_DENIED), Err(Error::PermissionDenied));
        assert_eq!(check(ffi::UNSUPPORTED), Err(Error::Unsupported));
        assert_eq!(
            check(ffi::SUPERVISOR_UNAVAILABLE),
            Err(Error::SupervisorUnavailable)
        );
        assert_eq!(check(ffi::BACKEND_ERROR), Err(Error::BackendUnavailable));
        assert_eq!(check(999), Err(Error::BackendUnavailable));
    }
}

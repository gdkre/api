//! Flat-slab C ABI (`ABI_VERSION = 2`) shared with `gdk_backend`.
//!
//! All text is UTF-8 without a terminator. Slab handles own one contiguous
//! arena buffer and release it in a single `*_free` call. No Rust layouts,
//! trait objects, allocators, or unwinds cross this boundary.
use std::ffi::c_void;

/// Increment when changing an existing signature or record layout.
pub const ABI_VERSION: u32 = 2;

pub type Status = u32;
pub const OK: Status = 0;
pub const INVALID_ARGUMENT: Status = 1;
pub const LICENSE_REQUIRED: Status = 2;
pub const IO_ERROR: Status = 3;
pub const INVALID_BINARY: Status = 4;
pub const ANALYSIS_REQUIRED: Status = 5;
pub const FUNCTION_UNAVAILABLE: Status = 6;
pub const BACKEND_ERROR: Status = 7;
pub const PERMISSION_DENIED: Status = 8;
pub const UNSUPPORTED: Status = 9;
pub const SUPERVISOR_UNAVAILABLE: Status = 10;

/// Version constant for [`PluginHostVTable`].
pub const PLUGIN_HOST_VTABLE_VERSION: u32 = 1;

pub type PluginHostInvokeFn = unsafe extern "C" fn(
    user_data: *mut c_void,
    method: Bytes,
    args_json: Bytes,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> Status;

pub type PluginHostFreeFn = unsafe extern "C" fn(user_data: *mut c_void, data: *mut u8, len: usize);

/// Versioned callback vtable injected by the GDK host into native `cdylib` plugins
/// via `gdk_plugin_init_host_v1`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PluginHostVTable {
    pub abi_version: u32,
    pub user_data: *mut c_void,
    pub invoke: Option<PluginHostInvokeFn>,
    pub free_buffer: Option<PluginHostFreeFn>,
}

// SAFETY: The host guarantees its callback vtable and `user_data` remain valid and
// thread-safe for the loaded lifetime of the plugin DLL.
unsafe impl Send for PluginHostVTable {}
unsafe impl Sync for PluginHostVTable {}

pub type Architecture = u32;
pub const ARCH_UNKNOWN: Architecture = 0;
pub const ARCH_X86: Architecture = 1;
pub const ARCH_X64: Architecture = 2;
pub const ARCH_ARM: Architecture = 3;
pub const ARCH_THUMB: Architecture = 4;
pub const ARCH_ARM64: Architecture = 5;
pub const ARCH_X86_16: Architecture = 6;

pub type ILTierRaw = u32;
pub const IL_LOW: ILTierRaw = 0;
pub const IL_LOW_SSA: ILTierRaw = 1;
pub const IL_MED: ILTierRaw = 2;
pub const IL_MED_SSA: ILTierRaw = 3;
pub const IL_HIGH: ILTierRaw = 4;
pub const IL_HIGH_SSA: ILTierRaw = 5;
pub const IL_PSEUDO_C: ILTierRaw = 6;
pub const IL_SEMANTIC_SSA: ILTierRaw = 7;
pub const IL_PSEUDO_CPP: ILTierRaw = 99;
pub const IL_PSEUDO_RUST: ILTierRaw = 100;

pub const ANALYSIS_DISCOVER_CALLS: u32 = 1 << 0;
pub const ANALYSIS_CONTROL_FLOW: u32 = 1 << 1;
pub const ANALYSIS_REFERENCES: u32 = 1 << 2;
pub const ANALYSIS_STRINGS: u32 = 1 << 3;
pub const ANALYSIS_POINTER_SCAN: u32 = 1 << 4;
pub const ANALYSIS_PARSE_UNWIND_INFO: u32 = 1 << 5;
pub const ANALYSIS_DEMANGLE_SYMBOLS: u32 = 1 << 6;
pub const ANALYSIS_FAST_FUNCTION_SIZING: u32 = 1 << 7;

pub const SECTION_READ: u32 = 1 << 0;
pub const SECTION_WRITE: u32 = 1 << 1;
pub const SECTION_EXECUTE: u32 = 1 << 2;

pub const FUNC_ENTRY_POINT: u32 = 1 << 0;
pub const FUNC_THUNK: u32 = 1 << 1;
pub const FUNC_IMPORT: u32 = 1 << 2;
pub const FUNC_EXPORT: u32 = 1 << 3;
pub const FUNC_LIBRARY: u32 = 1 << 4;
pub const FUNC_CRT: u32 = 1 << 5;

pub const DATA_IMPORT: u32 = 0;
pub const DATA_EXPORT: u32 = 1;
pub const DATA_STRING: u32 = 2;
pub const DATA_POINTER: u32 = 3;
pub const DATA_OTHER: u32 = 4;

pub const XREF_TO: u8 = 0;
pub const XREF_FROM: u8 = 1;

pub const XREF_CALL: u32 = 0;
pub const XREF_JUMP: u32 = 1;
pub const XREF_READ: u32 = 2;
pub const XREF_WRITE: u32 = 3;
pub const XREF_ADDRESS_DATA: u32 = 4;
pub const XREF_UNKNOWN: u32 = 5;

pub const CFG_CALL: u32 = 0;
pub const CFG_FALL_THROUGH: u32 = 1;
pub const CFG_CONDITIONAL_BRANCH: u32 = 2;
pub const CFG_UNCONDITIONAL_BRANCH: u32 = 3;
pub const CFG_INDIRECT_BRANCH: u32 = 4;
pub const CFG_RETURN: u32 = 5;

pub const CPP_XREF_BASE: u32 = 1;
pub const CPP_XREF_DERIVED: u32 = 2;
pub const CPP_XREF_OVERRIDES: u32 = 3;
pub const CPP_XREF_OVERRIDDEN_BY: u32 = 4;

pub const DECOMPILE_STATE_MACHINE_IRREDUCIBLE: u32 = 1 << 0;
pub const DECOMPILE_SHOW_MED_IL_HEADER: u32 = 1 << 1;
pub const DECOMPILE_SHOW_HIGH_IL_VARIABLE_COMMENTS: u32 = 1 << 2;
pub const DECOMPILE_OMIT_DOWNCASTS: u32 = 1 << 3;
pub const DECOMPILE_OMIT_WIDENING_CASTS: u32 = 1 << 4;
pub const DECOMPILE_OMIT_POINTER_CASTS: u32 = 1 << 5;
pub const DECOMPILE_BEAUTIFY: u32 = 1 << 6;
pub const DECOMPILE_CFG_GRAPH: u32 = 1 << 7;
pub const DECOMPILE_RAW_IL: u32 = 1 << 8;

pub type DataDirKindRaw = u32;
pub const DATA_DIR_ROOT: DataDirKindRaw = 0;
pub const DATA_DIR_CONFIG: DataDirKindRaw = 1;
pub const DATA_DIR_PROJECTS: DataDirKindRaw = 2;
pub const DATA_DIR_LICENSES: DataDirKindRaw = 3;
pub const DATA_DIR_PLUGINS: DataDirKindRaw = 4;
pub const DATA_DIR_SYMBOLS: DataDirKindRaw = 5;
pub const DATA_DIR_CACHE: DataDirKindRaw = 6;
pub const DATA_DIR_LOGS: DataDirKindRaw = 7;

#[repr(C)]
pub struct GdkImage {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkSections {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkFunctions {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkDataFindings {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkXrefs {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkDisassembly {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkDecompilation {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkBuffer {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkPluginHost {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkMcpServer {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkAgentRuntime {
    _private: [u8; 0],
}
#[repr(C)]
pub struct GdkCollaborationSession {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bytes {
    pub data: *const u8,
    pub length: usize,
}

impl Bytes {
    pub fn new(bytes: &[u8]) -> Self {
        Self {
            data: bytes.as_ptr(),
            length: bytes.len(),
        }
    }

    pub fn empty() -> Self {
        Self {
            data: std::ptr::null(),
            length: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Span {
    pub offset: u32,
    pub length: u32,
}

impl Span {
    pub fn slice(self, arena: &[u8]) -> &[u8] {
        let start = self.offset as usize;
        let end = start.saturating_add(self.length as usize);
        arena.get(start..end).unwrap_or(&[])
    }

    pub fn str(self, arena: &[u8]) -> &str {
        std::str::from_utf8(self.slice(arena)).unwrap_or("")
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AnalysisOptionsRaw {
    pub threads: u32,
    pub max_functions: u32,
    pub timeout_secs: u64,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ImageSummaryRaw {
    pub image_base: u64,
    pub entry_point: u64,
    pub has_entry_point: u8,
    pub bitness: u8,
    pub architecture: Architecture,
    pub function_count: u64,
    pub section_count: u64,
    pub data_finding_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SectionRecord {
    pub va: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub flags: u32,
    pub name: Span,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SectionsData {
    pub items: *const SectionRecord,
    pub count: usize,
    pub arena: *const u8,
    pub arena_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FunctionRecord {
    pub address: u64,
    pub size: u64,
    pub name: Span,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FunctionsData {
    pub items: *const FunctionRecord,
    pub count: usize,
    pub arena: *const u8,
    pub arena_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DataFindingRecord {
    pub address: u64,
    pub size: u64,
    pub target: u64,
    pub has_target: u8,
    pub kind: u32,
    pub name: Span,
    pub value: Span,
    pub encoding: Span,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DataFindingsData {
    pub items: *const DataFindingRecord,
    pub count: usize,
    pub arena: *const u8,
    pub arena_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct XrefRecord {
    pub source_va: u64,
    pub target_va: u64,
    pub containing_function_va: u64,
    pub has_containing_function: u8,
    pub direction: u8,
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct XrefsData {
    pub items: *const XrefRecord,
    pub count: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct InstructionRecord {
    pub address: u64,
    pub bytes: Span,
    pub mnemonic: Span,
    pub operands: Span,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CfgBlockRecord {
    pub address: u64,
    pub end: u64,
    pub edge_start: u32,
    pub edge_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CfgEdgeRecord {
    pub target: u64,
    pub has_target: u8,
    pub kind: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DisassemblyData {
    pub function_address: u64,
    pub instructions: *const InstructionRecord,
    pub instruction_count: usize,
    pub blocks: *const CfgBlockRecord,
    pub block_count: usize,
    pub edges: *const CfgEdgeRecord,
    pub edge_count: usize,
    pub arena: *const u8,
    pub arena_len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DecompileOptionsRaw {
    pub function_name: Bytes,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CodeLineRecord {
    pub address: u64,
    pub has_address: u8,
    pub token_start: u32,
    pub token_count: u32,
    pub text: Span,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CodeTokenRecord {
    pub kind: u32,
    pub text: Span,
    pub target_address: u64,
    pub has_target_address: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DecompilationData {
    pub lines: *const CodeLineRecord,
    pub line_count: usize,
    pub tokens: *const CodeTokenRecord,
    pub token_count: usize,
    pub signature: Span,
    pub arena: *const u8,
    pub arena_len: usize,
}

/// Explicit version of the optional emitted-type-occurrence sidecar.
pub const TYPE_OCCURRENCE_SIDECAR_VERSION: u32 = 1;
pub const TYPE_OCCURRENCE_TARGET_TYPE: u32 = 1;
pub const TYPE_OCCURRENCE_TARGET_ANONYMOUS: u32 = 2;
pub const TYPE_ROLE_DEFINITION: u32 = 0;
pub const TYPE_ROLE_REFERENCE: u32 = 1;
pub const TYPE_ROLE_BASE: u32 = 2;
pub const TYPE_ROLE_CAST: u32 = 3;
pub const TYPE_ROLE_MEMBER: u32 = 4;
pub const TYPE_ROLE_PARAMETER: u32 = 5;
pub const TYPE_ROLE_RETURN: u32 = 6;
pub const TYPE_ROLE_VARIABLE: u32 = 7;

/// One emitted type occurrence with an exact source span and stable/anonymous identity.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TypeOccurrenceRecord {
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u32,
    pub end_col: u32,
    pub target_kind: u32,
    pub role: u32,
    pub target: Span,
    pub display_name: Span,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TypeOccurrencesData {
    pub version: u32,
    pub _reserved: u32,
    pub occurrences: *const TypeOccurrenceRecord,
    pub occurrence_count: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CppXrefRecord {
    pub subject: Span,
    pub name: Span,
    pub subject_address: u64,
    pub target_address: u64,
    /// 1 = base class, 2 = derived class, 3 = overrides, 4 = overridden by.
    pub kind: u32,
}

/// Machine-level lifting diagnostics captured alongside a [`crate::Decompilation`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiftDiagnostics {
    /// True when every instruction in the lifted graph had full semantic coverage.
    pub complete: bool,
    /// Number of `Unsupported` operations remaining in the lifted machine graph.
    pub unsupported_count: u64,
    /// Validation outcome from machine-graph verification (e.g. `"ok"` or an error summary).
    pub validation_status: String,
    /// Number of basic blocks in the lifted machine graph.
    #[serde(default)]
    pub block_count: u64,
    /// Number of operations in the lifted machine graph.
    #[serde(default)]
    pub operation_count: u64,
    /// Virtual addresses of instructions that emitted `Unsupported` operations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_addresses: Vec<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum VariableAccessKind {
    Declaration,
    Read,
    Write,
    ReadWrite,
    AddressTaken,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VariableSplitOverride {
    pub variable_name: String,
    /// Instruction virtual address where the split takes effect.
    pub split_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VariableMergeOverride {
    pub source_name: String,
    pub target_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallSiteSignatureOverride {
    /// Call instruction virtual address.
    pub call_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calling_convention: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_return: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FunctionDecompileOverrides {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variable_splits: Vec<VariableSplitOverride>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variable_merges: Vec<VariableMergeOverride>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub variable_renames: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub variable_types: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_site_overrides: Vec<CallSiteSignatureOverride>,
}

impl FunctionDecompileOverrides {
    pub fn is_empty(&self) -> bool {
        self.variable_splits.is_empty()
            && self.variable_merges.is_empty()
            && self.variable_renames.is_empty()
            && self.variable_types.is_empty()
            && self.call_site_overrides.is_empty()
    }
}

pub const VAR_ACCESS_DECLARATION: u8 = 0;
pub const VAR_ACCESS_READ: u8 = 1;
pub const VAR_ACCESS_WRITE: u8 = 2;
pub const VAR_ACCESS_READ_WRITE: u8 = 3;
pub const VAR_ACCESS_ADDRESS_TAKEN: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct VariableXrefRecord {
    pub variable_name: Span,
    pub variable_id: u32,
    pub is_parameter: u8,
    pub access_kind: u8,
    pub line: u32,
    pub start_col: u32,
    pub end_col: u32,
    pub address: u64,
    pub has_address: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VariableXrefsData {
    pub xrefs: *const VariableXrefRecord,
    pub xref_count: usize,
}

pub const IL_TOKEN_NONE: u32 = 0;
pub const IL_TOKEN_FUNCTION: u32 = 1;
pub const IL_TOKEN_DATA_SYMBOL: u32 = 2;
pub const IL_TOKEN_STRING_LITERAL: u32 = 3;
pub const IL_TOKEN_BLOCK_LABEL: u32 = 4;
pub const IL_TOKEN_ADDRESS: u32 = 5;
pub const IL_TOKEN_REGISTER: u32 = 6;
pub const IL_TOKEN_LOCAL_VAR: u32 = 7;
pub const IL_TOKEN_SSA_VALUE: u32 = 8;
pub const IL_TOKEN_IMMEDIATE: u32 = 9;
pub const IL_TOKEN_KEYWORD: u32 = 10;
pub const IL_TOKEN_OPERATOR: u32 = 11;
pub const IL_TOKEN_TYPE: u32 = 12;
pub const IL_TOKEN_COMMENT: u32 = 13;
pub const IL_TOKEN_PUNCTUATION: u32 = 14;

pub const IL_TOKEN_FLAG_IS_WRITE: u32 = 1 << 0;
pub const IL_TOKEN_FLAG_IS_DEF: u32 = 1 << 1;
pub const IL_TOKEN_FLAG_HAS_DEF_LINE: u32 = 1 << 2;
pub const IL_TOKEN_FLAG_HAS_TARGET: u32 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IlTokenRecord {
    pub kind: u32,
    pub flags: u32,
    pub text: Span,
    /// Target VA for `Function`, `DataSymbol`, `StringLiteral`, `BlockLabel`, `Address`;
    /// or raw immediate value for `Immediate`.
    pub value: u64,
    /// `block_id` for `BlockLabel`, `var_id` for `LocalVar`, `ssa_id` for `SsaValue`,
    /// or `operand_key` for `Immediate`.
    pub id: u32,
    /// Auxiliary 32-bit field: `def_line` (0-based line index) for `SsaValue`.
    pub aux: u32,
    /// Bit width for `Register` or `Immediate` (0 if unknown/unused).
    pub width: u16,
    pub _pad: u16,
    /// Optional detail string in the arena (`data_type` for `LocalVar`, `preview` for `StringLiteral`).
    pub detail: Span,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IlTokensData {
    pub tokens: *const IlTokenRecord,
    pub token_count: usize,
}

/// Owned structured IL token kind with exact backend metadata.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum IlTokenKind {
    Function {
        addr: u64,
        name: String,
    },
    DataSymbol {
        addr: u64,
        name: String,
    },
    StringLiteral {
        addr: u64,
        preview: String,
    },
    BlockLabel {
        block_id: u32,
        target_va: Option<u64>,
        name: String,
    },
    Address {
        addr: u64,
    },
    Register {
        name: String,
        width: u16,
    },
    LocalVar {
        id: u32,
        name: String,
        data_type: Option<String>,
        is_write: bool,
    },
    SsaValue {
        id: u32,
        def_line: Option<u32>,
        is_def: bool,
    },
    Immediate {
        value: u64,
        width: u16,
        operand_key: u32,
    },
    Keyword,
    Operator,
    Type,
    Comment,
    Punctuation,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CppNavigationData {
    pub token_contexts: *const Span,
    pub token_count: usize,
    pub xrefs: *const CppXrefRecord,
    pub xref_count: usize,
    pub line_address_spans: *const Span,
    pub line_count: usize,
    pub addresses: *const u64,
    pub address_count: usize,
}

pub type ProgressCallback = Option<unsafe extern "C" fn(Bytes, u64, u64, Bytes, *mut c_void)>;

#[cfg(feature = "link-time")]
#[link(name = "gdk_backend.dll", kind = "dylib")]
unsafe extern "C" {
    pub fn gdk_backend_abi_version() -> u32;
    pub fn gdk_backend_initialize() -> Status;
    pub fn gdk_backend_check_license() -> Status;
    pub fn gdk_backend_initialize_license(path: Bytes) -> Status;
    pub fn gdk_backend_set_host_license(license: Bytes) -> Status;
    pub fn gdk_backend_initialize_license_from_env() -> Status;
    pub fn gdk_backend_import_license(path: Bytes) -> Status;
    pub fn gdk_backend_load_cached_license() -> Status;
    pub fn gdk_backend_license_info(out_buffer: *mut *mut GdkBuffer) -> Status;

    pub fn gdk_backend_ensure_data_layout() -> Status;
    pub fn gdk_backend_get_data_dir(
        kind: DataDirKindRaw,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_backend_set_data_dir(path: Bytes, out_buffer: *mut *mut GdkBuffer) -> Status;
    pub fn gdk_backend_configure(config_json: Bytes) -> Status;
    pub fn gdk_backend_get_config(out_buffer: *mut *mut GdkBuffer) -> Status;

    pub fn gdk_image_open(path: Bytes, out_image: *mut *mut GdkImage) -> Status;
    pub fn gdk_image_from_memory(bytes: Bytes, out_image: *mut *mut GdkImage) -> Status;
    pub fn gdk_image_free(image: *mut GdkImage);
    pub fn gdk_image_analyze(
        image: *mut GdkImage,
        options: *const AnalysisOptionsRaw,
        progress: ProgressCallback,
        progress_context: *mut c_void,
    ) -> Status;
    pub fn gdk_image_summary(image: *const GdkImage, out_summary: *mut ImageSummaryRaw) -> Status;

    pub fn gdk_image_sections(
        image: *const GdkImage,
        out_sections: *mut *mut GdkSections,
    ) -> Status;
    pub fn gdk_sections_data(sections: *const GdkSections) -> SectionsData;
    pub fn gdk_sections_free(sections: *mut GdkSections);

    pub fn gdk_image_functions(
        image: *const GdkImage,
        out_functions: *mut *mut GdkFunctions,
    ) -> Status;
    pub fn gdk_functions_data(functions: *const GdkFunctions) -> FunctionsData;
    pub fn gdk_functions_free(functions: *mut GdkFunctions);

    pub fn gdk_image_data_findings(
        image: *const GdkImage,
        out_findings: *mut *mut GdkDataFindings,
    ) -> Status;
    pub fn gdk_data_findings_data(findings: *const GdkDataFindings) -> DataFindingsData;
    pub fn gdk_data_findings_free(findings: *mut GdkDataFindings);
    pub fn gdk_image_regenerate_strings(image: *mut GdkImage, out_count: *mut u64) -> Status;

    pub fn gdk_image_xrefs(
        image: *const GdkImage,
        address: u64,
        limit: u32,
        out_xrefs: *mut *mut GdkXrefs,
    ) -> Status;
    pub fn gdk_xrefs_data(xrefs: *const GdkXrefs) -> XrefsData;
    pub fn gdk_xrefs_free(xrefs: *mut GdkXrefs);

    pub fn gdk_image_disassemble_function(
        image: *const GdkImage,
        address: u64,
        out_disasm: *mut *mut GdkDisassembly,
    ) -> Status;
    pub fn gdk_disassembly_data(disasm: *const GdkDisassembly) -> DisassemblyData;
    pub fn gdk_disassembly_free(disasm: *mut GdkDisassembly);

    pub fn gdk_image_decompile_function(
        image: *const GdkImage,
        address: u64,
        tier: ILTierRaw,
        options: *const DecompileOptionsRaw,
        out_decomp: *mut *mut GdkDecompilation,
    ) -> Status;
    pub fn gdk_decompilation_data(decomp: *const GdkDecompilation) -> DecompilationData;
    pub fn gdk_decompilation_cpp_navigation(decomp: *const GdkDecompilation) -> CppNavigationData;
    pub fn gdk_decompilation_variable_xrefs(decomp: *const GdkDecompilation) -> VariableXrefsData;
    pub fn gdk_decompilation_il_tokens(decomp: *const GdkDecompilation) -> IlTokensData;
    pub fn gdk_decompilation_type_occurrences(
        decomp: *const GdkDecompilation,
    ) -> TypeOccurrencesData;
    pub fn gdk_decompilation_anonymous_types_json(
        decomp: *const GdkDecompilation,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_decompilation_diagnostics(
        decomp: *const GdkDecompilation,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_decompilation_free(decomp: *mut GdkDecompilation);
    pub fn gdk_image_set_function_overrides(
        image: *mut GdkImage,
        func_address: u64,
        overrides_json: Bytes,
    ) -> Status;
    pub fn gdk_image_set_type_definitions(
        image: *mut GdkImage,
        update_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_promote_anonymous_type(
        image: *mut GdkImage,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_demangle(name: Bytes, out_buffer: *mut *mut GdkBuffer) -> Status;
    pub fn gdk_buffer_data(buffer: *const GdkBuffer) -> Bytes;
    pub fn gdk_buffer_free(buffer: *mut GdkBuffer);

    pub fn gdk_plugin_host_new(
        search_dirs_json: Bytes,
        state_dir: Bytes,
        out_host: *mut *mut GdkPluginHost,
    ) -> Status;
    pub fn gdk_plugin_host_free(host: *mut GdkPluginHost);
    pub fn gdk_plugin_host_discover(
        host: *mut GdkPluginHost,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_load_dir(
        host: *mut GdkPluginHost,
        dir: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_load_manifest(
        host: *mut GdkPluginHost,
        path: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_load_bytes(
        host: *mut GdkPluginHost,
        manifest_json: Bytes,
        payload: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_call(
        host: *mut GdkPluginHost,
        plugin_id: Bytes,
        function_name: Bytes,
        args_json: Bytes,
        context_json: Bytes,
        image: *const GdkImage,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_dispatch(
        host: *mut GdkPluginHost,
        plugin_id: Bytes,
        invocation_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_unload(
        host: *mut GdkPluginHost,
        plugin_id: Bytes,
        context_json: Bytes,
    ) -> Status;
    pub fn gdk_plugin_host_state(
        host: *mut GdkPluginHost,
        plugin_id: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_mcp_server_new(settings_json: Bytes, out_server: *mut *mut GdkMcpServer) -> Status;
    pub fn gdk_mcp_server_free(server: *mut GdkMcpServer);
    pub fn gdk_mcp_server_start(server: *mut GdkMcpServer) -> Status;
    pub fn gdk_mcp_server_stop(server: *mut GdkMcpServer) -> Status;
    pub fn gdk_mcp_server_update_settings(
        server: *mut GdkMcpServer,
        settings_json: Bytes,
    ) -> Status;
    pub fn gdk_mcp_server_attach_plugin_host(
        server: *mut GdkMcpServer,
        plugin_host: *mut GdkPluginHost,
    ) -> Status;
    pub fn gdk_mcp_server_set_workspace(
        server: *mut GdkMcpServer,
        image: *const GdkImage,
        annotations_json: Bytes,
    ) -> Status;
    pub fn gdk_mcp_server_register_workspace_image(
        server: *mut GdkMcpServer,
        image: *const GdkImage,
        out_binary_id: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_mcp_server_unregister_workspace_image(
        server: *mut GdkMcpServer,
        binary_id: Bytes,
    ) -> Status;
    pub fn gdk_mcp_server_status(
        server: *mut GdkMcpServer,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_mcp_server_tools(
        server: *mut GdkMcpServer,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_mcp_server_call_log(
        server: *mut GdkMcpServer,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_mcp_server_call_tool(
        server: *mut GdkMcpServer,
        name: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_agent_runtime_new(
        config_json: Bytes,
        out_runtime: *mut *mut GdkAgentRuntime,
    ) -> Status;
    pub fn gdk_agent_runtime_free(runtime: *mut GdkAgentRuntime);
    pub fn gdk_agent_attach_mcp_server(
        runtime: *mut GdkAgentRuntime,
        server: *mut GdkMcpServer,
    ) -> Status;
    pub fn gdk_agent_set_workspace(
        runtime: *mut GdkAgentRuntime,
        image: *const GdkImage,
        annotations_json: Bytes,
    ) -> Status;
    pub fn gdk_agent_get_preferences(
        runtime: *mut GdkAgentRuntime,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_update_preferences(
        runtime: *mut GdkAgentRuntime,
        update_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_list_threads(
        runtime: *mut GdkAgentRuntime,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_list_jobs(
        runtime: *mut GdkAgentRuntime,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_launch_thread(
        runtime: *mut GdkAgentRuntime,
        options_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_send_prompt(
        runtime: *mut GdkAgentRuntime,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_thread_control(runtime: *mut GdkAgentRuntime, request_json: Bytes) -> Status;
    pub fn gdk_agent_poll_events(
        runtime: *mut GdkAgentRuntime,
        after_seq: u64,
        limit: u32,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_agent_review_call(
        runtime: *mut GdkAgentRuntime,
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_swarm_launch(
        runtime: *mut GdkAgentRuntime,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_list_runs(
        runtime: *mut GdkAgentRuntime,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_get_run(
        runtime: *mut GdkAgentRuntime,
        swarm_id: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_cancel(
        runtime: *mut GdkAgentRuntime,
        swarm_id: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_list_conflicts(
        runtime: *mut GdkAgentRuntime,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_resolve_conflict(
        runtime: *mut GdkAgentRuntime,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_decide_edits(
        runtime: *mut GdkAgentRuntime,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_swarm_list_patches(
        runtime: *mut GdkAgentRuntime,
        swarm_id: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_collaboration_session_new(
        config_json: Bytes,
        out_session: *mut *mut GdkCollaborationSession,
    ) -> Status;
    pub fn gdk_collaboration_session_free(session: *mut GdkCollaborationSession);
    pub fn gdk_collaboration_status(
        session: *mut GdkCollaborationSession,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_collaboration_publish_edit(
        session: *mut GdkCollaborationSession,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_collaboration_poll_events(
        session: *mut GdkCollaborationSession,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_collaboration_push_presence(
        session: *mut GdkCollaborationSession,
        presence_json: Bytes,
    ) -> Status;
    pub fn gdk_collaboration_timeline(
        session: *mut GdkCollaborationSession,
        limit: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_collaboration_revert_operation(
        session: *mut GdkCollaborationSession,
        operation_id: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_runtime_call(
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_runtime_read_memory(
        pid: u32,
        address: u64,
        size: usize,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_image_apply_external_symbols(
        image: *mut GdkImage,
        batch_json: Bytes,
        options_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_revert_external_symbols(
        image: *mut GdkImage,
        provider_id: Bytes,
        affected_rvas_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_workspace_apply_external_symbols(
        binary_id: Bytes,
        batch_json: Bytes,
        options_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_workspace_revert_external_symbols(
        binary_id: Bytes,
        provider_id: Bytes,
        affected_rvas_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;

    pub fn gdk_workspace_call(
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_managed_call(
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_patch_call(
        image: *mut GdkImage,
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_analyze_raw(
        image: *mut GdkImage,
        raw_config_json: Bytes,
        options: *const AnalysisOptionsRaw,
        progress: ProgressCallback,
        progress_context: *mut c_void,
    ) -> Status;
    pub fn gdk_image_rebase(image: *mut GdkImage, new_base: u64) -> Status;
    pub fn gdk_image_upsert_segment(image: *mut GdkImage, segment_json: Bytes) -> Status;
    pub fn gdk_image_remove_segment(image: *mut GdkImage, va: u64) -> Status;
    pub fn gdk_image_disassemble_range(
        image: *const GdkImage,
        address: u64,
        max_bytes: usize,
        max_instructions: usize,
        out_disasm: *mut *mut GdkDisassembly,
    ) -> Status;
    pub fn gdk_image_define_function(
        image: *mut GdkImage,
        address: u64,
        explicit_end: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_undefine_function(
        image: *mut GdkImage,
        address: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_resize_function(
        image: *mut GdkImage,
        func_address: u64,
        new_end: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_split_function(
        image: *mut GdkImage,
        func_address: u64,
        split_address: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_reanalyze_function(
        image: *mut GdkImage,
        address: u64,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_set_entry_point(image: *mut GdkImage, va: u64) -> Status;
    pub fn gdk_image_get_overrides(
        image: *const GdkImage,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_set_overrides(image: *mut GdkImage, overrides_json: Bytes) -> Status;
    pub fn gdk_image_regenerate_strings_with_options(
        image: *mut GdkImage,
        options_json: Bytes,
        out_count: *mut u64,
    ) -> Status;
    pub fn gdk_image_list_external_symbol_layers(
        image: *const GdkImage,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_set_external_symbol_layer_enabled(
        image: *mut GdkImage,
        provider_id: Bytes,
        enabled: u8,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_list_architectures(out_buffer: *mut *mut GdkBuffer) -> Status;
    pub fn gdk_image_diff(
        primary: *const GdkImage,
        secondary: *const GdkImage,
        options_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_diff_function_cfg(
        primary: *const GdkImage,
        primary_addr: u64,
        has_primary: bool,
        secondary: *const GdkImage,
        secondary_addr: u64,
        has_secondary: bool,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_diff_call(
        method: Bytes,
        args_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_signatures_op(
        image: *const GdkImage,
        request_json: Bytes,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_image_analyze_sections(
        image: *mut GdkImage,
        sections_json: Bytes,
        options: *const AnalysisOptionsRaw,
        progress: ProgressCallback,
        progress_context: *mut c_void,
    ) -> Status;
    pub fn gdk_image_analyze_section(
        image: *mut GdkImage,
        section_json: Bytes,
        options: *const AnalysisOptionsRaw,
        progress: ProgressCallback,
        progress_context: *mut c_void,
    ) -> Status;
    pub fn gdk_image_high_il_snapshot(
        image: *const GdkImage,
        address: u64,
        options: *const DecompileOptionsRaw,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
    pub fn gdk_plugin_host_dispatch_on_image(
        host: *mut GdkPluginHost,
        plugin_id: Bytes,
        invocation_json: Bytes,
        image: *const GdkImage,
        out_buffer: *mut *mut GdkBuffer,
    ) -> Status;
}

/// Forward host license bytes into the loaded `gdk_backend` library.
///
/// # Safety
///
/// `license.data` must either be null (when `license.length == 0`) or point to
/// `license.length` valid, readable bytes for the duration of this call.
#[cfg(any(feature = "native", feature = "link-time"))]
pub unsafe fn set_host_license(license: Bytes) -> Status {
    match crate::loader::load_default() {
        Ok(vt) => unsafe { (vt.set_host_license)(license) },
        Err(_) => BACKEND_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_slice_and_str_handle_valid_oob_overflow_and_invalid_utf8() {
        let arena = b"hello\xffworld";
        assert_eq!(
            Span {
                offset: 0,
                length: 5
            }
            .slice(arena),
            b"hello"
        );
        assert_eq!(
            Span {
                offset: 0,
                length: 5
            }
            .str(arena),
            "hello"
        );

        // Out-of-bounds returns empty slice/str without panicking.
        assert_eq!(
            Span {
                offset: 8,
                length: 10
            }
            .slice(arena),
            b""
        );
        assert_eq!(
            Span {
                offset: 100,
                length: 1
            }
            .str(arena),
            ""
        );

        // Saturating overflow returns empty slice/str without panicking.
        assert_eq!(
            Span {
                offset: u32::MAX,
                length: u32::MAX,
            }
            .slice(arena),
            b""
        );

        // Invalid UTF-8 bytes remain accessible via slice() and yield "" via str().
        let bad = Span {
            offset: 5,
            length: 1,
        };
        assert_eq!(bad.slice(arena), &[0xff]);
        assert_eq!(bad.str(arena), "");
    }
}

//! Plugin-agnostic external symbol, struct, namespace, and C++ class hierarchy ingestion API.
//!
//! Exposed through `gdk-api` ([`crate::Image::apply_external_symbols`],
//! [`crate::Image::revert_external_symbols`], [`crate::Engine::symbols`]) and
//! re-exported by `gdk-plugin-api` so plugins can push and revert typed metadata
//! without the core engine knowing anything about a specific runtime or language.

#[cfg(any(feature = "native", feature = "link-time"))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[cfg(any(feature = "native", feature = "link-time"))]
use crate::image::check;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::loader::BackendVTable;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::{Error, Result, ffi};

fn default_true() -> bool {
    true
}

fn default_pointer_width() -> u32 {
    8
}

/// Typed function parameter for an [`ExternalFunctionSymbol`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalFunctionParam {
    pub name: String,
    pub c_type: String,
}

/// External function symbol pushed by a plugin or symbol provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalFunctionSymbol {
    pub rva: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<ExternalFunctionParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub seed_function: bool,
}

/// Classification of an [`ExternalGlobalSymbol`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ExternalGlobalKind {
    #[default]
    Data,
    TypeInfo,
    MethodInfo,
    StringLiteral,
    Other,
}

/// External global data symbol pushed by a plugin or symbol provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalGlobalSymbol {
    pub rva: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_type: Option<String>,
    #[serde(default)]
    pub kind: ExternalGlobalKind,
}

/// Placement of an [`ExternalComment`] relative to its target address.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum CommentPlacement {
    #[default]
    Above,
    Inline,
    Below,
}

impl CommentPlacement {
    /// Canonical lowercase key used in deterministic comment target IDs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Above => "above",
            Self::Inline => "inline",
            Self::Below => "below",
        }
    }
}

/// Address-anchored comment pushed by an external provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalComment {
    pub rva: u64,
    #[serde(default)]
    pub placement: CommentPlacement,
    pub text: String,
}

/// Field definition within an [`ExternalStructDef`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalStructField {
    pub name: String,
    pub offset: u32,
    pub size: u32,
    pub data_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referenced_class_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_type: Option<String>,
}

/// Struct or class layout definition pushed by an external provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalStructDef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub size: u32,
    #[serde(default)]
    pub fields: Vec<ExternalStructField>,
}

/// Member or inheritance access specifier for [`ExternalBaseClass`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub enum ExternalAccessSpecifier {
    #[default]
    Public,
    Protected,
    Private,
}

/// Base class or interface relationship in [`ExternalClassMetadata`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalBaseClass {
    pub name: String,
    #[serde(default)]
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<ExternalAccessSpecifier>,
    #[serde(default)]
    pub is_virtual: bool,
    #[serde(default = "default_true")]
    pub is_direct: bool,
}

/// Virtual method table slot in [`ExternalClassMetadata`] or [`ExternalVtableMetadata`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalVtableSlot {
    pub slot_index: u32,
    pub target_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default)]
    pub is_purecall: bool,
    #[serde(default)]
    pub this_adjustment: i64,
}

/// Virtual method table descriptor in [`ExternalClassMetadata`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalVtableMetadata {
    pub address: u64,
    #[serde(default)]
    pub this_offset: u64,
    #[serde(default)]
    pub slots: Vec<ExternalVtableSlot>,
}

/// Plugin-agnostic class/interface hierarchy and vtable metadata ingested into
/// the engine's `ClassHierarchyGraph`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalClassMetadata {
    pub qualified_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub is_class: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub base_classes: Vec<ExternalBaseClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtable_slots: Vec<ExternalVtableSlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<ExternalVtableMetadata>,
}

/// Optional plugin-registered allocator, deallocator, and flattened constructor
/// matching hints used by C++ recovery (replacing runtime-specific hardcoded names).
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalAllocatorHint {
    /// Exact or suffix-matched allocator symbol names (case-insensitive), e.g. `"my_runtime_alloc"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocator_symbols: Vec<String>,
    /// Exact or suffix-matched deallocator symbol names (case-insensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deallocator_symbols: Vec<String>,
    /// Flattened constructor symbol suffixes, e.g. `"__ctor"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ctor_suffixes: Vec<String>,
    /// Optional flattened namespace separator to rewrite to `::` when matching `ctor_suffixes`, e.g. `"_"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_separator: Option<String>,
}

/// Provider-tagged batch of external symbols, types, comments, namespaces,
/// class hierarchy metadata, and allocator hints.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalSymbolBatch {
    /// Unique provider identifier (e.g. `"example.dissector"`). Never hardcoded in the backend.
    pub provider_id: String,
    #[serde(default = "default_pointer_width")]
    pub pointer_width: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<ExternalFunctionSymbol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<ExternalGlobalSymbol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub comments: Vec<ExternalComment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structs: Vec<ExternalStructDef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_hierarchy: Vec<ExternalClassMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocator_hints: Vec<ExternalAllocatorHint>,
}

/// Options controlling which categories of an [`ExternalSymbolBatch`] are applied.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApplySymbolsOptions {
    #[serde(default = "default_true")]
    pub functions: bool,
    #[serde(default = "default_true")]
    pub globals: bool,
    #[serde(default = "default_true")]
    pub comments: bool,
    #[serde(default = "default_true")]
    pub structs: bool,
    #[serde(default = "default_true")]
    pub namespaces: bool,
    #[serde(default = "default_true")]
    pub class_hierarchy: bool,
    #[serde(default = "default_true")]
    pub allocator_hints: bool,
    /// Optional path to the on-disk binary for seeding undiscovered function layout entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
}

impl Default for ApplySymbolsOptions {
    fn default() -> Self {
        Self {
            functions: true,
            globals: true,
            comments: true,
            structs: true,
            namespaces: true,
            class_hierarchy: true,
            allocator_hints: true,
            binary_path: None,
        }
    }
}

/// Summary report returned after applying an [`ExternalSymbolBatch`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApplySymbolsReport {
    pub provider_id: String,
    pub applied_functions: usize,
    pub seeded_functions: usize,
    pub applied_signatures: usize,
    pub applied_globals: usize,
    pub applied_comments: usize,
    pub applied_structs: usize,
    pub applied_namespaces: usize,
    pub applied_classes: usize,
    pub applied_allocator_hints: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidated_rvas: Vec<u64>,
}

/// Summary report returned after reverting external symbols for a provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RevertSymbolsReport {
    pub provider_id: String,
    pub reverted_edits: usize,
    pub removed_symbols: usize,
    pub removed_types: usize,
    pub removed_structs: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invalidated_rvas: Vec<u64>,
}

/// Typed client for workspace-scoped external symbol ingestion backed by `gdk_backend`.
#[cfg(any(feature = "native", feature = "link-time"))]
#[derive(Clone, Copy)]
pub struct SymbolsClient {
    vtable: &'static BackendVTable,
}

#[cfg(any(feature = "native", feature = "link-time"))]
impl SymbolsClient {
    pub(crate) const fn new(vtable: &'static BackendVTable) -> Self {
        Self { vtable }
    }

    fn decode_buffer<T: DeserializeOwned>(&self, buf: *mut ffi::GdkBuffer) -> Result<T> {
        let bytes = unsafe { (self.vtable.buffer_data)(buf) };
        let slice = if bytes.length == 0 || bytes.data.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(bytes.data, bytes.length) }
        };
        let parsed = serde_json::from_slice(slice).map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(buf) };
        parsed
    }

    /// Apply a provider-tagged [`ExternalSymbolBatch`] to a workspace binary by ID.
    pub fn apply_external_symbols(
        &self,
        binary_id: &str,
        batch: &ExternalSymbolBatch,
        options: &ApplySymbolsOptions,
    ) -> Result<ApplySymbolsReport> {
        let func = self
            .vtable
            .workspace_apply_external_symbols
            .ok_or(Error::Unsupported)?;
        let batch_bytes = serde_json::to_vec(batch).map_err(|_| Error::InvalidRequest)?;
        let options_bytes = serde_json::to_vec(options).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                ffi::Bytes::new(binary_id.as_bytes()),
                ffi::Bytes::new(&batch_bytes),
                ffi::Bytes::new(&options_bytes),
                &mut out_buf,
            )
        })?;
        if out_buf.is_null() {
            return Err(Error::BackendUnavailable);
        }
        self.decode_buffer(out_buf)
    }

    /// Revert all external symbol edits owned by `provider_id` on a workspace binary.
    pub fn revert_external_symbols(
        &self,
        binary_id: &str,
        provider_id: &str,
        affected_rvas: &[u64],
    ) -> Result<RevertSymbolsReport> {
        let func = self
            .vtable
            .workspace_revert_external_symbols
            .ok_or(Error::Unsupported)?;
        let rvas_bytes = serde_json::to_vec(affected_rvas).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                ffi::Bytes::new(binary_id.as_bytes()),
                ffi::Bytes::new(provider_id.as_bytes()),
                ffi::Bytes::new(&rvas_bytes),
                &mut out_buf,
            )
        })?;
        if out_buf.is_null() {
            return Err(Error::BackendUnavailable);
        }
        self.decode_buffer(out_buf)
    }
}

/// Returns `true` if `name` is a standard C library, C/C++ runtime (CRT),
/// compiler helper, or C++ standard library (`std::`) symbol.
#[must_use]
pub fn is_crt_or_stdlib_symbol_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Strip common thunk / import / linkage prefixes before classifying.
    let mut base = trimmed;
    for prefix in ["__imp_", "_imp_", "j_", "thunk_"] {
        if let Some(rest) = base.strip_prefix(prefix) {
            base = rest;
        }
    }
    // Strip module qualifier (e.g. `ucrtbase.dll!memcpy` -> `memcpy`).
    if let Some((_, rhs)) = base.rsplit_once('!') {
        base = rhs;
    }
    // Strip leading template/return decorators or whitespace.
    let base = base.trim();

    // C++ standard library namespaces & MSVC mangled std:: symbols.
    if base.starts_with("std::")
        || base.starts_with("_std::")
        || base.contains(" std::")
        || base.starts_with("?@std@@")
        || (base.starts_with('?') && base.contains("@std@@"))
        || base.starts_with("_ZNSt")
        || base.starts_with("_ZNKSt")
        || base.starts_with("_ZSt")
    {
        return true;
    }

    // MSVC / MinGW / glibc / Itanium ABI runtime prefixes.
    const RUNTIME_PREFIXES: &[&str] = &[
        "__scrt_",
        "__std_",
        "__crt_",
        "_crt_",
        "__acrt_",
        "__vcrt_",
        "_CRT_",
        "__Cxx",
        "_Cxx",
        "__GSHandlerCheck",
        "__security_",
        "__chkstk",
        "_chkstk",
        "__alloca_probe",
        "__report_",
        "__fastfail",
        "__raise_securityfailure",
        "__isa_available",
        "__local_stdio_",
        "__stdio_common_",
        "__p___",
        "__p__commode",
        "__p__fmode",
        "_Init_thread_",
        "_RTC_",
        "__RTC_",
        "_initterm",
        "_onexit",
        "_register_onexit",
        "_execute_onexit",
        "_initialize_onexit",
        "_configure_narrow_argv",
        "_configure_wide_argv",
        "_initialize_narrow_environment",
        "_initialize_wide_environment",
        "_get_initial_narrow_environment",
        "_get_initial_wide_environment",
        "_set_app_type",
        "_set_fmode",
        "_set_new_mode",
        "_invalid_parameter",
        "_purecall",
        "_errno",
        "__doserrno",
        "__cxa_",
        "__gxx_",
        "__libc_",
        "__gnu_",
        "__stack_chk_",
        "__asan_",
        "__ubsan_",
        "__tsan_",
        "__msan_",
        "__SEH_",
        "_SEH_",
        "__C_specific_handler",
        "__except_handler",
        "__FrameHandler",
        "__DestructExceptionObject",
        "__RTDynamicCast",
        "__RTtypeid",
        "__RTCastToVoid",
        "__unDName",
        "__telemetry_",
        "__tailMerge_",
        "__delayLoadHelper",
        "__guard_",
        "_guard_",
        "__memcpy_",
        "__memmove_",
        "__memset_",
        "_aligned_malloc",
        "_aligned_free",
        "_aligned_realloc",
        "_strdup",
        "_wcsdup",
        "_stricmp",
        "_strnicmp",
        "_wcsicmp",
        "_wcsnicmp",
        "_vsnprintf",
        "_vsnwprintf",
        "_snprintf",
        "_snwprintf",
        "_beginthread",
        "_endthread",
        "__ftol",
        "__allmul",
        "__alldiv",
        "__allrem",
        "__aulldiv",
        "__aullrem",
        "__allshl",
        "__allshr",
        "__aullshr",
    ];
    if RUNTIME_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return true;
    }

    // Standard C / C++ runtime operators & entry stubs.
    if base.starts_with("operator new")
        || base.starts_with("operator delete")
        || base == "mainCRTStartup"
        || base == "wmainCRTStartup"
        || base == "WinMainCRTStartup"
        || base == "wWinMainCRTStartup"
        || base == "_DllMainCRTStartup"
        || base == "DllMainCRTStartup"
        || base == "_start"
        || base == "__libc_start_main"
        || base == "pre_c_init"
        || base == "pre_cpp_init"
        || base == "post_pgo_init"
    {
        return true;
    }

    // Exact standard C library function names (optionally with a single leading `_`).
    let stripped = base.strip_prefix('_').unwrap_or(base);
    // Strip trailing `(...)` if a signature was passed.
    let ident = stripped.split('(').next().unwrap_or(stripped).trim();
    matches!(
        ident,
        "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "memchr"
            | "malloc"
            | "calloc"
            | "realloc"
            | "free"
            | "strlen"
            | "strnlen"
            | "strcpy"
            | "strncpy"
            | "strcat"
            | "strncat"
            | "strcmp"
            | "strncmp"
            | "strchr"
            | "strrchr"
            | "strstr"
            | "strtok"
            | "strdup"
            | "strerror"
            | "wcslen"
            | "wcsnlen"
            | "wcscpy"
            | "wcsncpy"
            | "wcscat"
            | "wcsncat"
            | "wcscmp"
            | "wcsncmp"
            | "wcschr"
            | "wcsrchr"
            | "wcsstr"
            | "printf"
            | "fprintf"
            | "sprintf"
            | "snprintf"
            | "vprintf"
            | "vfprintf"
            | "vsprintf"
            | "vsnprintf"
            | "scanf"
            | "fscanf"
            | "sscanf"
            | "puts"
            | "fputs"
            | "putchar"
            | "fputc"
            | "getchar"
            | "fgetc"
            | "fgets"
            | "fopen"
            | "fclose"
            | "fread"
            | "fwrite"
            | "fseek"
            | "ftell"
            | "rewind"
            | "fflush"
            | "feof"
            | "ferror"
            | "remove"
            | "rename"
            | "atoi"
            | "atol"
            | "atoll"
            | "atof"
            | "strtol"
            | "strtoul"
            | "strtoll"
            | "strtoull"
            | "strtod"
            | "strtof"
            | "qsort"
            | "bsearch"
            | "abs"
            | "labs"
            | "llabs"
            | "rand"
            | "srand"
            | "exit"
            | "quick_exit"
            | "atexit"
            | "abort"
            | "getenv"
            | "system"
            | "signal"
            | "raise"
            | "setjmp"
            | "longjmp"
            | "time"
            | "clock"
            | "difftime"
            | "mktime"
            | "localtime"
            | "gmtime"
            | "strftime"
            | "sin"
            | "cos"
            | "tan"
            | "asin"
            | "acos"
            | "atan"
            | "atan2"
            | "sinh"
            | "cosh"
            | "tanh"
            | "exp"
            | "log"
            | "log10"
            | "pow"
            | "sqrt"
            | "ceil"
            | "floor"
            | "fabs"
            | "fmod"
            | "sinf"
            | "cosf"
            | "tanf"
            | "asinf"
            | "acosf"
            | "atanf"
            | "atan2f"
            | "expf"
            | "logf"
            | "log10f"
            | "powf"
            | "sqrtf"
            | "ceilf"
            | "floorf"
            | "fabsf"
            | "fmodf"
            | "ldexp"
            | "frexp"
            | "modf"
            | "isalpha"
            | "isdigit"
            | "isalnum"
            | "isspace"
            | "isupper"
            | "islower"
            | "isxdigit"
            | "ispunct"
            | "isprint"
            | "tolower"
            | "toupper"
            | "terminate"
            | "unexpected"
    )
}

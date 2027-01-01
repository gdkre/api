//! Per-binary override data models shared across `gdk-api`, `gdk-backend`, and desktop frontends.

#[cfg(any(feature = "native", feature = "link-time"))]
use crate::ffi;

/// Architecture reported by image summaries and override settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Architecture {
    Unknown,
    X86,
    X64,
    Arm,
    Thumb,
    Arm64,
    X86_16,
}

impl Architecture {
    #[cfg(any(feature = "native", feature = "link-time"))]
    pub(crate) fn from_raw(raw: ffi::Architecture) -> Self {
        match raw {
            ffi::ARCH_X86_16 => Self::X86_16,
            ffi::ARCH_X86 => Self::X86,
            ffi::ARCH_X64 => Self::X64,
            ffi::ARCH_ARM => Self::Arm,
            ffi::ARCH_THUMB => Self::Thumb,
            ffi::ARCH_ARM64 => Self::Arm64,
            _ => Self::Unknown,
        }
    }
}

/// Byte order used when loading raw binaries or overriding an already-loaded binary.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Endianness {
    #[default]
    Little,
    Big,
}

const fn default_true() -> bool {
    true
}

const fn default_min_string_length() -> usize {
    4
}

/// Compiler toolchain hint used by decompilation and signature recovery.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CompilerHint {
    #[default]
    Auto,
    Msvc,
    Gcc,
    Clang,
}

impl CompilerHint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Msvc => "msvc",
            Self::Gcc => "gcc",
            Self::Clang => "clang",
        }
    }
}

/// Platform ABI override used by decompilation and variable/parameter recovery.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AbiOverride {
    #[default]
    Auto,
    Win64,
    SysVAmd64,
    Win32,
    SysVX86,
    Aapcs64,
    Aapcs32Hard,
    Aapcs32Soft,
}

impl AbiOverride {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Win64 => "win64",
            Self::SysVAmd64 => "sysv_amd64",
            Self::Win32 => "win32",
            Self::SysVX86 => "sysv_x86",
            Self::Aapcs64 => "aapcs64",
            Self::Aapcs32Hard => "aapcs32_hard",
            Self::Aapcs32Soft => "aapcs32_soft",
        }
    }
}

/// Default calling convention override used when no explicit function signature is set.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CallingConventionOverride {
    #[default]
    Auto,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
    Vectorcall,
}

impl CallingConventionOverride {
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Cdecl => Some("__cdecl"),
            Self::Stdcall => Some("__stdcall"),
            Self::Fastcall => Some("__fastcall"),
            Self::Thiscall => Some("__thiscall"),
            Self::Vectorcall => Some("__vectorcall"),
        }
    }
}

/// PE/ELF subsystem override for static loader metadata.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemOverride {
    #[default]
    Auto,
    Native,
    WindowsGui,
    WindowsCui,
    PosixCui,
    EfiApplication,
    ElfExec,
    ElfShared,
}

/// Loader and relocation override options for a loaded binary image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoaderOverrides {
    #[serde(default = "default_true")]
    pub apply_base_relocations: bool,
    #[serde(default)]
    pub subsystem: SubsystemOverride,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pie_aslr: Option<bool>,
}

impl Default for LoaderOverrides {
    fn default() -> Self {
        Self {
            apply_base_relocations: true,
            subsystem: SubsystemOverride::Auto,
            pie_aslr: None,
        }
    }
}

/// Per-binary string scanning preferences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StringScanOptions {
    #[serde(default = "default_min_string_length")]
    pub min_length: usize,
    #[serde(default = "default_true")]
    pub ascii: bool,
    #[serde(default = "default_true")]
    pub utf16le: bool,
    #[serde(default)]
    pub utf16be: bool,
    #[serde(default)]
    pub utf8: bool,
}

impl Default for StringScanOptions {
    fn default() -> Self {
        Self {
            min_length: 4,
            ascii: true,
            utf16le: true,
            utf16be: false,
            utf8: false,
        }
    }
}

/// Attached SDK pack or C header type library for a binary.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypeLibraryRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub type_count: usize,
}

/// Metadata summary for one provider-owned external symbol layer attached to an image.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalSymbolLayerInfo {
    pub provider_id: String,
    pub enabled: bool,
    pub function_count: usize,
    pub signature_count: usize,
    pub global_count: usize,
    pub comment_count: usize,
    pub struct_count: usize,
    pub namespace_count: usize,
    pub class_count: usize,
    pub allocator_hint_count: usize,
}

/// Per-binary override configuration persisted and applied to an image.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<Architecture>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitness: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<Endianness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    #[serde(default)]
    pub compiler: CompilerHint,
    #[serde(default)]
    pub abi: AbiOverride,
    #[serde(default)]
    pub calling_convention: CallingConventionOverride,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_path: Option<String>,
    #[serde(default)]
    pub loader: LoaderOverrides,
    #[serde(default)]
    pub string_scan: StringScanOptions,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_libraries: Vec<TypeLibraryRef>,
}

//! Custom architecture registration, disassembler, assembler, and GDK IL lifter contracts.
//!
//! Native (`cdylib`) plugins declare one or more
//! [`ArchitectureManifest`] entries in `plugin.json` and implement the
//! disassembler, assembler, and/or lifter callbacks on [`crate::manifest::NativePlugin`].

use serde::{Deserialize, Serialize};

use crate::il::{IlStorage, LiftedGraph};

/// Byte order for an architecture or memory space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ArchEndian {
    #[default]
    Little,
    Big,
}

/// Supported endianness modes for an architecture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "camelCase")]
pub enum ArchEndianness {
    #[default]
    Little,
    Big,
    BiEndian {
        #[serde(default)]
        default: ArchEndian,
    },
}

impl ArchEndianness {
    /// Default byte order for this architecture.
    pub const fn default_endian(self) -> ArchEndian {
        match self {
            Self::Little => ArchEndian::Little,
            Self::Big => ArchEndian::Big,
            Self::BiEndian { default } => default,
        }
    }

    /// Whether this architecture supports the requested byte order.
    pub const fn supports(self, endian: ArchEndian) -> bool {
        match self {
            Self::Little => matches!(endian, ArchEndian::Little),
            Self::Big => matches!(endian, ArchEndian::Big),
            Self::BiEndian { .. } => true,
        }
    }
}

/// Sub-register alias inside a [`RegisterBankDesc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterAliasDesc {
    pub name: String,
    #[serde(default)]
    pub bit_offset: u32,
    pub width: u16,
}

/// Physical register bank (e.g. `x1` / `ra`, `r0`, `flags`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterBankDesc {
    pub id: String,
    pub bits: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<RegisterAliasDesc>,
}

/// Architectural flag bit/field mapped onto a register bank.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlagDesc {
    pub name: String,
    pub bank: String,
    #[serde(default)]
    pub bit_offset: u32,
    #[serde(default = "default_flag_width")]
    pub width: u16,
}

const fn default_flag_width() -> u16 {
    1
}

/// Addressable memory space (e.g. `"ram"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemorySpaceDesc {
    pub id: String,
    pub address_width: u16,
    #[serde(default = "default_unit_width")]
    pub unit_width: u16,
    #[serde(default)]
    pub endian: ArchEndian,
}

const fn default_unit_width() -> u16 {
    8
}

/// Parameter or return-value storage location in an [`AbiDesc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum AbiLocationDesc {
    Register { storage: IlStorage },
    Stack { offset: i64, width: u16 },
}

/// One piece of an argument or return value in an [`AbiDesc`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AbiPieceDesc {
    pub location: AbiLocationDesc,
    #[serde(default)]
    pub value_bit_offset: u16,
}

/// Stack cleanup responsibility.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum AbiCleanupDesc {
    #[default]
    Caller,
    Callee,
}

/// Variadic argument policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum AbiVariadicDesc {
    #[default]
    Unsupported,
    UnknownTail,
}

/// Exceptional control-flow policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum AbiExceptionalFlowDesc {
    #[default]
    Unknown,
    NoUnwind,
}

/// Calling convention / ABI metadata registered by an architecture plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AbiDesc {
    pub id: String,
    #[serde(default = "default_abi_version")]
    pub version: u32,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub convention_names: Vec<String>,
    pub stack_pointer: IlStorage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_pointer: Option<IlStorage>,
    #[serde(default = "default_stack_space")]
    pub stack_space: String,
    #[serde(default = "default_stack_alignment")]
    pub stack_alignment: u32,
    #[serde(default)]
    pub entry_stack_residue: u32,
    #[serde(default = "default_true")]
    pub stack_grows_down: bool,
    #[serde(default)]
    pub return_address_units: u32,
    #[serde(default)]
    pub shadow_units: u32,
    #[serde(default)]
    pub red_zone_units: u32,
    #[serde(default)]
    pub cleanup: AbiCleanupDesc,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<Vec<AbiPieceDesc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<AbiPieceDesc>,
    #[serde(default)]
    pub stack_argument_start: i64,
    #[serde(default = "default_stack_stride")]
    pub stack_argument_stride: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clobbers: Vec<IlStorage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved: Vec<IlStorage>,
    #[serde(default)]
    pub variadic: AbiVariadicDesc,
    #[serde(default)]
    pub exceptions: AbiExceptionalFlowDesc,
}

const fn default_abi_version() -> u32 {
    1
}
fn default_platform() -> String {
    "generic".into()
}
fn default_stack_space() -> String {
    "ram".into()
}
const fn default_stack_alignment() -> u32 {
    16
}
const fn default_stack_stride() -> u32 {
    8
}
const fn default_true() -> bool {
    true
}

/// Architecture registration contract declared in `plugin.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArchitectureManifest {
    /// Stable namespaced identifier (`namespace:name`, e.g. `"riscv:rv64gc"`).
    pub id: String,
    /// Human-readable display name shown in UI pickers (e.g. `"RISC-V 64"`).
    pub name: String,
    /// Short aliases accepted by CLI/parsers (e.g. `["rv64", "riscv64"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Pointer / architectural word width in bits (e.g. 16, 32, 64).
    pub bitness: u32,
    /// Supported byte orders.
    #[serde(default)]
    pub endianness: ArchEndianness,
    /// Minimum instruction alignment in bytes (e.g. 1, 2, 4).
    #[serde(default = "default_alignment")]
    pub alignment: u32,
    /// Maximum encoded instruction length in bytes.
    #[serde(default = "default_max_insn_len")]
    pub max_instruction_len: u32,
    /// Canonical NOP instruction encoding used for patch padding and NOP-fill.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nop_bytes: Vec<u8>,
    /// Whether this plugin implements the assembler interface for this architecture.
    #[serde(default)]
    pub supports_assembly: bool,
    /// Whether this plugin implements the GDK IL lifter interface for this architecture.
    #[serde(default)]
    pub supports_lifting: bool,
    /// Optional PE COFF `Machine` identifiers handled by this architecture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pe_machines: Vec<u16>,
    /// Optional ELF `e_machine` identifiers handled by this architecture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elf_machines: Vec<u16>,
    /// Register file banks and sub-register aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registers: Vec<RegisterBankDesc>,
    /// Architectural flag definitions mapped onto register banks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<FlagDesc>,
    /// Addressable memory spaces (defaults to a single `"ram"` space if omitted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub memory_spaces: Vec<MemorySpaceDesc>,
    /// Optional calling convention / ABI metadata for variable recovery and decompilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<AbiDesc>,
}

const fn default_alignment() -> u32 {
    1
}
const fn default_max_insn_len() -> u32 {
    16
}

/// Syntax-highlighting token kind for formatted disassembly instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum InsnTokenKind {
    Mnemonic,
    Register,
    Immediate,
    Address,
    Memory,
    Punctuation,
    Symbol,
    Whitespace,
    Comment,
}

/// Single formatted disassembly token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InsnToken {
    pub kind: InsnTokenKind,
    pub text: String,
}

/// Control-flow classification of a decoded instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum InsnFlow {
    #[default]
    Next,
    UnconditionalBranch,
    ConditionalBranch,
    IndirectBranch,
    Call,
    IndirectCall,
    Return,
    Exception,
    Interrupt,
    Stop,
}

/// Structured instruction returned by a plugin disassembler.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecodedInsn {
    pub address: u64,
    pub length: u32,
    pub mnemonic: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operands: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<InsnToken>,
    #[serde(default)]
    pub flow: InsnFlow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_target: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_target: Option<u64>,
    #[serde(default)]
    pub invalid: bool,
    #[serde(default)]
    pub padding: bool,
}

impl DecodedInsn {
    /// Return formatted instruction text, synthesizing `mnemonic operands` if `text` is empty.
    pub fn formatted_text(&self) -> String {
        if !self.text.is_empty() {
            return self.text.clone();
        }
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands.join(", "))
        }
    }
}

/// Disassembly request sent from the GDK host to an architecture plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisasmRequest {
    pub architecture: String,
    pub address: u64,
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instructions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<ArchEndian>,
}

/// Disassembly response returned by an architecture plugin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisasmResponse {
    pub instructions: Vec<DecodedInsn>,
}

/// Assembly request sent from the GDK host to an architecture plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsmRequest {
    pub architecture: String,
    pub address: u64,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<ArchEndian>,
}

/// Assembly response returned by an architecture plugin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AsmResponse {
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<DecodedInsn>,
}

/// IL lifting request sent from the GDK host to an architecture plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiftRequest {
    pub architecture: String,
    pub address: u64,
    pub bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_instructions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endianness: Option<ArchEndian>,
}

/// One decoded instruction paired with its lifted GDK IL graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiftedInsn {
    pub decoded: DecodedInsn,
    pub il: LiftedGraph,
}

/// IL lifting response returned by an architecture plugin.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiftResponse {
    pub instructions: Vec<LiftedInsn>,
}

/// Architecture engine invocation payload carried inside [`crate::manifest::Invocation`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ArchCallRequest {
    Disassemble(DisasmRequest),
    Assemble(AsmRequest),
    Lift(LiftRequest),
}

/// Architecture engine response payload carried inside [`crate::widgets::Output`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ArchCallResponse {
    Disassemble(DisasmResponse),
    Assemble(AsmResponse),
    Lift(LiftResponse),
}

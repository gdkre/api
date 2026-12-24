//! Typed binary patching, live assembly preview, branch inversion, and patch diff history models.

use serde::{Deserialize, Serialize};

/// Category of an interactive binary patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PatchKind {
    RawBytes,
    Assemble,
    InvertBranch,
    NopFill,
}

/// Single disassembled instruction produced when previewing or applying a patch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchedInstruction {
    pub address: u64,
    #[serde(default)]
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    #[serde(default)]
    pub operands: Vec<String>,
}

/// Single recorded byte patch in an image's patch history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchRecord {
    pub id: u64,
    pub va: u64,
    pub file_offset: usize,
    #[serde(default)]
    pub original_bytes: Vec<u8>,
    #[serde(default)]
    pub patched_bytes: Vec<u8>,
    pub label: String,
    pub kind: PatchKind,
    pub enabled: bool,
    pub timestamp_ms: u64,
}

/// Diff entry pairing original and patched bytes and disassembly for a [`PatchRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchDiffEntry {
    pub id: u64,
    pub va: u64,
    pub file_offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
    pub label: String,
    pub kind: PatchKind,
    pub enabled: bool,
    #[serde(default)]
    pub original_bytes: Vec<u8>,
    #[serde(default)]
    pub patched_bytes: Vec<u8>,
    #[serde(default)]
    pub original_asm: Vec<String>,
    #[serde(default)]
    pub patched_asm: Vec<String>,
}

/// Live assembly preview result against a fixed byte budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssemblePatchPreview {
    /// Raw assembled machine code without NOP padding.
    #[serde(default)]
    pub bytes: Vec<u8>,
    /// Final patch bytes padded with architecture NOPs when `!overflow`.
    #[serde(default)]
    pub padded_bytes: Vec<u8>,
    pub encoded_size: usize,
    pub available_size: usize,
    pub overflow: bool,
    pub nop_padding: usize,
    #[serde(default)]
    pub instructions: Vec<PatchedInstruction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Fast conditional branch inversion metadata (e.g. `jne` -> `je`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchInversion {
    pub original_mnemonic: String,
    pub inverted_mnemonic: String,
    #[serde(default)]
    pub original_bytes: Vec<u8>,
    #[serde(default)]
    pub inverted_bytes: Vec<u8>,
    pub inverted_text: String,
}

/// Result returned when applying a patch to an [`crate::Image`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchApplyResult {
    pub record: PatchRecord,
    #[serde(default)]
    pub instructions: Vec<PatchedInstruction>,
}

/// Result returned when toggling or reverting a patch on an [`crate::Image`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchUpdateResult {
    pub record: PatchRecord,
    #[serde(default)]
    pub effective_bytes: Vec<u8>,
    #[serde(default)]
    pub instructions: Vec<PatchedInstruction>,
}

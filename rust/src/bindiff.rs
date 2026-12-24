//! Typed binary diffing & patch diffing models shared across `gdk-api` and `gdk-backend`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    Identical,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryDiffOptions {
    #[serde(default)]
    pub primary_renames: HashMap<u64, String>,
    #[serde(default)]
    pub secondary_renames: HashMap<u64, String>,
    #[serde(default = "default_true")]
    pub enable_il_hashing: bool,
    #[serde(default = "default_max_il_hash_insns")]
    pub max_il_hash_insns: usize,
    #[serde(default = "default_max_il_hash_functions")]
    pub max_il_hash_functions: usize,
    #[serde(default)]
    pub threads: usize,
}

fn default_true() -> bool {
    true
}

fn default_max_il_hash_insns() -> usize {
    256
}

fn default_max_il_hash_functions() -> usize {
    2048
}

impl Default for BinaryDiffOptions {
    fn default() -> Self {
        Self {
            primary_renames: HashMap::new(),
            secondary_renames: HashMap::new(),
            enable_il_hashing: true,
            max_il_hash_insns: default_max_il_hash_insns(),
            max_il_hash_functions: default_max_il_hash_functions(),
            threads: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionDiffMatch {
    pub status: DiffStatus,
    pub similarity: f32,
    pub confidence: f32,
    pub match_algorithm: String,
    pub primary_addr: Option<u64>,
    pub secondary_addr: Option<u64>,
    pub primary_name: Option<String>,
    pub secondary_name: Option<String>,
    pub primary_size: u64,
    pub secondary_size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryDiffReport {
    pub matches: Vec<FunctionDiffMatch>,
    pub identical_count: usize,
    pub modified_count: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub overall_similarity: f32,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CfgBlockDiffStatus {
    Same,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffCfgEdgeKind {
    Call,
    FallThrough,
    ConditionalBranch,
    UnconditionalBranch,
    IndirectBranch,
    Return,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CfgBlockDiffItem {
    pub address: u64,
    pub end: u64,
    pub status: CfgBlockDiffStatus,
    pub matched_peer: Option<u64>,
    pub similarity: f32,
    pub lines: Vec<String>,
    pub edges: Vec<(u64, DiffCfgEdgeKind)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionCfgDiff {
    pub primary_blocks: Vec<CfgBlockDiffItem>,
    pub secondary_blocks: Vec<CfgBlockDiffItem>,
}

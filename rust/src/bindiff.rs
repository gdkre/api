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

/// Optional domain-specific semantic anchor supplied by a plugin for Stage 0 exact
/// locking or Stage 4 ensemble tie-breaking during binary version recovery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRecoveryAnchor {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_address: Option<u64>,
    pub baseline_name: String,
    pub target_address: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_id: String,
    #[serde(default = "default_plugin_anchor_confidence")]
    pub confidence: f32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

const fn default_plugin_anchor_confidence() -> f32 {
    0.98
}

/// Single recovered function name / annotation entry to apply onto a target binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredNameEntry {
    pub target_address: u64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

/// Binary diffing, version snapshot history, and multi-engine function recovery client
/// backed by the native `gdk_diff_call` C ABI entrypoint.
#[cfg(any(feature = "native", feature = "link-time"))]
#[derive(Clone, Copy)]
pub struct DiffClient {
    vtable: &'static crate::loader::BackendVTable,
}

#[cfg(any(feature = "native", feature = "link-time"))]
impl DiffClient {
    pub(crate) const fn new(vtable: &'static crate::loader::BackendVTable) -> Self {
        Self { vtable }
    }

    /// Invoke any `diff.*` RPC method with a JSON argument object and decode the JSON response.
    pub fn call_json(
        &self,
        method: &str,
        args: &serde_json::Value,
    ) -> crate::Result<serde_json::Value> {
        let Some(call_fn) = self.vtable.diff_call else {
            return Err(crate::Error::Unsupported);
        };
        let args_bytes = serde_json::to_vec(args).map_err(|_| crate::Error::InvalidRequest)?;
        let mut buffer = std::ptr::null_mut();
        crate::image::check(unsafe {
            call_fn(
                crate::ffi::Bytes::new(method.as_bytes()),
                crate::ffi::Bytes::new(&args_bytes),
                &mut buffer,
            )
        })?;
        let raw = unsafe {
            let slice = (self.vtable.buffer_data)(buffer);
            let data = if slice.length == 0 || slice.data.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts(slice.data, slice.length).to_vec()
            };
            (self.vtable.buffer_free)(buffer);
            data
        };
        if raw.is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_slice(&raw).map_err(|_| crate::Error::BackendUnavailable)
    }

    /// Compare two binaries (by workspace binaryId, filename, or filesystem path).
    pub fn diff_binaries(&self, request: &serde_json::Value) -> crate::Result<serde_json::Value> {
        self.call_json("diff.binaries", request)
    }

    /// Compare disassembly, CFG, and/or decompiled pseudocode for a matched function pair.
    pub fn diff_function(&self, request: &serde_json::Value) -> crate::Result<serde_json::Value> {
        self.call_json("diff.function", request)
    }

    /// Compare basic-block CFGs for a matched function pair across two binaries.
    pub fn diff_function_cfg(&self, request: &serde_json::Value) -> crate::Result<FunctionCfgDiff> {
        let val = self.call_json("diff.function_cfg", request)?;
        serde_json::from_value(val).map_err(|_| crate::Error::BackendUnavailable)
    }

    /// Align struct field memory displacement accesses across matched method pairs and query
    /// incoming direct caller counts on target methods.
    pub fn align_method_field_accesses(
        &self,
        request: &serde_json::Value,
    ) -> crate::Result<serde_json::Value> {
        self.call_json("diff.align_method_field_accesses", request)
    }

    /// List tracked binary lineages and immutable version snapshots in the active or specified project.
    pub fn list_versions(
        &self,
        project_path: Option<&str>,
        lineage_id: Option<&str>,
    ) -> crate::Result<serde_json::Value> {
        let mut req = serde_json::Map::new();
        if let Some(p) = project_path {
            req.insert(
                "projectPath".to_owned(),
                serde_json::Value::String(p.to_owned()),
            );
        }
        if let Some(l) = lineage_id {
            req.insert(
                "lineageId".to_owned(),
                serde_json::Value::String(l.to_owned()),
            );
        }
        self.call_json("diff.list_versions", &serde_json::Value::Object(req))
    }

    /// Commit an immutable version snapshot for a binary with canonical annotations and signature packs.
    pub fn commit_snapshot(&self, request: &serde_json::Value) -> crate::Result<serde_json::Value> {
        self.call_json("diff.commit_snapshot", request)
    }

    /// Diff annotations and metadata between two committed binary version snapshots.
    pub fn diff_versions(&self, request: &serde_json::Value) -> crate::Result<serde_json::Value> {
        self.call_json("diff.diff_versions", request)
    }

    /// Run the multi-engine function recovery pipeline in dry-run mode (read-only).
    pub fn recover_annotations(
        &self,
        request: &serde_json::Value,
    ) -> crate::Result<serde_json::Value> {
        self.call_json("diff.recover_annotations", request)
    }

    /// Run the multi-engine function recovery pipeline and apply auto-accepted annotations.
    pub fn recover_and_apply(
        &self,
        request: &serde_json::Value,
    ) -> crate::Result<serde_json::Value> {
        self.call_json("diff.recover_and_apply", request)
    }

    /// Apply reviewed/selected recovered function names, comments, and signatures to a target binary.
    pub fn apply_recovered_names(
        &self,
        target_binary_id: Option<&str>,
        entries: &[RecoveredNameEntry],
        project_path: Option<&str>,
        persist_to_project: bool,
    ) -> crate::Result<serde_json::Value> {
        let mut req = serde_json::json!({
            "entries": entries,
            "persistToProject": persist_to_project,
        });
        if let Some(tid) = target_binary_id {
            req["targetBinaryId"] = serde_json::Value::String(tid.to_owned());
        }
        if let Some(p) = project_path {
            req["projectPath"] = serde_json::Value::String(p.to_owned());
        }
        self.call_json("diff.apply_recovered_names", &req)
    }
}

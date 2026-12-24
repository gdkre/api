//! Typed Signature, Fuzzy Hash & YARA management models shared across `gdk-api`,
//! `gdk-backend`, and GDK desktop frontends.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureEngineKind {
    Warp,
    Flirt,
    Fuzzy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignaturePackKind {
    Warp,
    Flirt,
    Fuzzy,
    Yara,
    CryptoBuiltin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureExportFormat {
    Warp,
    FlirtSig,
    FlirtPat,
    FuzzyGdkf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternHitKind {
    Yara,
    CryptoConstant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignaturePackInfo {
    pub pack_id: String,
    pub name: String,
    pub kind: SignaturePackKind,
    pub path: Option<String>,
    pub builtin: bool,
    pub enabled: bool,
    pub function_count: Option<u32>,
    pub details: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignatureAppliedEntry {
    pub function_address: u64,
    pub name: String,
    pub engine: SignatureEngineKind,
    pub pack_id: String,
    pub pack_name: String,
    pub match_guid: Option<String>,
    pub confidence: f32,
    pub auto_applied: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct FuzzyScoreDetail {
    pub jaccard: f32,
    pub cfg_similarity: f32,
    pub call_graph_agreement: f32,
    pub anchor_bonus: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignatureCandidateInfo {
    pub engine: SignatureEngineKind,
    pub name: String,
    pub prototype: Option<String>,
    pub calling_convention: Option<String>,
    pub pack_id: String,
    pub pack_name: String,
    pub match_guid: Option<String>,
    pub score: f32,
    pub fuzzy_breakdown: Option<FuzzyScoreDetail>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignatureCollisionInfo {
    pub function_address: u64,
    pub engine: SignatureEngineKind,
    pub match_guid: Option<String>,
    pub candidates: Vec<SignatureCandidateInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatternHitInfo {
    pub kind: PatternHitKind,
    pub rule_name: String,
    pub pack_id: String,
    pub address: u64,
    pub length: u64,
    pub function_address: Option<u64>,
    pub description: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpServerInfo {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
}

const fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureCatalogItem {
    #[serde(default)]
    pub trust_tier: String,
    pub id: String,
    pub name: String,
    pub kind: SignaturePackKind,
    pub library: String,
    pub version: String,
    pub toolchain: String,
    pub architecture: String,
    pub entry_count: u32,
    pub size_bytes: u64,
    pub description: String,
    pub download_url: String,
    pub filename: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackContentItem {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInspectionInfo {
    pub pack_id: String,
    pub name: String,
    pub kind: SignaturePackKind,
    pub path: Option<String>,
    pub builtin: bool,
    pub enabled: bool,
    pub format_version: Option<String>,
    pub architecture: Option<String>,
    pub toolchain_info: Option<String>,
    pub total_entries: usize,
    pub filtered_entries: usize,
    pub offset: usize,
    pub limit: usize,
    pub entries: Vec<PackContentItem>,
    pub source_preview: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignaturePanelSnapshot {
    pub pack_root: String,
    #[serde(default = "default_true")]
    pub auto_run_exact: bool,
    pub auto_run_fuzzy: bool,
    pub auto_run_yara: bool,
    pub packs: Vec<SignaturePackInfo>,
    #[serde(default)]
    pub catalog: Vec<SignatureCatalogItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<PackInspectionInfo>,
    pub applied: Vec<SignatureAppliedEntry>,
    pub collisions: Vec<SignatureCollisionInfo>,
    pub fuzzy_candidates: BTreeMap<u64, Vec<SignatureCandidateInfo>>,
    pub pattern_hits: Vec<PatternHitInfo>,
    pub last_status: Option<String>,
}

impl Default for SignaturePanelSnapshot {
    fn default() -> Self {
        Self {
            pack_root: String::new(),
            auto_run_exact: true,
            auto_run_fuzzy: false,
            auto_run_yara: false,
            packs: Vec::new(),
            catalog: Vec::new(),
            inspection: None,
            applied: Vec::new(),
            collisions: Vec::new(),
            fuzzy_candidates: BTreeMap::new(),
            pattern_hits: Vec::new(),
            last_status: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignatureApplyItem {
    pub function_address: u64,
    pub name: String,
    pub engine: SignatureEngineKind,
    pub pack_id: String,
    pub pack_name: String,
    pub match_guid: Option<String>,
    pub confidence: f32,
    pub force_override: bool,
}

/// Tagged JSON RPC request dispatched through `gdk_image_signatures_op`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SignatureOpRequest {
    Snapshot {
        pack_root: Option<String>,
        #[serde(default)]
        warp_servers: Vec<WarpServerInfo>,
        #[serde(default)]
        fetch_remote_catalog: bool,
    },
    RunAutoLoad {
        pack_root: Option<String>,
        #[serde(default)]
        warp_servers: Vec<WarpServerInfo>,
        #[serde(default)]
        enable_remote_warp: bool,
    },
    RunWarp {
        pack_root: Option<String>,
        #[serde(default)]
        warp_servers: Vec<WarpServerInfo>,
        #[serde(default)]
        enable_remote_warp: bool,
    },
    RunFlirt {
        pack_root: Option<String>,
    },
    RunFuzzy {
        pack_root: Option<String>,
        top_k: Option<usize>,
        min_score: Option<f32>,
    },
    RunYara {
        pack_root: Option<String>,
    },
    TogglePack {
        pack_root: Option<String>,
        pack_id: String,
        enabled: bool,
    },
    SetAutoRun {
        pack_root: Option<String>,
        #[serde(default = "default_true")]
        auto_run_exact: bool,
        auto_run_fuzzy: bool,
        auto_run_yara: bool,
    },
    ApplySelections {
        pack_root: Option<String>,
        items: Vec<SignatureApplyItem>,
    },
    ExportPack {
        pack_root: Option<String>,
        format: SignatureExportFormat,
        destination: String,
        pack_name: String,
    },
    InspectPack {
        pack_root: Option<String>,
        pack_id: String,
        #[serde(default)]
        query: String,
        #[serde(default)]
        offset: usize,
        #[serde(default)]
        limit: usize,
    },
    DownloadCatalogPack {
        pack_root: Option<String>,
        catalog_id: String,
        #[serde(default)]
        download_url: Option<String>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        kind: Option<SignaturePackKind>,
        #[serde(default)]
        filename: Option<String>,
        #[serde(default)]
        sha256: Option<String>,
        #[serde(default)]
        api_key: Option<String>,
        #[serde(default)]
        warp_servers: Vec<WarpServerInfo>,
        #[serde(default)]
        fetch_remote_catalog: bool,
    },
    TestWarpServer {
        pack_root: Option<String>,
        server: WarpServerInfo,
    },
}

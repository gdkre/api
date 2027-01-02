//! Typed Rust bindings for the licensed GDK backend.
//!
//! Native programs dynamically load `gdk_backend.dll` (`.so` / `.dylib`) at runtime
//! via [`Engine::load`] so open-source builds require no closed-source files at
//! compile time. Backend implementation code is private.
//!
//! ```no_run
//! # #[cfg(feature = "native")]
//! # fn example() -> gdk_api::Result<()> {
//! use gdk_api::Engine;
//! gdk_api::licensing::initialize("license.gdk-license")?;
//! let engine = Engine::load()?;
//! engine.check_license()?;
//! let mut image = engine.open("example.exe")?;
//! image.analyze()?;
//! for function in image.functions()? {
//!     println!("{:#x} {}", function.address, function.name);
//!     for instruction in image.disassemble(function.address)? {
//!         println!("  {:#x}: {instruction}", instruction.address);
//!     }
//! }
//! # Ok(())
//! # }
//! ```
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod agent;
pub mod bindiff;
pub mod collaboration;
pub mod config;
pub mod contracts;
pub mod debugger;
pub mod disassembly;
pub mod ffi;
pub mod function;
pub mod function_list;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod image;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod licensing;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod loader;
pub mod managed;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod mcp;
pub mod overrides;
pub mod patch;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod paths;
#[cfg(any(feature = "native", feature = "link-time"))]
pub mod plugins;
pub mod runtime;
pub mod search;
pub mod signatures;
pub mod symbols;
pub mod workspace;
#[cfg(any(feature = "native", feature = "link-time"))]
pub use agent::{
    AgentEvent, AgentEventBatch, AgentEventEnvelope, AgentPermissionMode, AgentPreferences,
    AgentPreferencesUpdate, AgentPromptAck, AgentPromptRequest, AgentRequestContext,
    AgentReviewError, AgentRuntime, AgentRuntimeConfig, AgentThreadSummary, ProposedEditDecision,
    SwarmApplyPolicy, SwarmBudget, SwarmConflictResolution, SwarmLaunchRequest,
    SwarmPartitionStrategy, SwarmRunHandle, ThreadControlAction, ThreadLaunchOptions,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use bindiff::DiffClient;
pub use bindiff::{
    BinaryDiffOptions, BinaryDiffReport, CfgBlockDiffItem, CfgBlockDiffStatus, DiffCfgEdgeKind,
    DiffStatus, FunctionCfgDiff, FunctionDiffMatch, PluginRecoveryAnchor, RecoveredNameEntry,
};
pub use config::{EngineConfig, StorageMode};
pub use disassembly::Instruction;
pub use ffi::{
    CallSiteSignatureOverride, FunctionDecompileOverrides, IlTokenKind, LiftDiagnostics,
    VariableAccessKind, VariableMergeOverride, VariableSplitOverride,
};
pub use function::Function;
#[cfg(any(feature = "native", feature = "link-time"))]
pub use image::{
    AnalysisOptions, ArchEndiannessInfo, ArchitectureInfo, CfgBlock, CfgEdge, CfgEdgeKind,
    CodeLineRef, CodeTokenRef, CppXrefKind, CppXrefRef, DataFindingKind, DataFindingRef,
    DataFindings, Decompilation, DecompileOptions, Disassembly, Engine, FunctionEditResult,
    FunctionRef, Functions, ILTier, IlTokenRef, Image, ImageSummary, InstructionRef,
    RawBinaryConfig, RawSegment, SCRIPT_SYMBOL_PROVIDER_ID, SectionRef, SectionSelector, Sections,
    Session, TypeOccurrenceRef, TypeOccurrenceRole, TypeOccurrenceTarget, VariableXrefRef, Xref,
    XrefDirection, XrefKind, Xrefs,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use licensing::LicenseInfo;
#[cfg(any(feature = "native", feature = "link-time"))]
pub use managed::ManagedClient;
pub use managed::{
    AssemblySource, Caller, CancellationHandle, CilInstruction, ManagedAssemblyInfo,
    ManagedBinaryInfo, ManagedMember, ManagedPage, ManagedSession, ManagedTypeDetail,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use mcp::{
    McpCallLogEntry, McpServer, McpServerStatus, McpSettings, McpToolSpec, McpWorkspaceAnnotations,
    McpWorkspaceProject,
};
pub use overrides::{
    AbiOverride, Architecture, BinaryOverrides, CallingConventionOverride, CompilerHint,
    Endianness, ExternalSymbolLayerInfo, LoaderOverrides, StringScanOptions, SubsystemOverride,
    TypeLibraryRef,
};
pub use patch::{
    AssemblePatchPreview, BranchInversion, PatchApplyResult, PatchDiffEntry, PatchKind,
    PatchRecord, PatchUpdateResult, PatchedInstruction,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use paths::DataDirKind;
#[cfg(any(feature = "native", feature = "link-time"))]
pub use plugins::{
    DiscoveredPlugin, PluginContext, PluginFunction, PluginHandle, PluginManager, PluginManifest,
    PluginRuntime,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use runtime::RuntimeClient;
pub use runtime::{
    AttachMode, AttachedProcess, LoadModuleResult, LoadType, MemoryMatch, MemoryRegion,
    MemoryScanOptions, ModuleInfo, ModuleSectionInfo, PointerChainHop, PointerChainHopResult,
    PointerChainVerification, PointerInfo, ProcessDetails, ProcessDiagnostic, ProcessFailureKind,
    ProcessInfo, RuntimeCapabilities, StaleAttachment, SupervisorStatus, UnloadModuleResult,
};
pub use search::{
    BytePattern, BytePatternAtom, BytePatternFormat, ByteSearchHit, ByteSearchOptions,
    ByteSearchReport, DEFAULT_MAX_HITS, MAX_MAX_HITS, MAX_PATTERN_BYTES,
};
pub use signatures::{
    FuzzyScoreDetail, PackContentItem, PackInspectionInfo, PatternHitInfo, PatternHitKind,
    SignatureAppliedEntry, SignatureApplyItem, SignatureCandidateInfo, SignatureCatalogItem,
    SignatureCollisionInfo, SignatureEngineKind, SignatureExportFormat, SignatureOpRequest,
    SignaturePackInfo, SignaturePackKind, SignaturePanelSnapshot, WarpServerInfo,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use symbols::SymbolsClient;
pub use symbols::{
    ApplySymbolsOptions, ApplySymbolsReport, CommentPlacement, ExternalAccessSpecifier,
    ExternalAllocatorHint, ExternalBaseClass, ExternalClassMetadata, ExternalComment,
    ExternalFunctionParam, ExternalFunctionSymbol, ExternalGlobalKind, ExternalGlobalSymbol,
    ExternalStructDef, ExternalStructField, ExternalSymbolBatch, ExternalVtableMetadata,
    ExternalVtableSlot, RevertSymbolsReport,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use workspace::WorkspaceClient;
pub use workspace::{
    BinaryAttachment, DisassemblyInstruction, DisassemblySlice, PluginDataEntry, ProjectSummary,
    WorkspaceBinary, WorkspaceDecompilation, WorkspaceSectionInfo,
};
#[cfg(feature = "cloud")]
pub mod account;
#[cfg(feature = "cloud")]
pub mod cloud;
pub mod headless;
pub mod model;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

pub const API_VERSION: u32 = 1;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_PAGE: usize = 1024;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "schema"), derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    AnalysisRead,
    BinaryRead,
    AnalysisWrite,
    CloudAnalysis,
    CloudDecompile,
    CloudAi,
    RuntimeRead,
    RuntimeAttach,
    ProjectWrite,
    ManagedRead,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Error {
    LicenseRequired,
    Io,
    InvalidBinary,
    AnalysisRequired,
    FunctionUnavailable,
    FunctionAmbiguous,
    PermissionDenied,
    InvalidRequest,
    BinaryUnavailable,
    BackendUnavailable,
    CloudUnavailable,
    LimitExceeded,
    Unsupported,
    SupervisorUnavailable,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LicenseRequired => "A valid GDK license is required",
            Self::Io => "Unable to read the binary file",
            Self::InvalidBinary => "Invalid or unsupported binary",
            Self::AnalysisRequired => "Analyze the binary first",
            Self::FunctionUnavailable => "No matching function",
            Self::FunctionAmbiguous => "Multiple functions have this name",
            Self::PermissionDenied => "API permission denied",
            Self::InvalidRequest => "Invalid API request",
            Self::BinaryUnavailable => "Binary is unavailable",
            Self::BackendUnavailable => "Backend operation failed",
            Self::CloudUnavailable => "Cloud service is unavailable",
            Self::LimitExceeded => "API limit exceeded",
            Self::Unsupported => "Operation is not supported",
            Self::SupervisorUnavailable => {
                "Supervisor backend is not included in this build of GDK"
            }
        })
    }
}
impl std::error::Error for Error {}

/// Addresses and offsets use decimal strings on the wire, preserving all 64 bits.
pub mod address {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub api_version: u32,
    pub binary_id: String,
    pub operation: Operation,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Page {
    pub offset: usize,
    pub limit: usize,
}
impl Default for Page {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: 256,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    To,
    From,
}

/// Deliberately closed: no command names, URLs, local paths or arbitrary RPC.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(
    tag = "command",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Operation {
    Info {},
    Functions {
        page: Page,
    },
    Instructions {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        page: Page,
    },
    References {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        direction: Direction,
        page: Page,
    },
    ControlFlow {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        page: Page,
    },
    Data {
        kind: Option<String>,
        page: Page,
    },
    ReadBytes {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        offset: u64,
        length: usize,
    },
    RenameFunction {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        name: String,
    },
    RenameGlobal {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        name: String,
    },
    RenameLocal {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        #[cfg_attr(test, schemars(rename = "symbolId"))]
        symbol_id: String,
        name: String,
    },
    SetSignature {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        signature: String,
    },
    Analyze {},
    Disassemble {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
        page: Page,
    },
    Decompile {
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
    Ai {
        prompt: String,
        #[serde(with = "address")]
        #[cfg_attr(test, schemars(with = "String"))]
        address: u64,
    },
    PluginDataList {},
    PluginDataRead {
        path: String,
    },
    PluginDataWrite {
        path: String,
        content_base64: String,
    },
    PluginDataDelete {
        path: String,
    },
}
impl Operation {
    pub fn capability(&self) -> Capability {
        match self {
            Self::ReadBytes { .. } => Capability::BinaryRead,
            Self::RenameFunction { .. }
            | Self::RenameGlobal { .. }
            | Self::RenameLocal { .. }
            | Self::SetSignature { .. }
            | Self::PluginDataWrite { .. }
            | Self::PluginDataDelete { .. } => Capability::AnalysisWrite,
            Self::Analyze { .. } | Self::Disassemble { .. } => Capability::CloudAnalysis,
            Self::Decompile { .. } => Capability::CloudDecompile,
            Self::Ai { .. } => Capability::CloudAi,
            _ => Capability::AnalysisRead,
        }
    }
    pub fn is_cloud(&self) -> bool {
        matches!(
            self.capability(),
            Capability::CloudAnalysis | Capability::CloudDecompile | Capability::CloudAi
        )
    }
}
impl Request {
    pub fn new(binary_id: impl Into<String>, operation: Operation) -> Self {
        Self {
            api_version: API_VERSION,
            binary_id: binary_id.into(),
            operation,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if self.api_version != API_VERSION {
            return Err(Error::Unsupported);
        }
        if self.binary_id.is_empty()
            || self.binary_id.len() > 120
            || !self
                .binary_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidRequest);
        }
        let page = match &self.operation {
            Operation::Functions { page }
            | Operation::Instructions { page, .. }
            | Operation::References { page, .. }
            | Operation::ControlFlow { page, .. }
            | Operation::Data { page, .. }
            | Operation::Disassemble { page, .. } => Some(page),
            _ => None,
        };
        if page.is_some_and(|p| p.limit == 0 || p.limit > MAX_PAGE || p.offset > 1_000_000) {
            return Err(Error::LimitExceeded);
        }
        if let Operation::ReadBytes { offset, length } = self.operation
            && (length == 0 || length > 64 * 1024 || offset.checked_add(length as u64).is_none())
        {
            return Err(Error::LimitExceeded);
        }
        let text = match &self.operation {
            Operation::RenameFunction { name, .. }
            | Operation::RenameGlobal { name, .. }
            | Operation::RenameLocal { name, .. } => Some((name, 1024)),
            Operation::SetSignature { signature, .. } => Some((signature, 8192)),
            Operation::Ai { prompt, .. } => Some((prompt, 32 * 1024)),
            _ => None,
        };
        if text.is_some_and(|(text, max)| {
            text.trim().is_empty() || text.len() > max || text.contains('\0')
        }) {
            return Err(Error::InvalidRequest);
        }
        match &self.operation {
            Operation::RenameLocal { symbol_id, .. }
                if symbol_id.is_empty() || symbol_id.len() > 1024 || symbol_id.contains('\0') =>
            {
                return Err(Error::InvalidRequest);
            }
            Operation::Data {
                kind: Some(kind), ..
            } if kind.len() > 64 || kind.contains('\0') => return Err(Error::InvalidRequest),
            Operation::PluginDataRead { path } | Operation::PluginDataDelete { path }
                if path.trim().is_empty() || path.len() > 512 || path.contains('\0') =>
            {
                return Err(Error::InvalidRequest);
            }
            Operation::PluginDataWrite {
                path,
                content_base64,
            } if path.trim().is_empty()
                || path.len() > 512
                || path.contains('\0')
                || content_base64.contains('\0') =>
            {
                return Err(Error::InvalidRequest);
            }
            _ => {}
        }
        if serde_json::to_vec(self)
            .map_err(|_| Error::InvalidRequest)?
            .len()
            > MAX_MESSAGE_BYTES
        {
            return Err(Error::LimitExceeded);
        }
        Ok(())
    }
}

/// Request transport for remote clients and sandboxed scripting plugins.
/// Native plugins use the linked API through `Session` instead.
pub trait Backend: Send + Sync {
    fn call(&self, request: Request) -> Result<Value>;
}

/// The same client is used by embedded pipelines and sandbox guest plugins.
#[derive(Clone)]
pub struct Client {
    backend: Arc<dyn Backend>,
}
impl Client {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self { backend }
    }
    pub fn call(&self, request: Request) -> Result<Value> {
        request.validate()?;
        let result = self.backend.call(request)?;
        if serde_json::to_vec(&result)
            .map_err(|_| Error::BackendUnavailable)?
            .len()
            > MAX_MESSAGE_BYTES
        {
            return Err(Error::LimitExceeded);
        }
        Ok(result)
    }
    pub fn binary(&self, id: impl Into<String>) -> RemoteImage {
        RemoteImage {
            client: self.clone(),
            id: id.into(),
        }
    }
}

#[derive(Clone)]
pub struct RemoteImage {
    client: Client,
    id: String,
}
impl RemoteImage {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn call(&self, operation: Operation) -> Result<Value> {
        self.client.call(Request::new(&self.id, operation))
    }
    pub fn info(&self) -> Result<model::BinaryInfo> {
        serde_json::from_value(self.call(Operation::Info {})?)
            .map_err(|_| Error::BackendUnavailable)
    }
    pub fn functions(&self, page: Page) -> Result<model::FunctionPage> {
        serde_json::from_value(self.call(Operation::Functions { page })?)
            .map_err(|_| Error::BackendUnavailable)
    }
    pub fn instructions(&self, address: u64, page: Page) -> Result<Value> {
        self.call(Operation::Instructions { address, page })
    }
    pub fn references(&self, address: u64, direction: Direction, page: Page) -> Result<Value> {
        self.call(Operation::References {
            address,
            direction,
            page,
        })
    }
    pub fn rename_function(&self, address: u64, name: impl Into<String>) -> Result<Value> {
        self.call(Operation::RenameFunction {
            address,
            name: name.into(),
        })
    }
    pub fn read_bytes(&self, offset: u64, length: usize) -> Result<Vec<u8>> {
        serde_json::from_value(self.call(Operation::ReadBytes { offset, length })?)
            .map_err(|_| Error::BackendUnavailable)
    }
    pub fn decompile(&self, address: u64) -> Result<Value> {
        self.call(Operation::Decompile { address })
    }
    pub fn plugin_data_list(&self) -> Result<Value> {
        self.call(Operation::PluginDataList {})
    }
    pub fn plugin_data_read(&self, path: impl Into<String>) -> Result<Value> {
        self.call(Operation::PluginDataRead { path: path.into() })
    }
    pub fn plugin_data_write(
        &self,
        path: impl Into<String>,
        content_base64: impl Into<String>,
    ) -> Result<Value> {
        self.call(Operation::PluginDataWrite {
            path: path.into(),
            content_base64: content_base64.into(),
        })
    }
    pub fn plugin_data_delete(&self, path: impl Into<String>) -> Result<Value> {
        self.call(Operation::PluginDataDelete { path: path.into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_validate_boundaries_and_rejections() {
        let valid = Request::new("bin-1_a.exe", Operation::Info {});
        assert_eq!(valid.validate(), Ok(()));

        let mut bad_version = valid.clone();
        bad_version.api_version = API_VERSION + 1;
        assert_eq!(bad_version.validate(), Err(Error::Unsupported));

        for bad_id in ["", "bad/id", "has space", &"a".repeat(121)] {
            assert_eq!(
                Request::new(bad_id, Operation::Info {}).validate(),
                Err(Error::InvalidRequest),
                "binary_id={bad_id:?}"
            );
        }

        // Page boundaries
        assert_eq!(
            Request::new(
                "bin-1",
                Operation::Functions {
                    page: Page {
                        offset: 1_000_000,
                        limit: MAX_PAGE
                    }
                }
            )
            .validate(),
            Ok(())
        );
        for bad_page in [
            Page {
                offset: 0,
                limit: 0,
            },
            Page {
                offset: 0,
                limit: MAX_PAGE + 1,
            },
            Page {
                offset: 1_000_001,
                limit: 1,
            },
        ] {
            assert_eq!(
                Request::new("bin-1", Operation::Functions { page: bad_page }).validate(),
                Err(Error::LimitExceeded)
            );
        }

        // ReadBytes boundaries & u64 overflow
        assert_eq!(
            Request::new(
                "bin-1",
                Operation::ReadBytes {
                    offset: 0,
                    length: 64 * 1024
                }
            )
            .validate(),
            Ok(())
        );
        for (offset, length) in [(0, 0), (0, 64 * 1024 + 1), (u64::MAX, 1)] {
            assert_eq!(
                Request::new("bin-1", Operation::ReadBytes { offset, length }).validate(),
                Err(Error::LimitExceeded)
            );
        }

        // Blank, NUL, and overlong strings
        for op in [
            Operation::RenameFunction {
                address: 0x1000,
                name: "   ".into(),
            },
            Operation::RenameFunction {
                address: 0x1000,
                name: "foo\0bar".into(),
            },
            Operation::RenameFunction {
                address: 0x1000,
                name: "x".repeat(1025),
            },
            Operation::RenameLocal {
                address: 0x1000,
                symbol_id: String::new(),
                name: "ok".into(),
            },
            Operation::SetSignature {
                address: 0x1000,
                signature: "void\0f()".into(),
            },
            Operation::Ai {
                prompt: " ".into(),
                address: 0x1000,
            },
            Operation::PluginDataRead { path: "  ".into() },
            Operation::PluginDataWrite {
                path: "ok.json".into(),
                content_base64: "AA\0==".into(),
            },
            Operation::Data {
                kind: Some("k".repeat(65)),
                page: Page {
                    offset: 0,
                    limit: 1,
                },
            },
        ] {
            assert_eq!(
                Request::new("bin-1", op).validate(),
                Err(Error::InvalidRequest)
            );
        }
    }

    #[test]
    fn operation_capability_and_cloud_classification() {
        assert_eq!(Operation::Info {}.capability(), Capability::AnalysisRead);
        assert!(!Operation::Info {}.is_cloud());

        let read = Operation::ReadBytes {
            offset: 0,
            length: 16,
        };
        assert_eq!(read.capability(), Capability::BinaryRead);
        assert!(!read.is_cloud());

        let write = Operation::RenameFunction {
            address: 0x1000,
            name: "main".into(),
        };
        assert_eq!(write.capability(), Capability::AnalysisWrite);
        assert!(!write.is_cloud());

        assert_eq!(
            Operation::Analyze {}.capability(),
            Capability::CloudAnalysis
        );
        assert!(Operation::Analyze {}.is_cloud());

        let decomp = Operation::Decompile { address: 0x1000 };
        assert_eq!(decomp.capability(), Capability::CloudDecompile);
        assert!(decomp.is_cloud());

        let ai = Operation::Ai {
            prompt: "explain".into(),
            address: 0x1000,
        };
        assert_eq!(ai.capability(), Capability::CloudAi);
        assert!(ai.is_cloud());
    }
}

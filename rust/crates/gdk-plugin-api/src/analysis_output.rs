//! Unified analysis output provider, custom pseudocode/IL language, and presentation API.
//!
//! Built-in and third-party dissector outputs share this exact descriptor and response shape so
//! selecting a plugin-contributed language or IL tier behaves identically to C, Rust, or Low IL.

use serde::{Deserialize, Serialize};

use crate::high_il::HighIlSnapshot;
use crate::widgets::{BadgeTone, Node, TextTone};

/// Top-level menu grouping for an analysis output provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "group", rename_all = "camelCase", deny_unknown_fields)]
pub enum OutputCategory {
    #[default]
    DisasmRaw,
    Pseudocode,
    Il,
    Custom {
        name: String,
    },
}

impl OutputCategory {
    #[must_use]
    pub fn label(&self) -> &str {
        match self {
            Self::DisasmRaw => "Disasm / Raw",
            Self::Pseudocode => "Pseudo",
            Self::Il => "IL",
            Self::Custom { name } => name.as_str(),
        }
    }
}

/// Engine data layers required by an analysis output provider.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum AnalysisDataRequirement {
    RawBytes,
    Disassembly,
    ControlFlow,
    LowIl,
    MediumIl,
    HighIl,
    Symbols,
    Types,
    ManagedMetadata,
}

/// Built-in or plugin-contributed presentation descriptor (e.g. `"listing"`, `"linear"`, `"graph"`, `"ast"`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationDescriptor {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub supports_graph: bool,
    #[serde(default = "default_true")]
    pub supports_find: bool,
    #[serde(default = "default_true")]
    pub supports_selection: bool,
}

fn default_true() -> bool {
    true
}

/// Semantic syntax token role mapped directly to GDK host theme tokens.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum OutputTokenRole {
    #[default]
    Default,
    Keyword,
    Type,
    Function,
    Variable,
    Register,
    Immediate,
    StringLiteral,
    Comment,
    Operator,
    Address,
    Label,
    Punctuation,
    Symbol,
    Diagnostic,
    Muted,
}

/// Plugin-defined custom syntax token role mapped to a base theme role for consistent theming.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomTokenRole {
    pub id: String,
    pub base_role: OutputTokenRole,
}

/// Declarative registration of a pseudocode language, IL tier, or custom analysis output.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisOutputDescriptor {
    /// Stable globally unique output ID (e.g. `"example.pseudo.python"` or `"dotnet.il"`).
    pub id: String,
    /// Full label displayed in the pane header selector (e.g. `"Pseudo: Python"`).
    pub display_name: String,
    /// Short label displayed inside category flyouts (e.g. `"Python"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_label: Option<String>,
    #[serde(default)]
    pub category: OutputCategory,
    /// Optional language identifier (e.g. `"python"`, `"csharp"`, `"cil"`, `"rust"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Supported architectures (empty means all architectures).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_architectures: Vec<String>,
    /// Supported binary kinds (e.g. `"pe"`, `"elf"`, `"macho"`, `"cli"`, `"raw"`; empty = all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_binary_kinds: Vec<String>,
    /// Restrict to managed CLI/.NET assemblies unless overridden.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_only: bool,
    /// Engine analysis data required before this provider can produce output.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_data: Vec<AnalysisDataRequirement>,
    /// Presentation IDs supported by this output (e.g. `["listing", "linear", "graph"]`).
    pub supported_presentations: Vec<String>,
    /// Default presentation ID when the pane's current presentation is incompatible.
    pub default_presentation: String,
    /// Optional custom presentations introduced by this provider without host enum changes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_presentations: Vec<PresentationDescriptor>,
    /// Optional custom syntax token role aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syntax_tokens: Vec<CustomTokenRole>,
    /// Deterministic ordering hint within the output's category.
    #[serde(default)]
    pub priority: i32,
}

impl AnalysisOutputDescriptor {
    #[must_use]
    pub fn flyout_label(&self) -> &str {
        self.short_label
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.display_name)
    }

    #[must_use]
    pub fn supports_presentation(&self, presentation_id: &str) -> bool {
        self.supported_presentations
            .iter()
            .any(|p| p.eq_ignore_ascii_case(presentation_id))
    }
}

/// Optional visible line range requested by the host for incremental/virtual rendering.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputLineRange {
    pub start_line: usize,
    pub line_count: usize,
}

/// Compact instruction summary passed to output providers when permitted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotInstruction {
    pub address: u64,
    pub bytes_hex: String,
    pub mnemonic: String,
    pub operands: String,
}

/// Compact symbol summary passed to output providers when permitted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotSymbol {
    pub address: u64,
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_type: Option<String>,
}

/// Compact CFG basic block summary passed to output providers when permitted.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotCfgBlock {
    pub id: u32,
    pub start_address: u64,
    pub end_address: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub successors: Vec<u32>,
}

/// Typed read-only analysis context supplied to an output provider request.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisContextSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default)]
    pub image_base: u64,
    #[serde(default)]
    pub is_managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbols: Vec<SnapshotSymbol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<SnapshotInstruction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub il_lines: Vec<String>,
    /// Structured, typed High IL AST snapshot populated on demand when the provider
    /// declares [`AnalysisDataRequirement::HighIl`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_il: Option<HighIlSnapshot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cfg_blocks: Vec<SnapshotCfgBlock>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<(u64, String)>,
}

/// Asynchronous request sent by the host to render a function or visible range for one pane.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisOutputRequest {
    pub request_id: String,
    pub instance_id: String,
    pub output_id: String,
    pub presentation_id: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_range: Option<OutputLineRange>,
    #[serde(default)]
    pub snapshot: AnalysisContextSnapshot,
}

/// One tokenized span on a [`MappedOutputLine`].
///
/// Only tokens with an explicit `target_address` or `xref_address` are navigable; unmapped tokens
/// never receive invented host jump targets.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappedToken {
    pub text: String,
    #[serde(default)]
    pub role: OutputTokenRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub renameable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hover_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xref_address: Option<u64>,
}

impl MappedToken {
    pub fn plain(text: impl Into<String>, role: OutputTokenRole) -> Self {
        Self {
            text: text.into(),
            role,
            ..Self::default()
        }
    }

    pub fn navigable(mut self, address: u64) -> Self {
        self.target_address = Some(address);
        self.xref_address = Some(address);
        self
    }

    pub fn symbol(mut self, name: impl Into<String>, renameable: bool) -> Self {
        self.symbol_name = Some(name.into());
        self.renameable = renameable;
        self
    }

    pub fn hover(mut self, detail: impl Into<String>) -> Self {
        self.hover_detail = Some(detail.into());
        self
    }
}

/// Diagnostic note attached to an analysis output line or document.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputDiagnostic {
    #[serde(default)]
    pub tone: BadgeTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_no: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    pub message: String,
}

/// One stable source/IL line with address mapping and clickable/hoverable tokens.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappedOutputLine {
    pub line_no: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_range: Option<(u64, u64)>,
    pub tokens: Vec<MappedToken>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_header: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fold_end_line: Option<usize>,
}

/// Optional graph node emitted by graph-capable output providers.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputGraphNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<String>,
    #[serde(default)]
    pub tone: TextTone,
}

/// Directed edge between two [`OutputGraphNode`]s.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputGraphEdge {
    pub from: String,
    pub to: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Optional graph representation returned alongside or instead of linear lines.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputGraph {
    pub nodes: Vec<OutputGraphNode>,
    pub edges: Vec<OutputGraphEdge>,
}

/// Structured, address-mapped analysis output document rendered with full host code interactions.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MappedOutputDocument {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_lines: Option<usize>,
    pub lines: Vec<MappedOutputLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<OutputDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph: Option<OutputGraph>,
}

/// Status of an [`AnalysisOutputResponse`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "camelCase", deny_unknown_fields)]
pub enum OutputStatus {
    #[default]
    Ready,
    Unavailable {
        reason: String,
    },
    Failed {
        code: String,
        message: String,
    },
}

/// Output content returned by an analysis output provider.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum AnalysisOutputPayload {
    #[default]
    Empty,
    Mapped {
        document: MappedOutputDocument,
    },
    CustomUi {
        root: Node,
    },
}

/// Complete response returned by a plugin for `Event::AnalysisOutput`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalysisOutputResponse {
    pub request_id: String,
    pub output_id: String,
    pub presentation_id: String,
    pub revision: u64,
    #[serde(default)]
    pub status: OutputStatus,
    #[serde(default)]
    pub payload: AnalysisOutputPayload,
}

impl AnalysisOutputResponse {
    pub fn ready_mapped(
        req: &AnalysisOutputRequest,
        document: MappedOutputDocument,
    ) -> Self {
        Self {
            request_id: req.request_id.clone(),
            output_id: req.output_id.clone(),
            presentation_id: req.presentation_id.clone(),
            revision: req.revision,
            status: OutputStatus::Ready,
            payload: AnalysisOutputPayload::Mapped { document },
        }
    }

    pub fn ready_custom(req: &AnalysisOutputRequest, root: Node) -> Self {
        Self {
            request_id: req.request_id.clone(),
            output_id: req.output_id.clone(),
            presentation_id: req.presentation_id.clone(),
            revision: req.revision,
            status: OutputStatus::Ready,
            payload: AnalysisOutputPayload::CustomUi { root },
        }
    }

    pub fn unavailable(req: &AnalysisOutputRequest, reason: impl Into<String>) -> Self {
        Self {
            request_id: req.request_id.clone(),
            output_id: req.output_id.clone(),
            presentation_id: req.presentation_id.clone(),
            revision: req.revision,
            status: OutputStatus::Unavailable {
                reason: reason.into(),
            },
            payload: AnalysisOutputPayload::Empty,
        }
    }

    pub fn failed(
        req: &AnalysisOutputRequest,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            request_id: req.request_id.clone(),
            output_id: req.output_id.clone(),
            presentation_id: req.presentation_id.clone(),
            revision: req.revision,
            status: OutputStatus::Failed {
                code: code.into(),
                message: message.into(),
            },
            payload: AnalysisOutputPayload::Empty,
        }
    }
}

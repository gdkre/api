//! Authoritative desktop plugin UI contract version, per-instance identity, lifecycle,
//! subscriptions, typed events, scoped view state, and payload validation.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::{Manifest, PluginKind, Runtime};
use crate::widgets::{Node, Output};

/// Current authoritative desktop plugin UI schema version.
pub const UI_SCHEMA_VERSION: u32 = 2;
/// Minimum desktop plugin UI schema version accepted during negotiation.
pub const MIN_UI_SCHEMA_VERSION: u32 = 1;

/// Hard safety bounds enforced at plugin registration and output validation.
pub const MAX_WIDGETS_PER_OUTPUT: usize = 64;
pub const MAX_NODES_PER_WIDGET: usize = 16_384;
pub const MAX_TREE_DEPTH: usize = 48;
pub const MAX_TABLE_ROWS_PER_PAYLOAD: usize = 100_000;
pub const MAX_CONTRIBUTIONS: usize = 64;
pub const MAX_SETTINGS_SCHEMA: usize = 64;
pub const MAX_COMMANDS: usize = 128;
pub const MAX_ANALYSIS_OUTPUTS: usize = 32;
pub const MAX_SUBSCRIPTIONS: usize = 16;
pub const MAX_STATE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IDENTIFIER_LEN: usize = 120;

/// Inclusive desktop UI schema version range declared by a plugin manifest.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UiSchemaRange {
    pub min: u32,
    pub max: u32,
}

impl Default for UiSchemaRange {
    fn default() -> Self {
        Self {
            min: MIN_UI_SCHEMA_VERSION,
            max: UI_SCHEMA_VERSION,
        }
    }
}

impl UiSchemaRange {
    /// Negotiate the highest schema version supported by both plugin and host.
    #[must_use]
    pub fn negotiate(&self, host_min: u32, host_max: u32) -> Option<u32> {
        if self.min == 0 || self.min > self.max || host_min == 0 || host_min > host_max {
            return None;
        }
        let low = self.min.max(host_min);
        let high = self.max.min(host_max);
        (low <= high).then_some(high)
    }

    /// Negotiate against the current desktop host schema range.
    #[must_use]
    pub fn negotiate_host(&self) -> Option<u32> {
        self.negotiate(MIN_UI_SCHEMA_VERSION, UI_SCHEMA_VERSION)
    }
}

/// Distinct identities separating plugin, contribution, instance, window, project,
/// binary, shared session, and in-flight request lifecycles.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstanceIdentity {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub contribution_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_id: Option<String>,
    /// Shared session token allowing multiple independent instances of one plugin
    /// to coordinate intentionally without coupling their view state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Monotonic context revision incremented on binary/project/selection switches.
    #[serde(default)]
    pub revision: u64,
}

/// Lifecycle phase of a single plugin view/tool/document instance.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum LifecyclePhase {
    #[default]
    Created,
    Active,
    Hidden,
    Suspended,
    Disposed,
}

/// Persistence and sharing scope for serializable plugin view state.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum StateScope {
    #[default]
    Instance,
    Binary,
    Project,
    SharedSession,
    Global,
}

/// Explicitly versioned, scoped, serializable plugin view state.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedViewState {
    #[serde(default = "default_state_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub scope: StateScope,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub data: Value,
}

fn default_state_version() -> u32 {
    1
}

/// Change event categories a plugin instance may subscribe to.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum HostSubscription {
    Selection,
    Navigation,
    Project,
    Binary,
    Analysis,
    Theme,
    Settings,
}

/// Read-only snapshot of the active dissector/workspace selection.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectionSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pane_id: Option<String>,
}

/// Live host theme, typography, density, and spacing snapshot delivered to plugins.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThemeSnapshot {
    pub palette: String,
    pub style: String,
    pub density: String,
    pub ui_font_size: f32,
    pub mono_font_size: f32,
    pub row_height: f32,
    pub spacing_unit: f32,
    pub control_radius: f32,
    pub show_dividers: bool,
}

impl Default for ThemeSnapshot {
    fn default() -> Self {
        Self {
            palette: "default".into(),
            style: "default".into(),
            density: "comfortable".into(),
            ui_font_size: 13.0,
            mono_font_size: 12.0,
            row_height: 22.0,
            spacing_unit: 4.0,
            control_radius: 4.0,
            show_dividers: false,
        }
    }
}

/// Structured progress indicator emitted by a plugin for long-running work.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestProgress {
    pub request_id: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fraction: Option<f32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
    #[serde(default)]
    pub cancellable: bool,
}

/// Structured actionable error returned by a plugin or host rejection.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginErrorInfo {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub recoverable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Visible window request for virtual tables and large listings.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RangeRequest {
    pub target_id: String,
    pub offset: usize,
    pub limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_column: Option<usize>,
    #[serde(default)]
    pub sort_ascending: bool,
}

/// Incremental row patch for a virtualized plugin table without rebuilding the full dataset.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum RowPatch {
    Insert {
        table_id: String,
        index: usize,
        key: String,
        cells: Vec<String>,
        #[serde(default)]
        depth: usize,
    },
    Update {
        table_id: String,
        key: String,
        cells: Vec<String>,
    },
    Remove {
        table_id: String,
        key: String,
    },
    Reset {
        table_id: String,
        total_rows: usize,
    },
}

/// Typed event addressed to a specific plugin instance.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum UiEvent {
    Click {
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    InputChange {
        id: String,
        value: String,
        #[serde(default)]
        submitted: bool,
    },
    SelectChange {
        id: String,
        value: String,
    },
    Toggle {
        id: String,
        checked: bool,
    },
    RadioChange {
        id: String,
        value: String,
    },
    DisclosureToggle {
        id: String,
        expanded: bool,
    },
    TableSelect {
        table_id: String,
        keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        primary_key: Option<String>,
    },
    TableDoubleClick {
        table_id: String,
        key: String,
    },
    TableSort {
        table_id: String,
        column: usize,
        ascending: bool,
    },
    TableRangeRequest {
        request: RangeRequest,
    },
    TreeToggle {
        tree_id: String,
        key: String,
        expanded: bool,
    },
    TreeSelect {
        tree_id: String,
        keys: Vec<String>,
    },
    CodeNavigate {
        address: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbol: Option<String>,
    },
    CodeRename {
        address: u64,
        old_name: String,
        new_name: String,
    },
    GraphNodeSelect {
        graph_id: String,
        node_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
    },
    HexSelect {
        address: u64,
        length: usize,
    },
    TabChange {
        tabs_id: String,
        active_tab: String,
    },
    ContextMenu {
        action: String,
        target_key: String,
    },
    SettingChanged {
        key: String,
        value: Value,
        scope: String,
    },
    SelectionChanged {
        selection: SelectionSnapshot,
    },
    NavigationChanged {
        address: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        function_address: Option<u64>,
    },
    ProjectChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        project_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        binary_id: Option<String>,
    },
    AnalysisChanged {
        binary_id: String,
        revision: u64,
    },
    CancelRequest {
        request_id: String,
    },
    Custom {
        name: String,
        #[serde(default)]
        payload: Value,
    },
}

/// Structured manifest / payload validation failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub code: &'static str,
    pub message: String,
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for ValidationError {}

impl ValidationError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Check that an identifier matches `[A-Za-z0-9._-]+` and fits within bounds.
pub fn is_valid_identifier(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_IDENTIFIER_LEN
        && !matches!(id, "." | "..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a plugin [`Manifest`] against the authoritative desktop contract bounds,
/// schema version negotiation, capability uniqueness, duplicate IDs, and runtime rules.
pub fn validate_manifest(manifest: &Manifest) -> Result<u32, ValidationError> {
    if manifest.api_version != gdk_api::API_VERSION {
        return Err(ValidationError::new(
            "unsupported_api_version",
            format!(
                "manifest apiVersion {} does not match host {}",
                manifest.api_version,
                gdk_api::API_VERSION
            ),
        ));
    }
    let negotiated_ui = if let Some(range) = manifest.ui_schema {
        range.negotiate_host().ok_or_else(|| {
            ValidationError::new(
                "unsupported_ui_schema",
                format!(
                    "manifest uiSchema range {}..={} is incompatible with host {}..={}",
                    range.min, range.max, MIN_UI_SCHEMA_VERSION, UI_SCHEMA_VERSION
                ),
            )
        })?
    } else {
        MIN_UI_SCHEMA_VERSION
    };

    if !is_valid_identifier(&manifest.id) {
        return Err(ValidationError::new(
            "invalid_plugin_id",
            format!("invalid plugin id '{}'", manifest.id),
        ));
    }
    if manifest.name.trim().is_empty() || manifest.name.len() > 160 {
        return Err(ValidationError::new(
            "invalid_name",
            "plugin name must be 1..=160 non-blank bytes",
        ));
    }
    if manifest.version.trim().is_empty() || manifest.version.len() > 80 {
        return Err(ValidationError::new(
            "invalid_version",
            "plugin version must be 1..=80 non-blank bytes",
        ));
    }

    if manifest.kind == PluginKind::Plugin && manifest.runtime == Runtime::Declarative {
        return Err(ValidationError::new(
            "unsupported_runtime",
            "runtime 'declarative' is only valid for kind 'theme' or 'agent'",
        ));
    }

    let cap_set: HashSet<_> = manifest.capabilities.iter().copied().collect();
    if cap_set.len() != manifest.capabilities.len() || manifest.capabilities.len() > 16 {
        return Err(ValidationError::new(
            "invalid_capabilities",
            "duplicate or excessive capabilities (max 16)",
        ));
    }

    if manifest.contributions.len() > MAX_CONTRIBUTIONS {
        return Err(ValidationError::new(
            "too_many_contributions",
            format!("contribution count exceeds max {MAX_CONTRIBUTIONS}"),
        ));
    }
    let mut contrib_ids = HashSet::new();
    for contrib in &manifest.contributions {
        if !is_valid_identifier(&contrib.id) || !contrib_ids.insert(contrib.id.as_str()) {
            return Err(ValidationError::new(
                "duplicate_contribution_id",
                format!("invalid or duplicate contribution id '{}'", contrib.id),
            ));
        }
        if contrib.label.trim().is_empty() || contrib.label.len() > 80 {
            return Err(ValidationError::new(
                "invalid_contribution_label",
                format!("contribution '{}' must have a non-empty label", contrib.id),
            ));
        }
        if contrib
            .required_capabilities
            .iter()
            .any(|cap| !cap_set.contains(cap))
        {
            return Err(ValidationError::new(
                "undeclared_capability",
                format!(
                    "contribution '{}' requires a capability not declared by plugin",
                    contrib.id
                ),
            ));
        }
    }

    if manifest.settings_schema.len() > MAX_SETTINGS_SCHEMA {
        return Err(ValidationError::new(
            "too_many_settings",
            format!("settings schema exceeds max {MAX_SETTINGS_SCHEMA}"),
        ));
    }
    let mut setting_keys = HashSet::new();
    for setting in &manifest.settings_schema {
        if !is_valid_identifier(&setting.key) || !setting_keys.insert(setting.key.as_str()) {
            return Err(ValidationError::new(
                "duplicate_setting_key",
                format!("invalid or duplicate setting key '{}'", setting.key),
            ));
        }
        if setting.label.trim().is_empty() || setting.label.len() > 120 {
            return Err(ValidationError::new(
                "invalid_setting_label",
                format!("setting '{}' must have a valid label", setting.key),
            ));
        }
        if !setting.validate_default() {
            return Err(ValidationError::new(
                "invalid_setting_default",
                format!(
                    "setting '{}' default value violates its declared schema",
                    setting.key
                ),
            ));
        }
    }

    if manifest.commands.len() > MAX_COMMANDS {
        return Err(ValidationError::new(
            "too_many_commands",
            format!("command count exceeds max {MAX_COMMANDS}"),
        ));
    }
    let mut cmd_ids = HashSet::new();
    for cmd in &manifest.commands {
        if !is_valid_identifier(&cmd.id) || !cmd_ids.insert(cmd.id.as_str()) {
            return Err(ValidationError::new(
                "duplicate_command_id",
                format!("invalid or duplicate command id '{}'", cmd.id),
            ));
        }
        if cmd.label.trim().is_empty() || cmd.label.len() > 120 {
            return Err(ValidationError::new(
                "invalid_command_label",
                format!("command '{}' must have a valid label", cmd.id),
            ));
        }
        if cmd
            .required_capabilities
            .iter()
            .any(|cap| !cap_set.contains(cap))
        {
            return Err(ValidationError::new(
                "undeclared_capability",
                format!(
                    "command '{}' requires a capability not declared by plugin",
                    cmd.id
                ),
            ));
        }
    }

    if manifest.analysis_outputs.len() > MAX_ANALYSIS_OUTPUTS {
        return Err(ValidationError::new(
            "too_many_analysis_outputs",
            format!("analysisOutputs exceeds max {MAX_ANALYSIS_OUTPUTS}"),
        ));
    }
    let mut out_ids = HashSet::new();
    for out in &manifest.analysis_outputs {
        if !is_valid_identifier(&out.id) || !out_ids.insert(out.id.as_str()) {
            return Err(ValidationError::new(
                "duplicate_analysis_output_id",
                format!("invalid or duplicate analysis output id '{}'", out.id),
            ));
        }
        if out.display_name.trim().is_empty() || out.display_name.len() > 64 {
            return Err(ValidationError::new(
                "invalid_analysis_output_name",
                format!("analysis output '{}' must have a valid displayName", out.id),
            ));
        }
        if out.supported_presentations.is_empty() {
            return Err(ValidationError::new(
                "empty_presentations",
                format!(
                    "analysis output '{}' must declare at least one supported presentation",
                    out.id
                ),
            ));
        }
        if !out
            .supported_presentations
            .iter()
            .any(|p| p == &out.default_presentation)
        {
            return Err(ValidationError::new(
                "invalid_default_presentation",
                format!(
                    "analysis output '{}' defaultPresentation '{}' is not in supportedPresentations",
                    out.id, out.default_presentation
                ),
            ));
        }
    }

    Ok(negotiated_ui)
}

/// Validate a plugin [`Output`] payload against widget count, duplicate IDs, depth, node count,
/// table row bounds, and subscription limits.
pub fn validate_output(output: &Output) -> Result<(), ValidationError> {
    if output.widgets.len() > MAX_WIDGETS_PER_OUTPUT {
        return Err(ValidationError::new(
            "too_many_widgets",
            format!(
                "output declares {} widgets (max {MAX_WIDGETS_PER_OUTPUT})",
                output.widgets.len()
            ),
        ));
    }
    if output.subscriptions.len() > MAX_SUBSCRIPTIONS {
        return Err(ValidationError::new(
            "too_many_subscriptions",
            format!("subscriptions exceed max {MAX_SUBSCRIPTIONS}"),
        ));
    }
    let mut widget_ids = HashSet::new();
    for widget in &output.widgets {
        if !is_valid_identifier(&widget.id) || !widget_ids.insert(widget.id.as_str()) {
            return Err(ValidationError::new(
                "duplicate_widget_id",
                format!("invalid or duplicate widget id '{}'", widget.id),
            ));
        }
        let mut count = 0usize;
        validate_node_tree(&widget.content, 0, &mut count)?;
    }
    if let Ok(state_bytes) = serde_json::to_vec(&output.state)
        && state_bytes.len() > MAX_STATE_BYTES
    {
        return Err(ValidationError::new(
            "state_too_large",
            format!("plugin state exceeds {MAX_STATE_BYTES} bytes"),
        ));
    }
    Ok(())
}

/// Recursively validate a [`Node`] tree for depth, node count, and table row bounds.
pub fn validate_node_tree(
    node: &Node,
    depth: usize,
    node_count: &mut usize,
) -> Result<(), ValidationError> {
    if depth > MAX_TREE_DEPTH {
        return Err(ValidationError::new(
            "tree_too_deep",
            format!("widget tree exceeds max depth {MAX_TREE_DEPTH}"),
        ));
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_NODES_PER_WIDGET {
        return Err(ValidationError::new(
            "too_many_nodes",
            format!("widget tree exceeds max {MAX_NODES_PER_WIDGET} nodes"),
        ));
    }
    match node {
        Node::Row { children }
        | Node::Column { children }
        | Node::Panel { children, .. }
        | Node::FlexRow { children, .. }
        | Node::Center { children, .. }
        | Node::Disclosure { children, .. }
        | Node::Form { children, .. }
        | Node::Dialog { body: children, .. }
        | Node::ScrollArea { children, .. } => {
            for child in children {
                validate_node_tree(child, depth + 1, node_count)?;
            }
        }
        Node::HeaderBar { left, right } => {
            for child in left.iter().chain(right.iter()) {
                validate_node_tree(child, depth + 1, node_count)?;
            }
        }
        Node::Split { first, second, .. } | Node::SplitPane { first, second, .. } => {
            validate_node_tree(first, depth + 1, node_count)?;
            validate_node_tree(second, depth + 1, node_count)?;
        }
        Node::Tabs { tabs, trailing, .. } => {
            for tab in tabs {
                validate_node_tree(&tab.content, depth + 1, node_count)?;
            }
            for child in trailing {
                validate_node_tree(child, depth + 1, node_count)?;
            }
        }
        Node::FormField { control, .. } => {
            validate_node_tree(control, depth + 1, node_count)?;
        }
        Node::Table { rows, .. } if rows.len() > MAX_TABLE_ROWS_PER_PAYLOAD => {
            return Err(ValidationError::new(
                "table_too_large",
                format!(
                    "table row count {} exceeds max {MAX_TABLE_ROWS_PER_PAYLOAD}",
                    rows.len()
                ),
            ));
        }
        _ => {}
    }
    Ok(())
}

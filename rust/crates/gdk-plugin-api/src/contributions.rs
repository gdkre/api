//! Addressable workspace extension points, placement operations, predicates,
//! plugin commands, column providers, and typed plugin settings schemas.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use gdk_api::Capability;

/// Named workspace surfaces and view regions open to plugin contribution or opt-in replacement.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum ExtensionPoint {
    NavRail,
    DocumentTab,
    SideTool,
    Drawer,
    FloatingWindow,
    MenuBar,
    ContextMenu,
    CommandPalette,
    Keybinding,
    AddressAction,
    SelectionDetail,
    SymbolsColumn,
    SectionsColumn,
    StringsColumn,
    XrefsColumn,
    ListingGutter,
    ListingDecoration,
    StatusBarItem,
    Settings,
    HomeRegion,
    AgentsContextSource,
    AgentsPanel,
    DissectorHeader,
    DissectorInspector,
    TriageSection,
    GraphOverlay,
    DebuggerPanel,
}

impl ExtensionPoint {
    /// Stable canonical string key for persistence and user override bindings.
    #[must_use]
    pub const fn as_id(self) -> &'static str {
        match self {
            Self::NavRail => "nav.rail",
            Self::DocumentTab => "workspace.document_tab",
            Self::SideTool => "workspace.side_tool",
            Self::Drawer => "workspace.drawer",
            Self::FloatingWindow => "workspace.floating_window",
            Self::MenuBar => "shell.menu_bar",
            Self::ContextMenu => "shell.context_menu",
            Self::CommandPalette => "shell.command_palette",
            Self::Keybinding => "shell.keybinding",
            Self::AddressAction => "dissector.address_action",
            Self::SelectionDetail => "dissector.selection_detail",
            Self::SymbolsColumn => "table.symbols.column",
            Self::SectionsColumn => "table.sections.column",
            Self::StringsColumn => "table.strings.column",
            Self::XrefsColumn => "table.xrefs.column",
            Self::ListingGutter => "dissector.listing.gutter",
            Self::ListingDecoration => "dissector.listing.decoration",
            Self::StatusBarItem => "shell.status_bar",
            Self::Settings => "settings.panel",
            Self::HomeRegion => "view.home.region",
            Self::AgentsContextSource => "view.agents.context_source",
            Self::AgentsPanel => "view.agents.panel",
            Self::DissectorHeader => "view.dissector.header",
            Self::DissectorInspector => "view.dissector.inspector",
            Self::TriageSection => "view.triage.section",
            Self::GraphOverlay => "view.graph.overlay",
            Self::DebuggerPanel => "view.debugger.panel",
        }
    }

    /// Every addressable workspace extension point in deterministic order.
    pub const ALL: &'static [Self] = &[
        Self::NavRail,
        Self::DocumentTab,
        Self::SideTool,
        Self::Drawer,
        Self::FloatingWindow,
        Self::MenuBar,
        Self::ContextMenu,
        Self::CommandPalette,
        Self::Keybinding,
        Self::AddressAction,
        Self::SelectionDetail,
        Self::SymbolsColumn,
        Self::SectionsColumn,
        Self::StringsColumn,
        Self::XrefsColumn,
        Self::ListingGutter,
        Self::ListingDecoration,
        Self::StatusBarItem,
        Self::Settings,
        Self::HomeRegion,
        Self::AgentsContextSource,
        Self::AgentsPanel,
        Self::DissectorHeader,
        Self::DissectorInspector,
        Self::TriageSection,
        Self::GraphOverlay,
        Self::DebuggerPanel,
    ];

    /// Whether users may opt in to replacing a built-in target at this extension point.
    #[must_use]
    pub const fn allows_user_replacement(self) -> bool {
        matches!(
            self,
            Self::DocumentTab
                | Self::SideTool
                | Self::Drawer
                | Self::SelectionDetail
                | Self::HomeRegion
                | Self::AgentsPanel
                | Self::DissectorHeader
                | Self::DissectorInspector
                | Self::TriageSection
                | Self::DebuggerPanel
        )
    }

    /// Short description of the surface and its host authority boundary.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::NavRail => {
                "Primary left navigation rail icon slot (additive; built-in slots protected)."
            }
            Self::DocumentTab => {
                "Center workspace document tab (supports user opt-in replacement)."
            }
            Self::SideTool => "Left/right dockable tool pane (supports user opt-in replacement).",
            Self::Drawer => "Bottom dockable drawer pane (supports user opt-in replacement).",
            Self::FloatingWindow => "Secondary OS window rendered via HostCommand::OpenWindow.",
            Self::MenuBar => "Plugins dropdown menu item or submenu.",
            Self::ContextMenu => "Context menu entry on supported rows/addresses.",
            Self::CommandPalette => "Unified command palette entry.",
            Self::Keybinding => "Customizable keyboard shortcut bound to a stable action ID.",
            Self::AddressAction => "Action surfaced for the active dissector address.",
            Self::SelectionDetail => {
                "Selection detail view panel (supports user opt-in replacement)."
            }
            Self::SymbolsColumn => "Extra column contributed to the Symbols virtual table.",
            Self::SectionsColumn => "Extra column contributed to the Sections virtual table.",
            Self::StringsColumn => "Extra column contributed to the Strings virtual table.",
            Self::XrefsColumn => "Extra column contributed to the Xrefs virtual table.",
            Self::ListingGutter => "Annotation or marker slot inside the disassembly gutter.",
            Self::ListingDecoration => {
                "Inline decoration attached to a disassembly/pseudocode line."
            }
            Self::StatusBarItem => "Compact status bar readout segment.",
            Self::Settings => "Typed plugin settings schema rendered inside host Settings.",
            Self::HomeRegion => "Home view section or replacement candidate.",
            Self::AgentsContextSource => "Contextual reference source surfaced to Agents.",
            Self::AgentsPanel => {
                "Panel inside Agents workspace (supports user opt-in replacement)."
            }
            Self::DissectorHeader => "Dissector workspace header control group or replacement.",
            Self::DissectorInspector => "Dissector inspector section or replacement.",
            Self::TriageSection => "Triage summary section or replacement.",
            Self::GraphOverlay => "Overlay badge or annotation inside the CFG/graph view.",
            Self::DebuggerPanel => "Debugger tool panel (supports user opt-in replacement).",
        }
    }
}

/// How a contribution relates to an existing built-in or plugin target.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum PlacementOp {
    #[default]
    Attach,
    Before {
        target: String,
    },
    After {
        target: String,
    },
    Decorate {
        target: String,
    },
    Sibling {
        target: String,
    },
    /// Candidate replacement for `target`; never applied automatically without user opt-in.
    Replace {
        target: String,
    },
}

impl PlacementOp {
    /// Target ID if this operation references an existing surface or item.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        match self {
            Self::Attach => None,
            Self::Before { target }
            | Self::After { target }
            | Self::Decorate { target }
            | Self::Sibling { target }
            | Self::Replace { target } => Some(target.as_str()),
        }
    }

    #[must_use]
    pub fn is_replace(&self) -> bool {
        matches!(self, Self::Replace { .. })
    }
}

/// Context predicate controlling when a contribution or command is applicable.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WhenPredicate {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binary_formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selection_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layouts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_providers: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_only: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_binary: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requires_debugger: bool,
}

/// Evaluation inputs supplied by the host when checking a [`WhenPredicate`].
#[derive(Clone, Debug, Default)]
pub struct PredicateContext<'a> {
    pub has_binary: bool,
    pub binary_format: Option<&'a str>,
    pub architecture: Option<&'a str>,
    pub is_managed: bool,
    pub debugger_connected: bool,
    pub selection_kind: Option<&'a str>,
    pub layout_name: Option<&'a str>,
    pub active_provider: Option<&'a str>,
}

impl WhenPredicate {
    /// Returns `true` when every configured constraint matches `ctx`.
    #[must_use]
    pub fn matches(&self, ctx: &PredicateContext<'_>) -> bool {
        if self.requires_binary && !ctx.has_binary {
            return false;
        }
        if self.requires_debugger && !ctx.debugger_connected {
            return false;
        }
        if self.managed_only && !ctx.is_managed {
            return false;
        }
        if !self.binary_formats.is_empty()
            && !ctx.binary_format.is_some_and(|fmt| {
                self.binary_formats
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(fmt))
            })
        {
            return false;
        }
        if !self.architectures.is_empty()
            && !ctx.architecture.is_some_and(|arch| {
                self.architectures
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(arch))
            })
        {
            return false;
        }
        if !self.selection_kinds.is_empty()
            && !ctx.selection_kind.is_some_and(|kind| {
                self.selection_kinds
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(kind))
            })
        {
            return false;
        }
        if !self.layouts.is_empty()
            && !ctx
                .layout_name
                .is_some_and(|layout| self.layouts.iter().any(|l| l.eq_ignore_ascii_case(layout)))
        {
            return false;
        }
        if !self.active_providers.is_empty()
            && !ctx.active_provider.is_some_and(|prov| {
                self.active_providers
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(prov))
            })
        {
            return false;
        }
        true
    }
}

/// Declaration of one UI/workspace contribution in `plugin.json`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContributionDescriptor {
    pub id: String,
    pub label: String,
    pub point: ExtensionPoint,
    #[serde(default)]
    pub placement: PlacementOp,
    /// Deterministic ordering hint (lower numbers sort first; ties break by `(plugin_id, id)`).
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub singleton: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub can_float: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_dock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<ColumnContribution>,
    #[serde(default)]
    pub when: WhenPredicate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<Capability>,
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Column metadata for table column contributions (`SymbolsColumn`, `SectionsColumn`, etc.).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ColumnContribution {
    pub id: String,
    pub label: String,
    #[serde(default = "default_col_width")]
    pub default_width: f32,
    #[serde(default)]
    pub sortable: bool,
    #[serde(default)]
    pub align_right: bool,
}

fn default_col_width() -> f32 {
    110.0
}

/// Command contributed to the unified command registry (menus, command palette, keybindings).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginCommandContribution {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_shortcut: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub when: WhenPredicate,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_capabilities: Vec<Capability>,
}

/// Maximum inheritance scope supported by a plugin-defined setting.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum SettingScope {
    #[default]
    Profile,
    Project,
    Layout,
    Pane,
}

/// Typed schema kind for a plugin-defined setting rendered natively in Settings.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SettingKind {
    Toggle,
    Number {
        min: i64,
        max: i64,
        #[serde(default = "default_step")]
        step: i64,
    },
    Choice {
        options: Vec<String>,
    },
    Text {
        #[serde(default = "default_text_max_len")]
        max_len: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
    },
}

fn default_step() -> i64 {
    1
}

fn default_text_max_len() -> usize {
    256
}

/// Typed plugin setting descriptor rendered with search, validation, inheritance,
/// reset, and live on-change delivery in GDK Settings.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PluginSettingDescriptor {
    pub key: String,
    #[serde(default = "default_setting_section")]
    pub section: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    pub kind: SettingKind,
    pub default: Value,
    #[serde(default)]
    pub max_scope: SettingScope,
    /// Secrets are kept out of exported/imported visual presentation profiles.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

fn default_setting_section() -> String {
    "general".into()
}

impl PluginSettingDescriptor {
    /// Validate any candidate JSON value against this setting's declared type and bounds.
    #[must_use]
    pub fn accepts(&self, value: &Value) -> bool {
        match &self.kind {
            SettingKind::Toggle => value.is_boolean(),
            SettingKind::Number { min, max, step } => {
                *min <= *max && *step > 0 && value.as_i64().is_some_and(|n| n >= *min && n <= *max)
            }
            SettingKind::Choice { options } => {
                !options.is_empty()
                    && value
                        .as_str()
                        .is_some_and(|s| options.iter().any(|opt| opt == s))
            }
            SettingKind::Text { max_len, .. } => value
                .as_str()
                .is_some_and(|s| s.len() <= *max_len && !s.chars().any(char::is_control)),
        }
    }

    /// Validate that the schema's own default value satisfies its type and bounds.
    #[must_use]
    pub fn validate_default(&self) -> bool {
        self.accepts(&self.default)
    }

    /// Human-readable validation constraint for inline Settings error messages.
    #[must_use]
    pub fn constraint(&self) -> String {
        match &self.kind {
            SettingKind::Toggle => "true or false".into(),
            SettingKind::Number { min, max, .. } => format!("integer between {min} and {max}"),
            SettingKind::Choice { options } => options.join(", "),
            SettingKind::Text { max_len, .. } => format!("text up to {max_len} bytes"),
        }
    }
}

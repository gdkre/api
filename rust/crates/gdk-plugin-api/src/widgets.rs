//! Declarative UI widgets, actions, context, and outputs for GDK plugins.
//!
//! All types in this module are pure data (`Serialize`/`Deserialize`) with zero GPUI
//! dependency, so they cross native `cdylib` and Luau plugin boundaries safely.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

use crate::analysis_output::{AnalysisOutputResponse, OutputGraphEdge, OutputGraphNode};
use crate::lifecycle::{
    HostSubscription, InstanceIdentity, PluginErrorInfo, RequestProgress, RowPatch,
    ScopedViewState, SelectionSnapshot, ThemeSnapshot, UiEvent,
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Widget {
    pub id: String,
    pub title: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub flush: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a11y_name: Option<String>,
    pub content: Node,
}

impl Widget {
    /// Create a widget targeting a plugin sidebar tab or panel region.
    pub fn new(id: impl Into<String>, title: impl Into<String>, content: Node) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            region: default_region(),
            flush: false,
            instance_id: None,
            key: None,
            a11y_name: None,
            content,
        }
    }

    /// Override the target layout region (e.g. `"tab"`, `"right"`, `"bottom"`).
    pub fn region(mut self, region: impl Into<String>) -> Self {
        self.region = region.into();
        self
    }

    /// Render edge-to-edge without outer plugin padding or default chrome header.
    pub fn flush(mut self, flush: bool) -> Self {
        self.flush = flush;
        self
    }

    /// Bind this widget explicitly to a per-instance ID.
    pub fn with_instance_id(mut self, instance_id: impl Into<String>) -> Self {
        self.instance_id = Some(instance_id.into());
        self
    }

    /// Attach a stable reconciliation key.
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Set an explicit accessibility label for screen readers and keyboard focus narration.
    pub fn with_a11y_name(mut self, name: impl Into<String>) -> Self {
        self.a11y_name = Some(name.into());
        self
    }
}

fn default_region() -> String {
    "right".into()
}

/// Split orientation for [`Node::Split`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum SplitDirection {
    #[default]
    Horizontal,
    Vertical,
}

/// Semantic tone for [`Node::Badge`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum BadgeTone {
    #[default]
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
}

/// Semantic text accent tone for [`Node::Table`] rows and individual cells.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum TextTone {
    #[default]
    Default,
    Bright,
    Muted,
    Faint,
    Accent,
    Success,
    Warning,
    Danger,
    Info,
    Cyan,
    Mauve,
    Register,
    Symbol,
    Immediate,
    WarmMid,
}

/// Syntax highlighting language for [`Node::CodeView`], [`Node::StyledText`], [`TextSpan`], and [`Node::ListRow`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum SyntaxLanguage {
    #[default]
    Plain,
    CSharp,
    Cpp,
    C,
    Rust,
}

/// One inline styled span inside [`Node::RichText`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TextSpan {
    pub text: String,
    #[serde(default)]
    pub tone: TextTone,
    #[serde(default)]
    pub language: SyntaxLanguage,
}

/// One tab pane inside [`Node::Tabs`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TabItem {
    pub id: String,
    pub label: String,
    pub content: Node,
}

/// One right-click context menu item attached to a [`Node::Table`] row.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContextMenuItem {
    pub label: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separator_before: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub danger: bool,
}

/// Menu action entry with optional shortcut, checked indicator, disabled state, and nested submenu.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MenuActionItem {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checked: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub danger: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub separator_before: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<MenuActionItem>,
}

/// Tree node entry for [`Node::Tree`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TreeNodeItem {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub depth: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub has_children: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expanded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
    #[serde(default)]
    pub tone: TextTone,
}

/// Searchable list item for [`Node::SearchableList`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SearchListItem {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default)]
    pub tone: TextTone,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

/// Kind of state surface rendered by [`Node::StateNotice`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum StateNoticeKind {
    #[default]
    Empty,
    Loading,
    Error,
}

/// Column descriptor for [`VirtualTableSpec`] supporting persistent widths, pinning, alignment, and visibility.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VirtualColumnSpec {
    pub id: String,
    pub label: String,
    #[serde(default = "default_vcol_width")]
    pub width: f32,
    #[serde(default)]
    pub sortable: bool,
    #[serde(default)]
    pub align_right: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub hidden: bool,
}

fn default_vcol_width() -> f32 {
    120.0
}

/// Full specification for [`Node::VirtualTable`] with range requests, multi-selection, and states.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VirtualTableSpec {
    pub table_id: String,
    pub columns: Vec<VirtualColumnSpec>,
    pub rows: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub row_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub row_depths: Vec<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub row_tones: Vec<TextTone>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cell_tones: Vec<Vec<TextTone>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_rows: Option<usize>,
    #[serde(default)]
    pub window_offset: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub multi_select: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub select_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub double_click_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_column: Option<usize>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sort_ascending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_action: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_menu: Vec<ContextMenuItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_height: Option<f32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loading: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_text: Option<String>,
}

/// Highlighted byte range inside [`Node::HexView`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HexHighlightRange {
    pub start: u64,
    pub length: usize,
    #[serde(default)]
    pub tone: BadgeTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Change kind for one row inside [`Node::DiffView`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum DiffLineKind {
    #[default]
    Unchanged,
    Added,
    Removed,
    Modified,
    Header,
}

/// One row inside [`Node::DiffView`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiffLineRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_line: Option<usize>,
    #[serde(default)]
    pub left_text: String,
    #[serde(default)]
    pub right_text: String,
    #[serde(default)]
    pub kind: DiffLineKind,
}

/// One field row inside [`InspectorSection`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectorField {
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    #[serde(default)]
    pub tone: TextTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Named group inside [`Node::Inspector`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectorSection {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collapsed: bool,
    pub fields: Vec<InspectorField>,
}

/// Author role for [`Node::TranscriptBlock`].
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum TranscriptRole {
    User,
    #[default]
    Assistant,
    Tool,
    System,
}

/// Host-side UI/workspace command requested by a plugin in [`Output::host_commands`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum HostCommand {
    /// Add an executable or module path to the active project's binaries list (and recent binaries).
    AddBinary { path: String },
    /// Open a binary in the dissector / analysis options dialog.
    OpenBinary { path: String },
    /// Attach GDK's interactive debugger to a running process and switch to Dissector.
    AttachDebugger {
        pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        image_path: Option<String>,
    },
    /// Copy plain text to the host system clipboard.
    CopyText { text: String },
    /// Open or focus a secondary OS window rendering the plugin widget with matching `id` (`region == "window"`).
    OpenWindow {
        id: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        height: Option<u32>,
    },
    /// Close an open secondary OS window by widget `id`.
    CloseWindow { id: String },
    /// Switch to the Disassembly view and navigate to an absolute virtual address or image-relative RVA.
    NavigateAddress {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rva: Option<u64>,
    },
    /// Append a structured log entry to the host Output console under this plugin's name.
    Log {
        #[serde(default)]
        level: String,
        message: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Node {
    Text {
        text: String,
    },
    Code {
        text: String,
    },
    Input {
        id: String,
        label: String,
        #[serde(default)]
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
    },
    Checkbox {
        id: String,
        label: String,
        #[serde(default)]
        value: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
    },
    Select {
        id: String,
        label: String,
        options: Vec<String>,
        #[serde(default)]
        value: String,
    },
    Button {
        action: String,
        label: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        primary: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        danger: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
    },
    IconButton {
        action: String,
        icon: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tooltip: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        active: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        primary: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        danger: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
    },
    Divider,
    FilePickerButton {
        action: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tooltip: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        primary: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
    },
    Row {
        children: Vec<Node>,
    },
    Column {
        children: Vec<Node>,
    },
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        column_widths: Vec<f32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        row_keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        row_depths: Vec<usize>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        row_tones: Vec<TextTone>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cell_tones: Vec<Vec<TextTone>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        select_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        double_click_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sort_column: Option<usize>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sort_ascending: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sort_action: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        context_menu: Vec<ContextMenuItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_height: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        empty_text: Option<String>,
    },
    Progress {
        label: String,
        value: f64,
        max: f64,
    },
    Split {
        #[serde(default)]
        direction: SplitDirection,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ratio: Option<f32>,
        first: Box<Node>,
        second: Box<Node>,
    },
    Tabs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active: Option<String>,
        tabs: Vec<TabItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        trailing: Vec<Node>,
    },
    Badge {
        text: String,
        #[serde(default)]
        tone: BadgeTone,
    },
    StatusBar {
        items: Vec<String>,
    },
    Banner {
        text: String,
        #[serde(default)]
        tone: BadgeTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dismiss_action: Option<String>,
    },
    /// Flush 30px workspace header bar with left and right control groups.
    HeaderBar {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        left: Vec<Node>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        right: Vec<Node>,
    },
    /// Styled, sized, or syntax-highlighted text label.
    StyledText {
        text: String,
        #[serde(default)]
        tone: TextTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<f32>,
        #[serde(default)]
        language: SyntaxLanguage,
    },
    /// Inline multi-span rich text (e.g. `ClassName : BaseClass, IInterface`).
    RichText {
        spans: Vec<TextSpan>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<f32>,
    },
    /// Editor-style syntax-highlighted code viewer with optional line numbers and copy button.
    CodeView {
        lines: Vec<String>,
        #[serde(default)]
        language: SyntaxLanguage,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        line_numbers: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        copy_text: Option<String>,
    },
    /// Compact selectable mode/scope/filter pill button.
    Pill {
        action: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_value: Option<String>,
        label: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        active: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        compact: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
    },
    /// Two-part file picker chip (`prefix | value`) that opens a native file dialog.
    PickerChip {
        action: String,
        prefix: String,
        value: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        filled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tooltip: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
    },
    /// Full-width single-line search input without an external label.
    SearchInput {
        id: String,
        #[serde(default)]
        value: String,
        placeholder: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
    },
    /// Compact key-value metadata row.
    KeyValue {
        label: String,
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label_width: Option<f32>,
        #[serde(default)]
        value_tone: TextTone,
    },
    /// Section title or collapsible group/assembly dropdown header.
    SectionHeader {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        count: Option<usize>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        collapsible: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        collapsed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_value: Option<String>,
    },
    /// Rich native list/detail row supporting selection accent bar, badges, syntax-highlighted columns, and subtitles.
    ListRow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_value: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        selected: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        accent_bar: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bordered: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        indent: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_width: Option<f32>,
        #[serde(default)]
        prefix_tone: TextTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_action_value: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        badge: Option<String>,
        #[serde(default)]
        badge_tone: TextTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secondary: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secondary_width: Option<f32>,
        #[serde(default)]
        secondary_language: SyntaxLanguage,
        title: String,
        #[serde(default)]
        title_tone: TextTone,
        #[serde(default)]
        title_language: SyntaxLanguage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title_muted: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subtitle: Option<String>,
        #[serde(default)]
        subtitle_language: SyntaxLanguage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        trailing: Option<String>,
        #[serde(default)]
        trailing_tone: TextTone,
    },
    /// Structured flex column container (sidebars, drawers, scrollable panes).
    Panel {
        children: Vec<Node>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        surface: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        padding: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gap: Option<f32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        border_bottom: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        border_right: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<f32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        fill: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        scrollable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scroll_id: Option<String>,
    },
    /// Configurable horizontal flex row with alignment, spacing, and optional border/surface.
    FlexRow {
        children: Vec<Node>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        justify_between: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        align_baseline: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gap: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        padding_x: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        padding_y: Option<f32>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        wrap: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        border_bottom: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        surface: bool,
    },
    /// Centered full-bleed empty or landing container.
    Center {
        children: Vec<Node>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gap: Option<f32>,
    },
    /// Full-height flush horizontal split pane with fixed pixel sidebar width or ratio.
    SplitPane {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_width: Option<f32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ratio: Option<f32>,
        first: Box<Node>,
        second: Box<Node>,
    },
    /// Toggle switch control using the shared host switch primitive.
    Switch {
        id: String,
        label: String,
        #[serde(default)]
        checked: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a11y_name: Option<String>,
    },
    /// Mutually exclusive radio group control.
    RadioGroup {
        id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        label: String,
        options: Vec<String>,
        #[serde(default)]
        value: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        horizontal: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
    },
    /// Expandable disclosure row with optional summary text and nested children.
    Disclosure {
        id: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
        #[serde(default)]
        expanded: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_toggle_action: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        children: Vec<Node>,
    },
    /// Multiline text input with inline validation feedback.
    TextArea {
        id: String,
        label: String,
        #[serde(default)]
        value: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        placeholder: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rows: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        validation_error: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_change_action: Option<String>,
    },
    /// Dropdown menu button with nested submenu items, shortcuts, and check states.
    MenuButton {
        id: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icon: Option<String>,
        items: Vec<MenuActionItem>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        disabled: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        compact: bool,
    },
    /// Virtualized disclosure tree with stable keys, expansion, selection, and context actions.
    Tree {
        id: String,
        nodes: Vec<TreeNodeItem>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        selected_keys: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_select_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_toggle_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_activate_action: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        context_menu: Vec<ContextMenuItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        empty_text: Option<String>,
    },
    /// Virtualized table with column metadata, range requests, multi-select, and loading/error states.
    VirtualTable {
        spec: Box<VirtualTableSpec>,
    },
    /// Searchable list with built-in filter input, selection, loading, error, and empty states.
    SearchableList {
        id: String,
        #[serde(default)]
        query: String,
        #[serde(default)]
        placeholder: String,
        items: Vec<SearchListItem>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_query_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_select_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_activate_action: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        loading: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        empty_text: Option<String>,
    },
    /// Structured confirmation or input dialog card.
    Dialog {
        id: String,
        title: String,
        #[serde(default)]
        tone: BadgeTone,
        body: Vec<Node>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confirm_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cancel_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dismiss_action: Option<String>,
    },
    /// Actionable notification card matching host notification styling.
    Notification {
        id: String,
        title: String,
        message: String,
        #[serde(default)]
        tone: BadgeTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dismiss_action: Option<String>,
    },
    /// Unified empty, loading, or error state surface with optional retry action.
    StateNotice {
        notice_kind: StateNoticeKind,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action_label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
    },
    /// Explicit scrollable viewport container with stable scroll persistence key.
    ScrollArea {
        scroll_id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        horizontal: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_height: Option<f32>,
        children: Vec<Node>,
    },
    /// Reusable themed vector icon by Phosphor name.
    Icon {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<f32>,
        #[serde(default)]
        tone: TextTone,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        a11y_name: Option<String>,
    },
    /// Form container grouping labeled fields with optional submit action.
    Form {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        submit_action: Option<String>,
        children: Vec<Node>,
    },
    /// Labeled form field wrapper with description and inline validation error message.
    FormField {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        validation_error: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        required: bool,
        control: Box<Node>,
    },
    /// Domain surface: hex/ASCII byte viewer with address selection and highlight ranges.
    HexView {
        id: String,
        base_address: u64,
        bytes_hex: String,
        #[serde(default = "default_bytes_per_row")]
        bytes_per_row: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_address: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        highlights: Vec<HexHighlightRange>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_select_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_navigate_action: Option<String>,
    },
    /// Domain surface: node-and-edge graph with optional overview mini-map.
    GraphView {
        id: String,
        nodes: Vec<OutputGraphNode>,
        edges: Vec<OutputGraphEdge>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selected_node: Option<String>,
        #[serde(default = "default_true_bool")]
        show_minimap: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_select_action: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_navigate_action: Option<String>,
    },
    /// Domain surface: side-by-side or unified diff viewer.
    DiffView {
        id: String,
        left_title: String,
        right_title: String,
        rows: Vec<DiffLineRow>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unified: bool,
    },
    /// Domain surface: structured property/header/type inspector with collapsible sections.
    Inspector {
        id: String,
        title: String,
        sections: Vec<InspectorSection>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_action: Option<String>,
    },
    /// Domain surface: conversation or tool execution transcript block.
    TranscriptBlock {
        id: String,
        #[serde(default)]
        role: TranscriptRole,
        title: String,
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default)]
        badge_tone: BadgeTone,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        collapsible: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        collapsed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        details: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on_toggle_action: Option<String>,
    },
}

fn default_bytes_per_row() -> usize {
    16
}

fn default_true_bool() -> bool {
    true
}

impl Node {
    /// Canonical serde tag name matching the JSON `"kind"` discriminant.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Text { .. } => "text",
            Self::Code { .. } => "code",
            Self::Input { .. } => "input",
            Self::Checkbox { .. } => "checkbox",
            Self::Select { .. } => "select",
            Self::Button { .. } => "button",
            Self::IconButton { .. } => "iconButton",
            Self::Divider => "divider",
            Self::FilePickerButton { .. } => "filePickerButton",
            Self::Row { .. } => "row",
            Self::Column { .. } => "column",
            Self::Table { .. } => "table",
            Self::Progress { .. } => "progress",
            Self::Split { .. } => "split",
            Self::Tabs { .. } => "tabs",
            Self::Badge { .. } => "badge",
            Self::StatusBar { .. } => "statusBar",
            Self::Banner { .. } => "banner",
            Self::HeaderBar { .. } => "headerBar",
            Self::StyledText { .. } => "styledText",
            Self::RichText { .. } => "richText",
            Self::CodeView { .. } => "codeView",
            Self::Pill { .. } => "pill",
            Self::PickerChip { .. } => "pickerChip",
            Self::SearchInput { .. } => "searchInput",
            Self::KeyValue { .. } => "keyValue",
            Self::SectionHeader { .. } => "sectionHeader",
            Self::ListRow { .. } => "listRow",
            Self::Panel { .. } => "panel",
            Self::FlexRow { .. } => "flexRow",
            Self::Center { .. } => "center",
            Self::SplitPane { .. } => "splitPane",
            Self::Switch { .. } => "switch",
            Self::RadioGroup { .. } => "radioGroup",
            Self::Disclosure { .. } => "disclosure",
            Self::TextArea { .. } => "textArea",
            Self::MenuButton { .. } => "menuButton",
            Self::Tree { .. } => "tree",
            Self::VirtualTable { .. } => "virtualTable",
            Self::SearchableList { .. } => "searchableList",
            Self::Dialog { .. } => "dialog",
            Self::Notification { .. } => "notification",
            Self::StateNotice { .. } => "stateNotice",
            Self::ScrollArea { .. } => "scrollArea",
            Self::Icon { .. } => "icon",
            Self::Form { .. } => "form",
            Self::FormField { .. } => "formField",
            Self::HexView { .. } => "hexView",
            Self::GraphView { .. } => "graphView",
            Self::DiffView { .. } => "diffView",
            Self::Inspector { .. } => "inspector",
            Self::TranscriptBlock { .. } => "transcriptBlock",
        }
    }

    /// Every canonical JSON `"kind"` discriminant defined by [`Node`].
    pub const ALL_KIND_NAMES: &'static [&'static str] = &[
        "text",
        "code",
        "input",
        "checkbox",
        "select",
        "button",
        "iconButton",
        "divider",
        "filePickerButton",
        "row",
        "column",
        "table",
        "progress",
        "split",
        "tabs",
        "badge",
        "statusBar",
        "banner",
        "headerBar",
        "styledText",
        "richText",
        "codeView",
        "pill",
        "pickerChip",
        "searchInput",
        "keyValue",
        "sectionHeader",
        "listRow",
        "panel",
        "flexRow",
        "center",
        "splitPane",
        "switch",
        "radioGroup",
        "disclosure",
        "textArea",
        "menuButton",
        "tree",
        "virtualTable",
        "searchableList",
        "dialog",
        "notification",
        "stateNotice",
        "scrollArea",
        "icon",
        "form",
        "formField",
        "hexView",
        "graphView",
        "diffView",
        "inspector",
        "transcriptBlock",
    ];
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    pub binary_id: Option<String>,
    pub binary_name: Option<String>,
    /// Active file for native dissector plugins with binary_read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dissector_view: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub embedded_managed: bool,
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<InstanceIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SelectionSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<ThemeSnapshot>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_session_state: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_state: Option<ScopedViewState>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Action {
    pub plugin_id: String,
    pub widget_id: String,
    pub action: String,
    #[serde(default)]
    pub values: HashMap<String, Value>,
    #[serde(default)]
    pub context: Context,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_event: Option<UiEvent>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub widgets: Vec<Widget>,
    #[serde(default)]
    pub state: Value,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "mcpResult",
        alias = "mcp_result"
    )]
    pub mcp_result: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "archResult",
        alias = "arch_result"
    )]
    pub arch_result: Option<crate::arch::ArchCallResponse>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        rename = "hostCommands",
        alias = "host_commands"
    )]
    pub host_commands: Vec<HostCommand>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "refreshIntervalMs",
        alias = "refresh_interval_ms"
    )]
    pub refresh_interval_ms: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "sharedSessionState"
    )]
    pub shared_session_state: Option<Value>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "scopedState"
    )]
    pub scoped_state: Option<ScopedViewState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<HostSubscription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<RequestProgress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<PluginErrorInfo>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        rename = "rowPatches"
    )]
    pub row_patches: Vec<RowPatch>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "analysisOutput"
    )]
    pub analysis_output: Option<AnalysisOutputResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "requestId"
    )]
    pub request_id: Option<String>,
}

impl Output {
    /// Return a single tab view rendered natively by GDK.
    pub fn tab(id: impl Into<String>, title: impl Into<String>, content: Node) -> Self {
        Self {
            widgets: vec![Widget::new(id, title, content).region("tab")],
            ..Self::default()
        }
    }

    /// Return an empty UI output while persisting plugin state.
    pub fn empty(state: Value) -> Self {
        Self {
            state,
            ..Self::default()
        }
    }

    /// Append an extra widget (for example a secondary OS window with `region("window")`).
    pub fn with_widget(mut self, widget: Widget) -> Self {
        self.widgets.push(widget);
        self
    }

    /// Request periodic host-driven `"tick"` actions while this plugin's view or window is visible.
    pub fn with_refresh_interval_ms(mut self, interval_ms: Option<u64>) -> Self {
        self.refresh_interval_ms = interval_ms;
        self
    }

    /// Attach persisted JSON state to this output.
    pub fn with_state(mut self, state: Value) -> Self {
        self.state = state;
        self
    }

    /// Attach shared-session state visible across sibling instances of this plugin.
    pub fn with_shared_session_state(mut self, state: Value) -> Self {
        self.shared_session_state = Some(state);
        self
    }

    /// Attach versioned, scoped serializable view state.
    pub fn with_scoped_state(mut self, scoped: ScopedViewState) -> Self {
        self.scoped_state = Some(scoped);
        self
    }

    /// Declare host change subscriptions for this instance (stopped automatically on hide/dispose).
    pub fn with_subscriptions(
        mut self,
        subscriptions: impl IntoIterator<Item = HostSubscription>,
    ) -> Self {
        self.subscriptions = subscriptions.into_iter().collect();
        self
    }

    /// Attach progress feedback for an active long-running request.
    pub fn with_progress(mut self, progress: RequestProgress) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Attach a structured local error without taking down unrelated workspace surfaces.
    pub fn with_error(mut self, error: PluginErrorInfo) -> Self {
        self.error = Some(error);
        self
    }

    /// Attach incremental table row patches.
    pub fn with_row_patches(mut self, patches: impl IntoIterator<Item = RowPatch>) -> Self {
        self.row_patches = patches.into_iter().collect();
        self
    }

    /// Attach a structured analysis output response (pseudocode, IL, or custom presentation).
    pub fn with_analysis_output(mut self, response: AnalysisOutputResponse) -> Self {
        self.analysis_output = Some(response);
        self
    }

    /// Attach an MCP tool result payload to this output.
    pub fn with_mcp_result(mut self, result: Value) -> Self {
        self.mcp_result = Some(result);
        self
    }

    /// Attach an architecture engine response payload to this output.
    pub fn with_arch_result(mut self, result: crate::arch::ArchCallResponse) -> Self {
        self.arch_result = Some(result);
        self
    }

    /// Attach host-side commands to execute after rendering this output.
    pub fn with_host_commands(mut self, commands: Vec<HostCommand>) -> Self {
        self.host_commands = commands;
        self
    }
}

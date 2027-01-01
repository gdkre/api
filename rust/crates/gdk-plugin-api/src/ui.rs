//! Ergonomic fluent builders for constructing declarative GDK plugin UI trees.

use crate::analysis_output::{OutputGraphEdge, OutputGraphNode};
use crate::widgets::{
    BadgeTone, DiffLineRow, HexHighlightRange, InspectorSection, MenuActionItem, Node,
    SearchListItem, SplitDirection, StateNoticeKind, SyntaxLanguage, TabItem, TextSpan, TextTone,
    TranscriptRole, TreeNodeItem, VirtualColumnSpec, VirtualTableSpec,
};

/// Plain text label.
pub fn text(text: impl Into<String>) -> Node {
    Node::Text { text: text.into() }
}

/// Monospace code block.
pub fn code(text: impl Into<String>) -> Node {
    Node::Code { text: text.into() }
}

/// Single-line text input field.
pub fn input(id: impl Into<String>, label: impl Into<String>, value: impl Into<String>) -> Node {
    Node::Input {
        id: id.into(),
        label: label.into(),
        value: value.into(),
        placeholder: None,
        width: None,
        on_change_action: None,
    }
}

/// Boolean toggle checkbox.
pub fn checkbox(id: impl Into<String>, label: impl Into<String>, value: bool) -> Node {
    Node::Checkbox {
        id: id.into(),
        label: label.into(),
        value,
        on_change_action: None,
    }
}

/// Dropdown selector.
pub fn select<I, S>(
    id: impl Into<String>,
    label: impl Into<String>,
    options: I,
    value: impl Into<String>,
) -> Node
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Node::Select {
        id: id.into(),
        label: label.into(),
        options: options.into_iter().map(Into::into).collect(),
        value: value.into(),
    }
}

/// Clickable action button.
pub fn button(action: impl Into<String>, label: impl Into<String>) -> Node {
    Node::Button {
        action: action.into(),
        label: label.into(),
        primary: false,
        danger: false,
        disabled: false,
    }
}

/// Compact toolbar icon button with optional hover tooltip.
pub fn icon_button(
    action: impl Into<String>,
    icon: impl Into<String>,
    tooltip: impl Into<String>,
) -> Node {
    Node::IconButton {
        action: action.into(),
        icon: icon.into(),
        tooltip: Some(tooltip.into()),
        active: false,
        primary: false,
        danger: false,
        disabled: false,
    }
}

/// Subtle visual divider between toolbar icon groups.
pub fn divider() -> Node {
    Node::Divider
}

/// Horizontal flex container.
pub fn row(children: impl IntoIterator<Item = Node>) -> Node {
    Node::Row {
        children: children.into_iter().collect(),
    }
}

/// Vertical flex container.
pub fn column(children: impl IntoIterator<Item = Node>) -> Node {
    Node::Column {
        children: children.into_iter().collect(),
    }
}

/// Structured data table.
pub fn table<C, CS, R, RS>(columns: C, rows: R) -> Node
where
    C: IntoIterator<Item = CS>,
    CS: Into<String>,
    R: IntoIterator<Item = RS>,
    RS: IntoIterator<Item = CS>,
{
    Node::Table {
        columns: columns.into_iter().map(Into::into).collect(),
        rows: rows
            .into_iter()
            .map(|r| r.into_iter().map(Into::into).collect())
            .collect(),
        column_widths: Vec::new(),
        row_keys: Vec::new(),
        row_depths: Vec::new(),
        row_tones: Vec::new(),
        cell_tones: Vec::new(),
        selected_key: None,
        select_action: None,
        double_click_action: None,
        sort_column: None,
        sort_ascending: false,
        sort_action: None,
        context_menu: Vec::new(),
        max_height: None,
        empty_text: None,
    }
}

/// Progress bar with label.
pub fn progress(label: impl Into<String>, value: f64, max: f64) -> Node {
    Node::Progress {
        label: label.into(),
        value,
        max,
    }
}

/// Two-pane split container (horizontal left/right or vertical top/bottom).
pub fn split(direction: SplitDirection, ratio: Option<f32>, first: Node, second: Node) -> Node {
    Node::Split {
        direction,
        ratio,
        first: Box::new(first),
        second: Box::new(second),
    }
}

/// Horizontal left/right split container.
pub fn hsplit(ratio: f32, left: Node, right: Node) -> Node {
    split(SplitDirection::Horizontal, Some(ratio), left, right)
}

/// Vertical top/bottom split container.
pub fn vsplit(ratio: f32, top: Node, bottom: Node) -> Node {
    split(SplitDirection::Vertical, Some(ratio), top, bottom)
}

/// Tabbed container.
pub fn tabs(active: Option<impl Into<String>>, tabs: impl IntoIterator<Item = TabItem>) -> Node {
    Node::Tabs {
        active: active.map(Into::into),
        tabs: tabs.into_iter().collect(),
        on_change_action: None,
        trailing: Vec::new(),
    }
}

/// Compact `|`-separated status footer bar.
pub fn status_bar<I, S>(items: I) -> Node
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Node::StatusBar {
        items: items.into_iter().map(Into::into).collect(),
    }
}

/// Inline status or error banner.
pub fn banner(text: impl Into<String>, tone: BadgeTone, dismiss_action: Option<String>) -> Node {
    Node::Banner {
        text: text.into(),
        tone,
        dismiss_action,
    }
}

/// One tab pane for [`tabs`].
pub fn tab_item(id: impl Into<String>, label: impl Into<String>, content: Node) -> TabItem {
    TabItem {
        id: id.into(),
        label: label.into(),
        content,
    }
}

/// Neutral pill badge.
pub fn badge(text: impl Into<String>) -> Node {
    badge_with_tone(text, BadgeTone::Neutral)
}

/// Semantic pill badge with explicit tone.
pub fn badge_with_tone(text: impl Into<String>, tone: BadgeTone) -> Node {
    Node::Badge {
        text: text.into(),
        tone,
    }
}

/// Flush 30px workspace header bar with left and right control groups.
pub fn header_bar(
    left: impl IntoIterator<Item = Node>,
    right: impl IntoIterator<Item = Node>,
) -> Node {
    Node::HeaderBar {
        left: left.into_iter().collect(),
        right: right.into_iter().collect(),
    }
}

/// Styled/sized/syntax-highlighted text node.
pub fn styled_text(text: impl Into<String>, tone: TextTone, size: Option<f32>) -> Node {
    Node::StyledText {
        text: text.into(),
        tone,
        size,
        language: SyntaxLanguage::Plain,
    }
}

/// Inline multi-span rich text.
pub fn rich_text(spans: impl IntoIterator<Item = TextSpan>, size: Option<f32>) -> Node {
    Node::RichText {
        spans: spans.into_iter().collect(),
        size,
    }
}

/// One span for [`rich_text`].
pub fn span(text: impl Into<String>, tone: TextTone) -> TextSpan {
    TextSpan {
        text: text.into(),
        tone,
        language: SyntaxLanguage::Plain,
    }
}

/// Editor-style syntax-highlighted code viewer with optional line numbers and copy button.
pub fn code_view(
    lines: impl IntoIterator<Item = impl Into<String>>,
    language: SyntaxLanguage,
    line_numbers: bool,
    copy_text: Option<String>,
) -> Node {
    Node::CodeView {
        lines: lines.into_iter().map(Into::into).collect(),
        language,
        line_numbers,
        copy_text,
    }
}

/// Selectable mode, scope, or filter pill button.
pub fn pill(
    action: impl Into<String>,
    label: impl Into<String>,
    active: bool,
    compact: bool,
) -> Node {
    Node::Pill {
        action: action.into(),
        action_value: None,
        label: label.into(),
        active,
        compact,
        disabled: false,
    }
}

/// Two-part file picker chip (`prefix | value`) backed by a native file dialog.
pub fn picker_chip(
    action: impl Into<String>,
    prefix: impl Into<String>,
    value: impl Into<String>,
    filled: bool,
    prompt: impl Into<String>,
    tooltip: Option<String>,
) -> Node {
    Node::PickerChip {
        action: action.into(),
        prefix: prefix.into(),
        value: value.into(),
        filled,
        prompt: Some(prompt.into()),
        tooltip,
        disabled: false,
    }
}

/// Full-width single-line search input.
pub fn search_input(
    id: impl Into<String>,
    value: impl Into<String>,
    placeholder: impl Into<String>,
    on_change_action: Option<String>,
) -> Node {
    Node::SearchInput {
        id: id.into(),
        value: value.into(),
        placeholder: placeholder.into(),
        on_change_action,
    }
}

/// Compact key-value metadata row.
pub fn key_value(label: impl Into<String>, value: impl Into<String>) -> Node {
    Node::KeyValue {
        label: label.into(),
        value: value.into(),
        label_width: Some(96.0),
        value_tone: TextTone::Bright,
    }
}

/// Centered full-bleed landing or empty-state container.
pub fn center(children: impl IntoIterator<Item = Node>, gap: Option<f32>) -> Node {
    Node::Center {
        children: children.into_iter().collect(),
        gap,
    }
}

/// Full-height flush horizontal split pane with a fixed sidebar width.
pub fn split_pane_fixed(first_width: f32, first: Node, second: Node) -> Node {
    Node::SplitPane {
        first_width: Some(first_width),
        ratio: None,
        first: Box::new(first),
        second: Box::new(second),
    }
}

/// Toggle switch control matching the host switch primitive.
pub fn switch(
    id: impl Into<String>,
    label: impl Into<String>,
    checked: bool,
    on_change_action: Option<String>,
) -> Node {
    Node::Switch {
        id: id.into(),
        label: label.into(),
        checked,
        disabled: false,
        on_change_action,
        a11y_name: None,
    }
}

/// Mutually exclusive radio group control.
pub fn radio_group<I, S>(
    id: impl Into<String>,
    label: impl Into<String>,
    options: I,
    value: impl Into<String>,
    horizontal: bool,
    on_change_action: Option<String>,
) -> Node
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Node::RadioGroup {
        id: id.into(),
        label: label.into(),
        options: options.into_iter().map(Into::into).collect(),
        value: value.into(),
        horizontal,
        disabled: false,
        on_change_action,
    }
}

/// Collapsible disclosure section.
pub fn disclosure(
    id: impl Into<String>,
    label: impl Into<String>,
    expanded: bool,
    on_toggle_action: Option<String>,
    children: impl IntoIterator<Item = Node>,
) -> Node {
    Node::Disclosure {
        id: id.into(),
        label: label.into(),
        summary: None,
        expanded,
        on_toggle_action,
        children: children.into_iter().collect(),
    }
}

/// Multiline text input with optional inline validation error.
pub fn text_area(
    id: impl Into<String>,
    label: impl Into<String>,
    value: impl Into<String>,
    placeholder: Option<String>,
    rows: Option<usize>,
) -> Node {
    Node::TextArea {
        id: id.into(),
        label: label.into(),
        value: value.into(),
        placeholder,
        rows,
        validation_error: None,
        disabled: false,
        on_change_action: None,
    }
}

/// Dropdown menu button supporting nested submenu entries and shortcuts.
pub fn menu_button(
    id: impl Into<String>,
    label: impl Into<String>,
    items: impl IntoIterator<Item = MenuActionItem>,
) -> Node {
    Node::MenuButton {
        id: id.into(),
        label: label.into(),
        icon: None,
        items: items.into_iter().collect(),
        disabled: false,
        compact: false,
    }
}

/// Virtualized disclosure tree with stable node keys.
pub fn tree(id: impl Into<String>, nodes: impl IntoIterator<Item = TreeNodeItem>) -> Node {
    Node::Tree {
        id: id.into(),
        nodes: nodes.into_iter().collect(),
        selected_keys: Vec::new(),
        on_select_action: None,
        on_toggle_action: None,
        on_activate_action: None,
        context_menu: Vec::new(),
        empty_text: None,
    }
}

/// Virtualized table with column metadata, range requests, and persistent IDs.
pub fn virtual_table(spec: VirtualTableSpec) -> Node {
    Node::VirtualTable {
        spec: Box::new(spec),
    }
}

/// Convenience helper for one column in a [`VirtualTableSpec`].
pub fn virtual_column(
    id: impl Into<String>,
    label: impl Into<String>,
    width: f32,
) -> VirtualColumnSpec {
    VirtualColumnSpec {
        id: id.into(),
        label: label.into(),
        width,
        sortable: true,
        align_right: false,
        pinned: false,
        hidden: false,
    }
}

/// Searchable list with built-in filter input and loading/error/empty states.
pub fn searchable_list(
    id: impl Into<String>,
    query: impl Into<String>,
    placeholder: impl Into<String>,
    items: impl IntoIterator<Item = SearchListItem>,
) -> Node {
    Node::SearchableList {
        id: id.into(),
        query: query.into(),
        placeholder: placeholder.into(),
        items: items.into_iter().collect(),
        selected_key: None,
        on_query_action: None,
        on_select_action: None,
        on_activate_action: None,
        loading: false,
        error: None,
        empty_text: None,
    }
}

/// Structured confirmation or input dialog card.
pub fn dialog(
    id: impl Into<String>,
    title: impl Into<String>,
    body: impl IntoIterator<Item = Node>,
    confirm_label: Option<String>,
    confirm_action: Option<String>,
    dismiss_action: Option<String>,
) -> Node {
    Node::Dialog {
        id: id.into(),
        title: title.into(),
        tone: BadgeTone::Neutral,
        body: body.into_iter().collect(),
        confirm_label,
        confirm_action,
        cancel_label: Some("cancel".into()),
        dismiss_action,
    }
}

/// Actionable notification card matching host notifications.
pub fn notification(
    id: impl Into<String>,
    title: impl Into<String>,
    message: impl Into<String>,
    tone: BadgeTone,
) -> Node {
    Node::Notification {
        id: id.into(),
        title: title.into(),
        message: message.into(),
        tone,
        action_label: None,
        action: None,
        dismiss_action: None,
    }
}

/// Unified empty, loading, or error state notice.
pub fn state_notice(
    notice_kind: StateNoticeKind,
    title: impl Into<String>,
    detail: Option<String>,
) -> Node {
    Node::StateNotice {
        notice_kind,
        title: title.into(),
        detail,
        action_label: None,
        action: None,
    }
}

/// Explicit scrollable viewport container.
pub fn scroll_area(scroll_id: impl Into<String>, children: impl IntoIterator<Item = Node>) -> Node {
    Node::ScrollArea {
        scroll_id: scroll_id.into(),
        horizontal: false,
        max_height: None,
        children: children.into_iter().collect(),
    }
}

/// Reusable themed vector icon.
pub fn icon(name: impl Into<String>, size: Option<f32>, tone: TextTone) -> Node {
    Node::Icon {
        name: name.into(),
        size,
        tone,
        a11y_name: None,
    }
}

/// Form container grouping labeled fields.
pub fn form(
    id: impl Into<String>,
    submit_action: Option<String>,
    children: impl IntoIterator<Item = Node>,
) -> Node {
    Node::Form {
        id: id.into(),
        submit_action,
        children: children.into_iter().collect(),
    }
}

/// Labeled form field with optional description and validation error.
pub fn form_field(
    label: impl Into<String>,
    description: Option<String>,
    validation_error: Option<String>,
    control: Node,
) -> Node {
    Node::FormField {
        label: label.into(),
        description,
        validation_error,
        required: false,
        control: Box::new(control),
    }
}

/// Domain surface: hex and ASCII byte viewer.
pub fn hex_view(
    id: impl Into<String>,
    base_address: u64,
    bytes_hex: impl Into<String>,
    highlights: impl IntoIterator<Item = HexHighlightRange>,
) -> Node {
    Node::HexView {
        id: id.into(),
        base_address,
        bytes_hex: bytes_hex.into(),
        bytes_per_row: 16,
        selected_address: None,
        highlights: highlights.into_iter().collect(),
        on_select_action: None,
        on_navigate_action: None,
    }
}

/// Domain surface: interactive graph with optional mini-map.
pub fn graph_view(
    id: impl Into<String>,
    nodes: impl IntoIterator<Item = OutputGraphNode>,
    edges: impl IntoIterator<Item = OutputGraphEdge>,
    show_minimap: bool,
) -> Node {
    Node::GraphView {
        id: id.into(),
        nodes: nodes.into_iter().collect(),
        edges: edges.into_iter().collect(),
        selected_node: None,
        show_minimap,
        on_select_action: None,
        on_navigate_action: None,
    }
}

/// Domain surface: side-by-side or unified diff viewer.
pub fn diff_view(
    id: impl Into<String>,
    left_title: impl Into<String>,
    right_title: impl Into<String>,
    rows: impl IntoIterator<Item = DiffLineRow>,
    unified: bool,
) -> Node {
    Node::DiffView {
        id: id.into(),
        left_title: left_title.into(),
        right_title: right_title.into(),
        rows: rows.into_iter().collect(),
        unified,
    }
}

/// Domain surface: structured property/header/type inspector.
pub fn inspector(
    id: impl Into<String>,
    title: impl Into<String>,
    sections: impl IntoIterator<Item = InspectorSection>,
) -> Node {
    Node::Inspector {
        id: id.into(),
        title: title.into(),
        sections: sections.into_iter().collect(),
        on_action: None,
    }
}

/// Domain surface: AI/tool transcript block.
pub fn transcript_block(
    id: impl Into<String>,
    role: TranscriptRole,
    title: impl Into<String>,
    body: impl Into<String>,
) -> Node {
    Node::TranscriptBlock {
        id: id.into(),
        role,
        title: title.into(),
        body: body.into(),
        status: None,
        badge_tone: BadgeTone::Neutral,
        collapsible: false,
        collapsed: false,
        details: None,
        timestamp: None,
        on_toggle_action: None,
    }
}

//! Developer tooling for validating plugin manifests, capabilities, keybinds, and outputs,
//! inspecting widget trees and event traces, generating contract reference tables, and running
//! automated smoke tests across edge cases (missing context, long input, failure, multi-instance).

use std::collections::{BTreeMap, HashSet};

use gdk_api::Capability;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::contributions::{ExtensionPoint, PlacementOp};
use crate::lifecycle::{
    InstanceIdentity, MAX_ANALYSIS_OUTPUTS, MAX_COMMANDS, MAX_CONTRIBUTIONS, MAX_NODES_PER_WIDGET,
    MAX_SETTINGS_SCHEMA, MAX_STATE_BYTES, MAX_SUBSCRIPTIONS, MAX_TABLE_ROWS_PER_PAYLOAD,
    MAX_TREE_DEPTH, MAX_WIDGETS_PER_OUTPUT, MIN_UI_SCHEMA_VERSION, UI_SCHEMA_VERSION, UiEvent,
    is_valid_identifier,
};
use crate::manifest::{
    Event, Invocation, Manifest, NativePlugin, PluginKind, Runtime, dispatch_native_plugin,
};
use crate::widgets::{Action, Context, Node, Output};

/// Severity for a validator or capability checker diagnostic.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
}

/// Actionable validation diagnostic pointing at the exact contribution/field path.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ValidationDiagnostic {
    pub severity: DiagnosticSeverity,
    pub code: String,
    /// Exact JSON-style path (for example `contributions[2].requiredCapabilities[0]`).
    pub path: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

impl ValidationDiagnostic {
    fn error(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code: code.into(),
            path: path.into(),
            message: message.into(),
            suggestion: None,
        }
    }

    fn warning(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            code: code.into(),
            path: path.into(),
            message: message.into(),
            suggestion: None,
        }
    }

    fn with_suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = Some(suggestion.into());
        self
    }

    /// Returns `true` when this diagnostic is a hard validation error.
    #[must_use]
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, DiagnosticSeverity::Error)
    }
}

impl std::fmt::Display for ValidationDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sev = match self.severity {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
        };
        write!(f, "{sev}[{}] {}: {}", self.code, self.path, self.message)?;
        if let Some(hint) = &self.suggestion {
            write!(f, " (hint: {hint})")?;
        }
        Ok(())
    }
}

/// Returns `true` if any diagnostic in `diags` is a hard error.
#[must_use]
pub fn has_errors(diags: &[ValidationDiagnostic]) -> bool {
    diags.iter().any(ValidationDiagnostic::is_error)
}

/// Validate a plugin [`Manifest`] returning every error and warning with exact field paths.
#[must_use]
pub fn validate_manifest_detailed(manifest: &Manifest) -> Vec<ValidationDiagnostic> {
    let mut diags = Vec::new();

    if manifest.api_version != gdk_api::API_VERSION {
        diags.push(
            ValidationDiagnostic::error(
                "unsupported_api_version",
                "apiVersion",
                format!(
                    "manifest apiVersion {} does not match host {}",
                    manifest.api_version,
                    gdk_api::API_VERSION
                ),
            )
            .with_suggestion(format!("set \"apiVersion\": {}", gdk_api::API_VERSION)),
        );
    }

    if let Some(range) = manifest.ui_schema
        && range.negotiate_host().is_none()
    {
        diags.push(
            ValidationDiagnostic::error(
                "unsupported_ui_schema",
                "uiSchema",
                format!(
                    "uiSchema range {}..={} does not overlap host {}..={}",
                    range.min, range.max, MIN_UI_SCHEMA_VERSION, UI_SCHEMA_VERSION
                ),
            )
            .with_suggestion(format!(
                "set \"uiSchema\": {{ \"min\": {MIN_UI_SCHEMA_VERSION}, \"max\": {UI_SCHEMA_VERSION} }}"
            )),
        );
    }

    if !is_valid_identifier(&manifest.id) {
        diags.push(
            ValidationDiagnostic::error(
                "invalid_plugin_id",
                "id",
                format!("invalid plugin id '{}'", manifest.id),
            )
            .with_suggestion(
                "use reverse-DNS ASCII matching [A-Za-z0-9._-]+, e.g. example.my-plugin",
            ),
        );
    } else if manifest.id.starts_with("gdk.") {
        diags.push(
            ValidationDiagnostic::error(
                "reserved_plugin_id",
                "id",
                format!("plugin id '{}' uses reserved 'gdk.' namespace", manifest.id),
            )
            .with_suggestion(
                "use your publisher namespace such as '<username>.*' (or 'example.*' locally)",
            ),
        );
    }

    if manifest.name.trim().is_empty() || manifest.name.len() > 160 {
        diags.push(ValidationDiagnostic::error(
            "invalid_name",
            "name",
            "plugin name must be 1..=160 non-blank bytes",
        ));
    }

    if manifest.version.trim().is_empty() || manifest.version.len() > 80 {
        diags.push(ValidationDiagnostic::error(
            "invalid_version",
            "version",
            "plugin version must be 1..=80 non-blank bytes",
        ));
    }

    if manifest.kind == PluginKind::Plugin && manifest.runtime == Runtime::Declarative {
        diags.push(
            ValidationDiagnostic::error(
                "unsupported_runtime",
                "runtime",
                "runtime 'declarative' is only valid for kind 'theme' or 'agent'",
            )
            .with_suggestion("set runtime to 'native', or change kind to 'theme'/'agent'"),
        );
    }

    if manifest.kind == PluginKind::Plugin
        && matches!(manifest.runtime, Runtime::Native)
        && manifest.entry.trim().is_empty()
    {
        diags.push(
            ValidationDiagnostic::error(
                "missing_entry",
                "entry",
                "executable plugins must specify a relative 'entry' library path",
            )
            .with_suggestion("set \"entry\" to your compiled .dll/.so/.dylib file"),
        );
    } else if manifest.entry.contains("..")
        || manifest.entry.starts_with('/')
        || manifest.entry.starts_with('\\')
    {
        diags.push(ValidationDiagnostic::error(
            "invalid_entry_path",
            "entry",
            format!(
                "entry '{}' must be a relative path contained inside the plugin folder",
                manifest.entry
            ),
        ));
    }

    // Capabilities check
    diags.extend(check_capabilities(manifest));

    let cap_set: HashSet<Capability> = manifest.capabilities.iter().copied().collect();

    // Contributions check with exact indices
    if manifest.contributions.len() > MAX_CONTRIBUTIONS {
        diags.push(ValidationDiagnostic::error(
            "too_many_contributions",
            "contributions",
            format!(
                "found {} contributions (max {MAX_CONTRIBUTIONS})",
                manifest.contributions.len()
            ),
        ));
    }
    let mut contrib_ids = HashSet::new();
    for (idx, contrib) in manifest.contributions.iter().enumerate() {
        let base = format!("contributions[{idx}]");
        if !is_valid_identifier(&contrib.id) {
            diags.push(ValidationDiagnostic::error(
                "invalid_contribution_id",
                format!("{base}.id"),
                format!("invalid contribution id '{}'", contrib.id),
            ));
        } else if !contrib_ids.insert(contrib.id.as_str()) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_contribution_id",
                format!("{base}.id"),
                format!("duplicate contribution id '{}'", contrib.id),
            ));
        }
        if contrib.label.trim().is_empty() || contrib.label.len() > 80 {
            diags.push(ValidationDiagnostic::error(
                "invalid_contribution_label",
                format!("{base}.label"),
                format!(
                    "contribution '{}' label must be 1..=80 non-blank bytes",
                    contrib.id
                ),
            ));
        }
        for (cidx, cap) in contrib.required_capabilities.iter().enumerate() {
            if !cap_set.contains(cap) {
                diags.push(
                    ValidationDiagnostic::error(
                        "undeclared_capability",
                        format!("{base}.requiredCapabilities[{cidx}]"),
                        format!(
                            "contribution '{}' requires {:?}, which is not listed in manifest capabilities",
                            contrib.id, cap
                        ),
                    )
                    .with_suggestion("add this capability to top-level 'capabilities'"),
                );
            }
        }
        if let PlacementOp::Replace { target } = &contrib.placement {
            if target.trim().is_empty() {
                diags.push(ValidationDiagnostic::error(
                    "empty_replace_target",
                    format!("{base}.placement.target"),
                    format!(
                        "replace placement on '{}' requires a non-empty target ID",
                        contrib.id
                    ),
                ));
            } else if !contrib.point.allows_user_replacement() {
                diags.push(
                    ValidationDiagnostic::warning(
                        "non_replaceable_extension_point",
                        format!("{base}.point"),
                        format!(
                            "extension point '{}' is additive and does not support user opt-in replacement of '{target}'",
                            contrib.point.as_id()
                        ),
                    )
                    .with_suggestion("use PlacementOp::Attach or choose a replaceable extension point"),
                );
            } else {
                diags.push(ValidationDiagnostic::warning(
                    "opt_in_replacement_only",
                    format!("{base}.placement"),
                    format!(
                        "replacement for '{target}' will never auto-activate; users must opt in via Settings"
                    ),
                ));
            }
        }
        if matches!(
            contrib.point,
            ExtensionPoint::SymbolsColumn
                | ExtensionPoint::SectionsColumn
                | ExtensionPoint::StringsColumn
                | ExtensionPoint::XrefsColumn
        ) && contrib.column.is_none()
        {
            diags.push(
                ValidationDiagnostic::warning(
                    "missing_column_metadata",
                    format!("{base}.column"),
                    format!(
                        "column contribution '{}' on '{}' omits 'column' metadata",
                        contrib.id,
                        contrib.point.as_id()
                    ),
                )
                .with_suggestion(
                    "provide column { id, label, defaultWidth, sortable, alignRight }",
                ),
            );
        }
    }

    // Settings schema check
    if manifest.settings_schema.len() > MAX_SETTINGS_SCHEMA {
        diags.push(ValidationDiagnostic::error(
            "too_many_settings",
            "settingsSchema",
            format!(
                "found {} settings (max {MAX_SETTINGS_SCHEMA})",
                manifest.settings_schema.len()
            ),
        ));
    }
    let mut setting_keys = HashSet::new();
    for (idx, setting) in manifest.settings_schema.iter().enumerate() {
        let base = format!("settingsSchema[{idx}]");
        if !is_valid_identifier(&setting.key) {
            diags.push(ValidationDiagnostic::error(
                "invalid_setting_key",
                format!("{base}.key"),
                format!("invalid setting key '{}'", setting.key),
            ));
        } else if !setting_keys.insert(setting.key.as_str()) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_setting_key",
                format!("{base}.key"),
                format!("duplicate setting key '{}'", setting.key),
            ));
        }
        if setting.label.trim().is_empty() || setting.label.len() > 120 {
            diags.push(ValidationDiagnostic::error(
                "invalid_setting_label",
                format!("{base}.label"),
                format!(
                    "setting '{}' label must be 1..=120 non-blank bytes",
                    setting.key
                ),
            ));
        }
        if !setting.validate_default() {
            diags.push(
                ValidationDiagnostic::error(
                    "invalid_setting_default",
                    format!("{base}.default"),
                    format!(
                        "default value {} violates schema ({})",
                        setting.default,
                        setting.constraint()
                    ),
                )
                .with_suggestion(format!("set default to {}", setting.constraint())),
            );
        }
    }

    // Commands check
    if manifest.commands.len() > MAX_COMMANDS {
        diags.push(ValidationDiagnostic::error(
            "too_many_commands",
            "commands",
            format!(
                "found {} commands (max {MAX_COMMANDS})",
                manifest.commands.len()
            ),
        ));
    }
    let mut cmd_ids = HashSet::new();
    for (idx, cmd) in manifest.commands.iter().enumerate() {
        let base = format!("commands[{idx}]");
        if !is_valid_identifier(&cmd.id) {
            diags.push(ValidationDiagnostic::error(
                "invalid_command_id",
                format!("{base}.id"),
                format!("invalid command id '{}'", cmd.id),
            ));
        } else if !cmd_ids.insert(cmd.id.as_str()) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_command_id",
                format!("{base}.id"),
                format!("duplicate command id '{}'", cmd.id),
            ));
        }
        if cmd.label.trim().is_empty() || cmd.label.len() > 120 {
            diags.push(ValidationDiagnostic::error(
                "invalid_command_label",
                format!("{base}.label"),
                format!("command '{}' label must be 1..=120 non-blank bytes", cmd.id),
            ));
        }
        if cmd.action.trim().is_empty() {
            diags.push(ValidationDiagnostic::error(
                "empty_command_action",
                format!("{base}.action"),
                format!("command '{}' must specify a stable action name", cmd.id),
            ));
        }
        for (cidx, cap) in cmd.required_capabilities.iter().enumerate() {
            if !cap_set.contains(cap) {
                diags.push(
                    ValidationDiagnostic::error(
                        "undeclared_capability",
                        format!("{base}.requiredCapabilities[{cidx}]"),
                        format!(
                            "command '{}' requires {:?}, which is not listed in manifest capabilities",
                            cmd.id, cap
                        ),
                    )
                    .with_suggestion("add this capability to top-level 'capabilities'"),
                );
            }
        }
    }

    // Analysis outputs check
    if manifest.analysis_outputs.len() > MAX_ANALYSIS_OUTPUTS {
        diags.push(ValidationDiagnostic::error(
            "too_many_analysis_outputs",
            "analysisOutputs",
            format!(
                "found {} analysis outputs (max {MAX_ANALYSIS_OUTPUTS})",
                manifest.analysis_outputs.len()
            ),
        ));
    }
    let mut out_ids = HashSet::new();
    for (idx, out) in manifest.analysis_outputs.iter().enumerate() {
        let base = format!("analysisOutputs[{idx}]");
        if !is_valid_identifier(&out.id) {
            diags.push(ValidationDiagnostic::error(
                "invalid_analysis_output_id",
                format!("{base}.id"),
                format!("invalid analysis output id '{}'", out.id),
            ));
        } else if !out_ids.insert(out.id.as_str()) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_analysis_output_id",
                format!("{base}.id"),
                format!("duplicate analysis output id '{}'", out.id),
            ));
        }
        if out.display_name.trim().is_empty() || out.display_name.len() > 64 {
            diags.push(ValidationDiagnostic::error(
                "invalid_analysis_output_name",
                format!("{base}.displayName"),
                format!(
                    "analysis output '{}' displayName must be 1..=64 bytes",
                    out.id
                ),
            ));
        }
        if out.supported_presentations.is_empty() {
            diags.push(ValidationDiagnostic::error(
                "empty_presentations",
                format!("{base}.supportedPresentations"),
                format!(
                    "analysis output '{}' must declare at least one supported presentation",
                    out.id
                ),
            ));
        } else if !out
            .supported_presentations
            .iter()
            .any(|p| p == &out.default_presentation)
        {
            diags.push(
                ValidationDiagnostic::error(
                    "invalid_default_presentation",
                    format!("{base}.defaultPresentation"),
                    format!(
                        "defaultPresentation '{}' is not listed in supportedPresentations {:?}",
                        out.default_presentation, out.supported_presentations
                    ),
                )
                .with_suggestion("match one of the entries in supportedPresentations"),
            );
        }
        if out.required_data.is_empty() {
            diags.push(
                ValidationDiagnostic::warning(
                    "unspecified_required_data",
                    format!("{base}.requiredData"),
                    format!(
                        "analysis output '{}' declares no requiredData layers",
                        out.id
                    ),
                )
                .with_suggestion("list required engine layers such as disassembly or controlFlow"),
            );
        }
    }

    validate_cli_metadata(manifest, &mut diags);

    diags
}

fn validate_cli_metadata(manifest: &Manifest, diags: &mut Vec<ValidationDiagnostic>) {
    if let Some(cli) = &manifest.cli {
        if let Some(slug) = cli.slug.as_deref()
            && !is_valid_cli_token(slug)
        {
            diags.push(
                ValidationDiagnostic::error(
                    "invalid_cli_slug",
                    "cli.slug",
                    format!("invalid CLI slug '{slug}'"),
                )
                .with_suggestion("use lowercase ASCII matching [a-z0-9][a-z0-9_-]*"),
            );
        }
        for (aidx, alias) in cli.aliases.iter().enumerate() {
            if !is_valid_cli_token(alias) {
                diags.push(
                    ValidationDiagnostic::error(
                        "invalid_cli_alias",
                        format!("cli.aliases[{aidx}]"),
                        format!("invalid CLI alias '{alias}'"),
                    )
                    .with_suggestion("use lowercase ASCII matching [a-z0-9][a-z0-9_-]*"),
                );
            }
        }
    }

    for (idx, tool) in manifest.mcp_tools.iter().enumerate() {
        let Some(cli) = &tool.cli else {
            continue;
        };
        let base = format!("mcpTools[{idx}].cli");
        if let Some(name) = cli.name.as_deref()
            && !is_valid_cli_token(name)
        {
            diags.push(
                ValidationDiagnostic::error(
                    "invalid_cli_method_name",
                    format!("{base}.name"),
                    format!("invalid CLI method name '{name}' for tool '{}'", tool.name),
                )
                .with_suggestion("use lowercase ASCII matching [a-z0-9][a-z0-9_-]*"),
            );
        }
        for (aidx, alias) in cli.aliases.iter().enumerate() {
            if !is_valid_cli_token(alias) {
                diags.push(
                    ValidationDiagnostic::error(
                        "invalid_cli_method_alias",
                        format!("{base}.aliases[{aidx}]"),
                        format!(
                            "invalid CLI method alias '{alias}' for tool '{}'",
                            tool.name
                        ),
                    )
                    .with_suggestion("use lowercase ASCII matching [a-z0-9][a-z0-9_-]*"),
                );
            }
        }
        if !cli.positional.is_empty()
            && let Some(props) = tool
                .input_schema
                .get("properties")
                .and_then(Value::as_object)
        {
            for (pidx, pos) in cli.positional.iter().enumerate() {
                if !props.contains_key(pos) {
                    diags.push(
                        ValidationDiagnostic::warning(
                            "unknown_cli_positional",
                            format!("{base}.positional[{pidx}]"),
                            format!(
                                "positional arg '{pos}' on tool '{}' is not declared in inputSchema.properties",
                                tool.name
                            ),
                        )
                        .with_suggestion("match an existing property key in inputSchema.properties"),
                    );
                }
            }
        }
    }
}

fn is_valid_cli_token(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Audit a manifest's declared capabilities for duplicates, excess counts, and high-privilege warnings.
#[must_use]
pub fn check_capabilities(manifest: &Manifest) -> Vec<ValidationDiagnostic> {
    let mut diags = Vec::new();
    if manifest.capabilities.len() > 16 {
        diags.push(ValidationDiagnostic::error(
            "too_many_capabilities",
            "capabilities",
            format!(
                "declared {} capabilities (max 16)",
                manifest.capabilities.len()
            ),
        ));
    }
    let mut seen = HashSet::new();
    for (idx, cap) in manifest.capabilities.iter().enumerate() {
        if !seen.insert(*cap) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_capability",
                format!("capabilities[{idx}]"),
                format!("duplicate capability {:?}", cap),
            ));
        }
        if matches!(cap, Capability::RuntimeAttach) {
            diags.push(ValidationDiagnostic::warning(
                "elevated_capability",
                format!("capabilities[{idx}]"),
                "runtime_attach grants process attach/module load authority; document why it is required",
            ));
        }
    }
    diags
}

/// Validate an optional `keybinds.json` file alongside a plugin manifest.
#[must_use]
pub fn validate_keybinds_json(keybinds: &Value, manifest: &Manifest) -> Vec<ValidationDiagnostic> {
    let mut diags = Vec::new();
    let Some(entries) = keybinds.as_array() else {
        diags.push(ValidationDiagnostic::error(
            "invalid_keybinds_root",
            "$",
            "keybinds.json must be a JSON array of shortcut objects",
        ));
        return diags;
    };
    let mut actions = HashSet::new();
    for (idx, entry) in entries.iter().enumerate() {
        let base = format!("keybinds[{idx}]");
        let Some(obj) = entry.as_object() else {
            diags.push(ValidationDiagnostic::error(
                "invalid_keybind_entry",
                base,
                "shortcut entry must be a JSON object",
            ));
            continue;
        };
        for field in ["category", "label", "action"] {
            let valid = obj
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !valid {
                diags.push(ValidationDiagnostic::error(
                    "missing_keybind_field",
                    format!("{base}.{field}"),
                    format!("shortcut entry requires a non-empty '{field}' string"),
                ));
            }
        }
        if let Some(action) = obj.get("action").and_then(Value::as_str)
            && !actions.insert(action)
        {
            diags.push(ValidationDiagnostic::error(
                "duplicate_keybind_action",
                format!("{base}.action"),
                format!("duplicate keybind action '{action}'"),
            ));
        }
        if let Some(def) = obj.get("default")
            && !def.is_null()
        {
            let key = def.get("key").and_then(Value::as_str);
            if key.is_none_or(|k| k.trim().is_empty() || k != k.to_ascii_lowercase()) {
                diags.push(
                    ValidationDiagnostic::error(
                        "invalid_keybind_key",
                        format!("{base}.default.key"),
                        "default.key must be a non-empty lowercase GPUI key name",
                    )
                    .with_suggestion("for example \"n\" or \"g\""),
                );
            }
        }
        let _ = manifest;
    }
    diags
}

/// Validate a plugin [`Output`] payload returning exact widget/node path diagnostics.
#[must_use]
pub fn validate_output_detailed(output: &Output) -> Vec<ValidationDiagnostic> {
    let mut diags = Vec::new();

    if output.widgets.len() > MAX_WIDGETS_PER_OUTPUT {
        diags.push(ValidationDiagnostic::error(
            "too_many_widgets",
            "widgets",
            format!(
                "output declares {} widgets (max {MAX_WIDGETS_PER_OUTPUT})",
                output.widgets.len()
            ),
        ));
    }
    if output.subscriptions.len() > MAX_SUBSCRIPTIONS {
        diags.push(ValidationDiagnostic::error(
            "too_many_subscriptions",
            "subscriptions",
            format!(
                "output declares {} subscriptions (max {MAX_SUBSCRIPTIONS})",
                output.subscriptions.len()
            ),
        ));
    }

    let mut widget_ids = HashSet::new();
    for (idx, widget) in output.widgets.iter().enumerate() {
        let base = format!("widgets[{idx}]");
        if !is_valid_identifier(&widget.id) {
            diags.push(ValidationDiagnostic::error(
                "invalid_widget_id",
                format!("{base}.id"),
                format!("invalid widget id '{}'", widget.id),
            ));
        } else if !widget_ids.insert(widget.id.as_str()) {
            diags.push(ValidationDiagnostic::error(
                "duplicate_widget_id",
                format!("{base}.id"),
                format!("duplicate widget id '{}'", widget.id),
            ));
        }
        let mut count = 0usize;
        validate_node_detailed(
            &widget.content,
            &format!("{base}.content"),
            0,
            &mut count,
            &mut diags,
        );
    }

    if let Ok(state_bytes) = serde_json::to_vec(&output.state)
        && state_bytes.len() > MAX_STATE_BYTES
    {
        diags.push(ValidationDiagnostic::error(
            "state_too_large",
            "state",
            format!(
                "plugin state is {} bytes (max {MAX_STATE_BYTES})",
                state_bytes.len()
            ),
        ));
    }

    diags
}

fn validate_node_detailed(
    node: &Node,
    path: &str,
    depth: usize,
    node_count: &mut usize,
    diags: &mut Vec<ValidationDiagnostic>,
) {
    if depth > MAX_TREE_DEPTH {
        diags.push(ValidationDiagnostic::error(
            "tree_too_deep",
            path,
            format!("widget tree exceeds max depth {MAX_TREE_DEPTH}"),
        ));
        return;
    }
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_NODES_PER_WIDGET {
        diags.push(ValidationDiagnostic::error(
            "too_many_nodes",
            path,
            format!("widget tree exceeds max {MAX_NODES_PER_WIDGET} nodes"),
        ));
        return;
    }

    match node {
        Node::Row { children }
        | Node::Column { children }
        | Node::Panel { children, .. }
        | Node::FlexRow { children, .. }
        | Node::Center { children, .. }
        | Node::Disclosure { children, .. }
        | Node::Form { children, .. }
        | Node::ScrollArea { children, .. } => {
            for (i, child) in children.iter().enumerate() {
                validate_node_detailed(
                    child,
                    &format!("{path}.children[{i}]"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
        }
        Node::Dialog { body, .. } => {
            for (i, child) in body.iter().enumerate() {
                validate_node_detailed(
                    child,
                    &format!("{path}.body[{i}]"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
        }
        Node::HeaderBar { left, right } => {
            for (i, child) in left.iter().enumerate() {
                validate_node_detailed(
                    child,
                    &format!("{path}.left[{i}]"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
            for (i, child) in right.iter().enumerate() {
                validate_node_detailed(
                    child,
                    &format!("{path}.right[{i}]"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
        }
        Node::Split { first, second, .. } | Node::SplitPane { first, second, .. } => {
            validate_node_detailed(
                first,
                &format!("{path}.first"),
                depth + 1,
                node_count,
                diags,
            );
            validate_node_detailed(
                second,
                &format!("{path}.second"),
                depth + 1,
                node_count,
                diags,
            );
        }
        Node::Tabs { tabs, trailing, .. } => {
            let mut tab_ids = HashSet::new();
            for (i, tab) in tabs.iter().enumerate() {
                if !tab_ids.insert(tab.id.as_str()) {
                    diags.push(ValidationDiagnostic::error(
                        "duplicate_tab_id",
                        format!("{path}.tabs[{i}].id"),
                        format!("duplicate tab id '{}'", tab.id),
                    ));
                }
                validate_node_detailed(
                    &tab.content,
                    &format!("{path}.tabs[{i}].content"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
            for (i, child) in trailing.iter().enumerate() {
                validate_node_detailed(
                    child,
                    &format!("{path}.trailing[{i}]"),
                    depth + 1,
                    node_count,
                    diags,
                );
            }
        }
        Node::FormField { control, .. } => {
            validate_node_detailed(
                control,
                &format!("{path}.control"),
                depth + 1,
                node_count,
                diags,
            );
        }
        Node::Table {
            columns,
            rows,
            row_keys,
            ..
        } => {
            if rows.len() > MAX_TABLE_ROWS_PER_PAYLOAD {
                diags.push(ValidationDiagnostic::error(
                    "table_too_large",
                    format!("{path}.rows"),
                    format!(
                        "table row count {} exceeds max {MAX_TABLE_ROWS_PER_PAYLOAD}",
                        rows.len()
                    ),
                ));
            }
            if !row_keys.is_empty() && row_keys.len() != rows.len() {
                diags.push(ValidationDiagnostic::warning(
                    "row_key_length_mismatch",
                    format!("{path}.rowKeys"),
                    format!(
                        "rowKeys has {} entries but rows has {}",
                        row_keys.len(),
                        rows.len()
                    ),
                ));
            }
            for (ridx, row) in rows.iter().enumerate() {
                if row.len() != columns.len() {
                    diags.push(ValidationDiagnostic::warning(
                        "row_column_mismatch",
                        format!("{path}.rows[{ridx}]"),
                        format!(
                            "row has {} cells but table declares {} columns",
                            row.len(),
                            columns.len()
                        ),
                    ));
                    break;
                }
            }
        }
        Node::VirtualTable { spec } => {
            if spec.table_id.trim().is_empty() {
                diags.push(ValidationDiagnostic::error(
                    "empty_table_id",
                    format!("{path}.spec.tableId"),
                    "virtual table requires a stable non-empty tableId for column persistence",
                ));
            }
            let mut col_ids = HashSet::new();
            for (cidx, col) in spec.columns.iter().enumerate() {
                if !is_valid_identifier(&col.id) || !col_ids.insert(col.id.as_str()) {
                    diags.push(ValidationDiagnostic::error(
                        "invalid_column_id",
                        format!("{path}.spec.columns[{cidx}].id"),
                        format!("invalid or duplicate column id '{}'", col.id),
                    ));
                }
                if col.width <= 0.0 || !col.width.is_finite() {
                    diags.push(ValidationDiagnostic::error(
                        "invalid_column_width",
                        format!("{path}.spec.columns[{cidx}].width"),
                        format!("column '{}' width must be a positive finite number", col.id),
                    ));
                }
            }
        }
        Node::IconButton {
            tooltip, action, ..
        } if tooltip.as_deref().is_none_or(|t| t.trim().is_empty()) => {
            diags.push(ValidationDiagnostic::warning(
                "missing_a11y_tooltip",
                format!("{path}.tooltip"),
                format!("iconButton '{action}' lacks a tooltip/accessible label"),
            ));
        }
        _ => {}
    }
}

/// Summary report produced by [`inspect_output`] for the view & event inspector.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OutputSummary {
    pub widget_count: usize,
    pub total_nodes: usize,
    pub max_depth: usize,
    pub state_bytes: usize,
    pub node_kind_counts: BTreeMap<String, usize>,
    pub actions: Vec<String>,
    pub virtual_tables: Vec<String>,
    pub diagnostics: Vec<ValidationDiagnostic>,
}

/// Walk an [`Output`] tree to inspect its structure, actions, virtual tables, and diagnostics.
#[must_use]
pub fn inspect_output(output: &Output) -> OutputSummary {
    let mut kind_counts = BTreeMap::new();
    let mut actions = HashSet::new();
    let mut virtual_tables = Vec::new();
    let mut total_nodes = 0usize;
    let mut max_depth = 0usize;

    for widget in &output.widgets {
        collect_node_stats(
            &widget.content,
            0,
            &mut total_nodes,
            &mut max_depth,
            &mut kind_counts,
            &mut actions,
            &mut virtual_tables,
        );
    }

    let mut action_list: Vec<String> = actions.into_iter().collect();
    action_list.sort();

    OutputSummary {
        widget_count: output.widgets.len(),
        total_nodes,
        max_depth,
        state_bytes: serde_json::to_vec(&output.state).map_or(0, |b| b.len()),
        node_kind_counts: kind_counts,
        actions: action_list,
        virtual_tables,
        diagnostics: validate_output_detailed(output),
    }
}

fn collect_node_stats(
    node: &Node,
    depth: usize,
    total_nodes: &mut usize,
    max_depth: &mut usize,
    kind_counts: &mut BTreeMap<String, usize>,
    actions: &mut HashSet<String>,
    virtual_tables: &mut Vec<String>,
) {
    *total_nodes += 1;
    *max_depth = (*max_depth).max(depth);
    *kind_counts.entry(node.kind_name().to_owned()).or_default() += 1;

    match node {
        Node::Button { action, .. }
        | Node::IconButton { action, .. }
        | Node::FilePickerButton { action, .. }
        | Node::Pill { action, .. }
        | Node::PickerChip { action, .. } => {
            actions.insert(action.clone());
        }
        Node::Input {
            on_change_action, ..
        }
        | Node::Checkbox {
            on_change_action, ..
        }
        | Node::SearchInput {
            on_change_action, ..
        }
        | Node::Switch {
            on_change_action, ..
        }
        | Node::RadioGroup {
            on_change_action, ..
        }
        | Node::TextArea {
            on_change_action, ..
        } => {
            if let Some(a) = on_change_action {
                actions.insert(a.clone());
            }
        }
        Node::Disclosure {
            on_toggle_action,
            children,
            ..
        } => {
            if let Some(a) = on_toggle_action {
                actions.insert(a.clone());
            }
            for c in children {
                collect_node_stats(
                    c,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
        }
        Node::MenuButton { items, .. } => {
            for item in items {
                if let Some(a) = &item.action {
                    actions.insert(a.clone());
                }
            }
        }
        Node::Row { children }
        | Node::Column { children }
        | Node::Panel { children, .. }
        | Node::FlexRow { children, .. }
        | Node::Center { children, .. }
        | Node::Form { children, .. }
        | Node::ScrollArea { children, .. } => {
            for c in children {
                collect_node_stats(
                    c,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
        }
        Node::Dialog {
            body,
            confirm_action,
            dismiss_action,
            ..
        } => {
            if let Some(a) = confirm_action {
                actions.insert(a.clone());
            }
            if let Some(a) = dismiss_action {
                actions.insert(a.clone());
            }
            for c in body {
                collect_node_stats(
                    c,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
        }
        Node::HeaderBar { left, right } => {
            for c in left.iter().chain(right.iter()) {
                collect_node_stats(
                    c,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
        }
        Node::Split { first, second, .. } | Node::SplitPane { first, second, .. } => {
            collect_node_stats(
                first,
                depth + 1,
                total_nodes,
                max_depth,
                kind_counts,
                actions,
                virtual_tables,
            );
            collect_node_stats(
                second,
                depth + 1,
                total_nodes,
                max_depth,
                kind_counts,
                actions,
                virtual_tables,
            );
        }
        Node::Tabs {
            tabs,
            trailing,
            on_change_action,
            ..
        } => {
            if let Some(a) = on_change_action {
                actions.insert(a.clone());
            }
            for tab in tabs {
                collect_node_stats(
                    &tab.content,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
            for c in trailing {
                collect_node_stats(
                    c,
                    depth + 1,
                    total_nodes,
                    max_depth,
                    kind_counts,
                    actions,
                    virtual_tables,
                );
            }
        }
        Node::FormField { control, .. } => {
            collect_node_stats(
                control,
                depth + 1,
                total_nodes,
                max_depth,
                kind_counts,
                actions,
                virtual_tables,
            );
        }
        Node::VirtualTable { spec } => {
            virtual_tables.push(spec.table_id.clone());
            for a in [
                &spec.select_action,
                &spec.double_click_action,
                &spec.sort_action,
                &spec.range_action,
            ]
            .into_iter()
            .flatten()
            {
                actions.insert(a.clone());
            }
            for item in &spec.context_menu {
                actions.insert(item.action.clone());
            }
        }
        _ => {}
    }
}

/// One recorded invocation/response entry in an [`EventTrace`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EventTraceEntry {
    pub seq: u64,
    pub event: Event,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_id: Option<String>,
    pub ok: bool,
    pub widget_count: usize,
    pub state_bytes: usize,
    pub host_command_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Lightweight event trace logger for debugging lifecycle and event ordering.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventTrace {
    pub entries: Vec<EventTraceEntry>,
}

impl EventTrace {
    pub fn record(&mut self, invocation: &Invocation, result: &gdk_api::Result<Output>) {
        let seq = self.entries.len() as u64 + 1;
        let action = invocation.action.as_ref().map(|a| a.action.clone());
        let instance_id = invocation
            .identity
            .as_ref()
            .map(|id| id.instance_id.clone())
            .filter(|s| !s.is_empty());
        let entry = match result {
            Ok(out) => EventTraceEntry {
                seq,
                event: invocation.event,
                action,
                instance_id,
                ok: true,
                widget_count: out.widgets.len(),
                state_bytes: serde_json::to_vec(&out.state).map_or(0, |b| b.len()),
                host_command_count: out.host_commands.len(),
                error: None,
            },
            Err(err) => EventTraceEntry {
                seq,
                event: invocation.event,
                action,
                instance_id,
                ok: false,
                widget_count: 0,
                state_bytes: 0,
                host_command_count: 0,
                error: Some(err.to_string()),
            },
        };
        self.entries.push(entry);
    }
}

/// Result of one smoke-test scenario.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SmokeCheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ValidationDiagnostic>,
}

/// Aggregate result returned by [`smoke_test_native_plugin`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SmokeTestReport {
    pub plugin_id: String,
    pub checks: Vec<SmokeCheckResult>,
    pub trace: Vec<EventTraceEntry>,
}

impl SmokeTestReport {
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

fn make_invocation(event: Event, context: Context, state: Value) -> Invocation {
    Invocation {
        event,
        context,
        state,
        action: None,
        mcp_call: None,
        arch_call: None,
        identity: None,
        ui_event: None,
        analysis_request: None,
        range_request: None,
    }
}

/// Run standard SDK smoke tests against any [`NativePlugin`]:
/// 1. Missing/empty context (`Load` + `Render`)
/// 2. Long input payload (4 KB text value)
/// 3. Plugin failure / unsupported request handling (`McpCall` / `ArchCall` / missing request payload)
/// 4. Multiple independent instances (`instance-a` and `instance-b`)
/// 5. Full lifecycle ordering (`Create` -> `Activate` -> `Hide` -> `Restore` -> `Refresh` -> `Suspend` -> `Cancel` -> `Dispose` -> `Unload`)
#[must_use]
pub fn smoke_test_native_plugin<P: NativePlugin>(plugin_id: &str) -> SmokeTestReport {
    let mut checks = Vec::new();
    let mut trace = EventTrace::default();

    // 1. Missing context
    let inv = make_invocation(Event::Load, Context::default(), json!({}));
    let res = dispatch_native_plugin::<P>(inv.clone());
    trace.record(&inv, &res);
    let check_missing = match res {
        Ok(out) => {
            let diags = validate_output_detailed(&out);
            let ok = !has_errors(&diags);
            SmokeCheckResult {
                name: "missing_context_load".into(),
                passed: ok,
                detail: if ok {
                    format!(
                        "rendered {} widget(s) with empty context",
                        out.widgets.len()
                    )
                } else {
                    "output failed schema validation".into()
                },
                diagnostics: diags,
            }
        }
        Err(err) => SmokeCheckResult {
            name: "missing_context_load".into(),
            passed: false,
            detail: format!("plugin failed on empty context: {err}"),
            diagnostics: Vec::new(),
        },
    };
    checks.push(check_missing);

    // 2. Long input handling (4 KB string)
    let long_value = "x".repeat(4096);
    let mut values = std::collections::HashMap::new();
    values.insert("filter".into(), Value::String(long_value.clone()));
    values.insert("query".into(), Value::String(long_value.clone()));
    values.insert("name".into(), Value::String(long_value));
    let mut inv = make_invocation(Event::Action, Context::default(), json!({}));
    inv.action = Some(Action {
        plugin_id: plugin_id.into(),
        widget_id: "main".into(),
        action: "filter".into(),
        values,
        context: Context::default(),
        instance_id: Some("smoke-long".into()),
        ui_event: None,
    });
    let res = dispatch_native_plugin::<P>(inv.clone());
    trace.record(&inv, &res);
    checks.push(match res {
        Ok(out) => {
            let diags = validate_output_detailed(&out);
            let ok = !has_errors(&diags);
            SmokeCheckResult {
                name: "long_input_action".into(),
                passed: ok,
                detail: if ok {
                    "handled 4 KB input cleanly without panic or invalid output".into()
                } else {
                    "long input produced invalid output".into()
                },
                diagnostics: diags,
            }
        }
        Err(err) => SmokeCheckResult {
            name: "long_input_action".into(),
            passed: false,
            detail: format!("plugin errored on long input: {err}"),
            diagnostics: Vec::new(),
        },
    });

    // 3. Failure isolation: missing required analysis_request payload must return Err cleanly (never panic)
    let bad_inv = make_invocation(Event::AnalysisOutput, Context::default(), json!({}));
    let res = dispatch_native_plugin::<P>(bad_inv.clone());
    trace.record(&bad_inv, &res);
    checks.push(SmokeCheckResult {
        name: "missing_request_fails_cleanly".into(),
        passed: res.is_err(),
        detail: match res {
            Err(err) => format!("returned structured error: {err}"),
            Ok(_) => "expected Err(InvalidRequest) for missing analysisRequest".into(),
        },
        diagnostics: Vec::new(),
    });

    // 4. Multiple independent instances
    let mut ok_multi = true;
    let mut multi_diags = Vec::new();
    for inst in ["instance-a", "instance-b"] {
        let mut ctx = Context::default();
        let identity = InstanceIdentity {
            plugin_id: plugin_id.into(),
            instance_id: inst.into(),
            window_id: Some(format!("win-{inst}")),
            revision: 1,
            ..InstanceIdentity::default()
        };
        ctx.identity = Some(identity.clone());
        let mut inv = make_invocation(Event::Create, ctx, json!({}));
        inv.identity = Some(identity);
        let res = dispatch_native_plugin::<P>(inv.clone());
        trace.record(&inv, &res);
        match res {
            Ok(out) => {
                let d = validate_output_detailed(&out);
                if has_errors(&d) {
                    ok_multi = false;
                }
                multi_diags.extend(d);
            }
            Err(_) => ok_multi = false,
        }
    }
    checks.push(SmokeCheckResult {
        name: "multiple_instances".into(),
        passed: ok_multi,
        detail: if ok_multi {
            "two distinct instances (instance-a, instance-b) initialized cleanly".into()
        } else {
            "one or more instances failed initialization or output validation".into()
        },
        diagnostics: multi_diags,
    });

    // 5. Full lifecycle ordering
    let seq = [
        Event::Create,
        Event::Activate,
        Event::Hide,
        Event::Restore,
        Event::Refresh,
        Event::Suspend,
        Event::Cancel,
        Event::Dispose,
        Event::Unload,
    ];
    let mut life_ok = true;
    let mut state = json!({});
    let mut life_diags = Vec::new();
    for ev in seq {
        let mut inv = make_invocation(ev, Context::default(), state.clone());
        if ev == Event::Cancel {
            inv.ui_event = Some(UiEvent::CancelRequest {
                request_id: "req-smoke-1".into(),
            });
        }
        let res = dispatch_native_plugin::<P>(inv.clone());
        trace.record(&inv, &res);
        match res {
            Ok(out) => {
                let d = validate_output_detailed(&out);
                if has_errors(&d) {
                    life_ok = false;
                }
                life_diags.extend(d);
                state = out.state;
            }
            Err(_) => {
                life_ok = false;
                break;
            }
        }
    }
    checks.push(SmokeCheckResult {
        name: "lifecycle_sequence".into(),
        passed: life_ok,
        detail: if life_ok {
            "all 9 lifecycle transitions succeeded cleanly".into()
        } else {
            "lifecycle sequence failed".into()
        },
        diagnostics: life_diags,
    });

    SmokeTestReport {
        plugin_id: plugin_id.into(),
        checks,
        trace: trace.entries,
    }
}

/// One row of the authoritative extension-point map.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionPointInfo {
    pub variant: String,
    pub id: &'static str,
    pub allows_user_replacement: bool,
    pub description: &'static str,
}

/// Enumerate every addressable workspace extension point for contract reference docs.
#[must_use]
pub fn extension_point_map() -> Vec<ExtensionPointInfo> {
    ExtensionPoint::ALL
        .iter()
        .copied()
        .map(|ep| ExtensionPointInfo {
            variant: format!("{ep:?}"),
            id: ep.as_id(),
            allows_user_replacement: ep.allows_user_replacement(),
            description: ep.description(),
        })
        .collect()
}

/// One row of the runtime feature-support table.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSupportRow {
    pub feature: &'static str,
    pub native: &'static str,
    pub cloud: &'static str,
    pub link_time: &'static str,
    pub declarative: &'static str,
}

/// Authoritative runtime support table explicitly marking unsupported features.
#[must_use]
pub fn runtime_support_matrix() -> Vec<RuntimeSupportRow> {
    vec![
        RuntimeSupportRow {
            feature: "Declarative UI widgets (all 52 Node variants)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "HostServices live bridge (gdk_plugin_init_host_v1)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Secondary OS windows (HostCommand::OpenWindow)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Analysis output providers (custom pseudocode / IL)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Virtualized table range requests (Event::DataRange)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Live process runtime & debugger attach",
            native: "Supported (capability-gated)",
            cloud: "Unsupported",
            link_time: "Supported (capability-gated)",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Custom CPU architecture engines (Event::ArchCall)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Debugger engine C ABI (export_debugger_engine!)",
            native: "Supported",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "Remote cloud analysis / decompile / AI",
            native: "Unsupported (without cloud feature)",
            cloud: "Supported (capability-gated)",
            link_time: "Unsupported (without cloud feature)",
            declarative: "Unsupported",
        },
        RuntimeSupportRow {
            feature: "AI skills, rules & external MCP configs",
            native: "Supported (manifest-declared)",
            cloud: "Unsupported",
            link_time: "Supported",
            declarative: "Supported (kind: agent)",
        },
        RuntimeSupportRow {
            feature: "Theme palettes & style packs",
            native: "Unsupported",
            cloud: "Unsupported",
            link_time: "Unsupported",
            declarative: "Supported (kind: theme)",
        },
        RuntimeSupportRow {
            feature: "Sandboxed guest memory & instruction limits",
            native: "Unsupported (in-process trusted cdylib)",
            cloud: "Supported (server-enforced)",
            link_time: "Unsupported (linked in-process)",
            declarative: "N/A (no executable code)",
        },
        RuntimeSupportRow {
            feature: "Private GPUI imports / internal host shell mutation",
            native: "Unsupported (intentionally restricted)",
            cloud: "Unsupported (intentionally restricted)",
            link_time: "Unsupported (intentionally restricted)",
            declarative: "Unsupported (intentionally restricted)",
        },
    ]
}

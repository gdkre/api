//! Standalone Example View Extension (`example.view-extension`).

use gdk_plugin_api::prelude::*;

#[derive(Default)]
pub struct ViewExtensionPlugin;

impl NativePlugin for ViewExtensionPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let replacement_enabled = state["replacementEnabled"].as_bool().unwrap_or(false);
        let simulate_missing = state["simulateMissing"].as_bool().unwrap_or(false);
        let selected_note = state["selectedNote"].as_str().unwrap_or("none");

        let has_binary = ctx.binary_id.is_some() || ctx.binary_name.is_some();
        let active_addr = ctx
            .selection
            .as_ref()
            .and_then(|s| s.address)
            .unwrap_or(0x140001000);

        let inspector_widget = Widget::new(
            "ext-inspector",
            "Quick Triage Notes",
            if !has_binary || simulate_missing {
                ui::state_notice(
                    StateNoticeKind::Empty,
                    "no active binary context",
                    Some("Open a binary or clear the simulated missing-data toggle.".into()),
                )
            } else {
                ui::inspector(
                    "ext-inspector-body",
                    "Extension Inspector",
                    [InspectorSection {
                        id: "triage".into(),
                        title: "Context Snapshot".into(),
                        collapsed: false,
                        fields: vec![
                            InspectorField {
                                label: "binary".into(),
                                value: ctx.binary_name.clone().unwrap_or_else(|| "unknown".into()),
                                type_name: None,
                                address: None,
                                tone: TextTone::Bright,
                                action: None,
                            },
                            InspectorField {
                                label: "active address".into(),
                                value: format!("0x{active_addr:x}"),
                                type_name: Some("u64".into()),
                                address: Some(active_addr),
                                tone: TextTone::Immediate,
                                action: Some("jump_active".into()),
                            },
                            InspectorField {
                                label: "note tag".into(),
                                value: selected_note.into(),
                                type_name: None,
                                address: None,
                                tone: TextTone::Accent,
                                action: None,
                            },
                        ],
                    }],
                )
            },
        )
        .region("right");

        let agents_ctx_widget = Widget::new(
            "ext-agents-context",
            "Triage Summary Reference",
            ui::transcript_block(
                "agents-ref-1",
                TranscriptRole::System,
                "example.view-extension context",
                if has_binary && !simulate_missing {
                    format!(
                        "Binary `{}` active at 0x{active_addr:x}; note tag: {selected_note}.",
                        ctx.binary_name.as_deref().unwrap_or("unknown")
                    )
                } else {
                    "No binary loaded; Agents reference is intentionally omitted.".into()
                },
            ),
        )
        .region("right");

        let replacement_body = if !replacement_enabled {
            ui::column([
                ui::banner(
                    "Built-in Symbols navigator is currently active.",
                    BadgeTone::Neutral,
                    None,
                ),
                ui::button("enable_replacement", "Select Opt-In Replacement"),
            ])
        } else if !has_binary || simulate_missing {
            ui::column([
                Node::StateNotice {
                    notice_kind: StateNoticeKind::Error,
                    title: "Replacement navigator missing binary data".into(),
                    detail: Some(
                        "Disable the replacement or load a binary to recover seamlessly.".into(),
                    ),
                    action_label: Some("Restore Built-In Navigator".into()),
                    action: Some("disable_replacement".into()),
                },
                ui::button("clear_missing", "Retry With Context"),
            ])
        } else {
            ui::column([
                ui::banner(
                    "Opt-in replacement navigator active (target: navigator.symbols).",
                    BadgeTone::Success,
                    None,
                ),
                ui::row([
                    ui::button("disable_replacement", "Disable & Restore Built-In"),
                    ui::button("toggle_missing", "Simulate Missing Data"),
                ]),
                ui::searchable_list(
                    "alt-nav-list",
                    "",
                    "filter replacement navigator...",
                    [
                        SearchListItem {
                            key: "entry".into(),
                            label: "entry_point".into(),
                            subtitle: Some("PE entry".into()),
                            trailing: Some(format!("0x{active_addr:x}")),
                            icon: Some("code".into()),
                            tone: TextTone::Accent,
                            disabled: false,
                        },
                        SearchListItem {
                            key: "init".into(),
                            label: "crt_init".into(),
                            subtitle: Some("runtime".into()),
                            trailing: Some(format!("0x{:x}", active_addr + 0x40)),
                            icon: Some("code".into()),
                            tone: TextTone::Default,
                            disabled: false,
                        },
                    ],
                ),
            ])
        };

        let controls = ui::row([
            ui::switch(
                "replacement_toggle",
                "Use Replacement Navigator",
                replacement_enabled,
                Some("toggle_replacement".into()),
            ),
            ui::switch(
                "missing_toggle",
                "Simulate Missing Data",
                simulate_missing,
                Some("toggle_missing".into()),
            ),
            ui::button("tag_interesting", "Tag Interesting"),
            ui::button("reset_view", "Reset Extension"),
        ]);

        let main = ui::column([
            ui::header_bar(
                [ui::styled_text("View Extension Demo", TextTone::Bright, Some(13.0))],
                [ui::badge_with_tone(
                    if replacement_enabled {
                        "replacement selected"
                    } else {
                        "built-in active"
                    },
                    if replacement_enabled {
                        BadgeTone::Accent
                    } else {
                        BadgeTone::Neutral
                    },
                )],
            ),
            controls,
            replacement_body,
        ]);

        Ok(Output::tab("ext-navigator", "Alt Navigator", main)
            .with_widget(inspector_widget)
            .with_widget(agents_ctx_widget)
            .with_state(json!({
                "replacementEnabled": replacement_enabled,
                "simulateMissing": simulate_missing,
                "selectedNote": selected_note,
            }))
            .with_subscriptions([HostSubscription::Binary, HostSubscription::Selection]))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        let mut host_commands = Vec::new();
        match action.action.as_str() {
            "enable_replacement" => {
                next.insert("replacementEnabled".into(), json!(true));
            }
            "disable_replacement" | "reset_view" => {
                next.insert("replacementEnabled".into(), json!(false));
                next.insert("simulateMissing".into(), json!(false));
                if action.action == "reset_view" {
                    next.insert("selectedNote".into(), json!("none"));
                }
                host_commands.push(HostCommand::Log {
                    level: "info".into(),
                    message: "Disabled replacement navigator; built-in view restored.".into(),
                });
            }
            "toggle_replacement" => {
                let cur = next
                    .get("replacementEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                next.insert("replacementEnabled".into(), json!(!cur));
            }
            "toggle_missing" => {
                let cur = next
                    .get("simulateMissing")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                next.insert("simulateMissing".into(), json!(!cur));
            }
            "clear_missing" => {
                next.insert("simulateMissing".into(), json!(false));
            }
            "tag_interesting" => {
                next.insert("selectedNote".into(), json!("interesting"));
            }
            "jump_active" => {
                let addr = action
                    .context
                    .selection
                    .as_ref()
                    .and_then(|s| s.address)
                    .unwrap_or(0x140001000);
                host_commands.push(HostCommand::NavigateAddress {
                    address: Some(addr),
                    rva: None,
                });
            }
            _ => {}
        }
        *state = Value::Object(next);
        let mut out = self.render(&action.context, state)?;
        if !host_commands.is_empty() {
            out = out.with_host_commands(host_commands);
        }
        Ok(out)
    }

    fn on_lifecycle(&mut self, event: Event, ctx: &Context, state: &mut Value) -> Result<Output> {
        if event == Event::Dispose {
            *state = json!({
                "replacementEnabled": false,
                "simulateMissing": false,
                "selectedNote": "none",
            });
            return Ok(Output::empty(state.clone()));
        }
        match event {
            Event::Hide | Event::Suspend | Event::Cancel => Ok(Output::empty(state.clone())),
            _ => self.render(ctx, state),
        }
    }
}

export_plugin!(ViewExtensionPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_plugin_api::tooling::{
        has_errors, smoke_test_native_plugin, validate_keybinds_json, validate_manifest_detailed,
    };

    #[test]
    fn manifests_and_assets_are_valid() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../plugin.json")).expect("valid plugin.json");
        let diags = validate_manifest_detailed(&manifest);
        assert!(!has_errors(&diags), "manifest errors: {diags:?}");

        let kb: Value =
            serde_json::from_str(include_str!("../keybinds.json")).expect("valid keybinds.json");
        assert!(!has_errors(&validate_keybinds_json(&kb, &manifest)));

        let layout: Value =
            serde_json::from_str(include_str!("../layout.json")).expect("valid layout.json");
        assert_eq!(layout["theme"], "default");
        assert_eq!(layout["dock"]["left"]["fallbackTab"], "navigator.symbols");
    }

    #[test]
    fn replacement_enable_missing_and_disable_recovery() {
        let mut plugin = ViewExtensionPlugin;
        let mut state = json!({});
        let ctx = Context {
            binary_name: Some("sample.exe".into()),
            ..Context::default()
        };

        let out = plugin
            .on_action(
                &Action {
                    plugin_id: "example.view-extension".into(),
                    widget_id: "ext-navigator".into(),
                    action: "enable_replacement".into(),
                    values: Default::default(),
                    context: ctx.clone(),
                    instance_id: None,
                    ui_event: None,
                },
                &mut state,
            )
            .unwrap();
        assert_eq!(out.state["replacementEnabled"], true);

        // Missing data handling
        let missing = plugin.render(&Context::default(), &state).unwrap();
        let json_str = serde_json::to_string(&missing).unwrap();
        assert!(json_str.contains("Restore Built-In Navigator"));

        // Disable and restore built-in view on dispose
        let disposed = plugin
            .on_lifecycle(Event::Dispose, &ctx, &mut state)
            .unwrap();
        assert_eq!(disposed.state["replacementEnabled"], false);
    }

    #[test]
    fn smoke_tests_pass() {
        let report = smoke_test_native_plugin::<ViewExtensionPlugin>("example.view-extension");
        assert!(report.all_passed(), "smoke report failed: {report:?}");
    }
}

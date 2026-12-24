use gdk_plugin_api::prelude::*;

#[derive(Default)]
pub struct StarterPlugin;

impl NativePlugin for StarterPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let count = state["count"].as_u64().unwrap_or(0);
        let note = state["note"].as_str().unwrap_or("");
        let greeting = ctx
            .settings
            .get("greeting")
            .and_then(Value::as_str)
            .unwrap_or("Hello");
        let binary = ctx.binary_name.as_deref().unwrap_or("no binary loaded");

        let root = ui::column([
            ui::header_bar(
                [ui::styled_text("Starter Plugin", TextTone::Bright, Some(13.0))],
                [ui::badge_with_tone(format!("count: {count}"), BadgeTone::Accent)],
            ),
            ui::key_value("status", format!("{greeting}, {binary}")),
            ui::input("note", "Note", note),
            ui::row([
                ui::button("increment", "Increment"),
                ui::button("reset", "Reset"),
            ]),
            ui::status_bar([
                format!("plugin: example.starter"),
                format!("density: {}", ctx.theme.as_ref().map_or("default", |t| t.density.as_str())),
            ]),
        ]);

        Ok(Output::tab("main", "Starter", root)
            .with_state(json!({ "count": count, "note": note }))
            .with_subscriptions([HostSubscription::Binary, HostSubscription::Settings, HostSubscription::Theme]))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        if let Some(note) = action.values.get("note").and_then(Value::as_str) {
            let bounded: String = note.chars().take(256).collect();
            next.insert("note".into(), json!(bounded));
        }
        match action.action.as_str() {
            "increment" => {
                let count = next.get("count").and_then(Value::as_u64).unwrap_or(0) + 1;
                next.insert("count".into(), json!(count));
            }
            "reset" => {
                next.insert("count".into(), json!(0));
                next.insert("note".into(), json!(""));
            }
            _ => {}
        }
        *state = Value::Object(next);
        self.render(&action.context, state)
    }
}

export_plugin!(StarterPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_plugin_api::tooling::{
        has_errors, smoke_test_native_plugin, validate_keybinds_json, validate_manifest_detailed,
    };

    #[test]
    fn manifest_and_keybinds_are_valid() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../plugin.json")).expect("valid plugin.json");
        let diags = validate_manifest_detailed(&manifest);
        assert!(!has_errors(&diags), "manifest errors: {diags:?}");

        let keybinds: Value =
            serde_json::from_str(include_str!("../keybinds.json")).expect("valid keybinds.json");
        let kb_diags = validate_keybinds_json(&keybinds, &manifest);
        assert!(!has_errors(&kb_diags), "keybinds errors: {kb_diags:?}");
    }

    #[test]
    fn smoke_tests_pass() {
        let report = smoke_test_native_plugin::<StarterPlugin>("example.starter");
        assert!(report.all_passed(), "smoke report failed: {report:?}");
    }
}

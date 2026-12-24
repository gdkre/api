//! Minimal native GDK plugin (`cdylib`) built with only `gdk-plugin-api`.
//!
//! Build:
//!   cargo build --release -p gdk-plugin-api --example hello_plugin

use gdk_plugin_api::prelude::*;

#[derive(Default)]
struct HelloPlugin;

impl NativePlugin for HelloPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let binary = ctx.binary_name.as_deref().unwrap_or("none");
        let pings = state["pings"].as_u64().unwrap_or(0);
        Ok(Output::tab(
            "main",
            "Hello Plugin",
            ui::column([
                ui::row([
                    ui::text(format!("Active binary: {binary}")),
                    ui::badge_with_tone(format!("{pings} pings"), BadgeTone::Accent),
                ]),
                ui::button("ping", "Ping"),
            ]),
        )
        .with_state(json!({ "pings": pings })))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        if action.action == "ping" {
            let next = state["pings"].as_u64().unwrap_or(0) + 1;
            *state = json!({ "pings": next });
        }
        self.render(&action.context, state)
    }
}

export_plugin!(HelloPlugin);

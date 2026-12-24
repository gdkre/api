use gdk_plugin_api::prelude::*;

#[derive(Default)]
struct HelloPlugin;

impl NativePlugin for HelloPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let count = state["clicks"].as_u64().unwrap_or(0);
        let name = state["name"].as_str().unwrap_or("World");
        let target = ctx.binary_name.as_deref().unwrap_or("no binary loaded");

        let view = ui::column([
            ui::row([
                ui::badge_with_tone(format!("target: {target}"), BadgeTone::Accent),
                ui::badge(format!("greetings: {count}")),
            ]),
            ui::input("name", "Name", name),
            ui::row([
                ui::button("greet", "Say Hello"),
                ui::button("reset", "Reset"),
            ]),
            ui::text(format!("Hello, {name}!")),
        ]);

        Ok(Output::tab("main", "Hello Plugin", view).with_state(state.clone()))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let clicks = state["clicks"].as_u64().unwrap_or(0);
        let name = action
            .values
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| state["name"].as_str())
            .unwrap_or("World")
            .to_owned();
        *state = match action.action.as_str() {
            "reset" => json!({ "clicks": 0, "name": "World" }),
            _ => json!({ "clicks": clicks + 1, "name": name }),
        };
        self.render(&action.context, state)
    }
}

export_plugin!(HelloPlugin);

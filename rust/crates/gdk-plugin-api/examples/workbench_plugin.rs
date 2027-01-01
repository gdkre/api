//! Out-of-tree SDK workbench example (zero GPUI dependency, zero private host imports).
//!
//! Demonstrates:
//! - Dockable searchable virtual table (50,000 logical rows served in bounded viewport slices)
//! - Tokenized code pane & linked CFG/relationship graph
//! - Typed manifest contributions (Symbols column, address action, Agents context source,
//!   Triage section, docked tool, and searchable typed setting)
//!
//! Build:
//!   cargo build --release -p gdk-plugin-api --example workbench_plugin

use gdk_plugin_api::prelude::*;

const TOTAL_VIRTUAL_ROWS: usize = 50_000;
const PAGE_ROWS: usize = 64;

#[derive(Default)]
struct WorkbenchPlugin;

impl WorkbenchPlugin {
    fn build_slice(&self, offset: usize, filter: &str, selected: Option<&str>) -> Node {
        let start = offset.min(TOTAL_VIRTUAL_ROWS.saturating_sub(1));
        let end = (start + PAGE_ROWS).min(TOTAL_VIRTUAL_ROWS);
        let mut rows = Vec::with_capacity(end - start);
        let mut row_keys = Vec::with_capacity(end - start);
        for idx in start..end {
            let addr = 0x140001000u64 + (idx as u64) * 0x10;
            let name = format!("sub_{addr:x}");
            if !filter.is_empty() && !name.contains(filter) {
                continue;
            }
            let key = format!("0x{addr:x}");
            row_keys.push(key.clone());
            rows.push(vec![
                name,
                key,
                format!("{:.2}", ((idx % 100) as f32) / 100.0),
            ]);
        }

        ui::virtual_table(VirtualTableSpec {
            table_id: "example.workbench.symbols".into(),
            columns: vec![
                ui::virtual_column("name", "symbol", 180.0),
                ui::virtual_column("address", "address", 120.0),
                VirtualColumnSpec {
                    id: "entropy".into(),
                    label: "entropy".into(),
                    width: 80.0,
                    sortable: true,
                    align_right: true,
                    pinned: false,
                    hidden: false,
                },
            ],
            rows,
            row_keys,
            total_rows: Some(TOTAL_VIRTUAL_ROWS),
            window_offset: start,
            selected_keys: selected.map(|s| vec![s.to_owned()]).unwrap_or_default(),
            multi_select: true,
            select_action: Some("select_row".into()),
            sort_action: Some("sort_rows".into()),
            range_action: Some("range".into()),
            empty_text: Some("no matching symbols".into()),
            ..VirtualTableSpec::default()
        })
    }
}

impl NativePlugin for WorkbenchPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let query = state["query"].as_str().unwrap_or("");
        let offset = state["offset"].as_u64().unwrap_or(0) as usize;
        let selected = state["selected"].as_str().or(Some("0x140001000"));
        let selected_addr = selected
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x140001000);

        let left = ui::column([
            ui::search_input("filter", query, "filter symbols", Some("filter".into())),
            self.build_slice(offset, query, selected),
        ]);

        let code_pane = ui::code_view(
            [
                format!(
                    "// Binary: {}",
                    ctx.binary_name.as_deref().unwrap_or("none")
                ),
                format!("void sub_{selected_addr:x}(void) {{"),
                "    return;".into(),
                "}".into(),
            ],
            SyntaxLanguage::C,
            true,
            None,
        );

        let graph_pane = ui::graph_view(
            "workbench-graph",
            [
                OutputGraphNode {
                    id: "entry".into(),
                    title: format!("sub_{selected_addr:x}"),
                    address: Some(selected_addr),
                    lines: vec!["push rbp".into(), "call helper".into()],
                    tone: TextTone::Accent,
                },
                OutputGraphNode {
                    id: "exit".into(),
                    title: "ret".into(),
                    address: Some(selected_addr + 0x10),
                    lines: vec!["pop rbp".into(), "ret".into()],
                    tone: TextTone::Default,
                },
            ],
            [OutputGraphEdge {
                from: "entry".into(),
                to: "exit".into(),
                kind: "fallthrough".into(),
                label: None,
            }],
            true,
        );

        let right = ui::vsplit(0.55, code_pane, graph_pane);
        let root = ui::hsplit(0.42, left, right);

        Ok(Output::tab("workbench", "Workbench", root)
            .with_state(state.clone())
            .with_subscriptions([HostSubscription::Selection, HostSubscription::Navigation]))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        match action.action.as_str() {
            "filter" => {
                if let Some(q) = action.values.get("filter").and_then(Value::as_str) {
                    next.insert("query".into(), json!(q));
                    next.insert("offset".into(), json!(0));
                }
            }
            "select_row" => {
                if let Some(key) = action.values.get("row_key").and_then(Value::as_str) {
                    next.insert("selected".into(), json!(key));
                }
            }
            _ => {}
        }
        *state = Value::Object(next);
        self.render(&action.context, state)
    }

    fn on_data_range(
        &mut self,
        request: &RangeRequest,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        next.insert("offset".into(), json!(request.offset));
        if let Some(q) = &request.query {
            next.insert("query".into(), json!(q));
        }
        *state = Value::Object(next);
        self.render(ctx, state)
    }
}

export_plugin!(WorkbenchPlugin);

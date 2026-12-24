//! Standalone Example Navigator plugin (`example.navigator`).
//! Zero GPUI imports, zero host patches — built strictly on `gdk-plugin-api`.

use gdk_plugin_api::prelude::*;

const TOTAL_ROWS: usize = 100_000;
const BASE_VA: u64 = 0x140001000;

#[derive(Default)]
pub struct NavigatorPlugin;

fn parse_addr(key: &str) -> u64 {
    u64::from_str_radix(key.trim_start_matches("0x"), 16).unwrap_or(BASE_VA)
}

fn row_metadata(idx: usize) -> (String, u64, &'static str, usize, bool) {
    let va = BASE_VA + (idx as u64) * 0x10;
    let is_thunk = idx.is_multiple_of(11);
    let kind = if is_thunk {
        "thunk"
    } else if idx.is_multiple_of(5) {
        "export"
    } else if idx.is_multiple_of(3) {
        "helper"
    } else {
        "internal"
    };
    let name = match kind {
        "thunk" => format!("j_imp_{va:x}"),
        "export" => format!("api_export_{idx}"),
        "helper" => format!("hlp_stage_{idx}"),
        _ => format!("sub_{va:x}"),
    };
    let depth = usize::from(kind == "internal" || kind == "helper");
    (name, va, kind, depth, is_thunk)
}

impl NavigatorPlugin {
    fn setting_page_size(ctx: &Context, state: &Value) -> usize {
        ctx.settings
            .get("pageSize")
            .or_else(|| state.get("pageSize"))
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(16, 256))
            .unwrap_or(64)
    }

    fn setting_show_thunks(ctx: &Context, state: &Value) -> bool {
        ctx.settings
            .get("showThunks")
            .or_else(|| state.get("showThunks"))
            .and_then(Value::as_bool)
            .unwrap_or(true)
    }

    fn bookmarks(ctx: &Context, state: &Value) -> Vec<String> {
        ctx.shared_session_state
            .as_ref()
            .and_then(|s| s.get("bookmarks"))
            .or_else(|| state.get("bookmarks"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_table(
        offset: usize,
        page_size: usize,
        query: &str,
        show_thunks: bool,
        sort_col: Option<usize>,
        sort_asc: bool,
        selected: &str,
        bookmarks: &[String],
        col_widths: &[f32; 4],
    ) -> Node {
        let q = query.trim().to_ascii_lowercase();
        let start = offset.min(TOTAL_ROWS.saturating_sub(1));
        let mut rows = Vec::with_capacity(page_size);
        let mut row_keys = Vec::with_capacity(page_size);
        let mut row_depths = Vec::with_capacity(page_size);
        let mut row_tones = Vec::with_capacity(page_size);
        let mut cell_tones = Vec::with_capacity(page_size);

        let mut idx = start;
        let mut scanned = 0usize;
        while idx < TOTAL_ROWS && rows.len() < page_size && scanned < 4_096 {
            scanned += 1;
            let (name, va, kind, depth, is_thunk) = row_metadata(idx);
            idx += 1;
            if is_thunk && !show_thunks {
                continue;
            }
            let key = format!("0x{va:x}");
            if !q.is_empty()
                && !name.to_ascii_lowercase().contains(&q)
                && !key.contains(&q)
                && !kind.contains(&q)
            {
                continue;
            }
            let size = 16 + ((idx * 37) % 512);
            let marked = bookmarks.iter().any(|b| b == &key);
            let display_kind = if marked {
                format!("{kind} ★")
            } else {
                kind.into()
            };
            let kind_tone = match kind {
                "export" => TextTone::Success,
                "thunk" => TextTone::Warning,
                "helper" => TextTone::Cyan,
                _ => TextTone::Muted,
            };
            let name_tone = if marked {
                TextTone::Accent
            } else {
                TextTone::Bright
            };

            row_keys.push(key.clone());
            row_depths.push(depth);
            row_tones.push(if marked {
                TextTone::Accent
            } else {
                TextTone::Default
            });
            cell_tones.push(vec![name_tone, TextTone::Immediate, kind_tone, TextTone::Muted]);
            rows.push(vec![name, key, display_kind, format!("{size} B")]);
        }

        ui::virtual_table(VirtualTableSpec {
            table_id: "example.navigator.symbols".into(),
            columns: vec![
                VirtualColumnSpec {
                    id: "symbol".into(),
                    label: "symbol".into(),
                    width: col_widths[0],
                    sortable: true,
                    align_right: false,
                    pinned: true,
                    hidden: false,
                },
                VirtualColumnSpec {
                    id: "address".into(),
                    label: "address".into(),
                    width: col_widths[1],
                    sortable: true,
                    align_right: false,
                    pinned: false,
                    hidden: false,
                },
                VirtualColumnSpec {
                    id: "kind".into(),
                    label: "kind".into(),
                    width: col_widths[2],
                    sortable: true,
                    align_right: false,
                    pinned: false,
                    hidden: false,
                },
                VirtualColumnSpec {
                    id: "size".into(),
                    label: "size".into(),
                    width: col_widths[3],
                    sortable: true,
                    align_right: true,
                    pinned: false,
                    hidden: false,
                },
            ],
            rows,
            row_keys,
            row_depths,
            row_tones,
            cell_tones,
            total_rows: Some(TOTAL_ROWS),
            window_offset: start,
            selected_keys: vec![selected.to_owned()],
            multi_select: true,
            select_action: Some("select_row".into()),
            double_click_action: Some("navigate_selected".into()),
            sort_column: sort_col,
            sort_ascending: sort_asc,
            sort_action: Some("sort_rows".into()),
            range_action: Some("range".into()),
            context_menu: vec![
                ContextMenuItem {
                    label: "Navigate in Dissector".into(),
                    action: "navigate_selected".into(),
                    separator_before: false,
                    danger: false,
                },
                ContextMenuItem {
                    label: "Copy Address".into(),
                    action: "copy_selected".into(),
                    separator_before: false,
                    danger: false,
                },
                ContextMenuItem {
                    label: "Toggle Bookmark".into(),
                    action: "toggle_bookmark".into(),
                    separator_before: true,
                    danger: false,
                },
                ContextMenuItem {
                    label: "Clear All Bookmarks".into(),
                    action: "clear_bookmarks".into(),
                    separator_before: false,
                    danger: true,
                },
            ],
            empty_text: Some("no symbols match the current filter".into()),
            ..VirtualTableSpec::default()
        })
    }

    fn build_detail_panel(
        ctx: &Context,
        selected: &str,
        bookmarks: &[String],
        window_open: bool,
    ) -> Node {
        let va = parse_addr(selected);
        let idx = ((va.saturating_sub(BASE_VA)) / 0x10) as usize;
        let (name, _, kind, _, _) = row_metadata(idx);
        let theme_label = ctx
            .theme
            .as_ref()
            .map(|t| format!("{} / {} ({}px rows)", t.palette, t.density, t.row_height))
            .unwrap_or_else(|| "default / comfortable".into());
        let marked = bookmarks.iter().any(|b| b == selected);

        let inspector = ui::inspector(
            "navigator-inspector",
            &name,
            [InspectorSection {
                id: "summary".into(),
                title: "Symbol Metadata".into(),
                collapsed: false,
                fields: vec![
                    InspectorField {
                        label: "address".into(),
                        value: format!("0x{va:x}"),
                        type_name: Some("u64".into()),
                        address: Some(va),
                        tone: TextTone::Immediate,
                        action: Some("navigate_selected".into()),
                    },
                    InspectorField {
                        label: "category".into(),
                        value: kind.into(),
                        type_name: None,
                        address: None,
                        tone: TextTone::Cyan,
                        action: None,
                    },
                    InspectorField {
                        label: "binary".into(),
                        value: ctx.binary_name.clone().unwrap_or_else(|| "none".into()),
                        type_name: None,
                        address: None,
                        tone: TextTone::Muted,
                        action: None,
                    },
                    InspectorField {
                        label: "bookmarked".into(),
                        value: if marked { "yes" } else { "no" }.into(),
                        type_name: Some("bool".into()),
                        address: None,
                        tone: if marked {
                            TextTone::Success
                        } else {
                            TextTone::Muted
                        },
                        action: Some("toggle_bookmark".into()),
                    },
                    InspectorField {
                        label: "theme".into(),
                        value: theme_label,
                        type_name: None,
                        address: None,
                        tone: TextTone::Muted,
                        action: None,
                    },
                ],
            }],
        );

        let preview = ui::code_view(
            [
                format!("// {name} ({kind}) @ 0x{va:x}"),
                format!("void {name}(void) {{"),
                "    return;".into(),
                "}".into(),
            ],
            SyntaxLanguage::C,
            true,
            Some(format!("void {name}(void) {{ return; }}")),
        );

        ui::column([
            ui::row([
                ui::button("navigate_selected", "Jump to Dissector"),
                ui::button("copy_selected", "Copy Address"),
                ui::button(
                    "toggle_bookmark",
                    if marked { "Unbookmark" } else { "Bookmark" },
                ),
                ui::button(
                    "toggle_window",
                    if window_open {
                        "Close Detail Window"
                    } else {
                        "Open Detail Window"
                    },
                ),
            ]),
            inspector,
            preview,
        ])
    }
}

impl NativePlugin for NavigatorPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let query = state["query"].as_str().unwrap_or("");
        let offset = state["offset"].as_u64().unwrap_or(0) as usize;
        let selected = state["selected"].as_str().unwrap_or("0x140001000");
        let sort_col = state["sortCol"].as_u64().map(|n| n as usize);
        let sort_asc = state["sortAsc"].as_bool().unwrap_or(true);
        let window_open = state["windowOpen"].as_bool().unwrap_or(false);
        let page_size = Self::setting_page_size(ctx, state);
        let show_thunks = Self::setting_show_thunks(ctx, state);
        let bookmarks = Self::bookmarks(ctx, state);
        let col_widths = [
            state["colWidths"][0].as_f64().unwrap_or(200.0) as f32,
            state["colWidths"][1].as_f64().unwrap_or(120.0) as f32,
            state["colWidths"][2].as_f64().unwrap_or(100.0) as f32,
            state["colWidths"][3].as_f64().unwrap_or(80.0) as f32,
        ];

        let left = ui::column([
            ui::row([
                ui::search_input(
                    "nav_search",
                    query,
                    "filter 100k symbols...",
                    Some("filter".into()),
                ),
                ui::button("clear_filter", "Clear"),
            ]),
            Self::build_table(
                offset,
                page_size,
                query,
                show_thunks,
                sort_col,
                sort_asc,
                selected,
                &bookmarks,
                &col_widths,
            ),
        ]);

        let right = Self::build_detail_panel(ctx, selected, &bookmarks, window_open);

        let root = ui::column([
            ui::header_bar(
                [
                    ui::styled_text("Symbol Navigator", TextTone::Bright, Some(13.0)),
                    ui::badge_with_tone(format!("{TOTAL_ROWS} rows"), BadgeTone::Accent),
                    ui::badge(format!("{} bookmarks", bookmarks.len())),
                ],
                [
                    ui::pill("toggle_thunks", "thunks", show_thunks, true),
                    ui::button(
                        "toggle_window",
                        if window_open {
                            "Close Window"
                        } else {
                            "Pop Out"
                        },
                    ),
                ],
            ),
            ui::hsplit(0.56, left, right),
            ui::status_bar([
                format!("offset: {offset}"),
                format!("page: {page_size}"),
                format!("selected: {selected}"),
            ]),
        ]);

        let mut out = Output::tab("navigator-main", "Navigator", root)
            .with_state(json!({
                "query": query,
                "offset": offset,
                "selected": selected,
                "sortCol": sort_col,
                "sortAsc": sort_asc,
                "windowOpen": window_open,
                "pageSize": page_size,
                "showThunks": show_thunks,
                "bookmarks": bookmarks,
                "colWidths": col_widths,
            }))
            .with_shared_session_state(json!({ "bookmarks": bookmarks }))
            .with_subscriptions([
                HostSubscription::Selection,
                HostSubscription::Navigation,
                HostSubscription::Theme,
                HostSubscription::Settings,
            ]);

        if window_open {
            let win_content = ui::column([
                ui::header_bar(
                    [ui::styled_text(
                        "Navigator Detail Window",
                        TextTone::Bright,
                        Some(13.0),
                    )],
                    [ui::badge_with_tone(
                        "independent instance",
                        BadgeTone::Success,
                    )],
                ),
                Self::build_detail_panel(ctx, selected, &bookmarks, true),
            ]);
            out = out.with_widget(
                Widget::new("navigator-detail", "Navigator Detail", win_content)
                    .region("window")
                    .with_instance_id("navigator-detail-win"),
            );
        }

        Ok(out)
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        let mut host_commands = Vec::new();
        let selected = next
            .get("selected")
            .and_then(Value::as_str)
            .unwrap_or("0x140001000")
            .to_owned();

        match action.action.as_str() {
            "filter" => {
                if let Some(q) = action
                    .values
                    .get("nav_search")
                    .or_else(|| action.values.get("filter"))
                    .and_then(Value::as_str)
                {
                    let trimmed: String = q.chars().take(256).collect();
                    next.insert("query".into(), json!(trimmed));
                    next.insert("offset".into(), json!(0));
                }
            }
            "clear_filter" => {
                next.insert("query".into(), json!(""));
                next.insert("offset".into(), json!(0));
            }
            "select_row" => {
                if let Some(k) = action.values.get("row_key").and_then(Value::as_str) {
                    next.insert("selected".into(), json!(k));
                }
            }
            "sort_rows" => {
                let col = action.values.get("column").and_then(Value::as_u64).unwrap_or(0);
                let prev_col = next.get("sortCol").and_then(Value::as_u64);
                let asc = if prev_col == Some(col) {
                    !next.get("sortAsc").and_then(Value::as_bool).unwrap_or(true)
                } else {
                    true
                };
                next.insert("sortCol".into(), json!(col));
                next.insert("sortAsc".into(), json!(asc));
            }
            "toggle_thunks" => {
                let current = Self::setting_show_thunks(&action.context, state);
                next.insert("showThunks".into(), json!(!current));
            }
            "toggle_bookmark" => {
                let mut bm = Self::bookmarks(&action.context, state);
                if let Some(pos) = bm.iter().position(|b| b == &selected) {
                    bm.remove(pos);
                } else {
                    bm.push(selected.clone());
                }
                next.insert("bookmarks".into(), json!(bm));
            }
            "clear_bookmarks" => {
                next.insert("bookmarks".into(), json!([]));
            }
            "navigate_selected" => {
                host_commands.push(HostCommand::NavigateAddress {
                    address: Some(parse_addr(&selected)),
                    rva: None,
                });
            }
            "copy_selected" => {
                host_commands.push(HostCommand::CopyText { text: selected });
            }
            "toggle_window" => {
                let open = !next.get("windowOpen").and_then(Value::as_bool).unwrap_or(false);
                next.insert("windowOpen".into(), json!(open));
                if open {
                    host_commands.push(HostCommand::OpenWindow {
                        id: "navigator-detail".into(),
                        title: "Navigator Detail".into(),
                        width: Some(520),
                        height: Some(640),
                    });
                } else {
                    host_commands.push(HostCommand::CloseWindow {
                        id: "navigator-detail".into(),
                    });
                }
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

    fn on_data_range(
        &mut self,
        request: &RangeRequest,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        next.insert(
            "offset".into(),
            json!(request.offset.min(TOTAL_ROWS.saturating_sub(1))),
        );
        if let Some(q) = &request.query {
            let trimmed: String = q.chars().take(256).collect();
            next.insert("query".into(), json!(trimmed));
        }
        if let Some(col) = request.sort_column {
            next.insert("sortCol".into(), json!(col));
            next.insert("sortAsc".into(), json!(request.sort_ascending));
        }
        *state = Value::Object(next);
        self.render(ctx, state)
    }

    fn on_ui_event(
        &mut self,
        event: &UiEvent,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        match event {
            UiEvent::SettingChanged { key, value, .. } => {
                next.insert(key.clone(), value.clone());
            }
            UiEvent::SelectionChanged { selection } => {
                if let Some(addr) = selection.address {
                    next.insert("selected".into(), json!(format!("0x{addr:x}")));
                }
            }
            UiEvent::TableSelect {
                primary_key: Some(key),
                ..
            } => {
                next.insert("selected".into(), json!(key));
            }
            _ => {}
        }
        *state = Value::Object(next);
        self.render(ctx, state)
    }
}

export_plugin!(NavigatorPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_plugin_api::tooling::{
        has_errors, smoke_test_native_plugin, validate_keybinds_json, validate_manifest_detailed,
        validate_output_detailed,
    };

    #[test]
    fn manifest_and_keybinds_are_valid() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../plugin.json")).expect("valid plugin.json");
        let diags = validate_manifest_detailed(&manifest);
        assert!(!has_errors(&diags), "manifest errors: {diags:?}");

        let kb: Value =
            serde_json::from_str(include_str!("../keybinds.json")).expect("valid keybinds.json");
        let kb_diags = validate_keybinds_json(&kb, &manifest);
        assert!(!has_errors(&kb_diags), "keybinds errors: {kb_diags:?}");
    }

    #[test]
    fn opens_two_independent_windows() {
        let mut plugin = NavigatorPlugin;
        let mut state = json!({});
        let out = plugin
            .on_action(
                &Action {
                    plugin_id: "example.navigator".into(),
                    widget_id: "navigator-main".into(),
                    action: "toggle_window".into(),
                    values: Default::default(),
                    context: Context::default(),
                    instance_id: None,
                    ui_event: None,
                },
                &mut state,
            )
            .expect("toggle_window succeeds");
        assert_eq!(out.widgets.len(), 2);
        assert_eq!(out.widgets[1].region, "window");
        assert!(matches!(
            out.host_commands.as_slice(),
            [HostCommand::OpenWindow { id, .. }] if id == "navigator-detail"
        ));
        assert!(!has_errors(&validate_output_detailed(&out)));
    }

    #[test]
    fn smoke_tests_pass() {
        let report = smoke_test_native_plugin::<NavigatorPlugin>("example.navigator");
        assert!(report.all_passed(), "smoke report failed: {report:?}");
    }
}

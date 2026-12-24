//! Standalone searchable Component Gallery plugin (`example.component-gallery`).
//!
//! Renders every shared public UI component in `gdk_plugin_api::widgets` (all 52 `Node`
//! variants) via `gdk_plugin_api::catalog::component_catalog()`, with live search, category
//! pills, density/theme previews, contract metadata inspector, and interactive controls.

use gdk_plugin_api::prelude::*;

#[derive(Default)]
pub struct ComponentGalleryPlugin;

fn category_label(category: ComponentCategory) -> &'static str {
    match category {
        ComponentCategory::Layout => "layout",
        ComponentCategory::Navigation => "navigation",
        ComponentCategory::Typography => "typography",
        ComponentCategory::Actions => "actions",
        ComponentCategory::Inputs => "inputs",
        ComponentCategory::DataDisplay => "data",
        ComponentCategory::Feedback => "feedback",
        ComponentCategory::DomainSurfaces => "domain",
    }
}

impl ComponentGalleryPlugin {
    fn filtered_entries(query: &str, category: &str) -> Vec<ComponentSpec> {
        let q = query.trim().to_ascii_lowercase();
        component_catalog()
            .into_iter()
            .filter(|spec| {
                if category != "all" && category_label(spec.category) != category {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                spec.id.to_ascii_lowercase().contains(&q)
                    || spec.node_kind.to_ascii_lowercase().contains(&q)
                    || spec.host_component.to_ascii_lowercase().contains(&q)
                    || spec.builder.to_ascii_lowercase().contains(&q)
                    || spec.a11y_role.to_ascii_lowercase().contains(&q)
                    || category_label(spec.category).contains(&q)
            })
            .collect()
    }
}

impl NativePlugin for ComponentGalleryPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let query = state["query"].as_str().unwrap_or("");
        let category = state["category"].as_str().unwrap_or("all");
        let density = state["density"].as_str().unwrap_or_else(|| {
            ctx.theme
                .as_ref()
                .map_or("comfortable", |t| t.density.as_str())
        });
        let theme_palette = state["theme"].as_str().unwrap_or_else(|| {
            ctx.theme
                .as_ref()
                .map_or("default", |t| t.palette.as_str())
        });
        let clicks = state["clicks"].as_u64().unwrap_or(0);

        let entries = Self::filtered_entries(query, category);
        let total = component_catalog().len();
        let selected_id = state["selected"]
            .as_str()
            .filter(|id| entries.iter().any(|e| e.id == *id))
            .or_else(|| entries.first().map(|e| e.id));

        let category_pills = [
            "all",
            "layout",
            "navigation",
            "typography",
            "actions",
            "inputs",
            "data",
            "feedback",
            "domain",
        ]
        .into_iter()
        .map(|cat| Node::Pill {
            action: "set_category".into(),
            action_value: Some(cat.into()),
            label: cat.into(),
            active: category == cat,
            compact: true,
            disabled: false,
        })
        .collect::<Vec<_>>();

        let header = ui::header_bar(
            [
                ui::styled_text("Component Gallery", TextTone::Bright, Some(13.0)),
                ui::badge_with_tone(format!("{}/{total}", entries.len()), BadgeTone::Accent),
            ],
            [
                ui::select(
                    "density",
                    "density",
                    ["compact", "comfortable", "spacious"],
                    density,
                ),
                ui::select(
                    "theme",
                    "theme",
                    ["default"],
                    theme_palette,
                ),
                ui::button("inc_demo", format!("counter: {clicks}")),
            ],
        );

        let items = entries
            .iter()
            .map(|spec| SearchListItem {
                key: spec.id.into(),
                label: spec.node_kind.into(),
                subtitle: Some(spec.builder.into()),
                trailing: Some(category_label(spec.category).into()),
                icon: Some("puzzle".into()),
                tone: if selected_id == Some(spec.id) {
                    TextTone::Accent
                } else {
                    TextTone::Default
                },
                disabled: false,
            })
            .collect::<Vec<_>>();

        let left = ui::column([
            ui::row(category_pills),
            Node::SearchableList {
                id: "gallery_list".into(),
                query: query.into(),
                placeholder: "search components, builders, roles...".into(),
                items,
                selected_key: selected_id.map(str::to_owned),
                on_query_action: Some("filter".into()),
                on_select_action: Some("select".into()),
                on_activate_action: Some("select".into()),
                loading: false,
                error: None,
                empty_text: Some("no matching public components".into()),
            },
        ]);

        let right = if let Some(spec) = entries
            .iter()
            .find(|e| selected_id == Some(e.id))
            .or_else(|| entries.first())
        {
            let props_rows = spec
                .properties
                .iter()
                .map(|p| {
                    vec![
                        p.name.into(),
                        p.value_type.into(),
                        if p.required { "required" } else { "optional" }.into(),
                        p.description.into(),
                    ]
                })
                .collect::<Vec<_>>();

            let info = ui::inspector(
                "component-meta",
                spec.id,
                [InspectorSection {
                    id: "contract".into(),
                    title: "Contract".into(),
                    collapsed: false,
                    fields: vec![
                        InspectorField {
                            label: "node kind".into(),
                            value: spec.node_kind.into(),
                            type_name: Some("serde tag".into()),
                            address: None,
                            tone: TextTone::Accent,
                            action: None,
                        },
                        InspectorField {
                            label: "builder".into(),
                            value: spec.builder.into(),
                            type_name: Some("fn".into()),
                            address: None,
                            tone: TextTone::Symbol,
                            action: None,
                        },
                        InspectorField {
                            label: "host primitive".into(),
                            value: spec.host_component.into(),
                            type_name: None,
                            address: None,
                            tone: TextTone::Muted,
                            action: None,
                        },
                        InspectorField {
                            label: "a11y role".into(),
                            value: spec.a11y_role.into(),
                            type_name: None,
                            address: None,
                            tone: TextTone::Success,
                            action: None,
                        },
                        InspectorField {
                            label: "keyboard".into(),
                            value: spec.keyboard.into(),
                            type_name: None,
                            address: None,
                            tone: TextTone::Default,
                            action: None,
                        },
                        InspectorField {
                            label: "theme roles".into(),
                            value: spec.theme_roles.join(", "),
                            type_name: None,
                            address: None,
                            tone: TextTone::Info,
                            action: None,
                        },
                        InspectorField {
                            label: "preview".into(),
                            value: format!("{density} / {theme_palette}"),
                            type_name: None,
                            address: None,
                            tone: TextTone::Muted,
                            action: None,
                        },
                    ],
                }],
            );

            let props_table = if props_rows.is_empty() {
                ui::state_notice(
                    StateNoticeKind::Empty,
                    "no configurable properties",
                    Some("This primitive takes no required fields.".into()),
                )
            } else {
                ui::table(["property", "type", "required", "description"], props_rows)
            };

            let preview = Node::Panel {
                children: vec![
                    Node::SectionHeader {
                        label: "live preview".into(),
                        count: None,
                        collapsible: false,
                        collapsed: false,
                        action: None,
                        action_value: None,
                    },
                    spec.example.clone(),
                ],
                surface: true,
                padding: Some(match density {
                    "compact" => 6.0,
                    "spacious" => 14.0,
                    _ => 10.0,
                }),
                gap: Some(match density {
                    "compact" => 4.0,
                    "spacious" => 10.0,
                    _ => 6.0,
                }),
                border_bottom: true,
                border_right: false,
                width: None,
                fill: false,
                scrollable: false,
                scroll_id: None,
            };

            ui::scroll_area("gallery-detail", [preview, info, props_table])
        } else {
            ui::state_notice(
                StateNoticeKind::Empty,
                "no components match filter",
                Some("Clear the search input or select the 'all' category.".into()),
            )
        };

        let root = ui::column([
            header,
            ui::hsplit(0.36, left, right),
            ui::status_bar([
                format!("catalog: {total} public components"),
                format!("density: {density}"),
                format!("theme: {theme_palette}"),
            ]),
        ]);

        Ok(Output::tab("gallery", "Component Gallery", root)
            .with_state(json!({
                "query": query,
                "category": category,
                "density": density,
                "theme": theme_palette,
                "selected": selected_id,
                "clicks": clicks,
            }))
            .with_subscriptions([HostSubscription::Theme]))
    }

    fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        if let Some(d) = action.values.get("density").and_then(Value::as_str) {
            next.insert("density".into(), json!(d));
        }
        if let Some(t) = action.values.get("theme").and_then(Value::as_str) {
            next.insert("theme".into(), json!(t));
        }
        match action.action.as_str() {
            "filter" => {
                if let Some(q) = action
                    .values
                    .get("gallery_list")
                    .or_else(|| action.values.get("filter"))
                    .or_else(|| action.values.get("query"))
                    .and_then(Value::as_str)
                {
                    let trimmed: String = q.chars().take(256).collect();
                    next.insert("query".into(), json!(trimmed));
                }
            }
            "set_category" => {
                if let Some(cat) = action.values.get("value").and_then(Value::as_str) {
                    next.insert("category".into(), json!(cat));
                }
            }
            "select" => {
                if let Some(key) = action
                    .values
                    .get("row_key")
                    .or_else(|| action.values.get("value"))
                    .and_then(Value::as_str)
                {
                    next.insert("selected".into(), json!(key));
                }
            }
            "inc_demo" => {
                let clicks = next.get("clicks").and_then(Value::as_u64).unwrap_or(0) + 1;
                next.insert("clicks".into(), json!(clicks));
            }
            _ => {}
        }
        *state = Value::Object(next);
        self.render(&action.context, state)
    }

    fn on_ui_event(
        &mut self,
        event: &UiEvent,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        let mut next = state.as_object().cloned().unwrap_or_default();
        match event {
            UiEvent::InputChange { value, .. } => {
                let trimmed: String = value.chars().take(256).collect();
                next.insert("query".into(), json!(trimmed));
            }
            UiEvent::SelectChange { id, value } if id == "density" || id == "theme" => {
                next.insert(id.clone(), json!(value));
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

export_plugin!(ComponentGalleryPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_plugin_api::tooling::{has_errors, smoke_test_native_plugin, validate_manifest_detailed};

    #[test]
    fn manifest_is_valid() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../plugin.json")).expect("valid plugin.json");
        let diags = validate_manifest_detailed(&manifest);
        assert!(!has_errors(&diags), "manifest errors: {diags:?}");
    }

    #[test]
    fn covers_every_public_node_variant() {
        let catalog = component_catalog();
        assert_eq!(catalog.len(), Node::ALL_KIND_NAMES.len());
    }

    #[test]
    fn smoke_tests_pass() {
        let report =
            smoke_test_native_plugin::<ComponentGalleryPlugin>("example.component-gallery");
        assert!(report.all_passed(), "smoke report failed: {report:?}");
    }
}

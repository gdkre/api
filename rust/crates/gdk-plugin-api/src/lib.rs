//! Plugin UI SDK for GDK.
//!
//! Build native (`cdylib`) plugins that contribute entries to the **Plugins**
//! menubar dropdown, add **left-sidebar tab icons**, and render declarative UI trees
//! natively in GDK — with engine types re-exported from [`gdk_api`] so plugins only
//! need a single dependency.

pub mod analysis_output;
pub mod arch;
pub mod catalog;
pub mod cli_image;
pub mod contributions;
pub mod high_il;
pub mod host;
pub mod il;
pub mod lifecycle;
pub mod manifest;
pub mod prelude;
pub mod tooling;
pub mod ui;
pub mod widgets;

pub use host::{HostDiff, HostServices};

/// Alias for [`manifest`].
pub use manifest as plugin;

// Re-export core engine types from `gdk-api` so plugin authors only add `gdk-plugin-api`.
pub use gdk_api::{
    API_VERSION, ApplySymbolsOptions, ApplySymbolsReport, AssemblySource, AttachMode,
    AttachedProcess, BinaryAttachment, BinaryDiffOptions, BinaryDiffReport, Caller,
    CancellationHandle, Capability, CfgBlockDiffItem, CfgBlockDiffStatus, CilInstruction, Client,
    CommentPlacement, DiffCfgEdgeKind, DiffStatus, Direction, DisassemblyInstruction,
    DisassemblySlice, Error, ExternalAccessSpecifier, ExternalAllocatorHint, ExternalBaseClass,
    ExternalClassMetadata, ExternalComment, ExternalFunctionParam, ExternalFunctionSymbol,
    ExternalGlobalKind, ExternalGlobalSymbol, ExternalStructDef, ExternalStructField,
    ExternalSymbolBatch, ExternalVtableMetadata, ExternalVtableSlot, Function, FunctionCfgDiff,
    FunctionDiffMatch, Instruction, MAX_MESSAGE_BYTES, MAX_PAGE, ManagedAssemblyInfo,
    ManagedBinaryInfo, ManagedMember, ManagedPage, ManagedSession, ManagedTypeDetail, MemoryMatch,
    MemoryRegion, MemoryScanOptions, ModuleInfo, ModuleSectionInfo, Operation, Page,
    PluginDataEntry, PluginRecoveryAnchor, PointerChainHop, PointerChainHopResult,
    PointerChainVerification, PointerInfo, ProcessDetails, ProcessDiagnostic, ProcessFailureKind,
    ProcessInfo, ProjectSummary, RecoveredNameEntry, Result, RevertSymbolsReport,
    RuntimeCapabilities, StaleAttachment, WorkspaceBinary, WorkspaceDecompilation,
    WorkspaceSectionInfo, bindiff, ffi, managed, runtime, symbols, workspace,
};
#[cfg(any(feature = "native", feature = "link-time"))]
pub use gdk_api::{
    AnalysisOptions, Architecture, CfgBlock, CfgEdge, CfgEdgeKind, CodeLineRef, CodeTokenRef,
    CppXrefKind, CppXrefRef, DataFindingKind, DataFindingRef, DataFindings, Decompilation,
    DecompileOptions, DiffClient, Disassembly, Engine, FunctionRef, Functions, ILTier, Image,
    ImageSummary, InstructionRef, LicenseInfo, ManagedClient, RuntimeClient, SectionRef, Sections,
    Session, SymbolsClient, WorkspaceClient, Xref, XrefDirection, XrefKind, Xrefs,
};

#[cfg(test)]
mod tests {
    use crate::manifest::{Event, Invocation, Manifest, MenuItemDefinition, NativePlugin};
    use crate::prelude::*;
    use crate::widgets::{BadgeTone, Node, Output, SplitDirection};
    use serde_json::Value;
    use std::fs;
    use std::path::Path;

    fn contract_root() -> &'static Path {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .expect("gdk-plugin-api lives under api/rust/crates/gdk-plugin-api")
    }

    #[test]
    fn schemas_match_plugin_ui_types() {
        let schemas = [
            ("plugin/v1/manifest", schemars::schema_for!(Manifest)),
            ("plugin/v1/invocation", schemars::schema_for!(Invocation)),
            ("plugin/v1/output", schemars::schema_for!(Output)),
        ];
        for (name, schema) in schemas {
            let path = contract_root().join(format!("contracts/{name}.schema.json"));
            let expected = serde_json::to_value(schema).expect("Schema is JSON");
            if std::env::var_os("GDK_UPDATE_CONTRACTS").is_some() {
                fs::create_dir_all(path.parent().expect("Schema has a directory"))
                    .expect("Create schema directory");
                let text = serde_json::to_string_pretty(&expected).expect("Serialize schema");
                fs::write(&path, text + "\n").expect("Write schema");
            }
            let actual: Value = serde_json::from_slice(&fs::read(&path).expect("Read schema"))
                .expect("Parse checked-in schema");
            assert_eq!(actual, expected, "Schema drift: {name}");
        }
    }

    #[test]
    fn menu_item_supports_nested_submenu_children() {
        let item: MenuItemDefinition = serde_json::from_value(json!({
            "id": "my-plugin",
            "label": "My Plugin",
            "children": [
                { "id": "open", "label": "Open Tab", "tab": "main" },
                { "id": "scan", "label": "Quick Scan", "action": "scan" }
            ]
        }))
        .expect("submenu deserializes");
        assert_eq!(item.children.len(), 2);
        assert_eq!(item.children[0].tab.as_deref(), Some("main"));
        assert_eq!(item.children[1].action.as_deref(), Some("scan"));
    }

    #[test]
    fn manifest_supports_optional_cli_metadata_without_breaking_legacy_manifests() {
        let with_cli: Manifest = serde_json::from_value(json!({
            "apiVersion": 1,
            "id": "example.dissector",
            "name": "Example Dissector",
            "version": "1.0.0",
            "runtime": "native",
            "entry": "example.dll",
            "cli": {
                "slug": "ex",
                "aliases": ["example"],
                "description": "Inspect example structures"
            },
            "mcpTools": [
                {
                    "name": "example_dump_types",
                    "description": "Dump parsed types",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "va": { "type": "string" },
                            "limit": { "type": "integer", "default": 50 }
                        },
                        "required": ["va"]
                    },
                    "cli": {
                        "name": "dump-types",
                        "aliases": ["dump"],
                        "positional": ["va"],
                        "examples": ["gdk p ex dump-types 0x140001000 --limit 20 --json"]
                    }
                }
            ]
        }))
        .expect("manifest with cli overrides deserializes");
        let cli = with_cli.cli.as_ref().expect("plugin cli present");
        assert_eq!(cli.slug.as_deref(), Some("ex"));
        assert_eq!(cli.aliases, vec!["example"]);
        let tool_cli = with_cli.mcp_tools[0]
            .cli
            .as_ref()
            .expect("tool cli present");
        assert_eq!(tool_cli.name.as_deref(), Some("dump-types"));
        assert_eq!(tool_cli.positional, vec!["va"]);

        let legacy: Manifest = serde_json::from_value(json!({
            "apiVersion": 1,
            "id": "example.legacy",
            "name": "Legacy",
            "version": "1.0.0",
            "runtime": "native",
            "entry": "legacy.dll",
            "mcpTools": [
                {
                    "name": "legacy_scan",
                    "description": "Scan binary"
                }
            ]
        }))
        .expect("legacy manifest without cli deserializes");
        assert!(legacy.cli.is_none());
        assert!(legacy.mcp_tools[0].cli.is_none());
    }

    #[test]
    fn fluent_builders_produce_valid_nodes() {
        let tree = ui::hsplit(
            0.35,
            ui::column([
                ui::badge_with_tone("ready", BadgeTone::Success),
                ui::button("scan", "Run Scan"),
            ]),
            ui::tabs(
                Some("overview"),
                [ui::tab_item("overview", "Overview", ui::text("Hello"))],
            ),
        );
        match tree {
            Node::Split {
                direction: SplitDirection::Horizontal,
                ratio: Some(r),
                ..
            } => assert!((r - 0.35).abs() < 1e-6),
            other => panic!("unexpected node: {other:?}"),
        }
    }

    #[derive(Default)]
    struct CounterPlugin;

    impl NativePlugin for CounterPlugin {
        fn render(&mut self, _ctx: &Context, state: &Value) -> Result<Output> {
            let count = state["count"].as_u64().unwrap_or(0);
            Ok(Output::tab(
                "main",
                "Counter",
                ui::column([
                    ui::text(format!("Count: {count}")),
                    ui::button("inc", "Increment"),
                ]),
            )
            .with_state(json!({ "count": count })))
        }

        fn on_action(&mut self, action: &Action, state: &mut Value) -> Result<Output> {
            if action.action == "inc" {
                let next = state["count"].as_u64().unwrap_or(0) + 1;
                *state = json!({ "count": next });
            }
            self.render(&action.context, state)
        }
    }

    #[test]
    fn native_plugin_dispatch_roundtrips_render_and_action() {
        let out = crate::manifest::dispatch_native_plugin::<CounterPlugin>(Invocation {
            event: Event::Action,
            context: Context::default(),
            state: json!({ "count": 4 }),
            action: Some(Action {
                plugin_id: "example.counter".into(),
                widget_id: "main".into(),
                action: "inc".into(),
                values: Default::default(),
                context: Context::default(),
                instance_id: None,
                ui_event: None,
            }),
            mcp_call: None,
            arch_call: None,
            identity: None,
            ui_event: None,
            analysis_request: None,
            range_request: None,
        })
        .expect("dispatch succeeds");
        assert_eq!(out.state["count"], 5);
        assert_eq!(out.widgets.len(), 1);
        assert_eq!(out.widgets[0].region, "tab");
    }

    #[test]
    fn component_catalog_is_valid_and_complete() {
        crate::catalog::verify_catalog_integrity().expect("catalog integrity");
        assert_eq!(
            crate::catalog::component_catalog().len(),
            Node::ALL_KIND_NAMES.len()
        );
    }

    #[test]
    fn tooling_reports_exact_contribution_and_node_paths() {
        use crate::tooling::{
            extension_point_map, has_errors, inspect_output, runtime_support_matrix,
            smoke_test_native_plugin, validate_keybinds_json, validate_manifest_detailed,
            validate_output_detailed,
        };
        use crate::widgets::{VirtualColumnSpec, VirtualTableSpec};

        let bad_manifest: Manifest = serde_json::from_value(json!({
            "apiVersion": 1,
            "id": "gdk.unofficial",
            "name": "Bad Demo",
            "version": "0.1.0",
            "runtime": "native",
            "entry": "bad.dll",
            "capabilities": [],
            "contributions": [
                {
                    "id": "c0",
                    "label": "Needs Cap",
                    "point": "dissectorInspector",
                    "requiredCapabilities": ["runtime_attach"]
                }
            ],
            "settingsSchema": [
                {
                    "key": "limit",
                    "label": "Limit",
                    "kind": { "type": "number", "min": 10, "max": 20, "step": 1 },
                    "default": 5
                }
            ]
        }))
        .unwrap();

        let diags = validate_manifest_detailed(&bad_manifest);
        assert!(has_errors(&diags));
        assert!(
            diags
                .iter()
                .any(|d| d.code == "reserved_plugin_id" && d.path == "id")
        );
        assert!(diags.iter().any(|d| {
            d.code == "undeclared_capability"
                && d.path == "contributions[0].requiredCapabilities[0]"
        }));
        assert!(diags.iter().any(|d| {
            d.code == "invalid_setting_default" && d.path == "settingsSchema[0].default"
        }));

        let bad_output = Output::tab(
            "main",
            "Main",
            ui::column([ui::virtual_table(VirtualTableSpec {
                table_id: "".into(),
                columns: vec![VirtualColumnSpec {
                    id: "col0".into(),
                    label: "Col".into(),
                    width: -10.0,
                    ..VirtualColumnSpec::default()
                }],
                ..VirtualTableSpec::default()
            })]),
        );
        let odiags = validate_output_detailed(&bad_output);
        assert!(odiags.iter().any(|d| {
            d.code == "empty_table_id" && d.path == "widgets[0].content.children[0].spec.tableId"
        }));
        assert!(odiags.iter().any(|d| {
            d.code == "invalid_column_width"
                && d.path == "widgets[0].content.children[0].spec.columns[0].width"
        }));

        let summary = inspect_output(&bad_output);
        assert_eq!(summary.widget_count, 1);
        assert_eq!(summary.virtual_tables, vec![""]);

        let kb = json!([
            {
                "category": "demo",
                "label": "Run",
                "action": "run",
                "default": { "ctrl": true, "key": "R" }
            }
        ]);
        let kb_diags = validate_keybinds_json(&kb, &bad_manifest);
        assert!(
            kb_diags.iter().any(|d| {
                d.code == "invalid_keybind_key" && d.path == "keybinds[0].default.key"
            })
        );

        let smoke = smoke_test_native_plugin::<CounterPlugin>("example.counter");
        assert!(smoke.all_passed(), "smoke failed: {smoke:?}");
        assert!(smoke.trace.len() >= 12);

        // Contract reference files stay in sync with Rust definitions
        let ext_map = serde_json::to_value(extension_point_map()).unwrap();
        let rt_map = serde_json::to_value(runtime_support_matrix()).unwrap();
        for (rel, expected) in [
            ("contracts/reference/extension-points.json", ext_map),
            ("contracts/reference/runtime-support.json", rt_map),
        ] {
            let path = contract_root().join(rel);
            if std::env::var_os("GDK_UPDATE_CONTRACTS").is_some() {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(
                    &path,
                    serde_json::to_string_pretty(&expected).unwrap() + "\n",
                )
                .unwrap();
            }
            let actual: Value = serde_json::from_slice(&fs::read(&path).expect("read ref file"))
                .expect("parse ref json");
            assert_eq!(actual, expected, "Contract reference drift: {rel}");
        }
    }

    #[test]
    fn manifest_and_output_validation_reject_malformed_inputs() {
        use crate::lifecycle::{UiSchemaRange, validate_manifest, validate_output};
        use crate::manifest::Runtime;

        let mut bad_version: Manifest = serde_json::from_value(json!({
            "apiVersion": 1,
            "id": "example.demo",
            "name": "Demo",
            "version": "1.0.0",
            "runtime": "native",
            "entry": "demo.dll",
            "uiSchema": { "min": 9, "max": 10 }
        }))
        .unwrap();
        assert_eq!(
            validate_manifest(&bad_version).unwrap_err().code,
            "unsupported_ui_schema"
        );

        bad_version.ui_schema = Some(UiSchemaRange { min: 1, max: 2 });
        assert_eq!(validate_manifest(&bad_version).unwrap(), 2);

        // Duplicate widget IDs rejected
        let dup_out = Output {
            widgets: vec![
                Widget::new("same", "A", ui::text("a")),
                Widget::new("same", "B", ui::text("b")),
            ],
            ..Output::default()
        };
        assert_eq!(
            validate_output(&dup_out).unwrap_err().code,
            "duplicate_widget_id"
        );

        // Excessive nesting depth rejected
        let mut deep = ui::text("leaf");
        for _ in 0..60 {
            deep = ui::column([deep]);
        }
        let deep_out = Output::tab("deep", "Deep", deep);
        assert_eq!(
            validate_output(&deep_out).unwrap_err().code,
            "tree_too_deep"
        );

        // Declarative runtime rejected for regular plugin kind
        let mut bad_rt = bad_version.clone();
        bad_rt.runtime = Runtime::Declarative;
        assert_eq!(
            validate_manifest(&bad_rt).unwrap_err().code,
            "unsupported_runtime"
        );
    }

    #[test]
    fn plugin_v1_compatibility_fixtures_roundtrip() {
        let path = contract_root().join("contracts/fixtures/compatibility.json");
        let fixtures: Value = serde_json::from_slice(&fs::read(path).expect("Read fixtures"))
            .expect("Parse fixtures");
        for fixture in fixtures.as_array().expect("Fixture array") {
            let value = &fixture["value"];
            match fixture["contract"].as_str().expect("Contract name") {
                "plugin/v1/manifest" => {
                    let parsed: Manifest =
                        serde_json::from_value(value.clone()).expect("Manifest decodes");
                    assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
                }
                "plugin/v1/invocation" => {
                    let parsed: Invocation =
                        serde_json::from_value(value.clone()).expect("Invocation decodes");
                    assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
                }
                "plugin/v1/output" => {
                    let parsed: Output =
                        serde_json::from_value(value.clone()).expect("Output decodes");
                    assert_eq!(serde_json::to_value(parsed).unwrap(), *value);
                }
                _ => {}
            }
        }
    }
}

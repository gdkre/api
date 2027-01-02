//! End-to-end verification of `gdk_backend.dll` through `gdk-api`'s dynamic loader.
//!
//! Run with:
//! `GDK_BACKEND_PATH=path/to/gdk_backend.dll cargo test --test backend_dll -- --ignored`

#![cfg(feature = "native")]

use gdk_api::{AnalysisOptions, DecompileOptions, Engine, ILTier};

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn load_analyze_disassemble_and_decompile_real_dll() {
    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    engine.check_license().expect("license check failed");

    let target = std::env::var("GDK_BACKEND_PATH")
        .expect("set GDK_BACKEND_PATH to a real PE binary/DLL for self-analysis test");
    let mut image = engine.open(&target).expect("open failed");

    let mut phases = 0usize;
    let opts = AnalysisOptions {
        max_functions: 64,
        ..AnalysisOptions::default()
    };
    image
        .analyze_with_options(opts, |_phase, _done, _total, _unit| {
            phases += 1;
        })
        .expect("analyze failed");
    assert!(
        phases > 0,
        "expected at least one analysis progress callback"
    );

    let summary = image.summary().expect("summary failed");
    assert!(summary.image_base > 0);
    assert!(summary.function_count > 0);

    let sections = image.sections().expect("sections failed");
    assert!(!sections.is_empty());

    let functions = image.functions_slab().expect("functions failed");
    let first_fn = functions.iter().next().expect("no functions discovered");

    let disasm = image
        .disassemble_function(first_fn.address)
        .expect("disassemble_function failed");
    assert!(disasm.instruction_count() > 0);

    for tier in [ILTier::Low, ILTier::Med, ILTier::High, ILTier::PseudoC] {
        let decomp = image
            .decompile_function(first_fn.address, tier, &DecompileOptions::default())
            .unwrap_or_else(|e| panic!("decompile {tier:?} failed: {e:?}"));
        assert!(
            decomp.lines().next().is_some(),
            "expected non-empty output for {tier:?}"
        );
    }

    // Contract: Med IL omits the Function/Variables header by default and includes it on opt-in.
    let med_default = image
        .decompile_function(first_fn.address, ILTier::Med, &DecompileOptions::default())
        .expect("med IL default failed");
    let med_default_text: String = med_default
        .lines()
        .map(|l| l.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !med_default_text.contains("Function:") && !med_default_text.contains("Variables:"),
        "expected default Med IL to omit header, got:\n{med_default_text}"
    );
    let med_with_header = image
        .decompile_function(
            first_fn.address,
            ILTier::Med,
            &DecompileOptions {
                show_med_il_header: true,
                ..DecompileOptions::default()
            },
        )
        .expect("med IL with header failed");
    let med_header_text: String = med_with_header
        .lines()
        .map(|l| l.text)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        med_header_text.contains("Function:") && med_header_text.contains("Variables:"),
        "expected opt-in Med IL to include header, got:\n{med_header_text}"
    );

    // Contract: High IL omits `// let mut` variable comments by default and includes them on opt-in.
    let mut checked_high_il_comments = false;
    for func in functions.iter().take(16) {
        let Ok(high_default) =
            image.decompile_function(func.address, ILTier::High, &DecompileOptions::default())
        else {
            continue;
        };
        let default_text: String = high_default
            .lines()
            .map(|l| l.text)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !default_text.contains("// let mut "),
            "expected default High IL to omit variable comments, got:\n{default_text}"
        );
        let Ok(high_with_comments) = image.decompile_function(
            func.address,
            ILTier::High,
            &DecompileOptions {
                show_high_il_variable_comments: true,
                ..DecompileOptions::default()
            },
        ) else {
            continue;
        };
        let comments_text: String = high_with_comments
            .lines()
            .map(|l| l.text)
            .collect::<Vec<_>>()
            .join("\n");
        if comments_text.contains("// let mut ") {
            checked_high_il_comments = true;
            break;
        }
    }
    assert!(
        checked_high_il_comments,
        "expected at least one analyzed function to emit `// let mut` comments when opted in"
    );

    let demangled = engine.demangle("?foo@@YAHXZ").expect("demangle failed");
    assert!(!demangled.is_empty());
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn runtime_self_attach_memory_modules_and_pointer_chain_via_real_dll() {
    use gdk_api::{AttachMode, PointerChainHop};

    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    let rt = engine.runtime();

    let caps = rt.capabilities().expect("runtime.capabilities failed");
    assert!(caps.supported_modes.contains(&AttachMode::Usermode));

    let pid = std::process::id();
    let attached = rt
        .attach_process(pid, AttachMode::Usermode)
        .expect("attach self failed");
    assert_eq!(attached.pid, pid);

    let active = rt.attached_processes().expect("attached_processes failed");
    assert!(active.iter().any(|p| p.pid == pid));

    let diag = rt.diagnose_pid(pid).expect("diagnose_pid failed");
    assert!(diag.attached && diag.alive && diag.failure_kind.is_none());

    let bitness = rt.process_bitness(pid).expect("process_bitness failed");
    assert_eq!(bitness, (std::mem::size_of::<usize>() * 8) as u32);

    let details = rt.process_details(pid).expect("process_details failed");
    assert_eq!(details.pid, pid);
    assert_eq!(details.bitness, bitness);

    let modules = rt.process_modules(pid).expect("process_modules failed");
    assert!(
        !modules.is_empty(),
        "expected loaded modules in self process"
    );
    let first_mod = &modules[0];
    let required = rt
        .require_module(pid, &first_mod.name)
        .expect("require_module failed");
    assert_eq!(required.base_address, first_mod.base_address);

    // Zero-encoding fast-path live memory read of our own PE header.
    let hdr = rt
        .read_process_memory(pid, first_mod.base_address, 64)
        .expect("read_process_memory failed");
    assert_eq!(&hdr[..2], b"MZ");

    // Memory region queries & enumeration.
    let region = rt
        .query_memory_region(pid, first_mod.base_address)
        .expect("query_memory_region failed");
    assert!(region.readable && region.size > 0);

    let regions = rt
        .enumerate_memory_regions(pid)
        .expect("enumerate_memory_regions failed");
    assert!(!regions.is_empty());

    // Live pointer chain verification over a real 2-hop chain in our own address space.
    let target_value: f32 = 42.5;
    let ptr_to_target: usize = (&target_value as *const f32) as usize;
    let base_addr: u64 = (&ptr_to_target as *const usize) as u64;
    let hops = vec![
        PointerChainHop {
            label: "root->target".into(),
            offset: 0,
            deref: true,
            expected_type: None,
            expected_type_info_rva: None,
        },
        PointerChainHop {
            label: "value".into(),
            offset: 0,
            deref: false,
            expected_type: Some("f32".into()),
            expected_type_info_rva: None,
        },
    ];
    let verified = rt
        .verify_pointer_chain(pid, base_addr, &hops, "f32")
        .expect("verify_pointer_chain failed");
    assert!(verified.valid, "{verified:?}");
    assert_eq!(verified.final_address, Some(ptr_to_target as u64));
    assert_eq!(verified.final_value.as_deref(), Some("42.5"));

    // Pointer classification & scan generation counter.
    let ptrs = rt
        .inspect_pointers(pid, &[first_mod.base_address, base_addr])
        .expect("inspect_pointers failed");
    assert_eq!(ptrs.len(), 2);

    let gen_before = rt
        .current_scan_generation()
        .expect("current_scan_generation failed");
    rt.cancel_memory_scan().expect("cancel_memory_scan failed");
    let gen_after = rt
        .current_scan_generation()
        .expect("current_scan_generation failed");
    assert!(gen_after > gen_before);

    assert!(rt.detach_process(pid).expect("detach_process failed"));
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn external_symbols_apply_and_revert_via_real_dll() {
    use gdk_api::{
        ApplySymbolsOptions, CommentPlacement, ExternalAllocatorHint, ExternalBaseClass,
        ExternalClassMetadata, ExternalComment, ExternalFunctionParam, ExternalFunctionSymbol,
        ExternalGlobalKind, ExternalGlobalSymbol, ExternalStructDef, ExternalStructField,
        ExternalSymbolBatch,
    };

    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    let target =
        std::env::var("GDK_BACKEND_PATH").expect("set GDK_BACKEND_PATH to a real PE binary/DLL");

    let ws = engine.workspace();
    let opened = ws
        .open_workspace_binary(&target)
        .expect("open_workspace_binary failed");
    assert!(opened.analyzed);
    let rva: u64 = 0x1000;

    let batch = ExternalSymbolBatch {
        provider_id: "com.example.test-symbols".into(),
        pointer_width: 8,
        functions: vec![ExternalFunctionSymbol {
            rva,
            name: "Demo::Widget::Update".into(),
            c_signature: None,
            return_type: Some("void".into()),
            parameters: vec![ExternalFunctionParam {
                name: "dt".into(),
                c_type: "float".into(),
            }],
            namespace: Some("Demo::Ui".into()),
            seed_function: false,
        }],
        globals: vec![ExternalGlobalSymbol {
            rva: rva.saturating_add(0x40),
            name: "g_WidgetSingleton".into(),
            c_type: Some("Widget*".into()),
            kind: ExternalGlobalKind::Data,
        }],
        comments: vec![ExternalComment {
            rva,
            placement: CommentPlacement::Above,
            text: "Injected by test provider".into(),
        }],
        structs: vec![ExternalStructDef {
            name: "Widget".into(),
            namespace: Some("Demo::Ui".into()),
            size: 0x20,
            fields: vec![ExternalStructField {
                name: "enabled".into(),
                offset: 0x10,
                size: 1,
                data_type: "bool".into(),
                pointer_width: None,
                referenced_class_name: None,
                c_type: Some("bool".into()),
            }],
        }],
        namespaces: vec!["Demo::Ui".into()],
        class_hierarchy: vec![ExternalClassMetadata {
            qualified_name: "Demo::Ui::Widget".into(),
            namespace: Some("Demo::Ui".into()),
            is_class: true,
            base_classes: vec![ExternalBaseClass {
                name: "Demo::Ui::Node".into(),
                offset: 0,
                access: None,
                is_virtual: false,
                is_direct: true,
            }],
            vtable_slots: Vec::new(),
            vtables: Vec::new(),
        }],
        allocator_hints: vec![ExternalAllocatorHint {
            allocator_symbols: vec!["demo_alloc_object".into()],
            deallocator_symbols: Vec::new(),
            ctor_suffixes: vec!["__ctor".into()],
            namespace_separator: Some("_".into()),
        }],
    };

    let syms = engine.symbols();
    let report = syms
        .apply_external_symbols(&opened.binary_id, &batch, &ApplySymbolsOptions::default())
        .expect("apply_external_symbols failed");
    assert_eq!(report.provider_id, "com.example.test-symbols");
    assert_eq!(report.applied_functions, 1);
    assert_eq!(report.applied_signatures, 1);
    assert_eq!(report.applied_globals, 1);
    assert_eq!(report.applied_comments, 1);
    assert_eq!(report.applied_structs, 1);
    assert_eq!(report.applied_namespaces, 1);
    assert_eq!(report.applied_classes, 1);
    assert_eq!(report.applied_allocator_hints, 1);

    let revert = syms
        .revert_external_symbols(&opened.binary_id, "com.example.test-symbols", &[rva])
        .expect("revert_external_symbols failed");
    assert_eq!(revert.provider_id, "com.example.test-symbols");
    assert!(revert.reverted_edits >= 3);
    assert_eq!(revert.removed_structs, 1);
    assert_eq!(revert.removed_symbols, 1);
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn workspace_attachments_plugin_data_and_managed_via_real_dll() {
    use gdk_api::{AssemblySource, BinaryAttachment, CancellationHandle};

    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    let target =
        std::env::var("GDK_BACKEND_PATH").expect("set GDK_BACKEND_PATH to a real PE binary/DLL");

    let ws = engine.workspace();
    let opened = ws
        .open_workspace_binary(&target)
        .expect("open_workspace_binary failed");
    assert!(opened.analyzed);
    assert!(opened.image_base > 0);
    assert!(!opened.sections.is_empty());

    let listed = ws
        .list_workspace_binaries()
        .expect("list_workspace_binaries failed");
    assert!(listed.iter().any(|b| b.binary_id == opened.binary_id));

    ws.register_symbol_server("https://symbols.example.org/download")
        .expect("register_symbol_server failed");

    // Generic binary attachments roundtrip.
    let att = BinaryAttachment {
        provider_id: "com.example.test-plugin".into(),
        kind: "metadata-index".into(),
        path: Some("index.bin".into()),
        sha256: Some("0".repeat(64)),
        metadata_json: serde_json::json!({ "version": 1 }),
    };
    ws.set_binary_attachment(&opened.binary_id, &att)
        .expect("set_binary_attachment failed");
    let got = ws
        .get_binary_attachments(&opened.binary_id, Some("com.example.test-plugin"))
        .expect("get_binary_attachments failed");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].kind, "metadata-index");
    assert!(
        ws.remove_binary_attachment(
            &opened.binary_id,
            "com.example.test-plugin",
            "metadata-index"
        )
        .expect("remove_binary_attachment failed")
    );

    // Plugin data storage roundtrip.
    let plugin_id = "com.example.test-storage";
    let dir = ws
        .plugin_data_dir(plugin_id)
        .expect("plugin_data_dir failed");
    assert!(dir.exists());
    ws.plugin_data_write(plugin_id, "nested/sample.bin", b"hello-gdk")
        .expect("plugin_data_write failed");
    let entries = ws
        .plugin_data_list(plugin_id)
        .expect("plugin_data_list failed");
    assert!(
        entries
            .iter()
            .any(|e| e.relative_path == "nested/sample.bin")
    );
    let data = ws
        .plugin_data_read(plugin_id, "nested/sample.bin")
        .expect("plugin_data_read failed");
    assert_eq!(data, b"hello-gdk");
    ws.plugin_data_delete(plugin_id, "nested/sample.bin")
        .expect("plugin_data_delete failed");

    // Managed session from in-memory bytes + cancellation handle + close.
    let managed = engine.managed();
    let cancel = CancellationHandle::new();
    let session = managed
        .open_assemblies_with_cancellation(
            &[AssemblySource::from_bytes(
                "Synthetic.dll",
                b"MZ\x90\x00".to_vec(),
            )],
            Some(&cancel),
        )
        .expect("open_assemblies_with_cancellation failed");
    assert_eq!(session.assemblies.len(), 1);
    let page = managed
        .list_types(
            &session.session_id,
            &session.assemblies[0].assembly_id,
            0,
            50,
        )
        .expect("list_types failed");
    assert_eq!(page.offset, 0);
    managed.cancel(&cancel).expect("cancel failed");
    managed
        .close_session(&session.session_id)
        .expect("close_session failed");
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn agent_runtime_and_swarm_lifecycle_over_real_dll() {
    use gdk_api::{
        AgentEvent, AgentPreferencesUpdate, AgentPromptRequest, AgentRuntimeConfig, McpSettings,
        SwarmApplyPolicy, SwarmBudget, SwarmLaunchRequest, SwarmPartitionStrategy,
        ThreadControlAction, ThreadLaunchOptions,
    };
    use std::time::{Duration, Instant};

    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    let runtime = engine
        .agent_runtime(AgentRuntimeConfig {
            test_echo_model: true,
            ..AgentRuntimeConfig::default()
        })
        .expect("agent_runtime failed");

    let mcp = engine
        .mcp_server(McpSettings::default())
        .expect("mcp_server failed");
    runtime
        .attach_mcp_server(&mcp)
        .expect("attach_mcp_server failed");

    // Preferences round-trip across DLL boundary.
    let updated = runtime
        .update_preferences(&AgentPreferencesUpdate {
            system_prompt: Some("GDK API DLL test prompt".into()),
            ..AgentPreferencesUpdate::default()
        })
        .expect("update_preferences failed");
    assert_eq!(updated.system_prompt, "GDK API DLL test prompt");

    // Thread launch + prompt + real-time event streaming.
    let thread_id = runtime
        .launch_thread(&ThreadLaunchOptions::default())
        .expect("launch_thread failed");
    let ack = runtime
        .send_prompt(&AgentPromptRequest {
            thread_id: Some(thread_id.clone()),
            prompt: "Ping via gdk-api".into(),
            extra_system_prompt: None,
            permission_mode: None,
            context: None,
        })
        .expect("send_prompt failed");
    assert!(ack.accepted);

    let mut seq = 0;
    let mut saw_delta = false;
    let mut saw_done = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !(saw_delta && saw_done) {
        let batch = runtime.poll_events(seq, 64).expect("poll_events failed");
        seq = batch.next_seq;
        for env in batch.events {
            match env.event {
                AgentEvent::AssistantDelta { text, .. } if text.contains("Ping via gdk-api") => {
                    saw_delta = true;
                }
                AgentEvent::CompletionFinished { thread_id: tid, .. } if tid == thread_id => {
                    saw_done = true;
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(saw_delta, "expected AssistantDelta across gdk_backend.dll");
    assert!(
        saw_done,
        "expected CompletionFinished across gdk_backend.dll"
    );

    runtime
        .control_thread(&thread_id, ThreadControlAction::Cancel)
        .expect("control_thread cancel failed");

    // Analyze a synthetic ELF64 binary via Engine::open_bytes, push workspace, and run a swarm.
    let mut elf = vec![0u8; 0x200];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x400080u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    elf[72..80].copy_from_slice(&0u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[88..96].copy_from_slice(&0x400000u64.to_le_bytes());
    elf[96..104].copy_from_slice(&0x100u64.to_le_bytes());
    elf[104..112].copy_from_slice(&0x100u64.to_le_bytes());
    elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes());
    elf[0x80..0x100].fill(0xCC);
    elf[0x80..0x8B].copy_from_slice(&[
        0x55, 0x48, 0x89, 0xE5, 0xE8, 0x0F, 0x00, 0x00, 0x00, 0x5D, 0xC3,
    ]);
    elf[0x98..0xA0].copy_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]);

    let tmp_path =
        std::env::temp_dir().join(format!("gdk_api_dll_agent_{}.elf", std::process::id()));
    std::fs::write(&tmp_path, &elf).expect("write temp elf");
    mcp.call_tool(
        "open_binary",
        serde_json::json!({ "path": tmp_path.to_string_lossy() }),
    )
    .expect("mcp open_binary failed");
    let _ = std::fs::remove_file(&tmp_path);

    let handle = runtime
        .launch_swarm(&SwarmLaunchRequest {
            goal: "Dissect sample functions".into(),
            strategy: SwarmPartitionStrategy::FunctionRanges,
            apply_policy: SwarmApplyPolicy::AutoApply,
            budget: SwarmBudget {
                max_workers: 2,
                max_jobs: 2,
                max_worker_turns: 4,
                max_total_turns: 10,
                max_total_tokens: None,
            },
            project_id: None,
            channel_id: None,
            requested_by: Some("dll-test".into()),
            plan_only: false,
            permission_mode: None,
            context: None,
        })
        .expect("launch_swarm failed");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut done = false;
    while Instant::now() < deadline {
        let snap = handle.refresh().expect("refresh swarm failed");
        if snap["status"] == "completed" {
            done = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        done,
        "expected SwarmRunHandle to complete across gdk_backend.dll"
    );
    assert!(handle.patches().expect("patches failed").is_empty());
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn ephemeral_mode_enforces_zero_disk_writes_via_real_dll() {
    use gdk_api::{EngineConfig, Error, StorageMode};

    let engine = Engine::load_ephemeral().expect("failed to load gdk_backend in ephemeral mode");
    let active = engine.config().expect("failed to read active EngineConfig");
    assert_eq!(active, EngineConfig::ephemeral());
    assert_eq!(active.storage, StorageMode::Ephemeral);

    assert_eq!(engine.ensure_data_layout(), Err(Error::PermissionDenied));
    assert_eq!(
        engine.set_data_dir("/tmp/gdk-ephemeral-must-not-write"),
        Err(Error::PermissionDenied)
    );
    assert_eq!(
        engine.import_license("/tmp/fake.gdk-license"),
        Err(Error::PermissionDenied)
    );

    // Restore default storage mode so other tests in the same process are unaffected.
    engine
        .configure(&EngineConfig::default())
        .expect("restore default EngineConfig");
}

#[test]
#[ignore = "Requires a built gdk_backend.dll via GDK_BACKEND_PATH or standard install dir"]
fn search_bytes_parses_patterns_and_scopes_via_real_dll() {
    use std::path::Path;

    use gdk_api::{BytePatternFormat, ByteSearchOptions, Error};

    let engine = Engine::load().expect("failed to load gdk_backend.dll");
    engine.initialize().expect("initialize failed");
    engine.check_license().expect("license check failed");
    let target = std::env::var("GDK_BACKEND_PATH")
        .expect("set GDK_BACKEND_PATH to a real PE binary/DLL for the search test");
    let mut image = engine.open(&target).expect("open failed");
    let opts = AnalysisOptions {
        max_functions: 64,
        ..AnalysisOptions::default()
    };
    image
        .analyze_with_options(opts, |_phase, _done, _total, _unit| {})
        .expect("analyze failed");

    let summary = image.summary().expect("summary failed");
    let sections = image.sections().expect("sections failed");
    let text_section = sections
        .iter()
        .find(|section| section.name.eq_ignore_ascii_case(".text") && section.raw_size > 0)
        .expect("test binary should have a non-empty .text section")
        .name
        .to_string();

    // The DOS header magic at file offset 0 maps to the image base.
    let dos = image
        .search_bytes("4D 5A", &ByteSearchOptions::default())
        .expect("whole-binary search failed");
    assert!(!dos.hits.is_empty(), "expected at least one MZ match");
    assert_eq!(dos.hits[0].file_offset, 0);
    assert_eq!(dos.hits[0].address, summary.image_base);
    assert!(dos.scanned_bytes >= 2);

    // Code style, escaped strings, and explicit masks parse to the same signature.
    let code = image
        .search_bytes(
            "{ 0x4D, 0x5A }",
            &ByteSearchOptions::default().with_format(BytePatternFormat::Code),
        )
        .expect("code-style search failed");
    assert_eq!(code.hits, dos.hits);
    let escaped = image
        .search_bytes("\"\\x4D\\x5A\"", &ByteSearchOptions::default())
        .expect("escaped-string search failed");
    assert_eq!(escaped.hits, dos.hits);
    let masked = image
        .search_bytes("4D 5A", &ByteSearchOptions::default().with_mask("FF F0"))
        .expect("masked search failed");
    assert!(!masked.hits.is_empty());

    // Section scope only reports hits inside the named section.
    let scoped = image
        .search_bytes(
            "4D 5A",
            &ByteSearchOptions::default().with_section(&text_section),
        )
        .expect("section search failed");
    assert!(
        scoped
            .hits
            .iter()
            .all(|hit| hit.section.as_deref() == Some(text_section.as_str()))
    );
    assert!(scoped.scanned_bytes <= dos.scanned_bytes);

    // Range scope covers the headers when starting at the image base.
    let header_range = image
        .search_bytes(
            "4D 5A",
            &ByteSearchOptions::default()
                .with_range(summary.image_base, summary.image_base + 0x400),
        )
        .expect("range search failed");
    assert_eq!(header_range.hits[0].file_offset, 0);

    // Module scope accepts the image file name and scans the whole binary.
    let file_name = Path::new(&target)
        .file_name()
        .expect("binary path should have a file name")
        .to_string_lossy()
        .into_owned();
    let module = image
        .search_bytes(
            "4D 5A",
            &ByteSearchOptions::default().with_module(file_name),
        )
        .expect("module search failed");
    assert_eq!(module.hits.len(), dos.hits.len());

    // Invalid patterns, unknown scopes, and conflicting options are rejected.
    assert_eq!(
        image.search_bytes("4D ZZ", &ByteSearchOptions::default()),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        image.search_bytes(
            "4D 5A",
            &ByteSearchOptions::default().with_section(".missing")
        ),
        Err(Error::InvalidRequest)
    );
    assert_eq!(
        image.search_bytes(
            "4D 5A",
            &ByteSearchOptions::default().with_module("example-missing.exe")
        ),
        Err(Error::InvalidRequest)
    );
    let conflicting = ByteSearchOptions {
        whole_binary: true,
        section: Some(text_section),
        ..ByteSearchOptions::default()
    };
    assert_eq!(
        image.search_bytes("4D 5A", &conflicting),
        Err(Error::InvalidRequest)
    );
}

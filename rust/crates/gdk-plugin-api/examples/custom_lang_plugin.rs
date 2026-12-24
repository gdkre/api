//! Example Pseudocode Language & Secondary IL plugin (`example.pseudo-lang`).
//!
//! Demonstrates adding a custom pseudocode language (`Pseudo: Python`) and a second IL choice
//! (`IL: Stack`) with zero host enum modifications:
//! - Supported analysis data checking (returns `OutputStatus::Unavailable` cleanly when missing)
//! - Structured tokens with `OutputTokenRole`, custom role aliases, and hover details
//! - Explicit source mappings (`address`, `address_range`, `fold_end_line`)
//! - Listing and graph presentations (`OutputGraph` built from real `cfg_blocks`)
//! - Contextual cursor highlighting
//! - Source jumps (`target_address`) and cross-references (`xref_address`)
//! - Revision-based invalidation tracking
//! - Request cancellation handling (`Event::Cancel` / `UiEvent::CancelRequest`)
//!
//! Build:
//!   cargo build --release -p gdk-plugin-api --example custom_lang_plugin

use gdk_plugin_api::prelude::*;

#[derive(Default)]
struct CustomLangPlugin {
    cancelled_requests: Vec<String>,
    last_revision: u64,
}

impl CustomLangPlugin {
    fn is_cancelled(&self, request_id: &str) -> bool {
        self.cancelled_requests.iter().any(|id| id == request_id)
    }

    fn build_graph(snapshot: &AnalysisContextSnapshot, fn_addr: u64) -> OutputGraph {
        if snapshot.cfg_blocks.is_empty() {
            return OutputGraph {
                nodes: vec![OutputGraphNode {
                    id: "bb0".into(),
                    title: format!("entry @ 0x{fn_addr:x}"),
                    address: Some(fn_addr),
                    lines: snapshot
                        .instructions
                        .iter()
                        .take(8)
                        .map(|i| format!("{} {}", i.mnemonic, i.operands))
                        .collect(),
                    tone: TextTone::Accent,
                }],
                edges: Vec::new(),
            };
        }

        let mut nodes = Vec::with_capacity(snapshot.cfg_blocks.len());
        let mut edges = Vec::new();
        for blk in &snapshot.cfg_blocks {
            let lines = snapshot
                .instructions
                .iter()
                .filter(|ins| ins.address >= blk.start_address && ins.address <= blk.end_address)
                .take(8)
                .map(|ins| format!("0x{:x}: {} {}", ins.address, ins.mnemonic, ins.operands))
                .collect::<Vec<_>>();
            let active = snapshot
                .cursor_address
                .is_some_and(|c| c >= blk.start_address && c <= blk.end_address);
            nodes.push(OutputGraphNode {
                id: format!("bb{}", blk.id),
                title: format!("block_{} @ 0x{:x}", blk.id, blk.start_address),
                address: Some(blk.start_address),
                lines,
                tone: if active {
                    TextTone::Accent
                } else {
                    TextTone::Default
                },
            });
            for succ in &blk.successors {
                edges.push(OutputGraphEdge {
                    from: format!("bb{}", blk.id),
                    to: format!("bb{succ}"),
                    kind: "flow".into(),
                    label: None,
                });
            }
        }
        OutputGraph { nodes, edges }
    }

    fn find_xref_target(snapshot: &AnalysisContextSnapshot, operands: &str) -> Option<(u64, String)> {
        let hex_token = operands
            .split(|c: char| !c.is_ascii_hexdigit() && c != 'x' && c != 'X')
            .find(|tok| tok.starts_with("0x") || tok.starts_with("0X"))?;
        let target = u64::from_str_radix(&hex_token[2..], 16).ok()?;
        let sym_name = snapshot
            .symbols
            .iter()
            .find(|s| s.address == target)
            .map(|s| s.name.clone())
            .unwrap_or_else(|| format!("sub_{target:x}"));
        Some((target, sym_name))
    }

    fn render_python(request: &AnalysisOutputRequest) -> AnalysisOutputResponse {
        let snapshot = &request.snapshot;
        let Some(fn_addr) = snapshot.function_address else {
            return AnalysisOutputResponse::unavailable(
                request,
                "select a function to generate Python pseudocode",
            );
        };
        let fn_name = snapshot
            .function_name
            .clone()
            .unwrap_or_else(|| format!("sub_{fn_addr:x}"));

        let mut lines = vec![MappedOutputLine {
            line_no: 1,
            address: Some(fn_addr),
            address_range: Some((fn_addr, fn_addr.saturating_add(1))),
            tokens: vec![
                MappedToken::plain("def ", OutputTokenRole::Keyword),
                MappedToken::plain(&fn_name, OutputTokenRole::Function)
                    .navigable(fn_addr)
                    .symbol(&fn_name, true)
                    .hover(format!("function entry @ 0x{fn_addr:x}")),
                // Punctuation stays intentionally unmapped (never invent jump targets).
                MappedToken::plain("():", OutputTokenRole::Punctuation),
            ],
            is_header: true,
            fold_end_line: Some(snapshot.instructions.len().min(64) + 2),
        }];

        let mut diagnostics = Vec::new();
        for (i, ins) in snapshot.instructions.iter().take(64).enumerate() {
            let line_no = i + 2;
            let is_cursor = snapshot.cursor_address == Some(ins.address);
            let mut tokens = vec![
                MappedToken::plain("    ", OutputTokenRole::Punctuation),
                MappedToken {
                    text: ins.mnemonic.clone(),
                    role: OutputTokenRole::Keyword,
                    custom_role: Some("pseudo.opcode".into()),
                    hover_detail: Some(format!("bytes: {}", ins.bytes_hex)),
                    ..MappedToken::default()
                },
                MappedToken::plain(" ", OutputTokenRole::Punctuation),
            ];

            if let Some((xref, sym_name)) = Self::find_xref_target(snapshot, &ins.operands) {
                let mut tok = MappedToken::plain(&ins.operands, OutputTokenRole::Symbol)
                    .symbol(&sym_name, true)
                    .hover(format!("xref -> {sym_name} (0x{xref:x})"));
                tok.target_address = Some(xref);
                tok.xref_address = Some(xref);
                tokens.push(tok);
            } else {
                tokens.push(MappedToken::plain(&ins.operands, OutputTokenRole::Default));
            }

            if is_cursor {
                diagnostics.push(OutputDiagnostic {
                    tone: BadgeTone::Accent,
                    line_no: Some(line_no),
                    address: Some(ins.address),
                    message: format!("active cursor @ 0x{:x}", ins.address),
                });
            }

            lines.push(MappedOutputLine {
                line_no,
                address: Some(ins.address),
                address_range: Some((ins.address, ins.address.saturating_add(1))),
                tokens,
                is_header: false,
                fold_end_line: None,
            });
        }

        if lines.len() == 1 {
            lines.push(MappedOutputLine {
                line_no: 2,
                address: Some(fn_addr),
                address_range: None,
                tokens: vec![
                    MappedToken::plain("    pass", OutputTokenRole::Keyword)
                        .hover("no decoded instructions supplied in snapshot"),
                ],
                is_header: false,
                fold_end_line: None,
            });
            diagnostics.push(OutputDiagnostic {
                tone: BadgeTone::Warning,
                line_no: Some(2),
                address: Some(fn_addr),
                message: "snapshot contains no instructions; showing stub body".into(),
            });
        }

        let graph = if request.presentation_id.eq_ignore_ascii_case("graph") {
            Some(Self::build_graph(snapshot, fn_addr))
        } else {
            None
        };

        AnalysisOutputResponse::ready_mapped(
            request,
            MappedOutputDocument {
                title: format!("{fn_name} (rev {})", request.revision),
                language: Some("python".into()),
                function_address: Some(fn_addr),
                total_lines: Some(lines.len()),
                lines,
                diagnostics,
                graph,
            },
        )
    }

    fn render_stack_il(request: &AnalysisOutputRequest) -> AnalysisOutputResponse {
        let snapshot = &request.snapshot;
        let Some(fn_addr) = snapshot.function_address else {
            return AnalysisOutputResponse::unavailable(
                request,
                "select a function to generate Stack IL",
            );
        };
        let fn_name = snapshot
            .function_name
            .clone()
            .unwrap_or_else(|| format!("sub_{fn_addr:x}"));

        let mut lines = Vec::new();
        if snapshot.il_lines.is_empty() {
            lines.push(MappedOutputLine {
                line_no: 1,
                address: Some(fn_addr),
                address_range: Some((fn_addr, fn_addr.saturating_add(4))),
                tokens: vec![
                    MappedToken::plain("push.arg ", OutputTokenRole::Keyword),
                    MappedToken::plain("0", OutputTokenRole::Immediate),
                ],
                is_header: false,
                fold_end_line: None,
            });
            lines.push(MappedOutputLine {
                line_no: 2,
                address: Some(fn_addr.saturating_add(4)),
                address_range: None,
                tokens: vec![MappedToken::plain("ret", OutputTokenRole::Keyword)],
                is_header: false,
                fold_end_line: None,
            });
        } else {
            for (idx, text) in snapshot.il_lines.iter().take(128).enumerate() {
                lines.push(MappedOutputLine {
                    line_no: idx + 1,
                    address: Some(fn_addr.saturating_add(idx as u64)),
                    address_range: None,
                    tokens: vec![
                        MappedToken::plain(format!("%{idx}: "), OutputTokenRole::Register),
                        MappedToken::plain(text, OutputTokenRole::Default),
                    ],
                    is_header: false,
                    fold_end_line: None,
                });
            }
        }

        let graph = Self::build_graph(snapshot, fn_addr);
        AnalysisOutputResponse::ready_mapped(
            request,
            MappedOutputDocument {
                title: format!("{fn_name} (Stack IL rev {})", request.revision),
                language: Some("stack_il".into()),
                function_address: Some(fn_addr),
                total_lines: Some(lines.len()),
                lines,
                diagnostics: Vec::new(),
                graph: Some(graph),
            },
        )
    }
}

impl NativePlugin for CustomLangPlugin {
    fn render(&mut self, ctx: &Context, state: &Value) -> Result<Output> {
        let rev = state["lastRevision"].as_u64().unwrap_or(self.last_revision);
        let cancelled = state["cancelledCount"].as_u64().unwrap_or(0);
        let root = ui::column([
            ui::header_bar(
                [ui::styled_text("Pseudocode & Stack IL Provider", TextTone::Bright, Some(13.0))],
                [ui::badge_with_tone(format!("rev {rev}"), BadgeTone::Accent)],
            ),
            ui::key_value("binary", ctx.binary_name.as_deref().unwrap_or("none")),
            ui::key_value("outputs", "example.pseudo.python, example.il.stack"),
            ui::key_value("presentations", "listing, linear, graph"),
            ui::key_value("cancelled requests", cancelled.to_string()),
        ]);
        Ok(Output::tab("pseudo-lang", "Pseudo Lang", root).with_state(state.clone()))
    }

    fn on_lifecycle(
        &mut self,
        event: Event,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        if event == Event::Cancel {
            let mut next = state.as_object().cloned().unwrap_or_default();
            let count = next.get("cancelledCount").and_then(Value::as_u64).unwrap_or(0) + 1;
            next.insert("cancelledCount".into(), json!(count));
            *state = Value::Object(next);
            return Ok(Output::empty(state.clone()));
        }
        match event {
            Event::Hide | Event::Suspend | Event::Dispose => Ok(Output::empty(state.clone())),
            _ => self.render(ctx, state),
        }
    }

    fn on_ui_event(
        &mut self,
        event: &UiEvent,
        ctx: &Context,
        state: &mut Value,
    ) -> Result<Output> {
        if let UiEvent::CancelRequest { request_id } = event {
            self.cancelled_requests.push(request_id.clone());
            let mut next = state.as_object().cloned().unwrap_or_default();
            let count = next.get("cancelledCount").and_then(Value::as_u64).unwrap_or(0) + 1;
            next.insert("cancelledCount".into(), json!(count));
            *state = Value::Object(next);
            return Ok(Output::empty(state.clone()));
        }
        if let UiEvent::AnalysisChanged { revision, .. } = event {
            self.last_revision = *revision;
            let mut next = state.as_object().cloned().unwrap_or_default();
            next.insert("lastRevision".into(), json!(revision));
            *state = Value::Object(next);
        }
        self.render(ctx, state)
    }

    fn on_analysis_output(
        &mut self,
        request: &AnalysisOutputRequest,
        _ctx: &Context,
        _state: &Value,
    ) -> Result<AnalysisOutputResponse> {
        if self.is_cancelled(&request.request_id) {
            return Ok(AnalysisOutputResponse::unavailable(
                request,
                format!("request '{}' was cancelled", request.request_id),
            ));
        }
        self.last_revision = request.revision;
        match request.output_id.as_str() {
            "example.pseudo.python" => Ok(Self::render_python(request)),
            "example.il.stack" => Ok(Self::render_stack_il(request)),
            other => Ok(AnalysisOutputResponse::unavailable(
                request,
                format!("unknown analysis output '{other}'"),
            )),
        }
    }
}

export_plugin!(CustomLangPlugin);

//! Standalone Example Pseudocode Language & Secondary IL plugin (`example.pseudo-lang`).
//!
//! Demonstrates emitting structured Python pseudocode directly from GDK's typed High IL AST
//! (`HighIlSnapshot`) — including signatures, recovered structs, `if`/`elif`/`else`, `while`,
//! `for`, `match`/`case`, expressions, symbol xrefs, and native VA line mappings — alongside
//! a secondary Stack IL view.

use gdk_plugin_api::prelude::*;

#[derive(Default)]
pub struct CustomLangPlugin {
    cancelled_requests: Vec<String>,
    last_revision: u64,
}

/// Tokenizing Python pseudocode emitter driven by a typed [`HighIlSnapshot`].
struct PythonEmitter<'a> {
    snapshot: &'a AnalysisContextSnapshot,
    high_il: &'a HighIlSnapshot,
    lines: Vec<MappedOutputLine>,
    diagnostics: Vec<OutputDiagnostic>,
}

impl<'a> PythonEmitter<'a> {
    fn new(snapshot: &'a AnalysisContextSnapshot, high_il: &'a HighIlSnapshot) -> Self {
        Self {
            snapshot,
            high_il,
            lines: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn emit(mut self) -> (Vec<MappedOutputLine>, Vec<OutputDiagnostic>) {
        self.emit_type_defs();
        self.emit_function();
        (self.lines, self.diagnostics)
    }

    fn push_line(
        &mut self,
        address: Option<u64>,
        address_range: Option<(u64, u64)>,
        tokens: Vec<MappedToken>,
        is_header: bool,
    ) -> usize {
        let line_no = self.lines.len() + 1;
        if let Some(cursor) = self.snapshot.cursor_address {
            let matches_cursor = address == Some(cursor)
                || address_range.is_some_and(|(lo, hi)| cursor >= lo && cursor < hi);
            if matches_cursor && !self.diagnostics.iter().any(|d| d.address == Some(cursor)) {
                self.diagnostics.push(OutputDiagnostic {
                    tone: BadgeTone::Accent,
                    line_no: Some(line_no),
                    address: Some(cursor),
                    message: format!("active cursor @ 0x{cursor:x}"),
                });
            }
        }
        self.lines.push(MappedOutputLine {
            line_no,
            address,
            address_range,
            tokens,
            is_header,
            fold_end_line: None,
        });
        line_no
    }

    fn set_fold_end(&mut self, header_line_no: usize, end_line_no: usize) {
        if end_line_no > header_line_no
            && let Some(line) = self.lines.get_mut(header_line_no - 1)
        {
            line.fold_end_line = Some(end_line_no);
        }
    }

    fn indent_token(indent: usize) -> Option<MappedToken> {
        (indent > 0).then(|| MappedToken::plain("    ".repeat(indent), OutputTokenRole::Punctuation))
    }

    fn py_type(ty: &HighIlType) -> String {
        match ty {
            HighIlType::Unknown => "Any".into(),
            HighIlType::Void => "None".into(),
            HighIlType::Bool => "bool".into(),
            HighIlType::Int { .. } => "int".into(),
            HighIlType::Float { .. } => "float".into(),
            HighIlType::SimdVector { width_bits, .. } => format!("Vec{width_bits}"),
            HighIlType::Pointer { target, .. } => format!("Ptr[{}]", Self::py_type(target)),
            HighIlType::Array { element, .. } => format!("list[{}]", Self::py_type(element)),
            HighIlType::Struct {
                name: Some(name), ..
            }
            | HighIlType::Enum { name, .. }
            | HighIlType::Named { name } => name.clone(),
            HighIlType::Struct { name: None, .. } => "dict[str, Any]".into(),
            HighIlType::Function {
                return_type,
                parameters,
                ..
            } => {
                let params: Vec<String> = parameters.iter().map(Self::py_type).collect();
                format!(
                    "Callable[[{}], {}]",
                    params.join(", "),
                    Self::py_type(return_type)
                )
            }
        }
    }

    fn emit_type_defs(&mut self) {
        for def in &self.high_il.types {
            match def {
                HighIlTypeDef::Struct {
                    name,
                    size_bytes,
                    fields,
                } => {
                    self.push_line(
                        None,
                        None,
                        vec![MappedToken::plain("@dataclass", OutputTokenRole::Keyword)],
                        false,
                    );
                    let header_line = self.push_line(
                        None,
                        None,
                        vec![
                            MappedToken::plain("class ", OutputTokenRole::Keyword),
                            MappedToken::plain(name, OutputTokenRole::Type)
                                .hover(format!("struct {name} ({size_bytes} bytes)")),
                            MappedToken::plain(":", OutputTokenRole::Punctuation),
                        ],
                        false,
                    );
                    if fields.is_empty() {
                        self.push_line(
                            None,
                            None,
                            vec![
                                MappedToken::plain("    ", OutputTokenRole::Punctuation),
                                MappedToken::plain("pass", OutputTokenRole::Keyword),
                            ],
                            false,
                        );
                    } else {
                        for field in fields {
                            let fname = field
                                .name
                                .clone()
                                .unwrap_or_else(|| format!("field_{:x}", field.offset));
                            let py_ty = Self::py_type(&field.ty);
                            self.push_line(
                                None,
                                None,
                                vec![
                                    MappedToken::plain("    ", OutputTokenRole::Punctuation),
                                    MappedToken::plain(&fname, OutputTokenRole::Variable),
                                    MappedToken::plain(": ", OutputTokenRole::Punctuation),
                                    MappedToken::plain(py_ty, OutputTokenRole::Type)
                                        .hover(field.ty.display_name()),
                                    MappedToken::plain(
                                        format!("  # +0x{:x}", field.offset),
                                        OutputTokenRole::Comment,
                                    ),
                                ],
                                false,
                            );
                        }
                    }
                    let end_line = self.lines.len();
                    self.set_fold_end(header_line, end_line);
                    self.push_line(None, None, Vec::new(), false);
                }
                HighIlTypeDef::Enum { name, variants, .. } => {
                    let header_line = self.push_line(
                        None,
                        None,
                        vec![
                            MappedToken::plain("class ", OutputTokenRole::Keyword),
                            MappedToken::plain(name, OutputTokenRole::Type),
                            MappedToken::plain("(IntEnum):", OutputTokenRole::Punctuation),
                        ],
                        false,
                    );
                    for v in variants {
                        self.push_line(
                            None,
                            None,
                            vec![
                                MappedToken::plain("    ", OutputTokenRole::Punctuation),
                                MappedToken::plain(&v.name, OutputTokenRole::Variable),
                                MappedToken::plain(" = ", OutputTokenRole::Operator),
                                MappedToken::plain(v.value.to_string(), OutputTokenRole::Immediate),
                            ],
                            false,
                        );
                    }
                    let end_line = self.lines.len();
                    self.set_fold_end(header_line, end_line);
                    self.push_line(None, None, Vec::new(), false);
                }
                HighIlTypeDef::Alias { name, target } => {
                    self.push_line(
                        None,
                        None,
                        vec![
                            MappedToken::plain(name, OutputTokenRole::Type),
                            MappedToken::plain(" = ", OutputTokenRole::Operator),
                            MappedToken::plain(Self::py_type(target), OutputTokenRole::Type),
                        ],
                        false,
                    );
                }
            }
        }
    }

    fn emit_function(&mut self) {
        let func = &self.high_il.function;
        let fn_addr = func.address;
        let fn_name = if func.name.is_empty() {
            format!("sub_{fn_addr:x}")
        } else {
            func.name.clone()
        };

        let mut header_tokens = vec![
            MappedToken::plain("def ", OutputTokenRole::Keyword),
            MappedToken::plain(&fn_name, OutputTokenRole::Function)
                .navigable(fn_addr)
                .symbol(&fn_name, true)
                .hover(format!(
                    "function @ 0x{fn_addr:x}{}",
                    func.calling_convention
                        .as_deref()
                        .map(|cc| format!(" ({cc})"))
                        .unwrap_or_default()
                )),
            MappedToken::plain("(", OutputTokenRole::Punctuation),
        ];

        if !func.signature.parameters.is_empty() {
            for (idx, param) in func.signature.parameters.iter().enumerate() {
                if idx > 0 {
                    header_tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                }
                header_tokens.push(
                    MappedToken::plain(&param.name, OutputTokenRole::Variable)
                        .symbol(&param.name, true)
                        .hover(format!("param {}: {}", param.position, param.ty.display_name())),
                );
                header_tokens.push(MappedToken::plain(": ", OutputTokenRole::Punctuation));
                header_tokens.push(
                    MappedToken::plain(Self::py_type(&param.ty), OutputTokenRole::Type)
                        .hover(param.ty.display_name()),
                );
            }
        } else {
            for (idx, param) in func.parameters.iter().enumerate() {
                if idx > 0 {
                    header_tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                }
                header_tokens.push(
                    MappedToken::plain(&param.name, OutputTokenRole::Variable)
                        .symbol(&param.name, true)
                        .hover(param.ty.display_name()),
                );
                header_tokens.push(MappedToken::plain(": ", OutputTokenRole::Punctuation));
                header_tokens.push(
                    MappedToken::plain(Self::py_type(&param.ty), OutputTokenRole::Type)
                        .hover(param.ty.display_name()),
                );
            }
        }
        if func.signature.variadic {
            if !func.signature.parameters.is_empty() || !func.parameters.is_empty() {
                header_tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
            }
            header_tokens.push(MappedToken::plain("*args", OutputTokenRole::Variable));
        }

        header_tokens.push(MappedToken::plain(") -> ", OutputTokenRole::Punctuation));
        let ret_ty_str = Self::py_type(&func.signature.return_type);
        header_tokens.push(
            MappedToken::plain(ret_ty_str, OutputTokenRole::Type)
                .hover(func.signature.return_type.display_name()),
        );
        header_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));

        let header_line = self.push_line(
            Some(fn_addr),
            Some((fn_addr, fn_addr.saturating_add(1))),
            header_tokens,
            true,
        );

        let body_start = self.lines.len();
        self.emit_block(&func.body, 1);
        if self.lines.len() == body_start {
            self.push_line(
                Some(fn_addr),
                None,
                vec![
                    MappedToken::plain("    ", OutputTokenRole::Punctuation),
                    MappedToken::plain("pass", OutputTokenRole::Keyword),
                ],
                false,
            );
        }
        let end_line = self.lines.len();
        self.set_fold_end(header_line, end_line);
    }

    fn emit_block(&mut self, stmts: &[HighIlStmt], indent: usize) {
        for stmt in stmts {
            self.emit_stmt(stmt, indent);
        }
    }

    fn emit_stmt(&mut self, stmt: &HighIlStmt, indent: usize) {
        let addr = stmt.primary_address();
        let range = stmt.address_range();
        match &stmt.kind {
            HighIlStmtKind::Block { statements } => {
                self.emit_block(statements, indent);
            }
            HighIlStmtKind::If {
                condition,
                then_branch,
                else_branch,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("if ", OutputTokenRole::Keyword));
                self.emit_expr(condition, 0, &mut tokens);
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                self.append_comment(&stmt.comment, &mut tokens);
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_indented_body(then_branch, indent + 1, addr);

                let mut current_else = else_branch.as_slice();
                while let [
                    HighIlStmt {
                        kind:
                            HighIlStmtKind::If {
                                condition: elif_cond,
                                then_branch: elif_then,
                                else_branch: next_else,
                            },
                        addresses: elif_addrs,
                        comment: elif_comment,
                    },
                ] = current_else
                {
                    let mut elif_tokens = Vec::new();
                    if let Some(ind) = Self::indent_token(indent) {
                        elif_tokens.push(ind);
                    }
                    elif_tokens.push(MappedToken::plain("elif ", OutputTokenRole::Keyword));
                    self.emit_expr(elif_cond, 0, &mut elif_tokens);
                    elif_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                    self.append_comment(elif_comment, &mut elif_tokens);
                    let elif_addr = elif_addrs.first().copied();
                    self.push_line(elif_addr, None, elif_tokens, false);
                    self.emit_indented_body(elif_then, indent + 1, elif_addr);
                    current_else = next_else.as_slice();
                }

                if !current_else.is_empty() {
                    let mut else_tokens = Vec::new();
                    if let Some(ind) = Self::indent_token(indent) {
                        else_tokens.push(ind);
                    }
                    else_tokens.push(MappedToken::plain("else", OutputTokenRole::Keyword));
                    else_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                    self.push_line(None, None, else_tokens, false);
                    self.emit_indented_body(current_else, indent + 1, None);
                }
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::While { condition, body } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("while ", OutputTokenRole::Keyword));
                self.emit_expr(condition, 0, &mut tokens);
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                self.append_comment(&stmt.comment, &mut tokens);
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_indented_body(body, indent + 1, addr);
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::DoWhile { body, condition } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("while ", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain("True", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_block(body, indent + 1);

                let mut guard_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent + 1) {
                    guard_tokens.push(ind);
                }
                guard_tokens.push(MappedToken::plain("if not ", OutputTokenRole::Keyword));
                guard_tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                self.emit_expr(condition, 0, &mut guard_tokens);
                guard_tokens.push(MappedToken::plain("):", OutputTokenRole::Punctuation));
                self.push_line(addr, None, guard_tokens, false);

                let mut brk_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent + 2) {
                    brk_tokens.push(ind);
                }
                brk_tokens.push(MappedToken::plain("break", OutputTokenRole::Keyword));
                self.push_line(None, None, brk_tokens, false);

                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::For {
                init,
                condition,
                step,
                body,
            } => {
                if let Some(init_stmt) = init {
                    self.emit_stmt(init_stmt, indent);
                }
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("while ", OutputTokenRole::Keyword));
                if let Some(cond) = condition {
                    self.emit_expr(cond, 0, &mut tokens);
                } else {
                    tokens.push(MappedToken::plain("True", OutputTokenRole::Keyword));
                }
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                self.append_comment(&stmt.comment, &mut tokens);
                let header_line = self.push_line(addr, range, tokens, false);
                let body_start = self.lines.len();
                self.emit_block(body, indent + 1);
                if let Some(step_stmt) = step {
                    self.emit_stmt(step_stmt, indent + 1);
                }
                if self.lines.len() == body_start {
                    self.emit_pass(indent + 1, addr);
                }
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::Loop { body } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("while ", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain("True", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_indented_body(body, indent + 1, addr);
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::Switch {
                selector,
                cases,
                default,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("match ", OutputTokenRole::Keyword));
                self.emit_expr(selector, 0, &mut tokens);
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(addr, range, tokens, false);
                for case in cases {
                    let mut case_tokens = Vec::new();
                    if let Some(ind) = Self::indent_token(indent + 1) {
                        case_tokens.push(ind);
                    }
                    case_tokens.push(MappedToken::plain("case ", OutputTokenRole::Keyword));
                    if !case.values.is_empty() {
                        for (i, &val) in case.values.iter().enumerate() {
                            if i > 0 {
                                case_tokens
                                    .push(MappedToken::plain(" | ", OutputTokenRole::Operator));
                            }
                            case_tokens.push(MappedToken::plain(
                                format_int_literal(val),
                                OutputTokenRole::Immediate,
                            ));
                        }
                    } else if let Some(&(lo, hi)) = case.ranges.first() {
                        case_tokens.push(MappedToken::plain("_v", OutputTokenRole::Variable));
                        case_tokens.push(MappedToken::plain(" if ", OutputTokenRole::Keyword));
                        case_tokens.push(MappedToken::plain(
                            format_int_literal(lo),
                            OutputTokenRole::Immediate,
                        ));
                        case_tokens.push(MappedToken::plain(" <= ", OutputTokenRole::Operator));
                        case_tokens.push(MappedToken::plain("_v", OutputTokenRole::Variable));
                        case_tokens.push(MappedToken::plain(" <= ", OutputTokenRole::Operator));
                        case_tokens.push(MappedToken::plain(
                            format_int_literal(hi),
                            OutputTokenRole::Immediate,
                        ));
                    } else {
                        case_tokens.push(MappedToken::plain("_", OutputTokenRole::Punctuation));
                    }
                    case_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                    let case_addr = case.body.first().and_then(HighIlStmt::primary_address);
                    self.push_line(case_addr, None, case_tokens, false);
                    self.emit_indented_body(&case.body, indent + 2, case_addr);
                }
                if !default.is_empty() {
                    let mut def_tokens = Vec::new();
                    if let Some(ind) = Self::indent_token(indent + 1) {
                        def_tokens.push(ind);
                    }
                    def_tokens.push(MappedToken::plain("case ", OutputTokenRole::Keyword));
                    def_tokens.push(MappedToken::plain("_", OutputTokenRole::Punctuation));
                    def_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                    let def_addr = default.first().and_then(HighIlStmt::primary_address);
                    self.push_line(def_addr, None, def_tokens, false);
                    self.emit_indented_body(default, indent + 2, def_addr);
                }
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::Break => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("break", OutputTokenRole::Keyword));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Continue => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("continue", OutputTokenRole::Keyword));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Return { values } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("return", OutputTokenRole::Keyword));
                if !values.is_empty() {
                    tokens.push(MappedToken::plain(" ", OutputTokenRole::Punctuation));
                    for (i, val) in values.iter().enumerate() {
                        if i > 0 {
                            tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                        }
                        self.emit_expr(val, 0, &mut tokens);
                    }
                }
                self.append_comment(&stmt.comment, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Assign {
                dest_id,
                dest_name,
                value,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                let hover = self
                    .high_il
                    .function
                    .var_by_id(*dest_id)
                    .map(|v| format!("{}: {}", v.name, v.ty.display_name()));
                let mut var_tok = MappedToken::plain(dest_name, OutputTokenRole::Variable)
                    .symbol(dest_name, true);
                if let Some(h) = hover {
                    var_tok = var_tok.hover(h);
                }
                tokens.push(var_tok);
                tokens.push(MappedToken::plain(" = ", OutputTokenRole::Operator));
                self.emit_expr(value, 0, &mut tokens);
                self.append_comment(&stmt.comment, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::AssignField {
                dest_name,
                field_name,
                offset,
                value,
                ..
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(
                    MappedToken::plain(dest_name, OutputTokenRole::Variable)
                        .symbol(dest_name, true),
                );
                tokens.push(MappedToken::plain(".", OutputTokenRole::Punctuation));
                tokens.push(
                    MappedToken::plain(field_name, OutputTokenRole::Variable)
                        .hover(format!("field offset +0x{offset:x}")),
                );
                tokens.push(MappedToken::plain(" = ", OutputTokenRole::Operator));
                self.emit_expr(value, 0, &mut tokens);
                self.append_comment(&stmt.comment, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::AssignIndex {
                base_name,
                index,
                value,
                ..
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(
                    MappedToken::plain(base_name, OutputTokenRole::Variable)
                        .symbol(base_name, true),
                );
                tokens.push(MappedToken::plain("[", OutputTokenRole::Punctuation));
                self.emit_expr(index, 0, &mut tokens);
                tokens.push(MappedToken::plain("]", OutputTokenRole::Punctuation));
                tokens.push(MappedToken::plain(" = ", OutputTokenRole::Operator));
                self.emit_expr(value, 0, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Store {
                address,
                value,
                width_bits,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!("mem.write_u{width_bits}"),
                    OutputTokenRole::Function,
                ));
                tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                self.emit_expr(address, 0, &mut tokens);
                tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                self.emit_expr(value, 0, &mut tokens);
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Call {
                target,
                arguments,
                results,
                callee_address,
                callee_name,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                if !results.is_empty() {
                    for (i, r) in results.iter().enumerate() {
                        if i > 0 {
                            tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                        }
                        tokens.push(
                            MappedToken::plain(&r.name, OutputTokenRole::Variable)
                                .symbol(&r.name, true),
                        );
                    }
                    tokens.push(MappedToken::plain(" = ", OutputTokenRole::Operator));
                }
                self.emit_call_tokens(
                    target,
                    arguments,
                    *callee_address,
                    callee_name.as_deref(),
                    &mut tokens,
                );
                self.append_comment(&stmt.comment, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Expr { expr } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                self.emit_expr(expr, 0, &mut tokens);
                self.append_comment(&stmt.comment, &mut tokens);
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::TryExcept {
                try_body,
                filter,
                catch_body,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("try", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_indented_body(try_body, indent + 1, addr);

                let mut ex_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    ex_tokens.push(ind);
                }
                ex_tokens.push(MappedToken::plain("except ", OutputTokenRole::Keyword));
                ex_tokens.push(MappedToken::plain("Exception", OutputTokenRole::Type));
                ex_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let filter_note = match filter {
                    HighIlSehFilter::ExecuteHandler => None,
                    HighIlSehFilter::ContinueSearch => Some("  # continue search".into()),
                    HighIlSehFilter::FilterExpr { .. } => Some("  # filter expr".into()),
                    HighIlSehFilter::FilterFunction { address } => {
                        Some(format!("  # filter @ 0x{address:x}"))
                    }
                };
                if let Some(note) = filter_note {
                    ex_tokens.push(MappedToken::plain(note, OutputTokenRole::Comment));
                }
                self.push_line(None, None, ex_tokens, false);
                self.emit_indented_body(catch_body, indent + 1, None);
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::TryFinally {
                try_body,
                finally_body,
            } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("try", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(addr, range, tokens, false);
                self.emit_indented_body(try_body, indent + 1, addr);

                let mut fin_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    fin_tokens.push(ind);
                }
                fin_tokens.push(MappedToken::plain("finally", OutputTokenRole::Keyword));
                fin_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                self.push_line(None, None, fin_tokens, false);
                self.emit_indented_body(finally_body, indent + 1, None);
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::StateMachine {
                state_var,
                entry_state,
                states,
            } => {
                let mut init_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    init_tokens.push(ind);
                }
                init_tokens.push(MappedToken::plain(state_var, OutputTokenRole::Variable));
                init_tokens.push(MappedToken::plain(" = ", OutputTokenRole::Operator));
                init_tokens.push(MappedToken::plain(
                    entry_state.to_string(),
                    OutputTokenRole::Immediate,
                ));
                self.push_line(addr, range, init_tokens, false);

                let mut loop_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    loop_tokens.push(ind);
                }
                loop_tokens.push(MappedToken::plain("while ", OutputTokenRole::Keyword));
                loop_tokens.push(MappedToken::plain("True", OutputTokenRole::Keyword));
                loop_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                let header_line = self.push_line(None, None, loop_tokens, false);

                let mut match_tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent + 1) {
                    match_tokens.push(ind);
                }
                match_tokens.push(MappedToken::plain("match ", OutputTokenRole::Keyword));
                match_tokens.push(MappedToken::plain(state_var, OutputTokenRole::Variable));
                match_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                self.push_line(None, None, match_tokens, false);

                for st in states {
                    let mut st_tokens = Vec::new();
                    if let Some(ind) = Self::indent_token(indent + 2) {
                        st_tokens.push(ind);
                    }
                    st_tokens.push(MappedToken::plain("case ", OutputTokenRole::Keyword));
                    st_tokens.push(MappedToken::plain(
                        st.state_value.to_string(),
                        OutputTokenRole::Immediate,
                    ));
                    st_tokens.push(MappedToken::plain(":", OutputTokenRole::Punctuation));
                    self.push_line(None, None, st_tokens, false);
                    self.emit_indented_body(&st.body, indent + 3, None);
                }
                let end_line = self.lines.len();
                self.set_fold_end(header_line, end_line);
            }
            HighIlStmtKind::EarlyExit {
                statement,
                exit_kind,
            } => {
                self.emit_stmt(statement, indent);
                let note = match exit_kind {
                    HighIlEarlyExitKind::NonReturningCall { callee_name } => format!(
                        "  # noreturn{}",
                        callee_name
                            .as_deref()
                            .map(|n| format!(": {n}"))
                            .unwrap_or_default()
                    ),
                    HighIlEarlyExitKind::Abort => "  # abort".into(),
                    HighIlEarlyExitKind::Trap { code } => format!("  # trap({code})"),
                };
                if let Some(last) = self.lines.last_mut() {
                    last.tokens
                        .push(MappedToken::plain(note, OutputTokenRole::Comment));
                }
            }
            HighIlStmtKind::Goto { target_block } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!("# goto bb_{}", target_block.0),
                    OutputTokenRole::Comment,
                ));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Label { block } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent.saturating_sub(1)) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!("# label bb_{}:", block.0),
                    OutputTokenRole::Label,
                ));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::JumpIndirect { target } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("return ", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain("tailcall(", OutputTokenRole::Function));
                self.emit_expr(target, 0, &mut tokens);
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Trap { code } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain("raise ", OutputTokenRole::Keyword));
                tokens.push(MappedToken::plain("TrapError", OutputTokenRole::Type));
                tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                tokens.push(MappedToken::plain(
                    format!("{code:?}"),
                    OutputTokenRole::StringLiteral,
                ));
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Intrinsic { id, arguments } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!("__intrinsic_{id}"),
                    OutputTokenRole::Function,
                ));
                tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                for (i, arg) in arguments.iter().enumerate() {
                    if i > 0 {
                        tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                    }
                    self.emit_expr(arg, 0, &mut tokens);
                }
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Unstructured { entry, blocks } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!(
                        "# unstructured CFG region (entry bb_{}, {} blocks)",
                        entry.0,
                        blocks.len()
                    ),
                    OutputTokenRole::Comment,
                ));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Unsupported { reason } => {
                let mut tokens = Vec::new();
                if let Some(ind) = Self::indent_token(indent) {
                    tokens.push(ind);
                }
                tokens.push(MappedToken::plain(
                    format!("# unsupported: {reason}"),
                    OutputTokenRole::Diagnostic,
                ));
                self.push_line(addr, range, tokens, false);
            }
            HighIlStmtKind::Nop => {}
        }
    }

    fn emit_indented_body(&mut self, stmts: &[HighIlStmt], indent: usize, fallback_addr: Option<u64>) {
        let before = self.lines.len();
        self.emit_block(stmts, indent);
        if self.lines.len() == before {
            self.emit_pass(indent, fallback_addr);
        }
    }

    fn emit_pass(&mut self, indent: usize, addr: Option<u64>) {
        let mut tokens = Vec::new();
        if let Some(ind) = Self::indent_token(indent) {
            tokens.push(ind);
        }
        tokens.push(MappedToken::plain("pass", OutputTokenRole::Keyword));
        self.push_line(addr, None, tokens, false);
    }

    fn append_comment(&self, comment: &Option<String>, tokens: &mut Vec<MappedToken>) {
        if let Some(c) = comment.as_deref().filter(|s| !s.is_empty()) {
            tokens.push(MappedToken::plain(
                format!("  # {c}"),
                OutputTokenRole::Comment,
            ));
        }
    }

    fn emit_call_tokens(
        &self,
        target: &HighIlExpr,
        arguments: &[HighIlExpr],
        callee_address: Option<u64>,
        callee_name: Option<&str>,
        tokens: &mut Vec<MappedToken>,
    ) {
        if let Some(addr) = callee_address {
            let name = callee_name
                .map(str::to_owned)
                .or_else(|| self.high_il.symbol_at(addr).map(|s| s.name.clone()))
                .or_else(|| {
                    self.snapshot
                        .symbols
                        .iter()
                        .find(|s| s.address == addr)
                        .map(|s| s.name.clone())
                })
                .unwrap_or_else(|| format!("sub_{addr:x}"));
            tokens.push(
                MappedToken::plain(&name, OutputTokenRole::Function)
                    .navigable(addr)
                    .symbol(&name, true)
                    .hover(format!("call -> {name} (0x{addr:x})")),
            );
        } else {
            self.emit_expr(target, 14, tokens);
        }
        tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
        for (i, arg) in arguments.iter().enumerate() {
            if i > 0 {
                tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
            }
            self.emit_expr(arg, 0, tokens);
        }
        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
    }

    fn emit_expr(&self, expr: &HighIlExpr, parent_prec: u8, tokens: &mut Vec<MappedToken>) {
        match expr {
            HighIlExpr::Var { id, name, width_bits } => {
                let hover = self
                    .high_il
                    .function
                    .var_by_id(*id)
                    .map(|v| format!("{}: {}", v.name, v.ty.display_name()))
                    .unwrap_or_else(|| format!("{name} ({width_bits}-bit)"));
                tokens.push(
                    MappedToken::plain(name, OutputTokenRole::Variable)
                        .symbol(name, true)
                        .hover(hover),
                );
            }
            HighIlExpr::ConstInt {
                value,
                high,
                width_bits,
                signed,
            } => {
                let text = if *high != 0 {
                    format!("0x{:x}{:016x}", high, value)
                } else if *signed && *width_bits <= 64 {
                    let v = sign_extend_i64(*value, *width_bits);
                    if (-1024..=1024).contains(&v) {
                        v.to_string()
                    } else {
                        format!("0x{value:x}")
                    }
                } else {
                    format_int_literal(*value)
                };
                tokens.push(
                    MappedToken::plain(text, OutputTokenRole::Immediate)
                        .hover(format!("0x{value:x} ({width_bits}-bit)")),
                );
            }
            HighIlExpr::ConstFloat { bits, width_bits } => {
                let text = if *width_bits <= 32 {
                    format!("{}", f32::from_bits(*bits as u32))
                } else {
                    format!("{}", f64::from_bits(*bits))
                };
                tokens.push(MappedToken::plain(text, OutputTokenRole::Immediate));
            }
            HighIlExpr::ConstVector { bytes, .. } => {
                let preview = bytes
                    .iter()
                    .take(16)
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                tokens.push(MappedToken::plain(
                    format!("bytes.fromhex(\"{preview}\")"),
                    OutputTokenRole::Immediate,
                ));
            }
            HighIlExpr::ConstPointer {
                address,
                symbol_name,
                ..
            } => {
                if let Some(s) = self.high_il.string_at(*address) {
                    tokens.push(
                        MappedToken::plain(format!("{:?}", s.value), OutputTokenRole::StringLiteral)
                            .navigable(*address)
                            .hover(format!("string @ 0x{address:x}")),
                    );
                } else if let Some(sym) = symbol_name
                    .as_deref()
                    .or_else(|| self.high_il.symbol_at(*address).map(|s| s.name.as_str()))
                {
                    tokens.push(
                        MappedToken::plain(sym, OutputTokenRole::Symbol)
                            .navigable(*address)
                            .symbol(sym, true)
                            .hover(format!("symbol {sym} @ 0x{address:x}")),
                    );
                } else {
                    tokens.push(
                        MappedToken::plain(format!("0x{address:x}"), OutputTokenRole::Address)
                            .navigable(*address),
                    );
                }
            }
            HighIlExpr::StringLiteral {
                address,
                value,
                is_wide,
                ..
            } => {
                let prefix = if *is_wide { "u" } else { "" };
                tokens.push(
                    MappedToken::plain(
                        format!("{prefix}{value:?}"),
                        OutputTokenRole::StringLiteral,
                    )
                    .navigable(*address)
                    .hover(format!("string literal @ 0x{address:x}")),
                );
            }
            HighIlExpr::AddressOf { var_name, .. } => {
                tokens.push(MappedToken::plain("addr_of(", OutputTokenRole::Function));
                tokens.push(
                    MappedToken::plain(var_name, OutputTokenRole::Variable)
                        .symbol(var_name, true),
                );
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
            }
            HighIlExpr::Deref { expr, width_bits } => {
                tokens.push(MappedToken::plain(
                    format!("mem.read_u{width_bits}("),
                    OutputTokenRole::Function,
                ));
                self.emit_expr(expr, 0, tokens);
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
            }
            HighIlExpr::ArrayIndex { base, index, .. } => {
                self.emit_expr(base, 14, tokens);
                tokens.push(MappedToken::plain("[", OutputTokenRole::Punctuation));
                self.emit_expr(index, 0, tokens);
                tokens.push(MappedToken::plain("]", OutputTokenRole::Punctuation));
            }
            HighIlExpr::FieldAccess {
                base,
                field_name,
                offset,
                ..
            } => {
                self.emit_expr(base, 14, tokens);
                tokens.push(MappedToken::plain(".", OutputTokenRole::Punctuation));
                tokens.push(
                    MappedToken::plain(field_name, OutputTokenRole::Variable)
                        .hover(format!("field +0x{offset:x}")),
                );
            }
            HighIlExpr::Unary { op, expr, .. } => {
                match op {
                    HighIlUnaryOp::Negate | HighIlUnaryOp::FloatNeg => {
                        tokens.push(MappedToken::plain("-", OutputTokenRole::Operator));
                        self.emit_expr(expr, 13, tokens);
                    }
                    HighIlUnaryOp::BitNot => {
                        tokens.push(MappedToken::plain("~", OutputTokenRole::Operator));
                        self.emit_expr(expr, 13, tokens);
                    }
                    HighIlUnaryOp::LogicalNot => {
                        tokens.push(MappedToken::plain("not ", OutputTokenRole::Keyword));
                        self.emit_expr(expr, 4, tokens);
                    }
                    HighIlUnaryOp::FloatAbs => {
                        tokens.push(MappedToken::plain("abs(", OutputTokenRole::Function));
                        self.emit_expr(expr, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    }
                    HighIlUnaryOp::FloatSqrt => {
                        tokens.push(MappedToken::plain("math.sqrt(", OutputTokenRole::Function));
                        self.emit_expr(expr, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    }
                    HighIlUnaryOp::PopCount => {
                        self.emit_expr(expr, 14, tokens);
                        tokens.push(MappedToken::plain(".bit_count()", OutputTokenRole::Function));
                    }
                    HighIlUnaryOp::CountLeadingZeros => {
                        tokens.push(MappedToken::plain("clz(", OutputTokenRole::Function));
                        self.emit_expr(expr, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    }
                    HighIlUnaryOp::CountTrailingZeros => {
                        tokens.push(MappedToken::plain("ctz(", OutputTokenRole::Function));
                        self.emit_expr(expr, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    }
                }
            }
            HighIlExpr::Binary { op, left, right, .. } => {
                let (sym, prec) = match op {
                    HighIlBinaryOp::Mul | HighIlBinaryOp::MulWideU | HighIlBinaryOp::MulWideS | HighIlBinaryOp::FloatMul => (" * ", 12),
                    HighIlBinaryOp::DivU | HighIlBinaryOp::DivS => (" // ", 12),
                    HighIlBinaryOp::FloatDiv => (" / ", 12),
                    HighIlBinaryOp::RemU | HighIlBinaryOp::RemS => (" % ", 12),
                    HighIlBinaryOp::Add | HighIlBinaryOp::FloatAdd => (" + ", 11),
                    HighIlBinaryOp::Sub | HighIlBinaryOp::FloatSub => (" - ", 11),
                    HighIlBinaryOp::Shl => (" << ", 10),
                    HighIlBinaryOp::ShrLogical | HighIlBinaryOp::ShrArithmetic => (" >> ", 10),
                    HighIlBinaryOp::And => (" & ", 9),
                    HighIlBinaryOp::Xor => (" ^ ", 8),
                    HighIlBinaryOp::Or => (" | ", 7),
                    HighIlBinaryOp::Rol => {
                        tokens.push(MappedToken::plain("rol(", OutputTokenRole::Function));
                        self.emit_expr(left, 0, tokens);
                        tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                        self.emit_expr(right, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                        return;
                    }
                    HighIlBinaryOp::Ror => {
                        tokens.push(MappedToken::plain("ror(", OutputTokenRole::Function));
                        self.emit_expr(left, 0, tokens);
                        tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                        self.emit_expr(right, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                        return;
                    }
                };
                let wrap = prec < parent_prec;
                if wrap {
                    tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                }
                self.emit_expr(left, prec, tokens);
                tokens.push(MappedToken::plain(sym, OutputTokenRole::Operator));
                self.emit_expr(right, prec + 1, tokens);
                if wrap {
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                }
            }
            HighIlExpr::Compare { op, left, right, .. } => {
                if matches!(op, HighIlCompareOp::FloatNan) {
                    tokens.push(MappedToken::plain("math.isnan(", OutputTokenRole::Function));
                    self.emit_expr(left, 0, tokens);
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    return;
                }
                let sym = match op {
                    HighIlCompareOp::Equal | HighIlCompareOp::FloatEqual => " == ",
                    HighIlCompareOp::NotEqual | HighIlCompareOp::FloatNotEqual => " != ",
                    HighIlCompareOp::UnsignedLess
                    | HighIlCompareOp::SignedLess
                    | HighIlCompareOp::FloatLess => " < ",
                    HighIlCompareOp::UnsignedLessEqual
                    | HighIlCompareOp::SignedLessEqual
                    | HighIlCompareOp::FloatLessEqual => " <= ",
                    HighIlCompareOp::UnsignedGreater
                    | HighIlCompareOp::SignedGreater
                    | HighIlCompareOp::FloatGreater => " > ",
                    HighIlCompareOp::UnsignedGreaterEqual
                    | HighIlCompareOp::SignedGreaterEqual
                    | HighIlCompareOp::FloatGreaterEqual => " >= ",
                    HighIlCompareOp::FloatNan => unreachable!(),
                };
                let prec = 5;
                let wrap = prec < parent_prec;
                if wrap {
                    tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                }
                self.emit_expr(left, prec + 1, tokens);
                tokens.push(MappedToken::plain(sym, OutputTokenRole::Operator));
                self.emit_expr(right, prec + 1, tokens);
                if wrap {
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                }
            }
            HighIlExpr::LogicalAnd { left, right, .. } => {
                let prec = 3;
                let wrap = prec < parent_prec;
                if wrap {
                    tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                }
                self.emit_expr(left, prec, tokens);
                tokens.push(MappedToken::plain(" and ", OutputTokenRole::Keyword));
                self.emit_expr(right, prec + 1, tokens);
                if wrap {
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                }
            }
            HighIlExpr::LogicalOr { left, right, .. } => {
                let prec = 2;
                let wrap = prec < parent_prec;
                if wrap {
                    tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                }
                self.emit_expr(left, prec, tokens);
                tokens.push(MappedToken::plain(" or ", OutputTokenRole::Keyword));
                self.emit_expr(right, prec + 1, tokens);
                if wrap {
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                }
            }
            HighIlExpr::Cast {
                expr, target_type, ..
            } => {
                let py_ty = Self::py_type(target_type);
                match py_ty.as_str() {
                    "int" | "float" | "bool" => {
                        tokens.push(
                            MappedToken::plain(py_ty, OutputTokenRole::Type)
                                .hover(target_type.display_name()),
                        );
                        tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                        self.emit_expr(expr, 0, tokens);
                        tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                    }
                    _ => {
                        self.emit_expr(expr, parent_prec, tokens);
                    }
                }
            }
            HighIlExpr::Select {
                condition,
                on_true,
                on_false,
                ..
            } => {
                let wrap = parent_prec > 1;
                if wrap {
                    tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                }
                self.emit_expr(on_true, 2, tokens);
                tokens.push(MappedToken::plain(" if ", OutputTokenRole::Keyword));
                self.emit_expr(condition, 2, tokens);
                tokens.push(MappedToken::plain(" else ", OutputTokenRole::Keyword));
                self.emit_expr(on_false, 1, tokens);
                if wrap {
                    tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
                }
            }
            HighIlExpr::Call {
                target,
                arguments,
                callee_address,
                callee_name,
                ..
            } => {
                self.emit_call_tokens(
                    target,
                    arguments,
                    *callee_address,
                    callee_name.as_deref(),
                    tokens,
                );
            }
            HighIlExpr::Intrinsic { id, arguments, .. } => {
                tokens.push(MappedToken::plain(
                    format!("__intrinsic_{id}"),
                    OutputTokenRole::Function,
                ));
                tokens.push(MappedToken::plain("(", OutputTokenRole::Punctuation));
                for (i, arg) in arguments.iter().enumerate() {
                    if i > 0 {
                        tokens.push(MappedToken::plain(", ", OutputTokenRole::Punctuation));
                    }
                    self.emit_expr(arg, 0, tokens);
                }
                tokens.push(MappedToken::plain(")", OutputTokenRole::Punctuation));
            }
            HighIlExpr::Unknown { .. } => {
                tokens.push(MappedToken::plain("None", OutputTokenRole::Keyword));
            }
        }
    }
}

fn format_int_literal(val: u64) -> String {
    if val < 1024 {
        val.to_string()
    } else {
        format!("0x{val:x}")
    }
}

fn sign_extend_i64(val: u64, width_bits: u16) -> i64 {
    if width_bits == 0 || width_bits >= 64 {
        val as i64
    } else {
        let shift = 64 - u32::from(width_bits);
        ((val << shift) as i64) >> shift
    }
}

impl CustomLangPlugin {
    fn is_cancelled(&self, request_id: &str) -> bool {
        self.cancelled_requests.iter().any(|id| id == request_id)
    }

    fn build_graph(snapshot: &AnalysisContextSnapshot, fn_addr: u64) -> OutputGraph {
        if let Some(high_il) = snapshot.high_il.as_ref()
            && !high_il.function.blocks.is_empty()
        {
            let mut nodes = Vec::with_capacity(high_il.function.blocks.len());
            let mut edges = Vec::new();
            for blk in &high_il.function.blocks {
                let start = blk.start_address.unwrap_or(fn_addr);
                let end = blk.end_address.unwrap_or(start);
                let active = snapshot
                    .cursor_address
                    .is_some_and(|c| c >= start && c <= end);
                let mut emitter = PythonEmitter::new(snapshot, high_il);
                emitter.emit_block(&blk.statements, 0);
                let lines = emitter
                    .lines
                    .into_iter()
                    .take(12)
                    .map(|l| l.tokens.into_iter().map(|t| t.text).collect::<String>())
                    .collect();
                nodes.push(OutputGraphNode {
                    id: format!("bb{}", blk.id.0),
                    title: format!("block_{} @ 0x{start:x}", blk.id.0),
                    address: Some(start),
                    lines,
                    tone: if active {
                        TextTone::Accent
                    } else {
                        TextTone::Default
                    },
                });
                for succ in &blk.successors {
                    edges.push(OutputGraphEdge {
                        from: format!("bb{}", blk.id.0),
                        to: format!("bb{}", succ.0),
                        kind: "flow".into(),
                        label: None,
                    });
                }
            }
            return OutputGraph { nodes, edges };
        }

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
        let Some(fn_addr) = snapshot
            .high_il
            .as_ref()
            .map(|h| h.function.address)
            .or(snapshot.function_address)
        else {
            return AnalysisOutputResponse::unavailable(
                request,
                "select a function to generate Python pseudocode",
            );
        };

        let (fn_name, lines, diagnostics) = if let Some(high_il) = snapshot.high_il.as_ref() {
            let name = if high_il.function.name.is_empty() {
                snapshot
                    .function_name
                    .clone()
                    .unwrap_or_else(|| format!("sub_{fn_addr:x}"))
            } else {
                high_il.function.name.clone()
            };
            let (lines, diags) = PythonEmitter::new(snapshot, high_il).emit();
            (name, lines, diags)
        } else {
            Self::render_python_fallback(snapshot, fn_addr)
        };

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

    fn render_python_fallback(
        snapshot: &AnalysisContextSnapshot,
        fn_addr: u64,
    ) -> (String, Vec<MappedOutputLine>, Vec<OutputDiagnostic>) {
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
                tokens: vec![MappedToken::plain("    pass", OutputTokenRole::Keyword)],
                is_header: false,
                fold_end_line: None,
            });
        }

        (fn_name, lines, diagnostics)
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

        let lines = if snapshot.il_lines.is_empty() {
            vec![
                MappedOutputLine {
                    line_no: 1,
                    address: Some(fn_addr),
                    address_range: Some((fn_addr, fn_addr.saturating_add(4))),
                    tokens: vec![
                        MappedToken::plain("push.arg ", OutputTokenRole::Keyword),
                        MappedToken::plain("0", OutputTokenRole::Immediate),
                    ],
                    is_header: false,
                    fold_end_line: None,
                },
                MappedOutputLine {
                    line_no: 2,
                    address: Some(fn_addr.saturating_add(4)),
                    address_range: None,
                    tokens: vec![MappedToken::plain("ret", OutputTokenRole::Keyword)],
                    is_header: false,
                    fold_end_line: None,
                },
            ]
        } else {
            snapshot
                .il_lines
                .iter()
                .take(128)
                .enumerate()
                .map(|(idx, text)| MappedOutputLine {
                    line_no: idx + 1,
                    address: Some(fn_addr.saturating_add(idx as u64)),
                    address_range: None,
                    tokens: vec![
                        MappedToken::plain(format!("%{idx}: "), OutputTokenRole::Register),
                        MappedToken::plain(text, OutputTokenRole::Default),
                    ],
                    is_header: false,
                    fold_end_line: None,
                })
                .collect()
        };

        AnalysisOutputResponse::ready_mapped(
            request,
            MappedOutputDocument {
                title: format!("{fn_name} (Stack IL rev {})", request.revision),
                language: Some("stack_il".into()),
                function_address: Some(fn_addr),
                total_lines: Some(lines.len()),
                lines,
                diagnostics: Vec::new(),
                graph: Some(Self::build_graph(snapshot, fn_addr)),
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
                [ui::styled_text(
                    "Pseudocode & Stack IL Provider",
                    TextTone::Bright,
                    Some(13.0),
                )],
                [ui::badge_with_tone(format!("rev {rev}"), BadgeTone::Accent)],
            ),
            ui::key_value("binary", ctx.binary_name.as_deref().unwrap_or("none")),
            ui::key_value("outputs", "example.pseudo.python, example.il.stack"),
            ui::key_value("cancelled requests", cancelled.to_string()),
        ]);
        Ok(Output::tab("pseudo-lang", "Pseudo Lang", root).with_state(state.clone()))
    }

    fn on_lifecycle(&mut self, event: Event, ctx: &Context, state: &mut Value) -> Result<Output> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use gdk_plugin_api::tooling::{has_errors, smoke_test_native_plugin, validate_manifest_detailed};

    fn render_lines_text(doc: &MappedOutputDocument) -> Vec<String> {
        doc.lines
            .iter()
            .map(|l| l.tokens.iter().map(|t| t.text.as_str()).collect::<String>())
            .collect()
    }

    #[test]
    fn manifest_is_valid_and_requests_high_il() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../plugin.json")).expect("valid plugin.json");
        let diags = validate_manifest_detailed(&manifest);
        assert!(!has_errors(&diags), "manifest errors: {diags:?}");
        let py = manifest
            .analysis_outputs
            .iter()
            .find(|o| o.id == "example.pseudo.python")
            .expect("python output present");
        assert!(py.required_data.contains(&AnalysisDataRequirement::HighIl));
    }

    #[test]
    fn emits_structured_python_from_high_il_ast() {
        let mut plugin = CustomLangPlugin::default();
        let high_il = HighIlSnapshot {
            schema_version: HIGH_IL_SNAPSHOT_SCHEMA_VERSION,
            architecture: Some("x64".into()),
            pointer_width_bits: 64,
            image_base: 0x140000000,
            function: HighIlFunction {
                address: 0x140001000,
                name: "score_player".into(),
                calling_convention: Some("win64".into()),
                signature: HighIlSignature {
                    return_type: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    parameters: vec![
                        HighIlParam {
                            position: 0,
                            name: "player".into(),
                            ty: HighIlType::Pointer {
                                target: Box::new(HighIlType::Named {
                                    name: "Player".into(),
                                }),
                                mutable: false,
                                width_bits: 64,
                            },
                            width_bits: Some(64),
                            raw_type: None,
                        },
                        HighIlParam {
                            position: 1,
                            name: "limit".into(),
                            ty: HighIlType::Int {
                                width_bits: 32,
                                signed: true,
                            },
                            width_bits: Some(32),
                            raw_type: None,
                        },
                    ],
                    ..Default::default()
                },
                parameters: vec![
                    HighIlVar {
                        id: HighIlVarId(0),
                        name: "player".into(),
                        kind: HighIlVarKind::Parameter { position: 0 },
                        ty: HighIlType::Pointer {
                            target: Box::new(HighIlType::Named {
                                name: "Player".into(),
                            }),
                            mutable: false,
                            width_bits: 64,
                        },
                        width_bits: 64,
                    },
                    HighIlVar {
                        id: HighIlVarId(1),
                        name: "limit".into(),
                        kind: HighIlVarKind::Parameter { position: 1 },
                        ty: HighIlType::Int {
                            width_bits: 32,
                            signed: true,
                        },
                        width_bits: 32,
                    },
                ],
                locals: vec![HighIlVar {
                    id: HighIlVarId(2),
                    name: "total".into(),
                    kind: HighIlVarKind::Local,
                    ty: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    width_bits: 32,
                }],
                globals: Vec::new(),
                body: vec![
                    HighIlStmt::new(HighIlStmtKind::Assign {
                        dest_id: HighIlVarId(2),
                        dest_name: "total".into(),
                        value: HighIlExpr::FieldAccess {
                            base: Box::new(HighIlExpr::Var {
                                id: HighIlVarId(0),
                                name: "player".into(),
                                width_bits: 64,
                            }),
                            field_name: "hp".into(),
                            offset: 0,
                            width_bits: 32,
                        },
                    })
                    .with_addresses(vec![0x140001004]),
                    HighIlStmt::new(HighIlStmtKind::While {
                        condition: HighIlExpr::Compare {
                            op: HighIlCompareOp::SignedLess,
                            left: Box::new(HighIlExpr::Var {
                                id: HighIlVarId(2),
                                name: "total".into(),
                                width_bits: 32,
                            }),
                            right: Box::new(HighIlExpr::Var {
                                id: HighIlVarId(1),
                                name: "limit".into(),
                                width_bits: 32,
                            }),
                            width_bits: 1,
                        },
                        body: vec![HighIlStmt::new(HighIlStmtKind::If {
                            condition: HighIlExpr::Compare {
                                op: HighIlCompareOp::Equal,
                                left: Box::new(HighIlExpr::Var {
                                    id: HighIlVarId(2),
                                    name: "total".into(),
                                    width_bits: 32,
                                }),
                                right: Box::new(HighIlExpr::ConstInt {
                                    value: 0,
                                    high: 0,
                                    width_bits: 32,
                                    signed: true,
                                }),
                                width_bits: 1,
                            },
                            then_branch: vec![
                                HighIlStmt::new(HighIlStmtKind::Call {
                                    target: Box::new(HighIlExpr::ConstPointer {
                                        address: 0x140002000,
                                        width_bits: 64,
                                        symbol_name: Some("notify_zero".into()),
                                    })
                                    .as_ref()
                                    .clone(),
                                    arguments: vec![HighIlExpr::StringLiteral {
                                        address: 0x140003000,
                                        value: "empty".into(),
                                        is_wide: false,
                                        width_bits: 64,
                                    }],
                                    results: Vec::new(),
                                    callee_address: Some(0x140002000),
                                    callee_name: Some("notify_zero".into()),
                                })
                                .with_addresses(vec![0x140001010]),
                                HighIlStmt::new(HighIlStmtKind::Break),
                            ],
                            else_branch: vec![HighIlStmt::new(HighIlStmtKind::Assign {
                                dest_id: HighIlVarId(2),
                                dest_name: "total".into(),
                                value: HighIlExpr::Binary {
                                    op: HighIlBinaryOp::Add,
                                    left: Box::new(HighIlExpr::Var {
                                        id: HighIlVarId(2),
                                        name: "total".into(),
                                        width_bits: 32,
                                    }),
                                    right: Box::new(HighIlExpr::ConstInt {
                                        value: 1,
                                        high: 0,
                                        width_bits: 32,
                                        signed: true,
                                    }),
                                    width_bits: 32,
                                },
                            })],
                        })],
                    })
                    .with_addresses(vec![0x140001008]),
                    HighIlStmt::new(HighIlStmtKind::Return {
                        values: vec![HighIlExpr::Var {
                            id: HighIlVarId(2),
                            name: "total".into(),
                            width_bits: 32,
                        }],
                    })
                    .with_addresses(vec![0x140001020]),
                ],
                blocks: vec![HighIlBlock {
                    id: HighIlBlockId(0),
                    start_address: Some(0x140001000),
                    end_address: Some(0x140001020),
                    predecessors: Vec::new(),
                    successors: Vec::new(),
                    statements: vec![HighIlStmt::new(HighIlStmtKind::Return {
                        values: vec![HighIlExpr::Var {
                            id: HighIlVarId(2),
                            name: "total".into(),
                            width_bits: 32,
                        }],
                    })],
                }],
            },
            types: vec![HighIlTypeDef::Struct {
                name: "Player".into(),
                size_bytes: 8,
                fields: vec![HighIlStructField {
                    offset: 0,
                    name: Some("hp".into()),
                    ty: HighIlType::Int {
                        width_bits: 32,
                        signed: true,
                    },
                    size_bytes: 4,
                }],
            }],
            symbols: vec![HighIlSymbolRef {
                address: 0x140002000,
                name: "notify_zero".into(),
                kind: Some("function".into()),
                declaration: None,
            }],
            strings: vec![HighIlStringRef {
                address: 0x140003000,
                value: "empty".into(),
                is_wide: false,
            }],
            limitations: Vec::new(),
        };

        let req = AnalysisOutputRequest {
            request_id: "r-high-il".into(),
            instance_id: "inst-1".into(),
            output_id: "example.pseudo.python".into(),
            presentation_id: "graph".into(),
            revision: 9,
            visible_range: None,
            snapshot: AnalysisContextSnapshot {
                function_address: Some(0x140001000),
                function_name: Some("score_player".into()),
                cursor_address: Some(0x140001010),
                high_il: Some(high_il),
                ..AnalysisContextSnapshot::default()
            },
        };

        let resp = plugin
            .on_analysis_output(&req, &Context::default(), &json!({}))
            .expect("high-il render succeeds");
        let doc = match resp.payload {
            AnalysisOutputPayload::Mapped { document } => document,
            other => panic!("expected mapped payload, got {other:?}"),
        };

        let rendered = render_lines_text(&doc);
        assert!(rendered.iter().any(|l| l == "@dataclass"));
        assert!(rendered.iter().any(|l| l == "class Player:"));
        assert!(
            rendered
                .iter()
                .any(|l| l == "def score_player(player: Ptr[Player], limit: int) -> int:"),
            "unexpected lines:\n{}",
            rendered.join("\n")
        );
        assert!(rendered.iter().any(|l| l == "    total = player.hp"));
        assert!(rendered.iter().any(|l| l == "    while total < limit:"));
        assert!(rendered.iter().any(|l| l == "        if total == 0:"));
        assert!(rendered.iter().any(|l| l == "            notify_zero(\"empty\")"));
        assert!(rendered.iter().any(|l| l == "            break"));
        assert!(rendered.iter().any(|l| l == "        else:"));
        assert!(rendered.iter().any(|l| l == "            total = total + 1"));
        assert!(rendered.iter().any(|l| l == "    return total"));

        // Navigable xref on callee token and string literal token
        assert!(
            doc.lines
                .iter()
                .flat_map(|l| &l.tokens)
                .any(|t| t.text == "notify_zero" && t.xref_address == Some(0x140002000))
        );
        assert!(
            doc.lines
                .iter()
                .flat_map(|l| &l.tokens)
                .any(|t| t.text == "\"empty\"" && t.target_address == Some(0x140003000))
        );
        // Cursor diagnostic matched 0x140001010
        assert_eq!(doc.diagnostics.len(), 1);
        assert_eq!(doc.diagnostics[0].address, Some(0x140001010));
        // Graph built from high_il.function.blocks
        assert!(doc.graph.is_some());
    }

    #[test]
    fn emits_mapped_tokens_xrefs_graph_and_handles_cancel() {
        let mut plugin = CustomLangPlugin::default();
        let req = AnalysisOutputRequest {
            request_id: "r1".into(),
            instance_id: "inst-1".into(),
            output_id: "example.pseudo.python".into(),
            presentation_id: "graph".into(),
            revision: 7,
            visible_range: None,
            snapshot: AnalysisContextSnapshot {
                function_address: Some(0x140001000),
                function_name: Some("entry".into()),
                cursor_address: Some(0x140001004),
                symbols: vec![SnapshotSymbol {
                    address: 0x140002000,
                    name: "helper_fn".into(),
                    kind: "function".into(),
                    data_type: None,
                }],
                instructions: vec![
                    SnapshotInstruction {
                        address: 0x140001000,
                        bytes_hex: "55".into(),
                        mnemonic: "push".into(),
                        operands: "rbp".into(),
                    },
                    SnapshotInstruction {
                        address: 0x140001004,
                        bytes_hex: "e8f70f0000".into(),
                        mnemonic: "call".into(),
                        operands: "0x140002000".into(),
                    },
                ],
                cfg_blocks: vec![SnapshotCfgBlock {
                    id: 0,
                    start_address: 0x140001000,
                    end_address: 0x140001008,
                    successors: vec![],
                }],
                ..AnalysisContextSnapshot::default()
            },
        };
        let resp = plugin
            .on_analysis_output(&req, &Context::default(), &json!({}))
            .expect("analysis output succeeds");
        assert_eq!(resp.revision, 7);
        let doc = match resp.payload {
            AnalysisOutputPayload::Mapped { document } => document,
            other => panic!("expected mapped payload, got {other:?}"),
        };
        assert!(doc.graph.is_some());
        assert_eq!(doc.diagnostics.len(), 1);
        assert!(doc.lines[2].tokens.iter().any(|t| t.xref_address == Some(0x140002000)));
        assert!(doc.lines[0].tokens[2].target_address.is_none());

        // Cancel request
        let mut st = json!({});
        plugin
            .on_ui_event(
                &UiEvent::CancelRequest {
                    request_id: "r1".into(),
                },
                &Context::default(),
                &mut st,
            )
            .unwrap();
        let cancelled = plugin
            .on_analysis_output(&req, &Context::default(), &st)
            .unwrap();
        assert!(matches!(cancelled.status, OutputStatus::Unavailable { .. }));
    }

    #[test]
    fn smoke_tests_pass() {
        let report = smoke_test_native_plugin::<CustomLangPlugin>("example.pseudo-lang");
        assert!(report.all_passed(), "smoke report failed: {report:?}");
    }
}

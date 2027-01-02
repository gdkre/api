//! Dispatch to the public native image API or to an authenticated session endpoint.

use std::path::Path;
use std::sync::Mutex;

use gdk_api::{
    AnalysisOptions, DataFindingKind, DecompileOptions, Engine, ILTier, Image, McpServer,
    McpSettings, McpToolSpec, McpWorkspaceAnnotations, XrefDirection,
};
use pyo3::prelude::*;
use serde_json::{Value, json};

use crate::ipc::Connection;
use crate::model::{
    error, native_error, normalize_addresses, parse_va, protocol, row_va, unsupported,
};
use crate::view::{FindingFilter, Rows, finding_value, function_value, section_value};

const ROW_SIGNAL_INTERVAL: usize = 65_536;

pub(crate) enum Backend {
    Direct(Mutex<Direct>),
    Ipc(Connection),
}

pub(crate) struct Direct {
    engine: Engine,
    image: Image,
    path: Option<String>,
    mode: AnalysisOptions,
    bytes: Option<Vec<u8>>,
    mcp: Option<McpServer>,
}

pub(crate) enum Input<'a> {
    Path(&'a Path),
    Bytes(&'a [u8]),
}

pub(crate) fn options(mode: &str) -> PyResult<AnalysisOptions> {
    let mut options = AnalysisOptions::default();
    match mode {
        "fast" => {
            options.fast_function_sizing = true;
            options.pointer_scan = false;
        }
        "balanced" | "deep" => {}
        _ => {
            return Err(error(
                "invalid_mode",
                "Expected fast, balanced, or deep",
                None,
            ));
        }
    }
    Ok(options)
}

pub(crate) fn tier(value: &str) -> PyResult<(&'static str, ILTier)> {
    Ok(match value {
        "c" => ("c", ILTier::PseudoC),
        "cpp" => ("cpp", ILTier::PseudoCpp),
        "rust" => ("rust", ILTier::PseudoRust),
        "llil" => ("llil", ILTier::Low),
        "mlil" => ("mlil", ILTier::Med),
        "hlil" => ("hlil", ILTier::High),
        "llil-ssa" => ("llil-ssa", ILTier::LowSsa),
        "mlil-ssa" => ("mlil-ssa", ILTier::MedSsa),
        "hlil-ssa" => ("hlil-ssa", ILTier::HighSsa),
        _ => {
            return Err(error(
                "invalid_tier",
                format!("Unknown decompilation tier: {value}"),
                None,
            ));
        }
    })
}

pub(crate) fn array(value: &mut Value, key: &str) -> PyResult<Vec<Value>> {
    match value[key].take() {
        Value::Array(array) => Ok(array),
        _ => Err(protocol(format!("Expected an array in {key}"))),
    }
}

pub(crate) fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut output = String::with_capacity(data.len().saturating_mul(2));
    for &byte in data {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

fn decode_hex(value: &str) -> PyResult<Vec<u8>> {
    let mut digits = value.bytes().filter(|b| !b.is_ascii_whitespace());
    let mut result = Vec::with_capacity(value.len() / 2);
    let invalid = || protocol("Invalid hex in byte response");
    while let Some(high) = digits.next() {
        let high = (high as char).to_digit(16).ok_or_else(invalid)?;
        let low = digits
            .next()
            .and_then(|b| (b as char).to_digit(16))
            .ok_or_else(invalid)?;
        result.push((high * 16 + low) as u8);
    }
    Ok(result)
}

impl Backend {
    pub(crate) fn open(
        input: Input<'_>,
        mode: AnalysisOptions,
        pdb: Option<&Path>,
        analyze: bool,
    ) -> PyResult<Self> {
        let engine = Engine::load().map_err(native_error)?;
        engine.initialize().map_err(native_error)?;
        engine.check_license().map_err(native_error)?;
        let (image, path) = match input {
            Input::Path(path) => (engine.open(path), Some(path.to_string_lossy().into_owned())),
            Input::Bytes(bytes) => (engine.from_bytes(bytes), None),
        };
        let image = image.map_err(native_error)?;
        if let Some(pdb) = pdb {
            if !pdb.is_file() {
                return Err(error(
                    "not_found",
                    format!("Symbol file not found: {}", pdb.display()),
                    None,
                ));
            }
            let mut overrides = image.binary_overrides().map_err(native_error)?;
            overrides.symbol_path = Some(pdb.to_string_lossy().into_owned());
            image
                .set_binary_overrides(&overrides)
                .map_err(native_error)?;
        }
        let mut direct = Direct {
            engine,
            image,
            path,
            mode,
            bytes: None,
            mcp: None,
        };
        if analyze {
            direct.analyze()?;
        }
        Ok(Self::Direct(Mutex::new(direct)))
    }

    pub(crate) fn is_ipc(&self) -> bool {
        matches!(self, Self::Ipc(_))
    }

    fn direct<T>(
        &self,
        operation: &str,
        f: impl FnOnce(&mut Direct) -> PyResult<T>,
    ) -> PyResult<T> {
        let Self::Direct(direct) = self else {
            return Err(unsupported(operation));
        };
        let mut state = direct
            .lock()
            .map_err(|_| error("native_error", "Native session lock poisoned", None))?;
        f(&mut state)
    }

    pub(crate) fn rpc(&self, request: Value, desktop_only: bool) -> PyResult<Value> {
        match self {
            Self::Ipc(connection) if !(desktop_only && connection.is_daemon()) => {
                connection.request(request)
            }
            _ => Err(unsupported(request["op"].as_str().unwrap_or("RPC"))),
        }
    }

    pub(crate) fn analyze(&self) -> PyResult<()> {
        self.direct("analyze", Direct::analyze)
    }

    pub(crate) fn info(&self) -> PyResult<Value> {
        if self.is_ipc() {
            let mut value = self.rpc(json!({"op": "info"}), false)?;
            normalize_addresses(&mut value);
            return Ok(value);
        }
        self.direct("info", |state| {
            let s = state.image.summary().map_err(native_error)?;
            Ok(json!({
                "binary": state.path,
                "architecture": format!("{:?}", s.architecture),
                "bitness": s.bitness,
                "image_base": s.image_base,
                "entry_point": s.entry_point,
                "section_count": s.section_count,
                "function_count": s.function_count,
                "data_finding_count": s.data_finding_count,
            }))
        })
    }

    pub(crate) fn rows(&self, kind: &str) -> PyResult<Vec<Value>> {
        let mut rows = if self.is_ipc() {
            let (request, field) = match kind {
                "functions" => (
                    json!({"op": "functions", "limit": 0, "offset": 0}),
                    "functions",
                ),
                "sections" => (json!({"op": "sections"}), "sections"),
                "strings" => (
                    json!({"op": "strings", "min_len": 0, "limit": 0}),
                    "strings",
                ),
                "symbols" | "imports" | "exports" => {
                    let filter = match kind {
                        "imports" => "import",
                        "exports" => "export",
                        _ => "all",
                    };
                    (
                        json!({"op": "symbols", "kind": filter, "limit": 0}),
                        "symbols",
                    )
                }
                "types" => (json!({"op": "types"}), "types"),
                "bookmarks" => (json!({"op": "bookmark_list"}), "bookmarks"),
                _ => return Err(unsupported(kind)),
            };
            array(&mut self.rpc(request, kind == "types")?, field)?
        } else {
            self.direct(kind, |state| state.rows(kind))?
        };
        for (index, row) in rows.iter_mut().enumerate() {
            if index != 0 && index % ROW_SIGNAL_INTERVAL == 0 {
                Python::attach(|py| py.check_signals())?;
            }
            normalize_addresses(row);
        }
        Ok(rows)
    }

    pub(crate) fn view_rows(&self, kind: &str) -> PyResult<Rows> {
        if !self.is_ipc() {
            if let Some(filter) = FindingFilter::for_kind(kind) {
                let slab = self.direct(kind, |state| {
                    state.image.data_findings().map_err(native_error)
                })?;
                return Rows::findings(slab, filter);
            }
            return match kind {
                "functions" => self.direct(kind, |state| {
                    state
                        .image
                        .functions_slab()
                        .map(Rows::Functions)
                        .map_err(native_error)
                }),
                "sections" => self.direct(kind, |state| {
                    state
                        .image
                        .sections()
                        .map(Rows::Sections)
                        .map_err(native_error)
                }),
                _ => Err(unsupported(kind)),
            };
        }
        let rows = self.rows(kind)?;
        if matches!(kind, "functions" | "symbols" | "imports" | "exports")
            && rows.iter().any(|row| row_va(row).is_none())
        {
            return Err(protocol(format!("Missing address in {kind} row")));
        }
        Ok(Rows::Snapshot(rows))
    }

    pub(crate) fn read(&self, target: &str, length: usize) -> PyResult<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        if self.is_ipc() {
            // Hex payload can require up to three bytes of JSON per byte read.
            if length > 16 * 1024 * 1024 {
                return Err(error(
                    "limit_exceeded",
                    "Read at most 16 MiB per IPC request",
                    None,
                ));
            }
            let response = self.rpc(
                json!({"op": "read_bytes", "target": target, "length": length}),
                true,
            )?;
            let bytes = decode_hex(
                response["hex"]
                    .as_str()
                    .ok_or_else(|| protocol("Missing hex byte response"))?,
            )?;
            if bytes.len() != length {
                return Err(protocol("Incomplete byte response"));
            }
            return Ok(bytes);
        }
        self.direct("read", |state| state.read(target, length))
    }

    pub(crate) fn address(&self, target: &str) -> PyResult<u64> {
        if let Some(va) = crate::model::hex_va(target) {
            return Ok(va);
        }
        if self.is_ipc() {
            let result = self.rpc(
                json!({"op": "read_bytes", "target": target, "length": 1}),
                true,
            )?;
            return row_va(&result).ok_or_else(|| protocol("Missing resolved address"));
        }
        self.direct("resolve target", |state| state.address(target))
    }

    pub(crate) fn disasm(&self, target: &str) -> PyResult<Value> {
        if self.is_ipc() {
            let mut response = self.rpc(json!({"op": "disasm", "target": target}), false)?;
            let mut instructions = array(&mut response, "instructions")?;
            for instruction in &mut instructions {
                normalize_addresses(instruction);
            }
            response["instructions"] = instructions.into();
            normalize_addresses(&mut response);
            return Ok(response);
        }
        self.direct("disasm", |state| {
            let va = state.address(target)?;
            let disasm = state
                .image
                .disassemble_function(va)
                .or_else(|_| state.image.disassemble_range(va, 1024, 64))
                .map_err(native_error)?;
            let mut instructions = Vec::new();
            for instruction in disasm.instructions() {
                let bytes = instruction
                    .bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                instructions.push(json!({
                    "address": instruction.address,
                    "bytes": bytes,
                    "mnemonic": instruction.mnemonic,
                    "operands": instruction.operands,
                }));
            }
            let mut blocks = Vec::new();
            for block in disasm.blocks() {
                blocks.push(json!({
                    "address": block.address,
                    "end": block.end,
                    "edge_start": block.edge_start,
                    "edge_count": block.edge_count,
                }));
            }
            let mut edges = Vec::new();
            for edge in disasm.edges() {
                edges.push(json!({
                    "target": edge.target,
                    "kind": format!("{:?}", edge.kind),
                }));
            }
            Ok(json!({
                "function_address": disasm.function_address(),
                "instruction_count": instructions.len(),
                "instructions": instructions,
                "blocks": blocks,
                "edges": edges,
            }))
        })
    }

    pub(crate) fn decompile(&self, target: &str, (name, tier): (&str, ILTier)) -> PyResult<Value> {
        if self.is_ipc() {
            let request = json!({
                "op": "decompile",
                "target": target,
                "command_id": "",
                "tiers": [name],
                "beautify": true,
                "raw": false,
                "limit": 1,
            });
            let mut value = self.rpc(request, false)?;
            normalize_addresses(&mut value);
            if let Some(addresses) = value["source_va"].as_array_mut() {
                for address in addresses {
                    if let Some(va) = parse_va(address) {
                        *address = va.into();
                    }
                }
            }
            return Ok(value);
        }
        self.direct("decompile", |state| {
            let va = state.address(target)?;
            let options = DecompileOptions {
                beautify: true,
                ..Default::default()
            };
            let result = state
                .image
                .decompile_function(va, tier, &options)
                .map_err(native_error)?;
            let (lines, source_va): (Vec<_>, Vec<_>) =
                result.lines().map(|line| (line.text, line.address)).unzip();
            Ok(json!({
                "address": va,
                "tier": name,
                "raw": false,
                "signature": result.signature(),
                "lines": lines,
                "source_va": source_va,
            }))
        })
    }

    pub(crate) fn xrefs(&self, target: &str, direction: &str, limit: u32) -> PyResult<Vec<Value>> {
        if !matches!(direction, "to" | "from" | "both") {
            return Err(error(
                "invalid_direction",
                "Expected to, from, or both",
                None,
            ));
        }
        if self.is_ipc() {
            let request = json!({
                "op": "xrefs",
                "target": target,
                "direction": direction,
                "limit": limit,
            });
            let mut rows = array(&mut self.rpc(request, false)?, "xrefs")?;
            for row in &mut rows {
                normalize_addresses(row);
            }
            return Ok(rows);
        }
        self.direct("xrefs", |state| {
            let va = state.address(target)?;
            let xrefs = state.image.xrefs(va, limit).map_err(native_error)?;
            let mut rows = Vec::new();
            for xref in xrefs.iter() {
                let dir = if xref.direction == XrefDirection::To {
                    "to"
                } else {
                    "from"
                };
                if direction != "both" && direction != dir {
                    continue;
                }
                rows.push(json!({
                    "source": xref.source_va,
                    "target": xref.target_va,
                    "containing_function": xref.containing_function,
                    "direction": dir,
                    "kind": format!("{:?}", xref.kind).to_ascii_lowercase(),
                }));
            }
            Ok(rows)
        })
    }

    pub(crate) fn patch(&self, target: &str, data: &[u8]) -> PyResult<()> {
        if data.is_empty() {
            return Err(error(
                "invalid_usage",
                "Patch requires at least one byte",
                None,
            ));
        }
        if self.is_ipc() {
            self.rpc(
                json!({"op": "patch_bytes", "target": target, "hex_bytes": hex(data)}),
                true,
            )?;
            return Ok(());
        }
        self.direct("patch", |state| {
            let va = state.address(target)?;
            let offset = state
                .image
                .va_to_file_offset(va)
                .map_err(native_error)?
                .ok_or_else(|| error("not_found", "Unmapped patch address", None))?;
            state
                .image
                .apply_patch(
                    va,
                    offset,
                    data,
                    "Python patch",
                    gdk_api::patch::PatchKind::RawBytes,
                )
                .map_err(native_error)?;
            state.bytes = None;
            Ok(())
        })
    }

    pub(crate) fn assemble(
        &self,
        target: &str,
        asm: &str,
        available_size: usize,
    ) -> PyResult<Vec<u8>> {
        self.direct("assemble", |state| {
            let va = state.address(target)?;
            let preview = state
                .image
                .assemble_patch(va, available_size, asm)
                .map_err(native_error)?;
            if let Some(message) = preview.error {
                return Err(error("assembly_error", message, None));
            }
            if preview.overflow {
                return Err(error(
                    "limit_exceeded",
                    "Assembly exceeds available_size",
                    None,
                ));
            }
            Ok(preview.bytes)
        })
    }
}

impl Backend {
    pub(crate) fn tools(&self) -> PyResult<Vec<Value>> {
        if self.is_ipc() {
            let mut result = self.rpc(json!({"op": "list_tools"}), false)?;
            return array(&mut result, "tools");
        }
        self.direct("tools", |state| {
            let tools = state.mcp()?.tools().map_err(native_error)?;
            Ok(tools.iter().map(tool_value).collect())
        })
    }

    pub(crate) fn call_tool(&self, name: &str, args: Value) -> PyResult<Value> {
        if self.is_ipc() {
            let response = self.rpc(
                json!({"op": "call_tool", "tool": name, "args": args}),
                false,
            )?;
            return Ok(unwrap_tool_response(response));
        }
        self.direct("call_tool", |state| {
            state.mcp()?.call_tool(name, args).map_err(native_error)
        })
    }
}

fn tool_value(spec: &McpToolSpec) -> Value {
    json!({
        "name": &spec.name,
        "description": &spec.description,
        "category": &spec.category_id,
        "source": &spec.source,
        "is_write": spec.is_write,
        "input_schema": &spec.input_schema,
    })
}

fn unwrap_tool_response(response: Value) -> Value {
    match response {
        Value::Object(mut map) => {
            let is_envelope = map.contains_key("result")
                && (map.contains_key("tool") || map.contains_key("session_id"));
            if is_envelope && let Some(result) = map.remove("result") {
                return result;
            }
            Value::Object(map)
        }
        other => other,
    }
}

impl Direct {
    fn mcp(&mut self) -> PyResult<&McpServer> {
        if self.mcp.is_none() {
            let mcp = self
                .engine
                .mcp_server(McpSettings {
                    auto_start: false,
                    ..Default::default()
                })
                .map_err(native_error)?;
            mcp.set_workspace(Some(&self.image), &McpWorkspaceAnnotations::default())
                .map_err(native_error)?;
            self.mcp = Some(mcp);
        }
        Ok(self.mcp.as_ref().expect("initialized MCP server"))
    }

    fn analyze(&mut self) -> PyResult<()> {
        self.bytes = None;
        self.image
            .analyze_with_options(self.mode, |_, _, _, _| {})
            .map_err(native_error)
    }

    fn address(&self, target: &str) -> PyResult<u64> {
        if let Some(address) = crate::model::hex_va(target) {
            return Ok(address);
        }
        let functions = self.image.functions_slab().map_err(native_error)?;
        let mut matches = functions
            .iter()
            .filter(|f| f.name == target)
            .map(|f| f.address);
        let mut found = matches.next();
        if matches.any(|va| Some(va) != found) {
            return Err(error(
                "ambiguous_target",
                format!("Multiple targets named {target:?}"),
                None,
            ));
        }
        if found.is_none() {
            let data = self.image.data_findings().map_err(native_error)?;
            for row in data.iter().filter(|row| {
                row.name == target
                    && matches!(row.kind, DataFindingKind::Import | DataFindingKind::Export)
            }) {
                if found.is_some_and(|va| va != row.address) {
                    return Err(error(
                        "ambiguous_target",
                        format!("Multiple targets named {target:?}"),
                        None,
                    ));
                }
                found = Some(row.address);
            }
        }
        found.ok_or_else(|| error("not_found", format!("No target named {target:?}"), None))
    }

    fn read(&mut self, target: &str, length: usize) -> PyResult<Vec<u8>> {
        let va = self.address(target)?;
        let offset = self
            .image
            .va_to_file_offset(va)
            .map_err(native_error)?
            .ok_or_else(|| error("not_found", "Unmapped read address", None))?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| error("invalid_usage", "Byte range overflows", None))?;
        if self.bytes.is_none() {
            self.bytes = Some(self.image.export_patched_bytes().map_err(native_error)?);
        }
        self.bytes
            .as_ref()
            .and_then(|bytes| bytes.get(offset..end))
            .map(<[u8]>::to_vec)
            .ok_or_else(|| error("invalid_usage", "Read extends beyond binary", None))
    }

    fn rows(&self, kind: &str) -> PyResult<Vec<Value>> {
        match kind {
            "functions" => {
                let slab = self.image.functions_slab().map_err(native_error)?;
                Ok(slab.iter().map(function_value).collect())
            }
            "sections" => {
                let slab = self.image.sections().map_err(native_error)?;
                Ok(slab.iter().map(section_value).collect())
            }
            "strings" | "symbols" | "imports" | "exports" => {
                let filter =
                    FindingFilter::for_kind(kind).expect("finding filter for supported kind");
                let slab = self.image.data_findings().map_err(native_error)?;
                Ok(slab
                    .iter()
                    .filter(|finding| filter.accepts(finding.kind))
                    .map(finding_value)
                    .collect())
            }
            _ => Err(unsupported(kind)),
        }
    }
}

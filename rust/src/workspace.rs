//! Workspace binary, active project, symbol-server registration, plugin-owned data storage,
//! and generic binary attachment APIs for GDK.
//!
//! Exposed through `gdk-api` ([`crate::Engine::workspace`], [`crate::Session::workspace`])
//! and re-exported by `gdk-plugin-api` (`HostServices::workspace`).

#[cfg(any(feature = "native", feature = "link-time"))]
use std::path::{Path, PathBuf};

#[cfg(any(feature = "native", feature = "link-time"))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(any(feature = "native", feature = "link-time"))]
use serde_json::json;

#[cfg(any(feature = "native", feature = "link-time"))]
use crate::image::{DecompileOptions, ILTier, check};
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::loader::BackendVTable;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::{Error, Result, ffi};

/// Summary of the currently active GDK project.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_data_root: Option<String>,
}

/// Section record on a [`WorkspaceBinary`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSectionInfo {
    pub name: String,
    pub va: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// Native binary registered in the active workspace.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBinary {
    pub binary_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_binary_id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub sha256: String,
    pub image_base: u64,
    pub bitness: u8,
    #[serde(default)]
    pub sections: Vec<WorkspaceSectionInfo>,
    pub analyzed: bool,
}

/// Single disassembled instruction inside a [`DisassemblySlice`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DisassemblyInstruction {
    pub address: u64,
    #[serde(default)]
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

/// Paginated disassembly slice around a virtual address in a workspace binary.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DisassemblySlice {
    pub binary_id: String,
    pub function_address: u64,
    pub total: usize,
    pub offset: usize,
    #[serde(default)]
    pub instructions: Vec<DisassemblyInstruction>,
}

/// Decompiled output for a virtual address in a workspace binary.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceDecompilation {
    pub binary_id: String,
    pub function_address: u64,
    pub tier: String,
    pub signature: String,
    #[serde(default)]
    pub lines: Vec<String>,
}

/// Metadata entry for a file stored inside a plugin's project data directory.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PluginDataEntry {
    pub relative_path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Generic plugin-owned attachment pinned to a workspace/project binary.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BinaryAttachment {
    pub provider_id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default)]
    pub metadata_json: Value,
}

/// Encode bytes as standard RFC 4648 base64 (used internally for binary payloads over JSON).
#[doc(hidden)]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode standard RFC 4648 base64 bytes.
#[doc(hidden)]
pub fn decode_base64(input: &str) -> std::result::Result<Vec<u8>, &'static str> {
    fn val(b: u8) -> std::result::Result<u32, &'static str> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character"),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length");
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    let last_index = chunks.len().saturating_sub(1);
    for (index, chunk) in chunks.iter().enumerate() {
        let is_last = index == last_index;
        let pad = chunk.iter().rev().take_while(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !is_last) {
            return Err("invalid base64 padding");
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if pad >= 2 { 0 } else { val(chunk[2])? };
        let d = if pad >= 1 { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Typed client for workspace binaries, plugin data storage, binary attachments,
/// and symbol-server registration backed by `gdk_backend`.
#[cfg(any(feature = "native", feature = "link-time"))]
#[derive(Clone, Copy)]
pub struct WorkspaceClient {
    vtable: &'static BackendVTable,
}

#[cfg(any(feature = "native", feature = "link-time"))]
impl WorkspaceClient {
    pub(crate) const fn new(vtable: &'static BackendVTable) -> Self {
        Self { vtable }
    }

    fn call_json<T: DeserializeOwned>(&self, method: &str, args: &Value) -> Result<T> {
        let func = self.vtable.workspace_call.ok_or(Error::Unsupported)?;
        let args_bytes = serde_json::to_vec(args).map_err(|_| Error::InvalidRequest)?;
        let mut out_buf: *mut ffi::GdkBuffer = std::ptr::null_mut();
        check(unsafe {
            func(
                ffi::Bytes::new(method.as_bytes()),
                ffi::Bytes::new(&args_bytes),
                &mut out_buf,
            )
        })?;
        if out_buf.is_null() {
            return serde_json::from_value(Value::Null).map_err(|_| Error::BackendUnavailable);
        }
        let bytes = unsafe { (self.vtable.buffer_data)(out_buf) };
        let slice = if bytes.length == 0 || bytes.data.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(bytes.data, bytes.length) }
        };
        let parsed = serde_json::from_slice(slice).map_err(|_| Error::BackendUnavailable);
        unsafe { (self.vtable.buffer_free)(out_buf) };
        parsed
    }

    pub fn active_project(&self) -> Result<Option<ProjectSummary>> {
        self.call_json("workspace.active_project", &json!({}))
    }

    pub fn list_workspace_binaries(&self) -> Result<Vec<WorkspaceBinary>> {
        self.call_json("workspace.list_binaries", &json!({}))
    }

    pub fn open_workspace_binary(&self, path: impl AsRef<Path>) -> Result<WorkspaceBinary> {
        let path_str = path.as_ref().to_string_lossy().into_owned();
        self.call_json("workspace.open_binary", &json!({ "path": path_str }))
    }

    pub fn disassemble_workspace_va(
        &self,
        binary_id: &str,
        va: u64,
        offset: usize,
        limit: usize,
    ) -> Result<DisassemblySlice> {
        self.call_json(
            "workspace.disassemble_va",
            &json!({
                "binaryId": binary_id,
                "va": va,
                "offset": offset,
                "limit": limit,
            }),
        )
    }

    pub fn decompile_workspace_va(
        &self,
        binary_id: &str,
        va: u64,
        tier: ILTier,
        options: &DecompileOptions,
    ) -> Result<WorkspaceDecompilation> {
        self.call_json(
            "workspace.decompile_va",
            &json!({
                "binaryId": binary_id,
                "va": va,
                "tier": tier.to_raw(),
                "functionName": options.function_name,
                "useStateMachineForIrreducible": options.use_state_machine_for_irreducible,
                "showMedIlHeader": options.show_med_il_header,
                "showHighIlVariableComments": options.show_high_il_variable_comments,
                "omitDowncasts": options.omit_downcasts,
                "omitWideningCasts": options.omit_widening_casts,
                "omitPointerCasts": options.omit_pointer_casts,
                "beautify": options.beautify,
                "cfgGraph": options.cfg_graph,
                "rawMode": options.raw_mode,
            }),
        )
    }

    pub fn register_symbol_server(&self, url: &str) -> Result<()> {
        let _: Value =
            self.call_json("workspace.register_symbol_server", &json!({ "url": url }))?;
        Ok(())
    }

    pub fn plugin_data_dir(&self, plugin_id: &str) -> Result<PathBuf> {
        let path: String = self.call_json(
            "workspace.plugin_data_dir",
            &json!({ "pluginId": plugin_id }),
        )?;
        Ok(PathBuf::from(path))
    }

    pub fn plugin_data_list(&self, plugin_id: &str) -> Result<Vec<PluginDataEntry>> {
        self.call_json(
            "workspace.plugin_data_list",
            &json!({ "pluginId": plugin_id }),
        )
    }

    pub fn plugin_data_read(&self, plugin_id: &str, rel_path: &str) -> Result<Vec<u8>> {
        let b64: String = self.call_json(
            "workspace.plugin_data_read",
            &json!({ "pluginId": plugin_id, "relPath": rel_path }),
        )?;
        decode_base64(&b64).map_err(|_| Error::BackendUnavailable)
    }

    pub fn plugin_data_write(&self, plugin_id: &str, rel_path: &str, bytes: &[u8]) -> Result<()> {
        let _: Value = self.call_json(
            "workspace.plugin_data_write",
            &json!({
                "pluginId": plugin_id,
                "relPath": rel_path,
                "contentBase64": encode_base64(bytes),
            }),
        )?;
        Ok(())
    }

    pub fn plugin_data_delete(&self, plugin_id: &str, rel_path: &str) -> Result<()> {
        let _: Value = self.call_json(
            "workspace.plugin_data_delete",
            &json!({ "pluginId": plugin_id, "relPath": rel_path }),
        )?;
        Ok(())
    }

    pub fn get_binary_attachments(
        &self,
        binary_id: &str,
        provider_id: Option<&str>,
    ) -> Result<Vec<BinaryAttachment>> {
        self.call_json(
            "workspace.get_binary_attachments",
            &json!({ "binaryId": binary_id, "providerId": provider_id }),
        )
    }

    pub fn set_binary_attachment(
        &self,
        binary_id: &str,
        attachment: &BinaryAttachment,
    ) -> Result<()> {
        let _: Value = self.call_json(
            "workspace.set_binary_attachment",
            &json!({ "binaryId": binary_id, "attachment": attachment }),
        )?;
        Ok(())
    }

    pub fn remove_binary_attachment(
        &self,
        binary_id: &str,
        provider_id: &str,
        kind: &str,
    ) -> Result<bool> {
        self.call_json(
            "workspace.remove_binary_attachment",
            &json!({
                "binaryId": binary_id,
                "providerId": provider_id,
                "kind": kind,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello world! \x00\xff\xfe",
        ] {
            let encoded = encode_base64(sample);
            let decoded = decode_base64(&encoded).expect("decode");
            assert_eq!(decoded, sample);
        }
        for invalid in [
            "not-valid!",
            "abc",
            "AA==AAAA",
            "AAA=AAAA",
            "A===AAAA",
            "====",
            "AA=A",
        ] {
            assert!(
                decode_base64(invalid).is_err(),
                "expected Err for {invalid:?}"
            );
        }
    }
}

//! Managed (.NET / CLR) metadata analysis API for GDK.
//!
//! Supports opening assemblies from both disk paths and in-memory byte slices so
//! plugins can unpack custom containers (archives, bundles, memory dumps) themselves
//! and hand raw assembly bytes to GDK's managed analyzer without engine coupling.

use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(feature = "native", feature = "link-time"))]
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "native", feature = "link-time"))]
use serde_json::{Value, json};

#[cfg(any(feature = "native", feature = "link-time"))]
use crate::image::check;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::loader::BackendVTable;
#[cfg(any(feature = "native", feature = "link-time"))]
use crate::{Error, Result, ffi};

static NEXT_CANCEL_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

/// Input source for opening a .NET assembly in a [`ManagedSession`].
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AssemblySource {
    /// Load an assembly directly from disk.
    Path { path: String },
    /// Load an assembly from an in-memory byte slice (base64-encoded on the wire).
    Bytes {
        name: String,
        #[serde(with = "base64_bytes")]
        bytes: Vec<u8>,
    },
}

impl AssemblySource {
    /// Construct a disk-backed assembly source.
    pub fn from_path(path: impl Into<String>) -> Self {
        Self::Path { path: path.into() }
    }

    /// Construct an in-memory assembly source.
    pub fn from_bytes(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self::Bytes {
            name: name.into(),
            bytes,
        }
    }
}

mod base64_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&crate::workspace::encode_base64(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        crate::workspace::decode_base64(&s)
            .map_err(|_| serde::de::Error::custom("invalid base64 assembly bytes"))
    }
}

/// Identity and summary metadata for an opened managed (.NET) assembly.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedAssemblyInfo {
    pub assembly_id: String,
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub mvid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub runtime: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_framework: Option<String>,
}

/// Active managed metadata session holding one or more opened assemblies.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedSession {
    pub session_id: String,
    #[serde(default)]
    pub assemblies: Vec<ManagedAssemblyInfo>,
}

/// Managed type or member summary returned by [`ManagedClient::list_types`] and
/// embedded in [`ManagedTypeDetail`].
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedMember {
    pub token: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaring_type: Option<u32>,
    pub kind: String,
    pub name: String,
    pub namespace: String,
    pub signature: String,
    pub visibility: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
}

/// Detailed managed type description including inheritance, attributes, fields, and methods.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedTypeDetail {
    pub assembly_id: String,
    pub token: u32,
    pub name: String,
    pub namespace: String,
    pub kind: String,
    pub visibility: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<ManagedMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<ManagedMember>,
}

/// Paginated response envelope for managed metadata queries.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPage<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
}

/// Cooperative cancellation handle for long-running managed assembly scans.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct CancellationHandle {
    pub token_id: String,
}

impl CancellationHandle {
    /// Allocate a fresh process-unique cancellation token handle.
    #[must_use]
    pub fn new() -> Self {
        let id = NEXT_CANCEL_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            token_id: format!("cancel-{}-{id}", std::process::id()),
        }
    }
}

impl Default for CancellationHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// One method-relative CLI instruction with its resolved operand.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CilInstruction {
    pub offset: u32,
    pub opcode: String,
    pub operand: Option<String>,
    pub target_token: Option<u32>,
}

/// Incoming call or metadata reference.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Caller {
    pub assembly_id: String,
    pub token: u32,
    pub offset: Option<u32>,
    pub display: String,
}

/// Classification and CLI container inspection summary for a binary file or buffer.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManagedBinaryInfo {
    pub kind: String,
    pub is_managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_extent: Option<usize>,
    #[serde(default)]
    pub embedded_count: usize,
    pub sha256: String,
    pub file_size: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Typed client for managed (.NET / CLR) metadata analysis backed by `gdk_backend`.
#[cfg(any(feature = "native", feature = "link-time"))]
#[derive(Clone, Copy)]
pub struct ManagedClient {
    vtable: &'static BackendVTable,
}

#[cfg(any(feature = "native", feature = "link-time"))]
impl ManagedClient {
    pub(crate) const fn new(vtable: &'static BackendVTable) -> Self {
        Self { vtable }
    }

    fn call_json<T: DeserializeOwned>(&self, method: &str, args: &Value) -> Result<T> {
        let func = self.vtable.managed_call.ok_or(Error::Unsupported)?;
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

    pub fn classify_path(&self, path: &str, scan_embedded: bool) -> Result<ManagedBinaryInfo> {
        self.call_json(
            "managed.classify",
            &json!({
                "path": path,
                "scanEmbedded": scan_embedded,
            }),
        )
    }

    pub fn classify_bytes(&self, bytes: &[u8], scan_embedded: bool) -> Result<ManagedBinaryInfo> {
        self.call_json(
            "managed.classify",
            &json!({
                "bytesBase64": crate::workspace::encode_base64(bytes),
                "scanEmbedded": scan_embedded,
            }),
        )
    }

    pub fn open_binary(&self, path: &str, scan_embedded: bool) -> Result<ManagedSession> {
        self.open_binary_with_cancellation(path, scan_embedded, None)
    }

    pub fn open_binary_with_cancellation(
        &self,
        path: &str,
        scan_embedded: bool,
        cancellation: Option<&CancellationHandle>,
    ) -> Result<ManagedSession> {
        self.call_json(
            "managed.open_binary",
            &json!({
                "path": path,
                "scanEmbedded": scan_embedded,
                "cancellationToken": cancellation.map(|c| c.token_id.as_str()),
            }),
        )
    }

    pub fn open_assemblies(&self, sources: &[AssemblySource]) -> Result<ManagedSession> {
        self.open_assemblies_with_cancellation(sources, None)
    }

    pub fn open_assemblies_with_cancellation(
        &self,
        sources: &[AssemblySource],
        cancellation: Option<&CancellationHandle>,
    ) -> Result<ManagedSession> {
        self.call_json(
            "managed.open_assemblies",
            &json!({
                "sources": sources,
                "cancellationToken": cancellation.map(|c| c.token_id.as_str()),
            }),
        )
    }

    pub fn list_types(
        &self,
        session_id: &str,
        assembly_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ManagedPage<ManagedMember>> {
        self.list_types_with_cancellation(session_id, assembly_id, offset, limit, None)
    }

    pub fn list_types_with_cancellation(
        &self,
        session_id: &str,
        assembly_id: &str,
        offset: usize,
        limit: usize,
        cancellation: Option<&CancellationHandle>,
    ) -> Result<ManagedPage<ManagedMember>> {
        self.call_json(
            "managed.list_types",
            &json!({
                "sessionId": session_id,
                "assemblyId": assembly_id,
                "offset": offset,
                "limit": limit,
                "cancellationToken": cancellation.map(|c| c.token_id.as_str()),
            }),
        )
    }

    pub fn type_detail(
        &self,
        session_id: &str,
        assembly_id: &str,
        token: u32,
    ) -> Result<ManagedTypeDetail> {
        self.call_json(
            "managed.type_detail",
            &json!({
                "sessionId": session_id,
                "assemblyId": assembly_id,
                "token": token,
            }),
        )
    }

    pub fn inspect_cil(
        &self,
        session_id: &str,
        assembly_id: &str,
        token: u32,
        offset: usize,
    ) -> Result<ManagedPage<CilInstruction>> {
        self.call_json(
            "managed.inspect_cil",
            &json!({
                "sessionId": session_id, "assemblyId": assembly_id, "token": token, "offset": offset
            }),
        )
    }

    pub fn callers(
        &self,
        session_id: &str,
        assembly_id: &str,
        token: u32,
        offset: usize,
    ) -> Result<ManagedPage<Caller>> {
        self.call_json(
            "managed.callers",
            &json!({
                "sessionId": session_id, "assemblyId": assembly_id, "token": token, "offset": offset
            }),
        )
    }

    pub fn decompile_member(
        &self,
        session_id: &str,
        assembly_id: &str,
        token: u32,
    ) -> Result<String> {
        self.call_json(
            "managed.decompile_member",
            &json!({
                "sessionId": session_id,
                "assemblyId": assembly_id,
                "token": token,
            }),
        )
    }

    pub fn close_session(&self, session_id: &str) -> Result<()> {
        let _: Value =
            self.call_json("managed.close_session", &json!({ "sessionId": session_id }))?;
        Ok(())
    }

    pub fn cancel(&self, handle: &CancellationHandle) -> Result<()> {
        let _: Value = self.call_json("managed.cancel", &json!({ "tokenId": handle.token_id }))?;
        Ok(())
    }
}

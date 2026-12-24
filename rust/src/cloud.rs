//! Cloud pipeline transport. Credentials are owned by the trusted program.
use crate::{Backend, Error, MAX_MESSAGE_BYTES, Operation, Request, Result};
use serde_json::{Value, json};
use std::{io::Read, time::Duration};
use url::Url;

/// Uses the public project protocol; has no private worker/token interface.
/// There is intentionally no Debug/Serialize implementation for this client.
pub struct CloudClient {
    http: reqwest::blocking::Client,
    origin: Url,
    credential: String,
    workspace: String,
    binary_id: Option<String>,
}
impl CloudClient {
    /// Create a cloud client from `GDK_API_KEY` (or `GDK_PROJECT_API_KEY`) and optional `GDK_API_ORIGIN`.
    pub fn from_env(workspace: String) -> Result<Self> {
        let origin = std::env::var("GDK_API_ORIGIN")
            .unwrap_or_else(|_| crate::account::DEFAULT_ORIGIN.into());
        let key = std::env::var("GDK_API_KEY")
            .or_else(|_| std::env::var("GDK_PROJECT_API_KEY"))
            .map_err(|_| Error::PermissionDenied)?;
        Self::new(&origin, key, workspace)
    }
    /// Analyze a binary already uploaded to this cloud workspace.
    pub fn analyze(&self, binary_id: &str) -> Result<crate::model::CloudBinary> {
        let response = self.call(Request::new(binary_id, Operation::Analyze {}))?;
        let response: CloudResponse<crate::model::CloudBinary> =
            serde_json::from_value(response).map_err(|_| Error::CloudUnavailable)?;
        Ok(response.data)
    }

    /// Request cloud decompilation at a virtual address in an uploaded binary.
    /// Returns `Unsupported` or `CloudUnavailable` until the server supports it.
    pub fn decompile(&self, binary_id: &str, address: u64) -> Result<Decompilation> {
        let response = self.call(Request::new(binary_id, Operation::Decompile { address }))?;
        let response: CloudResponse<Decompilation> =
            serde_json::from_value(response).map_err(|_| Error::CloudUnavailable)?;
        Ok(response.data)
    }

    pub fn new(origin: &str, project_key: String, workspace: String) -> Result<Self> {
        let origin = Url::parse(origin).map_err(|_| Error::InvalidRequest)?;
        let local = cfg!(debug_assertions)
            && origin.scheme() == "http"
            && matches!(origin.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(origin.scheme() == "https" || local)
            || origin.host_str().is_none()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || project_key.is_empty()
            || project_key.len() > 4096
            || project_key.contains(['\r', '\n'])
            || workspace.is_empty()
        {
            return Err(Error::InvalidRequest);
        }
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| Error::CloudUnavailable)?;
        Ok(Self {
            http,
            origin,
            credential: project_key,
            workspace,
            binary_id: None,
        })
    }
    /// Bind an already-open local binary to its cloud project binary identity.
    /// The trusted host, not plugin JSON, establishes this association.
    pub fn with_binary(mut self, id: String) -> Self {
        self.binary_id = Some(id);
        self
    }

    /// Supply a host-owned transport, for example for an authenticated ingress.
    /// Keep redirects disabled so credentials remain bound to this origin.
    pub fn with_http_client(mut self, http: reqwest::blocking::Client) -> Self {
        self.http = http;
        self
    }
}
impl Backend for CloudClient {
    fn call(&self, request: Request) -> Result<Value> {
        request.validate()?;
        let (operation, address, offset, limit) = match request.operation {
            Operation::Analyze {} => ("analyze", None, 0, None),
            Operation::Disassemble { address, page } => (
                "disassemble",
                Some(address.to_string()),
                page.offset,
                Some(page.limit),
            ),
            Operation::Decompile { address } => ("decompile", Some(address.to_string()), 0, None),
            Operation::Ai { prompt, .. } => {
                let account = crate::account::AccountClient::try_new(
                    self.origin.as_str(),
                    self.credential.clone(),
                )?;
                return account.complete(&crate::account::ChatRequest::prompt(prompt));
            }
            _ => return Err(Error::Unsupported),
        };
        let url = self
            .origin
            .join("/api/v1/projects/analyze")
            .map_err(|_| Error::InvalidRequest)?;
        let response = self.http.post(url).bearer_auth(&self.credential).json(&json!({
            "workspace":self.workspace,"binaryId":self.binary_id.as_deref().unwrap_or(&request.binary_id),
            "operation":operation,"address":address,"offset":offset,
        })).send().map_err(|_| Error::CloudUnavailable)?;
        match response.status().as_u16() {
            401 | 403 | 404 => return Err(Error::PermissionDenied),
            429 => return Err(Error::LimitExceeded),
            400 | 422 | 501 if operation == "decompile" => return Err(Error::Unsupported),
            200 => {}
            _ => return Err(Error::CloudUnavailable),
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::CloudUnavailable)?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(Error::LimitExceeded);
        }
        decode(&bytes, operation, limit)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct CloudResponse<T> {
    head: Option<String>,
    kind: String,
    data: T,
}

/// Owned result of the cloud decompilation protocol. Servers supporting this
/// operation return `kind: "decompilation"` and these fields in `data`.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct Decompilation {
    #[serde(with = "crate::address")]
    pub address: u64,
    pub code: String,
}

// Reconstruct allowlisted DTOs. Extra server fields never reach a plugin.
fn decode(bytes: &[u8], operation: &str, limit: Option<usize>) -> Result<Value> {
    if operation == "decompile" {
        let result: CloudResponse<Decompilation> =
            serde_json::from_slice(bytes).map_err(|_| Error::CloudUnavailable)?;
        if result.kind != "decompilation" {
            return Err(Error::CloudUnavailable);
        }
        serde_json::to_value(result).map_err(|_| Error::CloudUnavailable)
    } else if let Some(limit) = limit {
        let mut result: CloudResponse<crate::model::CloudDisassembly> =
            serde_json::from_slice(bytes).map_err(|_| Error::CloudUnavailable)?;
        if result.kind != "disassembly" {
            return Err(Error::CloudUnavailable);
        }
        result.data.instructions.truncate(limit);
        result.data.complete = result
            .data
            .offset
            .saturating_add(result.data.instructions.len())
            >= result.data.total;
        serde_json::to_value(result).map_err(|_| Error::CloudUnavailable)
    } else {
        let result: CloudResponse<crate::model::CloudBinary> =
            serde_json::from_slice(bytes).map_err(|_| Error::CloudUnavailable)?;
        if result.kind != "binary" {
            return Err(Error::CloudUnavailable);
        }
        serde_json::to_value(result).map_err(|_| Error::CloudUnavailable)
    }
}

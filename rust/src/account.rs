//! Account services for trusted programs. Keep credentials outside plugin guests.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::time::Duration;
use url::Url;

pub const DEFAULT_ORIGIN: &str = "https://gdk.re";

/// The secret is intentionally neither printable nor serializable.
pub struct AccountClient {
    http: reqwest::blocking::Client,
    origin: Url,
    credential: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct License {
    pub license_id: String,
    pub edition: String,
    pub expires_at: String,
    pub billing_interval: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Project {
    pub id: String,
    pub name: String,
    pub owner_id: String,
    pub organization_id: Option<String>,
    pub visibility: String,
}

#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum ProjectAction {
    Create,
    Open,
    Member,
    Sync,
    Publish,
    Binaries,
    Checkpoint,
    Versions,
    Version,
    History,
    Commit,
    Commits,
    Drafts,
    Delivery,
    Blob,
    Timeline,
    Revision,
    Restore,
}
impl ProjectAction {
    fn path(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Open => "open",
            Self::Member => "member",
            Self::Sync => "sync",
            Self::Publish => "publish",
            Self::Binaries => "binaries",
            Self::Checkpoint => "checkpoint",
            Self::Versions => "versions",
            Self::Version => "version",
            Self::History => "history",
            Self::Commit => "commit",
            Self::Commits => "commits",
            Self::Drafts => "drafts",
            Self::Delivery => "delivery",
            Self::Blob => "blob",
            Self::Timeline => "timeline",
            Self::Revision => "revision",
            Self::Restore => "restore",
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[non_exhaustive]
pub struct ChatRequest {
    pub messages: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<Value>>,
    pub source: &'static str,
}
impl ChatRequest {
    #[must_use]
    pub fn prompt(prompt: impl Into<String>) -> Self {
        Self {
            messages: vec![serde_json::json!({"role":"user","content":prompt.into()})],
            model: None,
            max_tokens: None,
            tools: None,
            source: "agent",
        }
    }
}

impl AccountClient {
    /// Secret managers can call `try_new` directly; no credential file is required.
    pub fn from_env() -> Result<Self> {
        Self::try_new(
            &std::env::var("GDK_API_ORIGIN").unwrap_or_else(|_| DEFAULT_ORIGIN.into()),
            std::env::var("GDK_API_KEY").map_err(|_| Error::PermissionDenied)?,
        )
    }

    pub fn try_new(origin: &str, credential: String) -> Result<Self> {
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
            || !valid_credential(&credential)
        {
            return Err(Error::InvalidRequest);
        }
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|_| Error::CloudUnavailable)?;
        Ok(Self {
            http,
            origin,
            credential,
        })
    }

    pub fn licenses(&self) -> Result<Vec<License>> {
        serde_json::from_value(self.request("sdk/licenses", None, 256 * 1024)?)
            .map_err(|_| Error::CloudUnavailable)
    }

    /// Select the longest-paid available license by default, or a specific ID.
    /// The native backend, not this transport, verifies the issuer's signature.
    pub fn license_file(&self, id: Option<&str>) -> Result<Value> {
        let selected = match id {
            Some(id) => id.to_owned(),
            None => {
                self.licenses()?
                    .into_iter()
                    .next()
                    .ok_or(Error::LicenseRequired)?
                    .license_id
            }
        };
        if selected.len() != 36 || !selected.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::InvalidRequest);
        }
        self.request(&format!("sdk/licenses/{selected}/file"), None, 64 * 1024)
    }

    #[cfg(feature = "native")]
    pub fn activate_native(&self) -> Result<()> {
        let id = std::env::var("GDK_LICENSE_ID").ok();
        let file = self.license_file(id.as_deref())?;
        let bytes = serde_json::to_vec(&file).map_err(|_| Error::InvalidRequest)?;
        crate::licensing::initialize_bytes(&bytes)
    }

    pub fn projects(&self) -> Result<Vec<Project>> {
        serde_json::from_value(self.request("projects", None, crate::MAX_MESSAGE_BYTES)?)
            .map_err(|_| Error::CloudUnavailable)
    }

    pub fn project(&self, action: ProjectAction, body: &Value) -> Result<Value> {
        self.request(
            &format!("desktop/projects/{}", action.path()),
            Some(body),
            384 * 1024 * 1024 + 64 * 1024,
        )
    }

    pub fn ai_usage(&self) -> Result<Value> {
        self.request("sdk/ai/usage", None, 256 * 1024)
    }
    pub fn ai_models(&self) -> Result<Value> {
        self.request("sdk/ai/models", None, 256 * 1024)
    }
    pub fn complete(&self, request: &ChatRequest) -> Result<Value> {
        self.request(
            "sdk/ai/chat/completions",
            Some(&serde_json::to_value(request).map_err(|_| Error::InvalidRequest)?),
            4 * 1024 * 1024,
        )
    }

    fn request(&self, path: &str, body: Option<&Value>, limit: usize) -> Result<Value> {
        let url = self
            .origin
            .join(&format!("/api/v1/{path}"))
            .map_err(|_| Error::InvalidRequest)?;
        let mut request = match body {
            Some(body) => {
                if serde_json::to_vec(body)
                    .map_err(|_| Error::InvalidRequest)?
                    .len()
                    > 384 * 1024 * 1024
                {
                    return Err(Error::LimitExceeded);
                }
                self.http.post(url).json(body)
            }
            None => self.http.get(url),
        };
        request = request
            .bearer_auth(&self.credential)
            .header("x-gdk-collaboration-version", "1");
        let response = request.send().map_err(|_| Error::CloudUnavailable)?;
        match response.status().as_u16() {
            200..=299 => {}
            401 | 403 | 404 => return Err(Error::PermissionDenied),
            429 => return Err(Error::LimitExceeded),
            400 | 422 => return Err(Error::InvalidRequest),
            405 | 501 => return Err(Error::Unsupported),
            _ => return Err(Error::CloudUnavailable),
        }
        let mut bytes = Vec::new();
        response
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::CloudUnavailable)?;
        if bytes.len() > limit {
            return Err(Error::LimitExceeded);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::CloudUnavailable)
    }
}

fn valid_credential(value: &str) -> bool {
    let safe = |v: &str| {
        v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    if value.len() == 43 {
        return safe(value);
    }
    value
        .strip_prefix("gdk_api_")
        .and_then(|v| v.split_once('.'))
        .is_some_and(|(id, secret)| {
            id.len() == 32
                && id.bytes().all(|v| v.is_ascii_hexdigit())
                && secret.len() == 43
                && safe(secret)
        })
}

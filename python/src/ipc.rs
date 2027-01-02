//! Authenticated, newline-delimited local session transport and discovery.

use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pyo3::exceptions::PyKeyboardInterrupt;
use pyo3::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::model::{error, protocol};

const FRAME_LIMIT: usize = 64 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Clone, Deserialize)]
pub(crate) struct Endpoint {
    addr: SocketAddr,
    token: String,
}

#[derive(Clone)]
pub(crate) struct Connection {
    endpoint: Endpoint,
    // A named daemon session requires a forwarding envelope instead of a worker envelope.
    daemon_session: Option<String>,
}

impl Connection {
    pub(crate) fn is_daemon(&self) -> bool {
        self.daemon_session.is_some()
    }

    pub(crate) fn request(&self, request: Value) -> PyResult<Value> {
        if let Some(id) = &self.daemon_session {
            self.endpoint.rpc(
                json!({"op": "forward", "session": id, "worker_request": request}),
                true,
                REQUEST_TIMEOUT,
            )
        } else {
            self.endpoint.rpc(request, false, REQUEST_TIMEOUT)
        }
    }
}

fn transport(err: io::Error) -> PyErr {
    error(
        "ipc_io",
        format!("Local session I/O failed: {err}"),
        Some("Check that the session is still running."),
    )
}

fn check_io(result: io::Error) -> PyResult<()> {
    match result.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(()),
        _ => Err(transport(result)),
    }
}

fn check_deadline(deadline: Instant) -> PyResult<()> {
    if Instant::now() >= deadline {
        return Err(error(
            "ipc_timeout",
            "Local session request timed out",
            None,
        ));
    }
    Ok(())
}

fn check_signals(last_check: &mut Instant) -> PyResult<()> {
    if last_check.elapsed() >= POLL_INTERVAL {
        Python::attach(|py| py.check_signals())?;
        *last_check = Instant::now();
    }
    Ok(())
}

impl Endpoint {
    fn rpc(&self, request: Value, daemon: bool, timeout: Duration) -> PyResult<Value> {
        // Never send a bearer token to a non-loopback host, even from a discovery file.
        if !self.addr.ip().is_loopback() || self.token.is_empty() {
            return Err(error(
                "invalid_endpoint",
                "Expected a loopback address and nonempty session token",
                None,
            ));
        }
        let envelope = json!({
            "token": &self.token,
            "request": request,
            "client": {"id": format!("python-{}", std::process::id()), "source": "python"},
        });
        let mut frame =
            serde_json::to_vec(&envelope).map_err(|_| protocol("Cannot encode IPC request"))?;
        if frame.len() >= FRAME_LIMIT {
            return Err(protocol("IPC request exceeds the frame limit"));
        }
        frame.push(b'\n');
        let deadline = Instant::now() + timeout;
        let mut stream =
            TcpStream::connect_timeout(&self.addr, CONNECT_TIMEOUT).map_err(transport)?;
        stream.set_nodelay(true).map_err(transport)?;
        stream
            .set_read_timeout(Some(POLL_INTERVAL))
            .map_err(transport)?;
        stream
            .set_write_timeout(Some(POLL_INTERVAL))
            .map_err(transport)?;

        let mut last_signal_check = Instant::now();
        let mut sent = 0;
        while sent < frame.len() {
            check_deadline(deadline)?;
            check_signals(&mut last_signal_check)?;
            match stream.write(&frame[sent..]) {
                Ok(0) => return Err(protocol("IPC socket closed while sending request")),
                Ok(n) => sent += n,
                Err(err) => check_io(err)?,
            }
        }
        let mut response = Vec::new();
        let mut chunk = [0; 32 * 1024];
        loop {
            check_deadline(deadline)?;
            check_signals(&mut last_signal_check)?;
            let read = match stream.read(&mut chunk) {
                Ok(0) => return Err(protocol("IPC response ended before the newline delimiter")),
                Ok(n) => &chunk[..n],
                Err(err) => {
                    check_io(err)?;
                    continue;
                }
            };
            let newline = read.iter().position(|&b| b == b'\n');
            let length = newline.map_or(read.len(), |index| index + 1);
            if response.len() + length > FRAME_LIMIT {
                return Err(protocol("IPC response exceeds the frame limit"));
            }
            response.extend_from_slice(&read[..length]);
            if newline.is_some() {
                break;
            }
        }
        let mut value: Value =
            serde_json::from_slice(&response).map_err(|_| protocol("Malformed IPC response"))?;
        let ok = if daemon {
            match value["status"].as_str() {
                Some("ok") => Some(true),
                Some("err") => Some(false),
                _ => None,
            }
        } else {
            value["ok"].as_bool()
        };
        match ok {
            Some(true) => Ok(value["data"].take()),
            Some(false) => {
                let detail = &value["error"];
                Err(error(
                    detail["code"].as_str().unwrap_or("ipc_error"),
                    detail["message"]
                        .as_str()
                        .unwrap_or("Session request failed"),
                    detail["remediation"].as_str(),
                ))
            }
            None => Err(protocol("IPC response has no valid status")),
        }
    }
}

fn descriptor<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(65537)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= 65536)
        .then(|| serde_json::from_slice(&bytes).ok())
        .flatten()
}

#[derive(Deserialize)]
struct DesktopDescriptor {
    #[serde(flatten)]
    endpoint: Endpoint,
    id: String,
    name: Option<String>,
    project: Option<String>,
    #[serde(default)]
    binary: String,
    #[serde(default)]
    read_only: bool,
    attachable: Option<bool>,
}

struct Candidate {
    connection: Connection,
    metadata: Value,
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn daemon_dir() -> PathBuf {
    let default = || {
        #[cfg(windows)]
        let base = env_path("LOCALAPPDATA");
        #[cfg(target_os = "macos")]
        let base = env_path("HOME").map(|home| home.join("Library/Application Support"));
        #[cfg(not(any(windows, target_os = "macos")))]
        let base = env_path("XDG_DATA_HOME")
            .or_else(|| env_path("HOME").map(|home| home.join(".local/share")));
        base.unwrap_or_else(env::temp_dir).join("negative/gdk")
    };
    env_path("GDK_DATA_DIR")
        .unwrap_or_else(default)
        .join("daemon")
}

fn probe(result: PyResult<Value>) -> PyResult<Option<Value>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if Python::attach(|py| err.is_instance_of::<PyKeyboardInterrupt>(py)) => Err(err),
        Err(_) => Ok(None), // Stale or incompatible descriptors are not discoverable.
    }
}

fn discover(dir: &Path) -> PyResult<Vec<Candidate>> {
    let mut candidates = Vec::new();
    if let Ok(entries) = dir.read_dir() {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("desktop-") || !name.ends_with(".json") {
                continue;
            }
            let Some(desc) = descriptor::<DesktopDescriptor>(&entry.path()) else {
                continue;
            };
            let Some(ping) = probe(
                desc.endpoint
                    .rpc(json!({"op": "ping"}), false, PROBE_TIMEOUT),
            )?
            else {
                continue;
            };
            let attachable = ping["attachable"]
                .as_bool()
                .unwrap_or(desc.attachable.unwrap_or(true));
            let metadata = json!({
                "id": desc.id,
                "kind": "desktop",
                "name": ping.get("name").cloned().unwrap_or_else(|| json!(desc.name)),
                "binary": ping.get("binary").cloned().unwrap_or_else(|| json!(desc.binary)),
                "project": ping.get("project").cloned().unwrap_or_else(|| json!(desc.project)),
                "read_only": ping["read_only"].as_bool().unwrap_or(desc.read_only),
                "attachable": attachable,
            });
            candidates.push(Candidate {
                connection: Connection {
                    endpoint: desc.endpoint,
                    daemon_session: None,
                },
                metadata,
            });
        }
    }
    if let Some(endpoint) = descriptor::<Endpoint>(&dir.join("state.json"))
        && let Some(response) =
            probe(endpoint.rpc(json!({"op": "list_sessions"}), true, PROBE_TIMEOUT))?
        && let Some(sessions) = response["sessions"].as_array()
    {
        for session in sessions {
            let Some(id) = session["id"].as_str() else {
                continue;
            };
            let metadata = json!({
                "id": id, "kind": "headless", "name": session["name"],
                "binary": session["binary"], "project": session["project"],
                "read_only": session["read_only"].as_bool().unwrap_or(false),
                "attachable": session["attachable"].as_bool().unwrap_or(true),
            });
            candidates.push(Candidate {
                connection: Connection {
                    endpoint: endpoint.clone(),
                    daemon_session: Some(id.to_owned()),
                },
                metadata,
            });
        }
    }
    candidates.sort_by(|a, b| a.metadata["id"].as_str().cmp(&b.metadata["id"].as_str()));
    Ok(candidates)
}

pub(crate) fn sessions() -> PyResult<Vec<Value>> {
    Ok(discover(&daemon_dir())?
        .into_iter()
        .map(|candidate| candidate.metadata)
        .collect())
}

pub(crate) fn connect(
    target: Option<&str>,
    addr: Option<String>,
    token: Option<String>,
) -> PyResult<Connection> {
    let explicit = addr.is_some() || token.is_some();
    if explicit || target.is_none() {
        let addr = addr.or_else(|| (!explicit).then(|| env::var("GDK_IPC_ADDR").ok()).flatten());
        let token = token.or_else(|| {
            (!explicit)
                .then(|| env::var("GDK_IPC_TOKEN").ok())
                .flatten()
        });
        match (addr, token) {
            (Some(addr), Some(token)) if target.is_none() => {
                let addr = addr.parse().map_err(|_| {
                    error(
                        "invalid_endpoint",
                        "Expected a numeric loopback socket address",
                        None,
                    )
                })?;
                let endpoint = Endpoint { addr, token };
                endpoint.rpc(json!({"op": "ping"}), false, PROBE_TIMEOUT)?;
                return Ok(Connection {
                    endpoint,
                    daemon_session: None,
                });
            }
            (None, None) if !explicit => {}
            _ => {
                return Err(error(
                    "invalid_endpoint",
                    "Supply both addr and token, without a discovery target",
                    None,
                ));
            }
        }
    }
    let candidates = discover(&daemon_dir())?;
    let mut candidates = candidates
        .into_iter()
        .filter(|c| c.metadata["attachable"] == true);
    let mut matches = candidates.by_ref().filter(|c| match target {
        None => true,
        Some("desktop") => c.metadata["kind"] == "desktop",
        Some(target) => c.metadata["id"] == target || c.metadata["name"] == target,
    });
    let first = matches.next().ok_or_else(|| {
        error(
            "session_not_found",
            "No matching live GDK session",
            Some("Open a session or pass addr and token."),
        )
    })?;
    if matches.next().is_some() {
        return Err(error(
            "ambiguous_session",
            "Multiple sessions match; specify a session ID",
            None,
        ));
    }
    Ok(first.connection)
}

//! Trusted pipeline transport to an installed GDK process. No private crate linkage.
use crate::{API_VERSION, Backend, Client, Error, MAX_MESSAGE_BYTES, RemoteImage, Request, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};

pub const MAX_FRAME_BYTES: usize = MAX_MESSAGE_BYTES + 1024;

#[derive(Deserialize, Serialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Ready {
    pub api_version: u32,
    pub binary_id: String,
}

struct Process {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Blocking, serialized calls over private child pipes. Dropping the last client
/// closes its GDK instance. The executable and input paths are host-owned inputs.
pub struct HeadlessClient {
    process: Mutex<Process>,
    binary_id: String,
}
impl HeadlessClient {
    pub fn open(executable: &Path, binary: &Path, data_directory: &Path) -> Result<Self> {
        let mut command = Command::new(executable);
        command
            .arg("headless")
            .arg("--stdio")
            .arg("--binary")
            .arg(binary)
            .arg("--data-dir")
            .arg(data_directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let mut child = command.spawn().map_err(|_| Error::BackendUnavailable)?;
        let input = child.stdin.take().ok_or(Error::BackendUnavailable)?;
        let output = BufReader::new(child.stdout.take().ok_or(Error::BackendUnavailable)?);
        let mut process = Process {
            child,
            input,
            output,
        };
        let ready: Ready = serde_json::from_slice(&read_frame(&mut process.output)?)
            .map_err(|_| Error::BackendUnavailable)?;
        if ready.api_version != API_VERSION {
            return Err(Error::Unsupported);
        }
        Request::new(&ready.binary_id, crate::Operation::Info {}).validate()?;
        Ok(Self {
            process: Mutex::new(process),
            binary_id: ready.binary_id,
        })
    }
    pub fn binary_id(&self) -> &str {
        &self.binary_id
    }
    pub fn into_binary(self) -> RemoteImage {
        let id = self.binary_id.clone();
        Client::new(Arc::new(self)).binary(id)
    }
}
impl Backend for HeadlessClient {
    fn call(&self, request: Request) -> Result<Value> {
        request.validate()?;
        if request.binary_id != self.binary_id {
            return Err(Error::PermissionDenied);
        }
        let mut process = self.process.lock().map_err(|_| Error::BackendUnavailable)?;
        let bytes = serde_json::to_vec(&request).map_err(|_| Error::InvalidRequest)?;
        process
            .input
            .write_all(&bytes)
            .and_then(|_| process.input.write_all(b"\n"))
            .and_then(|_| process.input.flush())
            .map_err(|_| Error::BackendUnavailable)?;
        serde_json::from_slice(&read_frame(&mut process.output)?)
            .map_err(|_| Error::BackendUnavailable)?
    }
}

fn read_frame(reader: &mut impl BufRead) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_FRAME_BYTES as u64 + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| Error::BackendUnavailable)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::LimitExceeded);
    }
    if bytes.last() != Some(&b'\n') {
        return Err(Error::BackendUnavailable);
    }
    Ok(bytes)
}

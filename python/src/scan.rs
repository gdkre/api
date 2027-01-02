//! File-backed section scanning with overlap across read chunks.

use pyo3::prelude::*;

use crate::backend::Backend;
use crate::model::{error, parse_va};

const CHUNK: usize = 256 * 1024;
const MAX_PATTERN: usize = 4096;
const SCAN_SIGNAL_INTERVAL: usize = 16;

pub(crate) fn parse_pattern(text: &str) -> PyResult<Vec<Option<u8>>> {
    let invalid = || {
        error(
            "invalid_pattern",
            "Expected 1–4096 space-separated hex bytes or ?? wildcards",
            None,
        )
    };
    let mut pattern = Vec::new();
    for token in text.split_ascii_whitespace() {
        if token.len() != 2 || pattern.len() == MAX_PATTERN {
            return Err(invalid());
        }
        pattern.push(if token == "??" {
            None
        } else {
            Some(u8::from_str_radix(token, 16).map_err(|_| invalid())?)
        });
    }
    if pattern.is_empty() {
        return Err(invalid());
    }
    Ok(pattern)
}

pub(crate) fn find_bytes(backend: &Backend, pattern: &[Option<u8>]) -> PyResult<Vec<u64>> {
    let checks: Vec<_> = pattern
        .iter()
        .enumerate()
        .filter_map(|(index, byte)| byte.map(|b| (index, b)))
        .collect();
    let mut found = Vec::new();
    let mut chunk_index = 0;
    for section in backend.rows("sections")? {
        let (Some(va), Some(size)) = (parse_va(&section["va"]), section["raw_size"].as_u64())
        else {
            continue;
        };
        let mut offset = 0;
        while size - offset >= pattern.len() as u64 {
            if chunk_index != 0 && chunk_index % SCAN_SIGNAL_INTERVAL == 0 {
                Python::attach(|py| py.check_signals())?;
            }
            chunk_index += 1;
            let address = va
                .checked_add(offset)
                .ok_or_else(|| error("invalid_image", "Section address overflows", None))?;
            let length = (size - offset).min((CHUNK + pattern.len() - 1) as u64) as usize;
            let bytes = backend.read(&format!("{address:#x}"), length)?;
            for (index, window) in bytes.windows(pattern.len()).enumerate() {
                if checks.iter().all(|&(i, b)| window[i] == b) {
                    found.push(
                        address.checked_add(index as u64).ok_or_else(|| {
                            error("invalid_image", "Match address overflows", None)
                        })?,
                    );
                }
            }
            offset += (length - pattern.len() + 1) as u64;
        }
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

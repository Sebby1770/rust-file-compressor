//! Progress callback helpers (human bars live in the CLI; JSON lines live here).

use std::io::{Read, Write};

use anyhow::Result;
use serde::Serialize;

/// Optional progress callback: `(bytes_processed, total_hint)`.
/// `total_hint` may be 0 when unknown.
pub type ProgressFn<'a> = dyn Fn(u64, u64) + 'a;

#[derive(Serialize)]
struct ProgressEvent {
    event: &'static str,
    bytes: u64,
    total: u64,
}

/// Write a single JSON progress line to stderr.
///
/// Format: `{"event":"progress","bytes":N,"total":M}`
pub fn emit_json_progress(bytes: u64, total: u64) {
    let event = ProgressEvent {
        event: "progress",
        bytes,
        total,
    };
    if let Ok(line) = serde_json::to_string(&event) {
        eprintln!("{line}");
    }
}

/// Build a progress callback that emits JSON lines to stderr.
pub fn json_progress_callback<'a>() -> Box<ProgressFn<'a>> {
    Box::new(emit_json_progress)
}

pub(crate) fn copy_with_progress(
    reader: &mut impl Read,
    writer: &mut impl Write,
    total_hint: u64,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let mut buf = [0_u8; 64 * 1024];
    let mut written = 0_u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        written += n as u64;
        if let Some(cb) = progress {
            cb(written, total_hint);
        }
    }
    Ok(written)
}

/// Invoke `progress` if present.
pub fn report(progress: Option<&ProgressFn<'_>>, done: u64, total: u64) {
    if let Some(cb) = progress {
        cb(done, total);
    }
}

//! Path sanitisation, exclude globs, hashing, and display helpers.

use std::{
    fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{bail, Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};

use crate::format::HASH_LEN;

/// Compute SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub(crate) fn serialize_path<S>(path: &Path, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&path.display().to_string())
}

pub(crate) fn serialize_hash<S>(
    hash: &[u8; HASH_LEN],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&hex::encode(hash))
}

/// Append a suffix to a path (e.g. `.rzst`).
pub fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Default output path when decompressing: strip `.rzst`, else append `.out`.
pub fn default_decompressed_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(stripped) = text.strip_suffix(".rzst") {
        PathBuf::from(stripped)
    } else {
        append_suffix(path, ".out")
    }
}

/// Strip the first `n` components from an archive path. Returns `None` if the
/// path becomes empty (entirely stripped).
pub fn strip_path_components(path: &str, n: u32) -> Option<String> {
    if n == 0 {
        return Some(path.to_string());
    }
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if (n as usize) >= parts.len() {
        return None;
    }
    Some(parts[n as usize..].join("/"))
}

/// Normalize a relative path for storage in the archive (forward slashes, no `..`).
pub fn normalize_archive_path(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(s) => {
                let s = s.to_string_lossy();
                if s.contains('/') || s.contains('\\') {
                    bail!("invalid path component in {}", path.display());
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir => bail!("path must not contain '..': {}", path.display()),
            Component::RootDir | Component::Prefix(_) => {
                bail!("path must be relative: {}", path.display())
            }
        }
    }
    if parts.is_empty() {
        bail!("empty relative path");
    }
    Ok(parts.join("/"))
}

/// Join `base` with an archive-relative path, rejecting traversal.
pub fn safe_join(base: &Path, archive_path: &str) -> Result<PathBuf> {
    if archive_path.is_empty() || archive_path.starts_with('/') || archive_path.starts_with('\\') {
        bail!("invalid archive path: {archive_path}");
    }
    let mut out = base.to_path_buf();
    for part in archive_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            bail!("path traversal rejected: {archive_path}");
        }
        if part.contains('\\') {
            bail!("invalid path component: {part}");
        }
        out.push(part);
    }
    let rel = out.strip_prefix(base).unwrap_or(&out);
    for c in rel.components() {
        if matches!(c, Component::ParentDir) {
            bail!("path traversal rejected: {archive_path}");
        }
    }
    Ok(out)
}

/// Build a [`GlobSet`] from exclude patterns. Patterns match against the relative
/// path using forward slashes, and also against the final path component.
pub fn build_exclude_set(patterns: &[String]) -> Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        let glob = Glob::new(p).with_context(|| format!("invalid exclude glob '{p}'"))?;
        builder.add(glob);
        if !p.contains('*') && !p.contains('?') && !p.contains('[') {
            let as_dir = format!("**/{p}/**");
            if let Ok(g) = Glob::new(&as_dir) {
                builder.add(g);
            }
            let as_file = format!("**/{p}");
            if let Ok(g) = Glob::new(&as_file) {
                builder.add(g);
            }
        }
    }
    Ok(Some(builder.build().context("building exclude glob set")?))
}

/// Whether a relative path (forward slashes) is excluded.
pub fn is_excluded(rel_path: &str, set: &Option<GlobSet>) -> bool {
    let Some(set) = set else {
        return false;
    };
    if set.is_match(rel_path) {
        return true;
    }
    if let Some(name) = rel_path.rsplit('/').next() {
        if set.is_match(name) {
            return true;
        }
    }
    false
}

/// Resolve worker thread count: `0` means available CPUs capped at 8.
pub fn resolve_threads(requested: u32) -> u32 {
    if requested > 0 {
        return requested;
    }

    std::thread::available_parallelism()
        .map(|count| count.get().min(8) as u32)
        .unwrap_or(1)
}

/// Format a duration in a human-readable form (`1.234s`, `2m 03s`, `1h 02m 03s`).
pub fn format_duration(d: Duration) -> String {
    let total_secs = d.as_secs_f64();
    if total_secs < 60.0 {
        if total_secs == 0.0 {
            return "0s".to_string();
        }
        if total_secs < 0.001 {
            return format!("{}µs", d.as_micros().max(1));
        }
        return format!("{total_secs:.3}s");
    }
    let total = d.as_secs();
    let hours = total / 3600;
    let mins = (total % 3600) / 60;
    let secs = total % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else {
        format!("{mins}m {secs:02}s")
    }
}

/// Human-readable byte size (binary units).
pub fn display_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut unit = 0;

    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

/// Compressed / original * 100.
pub fn ratio_percent(compressed: u64, original: u64) -> f64 {
    if original == 0 {
        0.0
    } else {
        compressed as f64 / original as f64 * 100.0
    }
}

/// Bytes per second given elapsed time.
pub fn bytes_per_second(bytes: u64, elapsed: Duration) -> u64 {
    let seconds = elapsed.as_secs_f64();
    if seconds == 0.0 {
        bytes
    } else {
        (bytes as f64 / seconds) as u64
    }
}

/// Whether `path` should be treated as stdin/stdout (`-`).
pub fn is_stdio_path(path: &Path) -> bool {
    path.as_os_str() == "-"
}

pub(crate) fn ensure_parent_dir(output: &Path) -> Result<()> {
    if let Some(parent) = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating output directory {}", parent.display()))?;
    }
    Ok(())
}

/// Unix mtime in seconds, if available.
pub fn file_mtime_unix(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Unix permission bits, if available.
pub fn file_mode_unix(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Restore a Unix mtime (seconds since epoch). `0` is treated as unset.
pub fn restore_mtime(path: &Path, mtime: u64) -> Result<()> {
    if mtime == 0 {
        return Ok(());
    }
    let ft = filetime::FileTime::from_unix_time(mtime as i64, 0);
    filetime::set_file_mtime(path, ft)
        .with_context(|| format!("restoring mtime on {}", path.display()))?;
    Ok(())
}

/// Restore Unix permission bits. `0` is treated as unset.
pub fn restore_mode(path: &Path, mode: u32) -> Result<()> {
    if mode == 0 {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("restoring mode on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Write `dest` via a sibling temp file then rename.
pub fn atomic_replace(temp: &Path, dest: &Path) -> Result<()> {
    match fs::rename(temp, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            if dest.exists() {
                fs::remove_file(dest)
                    .with_context(|| format!("removing existing {}", dest.display()))?;
            }
            match fs::rename(temp, dest) {
                Ok(()) => Ok(()),
                Err(_) => {
                    fs::copy(temp, dest).with_context(|| {
                        format!("copying {} -> {}", temp.display(), dest.display())
                    })?;
                    let _ = fs::remove_file(temp);
                    Ok(())
                }
            }
        }
    }
}

/// Sibling temp path used for in-place archive rewrites.
pub fn sibling_temp_path(dest: &Path) -> PathBuf {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.rzst".into());
    let tmp_name = format!(".{name}.tmp-{}", std::process::id());
    match dest.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

/// Refuse to overwrite `output` unless `force`.
pub fn check_overwrite(output: &Path, force: bool) -> Result<()> {
    if output.exists() && !force {
        bail!(
            "output already exists: {} (use --force to overwrite)",
            output.display()
        );
    }
    Ok(())
}

/// Sample up to `n` bytes from the start of a file.
pub fn sample_file_prefix(path: &Path, n: usize) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = vec![0_u8; n];
    let read = file
        .read(&mut buf)
        .with_context(|| format!("sampling {}", path.display()))?;
    buf.truncate(read);
    Ok(buf)
}

/// Copy all bytes from `reader` into `writer`.
pub fn copy_all(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<u64> {
    io::copy(reader, writer)
}

/// Current Unix time in seconds, or `None` if the clock is before the epoch.
pub fn unix_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Percent-decode a URL path segment / path. Rejects null bytes.
pub fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    bail!("invalid percent-encoding");
                }
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .context("invalid percent-encoding")?;
                let value = u8::from_str_radix(hex, 16).context("invalid percent-encoding")?;
                if value == 0 {
                    bail!("invalid encoded NUL in path");
                }
                out.push(value);
                i += 3;
            }
            0 => bail!("invalid NUL in path"),
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).context("path is not UTF-8")
}

/// Escape text for inclusion in HTML.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

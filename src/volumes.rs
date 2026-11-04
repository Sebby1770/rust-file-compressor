//! Split a file into numbered parts and join them back.
//!
//! Parts are raw byte slices with a small `RZCP` header. They are not
//! recompressed, so `join` restores the original bytes exactly, including an
//! `.rzst` archive that was split for transport.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::{sha256, HASH_LEN};

const PART_MAGIC: &[u8; 4] = b"RZCP";
const PART_VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 8 + HASH_LEN;
const MAX_PARTS: u32 = 10_000;

#[derive(Debug, Clone, Serialize)]
pub struct SplitStats {
    pub parts: u32,
    pub part_size: u64,
    pub total_bytes: u64,
    pub output_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct JoinStats {
    pub parts: u32,
    pub total_bytes: u64,
    pub output_path: PathBuf,
}

/// Split `data` into part blobs of at most `part_size` payload bytes.
pub fn split_bytes(data: &[u8], part_size: u64) -> Result<Vec<Vec<u8>>> {
    if part_size == 0 {
        bail!("part size must be at least 1 byte");
    }
    let whole = sha256(data);
    let total = data.len().div_ceil(part_size as usize).max(1) as u32;
    if total > MAX_PARTS {
        bail!("split would create {total} parts; the limit is {MAX_PARTS}");
    }
    let mut parts = Vec::with_capacity(total as usize);
    if data.is_empty() {
        parts.push(encode_part(0, 1, &[], &whole)?);
        return Ok(parts);
    }
    for (index, chunk) in data.chunks(part_size as usize).enumerate() {
        parts.push(encode_part(index as u32, total, chunk, &whole)?);
    }
    Ok(parts)
}

/// Join part blobs produced by [`split_bytes`].
pub fn join_bytes(parts: &[Vec<u8>]) -> Result<Vec<u8>> {
    if parts.is_empty() {
        bail!("no parts to join");
    }
    let mut decoded = Vec::with_capacity(parts.len());
    for part in parts {
        decoded.push(decode_part(part)?);
    }
    decoded.sort_by_key(|part| part.index);
    let total = decoded[0].total;
    let checksum = decoded[0].checksum;
    if decoded.len() as u32 != total {
        bail!("expected {total} parts, found {}", decoded.len());
    }
    let mut output = Vec::new();
    for (expected, part) in decoded.iter().enumerate() {
        if part.index != expected as u32 {
            bail!("missing part {expected}");
        }
        if part.total != total || part.checksum != checksum {
            bail!("part {} does not belong to this set", part.index);
        }
        output.extend_from_slice(&part.payload);
    }
    let actual = sha256(&output);
    if actual != checksum {
        bail!(
            "joined bytes do not match the part checksum (expected {}, got {})",
            hex::encode(checksum),
            hex::encode(actual)
        );
    }
    Ok(output)
}

/// Write parts of `input` into `output_dir`.
pub fn split_file(
    input: &Path,
    part_size: u64,
    output_dir: &Path,
    force: bool,
) -> Result<SplitStats> {
    let data = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let parts = split_bytes(&data, part_size)?;
    fs::create_dir_all(output_dir).with_context(|| format!("creating {}", output_dir.display()))?;
    let stem = input
        .file_name()
        .and_then(|name| name.to_str())
        .context("input file name is not valid UTF-8")?;
    for (index, part) in parts.iter().enumerate() {
        let path = output_dir.join(format!("{stem}.part{index:03}"));
        if path.exists() && !force {
            bail!(
                "output already exists: {} (use --force to overwrite)",
                path.display()
            );
        }
        fs::write(&path, part).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(SplitStats {
        parts: parts.len() as u32,
        part_size,
        total_bytes: data.len() as u64,
        output_dir: output_dir.to_path_buf(),
    })
}

/// Join a directory of parts, or the sibling set of one `.partNNN` file.
pub fn join_parts(input: &Path, output: &Path, force: bool) -> Result<JoinStats> {
    if output.exists() && !force {
        bail!(
            "output already exists: {} (use --force to overwrite)",
            output.display()
        );
    }
    let paths = part_paths(input)?;
    let mut blobs = Vec::with_capacity(paths.len());
    for path in &paths {
        blobs.push(fs::read(path).with_context(|| format!("reading {}", path.display()))?);
    }
    let data = join_bytes(&blobs)?;
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
    }
    let mut file =
        File::create(output).with_context(|| format!("creating {}", output.display()))?;
    file.write_all(&data)?;
    Ok(JoinStats {
        parts: paths.len() as u32,
        total_bytes: data.len() as u64,
        output_path: output.to_path_buf(),
    })
}

struct DecodedPart {
    index: u32,
    total: u32,
    checksum: [u8; HASH_LEN],
    payload: Vec<u8>,
}

fn encode_part(
    index: u32,
    total: u32,
    payload: &[u8],
    checksum: &[u8; HASH_LEN],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(PART_MAGIC);
    out.push(PART_VERSION);
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(checksum);
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_part(bytes: &[u8]) -> Result<DecodedPart> {
    if bytes.len() < HEADER_LEN || &bytes[..4] != PART_MAGIC {
        bail!("not an rzc part (expected RZCP header)");
    }
    if bytes[4] != PART_VERSION {
        bail!("unsupported part version {}", bytes[4]);
    }
    let index = u32::from_le_bytes(bytes[5..9].try_into().unwrap());
    let total = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
    let payload_len = u64::from_le_bytes(bytes[13..21].try_into().unwrap()) as usize;
    let mut checksum = [0_u8; HASH_LEN];
    checksum.copy_from_slice(&bytes[21..21 + HASH_LEN]);
    let payload = &bytes[HEADER_LEN..];
    if payload.len() != payload_len {
        bail!(
            "part {index} declares {payload_len} bytes but contains {}",
            payload.len()
        );
    }
    if total == 0 || index >= total {
        bail!("part {index} is outside a set of {total}");
    }
    Ok(DecodedPart {
        index,
        total,
        checksum,
        payload: payload.to_vec(),
    })
}

fn part_paths(input: &Path) -> Result<Vec<PathBuf>> {
    if input.is_dir() {
        let mut paths: Vec<PathBuf> = fs::read_dir(input)
            .with_context(|| format!("reading {}", input.display()))?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.retain(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(".part"))
        });
        paths.sort();
        if paths.is_empty() {
            bail!("no .part files in {}", input.display());
        }
        return Ok(paths);
    }

    let name = input
        .file_name()
        .and_then(|name| name.to_str())
        .context("part file name is not valid UTF-8")?;
    let prefix = name
        .rsplit_once(".part")
        .map(|(prefix, _)| prefix)
        .context("expected a .partNNN file or a directory of parts")?;
    let parent = input.parent().unwrap_or_else(|| Path::new("."));
    let mut paths: Vec<PathBuf> = fs::read_dir(parent)
        .with_context(|| format!("reading {}", parent.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|path| {
        path.file_name()
            .and_then(|file_name| file_name.to_str())
            .is_some_and(|file_name| file_name.starts_with(prefix) && file_name.contains(".part"))
    });
    paths.sort();
    if paths.is_empty() {
        bail!("no sibling parts for {}", input.display());
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn split_join_restores_bytes_and_rejects_a_truncated_set() {
        let data = b"abcdefghijklmnopqrstuvwxyz".repeat(20);
        let parts = split_bytes(&data, 50).unwrap();
        assert!(parts.len() > 1);
        assert_eq!(join_bytes(&parts).unwrap(), data);
        let err = join_bytes(&parts[..parts.len() - 1]).unwrap_err();
        assert!(err.to_string().contains("expected"));
    }

    #[test]
    fn file_round_trip() {
        let temp = tempdir().unwrap();
        let input = temp.path().join("notes.txt");
        let parts = temp.path().join("parts");
        let output = temp.path().join("notes-restored.txt");
        let data = b"volume payload ".repeat(30);
        fs::write(&input, &data).unwrap();
        let stats = split_file(&input, 64, &parts, false).unwrap();
        assert!(stats.parts > 1);
        let joined = join_parts(&parts, &output, false).unwrap();
        assert_eq!(joined.total_bytes, data.len() as u64);
        assert_eq!(fs::read(output).unwrap(), data);
    }
}

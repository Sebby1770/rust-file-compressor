//! Binary deltas between two versions of a file.
//!
//! `build_delta` emits an `RZD1` instruction stream. `write_delta_archive`
//! stores that stream in a normal v2 `.rzst` container. `patch` decompresses
//! it and applies the instructions to the base file. Decompressing a delta
//! archive directly yields the instruction stream, not the new file.

use std::collections::HashMap;
use std::io::{Read, Write};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::{compress_bytes, decompress_reader, sha256, HASH_LEN};

const DELTA_MAGIC: &[u8; 4] = b"RZD1";
const DELTA_VERSION: u8 = 1;
const MAX_DELTA_INPUT: usize = 32 * 1024 * 1024;
const MIN_MATCH: usize = 16;

/// Build an uncompressed delta from `old` to `new`.
pub fn build_delta(old: &[u8], new: &[u8]) -> Result<Vec<u8>> {
    ensure_delta_size(old, "base")?;
    ensure_delta_size(new, "target")?;

    let index = index_base(old);
    let mut body = Vec::new();
    let mut ops: u32 = 0;
    let mut cursor = 0;
    while cursor < new.len() {
        if let Some((offset, len)) = find_match(old, new, cursor, &index) {
            body.push(1);
            body.extend_from_slice(&(offset as u64).to_le_bytes());
            body.extend_from_slice(&(len as u32).to_le_bytes());
            cursor += len;
        } else {
            let start = cursor;
            cursor += 1;
            while cursor < new.len() && cursor - start < 65_535 {
                if find_match(old, new, cursor, &index).is_some() {
                    break;
                }
                cursor += 1;
            }
            let literal = &new[start..cursor];
            body.push(0);
            body.extend_from_slice(&(literal.len() as u32).to_le_bytes());
            body.extend_from_slice(literal);
        }
        ops = ops.checked_add(1).context("too many delta operations")?;
    }

    let mut out = Vec::with_capacity(4 + 1 + 8 + HASH_LEN + HASH_LEN + 4 + body.len());
    out.extend_from_slice(DELTA_MAGIC);
    out.push(DELTA_VERSION);
    out.extend_from_slice(&(new.len() as u64).to_le_bytes());
    out.extend_from_slice(&sha256(new));
    out.extend_from_slice(&sha256(old));
    out.extend_from_slice(&ops.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Apply an `RZD1` delta to `old` and return the reconstructed bytes.
pub fn apply_delta(old: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    ensure_delta_size(old, "base")?;
    if delta.len() < 4 + 1 + 8 + HASH_LEN + HASH_LEN + 4 {
        bail!("delta stream is truncated");
    }
    if &delta[..4] != DELTA_MAGIC {
        bail!("invalid delta magic; this is not an rzc delta stream");
    }
    if delta[4] != DELTA_VERSION {
        bail!("unsupported delta version {}", delta[4]);
    }

    let new_len = u64::from_le_bytes(delta[5..13].try_into().unwrap()) as usize;
    if new_len > MAX_DELTA_INPUT {
        bail!("delta target is larger than the {MAX_DELTA_INPUT} byte limit");
    }
    let expected_new: [u8; HASH_LEN] = delta[13..13 + HASH_LEN].try_into().unwrap();
    let expected_old: [u8; HASH_LEN] = delta[13 + HASH_LEN..13 + HASH_LEN * 2].try_into().unwrap();
    let actual_old = sha256(old);
    if actual_old != expected_old {
        bail!(
            "base file does not match this delta (expected sha256 {}, got {})",
            hex::encode(expected_old),
            hex::encode(actual_old)
        );
    }

    let ops = u32::from_le_bytes(
        delta[13 + HASH_LEN * 2..13 + HASH_LEN * 2 + 4]
            .try_into()
            .unwrap(),
    );
    let mut cursor = 13 + HASH_LEN * 2 + 4;
    let mut output = Vec::with_capacity(new_len);
    for _ in 0..ops {
        let tag = *delta
            .get(cursor)
            .context("delta ended inside an operation")?;
        cursor += 1;
        if tag == 0 {
            if cursor + 4 > delta.len() {
                bail!("truncated literal header");
            }
            let len = u32::from_le_bytes(delta[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            let end = cursor + len;
            if end > delta.len() {
                bail!("truncated literal payload");
            }
            output.extend_from_slice(&delta[cursor..end]);
            cursor = end;
        } else if tag == 1 {
            if cursor + 12 > delta.len() {
                bail!("truncated copy operation");
            }
            let offset = u64::from_le_bytes(delta[cursor..cursor + 8].try_into().unwrap()) as usize;
            let len =
                u32::from_le_bytes(delta[cursor + 8..cursor + 12].try_into().unwrap()) as usize;
            cursor += 12;
            let end = offset + len;
            if end > old.len() {
                bail!("copy operation points outside the base file");
            }
            output.extend_from_slice(&old[offset..end]);
        } else {
            bail!("unknown delta operation {tag}");
        }
    }
    if cursor != delta.len() {
        bail!("delta stream has trailing bytes");
    }
    if output.len() != new_len {
        bail!(
            "delta reconstructed {0} bytes, header promised {new_len}",
            output.len()
        );
    }
    let actual_new: [u8; HASH_LEN] = Sha256::digest(&output).into();
    if actual_new != expected_new {
        bail!("delta output checksum does not match the target file");
    }
    Ok(output)
}

/// Compress `new` as a delta against `old` into a v2 `.rzst` stream.
pub fn write_delta_archive(old: &[u8], new: &[u8], writer: impl Write, level: i32) -> Result<u64> {
    let delta = build_delta(old, new)?;
    compress_bytes(&delta, writer, level, 1, None)
}

/// Read a delta archive and apply it to `old`.
pub fn read_delta_archive(old: &[u8], reader: impl Read) -> Result<Vec<u8>> {
    let mut delta = Vec::new();
    decompress_reader(reader, &mut delta, None)?;
    apply_delta(old, &delta)
}

fn ensure_delta_size(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.len() > MAX_DELTA_INPUT {
        bail!("{label} file is larger than the {MAX_DELTA_INPUT} byte delta limit");
    }
    Ok(())
}

fn index_base(old: &[u8]) -> HashMap<[u8; 8], Vec<u32>> {
    let mut index = HashMap::<[u8; 8], Vec<u32>>::new();
    if old.len() < 8 {
        return index;
    }
    let stride = if old.len() <= 1_048_576 { 4 } else { 32 };
    let mut offset = 0;
    while offset + 8 <= old.len() {
        let mut key = [0_u8; 8];
        key.copy_from_slice(&old[offset..offset + 8]);
        let bucket = index.entry(key).or_default();
        if bucket.len() < 8 {
            bucket.push(offset as u32);
        }
        offset += stride;
    }
    index
}

fn find_match(
    old: &[u8],
    new: &[u8],
    at: usize,
    index: &HashMap<[u8; 8], Vec<u32>>,
) -> Option<(usize, usize)> {
    if at + MIN_MATCH > new.len() || at + 8 > new.len() {
        return None;
    }
    let mut key = [0_u8; 8];
    key.copy_from_slice(&new[at..at + 8]);
    let candidates = index.get(&key)?;
    let mut best: Option<(usize, usize)> = None;
    for &start in candidates {
        let start = start as usize;
        let mut length = 0;
        while at + length < new.len()
            && start + length < old.len()
            && new[at + length] == old[start + length]
        {
            length += 1;
        }
        if length >= MIN_MATCH && best.map(|(_, best_len)| length > best_len).unwrap_or(true) {
            best = Some((start, length));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn append_round_trips_and_is_smaller_than_the_target() {
        let old = b"alpha beta gamma delta ".repeat(64);
        let mut new = old.clone();
        new.extend_from_slice(b"and a short tail");
        let delta = build_delta(&old, &new).unwrap();
        let restored = apply_delta(&old, &delta).unwrap();
        assert_eq!(restored, new);
        assert!(delta.len() < new.len() / 2);
    }

    #[test]
    fn archive_round_trip() {
        let old = b"version one of the document\n".repeat(32);
        let new = b"version two of the document\n".repeat(32);
        let mut archive = Vec::new();
        write_delta_archive(&old, &new, &mut archive, 3).unwrap();
        let restored = read_delta_archive(&old, Cursor::new(archive)).unwrap();
        assert_eq!(restored, new);
    }

    #[test]
    fn wrong_base_is_rejected() {
        let old = b"0123456789abcdef".repeat(4);
        let new = old.clone();
        let delta = build_delta(&old, &new).unwrap();
        let err = apply_delta(b"different base file!!", &delta).unwrap_err();
        assert!(err.to_string().contains("base file does not match"));
    }
}

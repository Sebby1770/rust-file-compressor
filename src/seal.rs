//! Integrity sidecars: SHA-256 (`.rzst.sha256`) and optional BLAKE3 (`.rzst.blake3`).

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::chunk::blake3_hash;
use crate::format::HASH_LEN;
use crate::util::{serialize_path, sha256};

/// Result of writing or verifying an integrity sidecar.
#[derive(Debug, Clone, Serialize)]
pub struct SealInfo {
    #[serde(serialize_with = "serialize_path")]
    pub archive: PathBuf,
    #[serde(serialize_with = "serialize_path")]
    pub sidecar: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// Sidecar path for `seal` / `check`: `<archive>.sha256`.
pub fn seal_sidecar_path(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_os_string();
    s.push(".sha256");
    PathBuf::from(s)
}

/// Sidecar path for BLAKE3: `<archive>.blake3`.
pub fn blake3_sidecar_path(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_os_string();
    s.push(".blake3");
    PathBuf::from(s)
}

fn write_sidecar(archive: &Path, sidecar: &Path, hex_digest: &str) -> Result<()> {
    let file_name = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| archive.display().to_string());
    let contents = format!("{hex_digest}  {file_name}\n");
    fs::write(sidecar, contents.as_bytes())
        .with_context(|| format!("writing sidecar {}", sidecar.display()))?;
    Ok(())
}

/// Hash an archive file and write a password-less integrity sidecar (`.rzst.sha256`).
pub fn seal_archive(path: &Path) -> Result<SealInfo> {
    seal_archive_with(path, false)
}

/// Hash an archive and write `.sha256` or `.blake3`.
pub fn seal_archive_with(path: &Path, blake3: bool) -> Result<SealInfo> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    if blake3 {
        let digest = hex::encode(blake3_hash(&data));
        let sidecar = blake3_sidecar_path(path);
        write_sidecar(path, &sidecar, &digest)?;
        Ok(SealInfo {
            archive: path.to_path_buf(),
            sidecar,
            sha256: digest,
            bytes: data.len() as u64,
            algorithm: Some("blake3".into()),
        })
    } else {
        let digest = hex::encode(sha256(&data));
        let sidecar = seal_sidecar_path(path);
        write_sidecar(path, &sidecar, &digest)?;
        Ok(SealInfo {
            archive: path.to_path_buf(),
            sidecar,
            sha256: digest,
            bytes: data.len() as u64,
            algorithm: Some("sha256".into()),
        })
    }
}

/// Verify an archive against its `.sha256` or `.blake3` sidecar.
pub fn check_seal(path: &Path) -> Result<SealInfo> {
    let sha_side = seal_sidecar_path(path);
    let b3_side = blake3_sidecar_path(path);
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;

    if sha_side.exists() {
        let text = fs::read_to_string(&sha_side)
            .with_context(|| format!("reading sidecar {}", sha_side.display()))?;
        let expected_hex = parse_sidecar_hash(&text)?;
        let actual = hex::encode(sha256(&data));
        if actual != expected_hex {
            bail!(
                "seal check failed for {}: expected {expected_hex}, got {actual}",
                path.display()
            );
        }
        if b3_side.exists() {
            let text = fs::read_to_string(&b3_side)
                .with_context(|| format!("reading sidecar {}", b3_side.display()))?;
            let expected_b3 = parse_sidecar_hash(&text)?;
            let actual_b3 = hex::encode(blake3_hash(&data));
            if actual_b3 != expected_b3 {
                bail!(
                    "blake3 seal check failed for {}: expected {expected_b3}, got {actual_b3}",
                    path.display()
                );
            }
        }
        return Ok(SealInfo {
            archive: path.to_path_buf(),
            sidecar: sha_side,
            sha256: actual,
            bytes: data.len() as u64,
            algorithm: Some("sha256".into()),
        });
    }

    if b3_side.exists() {
        let text = fs::read_to_string(&b3_side)
            .with_context(|| format!("reading sidecar {}", b3_side.display()))?;
        let expected_hex = parse_sidecar_hash(&text)?;
        let actual = hex::encode(blake3_hash(&data));
        if actual != expected_hex {
            bail!(
                "seal check failed for {}: expected {expected_hex}, got {actual}",
                path.display()
            );
        }
        return Ok(SealInfo {
            archive: path.to_path_buf(),
            sidecar: b3_side,
            sha256: actual,
            bytes: data.len() as u64,
            algorithm: Some("blake3".into()),
        });
    }

    bail!(
        "no seal sidecar found: {} or {} (run `rzc seal` first)",
        sha_side.display(),
        b3_side.display()
    );
}

fn parse_sidecar_hash(text: &str) -> Result<String> {
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .context("seal sidecar is empty")?;
    let hex_part = line
        .split_whitespace()
        .next()
        .context("seal sidecar has no hash")?;
    if hex_part.len() != HASH_LEN * 2 || !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("seal sidecar hash is not a valid 64-char hex digest");
    }
    Ok(hex_part.to_ascii_lowercase())
}

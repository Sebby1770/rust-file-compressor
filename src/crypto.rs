//! Authenticated encryption for `.rzst` containers (format v5).
//!
//! Ciphertext is AES-256-GCM of the **entire v2 container** (magic through zstd
//! frame). The 16-byte GCM tag is appended to the ciphertext by `aes-gcm`.
//! Decrypting a v5 file yields a standard v2 archive.
//!
//! Key derivation is Argon2id. Default parameters are deliberately light so
//! tests and interactive use stay fast: **m = 4096 KiB, t = 2, p = 1**.
//! Production deployments that can afford it should raise `m_cost`.

use std::{
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::Path,
};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;

use crate::format::{peek_version, MAGIC, VERSION, VERSION_V1, VERSION_V5};
use crate::util::{check_overwrite, ensure_parent_dir, serialize_path};

/// Argon2id KDF identifier stored in the v5 header.
pub const KDF_ARGON2ID: u8 = 1;

/// Default Argon2id memory cost in KiB (4 MiB).
pub const DEFAULT_M_COST: u32 = 4096;
/// Default Argon2id time cost (iterations).
pub const DEFAULT_T_COST: u32 = 2;
/// Default Argon2id parallelism.
pub const DEFAULT_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const GCM_TAG_LEN: usize = 16;

/// Argon2id parameters used when wrapping a v2 container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EncryptParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for EncryptParams {
    fn default() -> Self {
        Self {
            m_cost: DEFAULT_M_COST,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
        }
    }
}

/// Public view of v5 encryption metadata (no secrets).
#[derive(Debug, Clone, Serialize)]
pub struct EncryptionInfo {
    pub kdf: &'static str,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub ciphertext_len: u64,
}

/// Parsed v5 header (everything before the ciphertext).
#[derive(Debug, Clone)]
pub struct EncryptedHeader {
    pub kdf_id: u8,
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub inner_len: u64,
}

impl EncryptedHeader {
    pub fn encoded_len() -> usize {
        4 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN + 8
    }

    pub fn info(&self) -> EncryptionInfo {
        EncryptionInfo {
            kdf: "argon2id",
            m_cost: self.m_cost,
            t_cost: self.t_cost,
            p_cost: self.p_cost,
            ciphertext_len: self.inner_len,
        }
    }
}

/// Result of wrapping or unwrapping a container.
#[derive(Debug, Clone, Serialize)]
pub struct CryptoStats {
    pub input_bytes: u64,
    pub output_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: std::path::PathBuf,
}

/// Read password bytes from `--password-env` and/or `--password-file`.
///
/// The password value is never included in error messages.
pub fn load_password(password_env: Option<&str>, password_file: Option<&Path>) -> Result<Vec<u8>> {
    match (password_env, password_file) {
        (Some(_), Some(_)) => {
            bail!("use only one of --password-env or --password-file")
        }
        (None, None) => {
            bail!("encrypted archive requires --password-env or --password-file")
        }
        (Some(var), None) => {
            let value = std::env::var(var).with_context(|| {
                format!("environment variable {var} is not set (needed for --password-env)")
            })?;
            if value.is_empty() {
                bail!("password environment variable {var} is empty");
            }
            Ok(value.into_bytes())
        }
        (None, Some(path)) => {
            let mut text = fs::read_to_string(path)
                .with_context(|| format!("reading password file {}", path.display()))?;
            if text.ends_with('\n') {
                text.pop();
                if text.ends_with('\r') {
                    text.pop();
                }
            }
            if text.is_empty() {
                bail!("password file {} is empty", path.display());
            }
            Ok(text.into_bytes())
        }
    }
}

fn derive_key(password: &[u8], salt: &[u8], params: &EncryptParams) -> Result<[u8; KEY_LEN]> {
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|err| anyhow::anyhow!("invalid argon2id parameters: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = [0_u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|err| anyhow::anyhow!("argon2id key derivation failed: {err}"))?;
    Ok(key)
}

fn aes_encrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encryption failed"))
}

fn aes_decrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| {
            anyhow::anyhow!(
                "incorrect password or corrupted ciphertext (authenticated decryption failed)"
            )
        })
}

fn write_v5_header(writer: &mut impl Write, header: &EncryptedHeader) -> Result<()> {
    writer.write_all(MAGIC)?;
    writer.write_all(&[VERSION_V5])?;
    writer.write_all(&[header.kdf_id])?;
    writer.write_all(&header.m_cost.to_le_bytes())?;
    writer.write_all(&header.t_cost.to_le_bytes())?;
    writer.write_all(&header.p_cost.to_le_bytes())?;
    writer.write_all(&header.salt)?;
    writer.write_all(&header.nonce)?;
    writer.write_all(&header.inner_len.to_le_bytes())?;
    Ok(())
}

/// Parse a v5 header from `reader`. Leaves the cursor at the ciphertext.
pub fn read_v5_header(reader: &mut impl Read) -> Result<EncryptedHeader> {
    let mut magic = [0_u8; 4];
    reader
        .read_exact(&mut magic)
        .context("reading compressor magic")?;
    if &magic != MAGIC {
        bail!("invalid file magic; this is not an rzc .rzst file");
    }
    let mut version = [0_u8; 1];
    reader
        .read_exact(&mut version)
        .context("reading container version")?;
    if version[0] != VERSION_V5 {
        bail!(
            "expected encrypted archive version {VERSION_V5}, got {}",
            version[0]
        );
    }
    let mut kdf_id = [0_u8; 1];
    reader.read_exact(&mut kdf_id).context("reading kdf id")?;
    if kdf_id[0] != KDF_ARGON2ID {
        bail!(
            "unsupported kdf id {}; expected {KDF_ARGON2ID} (argon2id)",
            kdf_id[0]
        );
    }
    let mut m_cost = [0_u8; 4];
    reader.read_exact(&mut m_cost).context("reading m_cost")?;
    let mut t_cost = [0_u8; 4];
    reader.read_exact(&mut t_cost).context("reading t_cost")?;
    let mut p_cost = [0_u8; 4];
    reader.read_exact(&mut p_cost).context("reading p_cost")?;
    let mut salt = [0_u8; SALT_LEN];
    reader.read_exact(&mut salt).context("reading salt")?;
    let mut nonce = [0_u8; NONCE_LEN];
    reader.read_exact(&mut nonce).context("reading nonce")?;
    let mut inner_len = [0_u8; 8];
    reader
        .read_exact(&mut inner_len)
        .context("reading ciphertext length")?;
    Ok(EncryptedHeader {
        kdf_id: kdf_id[0],
        m_cost: u32::from_le_bytes(m_cost),
        t_cost: u32::from_le_bytes(t_cost),
        p_cost: u32::from_le_bytes(p_cost),
        salt,
        nonce,
        inner_len: u64::from_le_bytes(inner_len),
    })
}

/// Inspect v5 metadata without decrypting.
pub fn inspect_encrypted(path: &Path) -> Result<(EncryptedHeader, u64)> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let size = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let mut reader = std::io::BufReader::new(file);
    let header = read_v5_header(&mut reader)?;
    Ok((header, size))
}

/// Wrap `plaintext` (a complete v2 container) in a v5 file.
pub fn encrypt_bytes(plaintext: &[u8], password: &[u8], params: &EncryptParams) -> Result<Vec<u8>> {
    if password.is_empty() {
        bail!("password must not be empty");
    }
    let mut salt = [0_u8; SALT_LEN];
    let mut nonce = [0_u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(password, &salt, params)?;
    let ciphertext = aes_encrypt(&key, &nonce, plaintext)?;
    let header = EncryptedHeader {
        kdf_id: KDF_ARGON2ID,
        m_cost: params.m_cost,
        t_cost: params.t_cost,
        p_cost: params.p_cost,
        salt,
        nonce,
        inner_len: ciphertext.len() as u64,
    };
    let mut out = Vec::with_capacity(EncryptedHeader::encoded_len() + ciphertext.len());
    write_v5_header(&mut out, &header)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a complete v5 container, returning the inner v2 bytes.
pub fn decrypt_bytes(data: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    if data.len() < EncryptedHeader::encoded_len() + GCM_TAG_LEN {
        bail!("truncated encrypted archive");
    }
    let mut cursor = std::io::Cursor::new(data);
    let header = read_v5_header(&mut cursor)?;
    if header.inner_len < GCM_TAG_LEN as u64 {
        bail!("encrypted archive ciphertext is too short");
    }
    let pos = cursor.position() as usize;
    let remaining = data.len().saturating_sub(pos);
    if remaining as u64 != header.inner_len {
        bail!(
            "encrypted archive declares {} ciphertext bytes but {} remain",
            header.inner_len,
            remaining
        );
    }
    let ciphertext = &data[pos..];
    let params = EncryptParams {
        m_cost: header.m_cost,
        t_cost: header.t_cost,
        p_cost: header.p_cost,
    };
    let key = derive_key(password, &header.salt, &params)?;
    aes_decrypt(&key, &header.nonce, ciphertext)
}

/// Encrypt an existing v1/v2 `.rzst` into a v5 file.
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    password: &[u8],
    params: &EncryptParams,
    force: bool,
) -> Result<CryptoStats> {
    check_overwrite(output, force)?;
    let version = peek_version(input)?;
    if version != VERSION && version != VERSION_V1 {
        bail!("encrypt_file wraps a single-file v1/v2 container (got version {version})");
    }
    let plaintext = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let encrypted = encrypt_bytes(&plaintext, password, params)?;
    ensure_parent_dir(output)?;
    fs::write(output, &encrypted).with_context(|| format!("writing {}", output.display()))?;
    Ok(CryptoStats {
        input_bytes: plaintext.len() as u64,
        output_bytes: encrypted.len() as u64,
        output_path: output.to_path_buf(),
    })
}

/// Decrypt a v5 file to a v2 `.rzst` (inner container, still compressed).
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    password: &[u8],
    force: bool,
) -> Result<CryptoStats> {
    check_overwrite(output, force)?;
    let data = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let inner = decrypt_bytes(&data, password)?;
    ensure_parent_dir(output)?;
    let writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating {}", output.display()))?,
    );
    let mut writer = writer;
    writer
        .write_all(&inner)
        .with_context(|| format!("writing {}", output.display()))?;
    writer.flush()?;
    Ok(CryptoStats {
        input_bytes: data.len() as u64,
        output_bytes: inner.len() as u64,
        output_path: output.to_path_buf(),
    })
}

/// If `data` is v5, decrypt it; otherwise return it unchanged.
pub fn maybe_decrypt_container(data: Vec<u8>, password: Option<&[u8]>) -> Result<Vec<u8>> {
    if data.len() >= 5 && data.starts_with(MAGIC) && data[4] == VERSION_V5 {
        let password = password.ok_or_else(|| {
            anyhow::anyhow!(
                "this is an encrypted archive (v5); pass --password-env or --password-file"
            )
        })?;
        decrypt_bytes(&data, password)
    } else {
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() -> Result<()> {
        let inner = b"RZC1not-really-but-opaque-payload-bytes";
        let password = b"correct horse battery staple";
        let wrapped = encrypt_bytes(inner, password, &EncryptParams::default())?;
        assert_eq!(wrapped[4], VERSION_V5);
        let out = decrypt_bytes(&wrapped, password)?;
        assert_eq!(out, inner);
        Ok(())
    }

    #[test]
    fn wrong_password_fails() -> Result<()> {
        let inner = b"RZC1payload";
        let wrapped = encrypt_bytes(inner, b"alpha", &EncryptParams::default())?;
        let err = decrypt_bytes(&wrapped, b"beta").expect_err("wrong password");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("incorrect password"),
            "unexpected error: {msg}"
        );
        Ok(())
    }
}

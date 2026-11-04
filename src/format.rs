//! On-disk codecs for RZC1 containers: v1/v2 single-file, v3 pack, v4 streaming pack, v6 store.

use std::io::{self, Read, Write};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::progress::ProgressFn;
use crate::util::serialize_hash;

/// Container magic bytes. Kept as `RZC1` across format versions.
pub const MAGIC: &[u8; 4] = b"RZC1";

/// Single-file container version (includes SHA-256 of original payload).
pub const VERSION: u8 = 2;

/// Legacy single-file container version without a checksum.
pub const VERSION_V1: u8 = 1;

/// Multi-file pack archive version.
pub const VERSION_V3: u8 = 3;

/// Streaming (append-friendly) pack archive version.
pub const VERSION_V4: u8 = 4;

/// Authenticated-encrypted single-file container (AES-256-GCM of a v2 archive).
pub const VERSION_V5: u8 = 5;

/// Single-file container that can store the payload uncompressed.
///
/// v4 is the streaming pack, so the store method lives in v6.
pub const VERSION_V6: u8 = 6;

/// v6 payload is a zstd frame.
pub const METHOD_ZSTD: u8 = 0;

/// v6 payload is the original bytes.
pub const METHOD_STORE: u8 = 1;

/// Length of the SHA-256 digest stored in v2/v3/v4.
pub const HASH_LEN: usize = 32;

/// Maximum archive-relative path length (bytes).
pub const MAX_PATH_LEN: usize = 16 * 1024;

/// Safety cap on v4 member count (v3 is bounded by the declared file_count).
pub const MAX_PACK_MEMBERS: u32 = 1_048_576;

/// Parsed single-file `.rzst` header (v1/v2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Header {
    /// Container version (`1` or `2`).
    pub version: u8,
    /// zstd compression level used at compress time.
    pub level: i32,
    /// Original uncompressed payload size in bytes.
    pub original_len: u64,
    /// SHA-256 of the original payload when `version >= 2`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<[u8; HASH_LEN]>,
    /// Payload method for v6 (`0` zstd, `1` store). Absent on v1/v2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<u8>,
}

impl Header {
    /// Byte length of this header on disk.
    pub fn encoded_len(&self) -> usize {
        let mut len = 4 + 1 + 4 + 8;
        if self.checksum.is_some() {
            len += HASH_LEN;
        }
        if self.method.is_some() {
            len += 1;
        }
        len
    }

    /// Whether this header carries a SHA-256 checksum.
    pub fn has_checksum(&self) -> bool {
        self.checksum.is_some()
    }
}

/// One packed member (payload may be empty when it was skipped).
#[derive(Debug, Clone)]
pub struct PackedMember {
    pub path: String,
    pub original_len: u64,
    pub checksum: [u8; HASH_LEN],
    pub mtime: Option<u64>,
    pub mode: Option<u32>,
    pub compressed_len: u64,
    pub compressed: Vec<u8>,
}

impl PackedMember {
    pub fn info(&self) -> PackMemberInfo {
        PackMemberInfo {
            path: self.path.clone(),
            original_len: self.original_len,
            compressed_len: self.compressed_len,
            checksum: self.checksum,
            mtime: self.mtime,
            mode: self.mode,
        }
    }
}

/// One member of a pack archive (metadata only).
#[derive(Debug, Clone, Serialize)]
pub struct PackMemberInfo {
    pub path: String,
    pub original_len: u64,
    pub compressed_len: u64,
    #[serde(serialize_with = "serialize_hash")]
    pub checksum: [u8; HASH_LEN],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtime: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

impl PackMemberInfo {
    pub fn ratio_percent(&self) -> f64 {
        crate::util::ratio_percent(self.compressed_len, self.original_len)
    }
}

/// True for multi-file pack versions.
pub fn is_pack_version(version: u8) -> bool {
    version == VERSION_V3 || version == VERSION_V4
}

/// Write a v2 header (with checksum) or a legacy-shaped header depending on
/// whether `header.checksum` is set. Prefer [`write_header_v2`].
pub fn write_header(mut writer: impl Write, header: &Header) -> Result<()> {
    writer.write_all(MAGIC)?;
    writer.write_all(&[header.version])?;
    writer.write_all(&header.level.to_le_bytes())?;
    writer.write_all(&header.original_len.to_le_bytes())?;
    if let Some(hash) = &header.checksum {
        if header.version < VERSION {
            bail!("checksum present but version is {}", header.version);
        }
        writer.write_all(hash)?;
    } else if header.version == VERSION || header.version == VERSION_V6 {
        bail!("version {} requires a checksum", header.version);
    }
    if let Some(method) = header.method {
        if header.version != VERSION_V6 {
            bail!("method byte is only valid on container version {VERSION_V6}");
        }
        writer.write_all(&[method])?;
    } else if header.version == VERSION_V6 {
        bail!("version {VERSION_V6} requires a method byte");
    }
    Ok(())
}

/// Write a current (v2) header with the given fields.
pub fn write_header_v2(
    writer: impl Write,
    level: i32,
    original_len: u64,
    checksum: [u8; HASH_LEN],
) -> Result<()> {
    write_header(
        writer,
        &Header {
            version: VERSION,
            level,
            original_len,
            checksum: Some(checksum),
            method: None,
        },
    )
}

/// Read and validate an RZC1 single-file header (v1 or v2).
///
/// Returns an error if the stream is a pack or encrypted archive.
pub fn read_header(mut reader: impl Read) -> Result<Header> {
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
    let version = version[0];
    if is_pack_version(version) {
        bail!(
            "this is a multi-file pack archive (v{version}); use list/unpack instead of single-file decompress"
        );
    }
    if version == VERSION_V5 {
        bail!("this is an encrypted archive (v5); pass --password-env or --password-file");
    }
    if version != VERSION_V1 && version != VERSION && version != VERSION_V6 {
        bail!("unsupported container version {version}; supported single-file versions are 1, 2, and 6");
    }

    let mut level = [0_u8; 4];
    reader
        .read_exact(&mut level)
        .context("reading compression level")?;

    let mut original_len = [0_u8; 8];
    reader
        .read_exact(&mut original_len)
        .context("reading original file length")?;

    let checksum = if version >= VERSION {
        let mut hash = [0_u8; HASH_LEN];
        reader
            .read_exact(&mut hash)
            .context("reading SHA-256 checksum")?;
        Some(hash)
    } else {
        None
    };

    let method = if version == VERSION_V6 {
        let mut method = [0_u8; 1];
        reader
            .read_exact(&mut method)
            .context("reading payload method")?;
        if method[0] != METHOD_ZSTD && method[0] != METHOD_STORE {
            bail!("unsupported payload method {}", method[0]);
        }
        Some(method[0])
    } else {
        None
    };

    Ok(Header {
        version,
        level: i32::from_le_bytes(level),
        original_len: u64::from_le_bytes(original_len),
        checksum,
        method,
    })
}

/// Peek the container version without consuming more of the file than needed.
pub fn peek_version(path: &std::path::Path) -> Result<u8> {
    use std::fs::File;
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)
        .context("reading compressor magic")?;
    if &magic != MAGIC {
        bail!("invalid file magic; this is not an rzc .rzst file");
    }
    let mut version = [0_u8; 1];
    file.read_exact(&mut version)
        .context("reading container version")?;
    Ok(version[0])
}

/// Read a blob whose length was declared by an archive header.
///
/// The buffer grows from what the archive actually contains instead of being
/// pre-allocated at the declared size. A hostile header can claim any length,
/// and `vec![0; declared]` would ask the allocator for it outright — a 69-byte
/// crafted archive declaring 281 TB aborted the process before any validation
/// ran. Reading through `take` bounds memory by the real remaining bytes, so a
/// bogus length becomes an ordinary error.
pub fn read_declared(reader: &mut impl Read, len: u64, what: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let read = reader
        .take(len)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {what}"))?;
    if read as u64 != len {
        bail!("{what}: header declares {len} bytes but only {read} remain in the archive");
    }
    Ok(buf)
}

pub(crate) fn read_u8(reader: &mut impl Read) -> Result<u8> {
    let mut buf = [0_u8; 1];
    reader.read_exact(&mut buf)?;
    Ok(buf[0])
}

pub(crate) fn read_u32(reader: &mut impl Read) -> Result<u32> {
    let mut buf = [0_u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub(crate) fn read_u64(reader: &mut impl Read) -> Result<u64> {
    let mut buf = [0_u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

pub(crate) fn read_i32(reader: &mut impl Read) -> Result<i32> {
    let mut buf = [0_u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(i32::from_le_bytes(buf))
}

fn read_path(reader: &mut impl Read) -> Result<String> {
    let path_len = read_u32(reader)? as usize;
    if path_len > MAX_PATH_LEN {
        bail!("pack member path too long ({path_len} bytes)");
    }
    let path_bytes = read_declared(reader, path_len as u64, "pack member path")?;
    String::from_utf8(path_bytes).context("pack member path is not UTF-8")
}

fn skip_payload(reader: &mut impl Read, compressed_len: u64, member_path: &str) -> Result<()> {
    let skipped = io::copy(&mut reader.take(compressed_len), &mut io::sink())
        .context("skipping compressed member payload")?;
    if skipped != compressed_len {
        bail!(
            "pack member '{member_path}' declares {compressed_len} compressed bytes \
             but only {skipped} remain in the archive"
        );
    }
    Ok(())
}

/// Compress payload bytes with zstd only (no RZC header). Used by pack members.
pub fn zstd_compress_raw(data: &[u8], level: i32, threads: u32) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut encoder = zstd::stream::Encoder::new(&mut out, level)
        .with_context(|| format!("creating zstd encoder at level {level}"))?;
    if threads > 1 {
        encoder
            .multithread(threads)
            .with_context(|| format!("enabling {threads} zstd worker threads"))?;
    }
    encoder.write_all(data).context("writing to zstd encoder")?;
    encoder.finish().context("finishing zstd frame")?;
    Ok(out)
}

/// Decompress a raw zstd frame into memory.
pub fn zstd_decompress_raw(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder =
        zstd::stream::Decoder::new(std::io::Cursor::new(data)).context("creating zstd decoder")?;
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .context("decompressing zstd frame")?;
    Ok(out)
}

/// Attach dictionary-aware guidance to a zstd decode failure.
pub fn annotate_decode_error(err: io::Error, had_dict: bool) -> anyhow::Error {
    let mismatch = err.to_string().contains("Dictionary mismatch");
    let err = anyhow::Error::new(err);
    if had_dict && mismatch {
        err.context(
            "dictionary mismatch: this file was not compressed with the supplied dictionary",
        )
    } else if had_dict {
        err.context("decompressing data")
    } else {
        err.context(
            "decompression failed — if this file was compressed with a trained dictionary, \
             pass --dictionary <file>",
        )
    }
}

/// Streaming decoder for v3 and v4 pack archives.
pub struct PackDecoder<R: Read> {
    reader: R,
    pub version: u8,
    pub level: i32,
    v3_remaining: u32,
    v4_done: bool,
    v4_checksums: Vec<u8>,
    v4_count: u32,
}

impl<R: Read> PackDecoder<R> {
    pub fn open(mut reader: R) -> Result<Self> {
        let mut magic = [0_u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC {
            bail!("invalid file magic; this is not an rzc .rzst file");
        }
        let version = read_u8(&mut reader)?;
        match version {
            VERSION_V3 => {
                let level = read_i32(&mut reader)?;
                let count = read_u32(&mut reader)?;
                Ok(Self {
                    reader,
                    version,
                    level,
                    v3_remaining: count,
                    v4_done: true,
                    v4_checksums: Vec::new(),
                    v4_count: 0,
                })
            }
            VERSION_V4 => {
                let level = read_i32(&mut reader)?;
                let reserved = read_u32(&mut reader)?;
                if reserved != 0 {
                    bail!("unsupported v4 reserved field {reserved} (expected 0)");
                }
                Ok(Self {
                    reader,
                    version,
                    level,
                    v3_remaining: 0,
                    v4_done: false,
                    v4_checksums: Vec::new(),
                    v4_count: 0,
                })
            }
            other => bail!(
                "expected pack archive version {VERSION_V3} or {VERSION_V4}, got {other}; \
                 use `rzc decompress` for single-file archives"
            ),
        }
    }

    /// Next member. When `read_payload` is false the compressed bytes are skipped
    /// (and `compressed` is empty) but `compressed_len` is still populated.
    pub fn next_member(&mut self, read_payload: bool) -> Result<Option<PackedMember>> {
        match self.version {
            VERSION_V3 => {
                if self.v3_remaining == 0 {
                    return Ok(None);
                }
                self.v3_remaining -= 1;
                Ok(Some(self.read_v3_member(read_payload)?))
            }
            VERSION_V4 => {
                if self.v4_done {
                    return Ok(None);
                }
                let tag = read_u8(&mut self.reader)?;
                match tag {
                    0 => {
                        self.finish_v4_trailer()?;
                        self.v4_done = true;
                        Ok(None)
                    }
                    1 => {
                        if self.v4_count >= MAX_PACK_MEMBERS {
                            bail!("v4 pack has too many members (>{MAX_PACK_MEMBERS})");
                        }
                        let member = self.read_v4_member(read_payload)?;
                        self.v4_checksums.extend_from_slice(&member.checksum);
                        self.v4_count += 1;
                        Ok(Some(member))
                    }
                    other => bail!("invalid v4 record tag {other}"),
                }
            }
            _ => unreachable!(),
        }
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    fn read_v3_member(&mut self, read_payload: bool) -> Result<PackedMember> {
        let path = read_path(&mut self.reader)?;
        let original_len = read_u64(&mut self.reader)?;
        let mut checksum = [0_u8; HASH_LEN];
        self.reader.read_exact(&mut checksum)?;
        let compressed_len = read_u64(&mut self.reader)?;
        let compressed = if read_payload {
            read_declared(
                &mut self.reader,
                compressed_len,
                &format!("compressed data for {path}"),
            )?
        } else {
            skip_payload(&mut self.reader, compressed_len, &path)?;
            Vec::new()
        };
        Ok(PackedMember {
            path,
            original_len,
            checksum,
            mtime: None,
            mode: None,
            compressed_len,
            compressed,
        })
    }

    fn read_v4_member(&mut self, read_payload: bool) -> Result<PackedMember> {
        let path = read_path(&mut self.reader)?;
        let original_len = read_u64(&mut self.reader)?;
        let mut checksum = [0_u8; HASH_LEN];
        self.reader.read_exact(&mut checksum)?;
        let mtime_raw = read_u64(&mut self.reader)?;
        let mode_raw = read_u32(&mut self.reader)?;
        let compressed_len = read_u64(&mut self.reader)?;
        let compressed = if read_payload {
            read_declared(
                &mut self.reader,
                compressed_len,
                &format!("compressed data for {path}"),
            )?
        } else {
            skip_payload(&mut self.reader, compressed_len, &path)?;
            Vec::new()
        };
        Ok(PackedMember {
            path,
            original_len,
            checksum,
            mtime: if mtime_raw == 0 {
                None
            } else {
                Some(mtime_raw)
            },
            mode: if mode_raw == 0 { None } else { Some(mode_raw) },
            compressed_len,
            compressed,
        })
    }

    fn finish_v4_trailer(&mut self) -> Result<()> {
        let file_count = read_u32(&mut self.reader)?;
        if file_count != self.v4_count {
            bail!(
                "v4 trailer file_count {file_count} does not match members read {}",
                self.v4_count
            );
        }
        let mut expected = [0_u8; HASH_LEN];
        self.reader
            .read_exact(&mut expected)
            .context("reading v4 archive checksum")?;
        let mut hasher = Sha256::new();
        hasher.update(&self.v4_checksums);
        let actual: [u8; HASH_LEN] = hasher.finalize().into();
        if actual != expected {
            bail!(
                "v4 archive checksum mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual)
            );
        }
        Ok(())
    }
}

/// Encoder for v3 (count in header) and v4 (terminator trailer) packs.
pub struct PackEncoder<W: Write> {
    writer: W,
    version: u8,
    count: u32,
    checksums: Vec<u8>,
}

impl<W: Write> PackEncoder<W> {
    pub fn start_v3(mut writer: W, level: i32, count: u32) -> Result<Self> {
        writer.write_all(MAGIC)?;
        writer.write_all(&[VERSION_V3])?;
        writer.write_all(&level.to_le_bytes())?;
        writer.write_all(&count.to_le_bytes())?;
        Ok(Self {
            writer,
            version: VERSION_V3,
            count: 0,
            checksums: Vec::new(),
        })
    }

    pub fn start_v4(mut writer: W, level: i32) -> Result<Self> {
        writer.write_all(MAGIC)?;
        writer.write_all(&[VERSION_V4])?;
        writer.write_all(&level.to_le_bytes())?;
        writer.write_all(&0_u32.to_le_bytes())?;
        Ok(Self {
            writer,
            version: VERSION_V4,
            count: 0,
            checksums: Vec::new(),
        })
    }

    pub fn write_member(&mut self, member: &PackedMember) -> Result<()> {
        let path_bytes = member.path.as_bytes();
        if path_bytes.len() > u32::MAX as usize {
            bail!("path too long: {}", member.path);
        }
        if self.version == VERSION_V4 {
            self.writer.write_all(&[1_u8])?;
        }
        self.writer
            .write_all(&(path_bytes.len() as u32).to_le_bytes())?;
        self.writer.write_all(path_bytes)?;
        self.writer.write_all(&member.original_len.to_le_bytes())?;
        self.writer.write_all(&member.checksum)?;
        if self.version == VERSION_V4 {
            self.writer
                .write_all(&member.mtime.unwrap_or(0).to_le_bytes())?;
            self.writer
                .write_all(&member.mode.unwrap_or(0).to_le_bytes())?;
        }
        self.writer
            .write_all(&(member.compressed.len() as u64).to_le_bytes())?;
        self.writer.write_all(&member.compressed)?;
        self.checksums.extend_from_slice(&member.checksum);
        self.count += 1;
        Ok(())
    }

    pub fn members_written(&self) -> u32 {
        self.count
    }

    pub fn finish(mut self) -> Result<W> {
        if self.version == VERSION_V4 {
            self.writer.write_all(&[0_u8])?;
            self.writer.write_all(&self.count.to_le_bytes())?;
            let mut hasher = Sha256::new();
            hasher.update(&self.checksums);
            let digest: [u8; HASH_LEN] = hasher.finalize().into();
            self.writer.write_all(&digest)?;
        }
        self.writer.flush()?;
        Ok(self.writer)
    }
}

/// Report progress while encoding; no-op helper so callers share a type.
pub fn report_pack_progress(progress: Option<&ProgressFn<'_>>, done: u64, total: u64) {
    crate::progress::report(progress, done, total);
}

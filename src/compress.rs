//! Single-file compress / decompress / verify / inspect (v1/v2, plus v5 wrappers).

use std::{
    fs::{self, File},
    io::{self, BufReader, BufWriter, Cursor, Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::crypto::{
    encrypt_bytes, inspect_encrypted, maybe_decrypt_container, EncryptParams, EncryptionInfo,
};
use crate::format::{
    annotate_decode_error, peek_version, read_header, write_header, write_header_v2,
    zstd_compress_raw, Header, HASH_LEN, METHOD_STORE, VERSION_V5, VERSION_V6,
};
use crate::progress::{copy_with_progress, ProgressFn};
use crate::util::{
    append_suffix, build_exclude_set, check_overwrite, default_decompressed_path,
    ensure_parent_dir, html_escape, is_excluded, normalize_archive_path, ratio_percent,
    serialize_path, sha256,
};

/// Default zstd level for the balanced preset / CLI default.
pub const DEFAULT_LEVEL: i32 = 12;

/// Bytes sampled by the adaptive preset.
pub const ADAPTIVE_SAMPLE_SIZE: usize = 64 * 1024;
const ADAPTIVE_FAST_LEVEL: i32 = 3;
const ADAPTIVE_HIGH_LEVEL: i32 = 15;
const ADAPTIVE_MIN_IMPROVEMENT: f64 = 0.05;

/// Compression quality presets mapped to zstd levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Fast,
    Balanced,
    Max,
    Adaptive,
}

impl Preset {
    /// zstd compression level for this preset.
    ///
    /// [`Preset::Adaptive`] returns the fast level (3); callers should use
    /// [`choose_adaptive_level`] once a sample is available.
    pub fn level(self) -> i32 {
        match self {
            Preset::Fast => 3,
            Preset::Balanced => 12,
            Preset::Max => 19,
            Preset::Adaptive => ADAPTIVE_FAST_LEVEL,
        }
    }

    /// Parse from a CLI string (`fast`, `balanced`, `max`, `adaptive`).
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "fast" => Ok(Preset::Fast),
            "balanced" => Ok(Preset::Balanced),
            "max" => Ok(Preset::Max),
            "adaptive" => Ok(Preset::Adaptive),
            other => bail!("unknown preset '{other}'; expected fast|balanced|max|adaptive"),
        }
    }

    pub fn is_adaptive(self) -> bool {
        matches!(self, Preset::Adaptive)
    }
}

/// Summary of a single-file compressed archive (for `info` and programmatic inspection).
#[derive(Debug, Clone, Serialize)]
pub struct ArchiveInfo {
    pub header: Header,
    pub compressed_size: u64,
    #[serde(serialize_with = "serialize_path")]
    pub path: PathBuf,
    /// `"single"` for v1/v2, `"encrypted"` for v5.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionInfo>,
}

impl ArchiveInfo {
    /// Compression ratio as a percentage of original size.
    pub fn ratio_percent(&self) -> f64 {
        ratio_percent(self.compressed_size, self.header.original_len)
    }
}

/// Result statistics for a compress/decompress operation.
#[derive(Debug, Clone, Serialize)]
pub struct IoStats {
    pub input_bytes: u64,
    pub output_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: PathBuf,
}

/// Dry-run estimate of compressed size (no files written).
#[derive(Debug, Clone, Serialize)]
pub struct DryRunStats {
    pub input_bytes: u64,
    pub estimated_compressed_bytes: u64,
    pub ratio_percent: f64,
    #[serde(serialize_with = "serialize_path")]
    pub input_path: PathBuf,
}

/// Write that discards data but counts bytes written (for dry-run).
#[derive(Default)]
pub struct CountingSink {
    pub bytes: u64,
}

impl Write for CountingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sample the first 64 KiB and pick level 3 vs 15.
///
/// If level 15 is less than 5% smaller, keep 3.
pub fn choose_adaptive_level(data: &[u8]) -> Result<i32> {
    let sample = if data.len() > ADAPTIVE_SAMPLE_SIZE {
        &data[..ADAPTIVE_SAMPLE_SIZE]
    } else {
        data
    };
    if sample.is_empty() {
        return Ok(ADAPTIVE_FAST_LEVEL);
    }
    let fast = zstd_compress_raw(sample, ADAPTIVE_FAST_LEVEL, 1)?;
    let high = zstd_compress_raw(sample, ADAPTIVE_HIGH_LEVEL, 1)?;
    let baseline = fast.len() as f64;
    if baseline == 0.0 {
        return Ok(ADAPTIVE_FAST_LEVEL);
    }
    let improvement = (baseline - high.len() as f64) / baseline;
    if improvement >= ADAPTIVE_MIN_IMPROVEMENT {
        Ok(ADAPTIVE_HIGH_LEVEL)
    } else {
        Ok(ADAPTIVE_FAST_LEVEL)
    }
}

/// Compress `reader` into `writer` using the v2 container format.
///
/// The full input is hashed with SHA-256 while being compressed. Because the
/// header must record `original_len` and the checksum up front, the input is
/// fully read into memory first.
pub fn compress_reader(
    mut reader: impl Read,
    writer: impl Write,
    level: i32,
    threads: u32,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .context("reading input for compression")?;
    compress_bytes(&data, writer, level, threads, progress)
}

/// Compress an in-memory buffer into the v2 `.rzst` format.
pub fn compress_bytes(
    data: &[u8],
    writer: impl Write,
    level: i32,
    threads: u32,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    compress_bytes_dict(data, writer, level, threads, None, progress)
}

/// Compress an in-memory buffer, optionally with a trained zstd dictionary.
///
/// The v2 container is unchanged: a dictionary-compressed payload is still a
/// standard zstd frame, it simply needs the same dictionary to decode. The
/// dictionary is deliberately not stored in the container — see `rzc dict`.
pub fn compress_bytes_dict(
    data: &[u8],
    mut writer: impl Write,
    level: i32,
    threads: u32,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let original_len = data.len() as u64;
    let checksum = sha256(data);

    write_header_v2(&mut writer, level, original_len, checksum)?;

    let mut encoder = match dictionary {
        Some(dict) => zstd::stream::Encoder::with_dictionary(writer, level, dict)
            .with_context(|| format!("creating zstd encoder with dictionary at level {level}"))?,
        None => zstd::stream::Encoder::new(writer, level)
            .with_context(|| format!("creating zstd encoder at level {level}"))?,
    };
    if threads > 1 {
        encoder
            .multithread(threads)
            .with_context(|| format!("enabling {threads} zstd worker threads"))?;
    }

    copy_with_progress(&mut Cursor::new(data), &mut encoder, original_len, progress)
        .context("compressing data")?;
    let mut writer = encoder.finish().context("finishing zstd frame")?;
    writer.flush().context("flushing compressed output")?;
    Ok(original_len)
}

/// Compress then wrap in a v5 encrypted container.
#[allow(clippy::too_many_arguments)]
pub fn compress_bytes_encrypted(
    data: &[u8],
    mut writer: impl Write,
    level: i32,
    threads: u32,
    dictionary: Option<&[u8]>,
    password: &[u8],
    params: &EncryptParams,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let mut v2 = Vec::new();
    compress_bytes_dict(data, &mut v2, level, threads, dictionary, progress)?;
    let v5 = encrypt_bytes(&v2, password, params)?;
    writer
        .write_all(&v5)
        .context("writing encrypted container")?;
    writer.flush()?;
    Ok(data.len() as u64)
}

/// Estimate compressed size without writing an output file.
pub fn compress_bytes_dry_run(data: &[u8], level: i32, threads: u32) -> Result<DryRunStats> {
    let mut sink = CountingSink::default();
    compress_bytes(data, &mut sink, level, threads, None)?;
    let input_bytes = data.len() as u64;
    Ok(DryRunStats {
        input_bytes,
        estimated_compressed_bytes: sink.bytes,
        ratio_percent: ratio_percent(sink.bytes, input_bytes),
        input_path: PathBuf::from("<memory>"),
    })
}

/// Dry-run compress a filesystem path (no output written).
pub fn compress_file_dry_run(input: &Path, level: i32, threads: u32) -> Result<DryRunStats> {
    let data = fs::read(input).with_context(|| format!("reading input {}", input.display()))?;
    let mut stats = compress_bytes_dry_run(&data, level, threads)?;
    stats.input_path = input.to_path_buf();
    Ok(stats)
}

/// Compress a filesystem path to another path.
///
/// Overwrites `output` if it already exists. Prefer [`compress_file_opts`] to
/// control overwrite behaviour.
pub fn compress_file(
    input: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    compress_file_opts(input, output, level, threads, true, progress)
}

/// Compress a filesystem path with overwrite control.
///
/// When `force` is false and `output` already exists, returns an error.
pub fn compress_file_opts(
    input: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    force: bool,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    compress_file_opts_dict(input, output, level, threads, force, None, progress)
}

/// Compress a file, optionally with a trained zstd dictionary.
#[allow(clippy::too_many_arguments)]
pub fn compress_file_opts_dict(
    input: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    force: bool,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    check_overwrite(output, force)?;

    let data = fs::read(input).with_context(|| format!("reading input {}", input.display()))?;
    let input_bytes = data.len() as u64;

    ensure_parent_dir(output)?;

    let out_file =
        File::create(output).with_context(|| format!("creating output {}", output.display()))?;
    let writer = BufWriter::new(out_file);
    compress_bytes_dict(&data, writer, level, threads, dictionary, progress)?;

    let output_bytes = fs::metadata(output)
        .with_context(|| format!("reading metadata for {}", output.display()))?
        .len();

    Ok(IoStats {
        input_bytes,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Compress a file into a v5 encrypted container.
#[allow(clippy::too_many_arguments)]
pub fn compress_file_encrypted(
    input: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    force: bool,
    dictionary: Option<&[u8]>,
    password: &[u8],
    params: &EncryptParams,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    check_overwrite(output, force)?;
    let data = fs::read(input).with_context(|| format!("reading input {}", input.display()))?;
    let input_bytes = data.len() as u64;
    ensure_parent_dir(output)?;
    let writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating output {}", output.display()))?,
    );
    compress_bytes_encrypted(
        &data, writer, level, threads, dictionary, password, params, progress,
    )?;
    let output_bytes = fs::metadata(output)
        .with_context(|| format!("reading metadata for {}", output.display()))?
        .len();
    Ok(IoStats {
        input_bytes,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Compress from a `Read` that may already be buffered (e.g. stdin).
/// Fully loads the input into memory for correct v2 headers.
pub fn compress_to_path(
    mut reader: impl Read,
    output: &Path,
    level: i32,
    threads: u32,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .context("reading input for compression")?;
    let input_bytes = data.len() as u64;

    ensure_parent_dir(output)?;
    let writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating output {}", output.display()))?,
    );
    compress_bytes(&data, writer, level, threads, progress)?;

    let output_bytes = fs::metadata(output)
        .with_context(|| format!("reading metadata for {}", output.display()))?
        .len();

    Ok(IoStats {
        input_bytes,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Decompress a `.rzst` stream into `writer`, verifying size and checksum.
///
/// Returns the number of decompressed bytes written.
pub fn decompress_reader(
    reader: impl Read,
    writer: impl Write,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    decompress_reader_dict(reader, writer, None, progress)
}

/// Decompress a `.rzst` stream, optionally with the trained zstd dictionary the
/// payload was compressed with.
///
/// Dictionary-compressed data cannot be restored without its dictionary; the
/// error names `--dictionary` so the fix is obvious.
pub fn decompress_reader_dict(
    mut reader: impl Read,
    mut writer: impl Write,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let header = read_header(&mut reader)?;
    if header.method == Some(METHOD_STORE) {
        return copy_stored_payload(&mut reader, &mut writer, &header, progress);
    }
    let mut decoder = match dictionary {
        Some(dict) => zstd::stream::Decoder::with_dictionary(BufReader::new(reader), dict)
            .context("creating zstd decoder with dictionary")?,
        None => zstd::stream::Decoder::new(reader).context("creating zstd decoder")?,
    };

    let mut hasher = Sha256::new();
    let total_hint = header.original_len;
    let mut written: u64 = 0;
    let mut buf = [0_u8; 64 * 1024];

    loop {
        let n = decoder
            .read(&mut buf)
            .map_err(|err| annotate_decode_error(err, dictionary.is_some()))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .context("writing decompressed data")?;
        hasher.update(&buf[..n]);
        written += n as u64;
        if let Some(cb) = progress {
            cb(written, total_hint);
        }
    }
    writer.flush().context("flushing decompressed output")?;

    if written != header.original_len {
        bail!(
            "decompressed size mismatch: expected {}, wrote {}",
            header.original_len,
            written
        );
    }

    if let Some(expected) = header.checksum {
        let actual: [u8; HASH_LEN] = hasher.finalize().into();
        if actual != expected {
            bail!(
                "checksum mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual)
            );
        }
    }

    Ok(written)
}

/// Copy a v6 stored payload, checking the declared length and SHA-256.
fn copy_stored_payload(
    reader: &mut impl Read,
    writer: &mut impl Write,
    header: &Header,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let mut hasher = Sha256::new();
    let total = header.original_len;
    let mut remaining = total;
    let mut buf = [0_u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        reader
            .read_exact(&mut buf[..want])
            .context("reading stored payload")?;
        writer
            .write_all(&buf[..want])
            .context("writing stored payload")?;
        hasher.update(&buf[..want]);
        remaining -= want as u64;
        if let Some(cb) = progress {
            cb(total - remaining, total);
        }
    }
    writer.flush().context("flushing stored output")?;
    if let Some(expected) = header.checksum {
        let actual: [u8; HASH_LEN] = hasher.finalize().into();
        if actual != expected {
            bail!(
                "checksum mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual)
            );
        }
    }
    Ok(total)
}

/// Compress, but store the original bytes in a v6 container when zstd does not shrink them.
///
/// Returns `true` when the payload was stored uncompressed. A smaller zstd result stays v2.
pub fn compress_bytes_smart(
    data: &[u8],
    mut writer: impl Write,
    level: i32,
    threads: u32,
) -> Result<bool> {
    let mut zstd_buf = Vec::new();
    compress_bytes(data, &mut zstd_buf, level, threads, None)?;
    let stored_len = (4 + 1 + 4 + 8 + HASH_LEN + 1) as u64 + data.len() as u64;
    if (zstd_buf.len() as u64) < stored_len {
        writer
            .write_all(&zstd_buf)
            .context("writing compressed container")?;
        return Ok(false);
    }

    write_header(
        &mut writer,
        &Header {
            version: VERSION_V6,
            level,
            original_len: data.len() as u64,
            checksum: Some(sha256(data)),
            method: Some(METHOD_STORE),
        },
    )?;
    writer.write_all(data).context("writing stored payload")?;
    writer.flush().context("flushing stored container")?;
    Ok(true)
}

/// Result of compressing one file, including whether smart mode stored it raw.
pub struct CompressOutcome {
    pub stats: IoStats,
    pub stored: bool,
}

/// Compress a file, storing it uncompressed when that is smaller.
pub fn compress_file_smart(
    input: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    force: bool,
) -> Result<CompressOutcome> {
    check_overwrite(output, force)?;
    let data = fs::read(input).with_context(|| format!("reading input {}", input.display()))?;
    ensure_parent_dir(output)?;
    let file =
        File::create(output).with_context(|| format!("creating output {}", output.display()))?;
    let stored = compress_bytes_smart(&data, BufWriter::new(file), level, threads)?;
    let output_bytes = fs::metadata(output)
        .with_context(|| format!("reading metadata for {}", output.display()))?
        .len();
    Ok(CompressOutcome {
        stored,
        stats: IoStats {
            input_bytes: data.len() as u64,
            output_bytes,
            output_path: output.to_path_buf(),
        },
    })
}

/// Decrypt a v5 container then decompress the inner v2 payload.
pub fn decompress_bytes_encrypted(
    data: &[u8],
    writer: impl Write,
    password: &[u8],
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let inner = crate::crypto::decrypt_bytes(data, password)?;
    decompress_reader_dict(Cursor::new(inner), writer, dictionary, progress)
}

/// Decompress a filesystem path to another path.
pub fn decompress_file(
    input: &Path,
    output: &Path,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    decompress_file_opts(input, output, false, progress)
}

/// Decompress with options (e.g. skip existing).
pub fn decompress_file_opts(
    input: &Path,
    output: &Path,
    skip_existing: bool,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    decompress_file_opts_dict(input, output, skip_existing, None, progress)
}

/// Decompress a file, optionally with the dictionary it was compressed with.
pub fn decompress_file_opts_dict(
    input: &Path,
    output: &Path,
    skip_existing: bool,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    if skip_existing && output.exists() {
        let input_bytes = fs::metadata(input)
            .with_context(|| format!("reading metadata for {}", input.display()))?
            .len();
        let output_bytes = fs::metadata(output)
            .with_context(|| format!("reading metadata for {}", output.display()))?
            .len();
        return Ok(IoStats {
            input_bytes,
            output_bytes,
            output_path: output.to_path_buf(),
        });
    }

    let version = peek_version(input)?;
    if version == VERSION_V5 {
        bail!("this is an encrypted archive (v5); pass --password-env or --password-file");
    }

    let input_file = File::open(input)
        .with_context(|| format!("opening compressed input {}", input.display()))?;
    let input_bytes = input_file
        .metadata()
        .with_context(|| format!("reading metadata for {}", input.display()))?
        .len();
    let reader = BufReader::new(input_file);

    ensure_parent_dir(output)?;
    let out_file =
        File::create(output).with_context(|| format!("creating output {}", output.display()))?;
    let writer = BufWriter::new(out_file);

    let output_bytes = decompress_reader_dict(reader, writer, dictionary, progress)?;

    Ok(IoStats {
        input_bytes,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Decrypt a v5 archive and write the original payload.
pub fn decompress_file_encrypted(
    input: &Path,
    output: &Path,
    password: &[u8],
    skip_existing: bool,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    if skip_existing && output.exists() {
        let input_bytes = fs::metadata(input)
            .with_context(|| format!("reading metadata for {}", input.display()))?
            .len();
        let output_bytes = fs::metadata(output)
            .with_context(|| format!("reading metadata for {}", output.display()))?
            .len();
        return Ok(IoStats {
            input_bytes,
            output_bytes,
            output_path: output.to_path_buf(),
        });
    }
    let data = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let input_bytes = data.len() as u64;
    ensure_parent_dir(output)?;
    let writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating output {}", output.display()))?,
    );
    let output_bytes = decompress_bytes_encrypted(&data, writer, password, dictionary, progress)?;
    Ok(IoStats {
        input_bytes,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Decompress a `Read` into a path.
pub fn decompress_to_path(
    reader: impl Read,
    output: &Path,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    decompress_to_path_dict(reader, output, None, progress)
}

/// Decompress a `Read` into a path, optionally with a trained zstd dictionary.
pub fn decompress_to_path_dict(
    reader: impl Read,
    output: &Path,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<IoStats> {
    ensure_parent_dir(output)?;
    let writer = BufWriter::new(
        File::create(output).with_context(|| format!("creating output {}", output.display()))?,
    );
    let output_bytes = decompress_reader_dict(reader, writer, dictionary, progress)?;
    Ok(IoStats {
        input_bytes: 0,
        output_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Parse single-file archive metadata without fully decompressing.
pub fn inspect_file(path: &Path) -> Result<ArchiveInfo> {
    let version = peek_version(path)?;
    if crate::format::is_pack_version(version) {
        bail!(
            "{} is a multi-file pack archive (v{version}); use `rzc list` or `rzc info`",
            path.display()
        );
    }
    if version == VERSION_V5 {
        let (header, compressed_size) = inspect_encrypted(path)?;
        return Ok(ArchiveInfo {
            header: Header {
                version: VERSION_V5,
                level: 0,
                original_len: header.inner_len,
                checksum: None,
                method: None,
            },
            compressed_size,
            path: path.to_path_buf(),
            kind: "encrypted",
            encryption: Some(header.info()),
        });
    }

    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let compressed_size = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let mut reader = BufReader::new(file);
    let header = read_header(&mut reader)?;
    Ok(ArchiveInfo {
        header,
        compressed_size,
        path: path.to_path_buf(),
        kind: "single",
        encryption: None,
    })
}

/// Compress every regular file under `dir` into a sibling `.rzst` next to it.
/// Skips files that already end with `.rzst`.
pub fn compress_dir_recursive(
    dir: &Path,
    level: i32,
    threads: u32,
    progress: Option<&ProgressFn<'_>>,
) -> Result<Vec<IoStats>> {
    compress_dir_recursive_ex(dir, level, threads, &[], false, progress)
}

/// Recursive compress with exclude globs and optional dry-run.
///
/// When `dry_run` is true, no files are written; returned `IoStats.output_bytes`
/// is the estimated compressed size and `output_path` is the would-be path.
pub fn compress_dir_recursive_ex(
    dir: &Path,
    level: i32,
    threads: u32,
    excludes: &[String],
    dry_run: bool,
    progress: Option<&ProgressFn<'_>>,
) -> Result<Vec<IoStats>> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }

    let exclude_set = build_exclude_set(excludes)?;

    let mut targets: Vec<(PathBuf, PathBuf)> = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry.with_context(|| format!("walking {}", dir.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rzst"))
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".rzst"))
        {
            continue;
        }

        let rel = path
            .strip_prefix(dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if is_excluded(&rel, &exclude_set) {
            continue;
        }

        targets.push((path.to_path_buf(), append_suffix(path, ".rzst")));
    }

    let total = targets.len() as u64;
    if let Some(cb) = progress {
        cb(0, total);
    }
    let mut results: Vec<IoStats> = targets
        .par_iter()
        .map(|(path, output)| -> Result<IoStats> {
            if dry_run {
                let dry = compress_file_dry_run(path, level, threads)?;
                Ok(IoStats {
                    input_bytes: dry.input_bytes,
                    output_bytes: dry.estimated_compressed_bytes,
                    output_path: output.clone(),
                })
            } else {
                compress_file(path, output, level, 1, None)
            }
        })
        .collect::<Result<Vec<_>>>()?;
    if let Some(cb) = progress {
        cb(total, total);
    }

    results.sort_by(|a, b| a.output_path.cmp(&b.output_path));
    Ok(results)
}

/// Decompress every `.rzst` file under `dir` to the default output path.
pub fn decompress_dir_recursive(
    dir: &Path,
    progress: Option<&ProgressFn<'_>>,
) -> Result<Vec<IoStats>> {
    decompress_dir_recursive_ex(dir, false, progress)
}

/// Recursive decompress with skip-existing option.
pub fn decompress_dir_recursive_ex(
    dir: &Path,
    skip_existing: bool,
    progress: Option<&ProgressFn<'_>>,
) -> Result<Vec<IoStats>> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }

    let mut results = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry.with_context(|| format!("walking {}", dir.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let is_rzst = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".rzst"));
        if !is_rzst {
            continue;
        }
        match peek_version(path) {
            Ok(v) if crate::format::is_pack_version(v) || v == VERSION_V5 => continue,
            _ => {}
        }
        let output = default_decompressed_path(path);
        let stats = decompress_file_opts(path, &output, skip_existing, progress)?;
        results.push(stats);
    }
    Ok(results)
}

/// Decrypt v5 bytes if needed (used by CLI stdin paths).
pub fn decrypt_if_needed(data: Vec<u8>, password: Option<&[u8]>) -> Result<Vec<u8>> {
    maybe_decrypt_container(data, password)
}

/// Largest input `tune` will measure.
pub const TUNE_MAX_BYTES: u64 = 8 * 1024 * 1024;

const TUNE_LEVELS: [i32; 4] = [1, 6, 12, 19];

/// One measured zstd payload size.
#[derive(Debug, Clone, Serialize)]
pub struct TuneLevel {
    pub level: i32,
    pub bytes: u64,
}

/// A zstd level, or uncompressed `store` when nothing is smaller than the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuneRecommendation {
    Level(i32),
    Store,
}

impl Serialize for TuneRecommendation {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match *self {
            TuneRecommendation::Level(level) => serializer.serialize_i32(level),
            TuneRecommendation::Store => serializer.serialize_str("store"),
        }
    }
}

/// Result of comparing zstd payload sizes at levels 1, 6, 12, and 19.
#[derive(Debug, Clone, Serialize)]
pub struct TuneReport {
    pub recommendation: TuneRecommendation,
    pub levels: Vec<TuneLevel>,
}

/// Measure zstd payload sizes for an in-memory buffer. Does not write a file.
///
/// The recommendation is the smallest payload that is strictly smaller than
/// `data`. Equal sizes keep the lower level. If no level beats the original
/// length, the recommendation is [`TuneRecommendation::Store`].
pub fn tune_bytes(data: &[u8]) -> Result<TuneReport> {
    if data.len() as u64 > TUNE_MAX_BYTES {
        bail!(
            "input is larger than 8 MiB ({} bytes); tune only accepts files up to 8 MiB",
            data.len()
        );
    }
    let mut levels = Vec::with_capacity(TUNE_LEVELS.len());
    let mut best: Option<(i32, usize)> = None;
    for level in TUNE_LEVELS {
        let payload = zstd_compress_raw(data, level, 1)?;
        let bytes = payload.len();
        levels.push(TuneLevel {
            level,
            bytes: bytes as u64,
        });
        if bytes < data.len() && best.is_none_or(|(_, best_bytes)| bytes < best_bytes) {
            best = Some((level, bytes));
        }
    }
    let recommendation = match best {
        Some((level, _)) => TuneRecommendation::Level(level),
        None => TuneRecommendation::Store,
    };
    Ok(TuneReport {
        recommendation,
        levels,
    })
}

/// Read `path` and measure it. Files larger than 8 MiB are rejected before the read.
pub fn tune_file(path: &Path) -> Result<TuneReport> {
    let len = fs::metadata(path)
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    if len > TUNE_MAX_BYTES {
        bail!(
            "{} is larger than 8 MiB ({} bytes); tune refuses files over 8 MiB",
            path.display(),
            len
        );
    }
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    tune_bytes(&data)
}

/// Largest regular file `scan` will read. Larger files are counted and skipped.
pub const SCAN_MAX_BYTES: u64 = 1024 * 1024;

/// Default number of files `scan` measures.
pub const SCAN_DEFAULT_LIMIT: usize = 100;

/// Maximum number of files `scan` will measure.
pub const SCAN_MAX_LIMIT: usize = 500;

/// zstd level used by `scan` (one in-memory pass, no archive header).
pub const SCAN_LEVEL: i32 = 3;

/// Raw zstd level-3 sizes for one buffer.
///
/// `compressed` is the zstd payload size and may be larger than `original`.
/// `saved` is 0 when the payload is not strictly smaller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScanMeasure {
    pub original: u64,
    pub compressed: u64,
    pub saved: u64,
}

/// One regular file measured by [`scan_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanFile {
    pub path: String,
    pub original: u64,
    pub compressed: u64,
    pub saved: u64,
}

/// Directory scan: measured files plus how many were skipped for size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanReport {
    pub files: Vec<ScanFile>,
    pub skipped_large: u64,
    pub measured: u64,
}

/// Measure one buffer at zstd level 3. Does not write an archive.
///
/// Rejects inputs larger than 1 MiB before compressing. `saved` is
/// `original.saturating_sub(compressed)`; it is 0 when zstd does not shrink
/// the buffer, even if the payload is larger than the input.
pub fn scan_bytes(data: &[u8]) -> Result<ScanMeasure> {
    if data.len() as u64 > SCAN_MAX_BYTES {
        bail!(
            "input is larger than 1 MiB ({} bytes); scan only measures files up to 1 MiB",
            data.len()
        );
    }
    let payload = zstd_compress_raw(data, SCAN_LEVEL, 1)?;
    let original = data.len() as u64;
    let compressed = payload.len() as u64;
    Ok(ScanMeasure {
        original,
        compressed,
        saved: original.saturating_sub(compressed),
    })
}

/// Measure up to `limit` regular files under `dir` at zstd level 3.
///
/// Walks like the rest of the crate: symlinks are not followed, so a link
/// that escapes `dir` is not read. Hidden names are included. Regular files
/// larger than 1 MiB increment `skipped_large` and are not read. `limit` is
/// the maximum number of files measured (at most [`SCAN_MAX_LIMIT`]); further
/// small files are left unmeasured, while larger files are still counted.
/// Results are sorted by `saved` descending, then path. Nothing is written.
pub fn scan_directory(dir: &Path, limit: usize) -> Result<ScanReport> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    if limit > SCAN_MAX_LIMIT {
        bail!("scan limit {limit} exceeds the maximum of {SCAN_MAX_LIMIT}");
    }

    let mut files = Vec::new();
    let mut skipped_large = 0_u64;
    for entry in WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let entry = entry.with_context(|| format!("walking {}", dir.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let len = entry
            .metadata()
            .with_context(|| format!("reading metadata for {}", path.display()))?
            .len();
        if len > SCAN_MAX_BYTES {
            skipped_large += 1;
            continue;
        }
        if files.len() >= limit {
            continue;
        }
        let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if data.len() as u64 > SCAN_MAX_BYTES {
            skipped_large += 1;
            continue;
        }
        let measured = scan_bytes(&data)?;
        let rel = path
            .strip_prefix(dir)
            .with_context(|| format!("path {} is not under {}", path.display(), dir.display()))?;
        files.push(ScanFile {
            path: normalize_archive_path(rel)?,
            original: measured.original,
            compressed: measured.compressed,
            saved: measured.saved,
        });
    }

    files.sort_by(|a, b| b.saved.cmp(&a.saved).then_with(|| a.path.cmp(&b.path)));
    let measured = files.len() as u64;
    Ok(ScanReport {
        files,
        skipped_large,
        measured,
    })
}

/// Paper HTML for a scan. Does not write a file or an archive.
pub fn scan_report_html(report: &ScanReport) -> String {
    let rows = report
        .files
        .iter()
        .map(|file| {
            format!(
                "<tr><td class=\"path\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&file.path),
                file.original,
                file.compressed,
                file.saved
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>rzc scan</title>
<style>
  :root {{ color-scheme: light; --ink: #161513; --paper: #f4f0e8; --muted: #6d675f; --line: rgba(22,21,19,0.12); --mark: #d6452e; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; color: var(--ink); background: linear-gradient(180deg, #f7f4ee 0%, var(--paper) 40%, #e9e2d6 100%); font-family: "Avenir Next", "Segoe UI", ui-sans-serif, system-ui, sans-serif; }}
  main {{ width: min(920px, calc(100% - 40px)); margin: 0 auto; padding: 32px 0 48px; }}
  h1 {{ margin: 0 0 8px; font-family: "Iowan Old Style", Palatino, Georgia, serif; font-size: clamp(2.4rem, 5vw, 3.6rem); letter-spacing: -0.04em; }}
  p {{ color: #3c3832; line-height: 1.45; }}
  .mark {{ color: var(--mark); }}
  table {{ width: 100%; border-collapse: collapse; background: #fffdf8; border: 1px solid var(--line); border-radius: 16px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--line); }}
  th {{ color: var(--muted); font-size: 0.78rem; letter-spacing: 0.08em; text-transform: uppercase; }}
  .path {{ font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; }}
  @media (max-width: 720px) {{ th:nth-child(3), td:nth-child(3) {{ display: none; }} }}
</style>
</head>
<body>
<main>
  <p class="mark">rzc scan</p>
  <h1>What would shrink.</h1>
  <p>saved is 0 when zstd does not shrink the file. skipped {skipped} file(s) larger than 1 MiB. measured {measured}. This page is not an archive.</p>
  <table>
    <thead><tr><th>path</th><th>original</th><th>compressed</th><th>saved</th></tr></thead>
    <tbody>
{rows}
    </tbody>
  </table>
</main>
</body>
</html>
"#,
        rows = rows,
        skipped = report.skipped_large,
        measured = report.measured,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter_bytes(n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        let mut counter = 0_u64;
        while out.len() < n {
            out.extend_from_slice(&sha256(&counter.to_le_bytes()));
            counter += 1;
        }
        out.truncate(n);
        out
    }

    #[test]
    fn tune_picks_a_level_for_repetitive_input() {
        let data = b"rzc tune sample ".repeat(512);
        let report = tune_bytes(&data).unwrap();
        let TuneRecommendation::Level(level) = report.recommendation else {
            panic!("repetitive input should compress, got store");
        };
        assert!(TUNE_LEVELS.contains(&level));
        let chosen = report
            .levels
            .iter()
            .find(|row| row.level == level)
            .expect("chosen level is measured");
        assert!(chosen.bytes < data.len() as u64);
        let smallest = report
            .levels
            .iter()
            .filter(|row| row.bytes < data.len() as u64)
            .map(|row| row.bytes)
            .min()
            .unwrap();
        assert_eq!(chosen.bytes, smallest);
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"recommendation\""));
        assert!(json.contains("\"levels\""));
        assert!(!json.contains("\"store\""));
    }

    #[test]
    fn tune_stores_incompressible_input() {
        let data = counter_bytes(4096);
        let report = tune_bytes(&data).unwrap();
        assert_eq!(report.recommendation, TuneRecommendation::Store);
        assert!(report
            .levels
            .iter()
            .all(|row| row.bytes >= data.len() as u64));
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"recommendation\":\"store\""));
    }

    #[test]
    fn tune_rejects_more_than_8_mib() {
        let data = vec![1_u8; TUNE_MAX_BYTES as usize + 1];
        let err = tune_bytes(&data).unwrap_err().to_string();
        assert!(err.contains("8 MiB"), "{err}");
    }

    #[test]
    fn scan_bytes_rejects_more_than_1_mib() {
        let data = vec![1_u8; SCAN_MAX_BYTES as usize + 1];
        let err = scan_bytes(&data).unwrap_err().to_string();
        assert!(err.contains("1 MiB"), "{err}");
    }

    #[test]
    fn scan_bytes_saved_is_zero_when_zstd_grows() {
        let data = counter_bytes(4096);
        let measured = scan_bytes(&data).unwrap();
        assert_eq!(measured.original, 4096);
        assert_eq!(measured.saved, 0);
        assert!(measured.compressed >= measured.original);
    }

    #[test]
    fn scan_directory_sorts_savings_and_skips_large_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let text = b"scan sample ".repeat(256);
        fs::create_dir(dir.join("sub"))?;
        fs::write(dir.join("sub/notes.txt"), &text)?;
        fs::write(dir.join("noise.bin"), counter_bytes(4096))?;
        fs::write(dir.join("b.txt"), &text)?;
        fs::write(dir.join("a.txt"), &text)?;
        let big = File::create(dir.join("big.bin"))?;
        big.set_len(SCAN_MAX_BYTES + 1)?;
        drop(big);

        let report = scan_directory(dir, SCAN_DEFAULT_LIMIT)?;
        assert_eq!(report.skipped_large, 1);
        assert_eq!(report.measured, 4);
        assert!(report.files.iter().all(|file| file.path != "big.bin"));

        let notes = report
            .files
            .iter()
            .find(|file| file.path == "sub/notes.txt")
            .expect("nested file is measured");
        assert!(notes.saved > 0);
        assert!(notes.compressed < notes.original);

        let noise = report
            .files
            .iter()
            .find(|file| file.path == "noise.bin")
            .expect("incompressible file is measured");
        assert_eq!(noise.saved, 0);
        assert!(noise.compressed >= noise.original);

        let a = report
            .files
            .iter()
            .position(|file| file.path == "a.txt")
            .unwrap();
        let b = report
            .files
            .iter()
            .position(|file| file.path == "b.txt")
            .unwrap();
        assert!(a < b);
        assert_eq!(report.files[a].saved, report.files[b].saved);
        let noise_at = report
            .files
            .iter()
            .position(|file| file.path == "noise.bin")
            .unwrap();
        assert!(noise_at > a);

        let json = serde_json::to_string(&report)?;
        assert!(json.contains("\"files\""));
        assert!(json.contains("\"saved\""));
        assert!(json.contains("\"skipped_large\":1"));
        assert!(json.contains("\"measured\":4"));
        assert!(!json.contains('\n'));
        assert_eq!(fs::read_dir(dir)?.count(), 5);
        Ok(())
    }

    #[test]
    fn scan_directory_limit_still_counts_later_large_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        fs::write(dir.join("aaa.txt"), b"aaa ".repeat(80))?;
        fs::write(dir.join("bbb.txt"), b"bbb ".repeat(80))?;
        let big = File::create(dir.join("zzz.bin"))?;
        big.set_len(SCAN_MAX_BYTES + 1)?;
        drop(big);

        let report = scan_directory(dir, 1)?;
        assert_eq!(report.measured, 1);
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "aaa.txt");
        assert!(report.files[0].saved > 0);
        assert_eq!(report.skipped_large, 1);

        let err = scan_directory(dir, SCAN_MAX_LIMIT + 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("500"), "{err}");
        Ok(())
    }

    #[test]
    fn scan_directory_rejects_a_file() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("f.txt");
        fs::write(&file, b"hi").unwrap();
        let err = scan_directory(&file, 10).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[test]
    fn scan_report_html_escapes_paths_and_lists_saved() {
        let report = ScanReport {
            files: vec![ScanFile {
                path: "notes<script>.txt".into(),
                original: 10,
                compressed: 4,
                saved: 6,
            }],
            skipped_large: 2,
            measured: 1,
        };
        let html = scan_report_html(&report);
        assert!(html.contains("notes&lt;script&gt;.txt"), "{html}");
        assert!(!html.contains("notes<script>"), "{html}");
        assert!(html.contains("saved"), "{html}");
        assert!(html.contains(">6<"), "{html}");
        assert!(html.contains("skipped 2"), "{html}");
    }

    #[cfg(unix)]
    #[test]
    fn scan_does_not_follow_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let outside = temp.path().join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("secret.txt"), b"secret secret ".repeat(40))?;
        let dir = temp.path().join("dir");
        fs::create_dir(&dir)?;
        fs::write(dir.join("keep.txt"), b"keep keep ".repeat(40))?;
        std::os::unix::fs::symlink(&outside, dir.join("linked"))?;
        std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("file-link.txt"))?;
        let report = scan_directory(&dir, 100)?;
        assert_eq!(report.measured, 1);
        assert_eq!(report.files[0].path, "keep.txt");
        assert_eq!(report.skipped_large, 0);
        Ok(())
    }
}

//! Multi-file pack archives: v3 (count in header) and v4 (streaming / append-friendly).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use walkdir::WalkDir;

use crate::compress::{decompress_reader, inspect_file, ArchiveInfo};
use crate::format::{
    is_pack_version, peek_version, zstd_compress_raw, zstd_decompress_raw, PackDecoder,
    PackEncoder, PackMemberInfo, PackedMember, HASH_LEN, VERSION_V3, VERSION_V4,
};
use crate::progress::ProgressFn;
use crate::util::{
    atomic_replace, build_exclude_set, check_overwrite, ensure_parent_dir, file_mode_unix,
    file_mtime_unix, is_excluded, normalize_archive_path, ratio_percent, restore_mode,
    restore_mtime, safe_join, serialize_path, sha256, sibling_temp_path, strip_path_components,
};

/// Summary of a v3/v4 multi-file pack archive.
#[derive(Debug, Clone, Serialize)]
pub struct PackInfo {
    pub version: u8,
    pub level: i32,
    pub file_count: u32,
    pub members: Vec<PackMemberInfo>,
    pub archive_size: u64,
    #[serde(serialize_with = "serialize_path")]
    pub path: PathBuf,
    /// Always `"pack"` for pack archives.
    pub kind: &'static str,
}

impl PackInfo {
    pub fn total_original_len(&self) -> u64 {
        self.members.iter().map(|m| m.original_len).sum()
    }

    pub fn total_compressed_payload(&self) -> u64 {
        self.members.iter().map(|m| m.compressed_len).sum()
    }

    pub fn ratio_percent(&self) -> f64 {
        ratio_percent(self.archive_size, self.total_original_len())
    }
}

/// Unified listing result for `list` / `info`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListResult {
    Single(ArchiveInfo),
    Pack(PackInfo),
}

/// Why an archive is smaller or larger than the bytes it stores.
#[derive(Debug, Clone, Serialize)]
pub struct ExplainReport {
    /// `shrank`, `overhead` (archive larger than the original bytes), or `same`.
    pub verdict: &'static str,
    pub ratio_percent: f64,
    pub archive_bytes: u64,
    pub original_bytes: u64,
    pub members: Vec<String>,
}

/// Result of a pack operation.
#[derive(Debug, Clone, Serialize)]
pub struct PackStats {
    pub file_count: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: PathBuf,
}

/// Result of unpacking one member.
#[derive(Debug, Clone, Serialize)]
pub struct UnpackMemberStats {
    pub path: String,
    pub original_bytes: u64,
    pub skipped: bool,
}

/// Aggregate unpack result.
#[derive(Debug, Clone, Serialize)]
pub struct UnpackStats {
    pub members: Vec<UnpackMemberStats>,
    pub written: u32,
    pub skipped: u32,
    #[serde(serialize_with = "serialize_path")]
    pub output_dir: PathBuf,
}

/// Options for unpacking a pack archive.
#[derive(Debug, Clone)]
pub struct UnpackOpts {
    /// Skip members whose destination already exists.
    pub skip_existing: bool,
    /// Only extract the member with this exact archive path (if set).
    pub only: Option<String>,
    /// Strip this many leading path components (like `tar --strip-components`).
    pub strip_components: u32,
    /// Overwrite existing destination files. When false, existing files error
    /// unless [`Self::skip_existing`] is true.
    pub force: bool,
    /// Restore mtime/mode recorded in v4 members (unix mode is a no-op elsewhere).
    pub restore_metadata: bool,
}

impl Default for UnpackOpts {
    fn default() -> Self {
        Self {
            skip_existing: false,
            only: None,
            strip_components: 0,
            force: false,
            restore_metadata: true,
        }
    }
}

/// Options for packing a directory into a v3/v4 archive.
#[derive(Debug, Clone, Default)]
pub struct PackOpts {
    /// Glob patterns to exclude.
    pub excludes: Vec<String>,
    /// Only include files modified within the last N days.
    pub newer_than_days: Option<u64>,
    /// Overwrite the output archive if it already exists.
    pub force: bool,
    /// Write a v4 streaming pack instead of v3.
    pub streaming: bool,
}

/// Result of repacking a pack archive with member filters.
#[derive(Debug, Clone, Serialize)]
pub struct RepackStats {
    pub kept: u32,
    pub excluded: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: PathBuf,
}

/// Result of `update` (add/replace/delete members).
#[derive(Debug, Clone, Serialize)]
pub struct UpdateStats {
    pub added: u32,
    pub replaced: u32,
    pub deleted: u32,
    pub kept: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: PathBuf,
}

/// Options for [`update_archive`].
#[derive(Debug, Clone, Default)]
pub struct UpdateOpts {
    /// Files to add or replace: `(source path, archive path)`.
    pub add: Vec<(PathBuf, String)>,
    /// Archive paths to delete.
    pub delete: Vec<String>,
    pub force: bool,
    pub level: Option<i32>,
    pub threads: u32,
    /// Rewrite as v4 even if the input was v3 (and vice versa when false and input is v3).
    pub streaming: Option<bool>,
}

/// Result of merging pack archives.
#[derive(Debug, Clone, Serialize)]
pub struct MergeStats {
    pub file_count: u32,
    pub collisions: u32,
    pub original_bytes: u64,
    pub archive_bytes: u64,
    #[serde(serialize_with = "serialize_path")]
    pub output_path: PathBuf,
}

/// One side of an archive diff entry.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    /// Present only in the first archive.
    OnlyInA,
    /// Present only in the second archive.
    OnlyInB,
    /// Same path in both, different checksum / content.
    Changed,
    /// Same path and same checksum.
    Identical,
}

/// A single path comparison between two archives.
#[derive(Debug, Clone, Serialize)]
pub struct DiffEntry {
    pub path: String,
    pub status: DiffStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_a: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_b: Option<String>,
}

/// Result of comparing two archives.
#[derive(Debug, Clone, Serialize)]
pub struct DiffResult {
    #[serde(serialize_with = "serialize_path")]
    pub archive_a: PathBuf,
    #[serde(serialize_with = "serialize_path")]
    pub archive_b: PathBuf,
    pub entries: Vec<DiffEntry>,
    pub only_in_a: u32,
    pub only_in_b: u32,
    pub changed: u32,
    pub identical: u32,
}

impl DiffResult {
    /// True when both archives have the same members and checksums.
    pub fn is_equal(&self) -> bool {
        self.only_in_a == 0 && self.only_in_b == 0 && self.changed == 0
    }
}

struct FileEntry {
    rel: String,
    abs: PathBuf,
    mtime: Option<u64>,
    mode: Option<u32>,
}

fn open_pack_decoder(path: &Path) -> Result<PackDecoder<BufReader<File>>> {
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    PackDecoder::open(BufReader::new(file))
}

fn read_all_members(path: &Path) -> Result<(u8, i32, Vec<PackedMember>)> {
    let mut decoder = open_pack_decoder(path)?;
    let version = decoder.version;
    let level = decoder.level;
    let mut members = Vec::new();
    while let Some(member) = decoder.next_member(true)? {
        members.push(member);
    }
    Ok((version, level, members))
}

fn write_members(output: &Path, version: u8, level: i32, members: &[PackedMember]) -> Result<u64> {
    ensure_parent_dir(output)?;
    let out_file =
        File::create(output).with_context(|| format!("creating {}", output.display()))?;
    let writer = BufWriter::new(out_file);
    let mut encoder = if version == VERSION_V4 {
        PackEncoder::start_v4(writer, level)?
    } else {
        PackEncoder::start_v3(writer, level, members.len() as u32)?
    };
    for member in members {
        encoder.write_member(member)?;
    }
    encoder.finish()?;
    let archive_bytes = fs::metadata(output)
        .with_context(|| format!("reading metadata for {}", output.display()))?
        .len();
    Ok(archive_bytes)
}

fn verify_plain(member: &PackedMember) -> Result<Vec<u8>> {
    let plain = zstd_decompress_raw(&member.compressed)
        .with_context(|| format!("decompressing {}", member.path))?;
    if plain.len() as u64 != member.original_len {
        bail!(
            "size mismatch for {}: expected {}, got {}",
            member.path,
            member.original_len,
            plain.len()
        );
    }
    let actual = sha256(&plain);
    if actual != member.checksum {
        bail!(
            "checksum mismatch for {}: expected {}, got {}",
            member.path,
            hex::encode(member.checksum),
            hex::encode(actual)
        );
    }
    Ok(plain)
}

/// Pack a directory into a v3 multi-file archive.
///
/// Overwrites `output` if it exists. Prefer [`pack_directory_opts`] for filters
/// and overwrite control.
pub fn pack_directory(
    dir: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    excludes: &[String],
) -> Result<PackStats> {
    pack_directory_opts(
        dir,
        output,
        level,
        threads,
        &PackOpts {
            excludes: excludes.to_vec(),
            newer_than_days: None,
            force: true,
            streaming: false,
        },
        None,
    )
}

/// Pack a directory with filters, force, and optional progress.
///
/// Progress callback receives `(files_done, files_total)` — both are file
/// counts (not bytes) so many small files show a solid overall bar.
pub fn pack_directory_opts(
    dir: &Path,
    output: &Path,
    level: i32,
    threads: u32,
    opts: &PackOpts,
    progress: Option<&ProgressFn<'_>>,
) -> Result<PackStats> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    check_overwrite(output, opts.force)?;

    let exclude_set = build_exclude_set(&opts.excludes)?;
    let mtime_cutoff = opts.newer_than_days.map(|days| {
        SystemTime::now()
            .checked_sub(Duration::from_secs(days.saturating_mul(24 * 60 * 60)))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    });

    let mut files: Vec<FileEntry> = Vec::new();

    for entry in WalkDir::new(dir).follow_links(false).sort_by_file_name() {
        let entry = entry.with_context(|| format!("walking {}", dir.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let abs = entry.path();
        let rel = abs
            .strip_prefix(dir)
            .with_context(|| format!("path {} not under {}", abs.display(), dir.display()))?;
        let rel_str = normalize_archive_path(rel)?;
        if is_excluded(&rel_str, &exclude_set) {
            continue;
        }
        if let Some(cutoff) = mtime_cutoff {
            let modified = fs::metadata(abs)
                .and_then(|m| m.modified())
                .with_context(|| format!("reading mtime for {}", abs.display()))?;
            if modified < cutoff {
                continue;
            }
        }
        files.push(FileEntry {
            rel: rel_str,
            abs: abs.to_path_buf(),
            mtime: file_mtime_unix(abs),
            mode: file_mode_unix(abs),
        });
    }

    if files.is_empty() {
        bail!("no files to pack under {}", dir.display());
    }
    if files.len() > u32::MAX as usize {
        bail!("too many files to pack");
    }

    let total_files = files.len() as u64;
    if let Some(cb) = progress {
        cb(0, total_files);
    }

    let streaming = opts.streaming;
    let packed: Vec<PackedMember> = files
        .par_iter()
        .map(|entry| -> Result<PackedMember> {
            let data =
                fs::read(&entry.abs).with_context(|| format!("reading {}", entry.abs.display()))?;
            let checksum = sha256(&data);
            let compressed = zstd_compress_raw(&data, level, threads)?;
            Ok(PackedMember {
                path: entry.rel.clone(),
                original_len: data.len() as u64,
                checksum,
                mtime: if streaming { entry.mtime } else { None },
                mode: if streaming { entry.mode } else { None },
                compressed_len: compressed.len() as u64,
                compressed,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    if let Some(cb) = progress {
        cb(total_files, total_files);
    }

    let version = if streaming { VERSION_V4 } else { VERSION_V3 };
    let original_bytes: u64 = packed.iter().map(|m| m.original_len).sum();
    let archive_bytes = write_members(output, version, level, &packed)?;

    Ok(PackStats {
        file_count: packed.len() as u32,
        original_bytes,
        archive_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Unpack a pack archive into `output_dir` (overwrites existing members).
pub fn unpack_archive(
    archive: &Path,
    output_dir: &Path,
    skip_existing: bool,
) -> Result<UnpackStats> {
    unpack_archive_opts(
        archive,
        output_dir,
        &UnpackOpts {
            skip_existing,
            only: None,
            strip_components: 0,
            force: true,
            restore_metadata: true,
        },
    )
}

/// Unpack with selective extract, strip-components, and force control.
pub fn unpack_archive_opts(
    archive: &Path,
    output_dir: &Path,
    opts: &UnpackOpts,
) -> Result<UnpackStats> {
    let mut decoder = open_pack_decoder(archive)?;

    fs::create_dir_all(output_dir)
        .with_context(|| format!("creating output directory {}", output_dir.display()))?;

    let mut members = Vec::new();
    let mut written = 0_u32;
    let mut skipped = 0_u32;
    let mut matched_only = false;

    while let Some(member) = decoder.next_member(true)? {
        if let Some(only) = &opts.only {
            if member.path != *only {
                continue;
            }
            matched_only = true;
        }

        let Some(stripped) = strip_path_components(&member.path, opts.strip_components) else {
            members.push(UnpackMemberStats {
                path: member.path,
                original_bytes: member.original_len,
                skipped: true,
            });
            skipped += 1;
            continue;
        };

        let dest = safe_join(output_dir, &stripped)?;
        if dest.exists() {
            if opts.skip_existing {
                members.push(UnpackMemberStats {
                    path: member.path,
                    original_bytes: member.original_len,
                    skipped: true,
                });
                skipped += 1;
                continue;
            }
            if !opts.force {
                bail!(
                    "output already exists: {} (use --force to overwrite or --skip-existing)",
                    dest.display()
                );
            }
        }

        let plain = verify_plain(&member)?;

        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::write(&dest, &plain).with_context(|| format!("writing {}", dest.display()))?;

        if opts.restore_metadata {
            if let Some(mtime) = member.mtime {
                restore_mtime(&dest, mtime)?;
            }
            if let Some(mode) = member.mode {
                restore_mode(&dest, mode)?;
            }
        }

        members.push(UnpackMemberStats {
            path: member.path,
            original_bytes: member.original_len,
            skipped: false,
        });
        written += 1;
    }

    if let Some(only) = &opts.only {
        if !matched_only {
            bail!("member not found in archive: {only}");
        }
    }

    Ok(UnpackStats {
        members,
        written,
        skipped,
        output_dir: output_dir.to_path_buf(),
    })
}

/// List contents of a single-file or pack archive.
pub fn list_archive(path: &Path) -> Result<ListResult> {
    let version = peek_version(path)?;
    if is_pack_version(version) {
        Ok(ListResult::Pack(inspect_pack(path)?))
    } else {
        Ok(ListResult::Single(inspect_file(path)?))
    }
}

fn explain_verdict(archive_bytes: u64, original_bytes: u64) -> &'static str {
    if archive_bytes < original_bytes {
        "shrank"
    } else if archive_bytes > original_bytes {
        "overhead"
    } else {
        "same"
    }
}

/// Compare an archive's on-disk size with the original bytes it contains.
///
/// Pack reports include every member path. Single-file archives leave `members` empty.
pub fn explain_archive(path: &Path) -> Result<ExplainReport> {
    match list_archive(path)? {
        ListResult::Single(info) => {
            let original_bytes = info.header.original_len;
            let archive_bytes = info.compressed_size;
            Ok(ExplainReport {
                verdict: explain_verdict(archive_bytes, original_bytes),
                ratio_percent: info.ratio_percent(),
                archive_bytes,
                original_bytes,
                members: Vec::new(),
            })
        }
        ListResult::Pack(info) => {
            let original_bytes = info.total_original_len();
            let archive_bytes = info.archive_size;
            let ratio_percent = info.ratio_percent();
            let members = info.members.into_iter().map(|member| member.path).collect();
            Ok(ExplainReport {
                verdict: explain_verdict(archive_bytes, original_bytes),
                ratio_percent,
                archive_bytes,
                original_bytes,
                members,
            })
        }
    }
}

/// Inspect a v3/v4 pack archive (metadata only; streams member headers).
pub fn inspect_pack(path: &Path) -> Result<PackInfo> {
    let archive_size = fs::metadata(path)
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .len();
    let mut decoder = open_pack_decoder(path)?;
    let version = decoder.version;
    let level = decoder.level;
    let mut members = Vec::new();
    while let Some(member) = decoder.next_member(false)? {
        members.push(member.info());
    }
    Ok(PackInfo {
        version,
        level,
        file_count: members.len() as u32,
        members,
        archive_size,
        path: path.to_path_buf(),
        kind: "pack",
    })
}

/// Verify all members of a pack archive.
pub fn verify_pack(path: &Path, progress: Option<&ProgressFn<'_>>) -> Result<u64> {
    let mut decoder = open_pack_decoder(path)?;
    let mut total: u64 = 0;
    let mut i = 0_u32;
    while let Some(member) = decoder.next_member(true)? {
        let plain = zstd_decompress_raw(&member.compressed)?;
        if plain.len() as u64 != member.original_len {
            bail!(
                "pack member size mismatch for entry {i}: expected {}, got {}",
                member.original_len,
                plain.len()
            );
        }
        let actual = sha256(&plain);
        if actual != member.checksum {
            bail!(
                "pack member checksum mismatch for entry {i}: expected {}, got {}",
                hex::encode(member.checksum),
                hex::encode(actual)
            );
        }
        total += member.original_len;
        i += 1;
        if let Some(cb) = progress {
            cb(total, 0);
        }
    }
    Ok(total)
}

/// Decompress a single pack member (or whole single-file archive) to `writer`.
///
/// For packs, `member` must be the archive-relative path. For v1/v2
/// single-file archives, `member` is ignored.
pub fn cat_member(archive: &Path, member: Option<&str>, mut writer: impl Write) -> Result<u64> {
    let version = peek_version(archive)?;
    if is_pack_version(version) {
        let member =
            member.ok_or_else(|| anyhow::anyhow!("member path is required for pack archives"))?;
        let data = extract_pack_member(archive, member)?;
        writer
            .write_all(&data)
            .context("writing member data to output")?;
        writer.flush().context("flushing output")?;
        return Ok(data.len() as u64);
    }

    let file = File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let written = decompress_reader(BufReader::new(file), writer, None)?;
    Ok(written)
}

/// Extract and verify one pack member into memory.
pub fn extract_pack_member(archive: &Path, member_path: &str) -> Result<Vec<u8>> {
    let mut decoder = open_pack_decoder(archive)?;
    while let Some(member) = decoder.next_member(true)? {
        if member.path != member_path {
            continue;
        }
        return verify_plain(&member);
    }
    bail!("member not found in archive: {member_path}");
}

/// Compare two archives by member path and checksum (pack) or single-file hash.
pub fn diff_archives(a: &Path, b: &Path) -> Result<DiffResult> {
    let map_a = archive_checksum_map(a)?;
    let map_b = archive_checksum_map(b)?;

    let mut paths: BTreeSet<String> = BTreeSet::new();
    paths.extend(map_a.keys().cloned());
    paths.extend(map_b.keys().cloned());

    let mut entries = Vec::new();
    let mut only_in_a = 0_u32;
    let mut only_in_b = 0_u32;
    let mut changed = 0_u32;
    let mut identical = 0_u32;

    for path in paths {
        let ca = map_a.get(&path);
        let cb = map_b.get(&path);
        let (status, checksum_a, checksum_b) = match (ca, cb) {
            (Some(ha), Some(hb)) if ha == hb => {
                identical += 1;
                (
                    DiffStatus::Identical,
                    Some(hex::encode(ha)),
                    Some(hex::encode(hb)),
                )
            }
            (Some(ha), Some(hb)) => {
                changed += 1;
                (
                    DiffStatus::Changed,
                    Some(hex::encode(ha)),
                    Some(hex::encode(hb)),
                )
            }
            (Some(ha), None) => {
                only_in_a += 1;
                (DiffStatus::OnlyInA, Some(hex::encode(ha)), None)
            }
            (None, Some(hb)) => {
                only_in_b += 1;
                (DiffStatus::OnlyInB, None, Some(hex::encode(hb)))
            }
            (None, None) => unreachable!(),
        };
        entries.push(DiffEntry {
            path,
            status,
            checksum_a,
            checksum_b,
        });
    }

    Ok(DiffResult {
        archive_a: a.to_path_buf(),
        archive_b: b.to_path_buf(),
        entries,
        only_in_a,
        only_in_b,
        changed,
        identical,
    })
}

fn archive_checksum_map(path: &Path) -> Result<BTreeMap<String, [u8; HASH_LEN]>> {
    let version = peek_version(path)?;
    if is_pack_version(version) {
        let info = inspect_pack(path)?;
        let mut map = BTreeMap::new();
        for m in info.members {
            map.insert(m.path, m.checksum);
        }
        return Ok(map);
    }

    let info = inspect_file(path)?;
    let checksum = match info.header.checksum {
        Some(c) => c,
        None => {
            let mut out = Vec::new();
            let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            decompress_reader(BufReader::new(file), &mut out, None)?;
            sha256(&out)
        }
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "<single>".into());
    let mut map = BTreeMap::new();
    map.insert(name, checksum);
    Ok(map)
}

/// Build a tree string of member paths.
pub fn format_path_tree(paths: &[String]) -> String {
    #[derive(Default)]
    struct Node {
        children: BTreeMap<String, Node>,
    }

    let mut root = Node::default();
    for path in paths {
        let mut cur = &mut root;
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for part in &parts {
            cur = cur.children.entry((*part).to_string()).or_default();
        }
    }

    fn render(node: &Node, prefix: &str, lines: &mut Vec<String>) {
        let entries: Vec<_> = node.children.iter().collect();
        for (i, (name, child)) in entries.iter().enumerate() {
            let is_last = i + 1 == entries.len();
            let branch = if is_last { "└── " } else { "├── " };
            lines.push(format!("{prefix}{branch}{name}"));
            let child_prefix = format!("{prefix}{}", if is_last { "    " } else { "│   " });
            render(child, &child_prefix, lines);
        }
    }

    let mut lines = Vec::new();
    render(&root, "", &mut lines);
    lines.join("\n")
}

/// Print member paths of a pack archive as a directory tree.
pub fn archive_tree(path: &Path) -> Result<String> {
    let version = peek_version(path)?;
    if !is_pack_version(version) {
        bail!("tree requires a v3 or v4 pack archive (got version {version})");
    }
    let info = inspect_pack(path)?;
    let paths: Vec<String> = info.members.iter().map(|m| m.path.clone()).collect();
    let mut out = format!("{}\n", path.display());
    let tree = format_path_tree(&paths);
    if !tree.is_empty() {
        out.push_str(&tree);
        out.push('\n');
    }
    Ok(out)
}

/// Rewrite a pack archive, dropping members that match any exclude glob.
///
/// Compressed payloads are copied without re-compression. Output format matches
/// the input unless `streaming` is used via [`repack_archive_as`].
pub fn repack_archive(
    input: &Path,
    output: &Path,
    excludes: &[String],
    force: bool,
) -> Result<RepackStats> {
    repack_archive_as(input, output, excludes, force, None)
}

/// Like [`repack_archive`], with optional output-version override (`Some(true)` = v4).
pub fn repack_archive_as(
    input: &Path,
    output: &Path,
    excludes: &[String],
    force: bool,
    streaming: Option<bool>,
) -> Result<RepackStats> {
    check_overwrite(output, force)?;
    if input == output {
        bail!("repack input and output paths must differ");
    }

    let exclude_set = build_exclude_set(excludes)?;
    let (version, level, members) = read_all_members(input)?;
    let mut kept = Vec::new();
    let mut excluded = 0_u32;
    let mut original_bytes = 0_u64;

    for member in members {
        if is_excluded(&member.path, &exclude_set) {
            excluded += 1;
            continue;
        }
        original_bytes += member.original_len;
        kept.push(member);
    }

    if kept.is_empty() {
        bail!("repack would produce an empty archive (all members excluded)");
    }

    let out_version = match streaming {
        Some(true) => VERSION_V4,
        Some(false) => VERSION_V3,
        None => version,
    };
    let archive_bytes = write_members(output, out_version, level, &kept)?;

    Ok(RepackStats {
        kept: kept.len() as u32,
        excluded,
        original_bytes,
        archive_bytes,
        output_path: output.to_path_buf(),
    })
}

fn compress_new_member(
    source: &Path,
    archive_path: &str,
    level: i32,
    threads: u32,
    with_meta: bool,
) -> Result<PackedMember> {
    let normalized = normalize_archive_path(Path::new(archive_path))?;
    let data = fs::read(source).with_context(|| format!("reading {}", source.display()))?;
    let checksum = sha256(&data);
    let compressed = zstd_compress_raw(&data, level, threads)?;
    Ok(PackedMember {
        path: normalized,
        original_len: data.len() as u64,
        checksum,
        mtime: if with_meta {
            file_mtime_unix(source)
        } else {
            None
        },
        mode: if with_meta {
            file_mode_unix(source)
        } else {
            None
        },
        compressed_len: compressed.len() as u64,
        compressed,
    })
}

/// Add, replace, and/or delete members. Rewrites the archive; existing
/// compressed blobs are copied. In-place update uses temp + rename.
pub fn update_archive(archive: &Path, opts: &UpdateOpts) -> Result<UpdateStats> {
    if opts.add.is_empty() && opts.delete.is_empty() {
        bail!("update requires --add and/or --delete");
    }

    let (in_version, in_level, members) = read_all_members(archive)?;
    let out_version = match opts.streaming {
        Some(true) => VERSION_V4,
        Some(false) => VERSION_V3,
        None => in_version,
    };
    let with_meta = out_version == VERSION_V4;
    let level = opts.level.unwrap_or(in_level);
    let threads = if opts.threads == 0 { 1 } else { opts.threads };

    let mut map: BTreeMap<String, PackedMember> = BTreeMap::new();
    for member in members {
        map.insert(member.path.clone(), member);
    }

    let mut deleted = 0_u32;
    for path in &opts.delete {
        let normalized = normalize_archive_path(Path::new(path))?;
        if map.remove(&normalized).is_none() {
            bail!("member not found in archive: {normalized}");
        }
        deleted += 1;
    }

    let mut added = 0_u32;
    let mut replaced = 0_u32;
    for (source, name) in &opts.add {
        let member = compress_new_member(source, name, level, threads, with_meta)?;
        if map.insert(member.path.clone(), member).is_some() {
            replaced += 1;
        } else {
            added += 1;
        }
    }

    if map.is_empty() {
        bail!("update would produce an empty archive");
    }

    let packed: Vec<PackedMember> = map.into_values().collect();
    let original_bytes: u64 = packed.iter().map(|m| m.original_len).sum();
    let kept = packed.len() as u32;

    let dest = archive;
    check_overwrite(dest, opts.force)?;
    let temp = sibling_temp_path(dest);
    let archive_bytes = match write_members(&temp, out_version, level, &packed) {
        Ok(n) => n,
        Err(err) => {
            let _ = fs::remove_file(&temp);
            return Err(err);
        }
    };
    atomic_replace(&temp, dest)?;
    let archive_bytes = fs::metadata(dest).map(|m| m.len()).unwrap_or(archive_bytes);

    Ok(UpdateStats {
        added,
        replaced,
        deleted,
        kept,
        original_bytes,
        archive_bytes,
        output_path: dest.to_path_buf(),
    })
}

/// Merge pack archives. Later inputs win on path collision.
///
/// Output is v3 unless `streaming` is true. Compressed blobs are copied.
pub fn merge_archives(
    inputs: &[PathBuf],
    output: &Path,
    streaming: bool,
    force: bool,
) -> Result<MergeStats> {
    if inputs.len() < 2 {
        bail!("merge requires at least two input archives");
    }
    check_overwrite(output, force)?;

    let mut map: BTreeMap<String, PackedMember> = BTreeMap::new();
    let mut collisions = 0_u32;
    let mut level = 3_i32;

    for input in inputs {
        let (_version, in_level, members) = read_all_members(input)?;
        level = in_level;
        for member in members {
            if map.insert(member.path.clone(), member).is_some() {
                collisions += 1;
            }
        }
    }

    if map.is_empty() {
        bail!("merge would produce an empty archive");
    }

    let packed: Vec<PackedMember> = map.into_values().collect();
    let original_bytes: u64 = packed.iter().map(|m| m.original_len).sum();
    let version = if streaming { VERSION_V4 } else { VERSION_V3 };
    let archive_bytes = write_members(output, version, level, &packed)?;

    Ok(MergeStats {
        file_count: packed.len() as u32,
        collisions,
        original_bytes,
        archive_bytes,
        output_path: output.to_path_buf(),
    })
}

/// Collect members for grep without going through the public extract API.
pub(crate) fn for_each_member(
    path: &Path,
    mut f: impl FnMut(&PackedMember) -> Result<()>,
) -> Result<()> {
    let mut decoder = open_pack_decoder(path)?;
    while let Some(member) = decoder.next_member(true)? {
        f(&member)?;
    }
    Ok(())
}

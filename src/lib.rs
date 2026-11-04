//! Core library for the `rzc` file compressor.
//!
//! Provides the `.rzst` container format (RZC1), zstd compress/decompress,
//! integrity checking (SHA-256 / BLAKE3), multi-file pack archives (v3 and
//! streaming v4), authenticated encryption (v5), and helpers for CLI tooling.

pub mod chunk;
pub mod compress;
pub mod crypto;
pub mod delta;
pub mod dict;
pub mod format;
pub mod grep;
pub mod pack;
pub mod progress;
pub mod seal;
pub mod serve;
pub mod util;
pub mod volumes;

use std::{
    fs::{self, File},
    io::{self, BufReader},
    path::Path,
};

use anyhow::{bail, Context, Result};
use serde::Serialize;

pub use crate::chunk::{
    blake3_hash, chunk_ranges, chunk_ranges_default, chunk_with_hashes, chunk_with_hashes_default,
    Chunk, DedupIndex, DEFAULT_AVG_CHUNK, DEFAULT_MAX_CHUNK, DEFAULT_MIN_CHUNK,
};
pub use crate::compress::{
    choose_adaptive_level, compress_bytes, compress_bytes_dict, compress_bytes_dry_run,
    compress_bytes_encrypted, compress_bytes_smart, compress_dir_recursive,
    compress_dir_recursive_ex, compress_file, compress_file_dry_run, compress_file_encrypted,
    compress_file_opts, compress_file_opts_dict, compress_file_smart, compress_reader,
    compress_to_path, decompress_bytes_encrypted, decompress_dir_recursive,
    decompress_dir_recursive_ex, decompress_file, decompress_file_encrypted, decompress_file_opts,
    decompress_file_opts_dict, decompress_reader, decompress_reader_dict, decompress_to_path,
    decompress_to_path_dict, inspect_file, scan_bytes, scan_directory, scan_report_html,
    tune_bytes, tune_file, ArchiveInfo, CompressOutcome, CountingSink, DryRunStats, IoStats,
    Preset, ScanFile, ScanMeasure, ScanReport, TuneLevel, TuneRecommendation, TuneReport,
    ADAPTIVE_SAMPLE_SIZE, DEFAULT_LEVEL, SCAN_DEFAULT_LIMIT, SCAN_LEVEL, SCAN_MAX_BYTES,
    SCAN_MAX_LIMIT, TUNE_MAX_BYTES,
};
pub use crate::crypto::{
    decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file, inspect_encrypted, load_password,
    CryptoStats, EncryptParams, EncryptedHeader, EncryptionInfo, DEFAULT_M_COST, DEFAULT_P_COST,
    DEFAULT_T_COST, KDF_ARGON2ID,
};
pub use crate::delta::{apply_delta, build_delta, read_delta_archive, write_delta_archive};
pub use crate::format::{
    is_pack_version, peek_version, read_header, write_header, write_header_v2, Header,
    PackMemberInfo, HASH_LEN, MAGIC, METHOD_STORE, METHOD_ZSTD, VERSION, VERSION_V1, VERSION_V3,
    VERSION_V4, VERSION_V5, VERSION_V6,
};
pub use crate::grep::{grep_archive, GrepMatch, GrepResult, DEFAULT_GREP_MAX_SIZE};
pub use crate::pack::{
    archive_tree, cat_member, diff_archives, explain_archive, extract_pack_member,
    format_path_tree, inspect_pack, list_archive, merge_archives, pack_directory,
    pack_directory_opts, repack_archive, unpack_archive, unpack_archive_opts, update_archive,
    verify_pack, DiffEntry, DiffResult, DiffStatus, ExplainReport, ListResult, MergeStats,
    PackInfo, PackOpts, PackStats, RepackStats, UnpackMemberStats, UnpackOpts, UnpackStats,
    UpdateOpts, UpdateStats,
};
pub use crate::progress::{emit_json_progress, json_progress_callback, ProgressFn};
pub use crate::seal::{
    blake3_sidecar_path, check_seal, seal_archive, seal_archive_with, seal_sidecar_path, SealInfo,
};
pub use crate::serve::{handle_client, serve_archive, serve_site};
pub use crate::util::{
    append_suffix, build_exclude_set, bytes_per_second, check_overwrite, default_decompressed_path,
    display_bytes, format_duration, html_escape, is_excluded, is_stdio_path,
    normalize_archive_path, ratio_percent, resolve_threads, safe_join, sha256,
    strip_path_components,
};
pub use crate::volumes::{join_bytes, join_parts, split_bytes, split_file, JoinStats, SplitStats};

/// Doctor self-test result.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub zstd_roundtrip: bool,
    pub container_v2_roundtrip: bool,
    pub pack_v3_roundtrip: bool,
    pub pack_v4_roundtrip: bool,
    pub encrypted_v5_roundtrip: bool,
    pub messages: Vec<String>,
}

/// Decompress to a sink, verifying original size and checksum (single-file only).
pub fn verify_file(path: &Path, progress: Option<&ProgressFn<'_>>) -> Result<u64> {
    verify_file_dict(path, None, progress)
}

/// Verify a container, optionally with the trained zstd dictionary its payload
/// was compressed with.
///
/// Without the dictionary a dictionary-compressed payload cannot be decoded at
/// all, so verifying one is impossible unless the dictionary is supplied.
pub fn verify_file_dict(
    path: &Path,
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let version = peek_version(path)?;
    if is_pack_version(version) {
        return verify_pack(path, progress);
    }
    if version == VERSION_V5 {
        bail!("this is an encrypted archive (v5); pass --password-env or --password-file");
    }
    let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let reader = BufReader::new(file);
    decompress_reader_dict(reader, io::sink(), dictionary, progress)
}

/// Verify a v5 encrypted archive: decrypt, then verify the inner v2 payload.
pub fn verify_file_encrypted(
    path: &Path,
    password: &[u8],
    dictionary: Option<&[u8]>,
    progress: Option<&ProgressFn<'_>>,
) -> Result<u64> {
    let data = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let inner = decrypt_bytes(&data, password)?;
    decompress_reader_dict(
        std::io::Cursor::new(inner),
        io::sink(),
        dictionary,
        progress,
    )
}

/// Run in-memory round-trip checks to confirm zstd + container formats work.
pub fn doctor() -> DoctorReport {
    let mut messages = Vec::new();
    let mut ok = true;

    let zstd_roundtrip = match (|| -> Result<()> {
        let data = b"doctor zstd probe data with some repetition repetition";
        let compressed = crate::format::zstd_compress_raw(data, 3, 1)?;
        let plain = crate::format::zstd_decompress_raw(&compressed)?;
        if plain != data {
            bail!("zstd payload mismatch");
        }
        Ok(())
    })() {
        Ok(()) => {
            messages.push("zstd roundtrip: ok".into());
            true
        }
        Err(e) => {
            messages.push(format!("zstd roundtrip: FAIL ({e:#})"));
            ok = false;
            false
        }
    };

    let container_v2_roundtrip = match (|| -> Result<()> {
        let data = b"container v2 integrity bytes ".repeat(32);
        let mut buf = Vec::new();
        compress_bytes(&data, &mut buf, 3, 1, None)?;
        let mut out = Vec::new();
        decompress_reader(std::io::Cursor::new(&buf), &mut out, None)?;
        if out != data {
            bail!("v2 payload mismatch");
        }
        Ok(())
    })() {
        Ok(()) => {
            messages.push("container v2 roundtrip: ok".into());
            true
        }
        Err(e) => {
            messages.push(format!("container v2 roundtrip: FAIL ({e:#})"));
            ok = false;
            false
        }
    };

    let pack_v3_roundtrip = match (|| -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("rzc-doctor-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let out_dir = root.join("out");
        fs::create_dir_all(src.join("sub"))?;
        fs::write(src.join("a.txt"), b"alpha alpha alpha")?;
        fs::write(src.join("sub/b.txt"), b"beta beta beta")?;
        let archive = root.join("bundle.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;
        unpack_archive(&archive, &out_dir, false)?;
        if fs::read(out_dir.join("a.txt"))? != b"alpha alpha alpha" {
            bail!("pack member a.txt mismatch");
        }
        if fs::read(out_dir.join("sub/b.txt"))? != b"beta beta beta" {
            bail!("pack member sub/b.txt mismatch");
        }
        let _ = fs::remove_dir_all(&root);
        Ok(())
    })() {
        Ok(()) => {
            messages.push("pack v3 roundtrip: ok".into());
            true
        }
        Err(e) => {
            messages.push(format!("pack v3 roundtrip: FAIL ({e:#})"));
            ok = false;
            false
        }
    };

    let pack_v4_roundtrip = match (|| -> Result<()> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root =
            std::env::temp_dir().join(format!("rzc-doctor-v4-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let out_dir = root.join("out");
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"v4 member a")?;
        fs::write(src.join("b.txt"), b"v4 member b")?;
        let archive = root.join("bundle.rzst");
        pack_directory_opts(
            &src,
            &archive,
            3,
            1,
            &PackOpts {
                force: true,
                streaming: true,
                ..Default::default()
            },
            None,
        )?;
        let info = inspect_pack(&archive)?;
        if info.version != VERSION_V4 {
            bail!("expected v4, got {}", info.version);
        }
        unpack_archive(&archive, &out_dir, false)?;
        if fs::read(out_dir.join("a.txt"))? != b"v4 member a" {
            bail!("v4 member mismatch");
        }
        let _ = fs::remove_dir_all(&root);
        Ok(())
    })() {
        Ok(()) => {
            messages.push("pack v4 roundtrip: ok".into());
            true
        }
        Err(e) => {
            messages.push(format!("pack v4 roundtrip: FAIL ({e:#})"));
            ok = false;
            false
        }
    };

    let encrypted_v5_roundtrip = match (|| -> Result<()> {
        let data = b"encrypted doctor payload ".repeat(16);
        let mut v2 = Vec::new();
        compress_bytes(&data, &mut v2, 3, 1, None)?;
        let v5 = encrypt_bytes(&v2, b"doctor-password", &EncryptParams::default())?;
        if v5.get(4) != Some(&VERSION_V5) {
            bail!("expected v5 magic version");
        }
        let inner = decrypt_bytes(&v5, b"doctor-password")?;
        let mut out = Vec::new();
        decompress_reader(std::io::Cursor::new(&inner), &mut out, None)?;
        if out != data {
            bail!("v5 payload mismatch");
        }
        Ok(())
    })() {
        Ok(()) => {
            messages.push("encrypted v5 roundtrip: ok".into());
            true
        }
        Err(e) => {
            messages.push(format!("encrypted v5 roundtrip: FAIL ({e:#})"));
            ok = false;
            false
        }
    };

    if ok {
        messages.push("all checks passed".into());
    }

    DoctorReport {
        ok,
        zstd_roundtrip,
        container_v2_roundtrip,
        pack_v3_roundtrip,
        pack_v4_roundtrip,
        encrypted_v5_roundtrip,
        messages,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tempfile::tempdir;

    fn sample_text() -> String {
        "Rust compression loves repeated natural language.\n".repeat(8_192)
    }

    #[test]
    fn v2_round_trip_with_hash() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("sample.txt");
        let compressed = temp.path().join("sample.txt.rzst");
        let output = temp.path().join("sample.out.txt");
        let text = sample_text();

        fs::write(&input, text.as_bytes())?;
        compress_file(&input, &compressed, 3, 1, None)?;
        decompress_file(&compressed, &output, None)?;

        assert_eq!(fs::read(&input)?, fs::read(&output)?);
        assert!(fs::metadata(&compressed)?.len() < fs::metadata(&input)?.len());

        let info = inspect_file(&compressed)?;
        assert_eq!(info.header.version, VERSION);
        assert!(info.header.has_checksum());
        assert_eq!(info.header.original_len, text.len() as u64);
        assert_eq!(info.header.checksum, Some(sha256(text.as_bytes())));
        Ok(())
    }

    #[test]
    fn v1_round_trip_backward_compat() -> Result<()> {
        let text = sample_text();
        let mut container = Vec::new();

        write_header(
            &mut container,
            &Header {
                version: VERSION_V1,
                level: 3,
                original_len: text.len() as u64,
                checksum: None,
                method: None,
            },
        )?;
        let mut encoder = zstd::stream::Encoder::new(&mut container, 3)?;
        encoder.write_all(text.as_bytes())?;
        encoder.finish()?;

        let mut out = Vec::new();
        decompress_reader(Cursor::new(&container), &mut out, None)?;
        assert_eq!(out, text.as_bytes());

        let header = read_header(Cursor::new(&container))?;
        assert_eq!(header.version, VERSION_V1);
        assert!(!header.has_checksum());
        Ok(())
    }

    #[test]
    fn bad_checksum_fails() -> Result<()> {
        let text = b"hello integrity check";
        let mut good = Vec::new();
        compress_bytes(text, &mut good, 3, 1, None)?;

        let mut bad = good.clone();
        let hash_offset = 4 + 1 + 4 + 8;
        bad[hash_offset] ^= 0xff;

        let err = decompress_reader(Cursor::new(&bad), io::sink(), None)
            .expect_err("tampered checksum should fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("checksum mismatch"), "unexpected error: {msg}");
        Ok(())
    }

    #[test]
    fn rejects_unknown_container() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("not-rzc.bin");
        let output = temp.path().join("out.txt");

        fs::write(&input, b"not a compressed rzc file")?;
        let error = decompress_file(&input, &output, None).expect_err("invalid magic should fail");

        assert!(error.to_string().contains("invalid file magic"));
        Ok(())
    }

    #[test]
    fn info_parsing() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("data.bin");
        let compressed = temp.path().join("data.bin.rzst");
        fs::write(&input, b"aaaaaaaaaaaaaaaaaaaaaaaa")?;
        compress_file(&input, &compressed, 5, 1, None)?;

        let info = inspect_file(&compressed)?;
        assert_eq!(info.header.version, 2);
        assert_eq!(info.header.level, 5);
        assert_eq!(info.header.original_len, 24);
        assert!(info.header.has_checksum());
        assert!(info.compressed_size > 0);
        assert!(info.ratio_percent() > 0.0);
        Ok(())
    }

    #[test]
    fn verify_ok_and_fail() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("ok.txt");
        let compressed = temp.path().join("ok.txt.rzst");
        fs::write(&input, b"verify me please")?;
        compress_file(&input, &compressed, 3, 1, None)?;

        let n = verify_file(&compressed, None)?;
        assert_eq!(n, b"verify me please".len() as u64);

        let mut bytes = fs::read(&compressed)?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 0x55;
        }
        let bad = temp.path().join("bad.rzst");
        fs::write(&bad, &bytes)?;
        assert!(verify_file(&bad, None).is_err());
        Ok(())
    }

    #[test]
    fn recursive_dir_compress_decompress() -> Result<()> {
        let temp = tempdir()?;
        let root = temp.path().join("tree");
        fs::create_dir_all(root.join("sub"))?;
        fs::write(root.join("a.txt"), b"file a contents repeated ".repeat(50))?;
        fs::write(
            root.join("sub/b.txt"),
            b"file b contents repeated ".repeat(50),
        )?;

        let stats = compress_dir_recursive(&root, 3, 1, None)?;
        assert_eq!(stats.len(), 2);
        assert!(root.join("a.txt.rzst").is_file());
        assert!(root.join("sub/b.txt.rzst").is_file());

        fs::remove_file(root.join("a.txt"))?;
        fs::remove_file(root.join("sub/b.txt"))?;

        let stats = decompress_dir_recursive(&root, None)?;
        assert_eq!(stats.len(), 2);
        assert_eq!(
            fs::read(root.join("a.txt"))?,
            b"file a contents repeated ".repeat(50)
        );
        assert_eq!(
            fs::read(root.join("sub/b.txt"))?,
            b"file b contents repeated ".repeat(50)
        );
        Ok(())
    }

    #[test]
    fn default_paths_are_predictable() {
        assert_eq!(
            append_suffix(Path::new("notes.txt"), ".rzst"),
            PathBuf::from("notes.txt.rzst")
        );
        assert_eq!(
            default_decompressed_path(Path::new("notes.txt.rzst")),
            PathBuf::from("notes.txt")
        );
        assert_eq!(
            default_decompressed_path(Path::new("archive.bin")),
            PathBuf::from("archive.bin.out")
        );
    }

    #[test]
    fn preset_levels() {
        assert_eq!(Preset::Fast.level(), 3);
        assert_eq!(Preset::Balanced.level(), 12);
        assert_eq!(Preset::Max.level(), 19);
        assert_eq!(Preset::parse("FAST").unwrap(), Preset::Fast);
        assert_eq!(Preset::parse("adaptive").unwrap(), Preset::Adaptive);
        assert!(Preset::parse("slow").is_err());
    }

    #[test]
    fn stdin_style_round_trip() -> Result<()> {
        let data = b"stream me through memory";
        let mut compressed = Vec::new();
        compress_reader(Cursor::new(data), &mut compressed, 3, 1, None)?;
        let mut out = Vec::new();
        decompress_reader(Cursor::new(&compressed), &mut out, None)?;
        assert_eq!(out, data);
        Ok(())
    }

    #[test]
    fn smart_store_keeps_incompressible_bytes_and_still_round_trips() -> Result<()> {
        let mut random = Vec::with_capacity(8192);
        for i in 0..256_u32 {
            random.extend_from_slice(&sha256(&i.to_le_bytes()));
        }
        let mut stored_container = Vec::new();
        assert!(compress_bytes_smart(&random, &mut stored_container, 3, 1)?);
        assert_eq!(stored_container[4], VERSION_V6);
        let mut restored = Vec::new();
        decompress_reader(Cursor::new(&stored_container), &mut restored, None)?;
        assert_eq!(restored, random);

        let text = b"smart compression still wins on repetition ".repeat(400);
        let mut compressed = Vec::new();
        assert!(!compress_bytes_smart(&text, &mut compressed, 3, 1)?);
        assert_eq!(compressed[4], VERSION);
        Ok(())
    }

    #[test]
    fn size_mismatch_fails() -> Result<()> {
        let text = b"short";
        let mut container = Vec::new();
        write_header(
            &mut container,
            &Header {
                version: VERSION_V1,
                level: 3,
                original_len: 999,
                checksum: None,
                method: None,
            },
        )?;
        let mut encoder = zstd::stream::Encoder::new(&mut container, 3)?;
        encoder.write_all(text)?;
        encoder.finish()?;

        let err = decompress_reader(Cursor::new(&container), io::sink(), None)
            .expect_err("size mismatch should fail");
        assert!(err.to_string().contains("decompressed size mismatch"));
        Ok(())
    }

    #[test]
    fn pack_unpack_roundtrip() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("proj");
        fs::create_dir_all(src.join("src"))?;
        fs::write(src.join("README"), b"hello pack world ".repeat(20))?;
        fs::write(src.join("src/main.rs"), b"fn main() {}\n".repeat(30))?;

        let archive = temp.path().join("proj.rzst");
        let stats = pack_directory(&src, &archive, 3, 1, &[])?;
        assert_eq!(stats.file_count, 2);
        assert!(stats.archive_bytes > 0);
        assert!(stats.original_bytes > 0);

        let out = temp.path().join("restored");
        let unpack = unpack_archive(&archive, &out, false)?;
        assert_eq!(unpack.written, 2);
        assert_eq!(unpack.skipped, 0);
        assert_eq!(
            fs::read(out.join("README"))?,
            b"hello pack world ".repeat(20)
        );
        assert_eq!(
            fs::read(out.join("src/main.rs"))?,
            b"fn main() {}\n".repeat(30)
        );

        let list = list_archive(&archive)?;
        match list {
            ListResult::Pack(p) => {
                assert_eq!(p.file_count, 2);
                assert_eq!(p.version, VERSION_V3);
                assert_eq!(p.members.len(), 2);
            }
            ListResult::Single(_) => panic!("expected pack"),
        }

        let n = verify_file(&archive, None)?;
        assert_eq!(n, stats.original_bytes);
        Ok(())
    }

    #[test]
    fn pack_exclude_globs() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("tree");
        fs::create_dir_all(src.join("target/debug"))?;
        fs::create_dir_all(src.join(".git"))?;
        fs::write(src.join("keep.txt"), b"keep me")?;
        fs::write(src.join("target/debug/x.o"), b"object")?;
        fs::write(src.join(".git/config"), b"git")?;

        let archive = temp.path().join("bundle.rzst");
        let excludes = vec!["target".into(), "*.git*".into(), ".git".into()];
        let stats = pack_directory(&src, &archive, 3, 1, &excludes)?;
        assert_eq!(stats.file_count, 1);

        let info = inspect_pack(&archive)?;
        assert_eq!(info.members.len(), 1);
        assert_eq!(info.members[0].path, "keep.txt");
        Ok(())
    }

    #[test]
    fn recursive_exclude() -> Result<()> {
        let temp = tempdir()?;
        let root = temp.path().join("tree");
        fs::create_dir_all(root.join("target"))?;
        fs::write(root.join("a.txt"), b"aaaa")?;
        fs::write(root.join("target/skip.bin"), b"bbbb")?;

        let stats = compress_dir_recursive_ex(&root, 3, 1, &["target".into()], false, None)?;
        assert_eq!(stats.len(), 1);
        assert!(root.join("a.txt.rzst").is_file());
        assert!(!root.join("target/skip.bin.rzst").exists());
        Ok(())
    }

    #[test]
    fn dry_run_does_not_write() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("data.txt");
        fs::write(&input, b"dry run payload ".repeat(100))?;
        let out = temp.path().join("data.txt.rzst");

        let dry = compress_file_dry_run(&input, 3, 1)?;
        assert!(!out.exists());
        assert_eq!(dry.input_bytes, 16 * 100);
        assert!(dry.estimated_compressed_bytes > 0);
        assert!(dry.estimated_compressed_bytes < dry.input_bytes);

        compress_file(&input, &out, 3, 1, None)?;
        let real = fs::metadata(&out)?.len();
        assert_eq!(real, dry.estimated_compressed_bytes);
        Ok(())
    }

    #[test]
    fn list_single_and_pack() -> Result<()> {
        let temp = tempdir()?;
        let f = temp.path().join("one.txt");
        fs::write(&f, b"single file")?;
        let single = temp.path().join("one.txt.rzst");
        compress_file(&f, &single, 3, 1, None)?;

        match list_archive(&single)? {
            ListResult::Single(info) => {
                assert_eq!(info.header.original_len, 11);
                assert_eq!(info.kind, "single");
            }
            ListResult::Pack(_) => panic!("expected single"),
        }

        let dir = temp.path().join("d");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("x"), b"x")?;
        let pack = temp.path().join("d.rzst");
        pack_directory(&dir, &pack, 3, 1, &[])?;
        match list_archive(&pack)? {
            ListResult::Pack(p) => assert_eq!(p.file_count, 1),
            ListResult::Single(_) => panic!("expected pack"),
        }
        Ok(())
    }

    #[test]
    fn doctor_passes() {
        let report = doctor();
        assert!(report.ok, "{:?}", report.messages);
        assert!(report.zstd_roundtrip);
        assert!(report.container_v2_roundtrip);
        assert!(report.pack_v3_roundtrip);
        assert!(report.pack_v4_roundtrip);
        assert!(report.encrypted_v5_roundtrip);
    }

    #[test]
    fn skip_existing_decompress() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("x.txt");
        let compressed = temp.path().join("x.txt.rzst");
        let output = temp.path().join("out.txt");
        fs::write(&input, b"original")?;
        compress_file(&input, &compressed, 3, 1, None)?;
        fs::write(&output, b"already here")?;

        let stats = decompress_file_opts(&compressed, &output, true, None)?;
        assert_eq!(fs::read(&output)?, b"already here");
        assert_eq!(stats.output_bytes, b"already here".len() as u64);

        let stats = decompress_file_opts(&compressed, &output, false, None)?;
        assert_eq!(fs::read(&output)?, b"original");
        assert_eq!(stats.output_bytes, b"original".len() as u64);
        Ok(())
    }

    #[test]
    fn unpack_skip_existing() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("s");
        fs::create_dir_all(&src)?;
        fs::write(src.join("f.txt"), b"packed")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let out = temp.path().join("o");
        fs::create_dir_all(&out)?;
        fs::write(out.join("f.txt"), b"keep")?;
        let stats = unpack_archive(&archive, &out, true)?;
        assert_eq!(stats.skipped, 1);
        assert_eq!(stats.written, 0);
        assert_eq!(fs::read(out.join("f.txt"))?, b"keep");
        Ok(())
    }

    #[test]
    fn path_traversal_rejected() {
        assert!(safe_join(Path::new("/tmp/out"), "../etc/passwd").is_err());
        assert!(safe_join(Path::new("/tmp/out"), "ok/../../etc").is_err());
        assert!(normalize_archive_path(Path::new("a/../b")).is_err());
    }

    #[test]
    fn counting_sink_matches_vec_len() -> Result<()> {
        let data = b"count me ".repeat(200);
        let mut sink = CountingSink::default();
        compress_bytes(&data, &mut sink, 3, 1, None)?;
        let mut vec = Vec::new();
        compress_bytes(&data, &mut vec, 3, 1, None)?;
        assert_eq!(sink.bytes, vec.len() as u64);
        Ok(())
    }

    #[test]
    fn unpack_only_member() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(src.join("sub"))?;
        fs::write(src.join("a.txt"), b"aaa")?;
        fs::write(src.join("sub/b.txt"), b"bbb")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let out = temp.path().join("out");
        let stats = unpack_archive_opts(
            &archive,
            &out,
            &UnpackOpts {
                skip_existing: false,
                only: Some("sub/b.txt".into()),
                strip_components: 0,
                force: true,
                ..Default::default()
            },
        )?;
        assert_eq!(stats.written, 1);
        assert!(!out.join("a.txt").exists());
        assert_eq!(fs::read(out.join("sub/b.txt"))?, b"bbb");

        let missing = unpack_archive_opts(
            &archive,
            &temp.path().join("out2"),
            &UnpackOpts {
                only: Some("nope.txt".into()),
                force: true,
                ..Default::default()
            },
        );
        assert!(missing.is_err());
        Ok(())
    }

    #[test]
    fn unpack_strip_components() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(src.join("top/nested"))?;
        fs::write(src.join("top/nested/file.txt"), b"payload")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let out = temp.path().join("out");
        let stats = unpack_archive_opts(
            &archive,
            &out,
            &UnpackOpts {
                strip_components: 1,
                force: true,
                ..Default::default()
            },
        )?;
        assert_eq!(stats.written, 1);
        assert_eq!(fs::read(out.join("nested/file.txt"))?, b"payload");
        assert!(!out.join("top").exists());

        let out2 = temp.path().join("out2");
        let stats = unpack_archive_opts(
            &archive,
            &out2,
            &UnpackOpts {
                strip_components: 2,
                force: true,
                ..Default::default()
            },
        )?;
        assert_eq!(stats.written, 1);
        assert_eq!(fs::read(out2.join("file.txt"))?, b"payload");
        Ok(())
    }

    #[test]
    fn strip_path_components_helper() {
        assert_eq!(
            strip_path_components("a/b/c.txt", 0).as_deref(),
            Some("a/b/c.txt")
        );
        assert_eq!(
            strip_path_components("a/b/c.txt", 1).as_deref(),
            Some("b/c.txt")
        );
        assert_eq!(
            strip_path_components("a/b/c.txt", 2).as_deref(),
            Some("c.txt")
        );
        assert_eq!(strip_path_components("a/b/c.txt", 3), None);
        assert_eq!(strip_path_components("file.txt", 1), None);
    }

    #[test]
    fn cat_member_from_pack() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("hello.txt"), b"hello cat world")?;
        fs::write(src.join("other.txt"), b"other")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let mut out = Vec::new();
        let n = cat_member(&archive, Some("hello.txt"), &mut out)?;
        assert_eq!(n, b"hello cat world".len() as u64);
        assert_eq!(out, b"hello cat world");

        assert!(cat_member(&archive, Some("missing"), &mut Vec::new()).is_err());
        Ok(())
    }

    #[test]
    fn cat_single_file_archive() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("x.txt");
        let compressed = temp.path().join("x.txt.rzst");
        fs::write(&input, b"single cat")?;
        compress_file(&input, &compressed, 3, 1, None)?;

        let mut out = Vec::new();
        let n = cat_member(&compressed, None, &mut out)?;
        assert_eq!(n, 10);
        assert_eq!(out, b"single cat");
        Ok(())
    }

    #[test]
    fn diff_pack_archives() -> Result<()> {
        let temp = tempdir()?;
        let a_dir = temp.path().join("a");
        let b_dir = temp.path().join("b");
        fs::create_dir_all(&a_dir)?;
        fs::create_dir_all(&b_dir)?;
        fs::write(a_dir.join("same.txt"), b"same")?;
        fs::write(b_dir.join("same.txt"), b"same")?;
        fs::write(a_dir.join("only_a.txt"), b"a")?;
        fs::write(b_dir.join("only_b.txt"), b"b")?;
        fs::write(a_dir.join("changed.txt"), b"v1")?;
        fs::write(b_dir.join("changed.txt"), b"v2")?;

        let a = temp.path().join("a.rzst");
        let b = temp.path().join("b.rzst");
        pack_directory(&a_dir, &a, 3, 1, &[])?;
        pack_directory(&b_dir, &b, 3, 1, &[])?;

        let diff = diff_archives(&a, &b)?;
        assert_eq!(diff.identical, 1);
        assert_eq!(diff.only_in_a, 1);
        assert_eq!(diff.only_in_b, 1);
        assert_eq!(diff.changed, 1);
        assert!(!diff.is_equal());

        let same = diff_archives(&a, &a)?;
        assert!(same.is_equal());
        assert_eq!(same.identical, 3);
        Ok(())
    }

    #[test]
    fn diff_single_file_archives() -> Result<()> {
        let temp = tempdir()?;
        let f1 = temp.path().join("one.txt");
        let f2 = temp.path().join("two.txt");
        fs::write(&f1, b"content A")?;
        fs::write(&f2, b"content B")?;
        let a = temp.path().join("one.txt.rzst");
        let b = temp.path().join("two.txt.rzst");
        compress_file(&f1, &a, 3, 1, None)?;
        compress_file(&f2, &b, 3, 1, None)?;

        let diff = diff_archives(&a, &b)?;
        assert_eq!(diff.only_in_a + diff.only_in_b + diff.changed, 2);
        assert!(!diff.is_equal());
        Ok(())
    }

    #[test]
    fn force_refuses_overwrite() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("in.txt");
        let out = temp.path().join("out.rzst");
        fs::write(&input, b"data")?;
        compress_file_opts(&input, &out, 3, 1, true, None)?;
        let err = compress_file_opts(&input, &out, 3, 1, false, None)
            .expect_err("should refuse overwrite");
        assert!(err.to_string().contains("--force"));
        compress_file_opts(&input, &out, 3, 1, true, None)?;

        let dir = temp.path().join("d");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("f"), b"x")?;
        let pack_out = temp.path().join("p.rzst");
        pack_directory_opts(
            &dir,
            &pack_out,
            3,
            1,
            &PackOpts {
                force: true,
                ..Default::default()
            },
            None,
        )?;
        let err = pack_directory_opts(
            &dir,
            &pack_out,
            3,
            1,
            &PackOpts {
                force: false,
                ..Default::default()
            },
            None,
        )
        .expect_err("pack should refuse overwrite");
        assert!(err.to_string().contains("--force"));
        Ok(())
    }

    #[test]
    fn pack_newer_than_days() -> Result<()> {
        use std::time::SystemTime;
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        let recent = src.join("recent.txt");
        let old = src.join("old.txt");
        fs::write(&recent, b"new")?;
        fs::write(&old, b"old")?;

        let ten_days = filetime::FileTime::from_system_time(
            SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60),
        );
        filetime::set_file_mtime(&old, ten_days)?;

        let archive = temp.path().join("a.rzst");
        let stats = pack_directory_opts(
            &src,
            &archive,
            3,
            1,
            &PackOpts {
                newer_than_days: Some(3),
                force: true,
                ..Default::default()
            },
            None,
        )?;
        assert_eq!(stats.file_count, 1);
        let info = inspect_pack(&archive)?;
        assert_eq!(info.members.len(), 1);
        assert_eq!(info.members[0].path, "recent.txt");
        Ok(())
    }

    #[test]
    fn unpack_force_required_when_exists() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("s");
        fs::create_dir_all(&src)?;
        fs::write(src.join("f.txt"), b"packed")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let out = temp.path().join("o");
        fs::create_dir_all(&out)?;
        fs::write(out.join("f.txt"), b"keep")?;

        let err = unpack_archive_opts(
            &archive,
            &out,
            &UnpackOpts {
                force: false,
                skip_existing: false,
                ..Default::default()
            },
        )
        .expect_err("should require force");
        assert!(err.to_string().contains("--force") || err.to_string().contains("already exists"));
        assert_eq!(fs::read(out.join("f.txt"))?, b"keep");

        let stats = unpack_archive_opts(
            &archive,
            &out,
            &UnpackOpts {
                force: true,
                ..Default::default()
            },
        )?;
        assert_eq!(stats.written, 1);
        assert_eq!(fs::read(out.join("f.txt"))?, b"packed");
        Ok(())
    }

    #[test]
    fn format_path_tree_nested() {
        let paths = vec![
            "README".into(),
            "src/main.rs".into(),
            "src/lib.rs".into(),
            "docs/guide.md".into(),
        ];
        let tree = format_path_tree(&paths);
        assert!(tree.contains("README"));
        assert!(tree.contains("src"));
        assert!(tree.contains("main.rs"));
        assert!(tree.contains("lib.rs"));
        assert!(tree.contains("docs"));
        assert!(tree.contains("├──") || tree.contains("└──"));
    }

    #[test]
    fn archive_tree_from_pack() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(src.join("sub"))?;
        fs::write(src.join("a.txt"), b"a")?;
        fs::write(src.join("sub/b.txt"), b"b")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;
        let tree = archive_tree(&archive)?;
        assert!(tree.contains("a.txt"));
        assert!(tree.contains("sub"));
        assert!(tree.contains("b.txt"));
        Ok(())
    }

    #[test]
    fn grep_pack_members() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("notes.txt"), b"hello world\nfind me here\nbye\n")?;
        fs::write(src.join("other.txt"), b"nothing interesting\n")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let result = grep_archive(&archive, "find me", DEFAULT_GREP_MAX_SIZE)?;
        assert_eq!(result.match_count, 1);
        assert_eq!(result.matches[0].member, "notes.txt");
        assert_eq!(result.matches[0].line_number, 2);
        assert!(result.matches[0].line.contains("find me"));

        let re = grep_archive(&archive, r"find\s+me", DEFAULT_GREP_MAX_SIZE)?;
        assert_eq!(re.match_count, 1);
        Ok(())
    }

    #[test]
    fn grep_skips_oversize_members() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("big.txt"), b"secret marker in big file")?;
        let archive = temp.path().join("a.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let result = grep_archive(&archive, "secret", 5)?;
        assert_eq!(result.members_skipped, 1);
        assert_eq!(result.members_searched, 0);
        assert_eq!(result.match_count, 0);
        Ok(())
    }

    #[test]
    fn seal_and_check_roundtrip() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("x.txt");
        let archive = temp.path().join("x.txt.rzst");
        fs::write(&input, b"seal me")?;
        compress_file(&input, &archive, 3, 1, None)?;

        let sealed = seal_archive(&archive)?;
        assert!(sealed.sidecar.exists());
        assert_eq!(sealed.sidecar, seal_sidecar_path(&archive));

        let checked = check_seal(&archive)?;
        assert_eq!(checked.sha256, sealed.sha256);

        let mut bytes = fs::read(&archive)?;
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
        fs::write(&archive, &bytes)?;
        assert!(check_seal(&archive).is_err());
        Ok(())
    }

    #[test]
    fn seal_blake3_roundtrip() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("x.txt");
        let archive = temp.path().join("x.txt.rzst");
        fs::write(&input, b"blake3 seal")?;
        compress_file(&input, &archive, 3, 1, None)?;
        let sealed = seal_archive_with(&archive, true)?;
        assert!(sealed.sidecar.exists());
        assert_eq!(sealed.sidecar, blake3_sidecar_path(&archive));
        let checked = check_seal(&archive)?;
        assert_eq!(checked.sha256, sealed.sha256);
        Ok(())
    }

    #[test]
    fn repack_exclude_members() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("keep.txt"), b"keep")?;
        fs::write(src.join("drop.tmp"), b"tmp")?;
        fs::write(src.join("notes.log"), b"log")?;
        let input = temp.path().join("in.rzst");
        pack_directory(&src, &input, 3, 1, &[])?;
        assert_eq!(inspect_pack(&input)?.file_count, 3);

        let output = temp.path().join("out.rzst");
        let stats = repack_archive(&input, &output, &["*.tmp".into(), "*.log".into()], true)?;
        assert_eq!(stats.kept, 1);
        assert_eq!(stats.excluded, 2);

        let info = inspect_pack(&output)?;
        assert_eq!(info.file_count, 1);
        assert_eq!(info.members[0].path, "keep.txt");

        let err = repack_archive(&input, &output, &["*.tmp".into()], false);
        assert!(err.is_err());
        Ok(())
    }

    #[test]
    fn dictionary_compress_decompress_roundtrip() -> Result<()> {
        let temp = tempdir()?;
        let mut sample_paths = Vec::new();
        for i in 0..16 {
            let path = temp.path().join(format!("rec{i}.json"));
            fs::write(
                &path,
                format!("{{\"id\":{i},\"kind\":\"event\",\"service\":\"auth\",\"ok\":true}}"),
            )?;
            sample_paths.push(path);
        }
        let dict = dict::train_dictionary(&sample_paths, 4096)?;

        let payload = b"{\"id\":99,\"kind\":\"event\",\"service\":\"auth\",\"ok\":true}";
        let mut compressed = Vec::new();
        compress_bytes_dict(payload, &mut compressed, 12, 1, Some(&dict), None)?;

        let mut restored = Vec::new();
        decompress_reader_dict(Cursor::new(&compressed), &mut restored, Some(&dict), None)?;
        assert_eq!(restored, payload);

        let err = decompress_reader_dict(Cursor::new(&compressed), io::sink(), None, None)
            .expect_err("decoding without the dictionary should fail");
        assert!(
            format!("{err:#}").contains("pass --dictionary"),
            "unexpected error: {err:#}"
        );

        let wrong = dict::train_dictionary(&sample_paths, 2048)?;
        if wrong != dict {
            let err =
                decompress_reader_dict(Cursor::new(&compressed), io::sink(), Some(&wrong), None)
                    .expect_err("decoding with the wrong dictionary should fail");
            assert!(
                format!("{err:#}").contains("mismatch")
                    || format!("{err:#}").contains("pass --dictionary"),
                "unexpected error: {err:#}"
            );
        }
        Ok(())
    }

    #[test]
    fn absurd_declared_lengths_error_instead_of_aborting() -> Result<()> {
        let temp = tempdir()?;
        let archive = temp.path().join("hostile.rzst");

        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(3);
        bytes.extend_from_slice(&3_i32.to_le_bytes());
        bytes.extend_from_slice(&1_u32.to_le_bytes());
        bytes.extend_from_slice(&5_u32.to_le_bytes());
        bytes.extend_from_slice(b"a.txt");
        bytes.extend_from_slice(&100_u64.to_le_bytes());
        bytes.extend_from_slice(&[0_u8; HASH_LEN]);
        bytes.extend_from_slice(&0x0000_FFFF_FFFF_FFFF_u64.to_le_bytes());
        fs::write(&archive, &bytes)?;

        let dest = temp.path().join("out");
        let err = unpack_archive(&archive, &dest, false).expect_err("unpack must reject");
        assert!(
            format!("{err:#}").contains("remain in the archive"),
            "unexpected error: {err:#}"
        );
        assert!(list_archive(&archive).is_err(), "list must reject");
        assert!(verify_file(&archive, None).is_err(), "verify must reject");
        Ok(())
    }

    #[test]
    fn format_duration_human() {
        assert_eq!(format_duration(Duration::from_secs(0)), "0s");
        assert!(format_duration(Duration::from_millis(250)).contains('s'));
        assert_eq!(format_duration(Duration::from_secs(65)), "1m 05s");
        assert_eq!(format_duration(Duration::from_secs(3661)), "1h 01m 01s");
    }

    #[test]
    fn v5_encrypt_decrypt_roundtrip() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("secret.txt");
        let archive = temp.path().join("secret.rzst");
        let restored = temp.path().join("out.txt");
        let payload = b"authenticated encryption payload ".repeat(40);
        fs::write(&input, &payload)?;
        compress_file_encrypted(
            &input,
            &archive,
            3,
            1,
            true,
            None,
            b"test-password",
            &EncryptParams::default(),
            None,
        )?;
        assert_eq!(peek_version(&archive)?, VERSION_V5);
        let info = inspect_file(&archive)?;
        assert_eq!(info.kind, "encrypted");
        decompress_file_encrypted(&archive, &restored, b"test-password", false, None, None)?;
        assert_eq!(fs::read(&restored)?, payload);
        verify_file_encrypted(&archive, b"test-password", None, None)?;
        Ok(())
    }

    #[test]
    fn v5_wrong_password_fails() -> Result<()> {
        let temp = tempdir()?;
        let input = temp.path().join("secret.txt");
        let archive = temp.path().join("secret.rzst");
        fs::write(&input, b"hidden")?;
        compress_file_encrypted(
            &input,
            &archive,
            3,
            1,
            true,
            None,
            b"right-password",
            &EncryptParams::default(),
            None,
        )?;
        let err = decompress_file_encrypted(
            &archive,
            &temp.path().join("out"),
            b"wrong-password",
            false,
            None,
            None,
        )
        .expect_err("wrong password");
        assert!(
            format!("{err:#}").contains("incorrect password"),
            "unexpected: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn v4_pack_unpack_list_verify() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(src.join("sub"))?;
        fs::write(src.join("a.txt"), b"v4-a")?;
        fs::write(src.join("sub/b.txt"), b"v4-b")?;
        let archive = temp.path().join("bundle.rzst");
        pack_directory_opts(
            &src,
            &archive,
            3,
            1,
            &PackOpts {
                force: true,
                streaming: true,
                ..Default::default()
            },
            None,
        )?;
        let info = inspect_pack(&archive)?;
        assert_eq!(info.version, VERSION_V4);
        assert_eq!(info.file_count, 2);
        assert!(info.members.iter().any(|m| m.path == "a.txt"));
        let n = verify_file(&archive, None)?;
        assert_eq!(n, 4 + 4);
        let out = temp.path().join("out");
        unpack_archive(&archive, &out, false)?;
        assert_eq!(fs::read(out.join("a.txt"))?, b"v4-a");
        assert_eq!(fs::read(out.join("sub/b.txt"))?, b"v4-b");
        let mut cat = Vec::new();
        cat_member(&archive, Some("a.txt"), &mut cat)?;
        assert_eq!(cat, b"v4-a");
        Ok(())
    }

    #[test]
    fn v4_absurd_declared_lengths_error() -> Result<()> {
        let temp = tempdir()?;
        let archive = temp.path().join("hostile-v4.rzst");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(VERSION_V4);
        bytes.extend_from_slice(&3_i32.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&5_u32.to_le_bytes());
        bytes.extend_from_slice(b"a.txt");
        bytes.extend_from_slice(&100_u64.to_le_bytes());
        bytes.extend_from_slice(&[0_u8; HASH_LEN]);
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        bytes.extend_from_slice(&0x0000_FFFF_FFFF_FFFF_u64.to_le_bytes());
        fs::write(&archive, &bytes)?;
        let dest = temp.path().join("out");
        let err = unpack_archive(&archive, &dest, false).expect_err("unpack must reject");
        assert!(
            format!("{err:#}").contains("remain in the archive"),
            "unexpected error: {err:#}"
        );
        Ok(())
    }

    #[test]
    fn update_add_and_delete() -> Result<()> {
        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("keep.txt"), b"keep")?;
        fs::write(src.join("gone.txt"), b"gone")?;
        let archive = temp.path().join("bundle.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let extra = temp.path().join("extra.txt");
        fs::write(&extra, b"extra")?;
        update_archive(
            &archive,
            &UpdateOpts {
                add: vec![(extra, "path/in/archive.txt".into())],
                delete: vec!["gone.txt".into()],
                force: true,
                threads: 1,
                ..Default::default()
            },
        )?;
        let info = inspect_pack(&archive)?;
        let paths: Vec<_> = info.members.iter().map(|m| m.path.as_str()).collect();
        assert!(paths.contains(&"keep.txt"));
        assert!(paths.contains(&"path/in/archive.txt"));
        assert!(!paths.contains(&"gone.txt"));
        Ok(())
    }

    #[test]
    fn merge_later_archive_wins() -> Result<()> {
        let temp = tempdir()?;
        let a_dir = temp.path().join("a");
        let b_dir = temp.path().join("b");
        fs::create_dir_all(&a_dir)?;
        fs::create_dir_all(&b_dir)?;
        fs::write(a_dir.join("shared.txt"), b"from-a")?;
        fs::write(a_dir.join("only_a.txt"), b"a")?;
        fs::write(b_dir.join("shared.txt"), b"from-b")?;
        fs::write(b_dir.join("only_b.txt"), b"b")?;
        let a = temp.path().join("a.rzst");
        let b = temp.path().join("b.rzst");
        pack_directory(&a_dir, &a, 3, 1, &[])?;
        pack_directory(&b_dir, &b, 3, 1, &[])?;
        let out = temp.path().join("merged.rzst");
        let stats = merge_archives(&[a, b], &out, false, true)?;
        assert_eq!(stats.collisions, 1);
        assert_eq!(stats.file_count, 3);
        let dest = temp.path().join("unpacked");
        unpack_archive(&out, &dest, false)?;
        assert_eq!(fs::read(dest.join("shared.txt"))?, b"from-b");
        assert_eq!(fs::read(dest.join("only_a.txt"))?, b"a");
        assert_eq!(fs::read(dest.join("only_b.txt"))?, b"b");
        Ok(())
    }

    #[test]
    fn adaptive_level_produces_valid_archive() -> Result<()> {
        let data = sample_text();
        let level = choose_adaptive_level(data.as_bytes())?;
        assert!(level == 3 || level == 15);
        let mut compressed = Vec::new();
        compress_bytes(data.as_bytes(), &mut compressed, level, 1, None)?;
        let mut out = Vec::new();
        decompress_reader(Cursor::new(&compressed), &mut out, None)?;
        assert_eq!(out, data.as_bytes());
        Ok(())
    }

    #[test]
    fn serve_lists_a_member() -> Result<()> {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::thread;
        use std::time::Duration as StdDuration;

        let temp = tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join("notes.txt"), b"hello from serve")?;
        let archive = temp.path().join("bundle.rzst");
        pack_directory(&src, &archive, 3, 1, &[])?;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let archive_for_thread = archive.clone();
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_client(stream, &archive_for_thread);
            }
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_client(stream, &archive_for_thread);
            }
        });
        thread::sleep(StdDuration::from_millis(50));

        let mut s = TcpStream::connect(addr)?;
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
        let mut body = Vec::new();
        s.read_to_end(&mut body)?;
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("notes.txt"), "listing missing member: {text}");

        let mut s = TcpStream::connect(addr)?;
        s.write_all(
            b"GET /raw/notes.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )?;
        let mut body = Vec::new();
        s.read_to_end(&mut body)?;
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("hello from serve"),
            "raw member missing payload: {text}"
        );
        Ok(())
    }
}

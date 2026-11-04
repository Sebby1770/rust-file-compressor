//! End-to-end tests driving the real `rzc` binary via `assert_cmd`.
//!
//! The unit tests in `src/` cover the library; these cover the contract users
//! actually depend on — argument parsing, exit codes, stdout/stderr text, and
//! what ends up on disk. Every subcommand gets at least one success path, and
//! the failure paths assert the actual error text so the messages stay
//! actionable.

use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::Result;
use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn rzc() -> Command {
    Command::cargo_bin("rzc").expect("rzc binary builds")
}

/// Compressible sample text (repetitive so ratios are meaningful).
fn sample_text() -> Vec<u8> {
    b"rzc integration corpus with plenty of repetition \n"
        .repeat(256)
        .to_vec()
}

/// Build a small directory tree and return its path.
fn make_tree(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("docs"))?;
    fs::write(
        root.join("src/main.rs"),
        "fn main() { println!(\"hi\"); }\n",
    )?;
    fs::write(root.join("src/lib.rs"), sample_text())?;
    fs::write(root.join("docs/readme.md"), "# Title\n\nSome TODO text.\n")?;
    fs::write(root.join("notes.txt"), "loose file\n")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Help / completions
// ---------------------------------------------------------------------------

#[test]
fn help_lists_every_subcommand() {
    let assert = rzc().arg("--help").assert().success();
    let help = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    for sub in [
        "compress",
        "decompress",
        "dict",
        "pack",
        "unpack",
        "cat",
        "diff",
        "list",
        "info",
        "verify",
        "doctor",
        "completions",
        "tree",
        "grep",
        "seal",
        "check",
        "repack",
        "bench",
        "update",
        "merge",
        "serve",
        "hash",
        "split",
        "join",
        "delta",
        "patch",
        "tune",
        "explain",
        "scan",
        "site",
    ] {
        assert!(help.contains(sub), "--help output is missing `{sub}`");
    }
}

#[test]
fn completions_emit_shell_specific_markers() {
    rzc()
        .args(["completions", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("_rzc"));
    rzc()
        .args(["completions", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::contains("#compdef"));
}

// ---------------------------------------------------------------------------
// Single-file roundtrips
// ---------------------------------------------------------------------------

#[test]
fn compress_decompress_roundtrip_is_byte_identical() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    let restored = temp.path().join("restored.txt");
    let data = sample_text();
    fs::write(&input, &data)?;

    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("Ratio"));

    rzc()
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success();

    assert_eq!(fs::read(&restored)?, data);
    Ok(())
}

#[test]
fn stdin_stdout_pipe_roundtrip() -> Result<()> {
    let data = sample_text();

    let compressed = rzc()
        .args(["compress", "-", "-o", "-"])
        .write_stdin(data.clone())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert!(!compressed.is_empty());

    let restored = rzc()
        .args(["decompress", "-", "-o", "-"])
        .write_stdin(compressed)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_eq!(restored, data);
    Ok(())
}

#[test]
fn preset_max_is_recorded_as_level_19() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    fs::write(&input, sample_text())?;

    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .args(["--preset", "max"])
        .assert()
        .success();

    rzc()
        .arg("info")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("19"));
    Ok(())
}

#[test]
fn verify_accepts_intact_and_rejects_truncated() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    fs::write(&input, sample_text())?;
    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc().arg("verify").arg(&archive).assert().success();

    // Lop off the tail: the payload no longer matches the recorded size/hash.
    let mut bytes = fs::read(&archive)?;
    bytes.truncate(bytes.len() - 8);
    fs::write(&archive, &bytes)?;
    rzc().arg("verify").arg(&archive).assert().failure();
    Ok(())
}

#[test]
fn recursive_tree_roundtrip() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let original = fs::read(tree.join("src/lib.rs"))?;

    rzc()
        .arg("compress")
        .arg(&tree)
        .arg("--recursive")
        .assert()
        .success();
    assert!(tree.join("src/lib.rs.rzst").exists());

    // Remove the plain files so decompress must recreate them.
    fs::remove_file(tree.join("src/lib.rs"))?;
    rzc()
        .arg("decompress")
        .arg(&tree)
        .arg("--recursive")
        .assert()
        .success();
    assert_eq!(fs::read(tree.join("src/lib.rs"))?, original);
    Ok(())
}

// ---------------------------------------------------------------------------
// Pack archives
// ---------------------------------------------------------------------------

#[test]
fn pack_list_unpack_roundtrip() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    let dest = temp.path().join("out");

    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("main.rs"));

    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .assert()
        .success();

    assert_eq!(
        fs::read(dest.join("src/lib.rs"))?,
        fs::read(tree.join("src/lib.rs"))?
    );
    assert_eq!(
        fs::read(dest.join("docs/readme.md"))?,
        fs::read(tree.join("docs/readme.md"))?
    );
    Ok(())
}

#[test]
fn unpack_refuses_to_clobber_without_force() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    let dest = temp.path().join("out");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();
    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .assert()
        .success();

    // Second unpack over the same destination must refuse...
    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .assert()
        .failure();

    // ...until --force is given.
    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .arg("--force")
        .assert()
        .success();
    Ok(())
}

#[test]
fn unpack_only_extracts_a_single_member() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    let dest = temp.path().join("out");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .args(["--only", "notes.txt"])
        .assert()
        .success();

    assert!(dest.join("notes.txt").exists());
    assert!(
        !dest.join("src/lib.rs").exists(),
        "--only must not extract other members"
    );
    Ok(())
}

#[test]
fn pack_exclude_drops_matching_members() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");

    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .args(["--exclude", "*.md"])
        .assert()
        .success();

    rzc()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("readme.md").not());
    Ok(())
}

#[test]
fn cat_streams_one_member_to_stdout() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    let out = rzc()
        .arg("cat")
        .arg(&archive)
        .arg("notes.txt")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(out, b"loose file\n");
    Ok(())
}

#[test]
fn diff_reports_identical_and_differing_archives() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let a = temp.path().join("a.rzst");
    let b = temp.path().join("b.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&a)
        .assert()
        .success();
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&b)
        .assert()
        .success();

    // Same inputs -> no differences (exit 0).
    rzc().arg("diff").arg(&a).arg(&b).assert().success();

    // Change a member and repack: diff must now report a difference.
    fs::write(tree.join("notes.txt"), "changed content\n")?;
    let c = temp.path().join("c.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&c)
        .assert()
        .success();
    rzc().arg("diff").arg(&a).arg(&c).assert().failure();
    Ok(())
}

#[test]
fn tree_and_grep_inspect_pack_contents() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc()
        .arg("tree")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("src"));

    // grep searches decompressed member text.
    rzc()
        .arg("grep")
        .arg("TODO")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("readme.md"));
    Ok(())
}

#[test]
fn seal_then_check_validates_and_detects_tampering() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    fs::write(&input, sample_text())?;
    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc().arg("seal").arg(&archive).assert().success();
    rzc().arg("check").arg(&archive).assert().success();

    // Flip a payload byte: the seal must no longer match.
    let mut bytes = fs::read(&archive)?;
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&archive, &bytes)?;
    rzc().arg("check").arg(&archive).assert().failure();
    Ok(())
}

#[test]
fn repack_drops_excluded_members() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    let repacked = temp.path().join("slim.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    rzc()
        .arg("repack")
        .arg(&archive)
        .arg("-o")
        .arg(&repacked)
        .args(["--exclude", "*.md"])
        .assert()
        .success();

    rzc()
        .arg("list")
        .arg(&repacked)
        .assert()
        .success()
        .stdout(predicate::str::contains("readme.md").not());
    Ok(())
}

#[test]
fn doctor_self_test_passes() {
    rzc().arg("doctor").assert().success();
}

// ---------------------------------------------------------------------------
// Dictionaries
// ---------------------------------------------------------------------------

#[test]
fn dict_train_then_roundtrip_with_dictionary() -> Result<()> {
    let temp = tempdir()?;
    let samples = temp.path().join("samples");
    fs::create_dir_all(&samples)?;
    for i in 0..12 {
        fs::write(
            samples.join(format!("rec{i}.json")),
            format!("{{\"id\":{i},\"kind\":\"event\",\"service\":\"auth\",\"ok\":true}}"),
        )?;
    }
    let dict = temp.path().join("corpus.dict");
    rzc()
        .args(["dict", "train"])
        .arg(&samples)
        .arg("-o")
        .arg(&dict)
        .assert()
        .success();
    assert!(dict.exists());

    let input = samples.join("rec1.json");
    let archive = temp.path().join("rec1.rzst");
    let restored = temp.path().join("rec1.out.json");
    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .arg("--dictionary")
        .arg(&dict)
        .assert()
        .success();

    // Without the dictionary the error must name the flag that fixes it.
    rzc()
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(temp.path().join("nope.json"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("--dictionary"));

    rzc()
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(&restored)
        .arg("--dictionary")
        .arg(&dict)
        .assert()
        .success();
    assert_eq!(fs::read(&restored)?, fs::read(&input)?);

    // `verify` must be able to act on the advice its own error gives. Without
    // --dictionary it fails and names the flag; with it, verification passes.
    // (Regression: the flag was missing from `verify`, so the error told the
    // user to do something the subcommand could not do.)
    rzc()
        .arg("verify")
        .arg(&archive)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--dictionary"));

    rzc()
        .arg("verify")
        .arg(&archive)
        .arg("--dictionary")
        .arg(&dict)
        .assert()
        .success()
        .stdout(predicate::str::contains("OK"));
    Ok(())
}

#[test]
fn dict_train_rejects_too_few_samples() -> Result<()> {
    let temp = tempdir()?;
    let samples = temp.path().join("samples");
    fs::create_dir_all(&samples)?;
    for i in 0..3 {
        fs::write(samples.join(format!("s{i}.txt")), "tiny\n")?;
    }
    rzc()
        .args(["dict", "train"])
        .arg(&samples)
        .arg("-o")
        .arg(temp.path().join("d.dict"))
        .assert()
        .failure();
    Ok(())
}

// ---------------------------------------------------------------------------
// Failure paths
// ---------------------------------------------------------------------------

#[test]
fn decompress_rejects_a_non_rzc_file() -> Result<()> {
    let temp = tempdir()?;
    let bogus = temp.path().join("not-an-archive.rzst");
    fs::write(&bogus, b"this is definitely not a container")?;
    rzc()
        .arg("decompress")
        .arg(&bogus)
        .arg("-o")
        .arg(temp.path().join("out"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("magic"));
    Ok(())
}

#[test]
fn missing_input_path_is_named_in_the_error() -> Result<()> {
    let temp = tempdir()?;
    let missing = temp.path().join("does-not-exist.txt");
    rzc()
        .arg("compress")
        .arg(&missing)
        .arg("-o")
        .arg(temp.path().join("out.rzst"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("does-not-exist"));
    Ok(())
}

#[test]
fn recursive_compress_rejects_a_plain_file() -> Result<()> {
    let temp = tempdir()?;
    let file = temp.path().join("plain.txt");
    fs::write(&file, b"not a directory")?;
    rzc()
        .arg("compress")
        .arg(&file)
        .arg("--recursive")
        .assert()
        .failure()
        .stderr(predicate::str::contains("directory"));
    Ok(())
}

#[test]
fn encrypt_roundtrip_and_wrong_password() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    let restored = temp.path().join("out.txt");
    fs::write(&input, sample_text())?;

    rzc()
        .env("RZC_PASSWORD", "cli-secret")
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .args(["--password-env", "RZC_PASSWORD"])
        .assert()
        .success();

    rzc()
        .arg("info")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("5"));

    rzc()
        .env("RZC_PASSWORD", "wrong")
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(temp.path().join("nope.txt"))
        .args(["--password-env", "RZC_PASSWORD"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("incorrect password"));

    rzc()
        .env("RZC_PASSWORD", "cli-secret")
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(&restored)
        .args(["--password-env", "RZC_PASSWORD"])
        .assert()
        .success();
    assert_eq!(fs::read(&restored)?, sample_text());
    Ok(())
}

#[test]
fn streaming_pack_roundtrip() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    let dest = temp.path().join("out");

    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .arg("--streaming")
        .assert()
        .success();

    rzc().arg("list").arg(&archive).assert().success().stdout(
        predicate::str::contains("Version:         4").and(predicate::str::contains("main.rs")),
    );

    rzc().arg("verify").arg(&archive).assert().success();

    rzc()
        .arg("unpack")
        .arg(&archive)
        .arg("-o")
        .arg(&dest)
        .assert()
        .success();
    assert_eq!(
        fs::read(dest.join("notes.txt"))?,
        fs::read(tree.join("notes.txt"))?
    );
    Ok(())
}

#[test]
fn update_add_and_delete_members() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    let extra = temp.path().join("extra.txt");
    fs::write(&extra, b"extra member\n")?;
    rzc()
        .arg("update")
        .arg(&archive)
        .arg("--add")
        .arg(&extra)
        .args(["--name", "path/in/archive.txt"])
        .arg("--force")
        .assert()
        .success();

    rzc()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("path/in/archive.txt"));

    rzc()
        .arg("update")
        .arg(&archive)
        .args(["--delete", "notes.txt"])
        .arg("--force")
        .assert()
        .success();

    rzc()
        .arg("list")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("notes.txt").not());
    Ok(())
}

#[test]
fn merge_collision_later_wins() -> Result<()> {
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
    let merged = temp.path().join("merged.rzst");
    let dest = temp.path().join("out");
    rzc()
        .arg("pack")
        .arg(&a_dir)
        .arg("-o")
        .arg(&a)
        .assert()
        .success();
    rzc()
        .arg("pack")
        .arg(&b_dir)
        .arg("-o")
        .arg(&b)
        .assert()
        .success();
    rzc()
        .arg("merge")
        .arg(&a)
        .arg(&b)
        .arg("-o")
        .arg(&merged)
        .assert()
        .success();
    rzc()
        .arg("unpack")
        .arg(&merged)
        .arg("-o")
        .arg(&dest)
        .assert()
        .success();
    assert_eq!(fs::read(dest.join("shared.txt"))?, b"from-b");
    assert_eq!(fs::read(dest.join("only_a.txt"))?, b"a");
    Ok(())
}

#[test]
fn adaptive_preset_writes_valid_archive() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    let restored = temp.path().join("out.txt");
    fs::write(&input, sample_text())?;
    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&archive)
        .args(["--preset", "adaptive"])
        .assert()
        .success();
    rzc().arg("verify").arg(&archive).assert().success();
    rzc()
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success();
    assert_eq!(fs::read(&restored)?, sample_text());
    Ok(())
}

#[test]
fn site_page_introduces_the_compressor() -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("rzc"))
        .args(["site", "--port", "0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !line.contains(&b'\n') && std::time::Instant::now() < deadline {
        match stdout.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => line.push(byte[0]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = child.kill();
                return Err(err.into());
            }
        }
    }
    let text = String::from_utf8_lossy(&line);
    let url = text
        .trim()
        .strip_prefix("Listening on ")
        .unwrap_or("")
        .trim_end_matches('/');
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "unexpected listen line: {text}"
    );
    let addr = url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body)?;
    let _ = child.kill();
    let _ = child.wait();
    let page = String::from_utf8_lossy(&body);
    assert!(page.contains("Smaller files"), "{page}");
    assert!(page.contains("scan ./data"), "{page}");
    Ok(())
}

#[test]
fn serve_lists_a_member() -> Result<()> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    make_tree(&tree)?;
    let archive = temp.path().join("bundle.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();

    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("rzc"))
        .arg("serve")
        .arg(&archive)
        .args(["--port", "0"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !line.contains(&b'\n') && std::time::Instant::now() < deadline {
        match stdout.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => line.push(byte[0]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = child.kill();
                return Err(err.into());
            }
        }
    }
    let text = String::from_utf8_lossy(&line);
    let url = text
        .trim()
        .strip_prefix("Listening on ")
        .unwrap_or("")
        .trim_end_matches('/');
    assert!(
        url.starts_with("http://127.0.0.1:"),
        "unexpected listen line: {text}"
    );
    let addr = url.trim_start_matches("http://");

    let mut stream = TcpStream::connect(addr)?;
    stream.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut body = Vec::new();
    stream.read_to_end(&mut body)?;
    let page = String::from_utf8_lossy(&body);
    let _ = child.kill();
    let _ = child.wait();
    assert!(page.contains("notes.txt"), "listing missing member: {page}");
    Ok(())
}

/// A crafted pack header can declare an absurd member length. It must produce
/// an ordinary error, never an allocator abort (see the bounded-read fix).
#[test]
fn hostile_pack_header_errors_instead_of_aborting() -> Result<()> {
    let temp = tempdir()?;
    let hostile = temp.path().join("hostile.rzst");

    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"RZC1");
    bytes.push(3); // pack format v3
    bytes.extend_from_slice(&3_i32.to_le_bytes()); // level
    bytes.extend_from_slice(&1_u32.to_le_bytes()); // file_count
    bytes.extend_from_slice(&5_u32.to_le_bytes()); // path_len
    bytes.extend_from_slice(b"a.txt");
    bytes.extend_from_slice(&100_u64.to_le_bytes()); // original_len
    bytes.extend_from_slice(&[0_u8; 32]); // sha256
    bytes.extend_from_slice(&0x0000_FFFF_FFFF_FFFF_u64.to_le_bytes()); // 281 TB
    fs::write(&hostile, &bytes)?;

    for args in [vec!["unpack"], vec!["list"], vec!["verify"]] {
        let mut cmd = rzc();
        cmd.args(&args).arg(&hostile);
        if args[0] == "unpack" {
            cmd.arg("-o").arg(temp.path().join("out"));
        }
        // Must exit with a normal failure, not a signal/abort.
        let output = cmd.assert().failure().get_output().clone();
        assert!(
            output.status.code().is_some(),
            "`rzc {}` died from a signal instead of returning an error",
            args[0]
        );
    }
    Ok(())
}

#[test]
fn smart_stores_incompressible_bytes_and_round_trips() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("noise.bin");
    let archive = temp.path().join("noise.rzst");
    let restored = temp.path().join("restored.bin");
    let mut data = vec![0_u8; 8192];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut data)?;
    fs::write(&input, &data)?;

    rzc()
        .arg("compress")
        .arg(&input)
        .arg("--smart")
        .arg("-o")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("Smart store"));

    let archive_bytes = fs::read(&archive)?;
    assert_eq!(
        archive_bytes[4], 6,
        "incompressible input should use container v6"
    );

    rzc()
        .arg("decompress")
        .arg(&archive)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success();
    assert_eq!(fs::read(&restored)?, data);
    Ok(())
}

#[test]
fn smart_keeps_v2_when_zstd_shrinks_the_file() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("sample.txt");
    let archive = temp.path().join("sample.rzst");
    fs::write(&input, sample_text())?;

    rzc()
        .arg("compress")
        .arg(&input)
        .arg("--smart")
        .arg("-o")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("Smart store").not());

    assert_eq!(fs::read(&archive)?[4], 2);
    Ok(())
}

#[test]
fn split_and_join_round_trip() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("payload.bin");
    let parts = temp.path().join("parts");
    let restored = temp.path().join("restored.bin");
    let data = sample_text();
    fs::write(&input, &data)?;

    rzc()
        .arg("split")
        .arg(&input)
        .arg("--size")
        .arg("64")
        .arg("-o")
        .arg(&parts)
        .assert()
        .success()
        .stdout(predicate::str::contains("part"));

    rzc()
        .arg("join")
        .arg(&parts)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success()
        .stdout(predicate::str::contains("Joined"));

    assert_eq!(fs::read(&restored)?, data);
    Ok(())
}

#[test]
fn delta_and_patch_round_trip() -> Result<()> {
    let temp = tempdir()?;
    let old = temp.path().join("old.txt");
    let new = temp.path().join("new.txt");
    let patch = temp.path().join("change.rzst");
    let restored = temp.path().join("restored.txt");
    let old_bytes = sample_text();
    let mut new_bytes = old_bytes.clone();
    new_bytes.extend_from_slice(b"\nappended trailer that changes the file\n");
    fs::write(&old, &old_bytes)?;
    fs::write(&new, &new_bytes)?;

    rzc()
        .arg("delta")
        .arg(&old)
        .arg(&new)
        .arg("-o")
        .arg(&patch)
        .assert()
        .success()
        .stdout(predicate::str::contains("Delta"));

    rzc()
        .arg("patch")
        .arg(&old)
        .arg(&patch)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success()
        .stdout(predicate::str::contains("Patched"));

    assert_eq!(fs::read(&restored)?, new_bytes);

    let wrong = temp.path().join("wrong.txt");
    fs::write(&wrong, b"this is not the base file\n")?;
    rzc()
        .arg("patch")
        .arg(&wrong)
        .arg(&patch)
        .arg("-o")
        .arg(temp.path().join("bad.txt"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("base file does not match"));
    Ok(())
}

#[test]
fn split_join_delta_and_patch_emit_json() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("payload.bin");
    let parts = temp.path().join("parts");
    let restored = temp.path().join("restored.bin");
    let data = sample_text();
    fs::write(&input, &data)?;

    rzc()
        .args(["split", "--json", "--size", "1K"])
        .arg(&input)
        .arg("-o")
        .arg(&parts)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"parts\""));

    rzc()
        .args(["join", "--json"])
        .arg(&parts)
        .arg("-o")
        .arg(&restored)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total_bytes\""));

    let changed = temp.path().join("changed.bin");
    let patch = temp.path().join("change.rzst");
    let patched = temp.path().join("patched.bin");
    fs::write(&changed, b"a different payload for the delta json test\n")?;
    rzc()
        .args(["delta", "--json"])
        .arg(&input)
        .arg(&changed)
        .arg("-o")
        .arg(&patch)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"bytes\""));
    rzc()
        .args(["patch", "--json"])
        .arg(&input)
        .arg(&patch)
        .arg("-o")
        .arg(&patched)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"bytes\""));
    assert_eq!(fs::read(&patched)?, fs::read(&changed)?);
    Ok(())
}

#[test]
fn hash_of_a_file_matches_the_decoded_archive() -> Result<()> {
    let temp = tempdir()?;
    let input = temp.path().join("note.txt");
    let archived = temp.path().join("note.rzst");
    let payload = b"harvest hollow";
    fs::write(&input, payload)?;
    rzc()
        .args(["compress", "--force"])
        .arg(&input)
        .arg("-o")
        .arg(&archived)
        .assert()
        .success();
    let digest = rust_file_compressor::sha256(payload);
    let hex_digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    rzc()
        .args(["hash", "--json"])
        .arg(&input)
        .assert()
        .success()
        .stdout(predicate::str::contains(hex_digest.as_str()))
        .stdout(predicate::str::contains("\"decoded\":false"));
    rzc()
        .args(["hash", "--decode", "--json"])
        .arg(&archived)
        .assert()
        .success()
        .stdout(predicate::str::contains(hex_digest.as_str()))
        .stdout(predicate::str::contains("\"decoded\":true"));
    Ok(())
}

fn sha_counter(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut counter = 0_u64;
    while out.len() < n {
        out.extend_from_slice(&rust_file_compressor::sha256(&counter.to_le_bytes()));
        counter += 1;
    }
    out.truncate(n);
    out
}

#[test]
fn tune_recommends_a_level_or_store() -> Result<()> {
    let temp = tempdir()?;
    let compressible = temp.path().join("notes.txt");
    fs::write(&compressible, sample_text())?;
    rzc()
        .arg("tune")
        .arg(&compressible)
        .assert()
        .success()
        .stdout(predicate::str::contains("recommend"))
        .stdout(predicate::str::contains("store").not());

    rzc()
        .args(["tune", "--json"])
        .arg(&compressible)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"recommendation\""));

    let noise = temp.path().join("noise.bin");
    fs::write(&noise, sha_counter(4096))?;
    rzc()
        .arg("tune")
        .arg(&noise)
        .assert()
        .success()
        .stdout(predicate::str::contains("recommend"))
        .stdout(predicate::str::contains("store"));
    Ok(())
}

#[test]
fn explain_pack_paths_and_shrink_verdict() -> Result<()> {
    let temp = tempdir()?;
    let tree = temp.path().join("tree");
    fs::create_dir_all(&tree)?;
    fs::write(tree.join("a.txt"), b"a")?;
    fs::write(tree.join("b.txt"), b"bb")?;
    fs::write(tree.join("c.txt"), b"ccc")?;
    let archive = temp.path().join("tiny.rzst");
    rzc()
        .arg("pack")
        .arg(&tree)
        .arg("-o")
        .arg(&archive)
        .assert()
        .success();
    rzc()
        .arg("explain")
        .arg(&archive)
        .assert()
        .success()
        .stdout(predicate::str::contains("a.txt"))
        .stdout(predicate::str::contains("b.txt"))
        .stdout(predicate::str::contains("c.txt"))
        .stdout(predicate::str::contains("overhead"));

    let input = temp.path().join("sample.txt");
    let compressed = temp.path().join("sample.rzst");
    fs::write(&input, sample_text())?;
    rzc()
        .arg("compress")
        .arg(&input)
        .arg("-o")
        .arg(&compressed)
        .assert()
        .success();
    rzc()
        .args(["explain", "--json"])
        .arg(&compressed)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"verdict\""))
        .stdout(predicate::str::contains("\"ratio_percent\""))
        .stdout(predicate::str::contains("shrank"));
    Ok(())
}

fn saved_of(json: &str, path: &str) -> u64 {
    let marker = format!("\"path\":\"{path}\"");
    let start = json
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {path} in {json}"));
    let saved_key = "\"saved\":";
    let rel = json[start..]
        .find(saved_key)
        .unwrap_or_else(|| panic!("missing saved in {json}"));
    let digits = &json[start + rel + saved_key.len()..];
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    digits[..end].parse().expect("saved integer")
}

#[test]
fn scan_reports_savings_without_writing_an_archive() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().join("tree");
    fs::create_dir(&dir)?;
    fs::write(dir.join("notes.txt"), sample_text())?;
    fs::write(dir.join("noise.bin"), sha_counter(4096))?;

    let human = rzc().arg("scan").arg(&dir).assert().success();
    let human = String::from_utf8(human.get_output().stdout.clone()).unwrap();
    assert!(human.contains("saved"), "{human}");
    assert!(human.contains("skipped"), "{human}");
    assert!(human.contains("notes.txt"), "{human}");
    assert!(human.contains("noise.bin"), "{human}");
    assert!(!dir.join("notes.txt.rzst").exists());
    assert!(!dir.join("noise.bin.rzst").exists());

    let json_out = rzc().args(["scan", "--json"]).arg(&dir).assert().success();
    let json = String::from_utf8(json_out.get_output().stdout.clone()).unwrap();
    assert!(json.contains("\"saved\""), "{json}");
    assert!(json.contains("\"skipped_large\""), "{json}");
    assert!(saved_of(&json, "notes.txt") > 0, "{json}");
    assert_eq!(saved_of(&json, "noise.bin"), 0, "{json}");
    Ok(())
}

#[test]
fn scan_html_writes_a_report_and_not_an_archive() -> Result<()> {
    let temp = tempdir()?;
    let dir = temp.path().join("tree");
    fs::create_dir(&dir)?;
    fs::write(dir.join("notes.txt"), sample_text())?;
    let report = temp.path().join("scan.html");

    let human = rzc()
        .arg("scan")
        .arg(&dir)
        .args(["--html"])
        .arg(&report)
        .assert()
        .success();
    let human = String::from_utf8(human.get_output().stdout.clone()).unwrap();
    assert!(human.contains("saved"), "{human}");
    assert!(human.contains("skipped"), "{human}");
    let page = fs::read_to_string(&report)?;
    assert!(page.contains("notes.txt"), "{page}");
    assert!(page.contains("saved"), "{page}");
    assert!(!dir.join("notes.txt.rzst").exists());
    assert!(
        fs::read_dir(temp.path())?.all(|entry| {
            entry
                .expect("dir entry")
                .path()
                .extension()
                .is_none_or(|ext| ext != "rzst")
        }),
        "scan --html must not write an archive"
    );

    rzc()
        .arg("scan")
        .arg(&dir)
        .args(["--html"])
        .arg(&report)
        .assert()
        .failure()
        .stderr(predicate::str::contains("use --force to overwrite"));

    rzc()
        .arg("scan")
        .arg(&dir)
        .arg("--force")
        .assert()
        .failure()
        .stderr(predicate::str::contains("--force applies only with --html"));

    let json_out = rzc()
        .arg("scan")
        .arg(&dir)
        .args(["--json", "--force", "--html"])
        .arg(&report)
        .assert()
        .success();
    let json = String::from_utf8(json_out.get_output().stdout.clone()).unwrap();
    assert!(json.contains("\"files\""), "{json}");
    assert!(fs::read_to_string(&report)?.contains("notes.txt"));
    Ok(())
}

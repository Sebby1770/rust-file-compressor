# Rust File Compressor

`rzc` is a fast Rust command-line compressor. It stores data in a compact `.rzst` container and uses [zstd](https://facebook.github.io/zstd/) to beat classic `zip -9` on both speed and compression ratio for text-heavy inputs.

**Version:** 0.12.0

## Features

- **Library + CLI** — core API in `rust_file_compressor`, binary `rzc`
- **Single-file format v2** — RZC1 magic, version, level, original size, **SHA-256**
- **Multi-file pack archives (v3)** — `pack` / `unpack` directory trees into one `.rzst`
- **Streaming pack (v4)** — append-friendly members, optional mtime/mode, `pack --streaming`
- **Authenticated encryption (v5)** — AES-256-GCM of a v2 container, Argon2id KDF
- **Smart store (v6)** — `compress --smart` stores the original bytes when zstd does not shrink them
- **Deltas** — `delta` / `patch` rebuild a file from a base plus a compressed instruction stream
- **Split / join** — checksummed `RZCP` parts for moving a large file, including an `.rzst` archive
- **Content hash** — `hash` prints SHA-256 of a file, or of the decoded payload with `--decode`
- **`tune`** — compare zstd levels 1, 6, 12, and 19 (up to 8 MiB) and recommend the smallest, or `store`
- **`explain`** — say whether a single-file archive or a pack shrank, or the extra bytes are container overhead
- **`scan`** — estimate zstd level 3 savings for regular files up to 1 MiB (`--limit`, `--json`, `--html FILE`); larger files are skipped and no archive is written
- **zstd dictionaries** — `dict train` builds a dictionary from a corpus of similar files; `--dictionary` uses it on compress/decompress for far better ratios on many small files
- **Parallel directory mode** — recursive compress fans out across cores with [rayon](https://docs.rs/rayon)
- **Selective unpack** — `--only path` and `--strip-components N`
- **`update` / `merge`** — add/replace/delete pack members; concatenate packs (later wins)
- **`cat` / `diff` / `tree` / `grep`** — stream one member; compare archives; tree view; search text
- **`serve`** — tiny localhost HTTP browser for pack archives, with a member filter
- **`site`** — local website for the compressor (`rzc site`, default port 8740)
- **Backward compatible** — still reads version 1 files (no checksum)
- **`list` / `info`** — inspect members, sizes, ratios (optional `--json`)
- **Integrity** — `verify` decompresses to a sink; `seal` / `check` sidecars (SHA-256 or BLAKE3)
- **Recursive mode** — compress/decompress whole directory trees (`-r`) with `--exclude` globs and a ratio summary table
- **Dry-run** — `--dry-run` estimates compressed size without writing
- **`--force` / `--skip-existing`** — control overwrite behaviour
- **Age filter** — pack with `--newer-than DAYS`
- **Stdin/stdout** — use `-` as input or output
- **Presets** — `--preset fast|balanced|max|adaptive` → levels 3 / 12 / 19 / sample
- **Progress** — human bars on a TTY; `--progress json` writes JSON lines to stderr; `-q` hides bars
- **Shell completions** — `rzc completions bash|zsh|fish|…`
- **Benchmark** — compare against `zip -9` (`--json` supported)
- **`doctor`** — self-test zstd + container roundtrips (v2/v3/v4/v5)
- **Multi-threaded zstd** — worker threads auto-selected (capped at 8 by default)

## Install

```sh
cargo install --path .
```

Or run from the repo:

```sh
cargo run --release -- --help
```


### Tree, grep, seal, repack (0.5)

```sh
rzc tree bundle.rzst
rzc grep "TODO" bundle.rzst --max-size 1048576
rzc seal archive.rzst && rzc check archive.rzst
rzc seal archive.rzst --blake3 && rzc check archive.rzst
rzc repack in.rzst -o out.rzst --exclude "*.tmp" --force
```

### Update, merge, serve, encryption (0.7)

```sh
rzc pack myproject/ -o bundle.rzst --streaming
rzc update bundle.rzst --add extra.txt --name path/in/archive.txt --force
rzc update bundle.rzst --delete path/in/archive.txt --force
rzc merge a.rzst b.rzst -o out.rzst
rzc serve bundle.rzst --port 8733

# Authenticated encryption (password from the environment, never argv)
export RZC_PASSWORD='…'
rzc compress secret.txt -o secret.rzst --password-env RZC_PASSWORD
rzc decompress secret.rzst -o secret.txt --password-env RZC_PASSWORD
```

### Smart store, delta, split, and hash (0.8)

```sh
rzc compress noise.bin --smart -o noise.rzst
rzc delta old.txt new.txt -o change.rzst
rzc patch old.txt change.rzst -o new.txt
rzc split bundle.rzst --size 1M -o parts/
rzc join parts/ -o bundle.rzst
rzc hash notes.txt
rzc hash --decode notes.txt.rzst
```

### Tune and explain (0.9)

```sh
rzc tune notes.txt
rzc tune notes.txt --json
rzc explain notes.txt.rzst
rzc explain bundle.rzst
```

`tune` measures zstd payload sizes at levels 1, 6, 12, and 19 and recommends the smallest, or `store` when nothing beats the original size. It refuses files larger than 8 MiB and does not write an output. `explain` prints pack member paths and a one-line verdict: the archive `shrank`, or the extra bytes are container `overhead`.

### Scan (0.10)

```sh
rzc scan ./data
rzc scan ./data --limit 50 --json
rzc scan ./data --html scan.html
```

`scan` prints each measured relative path and how many bytes zstd level 3 would have `saved`. The compressed size is the raw payload and may be larger than the file; `saved` is 0 in that case. Files over 1 MiB are `skipped` and not read. `--limit` defaults to 100 (maximum 500). `--html` writes that same report as a paper page and refuses to overwrite it unless `--force` is set. No archive is written.

## Usage

### Compress

```sh
rzc compress large.txt
rzc compress large.txt -o archive.rzst --force
rzc compress large.txt --level 5 --threads 4
rzc compress large.txt --preset max
rzc compress large.txt --preset adaptive
rzc compress large.txt --dry-run
rzc compress data/ --recursive
rzc compress data/ -r --exclude 'target' --exclude '*.git*'
```

Recursive compress prints a **ratio table** (per file + TOTAL) and compresses independent files in parallel across cores.

`--preset adaptive` samples the first 64 KiB, compresses it at level 3 and 15, and keeps 3 unless 15 is at least 5% smaller.

### Encryption

v5 wraps a complete **v2** container in AES-256-GCM. The 16-byte GCM tag is part of the ciphertext (`aes-gcm` appends it). Decrypting yields a normal v2 archive.

```sh
export RZC_PASSWORD='a long passphrase'
rzc compress report.txt -o report.rzst --password-env RZC_PASSWORD
rzc decompress report.rzst -o report.txt --password-env RZC_PASSWORD
# or: --password-file /path/to/secret  (first line, trailing newline stripped)
```

A wrong password fails with `incorrect password or corrupted ciphertext` — it does not panic. The password is never written to logs.

Default Argon2id parameters (intentionally light so tests and laptops stay fast):

| Param | Default | Notes |
|-------|---------|-------|
| `m_cost` | 4096 KiB (4 MiB) | Raise for production if you can spare RAM |
| `t_cost` | 2 | Iterations |
| `p_cost` | 1 | Lanes |

The KDF id in the header is `1` (argon2id). Encryption is **authenticated**; bit-flips fail closed.

### Dictionaries

zstd dictionaries dramatically improve the ratio on many small, similar files (logs, JSON records, source trees). Train one from a corpus of at least 8 files, then use it on both sides:

```sh
rzc dict train samples/ -o corpus.dict
rzc dict train samples/ -o corpus.dict --max-size 65536

rzc compress record.json --dictionary corpus.dict
rzc decompress record.json.rzst --dictionary corpus.dict
rzc verify record.json.rzst --dictionary corpus.dict
```

The dictionary is **not** stored in the container — keep it, or the data cannot be restored. Decompressing dictionary-compressed data without `--dictionary` fails with a hint naming the flag; the wrong dictionary reports a mismatch. Encryption does not embed the dictionary either.

### Decompress

```sh
rzc decompress large.txt.rzst
rzc decompress archive.rzst -o restored.txt
rzc decompress data/ --recursive
rzc decompress archive.rzst --skip-existing
```

v5 encrypted archives are detected automatically and require `--password-env` or `--password-file`.

### Pack / unpack (multi-file archive)

```sh
rzc pack myproject/ -o bundle.rzst
rzc pack myproject/ --exclude target --exclude '.git' --preset fast
rzc pack myproject/ --newer-than 7 -o recent.rzst
rzc pack myproject/ -o bundle.rzst --force
rzc pack myproject/ -o bundle.rzst --streaming   # format v4

rzc unpack bundle.rzst -o restored/
rzc unpack bundle.rzst -o restored/ --only src/main.rs
rzc unpack bundle.rzst -o restored/ --strip-components 1
rzc unpack bundle.rzst -o restored/ --skip-existing
rzc unpack bundle.rzst -o restored/ --force
```

v4 members may record Unix `mtime` and `mode`; unpack restores them when present.

### Update / merge

```sh
rzc update bundle.rzst --add extra.txt --name path/in/archive.txt --force
rzc update bundle.rzst --delete path/in/archive.txt --force

rzc merge a.rzst b.rzst -o out.rzst
rzc merge a.rzst b.rzst -o out.rzst --streaming --force
```

Update rewrites the archive (temp + rename with `--force`). Existing compressed blobs are copied; only new files are recompressed. Merge concatenates packs; on a path collision the **later** archive wins. Inputs may be v3 or v4; output is v3 unless `--streaming`.

### Cat / diff / serve

```sh
# Stream one pack member to stdout
rzc cat bundle.rzst src/main.rs > main.rs

# Single-file archive to stdout
rzc cat large.txt.rzst

# Compare two archives (exit 1 if they differ)
rzc diff a.rzst b.rzst
rzc diff a.rzst b.rzst --json

# HTTP listing on 127.0.0.1:8733
rzc serve bundle.rzst --port 8733
# GET /          HTML member list (paths escaped)
# GET /raw/<path> decompressed member (path traversal rejected)
```

### List, info, verify, doctor, completions

```sh
rzc list bundle.rzst
rzc list archive.rzst --json
rzc info large.txt.rzst
rzc info bundle.rzst --json
rzc verify large.txt.rzst
rzc verify bundle.rzst
rzc doctor
rzc doctor --json

# Train a dictionary from a corpus
rzc dict train samples/ -o corpus.dict

# Shell completions
rzc completions bash > /etc/bash_completion.d/rzc
rzc completions zsh > ~/.zfunc/_rzc
rzc completions fish > ~/.config/fish/completions/rzc.fish
```

### Stdin / stdout

```sh
# Compress stdin to a file
cat report.txt | rzc compress - -o report.txt.rzst --force

# Compress file to stdout
rzc compress report.txt -o - > report.txt.rzst

# Round-trip through pipes
cat report.txt | rzc compress - | rzc decompress - > report.out.txt
```

Stdin is fully buffered into memory so the v2 header can record size and SHA-256 before the zstd frame.

### Benchmark against `zip -9`

```sh
rzc bench benchmarks/sample-large.txt
rzc bench large.txt --level 12 --threads 0 --keep-artifacts
rzc bench large.txt --json
```

`--threads 0` uses the available CPU count, capped at 8.

### Options summary

| Flag | Applies to | Description |
|------|------------|-------------|
| `-o`, `--output` | compress, decompress, pack, unpack, merge | Output path / directory |
| `-l`, `--level` | compress, pack, bench | zstd level 1–22 (overrides preset) |
| `--preset` | compress, pack | `fast` (3), `balanced` (12), `max` (19), `adaptive` |
| `-t`, `--threads` | compress, pack, bench | zstd worker threads (`0` = auto) |
| `-r`, `--recursive` | compress, decompress | Process a directory tree |
| `--exclude GLOB` | compress `-r`, pack, repack | Skip matching paths (repeatable) |
| `--newer-than DAYS` | pack | Only files modified in the last N days |
| `--streaming` | pack, merge, update | Write format v4 |
| `--dry-run` | compress | Estimate size without writing |
| `--dictionary FILE` | compress, decompress, verify, hash | Trained zstd dictionary to use |
| `--smart` | compress | Store the file raw when zstd does not shrink it (v6) |
| `--size` | split | Part size (`1K`, `1M`, `1G`, optional trailing `B`) |
| `--decode` | hash | Hash the decompressed payload |
| `--password-env VAR` | global | Password from environment (v5) |
| `--password-file FILE` | global | Password from file, first line (v5) |
| `--progress json` | global | JSON progress lines on stderr |
| `-q`, `--quiet` | global | Suppress progress bars / extra chatter |
| `--max-size N` | dict train / grep | Max dictionary size, or grep member cap |
| `--force` | compress, pack, unpack, update, merge | Overwrite existing outputs |
| `--skip-existing` | decompress, unpack | Do not overwrite existing files |
| `--only PATH` | unpack | Extract a single member |
| `--strip-components N` | unpack | Strip N leading path components |
| `--blake3` | seal | Write a BLAKE3 sidecar |
| `--json` | info, list, pack, unpack, diff, bench, doctor, split, join, delta, patch, hash, tune, explain | Machine-readable output |
| `--keep-artifacts` | bench | Keep temporary `.rzst` / `.zip` files |
| `--port` / `--host` | serve | Bind address (default `127.0.0.1:8733`) |

## Container format

Magic remains **`RZC1`**. The version byte selects layout:

### Version 2 (single-file, current default for `compress`)

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 2
5       4     Compression level (little-endian i32)
9       8     Original file size (little-endian u64)
17      32    SHA-256 of original payload
49      …     zstd frame
```

### Version 3 (multi-file pack archive)

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 3
5       4     Compression level (little-endian i32)
9       4     File count (little-endian u32)
13      …     Members (repeated file_count times):
              path_len (u32 LE)
              path (UTF-8, relative, `/` separators)
              original_len (u64 LE)
              sha256 (32 bytes)
              compressed_len (u64 LE)
              compressed_bytes (raw zstd frame)
```

Paths are relative, use `/`, and must not contain `..`. Unpack rejects path traversal. Declared lengths are read through a bounded reader (hostile huge lengths are ordinary errors, not allocator aborts).

### Version 4 (streaming pack)

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 4
5       4     Compression level (little-endian i32)
9       4     reserved = 0 (u32 LE)
13      …     Repeated members:
              record_tag u8 = 1
              path_len (u32 LE), path (UTF-8, `/`)
              original_len (u64 LE)
              sha256 (32)
              mtime (u64 LE, unix seconds; 0 = unset)
              mode (u32 LE, unix mode; 0 = unset)
              compressed_len (u64 LE)
              compressed bytes (raw zstd frame)
…       terminator:
              record_tag u8 = 0
              file_count (u32 LE)
              archive sha256 of all member checksums concatenated (32)
```

Same path rules and allocation bounds as v3.

### Version 5 (encrypted single-file)

Ciphertext is AES-256-GCM of the **entire v2 container** (magic through zstd frame). The 16-byte GCM tag is appended by `aes-gcm` and included in `inner_len`.

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 5
5       1     kdf_id = 1 (argon2id)
6       4     m_cost (u32 LE, KiB)
10      4     t_cost (u32 LE)
14      4     p_cost (u32 LE)
18      16    salt
34      12    nonce
46      8     inner_len (u64 LE) — ciphertext length including 16-byte tag
54      …     ciphertext (AES-256-GCM of a v2 archive)
```

Decrypt → standard v2 → decompress as usual.

### Version 6 (single-file store)

Written by `compress --smart` only when a v2 zstd container would be larger than the raw payload plus this header. Compression that still shrinks the file stays version 2.

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 6
5       4     Compression level (little-endian i32)
9       8     Original file size (little-endian u64)
17      32    SHA-256 of original payload
49      1     Method (`0` zstd frame, `1` stored bytes)
50      …     payload
```

### Version 1 (legacy single-file, read-only)

```text
Offset  Size  Field
0       4     Magic "RZC1"
4       1     Version = 1
5       4     Compression level (little-endian i32)
9       8     Original file size (little-endian u64)
17      …     zstd frame
```

On decompress, size is always checked. For v2/v3/v4, the SHA-256 of the restored payload must match; a mismatch fails with a clear error.

## Library usage

```rust
use rust_file_compressor::{
    cat_member, compress_file, decompress_file, diff_archives, inspect_file,
    list_archive, pack_directory, unpack_archive, unpack_archive_opts, verify_file,
    doctor, UnpackOpts,
};
use std::path::Path;

fn example() -> anyhow::Result<()> {
    compress_file(Path::new("in.txt"), Path::new("in.txt.rzst"), 12, 0, None)?;
    let info = inspect_file(Path::new("in.txt.rzst"))?;
    println!("ratio {:.2}%", info.ratio_percent());
    verify_file(Path::new("in.txt.rzst"), None)?;

    pack_directory(Path::new("project/"), Path::new("project.rzst"), 12, 0, &[])?;
    unpack_archive_opts(
        Path::new("project.rzst"),
        Path::new("out/"),
        &UnpackOpts {
            only: Some("src/main.rs".into()),
            force: true,
            ..Default::default()
        },
    )?;
    let _ = list_archive(Path::new("project.rzst"))?;
    let _ = diff_archives(Path::new("a.rzst"), Path::new("b.rzst"))?;
    let mut buf = Vec::new();
    cat_member(Path::new("project.rzst"), Some("README"), &mut buf)?;
    assert!(doctor().ok);
    Ok(())
}
```

## Algorithm

Compression uses zstd (LZ-style matching + entropy coding) via the `zstd` crate. Compared with classic zip/deflate, zstd typically offers a better ratio/speed trade-off on repeated or structured text.

## Benchmark

Generate a deterministic large text file and compare:

```sh
python3 scripts/make_sample_text.py --output benchmarks/sample-large.txt --size-mib 40
rzc bench benchmarks/sample-large.txt
```

Example local result on a 40 MiB deterministic corpus:

```text
tool                 size      ratio       time     throughput
rzc-l12          5.88 MiB     14.70%     0.293s    136.35 MiB/s
zip-9            6.43 MiB     16.07%     0.905s     44.20 MiB/s

Result: rzc output was 8.53% smaller than zip -9 and 3.08x faster.
```

Performance depends on input and hardware — rerun with your own files before drawing conclusions.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

CI (GitHub Actions) runs test, clippy, and fmt on push/PR.

## License

MIT

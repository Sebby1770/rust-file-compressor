# Changelog

## [0.12.0] — 2026-11-05

### Added
- **`rzc scan --html FILE`** writes a paper report of measured paths and `saved` bytes. It does not write an archive. An existing report needs `--force`. `--force` without `--html` is refused. `--json` still prints JSON after the file is written.

### Changed
- Version **0.12.0**

## [0.11.0] — 2026-11-04

### Added
- **`rzc site`** — open a local website that introduces the compressor, the commands, and the container versions. Default port 8740. Nothing is uploaded.

### Changed
- The pack browser from `rzc serve` uses the same paper page as the website.
- Version **0.11.0**

## [0.10.0] — 2026-11-04

### Added
- **`rzc scan`** — walk a directory and measure zstd level 3 savings for regular files up to 1 MiB. `saved` is 0 when the raw zstd payload is not smaller than the file (that payload size may be larger). Files over 1 MiB are counted as skipped and not read. `--limit` defaults to 100 and caps at 500. `--json` prints `files`, `skipped_large`, and `measured`. Does not write an archive.

### Changed
- Version **0.10.0**

## [0.9.0] — 2026-11-04

### Added
- **`rzc tune`** — measure zstd payload size at levels 1, 6, 12, and 19 and recommend the smallest, or `store` when nothing beats the original size. Refuses files larger than 8 MiB and does not write an output file. `--json` prints `recommendation` and `levels`.
- **`rzc explain`** — for a single-file `.rzst` or a pack, list member paths and give a one-line verdict: `shrank`, or `overhead` when the archive is larger than the original bytes because of the container. `--json` includes `verdict` and `ratio_percent`.
- **Serve filter** — the pack listing page has a search box that hides member rows whose text does not match.

### Changed
- Version **0.9.0**

## [0.8.0] — 2026-11-04

### Added
- **Smart store** — `rzc compress --smart` keeps a normal v2 zstd container when compression shrinks the file, and writes a v6 stored container when it does not. v6 adds one method byte (`0` zstd, `1` store) after the checksum. v4 stays the streaming pack. `--smart` cannot be combined with `--dictionary`, encryption, `--recursive`, or `--dry-run`.
- **`rzc delta` / `rzc patch`** — build and apply a compressed delta between two files (32 MiB limit each side). The delta is an `RZD1` instruction stream inside a v2 container, so `decompress` yields the instructions, not the new file. `patch` rejects a base file whose SHA-256 does not match.
- **`rzc split` / `rzc join`** — split a file into checksummed `RZCP` parts (`--size` accepts `K`/`M`/`G`) and join them back, including an `.rzst` archive.
- **`rzc hash`** — SHA-256 of a file. `--decode` hashes the decompressed payload of a `.rzst` archive and accepts `--dictionary` when the archive needs one.
- `--json` on `split`, `join`, `delta`, `patch`, and `hash`.

### Changed
- Version **0.8.0**
- v1 through v5 stay readable. v6 is an extra single-file container.

## [0.7.0] — 2026-08-23

### Added
- **Authenticated encryption (format v5)** — AES-256-GCM wrapping a complete v2
  container. Argon2id KDF (default **m=4096 KiB, t=2, p=1**). Password via
  `--password-env` or `--password-file` only (never argv). `decompress` /
  `verify` detect v5 and require the same flags. Wrong password is a clear error.
- **Streaming pack (format v4)** — append-friendly member records with a
  terminator trailer. `pack --streaming` writes v4; default pack remains v3.
  `unpack`, `list`, `info`, `verify`, `cat`, `diff`, `tree`, `grep`, and `repack`
  accept v4. Optional per-member `mtime` / `mode` restored on unpack (unix mode).
- **`rzc update`** — add/replace/delete pack members; copies existing compressed
  blobs and recompresses only new files. `--force` rewrites in place via temp+rename.
- **`rzc merge`** — concatenate packs; later archive wins on path collision.
  Output v3 unless `--streaming`.
- **`--preset adaptive`** — samples the first 64 KiB, compares zstd level 3 vs 15,
  keeps 3 unless 15 is at least 5% smaller. Works for compress and pack.
- **`--progress json`** — JSON lines on stderr: `{"event":"progress","bytes":N,"total":M}`.
  `-q` still suppresses human bars.
- **`rzc serve`** — tiny localhost HTTP server (`GET /` HTML listing,
  `GET /raw/<path>` decompressed member). Binds `127.0.0.1:8733` by default.
- **BLAKE3 sidecar** — `rzc seal --blake3` writes `.rzst.blake3`; `rzc check`
  accepts either sidecar.
- Library APIs: `encrypt_file`, `decrypt_file`, `compress_file_encrypted`,
  `decompress_file_encrypted`, `update_archive`, `merge_archives`,
  `choose_adaptive_level`, FastCDC/`blake3` helpers in `chunk`.
- Code split into modules (`format`, `compress`, `pack`, `crypto`, `chunk`,
  `grep`, `seal`, `serve`, `progress`, `util`) without changing v1/v2/v3 layout.

### Security
- Encryption is **authenticated** (AES-256-GCM). Tampering fails closed.
- Dictionaries are still **not** stored in the container.
- Passwords are never logged. Prefer `--password-env` over files with weak perms.

### Changed
- Version **0.7.0**
- Single-file v1/v2 and pack v3 remain fully bit-compatible

## [0.6.0] — 2026-07-22

### Added
- **zstd dictionaries** — `rzc dict train` trains a dictionary from a corpus of
  at least 8 similar files (`--max-size` caps it); `--dictionary` applies it on
  `compress` and `decompress` for far better ratios on many small files. The v2
  container is unchanged — a dictionary-compressed payload is a standard zstd
  frame — so the dictionary is not stored and must be retained to decode.
- **Parallel recursive compress** — `compress --recursive` compresses independent
  files across cores with rayon; output is sorted by path for stable results.
- Library APIs: `compress_bytes_dict`, `compress_file_opts_dict`,
  `decompress_reader_dict`, `decompress_file_opts_dict`, `decompress_to_path_dict`,
  and the `dict` module (`train_dictionary`, `DEFAULT_MAX_DICT_SIZE`).

### Fixed

- `rzc verify` could not check a dictionary-compressed file, yet its own error
  told the user to "pass --dictionary <file>" — a flag `verify` did not have.
  `verify` now accepts `--dictionary` (and `verify_file_dict` is exposed from
  the library), so the advice the error gives is actually actionable.

- **Denial of service on malformed pack archives** — every v3 member reader passed
  an attacker-controlled length straight to `vec![0; declared]`. A 69-byte archive
  declaring a 281 TB payload aborted the process (`memory allocation … failed`)
  before any validation. Member blobs are now read through a bounded reader, so an
  absurd length is an ordinary error; `list` also verifies it skipped a member's
  full declared payload rather than reporting a truncated archive as valid.
- CI is green again: 10 `rustfmt` violations and a `clippy::too_many_arguments`
  error in `run_unpack` (present on `main`) are resolved.

### Changed
- Version **0.6.0**
- Single-file v2 and pack v3 formats remain fully compatible

## [0.5.0] — 2026-07-21

### Added
- **`rzc tree`** — directory tree of pack members (v3)
- **`rzc grep`** — search decompressed text members (regex, size cap)
- **`rzc seal` / `rzc check`** — SHA-256 integrity sidecar (`.rzst.sha256`)
- **`rzc repack`** — rewrite packs with `--exclude` globs (no recompress)
- **Global `-q` / `--quiet`** — quieter CLI
- **`format_duration`** helper for human-readable timings
- Expanded library tests for tree, grep, seal/check, repack

### Changed
- Version **0.5.0**
- Single-file v2 and pack v3 remain fully compatible


## 0.4.0 — 2026-07-19

### Added

- **Selective unpack** — `rzc unpack archive.rzst --only path/in/archive -o out/`
- **`--strip-components N`** on unpack (like `tar --strip-components`)
- **`rzc cat archive.rzst path/inside`** — decompress one pack member (or a single-file archive) to stdout
- **`rzc diff a.rzst b.rzst`** — compare member lists and checksums (pack) or single-file hashes; exit 1 on differences
- **`--force`** — require explicit overwrite for compress/pack outputs and unpack destinations that already exist
- **`--newer-than DAYS`** on pack — only include files modified within the last N days
- **Solid pack progress** — multi-file progress bar by file count (`N/M files`)
- **Compression ratio table** after recursive compress (per-file + TOTAL)
- **Shell completions** — `rzc completions bash|zsh|fish|powershell|elvish` via `clap_complete`
- Library APIs: `unpack_archive_opts`, `pack_directory_opts`, `cat_member`, `extract_pack_member`, `diff_archives`, `compress_file_opts`, `strip_path_components`, `UnpackOpts`, `PackOpts`, `DiffResult`
- Tests for only, strip-components, diff, cat, force, newer-than

### Changed

- Version bumped to **0.4.0**
- Compress/pack refuse to overwrite an existing output path without `--force`
- Unpack refuses to overwrite an existing member file without `--force` (or `--skip-existing` to leave it)

### Notes

- v1/v2 single-file and v3 pack formats remain fully compatible
- Append/update-in-place pack was deferred (format stores file count up front)

## 0.3.0 — 2026-07-19

### Added

- **Format v3 multi-file pack archives**: `rzc pack dir/ -o bundle.rzst` and `rzc unpack bundle.rzst -o outdir/`
  - Layout: RZC1 magic, version 3, level, file count, then per-member path / original_len / sha256 / compressed payload
- **`rzc list`** — show member paths and sizes for pack archives; single-file summary for v1/v2
- **`--dry-run`** on compress — estimate compressed size without writing
- **`--exclude GLOB`** on recursive compress and pack (repeatable)
- **`--skip-existing`** on decompress and unpack
- **`--json`** on info, list, pack, unpack, bench, and doctor
- **`rzc doctor`** — in-memory / temp roundtrip self-test for zstd, v2, and v3
- Library APIs: `pack_directory`, `unpack_archive`, `list_archive`, `inspect_pack`, `compress_file_dry_run`, `doctor`, exclude helpers
- Tests for pack/unpack, exclude, dry-run, list, doctor, skip-existing, path traversal

### Changed

- Version bumped to **0.3.0**
- Single-file `compress` remains **format v2** (backward compatible)
- `info` / `verify` understand pack archives
- Dependencies: `serde`, `serde_json`, `globset`

### Notes

- v1 single-file archives remain readable
- Unpack rejects archive paths containing `..` (path traversal)

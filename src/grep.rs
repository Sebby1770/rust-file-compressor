//! Search decompressed archive member text.

use std::{fs::File, io::BufReader, path::Path};

use anyhow::{bail, Context, Result};
use regex::Regex;
use serde::Serialize;

use crate::compress::{decompress_reader, inspect_file};
use crate::format::{is_pack_version, peek_version, VERSION_V5};
use crate::pack::for_each_member;
use crate::util::sha256;

/// Default max decompressed member size for `grep` (32 MiB).
pub const DEFAULT_GREP_MAX_SIZE: u64 = 32 * 1024 * 1024;

/// One match from grepping archive member contents.
#[derive(Debug, Clone, Serialize)]
pub struct GrepMatch {
    pub member: String,
    pub line_number: usize,
    pub line: String,
}

/// Result of grepping an archive.
#[derive(Debug, Clone, Serialize)]
pub struct GrepResult {
    pub pattern: String,
    pub matches: Vec<GrepMatch>,
    pub members_searched: u32,
    pub members_skipped: u32,
    pub match_count: u32,
}

/// Grep decompressed text of archive members (single-file or pack).
///
/// Members whose original size exceeds `max_size` are skipped.
/// Pattern is a Rust regex (substring matches when used as a literal).
pub fn grep_archive(path: &Path, pattern: &str, max_size: u64) -> Result<GrepResult> {
    let re = Regex::new(pattern).with_context(|| format!("invalid regex pattern: {pattern}"))?;
    let version = peek_version(path)?;

    let mut matches = Vec::new();
    let mut members_searched = 0_u32;
    let mut members_skipped = 0_u32;

    if version == VERSION_V5 {
        bail!(
            "cannot grep an encrypted archive (v5) without decrypting; \
             pass --password-env/--password-file to `rzc decompress` first"
        );
    }

    if is_pack_version(version) {
        for_each_member(path, |member| {
            if member.original_len > max_size {
                members_skipped += 1;
                return Ok(());
            }
            let plain = crate::format::zstd_decompress_raw(&member.compressed)?;
            if plain.len() as u64 != member.original_len {
                bail!(
                    "size mismatch in member {}: expected {}, got {}",
                    member.path,
                    member.original_len,
                    plain.len()
                );
            }
            let actual = sha256(&plain);
            if actual != member.checksum {
                bail!("checksum mismatch for member {}", member.path);
            }
            members_searched += 1;
            grep_plain(&member.path, &plain, &re, &mut matches);
            Ok(())
        })?;
    } else {
        let info = inspect_file(path)?;
        if info.header.original_len > max_size {
            members_skipped = 1;
        } else {
            let mut plain = Vec::new();
            let file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
            decompress_reader(BufReader::new(file), &mut plain, None)?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "<single>".into());
            members_searched = 1;
            grep_plain(&name, &plain, &re, &mut matches);
        }
    }

    let match_count = matches.len() as u32;
    Ok(GrepResult {
        pattern: pattern.to_string(),
        matches,
        members_searched,
        members_skipped,
        match_count,
    })
}

fn grep_plain(member: &str, plain: &[u8], re: &Regex, matches: &mut Vec<GrepMatch>) {
    let text = String::from_utf8_lossy(plain);
    for (idx, line) in text.lines().enumerate() {
        if re.is_match(line) {
            matches.push(GrepMatch {
                member: member.to_string(),
                line_number: idx + 1,
                line: line.to_string(),
            });
        }
    }
}

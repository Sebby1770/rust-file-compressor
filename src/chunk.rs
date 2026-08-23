//! FastCDC content-defined chunking and BLAKE3 dedup helpers.
//!
//! These helpers are building blocks for future solid / deduplicating packs.
//! They do not change the on-disk v1–v5 container formats.

use std::collections::HashMap;
use std::ops::Range;

/// Default FastCDC minimum chunk size (8 KiB).
pub const DEFAULT_MIN_CHUNK: usize = 8 * 1024;
/// Default FastCDC average chunk size (16 KiB).
pub const DEFAULT_AVG_CHUNK: usize = 16 * 1024;
/// Default FastCDC maximum chunk size (64 KiB).
pub const DEFAULT_MAX_CHUNK: usize = 64 * 1024;

/// One content-defined chunk plus its BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub length: u32,
    pub hash: [u8; 32],
}

/// BLAKE3 of `data`.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// FastCDC split points as `[start, end)` ranges covering `data`.
///
/// The last chunk may be shorter than `min_size`. Intermediate chunks are at
/// least `min_size` and at most `max_size`.
pub fn chunk_ranges(
    data: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Vec<Range<usize>> {
    if data.is_empty() {
        return Vec::new();
    }
    let min_size = min_size.max(1);
    let max_size = max_size.max(min_size);
    let avg_size = avg_size.clamp(min_size, max_size);
    let mask = (avg_size.next_power_of_two().saturating_sub(1)) as u64;
    let table = gear_table();

    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut hash: u64 = 0;
    let mut i = 0usize;
    while i < data.len() {
        hash = (hash << 1).wrapping_add(table[data[i] as usize]);
        i += 1;
        let len = i - start;
        if len < min_size {
            continue;
        }
        if len >= max_size || (hash & mask) == 0 {
            ranges.push(start..i);
            start = i;
            hash = 0;
        }
    }
    if start < data.len() {
        ranges.push(start..data.len());
    }
    ranges
}

/// FastCDC with default sizes.
pub fn chunk_ranges_default(data: &[u8]) -> Vec<Range<usize>> {
    chunk_ranges(
        data,
        DEFAULT_MIN_CHUNK,
        DEFAULT_AVG_CHUNK,
        DEFAULT_MAX_CHUNK,
    )
}

/// FastCDC ranges plus BLAKE3 of each chunk.
pub fn chunk_with_hashes(
    data: &[u8],
    min_size: usize,
    avg_size: usize,
    max_size: usize,
) -> Vec<Chunk> {
    chunk_ranges(data, min_size, avg_size, max_size)
        .into_iter()
        .map(|range| Chunk {
            offset: range.start as u64,
            length: (range.end - range.start) as u32,
            hash: blake3_hash(&data[range]),
        })
        .collect()
}

/// FastCDC + BLAKE3 with default sizes.
pub fn chunk_with_hashes_default(data: &[u8]) -> Vec<Chunk> {
    chunk_with_hashes(
        data,
        DEFAULT_MIN_CHUNK,
        DEFAULT_AVG_CHUNK,
        DEFAULT_MAX_CHUNK,
    )
}

/// Content-defined dedup map: first-seen BLAKE3 → byte offset.
#[derive(Debug, Default, Clone)]
pub struct DedupIndex {
    map: HashMap<[u8; 32], u64>,
}

impl DedupIndex {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    /// Insert `chunk`. Returns `Some(existing_offset)` on a duplicate.
    pub fn insert(&mut self, chunk: &Chunk) -> Option<u64> {
        match self.map.get(&chunk.hash).copied() {
            Some(existing) => Some(existing),
            None => {
                self.map.insert(chunk.hash, chunk.offset);
                None
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Number of duplicate chunks (not unique) in `chunks`.
    pub fn count_duplicates(chunks: &[Chunk]) -> u32 {
        let mut index = DedupIndex::new();
        let mut dups = 0_u32;
        for c in chunks {
            if index.insert(c).is_some() {
                dups += 1;
            }
        }
        dups
    }
}

fn gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut h = 0x243F_6A88_85A3_08D3_u64;
    for slot in &mut table {
        h ^= h << 13;
        h ^= h >> 7;
        h ^= h << 17;
        *slot = h | 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_cover_input_and_respect_max() {
        let data = vec![0_u8; 100_000];
        let ranges = chunk_ranges_default(&data);
        assert!(!ranges.is_empty());
        assert_eq!(ranges[0].start, 0);
        assert_eq!(ranges.last().map(|r| r.end), Some(data.len()));
        for window in ranges.windows(2) {
            assert_eq!(window[0].end, window[1].start);
        }
        for r in &ranges {
            assert!(r.end - r.start <= DEFAULT_MAX_CHUNK);
        }
    }

    #[test]
    fn empty_input_has_no_chunks() {
        assert!(chunk_ranges_default(&[]).is_empty());
    }

    #[test]
    fn hashing_is_deterministic() {
        let data: Vec<u8> = (0..50_000).map(|i| (i * 13) as u8).collect();
        let a = chunk_with_hashes_default(&data);
        let b = chunk_with_hashes_default(&data);
        assert_eq!(a, b);
        assert_eq!(blake3_hash(b"abc"), blake3_hash(b"abc"));
    }

    #[test]
    fn dedup_index_detects_repeats() {
        let block = vec![7_u8; DEFAULT_MIN_CHUNK];
        let mut data = block.clone();
        data.extend_from_slice(&block);
        let chunks = chunk_with_hashes(
            &data,
            DEFAULT_MIN_CHUNK,
            DEFAULT_MIN_CHUNK,
            DEFAULT_MIN_CHUNK,
        );
        assert!(chunks.len() >= 2);
        assert!(DedupIndex::count_duplicates(&chunks) >= 1);
    }
}

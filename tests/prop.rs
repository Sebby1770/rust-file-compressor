//! Property tests for the core invariants.
//!
//! Unit and integration tests check specific inputs; these check the contracts
//! that must hold for *all* inputs: anything compressed comes back byte for
//! byte, any tree survives a pack/unpack cycle, and no byte sequence can crash
//! the header parser.

use std::fs;
use std::io::Cursor;

use proptest::prelude::*;
use rust_file_compressor::{
    compress_bytes, decompress_reader, pack_directory, read_header, unpack_archive,
};
use tempfile::tempdir;

proptest! {
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Any buffer, at any valid zstd level, roundtrips byte for byte, and the
    /// header records the true original length.
    #[test]
    fn compress_decompress_roundtrip(
        data in proptest::collection::vec(any::<u8>(), 0..=32 * 1024),
        level in 1_i32..=19,
    ) {
        let mut compressed = Vec::new();
        let recorded = compress_bytes(&data, &mut compressed, level, 1, None).unwrap();
        prop_assert_eq!(recorded, data.len() as u64);

        let header = read_header(Cursor::new(&compressed)).unwrap();
        prop_assert_eq!(header.original_len, data.len() as u64);

        let mut restored = Vec::new();
        decompress_reader(Cursor::new(&compressed), &mut restored, None).unwrap();
        prop_assert_eq!(restored, data);
    }

    /// Any tree of relative files packs into one archive and unpacks back to
    /// identical bytes at identical paths.
    #[test]
    fn pack_unpack_roundtrip(
        files in proptest::collection::btree_map(
            "[a-z]{1,8}(/[a-z]{1,8}){0,2}",
            proptest::collection::vec(any::<u8>(), 0..=2 * 1024),
            1..8,
        ).prop_filter(
            "a file path cannot also be a directory prefix of another path",
            |files| {
                let paths: Vec<&String> = files.keys().collect();
                !paths.iter().any(|p| {
                    paths.iter().any(|other| other.starts_with(&format!("{p}/")))
                })
            },
        ),
    ) {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src");
        for (rel, bytes) in &files {
            let path = src.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
        }

        let archive = dir.path().join("bundle.rzst");
        pack_directory(&src, &archive, 6, 1, &[]).unwrap();

        let dest = dir.path().join("out");
        unpack_archive(&archive, &dest, false).unwrap();

        for (rel, bytes) in &files {
            let restored = fs::read(dest.join(rel)).unwrap();
            prop_assert_eq!(&restored, bytes);
        }
    }

    /// Arbitrary byte prefixes must never panic the header parser: they either
    /// parse or return an error, but never crash.
    #[test]
    fn header_parse_never_panics(prefix in proptest::collection::vec(any::<u8>(), 0..=64)) {
        let _ = read_header(Cursor::new(&prefix));
    }
}

//! Engine descriptor adapter boundary: when the pack/engine layer
//! supplies tile descriptors, manifest and view populate real
//! type/kind/first-cut/record-count and verified seal states.
//! Without descriptors, honest nulls/unverified remain.

use s3a_navigator_shell::{
    manifest_for_bytes, manifest_with_descriptors, vault_view_with_descriptors, EngineSeal,
    EngineTile,
};

fn fixture_bytes(slots: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; 512 + slots * 128 * 1024];
    bytes[..4].copy_from_slice(b"S3A1");
    bytes
}

fn tile(index: u32, type_id: u32, records: u32, seal: EngineSeal) -> EngineTile {
    EngineTile {
        index,
        type_id,
        record_count: Some(records),
        size_bytes: None,
        seal,
    }
}

#[test]
fn corpus_tile_12_is_first_cut_with_record_count() {
    let bytes = fixture_bytes(2);
    let descriptors = vec![
        tile(0, 78, 1, EngineSeal::VerifiedSealed),
        tile(1, 12, 569, EngineSeal::VerifiedSealed),
    ];
    let manifest = manifest_with_descriptors("backup.s3a", &bytes, &descriptors);
    let corpus = &manifest.tiles[1];
    assert_eq!(corpus.type_id, Some(12));
    assert_eq!(corpus.kind, Some("Corpus"));
    assert_eq!(corpus.first_cut, Some(true));
    assert_eq!(corpus.record_count, Some(569));
    assert_eq!(corpus.seal_state, "sealed");
    assert_eq!(manifest.descriptor_source, "engine");
    let json = manifest.to_json();
    assert!(json.contains("\"type_id\": 12"), "{json}");
    assert!(json.contains("\"kind\": \"Corpus\""), "{json}");
    assert!(json.contains("\"first_cut\": true"), "{json}");
}

#[test]
fn first_cut_kinds_10_11_18_and_manifest_78_not_first_cut() {
    let bytes = fixture_bytes(4);
    let descriptors = vec![
        tile(0, 10, 3, EngineSeal::NotChecked),
        tile(1, 11, 40, EngineSeal::NotChecked),
        tile(2, 18, 2, EngineSeal::NotChecked),
        tile(3, 78, 1, EngineSeal::NotChecked),
    ];
    let manifest = manifest_with_descriptors("backup.s3a", &bytes, &descriptors);
    let kinds: Vec<_> = manifest.tiles.iter().map(|t| t.kind).collect();
    assert_eq!(
        kinds,
        vec![
            Some("Decision ledger"),
            Some("AI trace"),
            Some("Agent registry"),
            Some("Manifest")
        ]
    );
    let first_cut: Vec<_> = manifest.tiles.iter().map(|t| t.first_cut).collect();
    assert_eq!(
        first_cut,
        vec![Some(true), Some(true), Some(true), Some(false)]
    );
}

#[test]
fn unchecked_seal_stays_unverified_even_with_known_type() {
    let bytes = fixture_bytes(1);
    let descriptors = vec![tile(0, 12, 10, EngineSeal::NotChecked)];
    let manifest = manifest_with_descriptors("backup.s3a", &bytes, &descriptors);
    assert_eq!(manifest.tiles[0].seal_state, "unverified");
}

#[test]
fn verified_unsealed_and_failed_seals_are_reported() {
    let bytes = fixture_bytes(2);
    let descriptors = vec![
        tile(0, 11, 5, EngineSeal::VerifiedUnsealed),
        tile(1, 11, 5, EngineSeal::VerificationFailed),
    ];
    let manifest = manifest_with_descriptors("backup.s3a", &bytes, &descriptors);
    assert_eq!(manifest.tiles[0].seal_state, "unsealed");
    assert_eq!(manifest.tiles[1].seal_state, "seal failed");
}

#[test]
fn duplicate_and_out_of_range_descriptors_warn_and_do_not_apply() {
    let bytes = fixture_bytes(1);
    let descriptors = vec![
        tile(0, 12, 10, EngineSeal::VerifiedSealed),
        tile(0, 10, 99, EngineSeal::VerifiedSealed),
        tile(7, 11, 1, EngineSeal::VerifiedSealed),
    ];
    let manifest = manifest_with_descriptors("backup.s3a", &bytes, &descriptors);
    assert_eq!(manifest.tiles.len(), 1);
    assert_eq!(manifest.tiles[0].type_id, Some(12));
    assert_eq!(manifest.tiles[0].record_count, Some(10));
    assert_eq!(manifest.warnings.len(), 2, "{:?}", manifest.warnings);
}

#[test]
fn vault_view_rows_reflect_descriptors() {
    let bytes = fixture_bytes(2);
    let descriptors = vec![
        tile(0, 12, 569, EngineSeal::VerifiedSealed),
        tile(1, 11, 40, EngineSeal::NotChecked),
    ];
    let view = vault_view_with_descriptors("backup.s3a", &bytes, &descriptors).unwrap();
    assert_eq!(view.rows[0].kind_label, "Corpus");
    assert!(view.rows[0].first_cut);
    assert_eq!(view.rows[0].record_count, Some(569));
    assert_eq!(view.rows[0].seal_label, "sealed");
    assert_eq!(view.rows[1].seal_label, "unverified");
    assert!(view.summary().contains("2 in first-cut kinds"));
}

#[test]
fn no_descriptors_keeps_honest_nulls_and_slot_source() {
    let bytes = fixture_bytes(1);
    let manifest = manifest_for_bytes("backup.s3a", &bytes);
    assert_eq!(manifest.descriptor_source, "slot-enumeration");
    assert_eq!(manifest.tiles[0].type_id, None);
    assert_eq!(manifest.tiles[0].first_cut, None);
    assert_eq!(manifest.tiles[0].seal_state, "unverified");
}

#[test]
fn packed_flag_manifest_lists_all_engine_tiles() {
    // FLAG_PACKED_SLOTS (0x0040): tiles back-to-back at slab size
    // classes, so tile count exceeds 128 KiB stride slots. Engine
    // descriptors are the authority; none may be dropped as
    // out-of-range, and the seal trailer is not a torn tail.
    let mut bytes = vec![0u8; 512 + 4096 + 4096];
    bytes[..4].copy_from_slice(b"S3A1");
    bytes[6] = 0x40; // flags u16 LE at offset 6
    let descriptors = vec![
        EngineTile {
            index: 0,
            type_id: 78,
            record_count: Some(0),
            size_bytes: Some(4096),
            seal: EngineSeal::NotChecked,
        },
        EngineTile {
            index: 1,
            type_id: 23,
            record_count: Some(1),
            size_bytes: Some(4096),
            seal: EngineSeal::NotChecked,
        },
    ];
    let manifest = manifest_with_descriptors("video-sealed.s3a", &bytes, &descriptors);
    assert_eq!(manifest.descriptor_source, "engine");
    assert_eq!(manifest.tiles.len(), 2, "{:?}", manifest.warnings);
    assert_eq!(manifest.tiles[1].kind, Some("Document store"));
    assert_eq!(manifest.tiles[1].size_bytes, 4096);
    assert!(!manifest.torn_tail, "{:?}", manifest.warnings);
}

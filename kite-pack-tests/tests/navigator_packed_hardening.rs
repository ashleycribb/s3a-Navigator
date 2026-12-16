//! Navigator hardening (Dec 16, 2026): packed-slots (0x0040) seal
//! verification and consent-withheld evaluation — the two standing
//! honest limits from the Dec 15 packed iteration. Fixtures are
//! constructed in-code; logical sizes are a few 4 KiB slabs plus a
//! v2 seal trailer (128-byte index header + 80 bytes/entry + 64-byte
//! endcap). No media file is committed.
//!
//! Seal format (pinned s3a-engine `sealed.rs`, seal v2): no key or
//! signature — a hash chain. Endcap (64 B, magic S3AEND\0\x02,
//! CRC32C over first 60 B) points at an index whose SHA-256 it
//! carries; the index header's `seal_hash` commits to prev hash,
//! generation, tile count, file UUID and every 80-byte entry; each
//! entry carries the SHA-256 of its tile payload. The pinned
//! verifier assumes 128 KiB stride, so packed archives must verify
//! the same chain against packed slot offsets.

use sha2::{Digest, Sha256};

use s3a_core::{
    FileHeader, HyperTileHeader, MarkRecord, SealedEndCapV2, SealedIndexHeaderV2,
    SealedTileIndexEntry, TileType, MARK_CONSENT_WITHDRAWN, MARK_SET, S3A_MAGIC,
};
use s3a_engine::{
    compute_endcap_crc32_v2, compute_header_crc32, compute_seal_hash_v2,
    compute_tile_header_crc32,
};
use s3a_pack_kite::{
    extract_for_bytes, tile_descriptors_for_bytes, tile_records_for_bytes, ExtractSelector,
    RecordFieldValue, TileSealVerdict, TileSelector,
};

const FLAG_PACKED_SLOTS: u16 = 0x0040;
const FILE_UUID: [u64; 2] = [7, 9];

struct TileSpec {
    tile_type: u32,
    record_count: u32,
    payload: Vec<u8>,
}

fn packed_slot(index: u32, spec: &TileSpec) -> Vec<u8> {
    let mut hdr = HyperTileHeader::new(index as u64 + 1, spec.tile_type);
    hdr.record_count = spec.record_count;
    hdr.payload_bytes = spec.payload.len() as u32;
    hdr.tile_index = index;
    hdr.sequence_number = index + 1;
    hdr.file_uuid = FILE_UUID;
    hdr.data_crc32 = crc32c::crc32c(&spec.payload);
    hdr.header_crc32 = compute_tile_header_crc32(&hdr);
    let mut slot = vec![0u8; 4096];
    slot[..512].copy_from_slice(bytemuck::bytes_of(&hdr));
    slot[512..512 + spec.payload.len()].copy_from_slice(&spec.payload);
    slot
}

fn packed_archive(specs: &[TileSpec], seal_v2: bool) -> Vec<u8> {
    let mut header = FileHeader::new(specs.len() as u32, 1_700_000_000);
    header.magic = S3A_MAGIC;
    header.flags = FLAG_PACKED_SLOTS;
    header.generation = 2;
    header.file_uuid = FILE_UUID;
    header.header_crc32 = compute_header_crc32(&header);
    let mut bytes = vec![0u8; 512];
    bytes[..64].copy_from_slice(bytemuck::bytes_of(&header));
    bytes[64..128].copy_from_slice(bytemuck::bytes_of(&header));
    let mut entries = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        entries.push(SealedTileIndexEntry {
            offset: bytes.len() as u64,
            length: 4096,
            type_id: spec.tile_type,
            type_version: 1,
            _pad: [0; 2],
            record_count: spec.record_count,
            tile_index: i as u32,
            min_key: 0,
            max_key: 0,
            payload_hash: Sha256::digest(&spec.payload).into(),
        });
        bytes.extend_from_slice(&packed_slot(i as u32, spec));
    }
    if seal_v2 {
        let mut index_hdr = SealedIndexHeaderV2 {
            tile_count: specs.len() as u32,
            file_uuid: FILE_UUID,
            seal_generation: 1,
            ..Default::default()
        };
        index_hdr.seal_hash = compute_seal_hash_v2(
            &index_hdr.prev_seal_hash,
            index_hdr.seal_generation,
            index_hdr.tile_count,
            index_hdr.file_uuid,
            &entries,
        );
        let mut index = bytemuck::bytes_of(&index_hdr).to_vec();
        index.extend_from_slice(bytemuck::cast_slice(&entries));
        let mut endcap = SealedEndCapV2 {
            index_offset: bytes.len() as u64,
            index_len: index.len() as u64,
            index_hash: Sha256::digest(&index).into(),
            ..Default::default()
        };
        endcap.endcap_crc32 = compute_endcap_crc32_v2(&endcap);
        bytes.extend_from_slice(&index);
        bytes.extend_from_slice(bytemuck::bytes_of(&endcap));
    }
    bytes
}

fn document_record(kind: u32, key: &str, content: &[u8]) -> Vec<u8> {
    let mut rec = vec![0u8; 64];
    rec[0..4].copy_from_slice(&kind.to_le_bytes());
    rec[32..40].copy_from_slice(&1_700_000_000_000u64.to_le_bytes());
    rec[40..44].copy_from_slice(&(content.len() as u32).to_le_bytes());
    rec[44..48].copy_from_slice(&(key.len() as u32).to_le_bytes());
    rec[48..52].copy_from_slice(&crc32c::crc32c(content).to_le_bytes());
    rec.extend_from_slice(key.as_bytes());
    rec.extend_from_slice(content);
    rec
}

fn seal_specs() -> Vec<TileSpec> {
    vec![
        TileSpec {
            tile_type: TileType::MANIFEST,
            record_count: 0,
            payload: b"packed sealed manifest".to_vec(),
        },
        TileSpec {
            tile_type: TileType::DOCUMENT_STORE,
            record_count: 1,
            payload: document_record(17, "note", b"{\"hello\":1}"),
        },
    ]
}

#[test]
fn packed_seal_v2_verifies_as_sealed() {
    let bytes = packed_archive(&seal_specs(), true);
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("packed descriptors must not error");
    assert_eq!(descriptors.len(), 2, "{descriptors:?}");
    assert!(
        descriptors.iter().all(|d| d.seal == TileSealVerdict::Sealed),
        "verified packed seal must report Sealed, got {descriptors:?}"
    );
    let out = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("note".to_string()))
        .expect("extract from sealed packed archive");
    assert_eq!(out.seal, TileSealVerdict::Sealed);
    assert_eq!(out.data, b"{\"hello\":1}");
}

#[test]
fn packed_seal_tampered_payload_is_seal_failed() {
    // Flip a payload byte in the second tile: its data CRC now
    // fails, the walk stops before it, and the surviving tile must
    // report SealFailed — never Sealed, never NotChecked.
    let mut bytes = packed_archive(&seal_specs(), true);
    let payload_byte = 512 + 4096 + 512 + 70;
    bytes[payload_byte] ^= 0xff;
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("descriptors must not error");
    assert_eq!(descriptors.len(), 1, "{descriptors:?}");
    assert_eq!(descriptors[0].seal, TileSealVerdict::SealFailed);
}

#[test]
fn packed_seal_tampered_payload_with_fixed_crcs_is_seal_failed() {
    // A tamperer who recomputes the tile CRCs still breaks the
    // entry payload SHA-256 in the seal index.
    let mut specs = seal_specs();
    specs[0].payload = b"packed sealed manifesX".to_vec();
    let mut bytes = packed_archive(&seal_specs(), true);
    let tampered_slot = packed_slot(0, &specs[0]);
    bytes[512..512 + 4096].copy_from_slice(&tampered_slot);
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("descriptors must not error");
    assert_eq!(descriptors.len(), 2, "{descriptors:?}");
    assert!(
        descriptors
            .iter()
            .all(|d| d.seal == TileSealVerdict::SealFailed),
        "{descriptors:?}"
    );
}

#[test]
fn packed_seal_tampered_trailer_is_seal_failed() {
    // Flip a byte inside the seal index (an entry payload hash):
    // index SHA-256 / seal_hash no longer recompute.
    let mut bytes = packed_archive(&seal_specs(), true);
    let index_start = 512 + 4096 + 4096;
    bytes[index_start + 128 + 60] ^= 0xff;
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("descriptors must not error");
    assert!(
        descriptors
            .iter()
            .all(|d| d.seal == TileSealVerdict::SealFailed),
        "{descriptors:?}"
    );
    // Flip a byte in the endcap itself: endcap CRC fails.
    let mut bytes = packed_archive(&seal_specs(), true);
    let n = bytes.len();
    bytes[n - 20] ^= 0xff;
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("descriptors must not error");
    assert!(
        descriptors
            .iter()
            .all(|d| d.seal == TileSealVerdict::SealFailed),
        "{descriptors:?}"
    );
}

#[test]
fn packed_without_trailer_stays_unsealed() {
    let bytes = packed_archive(&seal_specs(), false);
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("packed descriptors must not error");
    assert!(
        descriptors.iter().all(|d| d.seal == TileSealVerdict::Unsealed),
        "{descriptors:?}"
    );
}

/// Packed archive whose document tile holds two documents, the
/// second withheld by a consent-withdrawn mark (tile 19) targeting
/// (DOCUMENT_STORE, doc tile_id, record 1).
fn consent_specs() -> Vec<TileSpec> {
    let mut docs = document_record(17, "keep", b"{\"keep\":true}");
    docs.extend_from_slice(&document_record(17, "secret", b"{\"secret\":true}"));
    let mark = MarkRecord {
        target_tile_type: TileType::DOCUMENT_STORE,
        record_index: 1,
        target_tile_id: 2, // doc tile is index 1, tile_id = index + 1
        generation: 2,
        timestamp: 1_700_000_100,
        actor_hash: 42,
        mark_kind: MARK_CONSENT_WITHDRAWN,
        set_or_clear: MARK_SET,
        _padding: [0; 3],
        _reserved: [0; 2],
    };
    vec![
        TileSpec {
            tile_type: TileType::MANIFEST,
            record_count: 0,
            payload: b"packed consent manifest".to_vec(),
        },
        TileSpec {
            tile_type: TileType::DOCUMENT_STORE,
            record_count: 2,
            payload: docs,
        },
        TileSpec {
            tile_type: TileType::MARKS,
            record_count: 1,
            payload: bytemuck::bytes_of(&mark).to_vec(),
        },
    ]
}

#[test]
fn packed_consent_withheld_record_excluded_and_counted() {
    let bytes = packed_archive(&consent_specs(), false);
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::All, 100)
        .expect("packed records must not error");
    let doc_tile = tiles
        .iter()
        .find(|t| t.descriptor.type_id == TileType::DOCUMENT_STORE)
        .expect("document tile present");
    assert_eq!(doc_tile.withheld_count, 1, "{doc_tile:?}");
    assert_eq!(doc_tile.records.len(), 1, "{doc_tile:?}");
    assert!(doc_tile.records[0].fields.contains(&(
        "key".to_string(),
        RecordFieldValue::Text("keep".to_string())
    )));
}

#[test]
fn packed_consent_withheld_document_not_extracted() {
    let bytes = packed_archive(&consent_specs(), true);
    let err = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("secret".to_string()))
        .expect_err("withheld document must not extract");
    assert_eq!(err.code(), "extract_not_found", "{err:?}");
    let out = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("keep".to_string()))
        .expect("kept document extracts");
    assert_eq!(out.data, b"{\"keep\":true}");
    assert!(
        !out.warnings.iter().any(|w| w.contains("consent")),
        "packed path must not warn consent unevaluated once evaluated: {:?}",
        out.warnings
    );
}

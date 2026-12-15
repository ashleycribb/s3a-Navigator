//! Navigator iteration (Dec 15, 2026): FLAG_PACKED_SLOTS (0x0040)
//! archives — tiles back-to-back at slab size classes (prompt 010),
//! e.g. video.s3a / video-sealed.s3a. The pinned engine rejects the
//! flag, so pack descriptors/records must walk packed slots itself.
//! Fixture is constructed in-code (logical size 512 + 4096 + 4096 =
//! 8704 bytes); no media file is committed.

use s3a_core::{FileHeader, HyperTileHeader, TileType, S3A_MAGIC};
use s3a_engine::{compute_header_crc32, compute_tile_header_crc32};
use s3a_pack_kite::{
    tile_descriptors_for_bytes, tile_records_for_bytes, RecordFieldValue, TileSealVerdict,
    TileSelector,
};

const FLAG_PACKED_SLOTS: u16 = 0x0040;

fn packed_tile(index: u32, tile_type: u32, record_count: u32, payload: &[u8]) -> Vec<u8> {
    let mut hdr = HyperTileHeader::new(index as u64 + 1, tile_type);
    hdr.record_count = record_count;
    hdr.payload_bytes = payload.len() as u32;
    hdr.tile_index = index;
    hdr.sequence_number = index + 1;
    hdr.data_crc32 = crc32c::crc32c(payload);
    hdr.header_crc32 = compute_tile_header_crc32(&hdr);
    let mut slot = vec![0u8; 4096];
    slot[..512].copy_from_slice(bytemuck::bytes_of(&hdr));
    slot[512..512 + payload.len()].copy_from_slice(payload);
    slot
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

fn packed_archive() -> Vec<u8> {
    let manifest = packed_tile(0, TileType::MANIFEST, 0, b"packed manifest text");
    let chunk_manifest = document_record(
        19, // DOC_KIND_CHUNK_MANIFEST
        "video.mp4",
        br#"{"v":1,"key":"video.mp4","kind":18,"total_bytes":19892407,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","chunk_count":154}"#,
    );
    let doc = packed_tile(1, TileType::DOCUMENT_STORE, 1, &chunk_manifest);

    let mut header = FileHeader::new(2, 1_700_000_000);
    header.magic = S3A_MAGIC;
    header.flags = FLAG_PACKED_SLOTS;
    header.generation = 2;
    header.header_crc32 = compute_header_crc32(&header);
    let mut bytes = vec![0u8; 512];
    bytes[..64].copy_from_slice(bytemuck::bytes_of(&header));
    bytes[64..128].copy_from_slice(bytemuck::bytes_of(&header));
    bytes.extend_from_slice(&manifest);
    bytes.extend_from_slice(&doc);
    bytes
}

#[test]
fn packed_descriptors_walk_slab_slots() {
    let bytes = packed_archive();
    let descriptors =
        tile_descriptors_for_bytes(&bytes, &[]).expect("packed descriptors must not error");
    assert_eq!(descriptors.len(), 2, "{descriptors:?}");
    assert_eq!(descriptors[0].type_id, TileType::MANIFEST);
    assert_eq!(descriptors[0].size_bytes, 4096);
    assert_eq!(descriptors[1].type_id, TileType::DOCUMENT_STORE);
    assert_eq!(descriptors[1].record_count, 1);
    assert_eq!(descriptors[1].size_bytes, 4096);
    // No seal trailer: unsealed, never sealed.
    assert!(
        descriptors.iter().all(|d| d.seal == TileSealVerdict::Unsealed),
        "{descriptors:?}"
    );
}

#[test]
fn packed_records_read_manifest_and_document_contents() {
    let bytes = packed_archive();
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::All, 100)
        .expect("packed records must not error");
    assert_eq!(tiles.len(), 2);
    assert_eq!(tiles[0].unreadable, None);
    assert_eq!(
        tiles[0].records[0].fields,
        vec![(
            "text".to_string(),
            RecordFieldValue::Text("packed manifest text".to_string())
        )]
    );
    assert_eq!(tiles[1].unreadable, None, "{:?}", tiles[1].unreadable);
    let fields = &tiles[1].records[0].fields;
    assert!(fields.contains(&(
        "key".to_string(),
        RecordFieldValue::Text("video.mp4".to_string())
    )));
    assert!(fields.contains(&("doc_kind".to_string(), RecordFieldValue::U64(19))));
    assert!(fields.iter().any(|(n, v)| n == "content_text"
        && matches!(v, RecordFieldValue::Text(s) if s.contains("\"chunk_count\":154"))));
}

#[test]
fn unknown_header_flag_still_rejected() {
    let mut bytes = packed_archive();
    // 0x0080 is not a defined header flag in this reader: critical
    // unknown, must not be silently accepted as packed.
    for slot in [0usize, 64] {
        bytes[slot + 6] = 0x80;
        bytes[slot + 7] = 0x00;
        let mut header: FileHeader =
            bytemuck::pod_read_unaligned(&bytes[slot..slot + 64]);
        header.header_crc32 = compute_header_crc32(&header);
        bytes[slot..slot + 64].copy_from_slice(bytemuck::bytes_of(&header));
    }
    assert!(tile_descriptors_for_bytes(&bytes, &[]).is_err());
}

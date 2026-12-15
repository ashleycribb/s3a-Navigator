//! Navigator iteration (Dec 15, 2026): tape-catalog selective unpack
//! (Ashley: "just like a qic 150 tape archive where it knows which
//! slab to unpack"). Extract exactly the slab/tile/document needed:
//! by tile index, tile type, or Tile 23 document key, with chunk
//! reassembly verified against the chunk manifest's SHA-256 and
//! total_bytes. Fixture constructed in-code (packed slots, logical
//! size 512 + 5*4096 = 20992 bytes); no media committed.
//! Fail-first: must not compile before extract exists.

use s3a_core::{FileHeader, HyperTileHeader, TileType, S3A_MAGIC};
use s3a_engine::{compute_header_crc32, compute_tile_header_crc32};
use s3a_pack_kite::{extract_for_bytes, ExtractSelector, TileSealVerdict};
use sha2::{Digest, Sha256};

const FLAG_PACKED_SLOTS: u16 = 0x0040;
const VIDEO: &[u8] = b"0123456789abcdef-video-bytes-0123456789";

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

/// Packed archive: manifest tile, a plain document, then a chunked
/// document "demo-video" (chunk manifest + 2 chunk tiles).
fn packed_archive(video: &[u8]) -> Vec<u8> {
    let sha = format!("{:x}", Sha256::digest(VIDEO));
    let manifest_json = format!(
        r#"{{"v":1,"key":"demo-video","kind":18,"total_bytes":{},"sha256":"{}","chunk_count":2}}"#,
        VIDEO.len(),
        sha
    );
    let half = video.len() / 2;
    let tiles = vec![
        packed_tile(0, TileType::MANIFEST, 0, b"packed manifest text"),
        packed_tile(
            1,
            TileType::DOCUMENT_STORE,
            1,
            &document_record(17, "paper:example-2024", br#"{"title":"Example"}"#),
        ),
        packed_tile(
            2,
            TileType::DOCUMENT_STORE,
            1,
            &document_record(19, "demo-video", manifest_json.as_bytes()),
        ),
        packed_tile(
            3,
            TileType::DOCUMENT_STORE,
            1,
            &document_record(20, "demo-video\u{1f}chunk\u{1f}000000", &video[..half]),
        ),
        packed_tile(
            4,
            TileType::DOCUMENT_STORE,
            1,
            &document_record(20, "demo-video\u{1f}chunk\u{1f}000001", &video[half..]),
        ),
    ];
    let mut header = FileHeader::new(tiles.len() as u32, 1_700_000_000);
    header.magic = S3A_MAGIC;
    header.flags = FLAG_PACKED_SLOTS;
    header.generation = 2;
    header.header_crc32 = compute_header_crc32(&header);
    let mut bytes = vec![0u8; 512];
    bytes[..64].copy_from_slice(bytemuck::bytes_of(&header));
    bytes[64..128].copy_from_slice(bytemuck::bytes_of(&header));
    for t in tiles {
        bytes.extend_from_slice(&t);
    }
    bytes
}

#[test]
fn extract_by_index_unpacks_only_that_slab() {
    let bytes = packed_archive(VIDEO);
    let out = extract_for_bytes(&bytes, &[], &ExtractSelector::Index(0)).expect("extract index");
    assert_eq!(out.data, b"packed manifest text");
    assert_eq!(out.slabs.len(), 1);
    assert_eq!(out.slabs[0].index, 0);
    assert_eq!(out.slabs[0].offset, 512);
    assert_eq!(out.slabs[0].size_bytes, 4096);
    assert_eq!(out.slabs[0].type_id, TileType::MANIFEST);
    assert_eq!(out.seal, TileSealVerdict::Unsealed);
    assert_eq!(out.hash_verified, None);
    assert_eq!(out.sha256, format!("{:x}", Sha256::digest(&out.data)));
}

#[test]
fn extract_by_type_concatenates_matching_slabs_in_order() {
    let bytes = packed_archive(VIDEO);
    let out =
        extract_for_bytes(&bytes, &[], &ExtractSelector::Type(TileType::MANIFEST)).expect("type");
    assert_eq!(out.data, b"packed manifest text");
    assert_eq!(out.slabs.len(), 1);
    // No matching type is an error, not an empty success.
    assert!(extract_for_bytes(&bytes, &[], &ExtractSelector::Type(999)).is_err());
    // Missing index likewise.
    assert!(extract_for_bytes(&bytes, &[], &ExtractSelector::Index(99)).is_err());
}

#[test]
fn extract_plain_document_by_key() {
    let bytes = packed_archive(VIDEO);
    let out = extract_for_bytes(
        &bytes,
        &[],
        &ExtractSelector::Key("paper:example-2024".to_string()),
    )
    .expect("plain key");
    assert_eq!(out.data, br#"{"title":"Example"}"#);
    assert_eq!(out.slabs.len(), 1);
    assert_eq!(out.slabs[0].index, 1);
    assert_eq!(out.slabs[0].offset, 512 + 4096);
}

#[test]
fn extract_chunked_document_reassembles_and_verifies_hash() {
    let bytes = packed_archive(VIDEO);
    let out = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("demo-video".to_string()))
        .expect("chunked key");
    assert_eq!(out.data, VIDEO);
    assert_eq!(out.hash_verified, Some(true));
    assert_eq!(out.expected_bytes, Some(VIDEO.len() as u64));
    assert_eq!(
        out.expected_sha256.as_deref(),
        Some(format!("{:x}", Sha256::digest(VIDEO)).as_str())
    );
    // Catalog receipt names the slabs unpacked: manifest + 2 chunks.
    let indices: Vec<u32> = out.slabs.iter().map(|s| s.index).collect();
    assert_eq!(indices, vec![2, 3, 4]);
    assert_eq!(out.slabs[1].offset, 512 + 3 * 4096);
    assert_eq!(out.slabs[2].offset, 512 + 4 * 4096);
}

#[test]
fn extract_tampered_chunk_fails_hash_verification() {
    // Same length, different bytes; record/tile CRCs are recomputed by
    // construction, so only the manifest SHA-256 can catch this.
    let mut tampered = VIDEO.to_vec();
    tampered[0] ^= 0xff;
    let bytes = packed_archive(&tampered);
    let out = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("demo-video".to_string()))
        .expect("extract still returns data with honest verdict");
    assert_eq!(out.data, tampered);
    assert_eq!(out.hash_verified, Some(false), "mismatch must fail verification");
}

#[test]
fn extract_wrong_key_is_an_error() {
    let bytes = packed_archive(VIDEO);
    let err = extract_for_bytes(&bytes, &[], &ExtractSelector::Key("no-such-key".to_string()))
        .expect_err("wrong key must error");
    assert_eq!(err.code(), "extract_not_found");
}

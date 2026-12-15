//! Navigator iteration (Dec 15, 2026): agent-readable tile content
//! from s3a-pack-kite — records out of tiles, fields as stored, seal
//! verdict attached per tile. Fail-first: must not compile before
//! the API exists.

mod fixture8b;
mod support;

use s3a_core::{HyperTileHeader, S3ACoordinate, ADDON_EDU};
use s3a_pack_kite::{
    tile_records_for_bytes, RecordFieldValue, TileRecordContent, TileSealVerdict, TileSelector,
};
use s3a_pack_scholar::records::{AcademicPaperRecord, AgentRegistryRecord, AiTraceRecord, HumanLrsRecord};
use s3a_pack_scholar::{ScholarPaperBlobHeader, ScholarTileType};
use sha2::{Digest, Sha256};

use fixture8b::*;
use support::*;

fn field<'a>(rec: &'a TileRecordContent, name: &str) -> &'a RecordFieldValue {
    rec.fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("record {} missing field {name}: {:?}", rec.kind, rec.fields))
}

fn raw_tile(type_id: u32, payload: Vec<u8>, record_count: u32) -> HyperTile {
    HyperTile::Raw(type_id, payload, record_count)
}

fn records_payload<T: bytemuck::Pod>(records: &[T]) -> Vec<u8> {
    let mut payload = Vec::new();
    for r in records {
        payload.extend_from_slice(bytemuck::bytes_of(r));
    }
    payload
}

fn first_cut_archive() -> Vec<u8> {
    let human = [
        HumanLrsRecord::new([7, 8], 1_700_000_100, 42, 3, 0.5, S3ACoordinate::new(2, 1, 0), 99),
        HumanLrsRecord::new([7, 8], 1_700_000_200, 42, 4, 1.0, S3ACoordinate::new(2, 1, 1), 100),
    ];
    let trace = [AiTraceRecord::new(
        [7, 8],
        1_700_000_150,
        1234,
        s3a_pack_scholar::STEP_HALLUCINATION,
        0.25,
        S3ACoordinate::new(2, 0, 0),
        55,
    )];
    let papers = [
        AcademicPaperRecord::new(111, 1_700_000_000, 9, 0.1, 0.2, 0.3, 17, 2024, 5, 1, 0, 777),
        AcademicPaperRecord::new(222, 1_700_000_000, 10, 0.4, 0.5, 0.6, 3, 2025, 6, 0, 1, 888),
    ];
    let agents = [AgentRegistryRecord::new(
        4242,
        1001,
        2002,
        0b101,
        0b011,
        0b100,
        2,
        s3a_pack_scholar::AGENT_FLAG_ACTIVE | s3a_pack_scholar::AGENT_FLAG_REQUIRES_HUMAN_GATE,
        0x0001_0002_0003,
    )];
    build_hyper(
        vec![
            HyperTile::Addon(ADDON_EDU),
            raw_tile(ScholarTileType::HUMAN_LRS, records_payload(&human), 2),
            raw_tile(ScholarTileType::AI_TRACE_LOG, records_payload(&trace), 1),
            raw_tile(ScholarTileType::ACADEMIC_PAPERS, records_payload(&papers), 2),
            raw_tile(ScholarTileType::AGENT_REGISTRY, records_payload(&agents), 1),
            raw_tile(999, vec![1, 2, 3], 1),
            HyperTile::Manifest("navigator content manifest".into()),
        ],
        false,
    )
    .bytes
}

#[test]
fn first_cut_tile_contents_decoded_with_fields_and_seal() {
    let bytes = first_cut_archive();
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::All, 100)
        .expect("tile records");
    assert_eq!(tiles.len(), 6, "one content entry per valid tile");

    // Tile 10: human decision records, fields as stored.
    let human = &tiles[0];
    assert_eq!(human.descriptor.index, 0);
    assert_eq!(human.descriptor.type_id, 10);
    // TileWriter-built archives verify Sealed in derivation (probed
    // Dec 15); the verdict attached is the checked one, not assumed.
    assert_eq!(human.descriptor.seal, TileSealVerdict::Sealed);
    assert_eq!(human.total_records, 2);
    assert!(!human.truncated);
    assert_eq!(human.unreadable, None);
    assert_eq!(human.records.len(), 2);
    assert_eq!(human.records[0].kind, "human_lrs");
    assert_eq!(
        field(&human.records[0], "timestamp_sec"),
        &RecordFieldValue::U64(1_700_000_100)
    );
    assert_eq!(field(&human.records[0], "verb_id"), &RecordFieldValue::U64(3));
    assert_eq!(
        field(&human.records[0], "session_uuid"),
        &RecordFieldValue::Text("00000000000000070000000000000008".into())
    );

    // Tile 11: AI trace, hallucination step named.
    let trace = &tiles[1];
    assert_eq!(trace.descriptor.type_id, 11);
    assert_eq!(trace.records[0].kind, "ai_trace");
    assert_eq!(
        field(&trace.records[0], "step_type_name"),
        &RecordFieldValue::Text("hallucination".into())
    );
    assert_eq!(field(&trace.records[0], "agent_id"), &RecordFieldValue::U64(1234));

    // Tile 12 v1: corpus paper metadata.
    let corpus = &tiles[2];
    assert_eq!(corpus.descriptor.type_id, 12);
    assert_eq!(corpus.records[0].kind, "academic_paper");
    assert_eq!(field(&corpus.records[0], "paper_id"), &RecordFieldValue::U64(111));
    assert_eq!(field(&corpus.records[0], "year"), &RecordFieldValue::U64(2024));
    assert_eq!(
        field(&corpus.records[1], "citation_count"),
        &RecordFieldValue::U64(3)
    );

    // Tile 18: agent registry bounds.
    let agents = &tiles[3];
    assert_eq!(agents.descriptor.type_id, 18);
    assert_eq!(agents.records[0].kind, "agent_registry");
    assert_eq!(field(&agents.records[0], "agent_id"), &RecordFieldValue::U64(4242));
    assert_eq!(
        field(&agents.records[0], "requires_human_gate"),
        &RecordFieldValue::Bool(true)
    );
    assert_eq!(
        field(&agents.records[0], "denied_tool_mask"),
        &RecordFieldValue::U64(0b100)
    );
}

#[test]
fn selector_and_limit_truncate_honestly() {
    let bytes = first_cut_archive();

    let by_type = tile_records_for_bytes(&bytes, &[], TileSelector::Type(12), 1)
        .expect("type selector");
    assert_eq!(by_type.len(), 1);
    assert_eq!(by_type[0].descriptor.index, 2, "records attributed to their own tile");
    assert_eq!(by_type[0].total_records, 2);
    assert_eq!(by_type[0].records.len(), 1, "limit caps returned records");
    assert!(by_type[0].truncated);

    let by_index = tile_records_for_bytes(&bytes, &[], TileSelector::Index(1), 100)
        .expect("index selector");
    assert_eq!(by_index.len(), 1);
    assert_eq!(by_index[0].descriptor.type_id, 11);

    let err = tile_records_for_bytes(&bytes, &[], TileSelector::Index(99), 100)
        .expect_err("missing tile index must error, not fabricate");
    assert_eq!(err.code(), "tile_not_found");
}

#[test]
fn unknown_type_unreadable_and_manifest_text_readable() {
    let bytes = first_cut_archive();
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::All, 100)
        .expect("tile records");

    let unknown = &tiles[4];
    assert_eq!(unknown.descriptor.type_id, 999);
    assert!(unknown.records.is_empty(), "unknown type must not fabricate records");
    let why = unknown.unreadable.as_deref().expect("unreadable reason stated");
    assert!(why.contains("999"), "reason names the type: {why}");

    let manifest = &tiles[5];
    assert_eq!(manifest.descriptor.type_id, 78);
    assert_eq!(manifest.records.len(), 1);
    assert_eq!(manifest.records[0].kind, "manifest_text");
    assert_eq!(
        field(&manifest.records[0], "text"),
        &RecordFieldValue::Text("navigator content manifest".into())
    );
}

#[test]
fn corpus_v2_paper_json_contents_decoded() {
    let json = br#"{"key":"SRC-0007","doi":"10.1000/xyz","title":"V2 Paper Title","authors":[{"name":"Ada Lovelace"}],"year":2026}"#;
    let mut blob = ScholarPaperBlobHeader::default();
    blob.sha256_hash = Sha256::digest(json).into();
    blob.total_bytes = json.len() as u32;
    blob.chunk_index = 0;
    blob.total_chunks = 1;
    blob.chunk_bytes = json.len() as u32;
    blob.chunk_crc32 = crc32c::crc32c(json);
    blob.schema_version = 2;
    let mut payload = Vec::new();
    payload.extend_from_slice(bytemuck::bytes_of(&blob));
    payload.extend_from_slice(json);
    let mut h = HyperTileHeader::new(0, ScholarTileType::ACADEMIC_PAPERS);
    h.record_count = 1;
    h.record_layout_version = 2;
    let fx = build_hyper(
        vec![HyperTile::Addon(ADDON_EDU), HyperTile::RawWithHeader(h, payload)],
        false,
    );
    let tiles = tile_records_for_bytes(&fx.bytes, &[], TileSelector::Type(12), 100)
        .expect("v2 tile records");
    assert_eq!(tiles.len(), 1);
    assert_eq!(tiles[0].records.len(), 1);
    let rec = &tiles[0].records[0];
    assert_eq!(rec.kind, "scholar_paper");
    assert_eq!(field(rec, "key"), &RecordFieldValue::Text("SRC-0007".into()));
    assert_eq!(
        field(rec, "title"),
        &RecordFieldValue::Text("V2 Paper Title".into())
    );
    assert_eq!(field(rec, "doi"), &RecordFieldValue::Text("10.1000/xyz".into()));
    assert_eq!(field(rec, "year"), &RecordFieldValue::U64(2026));
    match field(rec, "authors") {
        RecordFieldValue::List(authors) => assert_eq!(authors.len(), 1),
        other => panic!("authors must be a list, got {other:?}"),
    }
}

#[test]
fn non_archive_bytes_are_an_error_not_empty_records() {
    let err = tile_records_for_bytes(b"not an s3a archive", &[], TileSelector::All, 100)
        .expect_err("non-archive bytes must error");
    assert_eq!(err.code(), "not_archive");
    // Fixture loader still used (support import is shared).
    let _ = load_bytes("hyper-tile/at08_sealed_manifest.s3a");
}

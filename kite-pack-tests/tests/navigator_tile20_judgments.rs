//! Navigator iteration (Dec 15, 2026): Litmus judgments live as
//! Tile 20 verified-claim records (Ashley approved the design in
//! litmus-judgments-where-they-live-dec15.md). Existing Tile 20
//! layout v1 is ScholarNoteClaimRecord; judgments are a JSON-lines
//! payload under layout v1 (pinned descriptor current version is 1,
//! so no layout v2 yet), identified by a magic first line, one JSON
//! object per judgment with the approved schema fields.
//! Fail-first: Tile 20 must not be "no content decoder" anymore.

mod fixture8b;
mod support;

use s3a_core::ADDON_EDU;
use s3a_pack_kite::{tile_records_for_bytes, RecordFieldValue, TileRecordContent, TileSelector};
use s3a_pack_scholar::records::ScholarNoteClaimRecord;
use s3a_pack_scholar::ScholarTileType;

use fixture8b::*;

fn field<'a>(rec: &'a TileRecordContent, name: &str) -> &'a RecordFieldValue {
    rec.fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("record {} missing field {name}: {:?}", rec.kind, rec.fields))
}

fn judgment_archive() -> Vec<u8> {
    let lines = concat!(
        r#"{"s3a_tile20_judgments":1}"#,
        "\n",
        r#"{"paper_identity":"SRC-0001","question_id":"q_trust","question_set_version":"v4","answer":"yes","probability":0.9,"judge_model":"gemini-decision-1","judge_model_version":"2026-12","judged_at_sec":1700000100,"input_rung":"abstract","input_tokens":1700,"output_tokens":0,"seal_state":"sealed"}"#,
        "\n",
        r#"{"paper_identity":"SRC-0002","question_id":"q_trust","question_set_version":"v4","answer":"no","probability":0.61,"judge_model":"gemini-decision-1","judge_model_version":"2026-12","judged_at_sec":1700000200,"input_rung":"metadata","input_tokens":300,"output_tokens":0,"seal_state":"suggestion"}"#,
        "\n",
    );
    let claim = ScholarNoteClaimRecord::new(77, 1_700_000_000, [1, 2], 42, 0.8, 1, "a claim");
    let mut v1_payload = Vec::new();
    v1_payload.extend_from_slice(bytemuck::bytes_of(&claim));
    build_hyper(
        vec![
            HyperTile::Addon(ADDON_EDU),
            HyperTile::Raw(ScholarTileType::NOTE_CLAIMS, lines.as_bytes().to_vec(), 2),
            HyperTile::Raw(ScholarTileType::NOTE_CLAIMS, v1_payload, 1),
        ],
        false,
    )
    .bytes
}

#[test]
fn tile20_judgments_decoded_with_approved_fields() {
    let bytes = judgment_archive();
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::Type(20), 100)
        .expect("tile 20 records");
    assert_eq!(tiles.len(), 2);

    let judgments = &tiles[0];
    assert_eq!(judgments.unreadable, None);
    assert_eq!(judgments.records.len(), 2);
    let sealed = &judgments.records[0];
    assert_eq!(sealed.kind, "litmus_judgment");
    assert_eq!(field(sealed, "paper_identity"), &RecordFieldValue::Text("SRC-0001".into()));
    assert_eq!(field(sealed, "question_id"), &RecordFieldValue::Text("q_trust".into()));
    assert_eq!(field(sealed, "question_set_version"), &RecordFieldValue::Text("v4".into()));
    assert_eq!(field(sealed, "answer"), &RecordFieldValue::Text("yes".into()));
    assert_eq!(field(sealed, "probability"), &RecordFieldValue::F64(0.9));
    assert_eq!(field(sealed, "judge_model"), &RecordFieldValue::Text("gemini-decision-1".into()));
    assert_eq!(field(sealed, "judge_model_version"), &RecordFieldValue::Text("2026-12".into()));
    assert_eq!(field(sealed, "judged_at_sec"), &RecordFieldValue::U64(1_700_000_100));
    assert_eq!(field(sealed, "input_rung"), &RecordFieldValue::Text("abstract".into()));
    assert_eq!(field(sealed, "input_tokens"), &RecordFieldValue::U64(1700));
    assert_eq!(field(sealed, "output_tokens"), &RecordFieldValue::U64(0));
    assert_eq!(field(sealed, "seal_state"), &RecordFieldValue::Text("sealed".into()));
    // Suggestion stays suggestion — never upgraded by the reader.
    assert_eq!(
        field(&judgments.records[1], "seal_state"),
        &RecordFieldValue::Text("suggestion".into())
    );

    // Layout v1 claims still decode as the existing record type.
    let claims = &tiles[1];
    assert_eq!(claims.unreadable, None);
    assert_eq!(claims.records.len(), 1);
    assert_eq!(claims.records[0].kind, "note_claim");
    assert_eq!(field(&claims.records[0], "claim_id"), &RecordFieldValue::U64(77));
}

#[test]
fn tile20_invalid_judgment_is_unreadable_not_fabricated() {
    let bad = concat!(r#"{"s3a_tile20_judgments":1}"#, "\n", r#"{"paper_identity":"SRC-0001","question_id":"q","question_set_version":"v4","answer":"yes","probability":1.7,"judge_model":"m","judge_model_version":"1","judged_at_sec":1,"input_rung":"abstract","input_tokens":1,"output_tokens":0,"seal_state":"sealed"}"#);
    let bytes = build_hyper(
        vec![
            HyperTile::Addon(ADDON_EDU),
            HyperTile::Raw(ScholarTileType::NOTE_CLAIMS, bad.as_bytes().to_vec(), 1),
        ],
        false,
    )
    .bytes;
    let tiles = tile_records_for_bytes(&bytes, &[], TileSelector::Type(20), 100)
        .expect("tile 20 records");
    assert!(tiles[0].records.is_empty());
    let why = tiles[0].unreadable.as_deref().expect("reason stated");
    assert!(why.contains("probability"), "reason: {why}");
}

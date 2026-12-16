//! Navigator iteration (Dec 16, 2026): registry-to-Tile-20 judgment
//! import. Real Litmus registry JSONL (append-only snapshots, last
//! per registry_id wins) maps to Tile 20 judgment records appended
//! to a NEW archive; the viewer stays read-only and the input bytes
//! are never mutated. Imported judgments are `suggestion` ALWAYS —
//! even when the registry record says sealed — unless the human
//! gate explicitly seals with a named human. Fail-first: the import
//! API does not exist yet.

mod fixture8b;
mod support;

use s3a_core::ADDON_EDU;
use s3a_pack_kite::{
    import_judgments_for_bytes, tile_descriptors_for_bytes, tile_records_for_bytes,
    ImportJudgmentsOptions, RecordFieldValue, TileRecordContent, TileSealVerdict, TileSelector,
};
use s3a_pack_scholar::ScholarTileType;

use fixture8b::*;

fn field<'a>(rec: &'a TileRecordContent, name: &str) -> &'a RecordFieldValue {
    rec.fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("record {} missing field {name}: {:?}", rec.kind, rec.fields))
}

fn judgment_records(bytes: &[u8]) -> Vec<TileRecordContent> {
    tile_records_for_bytes(bytes, &[], TileSelector::Type(20), 1000)
        .expect("tile 20 records")
        .into_iter()
        .flat_map(|t| {
            assert_eq!(t.unreadable, None, "tile 20 readable");
            t.records
        })
        .filter(|r| r.kind == "litmus_judgment")
        .collect()
}

/// Corpus archive with one existing (sealed) judgment already in it.
fn base_archive() -> Vec<u8> {
    let existing = concat!(
        r#"{"s3a_tile20_judgments":1}"#,
        "\n",
        r#"{"paper_identity":"SRC-0001","question_id":"q_trust","question_set_version":"v4","answer":"yes","probability":0.9,"judge_model":"gemini-decision-1","judge_model_version":"2026-12","judged_at_sec":1700000100,"input_rung":"abstract","input_tokens":1700,"output_tokens":0,"seal_state":"sealed","sealed_by":"Ashley Cribb","sealed_at_sec":1700000200}"#,
        "\n",
    );
    build_hyper(
        vec![
            HyperTile::Addon(ADDON_EDU),
            HyperTile::Manifest("import fixture".into()),
            HyperTile::Raw(
                ScholarTileType::NOTE_CLAIMS,
                existing.as_bytes().to_vec(),
                1,
            ),
        ],
        true,
    )
    .bytes
}

/// Registry JSONL in the real registry.py shape: append-only
/// snapshots (SRC-0002 appears twice; last wins), a record the
/// registry calls sealed, answers in Decisions shape
/// (noul/choice/score + confidence), question_map fingerprint as
/// version, usage tokens. One record is unmappable (no answers).
fn registry_jsonl() -> String {
    [
        r#"{"registry_id":"reg-old","key":"SRC-0002","title":"Old Snapshot","doi":"10.1000/old","answers":{"q_trust":{"type":"noul","noul":0.2,"confidence":0.2}},"question_map":{"fingerprint":"fp-old","questions":{}},"sealed":false,"sealed_by":null,"status":"suggested","usage":{"total_tokens":100},"judged_at_sec":1700000300}"#,
        r#"{"registry_id":"reg-old","key":"SRC-0002","title":"New Snapshot","doi":"10.1000/new","answers":{"q_trust":{"type":"noul","noul":0.83,"confidence":0.83},"method":{"type":"choice","choice":"survey","confidence":0.8}},"question_map":{"fingerprint":"fp-v4","questions":{}},"sealed":true,"sealed_by":"Ashley Cribb","status":"sealed by human gate","usage":{"total_tokens":1700},"judged_at_sec":1700000400}"#,
        r#"{"registry_id":"reg-bad","key":"SRC-0003","title":"No Answers","answers":{},"sealed":false,"judged_at_sec":1700000500}"#,
        r#"{"registry_id":"reg-nodate","key":"SRC-0004","title":"No Date","answers":{"q_trust":{"type":"noul","noul":0.5,"confidence":0.5}},"question_map":{"fingerprint":"fp-v4","questions":{}},"sealed":false}"#,
    ]
    .join("\n")
}

fn options() -> ImportJudgmentsOptions {
    ImportJudgmentsOptions {
        seal: false,
        sealed_by: None,
        sealed_at_sec: None,
        judged_at_sec: None,
        judge_model: "gemini-decision-1".into(),
        judge_model_version: "2026-12".into(),
        input_rung: "abstract".into(),
    }
}

#[test]
fn import_defaults_to_suggestion_and_appends() {
    let base = base_archive();
    let base_copy = base.clone();
    let (out, receipt) =
        import_judgments_for_bytes(&base, &registry_jsonl(), &options()).expect("import");
    assert_eq!(base, base_copy, "input archive bytes never mutated");
    assert_eq!(
        receipt.registry_records, 3,
        "last snapshot per registry_id wins"
    );
    assert_eq!(receipt.superseded_snapshots, 1);
    assert_eq!(receipt.imported, 2, "q_trust + method from SRC-0002");
    assert_eq!(receipt.duplicates_skipped, 0);
    assert_eq!(
        receipt.unmappable.len(),
        2,
        "no-answers + no-date reported: {:?}",
        receipt.unmappable
    );
    assert!(!receipt.sealed_at_gate);

    let recs = judgment_records(&out);
    assert_eq!(recs.len(), 3, "existing judgment preserved + 2 appended");
    // Existing sealed judgment untouched, gate fields readable.
    assert_eq!(
        field(&recs[0], "seal_state"),
        &RecordFieldValue::Text("sealed".into())
    );
    assert_eq!(
        field(&recs[0], "sealed_by"),
        &RecordFieldValue::Text("Ashley Cribb".into())
    );
    // Imported: suggestion ALWAYS, even though registry said sealed.
    for rec in &recs[1..] {
        assert_eq!(
            field(rec, "seal_state"),
            &RecordFieldValue::Text("suggestion".into()),
            "import never auto-seals"
        );
        assert_eq!(
            field(rec, "paper_identity"),
            &RecordFieldValue::Text("SRC-0002".into())
        );
        assert_eq!(
            field(rec, "question_set_version"),
            &RecordFieldValue::Text("fp-v4".into())
        );
        assert_eq!(
            field(rec, "judged_at_sec"),
            &RecordFieldValue::U64(1_700_000_400)
        );
        assert_eq!(
            field(rec, "input_rung"),
            &RecordFieldValue::Text("abstract".into())
        );
    }
    let trust = recs
        .iter()
        .find(|r| {
            field(r, "question_id") == &RecordFieldValue::Text("q_trust".into())
                && field(r, "paper_identity") == &RecordFieldValue::Text("SRC-0002".into())
        })
        .expect("q_trust");
    assert_eq!(field(trust, "answer"), &RecordFieldValue::Bool(true));
    assert_eq!(field(trust, "probability"), &RecordFieldValue::F64(0.83));
    // Registry usage is per judging call, not per question: the call
    // total rides on the first judgment only, so Interpret token
    // totals never double-count. (Test change after fail-first:
    // originally asserted the total on every judgment — that would
    // overcount cost by the number of questions.)
    let imported_tokens: u64 = recs[1..]
        .iter()
        .map(|r| match field(r, "input_tokens") {
            RecordFieldValue::U64(n) => *n,
            other => panic!("input_tokens not u64: {other:?}"),
        })
        .sum();
    assert_eq!(imported_tokens, 1700, "call total counted exactly once");
    assert_eq!(field(trust, "output_tokens"), &RecordFieldValue::U64(0));

    // Output archive seal chain verifies.
    let descriptors = tile_descriptors_for_bytes(&out, &[]).expect("descriptors");
    assert!(
        descriptors
            .iter()
            .all(|d| d.seal == TileSealVerdict::Sealed),
        "new archive sealed: {descriptors:?}"
    );
}

#[test]
fn reimport_dedupes_and_seal_requires_named_human() {
    let base = base_archive();
    let (out, _) =
        import_judgments_for_bytes(&base, &registry_jsonl(), &options()).expect("import");
    let (out2, receipt2) =
        import_judgments_for_bytes(&out, &registry_jsonl(), &options()).expect("reimport");
    assert_eq!(receipt2.imported, 0);
    assert_eq!(
        receipt2.duplicates_skipped, 2,
        "same paper+question+version+judged_at skipped"
    );
    assert_eq!(
        judgment_records(&out2).len(),
        3,
        "nothing overwritten or duplicated"
    );

    // --seal without a named human is an error, never a silent seal.
    let mut bad = options();
    bad.seal = true;
    assert!(import_judgments_for_bytes(&base, &registry_jsonl(), &bad).is_err());

    // Explicit gate seal records sealed_by/sealed_at.
    let mut gate = options();
    gate.seal = true;
    gate.sealed_by = Some("Ashley Cribb".into());
    gate.sealed_at_sec = Some(1_700_001_000);
    let (sealed_out, receipt) =
        import_judgments_for_bytes(&base, &registry_jsonl(), &gate).expect("gate import");
    assert!(receipt.sealed_at_gate);
    let recs = judgment_records(&sealed_out);
    for rec in &recs[1..] {
        assert_eq!(
            field(rec, "seal_state"),
            &RecordFieldValue::Text("sealed".into())
        );
        assert_eq!(
            field(rec, "sealed_by"),
            &RecordFieldValue::Text("Ashley Cribb".into())
        );
        assert_eq!(
            field(rec, "sealed_at_sec"),
            &RecordFieldValue::U64(1_700_001_000)
        );
    }
}

#[test]
fn judged_at_flag_rescues_dateless_records() {
    let base = base_archive();
    let mut opts = options();
    opts.judged_at_sec = Some(1_700_000_600);
    let (out, receipt) =
        import_judgments_for_bytes(&base, &registry_jsonl(), &opts).expect("import");
    assert_eq!(
        receipt.imported, 3,
        "SRC-0004 mappable with explicit judged_at"
    );
    assert_eq!(receipt.unmappable.len(), 1);
    assert_eq!(judgment_records(&out).len(), 4);
}

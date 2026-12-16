//! Navigator iteration (Dec 16, 2026): `--import-judgments` CLI —
//! a separate explicit import mode, clearly not the read-only
//! viewer. Registry JSONL in, NEW archive out (`--out` required,
//! never in place), suggestion by default, `--seal` requires
//! `--sealed-by <named human>`. Fail-first.

use s3a_navigator_shell::{import_judgments_report, parse_cli_args, ImportJudgmentsCli};

fn fixture_bytes() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../kite-pack-tests/fixtures/hyper-tile/at08_sealed_manifest.s3a"
    );
    std::fs::read(path).expect("read at08 fixture")
}

#[test]
fn import_cli_parsing_and_gate_rules() {
    let args = parse_cli_args([
        "--import-judgments",
        "registry.jsonl",
        "--into",
        "corpus.s3a",
        "--out",
        "corpus-judged.s3a",
    ])
    .expect("import args");
    let import = args.import.as_ref().expect("import mode");
    assert_eq!(import.registry_path, "registry.jsonl");
    assert_eq!(args.path.to_str(), Some("corpus.s3a"));
    assert_eq!(args.out.as_deref(), Some("corpus-judged.s3a"));
    assert!(!import.seal, "suggestion by default");

    // --out is required: import never mutates in place.
    assert!(parse_cli_args(["--import-judgments", "r.jsonl", "--into", "a.s3a"]).is_err());
    // --out - is not a new archive file.
    assert!(parse_cli_args([
        "--import-judgments",
        "r.jsonl",
        "--into",
        "a.s3a",
        "--out",
        "-",
    ])
    .is_err());
    // --seal without a named human is refused at parse time.
    assert!(parse_cli_args([
        "--import-judgments",
        "r.jsonl",
        "--into",
        "a.s3a",
        "--out",
        "b.s3a",
        "--seal",
    ])
    .is_err());
    let gate = parse_cli_args([
        "--import-judgments",
        "r.jsonl",
        "--into",
        "a.s3a",
        "--out",
        "b.s3a",
        "--seal",
        "--sealed-by",
        "Ashley Cribb",
    ])
    .expect("gate args");
    assert!(gate.import.expect("import").seal);
    // Import does not combine with viewer modes.
    assert!(parse_cli_args([
        "--import-judgments",
        "r.jsonl",
        "--into",
        "a.s3a",
        "--out",
        "b.s3a",
        "--corpus",
    ])
    .is_err());
}

#[test]
fn import_report_round_trips_into_corpus_interpret() {
    let registry = r#"{"registry_id":"reg-1","key":"SRC-0001","answers":{"q_trust":{"type":"noul","noul":0.9,"confidence":0.9}},"question_map":{"fingerprint":"fp-v4","questions":{}},"sealed":true,"sealed_by":"Ashley Cribb","usage":{"total_tokens":1700},"judged_at_sec":1700000400}"#;
    let cli = ImportJudgmentsCli {
        registry_path: "registry.jsonl".into(),
        seal: false,
        sealed_by: None,
        sealed_at_sec: None,
        judged_at_sec: None,
        judge_model: "gemini-decision-1".into(),
        judge_model_version: "2026-12".into(),
        input_rung: "abstract".into(),
    };
    let (receipt, out) = import_judgments_report(
        "at08_sealed_manifest.s3a",
        &fixture_bytes(),
        registry,
        Some("out.s3a"),
        &cli,
    );
    assert!(receipt.errors.is_empty(), "errors: {:?}", receipt.errors);
    assert_eq!(receipt.imported, 1);
    let json = receipt.to_json();
    assert!(
        json.contains("\"schema\": \"s3a-navigator-import-judgments\""),
        "{json}"
    );
    assert!(
        json.contains("\"seal_state\": \"suggestion\""),
        "never auto-seal: {json}"
    );
    let out = out.expect("new archive bytes");
    // The new archive reads back through the viewer modes.
    let records = s3a_navigator_shell::records_report_with_source(
        "out.s3a",
        &out,
        s3a_navigator_shell::TileSelector::Type(20),
        100,
        &s3a_navigator_shell::PackTileRecordSource,
    );
    assert!(records.errors.is_empty(), "errors: {:?}", records.errors);
    let text = records.to_json();
    assert!(text.contains("litmus_judgment"), "{text}");
    assert!(text.contains("\"seal_state\": \"suggestion\""), "{text}");
}

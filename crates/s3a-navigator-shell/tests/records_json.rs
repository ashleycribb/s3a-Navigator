//! Navigator iteration (Dec 15, 2026): agent-readable tile contents
//! in the shell — `--records` / `--tile` / `--type` / `--limit` JSON
//! with seal state attached per tile. Fail-first: must not compile
//! before the records mode exists.

use s3a_navigator_shell::{
    parse_cli_args, records_report_with_source, PackTileRecordSource, TileSelector,
    DEFAULT_RECORD_LIMIT,
};

fn fixture_bytes() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../kite-pack-tests/fixtures/hyper-tile/at08_sealed_manifest.s3a"
    );
    std::fs::read(path).expect("read at08 fixture")
}

#[test]
fn cli_records_flags_parse_with_default_limit() {
    let args = parse_cli_args(["--records", "backup.s3a"]).expect("records flag");
    assert!(args.records);
    assert!(args.json, "records mode implies JSON");
    assert_eq!(args.limit, DEFAULT_RECORD_LIMIT);
    assert_eq!(DEFAULT_RECORD_LIMIT, 100);
    assert_eq!(args.tile, None);
    assert_eq!(args.tile_type, None);

    let args = parse_cli_args(["--json", "--type", "12", "--limit", "5", "backup.s3a"])
        .expect("type + limit");
    assert!(args.records, "--type implies records mode");
    assert_eq!(args.tile_type, Some(12));
    assert_eq!(args.limit, 5);

    let args = parse_cli_args(["--tile=3", "backup.s3a"]).expect("tile= form");
    assert_eq!(args.tile, Some(3));

    assert!(
        parse_cli_args(["--tile", "1", "--type", "12", "backup.s3a"]).is_err(),
        "--tile and --type conflict"
    );
    assert!(
        parse_cli_args(["--limit", "many", "backup.s3a"]).is_err(),
        "non-numeric limit is an error"
    );
}

#[test]
fn records_report_reads_manifest_contents_with_seal_attached() {
    let bytes = fixture_bytes();
    let report = records_report_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        TileSelector::All,
        DEFAULT_RECORD_LIMIT,
        &PackTileRecordSource,
    );
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert_eq!(report.tiles.len(), 2);

    let manifest = report
        .tiles
        .iter()
        .find(|t| t.type_id == Some(78))
        .expect("manifest tile");
    assert_eq!(manifest.seal_state, "sealed", "seal state attached to contents");
    assert_eq!(manifest.records.len(), 1);
    assert_eq!(manifest.records[0].kind, "manifest_text");

    let telemetry = report
        .tiles
        .iter()
        .find(|t| t.type_id == Some(0))
        .expect("telemetry tile");
    assert!(telemetry.records.is_empty());
    assert!(
        telemetry.unreadable.is_some(),
        "undecodable type says so instead of fabricating records"
    );

    let json = report.to_json();
    assert!(json.contains("\"schema\": \"s3a-navigator-records\""), "{json}");
    assert!(json.contains("\"schema_version\": 1"), "{json}");
    assert!(json.contains("Tour Manifest Test Suite"), "actual contents: {json}");
    assert!(json.contains("\"seal_state\": \"sealed\""), "{json}");
    assert!(json.contains("\"limit\": 100"), "{json}");
}

#[test]
fn records_report_missing_tile_is_an_error_not_empty_success() {
    let bytes = fixture_bytes();
    let report = records_report_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        TileSelector::Index(99),
        DEFAULT_RECORD_LIMIT,
        &PackTileRecordSource,
    );
    assert!(report.tiles.is_empty());
    assert!(
        report.errors.iter().any(|e| e.contains("tile_not_found")),
        "errors: {:?}",
        report.errors
    );
}

//! Navigator iteration (Dec 15, 2026): tape-catalog selective unpack
//! in the shell — `--extract index:N|type:N|key:KEY --out PATH`
//! (`--out -` = bytes to stdout, receipt JSON to stderr). Fail-first:
//! must not compile before extract mode exists.

use s3a_navigator_shell::{
    extract_report_with_source, parse_cli_args, ExtractSelector, PackTileExtractSource,
};

fn fixture_bytes() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../kite-pack-tests/fixtures/hyper-tile/at08_sealed_manifest.s3a"
    );
    std::fs::read(path).expect("read at08 fixture")
}

#[test]
fn cli_extract_flags_parse_and_require_out() {
    let args = parse_cli_args(["--extract", "key:demo-video", "--out", "/tmp/v.mp4", "b.s3a"])
        .expect("extract key");
    assert_eq!(
        args.extract,
        Some(ExtractSelector::Key("demo-video".to_string()))
    );
    assert_eq!(args.out.as_deref(), Some("/tmp/v.mp4"));
    assert!(!args.records);

    let args = parse_cli_args(["--extract=index:1", "--out=-", "b.s3a"]).expect("extract index");
    assert_eq!(args.extract, Some(ExtractSelector::Index(1)));
    assert_eq!(args.out.as_deref(), Some("-"));

    let args = parse_cli_args(["--extract", "type:23", "--out", "x.bin", "b.s3a"]).expect("type");
    assert_eq!(args.extract, Some(ExtractSelector::Type(23)));

    assert!(
        parse_cli_args(["--extract", "key:x", "b.s3a"]).is_err(),
        "--extract without --out is an error"
    );
    assert!(
        parse_cli_args(["--extract", "bogus", "--out", "x", "b.s3a"]).is_err(),
        "selector must be index:/type:/key:"
    );
    assert!(
        parse_cli_args(["--extract", "index:1", "--records", "--out", "x", "b.s3a"]).is_err(),
        "extract and records modes conflict"
    );
}

#[test]
fn extract_receipt_names_slab_seal_and_hash() {
    let bytes = fixture_bytes();
    let (receipt, data) = extract_report_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        &ExtractSelector::Type(78),
        Some("/tmp/manifest.txt"),
        &PackTileExtractSource,
    );
    assert!(receipt.errors.is_empty(), "errors: {:?}", receipt.errors);
    let data = data.expect("extracted bytes");
    assert!(
        String::from_utf8_lossy(&data).contains("Tour Manifest Test Suite"),
        "actual slab contents"
    );
    assert_eq!(receipt.data_len, data.len() as u64);
    assert_eq!(receipt.seal_state, "sealed");
    assert_eq!(receipt.slabs.len(), 1);
    assert_eq!(receipt.slabs[0].type_id, 78);
    assert_eq!(receipt.slabs[0].offset, 512);
    assert_eq!(receipt.hash_verified, None);

    let json = receipt.to_json();
    assert!(json.contains("\"schema\": \"s3a-navigator-extract\""), "{json}");
    assert!(json.contains("\"selector\": \"type:78\""), "{json}");
    assert!(json.contains("\"seal_state\": \"sealed\""), "{json}");
    assert!(json.contains("\"sha256\": \""), "{json}");
    assert!(json.contains("\"output\": \"/tmp/manifest.txt\""), "{json}");
}

#[test]
fn extract_wrong_key_receipt_is_error_without_data() {
    let bytes = fixture_bytes();
    let (receipt, data) = extract_report_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        &ExtractSelector::Key("no-such-key".to_string()),
        Some("/tmp/x.bin"),
        &PackTileExtractSource,
    );
    assert!(data.is_none());
    assert!(
        receipt.errors.iter().any(|e| e.contains("extract_not_found")),
        "errors: {:?}",
        receipt.errors
    );
}

//! Agent-facing manifest mode: an AI agent can know what is in an
//! `.s3a` backup without the GUI. Honest unknowns: type/record_count
//! are null and seal_state is "unverified" where the engine has not
//! checked — the manifest never claims a seal it did not verify.

use s3a_navigator_shell::{
    manifest_for_bytes, parse_cli_args, MANIFEST_SCHEMA_VERSION, FILE_HEADER_SIZE,
    HYPER_TILE_SIZE,
};

fn valid_bytes(slots: usize, tail: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; FILE_HEADER_SIZE + slots * HYPER_TILE_SIZE + tail];
    bytes[..4].copy_from_slice(b"S3A1");
    bytes
}

#[test]
fn manifest_json_has_versioned_schema_and_file_facts() {
    let bytes = valid_bytes(2, 0);
    let manifest = manifest_for_bytes("/backups/vault.s3a", &bytes);
    let json = manifest.to_json();
    assert!(json.contains(&format!("\"schema_version\": {MANIFEST_SCHEMA_VERSION}")));
    assert!(json.contains("\"schema\": \"s3a-navigator-manifest\""));
    assert!(json.contains("\"path\": \"/backups/vault.s3a\""));
    assert!(json.contains("\"name\": \"vault.s3a\""));
    assert!(json.contains(&format!("\"size_bytes\": {}", bytes.len())));
    assert!(json.contains("\"magic_valid\": true"));
    assert!(json.contains("\"header_valid\": true"));
    assert!(json.contains("\"tile_slot_count\": 2"));
    assert!(json.contains("\"torn_tail\": false"));
    assert!(json.contains("\"trailing_bytes\": 0"));
    assert!(json.contains("\"errors\": []"));
}

#[test]
fn manifest_tiles_are_honest_unknowns() {
    let bytes = valid_bytes(1, 0);
    let json = manifest_for_bytes("vault.s3a", &bytes).to_json();
    assert!(json.contains("\"index\": 0"));
    // Slot enumeration does not know types: null, never invented.
    assert!(json.contains("\"type_id\": null"));
    assert!(json.contains("\"kind\": null"));
    assert!(json.contains("\"record_count\": null"));
    // First-cut membership is unknown, not false, when type is unknown.
    assert!(json.contains("\"first_cut\": null"));
    // Never claims a seal it did not check.
    assert!(json.contains("\"seal_state\": \"unverified\""));
    assert!(!json.contains("\"seal_state\": \"sealed\""));
}

#[test]
fn manifest_flags_torn_tail_with_trailing_bytes() {
    let bytes = valid_bytes(2, 17);
    let manifest = manifest_for_bytes("vault.s3a", &bytes);
    assert!(manifest.torn_tail);
    assert_eq!(manifest.trailing_bytes, 17);
    let json = manifest.to_json();
    assert!(json.contains("\"torn_tail\": true"));
    assert!(json.contains("\"trailing_bytes\": 17"));
    assert!(json.contains("torn tail"));
}

#[test]
fn manifest_reports_invalid_files_instead_of_failing() {
    // Not S3A at all: agent still gets a manifest saying so.
    let json = manifest_for_bytes("notes.s3a", b"hello world").to_json();
    assert!(json.contains("\"magic_valid\": false"));
    assert!(json.contains("\"header_valid\": false"));
    assert!(json.contains("\"tile_slot_count\": 0"));
    assert!(json.contains("S3A1"));

    // Magic present but shorter than the 512-byte header.
    let mut short = b"S3A1".to_vec();
    short.resize(100, 0);
    let json = manifest_for_bytes("short.s3a", &short).to_json();
    assert!(json.contains("\"magic_valid\": true"));
    assert!(json.contains("\"header_valid\": false"));
    assert!(json.contains("too short"));
}

#[test]
fn manifest_json_escapes_path_strings() {
    let bytes = valid_bytes(0, 0);
    let json = manifest_for_bytes("/tmp/we\"ird\\back\nup.s3a", &bytes).to_json();
    assert!(json.contains("\\\"ird\\\\back\\nup.s3a"));
    // No raw newline inside the JSON string value.
    assert!(!json.contains("back\nup"));
}

#[test]
fn parse_cli_args_accepts_json_flag() {
    let cli = parse_cli_args(["--json", "/tmp/vault.s3a"]).unwrap();
    assert!(cli.json);
    assert_eq!(cli.path, std::path::PathBuf::from("/tmp/vault.s3a"));

    let cli = parse_cli_args(["/tmp/vault.s3a", "--json"]).unwrap();
    assert!(cli.json);

    let cli = parse_cli_args(["/tmp/vault.s3a"]).unwrap();
    assert!(!cli.json);

    assert!(parse_cli_args(["--json"]).is_err());
    assert!(parse_cli_args(["--json", "notes.txt"]).is_err());
    assert!(parse_cli_args(["--bogus", "/tmp/vault.s3a"]).is_err());
    assert!(parse_cli_args(["a.s3a", "b.s3a"]).is_err());
}

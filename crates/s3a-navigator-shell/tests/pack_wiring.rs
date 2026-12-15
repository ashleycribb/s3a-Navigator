//! Navigator iteration (Dec 15, 2026): wire pack tile descriptors
//! into the shell. Fail-first: must not compile before the pack
//! adapter exists in the shell.

use s3a_navigator_shell::{
    manifest_with_source, vault_view_with_source, PackTileDescriptorSource,
};

fn fixture_bytes() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../kite-pack-tests/fixtures/hyper-tile/at08_sealed_manifest.s3a"
    );
    std::fs::read(path).expect("read at08 fixture")
}

#[test]
fn pack_source_populates_manifest_descriptors() {
    let bytes = fixture_bytes();
    let manifest = manifest_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        &PackTileDescriptorSource,
    );
    assert_eq!(manifest.descriptor_source, "engine");
    assert!(manifest.errors.is_empty(), "errors: {:?}", manifest.errors);
    let manifest_tile = manifest
        .tiles
        .iter()
        .find(|t| t.type_id == Some(78))
        .expect("manifest tile populated from pack descriptors");
    assert_eq!(manifest_tile.kind, Some("Manifest"));
    assert_eq!(manifest_tile.first_cut, Some(false));
    assert_eq!(manifest_tile.seal_state, "sealed");
    assert!(manifest_tile.record_count.is_some());
}

#[test]
fn pack_source_populates_vault_view() {
    let bytes = fixture_bytes();
    let view = vault_view_with_source(
        "at08_sealed_manifest.s3a",
        &bytes,
        &PackTileDescriptorSource,
    )
    .expect("vault view");
    let row = view
        .rows
        .iter()
        .find(|r| r.type_id == Some(78))
        .expect("manifest row populated");
    assert_eq!(row.seal_label, "sealed");
}

#[test]
fn pack_source_failure_falls_back_to_slot_enumeration_with_warning() {
    let bytes = b"not an s3a archive".to_vec();
    let manifest = manifest_with_source("nope.s3a", &bytes, &PackTileDescriptorSource);
    assert_eq!(manifest.descriptor_source, "slot-enumeration");
    assert!(
        manifest
            .warnings
            .iter()
            .any(|w| w.contains("engine descriptors unavailable")),
        "warnings: {:?}",
        manifest.warnings
    );
}

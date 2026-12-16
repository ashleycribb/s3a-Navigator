//! Navigator iteration (Dec 15, 2026): public tile-descriptor listing
//! from s3a-pack-kite so the Navigator shell can populate real
//! type/record/seal values instead of slot-enumeration nulls.
//! Fail-first: must not compile before the API exists.

mod support;

use s3a_pack_kite::{tile_descriptors_for_bytes, TileSealVerdict};
use support::load_bytes;

#[test]
fn sealed_fixture_descriptors_carry_type_and_verified_seal() {
    let bytes = load_bytes("hyper-tile/at08_sealed_manifest.s3a");
    let descriptors = tile_descriptors_for_bytes(&bytes, &[])
        .expect("sealed fixture descriptors");
    assert!(!descriptors.is_empty(), "expected tile descriptors");
    // Tile-index order.
    let indices: Vec<u32> = descriptors.iter().map(|d| d.index).collect();
    let mut sorted = indices.clone();
    sorted.sort_unstable();
    assert_eq!(indices, sorted);
    // The manifest tile (type 78) is described with real metadata.
    let manifest = descriptors
        .iter()
        .find(|d| d.type_id == 78)
        .expect("manifest tile descriptor");
    assert_eq!(manifest.size_bytes, 128 * 1024);
    // Seal verdict only where verification actually checked: this
    // fixture's seal trailer verifies, so every valid floor is Sealed.
    assert!(
        descriptors.iter().all(|d| d.seal == TileSealVerdict::Sealed),
        "sealed fixture must report Sealed, got {descriptors:?}"
    );
}

#[test]
fn unsealed_bytes_report_unsealed_not_sealed() {
    // Every hyper-tile fixture carries a valid seal trailer (checked
    // Dec 15: verification_report seal=sealed for all of them,
    // including unsealed_with_manifest.s3a). Derive truly unsealed
    // bytes by truncating to one tile slot (probed Dec 15:
    // seal_status becomes unsealed; truncating only the 352-byte
    // trailer still verifies sealed).
    let mut bytes = load_bytes("hyper-tile/at08_sealed_manifest.s3a");
    bytes.truncate(512 + 128 * 1024);
    let descriptors = tile_descriptors_for_bytes(&bytes, &[])
        .expect("unsealed bytes descriptors");
    assert!(!descriptors.is_empty(), "expected tile descriptors");
    assert!(
        descriptors
            .iter()
            .all(|d| d.seal == TileSealVerdict::Unsealed),
        "unsealed bytes must never report Sealed, got {descriptors:?}"
    );
}

#[test]
fn non_archive_bytes_are_an_error_not_empty_descriptors() {
    let err = tile_descriptors_for_bytes(b"not an s3a archive", &[])
        .expect_err("non-archive bytes must error");
    assert_eq!(err.code(), "not_archive");
}

use s3a_navigator_shell::{
    build_vault_view, inspect_s3a_bytes, is_first_cut, parse_args, tile_kind_label, SealState,
    ShellError, TileDescriptor, FILE_HEADER_SIZE, HYPER_TILE_SIZE,
};

fn tile(index: u32, type_id: u32, seal: SealState) -> TileDescriptor {
    TileDescriptor {
        index,
        type_id: Some(type_id),
        record_count: Some(3),
        size_bytes: 4096,
        seal,
    }
}

#[test]
fn first_cut_kinds_are_10_11_12_18() {
    for t in [10, 11, 12, 18] {
        assert!(is_first_cut(Some(t)), "tile {t} must render in first cut");
    }
    for t in [0, 16, 17, 20, 78] {
        assert!(!is_first_cut(Some(t)), "tile {t} is not first cut");
    }
    assert!(!is_first_cut(None));
}

#[test]
fn kind_labels_name_first_cut_tiles() {
    assert_eq!(tile_kind_label(Some(10)), "Decision ledger");
    assert_eq!(tile_kind_label(Some(11)), "AI trace");
    assert_eq!(tile_kind_label(Some(12)), "Corpus");
    assert_eq!(tile_kind_label(Some(18)), "Agent registry");
    assert_eq!(tile_kind_label(None), "Tile (type not yet verified)");
}

#[test]
fn seal_labels_are_text_not_color_only() {
    assert_eq!(SealState::Sealed.label(), "sealed");
    assert_eq!(SealState::Unsealed.label(), "unsealed");
    assert_eq!(SealState::SealFailed.label(), "seal failed");
    assert_eq!(SealState::Unverified.label(), "unverified");
}

#[test]
fn view_sorts_by_index_and_counts_first_cut() {
    let view = build_vault_view(
        "vault.s3a",
        vec![
            tile(2, 12, SealState::Sealed),
            tile(0, 10, SealState::Sealed),
            tile(1, 78, SealState::Unsealed),
        ],
        false,
    );
    let indices: Vec<u32> = view.rows.iter().map(|r| r.index).collect();
    assert_eq!(indices, vec![0, 1, 2]);
    assert!(view.summary().contains("3 tile(s), 2 in first-cut kinds"));
    let text = view.render_text();
    assert!(text.contains("Decision ledger"));
    assert!(text.contains("Corpus"));
    assert!(text.contains("seal=sealed"));
}

#[test]
fn inspect_rejects_non_s3a_bytes() {
    let bytes = vec![0u8; FILE_HEADER_SIZE + HYPER_TILE_SIZE];
    assert_eq!(inspect_s3a_bytes("x.s3a", &bytes), Err(ShellError::NotS3a));
}

#[test]
fn inspect_rejects_short_file() {
    let mut bytes = b"S3A1".to_vec();
    bytes.resize(100, 0);
    assert_eq!(
        inspect_s3a_bytes("x.s3a", &bytes),
        Err(ShellError::TooShort { len: 100 })
    );
}

#[test]
fn inspect_enumerates_slots_unverified_and_flags_torn_tail() {
    let mut bytes = vec![0u8; FILE_HEADER_SIZE + 2 * HYPER_TILE_SIZE + 17];
    bytes[..4].copy_from_slice(b"S3A1");
    let view = inspect_s3a_bytes("vault.s3a", &bytes).unwrap();
    assert_eq!(view.rows.len(), 2);
    assert!(view.torn_tail);
    // Shell never claims a seal it did not verify.
    assert!(view.rows.iter().all(|r| r.seal_label == "unverified"));
    assert!(view.rows.iter().all(|r| r.type_id.is_none()));
}

#[test]
fn parse_args_requires_one_s3a_path() {
    assert!(parse_args(Vec::<&str>::new()).is_err());
    assert!(parse_args(["notes.txt"]).is_err());
    assert!(parse_args(["a.s3a", "b.s3a"]).is_err());
    assert_eq!(
        parse_args(["/tmp/Vault.S3A"]).unwrap(),
        std::path::PathBuf::from("/tmp/Vault.S3A")
    );
}

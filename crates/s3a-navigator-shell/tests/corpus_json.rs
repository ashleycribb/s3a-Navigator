//! Navigator iteration (Dec 15, 2026): researcher corpus front-end,
//! Orange-ML style — three visible workflow stages (record -> clean
//! -> interpret) over Tile 12 corpus records and document-store
//! papers. Headless `--corpus` JSON first; every count traceable to
//! record keys; duplicates/missing fields surfaced as human
//! decisions, never silently dropped. Fail-first: must not compile
//! before the corpus mode exists.

use s3a_navigator_shell::{
    build_corpus_report, corpus_report_with_source, parse_cli_args, PackTileRecordSource,
    RecordFieldValue, RecordsTile, TileRecord,
};

fn text(s: &str) -> RecordFieldValue {
    RecordFieldValue::Text(s.to_string())
}

fn scholar_paper(
    record_index: u32,
    key: &str,
    doi: Option<&str>,
    title: Option<&str>,
    authors: &[&str],
    abstract_text: Option<&str>,
    venue: Option<&str>,
    year: Option<u64>,
) -> TileRecord {
    let opt = |v: Option<&str>| v.map(text).unwrap_or(RecordFieldValue::Null);
    TileRecord {
        record_index,
        kind: "scholar_paper",
        fields: vec![
            ("key".into(), text(key)),
            ("doi".into(), opt(doi)),
            ("title".into(), opt(title)),
            (
                "authors".into(),
                RecordFieldValue::List(
                    authors
                        .iter()
                        .map(|a| {
                            RecordFieldValue::Object(vec![("name".into(), text(a))])
                        })
                        .collect(),
                ),
            ),
            ("abstract_text".into(), opt(abstract_text)),
            ("venue".into(), opt(venue)),
            (
                "year".into(),
                year.map(RecordFieldValue::U64)
                    .unwrap_or(RecordFieldValue::Null),
            ),
        ],
    }
}

fn corpus_tile(records: Vec<TileRecord>, withheld: u32, unreadable: Option<&str>) -> RecordsTile {
    RecordsTile {
        index: 2,
        type_id: Some(12),
        kind: Some("Corpus"),
        first_cut: Some(true),
        record_count: Some(records.len() as u32),
        size_bytes: 131_072,
        seal_state: "sealed",
        total_records: records.len() as u64,
        truncated: false,
        withheld_count: withheld,
        unreadable: unreadable.map(|s| s.to_string()),
        records,
    }
}

fn fixture_tiles() -> Vec<RecordsTile> {
    vec![
        corpus_tile(
            vec![
                scholar_paper(
                    0,
                    "SRC-0001",
                    Some("10.1000/abc"),
                    Some("Traceable Literature Review"),
                    &["Ada Lovelace"],
                    Some("An abstract."),
                    Some("Journal of Examples"),
                    Some(2024),
                ),
                // Duplicate of SRC-0001 by DOI (case/prefix variant),
                // and missing its abstract.
                scholar_paper(
                    1,
                    "SRC-0002",
                    Some("https://doi.org/10.1000/ABC"),
                    Some("Traceable literature review (copy)"),
                    &["Ada Lovelace"],
                    None,
                    Some("Journal of Examples"),
                    Some(2024),
                ),
                // Missing year and authors.
                scholar_paper(
                    2,
                    "SRC-0003",
                    None,
                    Some("Undated Anonymous Work"),
                    &[],
                    Some("Another abstract."),
                    None,
                    None,
                ),
            ],
            1,
            None,
        ),
        // Document-store paper (wiki shape: JSON content, journal).
        RecordsTile {
            index: 5,
            type_id: Some(23),
            kind: Some("Document store"),
            first_cut: Some(false),
            record_count: Some(1),
            size_bytes: 131_072,
            seal_state: "sealed",
            total_records: 1,
            truncated: false,
            withheld_count: 0,
            unreadable: None,
            records: vec![TileRecord {
                record_index: 0,
                kind: "document",
                fields: vec![
                    ("key".into(), text("paper:randolph-2009")),
                    ("doc_kind".into(), RecordFieldValue::U64(17)),
                    ("deleted".into(), RecordFieldValue::Bool(false)),
                    (
                        "content_text".into(),
                        text(
                            r#"{"authors":["Randolph, J. J."],"doi":"10.7275/b0az-8t74","journal":"Practical Assessment","title":"A Guide to Writing the Dissertation Literature Review","year":2009}"#,
                        ),
                    ),
                ],
            }],
        },
    ]
}

#[test]
fn cli_corpus_flag_parses_and_conflicts_are_errors() {
    let args = parse_cli_args(["--corpus", "backup.s3a"]).expect("corpus flag");
    assert!(args.corpus);
    assert!(args.json, "corpus mode implies JSON");
    assert!(!args.records);
    assert!(parse_cli_args(["--corpus", "--records", "backup.s3a"]).is_err());
    assert!(
        parse_cli_args(["--corpus", "--extract", "index:0", "--out", "x", "backup.s3a"])
            .is_err()
    );
}

#[test]
fn corpus_three_stages_surface_cleaning_decisions() {
    let report = build_corpus_report("corpus.s3a", &fixture_tiles());
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);

    // Record: every paper present, duplicates included, provenance kept.
    assert_eq!(report.record.paper_count, 4);
    assert_eq!(report.record.papers.len(), 4);
    assert_eq!(report.record.withheld_count, 1);
    let keys: Vec<&str> = report
        .record
        .papers
        .iter()
        .map(|p| p.key.as_str())
        .collect();
    assert_eq!(
        keys,
        ["SRC-0001", "SRC-0002", "SRC-0003", "paper:randolph-2009"]
    );
    assert!(report.record.papers.iter().all(|p| p.seal_state == "sealed"));

    // Clean: duplicate surfaced with both keys, nothing dropped.
    assert_eq!(report.clean.duplicate_groups.len(), 1);
    let group = &report.clean.duplicate_groups[0];
    assert_eq!(group.keys, ["SRC-0001", "SRC-0002"]);
    assert!(group.reason.contains("doi"), "reason: {}", group.reason);
    assert_eq!(report.clean.missing_abstract, ["SRC-0002", "paper:randolph-2009"]);
    assert_eq!(report.clean.missing_year, ["SRC-0003"]);
    assert_eq!(report.clean.missing_authors, ["SRC-0003"]);
    assert!(
        report
            .clean
            .decisions
            .iter()
            .any(|d| d.contains("SRC-0001") && d.contains("SRC-0002")),
        "duplicate is a named human decision: {:?}",
        report.clean.decisions
    );

    // Interpret: counts with denominators, traceable to keys.
    assert_eq!(report.interpret.abstract_coverage, (2, 4));
    assert_eq!(
        report.interpret.by_year,
        vec![
            (2009, 1, vec!["paper:randolph-2009".to_string()]),
            (2024, 2, vec!["SRC-0001".to_string(), "SRC-0002".to_string()]),
        ]
    );
    assert!(report
        .interpret
        .by_venue
        .iter()
        .any(|(v, n, ks)| v == "Journal of Examples" && *n == 2 && ks.len() == 2));
    // Ready = complete (title/year/authors/abstract) and not a
    // duplicate copy after the first occurrence.
    assert_eq!(report.interpret.ready_for_analysis, ["SRC-0001"]);

    let json = report.to_json();
    assert!(json.contains("\"schema\": \"s3a-navigator-corpus\""), "{json}");
    assert!(json.contains("\"schema_version\": 1"), "{json}");
    assert!(json.contains("\"record\""), "{json}");
    assert!(json.contains("\"clean\""), "{json}");
    assert!(json.contains("\"interpret\""), "{json}");
    assert!(json.contains("\"paper_count\": 4"), "{json}");
    assert!(json.contains("\"abstract_coverage\""), "{json}");
    assert!(json.contains("SRC-0002"), "duplicate key in JSON: {json}");

    let text = report.render_text();
    assert!(text.contains("Record"), "{text}");
    assert!(text.contains("Clean"), "{text}");
    assert!(text.contains("Interpret"), "{text}");
}

#[test]
fn corpus_report_from_real_wiki_document_papers() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../wiki-s3a-example/vault/wiki-example.sealed.s3a"
    );
    let Ok(bytes) = std::fs::read(path) else {
        // Real-file sample is opportunistic; built fixtures above are
        // the contract.
        return;
    };
    let report = corpus_report_with_source(path, &bytes, &PackTileRecordSource);
    assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
    assert!(
        report.record.paper_count >= 2,
        "wiki document papers found: {}",
        report.record.paper_count
    );
    assert!(report
        .record
        .papers
        .iter()
        .any(|p| p.key == "paper:randolph-2009" && p.year == Some(2009)));
    assert!(report
        .interpret
        .by_year
        .iter()
        .any(|(y, _, ks)| *y == 2005 && ks.iter().any(|k| k == "paper:boote-beile-2005")));
}

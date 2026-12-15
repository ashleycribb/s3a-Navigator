//! Navigator iteration (Dec 15, 2026): Interpret joins Tile 20
//! Litmus judgments to corpus papers. Latest sealed per
//! paper+question wins; latest suggestion only where no sealed;
//! re-judging appends, never overwrites; sealed vs suggestion
//! labeled; denominators and token totals stated; papers without
//! judgments counted honestly. Fail-first.

use s3a_navigator_shell::{build_corpus_report, RecordFieldValue, RecordsTile, TileRecord};

fn text(s: &str) -> RecordFieldValue {
    RecordFieldValue::Text(s.to_string())
}

fn paper(record_index: u32, key: &str) -> TileRecord {
    TileRecord {
        record_index,
        kind: "scholar_paper",
        fields: vec![
            ("key".into(), text(key)),
            ("doi".into(), RecordFieldValue::Null),
            ("title".into(), text("A Title")),
            (
                "authors".into(),
                RecordFieldValue::List(vec![RecordFieldValue::Object(vec![(
                    "name".into(),
                    text("Ada"),
                )])]),
            ),
            ("abstract_text".into(), text("Abstract.")),
            ("venue".into(), text("Journal")),
            ("year".into(), RecordFieldValue::U64(2024)),
        ],
    }
}

fn judgment(
    record_index: u32,
    identity: &str,
    answer: &str,
    judged_at_sec: u64,
    seal_state: &str,
    input_tokens: u64,
) -> TileRecord {
    TileRecord {
        record_index,
        kind: "litmus_judgment",
        fields: vec![
            ("paper_identity".into(), text(identity)),
            ("question_id".into(), text("q_trust")),
            ("question_set_version".into(), text("v4")),
            ("answer".into(), text(answer)),
            ("probability".into(), RecordFieldValue::F64(0.9)),
            ("judge_model".into(), text("gemini-decision-1")),
            ("judge_model_version".into(), text("2026-12")),
            ("judged_at_sec".into(), RecordFieldValue::U64(judged_at_sec)),
            ("input_rung".into(), text("abstract")),
            ("input_tokens".into(), RecordFieldValue::U64(input_tokens)),
            ("output_tokens".into(), RecordFieldValue::U64(0)),
            ("seal_state".into(), text(seal_state)),
        ],
    }
}

fn tile(index: u32, type_id: u32, records: Vec<TileRecord>) -> RecordsTile {
    RecordsTile {
        index,
        type_id: Some(type_id),
        kind: None,
        first_cut: Some(false),
        record_count: Some(records.len() as u32),
        size_bytes: 131_072,
        seal_state: "sealed",
        total_records: records.len() as u64,
        truncated: false,
        withheld_count: 0,
        unreadable: None,
        records,
    }
}

#[test]
fn interpret_joins_judgments_latest_sealed_wins() {
    let tiles = vec![
        tile(1, 12, vec![paper(0, "SRC-0001"), paper(1, "SRC-0002"), paper(2, "SRC-0003")]),
        tile(
            2,
            20,
            vec![
                // SRC-0001 re-judged: sealed yes, then sealed maybe
                // (append), then a later suggestion no. Latest
                // sealed (maybe) is the Interpret answer.
                judgment(0, "SRC-0001", "yes", 100, "sealed", 1700),
                judgment(1, "SRC-0001", "maybe", 150, "sealed", 1700),
                judgment(2, "SRC-0001", "no", 200, "suggestion", 1700),
                // SRC-0002 suggestion only: latest suggestion shows,
                // labeled suggestion, never sealed.
                judgment(3, "SRC-0002", "yes", 100, "suggestion", 300),
                judgment(4, "SRC-0002", "no", 200, "suggestion", 300),
                // Unmatched identity: counted, not joined.
                judgment(5, "SRC-9999", "yes", 100, "sealed", 900),
            ],
        ),
    ];
    let report = build_corpus_report("corpus.s3a", &tiles);
    let j = &report.interpret.judgments;
    assert_eq!(j.total_records, 6);
    assert_eq!(j.sealed_records, 3);
    assert_eq!(j.suggestion_records, 3);
    assert_eq!(j.papers_with_judgments, ["SRC-0001", "SRC-0002"]);
    assert_eq!(j.papers_without_judgments, ["SRC-0003"]);
    assert_eq!(j.unmatched_identities, ["SRC-9999"]);
    // Measured token cost over all judgment records read.
    assert_eq!(j.input_tokens_total, 1700 * 3 + 300 * 2 + 900);
    assert_eq!(j.output_tokens_total, 0);

    assert_eq!(j.per_question.len(), 1);
    let q = &j.per_question[0];
    assert_eq!(q.question_id, "q_trust");
    assert_eq!(q.denominator, 3, "all corpus papers");
    assert_eq!(q.judged_papers, 2);
    assert_eq!(q.sealed, 1);
    assert_eq!(q.suggestion, 1);
    assert_eq!(
        q.answers,
        vec![
            ("maybe".to_string(), 1, vec!["SRC-0001".to_string()]),
            ("no".to_string(), 1, vec!["SRC-0002".to_string()]),
        ],
        "latest sealed wins; suggestion never overrides or upgrades"
    );

    let json = report.to_json();
    assert!(json.contains("\"judgments\""), "{json}");
    assert!(json.contains("\"papers_without_judgments\": [\"SRC-0003\"]"), "{json}");
    assert!(json.contains("\"sealed\": 1"), "{json}");
    assert!(json.contains("\"suggestion\": 1"), "{json}");
    let text = report.render_text();
    assert!(text.contains("judgments"), "{text}");
    assert!(text.contains("SRC-0003"), "{text}");
}

//! Canvas component 1 — port types (prompt 016, fail-first).
//!
//! The analysis board's connector rule: a wire may join an output port to
//! an input port only when the two port types are the same, or when the
//! output's type is *declared* a subtype of the input's type. There is no
//! wildcard type, no unknown type, and no silent coercion.
//!
//! Direction: `SubtypeDecl { subtype: S, supertype: T }` means an output
//! of type S may feed an input of type T. It does NOT let an output of T
//! feed an input of S. Declarations are not transitive: S <: T and
//! T <: U does not make S feed U unless S <: U is declared too.
//!
//! The starter v1 type list is illustrative and ships with no subtype
//! declarations. The subtype pairs used below are test-only examples, not
//! product decisions.
//!
//! Test-first: written before `PortType`, `SubtypeDecl`, `PortSubtypes`
//! and `port_compatible` exist in `s3a-pack-kite`; the first run is
//! expected to fail to compile (unresolved imports). Do not edit this
//! file to make it pass.

use s3a_pack_kite::{port_compatible, KiteError, PortSubtypes, PortType, SubtypeDecl};

/// The v1 list, in the order `PortType::ALL` must return it.
const V1: [PortType; 6] = [
    PortType::Table,
    PortType::Transcript,
    PortType::AudioSegment,
    PortType::CodedExcerpts,
    PortType::Result,
    PortType::ReportSection,
];

/// The stable name of each v1 type, same order as `V1`.
const V1_NAMES: [&str; 6] = [
    "Table",
    "Transcript",
    "AudioSegment",
    "CodedExcerpts",
    "Result",
    "ReportSection",
];

fn decl(subtype: PortType, supertype: PortType) -> SubtypeDecl {
    SubtypeDecl { subtype, supertype }
}

fn table(decls: &[SubtypeDecl]) -> PortSubtypes {
    PortSubtypes::from_decls(decls).expect("valid subtype declarations")
}

fn err_code(r: Result<PortSubtypes, KiteError>) -> String {
    match r {
        Ok(_) => panic!("expected the subtype declarations to be rejected"),
        Err(e) => e.code().to_string(),
    }
}

// ---------------------------------------------------------------------
// Closed list
// ---------------------------------------------------------------------

/// The type list is closed: an exhaustive match with no wildcard arm must
/// compile from outside the crate (so `PortType` is not `#[non_exhaustive]`
/// and has no catch-all or wildcard variant), and `ALL` lists exactly the
/// v1 types in order.
#[test]
fn port_type_list_is_closed_and_exact() {
    fn index(t: PortType) -> usize {
        match t {
            PortType::Table => 0,
            PortType::Transcript => 1,
            PortType::AudioSegment => 2,
            PortType::CodedExcerpts => 3,
            PortType::Result => 4,
            PortType::ReportSection => 5,
        }
    }
    assert_eq!(PortType::ALL.len(), 6);
    assert_eq!(PortType::ALL, V1);
    for (i, t) in PortType::ALL.iter().enumerate() {
        assert_eq!(index(*t), i, "{t:?} out of order in PortType::ALL");
    }
}

/// Every type has a distinct stable name, and the name round-trips.
#[test]
fn port_type_names_round_trip() {
    for (t, name) in V1.iter().zip(V1_NAMES) {
        assert_eq!(t.name(), name);
        assert_eq!(PortType::from_name(name), Ok(*t));
    }
}

/// An unknown or unlisted name is a hard error with code
/// `unknown_port_type`, never a pass and never a fallback type. Names are
/// exact: no case folding, trimming, or wildcard.
#[test]
fn unknown_port_type_names_are_errors() {
    for bad in [
        "",
        "*",
        "any",
        "Any",
        "ANY",
        "unknown",
        "Unknown",
        "table",
        "TABLE",
        " Table",
        "Table ",
        "Image",
        "Audio",
        "Report",
        "Table|Transcript",
    ] {
        match PortType::from_name(bad) {
            Ok(t) => panic!("{bad:?} must not parse, got {t:?}"),
            Err(e) => {
                assert_eq!(e.code(), "unknown_port_type", "code for {bad:?}");
                assert!(
                    e.message().contains(&format!("{bad:?}")),
                    "message must quote the rejected name {bad:?}: {}",
                    e.message()
                );
            }
        }
    }
}

// ---------------------------------------------------------------------
// Exact match and mismatch (v1 table: no declarations)
// ---------------------------------------------------------------------

/// (a) exact match connects, for every v1 type.
#[test]
fn exact_match_connects() {
    let v1 = PortSubtypes::v1();
    for t in V1 {
        assert!(port_compatible(t, t, &v1), "{t:?} -> {t:?} must connect");
    }
}

/// (b) + (d) with the shipped v1 table, the full 6x6 matrix is the
/// identity: every mismatch is refused. Mutation check: an always-true
/// `port_compatible` fails here.
#[test]
fn v1_matrix_is_exact_match_only() {
    let v1 = PortSubtypes::v1();
    for out in V1 {
        for inp in V1 {
            assert_eq!(
                port_compatible(out, inp, &v1),
                out == inp,
                "v1: {out:?} -> {inp:?}"
            );
        }
    }
}

/// v1 ships with no subtype declarations, and that equals an empty table.
#[test]
fn v1_declares_no_subtypes() {
    assert!(PortSubtypes::v1().decls().is_empty());
    assert_eq!(PortSubtypes::v1(), table(&[]));
}

// ---------------------------------------------------------------------
// Declared subtypes
// ---------------------------------------------------------------------

/// (c) a declared subtype connects in the declared direction only.
#[test]
fn declared_subtype_connects_one_way() {
    let t = table(&[decl(PortType::CodedExcerpts, PortType::Transcript)]);
    assert!(port_compatible(
        PortType::CodedExcerpts,
        PortType::Transcript,
        &t
    ));
    assert!(
        !port_compatible(PortType::Transcript, PortType::CodedExcerpts, &t),
        "supertype output must not feed a subtype input"
    );
    // Exact matches still hold under a non-empty table.
    for x in V1 {
        assert!(port_compatible(x, x, &t));
    }
    // The declaration touches only its own pair.
    for out in V1 {
        for inp in V1 {
            let expected =
                out == inp || (out == PortType::CodedExcerpts && inp == PortType::Transcript);
            assert_eq!(
                port_compatible(out, inp, &t),
                expected,
                "{out:?} -> {inp:?}"
            );
        }
    }
}

/// The reverse direction needs its own declaration; declaring only the
/// reverse gives the reverse answer.
#[test]
fn reverse_direction_needs_its_own_declaration() {
    let t = table(&[decl(PortType::Transcript, PortType::CodedExcerpts)]);
    assert!(port_compatible(
        PortType::Transcript,
        PortType::CodedExcerpts,
        &t
    ));
    assert!(!port_compatible(
        PortType::CodedExcerpts,
        PortType::Transcript,
        &t
    ));
}

/// Declarations are not transitive.
#[test]
fn subtype_declarations_are_not_transitive() {
    let t = table(&[
        decl(PortType::AudioSegment, PortType::Transcript),
        decl(PortType::Transcript, PortType::Table),
    ]);
    assert!(port_compatible(
        PortType::AudioSegment,
        PortType::Transcript,
        &t
    ));
    assert!(port_compatible(PortType::Transcript, PortType::Table, &t));
    assert!(
        !port_compatible(PortType::AudioSegment, PortType::Table, &t),
        "AudioSegment -> Table needs its own declaration"
    );
    let t2 = table(&[
        decl(PortType::AudioSegment, PortType::Transcript),
        decl(PortType::Transcript, PortType::Table),
        decl(PortType::AudioSegment, PortType::Table),
    ]);
    assert!(port_compatible(
        PortType::AudioSegment,
        PortType::Table,
        &t2
    ));
}

/// Different declaration tables give different answers for the same
/// pair: the check reads the table it is given and nothing else.
/// Mutation check: a `port_compatible` that ignores its table, or reads a
/// built-in table, fails here.
#[test]
fn different_tables_give_different_answers() {
    let a = table(&[decl(PortType::Result, PortType::ReportSection)]);
    let b = table(&[decl(PortType::ReportSection, PortType::Result)]);
    let none = table(&[]);
    let pair = (PortType::Result, PortType::ReportSection);
    assert!(port_compatible(pair.0, pair.1, &a));
    assert!(!port_compatible(pair.0, pair.1, &b));
    assert!(!port_compatible(pair.0, pair.1, &none));
    assert!(port_compatible(pair.1, pair.0, &b));
    assert!(!port_compatible(pair.1, pair.0, &a));
    assert_ne!(a, b);
}

/// `decls()` returns exactly what was declared, in order.
#[test]
fn table_keeps_its_declarations() {
    let input = [
        decl(PortType::Result, PortType::ReportSection),
        decl(PortType::CodedExcerpts, PortType::Transcript),
    ];
    assert_eq!(table(&input).decls(), &input[..]);
}

// ---------------------------------------------------------------------
// Invalid declarations are errors, not silent no-ops
// ---------------------------------------------------------------------

/// A type declared its own subtype is rejected (`invalid_subtype`).
#[test]
fn self_subtype_is_rejected() {
    for t in V1 {
        assert_eq!(
            err_code(PortSubtypes::from_decls(&[decl(t, t)])),
            "invalid_subtype",
            "{t:?} <: {t:?}"
        );
    }
}

/// The same pair declared twice is rejected (`duplicate_subtype`).
#[test]
fn duplicate_declaration_is_rejected() {
    let d = decl(PortType::CodedExcerpts, PortType::Transcript);
    assert_eq!(
        err_code(PortSubtypes::from_decls(&[d, d])),
        "duplicate_subtype"
    );
}

/// Declaring both S <: T and T <: S would make two types interchangeable,
/// which is a silent coercion; it is rejected (`subtype_cycle`) in either
/// order.
#[test]
fn mutual_declaration_is_rejected() {
    let fwd = decl(PortType::CodedExcerpts, PortType::Transcript);
    let rev = decl(PortType::Transcript, PortType::CodedExcerpts);
    assert_eq!(
        err_code(PortSubtypes::from_decls(&[fwd, rev])),
        "subtype_cycle"
    );
    assert_eq!(
        err_code(PortSubtypes::from_decls(&[rev, fwd])),
        "subtype_cycle"
    );
}

/// A longer declared cycle is rejected too (`subtype_cycle`).
#[test]
fn longer_cycle_is_rejected() {
    let r = PortSubtypes::from_decls(&[
        decl(PortType::AudioSegment, PortType::Transcript),
        decl(PortType::Transcript, PortType::Table),
        decl(PortType::Table, PortType::AudioSegment),
    ]);
    assert_eq!(err_code(r), "subtype_cycle");
}

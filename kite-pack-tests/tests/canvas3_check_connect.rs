//! Canvas component 3 — `check_connect`, the connection policy (prompt 018,
//! fail-first).
//!
//! `check_connect(graph, from, from_port, to, to_port, subtypes)` answers
//! "may this wire be added?" without changing the graph. The connect
//! gesture (a later prompt) calls it before `Graph::add_link`. `add_link`
//! itself stays a data model (prompt 017) and keeps storing everything
//! `check_connect` refuses.
//!
//! Checks run in this order and the first failure is returned:
//!
//! 1. structural, same codes and same order as `add_link`:
//!    `unknown_node` (from, then to), `unknown_port` / `wrong_port_direction`
//!    (from port, then to port);
//! 2. `self_loop` — from-node and to-node are the same node, any ports;
//! 3. `type_mismatch` — `port_compatible(output, input, subtypes)` is false;
//! 4. `duplicate_link` — a link with the same four endpoints already exists;
//! 5. `port_taken` — the input port is `Single` and already has a link;
//! 6. `cycle` — adding the link would close a directed cycle (DAG only).
//!
//! Output ports may fan out to any number of links, even when declared
//! `Single`: `Single` limits inputs only. Missing `Required` inputs are not
//! a connect check (a later "can this graph run?" check).
//!
//! The node kinds below are test-only illustrations, not a product list.
//! The subtype declarations are test-only examples; `PortSubtypes::v1()`
//! ships empty, so with v1 only exact type matches connect.
//!
//! Test-first: written before `check_connect` exists in `s3a-pack-kite`;
//! the first run is expected to fail to compile (unresolved import). Do
//! not edit this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    check_connect, Graph, GraphNode, KindRegistry, KiteError, NodeId, NodeKind, PortArity,
    PortDecl, PortDirection, PortPresence, PortSubtypes, PortType, Position, SubtypeDecl,
};

// ---------------------------------------------------------------- helpers

fn port(name: &str, direction: PortDirection, port_type: PortType, arity: PortArity) -> PortDecl {
    PortDecl {
        name: name.to_string(),
        direction,
        port_type,
        arity,
        presence: PortPresence::Optional,
    }
}

fn input(name: &str, t: PortType, arity: PortArity) -> PortDecl {
    port(name, PortDirection::Input, t, arity)
}

fn output(name: &str, t: PortType, arity: PortArity) -> PortDecl {
    port(name, PortDirection::Output, t, arity)
}

fn registry() -> KindRegistry {
    let source = NodeKind::new(
        "test.source",
        1,
        vec![output("rows", PortType::Table, PortArity::Multiple)],
    )
    .unwrap();
    let step = NodeKind::new(
        "test.step",
        1,
        vec![
            input("rows_in", PortType::Table, PortArity::Single),
            input("extra", PortType::Table, PortArity::Multiple),
            input("notes", PortType::Transcript, PortArity::Multiple),
            input("coded", PortType::CodedExcerpts, PortArity::Multiple),
            output("rows_out", PortType::Table, PortArity::Multiple),
            output("best", PortType::Table, PortArity::Single),
        ],
    )
    .unwrap();
    let transcribe = NodeKind::new(
        "test.transcribe",
        1,
        vec![
            input("audio", PortType::AudioSegment, PortArity::Single),
            output("text", PortType::Transcript, PortArity::Multiple),
            output("excerpts", PortType::CodedExcerpts, PortArity::Multiple),
        ],
    )
    .unwrap();
    KindRegistry::from_kinds(vec![source, step, transcribe]).unwrap()
}

fn id(s: &str) -> NodeId {
    NodeId::new(s).unwrap()
}

/// "src" (test.source), "tx" (test.transcribe), and one test.step node per
/// name in `steps`. No links.
fn graph_with(steps: &[&str]) -> Graph {
    let mut g = Graph::new(registry());
    let at = |x: f64| Position::new(x, 0.0).unwrap();
    g.add_node(GraphNode::new(
        id("src"),
        "test.source",
        1,
        BTreeMap::new(),
        at(0.0),
    ))
    .unwrap();
    g.add_node(GraphNode::new(
        id("tx"),
        "test.transcribe",
        1,
        BTreeMap::new(),
        at(10.0),
    ))
    .unwrap();
    for (i, s) in steps.iter().enumerate() {
        g.add_node(GraphNode::new(
            id(s),
            "test.step",
            1,
            BTreeMap::new(),
            at(100.0 * (i as f64 + 1.0)),
        ))
        .unwrap();
    }
    g
}

fn v1() -> PortSubtypes {
    PortSubtypes::v1()
}

/// CodedExcerpts output may feed a Transcript input (test-only example).
fn coded_feeds_transcript() -> PortSubtypes {
    PortSubtypes::from_decls(&[SubtypeDecl {
        subtype: PortType::CodedExcerpts,
        supertype: PortType::Transcript,
    }])
    .unwrap()
}

fn check(
    g: &Graph,
    a: &str,
    ap: &str,
    b: &str,
    bp: &str,
    s: &PortSubtypes,
) -> Result<(), KiteError> {
    check_connect(g, &id(a), ap, &id(b), bp, s)
}

fn ok(g: &Graph, a: &str, ap: &str, b: &str, bp: &str, s: &PortSubtypes) {
    if let Err(e) = check(g, a, ap, b, bp, s) {
        panic!(
            "expected Ok for {a}.{ap} -> {b}.{bp}, got {}: {}",
            e.code(),
            e.message()
        );
    }
}

fn err(g: &Graph, a: &str, ap: &str, b: &str, bp: &str, s: &PortSubtypes, code: &str) -> KiteError {
    match check(g, a, ap, b, bp, s) {
        Ok(()) => panic!("expected {code:?} for {a}.{ap} -> {b}.{bp}, got Ok"),
        Err(e) => {
            assert_eq!(
                e.code(),
                code,
                "wrong code for {a}.{ap} -> {b}.{bp}; message: {}",
                e.message()
            );
            e
        }
    }
}

fn link(g: &mut Graph, a: &str, ap: &str, b: &str, bp: &str) {
    g.add_link(&id(a), ap, &id(b), bp).unwrap();
}

fn quoted(s: &str) -> String {
    format!("{s:?}")
}

// ------------------------------------------------------------- type rule

#[test]
fn exact_type_match_connects() {
    let g = graph_with(&["a"]);
    ok(&g, "src", "rows", "a", "rows_in", &v1()); // Table -> Table
    ok(&g, "src", "rows", "a", "extra", &v1()); // Table -> Table
    ok(&g, "tx", "text", "a", "notes", &v1()); // Transcript -> Transcript
    ok(&g, "tx", "excerpts", "a", "coded", &v1()); // CodedExcerpts -> CodedExcerpts
}

#[test]
fn type_mismatch_is_rejected_with_both_type_names() {
    let g = graph_with(&["a"]);
    let e = err(&g, "src", "rows", "tx", "audio", &v1(), "type_mismatch");
    assert!(
        e.message().contains("Table") && e.message().contains("AudioSegment"),
        "message should name both port types: {}",
        e.message()
    );
    let e = err(&g, "tx", "text", "a", "rows_in", &v1(), "type_mismatch");
    assert!(
        e.message().contains("Transcript") && e.message().contains("Table"),
        "message should name both port types: {}",
        e.message()
    );
    err(&g, "a", "rows_out", "a", "notes", &v1(), "self_loop");
    err(&g, "src", "rows", "a", "coded", &v1(), "type_mismatch");
}

#[test]
fn v1_allows_exact_match_only() {
    let g = graph_with(&["a"]);
    // CodedExcerpts output into a Transcript input: no subtype in v1.
    err(&g, "tx", "excerpts", "a", "notes", &v1(), "type_mismatch");
    // Transcript output into a CodedExcerpts input.
    err(&g, "tx", "text", "a", "coded", &v1(), "type_mismatch");
    assert!(v1().decls().is_empty());
}

#[test]
fn declared_subtype_connects_one_way_only() {
    let g = graph_with(&["a"]);
    let s = coded_feeds_transcript();
    ok(&g, "tx", "excerpts", "a", "notes", &s);
    // The reverse direction needs its own declaration.
    err(&g, "tx", "text", "a", "coded", &s, "type_mismatch");
    // Exact matches still connect under a non-empty table.
    ok(&g, "tx", "text", "a", "notes", &s);
    ok(&g, "src", "rows", "a", "rows_in", &s);
}

#[test]
fn subtype_declarations_are_not_transitive() {
    let g = graph_with(&["a"]);
    let chain = PortSubtypes::from_decls(&[
        SubtypeDecl {
            subtype: PortType::CodedExcerpts,
            supertype: PortType::Transcript,
        },
        SubtypeDecl {
            subtype: PortType::Transcript,
            supertype: PortType::Table,
        },
    ])
    .unwrap();
    ok(&g, "tx", "excerpts", "a", "notes", &chain);
    ok(&g, "tx", "text", "a", "extra", &chain);
    err(&g, "tx", "excerpts", "a", "extra", &chain, "type_mismatch");
}

#[test]
fn the_given_subtype_table_is_used() {
    let g = graph_with(&["a"]);
    // Same wire, two tables, two answers.
    err(&g, "tx", "excerpts", "a", "notes", &v1(), "type_mismatch");
    ok(
        &g,
        "tx",
        "excerpts",
        "a",
        "notes",
        &coded_feeds_transcript(),
    );
}

// ------------------------------------------------------------- structure

#[test]
fn unknown_nodes_are_rejected() {
    let g = graph_with(&["a"]);
    let e = err(&g, "ghost", "rows", "a", "rows_in", &v1(), "unknown_node");
    assert!(e.message().contains(&quoted("ghost")), "{}", e.message());
    let e = err(&g, "src", "rows", "ghost", "rows_in", &v1(), "unknown_node");
    assert!(e.message().contains(&quoted("ghost")), "{}", e.message());
    // Both unknown: the from-node is reported first.
    let e = err(
        &g,
        "ghost1",
        "rows",
        "ghost2",
        "rows_in",
        &v1(),
        "unknown_node",
    );
    assert!(e.message().contains(&quoted("ghost1")), "{}", e.message());
}

#[test]
fn unknown_port_names_are_rejected_exactly() {
    let g = graph_with(&["a"]);
    for bad in ["row", "Rows", "ROWS", "rows ", " rows", ""] {
        let e = err(&g, "src", bad, "a", "rows_in", &v1(), "unknown_port");
        assert!(e.message().contains(&quoted(bad)), "{}", e.message());
    }
    for bad in ["rowsin", "Rows_in", "rows_in ", ""] {
        let e = err(&g, "src", "rows", "a", bad, &v1(), "unknown_port");
        assert!(e.message().contains(&quoted(bad)), "{}", e.message());
    }
    // "audio" exists on test.transcribe, not on test.step.
    err(&g, "src", "rows", "a", "audio", &v1(), "unknown_port");
}

#[test]
fn wrong_port_direction_is_rejected() {
    let g = graph_with(&["a", "b"]);
    err(
        &g,
        "a",
        "rows_in",
        "b",
        "rows_in",
        &v1(),
        "wrong_port_direction",
    );
    err(
        &g,
        "src",
        "rows",
        "a",
        "rows_out",
        &v1(),
        "wrong_port_direction",
    );
}

#[test]
fn structural_codes_match_add_link() {
    let g = graph_with(&["a", "b"]);
    let cases: [(&str, &str, &str, &str); 8] = [
        ("ghost", "rows", "a", "rows_in"),
        ("src", "rows", "ghost", "rows_in"),
        ("ghost", "nope", "ghost2", "nope"),
        ("src", "nope", "ghost", "rows_in"),
        ("src", "nope", "a", "nope"),
        ("a", "rows_in", "b", "nope"),
        ("src", "rows", "a", "nope"),
        ("src", "rows", "a", "rows_out"),
    ];
    for (a, ap, b, bp) in cases {
        let mut scratch = g.clone();
        let from_add = scratch
            .add_link(&id(a), ap, &id(b), bp)
            .expect_err("add_link must refuse this case");
        let from_check = check(&g, a, ap, b, bp, &v1()).expect_err("check_connect must refuse");
        assert_eq!(
            from_check.code(),
            from_add.code(),
            "{a}.{ap} -> {b}.{bp}: check_connect and add_link disagree"
        );
    }
}

// ------------------------------------------------------------- self-loop

#[test]
fn self_loop_is_rejected_even_when_types_match() {
    let g = graph_with(&["a"]);
    let e = err(&g, "a", "rows_out", "a", "extra", &v1(), "self_loop");
    assert!(e.message().contains(&quoted("a")), "{}", e.message());
    err(&g, "a", "rows_out", "a", "rows_in", &v1(), "self_loop");
    err(&g, "a", "best", "a", "extra", &v1(), "self_loop");
    // Not reported as a cycle.
    assert_ne!(
        check(&g, "a", "rows_out", "a", "extra", &v1())
            .unwrap_err()
            .code(),
        "cycle"
    );
}

// ------------------------------------------------- duplicates and arity

#[test]
fn duplicate_link_is_rejected_even_into_a_multiple_input() {
    let mut g = graph_with(&["a"]);
    link(&mut g, "src", "rows", "a", "extra");
    let e = err(&g, "src", "rows", "a", "extra", &v1(), "duplicate_link");
    assert!(e.message().contains(&quoted("extra")), "{}", e.message());
    // Same nodes, different ports: not a duplicate.
    ok(&g, "src", "rows", "a", "rows_in", &v1());
}

#[test]
fn multiple_input_accepts_links_from_different_sources() {
    let mut g = graph_with(&["a", "b", "c"]);
    link(&mut g, "src", "rows", "c", "extra");
    ok(&g, "a", "rows_out", "c", "extra", &v1());
    link(&mut g, "a", "rows_out", "c", "extra");
    ok(&g, "b", "rows_out", "c", "extra", &v1());
    ok(&g, "b", "best", "c", "extra", &v1());
}

#[test]
fn single_input_takes_one_link() {
    let mut g = graph_with(&["a", "b", "c"]);
    ok(&g, "src", "rows", "c", "rows_in", &v1());
    link(&mut g, "src", "rows", "c", "rows_in");
    let e = err(&g, "a", "rows_out", "c", "rows_in", &v1(), "port_taken");
    assert!(
        e.message().contains(&quoted("rows_in")) && e.message().contains(&quoted("c")),
        "message should quote the port and node: {}",
        e.message()
    );
    err(&g, "b", "best", "c", "rows_in", &v1(), "port_taken");
}

#[test]
fn single_occupancy_is_per_node_and_per_port() {
    let mut g = graph_with(&["a", "b", "c"]);
    link(&mut g, "src", "rows", "c", "rows_in");
    // Another input on the same node is free.
    ok(&g, "a", "rows_out", "c", "extra", &v1());
    // The same-named input on another node is free.
    ok(&g, "a", "rows_out", "b", "rows_in", &v1());
    // A link *out of* c does not occupy c's inputs.
    let mut g2 = graph_with(&["a", "b", "c"]);
    link(&mut g2, "c", "rows_out", "a", "extra");
    ok(&g2, "src", "rows", "c", "rows_in", &v1());
    // Tx's single "audio" input taken does not affect step inputs.
    let mut g3 = graph_with(&["a"]);
    link(&mut g3, "src", "rows", "tx", "audio");
    ok(&g3, "src", "rows", "a", "rows_in", &v1());
}

#[test]
fn outputs_fan_out_even_when_declared_single() {
    let mut g = graph_with(&["a", "b", "c"]);
    // "best" is a Single output; Single limits inputs only.
    link(&mut g, "a", "best", "b", "rows_in");
    ok(&g, "a", "best", "c", "rows_in", &v1());
    link(&mut g, "a", "best", "c", "rows_in");
    ok(&g, "a", "best", "b", "extra", &v1());
    // Multiple output, many targets.
    link(&mut g, "src", "rows", "a", "rows_in");
    ok(&g, "src", "rows", "b", "extra", &v1());
}

// ----------------------------------------------------------------- cycles

#[test]
fn two_node_cycle_is_rejected() {
    let mut g = graph_with(&["a", "b"]);
    link(&mut g, "a", "rows_out", "b", "rows_in");
    let e = err(&g, "b", "rows_out", "a", "extra", &v1(), "cycle");
    assert!(
        e.message().contains(&quoted("a")) && e.message().contains(&quoted("b")),
        "message should quote both nodes: {}",
        e.message()
    );
}

#[test]
fn longer_cycle_is_rejected() {
    let mut g = graph_with(&["a", "b", "c", "d"]);
    link(&mut g, "a", "rows_out", "b", "rows_in");
    link(&mut g, "b", "rows_out", "c", "rows_in");
    link(&mut g, "c", "best", "d", "rows_in");
    err(&g, "d", "rows_out", "a", "extra", &v1(), "cycle");
    err(&g, "c", "rows_out", "a", "extra", &v1(), "cycle");
    err(&g, "d", "rows_out", "b", "extra", &v1(), "cycle");
}

#[test]
fn dag_shapes_are_allowed() {
    // Diamond: src -> a, src -> b, a -> d, b -> d.
    let mut g = graph_with(&["a", "b", "d"]);
    link(&mut g, "src", "rows", "a", "rows_in");
    link(&mut g, "src", "rows", "b", "rows_in");
    link(&mut g, "a", "rows_out", "d", "rows_in");
    ok(&g, "b", "rows_out", "d", "extra", &v1());
    link(&mut g, "b", "rows_out", "d", "extra");
    // A shortcut along the same direction is not a cycle.
    ok(&g, "a", "best", "d", "extra", &v1());
    // Parallel chain into a shared downstream node.
    ok(&g, "tx", "text", "d", "notes", &v1());
    ok(&g, "tx", "text", "a", "notes", &v1());
}

#[test]
fn a_stored_cycle_elsewhere_does_not_block_or_hang() {
    // add_link stores a cycle x <-> y (policy is not its job).
    let mut g = graph_with(&["x", "y", "z"]);
    link(&mut g, "x", "rows_out", "y", "rows_in");
    link(&mut g, "y", "rows_out", "x", "rows_in");
    // A wire that does not touch that loop is still fine.
    ok(&g, "src", "rows", "z", "rows_in", &v1());
    // A wire from z into the loop: no path from x back to z, so no cycle.
    ok(&g, "z", "rows_out", "x", "extra", &v1());
    // A wire out of the loop into z: no path from z back, so no cycle.
    ok(&g, "y", "best", "z", "extra", &v1());
    // But closing a loop through z is a cycle.
    link(&mut g, "z", "rows_out", "x", "extra");
    err(&g, "y", "best", "z", "extra", &v1(), "cycle");
}

#[test]
fn cycle_detection_follows_policy_violating_stored_links() {
    // A type-mismatched link stored by add_link still counts as an edge.
    let mut g = graph_with(&["a"]);
    link(&mut g, "a", "rows_out", "tx", "audio"); // Table -> AudioSegment, stored
    err(&g, "tx", "text", "a", "notes", &v1(), "cycle");
}

// ---------------------------------------------------------- check order

#[test]
fn structural_errors_come_before_policy_errors() {
    let g = graph_with(&["a"]);
    // Self-loop with a typo port: unknown_port, not self_loop.
    err(&g, "a", "rows_outt", "a", "extra", &v1(), "unknown_port");
    // Self-loop from an input: wrong_port_direction, not self_loop.
    err(
        &g,
        "a",
        "rows_in",
        "a",
        "extra",
        &v1(),
        "wrong_port_direction",
    );
}

#[test]
fn self_loop_comes_before_type_mismatch() {
    let g = graph_with(&["a"]);
    // Table output into a Transcript input on the same node.
    err(&g, "a", "rows_out", "a", "notes", &v1(), "self_loop");
}

#[test]
fn type_mismatch_comes_before_duplicate_link() {
    let mut g = graph_with(&[]);
    link(&mut g, "src", "rows", "tx", "audio"); // stored mismatch
    err(&g, "src", "rows", "tx", "audio", &v1(), "type_mismatch");
}

#[test]
fn duplicate_link_comes_before_port_taken() {
    let mut g = graph_with(&["a"]);
    link(&mut g, "src", "rows", "a", "rows_in");
    err(&g, "src", "rows", "a", "rows_in", &v1(), "duplicate_link");
}

#[test]
fn port_taken_comes_before_cycle() {
    let mut g = graph_with(&["a", "b"]);
    link(&mut g, "src", "rows", "a", "rows_in");
    link(&mut g, "a", "rows_out", "b", "rows_in");
    // b -> a.rows_in would close a cycle, and a.rows_in is already taken.
    err(&g, "b", "rows_out", "a", "rows_in", &v1(), "port_taken");
    // Into a free Multiple input it is reported as the cycle.
    err(&g, "b", "rows_out", "a", "extra", &v1(), "cycle");
}

// ------------------------------------------------------------ purity

#[test]
fn check_connect_does_not_change_the_graph() {
    let mut g = graph_with(&["a", "b"]);
    link(&mut g, "src", "rows", "a", "rows_in");
    let before = g.clone();

    ok(&g, "a", "rows_out", "b", "rows_in", &v1());
    assert_eq!(g, before, "Ok must not change the graph");
    assert_eq!(g.links().len(), 1);
    assert_eq!(g.nodes().len(), 4);
    // The same wire is still allowed: the Ok call did not add or reserve it.
    ok(&g, "a", "rows_out", "b", "rows_in", &v1());

    err(&g, "src", "rows", "a", "rows_in", &v1(), "duplicate_link");
    err(&g, "src", "rows", "tx", "audio", &v1(), "type_mismatch");
    err(&g, "ghost", "rows", "a", "extra", &v1(), "unknown_node");
    assert_eq!(g, before, "Err must not change the graph");

    // And add_link afterwards hands out the same id it would have anyway.
    let mut fresh = before.clone();
    let expected = fresh
        .add_link(&id("a"), "rows_out", &id("b"), "rows_in")
        .unwrap();
    let got = g
        .add_link(&id("a"), "rows_out", &id("b"), "rows_in")
        .unwrap();
    assert_eq!(got, expected);
}

#[test]
fn add_link_still_stores_what_check_connect_refuses() {
    let mut g = graph_with(&["a", "b"]);
    let cases: [(&str, &str, &str, &str, &str); 5] = [
        ("src", "rows", "tx", "audio", "type_mismatch"),
        ("a", "rows_out", "a", "extra", "self_loop"),
        ("src", "rows", "b", "rows_in", "ok-first"),
        ("src", "rows", "b", "rows_in", "duplicate_link"),
        ("a", "rows_out", "b", "rows_in", "port_taken"),
    ];
    for (a, ap, b, bp, expect) in cases {
        if expect == "ok-first" {
            ok(&g, a, ap, b, bp, &v1());
        } else {
            err(&g, a, ap, b, bp, &v1(), expect);
        }
        let before = g.links().len();
        g.add_link(&id(a), ap, &id(b), bp)
            .expect("add_link stays a data model");
        assert_eq!(g.links().len(), before + 1);
    }
    // b -> a would now close a cycle; add_link stores it anyway.
    err(&g, "b", "rows_out", "a", "rows_in", &v1(), "cycle");
    g.add_link(&id("b"), "rows_out", &id("a"), "rows_in")
        .expect("add_link stores cycles too");
    assert_eq!(g.links().len(), 6);
}

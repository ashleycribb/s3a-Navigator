//! Canvas component 7 — paint nodes and ports (prompt 023, fail-first).
//!
//! Painting is split in two pure steps, both in `s3a-pack-kite`:
//!
//! 1. Layout (graph space): `layout_node` / `layout_board` turn a `Graph`
//!    node plus a `BoardStyle` into a `NodeLayout`: the node's `NodeRect`
//!    and one `PortAnchor` per declared port (the same types 022's
//!    `hit_test_board` takes).
//! 2. Paint (view space): `paint_nodes` maps every layout through a
//!    `Viewport` into a list of `PaintOp`s (body, header, ports). No pixels
//!    yet: rasterizing (and wires) is a later prompt.
//!
//! Layout rules, all in graph units (the style scales with the viewport;
//! only 022's hit tolerances are view units):
//!
//!     rect origin = node position (top-left corner, y grows downwards)
//!     rect width  = node_width
//!     rect height = header_height + rows * port_pitch + body_padding
//!     rows        = max(number of inputs, number of outputs)
//!     input  i    = (x,              y + header_height + (i + 0.5) * port_pitch)
//!     output j    = (x + node_width, y + header_height + (j + 0.5) * port_pitch)
//!
//! Inputs sit on the left edge and outputs on the right edge, each in the
//! node kind's declaration order, so 020's wire controls (right of the
//! output, left of the input) point away from the node bodies.
//! `BoardStyle::v1()` is 160 / 24 / 20 / 8 / 5 (width, header, pitch,
//! padding, port radius).
//!
//! Every value below is exact in f64, so the tests compare with `==`.
//!
//! Test-first: written before `BoardStyle`, `NodeLayout`, `layout_node`,
//! `layout_board`, `hit_targets`, `PaintOp` and `paint_nodes` exist; the
//! first run is expected to fail to compile (unresolved imports). Do not
//! edit this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    hit_targets, hit_test_board, layout_board, layout_node, paint_nodes, BoardStyle, CubicWire,
    Graph, GraphNode, Hit, KindRegistry, KiteError, NodeId, NodeKind, NodeLayout, NodeRect,
    PaintOp, PortAnchor, PortArity, PortDecl, PortDirection, PortPresence, PortType, Position,
    Viewport,
};

// ---------------------------------------------------------------- helpers

fn p(x: f64, y: f64) -> Position {
    Position::new(x, y).expect("finite test point")
}

fn id(s: &str) -> NodeId {
    NodeId::new(s).expect("non-empty test id")
}

fn vp(ox: f64, oy: f64, scale: f64) -> Viewport {
    Viewport::new(p(ox, oy), scale).expect("valid test viewport")
}

fn decl(name: &str, direction: PortDirection, port_type: PortType) -> PortDecl {
    PortDecl {
        name: name.to_string(),
        direction,
        port_type,
        arity: PortArity::Multiple,
        presence: PortPresence::Optional,
    }
}

fn input(name: &str, t: PortType) -> PortDecl {
    decl(name, PortDirection::Input, t)
}

fn output(name: &str, t: PortType) -> PortDecl {
    decl(name, PortDirection::Output, t)
}

/// Test-only kinds (not a product list):
/// * `test.mixed`: declares in, out, in, out, out (2 inputs, 3 outputs)
///   interleaved, to prove each side keeps declaration order.
/// * `test.sink`: 3 inputs, 1 output.
/// * `test.note`: no ports.
fn registry() -> KindRegistry {
    let mixed = NodeKind::new(
        "test.mixed",
        1,
        vec![
            input("rows_in", PortType::Table),
            output("rows_out", PortType::Table),
            input("notes", PortType::Transcript),
            output("coded", PortType::CodedExcerpts),
            output("summary", PortType::ReportSection),
        ],
    )
    .unwrap();
    let sink = NodeKind::new(
        "test.sink",
        2,
        vec![
            input("a", PortType::Result),
            input("b", PortType::Result),
            input("c", PortType::AudioSegment),
            output("done", PortType::Result),
        ],
    )
    .unwrap();
    let note = NodeKind::new("test.note", 1, vec![]).unwrap();
    KindRegistry::from_kinds(vec![mixed, sink, note]).unwrap()
}

fn node(g: &mut Graph, name: &str, kind: &str, version: u32, x: f64, y: f64) {
    g.add_node(GraphNode::new(
        id(name),
        kind,
        version,
        BTreeMap::new(),
        p(x, y),
    ))
    .unwrap();
}

/// m1 (mixed) at (100, 50), s1 (sink) at (400, 50), n1 (note) at (0, 300).
fn board() -> Graph {
    let mut g = Graph::new(registry());
    node(&mut g, "m1", "test.mixed", 1, 100.0, 50.0);
    node(&mut g, "s1", "test.sink", 2, 400.0, 50.0);
    node(&mut g, "n1", "test.note", 1, 0.0, 300.0);
    g
}

fn rect_tuple(r: &NodeRect) -> (&str, f64, f64, f64, f64) {
    (
        r.id().as_str(),
        r.origin().x(),
        r.origin().y(),
        r.width(),
        r.height(),
    )
}

fn anchors(a: &[PortAnchor]) -> Vec<(String, String, f64, f64)> {
    a.iter()
        .map(|a| {
            (
                a.node().as_str().to_string(),
                a.port().to_string(),
                a.position().x(),
                a.position().y(),
            )
        })
        .collect()
}

fn a(node: &str, port: &str, x: f64, y: f64) -> (String, String, f64, f64) {
    (node.to_string(), port.to_string(), x, y)
}

fn layout(g: &Graph, name: &str) -> NodeLayout {
    layout_node(g, &id(name), &BoardStyle::v1()).expect("layout")
}

fn expect_err<T: std::fmt::Debug>(r: Result<T, KiteError>, code: &str) -> KiteError {
    match r {
        Ok(v) => panic!("expected error {code}, got Ok({v:?})"),
        Err(e) => {
            assert_eq!(e.code(), code, "wrong code; message: {}", e.message());
            e
        }
    }
}

fn style(w: f64, h: f64, pitch: f64, pad: f64, r: f64) -> BoardStyle {
    BoardStyle::new(w, h, pitch, pad, r).expect("valid test style")
}

// ------------------------------------------------------------------ style

#[test]
fn v1_style_values_are_pinned() {
    let s = BoardStyle::v1();
    assert_eq!(s.node_width(), 160.0);
    assert_eq!(s.header_height(), 24.0);
    assert_eq!(s.port_pitch(), 20.0);
    assert_eq!(s.body_padding(), 8.0);
    assert_eq!(s.port_radius(), 5.0);
    assert_eq!(s, style(160.0, 24.0, 20.0, 8.0, 5.0));
}

#[test]
fn style_new_keeps_every_field() {
    let s = style(200.0, 30.0, 16.0, 4.0, 3.0);
    assert_eq!(
        (
            s.node_width(),
            s.header_height(),
            s.port_pitch(),
            s.body_padding(),
            s.port_radius()
        ),
        (200.0, 30.0, 16.0, 4.0, 3.0)
    );
    assert_ne!(s, BoardStyle::v1());
}

#[test]
fn style_rejects_bad_values_naming_the_field() {
    let names = [
        "node_width",
        "header_height",
        "port_pitch",
        "body_padding",
        "port_radius",
    ];
    for (i, name) in names.iter().enumerate() {
        let bads: &[f64] = if *name == "body_padding" {
            &[-1.0, -0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY]
        } else {
            &[0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY]
        };
        for &bad in bads {
            let mut v = [160.0, 24.0, 20.0, 8.0, 5.0];
            v[i] = bad;
            let e = expect_err(
                BoardStyle::new(v[0], v[1], v[2], v[3], v[4]),
                "invalid_param",
            );
            assert!(e.message().contains(name), "message: {}", e.message());
            assert!(
                e.message().contains(&format!("{bad:?}")),
                "message should show {bad:?}: {}",
                e.message()
            );
        }
    }
}

#[test]
fn zero_and_negative_zero_padding_are_accepted() {
    for zero in [0.0, -0.0] {
        let s = style(160.0, 24.0, 20.0, zero, 5.0);
        assert_eq!(s.body_padding(), 0.0);
    }
}

// ----------------------------------------------------------------- layout

#[test]
fn node_rect_starts_at_the_node_position() {
    let g = board();
    let l = layout(&g, "m1");
    // 2 inputs, 3 outputs: 24 + 3 * 20 + 8 = 92.
    assert_eq!(rect_tuple(l.rect()), ("m1", 100.0, 50.0, 160.0, 92.0));
}

#[test]
fn height_uses_the_taller_port_column() {
    let g = board();
    // 3 inputs, 1 output: 24 + 3 * 20 + 8 = 92.
    assert_eq!(
        rect_tuple(layout(&g, "s1").rect()),
        ("s1", 400.0, 50.0, 160.0, 92.0)
    );
    // No ports: header + padding only.
    assert_eq!(
        rect_tuple(layout(&g, "n1").rect()),
        ("n1", 0.0, 300.0, 160.0, 32.0)
    );
}

#[test]
fn inputs_on_the_left_outputs_on_the_right_in_declaration_order() {
    let g = board();
    let l = layout(&g, "m1");
    // Row centres: 50 + 24 + 10 = 84, then +20.
    assert_eq!(
        anchors(l.inputs()),
        vec![
            a("m1", "rows_in", 100.0, 84.0),
            a("m1", "notes", 100.0, 104.0)
        ]
    );
    assert_eq!(
        anchors(l.outputs()),
        vec![
            a("m1", "rows_out", 260.0, 84.0),
            a("m1", "coded", 260.0, 104.0),
            a("m1", "summary", 260.0, 124.0),
        ]
    );
}

#[test]
fn sink_ports_follow_the_same_rule() {
    let g = board();
    let l = layout(&g, "s1");
    assert_eq!(
        anchors(l.inputs()),
        vec![
            a("s1", "a", 400.0, 84.0),
            a("s1", "b", 400.0, 104.0),
            a("s1", "c", 400.0, 124.0),
        ]
    );
    assert_eq!(anchors(l.outputs()), vec![a("s1", "done", 560.0, 84.0)]);
}

#[test]
fn node_without_ports_has_no_anchors() {
    let g = board();
    let l = layout(&g, "n1");
    assert!(l.inputs().is_empty());
    assert!(l.outputs().is_empty());
}

#[test]
fn label_is_the_node_kind_id() {
    let g = board();
    assert_eq!(layout(&g, "m1").label(), "test.mixed");
    assert_eq!(layout(&g, "s1").label(), "test.sink");
    assert_eq!(layout(&g, "n1").label(), "test.note");
}

#[test]
fn layout_uses_the_style_it_is_given() {
    let g = board();
    let s = style(200.0, 30.0, 16.0, 4.0, 3.0);
    let l = layout_node(&g, &id("m1"), &s).unwrap();
    // 30 + 3 * 16 + 4 = 82; row centres 50 + 30 + 8 = 88, then +16.
    assert_eq!(rect_tuple(l.rect()), ("m1", 100.0, 50.0, 200.0, 82.0));
    assert_eq!(
        anchors(l.inputs()),
        vec![
            a("m1", "rows_in", 100.0, 88.0),
            a("m1", "notes", 100.0, 104.0)
        ]
    );
    assert_eq!(
        anchors(l.outputs()),
        vec![
            a("m1", "rows_out", 300.0, 88.0),
            a("m1", "coded", 300.0, 104.0),
            a("m1", "summary", 300.0, 120.0),
        ]
    );
    assert_ne!(l, layout(&g, "m1"));
}

#[test]
fn layout_moves_with_the_node_position() {
    let mut g = Graph::new(registry());
    node(&mut g, "m1", "test.mixed", 1, -40.5, 12.25);
    let l = layout(&g, "m1");
    assert_eq!(rect_tuple(l.rect()), ("m1", -40.5, 12.25, 160.0, 92.0));
    assert_eq!(
        anchors(l.inputs())[1],
        a("m1", "notes", -40.5, 12.25 + 24.0 + 30.0)
    );
    assert_eq!(
        anchors(l.outputs())[0],
        a("m1", "rows_out", 119.5, 12.25 + 34.0)
    );
    assert_ne!(l, layout(&board(), "m1"));
}

#[test]
fn unknown_node_is_an_error() {
    let g = board();
    let e = expect_err(
        layout_node(&g, &id("ghost"), &BoardStyle::v1()),
        "unknown_node",
    );
    assert!(e.message().contains("ghost"), "message: {}", e.message());
}

#[test]
fn layout_board_follows_graph_node_order() {
    let g = board();
    let all = layout_board(&g, &BoardStyle::v1()).unwrap();
    let ids: Vec<&str> = all.iter().map(|l| l.rect().id().as_str()).collect();
    assert_eq!(ids, vec!["m1", "s1", "n1"]);
    assert_eq!(all[0], layout(&g, "m1"));
    assert_eq!(all[2], layout(&g, "n1"));
    assert!(layout_board(&Graph::new(registry()), &BoardStyle::v1())
        .unwrap()
        .is_empty());
}

#[test]
fn far_corner_overflow_is_invalid_position() {
    let mut g = Graph::new(registry());
    node(&mut g, "m1", "test.mixed", 1, f64::MAX, 0.0);
    let wide = style(f64::MAX, 24.0, 20.0, 8.0, 5.0);
    expect_err(layout_node(&g, &id("m1"), &wide), "invalid_position");
    expect_err(layout_board(&g, &wide), "invalid_position");
    // A node with no ports has no anchors to overflow: the far corner itself
    // must be checked, in x and in y.
    let mut g = Graph::new(registry());
    node(&mut g, "n1", "test.note", 1, f64::MAX, 0.0);
    node(&mut g, "n2", "test.note", 1, 0.0, f64::MAX);
    expect_err(layout_node(&g, &id("n1"), &wide), "invalid_position");
    let tall = style(160.0, f64::MAX, 20.0, 8.0, 5.0);
    expect_err(layout_node(&g, &id("n2"), &tall), "invalid_position");
    // The same nodes lay out fine with v1 (MAX + 160 rounds to MAX).
    assert!(layout_node(&g, &id("n1"), &BoardStyle::v1()).is_ok());
    assert!(layout_node(&g, &id("n2"), &BoardStyle::v1()).is_ok());
}

// ------------------------------------------------------------ hit targets

#[test]
fn hit_targets_list_the_topmost_node_first() {
    let g = board();
    let all = layout_board(&g, &BoardStyle::v1()).unwrap();
    let (ports, rects) = hit_targets(&all);
    let rect_ids: Vec<&str> = rects.iter().map(|r| r.id().as_str()).collect();
    assert_eq!(rect_ids, vec!["n1", "s1", "m1"]);
    let port_ids: Vec<(String, String)> = ports
        .iter()
        .map(|a| (a.node().as_str().to_string(), a.port().to_string()))
        .collect();
    let want: Vec<(String, String)> = [
        ("s1", "a"),
        ("s1", "b"),
        ("s1", "c"),
        ("s1", "done"),
        ("m1", "rows_in"),
        ("m1", "notes"),
        ("m1", "rows_out"),
        ("m1", "coded"),
        ("m1", "summary"),
    ]
    .iter()
    .map(|(n, p)| (n.to_string(), p.to_string()))
    .collect();
    assert_eq!(port_ids, want);
    assert_eq!(&rects[2], all[0].rect());
    assert_eq!(&ports[4], &all[0].inputs()[0]);
}

// ------------------------------------------------------------------ paint

fn kinds(ops: &[PaintOp]) -> Vec<String> {
    ops.iter()
        .map(|op| match op {
            PaintOp::NodeBody { node, .. } => format!("body {}", node.as_str()),
            PaintOp::NodeHeader { node, .. } => format!("header {}", node.as_str()),
            PaintOp::Port { node, port, .. } => format!("port {}.{}", node.as_str(), port),
        })
        .collect()
}

#[test]
fn paint_order_is_body_header_inputs_outputs_per_node_in_graph_order() {
    let g = board();
    let ops = paint_nodes(&g, &Viewport::identity(), &BoardStyle::v1()).unwrap();
    assert_eq!(
        kinds(&ops),
        vec![
            "body m1",
            "header m1",
            "port m1.rows_in",
            "port m1.notes",
            "port m1.rows_out",
            "port m1.coded",
            "port m1.summary",
            "body s1",
            "header s1",
            "port s1.a",
            "port s1.b",
            "port s1.c",
            "port s1.done",
            "body n1",
            "header n1",
        ]
    );
}

#[test]
fn empty_graph_paints_nothing() {
    let g = Graph::new(registry());
    assert!(paint_nodes(&g, &Viewport::identity(), &BoardStyle::v1())
        .unwrap()
        .is_empty());
}

#[test]
fn identity_paint_matches_the_layout() {
    let g = board();
    let ops = paint_nodes(&g, &Viewport::identity(), &BoardStyle::v1()).unwrap();
    assert_eq!(
        ops[0],
        PaintOp::NodeBody {
            node: id("m1"),
            min: p(100.0, 50.0),
            max: p(260.0, 142.0),
        }
    );
    assert_eq!(
        ops[1],
        PaintOp::NodeHeader {
            node: id("m1"),
            label: "test.mixed".to_string(),
            min: p(100.0, 50.0),
            max: p(260.0, 74.0),
        }
    );
    assert_eq!(
        ops[2],
        PaintOp::Port {
            node: id("m1"),
            port: "rows_in".to_string(),
            direction: PortDirection::Input,
            port_type: PortType::Table,
            center: p(100.0, 84.0),
            radius: 5.0,
        }
    );
    assert_eq!(
        ops[6],
        PaintOp::Port {
            node: id("m1"),
            port: "summary".to_string(),
            direction: PortDirection::Output,
            port_type: PortType::ReportSection,
            center: p(260.0, 124.0),
            radius: 5.0,
        }
    );
    assert_eq!(
        ops[14],
        PaintOp::NodeHeader {
            node: id("n1"),
            label: "test.note".to_string(),
            min: p(0.0, 300.0),
            max: p(160.0, 324.0),
        }
    );
}

#[test]
fn paint_maps_through_the_viewport() {
    let g = board();
    // Origin (100, 50), scale 2: graph (x, y) -> ((x - 100) * 2, (y - 50) * 2).
    let v = vp(100.0, 50.0, 2.0);
    let ops = paint_nodes(&g, &v, &BoardStyle::v1()).unwrap();
    assert_eq!(
        ops[0],
        PaintOp::NodeBody {
            node: id("m1"),
            min: p(0.0, 0.0),
            max: p(320.0, 184.0),
        }
    );
    assert_eq!(
        ops[1],
        PaintOp::NodeHeader {
            node: id("m1"),
            label: "test.mixed".to_string(),
            min: p(0.0, 0.0),
            max: p(320.0, 48.0),
        }
    );
    assert_eq!(
        ops[12],
        PaintOp::Port {
            node: id("s1"),
            port: "done".to_string(),
            direction: PortDirection::Output,
            port_type: PortType::Result,
            center: p(920.0, 68.0),
            radius: 10.0,
        }
    );
    assert_eq!(
        ops[13],
        PaintOp::NodeBody {
            node: id("n1"),
            min: p(-200.0, 500.0),
            max: p(120.0, 564.0),
        }
    );
}

#[test]
fn painted_port_radius_scales_with_zoom() {
    let g = board();
    for (scale, want) in [(0.5, 2.5), (1.0, 5.0), (4.0, 20.0)] {
        let ops = paint_nodes(&g, &vp(0.0, 0.0, scale), &BoardStyle::v1()).unwrap();
        for op in &ops {
            if let PaintOp::Port { radius, .. } = op {
                assert_eq!(*radius, want, "scale {scale}");
            }
        }
    }
    let ops = paint_nodes(
        &g,
        &Viewport::identity(),
        &style(160.0, 24.0, 20.0, 8.0, 3.0),
    )
    .unwrap();
    assert!(ops
        .iter()
        .all(|op| !matches!(op, PaintOp::Port { radius, .. } if *radius != 3.0)));
}

#[test]
fn port_ops_carry_direction_and_type_from_the_kind() {
    let g = board();
    let ops = paint_nodes(&g, &Viewport::identity(), &BoardStyle::v1()).unwrap();
    let got: Vec<(String, PortDirection, PortType)> = ops
        .iter()
        .filter_map(|op| match op {
            PaintOp::Port {
                port,
                direction,
                port_type,
                ..
            } => Some((port.clone(), *direction, *port_type)),
            _ => None,
        })
        .collect();
    use PortDirection::{Input as I, Output as O};
    let want: Vec<(String, PortDirection, PortType)> = [
        ("rows_in", I, PortType::Table),
        ("notes", I, PortType::Transcript),
        ("rows_out", O, PortType::Table),
        ("coded", O, PortType::CodedExcerpts),
        ("summary", O, PortType::ReportSection),
        ("a", I, PortType::Result),
        ("b", I, PortType::Result),
        ("c", I, PortType::AudioSegment),
        ("done", O, PortType::Result),
    ]
    .iter()
    .map(|(n, d, t)| (n.to_string(), *d, *t))
    .collect();
    assert_eq!(got, want);
}

#[test]
fn view_overflow_is_invalid_position_not_skipped() {
    let mut g = Graph::new(registry());
    node(&mut g, "n1", "test.note", 1, 0.0, 0.0);
    node(&mut g, "m1", "test.mixed", 1, f64::MAX, 0.0);
    expect_err(
        paint_nodes(&g, &vp(0.0, 0.0, 2.0), &BoardStyle::v1()),
        "invalid_position",
    );
}

#[test]
fn painted_radius_overflow_is_invalid_param() {
    let mut g = Graph::new(registry());
    node(&mut g, "m1", "test.mixed", 1, 0.0, 0.0);
    // Tiny body so every corner stays finite at scale MAX; radius 5 * MAX does not.
    let tiny = style(1e-300, 1e-300, 1e-300, 0.0, 5.0);
    let e = expect_err(
        paint_nodes(&g, &vp(0.0, 0.0, f64::MAX), &tiny),
        "invalid_param",
    );
    assert!(e.message().contains("radius"), "message: {}", e.message());
}

// ----------------------------------------------- consistency with 020/022

#[test]
fn painted_ports_and_bodies_are_hit_as_painted() {
    let g = board();
    let v = vp(100.0, 50.0, 2.0);
    let style = BoardStyle::v1();
    let all = layout_board(&g, &style).unwrap();
    let (ports, rects) = hit_targets(&all);
    let ops = paint_nodes(&g, &v, &style).unwrap();
    let mut port_ops = 0;
    for op in &ops {
        match op {
            PaintOp::Port {
                node, port, center, ..
            } => {
                port_ops += 1;
                let hit =
                    hit_test_board(&v, center.x(), center.y(), &ports, &[], &rects, 0.0, 0.0, 1)
                        .unwrap();
                assert_eq!(
                    hit,
                    Hit::Port {
                        node: node.clone(),
                        port: port.clone()
                    }
                );
            }
            PaintOp::NodeBody { node, min, max } => {
                let (cx, cy) = ((min.x() + max.x()) / 2.0, (min.y() + max.y()) / 2.0);
                let hit = hit_test_board(&v, cx, cy, &ports, &[], &rects, 0.0, 0.0, 1).unwrap();
                assert_eq!(hit, Hit::Node { node: node.clone() });
            }
            PaintOp::NodeHeader { .. } => {}
        }
    }
    assert_eq!(port_ops, 9);
    // Between the two nodes, nothing is painted.
    let hit = hit_test_board(&v, 500.0, 60.0, &ports, &[], &rects, 0.0, 0.0, 1).unwrap();
    assert_eq!(hit, Hit::Board);
}

#[test]
fn the_node_painted_last_is_the_node_hit_first() {
    let mut g = Graph::new(registry());
    node(&mut g, "under", "test.note", 1, 0.0, 0.0);
    node(&mut g, "over", "test.note", 1, 80.0, 16.0);
    let style = BoardStyle::v1();
    let ops = paint_nodes(&g, &Viewport::identity(), &style).unwrap();
    assert_eq!(kinds(&ops)[2], "body over"); // painted after "under"
    let (ports, rects) = hit_targets(&layout_board(&g, &style).unwrap());
    let hit = |x: f64, y: f64| {
        hit_test_board(
            &Viewport::identity(),
            x,
            y,
            &ports,
            &[],
            &rects,
            0.0,
            0.0,
            1,
        )
        .unwrap()
    };
    assert_eq!(hit(100.0, 20.0), Hit::Node { node: id("over") }); // overlap
    assert_eq!(hit(40.0, 8.0), Hit::Node { node: id("under") });
    assert_eq!(hit(200.0, 40.0), Hit::Node { node: id("over") });
}

#[test]
fn wire_controls_point_away_from_the_node_bodies() {
    let g = board();
    let m1 = layout(&g, "m1");
    let s1 = layout(&g, "s1");
    let out = m1.outputs()[0].position(); // m1.rows_out, right edge
    let inp = s1.inputs()[0].position(); // s1.a, left edge
    let w = CubicWire::new(out, inp, 60.0).unwrap();
    assert!(w.ctrl_start().x() > m1.rect().origin().x() + m1.rect().width());
    assert!(w.ctrl_end().x() < s1.rect().origin().x());
}

#[test]
fn layout_and_paint_leave_the_graph_unchanged() {
    let g = board();
    let before = g.clone();
    let first = paint_nodes(&g, &vp(3.0, 4.0, 1.5), &BoardStyle::v1()).unwrap();
    let again = paint_nodes(&g, &vp(3.0, 4.0, 1.5), &BoardStyle::v1()).unwrap();
    assert_eq!(first, again);
    let _ = layout_board(&g, &BoardStyle::v1()).unwrap();
    assert_eq!(g, before);
}

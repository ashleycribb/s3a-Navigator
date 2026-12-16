//! Canvas component 8 — paint wires (prompt 024, fail-first).
//!
//! Wires are never stored on the `Graph`. Every step is computed from the
//! links and 023's node/port layout, all in `s3a-pack-kite`:
//!
//! 1. Paths (graph space): `wire_paths` lays out the whole board with
//!    `layout_board` and returns one 022 `WirePath` per link, in
//!    `graph.links()` order: start = the link's output `PortAnchor`
//!    (right edge), end = the link's input `PortAnchor` (left edge),
//!    curve = `CubicWire::new(start, end, style.max_offset())`.
//!    `wire_hit_targets` reverses that list (topmost, last-painted wire
//!    first) for `hit_test_board`, like 023's `hit_targets` for nodes.
//! 2. Paint ops (view space): `paint_wires` maps each path's four cubic
//!    points through the `Viewport` into a `WireOp` (exact: the viewport
//!    is scale + translate) with width = `stroke_width * scale`.
//! 3. Raster: `rasterize_wires` strokes the ops with `vello_cpu` on the CPU
//!    and returns one coverage byte per pixel (row-major, 0 = untouched).
//!
//! `WireStyle::v1()` is max_offset 80, stroke_width 2 (graph units).
//!
//! Raster tests never compare golden pixels. They check that a pixel whose
//! centre is within 0.5 (+1e-9 rounding slack) of a wire's centre line has
//! coverage > 0, and that a pixel whose centre is at least width / 2 + 1.5
//! away has coverage 0.
//!
//! Test-first: written before `WireStyle`, `WireOp`, `wire_paths`,
//! `wire_hit_targets`, `paint_wires` and `rasterize_wires` exist; the first
//! run is expected to fail to compile (unresolved imports). Do not edit
//! this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    hit_targets, hit_test_board, layout_board, layout_node, paint_wires, rasterize_wires,
    wire_hit_targets, wire_paths, BoardStyle, CubicWire, Graph, GraphNode, Hit, KindRegistry,
    KiteError, LinkId, NodeId, NodeKind, PortArity, PortDecl, PortDirection, PortPresence,
    PortType, Position, Viewport, WireOp, WirePath, WireStyle,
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

fn ws(max_offset: f64, stroke_width: f64) -> WireStyle {
    WireStyle::new(max_offset, stroke_width).expect("valid test wire style")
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

/// Test-only kinds (not a product list):
/// * `test.src`: outputs o0, o1 (no inputs).
/// * `test.dst`: inputs i0, i1, output done.
/// * `test.note`: no ports.
fn registry() -> KindRegistry {
    let src = NodeKind::new(
        "test.src",
        1,
        vec![
            decl("o0", PortDirection::Output, PortType::Table),
            decl("o1", PortDirection::Output, PortType::Transcript),
        ],
    )
    .unwrap();
    let dst = NodeKind::new(
        "test.dst",
        1,
        vec![
            decl("i0", PortDirection::Input, PortType::Table),
            decl("i1", PortDirection::Input, PortType::Transcript),
            decl("done", PortDirection::Output, PortType::Result),
        ],
    )
    .unwrap();
    let note = NodeKind::new("test.note", 1, vec![]).unwrap();
    KindRegistry::from_kinds(vec![src, dst, note]).unwrap()
}

fn node(g: &mut Graph, name: &str, kind: &str, x: f64, y: f64) {
    g.add_node(GraphNode::new(id(name), kind, 1, BTreeMap::new(), p(x, y)))
        .unwrap();
}

fn link(g: &mut Graph, from: &str, from_port: &str, to: &str, to_port: &str) -> LinkId {
    g.add_link(&id(from), from_port, &id(to), to_port).unwrap()
}

/// a (src) at (0, 0), b (dst) at (400, 100), c (dst) at (400, 400).
/// Links, in order: a.o0 -> b.i0, a.o1 -> b.i1, a.o0 -> c.i1, b.done -> c.i0
/// (the last one runs backwards, right to left).
fn board() -> (Graph, Vec<LinkId>) {
    let mut g = Graph::new(registry());
    node(&mut g, "a", "test.src", 0.0, 0.0);
    node(&mut g, "b", "test.dst", 400.0, 100.0);
    node(&mut g, "c", "test.dst", 400.0, 400.0);
    let l0 = link(&mut g, "a", "o0", "b", "i0");
    let l1 = link(&mut g, "a", "o1", "b", "i1");
    let l2 = link(&mut g, "a", "o0", "c", "i1");
    let l3 = link(&mut g, "b", "done", "c", "i0");
    (g, vec![l0, l1, l2, l3])
}

/// One straight wire on a 64 x 32 canvas (identity viewport): the output
/// anchor of `s` is at (4, 16) and the input anchor of `d` is at
/// (60, 16 + dy).
fn straight(dy: f64) -> Graph {
    let mut g = Graph::new(registry());
    node(&mut g, "s", "test.src", -156.0, -18.0);
    node(&mut g, "d", "test.dst", 60.0, -18.0 + dy);
    link(&mut g, "s", "o0", "d", "i0");
    g
}

/// Output anchor at (-half, 0), input anchor at (half, 0).
fn wide(half: f64) -> Graph {
    let mut g = Graph::new(registry());
    node(&mut g, "s", "test.src", -half - 160.0, -34.0);
    node(&mut g, "d", "test.dst", half, -34.0);
    link(&mut g, "s", "o0", "d", "i0");
    g
}

fn xy(q: Position) -> (f64, f64) {
    (q.x(), q.y())
}

fn path_points(w: &WirePath) -> [(f64, f64); 4] {
    let c = w.wire();
    [
        xy(c.start()),
        xy(c.ctrl_start()),
        xy(c.ctrl_end()),
        xy(c.end()),
    ]
}

fn op_points(op: &WireOp) -> [(f64, f64); 4] {
    [
        xy(op.start()),
        xy(op.ctrl_start()),
        xy(op.ctrl_end()),
        xy(op.end()),
    ]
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

/// Cubic Bezier at t, evaluated by the test itself.
fn bez(q: &[(f64, f64); 4], t: f64) -> (f64, f64) {
    let u = 1.0 - t;
    let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
    (
        a * q[0].0 + b * q[1].0 + c * q[2].0 + d * q[3].0,
        a * q[0].1 + b * q[1].1 + c * q[2].1 + d * q[3].1,
    )
}

fn seg_dist(px: f64, py: f64, a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    let t = if len2 == 0.0 {
        0.0
    } else {
        (((px - a.0) * dx + (py - a.1) * dy) / len2).clamp(0.0, 1.0)
    };
    (px - (a.0 + t * dx)).hypot(py - (a.1 + t * dy))
}

/// Distance from (px, py) to the op's centre line (dense polyline).
fn dist_to_op(op: &WireOp, px: f64, py: f64) -> f64 {
    let q = op_points(op);
    let n = 400;
    let mut prev = bez(&q, 0.0);
    let mut best = f64::INFINITY;
    for i in 1..=n {
        let cur = bez(&q, i as f64 / n as f64);
        best = best.min(seg_dist(px, py, prev, cur));
        prev = cur;
    }
    best
}

/// Checks the coverage rule for every pixel and returns how many pixels
/// had to be covered (so a test can insist the check was not vacuous).
fn check_coverage(ops: &[WireOp], cov: &[u8], w: u16, h: u16) -> usize {
    assert_eq!(cov.len(), w as usize * h as usize, "one byte per pixel");
    let mut must_cover = 0;
    for y in 0..h as usize {
        for x in 0..w as usize {
            let (cx, cy) = (x as f64 + 0.5, y as f64 + 0.5);
            let c = cov[y * w as usize + x];
            let near = ops.iter().any(|op| dist_to_op(op, cx, cy) <= 0.5 + 1e-9);
            let far = ops
                .iter()
                .all(|op| dist_to_op(op, cx, cy) >= op.width() / 2.0 + 1.5);
            if near {
                must_cover += 1;
                assert!(c > 0, "pixel ({x}, {y}) is on a wire but has coverage 0");
            }
            if far {
                assert_eq!(c, 0, "pixel ({x}, {y}) is far from every wire");
            }
        }
    }
    must_cover
}

// ---------------------------------------------------------------- WireStyle

#[test]
fn wire_style_v1_values_are_pinned() {
    let s = WireStyle::v1();
    assert_eq!(s.max_offset(), 80.0);
    assert_eq!(s.stroke_width(), 2.0);
}

#[test]
fn wire_style_new_keeps_every_field() {
    let s = WireStyle::new(30.0, 3.5).unwrap();
    assert_eq!((s.max_offset(), s.stroke_width()), (30.0, 3.5));
    let t = WireStyle::new(1000.0, 0.25).unwrap();
    assert_eq!((t.max_offset(), t.stroke_width()), (1000.0, 0.25));
    assert_ne!(s, t);
    assert_eq!(s, WireStyle::new(30.0, 3.5).unwrap());
}

#[test]
fn wire_style_rejects_bad_values_naming_the_field() {
    for v in [-1.0, -1e-300, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = expect_err(WireStyle::new(v, 2.0), "invalid_param");
        assert!(e.message().contains("max_offset"), "{}", e.message());
        assert!(e.message().contains(&format!("{v:?}")), "{}", e.message());
    }
    for v in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = expect_err(WireStyle::new(80.0, v), "invalid_param");
        assert!(e.message().contains("stroke_width"), "{}", e.message());
        assert!(e.message().contains(&format!("{v:?}")), "{}", e.message());
    }
}

#[test]
fn zero_and_negative_zero_max_offset_are_accepted() {
    assert_eq!(WireStyle::new(0.0, 2.0).unwrap().max_offset(), 0.0);
    let z = WireStyle::new(-0.0, 2.0).unwrap();
    assert_eq!(z.max_offset(), 0.0);
}

#[test]
fn validation_order_is_max_offset_then_stroke_width() {
    let e = expect_err(WireStyle::new(f64::NAN, 0.0), "invalid_param");
    assert!(e.message().contains("max_offset"), "{}", e.message());
    assert!(!e.message().contains("stroke_width"), "{}", e.message());
}

// ---------------------------------------------------------------- wire_paths

#[test]
fn wire_paths_follow_link_order_and_ids() {
    let (g, ids) = board();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let got: Vec<LinkId> = paths.iter().map(|w| w.link()).collect();
    assert_eq!(got, ids);
    let from_graph: Vec<LinkId> = g.links().iter().map(|l| l.id()).collect();
    assert_eq!(got, from_graph);
}

#[test]
fn wire_ends_are_the_output_and_input_anchors() {
    let (g, _) = board();
    let style = BoardStyle::v1();
    let paths = wire_paths(&g, &style, &WireStyle::v1()).unwrap();
    for (w, l) in paths.iter().zip(g.links()) {
        let from = layout_node(&g, l.from_node(), &style).unwrap();
        let to = layout_node(&g, l.to_node(), &style).unwrap();
        let out = from
            .outputs()
            .iter()
            .find(|a| a.port() == l.from_port())
            .unwrap();
        let inp = to
            .inputs()
            .iter()
            .find(|a| a.port() == l.to_port())
            .unwrap();
        assert_eq!(w.wire().start(), out.position());
        assert_eq!(w.wire().end(), inp.position());
    }
    let ends: Vec<_> = paths
        .iter()
        .map(|w| (xy(w.wire().start()), xy(w.wire().end())))
        .collect();
    assert_eq!(
        ends,
        vec![
            ((160.0, 34.0), (400.0, 134.0)),
            ((160.0, 54.0), (400.0, 154.0)),
            ((160.0, 34.0), (400.0, 454.0)),
            ((560.0, 134.0), (400.0, 434.0)),
        ]
    );
}

#[test]
fn wire_controls_use_the_style_cap() {
    let (g, _) = board();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let ctrls: Vec<_> = paths
        .iter()
        .map(|w| (xy(w.wire().ctrl_start()), xy(w.wire().ctrl_end())))
        .collect();
    assert_eq!(
        ctrls,
        vec![
            ((240.0, 34.0), (320.0, 134.0)),
            ((240.0, 54.0), (320.0, 154.0)),
            ((240.0, 34.0), (320.0, 454.0)),
            ((640.0, 134.0), (320.0, 434.0)),
        ]
    );
}

#[test]
fn wire_paths_equal_cubic_wire_new_with_the_style_cap() {
    let (g, _) = board();
    for cap in [0.0, 30.0, 80.0, 1000.0] {
        let paths = wire_paths(&g, &BoardStyle::v1(), &ws(cap, 2.0)).unwrap();
        for w in &paths {
            let c = w.wire();
            assert_eq!(c, CubicWire::new(c.start(), c.end(), cap).unwrap());
        }
    }
}

#[test]
fn the_cap_is_whatever_the_style_says() {
    let (g, _) = board();
    let offset_of_first = |cap: f64| {
        let paths = wire_paths(&g, &BoardStyle::v1(), &ws(cap, 2.0)).unwrap();
        paths[0].wire().ctrl_start().x() - paths[0].wire().start().x()
    };
    assert_eq!(offset_of_first(30.0), 30.0);
    assert_eq!(offset_of_first(80.0), 80.0);
    assert_eq!(offset_of_first(1000.0), 120.0);
    assert_eq!(offset_of_first(0.0), 0.0);
    // stroke width does not move the curve
    let a = wire_paths(&g, &BoardStyle::v1(), &ws(80.0, 2.0)).unwrap();
    let b = wire_paths(&g, &BoardStyle::v1(), &ws(80.0, 9.0)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn wire_paths_follow_the_board_style() {
    let (g, _) = board();
    let style = BoardStyle::new(100.0, 10.0, 30.0, 0.0, 4.0).unwrap();
    let paths = wire_paths(&g, &style, &WireStyle::v1()).unwrap();
    assert_eq!(path_points(&paths[0])[0], (100.0, 25.0));
    assert_eq!(path_points(&paths[0])[3], (400.0, 125.0));
    assert_eq!(path_points(&paths[1])[0], (100.0, 55.0));
    assert_eq!(path_points(&paths[3])[0], (500.0, 125.0));
    let v1 = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_ne!(paths, v1);
}

#[test]
fn moving_a_node_moves_its_wires_only() {
    let (g, ids) = board();
    let before = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let mut h = Graph::new(registry());
    node(&mut h, "a", "test.src", 0.0, 0.0);
    node(&mut h, "b", "test.dst", 400.0, 100.0);
    node(&mut h, "c", "test.dst", 300.0, 420.0);
    link(&mut h, "a", "o0", "b", "i0");
    link(&mut h, "a", "o1", "b", "i1");
    link(&mut h, "a", "o0", "c", "i1");
    link(&mut h, "b", "done", "c", "i0");
    let after = wire_paths(&h, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_eq!(after.iter().map(|w| w.link()).collect::<Vec<_>>(), ids);
    assert_eq!(before[0], after[0]);
    assert_eq!(before[1], after[1]);
    assert_ne!(before[2], after[2]);
    assert_ne!(before[3], after[3]);
    assert_eq!(path_points(&after[2])[3], (300.0, 474.0));
    assert_eq!(path_points(&after[3])[3], (300.0, 454.0));
}

#[test]
fn removing_a_link_removes_its_wire() {
    let (mut g, ids) = board();
    g.remove_link(ids[1]).unwrap();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let got: Vec<LinkId> = paths.iter().map(|w| w.link()).collect();
    assert_eq!(got, vec![ids[0], ids[2], ids[3]]);
    g.remove_node(&id("c")).unwrap();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_eq!(
        paths.iter().map(|w| w.link()).collect::<Vec<_>>(),
        vec![ids[0]]
    );
}

#[test]
fn no_links_means_no_wires() {
    let mut g = Graph::new(registry());
    node(&mut g, "a", "test.src", 0.0, 0.0);
    node(&mut g, "b", "test.dst", 400.0, 100.0);
    assert!(wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1())
        .unwrap()
        .is_empty());
    let ops = paint_wires(&g, &vp(0.0, 0.0, 2.0), &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert!(ops.is_empty());
    assert_eq!(rasterize_wires(&ops, 3, 2).unwrap(), vec![0u8; 6]);
    let empty = Graph::new(registry());
    assert!(wire_paths(&empty, &BoardStyle::v1(), &WireStyle::v1())
        .unwrap()
        .is_empty());
}

#[test]
fn a_node_layout_error_is_returned_even_without_links() {
    let mut g = Graph::new(registry());
    node(&mut g, "a", "test.src", 0.0, 0.0);
    node(&mut g, "n", "test.note", f64::MAX, 0.0);
    let huge = BoardStyle::new(f64::MAX, 24.0, 20.0, 8.0, 5.0).unwrap();
    expect_err(wire_paths(&g, &huge, &WireStyle::v1()), "invalid_position");
    expect_err(
        paint_wires(&g, &Viewport::identity(), &huge, &WireStyle::v1()),
        "invalid_position",
    );
    // the same board with the v1 style lays out fine
    assert!(wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1())
        .unwrap()
        .is_empty());
}

#[test]
fn wire_geometry_overflow_is_an_error_not_skipped() {
    let mut g = Graph::new(registry());
    node(&mut g, "s", "test.src", f64::MAX, 0.0);
    node(&mut g, "d", "test.dst", -f64::MAX, 0.0);
    node(&mut g, "a", "test.src", 0.0, 0.0);
    node(&mut g, "b", "test.dst", 400.0, 0.0);
    link(&mut g, "a", "o0", "b", "i0");
    link(&mut g, "s", "o0", "d", "i0");
    // cap MAX: offset = min(inf, MAX) = MAX, so ctrl_start.x = MAX + MAX
    expect_err(
        wire_paths(&g, &BoardStyle::v1(), &ws(f64::MAX, 2.0)),
        "invalid_position",
    );
    expect_err(
        paint_wires(
            &g,
            &Viewport::identity(),
            &BoardStyle::v1(),
            &ws(f64::MAX, 2.0),
        ),
        "invalid_position",
    );
    // with the v1 cap both wires are finite
    assert_eq!(
        wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1())
            .unwrap()
            .len(),
        2
    );
}

// ---------------------------------------------------------------- hit-test

#[test]
fn wire_hit_targets_list_the_topmost_wire_first() {
    let (g, ids) = board();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let hits = wire_hit_targets(&paths);
    let got: Vec<LinkId> = hits.iter().map(|w| w.link()).collect();
    assert_eq!(got, vec![ids[3], ids[2], ids[1], ids[0]]);
    assert_eq!(hits[0], paths[3]);
    assert!(wire_hit_targets(&[]).is_empty());
}

#[test]
fn the_last_painted_of_two_identical_wires_wins_the_hit() {
    let mut g = Graph::new(registry());
    node(&mut g, "a", "test.src", 0.0, 0.0);
    node(&mut g, "b", "test.dst", 400.0, 100.0);
    let first = link(&mut g, "a", "o0", "b", "i0");
    let second = link(&mut g, "a", "o0", "b", "i0");
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_eq!(paths[0].wire(), paths[1].wire());
    let hit = |wires: &[WirePath]| {
        hit_test_board(
            &Viewport::identity(),
            280.0,
            84.0,
            &[],
            wires,
            &[],
            0.0,
            1.0,
            64,
        )
        .unwrap()
    };
    assert_eq!(hit(&wire_hit_targets(&paths)), Hit::Wire { link: second });
    assert_eq!(hit(&paths), Hit::Wire { link: first });
}

#[test]
fn painted_wires_are_hit_where_they_are_painted() {
    let (g, ids) = board();
    let style = BoardStyle::v1();
    let layouts = layout_board(&g, &style).unwrap();
    let (ports, rects) = hit_targets(&layouts);
    let paths = wire_paths(&g, &style, &WireStyle::v1()).unwrap();
    let wires = wire_hit_targets(&paths);
    for view in [
        Viewport::identity(),
        vp(10.0, -20.0, 2.0),
        vp(-50.0, 30.0, 0.5),
    ] {
        let ops = paint_wires(&g, &view, &style, &WireStyle::v1()).unwrap();
        for (i, op) in ops.iter().enumerate().take(3) {
            let (x, y) = bez(&op_points(op), 0.5);
            let hit = hit_test_board(&view, x, y, &ports, &wires, &rects, 5.0, 1.0, 64).unwrap();
            assert_eq!(hit, Hit::Wire { link: ids[i] }, "link {i}");
        }
        // view (280, 84) at identity is the middle of link 0
        let (x, y) = bez(&op_points(&ops[0]), 0.5);
        if view == Viewport::identity() {
            assert_eq!((x, y), (280.0, 84.0));
        }
    }
}

// ---------------------------------------------------------------- paint_wires

#[test]
fn paint_wires_maps_every_point_through_the_viewport() {
    let (g, ids) = board();
    let view = vp(10.0, -20.0, 2.0);
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let ops = paint_wires(&g, &view, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_eq!(ops.len(), paths.len());
    for (op, w) in ops.iter().zip(&paths) {
        let c = w.wire();
        assert_eq!(op.link(), w.link());
        assert_eq!(op.start(), view.to_view(c.start()).unwrap());
        assert_eq!(op.ctrl_start(), view.to_view(c.ctrl_start()).unwrap());
        assert_eq!(op.ctrl_end(), view.to_view(c.ctrl_end()).unwrap());
        assert_eq!(op.end(), view.to_view(c.end()).unwrap());
    }
    assert_eq!(
        op_points(&ops[0]),
        [
            (300.0, 108.0),
            (460.0, 108.0),
            (620.0, 308.0),
            (780.0, 308.0)
        ]
    );
    assert_eq!(
        op_points(&ops[3]),
        [
            (1100.0, 308.0),
            (1260.0, 308.0),
            (620.0, 908.0),
            (780.0, 908.0)
        ]
    );
    assert_eq!(
        ops.iter().map(|o| o.link()).collect::<Vec<_>>(),
        ids,
        "graph link order"
    );
}

#[test]
fn identity_paint_equals_the_graph_space_paths() {
    let (g, _) = board();
    let paths = wire_paths(&g, &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    let ops = paint_wires(
        &g,
        &Viewport::identity(),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    for (op, w) in ops.iter().zip(&paths) {
        assert_eq!(op_points(op), path_points(w));
        assert_eq!(op.width(), 2.0);
    }
}

#[test]
fn painted_width_scales_with_zoom() {
    let (g, _) = board();
    let width_at = |scale: f64, style: WireStyle| {
        let ops = paint_wires(&g, &vp(0.0, 0.0, scale), &BoardStyle::v1(), &style).unwrap();
        assert!(ops.iter().all(|o| o.width() == ops[0].width()));
        ops[0].width()
    };
    assert_eq!(width_at(0.5, WireStyle::v1()), 1.0);
    assert_eq!(width_at(1.0, WireStyle::v1()), 2.0);
    assert_eq!(width_at(4.0, WireStyle::v1()), 8.0);
    assert_eq!(width_at(1.0, ws(80.0, 3.5)), 3.5);
    assert_eq!(width_at(2.0, ws(80.0, 3.5)), 7.0);
}

#[test]
fn painted_width_must_stay_finite_and_positive() {
    // both anchors at graph (0, 0): every point maps to view (0, 0) even at scale MAX
    let mut g = Graph::new(registry());
    node(&mut g, "s", "test.src", -160.0, -34.0);
    node(&mut g, "d", "test.dst", 0.0, -34.0);
    link(&mut g, "s", "o0", "d", "i0");
    let ok = paint_wires(
        &g,
        &vp(0.0, 0.0, 1e300),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    assert_eq!(ok[0].width(), 2e300);
    let e = expect_err(
        paint_wires(
            &g,
            &vp(0.0, 0.0, f64::MAX),
            &BoardStyle::v1(),
            &WireStyle::v1(),
        ),
        "invalid_param",
    );
    assert!(e.message().contains("width"), "{}", e.message());
    // 1e-200 * 1e-200 underflows to 0.0: a zero-width stroke is an error, not an invisible wire
    let e = expect_err(
        paint_wires(
            &g,
            &vp(0.0, 0.0, 1e-200),
            &BoardStyle::v1(),
            &ws(80.0, 1e-200),
        ),
        "invalid_param",
    );
    assert!(e.message().contains("width"), "{}", e.message());
    let tiny = paint_wires(
        &g,
        &vp(0.0, 0.0, 1e-150),
        &BoardStyle::v1(),
        &ws(80.0, 1e-150),
    )
    .unwrap();
    assert!(tiny[0].width() > 0.0);
}

#[test]
fn view_overflow_is_invalid_position_not_skipped() {
    let (g, _) = board();
    expect_err(
        paint_wires(
            &g,
            &vp(0.0, 0.0, 1e307),
            &BoardStyle::v1(),
            &WireStyle::v1(),
        ),
        "invalid_position",
    );
    // only the last link overflows: still an error, not a shorter list
    let mut h = Graph::new(registry());
    node(&mut h, "a", "test.src", 0.0, 0.0);
    node(&mut h, "b", "test.dst", 400.0, 0.0);
    node(&mut h, "s", "test.src", 1e300, 0.0);
    node(&mut h, "d", "test.dst", 1e300, 50.0);
    link(&mut h, "a", "o0", "b", "i0");
    link(&mut h, "s", "o0", "d", "i0");
    expect_err(
        paint_wires(&h, &vp(0.0, 0.0, 1e10), &BoardStyle::v1(), &WireStyle::v1()),
        "invalid_position",
    );
    assert_eq!(
        paint_wires(&h, &vp(0.0, 0.0, 1.0), &BoardStyle::v1(), &WireStyle::v1())
            .unwrap()
            .len(),
        2
    );
}

// ---------------------------------------------------------------- rasterize_wires

#[test]
fn rasterize_rejects_an_empty_canvas() {
    let ops = paint_wires(
        &straight(0.0),
        &Viewport::identity(),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    let e = expect_err(rasterize_wires(&ops, 0, 32), "invalid_param");
    assert!(e.message().contains("width"), "{}", e.message());
    let e = expect_err(rasterize_wires(&ops, 64, 0), "invalid_param");
    assert!(e.message().contains("height"), "{}", e.message());
    expect_err(rasterize_wires(&[], 0, 0), "invalid_param");
}

#[test]
fn rasterize_returns_one_byte_per_pixel_row_major() {
    let ops = paint_wires(
        &straight(0.0),
        &Viewport::identity(),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    let wide_canvas = rasterize_wires(&ops, 64, 32).unwrap();
    assert_eq!(wide_canvas.len(), 64 * 32);
    // row 16 (y in [16, 17)) is inside the 2-wide stroke at y = 16; column 16 is not a line
    assert!(wide_canvas[16 * 64 + 30] > 0);
    assert!(wide_canvas[16 * 64 + 10] > 0);
    assert_eq!(wide_canvas[30 * 64 + 16], 0);
    assert_eq!(wide_canvas[10 * 64 + 16], 0);
    let tall_canvas = rasterize_wires(&ops, 32, 64).unwrap();
    assert_eq!(tall_canvas.len(), 32 * 64);
    assert_ne!(wide_canvas, tall_canvas);
    assert!(rasterize_wires(&[], 5, 7).unwrap().iter().all(|&c| c == 0));
    assert_eq!(rasterize_wires(&[], 5, 7).unwrap().len(), 35);
}

#[test]
fn a_straight_wire_covers_its_line_and_nothing_far_away() {
    let ops = paint_wires(
        &straight(0.0),
        &Viewport::identity(),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    assert_eq!(op_points(&ops[0])[0], (4.0, 16.0));
    assert_eq!(op_points(&ops[0])[3], (60.0, 16.0));
    let cov = rasterize_wires(&ops, 64, 32).unwrap();
    assert!(check_coverage(&ops, &cov, 64, 32) >= 100);
    // the stroke is centred on y = 16 and 2 wide: rows 15 and 16 are inside it
    for x in 8..56 {
        assert!(
            cov[15 * 64 + x] >= 200,
            "row 15, x {x}: {}",
            cov[15 * 64 + x]
        );
        assert!(
            cov[16 * 64 + x] >= 200,
            "row 16, x {x}: {}",
            cov[16 * 64 + x]
        );
        assert_eq!(cov[13 * 64 + x], 0);
        assert_eq!(cov[18 * 64 + x], 0);
    }
}

#[test]
fn bent_wires_are_painted_along_their_curves() {
    let (g, _) = board();
    // scale 1/8 fits the board in 96 x 64; stroke 16 graph units = 2 px
    let ops = paint_wires(&g, &vp(0.0, 0.0, 0.125), &BoardStyle::v1(), &ws(80.0, 16.0)).unwrap();
    assert_eq!(ops.len(), 4);
    assert!(ops.iter().all(|o| o.width() == 2.0));
    let cov = rasterize_wires(&ops, 96, 64).unwrap();
    assert!(check_coverage(&ops, &cov, 96, 64) >= 150);
    // each wire on its own is painted too (no op is dropped)
    for op in &ops {
        let one = rasterize_wires(std::slice::from_ref(op), 96, 64).unwrap();
        assert!(check_coverage(std::slice::from_ref(op), &one, 96, 64) >= 20);
    }
    // the backwards wire bulges right of both of its ends near its start
    let back = rasterize_wires(&ops[3..], 96, 64).unwrap();
    let (bx, by) = bez(&op_points(&ops[3]), 0.1);
    assert!(bx > 70.0);
    assert!(back[by as usize * 96 + bx as usize] > 0);
}

#[test]
fn a_wider_stroke_covers_more() {
    let g = straight(0.0);
    let thin = paint_wires(&g, &Viewport::identity(), &BoardStyle::v1(), &ws(80.0, 2.0)).unwrap();
    let thick = paint_wires(&g, &Viewport::identity(), &BoardStyle::v1(), &ws(80.0, 8.0)).unwrap();
    let a = rasterize_wires(&thin, 64, 32).unwrap();
    let b = rasterize_wires(&thick, 64, 32).unwrap();
    check_coverage(&thin, &a, 64, 32);
    check_coverage(&thick, &b, 64, 32);
    // pixel centre (30.5, 19.5) is 3.5 from the line: inside width 8, outside width 2
    assert_eq!(a[19 * 64 + 30], 0);
    assert!(b[19 * 64 + 30] > 0);
    let count = |c: &[u8]| c.iter().filter(|&&v| v > 0).count();
    assert!(count(&b) > count(&a));
    // zooming in widens the stroke the same way
    let zoomed = paint_wires(&g, &vp(0.0, 12.0, 4.0), &BoardStyle::v1(), &WireStyle::v1()).unwrap();
    assert_eq!(zoomed[0].width(), 8.0);
}

#[test]
fn different_wires_give_different_coverage_and_same_wires_the_same() {
    let id_view = Viewport::identity();
    let a = paint_wires(
        &straight(0.0),
        &id_view,
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    let b = paint_wires(
        &straight(8.0),
        &id_view,
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    let ra = rasterize_wires(&a, 64, 32).unwrap();
    let rb = rasterize_wires(&b, 64, 32).unwrap();
    assert_ne!(ra, rb);
    check_coverage(&b, &rb, 64, 32);
    assert_eq!(ra, rasterize_wires(&a, 64, 32).unwrap());
    let a2 = paint_wires(
        &straight(0.0),
        &id_view,
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    assert_eq!(ra, rasterize_wires(&a2, 64, 32).unwrap());
    // a different cap bends the dy = 8 wire differently
    let c = paint_wires(&straight(8.0), &id_view, &BoardStyle::v1(), &ws(0.0, 2.0)).unwrap();
    assert_ne!(rb, rasterize_wires(&c, 64, 32).unwrap());
}

#[test]
fn a_wire_outside_the_canvas_paints_nothing_but_is_not_an_error() {
    let g = straight(0.0);
    let ops = paint_wires(
        &g,
        &vp(1000.0, 1000.0, 1.0),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    assert_eq!(ops.len(), 1);
    let cov = rasterize_wires(&ops, 64, 32).unwrap();
    assert_eq!(cov, vec![0u8; 64 * 32]);
}

#[test]
fn large_coordinates_inside_the_f32_range_still_paint() {
    // anchors at graph (-1024, 0) and (1024, 0); scale 2^90 puts them at
    // view x = -/+ 2^100 (about 1.27e30); stroke 2^-89 graph units = 2 px
    let g = wide(1024.0);
    let scale = 2f64.powi(90);
    let style = ws(80.0, 2f64.powi(-89));
    let ops = paint_wires(&g, &vp(0.0, 0.0, scale), &BoardStyle::v1(), &style).unwrap();
    assert_eq!(ops[0].width(), 2.0);
    assert_eq!(ops[0].start().x(), -(2f64.powi(100)));
    let cov = rasterize_wires(&ops, 64, 8).unwrap();
    for x in 0..64 {
        assert!(cov[x] > 0, "row 0, x {x}");
        for y in 3..8 {
            assert_eq!(cov[y * 64 + x], 0, "({x}, {y})");
        }
    }
}

#[test]
fn coordinates_or_width_beyond_f32_are_invalid_param_not_dropped() {
    // view x = -/+ 2^140 (about 1.4e42 > f32::MAX); width 2^41 is fine
    let g = wide(1024.0);
    let style = ws(80.0, 2f64.powi(-89));
    let ops = paint_wires(&g, &vp(0.0, 0.0, 2f64.powi(130)), &BoardStyle::v1(), &style).unwrap();
    assert_eq!(ops[0].width(), 2f64.powi(41));
    let e = expect_err(rasterize_wires(&ops, 64, 8), "invalid_param");
    assert!(e.message().contains("f32"), "{}", e.message());

    // a 1e39-wide stroke on a small wire
    let thick = paint_wires(
        &straight(0.0),
        &Viewport::identity(),
        &BoardStyle::v1(),
        &ws(80.0, 1e39),
    )
    .unwrap();
    let e = expect_err(rasterize_wires(&thick, 64, 32), "invalid_param");
    assert!(e.message().contains("f32"), "{}", e.message());
    assert!(e.message().contains("width"), "{}", e.message());

    // one bad op among good ones still fails the whole call
    let good = paint_wires(
        &straight(0.0),
        &Viewport::identity(),
        &BoardStyle::v1(),
        &WireStyle::v1(),
    )
    .unwrap();
    let mixed = [good[0], ops[0]];
    expect_err(rasterize_wires(&mixed, 64, 32), "invalid_param");
    assert!(rasterize_wires(&good, 64, 32).is_ok());
}

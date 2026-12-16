//! Canvas component 6 — board hit-test (prompt 022, fail-first).
//!
//! `hit_test_board` answers "what is under the pointer on the analysis
//! board?" and returns the existing `Hit` enum, extended with four board
//! variants:
//!
//!     Hit::Port { node, port }   // a port anchor
//!     Hit::Wire { link }         // a wire
//!     Hit::Node { node }         // a node body
//!     Hit::Board                 // empty canvas (never Hit::None)
//!
//! Layers are strict: every port is tried before any wire, every wire
//! before any node, and if nothing hits the answer is `Hit::Board` (the
//! board has no edge). Inside a layer the caller's slice order decides:
//! the first match wins.
//!
//! The function does not take a `Graph`. The caller passes port anchors,
//! wires and node rectangles in graph space, plus a `Viewport`. The pointer
//! `(x, y)` is in view space, like the archive `hit_test`. Geometry is
//! mapped with `Viewport::to_view` and compared in view space:
//!
//! * port: Euclidean distance to the anchor's view point <= `port_radius`;
//! * wire: the `CubicWire` is sampled at `point_at(i / wire_segments)` for
//!   i in 0..=wire_segments, each sample is mapped to view space, and the
//!   distance to the nearest point on any straight segment (clamped to the
//!   segment) must be <= `wire_threshold`;
//! * node: the graph-space box [x, x + width] x [y, y + height] is mapped
//!   corner by corner and tested inclusively in view space.
//!
//! `port_radius` and `wire_threshold` are view units (a port stays the same
//! size on screen at any zoom); node width and height are graph units.
//! Both must be finite and >= 0 (IEEE `-0.0` counts as 0). Every
//! comparison is inclusive. Errors from `to_view` or from building a corner
//! are returned, never skipped.
//!
//! Every value below is exact in f64, so the tests compare with `==`.
//!
//! Test-first: written before the board `Hit` variants and
//! `hit_test_board` exist in `s3a-pack-kite`; the first run is expected to
//! fail to compile (unresolved imports / no such variants). Do not edit
//! this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    hit_test_board, CubicWire, Graph, GraphNode, Hit, KindRegistry, KiteError, LinkId, NodeId,
    NodeKind, NodeRect, PortAnchor, PortArity, PortDecl, PortDirection, PortPresence, PortType,
    Position, Viewport, WirePath,
};

// ---------------------------------------------------------------- helpers

const R: f64 = 5.0; // default port radius, view units
const TH: f64 = 3.0; // default wire threshold, view units
const SEG: u32 = 16; // default wire segments

fn p(x: f64, y: f64) -> Position {
    Position::new(x, y).expect("finite test point")
}

fn id(s: &str) -> NodeId {
    NodeId::new(s).expect("non-empty test id")
}

fn vp(ox: f64, oy: f64, scale: f64) -> Viewport {
    Viewport::new(p(ox, oy), scale).expect("valid test viewport")
}

fn anchor(node: &str, port: &str, x: f64, y: f64) -> PortAnchor {
    PortAnchor::new(id(node), port, p(x, y))
}

fn rect(node: &str, x: f64, y: f64, w: f64, h: f64) -> NodeRect {
    NodeRect::new(id(node), p(x, y), w, h).expect("valid test rect")
}

fn cubic(x0: f64, y0: f64, x1: f64, y1: f64, cap: f64) -> CubicWire {
    CubicWire::new(p(x0, y0), p(x1, y1), cap).expect("valid test wire")
}

fn path(link: LinkId, x0: f64, y0: f64, x1: f64, y1: f64, cap: f64) -> WirePath {
    WirePath::new(link, cubic(x0, y0, x1, y1, cap))
}

fn decl(name: &str, direction: PortDirection) -> PortDecl {
    PortDecl {
        name: name.to_string(),
        direction,
        port_type: PortType::Table,
        arity: PortArity::Multiple,
        presence: PortPresence::Optional,
    }
}

/// A tiny graph used only to mint real `LinkId`s (there is no public
/// `LinkId` constructor). `hit_test_board` never sees it.
fn graph_with_links() -> (Graph, Vec<LinkId>) {
    let kind = NodeKind::new(
        "test.box",
        1,
        vec![
            decl("in", PortDirection::Input),
            decl("out", PortDirection::Output),
        ],
    )
    .unwrap();
    let mut g = Graph::new(KindRegistry::from_kinds(vec![kind]).unwrap());
    for (n, x) in [("n1", 0.0), ("n2", 100.0), ("n3", 200.0)] {
        g.add_node(GraphNode::new(
            id(n),
            "test.box",
            1,
            BTreeMap::new(),
            p(x, 0.0),
        ))
        .unwrap();
    }
    let l1 = g.add_link(&id("n1"), "out", &id("n2"), "in").unwrap();
    let l2 = g.add_link(&id("n1"), "out", &id("n3"), "in").unwrap();
    let l3 = g.add_link(&id("n2"), "out", &id("n3"), "in").unwrap();
    (g, vec![l1, l2, l3])
}

fn links() -> Vec<LinkId> {
    graph_with_links().1
}

#[allow(clippy::too_many_arguments)]
fn hit_with(
    v: &Viewport,
    x: f64,
    y: f64,
    ports: &[PortAnchor],
    wires: &[WirePath],
    nodes: &[NodeRect],
    r: f64,
    th: f64,
    seg: u32,
) -> Hit {
    hit_test_board(v, x, y, ports, wires, nodes, r, th, seg).expect("valid hit test")
}

/// Identity viewport, default radius, threshold and segments.
fn hit(x: f64, y: f64, ports: &[PortAnchor], wires: &[WirePath], nodes: &[NodeRect]) -> Hit {
    hit_with(&Viewport::identity(), x, y, ports, wires, nodes, R, TH, SEG)
}

fn port_hit(node: &str, port: &str) -> Hit {
    Hit::Port {
        node: id(node),
        port: port.to_string(),
    }
}

fn node_hit(node: &str) -> Hit {
    Hit::Node { node: id(node) }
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

fn assert_eq_trait<T: Eq>() {}

// ------------------------------------------------- Hit enum (existing + new)

#[test]
fn existing_hit_variants_still_construct_and_compare() {
    assert_eq_trait::<Hit>();
    assert_eq!(Hit::Continue, Hit::Continue);
    assert_eq!(Hit::Floor(3), Hit::Floor(3));
    assert_ne!(Hit::Floor(3), Hit::Floor(4));
    assert_eq!(
        Hit::Select {
            paper_id: "p1".to_string()
        },
        Hit::Select {
            paper_id: "p1".to_string()
        }
    );
    assert_ne!(
        Hit::Link {
            href: "a.md".to_string()
        },
        Hit::Link {
            href: "b.md".to_string()
        }
    );
    assert_eq!(Hit::None, Hit::None);
    assert_ne!(Hit::None, Hit::Continue);
}

#[test]
fn board_hit_variants_compare_by_their_fields() {
    let l = links();
    assert_eq!(port_hit("n1", "out"), port_hit("n1", "out"));
    assert_ne!(port_hit("n1", "out"), port_hit("n1", "in"));
    assert_ne!(port_hit("n1", "out"), port_hit("n2", "out"));
    assert_eq!(Hit::Wire { link: l[0] }, Hit::Wire { link: l[0] });
    assert_ne!(Hit::Wire { link: l[0] }, Hit::Wire { link: l[1] });
    assert_eq!(node_hit("n1"), node_hit("n1"));
    assert_ne!(node_hit("n1"), node_hit("n2"));
    assert_eq!(Hit::Board, Hit::Board);
    assert_ne!(Hit::Board, Hit::None);
    assert_ne!(node_hit("n1"), port_hit("n1", "out"));
}

// ------------------------------------------------------- input value types

#[test]
fn readers_return_what_was_given() {
    let a = anchor("n1", "out", 1.5, -2.25);
    assert_eq!(a.node(), &id("n1"));
    assert_eq!(a.port(), "out");
    assert_eq!(a.position(), p(1.5, -2.25));

    let r = rect("n2", 10.0, 20.0, 30.0, 40.0);
    assert_eq!(r.id(), &id("n2"));
    assert_eq!(r.origin(), p(10.0, 20.0));
    assert_eq!(r.width(), 30.0);
    assert_eq!(r.height(), 40.0);

    let l = links();
    let w = cubic(0.0, 0.0, 100.0, 40.0, 50.0);
    let wp = WirePath::new(l[1], w);
    assert_eq!(wp.link(), l[1]);
    assert_eq!(wp.wire(), w);
}

#[test]
fn node_rect_rejects_bad_sizes() {
    for bad in [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = expect_err(
            NodeRect::new(id("n1"), p(0.0, 0.0), bad, 10.0),
            "invalid_param",
        );
        assert!(e.message().contains("width"), "message: {}", e.message());
        assert!(
            e.message().contains(&format!("{bad:?}")),
            "message should show {bad:?}: {}",
            e.message()
        );
        let e = expect_err(
            NodeRect::new(id("n1"), p(0.0, 0.0), 10.0, bad),
            "invalid_param",
        );
        assert!(e.message().contains("height"), "message: {}", e.message());
        assert!(
            e.message().contains(&format!("{bad:?}")),
            "message should show {bad:?}: {}",
            e.message()
        );
    }
}

#[test]
fn node_rect_accepts_any_finite_positive_size() {
    for ok in [f64::MIN_POSITIVE, 0.5, 1.0, 1e300, f64::MAX] {
        let r = NodeRect::new(id("n1"), p(0.0, 0.0), ok, ok).expect("finite > 0 size");
        assert_eq!((r.width(), r.height()), (ok, ok));
    }
}

// ------------------------------------------------------------- board layer

#[test]
fn empty_slices_return_board_not_none() {
    assert_eq!(hit(0.0, 0.0, &[], &[], &[]), Hit::Board);
    assert_eq!(hit(-1e6, 1e6, &[], &[], &[]), Hit::Board);
}

#[test]
fn a_miss_on_every_layer_returns_board() {
    let l = links();
    let ports = [anchor("n1", "out", 0.0, 0.0)];
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let nodes = [rect("n2", 200.0, 200.0, 10.0, 10.0)];
    assert_eq!(hit(50.0, 50.0, &ports, &wires, &nodes), Hit::Board);
}

// -------------------------------------------------------------- port layer

#[test]
fn port_hit_is_euclidean_and_inclusive() {
    let ports = [anchor("n1", "out", 0.0, 0.0)];
    // 3-4-5: exactly on the radius hits.
    assert_eq!(hit(3.0, 4.0, &ports, &[], &[]), port_hit("n1", "out"));
    assert_eq!(hit(-5.0, 0.0, &ports, &[], &[]), port_hit("n1", "out"));
    assert_eq!(hit(0.0, 5.0, &ports, &[], &[]), port_hit("n1", "out"));
    // Just outside.
    assert_eq!(hit(5.5, 0.0, &ports, &[], &[]), Hit::Board);
    // (4, 4) is 5.66 away: inside a 5x5 square, outside the circle.
    assert_eq!(hit(4.0, 4.0, &ports, &[], &[]), Hit::Board);
    // Radius 4.5 no longer reaches (3, 4).
    let v = Viewport::identity();
    assert_eq!(
        hit_with(&v, 3.0, 4.0, &ports, &[], &[], 4.5, TH, SEG),
        Hit::Board
    );
}

#[test]
fn port_radius_zero_hits_only_the_exact_point() {
    let v = Viewport::identity();
    let ports = [anchor("n1", "out", 7.0, -3.0)];
    for zero in [0.0, -0.0] {
        assert_eq!(
            hit_with(&v, 7.0, -3.0, &ports, &[], &[], zero, TH, SEG),
            port_hit("n1", "out")
        );
        assert_eq!(
            hit_with(&v, 7.5, -3.0, &ports, &[], &[], zero, TH, SEG),
            Hit::Board
        );
    }
}

#[test]
fn port_radius_is_in_view_units() {
    // Zoomed in x2: graph (10, 10) is view (20, 20).
    let zin = vp(0.0, 0.0, 2.0);
    let ports = [anchor("n1", "out", 10.0, 10.0)];
    // View (23, 24) is 5 view units away: hit.
    assert_eq!(
        hit_with(&zin, 23.0, 24.0, &ports, &[], &[], R, TH, SEG),
        port_hit("n1", "out")
    );
    // View (26, 28) is 10 view units (5 graph units) away: miss.
    assert_eq!(
        hit_with(&zin, 26.0, 28.0, &ports, &[], &[], R, TH, SEG),
        Hit::Board
    );

    // Zoomed out x0.5: graph (10, 10) is view (5, 5). Still a 5-unit
    // target on screen, although that is 10 graph units.
    let zout = vp(0.0, 0.0, 0.5);
    assert_eq!(
        hit_with(&zout, 8.0, 9.0, &ports, &[], &[], R, TH, SEG),
        port_hit("n1", "out")
    );
    assert_eq!(
        hit_with(&zout, 11.0, 13.0, &ports, &[], &[], R, TH, SEG),
        Hit::Board
    );
}

#[test]
fn port_position_is_mapped_through_the_viewport_origin() {
    // Origin (5, 5), scale 2: graph (10, 10) is view (10, 10).
    let v = vp(5.0, 5.0, 2.0);
    let ports = [anchor("n1", "out", 10.0, 10.0)];
    assert_eq!(
        hit_with(&v, 10.0, 10.0, &ports, &[], &[], 0.0, TH, SEG),
        port_hit("n1", "out")
    );
    assert_eq!(
        hit_with(&v, 13.0, 14.0, &ports, &[], &[], R, TH, SEG),
        port_hit("n1", "out")
    );
    assert_eq!(
        hit_with(&v, 20.0, 20.0, &ports, &[], &[], R, TH, SEG),
        Hit::Board
    );
}

#[test]
fn first_port_in_slice_order_wins() {
    let ports = [
        anchor("n9", "far", 500.0, 500.0),
        anchor("n1", "out", 0.0, 0.0),
        anchor("n2", "in", 1.0, 0.0), // closer to the pointer, but later
    ];
    assert_eq!(hit(1.0, 0.0, &ports, &[], &[]), port_hit("n1", "out"));
    let swapped = [ports[2].clone(), ports[1].clone()];
    assert_eq!(hit(1.0, 0.0, &swapped, &[], &[]), port_hit("n2", "in"));
}

#[test]
fn port_beats_wire_and_node_even_when_they_are_closer() {
    let l = links();
    let ports = [anchor("n1", "out", 0.0, 0.0)];
    // Pointer (3, 4) is 5 from the port but exactly on the wire and
    // inside the node.
    let wires = [path(l[0], -50.0, 4.0, 50.0, 4.0, 0.0)];
    let nodes = [rect("n2", -10.0, -10.0, 20.0, 20.0)];
    assert_eq!(hit(3.0, 4.0, &ports, &wires, &nodes), port_hit("n1", "out"));
    assert_eq!(hit(3.0, 4.0, &ports, &[], &nodes), port_hit("n1", "out"));
    assert_eq!(hit(3.0, 4.0, &ports, &wires, &[]), port_hit("n1", "out"));
}

// -------------------------------------------------------------- wire layer

#[test]
fn straight_wire_hits_on_and_near_the_line() {
    let l = links();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let w = Hit::Wire { link: l[0] };
    assert_eq!(hit(50.0, 0.0, &[], &wires, &[]), w);
    assert_eq!(hit(50.0, 3.0, &[], &wires, &[]), w); // exactly the threshold
    assert_eq!(hit(50.0, -3.0, &[], &wires, &[]), w);
    assert_eq!(hit(50.0, 3.5, &[], &wires, &[]), Hit::Board);
    assert_eq!(hit(50.0, -3.5, &[], &wires, &[]), Hit::Board);
}

#[test]
fn wire_distance_is_clamped_to_the_segment_ends() {
    let l = links();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let w = Hit::Wire { link: l[0] };
    assert_eq!(hit(103.0, 0.0, &[], &wires, &[]), w);
    assert_eq!(hit(-3.0, 0.0, &[], &wires, &[]), w);
    // On the infinite line, but 4 past the end.
    assert_eq!(hit(104.0, 0.0, &[], &wires, &[]), Hit::Board);
    assert_eq!(hit(-4.0, 0.0, &[], &wires, &[]), Hit::Board);
    // 3 past the end and 0.5 off the line: sqrt(9.25) > 3.
    assert_eq!(hit(103.0, 0.5, &[], &wires, &[]), Hit::Board);
}

#[test]
fn wire_end_points_are_on_the_wire() {
    let l = links();
    let v = Viewport::identity();
    let wires = [path(l[0], 10.0, 20.0, 90.0, 60.0, 30.0)];
    let w = Hit::Wire { link: l[0] };
    for seg in [1, 4, SEG] {
        assert_eq!(hit_with(&v, 10.0, 20.0, &[], &wires, &[], R, 0.0, seg), w);
        assert_eq!(hit_with(&v, 90.0, 60.0, &[], &wires, &[], R, 0.0, seg), w);
    }
}

#[test]
fn wire_threshold_zero_hits_only_the_polyline() {
    let l = links();
    let v = Viewport::identity();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let w = Hit::Wire { link: l[0] };
    for zero in [0.0, -0.0] {
        assert_eq!(hit_with(&v, 50.0, 0.0, &[], &wires, &[], R, zero, SEG), w);
        assert_eq!(
            hit_with(&v, 50.0, 0.5, &[], &wires, &[], R, zero, SEG),
            Hit::Board
        );
    }
}

#[test]
fn wire_threshold_is_in_view_units() {
    let l = links();
    // Zoomed in x2: the graph wire (0,0)-(100,0) is view (0,0)-(200,0).
    let v = vp(0.0, 0.0, 2.0);
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let w = Hit::Wire { link: l[0] };
    assert_eq!(hit_with(&v, 150.0, 3.0, &[], &wires, &[], R, TH, SEG), w);
    assert_eq!(hit_with(&v, 200.0, 0.0, &[], &wires, &[], R, 0.0, SEG), w);
    // 5 view units off (2.5 graph units): miss with a 3-unit threshold.
    assert_eq!(
        hit_with(&v, 150.0, 5.0, &[], &wires, &[], R, TH, SEG),
        Hit::Board
    );
    // Origin shift: origin (50, 0) puts the graph wire at view (-100,0)-(100,0).
    let shifted = vp(50.0, 0.0, 2.0);
    assert_eq!(
        hit_with(&shifted, -100.0, 0.0, &[], &wires, &[], R, 0.0, SEG),
        w
    );
    assert_eq!(
        hit_with(&shifted, 150.0, 0.0, &[], &wires, &[], R, TH, SEG),
        Hit::Board
    );
}

#[test]
fn bent_wire_follows_the_curve_samples_not_the_chord() {
    let l = links();
    let v = Viewport::identity();
    // offset = min(100 / 2, 50) = 50: controls (50, 0) and (50, 40).
    let curve = cubic(0.0, 0.0, 100.0, 40.0, 50.0);
    assert_eq!(curve.point_at(0.25).unwrap(), p(29.6875, 6.25));
    let wires = [WirePath::new(l[0], curve)];
    let w = Hit::Wire { link: l[0] };

    // With 4 segments, t = 1/4 is a sample: exactly on the polyline.
    assert_eq!(hit_with(&v, 29.6875, 6.25, &[], &wires, &[], R, 0.0, 4), w);
    // With 1 segment the polyline is the chord; the curve point is about
    // 5.2 away from it.
    assert_eq!(
        hit_with(&v, 29.6875, 6.25, &[], &wires, &[], R, 1.0, 1),
        Hit::Board
    );
    // The chord point above it is on the 1-segment polyline...
    assert_eq!(
        hit_with(&v, 29.6875, 11.875, &[], &wires, &[], R, 0.5, 1),
        w
    );
    // ...but not on the 4-segment one.
    assert_eq!(
        hit_with(&v, 29.6875, 11.875, &[], &wires, &[], R, 0.5, 4),
        Hit::Board
    );
}

#[test]
fn backwards_wire_is_hit_like_any_other() {
    let l = links();
    // Input left of the output: zero cap gives a straight line.
    let wires = [path(l[2], 100.0, 0.0, 0.0, 0.0, 0.0)];
    assert_eq!(hit(25.0, 2.0, &[], &wires, &[]), Hit::Wire { link: l[2] });
    assert_eq!(hit(25.0, 4.0, &[], &wires, &[]), Hit::Board);
}

#[test]
fn first_wire_in_slice_order_wins() {
    let l = links();
    let wires = [
        path(l[2], 0.0, 500.0, 100.0, 500.0, 0.0),
        path(l[0], 0.0, 3.0, 100.0, 3.0, 0.0), // 3 away
        path(l[1], 0.0, 0.0, 100.0, 0.0, 0.0), // 0 away, but later
    ];
    assert_eq!(hit(50.0, 0.0, &[], &wires, &[]), Hit::Wire { link: l[0] });
    let swapped = [wires[2], wires[1]];
    assert_eq!(hit(50.0, 0.0, &[], &swapped, &[]), Hit::Wire { link: l[1] });
}

#[test]
fn wire_beats_node() {
    let l = links();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    let nodes = [rect("n1", 40.0, -10.0, 20.0, 20.0)];
    assert_eq!(
        hit(50.0, 0.0, &[], &wires, &nodes),
        Hit::Wire { link: l[0] }
    );
    assert_eq!(hit(50.0, 9.0, &[], &wires, &nodes), node_hit("n1"));
}

// -------------------------------------------------------------- node layer

#[test]
fn node_hit_is_inclusive_on_every_edge() {
    // [10, 40] x [20, 60]
    let nodes = [rect("n1", 10.0, 20.0, 30.0, 40.0)];
    let n = node_hit("n1");
    for (x, y) in [
        (10.0, 20.0),
        (40.0, 20.0),
        (10.0, 60.0),
        (40.0, 60.0),
        (25.0, 20.0),
        (25.0, 60.0),
        (10.0, 40.0),
        (40.0, 40.0),
        (25.0, 40.0),
    ] {
        assert_eq!(hit(x, y, &[], &[], &nodes), n, "({x}, {y}) should hit");
    }
    for (x, y) in [
        (9.5, 40.0),
        (40.5, 40.0),
        (25.0, 19.5),
        (25.0, 60.5),
        (50.0, 40.0),
        (25.0, 70.0),
    ] {
        assert_eq!(
            hit(x, y, &[], &[], &nodes),
            Hit::Board,
            "({x}, {y}) should miss"
        );
    }
}

#[test]
fn node_size_scales_through_the_viewport() {
    // Origin (5, 5), scale 2: graph [10, 30] x [10, 20] is view [10, 50] x [10, 30].
    let v = vp(5.0, 5.0, 2.0);
    let nodes = [rect("n1", 10.0, 10.0, 20.0, 10.0)];
    let n = node_hit("n1");
    for (x, y) in [(10.0, 10.0), (50.0, 30.0), (45.0, 25.0), (30.0, 20.0)] {
        assert_eq!(
            hit_with(&v, x, y, &[], &[], &nodes, R, TH, SEG),
            n,
            "({x}, {y}) should hit"
        );
    }
    for (x, y) in [(9.0, 20.0), (51.0, 20.0), (30.0, 9.0), (30.0, 31.0)] {
        assert_eq!(
            hit_with(&v, x, y, &[], &[], &nodes, R, TH, SEG),
            Hit::Board,
            "({x}, {y}) should miss"
        );
    }
}

#[test]
fn first_node_in_slice_order_wins() {
    let nodes = [
        rect("n9", 500.0, 500.0, 10.0, 10.0),
        rect("n1", 0.0, 0.0, 100.0, 100.0),
        rect("n2", 40.0, 40.0, 20.0, 20.0), // smaller, but later
    ];
    assert_eq!(hit(50.0, 50.0, &[], &[], &nodes), node_hit("n1"));
    let swapped = [nodes[2].clone(), nodes[1].clone()];
    assert_eq!(hit(50.0, 50.0, &[], &[], &swapped), node_hit("n2"));
}

// ------------------------------------------------------------- validation

#[test]
fn non_finite_pointer_is_invalid_param() {
    let v = Viewport::identity();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = expect_err(
            hit_test_board(&v, bad, 0.0, &[], &[], &[], R, TH, SEG),
            "invalid_param",
        );
        assert!(e.message().contains("x/y"), "message: {}", e.message());
        let e = expect_err(
            hit_test_board(&v, 0.0, bad, &[], &[], &[], R, TH, SEG),
            "invalid_param",
        );
        assert!(e.message().contains("x/y"), "message: {}", e.message());
    }
}

#[test]
fn bad_port_radius_is_rejected_not_clamped() {
    let v = Viewport::identity();
    let ports = [anchor("n1", "out", 0.0, 0.0)];
    for bad in [-1.0, -0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for ps in [&ports[..], &[]] {
            let e = expect_err(
                hit_test_board(&v, 0.0, 0.0, ps, &[], &[], bad, TH, SEG),
                "invalid_param",
            );
            assert!(
                e.message().contains("port_radius"),
                "message: {}",
                e.message()
            );
            assert!(
                e.message().contains(&format!("{bad:?}")),
                "message should show {bad:?}: {}",
                e.message()
            );
        }
    }
}

#[test]
fn bad_wire_threshold_is_rejected_not_clamped() {
    let l = links();
    let v = Viewport::identity();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    for bad in [-1.0, -0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        for ws in [&wires[..], &[]] {
            let e = expect_err(
                hit_test_board(&v, 50.0, 0.0, &[], ws, &[], R, bad, SEG),
                "invalid_param",
            );
            assert!(
                e.message().contains("wire_threshold"),
                "message: {}",
                e.message()
            );
            assert!(
                e.message().contains(&format!("{bad:?}")),
                "message should show {bad:?}: {}",
                e.message()
            );
        }
    }
}

#[test]
fn zero_wire_segments_is_rejected_and_one_is_enough() {
    let l = links();
    let v = Viewport::identity();
    let wires = [path(l[0], 0.0, 0.0, 100.0, 0.0, 0.0)];
    for ws in [&wires[..], &[]] {
        let e = expect_err(
            hit_test_board(&v, 50.0, 0.0, &[], ws, &[], R, TH, 0),
            "invalid_param",
        );
        assert!(
            e.message().contains("wire_segments"),
            "message: {}",
            e.message()
        );
    }
    assert_eq!(
        hit_with(&v, 50.0, 0.0, &[], &wires, &[], R, 0.0, 1),
        Hit::Wire { link: l[0] }
    );
}

#[test]
fn validation_order_is_pointer_radius_threshold_segments() {
    let v = Viewport::identity();
    let e = expect_err(
        hit_test_board(&v, f64::NAN, 0.0, &[], &[], &[], -1.0, -1.0, 0),
        "invalid_param",
    );
    assert!(e.message().contains("x/y"), "message: {}", e.message());
    let e = expect_err(
        hit_test_board(&v, 0.0, 0.0, &[], &[], &[], -1.0, -1.0, 0),
        "invalid_param",
    );
    assert!(
        e.message().contains("port_radius"),
        "message: {}",
        e.message()
    );
    let e = expect_err(
        hit_test_board(&v, 0.0, 0.0, &[], &[], &[], R, -1.0, 0),
        "invalid_param",
    );
    assert!(
        e.message().contains("wire_threshold"),
        "message: {}",
        e.message()
    );
}

// ------------------------------------------- overflow is an error, not a skip

#[test]
fn port_that_overflows_view_space_is_an_error_not_skipped() {
    // Scale 2 doubles f64::MAX to infinity.
    let v = vp(0.0, 0.0, 2.0);
    let ports = [anchor("n1", "out", f64::MAX, 0.0)];
    let nodes = [rect("n2", -10.0, -10.0, 20.0, 20.0)]; // under the pointer
    expect_err(
        hit_test_board(&v, 0.0, 0.0, &ports, &[], &nodes, R, TH, SEG),
        "invalid_position",
    );
}

#[test]
fn wire_that_overflows_view_space_is_an_error_not_skipped() {
    let l = links();
    let v = vp(0.0, 0.0, 2.0);
    let wires = [path(l[0], f64::MAX, 0.0, f64::MAX, 10.0, 0.0)];
    let nodes = [rect("n2", -10.0, -10.0, 20.0, 20.0)];
    expect_err(
        hit_test_board(&v, 0.0, 0.0, &[], &wires, &nodes, R, TH, 1),
        "invalid_position",
    );
}

#[test]
fn node_that_overflows_is_an_error_not_skipped() {
    let behind = rect("n2", -10.0, -10.0, 20.0, 20.0);
    // Its view corner overflows.
    let v = vp(0.0, 0.0, 2.0);
    let nodes = [rect("n1", f64::MAX, 0.0, 1.0, 1.0), behind.clone()];
    expect_err(
        hit_test_board(&v, 0.0, 0.0, &[], &[], &nodes, R, TH, SEG),
        "invalid_position",
    );
    // Its far graph corner overflows (MAX + MAX), even at identity.
    let huge =
        NodeRect::new(id("n1"), p(f64::MAX, 0.0), f64::MAX, 1.0).expect("size alone is valid");
    let nodes = [huge, behind];
    expect_err(
        hit_test_board(
            &Viewport::identity(),
            0.0,
            0.0,
            &[],
            &[],
            &nodes,
            R,
            TH,
            SEG,
        ),
        "invalid_position",
    );
}

// ------------------------------------------------------------------ purity

#[test]
fn hit_test_board_leaves_graph_and_inputs_unchanged() {
    let (g, l) = graph_with_links();
    let before = g.clone();
    let v = vp(1.0, 2.0, 2.0);
    let ports = vec![anchor("n1", "out", 0.0, 0.0)];
    let wires = vec![path(l[0], 0.0, 0.0, 100.0, 0.0, 30.0)];
    let nodes = vec![rect("n2", 100.0, 0.0, 40.0, 20.0)];
    let (pc, wc, nc) = (ports.clone(), wires.clone(), nodes.clone());

    let first = hit_with(&v, 10.0, 10.0, &ports, &wires, &nodes, R, TH, SEG);
    let again = hit_with(&v, 10.0, 10.0, &ports, &wires, &nodes, R, TH, SEG);
    assert_eq!(first, again);
    assert_eq!(g, before);
    assert_eq!(g.links().len(), 3);
    assert_eq!((ports, wires, nodes), (pc, wc, nc));
}

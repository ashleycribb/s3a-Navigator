//! Canvas component 4 — the viewport (prompt 019, fail-first).
//!
//! A `Viewport` is the camera over the analysis board. It maps graph-space
//! coordinates (the `Position` stored on each `GraphNode`) to view-space
//! coordinates and back. It is a standalone value: the graph does not hold
//! it, and later persistence stores it apart from the graph.
//!
//! The transform, per axis, with the same formula for x and y:
//!
//!     view  = (graph - origin) * scale
//!     graph = view / scale + origin
//!
//! `origin` is a graph-space `Position` (the graph point shown at view
//! (0, 0)). `scale` is view units per graph unit: finite and > 0. Y is not
//! flipped. Both spaces use `Position`. A transform whose result is not
//! finite (f64 overflow) is an `invalid_position` error, never a clamped or
//! infinite value.
//!
//! Not in this prompt: view width/height, fit-to-content, zoom toward a
//! cursor, min/max scale clamps, animation, gestures, paint, hit testing.
//!
//! All values below are exact in f64, so the tests compare with `==`.
//!
//! Test-first: written before `Viewport` exists in `s3a-pack-kite`; the
//! first run is expected to fail to compile (unresolved import). Do not
//! edit this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    Graph, GraphNode, KindRegistry, KiteError, NodeId, NodeKind, Position, Viewport,
};

// ---------------------------------------------------------------- helpers

fn p(x: f64, y: f64) -> Position {
    Position::new(x, y).expect("finite test point")
}

fn vp(ox: f64, oy: f64, scale: f64) -> Viewport {
    Viewport::new(p(ox, oy), scale).expect("valid test viewport")
}

fn xy(q: Position) -> (f64, f64) {
    (q.x(), q.y())
}

fn view(v: &Viewport, x: f64, y: f64) -> (f64, f64) {
    xy(v.to_view(p(x, y)).expect("finite result"))
}

fn graph(v: &Viewport, x: f64, y: f64) -> (f64, f64) {
    xy(v.to_graph(p(x, y)).expect("finite result"))
}

fn expect_err<T: std::fmt::Debug>(r: Result<T, KiteError>, code: &str) -> KiteError {
    match r {
        Ok(v) => panic!("expected error {code:?}, got Ok({v:?})"),
        Err(e) => {
            assert_eq!(e.code(), code, "wrong code; message: {}", e.message());
            e
        }
    }
}

const BAD_SCALES: [f64; 6] = [0.0, -0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];

// --------------------------------------------------------------- identity

#[test]
fn identity_maps_points_to_themselves() {
    let id = Viewport::identity();
    assert_eq!(xy(id.origin()), (0.0, 0.0));
    assert_eq!(id.scale(), 1.0);
    assert_eq!(id, vp(0.0, 0.0, 1.0));
    for (x, y) in [(0.0, 0.0), (3.5, -7.25), (-1024.0, 2048.0)] {
        assert_eq!(view(&id, x, y), (x, y));
        assert_eq!(graph(&id, x, y), (x, y));
    }
}

// ------------------------------------------------------------ the formula

#[test]
fn to_view_subtracts_origin_then_scales() {
    // origin (10, -20), scale 2: view = (g - o) * 2
    let v = vp(10.0, -20.0, 2.0);
    assert_eq!(view(&v, 13.0, -14.0), (6.0, 12.0));
    assert_eq!(
        view(&v, 10.0, -20.0),
        (0.0, 0.0),
        "origin maps to view (0, 0)"
    );
    assert_eq!(view(&v, 0.0, 0.0), (-20.0, 40.0));
    assert_eq!(view(&v, 9.5, -19.75), (-1.0, 0.5));
}

#[test]
fn to_graph_unscales_then_adds_origin() {
    // origin (10, -20), scale 2: graph = view / 2 + o
    let v = vp(10.0, -20.0, 2.0);
    assert_eq!(graph(&v, 6.0, 12.0), (13.0, -14.0));
    assert_eq!(
        graph(&v, 0.0, 0.0),
        (10.0, -20.0),
        "view (0, 0) is the origin"
    );
    assert_eq!(graph(&v, -20.0, 40.0), (0.0, 0.0));
    assert_eq!(graph(&v, -1.0, 0.5), (9.5, -19.75));
}

#[test]
fn both_axes_use_the_same_formula_and_y_is_not_flipped() {
    let v = vp(1.0, 1.0, 4.0);
    // Same input on both axes gives the same output on both axes.
    assert_eq!(view(&v, 3.0, 3.0), (8.0, 8.0));
    assert_eq!(graph(&v, 8.0, 8.0), (3.0, 3.0));
    // Larger graph y gives larger view y.
    let (_, y_low) = view(&v, 0.0, 2.0);
    let (_, y_high) = view(&v, 0.0, 5.0);
    assert!(y_high > y_low, "y must not be flipped: {y_low} vs {y_high}");
    assert_eq!((y_low, y_high), (4.0, 16.0));
}

#[test]
fn zoom_in_and_zoom_out_are_just_scales() {
    // Zoomed out: one graph unit is half a view unit.
    let out = vp(-8.0, 4.0, 0.5);
    assert_eq!(view(&out, 0.0, 0.0), (4.0, -2.0));
    assert_eq!(view(&out, 2.0, 6.0), (5.0, 1.0));
    assert_eq!(graph(&out, 4.0, -2.0), (0.0, 0.0));
    // Zoomed in: one graph unit is four view units.
    let inn = vp(1.5, 2.5, 4.0);
    assert_eq!(view(&inn, 3.5, -1.5), (8.0, -16.0));
    assert_eq!(graph(&inn, 8.0, -16.0), (3.5, -1.5));
    // Very small and very large finite scales are valid.
    assert!(Viewport::new(p(0.0, 0.0), f64::MIN_POSITIVE).is_ok());
    assert!(Viewport::new(p(0.0, 0.0), 1.0e12).is_ok());
}

#[test]
fn round_trips_recover_the_original() {
    let cases = [
        vp(0.0, 0.0, 1.0),
        vp(10.0, -20.0, 2.0),
        vp(-8.0, 4.0, 0.5),
        vp(1.5, 2.5, 4.0),
        vp(-1000.0, 250.0, 0.25),
    ];
    let points = [(0.0, 0.0), (13.0, -14.0), (-3.5, 7.75), (1024.0, -512.0)];
    for v in &cases {
        for (x, y) in points {
            let g = p(x, y);
            let back = v.to_graph(v.to_view(g).unwrap()).unwrap();
            assert_eq!(xy(back), (x, y), "to_graph(to_view(p)) for {v:?}");
            let q = p(x, y);
            let back = v.to_view(v.to_graph(q).unwrap()).unwrap();
            assert_eq!(xy(back), (x, y), "to_view(to_graph(q)) for {v:?}");
        }
    }
}

#[test]
fn the_two_transforms_are_different_functions() {
    let v = vp(10.0, -20.0, 2.0);
    assert_ne!(view(&v, 13.0, -14.0), graph(&v, 13.0, -14.0));
    assert_eq!(graph(&v, 13.0, -14.0), (16.5, -27.0));
}

#[test]
fn different_viewports_map_the_same_point_differently() {
    let a = vp(10.0, -20.0, 2.0);
    let b = vp(10.0, -20.0, 3.0);
    let c = vp(11.0, -20.0, 2.0);
    let d = vp(10.0, -21.0, 2.0);
    let out: Vec<(f64, f64)> = [a, b, c, d].iter().map(|v| view(v, 13.0, -14.0)).collect();
    assert_eq!(out, [(6.0, 12.0), (9.0, 18.0), (4.0, 12.0), (6.0, 14.0)]);
}

#[test]
fn node_positions_map_without_changing_the_graph() {
    let kind = NodeKind::new("test.k", 1, vec![]).unwrap();
    let mut g = Graph::new(KindRegistry::from_kinds(vec![kind]).unwrap());
    for (name, x, y) in [("a", 0.0, 0.0), ("b", 30.0, 40.0)] {
        g.add_node(GraphNode::new(
            NodeId::new(name).unwrap(),
            "test.k",
            1,
            BTreeMap::new(),
            p(x, y),
        ))
        .unwrap();
    }
    let before = g.clone();
    let v = vp(-10.0, 5.0, 0.5);
    let a = v.to_view(g.nodes()[0].position()).unwrap();
    let b = v.to_view(g.nodes()[1].position()).unwrap();
    assert_eq!(xy(a), (5.0, -2.5));
    assert_eq!(xy(b), (20.0, 17.5));
    assert_eq!(g, before);
}

// ---------------------------------------------------------- invalid scale

#[test]
fn invalid_scales_are_rejected() {
    for s in BAD_SCALES {
        let e = expect_err(Viewport::new(p(1.0, 2.0), s), "invalid_scale");
        assert!(
            e.message().contains(&format!("{s:?}")),
            "message should show the rejected scale {s:?}: {}",
            e.message()
        );
    }
}

#[test]
fn origin_must_already_be_a_finite_position() {
    // The origin is a `Position`, which cannot hold NaN or infinity.
    expect_err(Position::new(f64::NAN, 0.0), "invalid_position");
    expect_err(Position::new(0.0, f64::INFINITY), "invalid_position");
}

// ---------------------------------------------------------------- updates

#[test]
fn with_scale_checks_and_keeps_the_origin() {
    let v = vp(10.0, -20.0, 2.0);
    let w = v.with_scale(0.5).unwrap();
    assert_eq!(w.scale(), 0.5);
    assert_eq!(xy(w.origin()), (10.0, -20.0));
    for s in BAD_SCALES {
        expect_err(v.with_scale(s), "invalid_scale");
    }
    // The original value is untouched.
    assert_eq!(v, vp(10.0, -20.0, 2.0));
}

#[test]
fn with_origin_keeps_the_scale() {
    let v = vp(10.0, -20.0, 2.0);
    let w = v.with_origin(p(-3.0, 7.0));
    assert_eq!(xy(w.origin()), (-3.0, 7.0));
    assert_eq!(w.scale(), 2.0);
    assert_eq!(view(&w, -2.0, 8.0), (2.0, 2.0));
    assert_eq!(v, vp(10.0, -20.0, 2.0));
}

// --------------------------------------------------------------- equality

#[test]
fn equality_covers_origin_and_scale() {
    assert_eq!(vp(1.0, 2.0, 3.0), vp(1.0, 2.0, 3.0));
    assert_ne!(vp(1.0, 2.0, 3.0), vp(1.0, 2.0, 4.0), "scale differs");
    assert_ne!(vp(1.0, 2.0, 3.0), vp(9.0, 2.0, 3.0), "origin x differs");
    assert_ne!(vp(1.0, 2.0, 3.0), vp(1.0, 9.0, 3.0), "origin y differs");
    let copy = vp(1.0, 2.0, 3.0);
    let moved = copy; // Copy
    assert_eq!(copy, moved);
}

#[test]
fn readers_return_what_was_given() {
    let v = vp(-6.25, 12.5, 0.125);
    assert_eq!(xy(v.origin()), (-6.25, 12.5));
    assert_eq!(v.scale(), 0.125);
}

// --------------------------------------------------------------- overflow

#[test]
fn overflow_is_an_error_not_infinity() {
    // (MAX - (-MAX)) overflows to +inf.
    let v = vp(-f64::MAX, 0.0, 1.0);
    expect_err(v.to_view(p(f64::MAX, 0.0)), "invalid_position");
    // MAX * 2 overflows.
    let v = vp(0.0, 0.0, 2.0);
    expect_err(v.to_view(p(0.0, f64::MAX)), "invalid_position");
    // MAX / tiny overflows.
    let v = vp(0.0, 0.0, f64::MIN_POSITIVE);
    expect_err(v.to_graph(p(f64::MAX, 0.0)), "invalid_position");
    // In range still works on the same viewport.
    assert_eq!(graph(&v, 0.0, 0.0), (0.0, 0.0));
}

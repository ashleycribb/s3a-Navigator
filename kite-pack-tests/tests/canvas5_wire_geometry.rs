//! Canvas component 5 — wire geometry (prompt 020, fail-first).
//!
//! A `CubicWire` is the cubic Bezier drawn between an output point and an
//! input point. It is a pure value built from two `Position`s and a
//! caller-supplied cap, in the same space as those positions (graph space
//! when the caller passes node positions). It is not stored on `Graph` or
//! `Link`, and it knows nothing about the viewport, ports, or node sizes.
//!
//! Shape (both ends use the same offset):
//!
//!     offset     = min(|end.x - start.x| / 2, max_offset)
//!     ctrl_start = (start.x + offset, start.y)   // right of the output
//!     ctrl_end   = (end.x   - offset, end.y)     // left of the input
//!
//! The offset is horizontal only and uses the horizontal span, not the
//! straight-line distance. Backwards wires (end left of start) use the same
//! rule; there is no special backwards routing. There is no built-in cap:
//! the caller passes `max_offset`, which must be finite and >= 0. IEEE
//! `-0.0` satisfies `>= 0.0`, so it is accepted and behaves exactly like 0.
//!
//!     point_at(t) = (1-t)^3 P0 + 3(1-t)^2 t C1 + 3(1-t) t^2 C2 + t^3 P3
//!
//! with `t` finite and in [0, 1]. Non-finite results are `invalid_position`.
//!
//! All values below are exact in f64 (small dyadic fractions), so the tests
//! compare with `==`.
//!
//! Test-first: written before `CubicWire` exists in `s3a-pack-kite`; the
//! first run is expected to fail to compile (unresolved import). Do not
//! edit this file to make it pass.

use std::collections::BTreeMap;

use s3a_pack_kite::{
    CubicWire, Graph, GraphNode, KindRegistry, KiteError, NodeId, NodeKind, Position,
};

// ---------------------------------------------------------------- helpers

fn p(x: f64, y: f64) -> Position {
    Position::new(x, y).expect("finite test point")
}

fn xy(q: Position) -> (f64, f64) {
    (q.x(), q.y())
}

fn wire(x0: f64, y0: f64, x1: f64, y1: f64, cap: f64) -> CubicWire {
    CubicWire::new(p(x0, y0), p(x1, y1), cap).expect("valid test wire")
}

fn ctrls(w: &CubicWire) -> ((f64, f64), (f64, f64)) {
    (xy(w.ctrl_start()), xy(w.ctrl_end()))
}

fn at(w: &CubicWire, t: f64) -> (f64, f64) {
    xy(w.point_at(t).expect("valid t"))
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

// --------------------------------------------------------- control points

#[test]
fn cap_binds_when_the_span_is_wide() {
    // dx = 200, half = 100 > cap 30.
    let w = wire(0.0, 0.0, 200.0, 50.0, 30.0);
    assert_eq!(ctrls(&w), ((30.0, 0.0), (170.0, 50.0)));
}

#[test]
fn half_span_binds_when_the_span_is_narrow() {
    // dx = 40, half = 20 < cap 30.
    let w = wire(10.0, 5.0, 50.0, -7.0, 30.0);
    assert_eq!(ctrls(&w), ((30.0, 5.0), (30.0, -7.0)));
}

#[test]
fn cap_and_half_span_agree_at_twice_the_cap() {
    // dx = 60, half = 30 = cap.
    let w = wire(0.0, 0.0, 60.0, 0.0, 30.0);
    assert_eq!(ctrls(&w), ((30.0, 0.0), (30.0, 0.0)));
}

#[test]
fn the_cap_is_whatever_the_caller_passes() {
    // Same endpoints, three caps, three shapes. No built-in default.
    let a = wire(0.0, 0.0, 200.0, 0.0, 30.0);
    let b = wire(0.0, 0.0, 200.0, 0.0, 60.0);
    let c = wire(0.0, 0.0, 200.0, 0.0, 1000.0);
    assert_eq!(xy(a.ctrl_start()), (30.0, 0.0));
    assert_eq!(xy(b.ctrl_start()), (60.0, 0.0));
    assert_eq!(xy(c.ctrl_start()), (100.0, 0.0), "half-span binds");
}

#[test]
fn offset_uses_horizontal_span_not_distance() {
    // dx = 20, dy = 1000: half of dx is 10; the distance would be ~1000.
    let w = wire(0.0, 0.0, 20.0, 1000.0, 500.0);
    assert_eq!(ctrls(&w), ((10.0, 0.0), (10.0, 1000.0)));
}

#[test]
fn control_points_keep_their_endpoint_y() {
    let w = wire(-3.0, 17.5, 90.0, -42.25, 25.0);
    assert_eq!(w.ctrl_start().y(), 17.5);
    assert_eq!(w.ctrl_end().y(), -42.25);
    assert_eq!(ctrls(&w), ((22.0, 17.5), (65.0, -42.25)));
}

#[test]
fn vertical_wire_puts_controls_on_the_endpoints() {
    let w = wire(5.0, 0.0, 5.0, 100.0, 40.0);
    assert_eq!(w.ctrl_start(), w.start());
    assert_eq!(w.ctrl_end(), w.end());
    assert_eq!(ctrls(&w), ((5.0, 0.0), (5.0, 100.0)));
}

#[test]
fn backwards_wire_keeps_controls_outward() {
    // end left of start: dx = -80, half = 40 > cap 25.
    let w = wire(100.0, 0.0, 20.0, 30.0, 25.0);
    assert_eq!(ctrls(&w), ((125.0, 0.0), (-5.0, 30.0)));
    assert!(w.ctrl_start().x() > w.start().x(), "right of the output");
    assert!(w.ctrl_end().x() < w.end().x(), "left of the input");
    // Narrow backwards wire: dx = -20, half = 10 < cap 50.
    let n = wire(100.0, 0.0, 80.0, 10.0, 50.0);
    assert_eq!(ctrls(&n), ((110.0, 0.0), (70.0, 10.0)));
}

#[test]
fn zero_cap_gives_a_straight_line() {
    let w = wire(0.0, 0.0, 100.0, 40.0, 0.0);
    assert_eq!(w.ctrl_start(), w.start());
    assert_eq!(w.ctrl_end(), w.end());
    assert_eq!(at(&w, 0.5), (50.0, 20.0));
    assert_eq!(at(&w, 0.25), (15.625, 6.25));
}

#[test]
fn negative_zero_cap_is_accepted_and_acts_like_zero() {
    let neg = wire(0.0, 0.0, 100.0, 40.0, -0.0);
    let zero = wire(0.0, 0.0, 100.0, 40.0, 0.0);
    assert_eq!(neg, zero);
    assert_eq!(ctrls(&neg), ((0.0, 0.0), (100.0, 40.0)));
}

#[test]
fn readers_return_the_given_endpoints() {
    let w = wire(-6.25, 12.5, 30.75, -1.5, 8.0);
    assert_eq!(xy(w.start()), (-6.25, 12.5));
    assert_eq!(xy(w.end()), (30.75, -1.5));
}

// ------------------------------------------------------------- point_at

#[test]
fn point_at_ends_returns_the_endpoints() {
    let w = wire(0.0, 0.0, 100.0, 40.0, 30.0);
    assert_eq!(w.point_at(0.0).unwrap(), w.start());
    assert_eq!(w.point_at(1.0).unwrap(), w.end());
    assert_eq!(w.point_at(-0.0).unwrap(), w.start(), "-0.0 is a valid t");
}

#[test]
fn point_at_follows_the_cubic_formula() {
    // P0 (0,0), C1 (30,0), C2 (70,40), P3 (100,40).
    let w = wire(0.0, 0.0, 100.0, 40.0, 30.0);
    assert_eq!(ctrls(&w), ((30.0, 0.0), (70.0, 40.0)));
    // t = 0.5: weights 1/8, 3/8, 3/8, 1/8.
    assert_eq!(at(&w, 0.5), (50.0, 20.0));
    // t = 0.25: weights 27/64, 27/64, 9/64, 1/64.
    assert_eq!(at(&w, 0.25), (24.0625, 6.25));
    // t = 0.75: weights 1/64, 9/64, 27/64, 27/64.
    assert_eq!(at(&w, 0.75), (75.9375, 33.75));
}

#[test]
fn point_at_on_a_backwards_wire() {
    // P0 (100,0), C1 (125,0), C2 (-5,40), P3 (20,40).
    let w = wire(100.0, 0.0, 20.0, 40.0, 25.0);
    assert_eq!(at(&w, 0.5), (60.0, 20.0));
    assert_eq!(at(&w, 0.25), (94.53125, 6.25));
}

#[test]
fn point_at_rejects_t_outside_zero_to_one() {
    let w = wire(0.0, 0.0, 100.0, 40.0, 30.0);
    for t in [
        -0.25,
        1.5,
        -1.0e-300,
        1.0 + f64::EPSILON,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        let e = expect_err(w.point_at(t), "invalid_t");
        assert!(
            e.message().contains(&format!("{t:?}")),
            "message should show t {t:?}: {}",
            e.message()
        );
    }
}

// ------------------------------------------------------------- invalid cap

#[test]
fn invalid_caps_are_rejected() {
    for cap in [-1.0, -1.0e-300, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = expect_err(
            CubicWire::new(p(0.0, 0.0), p(10.0, 0.0), cap),
            "invalid_offset",
        );
        assert!(
            e.message().contains(&format!("{cap:?}")),
            "message should show the cap {cap:?}: {}",
            e.message()
        );
    }
}

// ---------------------------------------------------------------- overflow

#[test]
fn non_finite_control_points_are_an_error() {
    // |dx| overflows to inf, so the cap (MAX) binds; MAX + MAX overflows.
    let r = CubicWire::new(p(f64::MAX, 0.0), p(-f64::MAX, 0.0), f64::MAX);
    expect_err(r, "invalid_position");
    // Large but finite: fine.
    let w = wire(-1.0e300, 0.0, 1.0e300, 0.0, 1.0e300);
    assert_eq!(ctrls(&w), ((0.0, 0.0), (0.0, 0.0)));
}

// ------------------------------------------------------------ independence

#[test]
fn node_positions_map_without_changing_the_graph() {
    let kind = NodeKind::new("test.k", 1, vec![]).unwrap();
    let mut g = Graph::new(KindRegistry::from_kinds(vec![kind]).unwrap());
    for (name, x, y) in [("a", 0.0, 0.0), ("b", 300.0, 80.0)] {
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
    let w = CubicWire::new(g.nodes()[0].position(), g.nodes()[1].position(), 60.0).unwrap();
    assert_eq!(ctrls(&w), ((60.0, 0.0), (240.0, 80.0)));
    assert_eq!(g, before);
}

#[test]
fn different_inputs_give_different_wires() {
    let base = wire(0.0, 0.0, 200.0, 50.0, 30.0);
    assert_eq!(base, wire(0.0, 0.0, 200.0, 50.0, 30.0));
    assert_ne!(base, wire(0.0, 0.0, 200.0, 50.0, 40.0), "cap differs");
    assert_ne!(base, wire(1.0, 0.0, 200.0, 50.0, 30.0), "start x differs");
    assert_ne!(base, wire(0.0, 1.0, 200.0, 50.0, 30.0), "start y differs");
    assert_ne!(base, wire(0.0, 0.0, 201.0, 50.0, 30.0), "end x differs");
    assert_ne!(base, wire(0.0, 0.0, 200.0, 51.0, 30.0), "end y differs");
    // Endpoints are compared as stored, even when a tiny difference is
    // absorbed by rounding in the control points.
    let near = wire(0.0, 0.0, 100.0, 0.0, 30.0);
    let near_start = wire(1.0e-20, 0.0, 100.0, 0.0, 30.0);
    assert_eq!(ctrls(&near), ctrls(&near_start));
    assert_ne!(near, near_start, "start differs by 1e-20");
    let far = wire(-100.0, 0.0, 0.0, 0.0, 30.0);
    let far_end = wire(-100.0, 0.0, 1.0e-20, 0.0, 30.0);
    assert_eq!(ctrls(&far), ctrls(&far_end));
    assert_ne!(far, far_end, "end differs by 1e-20");
    // Each control point is compared too: here only one control differs
    // (the other is absorbed by rounding next to 1e20).
    let c1 = wire(0.0, 0.0, 1.0e20, 0.0, 1.0);
    let c2 = wire(0.0, 0.0, 1.0e20, 0.0, 2.0);
    assert_eq!(c1.ctrl_end(), c2.ctrl_end());
    assert_ne!(c1, c2, "ctrl_start differs");
    let d1 = wire(-1.0e20, 0.0, 0.0, 0.0, 1.0);
    let d2 = wire(-1.0e20, 0.0, 0.0, 0.0, 2.0);
    assert_eq!(d1.ctrl_start(), d2.ctrl_start());
    assert_ne!(d1, d2, "ctrl_end differs");
    // Swapping the ends is a different wire (start is the output side).
    let swapped = wire(200.0, 50.0, 0.0, 0.0, 30.0);
    assert_ne!(base, swapped);
    assert_eq!(ctrls(&swapped), ((230.0, 50.0), (-30.0, 0.0)));
    let copy = base; // Copy
    assert_eq!(copy, base);
}

//! Canvas component 6 — board hit-test (`hit_test_board`).
//!
//! Maps graph-space port anchors, cubic wires, and node rectangles through a
//! `Viewport` into view space and returns the existing `Hit` enum:
//! - `Hit::Port { node, port }`: pointer within `port_radius` of a port anchor.
//! - `Hit::Wire { link }`: pointer within `wire_threshold` of a sampled wire polyline.
//! - `Hit::Node { node }`: pointer inside a node's view-space rectangle.
//! - `Hit::Board`: empty canvas (nothing hit).

use crate::{CubicWire, Hit, KiteError, LinkId, NodeId, Position, Viewport};

/// Graph-space anchor position for a node's port.
#[derive(Debug, Clone, PartialEq)]
pub struct PortAnchor {
    node: NodeId,
    port: String,
    position: Position,
}

impl PortAnchor {
    pub fn new(node: NodeId, port: impl Into<String>, position: Position) -> PortAnchor {
        Self {
            node,
            port: port.into(),
            position,
        }
    }

    pub fn node(&self) -> &NodeId {
        &self.node
    }

    pub fn port(&self) -> &str {
        &self.port
    }

    pub fn position(&self) -> Position {
        self.position
    }
}

/// Graph-space bounding rectangle for a node (`origin` is min-x / min-y corner).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeRect {
    id: NodeId,
    origin: Position,
    width: f64,
    height: f64,
}

impl NodeRect {
    pub fn new(
        id: NodeId,
        origin: Position,
        width: f64,
        height: f64,
    ) -> Result<NodeRect, KiteError> {
        if !width.is_finite() || width <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("NodeRect width must be finite and > 0: {width:?}"),
            ));
        }
        if !height.is_finite() || height <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("NodeRect height must be finite and > 0: {height:?}"),
            ));
        }
        Ok(Self {
            id,
            origin,
            width,
            height,
        })
    }

    pub fn id(&self) -> &NodeId {
        &self.id
    }

    pub fn origin(&self) -> Position {
        self.origin
    }

    pub fn width(&self) -> f64 {
        self.width
    }

    pub fn height(&self) -> f64 {
        self.height
    }
}

/// Link identifier paired with its `CubicWire` geometry.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WirePath {
    link: LinkId,
    wire: CubicWire,
}

impl WirePath {
    pub fn new(link: LinkId, wire: CubicWire) -> WirePath {
        Self { link, wire }
    }

    pub fn link(&self) -> LinkId {
        self.link
    }

    pub fn wire(&self) -> CubicWire {
        self.wire
    }
}

/// Pure view-space hit-test over ports, wires, and nodes in strict layer order.
#[allow(clippy::too_many_arguments)]
pub fn hit_test_board(
    viewport: &Viewport,
    x: f64,
    y: f64,
    ports: &[PortAnchor],
    wires: &[WirePath],
    nodes: &[NodeRect],
    port_radius: f64,
    wire_threshold: f64,
    wire_segments: u32,
) -> Result<Hit, KiteError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(KiteError::new(
            "invalid_param",
            "hit_test_board x/y must be finite",
        ));
    }
    if !port_radius.is_finite() || port_radius < 0.0 {
        return Err(KiteError::new(
            "invalid_param",
            format!("hit_test_board port_radius must be finite and >= 0: {port_radius:?}"),
        ));
    }
    if !wire_threshold.is_finite() || wire_threshold < 0.0 {
        return Err(KiteError::new(
            "invalid_param",
            format!("hit_test_board wire_threshold must be finite and >= 0: {wire_threshold:?}"),
        ));
    }
    if wire_segments == 0 {
        return Err(KiteError::new(
            "invalid_param",
            "hit_test_board wire_segments must be >= 1",
        ));
    }

    for anchor in ports {
        let v = viewport.to_view(anchor.position)?;
        if (x - v.x()).hypot(y - v.y()) <= port_radius {
            return Ok(Hit::Port {
                node: anchor.node.clone(),
                port: anchor.port.clone(),
            });
        }
    }

    for path in wires {
        let mut prev = viewport.to_view(path.wire.point_at(0.0)?)?;
        for i in 1..=wire_segments {
            let t = i as f64 / wire_segments as f64;
            let cur = viewport.to_view(path.wire.point_at(t)?)?;
            if point_to_segment_dist(x, y, prev.x(), prev.y(), cur.x(), cur.y()) <= wire_threshold {
                return Ok(Hit::Wire { link: path.link });
            }
            prev = cur;
        }
    }

    for rect in nodes {
        let far = Position::new(rect.origin.x() + rect.width, rect.origin.y() + rect.height)?;
        let a = viewport.to_view(rect.origin)?;
        let b = viewport.to_view(far)?;
        if x >= a.x() && x <= b.x() && y >= a.y() && y <= b.y() {
            return Ok(Hit::Node {
                node: rect.id.clone(),
            });
        }
    }

    Ok(Hit::Board)
}

fn point_to_segment_dist(px: f64, py: f64, ax: f64, ay: f64, bx: f64, by: f64) -> f64 {
    let abx = bx - ax;
    let aby = by - ay;
    let len_sq = abx * abx + aby * aby;
    if len_sq == 0.0 {
        return (px - ax).hypot(py - ay);
    }
    let t = (((px - ax) * abx + (py - ay) * aby) / len_sq).clamp(0.0, 1.0);
    let proj_x = ax + t * abx;
    let proj_y = ay + t * aby;
    (px - proj_x).hypot(py - proj_y)
}

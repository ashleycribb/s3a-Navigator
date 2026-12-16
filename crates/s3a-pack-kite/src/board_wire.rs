//! Canvas component 8 — wire paths (graph space), paint ops (view space), and CPU raster.

use vello_cpu::color::palette::css::BLACK;
use vello_cpu::kurbo::{BezPath, Stroke};
use vello_cpu::{Pixmap, RenderContext, Resources};

use crate::{
    layout_board, BoardStyle, CubicWire, Graph, KiteError, LinkId, NodeId, Position, Viewport,
    WirePath,
};

/// Wire styling constants, in graph units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WireStyle {
    max_offset: f64,
    stroke_width: f64,
}

impl WireStyle {
    /// Shipped v1 wire style: `max_offset = 80`, `stroke_width = 2`.
    pub fn v1() -> WireStyle {
        Self {
            max_offset: 80.0,
            stroke_width: 2.0,
        }
    }

    /// Construct a custom `WireStyle`, validating `max_offset` then `stroke_width`.
    pub fn new(max_offset: f64, stroke_width: f64) -> Result<WireStyle, KiteError> {
        if !max_offset.is_finite() || max_offset < 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("WireStyle max_offset must be finite and >= 0: {max_offset:?}"),
            ));
        }
        if !stroke_width.is_finite() || stroke_width <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("WireStyle stroke_width must be finite and > 0: {stroke_width:?}"),
            ));
        }
        Ok(Self {
            max_offset,
            stroke_width,
        })
    }

    pub fn max_offset(&self) -> f64 {
        self.max_offset
    }

    pub fn stroke_width(&self) -> f64 {
        self.stroke_width
    }
}

/// View-space wire stroke operation emitted by `paint_wires`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WireOp {
    link: LinkId,
    start: Position,
    ctrl_start: Position,
    ctrl_end: Position,
    end: Position,
    width: f64,
}

impl WireOp {
    pub fn link(&self) -> LinkId {
        self.link
    }

    pub fn start(&self) -> Position {
        self.start
    }

    pub fn ctrl_start(&self) -> Position {
        self.ctrl_start
    }

    pub fn ctrl_end(&self) -> Position {
        self.ctrl_end
    }

    pub fn end(&self) -> Position {
        self.end
    }

    pub fn width(&self) -> f64 {
        self.width
    }
}

/// Compute graph-space `WirePath`s for every link in `graph` in link insertion order.
pub fn wire_paths(
    graph: &Graph,
    board: &BoardStyle,
    style: &WireStyle,
) -> Result<Vec<WirePath>, KiteError> {
    let layouts = layout_board(graph, board)?;
    let mut paths = Vec::with_capacity(graph.links().len());

    for link in graph.links() {
        let start = find_output_anchor(&layouts, link.from_node(), link.from_port())?;
        let end = find_input_anchor(&layouts, link.to_node(), link.to_port())?;
        let wire = CubicWire::new(start, end, style.max_offset)?;
        paths.push(WirePath::new(link.id(), wire));
    }

    Ok(paths)
}

fn find_output_anchor(
    layouts: &[crate::NodeLayout],
    node: &NodeId,
    port: &str,
) -> Result<Position, KiteError> {
    layouts
        .iter()
        .find(|l| l.rect().id() == node)
        .and_then(|l| l.outputs().iter().find(|a| a.port() == port))
        .map(|a| a.position())
        .ok_or_else(|| {
            KiteError::new(
                "unknown_port",
                format!("unknown port {:?} on node {:?}", port, node.as_str()),
            )
        })
}

fn find_input_anchor(
    layouts: &[crate::NodeLayout],
    node: &NodeId,
    port: &str,
) -> Result<Position, KiteError> {
    layouts
        .iter()
        .find(|l| l.rect().id() == node)
        .and_then(|l| l.inputs().iter().find(|a| a.port() == port))
        .map(|a| a.position())
        .ok_or_else(|| {
            KiteError::new(
                "unknown_port",
                format!("unknown port {:?} on node {:?}", port, node.as_str()),
            )
        })
}

/// Return wire hit targets in topmost-first (reverse paint) order.
pub fn wire_hit_targets(paths: &[WirePath]) -> Vec<WirePath> {
    paths.iter().rev().copied().collect()
}

/// Map graph-space wire paths through `viewport` into view-space `WireOp`s.
pub fn paint_wires(
    graph: &Graph,
    viewport: &Viewport,
    board: &BoardStyle,
    style: &WireStyle,
) -> Result<Vec<WireOp>, KiteError> {
    let paths = wire_paths(graph, board, style)?;
    let width = style.stroke_width * viewport.scale();
    let mut ops = Vec::with_capacity(paths.len());

    for path in paths {
        if !width.is_finite() || width <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("painted wire width must be finite and > 0: {width:?}"),
            ));
        }
        let w = path.wire();
        let start = viewport.to_view(w.start())?;
        let ctrl_start = viewport.to_view(w.ctrl_start())?;
        let ctrl_end = viewport.to_view(w.ctrl_end())?;
        let end = viewport.to_view(w.end())?;
        ops.push(WireOp {
            link: path.link(),
            start,
            ctrl_start,
            ctrl_end,
            end,
            width,
        });
    }

    Ok(ops)
}

/// Rasterize view-space `WireOp`s on the CPU with `vello_cpu`, returning row-major alpha bytes.
pub fn rasterize_wires(ops: &[WireOp], width: u16, height: u16) -> Result<Vec<u8>, KiteError> {
    if width == 0 {
        return Err(KiteError::new(
            "invalid_param",
            "rasterize_wires width must be >= 1",
        ));
    }
    if height == 0 {
        return Err(KiteError::new(
            "invalid_param",
            "rasterize_wires height must be >= 1",
        ));
    }

    let max_f32 = f32::MAX as f64;
    for op in ops {
        for v in [
            op.start.x(),
            op.start.y(),
            op.ctrl_start.x(),
            op.ctrl_start.y(),
            op.ctrl_end.x(),
            op.ctrl_end.y(),
            op.end.x(),
            op.end.y(),
        ] {
            if !v.is_finite() || v.abs() > max_f32 {
                return Err(KiteError::new(
                    "invalid_param",
                    format!("wire coordinate exceeds f32 range: {v:?}"),
                ));
            }
        }
        if !op.width.is_finite() || op.width > max_f32 {
            return Err(KiteError::new(
                "invalid_param",
                format!("wire width exceeds f32 range: {:?}", op.width),
            ));
        }
    }

    let mut ctx = RenderContext::new(width, height);
    ctx.set_paint(BLACK);
    for op in ops {
        let mut path = BezPath::new();
        path.move_to((op.start.x(), op.start.y()));
        path.curve_to(
            (op.ctrl_start.x(), op.ctrl_start.y()),
            (op.ctrl_end.x(), op.ctrl_end.y()),
            (op.end.x(), op.end.y()),
        );
        ctx.set_stroke(Stroke::new(op.width));
        ctx.stroke_path(&path);
    }
    ctx.flush();

    let mut pixmap = Pixmap::new(width, height);
    ctx.render(&mut pixmap, &mut Resources::new());

    Ok(pixmap.data().iter().map(|px| px.a).collect())
}

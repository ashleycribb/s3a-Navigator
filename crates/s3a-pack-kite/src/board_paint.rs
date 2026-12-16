//! Canvas component 7 — board node/port layout (graph space) and paint ops (view space).

use crate::{
    Graph, KiteError, NodeId, NodeRect, PortAnchor, PortDecl, PortDirection, PortType, Position,
    Viewport,
};

/// Layout constants for nodes and ports, in graph units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoardStyle {
    node_width: f64,
    header_height: f64,
    port_pitch: f64,
    body_padding: f64,
    port_radius: f64,
}

impl BoardStyle {
    /// Shipped v1 style: 160 / 24 / 20 / 8 / 5.
    pub fn v1() -> BoardStyle {
        Self {
            node_width: 160.0,
            header_height: 24.0,
            port_pitch: 20.0,
            body_padding: 8.0,
            port_radius: 5.0,
        }
    }

    /// Construct a custom `BoardStyle`, validating each field in order.
    pub fn new(
        node_width: f64,
        header_height: f64,
        port_pitch: f64,
        body_padding: f64,
        port_radius: f64,
    ) -> Result<BoardStyle, KiteError> {
        if !node_width.is_finite() || node_width <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("BoardStyle node_width must be finite and > 0: {node_width:?}"),
            ));
        }
        if !header_height.is_finite() || header_height <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("BoardStyle header_height must be finite and > 0: {header_height:?}"),
            ));
        }
        if !port_pitch.is_finite() || port_pitch <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("BoardStyle port_pitch must be finite and > 0: {port_pitch:?}"),
            ));
        }
        if !body_padding.is_finite() || body_padding < 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("BoardStyle body_padding must be finite and >= 0: {body_padding:?}"),
            ));
        }
        if !port_radius.is_finite() || port_radius <= 0.0 {
            return Err(KiteError::new(
                "invalid_param",
                format!("BoardStyle port_radius must be finite and > 0: {port_radius:?}"),
            ));
        }
        Ok(Self {
            node_width,
            header_height,
            port_pitch,
            body_padding,
            port_radius,
        })
    }

    pub fn node_width(&self) -> f64 {
        self.node_width
    }

    pub fn header_height(&self) -> f64 {
        self.header_height
    }

    pub fn port_pitch(&self) -> f64 {
        self.port_pitch
    }

    pub fn body_padding(&self) -> f64 {
        self.body_padding
    }

    pub fn port_radius(&self) -> f64 {
        self.port_radius
    }
}

/// Graph-space layout of a single node and its port anchors.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeLayout {
    rect: NodeRect,
    label: String,
    inputs: Vec<PortAnchor>,
    outputs: Vec<PortAnchor>,
}

impl NodeLayout {
    pub fn rect(&self) -> &NodeRect {
        &self.rect
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn inputs(&self) -> &[PortAnchor] {
        &self.inputs
    }

    pub fn outputs(&self) -> &[PortAnchor] {
        &self.outputs
    }
}

/// Compute the graph-space layout for `id` in `graph` under `style`.
pub fn layout_node(
    graph: &Graph,
    id: &NodeId,
    style: &BoardStyle,
) -> Result<NodeLayout, KiteError> {
    let node = graph.node(id).ok_or_else(|| {
        KiteError::new(
            "unknown_node",
            format!("unknown node id: {:?}", id.as_str()),
        )
    })?;
    let ports = graph.registry().ports_for_kind(node.kind())?;

    let input_decls: Vec<&PortDecl> = ports
        .iter()
        .filter(|p| p.direction == PortDirection::Input)
        .collect();
    let output_decls: Vec<&PortDecl> = ports
        .iter()
        .filter(|p| p.direction == PortDirection::Output)
        .collect();

    let rows = input_decls.len().max(output_decls.len()) as f64;
    let height = style.header_height + rows * style.port_pitch + style.body_padding;
    let origin = node.position();

    let _far = Position::new(origin.x() + style.node_width, origin.y() + height)?;
    let rect = NodeRect::new(id.clone(), origin, style.node_width, height)?;

    let mut inputs = Vec::with_capacity(input_decls.len());
    for (i, decl) in input_decls.iter().enumerate() {
        let y = origin.y() + style.header_height + (i as f64 + 0.5) * style.port_pitch;
        let pos = Position::new(origin.x(), y)?;
        inputs.push(PortAnchor::new(id.clone(), decl.name.clone(), pos));
    }

    let mut outputs = Vec::with_capacity(output_decls.len());
    for (j, decl) in output_decls.iter().enumerate() {
        let y = origin.y() + style.header_height + (j as f64 + 0.5) * style.port_pitch;
        let pos = Position::new(origin.x() + style.node_width, y)?;
        outputs.push(PortAnchor::new(id.clone(), decl.name.clone(), pos));
    }

    Ok(NodeLayout {
        rect,
        label: node.kind().to_string(),
        inputs,
        outputs,
    })
}

/// Lay out every node in `graph` in insertion (bottom-to-top paint) order.
pub fn layout_board(graph: &Graph, style: &BoardStyle) -> Result<Vec<NodeLayout>, KiteError> {
    let mut layouts = Vec::with_capacity(graph.nodes().len());
    for node in graph.nodes() {
        layouts.push(layout_node(graph, node.id(), style)?);
    }
    Ok(layouts)
}

/// Build hit-test slices for `hit_test_board`, topmost node first.
pub fn hit_targets(layouts: &[NodeLayout]) -> (Vec<PortAnchor>, Vec<NodeRect>) {
    let mut ports = Vec::new();
    let mut rects = Vec::with_capacity(layouts.len());
    for layout in layouts.iter().rev() {
        ports.extend(layout.inputs.iter().cloned());
        ports.extend(layout.outputs.iter().cloned());
        rects.push(layout.rect.clone());
    }
    (ports, rects)
}

/// View-space paint operation for a node body, header, or port.
#[derive(Debug, Clone, PartialEq)]
pub enum PaintOp {
    NodeBody {
        node: NodeId,
        min: Position,
        max: Position,
    },
    NodeHeader {
        node: NodeId,
        label: String,
        min: Position,
        max: Position,
    },
    Port {
        node: NodeId,
        port: String,
        direction: PortDirection,
        port_type: PortType,
        center: Position,
        radius: f64,
    },
}

/// Emit view-space `PaintOp`s for all nodes and ports in `graph`.
pub fn paint_nodes(
    graph: &Graph,
    viewport: &Viewport,
    style: &BoardStyle,
) -> Result<Vec<PaintOp>, KiteError> {
    let layouts = layout_board(graph, style)?;
    let mut ops = Vec::new();
    let radius = style.port_radius * viewport.scale();

    for (node, layout) in graph.nodes().iter().zip(layouts.iter()) {
        let origin = layout.rect.origin();
        let far = Position::new(
            origin.x() + layout.rect.width(),
            origin.y() + layout.rect.height(),
        )?;
        let body_min = viewport.to_view(origin)?;
        let body_max = viewport.to_view(far)?;
        ops.push(PaintOp::NodeBody {
            node: node.id().clone(),
            min: body_min,
            max: body_max,
        });

        let header_far = Position::new(
            origin.x() + layout.rect.width(),
            origin.y() + style.header_height,
        )?;
        let header_max = viewport.to_view(header_far)?;
        ops.push(PaintOp::NodeHeader {
            node: node.id().clone(),
            label: layout.label.clone(),
            min: body_min,
            max: header_max,
        });

        let port_decls = graph.registry().ports_for_kind(node.kind())?;
        for (anchor, decl) in layout.inputs.iter().zip(
            port_decls
                .iter()
                .filter(|d| d.direction == PortDirection::Input),
        ) {
            if !radius.is_finite() {
                return Err(KiteError::new(
                    "invalid_param",
                    format!("painted port radius is not finite: {radius:?}"),
                ));
            }
            let center = viewport.to_view(anchor.position())?;
            ops.push(PaintOp::Port {
                node: node.id().clone(),
                port: decl.name.clone(),
                direction: decl.direction,
                port_type: decl.port_type,
                center,
                radius,
            });
        }

        for (anchor, decl) in layout.outputs.iter().zip(
            port_decls
                .iter()
                .filter(|d| d.direction == PortDirection::Output),
        ) {
            if !radius.is_finite() {
                return Err(KiteError::new(
                    "invalid_param",
                    format!("painted port radius is not finite: {radius:?}"),
                ));
            }
            let center = viewport.to_view(anchor.position())?;
            ops.push(PaintOp::Port {
                node: node.id().clone(),
                port: decl.name.clone(),
                direction: decl.direction,
                port_type: decl.port_type,
                center,
                radius,
            });
        }
    }

    Ok(ops)
}

//! Canvas component 4 — camera viewport and graph/view coordinate transforms.

use crate::{KiteError, Position};

/// Camera over the analysis board, mapping between graph space and view space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Viewport {
    origin: Position,
    scale: f64,
}

impl Viewport {
    /// Construct a viewport at `origin` (graph point at view `(0, 0)`) and `scale` (`> 0`, finite).
    pub fn new(origin: Position, scale: f64) -> Result<Viewport, KiteError> {
        if !scale.is_finite() || scale <= 0.0 {
            return Err(KiteError::new(
                "invalid_scale",
                format!("viewport scale must be finite and > 0: {scale:?}"),
            ));
        }
        Ok(Self { origin, scale })
    }

    /// Identity viewport: origin `(0, 0)`, scale `1`.
    pub fn identity() -> Viewport {
        Self {
            origin: Position::new(0.0, 0.0).expect("0.0 is finite"),
            scale: 1.0,
        }
    }

    pub fn origin(&self) -> Position {
        self.origin
    }

    pub fn scale(&self) -> f64 {
        self.scale
    }

    pub fn with_origin(self, origin: Position) -> Viewport {
        Self {
            origin,
            scale: self.scale,
        }
    }

    pub fn with_scale(self, scale: f64) -> Result<Viewport, KiteError> {
        Self::new(self.origin, scale)
    }

    /// Transform a graph-space `Position` into view space: `(graph - origin) * scale`.
    pub fn to_view(&self, graph: Position) -> Result<Position, KiteError> {
        Position::new(
            (graph.x() - self.origin.x()) * self.scale,
            (graph.y() - self.origin.y()) * self.scale,
        )
    }

    /// Transform a view-space `Position` into graph space: `view / scale + origin`.
    pub fn to_graph(&self, view: Position) -> Result<Position, KiteError> {
        Position::new(
            view.x() / self.scale + self.origin.x(),
            view.y() / self.scale + self.origin.y(),
        )
    }
}

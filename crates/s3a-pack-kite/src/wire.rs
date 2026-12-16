//! Canvas component 5 — cubic Bezier wire geometry.

use crate::{KiteError, Position};

/// Cubic Bezier wire between an output `start` and an input `end`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicWire {
    start: Position,
    ctrl_start: Position,
    ctrl_end: Position,
    end: Position,
}

impl CubicWire {
    /// Construct a `CubicWire` with horizontal control offset `min(|end.x - start.x| / 2, max_offset)`.
    pub fn new(start: Position, end: Position, max_offset: f64) -> Result<CubicWire, KiteError> {
        if !max_offset.is_finite() || max_offset < 0.0 {
            return Err(KiteError::new(
                "invalid_offset",
                format!("max_offset must be finite and >= 0: {max_offset:?}"),
            ));
        }

        let half_span = (end.x() - start.x()).abs() / 2.0;
        let offset = half_span.min(max_offset);
        let ctrl_start = Position::new(start.x() + offset, start.y())?;
        let ctrl_end = Position::new(end.x() - offset, end.y())?;

        Ok(Self {
            start,
            ctrl_start,
            ctrl_end,
            end,
        })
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

    /// Evaluate the cubic Bezier at parameter `t` in `[0, 1]`.
    pub fn point_at(&self, t: f64) -> Result<Position, KiteError> {
        if !t.is_finite() || !(0.0..=1.0).contains(&t) {
            return Err(KiteError::new(
                "invalid_t",
                format!("t must be finite and in [0, 1]: {t:?}"),
            ));
        }

        let u = 1.0 - t;
        let w0 = u * u * u;
        let w1 = 3.0 * u * u * t;
        let w2 = 3.0 * u * t * t;
        let w3 = t * t * t;

        let x = w0 * self.start.x()
            + w1 * self.ctrl_start.x()
            + w2 * self.ctrl_end.x()
            + w3 * self.end.x();
        let y = w0 * self.start.y()
            + w1 * self.ctrl_start.y()
            + w2 * self.ctrl_end.y()
            + w3 * self.end.y();

        Position::new(x, y)
    }
}

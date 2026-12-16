//! s3a-pack-kite: KiteContext, KiteError, and hyper-tile / Edge open/render
//! (build-plan step 8, first slice).
//!
//! Every archive open path uses `s3a_engine::MmapReader::from_bytes` (DD-75).
//! The pack does not copy `tour.rs`'s type-82 consent branch or its
//! stride-blind 128 KiB unsealed walker.

mod board_hit;
mod board_paint;
mod board_wire;
mod connect;
mod consent;
mod content;
mod context;
mod error;
mod extract;
mod front_matter;
mod graph;
mod import_judgments;
mod open;
mod packed;
mod page;
mod port;
mod render;
mod report;
mod types;
mod verify;
mod viewport;
mod wire;

pub use board_hit::{hit_test_board, NodeRect, PortAnchor, WirePath};
pub use board_paint::{
    hit_targets, layout_board, layout_node, paint_nodes, BoardStyle, NodeLayout, PaintOp,
};
pub use board_wire::{
    paint_wires, rasterize_wires, wire_hit_targets, wire_paths, WireOp, WireStyle,
};
pub use connect::check_connect;
pub use consent::{ConsentClass, ConsentEval};
pub use content::tile_records_for_bytes;
pub use context::{Clock, KiteContext, ProcessClock, REQUIRED_UA_FONTS};
pub use error::KiteError;
pub use extract::extract_for_bytes;
pub use front_matter::{parse_front_matter, parse_front_matter_bytes, FrontMatter};
pub use graph::{
    Graph, GraphNode, KindRegistry, Link, LinkId, NodeId, NodeKind, PortArity, PortDecl,
    PortDirection, PortPresence, Position,
};
pub use import_judgments::{
    import_judgments_for_bytes, ImportJudgmentsOptions, ImportJudgmentsReceipt,
};
#[cfg(unix)]
pub use open::open_path;
pub use open::{
    close, hit_test, open, open_verified, proceed_to_warehouse, scholar_paper_records,
    tile_descriptors_for_bytes, verification_report, Handle, ScholarRoots,
};
pub use page::render_page;
pub use port::{port_compatible, PortSubtypes, PortType, SubtypeDecl};
pub use render::{
    render_floor_detail, render_floor_transition, render_manifest, render_warehouse, RenderFrame,
    SemanticNode, TextRun, PAINT_BACKGROUND,
};
pub use report::KiteVerificationReport;
pub use types::{
    ExtractOutcome, ExtractSelector, ExtractedSlab, Hit, RecordFieldValue, TileContent,
    TileDescriptor, TileRecordContent, TileSealVerdict, TileSelector,
};
pub use verify::DerivedVerification;
pub use viewport::Viewport;
pub use wire::CubicWire;

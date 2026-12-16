use crate::{LinkId, NodeId};

/// `hit_test` result (§5.1). Pure: does not change handle state (DD-97).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hit {
    Continue,
    Floor(u32),
    Select { paper_id: String },
    Link { href: String },
    None,
    Port { node: NodeId, port: String },
    Wire { link: LinkId },
    Node { node: NodeId },
    Board,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    HyperTile,
    Edge,
    Unsupported,
    /// Step 8c (§5.2.5): a Markdown document.
    Wiki,
    /// Step 8c (§5.2.5): a local HTML document.
    Html,
    /// Step 8c (§5.2.5, DD-14): anything else (PDF, extensionless, ...).
    Other,
}

impl Kind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::HyperTile => "hyper-tile",
            Self::Edge => "edge",
            Self::Unsupported => "unsupported",
            Self::Wiki => "wiki",
            Self::Html => "html",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FirstView {
    Manifest,
    Header,
    Banner,
    /// Step 8c (§5.1): wiki / html / other open on the page view.
    Page,
}

impl FirstView {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Header => "header",
            Self::Banner => "banner",
            Self::Page => "page",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Floor {
    pub index: u32,
    pub type_id: u32,
    pub record_count: u32,
    pub size_bytes: u32,
    pub payload_hash_short: String,
}

/// Seal verdict for a tile descriptor (Navigator, Dec 15, 2026). The
/// verdict is the file-level verification result applied to valid
/// floors only: `Sealed`/`Unsealed`/`SealFailed` are reported only
/// where derivation actually checked the seal; anything else is
/// `NotChecked` and must never render as sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileSealVerdict {
    Sealed,
    Unsealed,
    SealFailed,
    NotChecked,
}

/// Public tile descriptor for viewers/agents (Navigator, Dec 15,
/// 2026): one valid floor's index, type, record count, size, and
/// seal verdict. Invalid/torn tiles are absent, matching floors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileDescriptor {
    pub index: u32,
    pub type_id: u32,
    pub record_count: u32,
    pub size_bytes: u32,
    pub seal: TileSealVerdict,
}

#[derive(Debug, Clone)]
pub(crate) enum ManifestState {
    Text(String),
    Absent,
    NotUtf8,
    Unsupported { banner: String },
}

/// Derived Edge header-sheet components (§5.4 item 3): only fields present.
#[derive(Debug, Clone)]
pub(crate) struct EdgeHeaderInfo {
    pub stride: usize,
    pub tile_count: u32,
    pub file_uuid: [u64; 2],
    pub generation: u64,
    pub created_timestamp: u64,
    /// First DeviceIdentityRecord in tile order, if any.
    pub device: Option<EdgeDeviceInfo>,
}

#[derive(Debug, Clone)]
pub(crate) struct EdgeDeviceInfo {
    pub device_id: [u8; 16],
    pub hardware_model: String,
    pub firmware_version: [u16; 4],
}

/// Which tiles a content read selects (Navigator, Dec 15, 2026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileSelector {
    All,
    Index(u32),
    Type(u32),
}

/// One stored record field value, as decoded. No formatting loss:
/// integers stay integers, text stays text, nested v2 paper fields
/// keep their shape.
#[derive(Debug, Clone, PartialEq)]
pub enum RecordFieldValue {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    F64(f64),
    Text(String),
    List(Vec<RecordFieldValue>),
    Object(Vec<(String, RecordFieldValue)>),
}

/// Which slab/document a selective unpack extracts (Navigator,
/// Dec 15, 2026): the manifest is the tape catalog; extract unpacks
/// exactly the slab needed. `Type` concatenates every matching
/// tile's payload in index order. `Key` reads a Tile 23 document,
/// reassembling chunked documents from their chunk tiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractSelector {
    Index(u32),
    Type(u32),
    Key(String),
}

/// One slab unpacked by an extract: where it lives in the archive
/// (byte offset + slot size), its type, payload size, role in the
/// extraction ("tile", "document", "chunk_manifest", "chunk"), and
/// seal verdict. The catalog receipt names every slab touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSlab {
    pub index: u32,
    pub type_id: u32,
    pub offset: u64,
    pub size_bytes: u64,
    pub payload_bytes: u64,
    pub role: &'static str,
    pub seal: TileSealVerdict,
}

/// Result of a selective unpack: the extracted bytes, the slabs they
/// came from, seal verdict, and hash verification. For chunked
/// documents `expected_sha256`/`expected_bytes` come from the chunk
/// manifest and `hash_verified` is the honest comparison — `Some(false)`
/// on mismatch, never smoothed over. Plain extracts have no expected
/// hash (`None`); `sha256` always describes the returned bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractOutcome {
    pub data: Vec<u8>,
    pub slabs: Vec<ExtractedSlab>,
    pub seal: TileSealVerdict,
    pub sha256: String,
    pub expected_sha256: Option<String>,
    pub expected_bytes: Option<u64>,
    pub hash_verified: Option<bool>,
    pub warnings: Vec<String>,
}

/// One decoded record from a tile: its index within the tile, its
/// kind, and its fields as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct TileRecordContent {
    pub record_index: u32,
    pub kind: &'static str,
    pub fields: Vec<(String, RecordFieldValue)>,
}

/// Decoded contents of one tile (Navigator, Dec 15, 2026): the tile
/// descriptor (type/record-count/size/seal verdict) plus records up
/// to the caller's limit. `unreadable` states why contents could not
/// be decoded (unknown type, CRC mismatch, unsupported layout) —
/// records are never fabricated. Records withheld by a
/// consent-withdrawn mark are excluded and counted, matching
/// `scholar_paper_records`.
#[derive(Debug, Clone, PartialEq)]
pub struct TileContent {
    pub descriptor: TileDescriptor,
    pub records: Vec<TileRecordContent>,
    /// Decoded records attributable to this tile before the limit
    /// (withheld records excluded; see `withheld_count`).
    pub total_records: u64,
    pub truncated: bool,
    pub withheld_count: u32,
    pub unreadable: Option<String>,
}

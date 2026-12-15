//! S3A Navigator shell view model (step 12, GPUI shell first).
//!
//! Headless logic lives here so it is testable without a window; the
//! GPUI binary renders exactly this model. Read-only by design: no
//! sealing, no editing, no ranking, no network.

use std::path::PathBuf;

/// File magic for S3A archives (SPEC §5.2.5: bytes begin with `S3A1`).
pub const S3A_MAGIC: &[u8; 4] = b"S3A1";
/// Hyper-tile file header size in bytes (SPEC: slots start at 512).
pub const FILE_HEADER_SIZE: usize = 512;
/// Hyper-tile stride in bytes (128 KiB).
pub const HYPER_TILE_SIZE: usize = 128 * 1024;

/// Seal state as shown to the viewer. Text label is the non-color cue;
/// color alone never carries the meaning (accessibility cost named in
/// the design note).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealState {
    Sealed,
    Unsealed,
    SealFailed,
    /// Not yet verified by the engine. The shell must never present
    /// this as sealed.
    Unverified,
}

impl SealState {
    pub fn label(self) -> &'static str {
        match self {
            SealState::Sealed => "sealed",
            SealState::Unsealed => "unsealed",
            SealState::SealFailed => "seal failed",
            SealState::Unverified => "unverified",
        }
    }
}

/// One tile as the engine/pack layer describes it. The shell does not
/// parse tile headers itself; descriptors come from the verified
/// listing layer when wired, and from slot enumeration (type unknown,
/// seal unverified) until then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileDescriptor {
    pub index: u32,
    /// `None` when the type is not yet known (slot enumeration only).
    pub type_id: Option<u32>,
    pub record_count: Option<u32>,
    pub size_bytes: u64,
    pub seal: SealState,
}

/// Human label for a tile type. First-cut kinds (Ashley, Dec 15):
/// Tile 10 decision ledger, 11 AI trace, 12 corpus, 18 agents.
pub fn tile_kind_label(type_id: Option<u32>) -> &'static str {
    match type_id {
        Some(10) => "Decision ledger",
        Some(11) => "AI trace",
        Some(12) => "Corpus",
        Some(18) => "Agent registry",
        Some(78) => "Manifest",
        Some(_) => "Tile",
        None => "Tile (type not yet verified)",
    }
}

/// Whether a tile kind renders in the first cut.
pub fn is_first_cut(type_id: Option<u32>) -> bool {
    matches!(type_id, Some(10) | Some(11) | Some(12) | Some(18))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileRow {
    pub index: u32,
    pub kind_label: &'static str,
    pub type_id: Option<u32>,
    pub record_count: Option<u32>,
    pub size_bytes: u64,
    pub seal_label: &'static str,
    pub first_cut: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultView {
    pub name: String,
    pub rows: Vec<TileRow>,
    /// Trailing partial tile present (torn tail); shown, never hidden.
    pub torn_tail: bool,
}

impl VaultView {
    pub fn summary(&self) -> String {
        let first_cut = self.rows.iter().filter(|r| r.first_cut).count();
        format!(
            "{}: {} tile(s), {} in first-cut kinds{}",
            self.name,
            self.rows.len(),
            first_cut,
            if self.torn_tail { ", torn tail present" } else { "" }
        )
    }

    /// Plain-text rendering of the same model the GPUI window shows.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.summary());
        out.push('\n');
        for row in &self.rows {
            out.push_str(&format!(
                "  [{:>3}] {:<28} type={} records={} bytes={} seal={}\n",
                row.index,
                row.kind_label,
                row.type_id.map(|t| t.to_string()).unwrap_or_else(|| "?".into()),
                row.record_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "?".into()),
                row.size_bytes,
                row.seal_label,
            ));
        }
        out
    }
}

/// Build the view from tile descriptors, in tile-index order.
pub fn build_vault_view(name: &str, mut tiles: Vec<TileDescriptor>, torn_tail: bool) -> VaultView {
    tiles.sort_by_key(|t| t.index);
    let rows = tiles
        .into_iter()
        .map(|t| TileRow {
            index: t.index,
            kind_label: tile_kind_label(t.type_id),
            type_id: t.type_id,
            record_count: t.record_count,
            size_bytes: t.size_bytes,
            seal_label: t.seal.label(),
            first_cut: is_first_cut(t.type_id),
        })
        .collect();
    VaultView {
        name: name.to_string(),
        rows,
        torn_tail,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellError {
    /// Bytes do not begin with the S3A magic.
    NotS3a,
    /// File shorter than the 512-byte header.
    TooShort { len: usize },
}

impl std::fmt::Display for ShellError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ShellError::NotS3a => write!(f, "not an S3A file (missing S3A1 magic)"),
            ShellError::TooShort { len } => {
                write!(f, "file too short for S3A header: {len} byte(s)")
            }
        }
    }
}

impl std::error::Error for ShellError {}

/// Inspect raw `.s3a` bytes at slot level: validate magic and header,
/// enumerate hyper-tile slots. Tile types and seal state stay
/// explicitly unverified here — verification is the engine/pack
/// layer's job, and the shell never claims a seal it did not check.
pub fn inspect_s3a_bytes(name: &str, bytes: &[u8]) -> Result<VaultView, ShellError> {
    if bytes.len() < 4 || &bytes[..4] != S3A_MAGIC {
        return Err(ShellError::NotS3a);
    }
    if bytes.len() < FILE_HEADER_SIZE {
        return Err(ShellError::TooShort { len: bytes.len() });
    }
    let body = bytes.len() - FILE_HEADER_SIZE;
    let slots = body / HYPER_TILE_SIZE;
    let torn_tail = body % HYPER_TILE_SIZE != 0;
    let tiles = (0..slots)
        .map(|i| TileDescriptor {
            index: i as u32,
            type_id: None,
            record_count: None,
            size_bytes: HYPER_TILE_SIZE as u64,
            seal: SealState::Unverified,
        })
        .collect();
    Ok(build_vault_view(name, tiles, torn_tail))
}

/// Parse the single `.s3a` path argument (file-association entry:
/// double-click passes the path as argv[1]).
pub fn parse_args<I, S>(args: I) -> Result<PathBuf, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    match args.len() {
        0 => Err("usage: s3a-navigator <file.s3a>".to_string()),
        1 => {
            let path = PathBuf::from(&args[0]);
            let is_s3a = path
                .extension()
                .map(|e| e.eq_ignore_ascii_case("s3a"))
                .unwrap_or(false);
            if is_s3a {
                Ok(path)
            } else {
                Err(format!("not an .s3a file: {}", args[0]))
            }
        }
        _ => Err("usage: s3a-navigator <file.s3a> (one file)".to_string()),
    }
}

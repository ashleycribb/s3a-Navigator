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
        Some(23) => "Document store",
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
            if self.torn_tail {
                ", torn tail present"
            } else {
                ""
            }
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
                row.type_id
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "?".into()),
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

/// Agent-facing manifest schema. Bump on any breaking shape change;
/// agents key off `schema` + `schema_version`, never off field order.
pub const MANIFEST_SCHEMA: &str = "s3a-navigator-manifest";
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// One tile slot in the agent manifest. `None` fields serialize as
/// JSON null: unknown is stated, never invented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestTile {
    pub index: u32,
    pub type_id: Option<u32>,
    /// First-cut kind name ("Corpus", ...) when type is known.
    pub kind: Option<&'static str>,
    /// `None` when type unknown — membership unknown, not false.
    pub first_cut: Option<bool>,
    pub record_count: Option<u32>,
    pub size_bytes: u64,
    pub seal_state: &'static str,
}

/// Machine-readable manifest of an `.s3a` file for agents: what is in
/// this backup, without the GUI. Read-only; seal state stays
/// `unverified` until the engine/pack layer checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub magic_valid: bool,
    pub header_valid: bool,
    pub torn_tail: bool,
    pub trailing_bytes: u64,
    pub tiles: Vec<ManifestTile>,
    /// Where tile descriptors came from: "engine" when the pack/engine
    /// listing supplied them, "slot-enumeration" when slots were only
    /// counted (types/seals unknown). Additive in schema v1.
    pub descriptor_source: &'static str,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Build a manifest from raw bytes. Never fails: an invalid file
/// still yields a manifest whose errors say why, so an agent can
/// report the backup's state instead of crashing on it.
pub fn manifest_for_bytes(path: &str, bytes: &[u8]) -> Manifest {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let magic_valid = bytes.len() >= 4 && &bytes[..4] == S3A_MAGIC;
    let header_valid = magic_valid && bytes.len() >= FILE_HEADER_SIZE;
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    if !magic_valid {
        errors.push("not an S3A file (missing S3A1 magic)".to_string());
    } else if !header_valid {
        errors.push(format!(
            "file too short for S3A header: {} byte(s)",
            bytes.len()
        ));
    }
    let (tiles, torn_tail, trailing_bytes) = if header_valid {
        let body = bytes.len() - FILE_HEADER_SIZE;
        let slots = body / HYPER_TILE_SIZE;
        let trailing = (body % HYPER_TILE_SIZE) as u64;
        if trailing != 0 {
            warnings.push(format!(
                "torn tail: {trailing} trailing byte(s) after last full tile slot"
            ));
        }
        let tiles = (0..slots)
            .map(|i| ManifestTile {
                index: i as u32,
                type_id: None,
                kind: None,
                first_cut: None,
                record_count: None,
                size_bytes: HYPER_TILE_SIZE as u64,
                seal_state: SealState::Unverified.label(),
            })
            .collect();
        (tiles, trailing != 0, trailing)
    } else {
        (Vec::new(), false, 0)
    };
    Manifest {
        path: path.to_string(),
        name,
        size_bytes: bytes.len() as u64,
        magic_valid,
        header_valid,
        torn_tail,
        trailing_bytes,
        tiles,
        descriptor_source: "slot-enumeration",
        warnings,
        errors,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_opt_u32(v: Option<u32>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
}

impl Manifest {
    /// Stable JSON rendering (hand-rolled: zero new dependencies).
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{MANIFEST_SCHEMA}\",\n"));
        out.push_str(&format!(
            "  \"schema_version\": {MANIFEST_SCHEMA_VERSION},\n"
        ));
        out.push_str(&format!("  \"path\": \"{}\",\n", json_escape(&self.path)));
        out.push_str(&format!("  \"name\": \"{}\",\n", json_escape(&self.name)));
        out.push_str(&format!("  \"size_bytes\": {},\n", self.size_bytes));
        out.push_str(&format!("  \"magic_valid\": {},\n", self.magic_valid));
        out.push_str(&format!("  \"header_valid\": {},\n", self.header_valid));
        out.push_str(&format!("  \"torn_tail\": {},\n", self.torn_tail));
        out.push_str(&format!("  \"trailing_bytes\": {},\n", self.trailing_bytes));
        out.push_str(&format!("  \"tile_slot_count\": {},\n", self.tiles.len()));
        out.push_str(&format!(
            "  \"descriptor_source\": \"{}\",\n",
            self.descriptor_source
        ));
        out.push_str("  \"tiles\": [");
        if self.tiles.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, t) in self.tiles.iter().enumerate() {
                let kind = t
                    .kind
                    .map(|k| format!("\"{}\"", json_escape(k)))
                    .unwrap_or_else(|| "null".into());
                let first_cut = t
                    .first_cut
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "null".into());
                out.push_str(&format!(
                    "    {{\"index\": {}, \"type_id\": {}, \"kind\": {}, \"first_cut\": {}, \"record_count\": {}, \"size_bytes\": {}, \"seal_state\": \"{}\"}}{}\n",
                    t.index,
                    json_opt_u32(t.type_id),
                    kind,
                    first_cut,
                    json_opt_u32(t.record_count),
                    t.size_bytes,
                    t.seal_state,
                    if i + 1 < self.tiles.len() { "," } else { "" },
                ));
            }
            out.push_str("  ],\n");
        }
        let list = |items: &[String]| -> String {
            let inner: Vec<String> = items
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect();
            format!("[{}]", inner.join(", "))
        };
        out.push_str(&format!("  \"warnings\": {},\n", list(&self.warnings)));
        out.push_str(&format!("  \"errors\": {}\n", list(&self.errors)));
        out.push_str("}\n");
        out
    }
}

/// Default per-tile record cap in records mode: contents are
/// agent-readable without dumping a huge tile by default.
pub const DEFAULT_RECORD_LIMIT: usize = 100;

/// CLI options: one `.s3a` path, agent manifest mode, and agent
/// records mode (`--records` / `--tile` / `--type` / `--limit`,
/// which imply JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub path: PathBuf,
    pub json: bool,
    pub records: bool,
    pub tile: Option<u32>,
    pub tile_type: Option<u32>,
    pub limit: usize,
    /// Tape-catalog selective unpack selector (`--extract`).
    pub extract: Option<ExtractSelector>,
    /// Extract output path (`--out`); `-` = bytes to stdout,
    /// receipt JSON to stderr.
    pub out: Option<String>,
}

impl CliArgs {
    pub fn selector(&self) -> TileSelector {
        match (self.tile, self.tile_type) {
            (Some(i), _) => TileSelector::Index(i),
            (_, Some(t)) => TileSelector::Type(t),
            _ => TileSelector::All,
        }
    }
}

/// Parse CLI args: `[--json] [--records] [--tile N] [--type N]
/// [--limit N] <file.s3a>` in any order (`--tile=N` form accepted).
/// Unknown flags and `--tile`+`--type` together are errors, never
/// silently ignored.
pub fn parse_cli_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut json = false;
    let mut records = false;
    let mut tile: Option<u32> = None;
    let mut tile_type: Option<u32> = None;
    let mut limit = DEFAULT_RECORD_LIMIT;
    let mut extract: Option<ExtractSelector> = None;
    let mut out: Option<String> = None;
    let mut paths: Vec<String> = Vec::new();
    let mut iter = args.into_iter().map(|s| s.as_ref().to_string()).peekable();
    let parse_u32 = |flag: &str, value: &str| -> Result<u32, String> {
        value
            .parse::<u32>()
            .map_err(|_| format!("{flag} expects a non-negative integer, got {value}"))
    };
    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |flag: &str| -> Result<String, String> {
            match &inline {
                Some(v) => Ok(v.clone()),
                None => iter.next().ok_or_else(|| format!("{flag} expects a value")),
            }
        };
        match flag.as_str() {
            "--json" => json = true,
            "--records" => records = true,
            "--tile" => {
                records = true;
                tile = Some(parse_u32("--tile", &value("--tile")?)?);
            }
            "--type" => {
                records = true;
                tile_type = Some(parse_u32("--type", &value("--type")?)?);
            }
            "--limit" => {
                records = true;
                limit = parse_u32("--limit", &value("--limit")?)? as usize;
            }
            "--extract" => {
                extract = Some(ExtractSelector::parse(&value("--extract")?)?);
            }
            "--out" => {
                out = Some(value("--out")?);
            }
            other if other.starts_with("--") => {
                return Err(format!("unknown flag: {other}"));
            }
            _ => paths.push(arg),
        }
    }
    if tile.is_some() && tile_type.is_some() {
        return Err("--tile and --type cannot be combined".to_string());
    }
    if extract.is_some() && records {
        return Err("--extract cannot be combined with records mode".to_string());
    }
    if extract.is_some() && out.is_none() {
        return Err("--extract requires --out <path> (or --out - for stdout)".to_string());
    }
    if extract.is_none() && out.is_some() {
        return Err("--out is only valid with --extract".to_string());
    }
    match paths.len() {
        1 => Ok(CliArgs {
            path: parse_args(paths)?,
            json: json || records,
            records,
            tile,
            tile_type,
            limit,
            extract,
            out,
        }),
        _ => Err(
            "usage: s3a-navigator [--json] [--records] [--tile N | --type N] [--limit N] [--extract index:N|type:N|key:KEY --out PATH] <file.s3a>"
                .to_string(),
        ),
    }
}

/// Seal verdict as the engine/pack layer reports it. Only an explicit
/// verified verdict may render as sealed/unsealed/failed; anything the
/// engine did not check stays `Unverified` in the shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineSeal {
    VerifiedSealed,
    VerifiedUnsealed,
    VerificationFailed,
    NotChecked,
}

impl EngineSeal {
    fn to_seal_state(self) -> SealState {
        match self {
            EngineSeal::VerifiedSealed => SealState::Sealed,
            EngineSeal::VerifiedUnsealed => SealState::Unsealed,
            EngineSeal::VerificationFailed => SealState::SealFailed,
            EngineSeal::NotChecked => SealState::Unverified,
        }
    }
}

/// One tile descriptor from the engine/pack listing layer (the pack's
/// floor list: index, type_id, record_count, size_bytes, plus the
/// verification verdict). The shell consumes descriptors through this
/// boundary; it does not parse tile headers or verify seals itself.
///
/// Wired Dec 15, 2026: `s3a-pack-kite` exposes
/// `tile_descriptors_for_bytes`; `PackTileDescriptorSource` adapts it
/// to this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineTile {
    pub index: u32,
    pub type_id: u32,
    pub record_count: Option<u32>,
    pub size_bytes: Option<u64>,
    pub seal: EngineSeal,
}

/// Source of engine tile descriptors for archive bytes. Implemented by
/// the pack/engine adapter when a public listing exists.
pub trait TileDescriptorSource {
    fn descriptors(&self, bytes: &[u8]) -> Result<Vec<EngineTile>, String>;
}

/// FLAG_PACKED_SLOTS (0x0040) in the file header flags (u16 LE at
/// offset 6): tiles back-to-back at slab size classes, so tile count
/// can exceed 128 KiB stride slots.
fn is_packed_slots(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && u16::from_le_bytes([bytes[6], bytes[7]]) & 0x0040 != 0
}

/// Merge engine descriptors into a slot-enumeration manifest: known
/// tiles gain type/kind/first-cut/record-count and their verified seal
/// state. Duplicate or out-of-range descriptors warn and do not apply;
/// tiles without a descriptor keep honest nulls/unverified. Packed
/// archives list every engine tile (count can exceed stride slots).

pub fn manifest_with_descriptors(path: &str, bytes: &[u8], descriptors: &[EngineTile]) -> Manifest {
    let mut manifest = manifest_for_bytes(path, bytes);
    if descriptors.is_empty() {
        return manifest;
    }
    manifest.descriptor_source = "engine";
    let packed = is_packed_slots(bytes);
    if packed {
        // Stride slot enumeration is meaningless for packed layout;
        // engine descriptors are the tile list, and bytes past the
        // packed tiles are the seal trailer (or a torn tail the
        // descriptor walk stopped at) — stated, not mislabeled torn.
        manifest.tiles.clear();
        manifest.warnings.retain(|w| !w.starts_with("torn tail:"));
        let packed_bytes: u64 = descriptors.iter().filter_map(|d| d.size_bytes).sum();
        let trailing = (bytes.len() as u64).saturating_sub(FILE_HEADER_SIZE as u64 + packed_bytes);
        manifest.trailing_bytes = trailing;
        manifest.torn_tail = false;
        if trailing != 0 {
            manifest.warnings.push(format!(
                "{trailing} trailing byte(s) after packed tiles (seal trailer or torn tail)"
            ));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for d in descriptors {
        if !seen.insert(d.index) {
            manifest.warnings.push(format!(
                "duplicate descriptor for tile {}; ignored",
                d.index
            ));
            continue;
        }
        match manifest.tiles.iter_mut().find(|t| t.index == d.index) {
            Some(tile) => {
                tile.type_id = Some(d.type_id);
                tile.kind = Some(tile_kind_label(Some(d.type_id)));
                tile.first_cut = Some(is_first_cut(Some(d.type_id)));
                tile.record_count = d.record_count;
                if let Some(size) = d.size_bytes {
                    tile.size_bytes = size;
                }
                tile.seal_state = d.seal.to_seal_state().label();
            }
            None if packed => manifest.tiles.push(ManifestTile {
                index: d.index,
                type_id: Some(d.type_id),
                kind: Some(tile_kind_label(Some(d.type_id))),
                first_cut: Some(is_first_cut(Some(d.type_id))),
                record_count: d.record_count,
                size_bytes: d.size_bytes.unwrap_or(0),
                seal_state: d.seal.to_seal_state().label(),
            }),
            None => manifest.warnings.push(format!(
                "descriptor for tile {} has no matching slot; ignored",
                d.index
            )),
        }
    }
    manifest.tiles.sort_by_key(|t| t.index);
    manifest
}

/// Vault view with engine descriptors merged over slot enumeration,
/// for the GUI/text listing. Same honesty rules as the manifest.
pub fn vault_view_with_descriptors(
    name: &str,
    bytes: &[u8],
    descriptors: &[EngineTile],
) -> Result<VaultView, ShellError> {
    let base = inspect_s3a_bytes(name, bytes)?;
    if is_packed_slots(bytes) && !descriptors.is_empty() {
        let tiles = descriptors
            .iter()
            .map(|d| TileDescriptor {
                index: d.index,
                type_id: Some(d.type_id),
                record_count: d.record_count,
                size_bytes: d.size_bytes.unwrap_or(0),
                seal: d.seal.to_seal_state(),
            })
            .collect();
        return Ok(build_vault_view(name, tiles, false));
    }
    let mut seen = std::collections::HashSet::new();
    let tiles = base
        .rows
        .iter()
        .map(|row| {
            let d = descriptors
                .iter()
                .find(|d| d.index == row.index && seen.insert(d.index));
            match d {
                Some(d) => TileDescriptor {
                    index: row.index,
                    type_id: Some(d.type_id),
                    record_count: d.record_count,
                    size_bytes: d.size_bytes.unwrap_or(row.size_bytes),
                    seal: d.seal.to_seal_state(),
                },
                None => TileDescriptor {
                    index: row.index,
                    type_id: row.type_id,
                    record_count: row.record_count,
                    size_bytes: row.size_bytes,
                    seal: SealState::Unverified,
                },
            }
        })
        .collect();
    Ok(build_vault_view(name, tiles, base.torn_tail))
}

/// Pack-backed descriptor source: `s3a-pack-kite`'s public
/// tile-descriptor listing (floors + verification verdict). No
/// pinned signer keys: seal verdicts are the pack derivation's,
/// exactly as reported.
pub struct PackTileDescriptorSource;

impl TileDescriptorSource for PackTileDescriptorSource {
    fn descriptors(&self, bytes: &[u8]) -> Result<Vec<EngineTile>, String> {
        let descriptors = s3a_pack_kite::tile_descriptors_for_bytes(bytes, &[])
            .map_err(|e| format!("{}: {}", e.code(), e.message()))?;
        Ok(descriptors
            .into_iter()
            .map(|d| EngineTile {
                index: d.index,
                type_id: d.type_id,
                record_count: Some(d.record_count),
                size_bytes: Some(d.size_bytes as u64),
                seal: match d.seal {
                    s3a_pack_kite::TileSealVerdict::Sealed => EngineSeal::VerifiedSealed,
                    s3a_pack_kite::TileSealVerdict::Unsealed => EngineSeal::VerifiedUnsealed,
                    s3a_pack_kite::TileSealVerdict::SealFailed => EngineSeal::VerificationFailed,
                    s3a_pack_kite::TileSealVerdict::NotChecked => EngineSeal::NotChecked,
                },
            })
            .collect())
    }
}

/// Manifest with descriptors from a source. Source failure falls
/// back to slot enumeration with a warning — honest nulls, never a
/// crash and never invented types/seals.
pub fn manifest_with_source(
    path: &str,
    bytes: &[u8],
    source: &dyn TileDescriptorSource,
) -> Manifest {
    match source.descriptors(bytes) {
        Ok(descriptors) => manifest_with_descriptors(path, bytes, &descriptors),
        Err(e) => {
            let mut manifest = manifest_for_bytes(path, bytes);
            manifest
                .warnings
                .push(format!("engine descriptors unavailable: {e}"));
            manifest
        }
    }
}

/// Vault view with descriptors from a source; same fallback rules.
pub fn vault_view_with_source(
    name: &str,
    bytes: &[u8],
    source: &dyn TileDescriptorSource,
) -> Result<VaultView, ShellError> {
    match source.descriptors(bytes) {
        Ok(descriptors) => vault_view_with_descriptors(name, bytes, &descriptors),
        Err(_) => inspect_s3a_bytes(name, bytes),
    }
}

/// Which tiles a records read selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TileSelector {
    All,
    Index(u32),
    Type(u32),
}

impl TileSelector {
    fn describe(self) -> String {
        match self {
            TileSelector::All => "all".to_string(),
            TileSelector::Index(i) => format!("index:{i}"),
            TileSelector::Type(t) => format!("type:{t}"),
        }
    }
}

/// One stored record field value in the records report.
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

#[derive(Debug, Clone, PartialEq)]
pub struct TileRecord {
    pub record_index: u32,
    pub kind: &'static str,
    pub fields: Vec<(String, RecordFieldValue)>,
}

/// One tile's decoded contents with descriptor and seal state
/// attached, so an agent reads contents and knows how much to
/// trust them.
#[derive(Debug, Clone, PartialEq)]
pub struct RecordsTile {
    pub index: u32,
    pub type_id: Option<u32>,
    pub kind: Option<&'static str>,
    pub first_cut: Option<bool>,
    pub record_count: Option<u32>,
    pub size_bytes: u64,
    pub seal_state: &'static str,
    pub total_records: u64,
    pub truncated: bool,
    pub withheld_count: u32,
    pub unreadable: Option<String>,
    pub records: Vec<TileRecord>,
}

/// Agent records schema. Bump on breaking shape change.
pub const RECORDS_SCHEMA: &str = "s3a-navigator-records";
pub const RECORDS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct RecordsReport {
    pub path: String,
    pub name: String,
    pub selector: String,
    pub limit: usize,
    pub tiles: Vec<RecordsTile>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Source of decoded tile contents for archive bytes.
pub trait TileRecordSource {
    fn tile_contents(
        &self,
        bytes: &[u8],
        selector: TileSelector,
        limit: usize,
    ) -> Result<Vec<RecordsTile>, String>;
}

/// Pack-backed record source: `s3a-pack-kite`'s
/// `tile_records_for_bytes` (valid floors, CRC-checked payloads,
/// consent-mark withholding, seal verdict per tile). No pinned
/// signer keys, matching the descriptor source.
pub struct PackTileRecordSource;

impl TileRecordSource for PackTileRecordSource {
    fn tile_contents(
        &self,
        bytes: &[u8],
        selector: TileSelector,
        limit: usize,
    ) -> Result<Vec<RecordsTile>, String> {
        let pack_selector = match selector {
            TileSelector::All => s3a_pack_kite::TileSelector::All,
            TileSelector::Index(i) => s3a_pack_kite::TileSelector::Index(i),
            TileSelector::Type(t) => s3a_pack_kite::TileSelector::Type(t),
        };
        let contents = s3a_pack_kite::tile_records_for_bytes(bytes, &[], pack_selector, limit)
            .map_err(|e| format!("{}: {}", e.code(), e.message()))?;
        Ok(contents
            .into_iter()
            .map(|c| RecordsTile {
                index: c.descriptor.index,
                type_id: Some(c.descriptor.type_id),
                kind: Some(tile_kind_label(Some(c.descriptor.type_id))),
                first_cut: Some(is_first_cut(Some(c.descriptor.type_id))),
                record_count: Some(c.descriptor.record_count),
                size_bytes: c.descriptor.size_bytes as u64,
                seal_state: match c.descriptor.seal {
                    s3a_pack_kite::TileSealVerdict::Sealed => SealState::Sealed.label(),
                    s3a_pack_kite::TileSealVerdict::Unsealed => SealState::Unsealed.label(),
                    s3a_pack_kite::TileSealVerdict::SealFailed => SealState::SealFailed.label(),
                    s3a_pack_kite::TileSealVerdict::NotChecked => SealState::Unverified.label(),
                },
                total_records: c.total_records,
                truncated: c.truncated,
                withheld_count: c.withheld_count,
                unreadable: c.unreadable,
                records: c
                    .records
                    .into_iter()
                    .map(|r| TileRecord {
                        record_index: r.record_index,
                        kind: r.kind,
                        fields: r
                            .fields
                            .into_iter()
                            .map(|(n, v)| (n, convert_value(v)))
                            .collect(),
                    })
                    .collect(),
            })
            .collect())
    }
}

fn convert_value(v: s3a_pack_kite::RecordFieldValue) -> RecordFieldValue {
    use s3a_pack_kite::RecordFieldValue as P;
    match v {
        P::Null => RecordFieldValue::Null,
        P::Bool(b) => RecordFieldValue::Bool(b),
        P::U64(n) => RecordFieldValue::U64(n),
        P::I64(n) => RecordFieldValue::I64(n),
        P::F64(n) => RecordFieldValue::F64(n),
        P::Text(s) => RecordFieldValue::Text(s),
        P::List(items) => RecordFieldValue::List(items.into_iter().map(convert_value).collect()),
        P::Object(fields) => RecordFieldValue::Object(
            fields
                .into_iter()
                .map(|(n, v)| (n, convert_value(v)))
                .collect(),
        ),
    }
}

/// Records report from a source. Source failure is an error in the
/// report (tiles empty), never fabricated contents.
pub fn records_report_with_source(
    path: &str,
    bytes: &[u8],
    selector: TileSelector,
    limit: usize,
    source: &dyn TileRecordSource,
) -> RecordsReport {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let mut report = RecordsReport {
        path: path.to_string(),
        name,
        selector: selector.describe(),
        limit,
        tiles: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
    };
    match source.tile_contents(bytes, selector, limit) {
        Ok(tiles) => {
            if tiles.is_empty() {
                report
                    .warnings
                    .push("no tiles matched the selector".to_string());
            }
            report.tiles = tiles;
        }
        Err(e) => report.errors.push(e),
    }
    report
}

fn json_value(v: &RecordFieldValue) -> String {
    match v {
        RecordFieldValue::Null => "null".to_string(),
        RecordFieldValue::Bool(b) => b.to_string(),
        RecordFieldValue::U64(n) => n.to_string(),
        RecordFieldValue::I64(n) => n.to_string(),
        // Non-finite floats are not JSON; state null, never invent.
        RecordFieldValue::F64(n) if n.is_finite() => format!("{n}"),
        RecordFieldValue::F64(_) => "null".to_string(),
        RecordFieldValue::Text(s) => format!("\"{}\"", json_escape(s)),
        RecordFieldValue::List(items) => {
            let inner: Vec<String> = items.iter().map(json_value).collect();
            format!("[{}]", inner.join(", "))
        }
        RecordFieldValue::Object(fields) => {
            let inner: Vec<String> = fields
                .iter()
                .map(|(n, v)| format!("\"{}\": {}", json_escape(n), json_value(v)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

impl RecordsReport {
    /// Stable JSON rendering (hand-rolled: zero new dependencies).
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{RECORDS_SCHEMA}\",\n"));
        out.push_str(&format!(
            "  \"schema_version\": {RECORDS_SCHEMA_VERSION},\n"
        ));
        out.push_str(&format!("  \"path\": \"{}\",\n", json_escape(&self.path)));
        out.push_str(&format!("  \"name\": \"{}\",\n", json_escape(&self.name)));
        out.push_str(&format!(
            "  \"selector\": \"{}\",\n",
            json_escape(&self.selector)
        ));
        out.push_str(&format!("  \"limit\": {},\n", self.limit));
        out.push_str("  \"tiles\": [");
        if self.tiles.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, tile) in self.tiles.iter().enumerate() {
                let kind = tile
                    .kind
                    .map(|k| format!("\"{}\"", json_escape(k)))
                    .unwrap_or_else(|| "null".into());
                let first_cut = tile
                    .first_cut
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "null".into());
                let unreadable = tile
                    .unreadable
                    .as_ref()
                    .map(|u| format!("\"{}\"", json_escape(u)))
                    .unwrap_or_else(|| "null".into());
                out.push_str(&format!(
                    "    {{\"index\": {}, \"type_id\": {}, \"kind\": {}, \"first_cut\": {}, \"record_count\": {}, \"size_bytes\": {}, \"seal_state\": \"{}\", \"total_records\": {}, \"returned_records\": {}, \"truncated\": {}, \"withheld_count\": {}, \"unreadable\": {}, \"records\": [",
                    tile.index,
                    json_opt_u32(tile.type_id),
                    kind,
                    first_cut,
                    json_opt_u32(tile.record_count),
                    tile.size_bytes,
                    tile.seal_state,
                    tile.total_records,
                    tile.records.len(),
                    tile.truncated,
                    tile.withheld_count,
                    unreadable,
                ));
                if tile.records.is_empty() {
                    out.push_str("]}");
                } else {
                    out.push('\n');
                    for (j, rec) in tile.records.iter().enumerate() {
                        let fields: Vec<String> = rec
                            .fields
                            .iter()
                            .map(|(n, v)| format!("\"{}\": {}", json_escape(n), json_value(v)))
                            .collect();
                        out.push_str(&format!(
                            "      {{\"record_index\": {}, \"kind\": \"{}\", \"fields\": {{{}}}}}{}\n",
                            rec.record_index,
                            rec.kind,
                            fields.join(", "),
                            if j + 1 < tile.records.len() { "," } else { "" },
                        ));
                    }
                    out.push_str("    ]}");
                }
                out.push_str(if i + 1 < self.tiles.len() {
                    ",\n"
                } else {
                    "\n"
                });
            }
            out.push_str("  ],\n");
        }
        let list = |items: &[String]| -> String {
            let inner: Vec<String> = items
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect();
            format!("[{}]", inner.join(", "))
        };
        out.push_str(&format!("  \"warnings\": {},\n", list(&self.warnings)));
        out.push_str(&format!("  \"errors\": {}\n", list(&self.errors)));
        out.push_str("}\n");
        out
    }
}

/// Tape-catalog selective unpack selector (Navigator, Dec 15, 2026;
/// Ashley's QIC-150 analogy): the manifest is the catalog, extract
/// unpacks exactly the slab needed — by tile index, tile type, or
/// Tile 23 document key (chunked documents reassembled and
/// hash-verified by the pack layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractSelector {
    Index(u32),
    Type(u32),
    Key(String),
}

impl ExtractSelector {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (kind, value) = s
            .split_once(':')
            .ok_or_else(|| format!("--extract selector must be index:N, type:N, or key:KEY, got {s}"))?;
        match kind {
            "index" => value
                .parse::<u32>()
                .map(ExtractSelector::Index)
                .map_err(|_| format!("--extract index expects a non-negative integer, got {value}")),
            "type" => value
                .parse::<u32>()
                .map(ExtractSelector::Type)
                .map_err(|_| format!("--extract type expects a non-negative integer, got {value}")),
            "key" if !value.is_empty() => Ok(ExtractSelector::Key(value.to_string())),
            _ => Err(format!(
                "--extract selector must be index:N, type:N, or key:KEY, got {s}"
            )),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            ExtractSelector::Index(i) => format!("index:{i}"),
            ExtractSelector::Type(t) => format!("type:{t}"),
            ExtractSelector::Key(k) => format!("key:{k}"),
        }
    }
}

/// One slab unpacked by an extract, as named in the receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractSlab {
    pub index: u32,
    pub type_id: u32,
    pub kind: &'static str,
    pub offset: u64,
    pub size_bytes: u64,
    pub payload_bytes: u64,
    pub role: &'static str,
    pub seal_state: &'static str,
}

/// Extracted bytes plus their catalog receipt facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractData {
    pub data: Vec<u8>,
    pub slabs: Vec<ExtractSlab>,
    pub seal_state: &'static str,
    pub sha256: String,
    pub expected_sha256: Option<String>,
    pub expected_bytes: Option<u64>,
    pub hash_verified: Option<bool>,
    pub warnings: Vec<String>,
}

/// Source of selective unpacks for archive bytes.
pub trait TileExtractSource {
    fn extract(&self, bytes: &[u8], selector: &ExtractSelector) -> Result<ExtractData, String>;
}

/// Pack-backed extract source: `s3a-pack-kite`'s `extract_for_bytes`
/// (valid floors, CRC-checked payloads, chunk reassembly with
/// manifest SHA-256 verification). No pinned signer keys, matching
/// the descriptor/record sources.
pub struct PackTileExtractSource;

impl TileExtractSource for PackTileExtractSource {
    fn extract(&self, bytes: &[u8], selector: &ExtractSelector) -> Result<ExtractData, String> {
        let pack_selector = match selector {
            ExtractSelector::Index(i) => s3a_pack_kite::ExtractSelector::Index(*i),
            ExtractSelector::Type(t) => s3a_pack_kite::ExtractSelector::Type(*t),
            ExtractSelector::Key(k) => s3a_pack_kite::ExtractSelector::Key(k.clone()),
        };
        let seal_label = |seal: s3a_pack_kite::TileSealVerdict| match seal {
            s3a_pack_kite::TileSealVerdict::Sealed => SealState::Sealed.label(),
            s3a_pack_kite::TileSealVerdict::Unsealed => SealState::Unsealed.label(),
            s3a_pack_kite::TileSealVerdict::SealFailed => SealState::SealFailed.label(),
            s3a_pack_kite::TileSealVerdict::NotChecked => SealState::Unverified.label(),
        };
        let outcome = s3a_pack_kite::extract_for_bytes(bytes, &[], &pack_selector)
            .map_err(|e| format!("{}: {}", e.code(), e.message()))?;
        Ok(ExtractData {
            data: outcome.data,
            slabs: outcome
                .slabs
                .into_iter()
                .map(|s| ExtractSlab {
                    index: s.index,
                    type_id: s.type_id,
                    kind: tile_kind_label(Some(s.type_id)),
                    offset: s.offset,
                    size_bytes: s.size_bytes,
                    payload_bytes: s.payload_bytes,
                    role: s.role,
                    seal_state: seal_label(s.seal),
                })
                .collect(),
            seal_state: seal_label(outcome.seal),
            sha256: outcome.sha256,
            expected_sha256: outcome.expected_sha256,
            expected_bytes: outcome.expected_bytes,
            hash_verified: outcome.hash_verified,
            warnings: outcome.warnings,
        })
    }
}

/// Agent extract receipt schema. Bump on breaking shape change.
pub const EXTRACT_SCHEMA: &str = "s3a-navigator-extract";
pub const EXTRACT_SCHEMA_VERSION: u32 = 1;

/// JSON receipt for one selective unpack: what was unpacked, from
/// which slabs (offsets/sizes/roles), seal state, and hash
/// verification. The bytes themselves go to `--out`, never into the
/// receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReceipt {
    pub path: String,
    pub name: String,
    pub selector: String,
    pub output: Option<String>,
    pub data_len: u64,
    pub sha256: Option<String>,
    pub expected_sha256: Option<String>,
    pub expected_bytes: Option<u64>,
    pub hash_verified: Option<bool>,
    pub seal_state: &'static str,
    pub slabs: Vec<ExtractSlab>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

/// Extract via a source, returning the receipt and (on success) the
/// bytes. Source failure is an error in the receipt with no data,
/// never fabricated bytes. A hash mismatch still returns the data
/// with `hash_verified: Some(false)`; the caller decides whether to
/// write it (the CLI does not).
pub fn extract_report_with_source(
    path: &str,
    bytes: &[u8],
    selector: &ExtractSelector,
    output: Option<&str>,
    source: &dyn TileExtractSource,
) -> (ExtractReceipt, Option<Vec<u8>>) {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let mut receipt = ExtractReceipt {
        path: path.to_string(),
        name,
        selector: selector.describe(),
        output: output.map(|s| s.to_string()),
        data_len: 0,
        sha256: None,
        expected_sha256: None,
        expected_bytes: None,
        hash_verified: None,
        seal_state: SealState::Unverified.label(),
        slabs: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
    };
    match source.extract(bytes, selector) {
        Ok(extracted) => {
            receipt.data_len = extracted.data.len() as u64;
            receipt.sha256 = Some(extracted.sha256);
            receipt.expected_sha256 = extracted.expected_sha256;
            receipt.expected_bytes = extracted.expected_bytes;
            receipt.hash_verified = extracted.hash_verified;
            receipt.seal_state = extracted.seal_state;
            receipt.slabs = extracted.slabs;
            receipt.warnings = extracted.warnings;
            if receipt.hash_verified == Some(false) {
                receipt.warnings.push(
                    "hash verification failed: extracted bytes do not match the chunk manifest"
                        .to_string(),
                );
            }
            (receipt, Some(extracted.data))
        }
        Err(e) => {
            receipt.errors.push(e);
            (receipt, None)
        }
    }
}

impl ExtractReceipt {
    /// Stable JSON rendering (hand-rolled: zero new dependencies).
    pub fn to_json(&self) -> String {
        let opt_str = |v: &Option<String>| match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        };
        let opt_u64 = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
        let opt_bool = |v: Option<bool>| {
            v.map(|b| b.to_string()).unwrap_or_else(|| "null".into())
        };
        let list = |items: &[String]| -> String {
            let inner: Vec<String> = items
                .iter()
                .map(|s| format!("\"{}\"", json_escape(s)))
                .collect();
            format!("[{}]", inner.join(", "))
        };
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!("  \"schema\": \"{EXTRACT_SCHEMA}\",\n"));
        out.push_str(&format!(
            "  \"schema_version\": {EXTRACT_SCHEMA_VERSION},\n"
        ));
        out.push_str(&format!("  \"path\": \"{}\",\n", json_escape(&self.path)));
        out.push_str(&format!("  \"name\": \"{}\",\n", json_escape(&self.name)));
        out.push_str(&format!(
            "  \"selector\": \"{}\",\n",
            json_escape(&self.selector)
        ));
        out.push_str(&format!("  \"output\": {},\n", opt_str(&self.output)));
        out.push_str(&format!("  \"data_len\": {},\n", self.data_len));
        out.push_str(&format!("  \"sha256\": {},\n", opt_str(&self.sha256)));
        out.push_str(&format!(
            "  \"expected_sha256\": {},\n",
            opt_str(&self.expected_sha256)
        ));
        out.push_str(&format!(
            "  \"expected_bytes\": {},\n",
            opt_u64(self.expected_bytes)
        ));
        out.push_str(&format!(
            "  \"hash_verified\": {},\n",
            opt_bool(self.hash_verified)
        ));
        out.push_str(&format!("  \"seal_state\": \"{}\",\n", self.seal_state));
        out.push_str("  \"slabs\": [");
        if self.slabs.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, s) in self.slabs.iter().enumerate() {
                out.push_str(&format!(
                    "    {{\"index\": {}, \"type_id\": {}, \"kind\": \"{}\", \"offset\": {}, \"size_bytes\": {}, \"payload_bytes\": {}, \"role\": \"{}\", \"seal_state\": \"{}\"}}{}\n",
                    s.index,
                    s.type_id,
                    json_escape(s.kind),
                    s.offset,
                    s.size_bytes,
                    s.payload_bytes,
                    s.role,
                    s.seal_state,
                    if i + 1 < self.slabs.len() { "," } else { "" },
                ));
            }
            out.push_str("  ],\n");
        }
        out.push_str(&format!("  \"warnings\": {},\n", list(&self.warnings)));
        out.push_str(&format!("  \"errors\": {}\n", list(&self.errors)));
        out.push_str("}\n");
        out
    }
}

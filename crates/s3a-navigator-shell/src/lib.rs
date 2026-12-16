//! S3A Navigator shell view model (step 12, GPUI shell first).
//!
//! Headless logic lives here so it is testable without a window; the
//! GPUI binary renders exactly this model. The viewer is read-only
//! by design: no sealing, no editing, no ranking, no network. The
//! one write path is the separate explicit `--import-judgments`
//! mode (Dec 16, 2026), which writes a NEW archive and imports
//! suggestion-grade unless the human gate seals.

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
        Some(20) => "Verified claims",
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
    /// Researcher corpus front-end mode (`--corpus`): record ->
    /// clean -> interpret stages as JSON (implies JSON).
    pub corpus: bool,
    /// Extract output path (`--out`); `-` = bytes to stdout,
    /// receipt JSON to stderr. With `--import-judgments`, the NEW
    /// archive path (required, never `-`, never the input).
    pub out: Option<String>,
    /// Registry-to-Tile-20 judgment import mode
    /// (`--import-judgments registry.jsonl --into archive.s3a
    /// --out new.s3a`): a separate explicit write path, clearly
    /// not the read-only viewer.
    pub import: Option<ImportJudgmentsCli>,
}

/// `--import-judgments` options. Suggestion by default; `seal`
/// requires a named human in `sealed_by` (the gate is never
/// anonymous). `judged_at_sec` is the caller-asserted judged-at
/// for registry records that do not carry one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportJudgmentsCli {
    pub registry_path: String,
    pub seal: bool,
    pub sealed_by: Option<String>,
    pub sealed_at_sec: Option<u64>,
    pub judged_at_sec: Option<u64>,
    pub judge_model: String,
    pub judge_model_version: String,
    pub input_rung: String,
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
    let mut corpus = false;
    let mut out: Option<String> = None;
    let mut import_registry: Option<String> = None;
    let mut into: Option<String> = None;
    let mut seal = false;
    let mut sealed_by: Option<String> = None;
    let mut sealed_at_sec: Option<u64> = None;
    let mut judged_at_sec: Option<u64> = None;
    let mut judge_model = "gemini-decision-1".to_string();
    let mut judge_model_version = "unknown".to_string();
    let mut input_rung = "abstract".to_string();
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
            "--corpus" => corpus = true,
            "--extract" => {
                extract = Some(ExtractSelector::parse(&value("--extract")?)?);
            }
            "--out" => {
                out = Some(value("--out")?);
            }
            "--import-judgments" => {
                import_registry = Some(value("--import-judgments")?);
            }
            "--into" => {
                into = Some(value("--into")?);
            }
            "--seal" => seal = true,
            "--sealed-by" => {
                sealed_by = Some(value("--sealed-by")?);
            }
            "--sealed-at-sec" => {
                sealed_at_sec = Some(parse_u32("--sealed-at-sec", &value("--sealed-at-sec")?)? as u64);
            }
            "--judged-at-sec" => {
                judged_at_sec = Some(parse_u32("--judged-at-sec", &value("--judged-at-sec")?)? as u64);
            }
            "--judge-model" => {
                judge_model = value("--judge-model")?;
            }
            "--judge-model-version" => {
                judge_model_version = value("--judge-model-version")?;
            }
            "--input-rung" => {
                input_rung = value("--input-rung")?;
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
    if corpus && records {
        return Err("--corpus cannot be combined with records mode".to_string());
    }
    if corpus && extract.is_some() {
        return Err("--corpus cannot be combined with --extract".to_string());
    }
    if extract.is_some() && records {
        return Err("--extract cannot be combined with records mode".to_string());
    }
    let import = import_registry.map(|registry_path| ImportJudgmentsCli {
        registry_path,
        seal,
        sealed_by: sealed_by.clone(),
        sealed_at_sec,
        judged_at_sec,
        judge_model: judge_model.clone(),
        judge_model_version: judge_model_version.clone(),
        input_rung: input_rung.clone(),
    });
    if let Some(import) = &import {
        if records || corpus || extract.is_some() {
            return Err(
                "--import-judgments cannot be combined with viewer modes".to_string(),
            );
        }
        match &out {
            None => {
                return Err(
                    "--import-judgments requires --out <new.s3a> (never in place)".to_string(),
                )
            }
            Some(o) if o == "-" => {
                return Err("--import-judgments --out must be a new archive path, not -".to_string())
            }
            _ => {}
        }
        if import.seal
            && import
                .sealed_by
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
        {
            return Err("--seal requires --sealed-by <named human>".to_string());
        }
        if let Some(into_path) = &into {
            if paths.is_empty() {
                paths.push(into_path.clone());
            } else if paths.len() == 1 && &paths[0] != into_path {
                return Err("--into and the positional archive path disagree".to_string());
            }
        }
        if out.as_deref() == paths.first().map(|s| s.as_str()) {
            return Err("--out must differ from the input archive (never in place)".to_string());
        }
    } else {
        if into.is_some() || seal || sealed_by.is_some() {
            return Err("--into/--seal/--sealed-by are only valid with --import-judgments".to_string());
        }
        if extract.is_some() && out.is_none() {
            return Err("--extract requires --out <path> (or --out - for stdout)".to_string());
        }
        if extract.is_none() && out.is_some() {
            return Err("--out is only valid with --extract or --import-judgments".to_string());
        }
    }
    match paths.len() {
        1 => Ok(CliArgs {
            path: parse_args(paths)?,
            json: json || records || corpus || import.is_some(),
            records,
            tile,
            tile_type,
            limit,
            extract,
            corpus,
            out,
            import,
        }),
        _ => Err(
            "usage: s3a-navigator [--json] [--records] [--tile N | --type N] [--limit N] [--corpus] [--extract index:N|type:N|key:KEY --out PATH] <file.s3a> | s3a-navigator --import-judgments registry.jsonl --into archive.s3a --out new.s3a [--seal --sealed-by NAME]"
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

/// Agent import receipt schema. Bump on breaking shape change.
pub const IMPORT_SCHEMA: &str = "s3a-navigator-import-judgments";
pub const IMPORT_SCHEMA_VERSION: u32 = 1;

/// JSON receipt for one registry-to-Tile-20 judgment import: what
/// was imported, skipped as duplicate, or reported unmappable, and
/// the seal state imported judgments carry (`suggestion` unless
/// the explicit gate seal). The new archive bytes go to `--out`,
/// never into the receipt; the input archive is never mutated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportJudgmentsReceipt {
    pub path: String,
    pub registry_path: String,
    pub output: Option<String>,
    pub registry_records: usize,
    pub superseded_snapshots: usize,
    pub imported: usize,
    pub duplicates_skipped: usize,
    pub existing_judgments: usize,
    pub tiles_appended: usize,
    pub seal_state: &'static str,
    pub sealed_by: Option<String>,
    pub unmappable: Vec<String>,
    pub errors: Vec<String>,
}

/// Import registry judgments into a copy of the archive via the
/// pack import path, returning the receipt and (on success) the
/// NEW archive bytes. Failure is an error in the receipt with no
/// bytes, never a partial archive.
pub fn import_judgments_report(
    path: &str,
    bytes: &[u8],
    registry_jsonl: &str,
    output: Option<&str>,
    cli: &ImportJudgmentsCli,
) -> (ImportJudgmentsReceipt, Option<Vec<u8>>) {
    let mut receipt = ImportJudgmentsReceipt {
        path: path.to_string(),
        registry_path: cli.registry_path.clone(),
        output: output.map(|s| s.to_string()),
        registry_records: 0,
        superseded_snapshots: 0,
        imported: 0,
        duplicates_skipped: 0,
        existing_judgments: 0,
        tiles_appended: 0,
        seal_state: if cli.seal { "sealed" } else { "suggestion" },
        sealed_by: if cli.seal { cli.sealed_by.clone() } else { None },
        unmappable: Vec::new(),
        errors: Vec::new(),
    };
    let options = s3a_pack_kite::ImportJudgmentsOptions {
        seal: cli.seal,
        sealed_by: cli.sealed_by.clone(),
        sealed_at_sec: cli.sealed_at_sec,
        judged_at_sec: cli.judged_at_sec,
        judge_model: cli.judge_model.clone(),
        judge_model_version: cli.judge_model_version.clone(),
        input_rung: cli.input_rung.clone(),
    };
    match s3a_pack_kite::import_judgments_for_bytes(bytes, registry_jsonl, &options) {
        Ok((out, pack_receipt)) => {
            receipt.registry_records = pack_receipt.registry_records;
            receipt.superseded_snapshots = pack_receipt.superseded_snapshots;
            receipt.imported = pack_receipt.imported;
            receipt.duplicates_skipped = pack_receipt.duplicates_skipped;
            receipt.existing_judgments = pack_receipt.existing_judgments;
            receipt.tiles_appended = pack_receipt.tiles_appended;
            receipt.unmappable = pack_receipt.unmappable;
            (receipt, Some(out))
        }
        Err(e) => {
            receipt.errors.push(format!("{}: {}", e.code(), e.message()));
            (receipt, None)
        }
    }
}

impl ImportJudgmentsReceipt {
    /// Stable JSON rendering (hand-rolled: zero new dependencies).
    pub fn to_json(&self) -> String {
        let opt_str = |v: &Option<String>| match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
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
        out.push_str(&format!("  \"schema\": \"{IMPORT_SCHEMA}\",\n"));
        out.push_str(&format!("  \"schema_version\": {IMPORT_SCHEMA_VERSION},\n"));
        out.push_str(&format!("  \"path\": \"{}\",\n", json_escape(&self.path)));
        out.push_str(&format!(
            "  \"registry_path\": \"{}\",\n",
            json_escape(&self.registry_path)
        ));
        out.push_str(&format!("  \"output\": {},\n", opt_str(&self.output)));
        out.push_str(&format!("  \"registry_records\": {},\n", self.registry_records));
        out.push_str(&format!(
            "  \"superseded_snapshots\": {},\n",
            self.superseded_snapshots
        ));
        out.push_str(&format!("  \"imported\": {},\n", self.imported));
        out.push_str(&format!(
            "  \"duplicates_skipped\": {},\n",
            self.duplicates_skipped
        ));
        out.push_str(&format!(
            "  \"existing_judgments\": {},\n",
            self.existing_judgments
        ));
        out.push_str(&format!("  \"tiles_appended\": {},\n", self.tiles_appended));
        out.push_str(&format!("  \"seal_state\": \"{}\",\n", self.seal_state));
        out.push_str(&format!("  \"sealed_by\": {},\n", opt_str(&self.sealed_by)));
        out.push_str(&format!("  \"unmappable\": {},\n", list(&self.unmappable)));
        out.push_str(&format!("  \"errors\": {}\n", list(&self.errors)));
        out.push_str("}\n");
        out
    }
}

/// Researcher corpus front-end (Navigator, Dec 15, 2026; Ashley's
/// Orange ML example): the researcher deals with the front end, not
/// the backend, in three visible workflow stages — record the data,
/// clean the data, interpret with analysis and reporting. Each stage
/// is inspectable like an Orange widget; every count carries its
/// denominator and the record keys behind it. Cleaning surfaces
/// decisions for the human; nothing is silently dropped or repaired.
pub const CORPUS_SCHEMA: &str = "s3a-navigator-corpus";
pub const CORPUS_SCHEMA_VERSION: u32 = 1;

/// One paper as the researcher sees it, normalized from Tile 12
/// corpus records (v1 metadata / v2 scholar paper) or Tile 23
/// document-store papers. Provenance (tile, record, seal) rides
/// along; absent fields stay absent.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusPaper {
    pub key: String,
    pub title: Option<String>,
    pub doi: Option<String>,
    pub authors: Vec<String>,
    pub year: Option<u32>,
    pub venue: Option<String>,
    pub has_abstract: bool,
    /// Where the paper was read from: "tile12-v1", "tile12-v2", or
    /// "document-store".
    pub source: &'static str,
    pub tile_index: u32,
    pub record_index: u32,
    pub seal_state: &'static str,
}

/// Stage 1 — Record: what was collected, with provenance.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusRecordStage {
    pub paper_count: usize,
    pub corpus_tiles: usize,
    pub document_tiles: usize,
    /// Consent-withheld records excluded by the pack layer, counted.
    pub withheld_count: u32,
    /// Deleted/tombstoned papers: counted and named in Clean
    /// decisions, not listed as papers.
    pub deleted_count: usize,
    pub papers: Vec<CorpusPaper>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateGroup {
    /// "same doi: ..." or "same title: ...".
    pub reason: String,
    pub keys: Vec<String>,
}

/// Stage 2 — Clean: problems surfaced as human decisions.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusCleanStage {
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub missing_abstract: Vec<String>,
    pub missing_year: Vec<String>,
    pub missing_authors: Vec<String>,
    pub missing_title: Vec<String>,
    pub withheld_count: u32,
    /// Corpus/document tiles that could not be read, with reasons.
    pub unreadable: Vec<String>,
    /// Named decisions for the researcher, in plain language.
    pub decisions: Vec<String>,
}

/// Stage 3 — Interpret: analysis counts, traceable to keys.
#[derive(Debug, Clone, PartialEq)]
pub struct CorpusInterpretStage {
    /// (year, count, keys), year ascending. Papers without a year
    /// are in Clean, not silently bucketed here.
    pub by_year: Vec<(u32, usize, Vec<String>)>,
    /// (venue, count, keys), count descending then venue.
    pub by_venue: Vec<(String, usize, Vec<String>)>,
    /// (with abstract, total papers) — denominator always stated.
    pub abstract_coverage: (usize, usize),
    /// Complete papers (title, year, authors, abstract) excluding
    /// duplicate copies after the first occurrence. The definition
    /// travels with the number.
    pub ready_for_analysis: Vec<String>,
    pub ready_definition: &'static str,
    /// Litmus judgments (Tile 20) joined to papers (Ashley,
    /// Dec 15, 2026 design, approved same day).
    pub judgments: JudgmentSummary,
}

/// Per-question Litmus judgment counts over the corpus.
/// Denominator is every corpus paper; judged/sealed/suggestion
/// count papers by their chosen judgment (latest sealed, else
/// latest suggestion); answers count chosen judgments only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionJudgments {
    pub question_id: String,
    pub question_set_versions: Vec<String>,
    pub denominator: usize,
    pub judged_papers: usize,
    pub sealed: usize,
    pub suggestion: usize,
    /// (answer, paper count, keys), count descending then answer.
    pub answers: Vec<(String, usize, Vec<String>)>,
}

/// Tile 20 Litmus judgments in Interpret. Suggestion-grade until
/// the human gate seals; shown labeled, never upgraded. Re-judging
/// appends; the chosen judgment per paper+question is the latest
/// sealed, or the latest suggestion where none is sealed. Token
/// totals are measured cost over all judgment records read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JudgmentSummary {
    pub total_records: usize,
    pub sealed_records: usize,
    pub suggestion_records: usize,
    pub papers_with_judgments: Vec<String>,
    pub papers_without_judgments: Vec<String>,
    /// Judgment identities matching no corpus paper: counted and
    /// named, never joined by guessing.
    pub unmatched_identities: Vec<String>,
    pub input_tokens_total: u64,
    pub output_tokens_total: u64,
    pub per_question: Vec<QuestionJudgments>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CorpusReport {
    pub path: String,
    pub name: String,
    pub record: CorpusRecordStage,
    pub clean: CorpusCleanStage,
    pub interpret: CorpusInterpretStage,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

fn field<'a>(rec: &'a TileRecord, name: &str) -> Option<&'a RecordFieldValue> {
    rec.fields.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

fn field_text(rec: &TileRecord, name: &str) -> Option<String> {
    match field(rec, name) {
        Some(RecordFieldValue::Text(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn field_u64(rec: &TileRecord, name: &str) -> Option<u64> {
    match field(rec, name) {
        Some(RecordFieldValue::U64(n)) => Some(*n),
        Some(RecordFieldValue::I64(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

fn field_bool(rec: &TileRecord, name: &str) -> bool {
    matches!(field(rec, name), Some(RecordFieldValue::Bool(true)))
}

/// Minimal top-level JSON field extraction for document-store paper
/// content (title/doi/year/journal/abstract strings, authors string
/// list). Hand-rolled to keep zero new dependencies; only the named
/// fields are read, anything unparseable yields absent fields, never
/// invented values.
fn json_top_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut search = json;
    loop {
        let pos = search.find(&needle)?;
        let rest = search[pos + needle.len()..].trim_start();
        if let Some(rest) = rest.strip_prefix(':') {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('"') {
                return parse_json_string(rest).map(|(s, _)| s);
            }
            return None;
        }
        search = &search[pos + needle.len()..];
    }
}

fn parse_json_string(s: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((out, i + 1)),
            '\\' => match chars.next() {
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, other)) => out.push(other),
                None => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn json_top_u32(json: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start().strip_prefix(':')?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn json_top_string_list(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\"");
    let Some(pos) = json.find(&needle) else {
        return Vec::new();
    };
    let Some(rest) = json[pos + needle.len()..].trim_start().strip_prefix(':') else {
        return Vec::new();
    };
    let Some(mut rest) = rest.trim_start().strip_prefix('[') else {
        return Vec::new();
    };
    let mut out = Vec::new();
    loop {
        rest = rest.trim_start();
        if rest.starts_with(']') || rest.is_empty() {
            break;
        }
        if let Some(stripped) = rest.strip_prefix(',') {
            rest = stripped;
            continue;
        }
        if let Some(stripped) = rest.strip_prefix('"') {
            match parse_json_string(stripped) {
                Some((s, used)) => {
                    out.push(s);
                    rest = &stripped[used..];
                }
                None => break,
            }
        } else {
            break;
        }
    }
    out
}

fn normalize_doi(doi: &str) -> String {
    let d = doi.trim().to_lowercase();
    let d = d
        .strip_prefix("https://doi.org/")
        .or_else(|| d.strip_prefix("http://doi.org/"))
        .or_else(|| d.strip_prefix("doi:"))
        .unwrap_or(&d);
    d.trim().to_string()
}

fn normalize_title(title: &str) -> String {
    title
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Build the three-stage corpus report from decoded tiles (Tile 12
/// corpus and Tile 23 document store; other tiles ignored). Pure:
/// the same model renders as JSON, text, and the GPUI panel.
pub fn build_corpus_report(path: &str, tiles: &[RecordsTile]) -> CorpusReport {
    let name = std::path::Path::new(path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string());
    let mut papers: Vec<CorpusPaper> = Vec::new();
    let mut corpus_tiles = 0usize;
    let mut document_tiles = 0usize;
    let mut withheld_count = 0u32;
    let mut deleted: Vec<String> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    // (identity, question, version, answer, judged_at, seal, in, out, order)
    let mut judgment_records: Vec<(String, String, String, String, u64, String, u64, u64, (u32, u32))> =
        Vec::new();

    for tile in tiles {
        match tile.type_id {
            Some(12) => corpus_tiles += 1,
            Some(23) => document_tiles += 1,
            Some(20) => {
                if let Some(why) = &tile.unreadable {
                    unreadable.push(format!("tile {} (type 20): {why}", tile.index));
                }
                for rec in &tile.records {
                    if rec.kind != "litmus_judgment" {
                        continue;
                    }
                    let answer = match field(rec, "answer") {
                        Some(RecordFieldValue::Text(a)) => a.clone(),
                        Some(RecordFieldValue::Bool(b)) => b.to_string(),
                        Some(RecordFieldValue::U64(n)) => n.to_string(),
                        Some(RecordFieldValue::I64(n)) => n.to_string(),
                        Some(RecordFieldValue::F64(n)) => n.to_string(),
                        _ => continue,
                    };
                    let (Some(identity), Some(question), Some(seal)) = (
                        field_text(rec, "paper_identity"),
                        field_text(rec, "question_id"),
                        field_text(rec, "seal_state"),
                    ) else {
                        continue;
                    };
                    judgment_records.push((
                        identity,
                        question,
                        field_text(rec, "question_set_version").unwrap_or_default(),
                        answer,
                        field_u64(rec, "judged_at_sec").unwrap_or(0),
                        seal,
                        field_u64(rec, "input_tokens").unwrap_or(0),
                        field_u64(rec, "output_tokens").unwrap_or(0),
                        (tile.index, rec.record_index),
                    ));
                }
                continue;
            }
            _ => continue,
        }
        withheld_count += tile.withheld_count;
        if tile.truncated {
            warnings.push(format!(
                "tile {} records truncated in source read; corpus counts cover returned records only",
                tile.index
            ));
        }
        if let Some(why) = &tile.unreadable {
            // V2 chunk tiles state where the record was emitted;
            // that is layout, not a cleaning problem.
            if !why.contains("record emitted on tile") {
                unreadable.push(format!(
                    "tile {} (type {}): {why}",
                    tile.index,
                    tile.type_id.unwrap_or(0)
                ));
            }
        }
        for rec in &tile.records {
            match (tile.type_id, rec.kind) {
                (Some(12), "scholar_paper") => {
                    let authors = match field(rec, "authors") {
                        Some(RecordFieldValue::List(items)) => items
                            .iter()
                            .filter_map(|a| match a {
                                RecordFieldValue::Object(fields) => fields
                                    .iter()
                                    .find(|(n, _)| n == "name")
                                    .and_then(|(_, v)| match v {
                                        RecordFieldValue::Text(s) => Some(s.clone()),
                                        _ => None,
                                    }),
                                RecordFieldValue::Text(s) => Some(s.clone()),
                                _ => None,
                            })
                            .collect(),
                        _ => Vec::new(),
                    };
                    papers.push(CorpusPaper {
                        key: field_text(rec, "key")
                            .unwrap_or_else(|| format!("tile{}:record{}", tile.index, rec.record_index)),
                        title: field_text(rec, "title"),
                        doi: field_text(rec, "doi"),
                        authors,
                        year: field_u64(rec, "year").filter(|y| *y > 0).map(|y| y as u32),
                        venue: field_text(rec, "venue"),
                        has_abstract: field_text(rec, "abstract_text").is_some(),
                        source: "tile12-v2",
                        tile_index: tile.index,
                        record_index: rec.record_index,
                        seal_state: tile.seal_state,
                    });
                }
                (Some(12), "academic_paper") => {
                    let paper_id = field_u64(rec, "paper_id").unwrap_or(0);
                    let key = format!("paper:{paper_id}");
                    if field_bool(rec, "tombstone") {
                        deleted.push(key);
                        continue;
                    }
                    papers.push(CorpusPaper {
                        key,
                        title: None,
                        doi: None,
                        authors: Vec::new(),
                        year: field_u64(rec, "year").filter(|y| *y > 0).map(|y| y as u32),
                        venue: None,
                        has_abstract: false,
                        source: "tile12-v1",
                        tile_index: tile.index,
                        record_index: rec.record_index,
                        seal_state: tile.seal_state,
                    });
                }
                (Some(23), "document") => {
                    let Some(key) = field_text(rec, "key") else {
                        continue;
                    };
                    if !key.starts_with("paper:") {
                        continue;
                    }
                    if field_bool(rec, "deleted") {
                        deleted.push(key);
                        continue;
                    }
                    let content = field_text(rec, "content_text").unwrap_or_default();
                    papers.push(CorpusPaper {
                        key,
                        title: json_top_string(&content, "title"),
                        doi: json_top_string(&content, "doi"),
                        authors: json_top_string_list(&content, "authors"),
                        year: json_top_u32(&content, "year").filter(|y| *y > 0),
                        venue: json_top_string(&content, "journal")
                            .or_else(|| json_top_string(&content, "venue")),
                        has_abstract: json_top_string(&content, "abstract")
                            .or_else(|| json_top_string(&content, "abstract_text"))
                            .is_some(),
                        source: "document-store",
                        tile_index: tile.index,
                        record_index: rec.record_index,
                        seal_state: tile.seal_state,
                    });
                }
                _ => {}
            }
        }
    }

    // Clean: duplicates by normalized DOI, then normalized title for
    // papers not already grouped by DOI. Groups keep every key.
    let mut duplicate_groups: Vec<DuplicateGroup> = Vec::new();
    let mut grouped: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let group_by = |papers: &[CorpusPaper],
                        key_of: &dyn Fn(&CorpusPaper) -> Option<String>,
                        label: &str,
                        groups: &mut Vec<DuplicateGroup>,
                        grouped: &mut std::collections::HashSet<usize>| {
        let mut by_value: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, p) in papers.iter().enumerate() {
            if grouped.contains(&i) {
                continue;
            }
            if let Some(v) = key_of(p) {
                match by_value.iter_mut().find(|(existing, _)| *existing == v) {
                    Some((_, idxs)) => idxs.push(i),
                    None => by_value.push((v, vec![i])),
                }
            }
        }
        for (value, idxs) in by_value {
            if idxs.len() > 1 {
                for i in &idxs {
                    grouped.insert(*i);
                }
                groups.push(DuplicateGroup {
                    reason: format!("same {label}: {value}"),
                    keys: idxs.iter().map(|i| papers[*i].key.clone()).collect(),
                });
            }
        }
    };
    group_by(
        &papers,
        &|p| p.doi.as_deref().map(normalize_doi),
        "doi",
        &mut duplicate_groups,
        &mut grouped,
    );
    group_by(
        &papers,
        &|p| p.title.as_deref().map(normalize_title),
        "title",
        &mut duplicate_groups,
        &mut grouped,
    );

    let missing_abstract: Vec<String> = papers
        .iter()
        .filter(|p| !p.has_abstract)
        .map(|p| p.key.clone())
        .collect();
    let missing_year: Vec<String> = papers
        .iter()
        .filter(|p| p.year.is_none())
        .map(|p| p.key.clone())
        .collect();
    let missing_authors: Vec<String> = papers
        .iter()
        .filter(|p| p.authors.is_empty())
        .map(|p| p.key.clone())
        .collect();
    let missing_title: Vec<String> = papers
        .iter()
        .filter(|p| p.title.is_none())
        .map(|p| p.key.clone())
        .collect();

    let mut decisions: Vec<String> = Vec::new();
    for g in &duplicate_groups {
        decisions.push(format!(
            "duplicate papers {} ({}) — keep which record?",
            g.keys.join(", "),
            g.reason
        ));
    }
    if !missing_abstract.is_empty() {
        decisions.push(format!(
            "{} paper(s) missing abstract: {} — fetch, exclude, or analyze without?",
            missing_abstract.len(),
            missing_abstract.join(", ")
        ));
    }
    if !missing_year.is_empty() {
        decisions.push(format!(
            "{} paper(s) missing year: {}",
            missing_year.len(),
            missing_year.join(", ")
        ));
    }
    if !missing_authors.is_empty() {
        decisions.push(format!(
            "{} paper(s) missing authors: {}",
            missing_authors.len(),
            missing_authors.join(", ")
        ));
    }
    if withheld_count > 0 {
        decisions.push(format!(
            "{withheld_count} record(s) consent-withheld and excluded from this view"
        ));
    }
    for key in &deleted {
        decisions.push(format!("deleted/tombstoned paper {key} — excluded, stated here"));
    }
    for u in &unreadable {
        decisions.push(format!("unreadable corpus content: {u}"));
    }

    // Interpret.
    let mut by_year_map: Vec<(u32, Vec<String>)> = Vec::new();
    let mut by_venue_map: Vec<(String, Vec<String>)> = Vec::new();
    for p in &papers {
        if let Some(y) = p.year {
            match by_year_map.iter_mut().find(|(existing, _)| *existing == y) {
                Some((_, ks)) => ks.push(p.key.clone()),
                None => by_year_map.push((y, vec![p.key.clone()])),
            }
        }
        if let Some(v) = &p.venue {
            match by_venue_map.iter_mut().find(|(existing, _)| existing == v) {
                Some((_, ks)) => ks.push(p.key.clone()),
                None => by_venue_map.push((v.clone(), vec![p.key.clone()])),
            }
        }
    }
    by_year_map.sort_by_key(|(y, _)| *y);
    let by_year: Vec<(u32, usize, Vec<String>)> = by_year_map
        .into_iter()
        .map(|(y, ks)| (y, ks.len(), ks))
        .collect();
    by_venue_map.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let by_venue: Vec<(String, usize, Vec<String>)> = by_venue_map
        .into_iter()
        .map(|(v, ks)| (v, ks.len(), ks))
        .collect();
    let abstract_coverage = (
        papers.iter().filter(|p| p.has_abstract).count(),
        papers.len(),
    );
    // Duplicate copies after the first occurrence are not ready
    // until the researcher decides; the first stays eligible.
    let mut duplicate_copies: std::collections::HashSet<String> = std::collections::HashSet::new();
    for g in &duplicate_groups {
        for key in g.keys.iter().skip(1) {
            duplicate_copies.insert(key.clone());
        }
    }
    let ready_for_analysis: Vec<String> = papers
        .iter()
        .filter(|p| {
            p.title.is_some()
                && p.year.is_some()
                && !p.authors.is_empty()
                && p.has_abstract
                && !duplicate_copies.contains(&p.key)
        })
        .map(|p| p.key.clone())
        .collect();

    // Interpret: Litmus judgments joined by paper identity (key,
    // normalized DOI, or paper:<id> key as stored).
    let judgments = {
        let identity_of = |p: &CorpusPaper| -> Vec<String> {
            let mut ids = vec![p.key.clone()];
            if let Some(doi) = &p.doi {
                ids.push(normalize_doi(doi));
            }
            ids
        };
        let match_paper = |identity: &str| -> Option<usize> {
            let norm = normalize_doi(identity);
            papers.iter().position(|p| {
                identity_of(p)
                    .iter()
                    .any(|id| id == identity || normalize_doi(id) == norm)
            })
        };
        let mut summary = JudgmentSummary {
            total_records: judgment_records.len(),
            sealed_records: judgment_records.iter().filter(|j| j.5 == "sealed").count(),
            suggestion_records: judgment_records
                .iter()
                .filter(|j| j.5 == "suggestion")
                .count(),
            input_tokens_total: judgment_records.iter().map(|j| j.6).sum(),
            output_tokens_total: judgment_records.iter().map(|j| j.7).sum(),
            ..Default::default()
        };
        // Chosen per (paper, question): latest sealed, else latest
        // suggestion; latest by judged_at then record order.
        let mut chosen: Vec<(usize, String, String, String, String)> = Vec::new();
        let mut unmatched: Vec<String> = Vec::new();
        let mut questions: Vec<String> = Vec::new();
        let mut versions: Vec<(String, Vec<String>)> = Vec::new();
        for j in &judgment_records {
            if !questions.contains(&j.1) {
                questions.push(j.1.clone());
            }
            match versions.iter_mut().find(|(q, _)| *q == j.1) {
                Some((_, vs)) => {
                    if !vs.contains(&j.2) {
                        vs.push(j.2.clone());
                    }
                }
                None => versions.push((j.1.clone(), vec![j.2.clone()])),
            }
            if match_paper(&j.0).is_none() && !unmatched.contains(&j.0) {
                unmatched.push(j.0.clone());
            }
        }
        for (pi, paper) in papers.iter().enumerate() {
            for q in &questions {
                let mine: Vec<_> = judgment_records
                    .iter()
                    .filter(|j| &j.1 == q && match_paper(&j.0) == Some(pi))
                    .collect();
                if mine.is_empty() {
                    continue;
                }
                let pick = mine
                    .iter()
                    .filter(|j| j.5 == "sealed")
                    .max_by_key(|j| (j.4, j.8))
                    .or_else(|| mine.iter().max_by_key(|j| (j.4, j.8)))
                    .unwrap();
                chosen.push((pi, q.clone(), pick.3.clone(), pick.5.clone(), paper.key.clone()));
            }
        }
        let with: Vec<String> = papers
            .iter()
            .enumerate()
            .filter(|(pi, _)| chosen.iter().any(|c| c.0 == *pi))
            .map(|(_, p)| p.key.clone())
            .collect();
        summary.papers_without_judgments = papers
            .iter()
            .filter(|p| !with.contains(&p.key))
            .map(|p| p.key.clone())
            .collect();
        summary.papers_with_judgments = with;
        summary.unmatched_identities = unmatched;
        questions.sort();
        summary.per_question = questions
            .iter()
            .map(|q| {
                let mine: Vec<_> = chosen.iter().filter(|c| &c.1 == q).collect();
                let mut answers: Vec<(String, Vec<String>)> = Vec::new();
                for c in &mine {
                    match answers.iter_mut().find(|(a, _)| a == &c.2) {
                        Some((_, ks)) => ks.push(c.4.clone()),
                        None => answers.push((c.2.clone(), vec![c.4.clone()])),
                    }
                }
                answers.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
                QuestionJudgments {
                    question_id: q.clone(),
                    question_set_versions: versions
                        .iter()
                        .find(|(vq, _)| vq == q)
                        .map(|(_, vs)| vs.clone())
                        .unwrap_or_default(),
                    denominator: papers.len(),
                    judged_papers: mine.len(),
                    sealed: mine.iter().filter(|c| c.3 == "sealed").count(),
                    suggestion: mine.iter().filter(|c| c.3 == "suggestion").count(),
                    answers: answers
                        .into_iter()
                        .map(|(a, ks)| (a, ks.len(), ks))
                        .collect(),
                }
            })
            .collect();
        summary
    };

    CorpusReport {
        path: path.to_string(),
        name,
        record: CorpusRecordStage {
            paper_count: papers.len(),
            corpus_tiles,
            document_tiles,
            withheld_count,
            deleted_count: deleted.len(),
            papers,
        },
        clean: CorpusCleanStage {
            duplicate_groups,
            missing_abstract,
            missing_year,
            missing_authors,
            missing_title,
            withheld_count,
            unreadable,
            decisions,
        },
        interpret: CorpusInterpretStage {
            by_year,
            by_venue,
            abstract_coverage,
            ready_for_analysis,
            ready_definition: "title, year, authors, and abstract present; duplicate copies after the first occurrence excluded until the researcher decides",
            judgments,
        },
        warnings,
        errors: Vec::new(),
    }
}

/// Corpus report from a record source: Tile 12, 23, and 20 contents,
/// unlimited (the corpus view counts everything it can read; source
/// truncation is warned, never silent).
pub fn corpus_report_with_source(
    path: &str,
    bytes: &[u8],
    source: &dyn TileRecordSource,
) -> CorpusReport {
    let mut tiles: Vec<RecordsTile> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for type_id in [12, 23, 20] {
        match source.tile_contents(bytes, TileSelector::Type(type_id), usize::MAX / 2) {
            Ok(mut found) => tiles.append(&mut found),
            Err(e) => errors.push(e),
        }
    }
    let mut report = build_corpus_report(path, &tiles);
    report.errors = errors;
    if report.record.paper_count == 0 && report.errors.is_empty() {
        report
            .warnings
            .push("no corpus papers found (no Tile 12 records or document-store papers)".into());
    }
    report
}

impl CorpusReport {
    /// Plain-text three-stage panel (Orange widget shape): the same
    /// model the GPUI window renders.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Corpus — {}\n", self.name));
        out.push_str(&format!(
            "  [Record] {} paper(s) from {} corpus tile(s), {} document tile(s); {} withheld, {} deleted\n",
            self.record.paper_count,
            self.record.corpus_tiles,
            self.record.document_tiles,
            self.record.withheld_count,
            self.record.deleted_count,
        ));
        for p in &self.record.papers {
            out.push_str(&format!(
                "    {} — {} ({}) seal={} via {}\n",
                p.key,
                p.title.as_deref().unwrap_or("(no title)"),
                p.year.map(|y| y.to_string()).unwrap_or_else(|| "?".into()),
                p.seal_state,
                p.source,
            ));
        }
        out.push_str(&format!(
            "  [Clean] {} duplicate group(s), {} missing abstract, {} missing year, {} missing authors\n",
            self.clean.duplicate_groups.len(),
            self.clean.missing_abstract.len(),
            self.clean.missing_year.len(),
            self.clean.missing_authors.len(),
        ));
        for d in &self.clean.decisions {
            out.push_str(&format!("    decision: {d}\n"));
        }
        let (with_abstract, total) = self.interpret.abstract_coverage;
        out.push_str(&format!(
            "  [Interpret] abstract coverage {with_abstract}/{total}; ready for analysis {}/{}: {}\n",
            self.interpret.ready_for_analysis.len(),
            total,
            self.interpret.ready_for_analysis.join(", "),
        ));
        for (year, count, keys) in &self.interpret.by_year {
            out.push_str(&format!("    {year}: {count} — {}\n", keys.join(", ")));
        }
        for (venue, count, keys) in &self.interpret.by_venue {
            out.push_str(&format!("    {venue}: {count} — {}\n", keys.join(", ")));
        }
        let j = &self.interpret.judgments;
        out.push_str(&format!(
            "    judgments: {} record(s) ({} sealed, {} suggestion); papers with {}/{}, without: {}; unmatched: {}; tokens in={} out={} (measured, all judgment records)\n",
            j.total_records,
            j.sealed_records,
            j.suggestion_records,
            j.papers_with_judgments.len(),
            total,
            if j.papers_without_judgments.is_empty() { "none".into() } else { j.papers_without_judgments.join(", ") },
            if j.unmatched_identities.is_empty() { "none".into() } else { j.unmatched_identities.join(", ") },
            j.input_tokens_total,
            j.output_tokens_total,
        ));
        for q in &j.per_question {
            out.push_str(&format!(
                "    {} ({}): judged {}/{} ({} sealed, {} suggestion) answers: {}\n",
                q.question_id,
                q.question_set_versions.join(","),
                q.judged_papers,
                q.denominator,
                q.sealed,
                q.suggestion,
                q.answers
                    .iter()
                    .map(|(a, n, ks)| format!("{a}={n} [{}]", ks.join(", ")))
                    .collect::<Vec<_>>()
                    .join("; "),
            ));
        }
        out
    }

    /// Stable JSON rendering (hand-rolled: zero new dependencies).
    pub fn to_json(&self) -> String {
        let opt_str = |v: &Option<String>| match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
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
        out.push_str(&format!("  \"schema\": \"{CORPUS_SCHEMA}\",\n"));
        out.push_str(&format!("  \"schema_version\": {CORPUS_SCHEMA_VERSION},\n"));
        out.push_str(&format!("  \"path\": \"{}\",\n", json_escape(&self.path)));
        out.push_str(&format!("  \"name\": \"{}\",\n", json_escape(&self.name)));
        // Record
        out.push_str("  \"record\": {\n");
        out.push_str(&format!("    \"paper_count\": {},\n", self.record.paper_count));
        out.push_str(&format!("    \"corpus_tiles\": {},\n", self.record.corpus_tiles));
        out.push_str(&format!(
            "    \"document_tiles\": {},\n",
            self.record.document_tiles
        ));
        out.push_str(&format!(
            "    \"withheld_count\": {},\n",
            self.record.withheld_count
        ));
        out.push_str(&format!(
            "    \"deleted_count\": {},\n",
            self.record.deleted_count
        ));
        out.push_str("    \"papers\": [");
        if self.record.papers.is_empty() {
            out.push_str("]\n");
        } else {
            out.push('\n');
            for (i, p) in self.record.papers.iter().enumerate() {
                out.push_str(&format!(
                    "      {{\"key\": \"{}\", \"title\": {}, \"doi\": {}, \"authors\": {}, \"year\": {}, \"venue\": {}, \"has_abstract\": {}, \"source\": \"{}\", \"tile_index\": {}, \"record_index\": {}, \"seal_state\": \"{}\"}}{}\n",
                    json_escape(&p.key),
                    opt_str(&p.title),
                    opt_str(&p.doi),
                    list(&p.authors),
                    p.year.map(|y| y.to_string()).unwrap_or_else(|| "null".into()),
                    opt_str(&p.venue),
                    p.has_abstract,
                    p.source,
                    p.tile_index,
                    p.record_index,
                    p.seal_state,
                    if i + 1 < self.record.papers.len() { "," } else { "" },
                ));
            }
            out.push_str("    ]\n");
        }
        out.push_str("  },\n");
        // Clean
        out.push_str("  \"clean\": {\n");
        out.push_str("    \"duplicate_groups\": [");
        if self.clean.duplicate_groups.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, g) in self.clean.duplicate_groups.iter().enumerate() {
                out.push_str(&format!(
                    "      {{\"reason\": \"{}\", \"keys\": {}}}{}\n",
                    json_escape(&g.reason),
                    list(&g.keys),
                    if i + 1 < self.clean.duplicate_groups.len() {
                        ","
                    } else {
                        ""
                    },
                ));
            }
            out.push_str("    ],\n");
        }
        out.push_str(&format!(
            "    \"missing_abstract\": {},\n",
            list(&self.clean.missing_abstract)
        ));
        out.push_str(&format!(
            "    \"missing_year\": {},\n",
            list(&self.clean.missing_year)
        ));
        out.push_str(&format!(
            "    \"missing_authors\": {},\n",
            list(&self.clean.missing_authors)
        ));
        out.push_str(&format!(
            "    \"missing_title\": {},\n",
            list(&self.clean.missing_title)
        ));
        out.push_str(&format!(
            "    \"withheld_count\": {},\n",
            self.clean.withheld_count
        ));
        out.push_str(&format!(
            "    \"unreadable\": {},\n",
            list(&self.clean.unreadable)
        ));
        out.push_str(&format!(
            "    \"decisions\": {}\n",
            list(&self.clean.decisions)
        ));
        out.push_str("  },\n");
        // Interpret
        let (with_abstract, total) = self.interpret.abstract_coverage;
        out.push_str("  \"interpret\": {\n");
        out.push_str("    \"by_year\": [");
        if self.interpret.by_year.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, (year, count, keys)) in self.interpret.by_year.iter().enumerate() {
                out.push_str(&format!(
                    "      {{\"year\": {}, \"count\": {}, \"keys\": {}}}{}\n",
                    year,
                    count,
                    list(keys),
                    if i + 1 < self.interpret.by_year.len() {
                        ","
                    } else {
                        ""
                    },
                ));
            }
            out.push_str("    ],\n");
        }
        out.push_str("    \"by_venue\": [");
        if self.interpret.by_venue.is_empty() {
            out.push_str("],\n");
        } else {
            out.push('\n');
            for (i, (venue, count, keys)) in self.interpret.by_venue.iter().enumerate() {
                out.push_str(&format!(
                    "      {{\"venue\": \"{}\", \"count\": {}, \"keys\": {}}}{}\n",
                    json_escape(venue),
                    count,
                    list(keys),
                    if i + 1 < self.interpret.by_venue.len() {
                        ","
                    } else {
                        ""
                    },
                ));
            }
            out.push_str("    ],\n");
        }
        out.push_str(&format!(
            "    \"abstract_coverage\": {{\"with_abstract\": {}, \"total\": {}}},\n",
            with_abstract, total
        ));
        out.push_str(&format!(
            "    \"ready_for_analysis\": {},\n",
            list(&self.interpret.ready_for_analysis)
        ));
        out.push_str(&format!(
            "    \"ready_count\": {},\n",
            self.interpret.ready_for_analysis.len()
        ));
        out.push_str(&format!(
            "    \"ready_definition\": \"{}\",\n",
            json_escape(self.interpret.ready_definition)
        ));
        let j = &self.interpret.judgments;
        out.push_str("    \"judgments\": {\n");
        out.push_str(&format!("      \"total_records\": {},\n", j.total_records));
        out.push_str(&format!("      \"sealed_records\": {},\n", j.sealed_records));
        out.push_str(&format!(
            "      \"suggestion_records\": {},\n",
            j.suggestion_records
        ));
        out.push_str(&format!(
            "      \"papers_with_judgments\": {},\n",
            list(&j.papers_with_judgments)
        ));
        out.push_str(&format!(
            "      \"papers_without_judgments\": {},\n",
            list(&j.papers_without_judgments)
        ));
        out.push_str(&format!(
            "      \"unmatched_identities\": {},\n",
            list(&j.unmatched_identities)
        ));
        out.push_str(&format!(
            "      \"input_tokens_total\": {},\n",
            j.input_tokens_total
        ));
        out.push_str(&format!(
            "      \"output_tokens_total\": {},\n",
            j.output_tokens_total
        ));
        out.push_str(
            "      \"token_totals_basis\": \"measured tokens over all judgment records read\",\n",
        );
        out.push_str("      \"per_question\": [");
        if j.per_question.is_empty() {
            out.push_str("]\n");
        } else {
            out.push('\n');
            for (i, q) in j.per_question.iter().enumerate() {
                let answers: Vec<String> = q
                    .answers
                    .iter()
                    .map(|(a, n, ks)| {
                        format!(
                            "{{\"answer\": \"{}\", \"count\": {}, \"keys\": {}}}",
                            json_escape(a),
                            n,
                            list(ks)
                        )
                    })
                    .collect();
                out.push_str(&format!(
                    "        {{\"question_id\": \"{}\", \"question_set_versions\": {}, \"denominator\": {}, \"judged_papers\": {}, \"sealed\": {}, \"suggestion\": {}, \"answers\": [{}]}}{}\n",
                    json_escape(&q.question_id),
                    list(&q.question_set_versions),
                    q.denominator,
                    q.judged_papers,
                    q.sealed,
                    q.suggestion,
                    answers.join(", "),
                    if i + 1 < j.per_question.len() { "," } else { "" },
                ));
            }
            out.push_str("      ]\n");
        }
        out.push_str("    }\n");
        out.push_str("  },\n");
        out.push_str(&format!("  \"warnings\": {},\n", list(&self.warnings)));
        out.push_str(&format!("  \"errors\": {}\n", list(&self.errors)));
        out.push_str("}\n");
        out
    }
}

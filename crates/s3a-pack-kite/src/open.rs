//! Open paths: pack `open` (DD-115 / DD-150 derivation) and `open_verified`
//! (§5.1 supplied-report validation, DD-80 / AT-137 / AT-211).
//!
//! `open` derives the verification report with the §5.4 / DD-150 table
//! (`verify::derive_verification`) and never treats an embedded key as a trust
//! anchor when the pin list is non-empty (DD-79, DD-98). `open_verified`
//! validates the supplied report against the bytes and does not recompute
//! verification or the unsigned-tail union (AT-211).

use std::cell::RefCell;
use std::collections::HashSet;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::mem::ManuallyDrop;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(unix)]
use std::os::unix::io::{FromRawFd, RawFd};
#[cfg(unix)]
use std::path::{Component, Path};
use std::path::PathBuf;
use std::sync::Arc;

use s3a_core::{
    FileHeader, TileType, FILE_HEADER_SLOT_A_OFFSET, FILE_HEADER_SLOT_B_OFFSET,
    FILE_HEADER_SLOT_SIZE, FLAG_PROFILE_EDGE, FLAG_TILE_SIZE_4KB, FLAG_TILE_SIZE_8KB,
    HYPER_TILE_SIZE, S3A_MAGIC,
};
use s3a_engine::{verify_header_slot, MmapReader};
use s3a_pack_scholar::{
    records::AcademicPaperRecord, ScholarPaperBlobHeader, ScholarPaperRecord, ScholarTileType,
};
use sha2::{Digest, Sha256};

use crate::consent::{evaluate, ConsentEval, EvalInputs};
use crate::context::Clock;
#[cfg(unix)]
use crate::front_matter::parse_front_matter_bytes;
use crate::render::{cache_frame, last_frame, RenderFrame};
use crate::report::KiteVerificationReport;
use crate::types::{
    EdgeDeviceInfo, EdgeHeaderInfo, FirstView, Floor, Hit, Kind, ManifestState, TileDescriptor,
    TileSealVerdict,
};
use crate::verify::{derive_verification, DerivedVerification};
use crate::{KiteContext, KiteError};

const VALID_STRIDES: &[u32] = &[0, 4096, 8192, HYPER_TILE_SIZE as u32];

pub struct Handle {
    kind: Kind,
    first_view: FirstView,
    max_frame_pixels: u64,
    bytes: Vec<u8>,
    derived: DerivedVerification,
    clock: Arc<dyn Clock + Send + Sync>,
    report: KiteVerificationReport,
    floors: Vec<Floor>,
    manifest: ManifestState,
    edge_header: Option<EdgeHeaderInfo>,
    /// Step 9 (`open_path` + dossier YAML); always `None` for `open` of
    /// bytes (AT-96). `render_page` paints no Select control while this is
    /// `None`, even with `select_enabled` true (AT-144).
    paper_identity: Option<String>,
    /// Step 10: the effective name hint retained on the handle — the
    /// `/v1/open` `name` when given, else the basename of the opened path
    /// (`open_path`), else the caller's hint (`open` / `open_verified`).
    /// `None` for an unsupported-bytes handle (no name was supplied).
    name_hint: Option<String>,
    inner: RefCell<HandleInner>,
}

struct HandleInner {
    proceeded: bool,
    last_frames: Vec<(String, Option<u32>, RenderFrame)>,
}

impl Handle {
    pub fn kind(&self) -> &str {
        self.kind.as_str()
    }

    pub fn first_view(&self) -> &str {
        self.first_view.as_str()
    }

    pub(crate) fn kind_enum(&self) -> Kind {
        self.kind
    }

    pub(crate) fn first_view_enum(&self) -> FirstView {
        self.first_view
    }

    /// The paper identity for a handle opened from a path (§5.1 FFI).
    /// `Some` only for a qualifying dossier opened via `open_path`; always
    /// `None` for `open` of bytes (AT-96).
    pub fn paper_identity(&self) -> Option<&str> {
        self.paper_identity.as_deref()
    }

    /// The effective name hint retained on the handle (Step 10, 8c open
    /// item): the `/v1/open` `name` when given, else the basename of the
    /// opened path, else the caller's hint. `None` for an unsupported-bytes
    /// handle.
    pub fn name_hint(&self) -> Option<&str> {
        self.name_hint.as_deref()
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn max_frame_pixels(&self) -> u64 {
        self.max_frame_pixels
    }

    pub(crate) fn proceeded(&self) -> bool {
        self.inner.borrow().proceeded
    }

    pub(crate) fn mark_proceeded(&self) {
        self.inner.borrow_mut().proceeded = true;
    }

    pub(crate) fn store_frame(&self, view: &str, floor: Option<u32>, frame: RenderFrame) {
        cache_frame(&mut self.inner.borrow_mut().last_frames, view, floor, frame);
    }

    pub(crate) fn frame(&self, view: &str, floor: Option<u32>) -> Option<RenderFrame> {
        last_frame(&self.inner.borrow().last_frames, view, floor)
    }

    pub(crate) fn report(&self) -> KiteVerificationReport {
        self.report.clone()
    }

    pub(crate) fn floors(&self) -> Vec<Floor> {
        self.floors.clone()
    }

    pub(crate) fn manifest(&self) -> ManifestState {
        self.manifest.clone()
    }

    pub(crate) fn edge_header(&self) -> Option<EdgeHeaderInfo> {
        self.edge_header.clone()
    }

    pub(crate) fn derived(&self) -> &DerivedVerification {
        &self.derived
    }

    /// A fresh reader over the stored bytes (DD-75: from_bytes, no path mmap).
    pub(crate) fn reader(&self) -> Result<MmapReader, KiteError> {
        MmapReader::from_bytes(&self.bytes)
            .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))
    }

    /// Current clock seconds (injected clock for tests, process clock live).
    pub(crate) fn now_secs(&self) -> i64 {
        self.clock.unix_utc_secs()
    }

    /// Re-evaluate the DD-147 consent table against the current clock.
    pub(crate) fn consent_eval(&self) -> Result<ConsentEval, KiteError> {
        let reader = self.reader()?;
        Ok(evaluate(&EvalInputs {
            reader: &reader,
            report: &self.report,
            highest_authentic: self.derived.highest_authentic,
            has_seal_records: self.derived.has_seal_records,
            now: self.now_secs(),
        }))
    }

    /// Is this tile index a valid floor?
    pub(crate) fn is_valid_floor(&self, index: u32) -> bool {
        !self.report.invalid_tile_indices.contains(&index)
    }
}

pub fn open(
    ctx: &KiteContext,
    bytes: &[u8],
    name_hint: Option<String>,
    max_frame_pixels: u64,
    max_open_bytes: u64,
    pinned_keys: Vec<[u8; 32]>,
) -> Result<Handle, KiteError> {
    open_impl(ctx, bytes, name_hint, max_frame_pixels, max_open_bytes, pinned_keys, None)
}

fn open_impl(
    ctx: &KiteContext,
    bytes: &[u8],
    name_hint: Option<String>,
    max_frame_pixels: u64,
    max_open_bytes: u64,
    pinned_keys: Vec<[u8; 32]>,
    paper_identity: Option<String>,
) -> Result<Handle, KiteError> {
    if bytes.len() as u64 > max_open_bytes {
        return Err(KiteError::new(
            "file_too_large",
            "input exceeds max_open_bytes",
        ));
    }
    // §5.2.5 kind detection: bytes that do not begin with S3A_MAGIC are a
    // document, classified by the name hint (extension, ASCII
    // case-insensitive) — never an invalid_magic error (AT-95/AT-130).
    if bytes.len() < 4 || bytes[..4] != S3A_MAGIC {
        let kind = classify_non_archive(&name_hint);
        return Ok(page_handle(ctx, bytes, kind, max_frame_pixels, name_hint, paper_identity));
    }
    let Some(header) = active_header(bytes) else {
        return Err(KiteError::new(
            "invalid_magic",
            "S3A header cannot be opened",
        ));
    };
    if header.version != 1 {
        return Err(KiteError::new(
            "unsupported_version",
            format!("Unsupported file version: {}", header.version),
        ));
    }

    if let Some(banner) = unsupported_banner(&header) {
        return Ok(unsupported_handle(max_frame_pixels, banner));
    }

    // Every supported archive file type is opened through from_bytes (DD-75).
    let reader = MmapReader::from_bytes(bytes)
        .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))?;

    let derived = derive_verification(bytes, &reader, &pinned_keys);
    let is_edge = reader.is_edge_archive();
    let floors = build_floors(&reader, &derived.report);
    let (manifest, edge_header) = if is_edge {
        (
            ManifestState::Text(String::new()),
            Some(edge_header_info(&reader)),
        )
    } else {
        (hyper_manifest(bytes, &reader, &derived.report), None)
    };
    Ok(Handle {
        kind: if is_edge { Kind::Edge } else { Kind::HyperTile },
        first_view: if is_edge {
            FirstView::Header
        } else {
            FirstView::Manifest
        },
        max_frame_pixels,
        bytes: bytes.to_vec(),
        report: derived.report.clone(),
        derived,
        clock: ctx.clock_arc(),
        floors,
        manifest,
        edge_header,
        paper_identity,
        name_hint,
        inner: RefCell::new(HandleInner {
            proceeded: false,
            last_frames: Vec::new(),
        }),
    })
}

/// Scholar roots for `open_path` (§5.1 FFI, DD-139).
#[derive(Debug, Clone)]
pub struct ScholarRoots {
    /// Canonical wiki root (absolute).
    pub wiki_root: PathBuf,
    /// Canonical corpus root (absolute).
    pub corpus_root: PathBuf,
    /// True iff a qualifying item-1 wiki candidate exists at the same
    /// relative path (the wiki version wins; §5.5 item 1). Computed by the
    /// caller; the pack does no path I/O beyond the already-open fd.
    pub shadowed_by_wiki: bool,
}

/// `open_path` (§5.1 FFI, DD-146, AT-101): open bytes from a file descriptor
/// the caller has already authorized. Reads from `fd` only, with `pread`
/// from offset 0, at most `max_open_bytes` + 1 bytes (`file_too_large` if
/// more arrive). Never closes `fd`, never reopens `canonical_path` by name,
/// never `lstat`s or `openat`s that path again. `name_hint` is the optional
/// `/v1/open` `name`; when `None` the basename of `canonical_path` is used
/// for kind detection. `paper_identity` is `Some(stem)` only with
/// `scholar_roots: Some` + `shadowed_by_wiki` false + a qualifying dossier
/// (see `compute_identity`); otherwise `None`.
#[cfg(unix)]
pub fn open_path(
    ctx: &KiteContext,
    fd: RawFd,
    canonical_path: &str,
    validated_root: &Path,
    max_frame_pixels: u64,
    max_open_bytes: u64,
    pinned_keys: Vec<[u8; 32]>,
    scholar_roots: Option<&ScholarRoots>,
    name_hint: Option<String>,
) -> Result<Handle, KiteError> {
    if fd < 0 {
        return Err(KiteError::new("invalid_param", "open_path: fd is negative"));
    }
    let canonical = Path::new(canonical_path);
    if !canonical.is_absolute() || canonical.strip_prefix(validated_root).is_err() {
        return Err(KiteError::new(
            "invalid_param",
            "open_path: canonical_path is outside validated_root",
        ));
    }
    // Bounded pread from offset 0 on the caller's fd; the fd is not closed
    // (ManuallyDrop) and its offset is left untouched (pread, not read).
    let file = unsafe { ManuallyDrop::new(File::from_raw_fd(fd)) };
    let mut bytes: Vec<u8> = Vec::new();
    let mut offset: u64 = 0;
    let mut chunk = [0u8; 65536];
    loop {
        let n = file
            .read_at(&mut chunk, offset)
            .map_err(|e| KiteError::new("unknown", format!("open_path: pread failed: {e}")))?;
        if n == 0 {
            break;
        }
        offset += n as u64;
        if offset > max_open_bytes + 1 {
            return Err(KiteError::new(
                "file_too_large",
                "input exceeds max_open_bytes",
            ));
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let name = name_hint.or_else(|| {
        canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
    });
    let identity = compute_identity(canonical, scholar_roots, &bytes);
    open_impl(ctx, &bytes, name, max_frame_pixels, max_open_bytes, pinned_keys, identity)
}

/// Decide `paper_identity` for an `open_path` (§5.5 dossier checks).
/// `Some(stem)` only when: `scholar_roots` is `Some`, `shadowed_by_wiki`
/// is false, the canonical path is `papers/SRC-*.md` under the wiki or
/// corpus root, and the front matter (read from the same fd bytes) is
/// present, parseable UTF-8 YAML whose `source_id`, when present, equals
/// the stem. No path I/O.
#[cfg(unix)]
fn compute_identity(
    canonical: &Path,
    scholar_roots: Option<&ScholarRoots>,
    bytes: &[u8],
) -> Option<String> {
    let roots = scholar_roots?;
    if roots.shadowed_by_wiki {
        return None;
    }
    let rel = canonical
        .strip_prefix(&roots.wiki_root)
        .ok()
        .or_else(|| canonical.strip_prefix(&roots.corpus_root).ok())?;
    let mut comps = rel.components();
    if !matches!(comps.next(), Some(Component::Normal(s)) if s == "papers") {
        return None;
    }
    let file = match comps.next() {
        Some(Component::Normal(s)) => s.to_str()?,
        _ => return None,
    };
    if comps.next().is_some() {
        return None;
    }
    let (stem, ext) = file.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("md") || !stem.starts_with("SRC-") {
        return None;
    }
    let fm = parse_front_matter_bytes(bytes)?;
    if let Some(source_id) = fm.source_id.as_deref() {
        if source_id != stem {
            return None;
        }
    }
    Some(stem.to_string())
}

/// Candidate paper identities from a handle's type-12 floors (SPEC §5.5
/// item 2, AT-225 pack half). Returns the decimal `paper_id` of each live
/// (non-tombstone), un-withheld v1 `AcademicPaperRecord` and the JSON `key`
/// of each complete v2 record: v1 records first in tile order, then v2
/// papers in chunk-hash order. (SPEC item 2 names `AcademicPaperRecord`,
/// the v1 POD; a v2 record's identity is its JSON `key` — the only identity
/// a v2 record carries. If the SPEC later rules otherwise, this is the
/// place to change.) Empty for quarantined files and non-archive kinds. A
/// corrupt type-12 tile is an error (the host treats that as a silent skip
/// of the file, AT-218); invalid floors are skipped.
pub fn scholar_paper_records(handle: &Handle) -> Result<Vec<String>, KiteError> {
    if handle.kind_enum() != Kind::HyperTile {
        return Ok(Vec::new());
    }
    if handle.report().status == "quarantined" {
        return Ok(Vec::new());
    }
    let reader = handle.reader()?;
    let eval = handle.consent_eval()?;
    let tiles_total = reader.tile_count();
    let mut ids: Vec<String> = Vec::new();
    // v2 chunks grouped by sha256_hash (mirror s3a-pack-scholar
    // get_from_tiles); `order` is first-seen order.
    type Chunks = (
        ScholarPaperBlobHeader,
        std::collections::BTreeMap<u16, Vec<u8>>,
    );
    let mut chunks_by_hash: std::collections::BTreeMap<[u8; 32], Chunks> =
        std::collections::BTreeMap::new();
    let mut order: Vec<[u8; 32]> = Vec::new();
    for idx in 0..tiles_total {
        if !handle.is_valid_floor(idx) {
            continue;
        }
        let Ok((hdr, payload)) = reader.try_get_tile(idx as usize) else {
            continue;
        };
        if hdr.tile_type != ScholarTileType::ACADEMIC_PAPERS {
            continue;
        }
        if s3a_engine::check_tile_header_crc(&hdr).is_err() {
            return Err(KiteError::new(
                "unknown",
                format!("Tile 12 (id {}) header CRC mismatch", hdr.tile_id),
            ));
        }
        let plen = hdr.payload_bytes as usize;
        if plen > payload.len() {
            return Err(KiteError::new(
                "unknown",
                format!(
                    "Tile 12 (id {}) payload_bytes {} exceeds tile payload {}",
                    hdr.tile_id,
                    plen,
                    payload.len()
                ),
            ));
        }
        let data = &payload[..plen];
        if !(s3a_engine::is_legacy_tile(&hdr) && hdr.data_crc32 == 0)
            && crc32c::crc32c(data) != hdr.data_crc32
        {
            return Err(KiteError::new(
                "unknown",
                format!("Tile 12 (id {}) payload CRC mismatch", hdr.tile_id),
            ));
        }
        if hdr.record_layout_version <= 1 {
            let records = bytemuck::try_cast_slice::<u8, AcademicPaperRecord>(data)
                .map_err(|e| {
                    KiteError::new(
                        "unknown",
                        format!("Tile 12 v1 payload is not 64-byte records: {e}"),
                    )
                })?;
            for (r, rec) in records.iter().enumerate() {
                if rec.is_tombstone() {
                    continue;
                }
                if eval.mark_withheld.contains(&(idx, r as u32)) {
                    continue;
                }
                ids.push(rec.paper_id.to_string());
            }
        } else if hdr.record_layout_version == 2 {
            let bsz = std::mem::size_of::<ScholarPaperBlobHeader>();
            if data.len() < bsz {
                return Err(KiteError::new(
                    "unknown",
                    format!("Tile 12 (id {}) v2 payload shorter than blob header", hdr.tile_id),
                ));
            }
            let blob_hdr: ScholarPaperBlobHeader =
                bytemuck::pod_read_unaligned(&data[..bsz]);
            let chunk_len = blob_hdr.chunk_bytes as usize;
            if bsz.checked_add(chunk_len) != Some(data.len()) {
                return Err(KiteError::new(
                    "unknown",
                    format!(
                        "Tile 12 (id {}) chunk_bytes {} inconsistent with payload_bytes {}",
                        hdr.tile_id,
                        chunk_len,
                        data.len()
                    ),
                ));
            }
            if blob_hdr.total_chunks == 0
                || blob_hdr.chunk_index >= blob_hdr.total_chunks
                || chunk_len > blob_hdr.total_bytes as usize
            {
                return Err(KiteError::new(
                    "unknown",
                    "Tile 12 chunk index/count/length inconsistent".to_string(),
                ));
            }
            let chunk_data = &data[bsz..];
            if crc32c::crc32c(chunk_data) != blob_hdr.chunk_crc32 {
                return Err(KiteError::new(
                    "unknown",
                    format!("Tile 12 (id {}) chunk CRC mismatch", hdr.tile_id),
                ));
            }
            if !chunks_by_hash.contains_key(&blob_hdr.sha256_hash) {
                order.push(blob_hdr.sha256_hash);
            }
            let entry = chunks_by_hash
                .entry(blob_hdr.sha256_hash)
                .or_insert_with(|| (blob_hdr, std::collections::BTreeMap::new()));
            if entry.0.total_chunks != blob_hdr.total_chunks
                || entry.0.total_bytes != blob_hdr.total_bytes
            {
                return Err(KiteError::new(
                    "unknown",
                    "Tile 12 chunks of one paper disagree on totals".to_string(),
                ));
            }
            entry.1.insert(blob_hdr.chunk_index, chunk_data.to_vec());
        } else {
            return Err(KiteError::new(
                "unknown",
                format!(
                    "Tile 12 (id {}) has unsupported layout version {}",
                    hdr.tile_id, hdr.record_layout_version
                ),
            ));
        }
    }
    // Reassemble v2 papers (mirror s3a-pack-scholar get_from_tiles).
    for sha in order {
        let (blob_hdr, chunk_map) = chunks_by_hash.remove(&sha).expect("ordered key present");
        if chunk_map.len() != blob_hdr.total_chunks as usize {
            return Err(KiteError::new(
                "unknown",
                format!(
                    "Tile 12 paper is missing chunks ({} of {})",
                    chunk_map.len(),
                    blob_hdr.total_chunks
                ),
            ));
        }
        let mut full_bytes = Vec::with_capacity(blob_hdr.total_bytes as usize);
        for (_, data) in chunk_map {
            full_bytes.extend_from_slice(&data);
        }
        if full_bytes.len() != blob_hdr.total_bytes as usize {
            return Err(KiteError::new(
                "unknown",
                "Tile 12 reassembled length != total_bytes".to_string(),
            ));
        }
        let actual_sha: [u8; 32] = Sha256::digest(&full_bytes).into();
        if actual_sha != sha {
            return Err(KiteError::new(
                "unknown",
                "Tile 12 reassembled paper SHA-256 mismatch".to_string(),
            ));
        }
        let paper = serde_json::from_slice::<ScholarPaperRecord>(&full_bytes)
            .map_err(|e| {
                KiteError::new("unknown", format!("Tile 12 paper JSON invalid: {e}"))
            })?;
        ids.push(paper.key);
    }
    Ok(ids)
}

/// §5.2.5 steps 2–4: classify bytes that do not begin with S3A_MAGIC by the
/// name hint's extension (ASCII case-insensitive). `.md` → wiki; `.html` /
/// `.htm` → html; anything else (including no hint, and `.s3a`-named files
/// whose bytes are not an archive) → other (DD-14).
fn classify_non_archive(name_hint: &Option<String>) -> Kind {
    let ext = name_hint.as_deref().and_then(|n| {
        let base = n.rsplit(['/', '\\']).next().unwrap_or(n);
        let ext = base.rsplit('.').next()?;
        if base.contains('.') {
            Some(ext)
        } else {
            None
        }
    });
    match ext {
        Some(e) if e.eq_ignore_ascii_case("md") => Kind::Wiki,
        Some(e) if e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm") => Kind::Html,
        _ => Kind::Other,
    }
}

/// A document handle (wiki / html / other): first view is the page view.
/// The stored verification report is an inert placeholder — the pack never
/// verifies a document, and `verification_report` refuses page kinds with
/// `not_archive` before the placeholder could be read.
fn page_handle(
    ctx: &KiteContext,
    bytes: &[u8],
    kind: Kind,
    max_frame_pixels: u64,
    name_hint: Option<String>,
    paper_identity: Option<String>,
) -> Handle {
    Handle {
        kind,
        first_view: FirstView::Page,
        max_frame_pixels,
        bytes: bytes.to_vec(),
        derived: DerivedVerification {
            report: KiteVerificationReport::unsigned_unsealed(),
            highest_authentic: None,
            has_seal_records: false,
            unsigned_tail: Vec::new(),
            tiles_total: 0,
        },
        clock: ctx.clock_arc(),
        report: KiteVerificationReport::unsigned_unsealed(),
        floors: Vec::new(),
        manifest: ManifestState::Absent,
        edge_header: None,
        paper_identity,
        name_hint,
        inner: RefCell::new(HandleInner {
            proceeded: false,
            last_frames: Vec::new(),
        }),
    }
}

/// `open_verified` (§5.1): use the supplied report for label, seal_status,
/// quarantine banner, and valid floors; do not recompute verification or the
/// unsigned-tail union. Violations of the report checks are `KiteError`
/// `invalid_report` (AT-211); `status: unverified` is `KiteError` (AT-154);
/// `unsupported` bytes are `not_archive` (AT-97).
pub fn open_verified(
    ctx: &KiteContext,
    bytes: &[u8],
    name_hint: Option<String>,
    max_frame_pixels: u64,
    max_open_bytes: u64,
    report: KiteVerificationReport,
) -> Result<Handle, KiteError> {
    if bytes.len() as u64 > max_open_bytes {
        return Err(KiteError::new(
            "file_too_large",
            "input exceeds max_open_bytes",
        ));
    }
    // §5.1: the bytes must be an archive kind. Bytes that do not begin with
    // S3A_MAGIC classify as wiki / html / other by §5.2.5, and a report for
    // them is `invalid_report` (AT-211) — not `invalid_magic`.
    if bytes.len() < 4 || bytes[..4] != S3A_MAGIC {
        let kind = classify_non_archive(&name_hint);
        return Err(KiteError::new(
            "invalid_report",
            format!(
                "open_verified requires an archive kind, not {} (AT-211)",
                kind.as_str()
            ),
        ));
    }
    let Some(header) = active_header(bytes) else {
        return Err(KiteError::new(
            "invalid_magic",
            "S3A header cannot be opened",
        ));
    };
    if header.version != 1 {
        return Err(KiteError::new(
            "unsupported_version",
            format!("Unsupported file version: {}", header.version),
        ));
    }
    if unsupported_banner(&header).is_some() {
        // SPEC §5.1 (AT-97): bytes that classify as `unsupported` are
        // KiteError `not_archive` from open_verified, not `invalid_report`.
        // (The `open` path keeps the banner handle; only open_verified
        // errors here.)
        return Err(KiteError::new(
            "not_archive",
            "bytes classify as unsupported, not an archive (AT-97)",
        ));
    }
    let reader = MmapReader::from_bytes(bytes)
        .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))?;
    let is_edge = reader.is_edge_archive();
    let tiles_total = reader.tile_count();
    validate_report(&report, tiles_total, is_edge)?;

    // Floors are the complement of invalid_tile_indices in 0..tiles_total.
    let invalid: HashSet<u32> = report.invalid_tile_indices.iter().copied().collect();
    let floors = build_floors_for(&reader, &invalid);
    let (manifest, edge_header) = if is_edge {
        (
            ManifestState::Text(String::new()),
            Some(edge_header_info(&reader)),
        )
    } else {
        (hyper_manifest(bytes, &reader, &report), None)
    };
    // Supplied report: no recomputation, so no authentic-record coverage is
    // known; the supplied floor list already encodes the unsigned tail.
    let derived = DerivedVerification {
        report: report.clone(),
        highest_authentic: None,
        has_seal_records: false,
        unsigned_tail: Vec::new(),
        tiles_total,
    };
    Ok(Handle {
        kind: if is_edge { Kind::Edge } else { Kind::HyperTile },
        first_view: if is_edge {
            FirstView::Header
        } else {
            FirstView::Manifest
        },
        max_frame_pixels,
        bytes: bytes.to_vec(),
        derived,
        clock: ctx.clock_arc(),
        report,
        floors,
        manifest,
        edge_header,
        paper_identity: None,
        name_hint,
        inner: RefCell::new(HandleInner {
            proceeded: false,
            last_frames: Vec::new(),
        }),
    })
}

/// The §5.1 supplied-report checks. `status: unverified` is a KiteError with
/// code `unverified` (AT-154), not `invalid_report` (AT-211).
fn validate_report(
    report: &KiteVerificationReport,
    tiles_total: u32,
    is_edge: bool,
) -> Result<(), KiteError> {
    let invalid_report = |msg: &str| KiteError::new("invalid_report", msg.to_string());
    if report.status == "unverified" {
        return Err(KiteError::new(
            "unverified",
            "status unverified: the caller must run verify first (AT-154)",
        ));
    }
    let in_range = |i: u32| i < tiles_total;
    if report
        .invalid_tile_indices
        .iter()
        .any(|i| !in_range(*i))
        || report.torn_tile_indices.iter().any(|i| !in_range(*i))
    {
        return Err(invalid_report(
            "invalid_tile_indices or torn_tile_indices outside 0..tiles_total-1",
        ));
    }
    let invalid_set: HashSet<u32> = report.invalid_tile_indices.iter().copied().collect();
    if report
        .torn_tile_indices
        .iter()
        .any(|i| !invalid_set.contains(i))
    {
        return Err(invalid_report(
            "torn_tile_indices is not a subset of invalid_tile_indices",
        ));
    }
    if let Some(b) = report.break_index {
        if b >= tiles_total {
            return Err(invalid_report("break_index >= tiles_total"));
        }
        if (b..tiles_total).any(|i| !invalid_set.contains(&i)) {
            return Err(invalid_report(
                "every index at or after break_index must be in invalid_tile_indices",
            ));
        }
    }
    if matches!(
        report.quarantine_reason.as_deref(),
        Some("signer_not_pinned") | Some("missing_signature")
    ) && report.invalid_tile_indices.len() as u32 != tiles_total
    {
        return Err(invalid_report(
            "signer_not_pinned / missing_signature requires invalid_tile_indices to be the full range",
        ));
    }
    match (&report.status, &report.quarantine_reason) {
        (s, None) if s == "quarantined" => {
            return Err(invalid_report(
                "status quarantined requires a quarantine_reason",
            ));
        }
        (s, Some(_)) if s != "quarantined" => {
            return Err(invalid_report(
                "quarantine_reason requires status quarantined",
            ));
        }
        _ => {}
    }
    if matches!(
        report.quarantine_reason.as_deref(),
        Some("chain_break") | Some("signature_known_signer") | Some("crc")
    ) && report.break_index.is_none()
    {
        return Err(invalid_report(
            "quarantine_reason chain_break / signature_known_signer / crc requires break_index",
        ));
    }
    if !is_edge {
        if matches!(
            report.quarantine_reason.as_deref(),
            Some("signature_known_signer")
                | Some("chain_break")
                | Some("missing_signature")
                | Some("signer_not_pinned")
        ) {
            return Err(invalid_report(
                "a hyper-tile report does not use that quarantine_reason",
            ));
        }
        if report.status == "verified" || report.status == "self_signed" {
            return Err(invalid_report(
                "a hyper-tile report does not use status verified or self_signed",
            ));
        }
        let seal_failed = report.seal_status == "seal_failed";
        let reason_is_trailer = report.quarantine_reason.as_deref() == Some("seal_trailer");
        if reason_is_trailer != seal_failed {
            return Err(invalid_report(
                "a hyper-tile report has quarantine_reason seal_trailer iff seal_status is seal_failed",
            ));
        }
        if seal_failed && report.status != "quarantined" {
            return Err(invalid_report(
                "a hyper-tile report with seal_status seal_failed has status quarantined",
            ));
        }
    } else if report.quarantine_reason.as_deref() == Some("seal_trailer") {
        return Err(invalid_report(
            "an Edge report does not use quarantine_reason seal_trailer",
        ));
    }
    if report.quarantine_reason.as_deref() == Some("crc") && report.tiles_crc_failed.is_empty() {
        return Err(invalid_report(
            "quarantine_reason crc requires tiles_crc_failed to be non-empty",
        ));
    }
    if report
        .tiles_crc_failed
        .iter()
        .any(|i| !invalid_set.contains(i))
    {
        return Err(invalid_report(
            "tiles_crc_failed must be a subset of invalid_tile_indices",
        ));
    }
    if let Some(min_crc) = report.tiles_crc_failed.iter().min().copied() {
        match report.break_index {
            Some(b) if b <= min_crc => {}
            _ => {
                return Err(invalid_report(
                    "tiles_crc_failed non-empty requires break_index <= min(tiles_crc_failed)",
                ));
            }
        }
    }
    Ok(())
}

pub fn close(_handle: Handle) -> Result<(), KiteError> {
    Ok(())
}

/// Public tile-descriptor listing for viewers/agents (Navigator,
/// Dec 15, 2026): valid floors with type/record/size plus the seal
/// verdict derivation actually reached. No rendering context or
/// fonts required — this is a read-only listing over the same
/// derivation `open` performs. Non-archive bytes are an error, not
/// an empty listing, so callers can fall back honestly.
pub fn tile_descriptors_for_bytes(
    bytes: &[u8],
    pinned_keys: &[[u8; 32]],
) -> Result<Vec<TileDescriptor>, KiteError> {
    if bytes.len() < 4 || bytes[..4] != S3A_MAGIC {
        return Err(KiteError::new(
            "not_archive",
            "tile descriptors are not defined for non-archive bytes",
        ));
    }
    let Some(header) = active_header(bytes) else {
        return Err(KiteError::new(
            "invalid_magic",
            "S3A header cannot be opened",
        ));
    };
    if header.version != 1 {
        return Err(KiteError::new(
            "unsupported_version",
            format!("Unsupported file version: {}", header.version),
        ));
    }
    if unsupported_banner(&header).is_some() || crate::packed::has_unknown_flags(&header) {
        return Err(KiteError::new(
            "unsupported",
            "tile descriptors are not defined for an unsupported archive",
        ));
    }
    if crate::packed::is_packed(&header) {
        return Ok(crate::packed::packed_descriptors(bytes, &header));
    }
    let reader = MmapReader::from_bytes(bytes)
        .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))?;
    let derived = derive_verification(bytes, &reader, pinned_keys);
    let seal = match derived.report.seal_status.as_str() {
        "sealed" => TileSealVerdict::Sealed,
        "unsealed" => TileSealVerdict::Unsealed,
        "seal_failed" => TileSealVerdict::SealFailed,
        _ => TileSealVerdict::NotChecked,
    };
    Ok(build_floors(&reader, &derived.report)
        .into_iter()
        .map(|f| TileDescriptor {
            index: f.index,
            type_id: f.type_id,
            record_count: f.record_count,
            size_bytes: f.size_bytes,
            seal,
        })
        .collect())
}

pub fn verification_report(handle: &Handle) -> Result<KiteVerificationReport, KiteError> {
    match handle.kind_enum() {
        Kind::Unsupported | Kind::Wiki | Kind::Html | Kind::Other => {
            return Err(KiteError::new(
                "not_archive",
                "verification_report is not defined for a non-archive kind",
            ));
        }
        Kind::HyperTile | Kind::Edge => {}
    }
    Ok(handle.report())
}

pub fn proceed_to_warehouse(handle: &Handle) -> Result<(), KiteError> {
    match handle.kind_enum() {
        Kind::Unsupported => Err(KiteError::new(
            "unsupported",
            "proceed is not defined for kind unsupported",
        )),
        Kind::Wiki | Kind::Html | Kind::Other => Err(KiteError::new(
            "not_archive",
            "proceed is not defined for a page kind",
        )),
        Kind::HyperTile | Kind::Edge => {
            handle.mark_proceeded();
            Ok(())
        }
    }
}

/// `hit_test` (§5.1, §5.2.6). Error order: finite x/y, then floor-param
/// errors (missing_param / invalid_param), then `invalid_view` for an
/// unknown view, then the §5.2.6 matrix (view_mismatch / not_archive /
/// unsupported), then no_frame. Pure: does not change handle state (DD-97).
pub fn hit_test(
    handle: &Handle,
    view: &str,
    floor: Option<u32>,
    x: f64,
    y: f64,
) -> Result<Hit, KiteError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(KiteError::new(
            "invalid_param",
            "hit_test x/y must be finite",
        ));
    }
    let is_floor_view = view == "floor-detail" || view == "floor-transition";
    if is_floor_view && floor.is_none() {
        return Err(KiteError::new(
            "missing_param",
            "floor is required on floor-detail and floor-transition",
        ));
    }
    if !is_floor_view && floor.is_some() {
        return Err(KiteError::new(
            "invalid_param",
            "floor must be None on a non-floor view",
        ));
    }
    // Unknown view first (§5.2.1 route-tail order).
    const KNOWN_VIEWS: &[&str] = &[
        "manifest",
        "header",
        "banner",
        "warehouse",
        "floor-detail",
        "floor-transition",
        "page",
    ];
    if !KNOWN_VIEWS.contains(&view) {
        return Err(KiteError::new(
            "invalid_view",
            format!("unknown hit_test view {view}"),
        ));
    }
    // §5.2.6 matrix.
    let kind = handle.kind_enum();
    match kind {
        Kind::Unsupported => {
            if view == "banner" || view == "manifest" || view == "header" {
                return Ok(Hit::None);
            }
            if view == "page" {
                return Err(KiteError::new(
                    "view_mismatch",
                    "page is not a view for kind unsupported",
                ));
            }
            return Err(KiteError::new(
                "unsupported",
                format!("hit_test view {view} is not valid for kind unsupported"),
            ));
        }
        Kind::Wiki | Kind::Html | Kind::Other => {
            if view == "page" {
                // Fall through to the page frame check below.
            } else if view == "warehouse" || is_floor_view {
                return Err(KiteError::new(
                    "not_archive",
                    format!("hit_test view {view} is not defined for a page kind"),
                ));
            } else {
                return Err(KiteError::new(
                    "view_mismatch",
                    format!("hit_test view {view} is not the current view for a page kind"),
                ));
            }
        }
        Kind::HyperTile | Kind::Edge => {
            if view == "page" {
                return Err(KiteError::new(
                    "view_mismatch",
                    "page is not a view for an archive kind",
                ));
            }
            if view == "warehouse" && !handle.proceeded() {
                return Err(KiteError::new(
                    "view_mismatch",
                    "warehouse is not the current view until proceed_to_warehouse",
                ));
            }
            if is_floor_view && !handle.proceeded() {
                return Err(KiteError::new(
                    "view_mismatch",
                    "floor views are not the current view until proceed_to_warehouse",
                ));
            }
        }
    }
    if is_floor_view {
        // Floor-detail / floor-transition frames carry no hit targets.
        if handle.frame(view, floor).is_some() {
            return Ok(Hit::None);
        }
        return Err(KiteError::new(
            "no_frame",
            "no prior frame for that view and floor",
        ));
    }
    if view == "page" {
        // A page hit needs a prior page frame.
        if handle.frame("page", None).is_none() {
            return Err(KiteError::new(
                "no_frame",
                "no prior page frame",
            ));
        }
    }
    // First-view aliases share one normalized frame key ("first").
    let frame_view = match view {
        "manifest" | "header" | "banner" => "first",
        other => other,
    };
    let frame = handle.frame(frame_view, None).or_else(|| {
        // Back-compat: frames stored under the literal view name.
        handle.frame(view, None)
    });
    // AT-118: a hit-test needs a prior frame for (handle, view, floor).
    let Some(frame) = frame else {
        return Err(KiteError::new(
            "no_frame",
            "no prior frame for that view",
        ));
    };
    for node in &frame.semantics {
        if point_in_css(x, y, node.x, node.y, node.width, node.height) {
            match node.role.as_str() {
                "continue" => return Ok(Hit::Continue),
                "floor" => {
                    if let Some(n) = node.floor {
                        return Ok(Hit::Floor(n));
                    }
                }
                "select" => {
                    if let Some(paper_id) = &node.paper_id {
                        return Ok(Hit::Select {
                            paper_id: paper_id.clone(),
                        });
                    }
                }
                "link" => {
                    if let Some(href) = &node.href {
                        return Ok(Hit::Link {
                            href: href.clone(),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    Ok(Hit::None)
}

fn point_in_css(x: f64, y: f64, nx: i32, ny: i32, nw: u32, nh: u32) -> bool {
    let x0 = nx as f64;
    let y0 = ny as f64;
    x >= x0 && y >= y0 && x < x0 + nw as f64 && y < y0 + nh as f64
}

fn unsupported_handle(max_frame_pixels: u64, banner: String) -> Handle {
    Handle {
        kind: Kind::Unsupported,
        first_view: FirstView::Banner,
        max_frame_pixels,
        bytes: Vec::new(),
        derived: DerivedVerification {
            report: KiteVerificationReport::unsigned_unsealed(),
            highest_authentic: None,
            has_seal_records: false,
            unsigned_tail: Vec::new(),
            tiles_total: 0,
        },
        clock: Arc::new(crate::context::ProcessClock),
        report: KiteVerificationReport::unsigned_unsealed(),
        floors: Vec::new(),
        manifest: ManifestState::Unsupported { banner },
        edge_header: None,
        paper_identity: None,
        name_hint: None,
        inner: RefCell::new(HandleInner {
            proceeded: false,
            last_frames: Vec::new(),
        }),
    }
}

pub(crate) fn active_header(bytes: &[u8]) -> Option<FileHeader> {
    if bytes.len() < FILE_HEADER_SLOT_B_OFFSET + FILE_HEADER_SLOT_SIZE {
        return None;
    }
    let slot =
        |off| bytemuck::pod_read_unaligned::<FileHeader>(&bytes[off..off + FILE_HEADER_SLOT_SIZE]);
    let a: FileHeader = slot(FILE_HEADER_SLOT_A_OFFSET);
    let b: FileHeader = slot(FILE_HEADER_SLOT_B_OFFSET);
    let a_ok = verify_header_slot(&a);
    let b_ok = verify_header_slot(&b);
    match (a_ok, b_ok) {
        (true, true) => {
            if b.generation >= a.generation {
                Some(b)
            } else {
                Some(a)
            }
        }
        (true, false) => Some(a),
        (false, true) => Some(b),
        (false, false) => None,
    }
}

fn unsupported_banner(header: &FileHeader) -> Option<String> {
    let stride = if header._reserved1 != 0 {
        header._reserved1
    } else {
        HYPER_TILE_SIZE as u32
    };
    let edge_flag = header.flags & FLAG_PROFILE_EDGE != 0;
    let flag_4 = header.flags & FLAG_TILE_SIZE_4KB != 0;
    let flag_8 = header.flags & FLAG_TILE_SIZE_8KB != 0;
    if !VALID_STRIDES.contains(&header._reserved1) && header._reserved1 != 0 {
        return Some("unsupported-stride banner".into());
    }
    if flag_4 && flag_8 {
        return Some("inconsistent-header banner".into());
    }
    if edge_flag && stride != 4096 && stride != 8192 {
        return Some("inconsistent-header banner".into());
    }
    if flag_4 && stride != 4096 {
        return Some("inconsistent-header banner".into());
    }
    if flag_8 && stride != 8192 {
        return Some("inconsistent-header banner".into());
    }
    None
}

/// Valid floors from a derived report: every index not in
/// `invalid_tile_indices`, with metadata from the verified read.
fn build_floors(reader: &MmapReader, report: &KiteVerificationReport) -> Vec<Floor> {
    let invalid: HashSet<u32> = report.invalid_tile_indices.iter().copied().collect();
    build_floors_for(reader, &invalid)
}

fn build_floors_for(reader: &MmapReader, invalid: &HashSet<u32>) -> Vec<Floor> {
    let mut floors = Vec::new();
    let is_edge = reader.is_edge_archive();
    let stride = reader.tile_stride() as u32;
    for i in 0..reader.tile_count() {
        if invalid.contains(&i) {
            continue;
        }
        if is_edge {
            if let Ok((header, payload)) = reader.try_get_edge_tile(i as usize) {
                floors.push(floor_from(
                    i,
                    header.type_id as u32,
                    header.record_count,
                    stride,
                    payload,
                ));
            }
        } else if let Ok((header, payload)) = reader.try_get_tile(i as usize) {
            floors.push(floor_from(
                i,
                header.tile_type,
                header.record_count,
                HYPER_TILE_SIZE as u32,
                payload,
            ));
        }
    }
    floors
}

/// First valid-floor tile 78 supplies the manifest text (§5.3 item 2).
fn hyper_manifest(
    _bytes: &[u8],
    reader: &MmapReader,
    report: &KiteVerificationReport,
) -> ManifestState {
    let invalid: HashSet<u32> = report.invalid_tile_indices.iter().copied().collect();
    for i in 0..reader.tile_count() {
        if invalid.contains(&i) {
            continue;
        }
        if let Ok((header, payload)) = reader.try_get_tile(i as usize) {
            if header.tile_type == TileType::MANIFEST {
                let len = (header.payload_bytes as usize).min(payload.len());
                return match String::from_utf8(payload[..len].to_vec()) {
                    Ok(s) => ManifestState::Text(s),
                    Err(_) => ManifestState::NotUtf8,
                };
            }
        }
    }
    ManifestState::Absent
}

/// Derived Edge header-sheet components (§5.4 item 3): only fields present.
/// The first DeviceIdentityRecord in tile order supplies device fields.
fn edge_header_info(reader: &MmapReader) -> EdgeHeaderInfo {
    let header = reader.file_header();
    let mut device = None;
    for i in 0..reader.tile_count() as usize {
        if let Ok((h, payload)) = reader.try_get_edge_tile_unverified(i) {
            if h.type_id == s3a_edge::TILE_TYPE_RECORD
                && payload.len() >= std::mem::size_of::<s3a_edge::DeviceIdentityRecord>()
            {
                let sz = std::mem::size_of::<s3a_edge::DeviceIdentityRecord>();
                // Only 96-byte records are DeviceIdentityRecords.
                if h.record_count > 0 && payload.len() / h.record_count as usize == sz {
                    let rec: s3a_edge::DeviceIdentityRecord =
                        bytemuck::pod_read_unaligned(&payload[..sz]);
                    if rec.verify() {
                        let model = rec
                            .hardware_model
                            .iter()
                            .take_while(|b| **b != 0)
                            .map(|b| *b as char)
                            .collect::<String>();
                        device = Some(EdgeDeviceInfo {
                            device_id: rec.device_id,
                            hardware_model: model,
                            firmware_version: rec.firmware_version,
                        });
                        break;
                    }
                }
            }
        }
    }
    EdgeHeaderInfo {
        stride: reader.tile_stride(),
        tile_count: reader.tile_count(),
        file_uuid: header.file_uuid,
        generation: header.generation,
        created_timestamp: header.created_timestamp,
        device,
    }
}

fn floor_from(
    index: u32,
    type_id: u32,
    record_count: u32,
    size_bytes: u32,
    payload: &[u8],
) -> Floor {
    let digest = Sha256::digest(payload);
    let payload_hash_short = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    Floor {
        index,
        type_id,
        record_count,
        size_bytes,
        payload_hash_short,
    }
}

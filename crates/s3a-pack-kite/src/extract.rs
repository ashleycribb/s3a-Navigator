//! Tape-catalog selective unpack (Navigator, Dec 15, 2026; Ashley:
//! "just like a qic 150 tape archive where it knows which slab to
//! unpack"). The manifest is the catalog; extract unpacks exactly
//! the slab/tile/document needed — by tile index, tile type, or
//! Tile 23 document key — without decoding the whole archive.
//! Chunked documents reassemble from their chunk tiles in order and
//! verify against the chunk manifest's SHA-256 and total_bytes; a
//! mismatch is reported honestly (`hash_verified: Some(false)`),
//! never smoothed over. Read-only on the archive. Consent-withheld
//! document records are not extracted on either path (matching
//! records mode); the packed path evaluates the same DD-147 rule
//! over the walked packed tiles (hardening, Dec 16, 2026).

use std::collections::{BTreeMap, HashSet};

use s3a_core::TileType;
use s3a_engine::MmapReader;
use sha2::{Digest, Sha256};

use crate::consent::{evaluate, EvalInputs};
use crate::open::{active_header, tile_descriptors_for_bytes};
use crate::types::{ExtractOutcome, ExtractSelector, ExtractedSlab, TileSealVerdict};
use crate::verify::derive_verification;
use crate::KiteError;

const DOC_KIND_CHUNK_MANIFEST: u32 = 19;
const DOC_KIND_CHUNK_DATA: u32 = 20;

struct RawTile {
    index: u32,
    type_id: u32,
    offset: u64,
    size_bytes: u64,
    payload: Vec<u8>,
    seal: TileSealVerdict,
}

impl RawTile {
    fn slab(&self, role: &'static str) -> ExtractedSlab {
        ExtractedSlab {
            index: self.index,
            type_id: self.type_id,
            offset: self.offset,
            size_bytes: self.size_bytes,
            payload_bytes: self.payload.len() as u64,
            role,
            seal: self.seal,
        }
    }
}

struct Doc {
    tile_index: u32,
    record_index: u32,
    kind: u32,
    key: String,
    content: Vec<u8>,
    deleted: bool,
}

/// Selective unpack from archive bytes. Missing index/type/key is an
/// error (`tile_not_found` / `extract_not_found`), never an empty
/// success. Non-archive/unsupported bytes error exactly as
/// `tile_descriptors_for_bytes` does.
pub fn extract_for_bytes(
    bytes: &[u8],
    pinned_keys: &[[u8; 32]],
    selector: &ExtractSelector,
) -> Result<ExtractOutcome, KiteError> {
    // Validation + valid-floor set + seal verdicts, same derivation
    // as descriptors/records.
    let descriptors = tile_descriptors_for_bytes(bytes, pinned_keys)?;
    let mut warnings = Vec::new();
    let (tiles, withheld) = gather_tiles(bytes, pinned_keys, &descriptors, &mut warnings)?;

    match selector {
        ExtractSelector::Index(i) => {
            let tile = tiles.iter().find(|t| t.index == *i).ok_or_else(|| {
                KiteError::new(
                    "tile_not_found",
                    format!("tile index {i} not found or invalid"),
                )
            })?;
            Ok(outcome(
                tile.payload.clone(),
                vec![tile.slab("tile")],
                None,
                None,
                warnings,
            ))
        }
        ExtractSelector::Type(t) => {
            let matching: Vec<&RawTile> = tiles.iter().filter(|x| x.type_id == *t).collect();
            if matching.is_empty() {
                return Err(KiteError::new(
                    "extract_not_found",
                    format!("no valid tile of type {t}"),
                ));
            }
            let mut data = Vec::new();
            let mut slabs = Vec::new();
            for tile in matching {
                data.extend_from_slice(&tile.payload);
                slabs.push(tile.slab("tile"));
            }
            Ok(outcome(data, slabs, None, None, warnings))
        }
        ExtractSelector::Key(key) => extract_key(&tiles, &withheld, key, warnings),
    }
}

fn outcome(
    data: Vec<u8>,
    slabs: Vec<ExtractedSlab>,
    expected_sha256: Option<String>,
    expected_bytes: Option<u64>,
    warnings: Vec<String>,
) -> ExtractOutcome {
    let sha256 = format!("{:x}", Sha256::digest(&data));
    let hash_verified = expected_sha256.as_ref().map(|expected| {
        expected.eq_ignore_ascii_case(&sha256)
            && expected_bytes
                .map(|b| b == data.len() as u64)
                .unwrap_or(true)
    });
    let seal = combine_seals(slabs.iter().map(|s| s.seal));
    ExtractOutcome {
        data,
        slabs,
        seal,
        sha256,
        expected_sha256,
        expected_bytes,
        hash_verified,
        warnings,
    }
}

fn combine_seals(seals: impl Iterator<Item = TileSealVerdict>) -> TileSealVerdict {
    let mut result = TileSealVerdict::NotChecked;
    for seal in seals {
        match seal {
            TileSealVerdict::SealFailed => return TileSealVerdict::SealFailed,
            TileSealVerdict::Sealed => result = TileSealVerdict::Sealed,
            TileSealVerdict::Unsealed => {
                if result == TileSealVerdict::NotChecked {
                    result = TileSealVerdict::Unsealed;
                }
            }
            TileSealVerdict::NotChecked => {}
        }
    }
    result
}

/// Valid tiles with slab offsets/payloads, plus the consent-withheld
/// set (same DD-147 evaluation on legacy and packed paths).
fn gather_tiles(
    bytes: &[u8],
    pinned_keys: &[[u8; 32]],
    descriptors: &[crate::types::TileDescriptor],
    warnings: &mut Vec<String>,
) -> Result<(Vec<RawTile>, HashSet<(u32, u32)>), KiteError> {
    if let Some(header) = active_header(bytes) {
        if crate::packed::is_packed(&header) {
            let seal = crate::packed::packed_seal_verdict(bytes, &header);
            let walked = crate::packed::walk_packed(bytes, &header);
            let withheld = crate::packed::packed_mark_withheld(bytes, &header, &walked);
            let tiles = walked
                .into_iter()
                .map(|t| RawTile {
                    index: t.index,
                    type_id: t.header.tile_type,
                    offset: t.offset as u64,
                    size_bytes: t.slot_size as u64,
                    payload: t.payload.to_vec(),
                    seal,
                })
                .collect();
            return Ok((tiles, withheld));
        }
    }
    let reader = MmapReader::from_bytes(bytes)
        .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))?;
    if reader.is_edge_archive() {
        return Err(KiteError::new(
            "unsupported",
            "extract is not defined for Edge archives yet",
        ));
    }
    let derived = derive_verification(bytes, &reader, pinned_keys);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let eval = evaluate(&EvalInputs {
        reader: &reader,
        report: &derived.report,
        highest_authentic: derived.highest_authentic,
        has_seal_records: derived.has_seal_records,
        now,
    });
    let stride = reader.tile_stride() as u64;
    let mut tiles = Vec::new();
    for d in descriptors {
        let Ok((hdr, payload)) = reader.try_get_tile(d.index as usize) else {
            continue;
        };
        let plen = (hdr.payload_bytes as usize).min(payload.len());
        let data = &payload[..plen];
        if !(s3a_engine::is_legacy_tile(&hdr) && hdr.data_crc32 == 0)
            && crc32c::crc32c(data) != hdr.data_crc32
        {
            warnings.push(format!("tile {} payload CRC mismatch; skipped", d.index));
            continue;
        }
        tiles.push(RawTile {
            index: d.index,
            type_id: d.type_id,
            offset: s3a_core::FILE_HEADER_SIZE as u64 + d.index as u64 * stride,
            size_bytes: stride,
            payload: data.to_vec(),
            seal: d.seal,
        });
    }
    Ok((tiles, eval.mark_withheld))
}

fn parse_documents(tile: &RawTile) -> Result<Vec<Doc>, String> {
    let data = &tile.payload;
    let mut docs = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if data.len() - off < 64 {
            return Err(format!(
                "tile {} document record truncated header",
                tile.index
            ));
        }
        let h = &data[off..off + 64];
        let kind = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let content_len = u32::from_le_bytes(h[40..44].try_into().unwrap()) as usize;
        let key_len = u32::from_le_bytes(h[44..48].try_into().unwrap()) as usize;
        let content_crc32 = u32::from_le_bytes(h[48..52].try_into().unwrap());
        let key_start = off + 64;
        let content_start = key_start
            .checked_add(key_len)
            .ok_or("document key length overflow")?;
        let content_end = content_start
            .checked_add(content_len)
            .ok_or("document content length overflow")?;
        if content_end > data.len() {
            return Err(format!(
                "tile {} document record overruns payload",
                tile.index
            ));
        }
        let key = std::str::from_utf8(&data[key_start..content_start])
            .map_err(|_| format!("tile {} document key is not UTF-8", tile.index))?
            .to_string();
        let content = &data[content_start..content_end];
        if crc32c::crc32c(content) != content_crc32 {
            return Err(format!(
                "tile {} document record {} content CRC mismatch",
                tile.index,
                docs.len()
            ));
        }
        docs.push(Doc {
            tile_index: tile.index,
            record_index: docs.len() as u32,
            kind,
            key,
            content: content.to_vec(),
            deleted: flags & 1 != 0,
        });
        off = content_end;
    }
    Ok(docs)
}

fn extract_key(
    tiles: &[RawTile],
    withheld: &HashSet<(u32, u32)>,
    key: &str,
    mut warnings: Vec<String>,
) -> Result<ExtractOutcome, KiteError> {
    let mut docs: Vec<Doc> = Vec::new();
    for tile in tiles
        .iter()
        .filter(|t| t.type_id == TileType::DOCUMENT_STORE)
    {
        match parse_documents(tile) {
            Ok(parsed) => docs.extend(parsed),
            Err(why) => warnings.push(why),
        }
    }
    let live = |d: &Doc| !d.deleted && !withheld.contains(&(d.tile_index, d.record_index));
    let tile_of = |index: u32| tiles.iter().find(|t| t.index == index);

    // Chunked document: a chunk-manifest record for this key.
    let manifests: Vec<&Doc> = docs
        .iter()
        .filter(|d| live(d) && d.kind == DOC_KIND_CHUNK_MANIFEST && d.key == key)
        .collect();
    if manifests.len() > 1 {
        return Err(KiteError::new(
            "extract_ambiguous",
            format!("{} chunk manifests for key {key:?}", manifests.len()),
        ));
    }
    if let Some(manifest) = manifests.first() {
        return extract_chunked(tiles, &docs, &live, manifest, key, warnings);
    }

    // Plain document.
    let plain: Vec<&Doc> = docs
        .iter()
        .filter(|d| live(d) && d.kind != DOC_KIND_CHUNK_DATA && d.key == key)
        .collect();
    match plain.len() {
        0 => Err(KiteError::new(
            "extract_not_found",
            format!("no document with key {key:?}"),
        )),
        1 => {
            let doc = plain[0];
            let tile = tile_of(doc.tile_index).expect("doc tile gathered");
            Ok(outcome(
                doc.content.clone(),
                vec![tile.slab("document")],
                None,
                None,
                warnings,
            ))
        }
        n => Err(KiteError::new(
            "extract_ambiguous",
            format!("{n} documents with key {key:?}"),
        )),
    }
}

fn extract_chunked(
    tiles: &[RawTile],
    docs: &[Doc],
    live: &dyn Fn(&Doc) -> bool,
    manifest: &Doc,
    key: &str,
    warnings: Vec<String>,
) -> Result<ExtractOutcome, KiteError> {
    let meta: serde_json::Value = serde_json::from_slice(&manifest.content).map_err(|e| {
        KiteError::new(
            "extract_invalid",
            format!("chunk manifest for {key:?} is not JSON: {e}"),
        )
    })?;
    let chunk_count = meta["chunk_count"].as_u64().ok_or_else(|| {
        KiteError::new(
            "extract_invalid",
            format!("chunk manifest for {key:?} lacks chunk_count"),
        )
    })? as usize;
    let expected_bytes = meta["total_bytes"].as_u64();
    let expected_sha256 = meta["sha256"].as_str().map(|s| s.to_string());

    let mut chunks: BTreeMap<usize, &Doc> = BTreeMap::new();
    for doc in docs
        .iter()
        .filter(|d| live(d) && d.kind == DOC_KIND_CHUNK_DATA)
    {
        let Some(rest) = doc.key.strip_prefix(&format!("{key}\u{1f}chunk\u{1f}")) else {
            continue;
        };
        let Ok(index) = rest.parse::<usize>() else {
            continue;
        };
        if chunks.insert(index, doc).is_some() {
            return Err(KiteError::new(
                "extract_ambiguous",
                format!("duplicate chunk {index} for key {key:?}"),
            ));
        }
    }
    if chunks.len() != chunk_count || (0..chunk_count).any(|i| !chunks.contains_key(&i)) {
        return Err(KiteError::new(
            "extract_incomplete",
            format!(
                "chunked document {key:?} has {} of {chunk_count} chunks",
                chunks.len()
            ),
        ));
    }
    let tile_of = |index: u32| tiles.iter().find(|t| t.index == index);
    let mut slabs = Vec::new();
    if let Some(tile) = tile_of(manifest.tile_index) {
        slabs.push(tile.slab("chunk_manifest"));
    }
    let mut data = Vec::with_capacity(expected_bytes.unwrap_or(0) as usize);
    for i in 0..chunk_count {
        let doc = chunks[&i];
        data.extend_from_slice(&doc.content);
        if let Some(tile) = tile_of(doc.tile_index) {
            // One slab entry per tile touched, in chunk order.
            if slabs.last().map(|s: &ExtractedSlab| s.index) != Some(tile.index) {
                slabs.push(tile.slab("chunk"));
            }
        }
    }
    Ok(outcome(
        data,
        slabs,
        expected_sha256,
        expected_bytes,
        warnings,
    ))
}

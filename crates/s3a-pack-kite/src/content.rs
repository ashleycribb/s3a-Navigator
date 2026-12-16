//! Agent-readable tile contents (Navigator, Dec 15, 2026): records
//! out of tiles, fields as stored, seal verdict attached per tile.
//!
//! S3A's original purpose is a medium for an academic corpus that AI
//! agents read the contents of, not only the structure. This is the
//! read path: valid floors only (invalid/torn tiles absent, matching
//! descriptors), payload CRC checked before decoding, records
//! withheld by a consent-withdrawn mark excluded and counted
//! (matching `scholar_paper_records`), and undecodable tiles state
//! why instead of fabricating records. Read-only.

use std::collections::{BTreeMap, HashSet};

use s3a_core::TileType;
use s3a_engine::MmapReader;
use s3a_pack_scholar::records::{
    AcademicPaperRecord, AgentRegistryRecord, AiTraceRecord, HumanLrsRecord, ScholarNoteClaimRecord,
};
use s3a_pack_scholar::{
    ScholarPaperBlobHeader, ScholarPaperRecord, ScholarTileType, AGENT_FLAG_ACTIVE,
    AGENT_FLAG_DISABLED, AGENT_FLAG_REQUIRES_HUMAN_GATE, STEP_CLAIM, STEP_HALLUCINATION, STEP_NOTE,
    STEP_REASONING, STEP_TOOL_CALL,
};
use sha2::{Digest, Sha256};

use crate::consent::{evaluate, EvalInputs};
use crate::open::{active_header, tile_descriptors_for_bytes};
use crate::types::{
    RecordFieldValue, TileContent, TileDescriptor, TileRecordContent, TileSelector,
};
use crate::verify::derive_verification;
use crate::KiteError;

type Fields = Vec<(String, RecordFieldValue)>;

fn u(name: &str, v: u64) -> (String, RecordFieldValue) {
    (name.to_string(), RecordFieldValue::U64(v))
}
fn t(name: &str, v: impl Into<String>) -> (String, RecordFieldValue) {
    (name.to_string(), RecordFieldValue::Text(v.into()))
}
fn b(name: &str, v: bool) -> (String, RecordFieldValue) {
    (name.to_string(), RecordFieldValue::Bool(v))
}
fn f(name: &str, v: f32) -> (String, RecordFieldValue) {
    (name.to_string(), RecordFieldValue::F64(v as f64))
}
fn opt_text(name: &str, v: &Option<String>) -> (String, RecordFieldValue) {
    (
        name.to_string(),
        v.clone()
            .map(RecordFieldValue::Text)
            .unwrap_or(RecordFieldValue::Null),
    )
}
fn session_hex(uuid: [u64; 2]) -> String {
    format!("{:016x}{:016x}", uuid[0], uuid[1])
}
fn coord(name: &str, c: s3a_core::S3ACoordinate) -> (String, RecordFieldValue) {
    (
        name.to_string(),
        RecordFieldValue::Object(vec![
            u("level", c.level as u64),
            u("tile_id", c.tile_id as u64),
            u("record_offset", c.record_offset as u64),
        ]),
    )
}

/// Read decoded tile contents for the selected valid tiles, at most
/// `limit` records per tile. Selector `Index` on a missing/invalid
/// tile is a `tile_not_found` error; `Type` with no matches is an
/// empty list. Non-archive/unsupported bytes error exactly as
/// `tile_descriptors_for_bytes` does.
pub fn tile_records_for_bytes(
    bytes: &[u8],
    pinned_keys: &[[u8; 32]],
    selector: TileSelector,
    limit: usize,
) -> Result<Vec<TileContent>, KiteError> {
    let descriptors = tile_descriptors_for_bytes(bytes, pinned_keys)?;
    let selected: Vec<TileDescriptor> = match selector {
        TileSelector::All => descriptors,
        TileSelector::Index(i) => {
            let found: Vec<_> = descriptors.into_iter().filter(|d| d.index == i).collect();
            if found.is_empty() {
                return Err(KiteError::new(
                    "tile_not_found",
                    format!("tile index {i} not found or invalid"),
                ));
            }
            found
        }
        TileSelector::Type(t) => descriptors.into_iter().filter(|d| d.type_id == t).collect(),
    };
    if let Some(header) = active_header(bytes) {
        if crate::packed::is_packed(&header) {
            return Ok(packed_records(bytes, &header, selected, limit));
        }
    }
    let reader = MmapReader::from_bytes(bytes)
        .map_err(|e| KiteError::new("invalid_magic", format!("MmapReader::from_bytes: {e}")))?;
    if reader.is_edge_archive() {
        return Ok(selected
            .into_iter()
            .map(|descriptor| TileContent {
                total_records: descriptor.record_count as u64,
                descriptor,
                records: Vec::new(),
                truncated: false,
                withheld_count: 0,
                unreadable: Some("edge tile contents are not decoded by Navigator yet".to_string()),
            })
            .collect());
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
    let invalid: HashSet<u32> = derived
        .report
        .invalid_tile_indices
        .iter()
        .copied()
        .collect();
    let v2_tiles: Vec<(u32, s3a_core::HyperTileHeader, Vec<u8>)> = (0..reader.tile_count())
        .filter(|i| !invalid.contains(i))
        .filter_map(|i| {
            reader
                .try_get_tile(i as usize)
                .ok()
                .map(|(h, payload)| (i, *h, payload.to_vec()))
        })
        .collect();
    let v2_papers = reassemble_v2_papers(&v2_tiles);
    Ok(selected
        .into_iter()
        .map(|descriptor| decode_tile(&reader, descriptor, limit, &eval.mark_withheld, &v2_papers))
        .collect())
}

struct V2Paper {
    /// Tile index carrying chunk 0; the record is emitted there.
    first_tile: u32,
    total_chunks: u16,
    result: Result<ScholarPaperRecord, String>,
}

/// Reassemble type-12 v2 papers across valid tiles (mirror
/// `scholar_paper_records` chunk validation), keyed by paper hash.
fn reassemble_v2_papers(
    tiles: &[(u32, s3a_core::HyperTileHeader, Vec<u8>)],
) -> BTreeMap<[u8; 32], V2Paper> {
    type Chunks = (ScholarPaperBlobHeader, BTreeMap<u16, (u32, Vec<u8>)>);
    let mut by_hash: BTreeMap<[u8; 32], Chunks> = BTreeMap::new();
    let mut errors: BTreeMap<[u8; 32], String> = BTreeMap::new();
    for (idx, hdr, payload) in tiles {
        let idx = *idx;
        if hdr.tile_type != ScholarTileType::ACADEMIC_PAPERS || hdr.record_layout_version != 2 {
            continue;
        }
        let plen = (hdr.payload_bytes as usize).min(payload.len());
        let data = &payload[..plen];
        let bsz = std::mem::size_of::<ScholarPaperBlobHeader>();
        if data.len() < bsz {
            continue;
        }
        let blob: ScholarPaperBlobHeader = bytemuck::pod_read_unaligned(&data[..bsz]);
        let chunk_len = blob.chunk_bytes as usize;
        if bsz.checked_add(chunk_len) != Some(data.len())
            || blob.total_chunks == 0
            || blob.chunk_index >= blob.total_chunks
            || crc32c::crc32c(&data[bsz..]) != blob.chunk_crc32
        {
            errors
                .entry(blob.sha256_hash)
                .or_insert_with(|| format!("tile {idx} v2 chunk header/CRC inconsistent"));
            continue;
        }
        let entry = by_hash
            .entry(blob.sha256_hash)
            .or_insert_with(|| (blob, BTreeMap::new()));
        if entry.0.total_chunks != blob.total_chunks || entry.0.total_bytes != blob.total_bytes {
            errors
                .entry(blob.sha256_hash)
                .or_insert_with(|| "v2 chunks of one paper disagree on totals".to_string());
            continue;
        }
        entry
            .1
            .insert(blob.chunk_index, (idx, data[bsz..].to_vec()));
    }
    by_hash
        .into_iter()
        .map(|(sha, (blob, chunks))| {
            let first_tile = chunks.get(&0).map(|(i, _)| *i).unwrap_or(u32::MAX);
            let result = if let Some(e) = errors.get(&sha) {
                Err(e.clone())
            } else if chunks.len() != blob.total_chunks as usize {
                Err(format!(
                    "v2 paper missing chunks ({} of {})",
                    chunks.len(),
                    blob.total_chunks
                ))
            } else {
                let mut full = Vec::with_capacity(blob.total_bytes as usize);
                for (_, (_, data)) in &chunks {
                    full.extend_from_slice(data);
                }
                if full.len() != blob.total_bytes as usize {
                    Err("v2 reassembled length != total_bytes".to_string())
                } else if <[u8; 32]>::from(Sha256::digest(&full)) != sha {
                    Err("v2 reassembled paper SHA-256 mismatch".to_string())
                } else {
                    serde_json::from_slice::<ScholarPaperRecord>(&full)
                        .map_err(|e| format!("v2 paper JSON invalid: {e}"))
                }
            };
            (
                sha,
                V2Paper {
                    first_tile,
                    total_chunks: blob.total_chunks,
                    result,
                },
            )
        })
        .collect()
}

fn decode_tile(
    reader: &MmapReader,
    descriptor: TileDescriptor,
    limit: usize,
    mark_withheld: &HashSet<(u32, u32)>,
    v2_papers: &BTreeMap<[u8; 32], V2Paper>,
) -> TileContent {
    let mut content = TileContent {
        total_records: descriptor.record_count as u64,
        descriptor,
        records: Vec::new(),
        truncated: false,
        withheld_count: 0,
        unreadable: None,
    };
    let idx = content.descriptor.index;
    let (hdr, payload) = match reader.try_get_tile(idx as usize) {
        Ok(v) => v,
        Err(e) => {
            content.unreadable = Some(format!("tile read failed: {e}"));
            return content;
        }
    };
    if s3a_engine::check_tile_header_crc(&hdr).is_err() {
        content.unreadable = Some(format!("tile {idx} header CRC mismatch"));
        return content;
    }
    let plen = hdr.payload_bytes as usize;
    if plen > payload.len() {
        content.unreadable = Some(format!(
            "tile {idx} payload_bytes {plen} exceeds tile payload {}",
            payload.len()
        ));
        return content;
    }
    let data = &payload[..plen];
    if !(s3a_engine::is_legacy_tile(&hdr) && hdr.data_crc32 == 0)
        && crc32c::crc32c(data) != hdr.data_crc32
    {
        content.unreadable = Some(format!("tile {idx} payload CRC mismatch"));
        return content;
    }

    let decoded = decode_payload(idx, &hdr, data, v2_papers);
    match decoded {
        Ok(records) => {
            let mut kept = Vec::new();
            for rec in records {
                if mark_withheld.contains(&(idx, rec.record_index)) {
                    content.withheld_count += 1;
                } else {
                    kept.push(rec);
                }
            }
            content.total_records = kept.len() as u64;
            content.truncated = kept.len() > limit;
            kept.truncate(limit);
            content.records = kept;
        }
        Err(why) => {
            content.unreadable = Some(why);
        }
    }
    content
}

fn decode_payload(
    idx: u32,
    hdr: &s3a_core::HyperTileHeader,
    data: &[u8],
    v2_papers: &BTreeMap<[u8; 32], V2Paper>,
) -> Result<Vec<TileRecordContent>, String> {
    match hdr.tile_type {
        ScholarTileType::HUMAN_LRS => decode_pod::<HumanLrsRecord>(data, "human_lrs", |r| {
            vec![
                t("session_uuid", session_hex(r.session_uuid)),
                u("timestamp_sec", r.timestamp_sec),
                u("actor_hash", r.actor_hash),
                u("verb_id", r.verb_id as u64),
                f("decision_score", r.decision_score),
                coord("ai_trace_coord", r.ai_trace_coord),
                u("object_hash", r.object_hash as u64),
                u("flags", r.flags as u64),
                b("tombstone", r.is_tombstone()),
            ]
        }),
        ScholarTileType::AI_TRACE_LOG => decode_pod::<AiTraceRecord>(data, "ai_trace", |r| {
            vec![
                t("session_uuid", session_hex(r.session_uuid)),
                u("timestamp_sec", r.timestamp_sec),
                u("agent_id", r.agent_id),
                u("step_type", r.step_type as u64),
                t("step_type_name", step_type_name(r.step_type)),
                f("confidence", r.confidence),
                coord("human_coord", r.human_coord),
                u("hilbert_index", r.hilbert_index as u64),
                u("flags", r.flags as u64),
                b("tombstone", r.is_tombstone()),
            ]
        }),
        ScholarTileType::ACADEMIC_PAPERS => {
            decode_corpus_tile(idx, hdr.record_layout_version, data, v2_papers)
        }
        ScholarTileType::AGENT_REGISTRY => {
            decode_pod::<AgentRegistryRecord>(data, "agent_registry", |r| {
                vec![
                    u("agent_id", r.agent_id),
                    u("xapi_profile_iri_hash", r.xapi_profile_iri_hash),
                    u("owl_ontology_iri_hash", r.owl_ontology_iri_hash),
                    u("allowed_verb_mask", r.allowed_verb_mask as u64),
                    u("allowed_tool_mask", r.allowed_tool_mask as u64),
                    u("denied_tool_mask", r.denied_tool_mask as u64),
                    u("agent_kind", r.agent_kind as u64),
                    u("flags", r.flags as u64),
                    b("active", r.flags & AGENT_FLAG_ACTIVE != 0),
                    b(
                        "requires_human_gate",
                        r.flags & AGENT_FLAG_REQUIRES_HUMAN_GATE != 0,
                    ),
                    b("disabled", r.flags & AGENT_FLAG_DISABLED != 0),
                    u("version", r.version),
                    b("legacy_unstamped", r.is_legacy_unstamped()),
                ]
            })
        }
        ScholarTileType::NOTE_CLAIMS => decode_note_claims(data),
        TileType::DOCUMENT_STORE => decode_document_store(data),
        TileType::MANIFEST => decode_text(data, "manifest_text"),
        TileType::PROVENANCE => decode_text(data, "provenance_text"),
        other => Err(format!("no content decoder for tile type {other} yet")),
    }
}

fn decode_pod<T: bytemuck::Pod>(
    data: &[u8],
    kind: &'static str,
    fields: impl Fn(&T) -> Fields,
) -> Result<Vec<TileRecordContent>, String> {
    let records = bytemuck::try_cast_slice::<u8, T>(data).map_err(|e| {
        format!(
            "{kind} payload {} byte(s) is not whole {}-byte records: {e}",
            data.len(),
            std::mem::size_of::<T>()
        )
    })?;
    Ok(records
        .iter()
        .enumerate()
        .map(|(i, r)| TileRecordContent {
            record_index: i as u32,
            kind,
            fields: fields(r),
        })
        .collect())
}

fn decode_text(data: &[u8], kind: &'static str) -> Result<Vec<TileRecordContent>, String> {
    match std::str::from_utf8(data) {
        Ok(s) => Ok(vec![TileRecordContent {
            record_index: 0,
            kind,
            fields: vec![t("text", s.to_string())],
        }]),
        Err(_) => Err(format!("{kind} payload is not UTF-8")),
    }
}

fn decode_corpus_tile(
    idx: u32,
    layout_version: u32,
    data: &[u8],
    v2_papers: &BTreeMap<[u8; 32], V2Paper>,
) -> Result<Vec<TileRecordContent>, String> {
    if layout_version <= 1 {
        return decode_pod::<AcademicPaperRecord>(data, "academic_paper", |r| {
            vec![
                u("paper_id", r.paper_id),
                u("timestamp_sec", r.timestamp_sec),
                u("hilbert_index", r.hilbert_index),
                f("topic_x", r.topic_x),
                f("topic_y", r.topic_y),
                f("topic_z", r.topic_z),
                u("citation_count", r.citation_count as u64),
                u("year", r.year as u64),
                u("venue_id", r.venue_id as u64),
                u("open_access_flag", r.open_access_flag as u64),
                u("warning_count", r.warning_count as u64),
                u("doi_prefix_hash", r.doi_prefix_hash),
                u("flags", r.flags),
                b("tombstone", r.is_tombstone()),
                b("source_openalex", r.is_openalex_source()),
            ]
        });
    }
    if layout_version != 2 {
        return Err(format!(
            "tile {idx} corpus layout version {layout_version} unsupported"
        ));
    }
    let bsz = std::mem::size_of::<ScholarPaperBlobHeader>();
    if data.len() < bsz {
        return Err(format!("tile {idx} v2 payload shorter than blob header"));
    }
    let blob: ScholarPaperBlobHeader = bytemuck::pod_read_unaligned(&data[..bsz]);
    let Some(paper) = v2_papers.get(&blob.sha256_hash) else {
        return Err(format!("tile {idx} v2 chunk could not be reassembled"));
    };
    if blob.chunk_index != 0 {
        return Err(format!(
            "chunk {} of {} of a v2 paper record; record emitted on tile {}",
            blob.chunk_index, paper.total_chunks, paper.first_tile
        ));
    }
    match &paper.result {
        Ok(p) => Ok(vec![TileRecordContent {
            record_index: 0,
            kind: "scholar_paper",
            fields: scholar_paper_fields(p),
        }]),
        Err(why) => Err(why.clone()),
    }
}

fn scholar_paper_fields(p: &ScholarPaperRecord) -> Fields {
    vec![
        t("key", p.key.clone()),
        opt_text("doi", &p.doi),
        (
            "aliases".to_string(),
            RecordFieldValue::List(
                p.aliases
                    .iter()
                    .cloned()
                    .map(RecordFieldValue::Text)
                    .collect(),
            ),
        ),
        opt_text("title", &p.title),
        (
            "authors".to_string(),
            RecordFieldValue::List(
                p.authors
                    .iter()
                    .map(|a| {
                        RecordFieldValue::Object(vec![
                            t("name", a.name.clone()),
                            opt_text("orcid", &a.orcid),
                            opt_text("affiliation", &a.affiliation),
                        ])
                    })
                    .collect(),
            ),
        ),
        opt_text("abstract_text", &p.abstract_text),
        opt_text("venue", &p.venue),
        (
            "year".to_string(),
            p.year
                .map(|y| RecordFieldValue::U64(y as u64))
                .unwrap_or(RecordFieldValue::Null),
        ),
        opt_text("language", &p.language),
        opt_text("license", &p.license),
        opt_text("source_url", &p.source_url),
        opt_text("published_date", &p.published_date),
    ]
}

/// Records from a packed-slots archive: walk slab slots, decode with
/// the same payload decoders as legacy, and apply the same DD-147
/// consent-withheld evaluation over the walked tiles (hardening,
/// Dec 16, 2026): withheld records excluded and counted.
fn packed_records(
    bytes: &[u8],
    header: &s3a_core::FileHeader,
    selected: Vec<TileDescriptor>,
    limit: usize,
) -> Vec<TileContent> {
    let tiles = crate::packed::walk_packed(bytes, header);
    let mark_withheld = crate::packed::packed_mark_withheld(bytes, header, &tiles);
    let v2_tiles: Vec<(u32, s3a_core::HyperTileHeader, Vec<u8>)> = tiles
        .iter()
        .map(|t| (t.index, t.header, t.payload.to_vec()))
        .collect();
    let v2_papers = reassemble_v2_papers(&v2_tiles);
    selected
        .into_iter()
        .map(|descriptor| {
            let mut content = TileContent {
                total_records: descriptor.record_count as u64,
                descriptor,
                records: Vec::new(),
                truncated: false,
                withheld_count: 0,
                unreadable: None,
            };
            let idx = content.descriptor.index;
            match tiles.iter().find(|t| t.index == idx) {
                Some(tile) => match decode_payload(idx, &tile.header, tile.payload, &v2_papers) {
                    Ok(records) => {
                        let mut kept = Vec::new();
                        for rec in records {
                            if mark_withheld.contains(&(idx, rec.record_index)) {
                                content.withheld_count += 1;
                            } else {
                                kept.push(rec);
                            }
                        }
                        content.total_records = kept.len() as u64;
                        content.truncated = kept.len() > limit;
                        kept.truncate(limit);
                        content.records = kept;
                    }
                    Err(why) => content.unreadable = Some(why),
                },
                None => {
                    content.unreadable = Some(format!("tile {idx} not in packed walk"));
                }
            }
            content
        })
        .collect()
}

/// Tile 23 document store: 64-byte record header + key + content,
/// repeated. Text kinds (16 KV, 17 JSON, 19 chunk manifest) carry
/// `content_text`; binary/chunk data (18/20) carries length and
/// SHA-256 instead of a raw dump. Content CRC32C is checked.
fn decode_document_store(data: &[u8]) -> Result<Vec<TileRecordContent>, String> {
    let mut records = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if data.len() - off < 64 {
            return Err(format!(
                "document record {} truncated header ({} byte(s) left)",
                records.len(),
                data.len() - off
            ));
        }
        let h = &data[off..off + 64];
        let doc_kind = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let timestamp_ms = u64::from_le_bytes(h[32..40].try_into().unwrap());
        let content_len = u32::from_le_bytes(h[40..44].try_into().unwrap()) as usize;
        let key_len = u32::from_le_bytes(h[44..48].try_into().unwrap()) as usize;
        let content_crc32 = u32::from_le_bytes(h[48..52].try_into().unwrap());
        let key_start = off + 64;
        let content_start = key_start
            .checked_add(key_len)
            .ok_or("document record key length overflow")?;
        let content_end = content_start
            .checked_add(content_len)
            .ok_or("document record content length overflow")?;
        if content_end > data.len() {
            return Err(format!(
                "document record {} key/content overruns tile payload",
                records.len()
            ));
        }
        let key = std::str::from_utf8(&data[key_start..content_start])
            .map_err(|_| format!("document record {} key is not UTF-8", records.len()))?
            .to_string();
        let content = &data[content_start..content_end];
        if crc32c::crc32c(content) != content_crc32 {
            return Err(format!(
                "document record {} content CRC mismatch",
                records.len()
            ));
        }
        let kind_name = match doc_kind {
            16 => "generic_kv",
            17 => "json",
            18 => "binary",
            19 => "chunk_manifest",
            20 => "chunk_data",
            _ => "unknown",
        };
        let mut fields = vec![
            t("key", key),
            u("doc_kind", doc_kind as u64),
            t("doc_kind_name", kind_name),
            u("timestamp_ms", timestamp_ms),
            u("content_len", content_len as u64),
            b("deleted", flags & 1 != 0),
            b("is_json", flags & 2 != 0),
        ];
        match std::str::from_utf8(content) {
            Ok(text) if matches!(doc_kind, 16 | 17 | 19) => {
                fields.push(t("content_text", text.to_string()));
            }
            _ => {
                fields.push(t(
                    "content_sha256",
                    format!("{:x}", Sha256::digest(content)),
                ));
            }
        }
        records.push(TileRecordContent {
            record_index: records.len() as u32,
            kind: "document",
            fields,
        });
        off = content_end;
    }
    Ok(records)
}

fn step_type_name(step_type: u32) -> &'static str {
    match step_type {
        STEP_REASONING => "reasoning",
        STEP_TOOL_CALL => "tool_call",
        STEP_CLAIM => "claim",
        STEP_NOTE => "note",
        STEP_HALLUCINATION => "hallucination",
        _ => "unknown",
    }
}

/// Tile 20 (Research Notes & Verified Claims). Existing layout-v1
/// payloads are `ScholarNoteClaimRecord` POD. Litmus judgments
/// (Ashley, Dec 15, 2026: judgments live as Tile 20 verified-claim
/// records) are a JSON-lines payload under layout v1 — the pinned
/// scholar descriptor's current layout version is 1, so no layout
/// v2 exists upstream yet — identified by a magic first line
/// `{"s3a_tile20_judgments":1}`, then one JSON object per judgment
/// with the approved schema: paper_identity, question_id,
/// question_set_version, answer, probability, judge_model,
/// judge_model_version, judged_at_sec, input_rung
/// (metadata|abstract|full_text), input_tokens, output_tokens,
/// seal_state (suggestion|sealed; suggestion-grade until the human
/// gate seals — the reader never upgrades it). Re-judging appends
/// records; nothing here overwrites. Invalid judgment lines make
/// the tile unreadable with the reason, never fabricated records.
/// The viewer is read-only; judgments enter only through the
/// explicit import path (`import_judgments`), suggestion-grade
/// unless the human gate seals with a named human — gate fields
/// (`sealed_by`, `sealed_at_sec`) and `doi` ride along when present.
fn decode_note_claims(data: &[u8]) -> Result<Vec<TileRecordContent>, String> {
    if let Ok(text) = std::str::from_utf8(data) {
        let mut lines = text.lines();
        if let Some(first) = lines.next() {
            if first.trim() == r#"{"s3a_tile20_judgments":1}"# {
                let mut records = Vec::new();
                for line in lines {
                    if line.trim().is_empty() {
                        continue;
                    }
                    records.push(decode_judgment(records.len() as u32, line)?);
                }
                return Ok(records);
            }
        }
    }
    decode_pod::<ScholarNoteClaimRecord>(data, "note_claim", |r| {
        vec![
            u("claim_id", r.claim_id),
            u("timestamp_sec", r.timestamp_sec),
            t("session_uuid", session_hex(r.session_uuid)),
            u("author_hash", r.author_hash),
            f("confidence", r.confidence),
            u("kind", r.kind as u64),
            t("claim_kind", r.kind_str()),
            u("flags", r.flags as u64),
            b("tombstone", r.is_tombstone()),
            u("citation_fingerprint_id", r.citation_fingerprint_id),
            u("producer_id", r.producer_id),
        ]
    })
}

fn decode_judgment(record_index: u32, line: &str) -> Result<TileRecordContent, String> {
    let v: serde_json::Value = serde_json::from_str(line)
        .map_err(|e| format!("judgment record {record_index} JSON invalid: {e}"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| format!("judgment record {record_index} is not a JSON object"))?;
    let req_text = |name: &str| -> Result<String, String> {
        obj.get(name)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("judgment record {record_index} missing text field {name}"))
    };
    let req_u64 = |name: &str| -> Result<u64, String> {
        obj.get(name)
            .and_then(|x| x.as_u64())
            .ok_or_else(|| format!("judgment record {record_index} missing integer field {name}"))
    };
    let probability = obj
        .get("probability")
        .and_then(|x| x.as_f64())
        .filter(|p| (0.0..=1.0).contains(p))
        .ok_or_else(|| {
            format!("judgment record {record_index} probability missing or outside 0..=1")
        })?;
    let input_rung = req_text("input_rung")?;
    if !matches!(input_rung.as_str(), "metadata" | "abstract" | "full_text") {
        return Err(format!(
            "judgment record {record_index} input_rung {input_rung:?} not metadata|abstract|full_text"
        ));
    }
    let seal_state = req_text("seal_state")?;
    if !matches!(seal_state.as_str(), "suggestion" | "sealed") {
        return Err(format!(
            "judgment record {record_index} seal_state {seal_state:?} not suggestion|sealed"
        ));
    }
    let answer = match obj.get("answer") {
        Some(serde_json::Value::String(s)) => RecordFieldValue::Text(s.clone()),
        Some(serde_json::Value::Bool(b)) => RecordFieldValue::Bool(*b),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(RecordFieldValue::U64)
            .or_else(|| n.as_i64().map(RecordFieldValue::I64))
            .or_else(|| n.as_f64().map(RecordFieldValue::F64))
            .ok_or_else(|| format!("judgment record {record_index} answer number unreadable"))?,
        _ => return Err(format!("judgment record {record_index} missing answer")),
    };
    let mut fields = vec![
        t("paper_identity", req_text("paper_identity")?),
        t("question_id", req_text("question_id")?),
        t("question_set_version", req_text("question_set_version")?),
        ("answer".to_string(), answer),
        (
            "probability".to_string(),
            RecordFieldValue::F64(probability),
        ),
        t("judge_model", req_text("judge_model")?),
        t("judge_model_version", req_text("judge_model_version")?),
        u("judged_at_sec", req_u64("judged_at_sec")?),
        t("input_rung", input_rung),
        u("input_tokens", req_u64("input_tokens")?),
        u("output_tokens", req_u64("output_tokens")?),
        t("seal_state", seal_state),
    ];
    // Optional provenance/gate fields, present only when stored.
    if let Some(doi) = obj
        .get("doi")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
    {
        fields.push(t("doi", doi.to_string()));
    }
    if let Some(by) = obj
        .get("sealed_by")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
    {
        fields.push(t("sealed_by", by.to_string()));
    }
    if let Some(at) = obj.get("sealed_at_sec").and_then(|x| x.as_u64()) {
        fields.push(u("sealed_at_sec", at));
    }
    Ok(TileRecordContent {
        record_index,
        kind: "litmus_judgment",
        fields,
    })
}

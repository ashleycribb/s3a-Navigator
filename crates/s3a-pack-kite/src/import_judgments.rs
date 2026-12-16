//! Registry-to-Tile-20 judgment import (Navigator, Dec 16, 2026).
//!
//! The viewer stays read-only. This is the separate, explicit import
//! path Ashley approved Dec 15: real Litmus judgments enter an
//! archive as Tile 20 verified-claim records so Interpret can show
//! them, without breaking the human gate.
//!
//! Rules that do the work:
//! - Input archive bytes are never mutated; a NEW archive is
//!   returned (existing tiles preserved byte-for-byte by appending
//!   through the engine `TileWriter`, then resealing the integrity
//!   chain with `seal_buffer_v2`).
//! - Imported judgments are `suggestion` ALWAYS, even when the
//!   registry record says sealed. Only an explicit gate seal with a
//!   named human (`seal` + `sealed_by`) imports as `sealed`, and it
//!   records `sealed_by`/`sealed_at_sec`. Never auto-seal.
//! - Append semantics: existing Tile 20 judgments are preserved;
//!   duplicates (same paper + question + question-set version +
//!   judged_at) are skipped and counted, never overwritten.
//! - Registry JSONL is append-only snapshots (registry.py): the
//!   last snapshot per `registry_id` wins; superseded snapshots are
//!   counted, not imported twice.
//! - Unmappable records/questions are reported with reasons, never
//!   fabricated. In particular a record with no `judged_at_sec`
//!   (the real registry does not store one) needs the caller to
//!   assert it via options — import time is never silently
//!   substituted, because dedupe depends on it.
//! - Registry `usage.total_tokens` is per judging call, not per
//!   question: the call total rides on the first imported judgment
//!   of that paper only, so Interpret token totals count it once.
//!   Decisions API output tokens are zero by design.
//!
//! Packed-slots archives are refused with a stated reason: the
//! engine append writer assumes 128 KiB stride layout, and
//! rewriting a packed archive through it would corrupt it. Edge
//! archives likewise.

use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

use s3a_core::{HyperTileHeader, ADDON_EDU};
use s3a_engine::{seal_buffer_v2, SealOptionsV2, TileWriter};

use crate::content::tile_records_for_bytes;
use crate::open::active_header;
use crate::types::{RecordFieldValue, TileSelector};
use crate::KiteError;

const TILE20_TYPE: u32 = 20;
const JUDGMENTS_MAGIC: &str = r#"{"s3a_tile20_judgments":1}"#;
/// Payload cap per appended Tile 20 tile (128 KiB stride slot minus
/// the 512-byte tile header, with headroom).
const MAX_TILE_PAYLOAD: usize = 120_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportJudgmentsOptions {
    /// Explicit human-gate seal. Requires `sealed_by`.
    pub seal: bool,
    pub sealed_by: Option<String>,
    pub sealed_at_sec: Option<u64>,
    /// Caller-asserted judged-at for records that do not carry one.
    pub judged_at_sec: Option<u64>,
    pub judge_model: String,
    pub judge_model_version: String,
    pub input_rung: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportJudgmentsReceipt {
    /// Registry records after last-snapshot-wins resolution.
    pub registry_records: usize,
    pub superseded_snapshots: usize,
    pub imported: usize,
    pub duplicates_skipped: usize,
    pub existing_judgments: usize,
    pub tiles_appended: usize,
    pub sealed_at_gate: bool,
    pub unmappable: Vec<String>,
}

type DedupeKey = (String, String, String, u64);

fn text_field(rec: &crate::types::TileRecordContent, name: &str) -> Option<String> {
    rec.fields
        .iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| match v {
            RecordFieldValue::Text(s) => Some(s.clone()),
            _ => None,
        })
}

fn u64_field(rec: &crate::types::TileRecordContent, name: &str) -> Option<u64> {
    rec.fields
        .iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| match v {
            RecordFieldValue::U64(n) => Some(*n),
            _ => None,
        })
}

fn str_field<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<&'a str> {
    obj.get(name)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

/// Map one Decisions-shaped answer to (answer, probability).
/// noul: answer is the boolean the probability supports, probability
/// is the noul value. choice/score: answer as stored, probability is
/// the stored confidence. Generic scalar answers need an explicit
/// probability/confidence. Anything else is unmappable, not guessed.
fn map_answer(qid: &str, answer: &serde_json::Value) -> Result<(serde_json::Value, f64), String> {
    let obj = answer
        .as_object()
        .ok_or_else(|| format!("question {qid}: answer is not an object"))?;
    let prob = |name: &str| -> Option<f64> {
        obj.get(name)
            .and_then(|v| v.as_f64())
            .filter(|p| (0.0..=1.0).contains(p))
    };
    match obj.get("type").and_then(|v| v.as_str()) {
        Some("noul") => {
            let p = prob("noul")
                .ok_or_else(|| format!("question {qid}: noul probability missing/outside 0..=1"))?;
            Ok((serde_json::Value::Bool(p >= 0.5), p))
        }
        Some("choice") => {
            let choice = str_field(obj, "choice")
                .ok_or_else(|| format!("question {qid}: choice answer missing"))?;
            let p = prob("confidence")
                .ok_or_else(|| format!("question {qid}: confidence missing/outside 0..=1"))?;
            Ok((serde_json::Value::String(choice.to_string()), p))
        }
        Some("score") => {
            let score = obj
                .get("score")
                .filter(|v| v.is_number())
                .ok_or_else(|| format!("question {qid}: score answer missing"))?;
            let p = prob("confidence")
                .ok_or_else(|| format!("question {qid}: confidence missing/outside 0..=1"))?;
            Ok((score.clone(), p))
        }
        _ => {
            let scalar = obj
                .get("answer")
                .filter(|v| v.is_string() || v.is_boolean() || v.is_number())
                .ok_or_else(|| format!("question {qid}: unrecognized answer shape"))?;
            let p = prob("probability")
                .or_else(|| prob("confidence"))
                .ok_or_else(|| format!("question {qid}: probability missing/outside 0..=1"))?;
            Ok((scalar.clone(), p))
        }
    }
}

/// Import registry JSONL judgments into a copy of `archive_bytes`,
/// returning the new archive bytes and a receipt. See module docs
/// for the gate/append/honesty rules.
pub fn import_judgments_for_bytes(
    archive_bytes: &[u8],
    registry_jsonl: &str,
    options: &ImportJudgmentsOptions,
) -> Result<(Vec<u8>, ImportJudgmentsReceipt), KiteError> {
    if options.seal
        && options
            .sealed_by
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
    {
        return Err(KiteError::new(
            "gate_seal_requires_human",
            "--seal requires a named human (--sealed-by); the gate is never anonymous",
        ));
    }
    if !matches!(
        options.input_rung.as_str(),
        "metadata" | "abstract" | "full_text"
    ) {
        return Err(KiteError::new(
            "invalid_input_rung",
            format!(
                "input_rung {:?} not metadata|abstract|full_text",
                options.input_rung
            ),
        ));
    }
    let header = active_header(archive_bytes).ok_or_else(|| {
        KiteError::new("not_archive", "input is not a readable S3A archive header")
    })?;
    if crate::packed::is_packed(&header) {
        return Err(KiteError::new(
            "packed_import_unsupported",
            "packed-slots archives cannot be appended through the stride writer; \
             import into a stride-layout archive instead",
        ));
    }

    // Existing judgments: preserved, and the dedupe baseline.
    let existing_tiles = tile_records_for_bytes(
        archive_bytes,
        &[],
        TileSelector::Type(TILE20_TYPE),
        usize::MAX,
    )?;
    let mut seen: HashSet<DedupeKey> = HashSet::new();
    let mut existing_judgments = 0usize;
    for tile in &existing_tiles {
        for rec in &tile.records {
            if rec.kind != "litmus_judgment" {
                continue;
            }
            existing_judgments += 1;
            if let (Some(p), Some(q), Some(v), Some(at)) = (
                text_field(rec, "paper_identity"),
                text_field(rec, "question_id"),
                text_field(rec, "question_set_version"),
                u64_field(rec, "judged_at_sec"),
            ) {
                seen.insert((p, q, v, at));
            }
        }
    }

    // Registry snapshots: last per registry_id wins.
    let mut records: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut superseded = 0usize;
    let mut unmappable: Vec<String> = Vec::new();
    for (line_no, line) in registry_jsonl.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                unmappable.push(format!("registry line {}: invalid JSON ({e})", line_no + 1));
                continue;
            }
        };
        let Some(obj) = value.as_object() else {
            unmappable.push(format!("registry line {}: not a JSON object", line_no + 1));
            continue;
        };
        let id = str_field(obj, "registry_id")
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("line-{}", line_no + 1));
        if records.insert(id.clone(), value).is_some() {
            superseded += 1;
        } else {
            order.push(id);
        }
    }

    let sealed_at_sec = if options.seal {
        Some(options.sealed_at_sec.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        }))
    } else {
        None
    };

    let mut new_lines: Vec<String> = Vec::new();
    let mut imported = 0usize;
    let mut duplicates_skipped = 0usize;
    for id in &order {
        let record = &records[id];
        let obj = record.as_object().expect("object checked above");
        let identity = str_field(obj, "key")
            .or_else(|| str_field(obj, "doi"))
            .or_else(|| {
                obj.get("identifiers")
                    .and_then(|v| v.as_object())
                    .and_then(|ids| str_field(ids, "doi"))
            })
            .or_else(|| str_field(obj, "registry_id"));
        let Some(identity) = identity else {
            unmappable.push(format!("record {id}: no key/doi/registry_id identity"));
            continue;
        };
        let answers = obj.get("answers").and_then(|v| v.as_object());
        let Some(answers) = answers.filter(|a| !a.is_empty()) else {
            unmappable.push(format!("record {identity}: no answers to import"));
            continue;
        };
        let version = obj
            .get("question_map")
            .and_then(|v| v.as_object())
            .and_then(|qm| str_field(qm, "fingerprint"))
            .or_else(|| str_field(obj, "question_set_version"));
        let Some(version) = version else {
            unmappable.push(format!(
                "record {identity}: no question_map fingerprint (question-set version unknown)"
            ));
            continue;
        };
        let judged_at = obj
            .get("judged_at_sec")
            .and_then(|v| v.as_u64())
            .or_else(|| obj.get("judged_at").and_then(|v| v.as_u64()))
            .or(options.judged_at_sec);
        let Some(judged_at) = judged_at else {
            unmappable.push(format!(
                "record {identity}: no judged_at_sec in registry and none asserted by caller"
            ));
            continue;
        };
        let judge_model = str_field(obj, "judge_model")
            .or_else(|| str_field(obj, "model"))
            .unwrap_or(&options.judge_model);
        let judge_model_version =
            str_field(obj, "judge_model_version").unwrap_or(&options.judge_model_version);
        let input_rung = str_field(obj, "input_rung").unwrap_or(&options.input_rung);
        if !matches!(input_rung, "metadata" | "abstract" | "full_text") {
            unmappable.push(format!(
                "record {identity}: input_rung {input_rung:?} invalid"
            ));
            continue;
        }
        let usage = obj.get("usage").and_then(|v| v.as_object());
        let call_input_tokens = usage
            .and_then(|u| {
                u.get("input_tokens")
                    .or_else(|| u.get("total_tokens"))
                    .and_then(|v| v.as_u64())
            })
            .unwrap_or(0);
        let call_output_tokens = usage
            .and_then(|u| u.get("output_tokens").and_then(|v| v.as_u64()))
            .unwrap_or(0);

        // Deterministic question order; call token total rides on
        // the first judgment actually imported for this paper.
        let mut qids: Vec<&String> = answers.keys().collect();
        qids.sort();
        let mut tokens_assigned = false;
        for qid in qids {
            let (answer, probability) = match map_answer(qid, &answers[qid]) {
                Ok(pair) => pair,
                Err(why) => {
                    unmappable.push(format!("record {identity}: {why}"));
                    continue;
                }
            };
            let key: DedupeKey = (
                identity.to_string(),
                qid.clone(),
                version.to_string(),
                judged_at,
            );
            if !seen.insert(key) {
                duplicates_skipped += 1;
                continue;
            }
            let (input_tokens, output_tokens) = if tokens_assigned {
                (0, 0)
            } else {
                tokens_assigned = true;
                (call_input_tokens, call_output_tokens)
            };
            let mut judgment = serde_json::json!({
                "paper_identity": identity,
                "question_id": qid,
                "question_set_version": version,
                "answer": answer,
                "probability": probability,
                "judge_model": judge_model,
                "judge_model_version": judge_model_version,
                "judged_at_sec": judged_at,
                "input_rung": input_rung,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                // Suggestion ALWAYS unless the explicit gate seal.
                "seal_state": if options.seal { "sealed" } else { "suggestion" },
            });
            if let Some(doi) = str_field(obj, "doi") {
                judgment["doi"] = serde_json::Value::String(doi.to_string());
            }
            if options.seal {
                judgment["sealed_by"] =
                    serde_json::Value::String(options.sealed_by.clone().expect("checked above"));
                judgment["sealed_at_sec"] = serde_json::json!(sealed_at_sec.expect("seal time"));
            }
            new_lines.push(judgment.to_string());
            imported += 1;
        }
    }

    let receipt = ImportJudgmentsReceipt {
        registry_records: records.len(),
        superseded_snapshots: superseded,
        imported,
        duplicates_skipped,
        existing_judgments,
        tiles_appended: 0,
        sealed_at_gate: options.seal,
        unmappable,
    };
    if new_lines.is_empty() {
        // Nothing to append: return the input bytes unchanged (the
        // caller still writes them to the NEW --out path).
        return Ok((archive_bytes.to_vec(), receipt));
    }

    // Chunk judgment lines into Tile 20 payloads under the slot cap.
    let mut payloads: Vec<(Vec<u8>, u32)> = Vec::new();
    let mut current = format!("{JUDGMENTS_MAGIC}\n").into_bytes();
    let mut current_count = 0u32;
    for line in &new_lines {
        if current_count > 0 && current.len() + line.len() + 1 > MAX_TILE_PAYLOAD {
            payloads.push((
                std::mem::replace(&mut current, format!("{JUDGMENTS_MAGIC}\n").into_bytes()),
                current_count,
            ));
            current_count = 0;
        }
        current.extend_from_slice(line.as_bytes());
        current.push(b'\n');
        current_count += 1;
    }
    if current_count > 0 {
        payloads.push((current, current_count));
    }

    // Append through the engine writer on a temp copy, then reseal.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = std::env::temp_dir().join(format!(
        "s3a-navigator-import-{}-{}.s3a",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let write_result = (|| -> Result<Vec<u8>, KiteError> {
        {
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| KiteError::new("import_io", format!("temp archive: {e}")))?;
            file.write_all(archive_bytes)
                .map_err(|e| KiteError::new("import_io", format!("temp archive: {e}")))?;
        }
        let mut writer = TileWriter::open_append(&tmp)
            .map_err(|e| KiteError::new("import_open_append", format!("open_append: {e}")))?;
        writer
            .enable_addon(ADDON_EDU)
            .map_err(|e| KiteError::new("import_addon", format!("enable_addon: {e}")))?;
        for (payload, count) in &payloads {
            let mut tile_header = HyperTileHeader::new(0, TILE20_TYPE);
            tile_header.record_count = *count;
            writer
                .write_raw_hyper_tile(&tile_header, payload)
                .map_err(|e| KiteError::new("import_write_tile", format!("write Tile 20: {e}")))?;
        }
        drop(writer);
        let appended = std::fs::read(&tmp)
            .map_err(|e| KiteError::new("import_io", format!("read appended: {e}")))?;
        seal_buffer_v2(&appended, &SealOptionsV2::default())
            .map_err(|e| KiteError::new("import_reseal", format!("seal_buffer_v2: {e}")))
    })();
    let _ = std::fs::remove_file(&tmp);
    let out = write_result?;

    Ok((
        out,
        ImportJudgmentsReceipt {
            tiles_appended: payloads.len(),
            ..receipt
        },
    ))
}

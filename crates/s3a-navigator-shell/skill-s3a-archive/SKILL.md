---
name: s3a-archive
description: Open, inspect, read, and selectively unpack .s3a archives (S3A — Spatial-Semantic Storage Architecture) with S3A Navigator. Use when a user or task involves an .s3a file, a research corpus archive, agent backups, verified claims/judgments in tiles, or extracting one document/tile without unpacking the whole archive.
---

# S3A Archive

An `.s3a` file is a sealed, tile-structured archive. Humans and AI
agents read the same record with the same provenance. Navigator is
the viewer; its headless modes are the agent surface. The viewer
is read-only: it never seals, edits, or publishes. The one write
path is the separate explicit `--import-judgments` mode below.
Sealing is a human gate act, never an agent act.

## The four modes

Run the `s3a-navigator` binary (headless build or GPUI build; these
modes bypass the window in both).

1. **Manifest — what is in this archive?**
   `s3a-navigator --json <file.s3a>`
   Versioned JSON (`s3a-navigator-manifest` v1): tile slots with
   type, kind, record count, size, seal state, plus warnings/errors.
   Always start here. It is the catalog — like a tape index, it
   tells you which slab to unpack.

2. **Records — read the contents, not just the structure.**
   `s3a-navigator --records <file.s3a> [--tile N | --type N] [--limit N]`
   Versioned JSON (`s3a-navigator-records` v1). Default limit 100
   records per tile, stated in output. Decoders: Tile 10 human
   decisions, Tile 11 AI trace (including hallucination steps),
   Tile 12 corpus papers, Tile 18 agent registry, Tile 20 verified
   claims and Litmus judgments, Tile 23 document store, Tile 78
   manifest. Unknown types return `unreadable` with a reason —
   report that reason; never fabricate records.

3. **Corpus — the researcher front end.**
   `s3a-navigator --corpus <file.s3a>`
   Versioned JSON (`s3a-navigator-corpus` v1), three stages:
   Record (papers with provenance/seal), Clean (duplicates, missing
   fields, withheld — surfaced as human decisions, nothing silently
   dropped), Interpret (counts by year/venue with record keys,
   abstract coverage with denominator, Litmus judgments per question
   with sealed vs suggestion labeled, measured token totals).
   Use this when the question is about a literature corpus rather
   than raw tiles.

4. **Extract — unpack one slab.**
   `s3a-navigator --extract index:N|type:N|key:KEY --out PATH <file.s3a>`
   Selective unpack: one tile, one tile type, or one document key.
   Chunked documents reassemble in order and verify against the
   chunk manifest SHA-256; a hash failure writes nothing and exits
   nonzero. The receipt (`s3a-navigator-extract` v1) names every
   slab touched with offsets and seal state. `--out -` sends bytes
   to stdout, receipt to stderr. Never extract the whole archive
   when one slab answers the question.

5. **Import judgments — the one write path, explicit only.**
   `s3a-navigator --import-judgments registry.jsonl --into corpus.s3a --out corpus-judged.s3a`
   Appends Litmus registry judgments as Tile 20 records in a NEW
   archive; the input is never mutated. Imported judgments are
   `suggestion` ALWAYS, even if the registry says sealed. Only a
   human invoking `--seal --sealed-by <named human>` gates them.
   An agent must never add `--seal` on its own. Duplicates are
   skipped and counted; unmappable records are reported in the
   receipt. Dateless registry records need `--judged-at-sec`
   asserted by the caller.

## Honesty rules (non-negotiable)

- **Seal state is stated, never assumed.** `sealed` only where the
  hash/CRC seal chain actually verified (packed-slots archives
  included — verified against packed offsets since Dec 16, 2026).
  `seal failed` means a trailer exists and does not verify: report
  tamper/corruption, never upgrade it. `unverified` means no
  verdict was computed for that view — say so; never upgrade it.
- **Suggestion is not authority.** Tile 20 judgments carry
  per-record `seal_state`: `suggestion` until a human gate seals
  them, then `sealed`. Report which you are quoting. Re-judging
  appends; the chosen judgment is latest sealed, else latest
  suggestion.
- **Counts carry denominators.** Papers judged out of papers in
  corpus; abstract coverage out of total. Never report a count
  whose denominator you cannot name.
- **Withheld means withheld.** Consent-withheld records are
  excluded and counted, never read around — on legacy and
  packed-slots archives alike. Withheld documents do not extract.
- **Unreadable is an answer.** A tile that cannot be decoded
  returns a reason. Relay it. Do not guess contents from type IDs,
  filenames, or neighboring tiles.
- **Provenance rides along.** When you cite a record, cite its
  tile, record index or key, and seal state, so a human can open
  the same archive and check you.

## Tile map (scholar tiles)

- 10 human decision · 11 AI trace · 12 corpus · 13 knowledge graph
- 14 workspace · 15 snapshot · 16–17 ontology · 18 agent registry/gate
- 20 verified claims / Litmus judgments · 23 document store
- 32 citation fingerprints · 78 manifest

## Workflow

1. `--json` first. Note tile types, seal states, warnings.
2. Pick the narrowest mode that answers the question: `--corpus`
   for literature questions, `--records --type N` for one kind of
   record, `--extract` for one document's bytes.
3. Report with provenance and denominators. Flag every
   `unverified`, `suggestion`, withheld, and unreadable item your
   answer depends on.
4. If the task needs sealing or publishing: stop. That is the
   human gate. Importing judgments as suggestions is allowed only
   when explicitly asked; `--seal` is the human's invocation,
   never the agent's.

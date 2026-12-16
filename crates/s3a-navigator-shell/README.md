# S3A Navigator shell (step 12, GPUI shell first)

A viewer for the S3A stack so anyone can use an `.s3a` file
(Ashley, Dec 15, 2026). Native GPUI desktop; Windows is the eventual
first platform, Linux is the current build/verify platform, mobile
second. Thin shell: GPUI lives only in `src/main.rs` behind the
`gpui-shell` feature; the view model in `src/lib.rs` is headless and
testable, and the binary without the feature prints the same listing
as text.

## Run

```sh
# Headless listing
cargo run --manifest-path crates/s3a-navigator-shell/Cargo.toml -- <file.s3a>

# GPUI window
cargo run --manifest-path crates/s3a-navigator-shell/Cargo.toml \
  --features gpui-shell -- <file.s3a>
```

File association: the binary takes the `.s3a` path as its single
argument, which is the entry point a Windows file association or a
Linux `.desktop` `MimeType`/`Exec=%f` registration invokes.
Registration packaging is a later step; no installer yet.

## New dependencies (named, pinned)

- `gpui =0.3.0` and `gpui_platform =0.3.0` (optional, `gpui-shell`
  feature only). Pinned exactly: pre-1.0 GPUI releases may break API.
  Upgrade deliberately; churn must stay in this crate.

## What Navigator won't do

- Won't seal anything. Sealing is a gate decision.
- Won't edit records in place. The trace is append-only.
- Won't rank or recommend. It shows provenance; judgment stays human.
- Won't phone home. Local files, local rendering, no telemetry.
- Won't hide uncertainty: unverified seal state is shown as
  "unverified", never smoothed over. The shell does not parse tile
  headers or verify seals itself; tile types/seal state come from the
  engine/pack listing layer when wired (next step). Until then slots
  are enumerated with type unknown and seal unverified.

## Accessibility (named cost)

Seal state is always a text label, never color alone. A real
screen-reader pass per platform is still owed before this is a public
viewer (GPUI Linux AT-SPI static-text exposure is a known gap);
"anyone can use an .s3a file" is not true until that pass is done.

Arke (AGPL) was design reference only; no code reuse.

## Agent manifest mode (`--json`)

An AI agent can know what is in an `.s3a` backup without the GUI:

```
s3a-navigator --json <file.s3a>
```

Emits a versioned JSON manifest (`schema: s3a-navigator-manifest`,
`schema_version: 1`): path, size, magic/header validity, tile slots
with index/type/kind/first-cut/record-count/size/seal-state,
torn-tail and trailing-bytes flags, warnings, errors. Unknowns are
honest: `type_id`, `kind`, `first_cut`, and `record_count` are
`null` and `seal_state` is `"unverified"` until the engine/pack
layer checks them — the manifest never claims a seal it did not
verify. Invalid files still produce a manifest (errors populated)
with a nonzero exit. Read-only; `--json` bypasses the GPUI window
even in `gpui-shell` builds.

## Engine descriptor adapter (Dec 15, 2026 iteration)

`manifest_with_descriptors` / `vault_view_with_descriptors` merge
engine tile descriptors (`EngineTile`: index, type_id, record_count,
size, verified seal verdict) over slot enumeration, populating
kind/first-cut (10/11/12/18) and real seal states. Only an explicit
verified verdict renders sealed/unsealed/failed; `NotChecked` stays
`unverified`. Manifests now carry `descriptor_source`
(`"engine"` or `"slot-enumeration"`, additive in schema v1).

Wired Dec 15, 2026: `s3a-pack-kite` exposes
`tile_descriptors_for_bytes` (valid floors + seal verdict from the
verification derivation), and the shell's `PackTileDescriptorSource`
feeds the adapter in both `--json` and GUI/text modes. Pack failure
falls back to slot enumeration with an "engine descriptors
unavailable" warning. New dependency named: `s3a-pack-kite` (path).

## Agent records mode (`--records`, Dec 15, 2026 iteration)

Contents, not only structure — S3A's original purpose is a medium
for an academic corpus that AI agents read the contents of:

```
s3a-navigator --records <file.s3a>          # all tiles
s3a-navigator --tile 2 <file.s3a>           # one tile by index
s3a-navigator --type 12 --limit 5 <file.s3a>  # corpus, capped
```

Emits versioned JSON (`schema: s3a-navigator-records`,
`schema_version: 1`): per tile the descriptor (index/type/kind/
first-cut/record-count/size/seal-state) plus decoded `records[]`
with fields as stored, `total_records`, `returned_records`,
`truncated`, `withheld_count`, and `unreadable` (reason stated,
records never fabricated). Default limit is 100 records per tile;
`--limit` changes it. Decoders today: Tile 10 human LRS, 11 AI
trace, 12 corpus (v1 paper metadata and v2 paper JSON, reassembled
across chunk tiles and emitted on the chunk-0 tile), 18 agent
registry, 23 document store (key/kind/timestamp; text kinds carry
content_text, binary/chunk data carries length + SHA-256), 78
manifest text, provenance text. Other types and Edge
tiles report `unreadable` with the reason. Payload CRC is checked
before decoding; records withheld by a consent-withdrawn mark are
excluded and counted, matching the pack's paper enumeration.
Read-only; records mode implies JSON and bypasses the GPUI window.

## Packed-slots archives (0x0040, Dec 15, 2026 iteration)

Header flag `FLAG_PACKED_SLOTS` (0x0040, prompt 010) stores tiles
back-to-back at slab size classes (4–128 KiB) instead of one
128 KiB stride each — the slab/media family (`video.s3a`,
`video-sealed.s3a`). The pinned engine predates the flag, so the
pack walks packed slots itself for descriptors and records; the
manifest lists every engine tile and states trailing bytes as
"seal trailer or torn tail" instead of mislabeling them torn.
Seal verdicts are verified, not assumed (hardening, Dec 16, 2026):
the seal trailer is a hash/CRC chain with no key or signature
(v2: endcap CRC32C, index SHA-256, index `seal_hash`, per-tile
payload SHA-256; v1: endcap + footer CRC and directory), and the
pack verifies that chain against packed slot offsets — the pinned
engine verifier assumes 128 KiB stride. `sealed` only when the
whole chain verifies; any mismatch or tamper reports
`seal failed`; no trailer reports `unsealed`. `unverified`
(NotChecked) is no longer produced for packed archives. Parity
shards never repair a tile into `sealed`. Consent-withheld
records are evaluated on the packed path with the same rule as
legacy: excluded and counted in records/corpus, and withheld
documents do not extract. Unknown header flag bits beyond
0x007f are still rejected.

## Tape-catalog selective unpack (`--extract`, Dec 15, 2026 iteration)

The manifest is the catalog; extract unpacks exactly the slab
needed (Ashley's QIC-150 tape analogy) without decoding the whole
archive:

```
s3a-navigator --extract index:2 --out tile.bin <file.s3a>
s3a-navigator --extract type:78 --out manifest.txt <file.s3a>
s3a-navigator --extract key:demo-video --out video.mp4 <file.s3a>
s3a-navigator --extract key:paper:x --out - <file.s3a>  # bytes to stdout
```

Selectors: `index:N` (that tile's payload), `type:N` (matching
tiles' payloads concatenated in index order), `key:KEY` (Tile 23
document; chunked documents reassembled from chunk tiles in order).
Bytes go to `--out` (`-` = stdout, receipt JSON to stderr); the
versioned receipt (`schema: s3a-navigator-extract`) names every slab
unpacked (index/type/offset/size/role/seal state), the extracted
SHA-256, and for chunked documents the manifest's expected
SHA-256/total_bytes with `hash_verified` true/false stated honestly.
Hash-verification failure writes nothing and exits nonzero. Missing
index/type/key is an error, never an empty success. Read-only on the
archive; zero new dependencies.

## Researcher corpus front-end (`--corpus`, Dec 15, 2026 iteration)

Ashley's Orange ML example: the researcher deals with the front end,
not the backend, in three visible workflow stages — record the data,
clean the data, interpret with analysis and reporting. Each stage is
inspectable like an Orange widget.

```sh
s3a-navigator --corpus <file.s3a>
```

Emits versioned JSON (`schema: s3a-navigator-corpus`, `schema_version: 1`)
with `record` (papers collected from Tile 12 v1/v2 and document-store
papers, provenance and seal state attached, withheld/deleted counted),
`clean` (duplicate groups by DOI/title, missing abstract/year/authors/
title, unreadable tiles — surfaced as named decisions for the human,
nothing silently dropped), and `interpret` (counts by year and venue,
abstract coverage with denominator, ready-for-analysis set with its
definition stated). Every count is traceable to record keys. The
headless text view and GPUI window render the same three stages as a
corpus panel under the tile list when the archive holds papers.
Read-only; corpus mode implies JSON and bypasses the GPUI window.

## Litmus judgments in Interpret (Tile 20, Dec 15, 2026 iteration)

Ashley approved the design in
`litmus-judgments-where-they-live-dec15.md`: Litmus judgments live
as Tile 20 verified-claim records. Existing Tile 20 layout-v1
payloads are `ScholarNoteClaimRecord` and still decode as
`note_claim`. Judgments are a JSON-lines payload under layout v1
(the pinned scholar descriptor's current layout version is 1, so
no layout v2 exists upstream yet), identified by a magic first
line `{"s3a_tile20_judgments":1}`, then one JSON object per
judgment: `paper_identity`, `question_id`,
`question_set_version`, `answer`, `probability`, `judge_model`,
`judge_model_version`, `judged_at_sec`, `input_rung`
(metadata|abstract|full_text), `input_tokens`, `output_tokens`,
`seal_state` (suggestion|sealed). Suggestion-grade until the human
gate seals; the reader never upgrades a suggestion. Re-judging
appends records, never overwrites. `--records --type 20` reads
them; `--corpus` Interpret joins them to papers by identity (key
or normalized DOI): per-question counts with the corpus as
denominator, sealed vs suggestion labeled, chosen judgment is the
latest sealed per paper+question (latest suggestion where none is
sealed), papers without judgments and unmatched identities counted
honestly, measured token totals over all judgment records read.
The viewer stays read-only; judgments enter through the separate
explicit import mode below.

## Registry-to-Tile-20 judgment import (`--import-judgments`, Dec 16, 2026 iteration)

```sh
s3a-navigator --import-judgments registry.jsonl --into corpus.s3a --out corpus-judged.s3a
# explicit human gate (named human required):
s3a-navigator --import-judgments registry.jsonl --into corpus.s3a --out corpus-judged.s3a --seal --sealed-by "Ashley Cribb"
```

Writes a NEW archive to `--out` (required, never in place, never
`-`); the input archive is never mutated. Existing tiles and
judgments are preserved; imported judgments append as new Tile 20
tiles and the integrity chain is resealed. Imported judgments are
`suggestion` ALWAYS — even when the registry record says sealed —
unless `--seal --sealed-by <named human>` explicitly gates them,
recording `sealed_by`/`sealed_at_sec`. Never auto-seal.

Registry JSONL is append-only snapshots: last snapshot per
`registry_id` wins, superseded snapshots counted. Answers map from
Decisions shape (noul → boolean + probability, choice/score →
answer + confidence); question-set version is the registry
`question_map` fingerprint. Duplicates (same paper + question +
version + judged_at) are skipped and counted; unmappable records
are reported with reasons in the versioned receipt
(`schema: s3a-navigator-import-judgments`), never fabricated. The
registry stores no judged-at, so dateless records need
`--judged-at-sec <epoch>` asserted by the caller — import time is
never silently substituted. `--judge-model`,
`--judge-model-version`, and `--input-rung` default to
`gemini-decision-1` / `unknown` / `abstract` and are stated in
each judgment. Registry usage tokens are per judging call: the
call total rides on the first imported judgment per paper so
Interpret token totals count it once. Packed-slots and Edge
archives are refused with a stated reason (the append writer
assumes stride layout).

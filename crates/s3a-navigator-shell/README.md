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

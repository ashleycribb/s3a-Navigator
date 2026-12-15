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

//! S3A Navigator desktop shell binary (step 12, GPUI shell first).
//!
//! Opens one `.s3a` file (file-association entry point) and renders
//! the vault/tile list with seal state. Read-only: no sealing, no
//! editing, no ranking, no network. Without the `gpui-shell` feature
//! it prints the same view model as text for headless verification.

use std::process::ExitCode;

use s3a_navigator_shell::{
    corpus_report_with_source, extract_report_with_source, import_judgments_report,
    manifest_with_source, parse_cli_args, records_report_with_source, vault_view_with_source,
    CliArgs, PackTileDescriptorSource, PackTileExtractSource, PackTileRecordSource, VaultView,
};

fn cli() -> Result<CliArgs, String> {
    parse_cli_args(std::env::args().skip(1))
}

/// Agent manifest mode: print JSON manifest, exit failure only when
/// the file is not a readable S3A header. Torn tail is a warning in
/// the JSON, not a silent pass.
fn run_json(args: &CliArgs) -> ExitCode {
    match std::fs::read(&args.path) {
        Ok(bytes) if args.corpus => {
            // Researcher corpus front-end: record -> clean ->
            // interpret stages as JSON (Orange widget shape).
            let report = corpus_report_with_source(
                &args.path.display().to_string(),
                &bytes,
                &PackTileRecordSource,
            );
            print!("{}", report.to_json());
            if report.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(bytes) if args.records => {
            // Agent records mode: decoded tile contents with seal
            // state attached; errors (missing tile, non-archive)
            // are in the JSON and fail the exit code.
            let report = records_report_with_source(
                &args.path.display().to_string(),
                &bytes,
                args.selector(),
                args.limit,
                &PackTileRecordSource,
            );
            print!("{}", report.to_json());
            if report.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(bytes) => {
            let manifest = manifest_with_source(
                &args.path.display().to_string(),
                &bytes,
                &PackTileDescriptorSource,
            );
            print!("{}", manifest.to_json());
            if manifest.header_valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("s3a-navigator: {}: {e}", args.path.display());
            ExitCode::FAILURE
        }
    }
}

/// Tape-catalog selective unpack: bytes to `--out` (or stdout with
/// `--out -`, receipt JSON to stderr); receipt JSON to stdout
/// otherwise. Hash-verification failure writes nothing and fails.
fn run_extract(args: &CliArgs) -> ExitCode {
    use std::io::Write;
    let selector = args.extract.as_ref().expect("extract mode");
    let out = args.out.as_deref().expect("--out required by parser");
    let bytes = match std::fs::read(&args.path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("s3a-navigator: {}: {e}", args.path.display());
            return ExitCode::FAILURE;
        }
    };
    let (receipt, data) = extract_report_with_source(
        &args.path.display().to_string(),
        &bytes,
        selector,
        Some(out),
        &PackTileExtractSource,
    );
    let failed = !receipt.errors.is_empty() || receipt.hash_verified == Some(false);
    if failed {
        if out == "-" {
            eprint!("{}", receipt.to_json());
        } else {
            print!("{}", receipt.to_json());
        }
        return ExitCode::FAILURE;
    }
    let data = data.expect("data on success");
    let write_result = if out == "-" {
        std::io::stdout().write_all(&data)
    } else {
        std::fs::write(out, &data)
    };
    match write_result {
        Ok(()) => {
            if out == "-" {
                eprint!("{}", receipt.to_json());
            } else {
                print!("{}", receipt.to_json());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("s3a-navigator: {out}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Registry-to-Tile-20 judgment import: the separate explicit
/// write path, clearly not the read-only viewer. Reads the registry
/// JSONL and the input archive, writes a NEW archive to `--out`
/// (parser guarantees it differs from the input), prints the JSON
/// receipt. Suggestion by default; `--seal` needs a named human.
fn run_import(args: &CliArgs) -> ExitCode {
    let cli = args.import.as_ref().expect("import mode");
    let out = args.out.as_deref().expect("--out required by parser");
    let bytes = match std::fs::read(&args.path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("s3a-navigator: {}: {e}", args.path.display());
            return ExitCode::FAILURE;
        }
    };
    let registry = match std::fs::read_to_string(&cli.registry_path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("s3a-navigator: {}: {e}", cli.registry_path);
            return ExitCode::FAILURE;
        }
    };
    let (receipt, data) = import_judgments_report(
        &args.path.display().to_string(),
        &bytes,
        &registry,
        Some(out),
        cli,
    );
    if !receipt.errors.is_empty() {
        print!("{}", receipt.to_json());
        return ExitCode::FAILURE;
    }
    let data = data.expect("new archive bytes on success");
    match std::fs::write(out, &data) {
        Ok(()) => {
            print!("{}", receipt.to_json());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("s3a-navigator: {out}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Corpus three-stage panel text when the archive holds papers;
/// `None` when it does not (panel absent, never empty theater).
fn load_corpus_panel(args: &CliArgs) -> Option<String> {
    let bytes = std::fs::read(&args.path).ok()?;
    let report = corpus_report_with_source(
        &args.path.display().to_string(),
        &bytes,
        &PackTileRecordSource,
    );
    if report.record.paper_count == 0 {
        None
    } else {
        Some(report.render_text())
    }
}

fn load_view(args: &CliArgs) -> Result<VaultView, String> {
    let path = &args.path;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    vault_view_with_source(&name, &bytes, &PackTileDescriptorSource)
        .map_err(|e| e.to_string())
}

#[cfg(not(feature = "gpui-shell"))]
fn main() -> ExitCode {
    let args = match cli() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("s3a-navigator: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.import.is_some() {
        return run_import(&args);
    }
    if args.extract.is_some() {
        return run_extract(&args);
    }
    if args.json {
        return run_json(&args);
    }
    match load_view(&args) {
        Ok(view) => {
            print!("{}", view.render_text());
            if let Some(panel) = load_corpus_panel(&args) {
                print!("{panel}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("s3a-navigator: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "gpui-shell")]
mod gui {
    use gpui::{
        div, prelude::*, px, rgb, size, App, Bounds, Context, SharedString, Window, WindowBounds,
        WindowOptions,
    };
    use s3a_navigator_shell::VaultView;

    pub struct NavigatorView {
        title: SharedString,
        lines: Vec<SharedString>,
    }

    impl NavigatorView {
        pub fn new(view: VaultView, corpus_panel: Option<String>) -> Self {
            let title = view.summary().into();
            let mut lines: Vec<SharedString> = view
                .rows
                .iter()
                .map(|r| {
                    format!(
                        "[{}] {}  type={}  records={}  bytes={}  seal={}",
                        r.index,
                        r.kind_label,
                        r.type_id.map(|t| t.to_string()).unwrap_or_else(|| "?".into()),
                        r.record_count
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "?".into()),
                        r.size_bytes,
                        r.seal_label,
                    )
                    .into()
                })
                .collect();
            // Researcher corpus panel: record -> clean -> interpret
            // stages under the tile list, same model as --corpus.
            if let Some(panel) = corpus_panel {
                lines.extend(panel.lines().map(|l| l.to_string().into()));
            }
            Self { title, lines }
        }
    }

    impl Render for NavigatorView {
        fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .size_full()
                .bg(rgb(0x1e1e2e))
                .text_color(rgb(0xe6e6e6))
                .p_4()
                .child(div().text_xl().child(self.title.clone()))
                .children(
                    self.lines
                        .iter()
                        .map(|line| div().text_sm().child(line.clone())),
                )
        }
    }

    pub fn run(view: VaultView, corpus_panel: Option<String>) {
        gpui_platform::application().run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(900.), px(600.)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |_, cx| cx.new(|_| NavigatorView::new(view, corpus_panel)),
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
    }
}

#[cfg(feature = "gpui-shell")]
fn main() -> ExitCode {
    let args = match cli() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("s3a-navigator: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.import.is_some() {
        return run_import(&args);
    }
    if args.extract.is_some() {
        return run_extract(&args);
    }
    if args.json {
        return run_json(&args);
    }
    match load_view(&args) {
        Ok(view) => {
            gui::run(view, load_corpus_panel(&args));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("s3a-navigator: {e}");
            ExitCode::FAILURE
        }
    }
}

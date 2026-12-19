//! Standalone parallel pure-Rust SAP CAP CDS syntax highlighter CLI.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;
use tutorials_highlight_cds::process_directory;

#[derive(Debug, Parser)]
#[command(
    name = "tutorials-highlight-cds",
    about = "Parallel pure-Rust SAP CAP CDS syntax highlighter for rendered Hugo HTML"
)]
struct Cli {
    /// Directory of rendered Hugo HTML to post-process.
    #[arg(long, env = "HIGHLIGHT_DIR", default_value = "hugo/public")]
    dir: PathBuf,

    /// HTML attribute marker identifying CDS code blocks.
    #[arg(long, default_value = "data-lang=cds")]
    marker: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let started = Instant::now();

    let summary = match process_directory(&cli.dir, &cli.marker) {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("highlight-cds failed for '{}': {err}", cli.dir.display());
            return ExitCode::FAILURE;
        }
    };

    let elapsed_ms = started.elapsed().as_millis();
    println!(
        "CDS highlighting: {} blocks in {} files ({} diff/highlight block(s) kept as Chroma) (dir: {}) ({} ms)",
        summary.processed_blocks,
        summary.processed_files,
        summary.skipped_diff_blocks,
        cli.dir.display(),
        elapsed_ms
    );

    // Regression guard (#1657): fail loudly if the marker exists in HTML output
    // yet zero blocks were replaced and zero were intentionally kept as Chroma diff blocks.
    if summary.is_markup_drift() {
        eprintln!(
            "highlight-cds: found {} file(s) with the '{}' marker but replaced 0 CDS blocks — \
             the code-block markup likely drifted from what this tool matches. \
             Refusing to leave the Chroma-SQL fallback in place.",
            summary.files_with_marker, cli.marker
        );
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

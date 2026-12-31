//! Parallel pure-Rust batch CLI (`tutorials-batch-cli`) for `tutorials-ims`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use tutorials_batch_cli::hash_gzip::{HashGzipConfig, run_hash_gzip_batch};
use tutorials_batch_cli::normalize_slug_filter;
use tutorials_batch_cli::parse::{ParseBatchConfig, run_parse_batch};
use tutorials_parser::Channel;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliChannel {
    Prod,
    Qa,
    Preview,
}

impl From<CliChannel> for Channel {
    fn from(value: CliChannel) -> Self {
        match value {
            CliChannel::Prod => Self::Prod,
            CliChannel::Qa => Self::Qa,
            CliChannel::Preview => Self::Preview,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "tutorials-batch-cli",
    version,
    about = "Parallel pure-Rust batch tutorial parser, HTML renderer, SHA-256 hasher, and deterministic gzip CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Parse tutorial markdown (+ optional sibling rules.vr) in parallel and emit deterministic JSON.
    Parse {
        /// Directory containing `<slug>/<slug>.md` or `<slug>.md` tutorial files.
        #[arg(long)]
        input_dir: PathBuf,

        /// Output directory for `<slug>.parsed.json` files.
        #[arg(long)]
        out_dir: PathBuf,

        /// Optional comma-separated list of tutorial slugs to include.
        #[arg(long, value_delimiter = ',')]
        slugs: Vec<String>,

        /// Target content channel (`prod`, `qa`, or `preview`).
        #[arg(long, value_enum, default_value_t = CliChannel::Prod)]
        channel: CliChannel,

        /// Optional GitHub repository name (e.g. `sap-tutorials/Tutorials`) for resolving relative image/attachment URLs.
        #[arg(long)]
        repo: Option<String>,

        /// Optional Git branch name (defaults to `main` inside `tutorials-parser`).
        #[arg(long)]
        branch: Option<String>,

        /// Also render U1 Object Page tutorial HTML via `tutorials-renderer`.
        #[arg(long, default_value_t = false)]
        render_html: bool,

        /// Optional `__shell__` HTML file to splice rendered tutorial HTML into a full document (`fullHtml` + `contentHash`).
        #[arg(long)]
        shell_html: Option<PathBuf>,

        /// Emit a deterministic sorted JSON summary to stdout.
        #[arg(long, default_value_t = false)]
        json_summary: bool,

        /// Exit non-zero if any tutorial fails to parse.
        #[arg(long, default_value_t = false)]
        strict: bool,
    },

    /// Compute SHA-256 hashes and deterministic gzip payloads for built HTML files and write a manifest.
    HashGzip {
        /// Built Hugo public directory (containing `tutorials/<slug>/index.html`).
        #[arg(long)]
        public_dir: PathBuf,

        /// Output path for the deterministic JSON manifest.
        #[arg(long)]
        out_manifest: PathBuf,

        /// Optional directory to write `<slug>.html.gz` files.
        #[arg(long)]
        gzip_dir: Option<PathBuf>,

        /// Inline base64-encoded gzip payload as `gzipBase64` in each manifest entry.
        #[arg(long, default_value_t = false)]
        inline_gzip: bool,

        /// Gzip compression level (1..=9).
        #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u32).range(1..=9))]
        level: u32,

        /// Also discover built content pages (`page-*`, `author-*`, `advocate-*`, `concept-*`, `topic-*`, `__shell__`, `__404__`).
        #[arg(long, default_value_t = false)]
        include_pages: bool,

        /// Optional comma-separated list of slugs to include.
        #[arg(long, value_delimiter = ',')]
        slugs: Vec<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Parse {
            input_dir,
            out_dir,
            slugs,
            channel,
            repo,
            branch,
            render_html,
            shell_html,
            json_summary,
            strict,
        } => {
            let cfg = ParseBatchConfig {
                input_dir,
                out_dir,
                slugs: normalize_slug_filter(&slugs),
                channel: channel.into(),
                repo_name: repo,
                branch,
                render_html,
                shell_html_path: shell_html,
            };

            let summary = match run_parse_batch(&cfg) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("tutorials-batch-cli parse: {err}");
                    return ExitCode::FAILURE;
                }
            };

            if json_summary {
                match serde_json::to_string_pretty(&summary) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("tutorials-batch-cli parse: failed to serialize summary: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                for item in &summary.items {
                    if let Some(ref err) = item.error {
                        eprintln!("[ERROR] {}: {err}", item.slug);
                    }
                }
                println!(
                    "Parsed {} tutorial(s) ({} failed) in {} ms",
                    summary.processed, summary.failed, summary.duration_ms
                );
            }

            if strict && summary.failed > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::HashGzip {
            public_dir,
            out_manifest,
            gzip_dir,
            inline_gzip,
            level,
            include_pages,
            slugs,
        } => {
            let cfg = HashGzipConfig {
                public_dir,
                out_manifest: out_manifest.clone(),
                gzip_dir,
                inline_gzip,
                level,
                include_pages,
                slugs: normalize_slug_filter(&slugs),
            };

            let manifest = match run_hash_gzip_batch(&cfg) {
                Ok(m) => m,
                Err(err) => {
                    eprintln!("tutorials-batch-cli hash-gzip: {err}");
                    return ExitCode::FAILURE;
                }
            };

            println!(
                "Hashed & compressed {} file(s) ({} raw -> {} gzip bytes) -> {}",
                manifest.total_files,
                manifest.total_raw_bytes,
                manifest.total_gzip_bytes,
                out_manifest.display()
            );
            ExitCode::SUCCESS
        }
    }
}

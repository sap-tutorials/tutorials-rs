//! Parallel pure-Rust SAP tutorial markdown linter CLI (`tutorials-lint-cli`).

use clap::Parser;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use tutorials_lint_cli::{lint_directory, should_fail_exit};
use tutorials_parser::{Channel, LintSeverity};

#[derive(Debug, Parser)]
#[command(name = "tutorials-lint-cli", version, about)]
struct Args {
    /// Directory containing tutorial `.md` files (defaults to `.tutorial-cache` or `.tutorial-cache-qa`).
    #[arg(long)]
    dir: Option<PathBuf>,

    /// Target content channel (`prod` or `qa`).
    #[arg(long, default_value = "prod")]
    channel: String,

    /// Optional JSON report output path (defaults to `<dir>/lint-report.json`).
    #[arg(long)]
    report_out: Option<PathBuf>,

    /// Skip writing `lint-report.json`.
    #[arg(long, default_value_t = false)]
    no_report: bool,

    /// Exit non-zero on errors or warnings (notices excluded).
    #[arg(long, default_value_t = false)]
    strict: bool,

    /// Exit non-zero only on errors.
    #[arg(long, default_value_t = false)]
    errors_only: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let channel = match args.channel.to_ascii_lowercase().as_str() {
        "qa" => Channel::Qa,
        "preview" => Channel::Preview,
        _ => Channel::Prod,
    };

    let dir = args.dir.unwrap_or_else(|| {
        if channel == Channel::Qa {
            PathBuf::from(".tutorial-cache-qa")
        } else {
            PathBuf::from(".tutorial-cache")
        }
    });

    let started = Instant::now();
    let report = match lint_directory(&dir, channel) {
        Ok(r) => r,
        Err(err) => {
            eprintln!(
                "tutorials-lint-cli: failed to scan {}: {err}",
                dir.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let errors = report
        .findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warnings = report
        .findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warning)
        .count();
    let notices = report
        .findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Notice)
        .count();

    if !args.no_report {
        let report_path = args
            .report_out
            .unwrap_or_else(|| dir.join("lint-report.json"));
        match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                if let Err(err) = fs::write(&report_path, json) {
                    eprintln!(
                        "tutorials-lint-cli: failed to write {}: {err}",
                        report_path.display()
                    );
                }
            }
            Err(err) => eprintln!("tutorials-lint-cli: failed to serialize report: {err}"),
        }
    }

    for f in &report.findings {
        println!(
            "[{:?}] {} ({}:{}): {} — {}",
            f.severity, f.slug, f.file, f.line, f.rule, f.message
        );
    }

    println!(
        "Linted {} file(s) in {} ms: {} finding(s) ({} error(s), {} warning(s), {} notice(s)) across {} slug(s)",
        report.file_count,
        started.elapsed().as_millis(),
        report.finding_count,
        errors,
        warnings,
        notices,
        report.affected_slugs.len()
    );

    if should_fail_exit(&report, args.strict, args.errors_only) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

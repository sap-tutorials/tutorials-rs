//! Parallel pure-Rust SAP tutorial markdown linter library (`tutorials-lint-cli`).

use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use tutorials_parser::{Channel, LintFinding, LintSeverity, lint_tutorial_markdown};

/// JSON schema matching `scripts/lint-tutorial-markdown.ts` (`lint-report.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LintReport {
    pub generated_at: String,
    pub channel: String,
    pub file_count: usize,
    pub finding_count: usize,
    pub affected_slugs: Vec<String>,
    pub findings: Vec<LintFinding>,
}

/// Recursively discover tutorial `.md` files under `dir`.
///
/// Supports both flat cache dirs (`.tutorial-cache/<slug>.md`) and repo layout
/// (`tutorials/<slug>/<slug>.md`).
pub fn discover_markdown_files(dir: &Path) -> std::io::Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    collect_recursive(dir, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(out)
}

fn collect_recursive(dir: &Path, out: &mut Vec<(String, PathBuf)>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("md")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            out.push((stem.to_ascii_lowercase(), path));
        }
    }
    Ok(())
}

/// Lint all discovered `.md` files in `dir` in parallel using `rayon`.
pub fn lint_directory(dir: &Path, channel: Channel) -> std::io::Result<LintReport> {
    let files = discover_markdown_files(dir)?;
    let file_count = files.len();

    let per_file: Vec<Vec<LintFinding>> = files
        .par_iter()
        .filter_map(|(slug, path)| {
            let content = fs::read_to_string(path).ok()?;
            let rel = path
                .strip_prefix(dir)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            Some(lint_tutorial_markdown(slug, &rel, &content, channel))
        })
        .collect();

    let mut findings: Vec<LintFinding> = per_file.into_iter().flatten().collect();
    findings.sort_by(|a, b| {
        a.slug
            .cmp(&b.slug)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule.cmp(&b.rule))
    });

    let affected_slugs: Vec<String> = findings
        .iter()
        .map(|f| f.slug.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let channel_str = match channel {
        Channel::Prod => "prod",
        Channel::Qa => "qa",
        Channel::Preview => "preview",
    };

    Ok(LintReport {
        generated_at: Utc::now().to_rfc3339(),
        channel: channel_str.to_owned(),
        file_count,
        finding_count: findings.len(),
        affected_slugs,
        findings,
    })
}

/// Evaluate CLI exit code given `--strict` (errors + warnings) or `--errors-only` (errors only).
pub fn should_fail_exit(report: &LintReport, strict: bool, errors_only: bool) -> bool {
    if strict {
        report
            .findings
            .iter()
            .any(|f| matches!(f.severity, LintSeverity::Error | LintSeverity::Warning))
    } else if errors_only {
        report
            .findings
            .iter()
            .any(|f| f.severity == LintSeverity::Error)
    } else {
        false
    }
}

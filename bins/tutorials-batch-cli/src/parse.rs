//! `parse` subcommand: `rayon`-parallel tutorial markdown + `rules.vr` batch parser
//! and optional U1 Object Page HTML renderer.

use std::collections::BTreeSet;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tutorials_parser::{
    BranchSpecs, Channel, ComposeOptions, TutorialFrontmatter, TutorialStep, compose_tutorial,
};
use tutorials_renderer::{TutorialRenderOptions, render_tutorial_body, render_tutorial_full_doc};
use tutorials_rules_vr::ParsedRulesVr;
use tutorials_shell::{ParsedShell, parse_shell, sha256_hex};

use crate::{BatchError, validate_safe_slug};

/// Discovered tutorial source file plus optional sibling `rules.vr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredTutorial {
    pub slug: String,
    pub md_path: PathBuf,
    pub rules_vr_path: Option<PathBuf>,
}

/// Configuration for [`run_parse_batch`].
#[derive(Debug, Clone)]
pub struct ParseBatchConfig {
    pub input_dir: PathBuf,
    pub out_dir: PathBuf,
    pub slugs: Option<BTreeSet<String>>,
    pub channel: Channel,
    pub repo_name: Option<String>,
    pub branch: Option<String>,
    pub render_html: bool,
    pub shell_html_path: Option<PathBuf>,
}

/// Deterministic per-tutorial JSON output written to `<out-dir>/<slug>.parsed.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTutorialOutput {
    pub slug: String,
    pub parser_version: String,
    pub source_hash: String,
    pub title: String,
    pub description: String,
    pub level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<i32>,
    pub tags: Vec<String>,
    pub frontmatter: TutorialFrontmatter,
    pub intro: String,
    pub you_will_learn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisites: Option<String>,
    pub steps: Vec<TutorialStep>,
    pub step_count: usize,
    pub has_os_options: bool,
    pub os_list: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_specs: Option<BranchSpecs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_vr: Option<ParsedRulesVr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered_html: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_html: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
}

/// Per-tutorial summary record emitted inside [`ParseSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseSummaryItem {
    pub slug: String,
    pub source_hash: String,
    pub step_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Deterministic sorted summary emitted to stdout when `--json-summary` is passed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseSummary {
    pub processed: usize,
    pub failed: usize,
    pub duration_ms: u64,
    pub items: Vec<ParseSummaryItem>,
}

#[derive(Debug)]
struct Candidate {
    slug: String,
    is_flat: bool,
    md_path: PathBuf,
    rules_vr_path: Option<PathBuf>,
}

/// Walk `input_dir` and deterministically discover tutorial markdown files
/// (`<slug>/<slug>.md` or `<slug>.md`) along with optional sibling `rules.vr`
/// (or `<slug>.rules.vr` in flat cache directories).
pub fn discover_tutorials(
    input_dir: &Path,
    slug_filter: Option<&BTreeSet<String>>,
) -> Result<Vec<DiscoveredTutorial>, BatchError> {
    if !input_dir.is_dir() {
        return Err(BatchError::InvalidInputDir(input_dir.display().to_string()));
    }

    let mut candidates = Vec::new();
    collect_tutorials(input_dir, input_dir, &mut candidates)?;

    // Deterministic order: prefer `<slug>/<slug>.md` (is_flat = false) over `<slug>.md` on conflict.
    candidates.sort_by(|a, b| {
        a.slug
            .cmp(&b.slug)
            .then_with(|| a.is_flat.cmp(&b.is_flat))
            .then_with(|| a.md_path.cmp(&b.md_path))
    });

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for cand in candidates {
        if let Some(filter) = slug_filter
            && !filter.contains(&cand.slug)
        {
            continue;
        }
        if seen.insert(cand.slug.clone()) {
            out.push(DiscoveredTutorial {
                slug: cand.slug,
                md_path: cand.md_path,
                rules_vr_path: cand.rules_vr_path,
            });
        }
    }
    Ok(out)
}

fn find_sibling_rules_vr_in_dir(dir: &Path, stem: &str) -> Option<PathBuf> {
    let direct = dir.join("rules.vr");
    if direct.is_file() {
        return Some(direct);
    }
    let named = dir.join(format!("{stem}.rules.vr"));
    if named.is_file() {
        return Some(named);
    }
    let lower_named = dir.join(format!("{}.rules.vr", stem.to_ascii_lowercase()));
    if lower_named.is_file() {
        return Some(lower_named);
    }
    None
}

fn is_ignored_dir_name(name: &str) -> bool {
    name.starts_with('.') || name.eq_ignore_ascii_case("node_modules")
}

fn collect_tutorials(root: &Path, dir: &Path, out: &mut Vec<Candidate>) -> Result<(), BatchError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| BatchError::io(dir, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BatchError::io(dir, e))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    // If this directory contains `<dir_name>.md` (case-insensitive), treat it as a tutorial folder.
    if let Some(dir_name) = dir.file_name().and_then(|n| n.to_str()) {
        let dir_slug = dir_name.to_ascii_lowercase();
        let matched_md = entries.iter().find(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
                && p.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(&dir_slug))
        });
        if let Some(md_path) = matched_md {
            let stem = md_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(dir_name);
            let rules_vr_path = find_sibling_rules_vr_in_dir(dir, stem);
            out.push(Candidate {
                slug: dir_slug,
                is_flat: false,
                md_path: md_path.clone(),
                rules_vr_path,
            });
            return Ok(());
        }
    }

    for path in entries {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && is_ignored_dir_name(name)
            {
                continue;
            }
            collect_tutorials(root, &path, out)?;
        } else if dir == root
            && path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            let slug = stem.to_ascii_lowercase();
            if slug == "readme" {
                continue;
            }
            let rules_vr_path = {
                let exact = dir.join(format!("{stem}.rules.vr"));
                if exact.is_file() {
                    Some(exact)
                } else {
                    let lower = dir.join(format!("{slug}.rules.vr"));
                    lower.is_file().then_some(lower)
                }
            };
            out.push(Candidate {
                slug,
                is_flat: true,
                md_path: path,
                rules_vr_path,
            });
        }
    }

    Ok(())
}

/// Run the parallel `parse` batch across all discovered tutorials.
pub fn run_parse_batch(cfg: &ParseBatchConfig) -> Result<ParseSummary, BatchError> {
    let started = Instant::now();
    let tutorials = discover_tutorials(&cfg.input_dir, cfg.slugs.as_ref())?;
    fs::create_dir_all(&cfg.out_dir).map_err(|e| BatchError::io(&cfg.out_dir, e))?;

    let parsed_shell: Option<ParsedShell> = if let Some(ref shell_path) = cfg.shell_html_path {
        let raw_shell =
            fs::read_to_string(shell_path).map_err(|e| BatchError::io(shell_path, e))?;
        let parsed = parse_shell(&raw_shell).map_err(|e| BatchError::InvalidShellHtml {
            path: shell_path.display().to_string(),
            message: e.to_string(),
        })?;
        Some(parsed)
    } else {
        None
    };

    let mut items: Vec<ParseSummaryItem> = tutorials
        .par_iter()
        .map(|tut| process_single_tutorial(tut, cfg, parsed_shell.as_ref()))
        .collect();

    items.sort_by(|a, b| a.slug.cmp(&b.slug));

    let failed = items.iter().filter(|i| i.error.is_some()).count();
    let processed = items.len() - failed;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(ParseSummary {
        processed,
        failed,
        duration_ms,
        items,
    })
}

fn process_single_tutorial(
    tut: &DiscoveredTutorial,
    cfg: &ParseBatchConfig,
    parsed_shell: Option<&ParsedShell>,
) -> ParseSummaryItem {
    if let Err(err) = validate_safe_slug(&tut.slug) {
        return ParseSummaryItem {
            slug: tut.slug.clone(),
            source_hash: String::new(),
            step_count: 0,
            error: Some(err.to_string()),
        };
    }

    let raw_bytes = match fs::read(&tut.md_path) {
        Ok(b) => b,
        Err(err) => {
            return ParseSummaryItem {
                slug: tut.slug.clone(),
                source_hash: String::new(),
                step_count: 0,
                error: Some(format!("failed to read {}: {err}", tut.md_path.display())),
            };
        }
    };

    let source_hash = sha256_hex(&raw_bytes);

    let markdown = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(err) => {
            return ParseSummaryItem {
                slug: tut.slug.clone(),
                source_hash,
                step_count: 0,
                error: Some(format!("invalid UTF-8 in {}: {err}", tut.md_path.display())),
            };
        }
    };

    let rules_vr_raw = match &tut.rules_vr_path {
        Some(path) => match fs::read_to_string(path) {
            Ok(s) => Some(s),
            Err(err) => {
                return ParseSummaryItem {
                    slug: tut.slug.clone(),
                    source_hash,
                    step_count: 0,
                    error: Some(format!("failed to read {}: {err}", path.display())),
                };
            }
        },
        None => None,
    };

    let opts = ComposeOptions {
        slug: tut.slug.clone(),
        channel: cfg.channel,
        repo_name: cfg.repo_name.clone(),
        branch: cfg.branch.clone(),
        allow_preview_data_urls: false,
    };

    let composed_result = catch_unwind(AssertUnwindSafe(|| {
        compose_tutorial(&markdown, rules_vr_raw.as_deref(), &opts)
    }));

    let composed = match composed_result {
        Ok(Ok(c)) => c,
        Ok(Err(err)) => {
            return ParseSummaryItem {
                slug: tut.slug.clone(),
                source_hash,
                step_count: 0,
                error: Some(err.to_string()),
            };
        }
        Err(_) => {
            return ParseSummaryItem {
                slug: tut.slug.clone(),
                source_hash,
                step_count: 0,
                error: Some("internal parser panic while composing tutorial".to_owned()),
            };
        }
    };

    let (rendered_html, body_hash, body_text, full_html, content_hash) = if cfg.render_html {
        let render_opts = TutorialRenderOptions::default();
        let render_result = catch_unwind(AssertUnwindSafe(|| {
            if let Some(shell) = parsed_shell {
                let doc = render_tutorial_full_doc(&composed, shell, &render_opts);
                (
                    Some(doc.body_html),
                    Some(doc.body_hash),
                    Some(doc.body_text),
                    Some(doc.full_html),
                    Some(doc.content_hash),
                )
            } else {
                let body = render_tutorial_body(&composed, &render_opts);
                (
                    Some(body.body_html),
                    Some(body.body_hash),
                    Some(body.body_text),
                    None,
                    None,
                )
            }
        }));
        match render_result {
            Ok(tuple) => tuple,
            Err(_) => {
                return ParseSummaryItem {
                    slug: tut.slug.clone(),
                    source_hash,
                    step_count: composed.steps.len(),
                    error: Some("internal renderer panic while rendering HTML".to_owned()),
                };
            }
        }
    } else {
        (None, None, None, None, None)
    };

    let step_count = composed.steps.len();
    let title = composed.frontmatter.title.clone();
    let description = composed.frontmatter.description.clone();
    let level = composed.frontmatter.level.clone();
    let time = composed.frontmatter.time;
    let tags = composed.frontmatter.tags.clone();

    let output = ParsedTutorialOutput {
        slug: composed.slug,
        parser_version: composed.parser_version,
        source_hash: source_hash.clone(),
        title,
        description,
        level,
        time,
        tags,
        frontmatter: composed.frontmatter,
        intro: composed.intro,
        you_will_learn: composed.you_will_learn,
        prerequisites: composed.prerequisites,
        steps: composed.steps,
        step_count,
        has_os_options: composed.has_os_options,
        os_list: composed.os_list,
        branch_specs: composed.branch_specs,
        warnings: composed.warnings,
        rules_vr: composed.rules_vr,
        rendered_html,
        body_hash,
        body_text,
        full_html,
        content_hash,
    };

    let out_path = cfg.out_dir.join(format!("{}.parsed.json", tut.slug));
    let json = match serde_json::to_string_pretty(&output) {
        Ok(j) => j,
        Err(err) => {
            return ParseSummaryItem {
                slug: tut.slug.clone(),
                source_hash,
                step_count,
                error: Some(format!("failed to serialize output JSON: {err}")),
            };
        }
    };

    if let Err(err) = fs::write(&out_path, json) {
        return ParseSummaryItem {
            slug: tut.slug.clone(),
            source_hash,
            step_count,
            error: Some(format!("failed to write {}: {err}", out_path.display())),
        };
    }

    ParseSummaryItem {
        slug: tut.slug.clone(),
        source_hash,
        step_count,
        error: None,
    }
}

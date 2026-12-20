//! All 12 offline tutorial-markdown lint rules — pure-Rust parity port of
//! `scripts/lint-tutorial-markdown.ts` and `scripts/lint-rules/*`.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::branches::extract_branch_groups;
use crate::directives::parse_directives;
use crate::md_grammar::{LineKind, classify_lines, fence_health, normalize_line_endings};
use crate::models::Channel;
use crate::sanitize::ALLOWED_IFRAME_HOSTNAMES;

/// Severity level emitted by a lint rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LintSeverity {
    Error,
    Warning,
    Notice,
}

/// Single diagnostic finding produced by [`lint_tutorial_markdown`].
///
/// `line` is 1-based. `column` and `end_column`, when present, are 1-based UTF-16
/// code unit columns (`end_column` exclusive) matching VS Code `Range` semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LintFinding {
    pub rule: String,
    pub severity: LintSeverity,
    pub slug: String,
    pub file: String,
    pub line: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    pub message: String,
    pub excerpt: String,
}

fn byte_span_to_utf16_cols(
    line: &str,
    start_byte: usize,
    end_byte: usize,
) -> (Option<usize>, Option<usize>) {
    let clamped_start = start_byte.min(line.len());
    let clamped_end = end_byte.min(line.len()).max(clamped_start);
    let col = line[..clamped_start].encode_utf16().count() + 1;
    let end_col = col + line[clamped_start..clamped_end].encode_utf16().count();
    (Some(col), Some(end_col))
}

fn full_line_utf16_cols(line: &str) -> (Option<usize>, Option<usize>) {
    let trimmed_start = line.len() - line.trim_start().len();
    let trimmed_end = line.trim_end().len();
    if trimmed_end > trimmed_start {
        byte_span_to_utf16_cols(line, trimmed_start, trimmed_end)
    } else {
        (Some(1), Some(line.encode_utf16().count() + 1))
    }
}

static FENCE_DELIM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]{0,3}(```|~~~)").unwrap());
static FENCE_DELIM_LANG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[ \t]{0,3}(```|~~~)(\S*)").unwrap());
static ORDERED_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([ \t]*)(\d+)\.\s").unwrap());
static ATX_HEADING_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^ {0,3}#{1,6}\s").unwrap());
static IFRAME_SRC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>"#).unwrap()
});
static FM_FIELD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.*?)\s*$").unwrap());
static SHELL_LANG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(bash|sh|shell|console|terminal|powershell|cmd)$").unwrap());
static PROMPT_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\$\s|PS>\s|>\s|#\s)").unwrap());
static SUGGEST_UI_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)click \*\*([^*]+)\*\*").unwrap());
static SUGGEST_KBD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(Ctrl|Cmd|Command|Alt|Option|Shift|Win)\+\S+").unwrap());

struct CliDeprecationRule {
    re: Regex,
    message: &'static str,
    replacement: &'static str,
    docs: &'static str,
}

/// All 9 deprecated CLI command patterns from `scripts/lint-rules/data/cli-deprecations.json`.
static CLI_DEPRECATIONS: LazyLock<Vec<CliDeprecationRule>> = LazyLock::new(|| {
    vec![
        CliDeprecationRule {
            re: Regex::new(r"--hostname\s+\S+").unwrap(),
            message: "The `--hostname` flag was removed in cf CLI v8. Use `routes:` in the application manifest instead.",
            replacement: "Add `routes:\\n  - route: <hostname>.<domain>` to manifest.yml",
            docs: "https://docs.cloudfoundry.org/devguide/deploy-apps/manifest-attributes.html#routes",
        },
        CliDeprecationRule {
            re: Regex::new(r"cf\s+push\s+.*--no-hostname").unwrap(),
            message: "The `--no-hostname` flag was removed in cf CLI v8.",
            replacement: "Use `no-route: true` in manifest.yml",
            docs: "https://docs.cloudfoundry.org/devguide/deploy-apps/manifest-attributes.html#no-route",
        },
        CliDeprecationRule {
            re: Regex::new(r"cf\s+map-route\s+.*--hostname").unwrap(),
            message: "The `--hostname` flag was removed from `cf map-route` in cf CLI v8. Pass the full route as a positional argument instead.",
            replacement: "cf map-route <app> <domain> --hostname <h>  →  cf map-route <app> <hostname>.<domain>",
            docs: "https://docs.cloudfoundry.org/devguide/deploy-apps/routes-domains.html",
        },
        CliDeprecationRule {
            re: Regex::new(r"cf\s+create-route\s+.*--hostname").unwrap(),
            message: "The `--hostname` flag was removed from `cf create-route` in cf CLI v8. Specify the full hostname directly.",
            replacement: "cf create-route <space> <domain> --hostname <h>  →  cf create-route <space> <hostname>.<domain>",
            docs: "https://docs.cloudfoundry.org/devguide/deploy-apps/routes-domains.html",
        },
        CliDeprecationRule {
            re: Regex::new(r"cf\s+push\s+.*--no-route\b").unwrap(),
            message: "The `--no-route` flag was removed from `cf push` in cf CLI v8. Set `no-route: true` in manifest.yml instead.",
            replacement: "Add `no-route: true` to manifest.yml",
            docs: "https://docs.cloudfoundry.org/devguide/deploy-apps/manifest-attributes.html#no-route",
        },
        CliDeprecationRule {
            re: Regex::new(r"cds\s+serve\s+--in-memory").unwrap(),
            message: "`cds serve --in-memory` was removed. Use `cds watch` for local development.",
            replacement: "cds watch",
            docs: "https://cap.cloud.sap/docs/tools/",
        },
        CliDeprecationRule {
            re: Regex::new(r"cds\s+run\b").unwrap(),
            message: "`cds run` was deprecated in favour of `cds watch` for local development. `cds watch` also monitors for file changes and restarts automatically.",
            replacement: "cds watch",
            docs: "https://cap.cloud.sap/docs/tools/",
        },
        CliDeprecationRule {
            re: Regex::new(r"npm\s+install\s+--save\b").unwrap(),
            message: "`npm install --save` is the default since npm 5 and the flag is unnecessary.",
            replacement: "npm install <package>",
            docs: "https://docs.npmjs.com/cli/v10/commands/npm-install",
        },
        CliDeprecationRule {
            re: Regex::new(r"npm\s+install\s+-g\s+@sap/cds\b").unwrap(),
            message: "Install the CAP CLI via `@sap/cds-dk`, not `@sap/cds`. `@sap/cds` is the runtime library; `@sap/cds-dk` is the development kit that provides the `cds` command.",
            replacement: "npm install -g @sap/cds-dk",
            docs: "https://cap.cloud.sap/docs/get-started/",
        },
    ]
});

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn redact_code_fences<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let mut out = Vec::with_capacity(lines.len());
    let mut in_fence = false;
    for &line in lines {
        if FENCE_DELIM_RE.is_match(line) {
            in_fence = !in_fence;
            out.push("");
            continue;
        }
        out.push(if in_fence { "" } else { line });
    }
    out
}

fn fenced_line_indices(raw_lines: &[&str]) -> HashSet<usize> {
    let mut fenced = HashSet::new();
    let mut in_fence = false;
    for (i, line) in raw_lines.iter().enumerate() {
        if FENCE_DELIM_RE.is_match(line) {
            in_fence = !in_fence;
            fenced.insert(i);
            continue;
        }
        if in_fence {
            fenced.insert(i);
        }
    }
    fenced
}

// 1. indented-numbered-list-item (warning)
fn rule_indented_numbered_list_item(
    slug: &str,
    file: &str,
    lines: &[&str],
    out: &mut Vec<LintFinding>,
) {
    struct ListCtx {
        base_indent: usize,
        last_num: usize,
    }
    let mut stack: Vec<ListCtx> = Vec::new();

    for (i, &line) in lines.iter().enumerate() {
        let Some(caps) = ORDERED_ITEM_RE.captures(line) else {
            if !line.is_empty() && !line.starts_with([' ', '\t']) && !ATX_HEADING_RE.is_match(line)
            {
                stack.clear();
            }
            continue;
        };
        let indent = caps[1].replace('\t', "    ").len();
        let num: usize = caps[2].parse().unwrap_or(0);

        while let Some(top) = stack.last() {
            if indent < top.base_indent {
                stack.pop();
            } else {
                break;
            }
        }

        if num == 1 {
            if let Some(top) = stack.last_mut()
                && top.base_indent == indent
            {
                top.last_num = 1;
            } else {
                stack.push(ListCtx {
                    base_indent: indent,
                    last_num: 1,
                });
            }
            continue;
        }

        if let Some(top) = stack.last_mut() {
            if indent == top.base_indent {
                top.last_num = num;
            } else if indent > top.base_indent
                && indent - top.base_indent >= 2
                && num == top.last_num + 1
            {
                let (column, end_column) = byte_span_to_utf16_cols(
                    line,
                    caps.get(2).map_or(0, |m| m.start()),
                    caps.get(0).map_or(line.len(), |m| m.end()),
                );
                out.push(LintFinding {
                    rule: "indented-numbered-list-item".to_string(),
                    severity: LintSeverity::Warning,
                    slug: slug.to_string(),
                    file: file.to_string(),
                    line: i + 1,
                    column,
                    end_column,
                    message: format!(
                        "Item `{num}.` indented {indent} columns; sibling `{}.` is at column {}. CommonMark will nest it as a separate <ol start=\"{num}\">.",
                        top.last_num, top.base_indent
                    ),
                    excerpt: truncate_chars(line, 100),
                });
                top.last_num = num;
            }
        }
    }
}

// 2. fence-indent-discipline (error)
fn rule_fence_indent_discipline(
    slug: &str,
    file: &str,
    raw_markdown: &str,
    out: &mut Vec<LintFinding>,
) {
    let health = fence_health(raw_markdown);
    if health.swallowed_headings == 0 {
        return;
    }
    let raw_lines: Vec<&str> = raw_markdown.split('\n').collect();
    let classes = classify_lines(raw_markdown);
    for (i, &raw_line) in raw_lines.iter().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if !ATX_HEADING_RE.is_match(line) {
            continue;
        }
        if !matches!(classes[i].kind, LineKind::Code | LineKind::Html) {
            continue;
        }
        let (column, end_column) = full_line_utf16_cols(line);
        out.push(LintFinding {
            rule: "fence-indent-discipline".to_string(),
            severity: LintSeverity::Error,
            slug: slug.to_string(),
            file: file.to_string(),
            line: i + 1,
            column,
            end_column,
            message: "Heading swallowed by an unterminated/drifted code fence — it will not render as a step. Fix the enclosing ``` fence indentation (align opener/closer, body no shallower).".to_string(),
            excerpt: truncate_chars(line.trim(), 100),
        });
    }
}

// 3. iframe-non-allowlisted-host (warning)
fn rule_iframe_non_allowlisted_host(
    slug: &str,
    file: &str,
    lines: &[&str],
    out: &mut Vec<LintFinding>,
) {
    for (i, &line) in lines.iter().enumerate() {
        if !line.to_ascii_lowercase().contains("<iframe") {
            continue;
        }
        for caps in IFRAME_SRC_RE.captures_iter(line) {
            let full = caps.get(0).unwrap();
            let (column, end_column) = byte_span_to_utf16_cols(line, full.start(), full.end());
            let src = &caps[1];
            let Ok(parsed) = Url::parse(src) else {
                out.push(LintFinding {
                    rule: "iframe-non-allowlisted-host".to_string(),
                    severity: LintSeverity::Warning,
                    slug: slug.to_string(),
                    file: file.to_string(),
                    line: i + 1,
                    column,
                    end_column,
                    message: format!(
                        "Malformed iframe src \"{src}\" — sanitizer will silently strip this iframe."
                    ),
                    excerpt: truncate_chars(line, 100),
                });
                continue;
            };
            let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            if !ALLOWED_IFRAME_HOSTNAMES.contains(&host.as_str()) {
                out.push(LintFinding {
                    rule: "iframe-non-allowlisted-host".to_string(),
                    severity: LintSeverity::Warning,
                    slug: slug.to_string(),
                    file: file.to_string(),
                    line: i + 1,
                    column,
                    end_column,
                    message: format!(
                        "iframe src host \"{host}\" is not on the allowlist ({}). Sanitizer will silently strip this iframe.",
                        ALLOWED_IFRAME_HOSTNAMES.join(", ")
                    ),
                    excerpt: truncate_chars(line, 100),
                });
            }
        }
    }
}

// 4. author-name-without-profile (warning)
fn rule_author_name_without_profile(
    slug: &str,
    file: &str,
    raw_lines: &[&str],
    out: &mut Vec<LintFinding>,
) {
    let mut start = None;
    for (i, &line) in raw_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" {
            start = Some(i);
        }
        break;
    }
    let Some(fm_start) = start else {
        return;
    };
    let mut fm_end = None;
    for (i, &line) in raw_lines.iter().enumerate().skip(fm_start + 1) {
        if line.trim() == "---" {
            fm_end = Some(i);
            break;
        }
    }
    let Some(end) = fm_end else {
        return;
    };

    let mut author_name_line = None;
    let mut author_name = "";
    let mut author_profile_line = None;
    let mut author_profile = "";

    for (i, &line) in raw_lines.iter().enumerate().take(end).skip(fm_start + 1) {
        if let Some(caps) = FM_FIELD_RE.captures(line) {
            let key = caps.get(1).unwrap().as_str();
            let val = caps.get(2).unwrap().as_str();
            if key == "author_name" {
                author_name_line = Some(i);
                author_name = val;
            } else if key == "author_profile" {
                author_profile_line = Some(i);
                author_profile = val;
            }
        }
    }

    if author_name.is_empty() || !author_profile.is_empty() {
        return;
    }

    let anchor_idx = author_profile_line.or(author_name_line).unwrap_or(fm_start);
    let saw_profile_key = author_profile_line.is_some();
    let anchor_line = raw_lines.get(anchor_idx).copied().unwrap_or("");
    let (column, end_column) = full_line_utf16_cols(anchor_line);
    out.push(LintFinding {
        rule: "author-name-without-profile".to_string(),
        severity: LintSeverity::Warning,
        slug: slug.to_string(),
        file: file.to_string(),
        line: anchor_idx + 1,
        column,
        end_column,
        message: format!(
            "author_name \"{author_name}\" has no author_profile ({}). Add \"author_profile: https://github.com/<login>\" so the byline can show the author's avatar and link.",
            if saw_profile_key {
                "present but blank"
            } else {
                "key absent"
            }
        ),
        excerpt: truncate_chars(anchor_line, 100),
    });
}

// 5. directive-unknown (warning)
fn rule_directive_unknown(slug: &str, file: &str, lines: &[&str], out: &mut Vec<LintFinding>) {
    let md = lines.join("\n");
    if let Ok((_, warnings)) = parse_directives(&md, slug) {
        for w in warnings {
            if w.code == "directive/unknown" {
                let line_str = lines.get(w.line.saturating_sub(1)).copied().unwrap_or("");
                let (column, end_column) = full_line_utf16_cols(line_str);
                out.push(LintFinding {
                    rule: "directive-unknown".to_string(),
                    severity: LintSeverity::Warning,
                    slug: slug.to_string(),
                    file: file.to_string(),
                    line: w.line,
                    column,
                    end_column,
                    message: w.message,
                    excerpt: line_str.to_string(),
                });
            }
        }
    }
}

// 6. deprecated-cli (warning)
fn rule_deprecated_cli(slug: &str, file: &str, raw_lines: &[&str], out: &mut Vec<LintFinding>) {
    let mut in_fence = false;
    let mut fence_lang = String::new();

    for (i, &raw) in raw_lines.iter().enumerate() {
        if let Some(caps) = FENCE_DELIM_LANG_RE.captures(raw) {
            if !in_fence {
                in_fence = true;
                fence_lang = caps.get(2).map_or("", |m| m.as_str()).to_string();
            } else {
                in_fence = false;
                fence_lang.clear();
            }
            continue;
        }
        if !in_fence || !SHELL_LANG_RE.is_match(&fence_lang) {
            continue;
        }
        let prefix_len = PROMPT_PREFIX_RE.find(raw).map_or(0, |m| m.end());
        let stripped = &raw[prefix_len..];
        for dep in CLI_DEPRECATIONS.iter() {
            if let Some(m) = dep.re.find(stripped) {
                let (column, end_column) =
                    byte_span_to_utf16_cols(raw, prefix_len + m.start(), prefix_len + m.end());
                out.push(LintFinding {
                    rule: "deprecated-cli".to_string(),
                    severity: LintSeverity::Warning,
                    slug: slug.to_string(),
                    file: file.to_string(),
                    line: i + 1,
                    column,
                    end_column,
                    message: format!(
                        "{} Replacement: {} Docs: {}",
                        dep.message, dep.replacement, dep.docs
                    ),
                    excerpt: raw.trim().to_string(),
                });
            }
        }
    }
}

// 7. author-notes-in-prod-source (warning, prod only)
fn rule_author_notes_in_prod(
    slug: &str,
    file: &str,
    raw_lines: &[&str],
    channel: Channel,
    out: &mut Vec<LintFinding>,
) {
    if channel != Channel::Prod {
        return;
    }
    let fenced = fenced_line_indices(raw_lines);
    for (i, &line) in raw_lines.iter().enumerate() {
        if fenced.contains(&i) {
            continue;
        }
        if let Some(idx) = line.find("%%") {
            let end_idx = line[idx + 2..]
                .find("%%")
                .map_or(idx + 2, |rel| idx + 2 + rel + 2);
            let (column, end_column) = byte_span_to_utf16_cols(line, idx, end_idx);
            out.push(LintFinding {
                rule: "author-notes-in-prod-source".to_string(),
                severity: LintSeverity::Warning,
                slug: slug.to_string(),
                file: file.to_string(),
                line: i + 1,
                column,
                end_column,
                message:
                    "Author note (`%% … %%`) found in PROD source. Remove before promoting to PROD."
                        .to_string(),
                excerpt: line.trim().to_string(),
            });
        }
    }
}

// 8. qa-only-in-prod-source (warning, prod only)
fn rule_qa_only_in_prod(
    slug: &str,
    file: &str,
    raw_lines: &[&str],
    channel: Channel,
    out: &mut Vec<LintFinding>,
) {
    if channel != Channel::Prod {
        return;
    }
    for (i, &line) in raw_lines.iter().enumerate() {
        if line.starts_with(":::qa-only") {
            let (column, end_column) = full_line_utf16_cols(line);
            out.push(LintFinding {
                rule: "qa-only-in-prod-source".to_string(),
                severity: LintSeverity::Warning,
                slug: slug.to_string(),
                file: file.to_string(),
                line: i + 1,
                column,
                end_column,
                message: "`:::qa-only` block found in PROD source. Resolve or remove before promoting to PROD.".to_string(),
                excerpt: line.trim().to_string(),
            });
        }
    }
}

// 9. promotion-warning-in-prod-source (notice, prod only)
fn rule_promotion_warning_in_prod(
    slug: &str,
    file: &str,
    raw_lines: &[&str],
    channel: Channel,
    out: &mut Vec<LintFinding>,
) {
    if channel != Channel::Prod {
        return;
    }
    for (i, &line) in raw_lines.iter().enumerate() {
        if line.starts_with(":::promotion-warning") {
            let (column, end_column) = full_line_utf16_cols(line);
            out.push(LintFinding {
                rule: "promotion-warning-in-prod-source".to_string(),
                severity: LintSeverity::Notice,
                slug: slug.to_string(),
                file: file.to_string(),
                line: i + 1,
                column,
                end_column,
                message: "`:::promotion-warning` block found in PROD source. Resolve the flagged concern and remove the block before promoting to PROD.".to_string(),
                excerpt: line.trim().to_string(),
            });
        }
    }
}

// 10. directive-suggest-ui (notice)
fn rule_directive_suggest_ui(
    slug: &str,
    file: &str,
    lines: &[&str],
    raw_lines: &[&str],
    out: &mut Vec<LintFinding>,
) {
    for (i, &line) in lines.iter().enumerate() {
        if line.is_empty() || line.contains(":ui[") {
            continue;
        }
        for caps in SUGGEST_UI_RE.captures_iter(line) {
            let full = caps.get(0).unwrap();
            let label = &caps[1];
            let bold_start = line[full.start()..full.end()]
                .find("**")
                .map_or(full.start(), |rel| full.start() + rel);
            let (column, end_column) = byte_span_to_utf16_cols(line, bold_start, full.end());
            let line_num = i + 1;
            out.push(LintFinding {
                rule: "directive-suggest-ui".to_string(),
                severity: LintSeverity::Notice,
                slug: slug.to_string(),
                file: file.to_string(),
                line: line_num,
                column,
                end_column,
                message: format!(
                    "suggest :ui[{label}]{{type=button}} instead of **{label}** (line {line_num} in {slug})"
                ),
                excerpt: raw_lines.get(i).copied().unwrap_or("").to_string(),
            });
        }
    }
}

// 11. directive-suggest-kbd (notice)
fn rule_directive_suggest_kbd(
    slug: &str,
    file: &str,
    lines: &[&str],
    raw_lines: &[&str],
    out: &mut Vec<LintFinding>,
) {
    for (i, &line) in lines.iter().enumerate() {
        if line.is_empty() || line.contains(":kbd[") {
            continue;
        }
        let bytes = line.as_bytes();
        for m in SUGGEST_KBD_RE.find_iter(line) {
            // Manual negative lookbehind (?<![?/=&])
            if m.start() > 0 && matches!(bytes[m.start() - 1], b'?' | b'/' | b'=' | b'&') {
                continue;
            }
            let matched = m.as_str();
            let (column, end_column) = byte_span_to_utf16_cols(line, m.start(), m.end());
            let line_num = i + 1;
            out.push(LintFinding {
                rule: "directive-suggest-kbd".to_string(),
                severity: LintSeverity::Notice,
                slug: slug.to_string(),
                file: file.to_string(),
                line: line_num,
                column,
                end_column,
                message: format!(
                    "suggest :kbd[...] for keyboard shortcut \"{matched}\" (line {line_num} in {slug})"
                ),
                excerpt: raw_lines.get(i).copied().unwrap_or("").to_string(),
            });
        }
    }
}

// 12. branch-syntax (error)
fn rule_branch_syntax(slug: &str, file: &str, normalized: &str, out: &mut Vec<LintFinding>) {
    if let Err(err) = extract_branch_groups(normalized, slug) {
        let line_idx = err.line.saturating_sub(1);
        let excerpt = normalized.split('\n').nth(line_idx).unwrap_or("");
        let (column, end_column) = full_line_utf16_cols(excerpt);
        out.push(LintFinding {
            rule: "branch-syntax".to_string(),
            severity: LintSeverity::Error,
            slug: slug.to_string(),
            file: file.to_string(),
            line: err.line,
            column,
            end_column,
            message: err.message,
            excerpt: truncate_chars(excerpt, 100),
        });
    }
}

/// Run all 12 offline tutorial-markdown lint rules against `markdown`.
#[must_use]
pub fn lint_tutorial_markdown(
    slug: &str,
    file: &str,
    markdown: &str,
    channel: Channel,
) -> Vec<LintFinding> {
    let file_name = if file.is_empty() {
        format!("{slug}.md")
    } else {
        file.to_string()
    };

    let normalized = normalize_line_endings(markdown);
    let raw_lines: Vec<&str> = normalized.split('\n').collect();
    let redacted = redact_code_fences(&raw_lines);
    let mut findings = Vec::new();

    rule_indented_numbered_list_item(slug, &file_name, &redacted, &mut findings);
    // Pass raw `markdown` so fence-indent-discipline can also detect mixed CRLF/LF & lone CR.
    rule_fence_indent_discipline(slug, &file_name, markdown, &mut findings);
    rule_iframe_non_allowlisted_host(slug, &file_name, &redacted, &mut findings);
    rule_author_name_without_profile(slug, &file_name, &raw_lines, &mut findings);
    rule_directive_unknown(slug, &file_name, &redacted, &mut findings);
    rule_deprecated_cli(slug, &file_name, &raw_lines, &mut findings);
    rule_author_notes_in_prod(slug, &file_name, &raw_lines, channel, &mut findings);
    rule_qa_only_in_prod(slug, &file_name, &raw_lines, channel, &mut findings);
    rule_promotion_warning_in_prod(slug, &file_name, &raw_lines, channel, &mut findings);
    rule_directive_suggest_ui(slug, &file_name, &redacted, &raw_lines, &mut findings);
    rule_directive_suggest_kbd(slug, &file_name, &redacted, &raw_lines, &mut findings);
    rule_branch_syntax(slug, &file_name, &normalized, &mut findings);

    findings
}

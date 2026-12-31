//! End-to-end tutorial composition pipeline (`compose_tutorial`) and Hugo YAML
//! frontmatter serializer (`render_hugo_frontmatter`).
//!
//! Parity port of `scripts/parsers/compose.ts`, `scripts/parsers/author-notes.ts`,
//! `scripts/parsers/blockquote-fence.ts`, `scripts/parsers/code-highlight-lines.ts`,
//! `scripts/parsers/blockquote-notes.ts`, `scripts/parsers/images.ts`,
//! `scripts/parsers/attachment-links.ts`, `scripts/parsers/tutorial-slug-links.ts`,
//! `scripts/parsers/prerequisites-markup.ts`, and `scripts/parsers/render-frontmatter.ts`.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::branches::{build_branch_specs, extract_branch_groups};
use crate::directives::{
    DirectiveOutputFormat, ExpandDirectivesContext, expand_directives, normalize_blockquote_alerts,
};
use crate::frontmatter::{clean_prerequisites, extract_frontmatter, extract_intro};
use crate::md_grammar::{
    FenceTracker, LineKind, classify_lines, mask_inline_code, normalize_line_endings,
};
use crate::models::{Channel, ComposeOptions, ComposedTutorial, ParserError};
use crate::options::{OptionConvertConfig, convert_option_blocks};
use crate::sanitize::strip_dangerous_html;
use crate::steps::{parse_v1_steps, parse_v2_steps};
use crate::variables::{
    detect_auto_placeholders, has_prose_var_token, placeholders_to_variables, validate_variables,
    wrap_placeholders, wrap_tokens,
};

const RAW_BASE_URL: &str = "https://raw.githubusercontent.com";

// ─── Stage 1: Author Notes (`author-notes.ts`) ──────────────────────────────

static AUTHOR_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@([\w.-]+):\s*(.*)$").unwrap());
static MULTI_BLANK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\n{4,}").unwrap());

fn parse_note_attribution(raw: &str) -> (String, String) {
    let (first_line, rest) = match raw.find('\n') {
        Some(idx) => (&raw[..idx], Some(&raw[idx + 1..])),
        None => (raw, None),
    };
    if let Some(caps) = AUTHOR_ATTR_RE.captures(first_line) {
        let author = caps[1].to_string();
        let first_body = caps[2].trim();
        let full = match rest {
            Some(r) if !r.is_empty() => {
                if first_body.is_empty() {
                    r.to_string()
                } else {
                    format!("{first_body}\n{r}")
                }
            }
            _ => first_body.to_string(),
        };
        return (author, full);
    }
    (String::new(), raw.trim().to_string())
}

fn find_inline_note_ranges(masked: &str) -> Vec<(usize, usize)> {
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i + 1 < len {
        if bytes[i] == b'%' && bytes[i + 1] == b'%' {
            let start = i;
            let mut j = i + 2;
            let mut closed = None;
            while j + 1 < len {
                if bytes[j] == b'%' && bytes[j + 1] == b'%' {
                    closed = Some(j + 2);
                    break;
                }
                j += 1;
            }
            if let Some(end) = closed {
                ranges.push((start, end));
                i = end;
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }
    ranges
}

fn strip_author_notes(
    body: &str,
    channel: Channel,
    slug: &str,
    warnings: &mut Vec<String>,
) -> Result<String, ParserError> {
    if !body.contains("%%") {
        return Ok(body.to_string());
    }
    let lines: Vec<&str> = body.split('\n').collect();
    let classes = classify_lines(body);
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let line_num = i + 1;

        if matches!(classes[i].kind, LineKind::Code | LineKind::Html) {
            out.push(line.to_string());
            i += 1;
            continue;
        }

        // Block note: bare `%%`
        if line.trim() == "%%" {
            let open_line = line_num;
            let mut content_lines: Vec<&str> = Vec::new();
            i += 1;
            let mut closed = false;
            while i < lines.len() {
                if matches!(classes[i].kind, LineKind::Code | LineKind::Html) {
                    content_lines.push(lines[i]);
                    i += 1;
                    continue;
                }
                if lines[i].trim() == "%%" {
                    i += 1;
                    closed = true;
                    break;
                }
                content_lines.push(lines[i]);
                i += 1;
            }
            if !closed {
                if channel != Channel::Prod {
                    return Err(ParserError::InvalidDirective(format!(
                        "Unterminated author note at line {open_line} ({slug})"
                    )));
                }
                warnings.push(format!(
                    "[author-notes] unterminated note at line {open_line} in {slug} — stripped to end"
                ));
                out.push(String::new());
                continue;
            }
            if channel == Channel::Prod {
                out.push(String::new());
            } else {
                let raw_body = content_lines.join("\n").trim().to_string();
                let (author, note_body) = parse_note_attribution(&raw_body);
                out.push(format!(
                    r#"<div class="tut-author-note-block" data-author="{author}"><div class="tut-author-note-text">{note_body}</div></div>"#
                ));
            }
            continue;
        }

        // Inline notes: %% ... %%
        let masked = if line.contains("%%") {
            mask_inline_code(line)
        } else {
            line.to_string()
        };
        if masked.contains("%%") {
            let ranges = find_inline_note_ranges(&masked);
            if !ranges.is_empty() {
                let mut rebuilt = String::new();
                let mut cursor = 0usize;
                for (start, end) in ranges {
                    rebuilt.push_str(&line[cursor..start]);
                    if channel != Channel::Prod {
                        let inner = line[start + 2..end - 2].trim();
                        let (author, note_body) = parse_note_attribution(inner);
                        rebuilt.push_str(&format!(
                            r#"<span class="tut-author-note" data-author="{author}"><span class="tut-author-note-text">{note_body}</span></span>"#
                        ));
                    }
                    cursor = end;
                }
                rebuilt.push_str(&line[cursor..]);
                out.push(rebuilt);
                i += 1;
                continue;
            }
            if let Some(open_pos) = masked.find("%%") {
                if channel != Channel::Prod {
                    return Err(ParserError::InvalidDirective(format!(
                        "Unterminated author note at line {line_num} ({slug})"
                    )));
                }
                warnings.push(format!(
                    "[author-notes] unterminated note at line {line_num} in {slug} — stripped to end-of-line"
                ));
                out.push(line[..open_pos].to_string());
                i += 1;
                continue;
            }
        }

        out.push(line.to_string());
        i += 1;
    }

    let mut result = out.join("\n");
    if channel == Channel::Prod {
        result = MULTI_BLANK_RE.replace_all(&result, "\n\n\n").into_owned();
    }
    Ok(result)
}

// ─── Stage 2: Blockquoted Fences (`blockquote-fence.ts`) ────────────────────

static BQ_FENCE_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s*)((?:>\s?)+)(`{3,}|~{3,})(.*)$").unwrap());
static BQ_FENCE_CLOSE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s*)((?:>\s?)+)(`{3,}|~{3,})\s*$").unwrap());
static PLAIN_FENCE_CLOSE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s*)(`{3,}|~{3,})\s*$").unwrap());

fn normalize_blockquoted_fences(md: &str) -> String {
    if !md.contains('>') {
        return md.to_string();
    }
    let lines: Vec<&str> = md.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut i = 0usize;

    while i < lines.len() {
        let Some(open) = BQ_FENCE_OPEN_RE.captures(lines[i]) else {
            out.push(lines[i].to_string());
            i += 1;
            continue;
        };
        let indent = &open[1];
        let marker = &open[2];
        let fence_char = open[3].as_bytes()[0];
        let fence_len = open[3].len();

        let mut close_idx = None;
        let mut close_is_plain = false;
        let mut blank_seen = false;
        for (j, &cand) in lines.iter().enumerate().skip(i + 1) {
            if let Some(bq_close) = BQ_FENCE_CLOSE_RE.captures(cand)
                && bq_close[3].as_bytes()[0] == fence_char
                && bq_close[3].len() >= fence_len
            {
                close_idx = Some(j);
                break;
            }
            if let Some(plain_close) = PLAIN_FENCE_CLOSE_RE.captures(cand)
                && plain_close[2].as_bytes()[0] == fence_char
                && plain_close[2].len() >= fence_len
            {
                if !blank_seen {
                    close_idx = Some(j);
                    close_is_plain = true;
                }
                break;
            }
            if cand.trim().is_empty() {
                blank_seen = true;
            }
        }

        let Some(close) = close_idx else {
            out.push(lines[i].to_string());
            i += 1;
            continue;
        };

        out.push(lines[i].to_string());
        for &line in &lines[i + 1..close] {
            if line.trim_start().starts_with('>') {
                out.push(line.to_string());
            } else {
                let strip = line
                    .bytes()
                    .take(indent.len())
                    .take_while(|&b| b == b' ')
                    .count();
                out.push(format!("{indent}{marker}{}", &line[strip..]));
            }
        }
        if close_is_plain {
            let close_run = &PLAIN_FENCE_CLOSE_RE.captures(lines[close]).unwrap()[2];
            out.push(format!("{indent}{marker}{close_run}"));
        } else {
            out.push(lines[close].to_string());
        }
        i = close + 1;
    }

    out.join("\n")
}

// ─── Stage 3: Highlight Line Fences (`code-highlight-lines.ts`) ─────────────

static HL_FENCE_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s{0,3})(`{3,}|~{3,})(.*)$").unwrap());
static LANG_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\S+?)\[([^\]]*)\]\s*$").unwrap());
static LINE_RANGE_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(?:-\d+)?$").unwrap());

fn rewrite_highlight_line_fences(md: &str) -> String {
    if !md.contains('[') {
        return md.to_string();
    }
    let mut fence = FenceTracker::new();
    let mut out = Vec::new();
    let mut outside_before = true;

    for line in md.split('\n') {
        let in_fence_now = fence.step(line);
        let is_opener = outside_before && in_fence_now;
        outside_before = !fence.is_inside();

        if !is_opener {
            out.push(line.to_string());
            continue;
        }
        let Some(caps) = HL_FENCE_OPEN_RE.captures(line) else {
            out.push(line.to_string());
            continue;
        };
        let indent = &caps[1];
        let delim = &caps[2];
        let trimmed_info = caps[3].trim();
        if trimmed_info.is_empty() || trimmed_info.contains('{') {
            out.push(line.to_string());
            continue;
        }
        let Some(bcaps) = LANG_BRACKET_RE.captures(trimmed_info) else {
            out.push(line.to_string());
            continue;
        };
        let lang = &bcaps[1];
        let tokens: Vec<&str> = bcaps[2]
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() || !tokens.iter().all(|t| LINE_RANGE_TOKEN_RE.is_match(t)) {
            out.push(line.to_string());
            continue;
        }
        out.push(format!(
            "{indent}{delim}{lang} {{hl_lines=\"{}\"}}",
            tokens.join(" ")
        ));
    }

    out.join("\n")
}

// ─── Stage 4: Merge Blockquote Note Dividers (`blockquote-notes.ts`) ────────

static BQ_LINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)>").unwrap());
static BQ_EMPTY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\s*)(?:>\s?)+$").unwrap());
static BQ_HR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\s*)((?:>\s?)+)(-{3,}|_{3,}|\*{3,})\s*$").unwrap());

#[derive(Clone, Copy, PartialEq, Eq)]
enum BqRole {
    Content,
    Empty,
    Hr,
    Blank,
    Other,
}

fn merge_blockquote_note_dividers(md: &str) -> String {
    if !md.contains('>') {
        return md.to_string();
    }
    let lines: Vec<&str> = md.split('\n').collect();
    let mut roles = vec![BqRole::Other; lines.len()];
    let mut in_fence = false;
    let mut fence_char = 0u8;
    let mut fence_len = 0usize;

    for (i, &line) in lines.iter().enumerate() {
        if in_fence {
            roles[i] = BqRole::Content;
            if let Some(c) = BQ_FENCE_CLOSE_RE.captures(line)
                && c[3].as_bytes()[0] == fence_char
                && c[3].len() >= fence_len
            {
                in_fence = false;
            }
            continue;
        }
        if let Some(o) = BQ_FENCE_OPEN_RE.captures(line) {
            in_fence = true;
            fence_char = o[3].as_bytes()[0];
            fence_len = o[3].len();
            roles[i] = BqRole::Content;
            continue;
        }
        roles[i] = if line.trim().is_empty() {
            BqRole::Blank
        } else if !BQ_LINE_RE.is_match(line) {
            BqRole::Other
        } else if BQ_EMPTY_RE.is_match(line) {
            BqRole::Empty
        } else if BQ_HR_RE.is_match(line) {
            BqRole::Hr
        } else {
            BqRole::Content
        };
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut buffer: Vec<&str> = Vec::new();
    let mut hr_seen = false;
    let mut last_content = false;
    let mut last_indent = "";

    for (i, &role) in roles.iter().enumerate() {
        match role {
            BqRole::Content => {
                if last_content && hr_seen {
                    out.push(format!("{last_indent}>"));
                } else {
                    for b in &buffer {
                        out.push((*b).to_string());
                    }
                }
                buffer.clear();
                hr_seen = false;
                out.push(lines[i].to_string());
                last_content = true;
                last_indent = BQ_LINE_RE
                    .captures(lines[i])
                    .and_then(|c| c.get(1))
                    .map_or("", |m| m.as_str());
            }
            BqRole::Other => {
                for b in &buffer {
                    out.push((*b).to_string());
                }
                buffer.clear();
                hr_seen = false;
                out.push(lines[i].to_string());
                last_content = false;
            }
            BqRole::Blank | BqRole::Empty | BqRole::Hr => {
                if role == BqRole::Hr {
                    hr_seen = true;
                }
                buffer.push(lines[i]);
            }
        }
    }
    for b in buffer {
        out.push(b.to_string());
    }

    out.join("\n")
}

// ─── Stage 5: Images, Attachments, Bare Tutorial Slug Links ─────────────────

static MD_IMAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"!\[([^\]]*)\]\(([^)]+)\)").unwrap());
static INLINE_IMG_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)(!\[[^\]]*\]\([^)]+\))[ \t]*(\{[^}\n]*\})[ \t]*$").unwrap()
});
static IMG_DIRECTIVE_COMMENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"<!--\s*(?:border|size:\s*\d+px)(?:\s*;?\s*(?:border|size:\s*\d+px))*\s*-->\s*(!\[)",
    )
    .unwrap()
});
static MD_LINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(\[[^\]]*\]\()([^)\s]+)((?:\s+"[^"]*")?\))"#).unwrap());
static BARE_SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap());
static TABLE_BLOCK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<table[\s\S]*?</table>").unwrap());

const ATTACHMENT_EXTS: &[&str] = &[
    "abap",
    "csv",
    "har",
    "html",
    "jar",
    "json",
    "md",
    "pdf",
    "properties",
    "sql",
    "txt",
    "war",
    "xml",
    "yaml",
    "yml",
    "zargo",
    "zip",
];

fn normalize_repo_path(repo_name: &str) -> String {
    if repo_name.contains('/') {
        repo_name.to_string()
    } else {
        format!("sap-tutorials/{repo_name}")
    }
}

fn resolve_image_urls(content: &str, repo: Option<&str>, branch: &str, slug: &str) -> String {
    let mut result = content.to_string();
    if let Some(repo_name) = repo.filter(|r| !r.is_empty()) {
        let repo_path = normalize_repo_path(repo_name);
        let base = format!("{RAW_BASE_URL}/{repo_path}/{branch}/tutorials/{slug}");
        result = MD_IMAGE_RE
            .replace_all(&result, |caps: &regex::Captures<'_>| {
                let whole = &caps[0];
                let alt = &caps[1];
                let path = &caps[2];
                if path.starts_with("http://")
                    || path.starts_with("https://")
                    || path.starts_with("data:")
                    || path.contains("../")
                {
                    return whole.to_string();
                }
                let clean = path
                    .strip_prefix("./")
                    .or_else(|| path.strip_prefix('/'))
                    .unwrap_or(path);
                format!("![{alt}]({base}/{clean})")
            })
            .into_owned();
    }
    result = INLINE_IMG_ATTR_RE
        .replace_all(&result, "$1$2\n$1$3")
        .into_owned();
    IMG_DIRECTIVE_COMMENT_RE
        .replace_all(&result, "$1")
        .into_owned()
}

fn is_attachment_path(path: &str) -> bool {
    let trimmed = path.trim();
    let Some(dot) = trimmed.rfind('.') else {
        return false;
    };
    let ext = trimmed[dot + 1..].to_ascii_lowercase();
    ATTACHMENT_EXTS.binary_search(&ext.as_str()).is_ok()
}

fn rewrite_non_image_links<F>(content: &str, mut transform: F) -> String
where
    F: FnMut(&str) -> Option<String>,
{
    let mut fence = FenceTracker::new();
    let mut out_lines = Vec::new();

    for line in content.split('\n') {
        if fence.step(line) || !line.contains("](") {
            out_lines.push(line.to_string());
            continue;
        }
        let bytes = line.as_bytes();
        let mut rebuilt = String::with_capacity(line.len());
        let mut cursor = 0usize;
        for caps in MD_LINK_RE.captures_iter(line) {
            let full = caps.get(0).unwrap();
            // Skip markdown images `![alt](url)` (manual negative lookbehind `(?<!\!)`)
            if full.start() > 0 && bytes[full.start() - 1] == b'!' {
                continue;
            }
            let open = &caps[1];
            let dest = &caps[2];
            let tail = &caps[3];
            if let Some(new_dest) = transform(dest) {
                rebuilt.push_str(&line[cursor..full.start()]);
                rebuilt.push_str(open);
                rebuilt.push_str(&new_dest);
                rebuilt.push_str(tail);
                cursor = full.end();
            }
        }
        rebuilt.push_str(&line[cursor..]);
        out_lines.push(rebuilt);
    }

    out_lines.join("\n")
}

fn resolve_attachment_links(content: &str, repo: Option<&str>, branch: &str, slug: &str) -> String {
    let Some(repo_name) = repo.filter(|r| !r.is_empty()) else {
        return content.to_string();
    };
    let repo_path = normalize_repo_path(repo_name);
    let base = format!("{RAW_BASE_URL}/{repo_path}/{branch}/tutorials/{slug}");
    rewrite_non_image_links(content, |dest| {
        let lower = dest.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("mailto:")
            || dest.starts_with('#')
            || dest.starts_with('/')
            || dest.contains("../")
            || !is_attachment_path(dest)
        {
            return None;
        }
        let clean = dest
            .strip_prefix("./")
            .or_else(|| dest.strip_prefix('/'))
            .unwrap_or(dest);
        Some(format!("{base}/{clean}"))
    })
}

fn resolve_tutorial_slug_links(content: &str) -> String {
    rewrite_non_image_links(content, |dest| {
        if BARE_SLUG_RE.is_match(dest.trim()) {
            Some(format!("/tutorials/{}", dest.trim()))
        } else {
            None
        }
    })
}

fn prep_prerequisites_markup(prereq: &str, repo: Option<&str>, branch: &str, slug: &str) -> String {
    if prereq.is_empty() {
        return String::new();
    }
    let resolved = resolve_image_urls(prereq, repo, branch, slug);
    let with_table_imgs = TABLE_BLOCK_RE
        .replace_all(&resolved, |caps: &regex::Captures<'_>| {
            MD_IMAGE_RE
                .replace_all(&caps[0], |ic: &regex::Captures<'_>| {
                    let alt = &ic[1];
                    let url = &ic[2];
                    let esc_alt = crate::variables::escape_html(alt);
                    let label = if alt.is_empty() {
                        "View larger image".to_string()
                    } else {
                        format!("View larger image: {esc_alt}")
                    };
                    format!(
                        r#"<img src="{url}" alt="{esc_alt}" loading="lazy" data-zoomable="true" aria-label="{label}">"#
                    )
                })
                .into_owned()
        })
        .into_owned();

    // Ensure a blank line after `</table>` when immediately followed by a non-blank line.
    let lines: Vec<&str> = with_table_imgs.split('\n').collect();
    let mut out = Vec::with_capacity(lines.len());
    for i in 0..lines.len() {
        out.push(lines[i]);
        if lines[i]
            .trim_end()
            .to_ascii_lowercase()
            .ends_with("</table>")
            && i + 1 < lines.len()
            && !lines[i + 1].trim().is_empty()
        {
            out.push("");
        }
    }
    out.join("\n")
}

// ─── Main Composition Pipeline (`compose.ts`) ───────────────────────────────

/// Compose a raw tutorial markdown file (and optional companion `rules.vr`) into a
/// fully parsed, validated, directive-expanded, sanitized [`ComposedTutorial`].
pub fn compose_tutorial(
    markdown: &str,
    rules_vr: Option<&str>,
    opts: &ComposeOptions,
) -> Result<ComposedTutorial, ParserError> {
    let mut warnings: Vec<String> = Vec::new();
    let branch_name = opts.branch.as_deref().unwrap_or("main");

    // 1. Normalize line endings (CRLF / CR -> LF)
    let normalized = normalize_line_endings(markdown);

    // 2. Strip or render `%% ... %%` author notes
    let stripped_notes = strip_author_notes(&normalized, opts.channel, &opts.slug, &mut warnings)?;

    // 3. Extract frontmatter + You will learn + Prerequisites
    let mut extracted = extract_frontmatter(&stripped_notes)?;
    warnings.extend(extracted.warnings);

    let is_v2 = extracted.frontmatter.parser.as_deref() == Some("v2");
    let parser_version = if is_v2 { "v2" } else { "v1" }.to_string();

    // 4. Validate declared variables (and reject undeclared {{var:...}} references)
    let mut tutorial_variables =
        if !extracted.frontmatter.variables.is_empty() || has_prose_var_token(&extracted.body) {
            validate_variables(&extracted.frontmatter.variables, &extracted.body)?
        } else {
            Vec::new()
        };

    // 5. Blockquoted fences -> Highlight line fences -> Blockquote note dividers -> Alerts
    let healed = normalize_blockquoted_fences(&extracted.body);
    let highlighted = rewrite_highlight_line_fences(&healed);
    let merged = merge_blockquote_note_dividers(&highlighted);
    let alerts_checked = normalize_blockquote_alerts(&merged, &opts.slug)?;

    // 6. Resolve images, attachment links, and bare tutorial slug links
    let mut processed = resolve_image_urls(
        &alerts_checked,
        opts.repo_name.as_deref(),
        branch_name,
        &opts.slug,
    );
    processed = resolve_attachment_links(
        &processed,
        opts.repo_name.as_deref(),
        branch_name,
        &opts.slug,
    );
    processed = resolve_tutorial_slug_links(&processed);

    // 7. Wrap {{var:NAME}} tokens
    if !tutorial_variables.is_empty() {
        processed = wrap_tokens(&processed, &tutorial_variables);
    }

    // 8. Wrap placeholder tokens (placeholders: "auto" or explicit array)
    let placeholder_defs = if extracted.frontmatter.placeholders_auto {
        detect_auto_placeholders(&processed)
    } else {
        extracted.explicit_placeholders
    };
    if !placeholder_defs.is_empty() {
        processed = wrap_placeholders(&processed, &placeholder_defs);
        let existing_names: HashSet<String> =
            tutorial_variables.iter().map(|v| v.name.clone()).collect();
        for synth in placeholders_to_variables(&placeholder_defs) {
            if !existing_names.contains(&synth.name) {
                tutorial_variables.push(synth);
            }
        }
    }
    extracted.frontmatter.variables = tutorial_variables;

    // 9. Expand CommonMark-style directives to Hugo shortcodes
    let directive_ctx = ExpandDirectivesContext {
        slug: opts.slug.clone(),
        channel: opts.channel,
        repo: opts.repo_name.clone(),
        branch: opts.branch.clone(),
        output_format: DirectiveOutputFormat::Shortcode,
    };
    let (expanded_body, dir_warnings) = expand_directives(&processed, &directive_ctx)?;
    for w in dir_warnings {
        warnings.push(w.message);
    }
    processed = expanded_body;

    // 10. Expand directives (HTML format) + resolve links/images in Prerequisites & You will learn
    let html_dir_ctx = ExpandDirectivesContext {
        output_format: DirectiveOutputFormat::Html,
        ..directive_ctx
    };

    let resolved_prerequisites = if let Some(raw_prereq) = extracted.prerequisites {
        let (exp_p, _) = expand_directives(&raw_prereq, &html_dir_ctx)?;
        let prepped =
            prep_prerequisites_markup(&exp_p, opts.repo_name.as_deref(), branch_name, &opts.slug);
        let linked = resolve_tutorial_slug_links(&prepped);
        let cleaned = clean_prerequisites(&linked);
        let sanitized = strip_dangerous_html(&cleaned, opts.allow_preview_data_urls);
        if sanitized.is_empty() {
            None
        } else {
            Some(sanitized)
        }
    } else {
        None
    };

    let mut resolved_ywl = Vec::with_capacity(extracted.you_will_learn.len());
    for item in extracted.you_will_learn {
        let (exp_i, _) = expand_directives(&item, &html_dir_ctx)?;
        let img_i = resolve_image_urls(&exp_i, opts.repo_name.as_deref(), branch_name, &opts.slug);
        let link_i = resolve_tutorial_slug_links(&img_i);
        resolved_ywl.push(link_i);
    }

    // 11. Convert [OPTION BEGIN ...] ... [OPTION END] groups
    let opt_cfg = OptionConvertConfig {
        os_overrides: extracted.os_overrides,
        sync_tabs: extracted.frontmatter.sync_tabs.clone(),
        sync_overrides: extracted.sync_overrides,
        sync_groups: extracted.sync_groups,
    };
    let opt_res = convert_option_blocks(&processed, &opt_cfg)?;
    let has_os_options = opt_res.has_os_options;
    let os_list = opt_res.os_list;
    warnings.extend(opt_res.warnings);
    processed = opt_res.content;

    // 12. Extract [BRANCH_BEGIN]...[BRANCH_END] groups (v2 only) BEFORE step splitting
    let (step_source, branch_groups) = if is_v2 {
        let br = extract_branch_groups(&processed, &opts.slug)?;
        (br.rewritten_body, br.branch_groups)
    } else {
        (processed.clone(), Vec::new())
    };

    // 13. Split steps (v2 or v1)
    let (mut steps, step_time_seconds) = if is_v2 {
        let v2 = parse_v2_steps(&step_source)?;
        warnings.extend(v2.warnings);
        (v2.steps, v2.step_time_seconds)
    } else {
        let v1_steps = parse_v1_steps(&processed);
        let zeros = vec![0u32; v1_steps.len()];
        (v1_steps, zeros)
    };

    // 14. Derive total tutorial time from step times (or warn on >25% mismatch)
    let total_secs: u64 = step_time_seconds.iter().map(|&s| u64::from(s)).sum();
    if total_secs > 0 {
        let derived = ((total_secs as f64 / 60.0).round() as i32).max(1);
        match extracted.frontmatter.time {
            Some(declared) if declared > 0 => {
                let diff_ratio = (f64::from((declared - derived).abs())) / f64::from(declared);
                if diff_ratio > 0.25 {
                    warnings.push(format!(
                        "step-attr/time-mismatch: frontmatter time ({declared}m) differs from the sum of step times ({derived}m) by more than 25%"
                    ));
                }
            }
            _ => {
                extracted.frontmatter.time = Some(derived);
            }
        }
    }

    // 15. Extract intro (before first step) and sanitize intro + step bodies
    let raw_intro = extract_intro(if is_v2 { &step_source } else { &processed }, is_v2);
    let intro = strip_dangerous_html(&raw_intro, opts.allow_preview_data_urls);

    for step in &mut steps {
        step.content = strip_dangerous_html(&step.content, opts.allow_preview_data_urls);
    }

    // 16. Merge extracted branch groups onto their parent steps and sanitize branch sub-steps
    for mut group in branch_groups.clone() {
        for branch in &mut group.branches {
            for sub in &mut branch.steps {
                sub.content = strip_dangerous_html(&sub.content, opts.allow_preview_data_urls);
            }
        }
        if let Some(parent) = steps
            .iter_mut()
            .find(|s| s.number == group.parent_step_number)
        {
            parent.branch_group = Some(group.group_key);
            parent.branch_point_id = Some(group.id);
            parent.branches = group.branches;
        } else {
            warnings.push(format!(
                "[branch-parse] {}: branch group {} references missing parent step {}",
                opts.slug, group.id, group.parent_step_number
            ));
        }
    }

    let branch_specs = build_branch_specs(&branch_groups, &steps);

    // 17. Optional companion rules.vr parsing via tutorials-rules-vr
    let parsed_rules_vr = rules_vr
        .filter(|s| !s.trim().is_empty())
        .map(tutorials_rules_vr::parse_rules_vr);

    Ok(ComposedTutorial {
        slug: opts.slug.clone(),
        parser_version,
        frontmatter: extracted.frontmatter,
        intro,
        you_will_learn: resolved_ywl,
        prerequisites: resolved_prerequisites,
        steps,
        has_os_options,
        os_list,
        branch_specs,
        warnings,
        rules_vr: parsed_rules_vr,
    })
}

// ─── Hugo YAML Frontmatter Serializer ───────────────────────────────────────

/// Quote a YAML scalar string safely so Hugo/Goldmark never misparses booleans,
/// numbers, colons, quotes, or multi-line strings.
fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render clean, Hugo-compatible YAML frontmatter (`---\n...\n---\n`) for a [`ComposedTutorial`].
#[must_use]
pub fn render_hugo_frontmatter(composed: &ComposedTutorial) -> String {
    let fm = &composed.frontmatter;
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str("type: tutorials\n");
    out.push_str(&format!("slug: {}\n", yaml_quote(&composed.slug)));
    out.push_str(&format!("title: {}\n", yaml_quote(&fm.title)));
    out.push_str(&format!("description: {}\n", yaml_quote(&fm.description)));
    if let Some(t) = fm.time {
        out.push_str(&format!("time: {t}\n"));
    }
    out.push_str(&format!("level: {}\n", yaml_quote(&fm.level)));
    out.push_str(&format!(
        "parser: {}\n",
        yaml_quote(&composed.parser_version)
    ));

    // tags
    if fm.tags.is_empty() {
        out.push_str("tags: []\n");
    } else {
        out.push_str("tags:\n");
        for tag in &fm.tags {
            let clean = tag.replace('\\', "");
            out.push_str(&format!("  - {}\n", yaml_quote(&clean)));
        }
    }

    if let Some(ref pt) = fm.primary_tag {
        let clean = pt.replace('\\', "");
        out.push_str(&format!("primaryTag: {}\n", yaml_quote(&clean)));
    }
    if let Some(ref author) = fm.author_name {
        out.push_str(&format!("author: {}\n", yaml_quote(author)));
    }
    if let Some(ref profile) = fm.author_profile {
        out.push_str(&format!("authorProfile: {}\n", yaml_quote(profile)));
    }

    out.push_str(&format!("stepCount: {}\n", composed.steps.len()));
    out.push_str("aliases:\n");
    out.push_str(&format!(
        "  - {}\n",
        yaml_quote(&format!("/tutorials/{}.html", composed.slug))
    ));

    // youWillLearn
    if composed.you_will_learn.is_empty() {
        out.push_str("youWillLearn: []\n");
    } else {
        out.push_str("youWillLearn:\n");
        for item in &composed.you_will_learn {
            out.push_str(&format!("  - {}\n", yaml_quote(item)));
        }
    }

    // prerequisites
    out.push_str(&format!(
        "prerequisites: {}\n",
        yaml_quote(composed.prerequisites.as_deref().unwrap_or(""))
    ));

    // optionalSteps
    let opt_steps: Vec<usize> = composed
        .steps
        .iter()
        .filter(|s| s.optional)
        .map(|s| s.number)
        .collect();
    if !opt_steps.is_empty() {
        out.push_str("optionalSteps:\n");
        for n in opt_steps {
            out.push_str(&format!("  - {n}\n"));
        }
    }

    // variables
    if !fm.variables.is_empty() {
        out.push_str("variables:\n");
        for v in &fm.variables {
            out.push_str(&format!("  - name: {}\n", yaml_quote(&v.name)));
            out.push_str(&format!("    type: {}\n", yaml_quote(&v.var_type)));
            if let Some(ref lbl) = v.label {
                out.push_str(&format!("    label: {}\n", yaml_quote(lbl)));
            }
            out.push_str(&format!("    display: {}\n", v.display));
            if let Some(ref val) = v.value {
                out.push_str(&format!("    value: {}\n", yaml_quote(val)));
            }
            if let Some(ref ph) = v.placeholder {
                out.push_str(&format!("    placeholder: {}\n", yaml_quote(ph)));
            }
            if let Some(ml) = v.max_length {
                out.push_str(&format!("    maxLength: {ml}\n"));
            }
            if let Some(req) = v.required {
                out.push_str(&format!("    required: {req}\n"));
            }
            if let Some(ref def) = v.default {
                out.push_str("    default:\n");
                out.push_str(&format!("      from: {}\n", yaml_quote(&def.from)));
                if let Some(ref pat) = def.pattern {
                    out.push_str(&format!("      pattern: {}\n", yaml_quote(pat)));
                }
            }
        }
    }

    // testedWith
    if !fm.tested_with.is_empty() {
        out.push_str("testedWith:\n");
        for (k, v) in &fm.tested_with {
            out.push_str(&format!("  {}: {}\n", yaml_quote(k), yaml_quote(v)));
        }
    }

    // requires
    if !fm.requires.is_empty() {
        out.push_str("requires:\n");
        for r in &fm.requires {
            out.push_str(&format!("  - {}\n", yaml_quote(r)));
        }
    }

    // communityThreadUrl
    if let Some(ref url) = fm.community_thread_url {
        out.push_str(&format!("communityThreadUrl: {}\n", yaml_quote(url)));
    }

    // steps summary
    if composed.steps.is_empty() {
        out.push_str("steps: []\n");
    } else {
        out.push_str("steps:\n");
        for s in &composed.steps {
            out.push_str(&format!("  - number: {}\n", s.number));
            out.push_str(&format!("    title: {}\n", yaml_quote(&s.title)));
            if let Some(tm) = s.time_minutes {
                out.push_str(&format!("    timeMinutes: {tm}\n"));
            }
            if s.optional {
                out.push_str("    optional: true\n");
            }
            if let Some(ref bg) = s.branch_group {
                out.push_str(&format!("    branchGroup: {}\n", yaml_quote(bg)));
            }
            if let Some(ref bp) = s.branch_point_id {
                out.push_str(&format!("    branchPointId: {}\n", yaml_quote(bp)));
            }
            if let Some(ref si) = s.skip_if {
                out.push_str(&format!("    skipIf: {}\n", yaml_quote(si)));
            }
            if let Some(ref sl) = s.skip_label {
                out.push_str(&format!("    skipLabel: {}\n", yaml_quote(sl)));
            }
            if let Some(ref sr) = s.skip_reason {
                out.push_str(&format!("    skipReason: {}\n", yaml_quote(sr)));
            }
        }
    }

    out.push_str("---\n");
    out
}

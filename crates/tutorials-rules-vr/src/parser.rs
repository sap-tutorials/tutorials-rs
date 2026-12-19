//! Pure-Rust parser for SAP Developers `rules.vr` files.
//!
//! Matches `packages/core/rules-vr-ops.js` semantics for `[VALIDATE_n]`, `[CODECHECK_n]`,
//! `[GRADING_CONTEXT]`, and `# @ims-stage: <rev>`.

use crate::fingerprint::compute_validation_fingerprint;
use crate::models::{
    McqOption, ParsedCodeCheckBlock, ParsedRulesVr, ParsedValidationBlock, STORED_SENTINEL,
};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Maximum number of unique relative files retained per `[CODECHECK_n]` block.
pub const MAX_CODECHECK_FILES: usize = 5;

pub(crate) static RE_STAGE_REV_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^#\s*@ims-stage:\s*([a-f0-9]{8,64})\s*$").unwrap());

pub(crate) static RE_VALIDATE_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[VALIDATE_(\d+)\]\s*$").unwrap());

pub(crate) static RE_VALIDATE_END_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[VALIDATE_END_\d+\]\s*$").unwrap());

pub(crate) static RE_CODECHECK_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[CODECHECK_(\d+)\]\s*$").unwrap());

pub(crate) static RE_CODECHECK_END_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[CODECHECK_END_\d+\]\s*$").unwrap());

pub(crate) static RE_GRADING_CONTEXT_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[GRADING_CONTEXT\]\s*$").unwrap());

pub(crate) static RE_GRADING_CONTEXT_END_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[GRADING_CONTEXT_END\]\s*$").unwrap());

pub(crate) static RE_ANY_TOP_MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\[(VALIDATE_\d+|VALIDATE_END_\d+|AUTOAUTHOR_[^\]]+|GRADING_CONTEXT|GRADING_CONTEXT_END|CODECHECK_\d+|CODECHECK_END_\d+|ASSERT_\d+|CHALLENGE_[^\]]+)\]\s*$",
    )
    .unwrap()
});

pub(crate) static RE_MCQ_CORRECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\[\s*x\s*\]\s*(.+)$").unwrap());

pub(crate) static RE_MCQ_INCORRECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[\s*\]\s*(.+)$").unwrap());

pub(crate) static RE_MCQ_ANY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\[\s*[x ]?\s*\]\s*(.+)$").unwrap());

static RE_FILE_OPT_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(.*?)\s*\(\s*(optional|required)\s*\)\s*$").unwrap());

/// Normalize line endings (`\r\n` and `\r` → `\n`).
pub(crate) fn normalize_newlines(content: &str) -> String {
    content.replace("\r\n", "\n").replace('\r', "\n")
}

/// Extract the `# @ims-stage: <rev>` token from a `rules.vr` file, if present.
#[must_use]
pub fn extract_stage_rev(content: &str) -> Option<String> {
    if content.is_empty() {
        return None;
    }
    RE_STAGE_REV_LINE
        .captures(content)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_ascii_lowercase())
}

/// Check whether a rule type is one of the MCQ rule types.
#[must_use]
pub(crate) fn is_mcq_rule_type(rule_type: &str) -> bool {
    matches!(rule_type, "single-choice" | "multiple-choice")
}

/// Check whether a rule type automatically implies AI grading (`regex`, `regex-begins-with`).
#[must_use]
pub(crate) fn is_regex_rule_type(rule_type: &str) -> bool {
    matches!(rule_type, "regex" | "regex-begins-with")
}

/// Format the canonical `questionId` for step `step_number` and 0-based `ordinal`.
///
/// Exact parity with `rules-vr-ops.js:406` and `scripts/parsers/rules.ts:416`:
/// - first question (`ordinal == 0`): `validate-<n>`
/// - subsequent questions (`ordinal >= 1`): `validate-<n>-<ordinal>`
#[must_use]
pub(crate) fn make_question_id(step_number: i32, ordinal: usize) -> String {
    if ordinal == 0 {
        format!("validate-{step_number}")
    } else {
        format!("validate-{step_number}-{ordinal}")
    }
}

/// Normalize and filter relative `[CODECHECK_n]` file paths.
///
/// Rejects:
/// - empty paths
/// - NUL bytes (`\0`)
/// - absolute paths starting with `/` or `\`
/// - Windows drive prefixes (`C:`, `c:\...`, etc.)
/// - `..` path traversal segments
///
/// Deduplicates case-insensitively (preserving first-seen casing) and caps at
/// [`MAX_CODECHECK_FILES`] (5) unique files.
#[must_use]
pub fn normalize_codecheck_files(raw_files: &[&str]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();

    for raw in raw_files {
        if raw.contains('\0') {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Reject leading slash/backslash before normalization.
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            continue;
        }
        // Reject Windows drive prefixes like `C:...` or `c:...`.
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            continue;
        }

        let replaced = trimmed.replace('\\', "/");
        let mut normalized = replaced.as_str();
        while let Some(rest) = normalized.strip_prefix("./") {
            normalized = rest;
        }
        if normalized.is_empty() || normalized.starts_with('/') {
            continue;
        }
        if normalized.split('/').any(|seg| seg == "..") {
            continue;
        }

        let lower = normalized.to_lowercase();
        if seen.insert(lower) {
            out.push(normalized.to_owned());
            if out.len() >= MAX_CODECHECK_FILES {
                break;
            }
        }
    }

    out
}

/// Parse a `###Name` section header line into `(section_name, inline_value_after_colon)`.
pub(crate) fn parse_section_header(line: &str) -> Option<(&str, Option<&str>)> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("###")?;
    if let Some((before_colon, after_colon)) = rest.split_once(':') {
        let name = before_colon.trim();
        if name.is_empty() {
            return None;
        }
        let inline = after_colon.trim();
        let inline_opt = if inline.is_empty() {
            None
        } else {
            Some(inline)
        };
        return Some((name, inline_opt));
    }

    // Header without colon: take the leading ASCII identifier (`###ReferenceSolution (optional)`).
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        .count();
    if name_len == 0 {
        return None;
    }
    Some((&rest[..name_len], None))
}

/// Extract sections from a block's inner lines.
///
/// Supports both multiline (`###Grading\nai-judged`) and inline (`###Grading: ai-judged`).
/// When a section appears more than once, the first occurrence wins (matching JS `String.match`).
pub(crate) fn extract_sections(lines: &[String]) -> HashMap<String, String> {
    let mut sections: HashMap<String, String> = HashMap::new();
    let mut current_name: Option<String> = None;
    let mut current_lines: Vec<String> = Vec::new();

    let flush = |sections: &mut HashMap<String, String>,
                 name: &mut Option<String>,
                 buf: &mut Vec<String>| {
        if let Some(sec_name) = name.take() {
            sections
                .entry(sec_name)
                .or_insert_with(|| buf.join("\n").trim().to_owned());
            buf.clear();
        }
    };

    for line in lines {
        if let Some((name, inline)) = parse_section_header(line) {
            flush(&mut sections, &mut current_name, &mut current_lines);
            current_name = Some(name.to_owned());
            if let Some(val) = inline {
                current_lines.push(val.to_owned());
            }
        } else if current_name.is_some() {
            current_lines.push(line.clone());
        }
    }
    flush(&mut sections, &mut current_name, &mut current_lines);
    sections
}

/// Parse a single `[VALIDATE_n]` block's inner lines into a [`ParsedValidationBlock`].
pub(crate) fn parse_validate_block(
    lines: &[String],
    step_number: i32,
    ordinal: usize,
) -> Option<ParsedValidationBlock> {
    let sections = extract_sections(lines);
    let question_text = sections.get("Question")?.clone();
    let match_content = sections.get("Match")?.clone();

    let question_id = make_question_id(step_number, ordinal);
    let rule_type = sections
        .get("Rule")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let grading = sections
        .get("Grading")
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let is_ai_spec = grading.as_deref() == Some("ai-judged") || is_regex_rule_type(&rule_type);

    let (options, match_text, has_sentinel) = if is_mcq_rule_type(&rule_type) {
        let mut opts = Vec::new();
        let mut saw_sentinel = false;
        for line in match_content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == STORED_SENTINEL {
                saw_sentinel = true;
                continue;
            }
            if let Some(caps) = RE_MCQ_CORRECT.captures(trimmed) {
                opts.push(McqOption {
                    label: caps[1].trim().to_owned(),
                    is_correct: true,
                });
            } else if let Some(caps) = RE_MCQ_INCORRECT.captures(trimmed) {
                opts.push(McqOption {
                    label: caps[1].trim().to_owned(),
                    is_correct: false,
                });
            }
        }
        (opts, None, saw_sentinel)
    } else {
        let trimmed = match_content.trim();
        if trimmed == STORED_SENTINEL {
            (Vec::new(), None, true)
        } else if trimmed.is_empty() {
            (Vec::new(), None, false)
        } else {
            (Vec::new(), Some(trimmed.to_owned()), false)
        }
    };

    let fingerprint = compute_validation_fingerprint(&rule_type, &question_text, &options);

    Some(ParsedValidationBlock {
        step_number,
        question_id,
        rule_type,
        question_text,
        options,
        match_text,
        grading,
        is_ai_spec,
        has_sentinel,
        fingerprint,
    })
}

/// Clean raw `###Files` lines (stripping bullets and `(optional)`/`(required)`/`?` markers)
/// and normalize them through [`normalize_codecheck_files`].
fn parse_codecheck_files_section(raw_files: &str) -> Vec<String> {
    let mut cleaned_paths: Vec<String> = Vec::new();
    for line in raw_files.lines() {
        let cleaned = line
            .trim()
            .strip_prefix('-')
            .or_else(|| line.trim().strip_prefix('*'))
            .map_or_else(|| line.trim(), str::trim);
        if cleaned.is_empty() {
            continue;
        }
        let path_part = if let Some(caps) = RE_FILE_OPT_SUFFIX.captures(cleaned) {
            caps[1].trim().to_owned()
        } else if let Some(stripped) = cleaned.strip_suffix('?') {
            stripped.trim().to_owned()
        } else {
            cleaned.to_owned()
        };
        cleaned_paths.push(path_part);
    }
    let refs: Vec<&str> = cleaned_paths.iter().map(String::as_str).collect();
    normalize_codecheck_files(&refs)
}

fn parse_bool_flag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "1" | "enabled"
    )
}

/// Parse a single `[CODECHECK_n]` block's inner lines into a [`ParsedCodeCheckBlock`].
pub(crate) fn parse_codecheck_block(
    lines: &[String],
    step_number: i32,
) -> Option<ParsedCodeCheckBlock> {
    let sections = extract_sections(lines);
    let goal = sections
        .get("Goal")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())?;

    let language = sections
        .get("Language")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let hints = sections
        .get("Hints")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let files = sections
        .get("Files")
        .map(|s| parse_codecheck_files_section(s))
        .unwrap_or_default();

    let allow_upload = if !files.is_empty() {
        true
    } else {
        sections
            .get("AllowUpload")
            .or_else(|| sections.get("AllowFileUpload"))
            .or_else(|| sections.get("FileUpload"))
            .is_some_and(|s| parse_bool_flag(s))
    };

    let (reference_solution, has_sentinel) = match sections.get("ReferenceSolution") {
        Some(raw_ref) => {
            let trimmed = raw_ref.trim();
            if trimmed == STORED_SENTINEL {
                (None, true)
            } else if trimmed.is_empty() {
                (None, false)
            } else {
                (Some(trimmed.to_owned()), false)
            }
        }
        None => (None, false),
    };

    Some(ParsedCodeCheckBlock {
        step_number,
        goal,
        language,
        hints,
        files,
        allow_upload,
        reference_solution,
        has_sentinel,
    })
}

/// Parse a `rules.vr` document into structured validation blocks, code-check blocks,
/// optional `[GRADING_CONTEXT]`, and optional `# @ims-stage: <rev>` header.
#[must_use]
pub fn parse_rules_vr(content: &str) -> ParsedRulesVr {
    let normalized = normalize_newlines(content);
    let stage_revision = extract_stage_rev(&normalized);

    let mut validations: Vec<ParsedValidationBlock> = Vec::new();
    let mut code_checks: Vec<ParsedCodeCheckBlock> = Vec::new();
    let mut grading_context: Option<String> = None;

    let mut ordinal_by_step: HashMap<i32, usize> = HashMap::new();
    let mut current_validate_step: Option<i32> = None;
    let mut current_codecheck_step: Option<i32> = None;
    let mut capturing_grading_context = false;
    let mut block_lines: Vec<String> = Vec::new();
    let mut grading_context_lines: Vec<String> = Vec::new();

    let flush_validate = |current_step: &mut Option<i32>,
                          buf: &mut Vec<String>,
                          ordinals: &mut HashMap<i32, usize>,
                          out: &mut Vec<ParsedValidationBlock>| {
        if let Some(step) = current_step.take() {
            let ord = *ordinals.get(&step).unwrap_or(&0);
            ordinals.insert(step, ord + 1);
            if let Some(parsed) = parse_validate_block(buf, step, ord) {
                out.push(parsed);
            }
            buf.clear();
        }
    };

    let flush_codecheck = |current_step: &mut Option<i32>,
                           buf: &mut Vec<String>,
                           out: &mut Vec<ParsedCodeCheckBlock>| {
        if let Some(step) = current_step.take() {
            if let Some(parsed) = parse_codecheck_block(buf, step) {
                out.push(parsed);
            }
            buf.clear();
        }
    };

    let flush_grading_context =
        |capturing: &mut bool, buf: &mut Vec<String>, out: &mut Option<String>| {
            if *capturing {
                let joined = buf.join("\n").trim().to_owned();
                if !joined.is_empty() {
                    *out = Some(joined);
                }
                buf.clear();
                *capturing = false;
            }
        };

    for line in normalized.split('\n') {
        if let Some(caps) = RE_VALIDATE_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut code_checks,
            );
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut grading_context,
            );
            if current_validate_step.is_none() {
                current_validate_step = Some(step_num);
                block_lines.clear();
            } else if current_validate_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                // Closing `[VALIDATE_n]` marker for the current block.
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut validations,
                );
            } else {
                // Consecutive unclosed `[VALIDATE_m]` followed by `[VALIDATE_n]`.
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut validations,
                );
                current_validate_step = Some(step_num);
                block_lines.clear();
            }
            continue;
        }

        if let Some(caps) = RE_CODECHECK_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut validations,
            );
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut grading_context,
            );
            if current_codecheck_step.is_none() {
                current_codecheck_step = Some(step_num);
                block_lines.clear();
            } else if current_codecheck_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut code_checks,
                );
            } else {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut code_checks,
                );
                current_codecheck_step = Some(step_num);
                block_lines.clear();
            }
            continue;
        }

        if RE_GRADING_CONTEXT_MARKER.is_match(line) {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut validations,
            );
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut code_checks,
            );
            if capturing_grading_context && !grading_context_lines.is_empty() {
                flush_grading_context(
                    &mut capturing_grading_context,
                    &mut grading_context_lines,
                    &mut grading_context,
                );
            } else {
                capturing_grading_context = true;
                grading_context_lines.clear();
            }
            continue;
        }

        if RE_VALIDATE_END_MARKER.is_match(line)
            || RE_CODECHECK_END_MARKER.is_match(line)
            || RE_GRADING_CONTEXT_END_MARKER.is_match(line)
            || RE_ANY_TOP_MARKER.is_match(line)
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut validations,
            );
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut code_checks,
            );
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut grading_context,
            );
            continue;
        }

        if current_validate_step.is_some() || current_codecheck_step.is_some() {
            block_lines.push(line.to_owned());
        } else if capturing_grading_context {
            grading_context_lines.push(line.to_owned());
        }
    }

    flush_validate(
        &mut current_validate_step,
        &mut block_lines,
        &mut ordinal_by_step,
        &mut validations,
    );
    flush_codecheck(
        &mut current_codecheck_step,
        &mut block_lines,
        &mut code_checks,
    );
    flush_grading_context(
        &mut capturing_grading_context,
        &mut grading_context_lines,
        &mut grading_context,
    );

    ParsedRulesVr {
        validations,
        code_checks,
        grading_context,
        stage_revision,
    }
}

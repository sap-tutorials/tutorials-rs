//! v2 (`### Title {time=5m optional}`) and v1 (`[ACCORDION-BEGIN [Step N: ](Title)]`)
//! step splitters and heading-attribute parser.
//!
//! Parity port of `scripts/parsers/v2.ts`, `scripts/parsers/v1.ts`, and
//! `scripts/parsers/step-attrs.ts`.

use std::sync::LazyLock;

use regex::Regex;

use crate::md_grammar::{FenceTracker, LineKind, classify_lines};
use crate::models::{ParserError, TutorialStep};

const MAX_STEP_SECONDS: u32 = 8 * 3600;

static HEADING_ATTRS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(.*?)\s*\{([^}]*)\}\s*$").unwrap());
static DURATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$").unwrap());
static VALIDATE_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[VALIDATE_\d+\]\s*$").unwrap());
static DONE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\[DONE\]\s*$").unwrap());
static ACCORDION_BEGIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[ACCORDION-BEGIN \[Step (\d+):\s*\]\((.+?)\)\]").unwrap());
static ACCORDION_END_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[ACCORDION-END\]").unwrap());

/// Parsed `{time=... optional}` attributes from a v2 step heading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepHeadingAttrs {
    pub title: String,
    pub time_seconds: Option<u32>,
    pub time_minutes: Option<u32>,
    pub optional: bool,
    pub warnings: Vec<String>,
}

/// Output of [`parse_v2_steps`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2StepsResult {
    pub steps: Vec<TutorialStep>,
    /// Per-step raw duration in seconds (0 when omitted), used for exact total time derivation.
    pub step_time_seconds: Vec<u32>,
    pub warnings: Vec<String>,
}

fn parse_duration_seconds(raw: &str, step_title: &str) -> Result<u32, ParserError> {
    let Some(caps) = DURATION_RE.captures(raw) else {
        return Err(ParserError::InvalidStepTime(format!(
            "invalid step time \"{raw}\" in step \"{step_title}\" — expected a duration like \"5m\", \"90s\" or \"1h30m\""
        )));
    };
    if caps.get(1).is_none() && caps.get(2).is_none() && caps.get(3).is_none() {
        return Err(ParserError::InvalidStepTime(format!(
            "invalid step time \"{raw}\" in step \"{step_title}\" — expected a duration like \"5m\", \"90s\" or \"1h30m\""
        )));
    }
    let hours: u64 = caps
        .get(1)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let minutes: u64 = caps
        .get(2)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let seconds: u64 = caps
        .get(3)
        .and_then(|m| m.as_str().parse().ok())
        .unwrap_or(0);
    let total = hours
        .saturating_mul(3600)
        .saturating_add(minutes.saturating_mul(60))
        .saturating_add(seconds);
    if total == 0 || total > u64::from(MAX_STEP_SECONDS) {
        return Err(ParserError::InvalidStepTime(format!(
            "invalid step time \"{raw}\" in step \"{step_title}\" — must be greater than 0 and at most 8h"
        )));
    }
    Ok(total as u32)
}

/// Convert non-zero seconds to whole minutes (rounded, minimum 1).
#[must_use]
pub(crate) fn seconds_to_minutes(seconds: u32) -> u32 {
    ((f64::from(seconds) / 60.0).round() as u32).max(1)
}

/// Extract and validate a trailing `{time=... optional}` attribute block from a v2 step title.
/// `raw_title` is the heading text with the leading `### ` already stripped.
pub fn parse_step_heading_attrs(raw_title: &str) -> Result<StepHeadingAttrs, ParserError> {
    let Some(caps) = HEADING_ATTRS_RE.captures(raw_title) else {
        return Ok(StepHeadingAttrs {
            title: raw_title.trim().to_string(),
            time_seconds: None,
            time_minutes: None,
            optional: false,
            warnings: Vec::new(),
        });
    };

    let base_title = caps[1].trim();
    let inner = caps[2].trim();
    let tokens: Vec<&str> = inner.split_whitespace().collect();
    if tokens.is_empty() {
        return Ok(StepHeadingAttrs {
            title: base_title.to_string(),
            time_seconds: None,
            time_minutes: None,
            optional: false,
            warnings: Vec::new(),
        });
    }

    let mut unknown = Vec::new();
    let mut time_seconds = None;
    let mut optional = false;

    for token in tokens {
        if token == "optional" {
            optional = true;
            continue;
        }
        if let Some(raw_time) = token.strip_prefix("time=") {
            time_seconds = Some(parse_duration_seconds(raw_time, base_title)?);
            continue;
        }
        unknown.push(token);
    }

    if !unknown.is_empty() {
        return Ok(StepHeadingAttrs {
            title: raw_title.trim().to_string(),
            time_seconds: None,
            time_minutes: None,
            optional: false,
            warnings: vec![format!(
                "step-attr/unknown: step \"{base_title}\" has unrecognised heading attribute(s): {{{inner}}}"
            )],
        });
    }

    let time_minutes = time_seconds.map(seconds_to_minutes);
    Ok(StepHeadingAttrs {
        title: base_title.to_string(),
        time_seconds,
        time_minutes,
        optional,
        warnings: Vec::new(),
    })
}

fn is_standalone_marker(line: &str) -> bool {
    VALIDATE_LINE_RE.is_match(line) || DONE_LINE_RE.is_match(line)
}

/// Split a v2 tutorial body into steps on CommonMark `### ` H3 headings.
///
/// - Ignores `### ` inside fenced/indented code blocks and HTML comments.
/// - Strips standalone `[VALIDATE_N]` and `[DONE]` lines outside code fences.
/// - Parses `{time=... optional}` heading attributes.
/// - Fails with [`ParserError::AllStepsOptional`] if every parsed step is optional.
pub fn parse_v2_steps(body: &str) -> Result<V2StepsResult, ParserError> {
    let lines: Vec<&str> = body.split('\n').collect();
    let classes = classify_lines(body);

    let mut steps: Vec<TutorialStep> = Vec::new();
    let mut step_time_seconds: Vec<u32> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let mut current_title = String::new();
    let mut current_time_secs: Option<u32> = None;
    let mut current_time_mins: Option<u32> = None;
    let mut current_optional = false;
    let mut current_lines: Vec<&str> = Vec::new();
    let mut in_step = false;
    let mut in_html_comment = false;

    for (i, &line) in lines.iter().enumerate() {
        let class = classes[i];

        if class.kind == LineKind::Code {
            if in_step {
                current_lines.push(line);
            }
            continue;
        }

        if class.kind == LineKind::Html {
            let opens_comment = line.contains("<!--");
            let closes_comment = line.contains("-->");
            if in_html_comment {
                if closes_comment {
                    in_html_comment = false;
                }
                continue;
            }
            if opens_comment {
                if !closes_comment {
                    in_html_comment = true;
                }
                continue;
            }
            // Non-comment raw HTML block (e.g. <iframe>, <table>): never a step delimiter,
            // keep inside an active step body.
            if in_step {
                current_lines.push(line);
            }
            continue;
        }

        if class.kind == LineKind::Heading && class.level == 3 {
            if in_step {
                steps.push(TutorialStep {
                    number: steps.len() + 1,
                    title: std::mem::take(&mut current_title),
                    content: current_lines.join("\n").trim().to_string(),
                    time_minutes: current_time_mins.take(),
                    optional: current_optional,
                    ..Default::default()
                });
                step_time_seconds.push(current_time_secs.take().unwrap_or(0));
            }

            let trimmed = line.trim_start();
            let raw_title = trimmed
                .strip_prefix("###")
                .map_or(trimmed, |s| s.trim_start())
                .trim();
            let attrs = parse_step_heading_attrs(raw_title)?;
            current_title = attrs.title;
            current_time_secs = attrs.time_seconds;
            current_time_mins = attrs.time_minutes;
            current_optional = attrs.optional;
            warnings.extend(attrs.warnings);
            current_lines.clear();
            in_step = true;
            continue;
        }

        if in_step && !is_standalone_marker(line) {
            current_lines.push(line);
        }
    }

    if in_step {
        steps.push(TutorialStep {
            number: steps.len() + 1,
            title: current_title,
            content: current_lines.join("\n").trim().to_string(),
            time_minutes: current_time_mins,
            optional: current_optional,
            ..Default::default()
        });
        step_time_seconds.push(current_time_secs.unwrap_or(0));
    }

    if !steps.is_empty() && steps.iter().all(|s| s.optional) {
        return Err(ParserError::AllStepsOptional(
            "every step is marked {optional} — at least one step must be required".to_string(),
        ));
    }

    Ok(V2StepsResult {
        steps,
        step_time_seconds,
        warnings,
    })
}

/// Split a legacy v1 tutorial body on `[ACCORDION-BEGIN [Step N: ](Title)] ... [ACCORDION-END]`,
/// retaining the authored step number `N` and stripping standalone `[VALIDATE_N]`/`[DONE]` lines
/// outside code fences.
#[must_use]
pub fn parse_v1_steps(body: &str) -> Vec<TutorialStep> {
    let mut steps = Vec::new();
    let mut current_number = 0usize;
    let mut current_title = String::new();
    let mut current_lines: Vec<&str> = Vec::new();
    let mut in_step = false;
    let mut fence = FenceTracker::new();

    for line in body.split('\n') {
        let in_fence = fence.step(line);
        if in_fence {
            if in_step {
                current_lines.push(line);
            }
            continue;
        }

        if let Some(caps) = ACCORDION_BEGIN_RE.captures(line) {
            current_number = caps[1].parse::<usize>().unwrap_or(steps.len() + 1);
            current_title = caps[2].trim().to_string();
            current_lines.clear();
            in_step = true;
            continue;
        }

        if ACCORDION_END_RE.is_match(line) {
            if in_step {
                steps.push(TutorialStep {
                    number: current_number,
                    title: std::mem::take(&mut current_title),
                    content: current_lines.join("\n").trim().to_string(),
                    ..Default::default()
                });
            }
            in_step = false;
            continue;
        }

        if in_step && !is_standalone_marker(line) {
            current_lines.push(line);
        }
    }

    steps
}

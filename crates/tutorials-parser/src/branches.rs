//! In-tutorial `[BRANCH_BEGIN ...]` / `[BRANCH_END]` parser, condition DSL
//! validator, and `BranchSpecs` sidecar builder.
//!
//! Parity port of `scripts/parsers/branches.ts` and `srv/lib/branch/condition.js`.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use thiserror::Error;

use crate::md_grammar::{LineClass, classify_lines, is_non_delimiter_line};
use crate::models::{
    BranchOption, BranchSpecBranch, BranchSpecPoint, BranchSpecs, ParserError, SkipSpecPoint,
    TutorialStep,
};
use crate::steps::parse_step_heading_attrs;

// ─── Condition DSL Parser (`srv/lib/branch/condition.js`) ───────────────────

/// Error returned when a branch/skip `condition=` expression fails to parse.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (at position {position})")]
pub struct ConditionParseError {
    pub message: String,
    pub position: usize,
}

/// AST produced by [`parse_condition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionAst {
    Lit(bool),
    Not(Box<ConditionAst>),
    And(Box<ConditionAst>, Box<ConditionAst>),
    Completed(String),
    CompletedMission(String),
    ProfileEq { field: String, value: String },
    ProfileIn { field: String, values: Vec<String> },
}

static SLUG_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]*").unwrap());
static FIELD_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z][a-zA-Z0-9_]*").unwrap());

struct Tokenizer<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Tokenizer<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            let ch = self.rest().chars().next().unwrap();
            if ch.is_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn eat_literal(&mut self, lit: &str) -> bool {
        self.skip_ws();
        if self.rest().starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn eat_keyword(&mut self, kw: &str) -> bool {
        self.skip_ws();
        if let Some(after) = self.rest().strip_prefix(kw) {
            let next_is_ident = after
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            if !next_is_ident {
                self.pos += kw.len();
                return true;
            }
        }
        false
    }

    fn expect_literal(&mut self, lit: &str) -> Result<(), ConditionParseError> {
        if self.eat_literal(lit) {
            Ok(())
        } else {
            Err(ConditionParseError {
                message: format!("expected '{lit}'"),
                position: self.pos,
            })
        }
    }

    fn match_head(&mut self, re: &Regex) -> Option<String> {
        self.skip_ws();
        let m = re.find(self.rest())?;
        let val = m.as_str().to_string();
        self.pos += m.end();
        Some(val)
    }

    fn read_quoted_string(&mut self) -> Result<String, ConditionParseError> {
        self.skip_ws();
        if !self.rest().starts_with('\'') {
            return Err(ConditionParseError {
                message: "expected single-quoted string".to_string(),
                position: self.pos,
            });
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.src.len() {
            if self.src.as_bytes()[self.pos] == b'\'' {
                let value = self.src[start..self.pos].to_string();
                self.pos += 1;
                return Ok(value);
            }
            let ch = self.rest().chars().next().unwrap();
            self.pos += ch.len_utf8();
        }
        Err(ConditionParseError {
            message: "unterminated string".to_string(),
            position: start,
        })
    }

    fn at_end(&mut self) -> bool {
        self.skip_ws();
        self.pos >= self.src.len()
    }
}

fn parse_atom(tk: &mut Tokenizer<'_>) -> Result<ConditionAst, ConditionParseError> {
    tk.skip_ws();
    if tk.eat_literal("(") {
        let inner = parse_expr(tk)?;
        tk.expect_literal(")")?;
        return Ok(inner);
    }
    if tk.eat_keyword("true") {
        return Ok(ConditionAst::Lit(true));
    }
    if tk.eat_keyword("false") {
        return Ok(ConditionAst::Lit(false));
    }
    if tk.eat_literal("completedMission:") {
        let Some(slug) = tk.match_head(&SLUG_HEAD_RE) else {
            return Err(ConditionParseError {
                message: "expected slug after 'completedMission:'".to_string(),
                position: tk.pos,
            });
        };
        return Ok(ConditionAst::CompletedMission(slug));
    }
    if tk.eat_literal("completed:") {
        let Some(slug) = tk.match_head(&SLUG_HEAD_RE) else {
            return Err(ConditionParseError {
                message: "expected slug after 'completed:'".to_string(),
                position: tk.pos,
            });
        };
        return Ok(ConditionAst::Completed(slug));
    }
    if tk.eat_literal("profile.") {
        let Some(field) = tk.match_head(&FIELD_HEAD_RE) else {
            return Err(ConditionParseError {
                message: "expected field name after 'profile.'".to_string(),
                position: tk.pos,
            });
        };
        tk.skip_ws();
        if tk.eat_literal("==") {
            let value = tk.read_quoted_string()?;
            return Ok(ConditionAst::ProfileEq { field, value });
        }
        if tk.eat_keyword("in") {
            tk.expect_literal("[")?;
            let mut values = vec![tk.read_quoted_string()?];
            while tk.eat_literal(",") {
                values.push(tk.read_quoted_string()?);
            }
            tk.expect_literal("]")?;
            return Ok(ConditionAst::ProfileIn { field, values });
        }
        return Err(ConditionParseError {
            message: format!("expected '==' or 'in' after 'profile.{field}'"),
            position: tk.pos,
        });
    }
    Err(ConditionParseError {
        message: "unrecognised predicate".to_string(),
        position: tk.pos,
    })
}

fn parse_unary(tk: &mut Tokenizer<'_>) -> Result<ConditionAst, ConditionParseError> {
    if tk.eat_literal("!") {
        return Ok(ConditionAst::Not(Box::new(parse_unary(tk)?)));
    }
    parse_atom(tk)
}

fn parse_expr(tk: &mut Tokenizer<'_>) -> Result<ConditionAst, ConditionParseError> {
    let mut left = parse_unary(tk)?;
    while tk.eat_literal("&&") || tk.eat_keyword("and") {
        let right = parse_unary(tk)?;
        left = ConditionAst::And(Box::new(left), Box::new(right));
    }
    Ok(left)
}

/// Parse a branch/skip condition DSL expression into a [`ConditionAst`].
pub fn parse_condition(src: &str) -> Result<ConditionAst, ConditionParseError> {
    let mut tk = Tokenizer::new(src);
    let ast = parse_expr(&mut tk)?;
    if !tk.at_end() {
        return Err(ConditionParseError {
            message: "unexpected trailing input".to_string(),
            position: tk.pos,
        });
    }
    Ok(ast)
}

/// Validate a condition DSL string, mapping failures to [`ParserError::InvalidBranch`].
pub fn validate_condition(src: &str) -> Result<(), ParserError> {
    parse_condition(src)
        .map(|_| ())
        .map_err(|e| ParserError::InvalidBranch(e.to_string()))
}

// ─── Branch Group Extraction (`branches.ts`) ────────────────────────────────

/// Structured branch syntax error retaining exact 1-based line number (used by `lint.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} ({slug}:{line})")]
pub struct BranchParseError {
    pub message: String,
    pub line: usize,
    pub slug: String,
}

impl From<BranchParseError> for ParserError {
    fn from(err: BranchParseError) -> Self {
        Self::InvalidBranch(err.to_string())
    }
}

/// Extracted branch group attached to `parent_step_number`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchGroup {
    pub id: String,
    pub parent_step_number: usize,
    pub group_key: String,
    pub begin_line: usize,
    pub branches: Vec<BranchOption>,
}

/// Output of [`extract_branch_groups`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchExtractResult {
    pub rewritten_body: String,
    pub branch_groups: Vec<BranchGroup>,
}

static BRANCH_BEGIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[BRANCH_BEGIN\s+([^\]]+)\]\s*$").unwrap());
static BRANCH_END_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[BRANCH_END\]\s*$").unwrap());
static H3_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^###\s+(.+?)\s*$").unwrap());
static ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(\w+)="((?:[^"\\]|\\.)*)""#).unwrap());

struct MarkerAttrs {
    group: String,
    key: String,
    label: String,
    condition: Option<String>,
}

fn unescape_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_marker_attrs(raw: &str, line: usize, slug: &str) -> Result<MarkerAttrs, BranchParseError> {
    let mut attrs: HashMap<String, String> = HashMap::new();
    for caps in ATTR_RE.captures_iter(raw) {
        attrs.insert(caps[1].to_string(), unescape_quoted(&caps[2]));
    }
    let Some(group) = attrs.remove("group").filter(|s| !s.is_empty()) else {
        return Err(BranchParseError {
            message: "[BRANCH_BEGIN] missing group= attribute".to_string(),
            line,
            slug: slug.to_string(),
        });
    };
    let Some(key) = attrs.remove("key").filter(|s| !s.is_empty()) else {
        return Err(BranchParseError {
            message: "[BRANCH_BEGIN] missing key= attribute".to_string(),
            line,
            slug: slug.to_string(),
        });
    };
    let Some(label) = attrs.remove("label").filter(|s| !s.is_empty()) else {
        return Err(BranchParseError {
            message: "[BRANCH_BEGIN] missing label= attribute".to_string(),
            line,
            slug: slug.to_string(),
        });
    };
    Ok(MarkerAttrs {
        group,
        key,
        label,
        condition: attrs.remove("condition"),
    })
}

fn slice_sub_steps(
    lines: &[&str],
    slug: &str,
    base_line: usize,
) -> Result<Vec<TutorialStep>, BranchParseError> {
    let joined = lines.join("\n");
    let classes = classify_lines(&joined);
    let mut steps: Vec<TutorialStep> = Vec::new();
    let mut current: Option<(String, Option<u32>, bool, Vec<&str>)> = None;

    for (idx, &line) in lines.iter().enumerate() {
        if is_non_delimiter_line(&classes, idx) {
            if let Some((_, _, _, ref mut body)) = current {
                body.push(line);
            }
            continue;
        }
        if let Some(caps) = H3_RE.captures(line) {
            if let Some((title, time_minutes, optional, body_lines)) = current.take() {
                steps.push(TutorialStep {
                    number: steps.len() + 1,
                    title,
                    content: body_lines.join("\n").trim_matches('\n').to_string(),
                    time_minutes,
                    optional,
                    ..Default::default()
                });
            }
            let raw_title = &caps[1];
            let (title, time_minutes, optional) = match parse_step_heading_attrs(raw_title) {
                Ok(parsed) => (parsed.title, parsed.time_minutes, parsed.optional),
                Err(_) => (raw_title.trim().to_string(), None, false),
            };
            current = Some((title, time_minutes, optional, Vec::new()));
        } else if let Some((_, _, _, ref mut body)) = current {
            body.push(line);
        }
    }

    if let Some((title, time_minutes, optional, body_lines)) = current {
        steps.push(TutorialStep {
            number: steps.len() + 1,
            title,
            content: body_lines.join("\n").trim_matches('\n').to_string(),
            time_minutes,
            optional,
            ..Default::default()
        });
    }

    if steps.is_empty() {
        return Err(BranchParseError {
            message: "branch has no H3 sub-steps".to_string(),
            line: base_line,
            slug: slug.to_string(),
        });
    }

    Ok(steps)
}

fn count_parent_steps_before(
    lines: &[&str],
    classes: &[LineClass],
    begin_idx: usize,
    consumed_ranges: &[(usize, usize)],
) -> usize {
    let mut n = 0usize;
    for (i, line) in lines.iter().enumerate().take(begin_idx) {
        if consumed_ranges
            .iter()
            .any(|&(start, end)| i >= start && i <= end)
        {
            continue;
        }
        if is_non_delimiter_line(classes, i) {
            continue;
        }
        if H3_RE.is_match(line) {
            n += 1;
        }
    }
    n
}

struct PendingBranch {
    option: BranchOption,
    begin_line: usize,
}

struct PendingGroup {
    group_key: String,
    parent_step_number: usize,
    branches: Vec<PendingBranch>,
}

fn flush_pending_group(
    pending: &mut Option<PendingGroup>,
    out_groups: &mut Vec<BranchGroup>,
    slug: &str,
) -> Result<(), BranchParseError> {
    let Some(group) = pending.take() else {
        return Ok(());
    };
    let mut seen = HashSet::new();
    for b in &group.branches {
        if !seen.insert(b.option.key.clone()) {
            return Err(BranchParseError {
                message: format!(
                    "duplicate key \"{}\" within group \"{}\"",
                    b.option.key, group.group_key
                ),
                line: b.begin_line,
                slug: slug.to_string(),
            });
        }
    }
    let begin_line = group.branches.first().map_or(0, |b| b.begin_line);
    out_groups.push(BranchGroup {
        id: format!("{}-{}", group.parent_step_number, group.group_key),
        parent_step_number: group.parent_step_number,
        group_key: group.group_key,
        begin_line,
        branches: group.branches.into_iter().map(|b| b.option).collect(),
    });
    Ok(())
}

/// Extract `[BRANCH_BEGIN ...]` / `[BRANCH_END]` groups from `body`, returning the
/// stripped linear body and structured [`BranchGroup`]s.
pub fn extract_branch_groups(
    body: &str,
    slug: &str,
) -> Result<BranchExtractResult, BranchParseError> {
    if !body.contains("[BRANCH_BEGIN") && !body.contains("[BRANCH_END") {
        return Ok(BranchExtractResult {
            rewritten_body: body.to_string(),
            branch_groups: Vec::new(),
        });
    }

    let lines: Vec<&str> = body.split('\n').collect();
    let classes = classify_lines(body);
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut branch_groups: Vec<BranchGroup> = Vec::new();
    let mut pending_group: Option<PendingGroup> = None;
    let mut consumed_ranges: Vec<(usize, usize)> = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];

        if is_non_delimiter_line(&classes, i) {
            if pending_group.is_some() && !line.trim().is_empty() {
                flush_pending_group(&mut pending_group, &mut branch_groups, slug)?;
            }
            out.push(line);
            i += 1;
            continue;
        }

        let Some(begin_caps) = BRANCH_BEGIN_RE.captures(line) else {
            if BRANCH_END_RE.is_match(line) {
                return Err(BranchParseError {
                    message: "[BRANCH_END] without matching [BRANCH_BEGIN]".to_string(),
                    line: i + 1,
                    slug: slug.to_string(),
                });
            }
            if pending_group.is_some() && !line.trim().is_empty() {
                flush_pending_group(&mut pending_group, &mut branch_groups, slug)?;
            }
            out.push(line);
            i += 1;
            continue;
        };

        let begin_idx = i;
        let begin_line = i + 1;
        let attrs = parse_marker_attrs(&begin_caps[1], begin_line, slug)?;

        let mut end_idx = None;
        for (j, &candidate) in lines.iter().enumerate().skip(begin_idx + 1) {
            if BRANCH_BEGIN_RE.is_match(candidate) {
                return Err(BranchParseError {
                    message: format!(
                        "nested [BRANCH_BEGIN] inside another branch starting at line {begin_line}"
                    ),
                    line: j + 1,
                    slug: slug.to_string(),
                });
            }
            if BRANCH_END_RE.is_match(candidate) {
                end_idx = Some(j);
                break;
            }
        }

        let Some(end) = end_idx else {
            return Err(BranchParseError {
                message: format!(
                    "unbalanced [BRANCH_BEGIN] starting at line {begin_line}, no matching [BRANCH_END]"
                ),
                line: begin_line,
                slug: slug.to_string(),
            });
        };

        if let Some(ref cond) = attrs.condition
            && let Err(e) = parse_condition(cond)
        {
            return Err(BranchParseError {
                message: format!("condition \"{cond}\" does not parse: {e}"),
                line: begin_line,
                slug: slug.to_string(),
            });
        }

        let inner_lines = &lines[begin_idx + 1..end];
        let steps = slice_sub_steps(inner_lines, slug, begin_line)?;
        let embedding_hint = steps.first().map(|s| s.title.clone()).unwrap_or_default();

        let pending_branch = PendingBranch {
            option: BranchOption {
                key: attrs.key,
                label: attrs.label,
                condition: attrs.condition,
                embedding_hint,
                steps,
            },
            begin_line,
        };

        let parent_step_number =
            count_parent_steps_before(&lines, &classes, begin_idx, &consumed_ranges);

        match pending_group.as_mut() {
            Some(pg)
                if pg.parent_step_number == parent_step_number && pg.group_key == attrs.group =>
            {
                pg.branches.push(pending_branch);
            }
            Some(pg)
                if pg.parent_step_number == parent_step_number && pg.group_key != attrs.group =>
            {
                return Err(BranchParseError {
                    message: format!(
                        "branch at line {begin_line} has group=\"{}\" but its sibling has group=\"{}\"",
                        attrs.group, pg.group_key
                    ),
                    line: begin_line,
                    slug: slug.to_string(),
                });
            }
            _ => {
                flush_pending_group(&mut pending_group, &mut branch_groups, slug)?;
                pending_group = Some(PendingGroup {
                    group_key: attrs.group,
                    parent_step_number,
                    branches: vec![pending_branch],
                });
            }
        }

        consumed_ranges.push((begin_idx, end));
        i = end + 1;
    }

    flush_pending_group(&mut pending_group, &mut branch_groups, slug)?;

    Ok(BranchExtractResult {
        rewritten_body: out.join("\n"),
        branch_groups,
    })
}

/// Build the [`BranchSpecs`] sidecar structure from extracted branch groups and steps.
/// Returns `None` when neither branch points nor skip points are present.
#[must_use]
pub fn build_branch_specs(groups: &[BranchGroup], steps: &[TutorialStep]) -> Option<BranchSpecs> {
    let branch_points: Vec<BranchSpecPoint> = groups
        .iter()
        .map(|g| BranchSpecPoint {
            id: g.id.clone(),
            parent_step_number: g.parent_step_number,
            group_key: g.group_key.clone(),
            branches: g
                .branches
                .iter()
                .map(|b| BranchSpecBranch {
                    key: b.key.clone(),
                    label: b.label.clone(),
                    condition: b.condition.clone(),
                    embedding_hint: b.embedding_hint.clone(),
                })
                .collect(),
        })
        .collect();

    let skip_points: Vec<SkipSpecPoint> = steps
        .iter()
        .filter_map(|s| {
            let skip_if = s.skip_if.as_ref()?;
            Some(SkipSpecPoint {
                step_number: s.number,
                skip_if: skip_if.clone(),
                skip_label: s.skip_label.clone(),
                skip_reason: s.skip_reason.clone(),
            })
        })
        .collect();

    if branch_points.is_empty() && skip_points.is_empty() {
        None
    } else {
        Some(BranchSpecs {
            branch_points,
            skip_points,
        })
    }
}

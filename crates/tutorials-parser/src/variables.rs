//! Tutorial variables validation, auto-placeholder detection, and context-aware
//! token wrapping (`<span class="tut-var">` in prose, `TUTVARxNAMEx` sentinel in
//! fenced and inline code).
//!
//! Parity port of `scripts/parsers/variables.ts`.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::md_grammar::{FenceTracker, mask_inline_code};
use crate::models::{ParserError, TutorialVariable};

const FROM_ALLOWLIST: &[&str] = &["email", "id", "givenName", "familyName"];
const TYPE_ALLOWLIST: &[&str] = &["string", "number"];

/// Common HTML tag names skipped during `placeholders: "auto"` detection.
const HTML_TAGS_SKIP: &[&str] = &[
    "abbr",
    "address",
    "area",
    "article",
    "aside",
    "audio",
    "base",
    "bdi",
    "bdo",
    "blockquote",
    "body",
    "button",
    "canvas",
    "caption",
    "cite",
    "code",
    "col",
    "colgroup",
    "data",
    "datalist",
    "del",
    "details",
    "dfn",
    "dialog",
    "div",
    "embed",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "head",
    "header",
    "hgroup",
    "html",
    "iframe",
    "img",
    "input",
    "ins",
    "kbd",
    "label",
    "legend",
    "link",
    "main",
    "map",
    "mark",
    "math",
    "menu",
    "meta",
    "meter",
    "nav",
    "noscript",
    "object",
    "optgroup",
    "option",
    "output",
    "param",
    "picture",
    "pre",
    "progress",
    "samp",
    "script",
    "section",
    "select",
    "slot",
    "small",
    "source",
    "span",
    "strong",
    "style",
    "sub",
    "summary",
    "sup",
    "svg",
    "table",
    "tbody",
    "template",
    "textarea",
    "tfoot",
    "thead",
    "time",
    "title",
    "track",
    "var",
    "video",
    "wbr",
];

static NAME_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_]*$").unwrap());
static TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{var:([A-Za-z][A-Za-z0-9_]*)\}\}").unwrap());
static RAW_VAR_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{var:([^}]*)\}\}").unwrap());
static PLACEHOLDER_CORE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:<(?:YOUR[-_]|MY[-_])[A-Za-z0-9_-]+>|<[A-Z][A-Z0-9_]{2,}>)").unwrap()
});

/// Fill-in placeholder definition (either auto-detected or author-declared).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderDef {
    pub token: String,
    pub label: String,
}

/// Return the lexer-opaque sentinel for `name`: `TUTVARxNAMEx`.
#[must_use]
pub fn sentinel_for(name: &str) -> String {
    format!("TUTVARx{name}x")
}

/// HTML-escape `&`, `<`, `>`, `"`, `'`.
#[must_use]
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Convert a placeholder token like `<YOUR_SUBACCOUNT>` into `"Your Subaccount"`.
#[must_use]
pub fn humanise_placeholder_token(token: &str) -> String {
    let inner = token
        .strip_prefix('<')
        .unwrap_or(token)
        .strip_suffix('>')
        .unwrap_or(token);
    let spaced = inner.replace(['-', '_'], " ");
    let mut out = String::with_capacity(spaced.len());
    let mut start_of_word = true;
    for ch in spaced.chars() {
        if ch.is_alphanumeric() {
            if start_of_word {
                for up in ch.to_uppercase() {
                    out.push(up);
                }
                start_of_word = false;
            } else {
                for lo in ch.to_lowercase() {
                    out.push(lo);
                }
            }
        } else {
            out.push(ch);
            start_of_word = true;
        }
    }
    out
}

/// Derive a `NAME_RE`-safe variable name from a placeholder token.
#[must_use]
pub fn placeholder_token_to_name(token: &str) -> String {
    token
        .strip_prefix('<')
        .unwrap_or(token)
        .strip_suffix('>')
        .unwrap_or(token)
        .replace('-', "_")
}

/// Returns `true` if `body` contains a `{{var:...}}` token outside fenced and inline code.
pub(crate) fn has_prose_var_token(body: &str) -> bool {
    let mut fence = FenceTracker::new();
    for line in body.split('\n') {
        if fence.step(line) {
            continue;
        }
        let masked = mask_inline_code(line);
        if RAW_VAR_TOKEN_RE.is_match(&masked) {
            return true;
        }
    }
    false
}

/// Validate declared [`TutorialVariable`] definitions and ensure every `{{var:NAME}}`
/// token in `body` is valid and declared.
pub fn validate_variables(
    vars: &[TutorialVariable],
    body: &str,
) -> Result<Vec<TutorialVariable>, ParserError> {
    let mut seen = HashSet::new();
    let mut validated = Vec::with_capacity(vars.len());

    for var in vars {
        if var.name.is_empty() {
            return Err(ParserError::InvalidVariable(
                "tutorial variables: entry is missing required field \"name\"".to_string(),
            ));
        }
        if !NAME_RE.is_match(&var.name) {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables \"{}\": name must match [A-Za-z][A-Za-z0-9_]*",
                var.name
            )));
        }
        if !seen.insert(var.name.clone()) {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables \"{}\": duplicate variable name",
                var.name
            )));
        }
        if var.display && var.label.as_deref().unwrap_or("").is_empty() {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables \"{}\": missing required field \"label\"",
                var.name
            )));
        }
        if !TYPE_ALLOWLIST.contains(&var.var_type.as_str()) {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables \"{}\": type must be \"string\" or \"number\" (got \"{}\")",
                var.name, var.var_type
            )));
        }
        if let Some(def) = &var.default {
            if !FROM_ALLOWLIST.contains(&def.from.as_str()) {
                return Err(ParserError::InvalidVariable(format!(
                    "tutorial variables \"{}\": default.from must be one of {} (got \"{}\")",
                    var.name,
                    FROM_ALLOWLIST.join(", "),
                    def.from
                )));
            }
            if let Some(pat) = &def.pattern {
                Regex::new(pat).map_err(|_| {
                    ParserError::InvalidVariable(format!(
                        "tutorial variables \"{}\": default.pattern \"{pat}\" is not a valid regular expression",
                        var.name
                    ))
                })?;
            }
        }
        validated.push(var.clone());
    }

    // Check every {{var:...}} token in body.
    for caps in RAW_VAR_TOKEN_RE.captures_iter(body) {
        let token_name = &caps[1];
        if !NAME_RE.is_match(token_name) {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables: invalid token name \"{{{{var:{token_name}}}}}\""
            )));
        }
        if !seen.contains(token_name) {
            return Err(ParserError::InvalidVariable(format!(
                "tutorial variables: body references undeclared variable \"{{{{var:{token_name}}}}}\""
            )));
        }
    }

    Ok(validated)
}

/// Detect `<YOUR_...>`, `<MY_...>`, and `<UPPER_CASE>` (3+ uppercase chars) tokens in `body`,
/// skipping tokens immediately preceded by an ASCII letter and skipping HTML tags.
#[must_use]
pub fn detect_auto_placeholders(body: &str) -> Vec<PlaceholderDef> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    let bytes = body.as_bytes();

    for m in PLACEHOLDER_CORE_RE.find_iter(body) {
        // Negative lookbehind (?<![A-Za-z])
        if m.start() > 0 && bytes[m.start() - 1].is_ascii_alphabetic() {
            continue;
        }
        let token = m.as_str();
        let inner = &token[1..token.len() - 1];
        let lower = inner.to_ascii_lowercase();
        if HTML_TAGS_SKIP.binary_search(&lower.as_str()).is_ok() {
            continue;
        }
        if seen.insert(token.to_string()) {
            result.push(PlaceholderDef {
                token: token.to_string(),
                label: humanise_placeholder_token(token),
            });
        }
    }

    result
}

/// Convert detected/declared placeholders into synthetic string [`TutorialVariable`]s.
#[must_use]
pub fn placeholders_to_variables(defs: &[PlaceholderDef]) -> Vec<TutorialVariable> {
    defs.iter()
        .map(|p| TutorialVariable {
            name: placeholder_token_to_name(&p.token),
            var_type: "string".to_string(),
            label: Some(p.label.clone()),
            display: true,
            value: None,
            default: None,
            placeholder: Some(p.token.clone()),
            max_length: None,
            required: None,
        })
        .collect()
}

/// Replace `{{var:NAME}}` tokens in `markdown`:
/// - Inside fenced code blocks → `TUTVARxNAMEx`
/// - Inside inline code spans → `TUTVARxNAMEx`
/// - In prose → `<span class="tut-var" data-tut-var="NAME">escaped</span>`
#[must_use]
pub fn wrap_tokens(markdown: &str, vars: &[TutorialVariable]) -> String {
    if vars.is_empty() {
        return markdown.to_string();
    }

    let mut placeholder_for: HashMap<&str, String> = HashMap::with_capacity(vars.len());
    for v in vars {
        let escaped = v
            .placeholder
            .as_deref()
            .map(escape_html)
            .unwrap_or_default();
        placeholder_for.insert(v.name.as_str(), escaped);
    }

    let mut fence = FenceTracker::new();
    let lines: Vec<&str> = markdown.split('\n').collect();
    let mut out = Vec::with_capacity(lines.len());

    for line in lines {
        if fence.step(line) {
            let replaced = TOKEN_RE
                .replace_all(line, |caps: &regex::Captures<'_>| sentinel_for(&caps[1]))
                .into_owned();
            out.push(replaced);
        } else {
            out.push(wrap_non_fenced_line(line, &placeholder_for));
        }
    }

    out.join("\n")
}

/// Convert placeholder tokens into `{{var:NAME}}` and wrap via [`wrap_tokens`].
#[must_use]
pub fn wrap_placeholders(markdown: &str, placeholders: &[PlaceholderDef]) -> String {
    if placeholders.is_empty() {
        return markdown.to_string();
    }
    let synth_vars = placeholders_to_variables(placeholders);
    let mut transformed = markdown.to_string();
    for p in placeholders {
        let name = placeholder_token_to_name(&p.token);
        let replacement = format!("{{{{var:{name}}}}}");
        // Replace occurrences not preceded by an ASCII letter.
        transformed = replace_token_not_after_alpha(&transformed, &p.token, &replacement);
    }
    wrap_tokens(&transformed, &synth_vars)
}

fn replace_token_not_after_alpha(text: &str, token: &str, replacement: &str) -> String {
    if token.is_empty() || !text.contains(token) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let bytes = text.as_bytes();
    while let Some(rel) = text[cursor..].find(token) {
        let pos = cursor + rel;
        let preceded_by_alpha = pos > 0 && bytes[pos - 1].is_ascii_alphabetic();
        out.push_str(&text[cursor..pos]);
        if preceded_by_alpha {
            out.push_str(token);
        } else {
            out.push_str(replacement);
        }
        cursor = pos + token.len();
    }
    out.push_str(&text[cursor..]);
    out
}

/// Collect CommonMark inline-code span `[start, end)` byte ranges on `line`.
fn inline_code_ranges(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut ranges = Vec::new();
    let mut pending_openers: HashMap<usize, usize> = HashMap::new();
    let mut i = 0usize;
    while i < len {
        if bytes[i] != b'`' {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < len && bytes[i] == b'`' {
            i += 1;
        }
        let run_len = i - run_start;
        if let Some(open_start) = pending_openers.remove(&run_len) {
            ranges.push((open_start, i));
        } else {
            pending_openers.insert(run_len, run_start);
        }
    }
    ranges
}

fn wrap_non_fenced_line(line: &str, placeholder_for: &HashMap<&str, String>) -> String {
    if !TOKEN_RE.is_match(line) {
        return line.to_string();
    }
    let ranges = inline_code_ranges(line);
    if ranges.is_empty() {
        return TOKEN_RE
            .replace_all(line, |caps: &regex::Captures<'_>| {
                let name = &caps[1];
                let ph = placeholder_for.get(name).map_or("", String::as_str);
                format!(r#"<span class="tut-var" data-tut-var="{name}">{ph}</span>"#)
            })
            .into_owned();
    }

    let mut out = String::with_capacity(line.len() + 32);
    let mut cursor = 0usize;
    for caps in TOKEN_RE.captures_iter(line) {
        let m = caps.get(0).unwrap();
        let name = &caps[1];
        out.push_str(&line[cursor..m.start()]);
        let in_code = ranges
            .iter()
            .any(|&(start, end)| m.start() >= start && m.start() < end);
        if in_code {
            out.push_str(&sentinel_for(name));
        } else {
            let ph = placeholder_for.get(name).map_or("", String::as_str);
            out.push_str(&format!(
                r#"<span class="tut-var" data-tut-var="{name}">{ph}</span>"#
            ));
        }
        cursor = m.end();
    }
    out.push_str(&line[cursor..]);
    out
}

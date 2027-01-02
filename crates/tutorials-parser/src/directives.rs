//! CommonMark-style directive parser and expander (`:name[label]{attrs}`,
//! `::name[label]{attrs}`, `:::name[label]{attrs} ... :::`) plus GFM alert
//! blockquote validation (`> [!DETAILS]` requires title).
//!
//! Parity port of `scripts/parsers/directives.ts`, `scripts/parsers/directives/*`,
//! and `scripts/parsers/blockquote-alerts.ts`.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::md_grammar::{FenceTracker, classify_lines, is_non_delimiter_line, mask_inline_code};
use crate::models::{Channel, ParserError};
use crate::sanitize::strip_dangerous_html;
use crate::variables::escape_html;

const RAW_BASE_URL: &str = "https://raw.githubusercontent.com";

/// Curated API documentation URL templates (`scripts/parsers/directives/api-libs.json`).
const API_LIBS: &[(&str, &str)] = &[
    (
        "cap-node",
        "https://cap.cloud.sap/docs/node.js/api#{{symbol}}",
    ),
    ("cap-java", "https://cap.cloud.sap/docs/java/api#{{symbol}}"),
    ("ui5", "https://ui5.sap.com/#/api/{{symbol}}"),
    (
        "cloud-sdk-js",
        "https://sap.github.io/cloud-sdk/docs/js/api/{{symbol}}",
    ),
    (
        "cloud-sdk-java",
        "https://sap.github.io/cloud-sdk/docs/java/api/{{symbol}}",
    ),
];

/// Full 703-entry UI5 icon allowlist embedded at compile time.
static ICON_ALLOWLIST: LazyLock<Vec<String>> =
    LazyLock::new(|| serde_json::from_str(include_str!("icon_allowlist.json")).unwrap_or_default());

static ICON_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| ICON_ALLOWLIST.iter().map(String::as_str).collect());

const KNOWN_KEYS: &[&str] = &[
    "Mod",
    "Ctrl",
    "Alt",
    "Shift",
    "Meta",
    "Win",
    "Super",
    "Enter",
    "Return",
    "Tab",
    "Space",
    "Backspace",
    "Delete",
    "Escape",
    "Esc",
    "Up",
    "Down",
    "Left",
    "Right",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "F1",
    "F2",
    "F3",
    "F4",
    "F5",
    "F6",
    "F7",
    "F8",
    "F9",
    "F10",
    "F11",
    "F12",
];

/// Directive syntactic kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectiveKind {
    Inline,
    Leaf,
    Container,
}

/// Typed attribute value parsed from `{key=val ...}`.
#[derive(Debug, Clone, PartialEq)]
pub enum AttrValue {
    Str(String),
    Num(f64),
    Bool(bool),
}

impl AttrValue {
    #[must_use]
    pub fn as_display_string(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Num(n) => {
                if n.fract() == 0.0 {
                    format!("{}", *n as i64)
                } else {
                    n.to_string()
                }
            }
            Self::Bool(b) => b.to_string(),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// Parsed directive AST node.
#[derive(Debug, Clone, PartialEq)]
pub struct DirectiveNode {
    pub name: String,
    pub kind: DirectiveKind,
    pub label: Option<String>,
    pub attrs: BTreeMap<String, AttrValue>,
    pub id: Option<String>,
    pub classes: Vec<String>,
    pub body: Option<String>,
    /// 1-based line number.
    pub line: usize,
    /// 0-based byte column on `line`.
    pub column: usize,
    /// For containers: 0-based inclusive closing fence line index.
    pub close_line_idx: Option<usize>,
    /// For inline directives: exclusive end byte offset on `line`.
    pub inline_end_col: Option<usize>,
}

/// Non-fatal directive warning (e.g. `directive/unknown`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectiveWarning {
    pub code: String,
    pub line: usize,
    pub message: String,
}

/// Target rendering mode for [`expand_directives`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DirectiveOutputFormat {
    #[default]
    Shortcode,
    Html,
}

/// Context passed to [`expand_directives`].
#[derive(Debug, Clone, Default)]
pub struct ExpandDirectivesContext {
    pub slug: String,
    pub channel: Channel,
    pub repo: Option<String>,
    pub branch: Option<String>,
    pub output_format: DirectiveOutputFormat,
}

/// HTML-escape a string for safe use as a Hugo shortcode parameter value.
/// Exact parity with `escapeShortcodeParam` in `scripts/parsers/directives.ts`.
#[must_use]
pub fn escape_shortcode_param(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for ch in v.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\\' => out.push_str("&#92;"),
            '\r' => out.push_str("&#13;"),
            '\n' => out.push_str("&#10;"),
            _ => out.push(ch),
        }
    }
    out
}

fn resolve_src(src: &str, repo: &str, branch: &str, slug: &str) -> String {
    if src.contains("://") {
        return src.to_string();
    }
    let clean = src.strip_prefix("./").unwrap_or(src);
    let repo_path = if repo.contains('/') {
        repo.to_string()
    } else {
        format!("sap-tutorials/{repo}")
    };
    format!("{RAW_BASE_URL}/{repo_path}/{branch}/tutorials/{slug}/{clean}")
}

fn split_attr_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        while i < len && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let mut token = String::new();
        while i < len && !chars[i].is_whitespace() {
            if chars[i] == '"' || chars[i] == '\'' {
                let quote = chars[i];
                token.push(quote);
                i += 1;
                while i < len {
                    if chars[i] == '\\' && i + 1 < len && chars[i + 1] == quote {
                        token.push('\\');
                        token.push(quote);
                        i += 2;
                    } else if chars[i] == quote {
                        token.push(quote);
                        i += 1;
                        break;
                    } else {
                        token.push(chars[i]);
                        i += 1;
                    }
                }
            } else {
                token.push(chars[i]);
                i += 1;
            }
        }
        if !token.is_empty() {
            tokens.push(token);
        }
    }
    tokens
}

static NUMBER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d+(?:\.\d+)?$").unwrap());

/// Result of parsing a `{...}` directive attribute block.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ParsedAttrs {
    pub attrs: BTreeMap<String, AttrValue>,
    pub id: Option<String>,
    pub classes: Vec<String>,
}

/// Parse `{...}` directive attributes into [`ParsedAttrs`].
pub fn tokenize_attrs(raw: &str, slug: &str, line: usize) -> Result<ParsedAttrs, ParserError> {
    let mut attrs = BTreeMap::new();
    let mut classes = Vec::new();
    let mut id = None;

    for token in split_attr_tokens(raw.trim()) {
        if let Some(rest) = token.strip_prefix('#') {
            id = Some(rest.to_string());
            continue;
        }
        if let Some(rest) = token.strip_prefix('.') {
            classes.push(rest.to_string());
            continue;
        }
        if let Some(eq_idx) = token.find('=') {
            let key = &token[..eq_idx];
            let raw_val = &token[eq_idx + 1..];
            if attrs.contains_key(key) {
                return Err(ParserError::InvalidDirective(format!(
                    "Duplicate attribute \"{key}\" ({slug}:{line})"
                )));
            }
            let val = if (raw_val.starts_with('"') && raw_val.ends_with('"') && raw_val.len() >= 2)
                || (raw_val.starts_with('\'') && raw_val.ends_with('\'') && raw_val.len() >= 2)
            {
                let inner = &raw_val[1..raw_val.len() - 1];
                AttrValue::Str(inner.replace("\\\"", "\"").replace("\\'", "'"))
            } else if NUMBER_RE.is_match(raw_val) {
                AttrValue::Num(raw_val.parse::<f64>().unwrap_or(0.0))
            } else {
                AttrValue::Str(raw_val.to_string())
            };
            attrs.insert(key.to_string(), val);
        } else {
            if attrs.contains_key(&token) {
                return Err(ParserError::InvalidDirective(format!(
                    "Duplicate attribute \"{token}\" ({slug}:{line})"
                )));
            }
            attrs.insert(token, AttrValue::Bool(true));
        }
    }

    Ok(ParsedAttrs { attrs, id, classes })
}

#[derive(Debug, Clone, Copy)]
enum AttrSchemaType {
    Str,
    Num,
    Bool,
    Enum(&'static [&'static str]),
}

struct AttrSchema {
    name: &'static str,
    ty: AttrSchemaType,
    required: bool,
}

struct DirectiveSchema {
    name: &'static str,
    kind: DirectiveKind,
    label_required: bool,
    attrs: &'static [AttrSchema],
}

const UI_TYPES: &[&str] = &["button", "field", "tab", "link"];
const FIGURE_ALIGN: &[&str] = &["left", "center", "right"];
const DIAGRAM_THEMES: &[&str] = &["auto", "none"];

const DIRECTIVE_SCHEMAS: &[DirectiveSchema] = &[
    // ── Inline directives (14) ──────────────────────────────────────────────
    DirectiveSchema {
        name: "ui",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "type",
            ty: AttrSchemaType::Enum(UI_TYPES),
            required: false,
        }],
    },
    DirectiveSchema {
        name: "menu",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "kbd",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[
            AttrSchema {
                name: "win",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "mac",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "linux",
                ty: AttrSchemaType::Str,
                required: false,
            },
        ],
    },
    DirectiveSchema {
        name: "icon",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "label",
            ty: AttrSchemaType::Str,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "ask",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "spoiler",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "tutorial",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "label",
            ty: AttrSchemaType::Str,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "mission",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "label",
            ty: AttrSchemaType::Str,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "group",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "label",
            ty: AttrSchemaType::Str,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "note",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "help",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "api",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[AttrSchema {
            name: "lib",
            ty: AttrSchemaType::Str,
            required: true,
        }],
    },
    DirectiveSchema {
        name: "since",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[],
    },
    DirectiveSchema {
        name: "image",
        kind: DirectiveKind::Inline,
        label_required: true,
        attrs: &[
            AttrSchema {
                name: "src",
                ty: AttrSchemaType::Str,
                required: true,
            },
            AttrSchema {
                name: "width",
                ty: AttrSchemaType::Num,
                required: false,
            },
            AttrSchema {
                name: "height",
                ty: AttrSchemaType::Num,
                required: false,
            },
        ],
    },
    // ── Container directives (8) ────────────────────────────────────────────
    DirectiveSchema {
        name: "details",
        kind: DirectiveKind::Container,
        label_required: true,
        attrs: &[AttrSchema {
            name: "open",
            ty: AttrSchemaType::Bool,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "troubleshoot",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[AttrSchema {
            name: "open",
            ty: AttrSchemaType::Bool,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "hint",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[AttrSchema {
            name: "open",
            ty: AttrSchemaType::Bool,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "solution",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[AttrSchema {
            name: "open",
            ty: AttrSchemaType::Bool,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "result",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[], // open is explicitly disallowed on :::result
    },
    DirectiveSchema {
        name: "figure",
        kind: DirectiveKind::Container,
        label_required: true,
        attrs: &[
            AttrSchema {
                name: "width",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "align",
                ty: AttrSchemaType::Enum(FIGURE_ALIGN),
                required: false,
            },
            AttrSchema {
                name: "columns",
                ty: AttrSchemaType::Num,
                required: false,
            },
        ],
    },
    DirectiveSchema {
        name: "walkthrough",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[],
    },
    DirectiveSchema {
        name: "qa-only",
        kind: DirectiveKind::Container,
        label_required: true,
        attrs: &[],
    },
    // ── Leaf directives (4) ─────────────────────────────────────────────────
    DirectiveSchema {
        name: "requires",
        kind: DirectiveKind::Leaf,
        label_required: true,
        attrs: &[AttrSchema {
            name: "optional",
            ty: AttrSchemaType::Bool,
            required: false,
        }],
    },
    DirectiveSchema {
        name: "diagram",
        kind: DirectiveKind::Leaf,
        label_required: true,
        attrs: &[
            AttrSchema {
                name: "alt",
                ty: AttrSchemaType::Str,
                required: true,
            },
            AttrSchema {
                name: "caption",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "src-dark",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "theme",
                ty: AttrSchemaType::Enum(DIAGRAM_THEMES),
                required: false,
            },
        ],
    },
    DirectiveSchema {
        name: "cast",
        kind: DirectiveKind::Leaf,
        label_required: true,
        attrs: &[
            AttrSchema {
                name: "rows",
                ty: AttrSchemaType::Num,
                required: false,
            },
            AttrSchema {
                name: "cols",
                ty: AttrSchemaType::Num,
                required: false,
            },
            AttrSchema {
                name: "speed",
                ty: AttrSchemaType::Num,
                required: false,
            },
            AttrSchema {
                name: "poster",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "idle-limit",
                ty: AttrSchemaType::Num,
                required: false,
            },
        ],
    },
    DirectiveSchema {
        name: "compare",
        kind: DirectiveKind::Leaf,
        label_required: false,
        attrs: &[
            AttrSchema {
                name: "before",
                ty: AttrSchemaType::Str,
                required: true,
            },
            AttrSchema {
                name: "after",
                ty: AttrSchemaType::Str,
                required: true,
            },
            AttrSchema {
                name: "labels",
                ty: AttrSchemaType::Str,
                required: false,
            },
        ],
    },
    DirectiveSchema {
        name: "playground",
        kind: DirectiveKind::Container,
        label_required: false,
        attrs: &[
            AttrSchema {
                name: "title",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "entity",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "unit",
                ty: AttrSchemaType::Bool,
                required: false,
            },
            AttrSchema {
                name: "runtime",
                ty: AttrSchemaType::Enum(&["abap", "cap", "python", "platform", "mesh"]),
                required: false,
            },
            AttrSchema {
                name: "mode",
                ty: AttrSchemaType::Enum(&["standard", "notebook", "terminal", "repl"]),
                required: false,
            },
            AttrSchema {
                name: "request",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "command",
                ty: AttrSchemaType::Str,
                required: false,
            },
            AttrSchema {
                name: "persona",
                ty: AttrSchemaType::Str,
                required: false,
            },
        ],
    },
];

fn lookup_schema(name: &str) -> Option<&'static DirectiveSchema> {
    DIRECTIVE_SCHEMAS.iter().find(|s| s.name == name)
}

/// Returns the canonical list of all registered v2 directive names supported by
/// this `tutorials-parser` build (used by `/health/ready` provenance and CI parity guards).
#[must_use]
pub fn registered_directive_names() -> Vec<&'static str> {
    DIRECTIVE_SCHEMAS.iter().map(|s| s.name).collect()
}

fn validate_attrs(
    mut attrs: BTreeMap<String, AttrValue>,
    classes: &[String],
    schema: &DirectiveSchema,
    kind: DirectiveKind,
    label: Option<&str>,
    slug: &str,
    line: usize,
) -> Result<BTreeMap<String, AttrValue>, ParserError> {
    let name = schema.name;
    if schema.kind != kind {
        return Err(ParserError::InvalidDirective(format!(
            "Directive \"{name}\" does not support kind \"{kind:?}\" ({slug}:{line})"
        )));
    }
    if schema.label_required && label.unwrap_or("").is_empty() {
        return Err(ParserError::InvalidDirective(format!(
            "Directive \"{name}\" requires a label ({slug}:{line})"
        )));
    }
    if !classes.is_empty() {
        return Err(ParserError::InvalidDirective(format!(
            "Directive \"{name}\" does not allow any CSS classes ({slug}:{line})"
        )));
    }
    for attr_def in schema.attrs {
        if attr_def.required && !attrs.contains_key(attr_def.name) {
            return Err(ParserError::InvalidDirective(format!(
                "Directive \"{name}\" requires attribute \"{}\" ({slug}:{line})",
                attr_def.name
            )));
        }
    }

    let keys: Vec<String> = attrs.keys().cloned().collect();
    for k in keys {
        let Some(def) = schema.attrs.iter().find(|a| a.name == k) else {
            return Err(ParserError::InvalidDirective(format!(
                "Directive \"{name}\" has no attribute \"{k}\" ({slug}:{line})"
            )));
        };
        let val = attrs.get(&k).unwrap().clone();
        match def.ty {
            AttrSchemaType::Str => {
                if !matches!(val, AttrValue::Str(_)) {
                    attrs.insert(k, AttrValue::Str(val.as_display_string()));
                }
            }
            AttrSchemaType::Num => match val {
                AttrValue::Num(_) => {}
                AttrValue::Str(s) => {
                    let parsed = s.parse::<f64>().map_err(|_| {
                        ParserError::InvalidDirective(format!(
                            "Attribute \"{k}\" must be a number, got \"{s}\" ({slug}:{line})"
                        ))
                    })?;
                    attrs.insert(k, AttrValue::Num(parsed));
                }
                AttrValue::Bool(b) => {
                    return Err(ParserError::InvalidDirective(format!(
                        "Attribute \"{k}\" must be a number, got \"{b}\" ({slug}:{line})"
                    )));
                }
            },
            AttrSchemaType::Bool => match val {
                AttrValue::Bool(_) => {}
                AttrValue::Str(s) if s == "true" => {
                    attrs.insert(k, AttrValue::Bool(true));
                }
                AttrValue::Str(s) if s == "false" => {
                    attrs.insert(k, AttrValue::Bool(false));
                }
                other => {
                    return Err(ParserError::InvalidDirective(format!(
                        "Attribute \"{k}\" must be a boolean, got \"{}\" ({slug}:{line})",
                        other.as_display_string()
                    )));
                }
            },
            AttrSchemaType::Enum(allowed) => {
                let s = val.as_display_string();
                if !allowed.contains(&s.as_str()) {
                    return Err(ParserError::InvalidDirective(format!(
                        "Attribute \"{k}\" must be one of [{}], got \"{s}\" ({slug}:{line})",
                        allowed.join(", ")
                    )));
                }
            }
        }
    }

    Ok(attrs)
}

static BLOCK_FENCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^( {0,3})(:{2,})([a-z][a-z0-9-]*)(?:\[([^\]]*)\])?(?:\{([^}]*)\})?[ \t]*$")
        .unwrap()
});

static INLINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r":([a-z][a-z0-9-]*)\[").unwrap());

fn is_valid_inline_prefix(line: &str, byte_pos: usize) -> bool {
    if byte_pos == 0 {
        return true;
    }
    let Some(ch) = line[..byte_pos].chars().next_back() else {
        return true;
    };
    matches!(ch, ' ' | '\t' | '(' | '[' | '{' | '"' | '\'' | '\u{00a0}')
}

fn is_closing_colon_fence(line: &str, fence_len: usize) -> bool {
    let spaces = line.bytes().take_while(|&b| b == b' ').count();
    if spaces > 3 {
        return false;
    }
    let rest = &line[spaces..];
    let colons = rest.bytes().take_while(|&b| b == b':').count();
    colons == fence_len && rest[colons..].chars().all(|c| c == ' ' || c == '\t')
}

/// Parse all registered directives from `md` (fence/inline-code/frontmatter-aware),
/// returning parsed nodes and `directive/unknown` warnings for unregistered names.
pub fn parse_directives(
    md: &str,
    slug: &str,
) -> Result<(Vec<DirectiveNode>, Vec<DirectiveWarning>), ParserError> {
    let lines: Vec<&str> = md.split('\n').collect();
    let classes = classify_lines(md);
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();

    let mut i = 0usize;
    while i < lines.len() {
        let raw_line = lines[i];
        let line_num = i + 1;

        if is_non_delimiter_line(&classes, i) {
            i += 1;
            continue;
        }

        // Leaf / Container block directive
        if let Some(caps) = BLOCK_FENCE_RE.captures(raw_line) {
            let leading = caps.get(1).map_or(0, |m| m.as_str().len());
            let colons = caps.get(2).unwrap().as_str();
            let fence_len = colons.len();
            let name = caps.get(3).unwrap().as_str();
            let label = caps.get(4).map(|m| m.as_str());
            let raw_attrs = caps.get(5).map_or("", |m| m.as_str());

            if fence_len == 2 {
                let Some(schema) = lookup_schema(name) else {
                    warnings.push(DirectiveWarning {
                        code: "directive/unknown".to_string(),
                        line: line_num,
                        message: format!("Unknown directive \":{name}\" at {slug}:{line_num}"),
                    });
                    i += 1;
                    continue;
                };
                let parsed = tokenize_attrs(raw_attrs, slug, line_num)?;
                let attrs = validate_attrs(
                    parsed.attrs,
                    &parsed.classes,
                    schema,
                    DirectiveKind::Leaf,
                    label,
                    slug,
                    line_num,
                )?;
                nodes.push(DirectiveNode {
                    name: name.to_string(),
                    kind: DirectiveKind::Leaf,
                    label: label.map(ToString::to_string),
                    attrs,
                    id: parsed.id,
                    classes: parsed.classes,
                    body: None,
                    line: line_num,
                    column: leading,
                    close_line_idx: None,
                    inline_end_col: None,
                });
                i += 1;
                continue;
            } else {
                let Some(schema) = lookup_schema(name) else {
                    warnings.push(DirectiveWarning {
                        code: "directive/unknown".to_string(),
                        line: line_num,
                        message: format!("Unknown directive \":{name}\" at {slug}:{line_num}"),
                    });
                    i += 1;
                    continue;
                };

                let mut body_end = None;
                for (j, l) in lines.iter().enumerate().skip(i + 1) {
                    if is_closing_colon_fence(l, fence_len) {
                        body_end = Some(j);
                        break;
                    }
                }
                let Some(end_idx) = body_end else {
                    return Err(ParserError::InvalidDirective(format!(
                        "Container directive \":::{name}\" has no closing fence ({slug}:{line_num})"
                    )));
                };

                let parsed = tokenize_attrs(raw_attrs, slug, line_num)?;
                let attrs = validate_attrs(
                    parsed.attrs,
                    &parsed.classes,
                    schema,
                    DirectiveKind::Container,
                    label,
                    slug,
                    line_num,
                )?;

                let body = lines[i + 1..end_idx].join("\n");
                nodes.push(DirectiveNode {
                    name: name.to_string(),
                    kind: DirectiveKind::Container,
                    label: label.map(ToString::to_string),
                    attrs,
                    id: parsed.id,
                    classes: parsed.classes,
                    body: Some(body),
                    line: line_num,
                    column: leading,
                    close_line_idx: Some(end_idx),
                    inline_end_col: None,
                });
                i = end_idx + 1;
                continue;
            }
        }

        // Inline directives
        let masked_line = mask_inline_code(raw_line);
        let mbytes = masked_line.as_bytes();
        for caps in INLINE_RE.captures_iter(&masked_line) {
            let full = caps.get(0).unwrap();
            let match_start = full.start();
            if !is_valid_inline_prefix(&masked_line, match_start) {
                continue;
            }
            let name = caps.get(1).unwrap().as_str();
            let label_start = full.end();
            let mut depth = 1usize;
            let mut label_end = None;
            let mut k = label_start;
            while k < mbytes.len() {
                if mbytes[k] == b'[' {
                    depth += 1;
                } else if mbytes[k] == b']' {
                    depth -= 1;
                    if depth == 0 {
                        label_end = Some(k);
                        break;
                    }
                }
                k += 1;
            }
            let Some(label_end_idx) = label_end else {
                continue;
            };

            let label = &raw_line[label_start..label_end_idx];
            let mut raw_attrs = "";
            let mut after_directive = label_end_idx + 1;
            if after_directive < mbytes.len() && mbytes[after_directive] == b'{' {
                let mut brace_depth = 1usize;
                let attr_start = after_directive + 1;
                let mut attr_end = None;
                let mut b = attr_start;
                while b < mbytes.len() {
                    if mbytes[b] == b'{' {
                        brace_depth += 1;
                    } else if mbytes[b] == b'}' {
                        brace_depth -= 1;
                        if brace_depth == 0 {
                            attr_end = Some(b);
                            break;
                        }
                    }
                    b += 1;
                }
                if let Some(ae) = attr_end {
                    raw_attrs = &raw_line[attr_start..ae];
                    after_directive = ae + 1;
                }
            }

            let Some(schema) = lookup_schema(name) else {
                warnings.push(DirectiveWarning {
                    code: "directive/unknown".to_string(),
                    line: line_num,
                    message: format!("Unknown directive \":{name}\" at {slug}:{line_num}"),
                });
                continue;
            };

            let parsed = tokenize_attrs(raw_attrs, slug, line_num)?;
            let attrs = validate_attrs(
                parsed.attrs,
                &parsed.classes,
                schema,
                DirectiveKind::Inline,
                Some(label),
                slug,
                line_num,
            )?;

            nodes.push(DirectiveNode {
                name: name.to_string(),
                kind: DirectiveKind::Inline,
                label: Some(label.to_string()),
                attrs,
                id: parsed.id,
                classes: parsed.classes,
                body: None,
                line: line_num,
                column: match_start,
                close_line_idx: None,
                inline_end_col: Some(after_directive),
            });
        }

        i += 1;
    }

    Ok((nodes, warnings))
}

// ─── Directive Rendering Helpers ────────────────────────────────────────────

fn is_single_printable_key(token: &str) -> bool {
    let mut chars = token.chars();
    let Some(ch) = chars.next() else {
        return false;
    };
    if chars.next().is_some() {
        return false;
    }
    ch.is_ascii_alphanumeric() || "`~!@#$%^&*()_-+=[]{};:'\",.<>?/\\|".contains(ch)
}

fn parse_key_tokens(combo: &str, slug: &str, line: usize) -> Result<Vec<String>, ParserError> {
    let tokens: Vec<String> = combo.split('+').map(|t| t.trim().to_string()).collect();
    for tok in &tokens {
        if !KNOWN_KEYS.contains(&tok.as_str()) && !is_single_printable_key(tok) {
            return Err(ParserError::InvalidDirective(format!(
                "Unknown key token \"{tok}\" in :kbd directive ({slug}:{line})"
            )));
        }
    }
    Ok(tokens)
}

fn format_keys(tokens: &[String], mac: bool) -> String {
    if mac {
        tokens
            .iter()
            .map(|t| match t.as_str() {
                "Mod" => "⌘",
                "Alt" => "⌥",
                "Shift" => "⇧",
                "Ctrl" => "⌃",
                "Enter" | "Return" => "↩",
                other => other,
            })
            .collect::<Vec<_>>()
            .join("")
    } else {
        tokens
            .iter()
            .map(|t| match t.as_str() {
                "Mod" => "Ctrl",
                other => other,
            })
            .collect::<Vec<_>>()
            .join("+")
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    let mut curr = vec![0usize; bc.len() + 1];
    for i in 1..=ac.len() {
        curr[0] = i;
        for j in 1..=bc.len() {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            curr[j] = (curr[j - 1] + 1).min(prev[j] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bc.len()]
}

fn find_icon_suggestions(name: &str) -> String {
    let mut scored: Vec<(&str, usize)> = ICON_ALLOWLIST
        .iter()
        .map(|ic| (ic.as_str(), levenshtein(name, ic)))
        .collect();
    scored.sort_by_key(|&(_, d)| d);
    scored
        .into_iter()
        .take(2)
        .map(|(ic, _)| format!("\"{ic}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

fn title_case_kebab(name: &str) -> String {
    name.split('-')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_shortcode(
    shortcode_name: &str,
    kind: DirectiveKind,
    params: &[(&str, String)],
    body: Option<&str>,
) -> String {
    let mut rendered_params = Vec::with_capacity(params.len());
    for (k, v) in params {
        rendered_params.push(format!("{k}=\"{}\"", escape_shortcode_param(v)));
    }
    let param_str = if rendered_params.is_empty() {
        String::new()
    } else {
        format!(" {}", rendered_params.join(" "))
    };
    match kind {
        DirectiveKind::Container => {
            let inner = body.unwrap_or("");
            format!(
                "{{{{% {shortcode_name}{param_str} %}}}}\n{inner}\n{{{{% /{shortcode_name} %}}}}"
            )
        }
        DirectiveKind::Inline | DirectiveKind::Leaf => {
            format!("{{{{< {shortcode_name}{param_str} >}}}}")
        }
    }
}

static WALKTHROUGH_OPEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(`{3,})([\w]*)").unwrap());
static WALKTHROUGH_NOTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\d+\.|[-*])\s*\{(\d+)(?:-(\d+))?\}(.*)$").unwrap());
static ATX_HEADING_LINE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^#{1,6} ").unwrap());

fn render_walkthrough(node: &DirectiveNode, slug: &str) -> Result<(String, String), ParserError> {
    let body = node.body.as_deref().unwrap_or("");
    let lines: Vec<&str> = body.split('\n').collect();

    let mut open_idx = None;
    let mut fence_len = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if let Some(caps) = WALKTHROUGH_OPEN_RE.captures(line) {
            open_idx = Some(i);
            fence_len = caps[1].len();
            break;
        }
    }
    let Some(open) = open_idx else {
        return Ok((String::new(), strip_dangerous_html(body, false)));
    };

    let mut close_idx = None;
    for (i, line) in lines.iter().enumerate().skip(open + 1) {
        let ticks = line.bytes().take_while(|&b| b == b'`').count();
        if ticks >= fence_len && line[ticks..].trim().is_empty() {
            close_idx = Some(i);
            break;
        }
    }
    let Some(close) = close_idx else {
        return Ok((String::new(), strip_dangerous_html(body, false)));
    };

    let line_count = close - open - 1;
    let code_part = lines[open..=close].join("\n");
    let notes_part = lines[close + 1..].join("\n").trim_start().to_string();

    for line in notes_part.split('\n') {
        if let Some(caps) = WALKTHROUGH_NOTE_RE.captures(line) {
            let start: usize = caps[1].parse().unwrap_or(0);
            let end: usize = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .unwrap_or(start);
            if start < 1 || start > line_count || end > line_count || end < start {
                let ref_str = caps.get(2).map_or_else(
                    || caps[1].to_string(),
                    |m| format!("{}-{}", &caps[1], m.as_str()),
                );
                return Err(ParserError::InvalidDirective(format!(
                    "walkthrough: line reference {{{ref_str}}} is out of range (fence has {line_count} lines) ({slug}:{})",
                    node.line
                )));
            }
        }
    }

    Ok((code_part, strip_dangerous_html(&notes_part, false)))
}

struct PlaygroundFileEntry {
    name: String,
    lang: String,
    content: String,
}

static ABAP_CDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|\n)\s*(?:@AbapCatalog|@AccessControl|define\s+(?:root\s+)?(?:view\s+entity|custom\s+entity|abstract\s+entity|table\s+function|behavior\s+for)\b|annotate\s+view\b|grant\s+select\s+on\b|as\s+select\s+from\s+/)",
    )
    .unwrap()
});

static CAP_SERVICE_CDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:^|\n)\s*service\s+[A-Za-z_][A-Za-z0-9_.]*\s*(?:\(|\{|as\b)").unwrap()
});

static PLAYGROUND_FILE_ATTR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:file|title|name)=["']?([^"'\s\]]+)["']?"#).unwrap());

static PERCENT_CELL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*# %%(?:[ \t]|$)").unwrap());

const PLATFORM_CONFIG_BASENAMES: &[&str] = &[
    "mta.yaml",
    "mta.yml",
    "xs-app.json",
    "xs-security.json",
    "manifest.yaml",
    "manifest.yml",
    "destinations.json",
];

fn base_name_lower(file_path: &str) -> String {
    file_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn pick_unique_name(preferred: &str, fallback: String, used_names: &mut HashSet<String>) -> String {
    if !used_names.contains(preferred) {
        used_names.insert(preferred.to_string());
        preferred.to_string()
    } else {
        used_names.insert(fallback.clone());
        fallback
    }
}

fn extract_playground_files(
    body: &str,
    explicit_runtime: Option<&str>,
) -> Vec<PlaygroundFileEntry> {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut files = Vec::new();
    let mut used_names = HashSet::new();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed_start = lines[i].trim_start_matches([' ', '\t']);
        let fence_char = if trimmed_start.starts_with("```") {
            Some('`')
        } else if trimmed_start.starts_with("~~~") {
            Some('~')
        } else {
            None
        };
        let Some(fc) = fence_char else {
            i += 1;
            continue;
        };
        let marker_len = trimmed_start.chars().take_while(|&c| c == fc).count();
        let info = trimmed_start[marker_len..].trim();

        let mut close_idx = i + 1;
        while close_idx < lines.len() {
            let ct = lines[close_idx].trim_start_matches([' ', '\t']);
            let run = ct.chars().take_while(|&c| c == fc).count();
            if run >= marker_len && ct[run..].trim().is_empty() {
                break;
            }
            close_idx += 1;
        }

        let mut content = lines[i + 1..close_idx].join("\n");
        content.push('\n');

        let raw_lang = info
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '+' && c != '-')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("abap")
            .to_ascii_lowercase();

        let mut file_name = String::new();
        if let Some(lb) = info.find('[')
            && let Some(rb_rel) = info[lb + 1..].find(']')
        {
            file_name = info[lb + 1..lb + 1 + rb_rel].trim().to_string();
        }
        if file_name.is_empty()
            && let Some(caps) = PLAYGROUND_FILE_ATTR_RE.captures(info)
            && let Some(m) = caps.get(1)
        {
            file_name = m.as_str().trim().to_string();
        }
        if file_name.is_empty() {
            let idx = files.len() + 1;
            file_name = match raw_lang.as_str() {
                "ddls" | "asddls" => pick_unique_name(
                    "zi_view.ddls.asddls",
                    format!("zi_view_{idx}.ddls.asddls"),
                    &mut used_names,
                ),
                "bdef" | "asbdef" => pick_unique_name(
                    "zi_view.bdef.asbdef",
                    format!("zi_view_{idx}.bdef.asbdef"),
                    &mut used_names,
                ),
                "cds" => {
                    if explicit_runtime == Some("abap") || ABAP_CDS_RE.is_match(&content) {
                        pick_unique_name(
                            "zi_view.ddls.asddls",
                            format!("zi_view_{idx}.ddls.asddls"),
                            &mut used_names,
                        )
                    } else if CAP_SERVICE_CDS_RE.is_match(&content) {
                        pick_unique_name(
                            "srv/service.cds",
                            format!("srv/service_{idx}.cds"),
                            &mut used_names,
                        )
                    } else {
                        pick_unique_name(
                            "db/schema.cds",
                            format!("db/schema_{idx}.cds"),
                            &mut used_names,
                        )
                    }
                }
                "js" | "javascript" | "mjs" | "cjs" => pick_unique_name(
                    "srv/service.js",
                    format!("srv/service_{idx}.js"),
                    &mut used_names,
                ),
                "ipynb" | "notebook" => pick_unique_name(
                    "notebook.ipynb",
                    format!("notebook_{idx}.ipynb"),
                    &mut used_names,
                ),
                "py" | "python" => {
                    pick_unique_name("main.py", format!("script_{idx}.py"), &mut used_names)
                }
                "md" | "markdown" => {
                    pick_unique_name("notes.md", format!("notes_{idx}.md"), &mut used_names)
                }
                "yaml" | "yml" => {
                    pick_unique_name("mta.yaml", format!("config_{idx}.yaml"), &mut used_names)
                }
                "json" => {
                    pick_unique_name("xs-app.json", format!("config_{idx}.json"), &mut used_names)
                }
                "csv" => pick_unique_name(
                    "db/data/Books.csv",
                    format!("db/data/data_{idx}.csv"),
                    &mut used_names,
                ),
                "sh" | "bash" | "console" | "shell" => {
                    pick_unique_name("commands.sh", format!("commands_{idx}.sh"), &mut used_names)
                }
                _ => pick_unique_name("demo.abap", format!("part_{idx}.abap"), &mut used_names),
            };
        } else {
            used_names.insert(file_name.clone());
        }

        files.push(PlaygroundFileEntry {
            name: file_name,
            lang: raw_lang,
            content,
        });
        i = close_idx + 1;
    }

    if files.is_empty() && !normalized.trim().is_empty() {
        files.push(PlaygroundFileEntry {
            name: "demo.abap".into(),
            lang: "abap".into(),
            content: format!("{}\n", normalized.trim()),
        });
    }

    files
}

fn detect_playground_runtime(
    files: &[PlaygroundFileEntry],
    explicit_runtime: Option<&str>,
    explicit_mode: Option<&str>,
) -> &'static str {
    if let Some(rt) = explicit_runtime {
        match rt {
            "abap" => return "abap",
            "cap" => return "cap",
            "python" => return "python",
            "platform" => return "platform",
            "mesh" => return "mesh",
            _ => {}
        }
    }

    let mut has_abap = false;
    let mut has_cap = false;
    let mut has_python = false;
    let mut has_platform = false;

    for f in files {
        let low_name = f.name.to_ascii_lowercase();
        let base = base_name_lower(&f.name);
        let lang = f.lang.to_ascii_lowercase();

        if lang == "md" || lang == "markdown" || low_name.ends_with(".md") {
            continue;
        }

        let is_abap = matches!(
            lang.as_str(),
            "abap" | "ddls" | "asddls" | "bdef" | "asbdef" | "ddlx" | "dcls" | "srvd"
        ) || low_name.ends_with(".abap")
            || low_name.ends_with(".asddls")
            || low_name.ends_with(".ddls")
            || low_name.ends_with(".asbdef")
            || low_name.ends_with(".bdef")
            || low_name.ends_with(".asddlxs")
            || low_name.ends_with(".asdcls")
            || low_name.ends_with(".srvdsrv")
            || (lang == "cds" && ABAP_CDS_RE.is_match(&f.content));

        if is_abap {
            has_abap = true;
            continue;
        }

        let is_python = matches!(lang.as_str(), "py" | "python" | "ipynb" | "notebook")
            || low_name.ends_with(".py")
            || low_name.ends_with(".ipynb");
        if is_python {
            has_python = true;
            continue;
        }

        let is_platform = PLATFORM_CONFIG_BASENAMES.contains(&base.as_str())
            || matches!(
                lang.as_str(),
                "yaml" | "yml" | "sh" | "bash" | "console" | "shell"
            )
            || low_name.ends_with(".yaml")
            || low_name.ends_with(".yml")
            || low_name.ends_with(".sh")
            || ((lang == "json" || low_name.ends_with(".json")) && base != "package.json");
        if is_platform {
            has_platform = true;
            continue;
        }

        let is_cap = matches!(
            lang.as_str(),
            "cds" | "js" | "javascript" | "mjs" | "cjs" | "ts" | "typescript" | "csv"
        ) || low_name.ends_with(".cds")
            || low_name.ends_with(".js")
            || low_name.ends_with(".mjs")
            || low_name.ends_with(".cjs")
            || low_name.ends_with(".ts")
            || low_name.ends_with(".csv")
            || base == "package.json";
        if is_cap {
            has_cap = true;
        }
    }

    if (has_cap && has_platform) || (has_cap && has_python) || (has_python && has_platform) {
        return "mesh";
    }
    if has_abap && (has_cap || has_python || has_platform) {
        return "mesh";
    }
    if has_cap {
        return "cap";
    }
    if has_python {
        return "python";
    }
    if has_platform {
        return "platform";
    }
    match explicit_mode {
        Some("notebook") => "python",
        Some("terminal") => "platform",
        Some("repl") => "cap",
        _ => "abap",
    }
}

fn has_multiple_percent_cells(content: &str) -> bool {
    let mut matches = PERCENT_CELL_RE.find_iter(content);
    let Some(first) = matches.next() else {
        return false;
    };
    if matches.next().is_some() {
        return true;
    }
    first.start() > 0 && !content[..first.start()].trim().is_empty()
}

fn detect_playground_mode(
    files: &[PlaygroundFileEntry],
    runtime: &str,
    explicit_mode: Option<&str>,
) -> &'static str {
    if let Some(m) = explicit_mode {
        match m {
            "standard" => return "standard",
            "notebook" => return "notebook",
            "terminal" => return "terminal",
            "repl" => return "repl",
            _ => {}
        }
    }

    for f in files {
        let low_name = f.name.to_ascii_lowercase();
        let lang = f.lang.to_ascii_lowercase();
        if low_name.ends_with(".ipynb") || lang == "ipynb" || lang == "notebook" {
            return "notebook";
        }
    }

    if runtime == "python" {
        for f in files {
            let low_name = f.name.to_ascii_lowercase();
            let lang = f.lang.to_ascii_lowercase();
            if (low_name.ends_with(".py") || lang == "py" || lang == "python")
                && has_multiple_percent_cells(&f.content)
            {
                return "notebook";
            }
        }
    }

    "standard"
}

fn playground_files_to_json(files: &[PlaygroundFileEntry]) -> String {
    let arr: Vec<serde_json::Value> = files
        .iter()
        .map(|f| {
            serde_json::json!({
                "name": f.name,
                "lang": f.lang,
                "content": f.content,
            })
        })
        .collect();
    serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
}

fn render_node(node: &DirectiveNode, ctx: &ExpandDirectivesContext) -> Result<String, ParserError> {
    let repo = ctx.repo.as_deref().unwrap_or("");
    let branch = ctx.branch.as_deref().unwrap_or("main");
    let slug = &ctx.slug;
    let label = node.label.as_deref().unwrap_or("");
    let as_html = ctx.output_format == DirectiveOutputFormat::Html;

    match node.name.as_str() {
        "ui" => {
            let ui_type = node
                .attrs
                .get("type")
                .map(AttrValue::as_display_string)
                .unwrap_or_default();
            if as_html {
                let cls = if ui_type.is_empty() {
                    "tut-ui".to_string()
                } else {
                    format!("tut-ui tut-ui--{}", escape_html(&ui_type))
                };
                let type_attr = if ui_type.is_empty() {
                    String::new()
                } else {
                    format!(r#" data-ui-type="{}""#, escape_html(&ui_type))
                };
                return Ok(format!(
                    r#"<span class="{cls}"{type_attr}>{}</span>"#,
                    escape_html(label)
                ));
            }
            Ok(build_shortcode(
                "tut-ui",
                DirectiveKind::Inline,
                &[("label", label.to_string()), ("type", ui_type)],
                None,
            ))
        }
        "menu" => {
            if as_html {
                let mut segments = Vec::new();
                for part in label.split(" > ") {
                    if part.contains('→') {
                        for sub in part.split('→') {
                            segments.push(sub.trim());
                        }
                    } else {
                        segments.push(part);
                    }
                }
                let aria = segments.join(", then ");
                let mut items = String::new();
                for (idx, seg) in segments.iter().enumerate() {
                    if idx > 0 {
                        items
                            .push_str(r#"<span class="tut-menu__sep" aria-hidden="true">›</span>"#);
                    }
                    items.push_str(&format!(
                        r#"<span class="tut-menu__item">{}</span>"#,
                        escape_html(seg)
                    ));
                }
                return Ok(format!(
                    r#"<span class="tut-menu" aria-label="{}">{items}</span>"#,
                    escape_html(&aria)
                ));
            }
            Ok(build_shortcode(
                "tut-menu",
                DirectiveKind::Inline,
                &[("label", label.to_string())],
                None,
            ))
        }
        "kbd" => {
            let tokens = parse_key_tokens(label, slug, node.line)?;
            let win = node
                .attrs
                .get("win")
                .and_then(AttrValue::as_str)
                .map_or_else(|| format_keys(&tokens, false), ToString::to_string);
            let mac = node
                .attrs
                .get("mac")
                .and_then(AttrValue::as_str)
                .map_or_else(|| format_keys(&tokens, true), ToString::to_string);
            let linux = node
                .attrs
                .get("linux")
                .and_then(AttrValue::as_str)
                .map_or_else(|| format_keys(&tokens, false), ToString::to_string);
            if as_html {
                return Ok(format!(
                    r#"<kbd class="tut-kbd" data-kbd data-win="{}" data-mac="{}" data-linux="{}" aria-label="{}">{}</kbd>"#,
                    escape_html(&win),
                    escape_html(&mac),
                    escape_html(&linux),
                    escape_html(&win),
                    escape_html(&win),
                ));
            }
            Ok(build_shortcode(
                "tut-kbd",
                DirectiveKind::Inline,
                &[
                    ("label", label.to_string()),
                    ("win", win),
                    ("mac", mac),
                    ("linux", linux),
                ],
                None,
            ))
        }
        "icon" => {
            if !ICON_SET.contains(label) {
                let suggestions = find_icon_suggestions(label);
                return Err(ParserError::InvalidDirective(format!(
                    "Unknown icon \"{label}\". Did you mean: {suggestions}? ({slug}:{})",
                    node.line
                )));
            }
            let display_label = node
                .attrs
                .get("label")
                .and_then(AttrValue::as_str)
                .map_or_else(|| title_case_kebab(label), ToString::to_string);
            if as_html {
                return Ok(escape_html(&display_label));
            }
            Ok(build_shortcode(
                "tut-icon",
                DirectiveKind::Inline,
                &[("name", label.to_string()), ("label", display_label)],
                None,
            ))
        }
        "ask" => {
            let char_len = label.chars().count();
            if char_len > 300 {
                return Err(ParserError::InvalidDirective(format!(
                    "\":ask\" prompt must be 300 characters or fewer (got {char_len}) ({slug}:{})",
                    node.line
                )));
            }
            if as_html {
                return Ok(format!("Ask Joule: \"{}\"", escape_html(label)));
            }
            Ok(build_shortcode(
                "tut-ask",
                DirectiveKind::Inline,
                &[("label", label.to_string()), ("prompt", label.to_string())],
                None,
            ))
        }
        "spoiler" => {
            if as_html {
                return Ok(format!(
                    r#"<span class="tut-spoiler">{}</span>"#,
                    escape_html(label)
                ));
            }
            Ok(build_shortcode(
                "tut-spoiler",
                DirectiveKind::Inline,
                &[("label", label.to_string()), ("text", label.to_string())],
                None,
            ))
        }
        "tutorial" => {
            let target_slug = label.to_ascii_lowercase();
            let display = node
                .attrs
                .get("label")
                .and_then(AttrValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&target_slug)
                .to_string();
            let href = format!("/tutorials/{target_slug}");
            if as_html {
                return Ok(format!(
                    r#"<a class="tut-xref" href="{}" data-slug="{}">{}</a>"#,
                    escape_html(&href),
                    escape_html(&target_slug),
                    escape_html(&display),
                ));
            }
            Ok(build_shortcode(
                "tut-tutorial",
                DirectiveKind::Inline,
                &[("label", display), ("slug", target_slug), ("href", href)],
                None,
            ))
        }
        "mission" | "group" => {
            let kind_name = node.name.as_str();
            let raw_slug = label.to_ascii_lowercase();
            let prefix = format!("{kind_name}-");
            let clean_slug = raw_slug
                .strip_prefix(&prefix)
                .unwrap_or(&raw_slug)
                .to_string();
            let display = node
                .attrs
                .get("label")
                .and_then(AttrValue::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&clean_slug)
                .to_string();
            let href = format!("/tutorials/{kind_name}-{clean_slug}");
            if as_html {
                return Ok(format!(
                    r#"<a class="tut-xref" href="{}" data-{kind_name}-slug="{}">{}</a>"#,
                    escape_html(&href),
                    escape_html(&clean_slug),
                    escape_html(&display),
                ));
            }
            Ok(build_shortcode(
                &format!("tut-{kind_name}"),
                DirectiveKind::Inline,
                &[("label", display), ("slug", clean_slug), ("href", href)],
                None,
            ))
        }
        "note" => {
            if label.is_empty() || !label.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParserError::InvalidDirective(format!(
                    "SAP Note number must be digits only, got \"{label}\" ({slug}:{})",
                    node.line
                )));
            }
            let display = format!("SAP Note {label}");
            let href = format!("https://me.sap.com/notes/{label}");
            if as_html {
                return Ok(format!(
                    r#"<a href="{}" rel="noopener noreferrer" target="_blank">{}</a>"#,
                    escape_html(&href),
                    escape_html(&display),
                ));
            }
            Ok(build_shortcode(
                "tut-note",
                DirectiveKind::Inline,
                &[("label", display), ("href", href)],
                None,
            ))
        }
        "help" => {
            let href = format!("https://help.sap.com/docs/{label}");
            if as_html {
                return Ok(format!(
                    r#"<a href="{}" rel="noopener noreferrer" target="_blank">{}</a>"#,
                    escape_html(&href),
                    escape_html(label),
                ));
            }
            Ok(build_shortcode(
                "tut-help",
                DirectiveKind::Inline,
                &[("label", label.to_string()), ("href", href)],
                None,
            ))
        }
        "api" => {
            let lib = node
                .attrs
                .get("lib")
                .map(AttrValue::as_display_string)
                .unwrap_or_default();
            let Some((_, template)) = API_LIBS.iter().find(|&&(k, _)| k == lib) else {
                let known = API_LIBS
                    .iter()
                    .map(|&(k, _)| k)
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(ParserError::InvalidDirective(format!(
                    "Unknown API library \"{lib}\" (known: {known}) ({slug}:{})",
                    node.line
                )));
            };
            let href = template.replace("{{symbol}}", label);
            if as_html {
                return Ok(format!(
                    r#"<a href="{}" rel="noopener noreferrer" target="_blank"><code>{}</code></a>"#,
                    escape_html(&href),
                    escape_html(label),
                ));
            }
            Ok(build_shortcode(
                "tut-api",
                DirectiveKind::Inline,
                &[("symbol", label.to_string()), ("lib", lib), ("href", href)],
                None,
            ))
        }
        "since" => {
            if as_html {
                return Ok(format!(
                    r#"<span class="tut-since-tag">{}</span>"#,
                    escape_html(label)
                ));
            }
            Ok(build_shortcode(
                "tut-since",
                DirectiveKind::Inline,
                &[("label", label.to_string())],
                None,
            ))
        }
        "image" => {
            let raw_src = node
                .attrs
                .get("src")
                .map(AttrValue::as_display_string)
                .unwrap_or_default();
            let src = resolve_src(&raw_src, repo, branch, slug);
            let mut params = vec![("label", label.to_string()), ("src", src)];
            if let Some(w) = node.attrs.get("width") {
                params.push(("width", w.as_display_string()));
            }
            if let Some(h) = node.attrs.get("height") {
                params.push(("height", h.as_display_string()));
            }
            Ok(build_shortcode(
                "tut-image",
                DirectiveKind::Inline,
                &params,
                None,
            ))
        }
        "details" | "troubleshoot" | "hint" | "solution" | "result" => {
            let mut params: Vec<(&str, String)> = Vec::new();
            if !label.is_empty() {
                params.push(("label", label.to_string()));
            }
            params.push(("type", node.name.clone()));
            if !label.is_empty() {
                params.push(("title", label.to_string()));
            }
            if matches!(node.attrs.get("open"), Some(AttrValue::Bool(true))) {
                params.push(("open", "true".to_string()));
            }
            Ok(build_shortcode(
                "tut-alert",
                DirectiveKind::Container,
                &params,
                node.body.as_deref(),
            ))
        }
        "figure" => {
            let mut params = vec![("label", label.to_string())];
            if let Some(w) = node.attrs.get("width") {
                params.push(("width", w.as_display_string()));
            }
            if let Some(a) = node.attrs.get("align") {
                params.push(("align", a.as_display_string()));
            }
            if let Some(c) = node.attrs.get("columns") {
                params.push(("columns", c.as_display_string()));
            }
            Ok(build_shortcode(
                "tut-figure",
                DirectiveKind::Container,
                &params,
                node.body.as_deref(),
            ))
        }
        "walkthrough" => {
            let (code, notes) = render_walkthrough(node, slug)?;
            Ok(build_shortcode(
                "tut-walkthrough",
                DirectiveKind::Container,
                &[("code", code), ("notes", notes)],
                Some(""),
            ))
        }
        "playground" => {
            let explicit_runtime = node
                .attrs
                .get("runtime")
                .map(|v| v.as_display_string().trim().to_ascii_lowercase());
            let explicit_mode = node
                .attrs
                .get("mode")
                .map(|v| v.as_display_string().trim().to_ascii_lowercase());
            let files = extract_playground_files(
                node.body.as_deref().unwrap_or(""),
                explicit_runtime.as_deref(),
            );
            let runtime = detect_playground_runtime(
                &files,
                explicit_runtime.as_deref(),
                explicit_mode.as_deref(),
            );
            let mode = detect_playground_mode(&files, runtime, explicit_mode.as_deref());
            let files_json = playground_files_to_json(&files);

            let mut params = vec![("files", files_json)];
            if runtime != "abap" || explicit_runtime.is_some() {
                params.push(("runtime", runtime.to_string()));
            }
            if mode != "standard" {
                params.push(("mode", mode.to_string()));
            }
            if let Some(t) = node.attrs.get("title") {
                let s = t.as_display_string().trim().to_string();
                if !s.is_empty() {
                    params.push(("title", s));
                }
            }
            if let Some(e) = node.attrs.get("entity") {
                let s = e.as_display_string().trim().to_string();
                if !s.is_empty() {
                    params.push(("entity", s));
                }
            }
            if matches!(node.attrs.get("unit"), Some(AttrValue::Bool(true))) {
                params.push(("unit", "true".to_string()));
            }
            if let Some(r) = node.attrs.get("request") {
                let s = r.as_display_string().trim().to_string();
                if !s.is_empty() {
                    params.push(("request", s));
                }
            }
            if let Some(c) = node.attrs.get("command") {
                let s = c.as_display_string().trim().to_string();
                if !s.is_empty() {
                    params.push(("command", s));
                }
            }
            if let Some(p) = node.attrs.get("persona") {
                let s = p.as_display_string().trim().to_string();
                if !s.is_empty() {
                    params.push(("persona", s));
                }
            }
            Ok(build_shortcode(
                "tut-playground",
                DirectiveKind::Container,
                &params,
                Some(""),
            ))
        }
        "qa-only" => {
            let body = node.body.as_deref().unwrap_or("");
            for line in body.split('\n') {
                if ATX_HEADING_LINE_RE.is_match(line) {
                    return Err(ParserError::InvalidDirective(format!(
                        "Step heading inside qa-only block is not allowed — it would alter step numbering on PROD ({slug}:{})",
                        node.line
                    )));
                }
            }
            if ctx.channel == Channel::Prod {
                return Ok(String::new());
            }
            Ok(build_shortcode(
                "tut-qa-only",
                DirectiveKind::Container,
                &[("label", label.to_string()), ("reason", label.to_string())],
                Some(body),
            ))
        }
        "requires" => {
            let target_slug = label.to_ascii_lowercase();
            let optional = matches!(node.attrs.get("optional"), Some(AttrValue::Bool(true)));
            if as_html {
                return Ok(format!(
                    r#"<div class="tut-prereq-card" data-slug="{}"><a href="/tutorials/{}"><span class="prereq-title">{}</span><span class="prereq-meta">0 min</span></a><span class="prereq-status" aria-live="polite"></span></div>"#,
                    escape_html(&target_slug),
                    escape_html(&target_slug),
                    escape_html(&target_slug),
                ));
            }
            Ok(build_shortcode(
                "tut-requires",
                DirectiveKind::Leaf,
                &[
                    ("label", label.to_string()),
                    ("slug", target_slug.clone()),
                    ("title", target_slug),
                    ("time", "0".to_string()),
                    (
                        "optional",
                        if optional { "true" } else { "false" }.to_string(),
                    ),
                ],
                None,
            ))
        }
        "diagram" => {
            let alt = node
                .attrs
                .get("alt")
                .map(AttrValue::as_display_string)
                .unwrap_or_default();
            if alt.is_empty() {
                return Err(ParserError::InvalidDirective(format!(
                    "::diagram requires an alt attribute ({slug}:{})",
                    node.line
                )));
            }
            let src = resolve_src(label, repo, branch, slug);
            let mut params = vec![("label", label.to_string()), ("src", src), ("alt", alt)];
            if let Some(c) = node.attrs.get("caption") {
                params.push(("caption", c.as_display_string()));
            }
            if let Some(sd) = node.attrs.get("src-dark") {
                params.push((
                    "src-dark",
                    resolve_src(&sd.as_display_string(), repo, branch, slug),
                ));
            }
            if let Some(t) = node.attrs.get("theme") {
                params.push(("theme", t.as_display_string()));
            }
            Ok(build_shortcode(
                "tut-diagram",
                DirectiveKind::Leaf,
                &params,
                None,
            ))
        }
        "cast" => {
            let src = resolve_src(label, repo, branch, slug);
            let mut params = vec![("label", label.to_string()), ("src", src)];
            for key in ["rows", "cols", "speed", "poster", "idle-limit"] {
                if let Some(v) = node.attrs.get(key) {
                    params.push((key, v.as_display_string()));
                }
            }
            Ok(build_shortcode(
                "tut-cast",
                DirectiveKind::Leaf,
                &params,
                None,
            ))
        }
        "compare" => {
            let before = resolve_src(
                &node
                    .attrs
                    .get("before")
                    .map(AttrValue::as_display_string)
                    .unwrap_or_default(),
                repo,
                branch,
                slug,
            );
            let after = resolve_src(
                &node
                    .attrs
                    .get("after")
                    .map(AttrValue::as_display_string)
                    .unwrap_or_default(),
                repo,
                branch,
                slug,
            );
            let mut params = vec![("before", before), ("after", after)];
            if let Some(lbls) = node.attrs.get("labels") {
                params.push(("labels", lbls.as_display_string()));
            }
            Ok(build_shortcode(
                "tut-compare",
                DirectiveKind::Leaf,
                &params,
                None,
            ))
        }
        other => Err(ParserError::InvalidDirective(format!(
            "Unhandled directive \"{other}\" ({slug}:{})",
            node.line
        ))),
    }
}

/// Parse and expand all registered directives in `body` to Hugo shortcodes (or HTML),
/// leaving unknown directives byte-for-byte unchanged and returning their warnings.
pub fn expand_directives(
    body: &str,
    ctx: &ExpandDirectivesContext,
) -> Result<(String, Vec<DirectiveWarning>), ParserError> {
    let (nodes, warnings) = parse_directives(body, &ctx.slug)?;
    if nodes.is_empty() {
        return Ok((body.to_string(), warnings));
    }

    let mut lines: Vec<String> = body.split('\n').map(ToString::to_string).collect();

    // Sort back-to-front by line (descending), then column (descending) so splices keep earlier offsets valid.
    let mut sorted = nodes;
    sorted.sort_by(|a, b| b.line.cmp(&a.line).then_with(|| b.column.cmp(&a.column)));

    for node in &sorted {
        let rendered = render_node(node, ctx)?;
        let line_idx = node.line.saturating_sub(1);
        if line_idx >= lines.len() {
            continue;
        }
        match node.kind {
            DirectiveKind::Leaf => {
                lines[line_idx] = rendered;
            }
            DirectiveKind::Container => {
                let close_idx = node.close_line_idx.unwrap_or(line_idx).min(lines.len() - 1);
                let replacement: Vec<String> =
                    rendered.split('\n').map(ToString::to_string).collect();
                lines.splice(line_idx..=close_idx, replacement);
            }
            DirectiveKind::Inline => {
                let start = node.column;
                let end = node.inline_end_col.unwrap_or(start);
                if start <= end && end <= lines[line_idx].len() {
                    let mut rebuilt = String::with_capacity(
                        lines[line_idx].len() - (end - start) + rendered.len(),
                    );
                    rebuilt.push_str(&lines[line_idx][..start]);
                    rebuilt.push_str(&rendered);
                    rebuilt.push_str(&lines[line_idx][end..]);
                    lines[line_idx] = rebuilt;
                }
            }
        }
    }

    Ok((lines.join("\n"), warnings))
}

static DETAILS_NO_TITLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^>\s*\[!DETAILS\+?\]\s*$").unwrap());

/// Fence-aware GFM alert validation hook (parity with `blockquote-alerts.ts`).
/// Standard GFM alerts (`[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`, `[!WARNING]`, `[!CAUTION]`)
/// pass through cleanly; `> [!DETAILS]` or `> [!DETAILS+]` without a title errors.
pub fn normalize_blockquote_alerts(md: &str, slug: &str) -> Result<String, ParserError> {
    if !md.contains("> [!") {
        return Ok(md.to_string());
    }
    let mut fence = FenceTracker::new();
    for (idx, line) in md.split('\n').enumerate() {
        if fence.step(line) {
            continue;
        }
        if DETAILS_NO_TITLE_RE.is_match(line) {
            return Err(ParserError::InvalidDirective(format!(
                "[!DETAILS] title is required ({slug}:{}). Add a title like > [!DETAILS] Why does this work?",
                idx + 1
            )));
        }
    }
    Ok(md.to_string())
}

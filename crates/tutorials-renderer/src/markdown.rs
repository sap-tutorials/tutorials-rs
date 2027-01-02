//! Markdown & Hugo shortcode renderer for SAP developer tutorials.
//!
//! Expands Hugo shortcodes emitted by `tutorials-parser` (both inline/leaf and
//! paired container shortcodes) and renders CommonMark + GFM (tables,
//! strikethrough, tasklists, GFM alert blockquotes, annotated fenced code blocks,
//! safe images/links, and allowlisted raw HTML) via `pulldown-cmark`.
//!
//! Pure Rust with zero OS/network/filesystem dependencies — WASM-ready.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use pulldown_cmark::{CodeBlockKind, CowStr, Event, Options, Parser, Tag, TagEnd};
use regex::Regex;
use tutorials_parser::{LineKind, classify_lines, dedent_block, mask_inline_code};

/// Escape `&`, `<`, `>`, `"`, and `'` for safe HTML text and attribute output.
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
            other => out.push(other),
        }
    }
    out
}

/// Single-pass HTML entity decoder (so `&amp;lt;` decodes to `&lt;`, never `<`).
fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'&'
            && let Some(semi_rel) = input[i + 1..].find(';')
        {
            let entity = &input[i + 1..i + 1 + semi_rel];
            if entity.len() <= 16
                && !entity.contains('&')
                && !entity.bytes().any(|b| b.is_ascii_whitespace())
            {
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                        u32::from_str_radix(&entity[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if entity.starts_with('#') => {
                        entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };

                if let Some(ch) = decoded {
                    if ch == '\u{00A0}' {
                        out.push(' ');
                    } else {
                        out.push(ch);
                    }
                    i += 1 + semi_rel + 1;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Normalize a URL string for scheme inspection by stripping ASCII whitespace & control chars.
fn normalize_scheme_prefix(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_ascii_control() && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Check whether `url` has an explicit URI scheme (characters before `:` with no `/`, `?`, `#`).
fn extract_scheme(normalized: &str) -> Option<&str> {
    let colon = normalized.find(':')?;
    let before = &normalized[..colon];
    if before.is_empty() || before.contains('/') || before.contains('?') || before.contains('#') {
        return None;
    }
    Some(before)
}

/// Safe URL filter for `<img>` `src` attributes.
///
/// Allows `http://`, `https://`, root-relative `/...`, and relative paths.
/// Allows raster `data:image/{png,jpeg,jpg,gif,webp};` ONLY when `allow_preview_data_urls`
/// is `true`. ALWAYS blocks `data:image/svg` and `javascript:` / `vbscript:`.
#[must_use]
pub(crate) fn is_safe_image_url(url: &str, allow_preview_data_urls: bool) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let norm = normalize_scheme_prefix(trimmed);
    if norm.starts_with("//") {
        return false;
    }
    match extract_scheme(&norm) {
        None => true, // root-relative `/...` or relative path
        Some("http" | "https") => norm.starts_with("http://") || norm.starts_with("https://"),
        Some("data") => {
            if !allow_preview_data_urls {
                return false;
            }
            if norm.starts_with("data:image/svg") {
                return false;
            }
            norm.starts_with("data:image/png;")
                || norm.starts_with("data:image/jpeg;")
                || norm.starts_with("data:image/jpg;")
                || norm.starts_with("data:image/gif;")
                || norm.starts_with("data:image/webp;")
        }
        Some(_) => false,
    }
}

/// Safe URL filter for `<a>` `href` attributes.
///
/// Allows `http://`, `https://`, `mailto:`, `#...`, `/...`, and relative paths.
/// Blocks `javascript:`, `vbscript:`, `data:`, `blob:`, `file:`, etc.
#[must_use]
pub(crate) fn is_safe_link_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let norm = normalize_scheme_prefix(trimmed);
    if norm.starts_with("//") {
        return false;
    }
    match extract_scheme(&norm) {
        None => true,
        Some("http" | "https") => norm.starts_with("http://") || norm.starts_with("https://"),
        Some("mailto") => true,
        Some(_) => false,
    }
}

// ─── Shortcode Parsing & Expansion ──────────────────────────────────────────

static SAFE_CSS_LEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)?(?:px|%|rem|em|vw)$").unwrap());
static SAFE_IDENT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9_-]+$").unwrap());
static SAFE_UINT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
static SAFE_NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)?$").unwrap());

const PAIRED_SHORTCODES: &[&str] = &[
    "tut-alert",
    "tut-figure",
    "option-tabs",
    "os-options",
    "tut-qa-only",
    "tut-walkthrough",
    "tut-playground",
];

const BLOCK_LEAF_SHORTCODES: &[&str] = &["tut-requires", "tut-diagram", "tut-cast", "tut-compare"];

const INLINE_LEAF_SHORTCODES: &[&str] = &[
    "tut-ui",
    "tut-kbd",
    "tut-menu",
    "tut-icon",
    "tut-ask",
    "tut-spoiler",
    "tut-tutorial",
    "tut-mission",
    "tut-group",
    "tut-note",
    "tut-help",
    "tut-api",
    "tut-since",
    "tut-image",
];

#[derive(Debug, Clone)]
struct ShortcodeTag {
    start: usize,
    end: usize,
    name: String,
    is_closing: bool,
    attrs: BTreeMap<String, String>,
}

/// Parse `key="val"` / `key='val'` / `key=val` attributes inside a shortcode tag.
fn parse_shortcode_attrs(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }

        let key_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = &raw[key_start..i];
        if key.is_empty() {
            i += 1;
            continue;
        }

        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            map.insert(key.to_string(), String::new());
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            map.insert(key.to_string(), String::new());
            break;
        }

        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            i += 1;
            let val_start = i;
            while i < len && bytes[i] != q {
                i += 1;
            }
            let slice = &raw[val_start..i];
            if i < len {
                i += 1; // skip closing quote
            }
            decode_html_entities(slice)
        } else {
            let val_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            decode_html_entities(&raw[val_start..i])
        };

        map.insert(key.to_string(), val);
    }

    map
}

/// Try to parse a Hugo shortcode tag (`{{< ... >}}` or `{{% ... %}}`) starting at `start`.
fn parse_shortcode_tag_at(src: &str, start: usize) -> Option<ShortcodeTag> {
    let rest = src.get(start..)?;
    let (close_delim, inner_offset) = if rest.starts_with("{{<") {
        (">}}", 3)
    } else if rest.starts_with("{{%") {
        ("%}}", 3)
    } else {
        return None;
    };

    // Find matching closing delimiter while skipping quoted attribute strings.
    let after_open = &rest[inner_offset..];
    let bytes = after_open.as_bytes();
    let mut quote: Option<u8> = None;
    let mut close_rel = None;
    let mut i = 0;
    while i + 2 < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if after_open[i..].starts_with(close_delim) {
            close_rel = Some(i);
            break;
        }
        i += 1;
    }

    let close_pos = close_rel?;
    let body = after_open[..close_pos].trim();
    if body.is_empty() {
        return None;
    }

    let (is_closing, after_slash) = if let Some(stripped) = body.strip_prefix('/') {
        (true, stripped.trim_start())
    } else {
        (false, body)
    };

    let name_end = after_slash
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(after_slash.len());
    let name = &after_slash[..name_end];
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }

    let attr_str = after_slash[name_end..].trim();
    let attrs = if is_closing || attr_str.is_empty() {
        BTreeMap::new()
    } else {
        parse_shortcode_attrs(attr_str)
    };

    Some(ShortcodeTag {
        start,
        end: start + inner_offset + close_pos + close_delim.len(),
        name: name.to_string(),
        is_closing,
        attrs,
    })
}

/// Compute per-line fence/code classification and byte-offset lookup for `src`.
struct CodeMask {
    line_starts: Vec<usize>,
    code_lines: Vec<bool>,
    inline_masked_lines: Vec<String>,
}

impl CodeMask {
    fn new(src: &str) -> Self {
        let classes = classify_lines(src);
        let mut line_starts = vec![0usize];
        for (idx, b) in src.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        let code_lines: Vec<bool> = classes.iter().map(|c| c.kind == LineKind::Code).collect();
        let inline_masked_lines: Vec<String> = src
            .split('\n')
            .enumerate()
            .map(|(i, line)| {
                if code_lines.get(i).copied().unwrap_or(false) {
                    String::new()
                } else if line.contains('`') {
                    mask_inline_code(line)
                } else {
                    line.to_string()
                }
            })
            .collect();
        Self {
            line_starts,
            code_lines,
            inline_masked_lines,
        }
    }

    fn is_in_code(&self, byte_pos: usize) -> bool {
        let line_idx = match self.line_starts.binary_search(&byte_pos) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        if self.code_lines.get(line_idx).copied().unwrap_or(false) {
            return true;
        }
        let col = byte_pos.saturating_sub(self.line_starts[line_idx]);
        if let Some(masked) = self.inline_masked_lines.get(line_idx)
            && let Some(&b) = masked.as_bytes().get(col)
        {
            return b == b' ';
        }
        false
    }
}

/// Find the matching closing shortcode tag `{{% /name %}}` or `{{< /name >}}`
/// starting from `search_from`, tracking nested openings of the same `name`
/// and ignoring tags inside fenced/inline code.
fn find_matching_close(
    src: &str,
    mask: &CodeMask,
    name: &str,
    search_from: usize,
) -> Option<ShortcodeTag> {
    let mut depth = 1usize;
    let mut cursor = search_from;
    while cursor < src.len() {
        let Some(rel) = src[cursor..].find("{{") else {
            break;
        };
        let pos = cursor + rel;
        if mask.is_in_code(pos) {
            cursor = pos + 2;
            continue;
        }
        if let Some(tag) = parse_shortcode_tag_at(src, pos) {
            if tag.name == name {
                if tag.is_closing {
                    depth -= 1;
                    if depth == 0 {
                        return Some(tag);
                    }
                } else {
                    depth += 1;
                }
            }
            cursor = tag.end;
        } else {
            cursor = pos + 2;
        }
    }
    None
}

fn title_case_word(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn render_leaf_shortcode(tag: &ShortcodeTag, allow_preview_data_urls: bool) -> Option<String> {
    let get = |k: &str| tag.attrs.get(k).map(String::as_str).unwrap_or("");

    match tag.name.as_str() {
        "tut-ui" => {
            let label = get("label");
            let ui_type = get("type").trim();
            if ui_type.is_empty() {
                Some(format!(
                    r#"<span class="tut-ui">{}</span>"#,
                    escape_html(label)
                ))
            } else {
                let esc_type = escape_html(ui_type);
                Some(format!(
                    r#"<span class="tut-ui tut-ui--{esc_type}" data-ui-type="{esc_type}">{}</span>"#,
                    escape_html(label)
                ))
            }
        }
        "tut-kbd" => {
            let label = get("label");
            let win = {
                let w = get("win");
                if w.is_empty() { label } else { w }
            };
            let mac = {
                let m = get("mac");
                if m.is_empty() { win } else { m }
            };
            let linux = {
                let l = get("linux");
                if l.is_empty() { win } else { l }
            };
            let esc_win = escape_html(win);
            let esc_mac = escape_html(mac);
            let esc_linux = escape_html(linux);
            Some(format!(
                r#"<kbd class="tut-kbd" data-kbd data-win="{esc_win}" data-mac="{esc_mac}" data-linux="{esc_linux}" aria-label="{esc_win}">{esc_win}</kbd>"#
            ))
        }
        "tut-menu" => {
            let label = get("label");
            let mut segments: Vec<&str> = Vec::new();
            for part in label.split(" > ") {
                if part.contains('→') {
                    for sub in part.split('→') {
                        let t = sub.trim();
                        if !t.is_empty() {
                            segments.push(t);
                        }
                    }
                } else {
                    let t = part.trim();
                    if !t.is_empty() {
                        segments.push(t);
                    }
                }
            }
            if segments.is_empty() {
                segments.push(label);
            }
            let aria = segments.join(", then ");
            let mut inner = String::new();
            for (idx, seg) in segments.iter().enumerate() {
                if idx > 0 {
                    inner.push_str(r#"<span class="tut-menu__sep" aria-hidden="true">›</span>"#);
                }
                inner.push_str(&format!(
                    r#"<span class="tut-menu__item">{}</span>"#,
                    escape_html(seg)
                ));
            }
            Some(format!(
                r#"<span class="tut-menu" role="text" aria-label="{}">{inner}</span>"#,
                escape_html(&aria)
            ))
        }
        "tut-icon" => {
            let name = escape_html(get("name"));
            let label = escape_html(get("label"));
            Some(format!(
                r#"<span class="tut-icon-wrap"><ui5-icon name="{name}" accessible-name="{label}"></ui5-icon></span>"#
            ))
        }
        "tut-ask" => {
            let prompt = {
                let p = get("prompt");
                if p.is_empty() { get("label") } else { p }
            };
            Some(format!(
                r#"<button type="button" class="tut-ask-btn" data-ask-prompt="{}">Ask Joule</button>"#,
                escape_html(prompt)
            ))
        }
        "tut-spoiler" => {
            let text = {
                let t = get("text");
                if t.is_empty() { get("label") } else { t }
            };
            Some(format!(
                r#"<span class="tut-spoiler">{}</span>"#,
                escape_html(text)
            ))
        }
        "tut-tutorial" | "tut-mission" | "tut-group" => {
            let slug = get("slug");
            let label = {
                let l = get("label");
                if l.is_empty() { slug } else { l }
            };
            let href = {
                let h = get("href");
                if h.is_empty() {
                    format!("/tutorials/{slug}")
                } else {
                    h.to_string()
                }
            };
            if !is_safe_link_url(&href) {
                return Some(format!(
                    r#"<span class="tut-xref">{}</span>"#,
                    escape_html(label)
                ));
            }
            Some(format!(
                r#"<a class="tut-xref" href="{}" data-slug="{}">{}</a>"#,
                escape_html(&href),
                escape_html(slug),
                escape_html(label)
            ))
        }
        "tut-note" | "tut-help" => {
            let label = get("label");
            let href = get("href");
            if !is_safe_link_url(href) {
                return Some(format!(
                    r#"<span class="tut-xref tut-xref--external">{}</span>"#,
                    escape_html(label)
                ));
            }
            Some(format!(
                r#"<a class="tut-xref tut-xref--external" href="{}" target="_blank" rel="noopener noreferrer">{}</a>"#,
                escape_html(href),
                escape_html(label)
            ))
        }
        "tut-api" => {
            let symbol = get("symbol");
            let href = get("href");
            if !is_safe_link_url(href) {
                return Some(format!(
                    r#"<span class="tut-xref tut-xref--api"><code>{}</code></span>"#,
                    escape_html(symbol)
                ));
            }
            Some(format!(
                r#"<a class="tut-xref tut-xref--api" href="{}" target="_blank" rel="noopener noreferrer"><code>{}</code></a>"#,
                escape_html(href),
                escape_html(symbol)
            ))
        }
        "tut-since" => Some(format!(
            r#"<span class="tut-since-tag">{}</span>"#,
            escape_html(get("label"))
        )),
        "tut-image" => {
            let src = get("src");
            let alt = get("label");
            if !is_safe_image_url(src, allow_preview_data_urls) {
                return Some(String::new());
            }
            let mut attrs = format!(r#"src="{}" alt="{}""#, escape_html(src), escape_html(alt));
            let w = get("width");
            if SAFE_UINT_RE.is_match(w) {
                attrs.push_str(&format!(r#" width="{w}""#));
            }
            let h = get("height");
            if SAFE_UINT_RE.is_match(h) {
                attrs.push_str(&format!(r#" height="{h}""#));
            }
            Some(format!(
                r#"<img {attrs} loading="lazy" decoding="async" class="tut-inline-img">"#
            ))
        }
        "tut-requires" => {
            let slug = get("slug");
            let title = {
                let t = get("title");
                if t.is_empty() {
                    let l = get("label");
                    if l.is_empty() { slug } else { l }
                } else {
                    t
                }
            };
            let time = get("time");
            let optional = get("optional") == "true";
            let esc_slug = escape_html(slug);
            let esc_title = escape_html(title);
            let opt_attr = if optional {
                r#" data-optional="true""#
            } else {
                ""
            };
            let meta_html = if !time.is_empty() && time != "0" && SAFE_UINT_RE.is_match(time) {
                format!(r#"<span class="prereq-meta">{time} min</span>"#)
            } else {
                String::new()
            };
            Some(format!(
                r#"<div class="tut-requires" data-slug="{esc_slug}"{opt_attr}><a href="/tutorials/{esc_slug}"><span class="prereq-title">{esc_title}</span>{meta_html}</a><span class="prereq-status" aria-live="polite"></span></div>"#
            ))
        }
        "tut-diagram" => {
            let src = get("src");
            let alt = get("alt");
            let caption = get("caption");
            let src_dark = get("src-dark");
            let theme = {
                let t = get("theme");
                if t.is_empty() { "auto" } else { t }
            };
            if !is_safe_image_url(src, allow_preview_data_urls) {
                return Some(format!(
                    r#"<figure class="tut-diagram" data-theme="{}"></figure>"#,
                    escape_html(theme)
                ));
            }
            let dark_attr =
                if !src_dark.is_empty() && is_safe_image_url(src_dark, allow_preview_data_urls) {
                    format!(r#" data-src-dark="{}""#, escape_html(src_dark))
                } else {
                    String::new()
                };
            let caption_html = if caption.is_empty() {
                String::new()
            } else {
                format!("<figcaption>{}</figcaption>", escape_html(caption))
            };
            Some(format!(
                r#"<figure class="tut-diagram" data-theme="{}"><img src="{}" alt="{}" loading="lazy" decoding="async" data-zoomable="true"{dark_attr}>{caption_html}</figure>"#,
                escape_html(theme),
                escape_html(src),
                escape_html(alt)
            ))
        }
        "tut-cast" => {
            let src = get("src");
            let safe_src = if is_safe_link_url(src) {
                escape_html(src)
            } else {
                String::new()
            };
            let mut extra = String::new();
            for (attr, data_attr, is_num) in [
                ("rows", "data-rows", true),
                ("cols", "data-cols", true),
                ("speed", "data-speed", false),
                ("poster", "data-poster", false),
                ("idle-limit", "data-idle-limit", false),
            ] {
                let v = get(attr);
                if v.is_empty() {
                    continue;
                }
                if is_num && !SAFE_UINT_RE.is_match(v) {
                    continue;
                }
                if matches!(attr, "speed" | "idle-limit") && !SAFE_NUM_RE.is_match(v) {
                    continue;
                }
                extra.push_str(&format!(r#" {data_attr}="{}""#, escape_html(v)));
            }
            Some(format!(
                r#"<div class="tut-cast" data-tut-cast="{safe_src}"{extra}><pre class="tut-cast__placeholder" aria-label="Terminal recording (loading...)">&#9658; Loading terminal recording&#8230;</pre></div>"#
            ))
        }
        "tut-compare" => {
            let before = get("before");
            let after = get("after");
            let labels = get("labels");
            let mut parts = labels.split('|');
            let label_before = parts.next().filter(|s| !s.is_empty()).unwrap_or("Before");
            let label_after = parts.next().filter(|s| !s.is_empty()).unwrap_or("After");
            let before_img = if is_safe_image_url(before, allow_preview_data_urls) {
                format!(
                    r#"<img class="tut-compare__before" src="{}" alt="{}" loading="lazy">"#,
                    escape_html(before),
                    escape_html(label_before)
                )
            } else {
                String::new()
            };
            let after_img = if is_safe_image_url(after, allow_preview_data_urls) {
                format!(
                    r#"<img class="tut-compare__after" src="{}" alt="{}" loading="lazy">"#,
                    escape_html(after),
                    escape_html(label_after)
                )
            } else {
                String::new()
            };
            Some(format!(
                r#"<div class="tut-compare" data-compare data-labels="{}"><div class="tut-compare__images">{before_img}<div class="tut-compare__after-wrap">{after_img}</div></div><input type="range" min="0" max="100" value="50" class="tut-compare__slider" aria-label="Compare before and after"></div>"#,
                escape_html(labels)
            ))
        }
        _ => None,
    }
}

fn render_option_tabs_shortcode(
    tag: &ShortcodeTag,
    inner: &str,
    allow_preview_data_urls: bool,
    strip_counter: &mut usize,
) -> String {
    let strip_id = *strip_counter;
    *strip_counter += 1;

    let raw_tabs = tag.attrs.get("tabs").map(String::as_str).unwrap_or("");
    let tab_labels: Vec<&str> = raw_tabs.split(',').collect();
    let sync_key = tag
        .attrs
        .get("sync")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let sync_values: Vec<&str> = tag
        .attrs
        .get("syncValues")
        .map(|s| s.split(',').collect())
        .unwrap_or_default();

    let mut out = String::new();
    out.push_str(r#"<div class="option-tabs" data-component="tabs">"#);
    out.push('\n');
    if let Some(sk) = sync_key {
        out.push_str(&format!(
            r#"<div class="fd-tabs" role="tablist" data-sync-key="{}">"#,
            escape_html(sk)
        ));
    } else {
        out.push_str(r#"<div class="fd-tabs" role="tablist">"#);
    }
    out.push('\n');

    for (i, label) in tab_labels.iter().enumerate() {
        let selected = i == 0;
        let cls = if selected {
            "fd-tabs__item is-selected"
        } else {
            "fd-tabs__item"
        };
        let aria_sel = if selected { "true" } else { "false" };
        let tabindex = if selected { "0" } else { "-1" };
        let sync_attr = if let Some(_sk) = sync_key {
            let sv = sync_values.get(i).copied().unwrap_or(label);
            format!(r#" data-sync-value="{}""#, escape_html(sv))
        } else {
            String::new()
        };
        out.push_str(&format!(
            r#"<button type="button" class="{cls}" role="tab" id="tab-{strip_id}-{i}" aria-selected="{aria_sel}" aria-controls="tabpanel-{strip_id}-{i}" tabindex="{tabindex}" data-tab-index="{i}"{sync_attr}>{}</button>"#,
            escape_html(label)
        ));
        out.push('\n');
    }
    out.push_str("</div>\n");
    out.push_str(r#"<div class="tab-panels">"#);
    out.push('\n');

    // Parse nested {{% tab ... %}} ... {{% /tab %}} panels.
    let inner_mask = CodeMask::new(inner);
    let mut cursor = 0usize;
    let mut panel_seq = 0usize;
    while cursor < inner.len() {
        let Some(rel) = inner[cursor..].find("{{") else {
            break;
        };
        let pos = cursor + rel;
        if inner_mask.is_in_code(pos) {
            cursor = pos + 2;
            continue;
        }
        let Some(sub_tag) = parse_shortcode_tag_at(inner, pos) else {
            cursor = pos + 2;
            continue;
        };
        if !sub_tag.is_closing
            && sub_tag.name == "tab"
            && let Some(close_tag) = find_matching_close(inner, &inner_mask, "tab", sub_tag.end)
        {
            let idx_str = sub_tag
                .attrs
                .get("index")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| panel_seq.to_string());
            let name = sub_tag.attrs.get("name").map(String::as_str).unwrap_or("");
            let sv_attr = sub_tag
                .attrs
                .get("syncValue")
                .filter(|s| !s.is_empty())
                .map(|sv| format!(r#" data-sync-value="{}""#, escape_html(sv)))
                .unwrap_or_default();
            let hidden_attr = if idx_str == "0" { "" } else { " hidden" };
            let panel_body = dedent_block(&inner[sub_tag.end..close_tag.start]);
            let rendered_body =
                render_step_markdown_inner(&panel_body, allow_preview_data_urls, strip_counter);
            let esc_idx = escape_html(&idx_str);
            out.push_str(&format!(
                r#"<div class="tab-panel" id="tabpanel-{strip_id}-{esc_idx}" role="tabpanel" aria-labelledby="tab-{strip_id}-{esc_idx}" data-tab-panel="{esc_idx}" data-tab-name="{}"{sv_attr}{hidden_attr}>{rendered_body}</div>"#,
                escape_html(name)
            ));
            out.push('\n');
            panel_seq += 1;
            cursor = close_tag.end;
            continue;
        }
        cursor = sub_tag.end;
    }

    out.push_str("</div>\n</div>");
    out
}

fn render_os_options_shortcode(
    inner: &str,
    allow_preview_data_urls: bool,
    strip_counter: &mut usize,
) -> String {
    let mut out = String::new();
    out.push_str(r#"<div class="os-options" data-os-options>"#);
    out.push('\n');

    let inner_mask = CodeMask::new(inner);
    let mut cursor = 0usize;
    let mut found_panel = false;
    while cursor < inner.len() {
        let Some(rel) = inner[cursor..].find("{{") else {
            break;
        };
        let pos = cursor + rel;
        if inner_mask.is_in_code(pos) {
            cursor = pos + 2;
            continue;
        }
        let Some(sub_tag) = parse_shortcode_tag_at(inner, pos) else {
            cursor = pos + 2;
            continue;
        };
        if !sub_tag.is_closing
            && sub_tag.name == "os-panel"
            && let Some(close_tag) =
                find_matching_close(inner, &inner_mask, "os-panel", sub_tag.end)
        {
            found_panel = true;
            let os = sub_tag.attrs.get("os").map(String::as_str).unwrap_or("");
            let panel_body = dedent_block(&inner[sub_tag.end..close_tag.start]);
            let rendered_body =
                render_step_markdown_inner(&panel_body, allow_preview_data_urls, strip_counter);
            out.push_str(&format!(
                r#"<div class="os-panel" data-os="{}">{rendered_body}</div>"#,
                escape_html(os)
            ));
            out.push('\n');
            cursor = close_tag.end;
            continue;
        }
        cursor = sub_tag.end;
    }

    if !found_panel && !inner.trim().is_empty() {
        let rendered_body = render_step_markdown_inner(
            &dedent_block(inner),
            allow_preview_data_urls,
            strip_counter,
        );
        out.push_str(&rendered_body);
        out.push('\n');
    }

    out.push_str("</div>");
    out
}

fn render_paired_shortcode(
    tag: &ShortcodeTag,
    inner: &str,
    allow_preview_data_urls: bool,
    strip_counter: &mut usize,
) -> String {
    let get = |k: &str| tag.attrs.get(k).map(String::as_str).unwrap_or("");

    match tag.name.as_str() {
        "tut-alert" => {
            let raw_type = get("type").trim().to_ascii_lowercase();
            let alert_type = if SAFE_IDENT_RE.is_match(&raw_type) {
                raw_type
            } else {
                "note".to_string()
            };
            let title = {
                let t = get("title");
                if t.is_empty() { get("label") } else { t }
            };
            let open = matches!(get("open"), "true" | "1");
            let body_md = dedent_block(inner);
            let inner_html =
                render_step_markdown_inner(&body_md, allow_preview_data_urls, strip_counter);

            if matches!(
                alert_type.as_str(),
                "details" | "troubleshoot" | "hint" | "solution"
            ) {
                let summary = if title.is_empty() {
                    title_case_word(&alert_type)
                } else {
                    title.to_string()
                };
                let open_attr = if open { " open" } else { "" };
                format!(
                    r#"<details class="alert alert-{alert_type}"{open_attr}><summary class="alert__summary">{}</summary><div class="alert__body">{inner_html}</div></details>"#,
                    escape_html(&summary)
                )
            } else {
                let title_html = if title.is_empty() {
                    String::new()
                } else {
                    format!(r#"<p class="alert__title">{}</p>"#, escape_html(title))
                };
                format!(
                    r#"<aside class="alert alert-{alert_type}" role="note">{title_html}<div class="alert__body">{inner_html}</div></aside>"#
                )
            }
        }
        "tut-figure" => {
            let label = get("label");
            let align = get("align");
            let width = get("width");
            let align_attr = if !align.is_empty() && SAFE_IDENT_RE.is_match(align) {
                format!(r#" data-figure-align="{align}""#)
            } else {
                String::new()
            };
            let style_attr = if !width.is_empty() && SAFE_CSS_LEN_RE.is_match(width) {
                format!(r#" style="max-width:{width}""#)
            } else {
                String::new()
            };
            let body_md = dedent_block(inner);
            let inner_html =
                render_step_markdown_inner(&body_md, allow_preview_data_urls, strip_counter);
            let caption_html = if label.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<figcaption class="tut-figure__caption">{}</figcaption>"#,
                    escape_html(label)
                )
            };
            format!(
                r#"<figure class="tut-figure"{align_attr}{style_attr}><div class="tut-figure__images">{inner_html}</div>{caption_html}</figure>"#
            )
        }
        "option-tabs" => {
            render_option_tabs_shortcode(tag, inner, allow_preview_data_urls, strip_counter)
        }
        "os-options" => render_os_options_shortcode(inner, allow_preview_data_urls, strip_counter),
        "tut-qa-only" => {
            let reason = {
                let r = get("reason");
                if r.is_empty() { get("label") } else { r }
            };
            let body_md = dedent_block(inner);
            let inner_html =
                render_step_markdown_inner(&body_md, allow_preview_data_urls, strip_counter);
            let label_html = if reason.is_empty() {
                String::new()
            } else {
                format!(
                    r#"<div class="tut-qa-only-label">QA only: {}</div>"#,
                    escape_html(reason)
                )
            };
            format!(
                r#"<aside class="tut-qa-only" role="note">{label_html}<div class="tut-qa-only-body">{inner_html}</div></aside>"#
            )
        }
        "tut-walkthrough" => {
            let code_md = get("code");
            let notes_md = get("notes");
            let rendered_code =
                render_step_markdown_inner(code_md, allow_preview_data_urls, strip_counter);
            let rendered_notes =
                render_step_markdown_inner(notes_md, allow_preview_data_urls, strip_counter);
            format!(
                r#"<div class="tut-walkthrough" data-walkthrough><div class="tut-walkthrough-code">{rendered_code}</div><div class="tut-walkthrough-notes">{rendered_notes}</div></div>"#
            )
        }
        "tut-playground" => {
            let files_raw = get("files").replace('\r', "");
            let runtime_raw = get("runtime").trim().to_ascii_lowercase();
            let runtime = if runtime_raw.is_empty() {
                "abap"
            } else {
                runtime_raw.as_str()
            };
            let mode = get("mode").trim().to_ascii_lowercase();
            let default_title = if mode == "notebook" {
                "Python Notebook — SAP Business AI Platform"
            } else if mode == "terminal" {
                "SAP Business AI Platform CLI Terminal"
            } else if mode == "repl" {
                "SAP CAP Interactive REPL"
            } else if runtime == "cap" {
                "SAP CAP (CDS + OData V4) Playground"
            } else if runtime == "python" {
                "Python for SAP Business AI Platform Playground"
            } else if runtime == "platform" {
                "SAP Business AI Platform Simulator"
            } else if runtime == "mesh" {
                "SAP Business AI Platform Mesh Playground"
            } else {
                "ABAP Cloud & CDS Playground"
            };
            let title_raw = get("title");
            let title = if title_raw.is_empty() {
                default_title
            } else {
                title_raw
            };
            let safe_json = files_raw.replace('<', "\\u003c");

            let build_fallback = |pre_class: &str| {
                let mut fallback = String::new();
                if let Ok(serde_json::Value::Array(arr)) =
                    serde_json::from_str::<serde_json::Value>(&files_raw)
                {
                    for item in arr {
                        let fname = item
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("demo.abap");
                        let content = item.get("content").and_then(|v| v.as_str()).unwrap_or("");
                        fallback.push_str(&format!(
                            r#"<pre class="{pre_class}"><code data-file="{}">{}</code></pre>"#,
                            escape_html(fname),
                            escape_html(content)
                        ));
                    }
                }
                fallback
            };

            if runtime == "abap" {
                let entity = get("entity");
                let unit = get("unit");
                let mut attrs = format!(r#" data-title="{}""#, escape_html(title));
                if !entity.is_empty() {
                    attrs.push_str(&format!(r#" data-entity="{}""#, escape_html(entity)));
                }
                if unit == "true" {
                    attrs.push_str(r#" data-unit="true""#);
                }
                let fallback = build_fallback("tut-abap-playground__pre");
                format!(
                    r#"<div class="tut-abap-playground" data-abap-playground{attrs}><script type="application/json" class="tut-abap-playground-files">{safe_json}</script><div class="tut-abap-playground__fallback">{fallback}</div></div>"#
                )
            } else {
                let request = get("request");
                let command = get("command");
                let persona = get("persona");
                let mut attrs = format!(
                    r#" data-runtime="{}" data-title="{}""#,
                    escape_html(runtime),
                    escape_html(title)
                );
                if !mode.is_empty() {
                    attrs.push_str(&format!(r#" data-mode="{}""#, escape_html(&mode)));
                }
                if !request.is_empty() {
                    attrs.push_str(&format!(r#" data-request="{}""#, escape_html(request)));
                }
                if !command.is_empty() {
                    attrs.push_str(&format!(r#" data-command="{}""#, escape_html(command)));
                }
                if !persona.is_empty() {
                    attrs.push_str(&format!(r#" data-persona="{}""#, escape_html(persona)));
                }
                let fallback = build_fallback("tut-platform-playground__pre");
                format!(
                    r#"<div class="tut-platform-playground" data-platform-playground{attrs}><script type="application/json" class="tut-platform-playground-files">{safe_json}</script><div class="tut-platform-playground__fallback">{fallback}</div></div>"#
                )
            }
        }
        _ => String::new(),
    }
}

/// Deterministic, collision-free sentinel tokens for splicing expanded shortcode HTML
/// around `pulldown-cmark` without letting CommonMark mangle multi-line HTML blocks.
struct SlotStore {
    block_prefix: String,
    inline_prefix: String,
    slots: Vec<String>,
}

impl SlotStore {
    fn new(input: &str) -> Self {
        let mut salt = 0u32;
        loop {
            let bp = if salt == 0 {
                "TUTREND_BLK_".to_string()
            } else {
                format!("TUTREND_BLK{salt}_")
            };
            let ip = if salt == 0 {
                "\u{E000}TUTINL_".to_string()
            } else {
                format!("\u{E000}TUTINL{salt}_")
            };
            if !input.contains(&bp) && !input.contains(&ip) {
                return Self {
                    block_prefix: bp,
                    inline_prefix: ip,
                    slots: Vec::new(),
                };
            }
            salt += 1;
        }
    }

    fn push_block(&mut self, html: String) -> String {
        let idx = self.slots.len();
        self.slots.push(html);
        format!("<!--{}{idx}-->", self.block_prefix)
    }

    fn push_inline(&mut self, html: String) -> String {
        let idx = self.slots.len();
        self.slots.push(html);
        format!("{}{idx}\u{E001}", self.inline_prefix)
    }

    fn try_resolve_block_comment(&self, raw_html: &str) -> Option<&str> {
        let trimmed = raw_html.trim();
        let rest = trimmed.strip_prefix("<!--")?.strip_suffix("-->")?;
        let idx_str = rest.strip_prefix(&self.block_prefix)?;
        let idx: usize = idx_str.parse().ok()?;
        self.slots.get(idx).map(String::as_str)
    }

    fn restore_inline_and_stray_blocks(&self, mut html: String) -> String {
        if self.slots.is_empty() {
            return html;
        }
        // Replace any inline sentinels.
        if html.contains(&self.inline_prefix) {
            let mut rebuilt = String::with_capacity(html.len());
            let mut cursor = 0usize;
            while let Some(rel) = html[cursor..].find(&self.inline_prefix) {
                let start = cursor + rel;
                rebuilt.push_str(&html[cursor..start]);
                let after_prefix = start + self.inline_prefix.len();
                if let Some(end_rel) = html[after_prefix..].find('\u{E001}')
                    && let Ok(idx) = html[after_prefix..after_prefix + end_rel].parse::<usize>()
                    && let Some(slot_html) = self.slots.get(idx)
                {
                    rebuilt.push_str(slot_html);
                    cursor = after_prefix + end_rel + '\u{E001}'.len_utf8();
                    continue;
                }
                rebuilt.push_str(&self.inline_prefix);
                cursor = after_prefix;
            }
            rebuilt.push_str(&html[cursor..]);
            html = rebuilt;
        }
        // Defensively resolve any block comment placeholder that ended up embedded in another block.
        let open_comment = format!("<!--{}", self.block_prefix);
        if html.contains(&open_comment) {
            let mut rebuilt = String::with_capacity(html.len());
            let mut cursor = 0usize;
            while let Some(rel) = html[cursor..].find(&open_comment) {
                let start = cursor + rel;
                rebuilt.push_str(&html[cursor..start]);
                let after_prefix = start + open_comment.len();
                if let Some(end_rel) = html[after_prefix..].find("-->")
                    && let Ok(idx) = html[after_prefix..after_prefix + end_rel].parse::<usize>()
                    && let Some(slot_html) = self.slots.get(idx)
                {
                    rebuilt.push_str(slot_html);
                    cursor = after_prefix + end_rel + 3;
                    continue;
                }
                rebuilt.push_str(&open_comment);
                cursor = after_prefix;
            }
            rebuilt.push_str(&html[cursor..]);
            html = rebuilt;
        }
        html
    }
}

/// Expand all recognized Hugo shortcodes outside fenced code blocks & inline code
/// into sentinel placeholders backed by `slots`.
fn expand_shortcodes_to_slots(
    md: &str,
    allow_preview_data_urls: bool,
    strip_counter: &mut usize,
    slots: &mut SlotStore,
) -> String {
    if !md.contains("{{") {
        return md.to_string();
    }

    let mask = CodeMask::new(md);
    let mut out = String::with_capacity(md.len());
    let mut cursor = 0usize;

    while cursor < md.len() {
        let Some(rel) = md[cursor..].find("{{") else {
            out.push_str(&md[cursor..]);
            break;
        };
        let pos = cursor + rel;
        if mask.is_in_code(pos) {
            out.push_str(&md[cursor..pos + 2]);
            cursor = pos + 2;
            continue;
        }

        let Some(tag) = parse_shortcode_tag_at(md, pos) else {
            out.push_str(&md[cursor..pos + 2]);
            cursor = pos + 2;
            continue;
        };

        if !tag.is_closing && PAIRED_SHORTCODES.contains(&tag.name.as_str()) {
            if let Some(close_tag) = find_matching_close(md, &mask, &tag.name, tag.end) {
                let inner = &md[tag.end..close_tag.start];
                let rendered =
                    render_paired_shortcode(&tag, inner, allow_preview_data_urls, strip_counter);
                let placeholder = slots.push_block(rendered);

                out.push_str(&md[cursor..tag.start]);
                // Keep block comment isolated on its own line so pulldown-cmark emits Event::Html.
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&placeholder);
                if md
                    .get(close_tag.end..)
                    .is_some_and(|r| !r.starts_with('\n'))
                {
                    out.push('\n');
                }
                cursor = close_tag.end;
                continue;
            }
        } else if !tag.is_closing && BLOCK_LEAF_SHORTCODES.contains(&tag.name.as_str()) {
            if let Some(rendered) = render_leaf_shortcode(&tag, allow_preview_data_urls) {
                let placeholder = slots.push_block(rendered);
                out.push_str(&md[cursor..tag.start]);
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&placeholder);
                if md.get(tag.end..).is_some_and(|r| !r.starts_with('\n')) {
                    out.push('\n');
                }
                cursor = tag.end;
                continue;
            }
        } else if !tag.is_closing
            && INLINE_LEAF_SHORTCODES.contains(&tag.name.as_str())
            && let Some(rendered) = render_leaf_shortcode(&tag, allow_preview_data_urls)
        {
            let placeholder = slots.push_inline(rendered);
            out.push_str(&md[cursor..tag.start]);
            out.push_str(&placeholder);
            cursor = tag.end;
            continue;
        }

        // Unrecognized shortcode: leave literal text untouched.
        out.push_str(&md[cursor..tag.end]);
        cursor = tag.end;
    }

    out
}

// ─── Fenced Code Block Rendering ────────────────────────────────────────────

static CODE_MARKER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"[ \t]*(?:(?://|#|--)[ \t]*\[!code[ \t]+(highlight|focus|\+\+|--)\]|/\*[ \t]*\[!code[ \t]+(highlight|focus|\+\+|--)\][ \t]*\*/|<!--[ \t]*\[!code[ \t]+(highlight|focus|\+\+|--)\][ \t]*-->)[ \t]*$",
    )
    .unwrap()
});

#[derive(Clone, Copy, PartialEq, Eq)]
enum LineAnnotation {
    None,
    Highlight,
    Focus,
    Added,
    Removed,
}

fn parse_code_line_annotation(line: &str, is_diff_lang: bool) -> (String, LineAnnotation) {
    if let Some(caps) = CODE_MARKER_RE.captures(line) {
        let marker = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map_or("", |m| m.as_str());
        let stripped = line[..caps.get(0).unwrap().start()].to_string();
        let ann = match marker {
            "highlight" => LineAnnotation::Highlight,
            "focus" => LineAnnotation::Focus,
            "++" => LineAnnotation::Added,
            "--" => LineAnnotation::Removed,
            _ => LineAnnotation::None,
        };
        return (stripped, ann);
    }
    if is_diff_lang {
        if line.starts_with('+') && !line.starts_with("+++") {
            return (line.to_string(), LineAnnotation::Added);
        }
        if line.starts_with('-') && !line.starts_with("---") {
            return (line.to_string(), LineAnnotation::Removed);
        }
    }
    (line.to_string(), LineAnnotation::None)
}

fn extract_fence_lang(info: &str) -> String {
    let first = info.split_whitespace().next().unwrap_or("");
    let cleaned: String = first
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.' | '#'))
        .collect();
    if cleaned.is_empty() {
        "text".to_string()
    } else {
        cleaned.to_ascii_lowercase()
    }
}

fn render_fenced_code_block(info: &str, code: &str) -> String {
    let lang = extract_fence_lang(info);
    let trimmed_code = code.strip_suffix('\n').unwrap_or(code);
    let raw_lines: Vec<&str> = if trimmed_code.is_empty() {
        Vec::new()
    } else {
        trimmed_code.split('\n').collect()
    };

    let is_long = raw_lines.len() > 25;
    let is_diff_lang = lang == "diff";

    let mut parsed_lines: Vec<(String, LineAnnotation)> = Vec::with_capacity(raw_lines.len());
    let mut has_diff_or_marker = is_diff_lang;
    for line in &raw_lines {
        let (clean, ann) = parse_code_line_annotation(line, is_diff_lang);
        if ann != LineAnnotation::None {
            has_diff_or_marker = true;
        }
        parsed_lines.push((clean, ann));
    }

    let mut inner = String::with_capacity(code.len() + 64);
    if has_diff_or_marker {
        for (idx, (line_text, ann)) in parsed_lines.iter().enumerate() {
            if idx > 0 {
                inner.push('\n');
            }
            let esc = escape_html(line_text);
            match ann {
                LineAnnotation::Highlight => {
                    inner.push_str(&format!(
                        r#"<span class="code-line diff-highlight">{esc}</span>"#
                    ));
                }
                LineAnnotation::Focus => {
                    inner.push_str(&format!(
                        r#"<span class="code-line diff-focus">{esc}</span>"#
                    ));
                }
                LineAnnotation::Added => {
                    inner.push_str(&format!(
                        r#"<span class="code-line diff-added">{esc}</span>"#
                    ));
                }
                LineAnnotation::Removed => {
                    inner.push_str(&format!(
                        r#"<span class="code-line diff-removed">{esc}</span>"#
                    ));
                }
                LineAnnotation::None => {
                    inner.push_str(&format!(r#"<span class="code-line">{esc}</span>"#));
                }
            }
        }
    } else {
        inner.push_str(&escape_html(trimmed_code));
    }

    let body_pre = if !has_diff_or_marker && matches!(lang.as_str(), "cds" | "cap-cds") {
        tutorials_cds_highlight::highlight_cds(trimmed_code)
    } else {
        format!("<pre><code>{inner}</code></pre>")
    };

    let long_cls = if is_long { " code-block-long" } else { "" };
    let diff_attr = if has_diff_or_marker {
        r#" data-diff="true""#
    } else {
        ""
    };
    let collapsed_attr = if is_long {
        r#" data-collapsed="true""#
    } else {
        ""
    };
    let esc_lang = escape_html(&lang);

    format!(
        r#"<div class="code-block{long_cls}" data-lang="{esc_lang}"{diff_attr}><div class="code-block-header"><span class="code-block-lang">{esc_lang}</span></div><div class="code-block-body"{collapsed_attr}>{body_pre}</div></div>"#
    )
}

// ─── GFM Alert Blockquote Detection ─────────────────────────────────────────

static GFM_ALERT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?i)\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION|RESULT)\](?:[ \t]+(.*))?$").unwrap()
});
static GFM_DETAILS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?i)\[!DETAILS(\+)?\][ \t]+(.+)$").unwrap());
static GFM_COLLAPSIBLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?i)\[!(TROUBLESHOOT|HINT|SOLUTION)(\+)?\](?:[ \t]+(.*))?$").unwrap()
});

enum DetectedAlert {
    Aside {
        kind: String,
        title: String,
    },
    Details {
        kind: String,
        title: String,
        open: bool,
    },
}

/// Inspect the leading events of a blockquote to see if it starts with a GFM alert marker.
/// If detected, strips the marker from `inner_events` in place and returns the alert metadata.
fn detect_and_strip_gfm_alert<'a>(inner_events: &mut Vec<Event<'a>>) -> Option<DetectedAlert> {
    // Expect Tag::Paragraph followed by one or more Event::Text chunks (pulldown-cmark splits
    // punctuation like `[` and `]` into separate Event::Text events).
    if inner_events.len() < 2 || !matches!(inner_events[0], Event::Start(Tag::Paragraph)) {
        return None;
    }

    let mut text_end = 1usize;
    let mut combined = String::new();
    while text_end < inner_events.len() {
        if let Event::Text(t) = &inner_events[text_end] {
            combined.push_str(t);
            text_end += 1;
        } else {
            break;
        }
    }
    if text_end == 1 {
        return None;
    }

    let trimmed = combined.trim();
    if let Some(caps) = GFM_ALERT_RE.captures(trimmed) {
        let kind = caps[1].to_ascii_lowercase();
        let default_title = if kind == "result" {
            "You should see".to_string()
        } else {
            title_case_word(&kind)
        };
        let trailing = caps.get(2).map_or("", |m| m.as_str()).trim().to_string();
        let title = if trailing.is_empty() {
            default_title
        } else {
            trailing
        };

        inner_events.drain(1..text_end);
        // Strip immediate SoftBreak or HardBreak after `[!NOTE]` / `[!RESULT]`
        if inner_events
            .get(1)
            .is_some_and(|e| matches!(e, Event::SoftBreak | Event::HardBreak))
        {
            inner_events.remove(1);
        }
        // If the opening paragraph is now empty (`Start(Paragraph), End(Paragraph)`), drop it.
        if inner_events.len() >= 2 && matches!(inner_events[1], Event::End(TagEnd::Paragraph)) {
            inner_events.drain(0..2);
        }
        return Some(DetectedAlert::Aside { kind, title });
    }

    if let Some(caps) = GFM_DETAILS_RE.captures(trimmed) {
        let open = caps.get(1).is_some();
        let title = caps[2].trim().to_string();
        inner_events.drain(1..text_end);
        if inner_events
            .get(1)
            .is_some_and(|e| matches!(e, Event::SoftBreak | Event::HardBreak))
        {
            inner_events.remove(1);
        }
        if inner_events.len() >= 2 && matches!(inner_events[1], Event::End(TagEnd::Paragraph)) {
            inner_events.drain(0..2);
        }
        return Some(DetectedAlert::Details {
            kind: "details".to_string(),
            title,
            open,
        });
    }

    if let Some(caps) = GFM_COLLAPSIBLE_RE.captures(trimmed) {
        let kind = caps[1].to_ascii_lowercase();
        let open = caps.get(2).is_some();
        let custom_title = caps.get(3).map_or("", |m| m.as_str()).trim();
        let title = if custom_title.is_empty() {
            title_case_word(&kind)
        } else {
            custom_title.to_string()
        };
        inner_events.drain(1..text_end);
        if inner_events
            .get(1)
            .is_some_and(|e| matches!(e, Event::SoftBreak | Event::HardBreak))
        {
            inner_events.remove(1);
        }
        if inner_events.len() >= 2 && matches!(inner_events[1], Event::End(TagEnd::Paragraph)) {
            inner_events.drain(0..2);
        }
        return Some(DetectedAlert::Details { kind, title, open });
    }

    None
}

// ─── Raw HTML Defensive Sanitizer ───────────────────────────────────────────

static DANGEROUS_HTML_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)<\s*/?\s*(?:script|style|object|embed|applet|form|base|meta|link|svg|math)\b|\bon[a-z]+\s*=|javascript\s*:|vbscript\s*:|data\s*:\s*image/svg",
    )
    .unwrap()
});
static IFRAME_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<\s*iframe\b([^>]*)>").unwrap());
static IMG_SRC_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<\s*img\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
});
static ANCHOR_HREF_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<\s*a\b[^>]*\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).unwrap()
});
static IFRAME_DATA_SRC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bdata-src\s*=\s*(?:"(https://[^"]+)"|'(https://[^']+)')"#).unwrap()
});
static IFRAME_PLAIN_SRC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:^|[\s/])src\s*="#).unwrap());
static IFRAME_LAZY_CLASS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bclass\s*=\s*(?:"[^"]*\blazy-embed\b[^"]*"|'[^']*\blazy-embed\b[^']*')"#)
        .unwrap()
});

/// Defensively validate raw HTML emitted by `pulldown-cmark`.
///
/// Preserves trusted markup emitted by `tutorials-parser` (such as `<span class="tut-var" ...>`,
/// `<iframe class="lazy-embed" data-src="https://...">`, and already-sanitized markup), while
/// escaping any `<script>`, `on*=`, `javascript:`, `data:image/svg`, or untrusted `<iframe>`.
fn sanitize_raw_html(raw: &str, allow_preview_data_urls: bool) -> String {
    if DANGEROUS_HTML_RE.is_match(raw) {
        return escape_html(raw);
    }
    for caps in IFRAME_TAG_RE.captures_iter(raw) {
        let attrs = &caps[1];
        let is_trusted_lazy = IFRAME_LAZY_CLASS_RE.is_match(attrs)
            && IFRAME_DATA_SRC_RE.is_match(attrs)
            && !IFRAME_PLAIN_SRC_RE.is_match(attrs);
        if !is_trusted_lazy {
            return escape_html(raw);
        }
    }
    for caps in IMG_SRC_ATTR_RE.captures_iter(raw) {
        let src = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map_or("", |m| m.as_str());
        if !is_safe_image_url(src, allow_preview_data_urls) {
            return escape_html(raw);
        }
    }
    for caps in ANCHOR_HREF_ATTR_RE.captures_iter(raw) {
        let href = caps
            .get(1)
            .or_else(|| caps.get(2))
            .or_else(|| caps.get(3))
            .map_or("", |m| m.as_str());
        if !is_safe_link_url(href) {
            return escape_html(raw);
        }
    }
    raw.to_string()
}

// ─── Event Stream Transformation ────────────────────────────────────────────

fn transform_events<'a>(
    events: Vec<Event<'a>>,
    slots: &SlotStore,
    allow_preview_data_urls: bool,
) -> Vec<Event<'a>> {
    let mut out: Vec<Event<'a>> = Vec::with_capacity(events.len());
    let mut i = 0;
    let len = events.len();

    while i < len {
        match &events[i] {
            // Fenced code blocks -> custom .code-block container
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(info))) => {
                let info_str = info.to_string();
                let mut code_buf = String::new();
                i += 1;
                while i < len {
                    match &events[i] {
                        Event::End(TagEnd::CodeBlock) => {
                            i += 1;
                            break;
                        }
                        Event::Text(t) => {
                            code_buf.push_str(t);
                            i += 1;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
                let html = render_fenced_code_block(&info_str, &code_buf);
                out.push(Event::Html(CowStr::Boxed(html.into_boxed_str())));
            }

            // Blockquotes -> detect GFM alerts ([!NOTE], [!TIP], [!IMPORTANT], [!WARNING], [!CAUTION], [!DETAILS])
            Event::Start(Tag::BlockQuote(_)) => {
                let mut depth = 1usize;
                let mut inner_raw: Vec<Event<'a>> = Vec::new();
                i += 1;
                while i < len && depth > 0 {
                    match &events[i] {
                        Event::Start(Tag::BlockQuote(_)) => {
                            depth += 1;
                            inner_raw.push(events[i].clone());
                        }
                        Event::End(TagEnd::BlockQuote(_)) => {
                            depth -= 1;
                            if depth > 0 {
                                inner_raw.push(events[i].clone());
                            }
                        }
                        _ => inner_raw.push(events[i].clone()),
                    }
                    i += 1;
                }

                let detected = detect_and_strip_gfm_alert(&mut inner_raw);
                let transformed_inner = transform_events(inner_raw, slots, allow_preview_data_urls);

                if let Some(alert) = detected {
                    let mut body_html = String::new();
                    pulldown_cmark::html::push_html(&mut body_html, transformed_inner.into_iter());
                    let alert_html = match alert {
                        DetectedAlert::Aside { kind, title } => format!(
                            r#"<aside class="alert alert-{kind}" role="note"><p class="alert__title">{}</p><div class="alert__body">{body_html}</div></aside>"#,
                            escape_html(&title)
                        ),
                        DetectedAlert::Details { kind, title, open } => {
                            let open_attr = if open { " open" } else { "" };
                            format!(
                                r#"<details class="alert alert-{kind}"{open_attr}><summary class="alert__summary">{}</summary><div class="alert__body">{body_html}</div></details>"#,
                                escape_html(&title)
                            )
                        }
                    };
                    out.push(Event::Html(CowStr::Boxed(alert_html.into_boxed_str())));
                } else {
                    out.push(Event::Start(Tag::BlockQuote(None)));
                    out.extend(transformed_inner);
                    out.push(Event::End(TagEnd::BlockQuote(None)));
                }
            }

            // Images -> safe URL filter + captioned <figure class="tutorial-figure">
            Event::Start(Tag::Image {
                dest_url, title, ..
            }) => {
                let src = dest_url.to_string();
                let img_title = title.to_string();
                let mut alt = String::new();
                i += 1;
                while i < len {
                    match &events[i] {
                        Event::End(TagEnd::Image) => {
                            i += 1;
                            break;
                        }
                        Event::Text(t) | Event::Code(t) => {
                            alt.push_str(t);
                            i += 1;
                        }
                        Event::SoftBreak | Event::HardBreak => {
                            alt.push(' ');
                            i += 1;
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }

                if is_safe_image_url(&src, allow_preview_data_urls) {
                    let (final_src, srcset_attr) = if src
                        .starts_with("https://raw.githubusercontent.com/")
                    {
                        let enc: String =
                            url::form_urlencoded::byte_serialize(src.as_bytes()).collect();
                        let src_cdn = format!("/img-cdn/?u={enc}&w=1440");
                        let srcset = format!(
                            r#" srcset="/img-cdn/?u={enc}&amp;w=480 480w, /img-cdn/?u={enc}&amp;w=960 960w, /img-cdn/?u={enc}&amp;w=1440 1440w" sizes="(max-width: 640px) 100vw, (max-width: 1024px) 90vw, 1440px""#
                        );
                        (src_cdn, srcset)
                    } else {
                        (src.clone(), String::new())
                    };
                    let esc_src = escape_html(&final_src);
                    let trimmed_alt = alt.trim();
                    let esc_alt = escape_html(trimmed_alt);
                    let aria_label = if !trimmed_alt.is_empty() && trimmed_alt != "image" {
                        format!("View larger image: {trimmed_alt}")
                    } else {
                        "View larger image".to_owned()
                    };
                    let esc_aria = escape_html(&aria_label);
                    let title_attr = if img_title.trim().is_empty() {
                        String::new()
                    } else {
                        format!(r#" title="{}""#, escape_html(img_title.trim()))
                    };
                    let caption = if !img_title.trim().is_empty() {
                        img_title.trim()
                    } else if trimmed_alt != "image" {
                        trimmed_alt
                    } else {
                        ""
                    };
                    let html = if !caption.is_empty() {
                        format!(
                            r#"<figure class="tutorial-figure"><img src="{esc_src}"{srcset_attr} alt="{esc_alt}"{title_attr} loading="lazy" decoding="async" data-zoomable="true" tabindex="0" role="button" aria-label="{esc_aria}"><figcaption class="tutorial-figcaption">{}</figcaption></figure>"#,
                            escape_html(caption)
                        )
                    } else {
                        format!(
                            r#"<img src="{esc_src}"{srcset_attr} alt="{esc_alt}"{title_attr} loading="lazy" decoding="async" data-zoomable="true" tabindex="0" role="button" aria-label="{esc_aria}">"#
                        )
                    };
                    out.push(Event::InlineHtml(CowStr::Boxed(html.into_boxed_str())));
                }
            }

            // Links -> safe URL filter (block javascript:, vbscript:, data:, etc.)
            Event::Start(Tag::Link {
                dest_url, title, ..
            }) => {
                let href = dest_url.to_string();
                let link_title = title.to_string();
                let mut depth = 1usize;
                let mut inner_raw: Vec<Event<'a>> = Vec::new();
                i += 1;
                while i < len && depth > 0 {
                    match &events[i] {
                        Event::Start(Tag::Link { .. }) => {
                            depth += 1;
                            inner_raw.push(events[i].clone());
                        }
                        Event::End(TagEnd::Link) => {
                            depth -= 1;
                            if depth > 0 {
                                inner_raw.push(events[i].clone());
                            }
                        }
                        _ => inner_raw.push(events[i].clone()),
                    }
                    i += 1;
                }
                let transformed_inner = transform_events(inner_raw, slots, allow_preview_data_urls);
                if is_safe_link_url(&href) {
                    let title_attr = if link_title.is_empty() {
                        String::new()
                    } else {
                        format!(r#" title="{}""#, escape_html(&link_title))
                    };
                    out.push(Event::InlineHtml(CowStr::Boxed(
                        format!(r#"<a href="{}"{title_attr}>"#, escape_html(&href))
                            .into_boxed_str(),
                    )));
                    out.extend(transformed_inner);
                    out.push(Event::InlineHtml(CowStr::Borrowed("</a>")));
                } else {
                    // Unsafe link scheme blocked — emit plain text content without href.
                    out.extend(transformed_inner);
                }
            }

            // Unwrap `<p><figure class="tutorial-figure">...</figure></p>` into valid HTML5 `<figure>`.
            Event::Start(Tag::Paragraph) => {
                let mut inner_raw: Vec<Event<'a>> = Vec::new();
                i += 1;
                while i < len {
                    if matches!(events[i], Event::End(TagEnd::Paragraph)) {
                        i += 1;
                        break;
                    }
                    inner_raw.push(events[i].clone());
                    i += 1;
                }
                let transformed_inner = transform_events(inner_raw, slots, allow_preview_data_urls);
                let is_sole_figure = transformed_inner.len() == 1
                    && matches!(
                        &transformed_inner[0],
                        Event::InlineHtml(h) if h.starts_with(r#"<figure class="tutorial-figure">"#)
                    );
                if is_sole_figure {
                    out.extend(transformed_inner);
                } else {
                    out.push(Event::Start(Tag::Paragraph));
                    out.extend(transformed_inner);
                    out.push(Event::End(TagEnd::Paragraph));
                }
            }

            // Raw HTML blocks & inline HTML -> restore our block shortcode slots or defensively sanitize
            Event::Html(raw) => {
                if let Some(slot_html) = slots.try_resolve_block_comment(raw) {
                    out.push(Event::Html(CowStr::Boxed(
                        slot_html.to_string().into_boxed_str(),
                    )));
                } else {
                    let safe = sanitize_raw_html(raw, allow_preview_data_urls);
                    out.push(Event::Html(CowStr::Boxed(safe.into_boxed_str())));
                }
                i += 1;
            }
            Event::InlineHtml(raw) => {
                if let Some(slot_html) = slots.try_resolve_block_comment(raw) {
                    out.push(Event::InlineHtml(CowStr::Boxed(
                        slot_html.to_string().into_boxed_str(),
                    )));
                } else {
                    let safe = sanitize_raw_html(raw, allow_preview_data_urls);
                    out.push(Event::InlineHtml(CowStr::Boxed(safe.into_boxed_str())));
                }
                i += 1;
            }

            other => {
                out.push(other.clone());
                i += 1;
            }
        }
    }

    out
}

fn render_step_markdown_inner(
    md: &str,
    allow_preview_data_urls: bool,
    strip_counter: &mut usize,
) -> String {
    if md.trim().is_empty() {
        return String::new();
    }

    let mut slots = SlotStore::new(md);
    let expanded =
        expand_shortcodes_to_slots(md, allow_preview_data_urls, strip_counter, &mut slots);

    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let parser = Parser::new_ext(&expanded, options);
    let raw_events: Vec<Event<'_>> = parser.collect();
    let transformed = transform_events(raw_events, &slots, allow_preview_data_urls);

    let mut html = String::with_capacity(expanded.len() + 64);
    pulldown_cmark::html::push_html(&mut html, transformed.into_iter());
    slots.restore_inline_and_stray_blocks(html)
}

/// Render tutorial step markdown (including Hugo shortcodes emitted by `tutorials-parser`)
/// into sanitized HTML.
#[must_use]
pub fn render_step_markdown(md: &str, allow_preview_data_urls: bool) -> String {
    let mut strip_counter = 0usize;
    render_step_markdown_inner(md, allow_preview_data_urls, &mut strip_counter)
}

/// Render a short inline markdown string (e.g. a `you_will_learn` bullet item),
/// unwrapping a single outer `<p>...</p>` if present so it fits cleanly inside `<span>`.
#[must_use]
pub(crate) fn render_inline_markdown(md: &str, allow_preview_data_urls: bool) -> String {
    let rendered = render_step_markdown(md, allow_preview_data_urls);
    let trimmed = rendered.trim();
    if let Some(inner) = trimmed
        .strip_prefix("<p>")
        .and_then(|s| s.strip_suffix("</p>"))
        && !inner.contains("</p>")
    {
        return inner.to_string();
    }
    trimmed.to_string()
}

// ─── Plain Body Text Extraction ─────────────────────────────────────────────

static SCRIPT_STYLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<\s*(script|style)\b[^>]*>[\s\S]*?<\s*/\s*(?:script|style)\s*>").unwrap()
});

fn skip_comment(html: &str, start: usize) -> Option<usize> {
    if html[start..].starts_with("<!--") {
        let rest = &html[start + 4..];
        return Some(match rest.find("-->") {
            Some(rel) => start + 4 + rel + 3,
            None => html.len(),
        });
    }
    None
}

fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = start + 1;
    let mut quote: Option<u8> = None;
    while i < len {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(i + 1),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Strip HTML tags (plus `<script>`/`<style>` blocks and comments), decode entities,
/// and collapse whitespace for `TutorialBodyText` indexing.
#[must_use]
pub fn extract_plain_body_text(html: &str) -> String {
    let without_scripts = SCRIPT_STYLE_RE.replace_all(html, " ");
    let bytes = without_scripts.as_bytes();
    let len = bytes.len();
    let mut stripped = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'<' {
            if let Some(end) = skip_comment(&without_scripts, i) {
                stripped.push(' ');
                i = end;
                continue;
            }
            if let Some(end) = find_tag_end(&without_scripts, i) {
                stripped.push(' ');
                i = end;
                continue;
            }
        }
        let ch = without_scripts[i..].chars().next().unwrap();
        stripped.push(ch);
        i += ch.len_utf8();
    }

    let decoded = decode_html_entities(&stripped);

    let mut out = String::with_capacity(decoded.len());
    let mut in_ws = false;
    for ch in decoded.chars() {
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

// ─── Fail-Closed Unrendered Directive / Alert / Shortcode Guard ───────────────

static CODE_PRE_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)<\s*(?:script|style|pre|code)\b[^>]*>[\s\S]*?<\s*/\s*(?:script|style|pre|code)\s*>",
    )
    .unwrap()
});

static UNRENDERED_BLOCK_DIRECTIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<p>\s*(:::[a-z][a-z0-9-]*\b|::[a-z][a-z0-9-]*[\[\{])").unwrap()
});

static UNRENDERED_SHORTCODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{[%<]\s*/?[a-z][a-z0-9-]*\b").unwrap());

static UNRENDERED_GFM_ALERT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)<blockquote>\s*<p>\s*(\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION|RESULT|DETAILS\+?|TROUBLESHOOT\+?|HINT\+?|SOLUTION\+?)\])",
    )
    .unwrap()
});

/// Inspect rendered tutorial HTML outside `<script>`, `<style>`, `<pre>`, and
/// `<code>` blocks for unexpanded block directives (`:::name`, `::name[...]`),
/// unexpanded Hugo shortcodes (`{{% ... %}}` / `{{< ... >}}`), or raw GFM alert
/// blockquotes (`<blockquote><p>[!RESULT]...`).
///
/// Used as a fail-closed guard in `tutorials-publisher-rs` so a stale binary
/// never commits raw directive markup into HANA — instead it refuses the
/// zero-Hugo fast-path and lets CI fall back to Hugo.
#[must_use]
pub fn find_unrendered_artifacts(html: &str) -> Vec<String> {
    let scrubbed = CODE_PRE_BLOCK_RE.replace_all(html, " ");
    let mut findings = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for caps in UNRENDERED_BLOCK_DIRECTIVE_RE.captures_iter(&scrubbed) {
        let token = caps[1].to_string();
        let entry = format!("unexpanded directive '{token}'");
        if seen.insert(entry.clone()) {
            findings.push(entry);
        }
    }
    for m in UNRENDERED_SHORTCODE_RE.find_iter(&scrubbed) {
        let entry = format!("unexpanded shortcode '{}'", m.as_str().trim());
        if seen.insert(entry.clone()) {
            findings.push(entry);
        }
    }
    for caps in UNRENDERED_GFM_ALERT_RE.captures_iter(&scrubbed) {
        let token = caps[1].to_string();
        let entry = format!("unrendered alert '{token}'");
        if seen.insert(entry.clone()) {
            findings.push(entry);
        }
    }

    findings
}

//! Pure-Rust allowlist HTML sanitizer for tutorial markdown — parity port of
//! `scripts/parsers/sanitize-html.ts`.
//!
//! - Enforces exact tag & attribute allowlists (including `data-*` and `aria-*`).
//! - Allows only `http`, `https`, and `mailto` URL schemes (plus relative paths
//!   on non-iframe elements; protocol-relative `//...` is always blocked).
//! - Optional `allow_data_urls` (preview-only) permits raster `data:image/png`,
//!   `image/jpeg`, `image/gif`, `image/webp` on `<img>`; SVG `data:` is ALWAYS blocked.
//! - Enforces strict iframe host allowlist, rewriting valid iframe `src` → `data-src`
//!   and adding the `lazy-embed` class.
//! - Drops `<script>`, `<style>`, `<textarea>` with all inner content.
//! - Discards unknown/disallowed HTML tags while preserving inner text.
//! - Skips fenced code, inline code, Hugo shortcodes (`{{< ... >}}` / `{{% ... %}}`),
//!   markdown autolinks (`<https://...>`), and escapes placeholder pseudo-tags like `<YOUR_ID>`.

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

/// Allowlisted iframe video embed hostnames (shared with `lint.rs`).
pub const ALLOWED_IFRAME_HOSTNAMES: &[&str] = &[
    "www.youtube.com",
    "youtube.com",
    "youtu.be",
    "microlearning.opensap.com",
    "sapvideo.cfapps.eu10-004.hana.ondemand.com",
    "player.vimeo.com",
    "vimeo.com",
];

/// Sorted list of allowed HTML tags.
const ALLOWED_TAGS: &[&str] = &[
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "code",
    "dd",
    "del",
    "details",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "iframe",
    "img",
    "ins",
    "kbd",
    "li",
    "mark",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "small",
    "source",
    "span",
    "strong",
    "sub",
    "summary",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "track",
    "u",
    "ul",
    "var",
    "video",
];

/// Tags dropped together with their entire inner content.
const NON_TEXT_TAGS: &[&str] = &["script", "style", "textarea"];

/// Void (self-closing) HTML elements.
const VOID_TAGS: &[&str] = &["br", "hr", "img", "source", "track"];

/// Sorted list of known HTML elements (allowed + dangerous/disallowed).
/// Any `<tag>` whose lowercased name is NOT in this list is treated as an author
/// placeholder pseudo-tag (e.g. `<YOUR_ID>`) and entity-escaped instead of stripped.
const KNOWN_HTML_TAGS: &[&str] = &[
    "a",
    "abbr",
    "animate",
    "animatetransform",
    "applet",
    "audio",
    "b",
    "base",
    "blockquote",
    "br",
    "button",
    "code",
    "dd",
    "del",
    "details",
    "div",
    "dl",
    "dt",
    "em",
    "embed",
    "figcaption",
    "figure",
    "foreignobject",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "iframe",
    "img",
    "input",
    "ins",
    "kbd",
    "li",
    "link",
    "mark",
    "math",
    "meta",
    "noframes",
    "noscript",
    "object",
    "ol",
    "option",
    "p",
    "picture",
    "portal",
    "pre",
    "q",
    "s",
    "samp",
    "script",
    "select",
    "set",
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
    "td",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "tr",
    "track",
    "u",
    "ul",
    "var",
    "video",
];

const ALLOWED_DATA_IMAGE_MIMES: &[&str] = &["image/png", "image/jpeg", "image/gif", "image/webp"];

static TAG_LIKE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"</?[a-zA-Z][a-zA-Z0-9:._-]*[^<>]*>").unwrap());
static SHORTCODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{<[^<>]*>\}\}|\{\{%[^<>]*%\}\}").unwrap());
static AUTOLINK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<([a-zA-Z][a-zA-Z0-9+.-]*:[^\s<>]+)>").unwrap());
static PSEUDO_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"</?([a-zA-Z][a-zA-Z0-9_:.-]*)(?:\s[^>]*)?>").unwrap());
static DATA_URL_MIME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^data:([a-z0-9+.\-]+/[a-z0-9+.\-]+)(?:;[^,]*)?,").unwrap());
static URL_SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-zA-Z][a-zA-Z0-9+.-]*):").unwrap());

const PSEUDO_LT: &str = "__SANITIZE_HTML_LT__";
const PSEUDO_GT: &str = "__SANITIZE_HTML_GT__";

fn is_allowed_tag(tag: &str) -> bool {
    ALLOWED_TAGS.binary_search(&tag).is_ok()
}

fn is_known_html_tag(tag: &str) -> bool {
    KNOWN_HTML_TAGS.binary_search(&tag).is_ok()
}

fn is_non_text_tag(tag: &str) -> bool {
    NON_TEXT_TAGS.contains(&tag)
}

fn is_void_tag(tag: &str) -> bool {
    VOID_TAGS.contains(&tag)
}

fn is_allowed_attr(tag: &str, attr_lower: &str) -> bool {
    if matches!(attr_lower, "class" | "id" | "title" | "lang" | "dir")
        || attr_lower.starts_with("data-")
        || attr_lower.starts_with("aria-")
    {
        return true;
    }
    match tag {
        "a" => matches!(attr_lower, "href" | "name" | "target" | "rel"),
        "img" => matches!(attr_lower, "src" | "alt" | "width" | "height" | "loading"),
        "th" => matches!(attr_lower, "colspan" | "rowspan" | "scope"),
        "td" => matches!(attr_lower, "colspan" | "rowspan"),
        "details" => attr_lower == "open",
        "ol" => matches!(attr_lower, "start" | "reversed" | "type"),
        "table" => attr_lower == "summary",
        "abbr" => attr_lower == "title",
        "iframe" => matches!(
            attr_lower,
            "src"
                | "width"
                | "height"
                | "frameborder"
                | "allow"
                | "allowfullscreen"
                | "title"
                | "loading"
                | "referrerpolicy"
        ),
        "video" => matches!(
            attr_lower,
            "controls"
                | "width"
                | "height"
                | "poster"
                | "preload"
                | "loop"
                | "muted"
                | "playsinline"
                | "src"
        ),
        "source" => matches!(attr_lower, "src" | "type"),
        "track" => matches!(attr_lower, "kind" | "src" | "srclang" | "label" | "default"),
        _ => false,
    }
}

fn is_url_attr(attr_lower: &str) -> bool {
    matches!(attr_lower, "href" | "src" | "cite" | "poster")
}

/// Decode minimal HTML entities and strip ASCII control chars before URL scheme inspection
/// so `java&#x09;script:alert(1)` cannot bypass scheme checks.
fn normalize_url_for_scheme_check(raw: &str) -> String {
    let mut decoded = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = raw[i..].find(';')
            && semi_rel <= 12
        {
            let entity = &raw[i + 1..i + semi_rel];
            let replacement = if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            } else if let Some(dec) = entity.strip_prefix('#') {
                dec.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match entity.to_ascii_lowercase().as_str() {
                    "amp" => Some('&'),
                    "colon" => Some(':'),
                    "tab" => Some('\t'),
                    "newline" => Some('\n'),
                    _ => None,
                }
            };
            if let Some(ch) = replacement {
                decoded.push(ch);
                i += semi_rel + 1;
                continue;
            }
        }
        let ch = raw[i..].chars().next().unwrap_or('\0');
        decoded.push(ch);
        i += ch.len_utf8();
    }
    decoded
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect()
}

fn is_url_allowed(tag: &str, raw_val: &str, allow_data_urls: bool) -> bool {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return true;
    }
    let normalized = normalize_url_for_scheme_check(trimmed);
    // Block protocol-relative URLs (//evil.example/...)
    if normalized.starts_with("//") {
        return false;
    }
    if let Some(caps) = URL_SCHEME_RE.captures(&normalized) {
        let scheme = caps[1].to_ascii_lowercase();
        if matches!(scheme.as_str(), "http" | "https" | "mailto") {
            return true;
        }
        if scheme == "data" && tag == "img" && allow_data_urls {
            return is_allowed_raster_data_url(trimmed);
        }
        return false;
    }
    // Relative URL (no scheme) — allowed on non-iframe elements
    tag != "iframe"
}

fn is_allowed_raster_data_url(src: &str) -> bool {
    let Some(caps) = DATA_URL_MIME_RE.captures(src.trim()) else {
        return false;
    };
    let mime = caps[1].to_ascii_lowercase();
    ALLOWED_DATA_IMAGE_MIMES.contains(&mime.as_str())
}

fn is_allowed_iframe_url(src: &str) -> bool {
    let Ok(parsed) = Url::parse(src.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower_host = host.to_ascii_lowercase();
    ALLOWED_IFRAME_HOSTNAMES.contains(&lower_host.as_str())
}

/// Escape an HTML attribute value for double-quoted serialization.
fn escape_attr_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Unescape basic HTML attribute entities when reading a raw attribute value
/// so re-escaping on output does not double-encode `&amp;` → `&amp;amp;`.
fn unescape_basic_entities(val: &str) -> String {
    val.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Stash CommonMark inline code spans (preserving backtick runs verbatim).
fn stash_code_spans(line: &str) -> (String, Vec<String>) {
    if !line.contains('`') {
        return (line.to_string(), Vec::new());
    }
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut stashed = Vec::new();
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'`' {
            let start = i;
            while i < len && bytes[i] == b'`' {
                i += 1;
            }
            let run_len = i - start;
            let mut j = i;
            let mut closed_end = None;
            while j < len {
                if bytes[j] == b'`' {
                    let close_start = j;
                    while j < len && bytes[j] == b'`' {
                        j += 1;
                    }
                    if j - close_start == run_len && close_start > i {
                        closed_end = Some(j);
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            if let Some(end) = closed_end {
                let idx = stashed.len();
                stashed.push(line[start..end].to_string());
                out.push_str(&format!(" CODESPAN{idx} "));
                i = end;
                continue;
            }
            out.push_str(&line[start..i]);
        } else {
            let ch = line[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    (out, stashed)
}

fn escape_pseudo_tags(line: &str) -> String {
    PSEUDO_TAG_RE
        .replace_all(line, |caps: &regex::Captures<'_>| {
            let whole = caps.get(0).unwrap().as_str();
            let name = caps[1].to_ascii_lowercase();
            if is_known_html_tag(&name) {
                whole.to_string()
            } else {
                whole.replace('<', PSEUDO_LT).replace('>', PSEUDO_GT)
            }
        })
        .into_owned()
}

/// Parse HTML attributes from the substring after `<tagname` up to `>` / `/>`.
/// Returns `(Vec<(name, Option<value>)>, self_closing)`.
fn parse_html_attrs(raw: &str) -> (Vec<(String, Option<String>)>, bool) {
    let trimmed = raw.trim_end();
    let (attr_src, self_closing) = if let Some(stripped) = trimmed.strip_suffix('/') {
        (stripped, true)
    } else {
        (trimmed, false)
    };

    let bytes = attr_src.as_bytes();
    let len = bytes.len();
    let mut attrs = Vec::new();
    let mut i = 0usize;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = attr_src[name_start..i].to_string();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                let val = unescape_basic_entities(&attr_src[val_start..i]);
                if i < len {
                    i += 1;
                }
                attrs.push((name, Some(val)));
            } else {
                let val_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                let val = unescape_basic_entities(&attr_src[val_start..i]);
                attrs.push((name, Some(val)));
            }
        } else {
            attrs.push((name, None));
        }
    }

    (attrs, self_closing)
}

#[derive(Default)]
struct SanitizeState {
    /// Active non-text tag being dropped with all its inner content (`script`/`style`/`textarea`).
    skip_non_text_tag: Option<String>,
    /// Depth of dropped `<iframe>` tags whose matching `</iframe>` must also be dropped.
    dropped_iframe_depth: usize,
}

fn sanitize_html_fragment(input: &str, allow_data_urls: bool, state: &mut SanitizeState) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        // Inside a dropped non-text tag (<script>/<style>/<textarea>): skip until closing tag.
        if let Some(ref target) = state.skip_non_text_tag.clone() {
            let lower = input[i..].to_ascii_lowercase();
            let close_pat = format!("</{target}");
            if let Some(pos) = lower.find(&close_pat) {
                let after_name = i + pos + close_pat.len();
                if let Some(gt_rel) = input[after_name..].find('>') {
                    i = after_name + gt_rel + 1;
                    state.skip_non_text_tag = None;
                    continue;
                }
            }
            // No closing tag on this line — drop the rest of the line and keep skipping.
            break;
        }

        if bytes[i] != b'<' {
            let next_lt = input[i..].find('<').map_or(len, |rel| i + rel);
            out.push_str(&input[i..next_lt]);
            i = next_lt;
            continue;
        }

        // HTML comment `<!-- ... -->`
        if input[i..].starts_with("<!--") {
            if let Some(end_rel) = input[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
                continue;
            }
            // Unclosed comment — strip to end of line
            break;
        }

        // Find end of tag `>` respecting quotes inside tag attributes
        let Some(tag_end) = find_tag_end(input, i) else {
            // Bare `<` with no closing `>` — keep literal
            out.push('<');
            i += 1;
            continue;
        };

        let inner = &input[i + 1..tag_end];
        let trimmed_inner = inner.trim_start();

        // Closing tag `</name>`
        if let Some(after_slash) = trimmed_inner.strip_prefix('/') {
            let name_end = after_slash
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                .count();
            let tag_name = after_slash[..name_end].to_ascii_lowercase();
            i = tag_end + 1;

            if tag_name == "iframe" && state.dropped_iframe_depth > 0 {
                state.dropped_iframe_depth -= 1;
                continue;
            }
            if is_allowed_tag(&tag_name) && !is_void_tag(&tag_name) {
                out.push_str(&format!("</{tag_name}>"));
            }
            continue;
        }

        // Opening tag `<name ...>`
        let name_end = trimmed_inner
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            .count();
        if name_end == 0 {
            // Not a valid tag (e.g. `< 5`) — preserve `<` as text
            out.push('<');
            i += 1;
            continue;
        }

        let tag_name = trimmed_inner[..name_end].to_ascii_lowercase();
        let rest_attrs = &trimmed_inner[name_end..];
        let (parsed_attrs, self_closing) = parse_html_attrs(rest_attrs);
        i = tag_end + 1;

        if is_non_text_tag(&tag_name) {
            if !self_closing {
                state.skip_non_text_tag = Some(tag_name);
            }
            continue;
        }

        if !is_allowed_tag(&tag_name) {
            // Discard disallowed tag, keep inner text.
            continue;
        }

        // Special transform: <img> with allow_data_urls drops invalid/SVG data URLs entirely
        if tag_name == "img"
            && allow_data_urls
            && let Some((_, Some(src))) = parsed_attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("src"))
            && src.trim().to_ascii_lowercase().starts_with("data:")
            && !is_allowed_raster_data_url(src)
        {
            continue;
        }

        // Special transform: <iframe> strict host allowlist + src -> data-src + lazy-embed
        if tag_name == "iframe" {
            let src_opt = parsed_attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("src"))
                .and_then(|(_, v)| v.as_deref());
            let data_src_opt = parsed_attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("data-src"))
                .and_then(|(_, v)| v.as_deref());

            let validated_url = match (src_opt, data_src_opt) {
                (Some(s), _) if is_allowed_iframe_url(s) => Some(s.trim().to_string()),
                (None, Some(ds)) if is_allowed_iframe_url(ds) => Some(ds.trim().to_string()),
                _ => None,
            };

            let Some(valid_url) = validated_url else {
                if !self_closing {
                    state.dropped_iframe_depth += 1;
                }
                continue;
            };

            let mut out_attrs: Vec<(String, Option<String>)> = Vec::new();
            let mut class_val: Option<String> = None;
            for (k, v) in parsed_attrs {
                let kl = k.to_ascii_lowercase();
                if kl == "src" || kl == "data-src" {
                    continue;
                }
                if !is_allowed_attr("iframe", &kl) {
                    continue;
                }
                if kl == "class" {
                    class_val = v;
                } else {
                    out_attrs.push((k, v));
                }
            }
            let merged_class = match class_val {
                Some(existing) if existing.split_whitespace().any(|c| c == "lazy-embed") => {
                    existing
                }
                Some(existing) if !existing.trim().is_empty() => format!("{existing} lazy-embed"),
                _ => "lazy-embed".to_string(),
            };
            out_attrs.push(("class".to_string(), Some(merged_class)));
            out_attrs.push(("data-src".to_string(), Some(valid_url)));

            out.push_str("<iframe");
            for (k, v) in out_attrs {
                match v {
                    Some(val) => out.push_str(&format!(" {k}=\"{}\"", escape_attr_value(&val))),
                    None => out.push_str(&format!(" {k}")),
                }
            }
            if self_closing {
                out.push_str(" />");
            } else {
                out.push('>');
            }
            continue;
        }

        // General allowed tag attribute filtering
        let mut kept_attrs: Vec<(String, Option<String>)> = Vec::new();
        for (k, v) in parsed_attrs {
            let kl = k.to_ascii_lowercase();
            if !is_allowed_attr(&tag_name, &kl) {
                continue;
            }
            if is_url_attr(&kl)
                && let Some(ref url_val) = v
                && !is_url_allowed(&tag_name, url_val, allow_data_urls)
            {
                continue;
            }
            kept_attrs.push((k, v));
        }

        out.push('<');
        out.push_str(&tag_name);
        for (k, v) in kept_attrs {
            match v {
                Some(val) => out.push_str(&format!(" {k}=\"{}\"", escape_attr_value(&val))),
                None => out.push_str(&format!(" {k}")),
            }
        }
        if self_closing || (is_void_tag(&tag_name) && rest_attrs.trim_end().ends_with('/')) {
            out.push_str(" />");
        } else {
            out.push('>');
        }
    }

    out
}

fn find_tag_end(s: &str, lt_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = lt_pos + 1;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn sanitize_line(line: &str, allow_data_urls: bool, state: &mut SanitizeState) -> String {
    if state.skip_non_text_tag.is_some() {
        return sanitize_html_fragment(line, allow_data_urls, state);
    }
    if !TAG_LIKE_RE.is_match(line) {
        return line.to_string();
    }

    // 1. Stash inline code spans verbatim
    let (working, code_spans) = stash_code_spans(line);

    // 2. Stash Hugo shortcodes verbatim
    let mut shortcodes: Vec<String> = Vec::new();
    let working = SHORTCODE_RE
        .replace_all(&working, |caps: &regex::Captures<'_>| {
            let idx = shortcodes.len();
            shortcodes.push(caps[0].to_string());
            format!(" HUGOSHORTCODE{idx} ")
        })
        .into_owned();

    // 3. Stash markdown autolinks `<https://...>` verbatim
    let mut autolinks: Vec<String> = Vec::new();
    let stashed = AUTOLINK_RE
        .replace_all(&working, |caps: &regex::Captures<'_>| {
            let idx = autolinks.len();
            autolinks.push(caps[1].to_string());
            format!(" AUTOLINK{idx} ")
        })
        .into_owned();

    if !TAG_LIKE_RE.is_match(&stashed) {
        return line.to_string();
    }

    let escaped_pseudo = escape_pseudo_tags(&stashed);
    let mut sanitized = sanitize_html_fragment(&escaped_pseudo, allow_data_urls, state);

    // Restore autolinks
    for (idx, url) in autolinks.iter().enumerate() {
        sanitized = sanitized.replace(&format!(" AUTOLINK{idx} "), &format!("<{url}>"));
    }

    // Convert pseudo-tag sentinels back to HTML entities
    sanitized = sanitized
        .replace(PSEUDO_LT, "&lt;")
        .replace(PSEUDO_GT, "&gt;");

    // Restore Hugo shortcodes
    for (idx, sc) in shortcodes.iter().enumerate() {
        sanitized = sanitized.replace(&format!(" HUGOSHORTCODE{idx} "), sc);
    }

    // Restore inline code spans
    for (idx, cs) in code_spans.iter().enumerate() {
        sanitized = sanitized.replace(&format!(" CODESPAN{idx} "), cs);
    }

    sanitized
}

/// Strip dangerous HTML tags and attributes from tutorial markdown while preserving
/// safe semantic HTML, fenced/inline code, Hugo shortcodes, autolinks, and
/// author placeholder pseudo-tags.
#[must_use]
pub fn strip_dangerous_html(content: &str, allow_data_urls: bool) -> String {
    let lines: Vec<&str> = content.split('\n').collect();
    let mut in_code_fence = false;
    let mut fence_char = 0u8;
    let mut fence_len = 0usize;
    let mut state = SanitizeState::default();

    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        if in_code_fence {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && trimmed.as_bytes()[0] == fence_char
                && trimmed.bytes().all(|b| b == fence_char)
                && trimmed.len() >= fence_len
            {
                in_code_fence = false;
            }
            out.push(line.to_string());
            continue;
        }

        let trimmed_start = line.trim_start();
        let b = trimmed_start.as_bytes();
        if b.len() >= 3 && (b[0] == b'`' || b[0] == b'~') {
            let run = b.iter().take_while(|&&c| c == b[0]).count();
            if run >= 3 && (b[0] == b'~' || !trimmed_start[run..].contains('`')) {
                in_code_fence = true;
                fence_char = b[0];
                fence_len = run;
                out.push(line.to_string());
                continue;
            }
        }

        out.push(sanitize_line(line, allow_data_urls, &mut state));
    }

    out.join("\n")
}

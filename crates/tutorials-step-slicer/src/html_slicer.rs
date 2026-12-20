//! Pure-Rust HTML step slicer (replaces Cheerio in `packages/mcp/tutorial-step-slicer.js`).
//!
//! Tracks `<section>` / `</section>` nesting depth properly (skipping HTML
//! comments and quoted attribute values) so nested `<section>` elements inside
//! a step never truncate the step slice.

use std::io::Read;

use flate2::read::GzDecoder;

use crate::StepSlicerError;
use crate::markdown_slicer::{ParsedStep, StepSlice};

/// Decompress gzipped UTF-8 content (e.g. `ContentFiles.content` or
/// `ContentFiles.sourceContent` HANA BLOBs).
pub fn gunzip_utf8(gzipped: &[u8]) -> Result<String, StepSlicerError> {
    let mut decoder = GzDecoder::new(gzipped);
    let mut buf = Vec::new();
    decoder.read_to_end(&mut buf)?;
    let text = String::from_utf8(buf)?;
    Ok(text)
}

/// Find the end index (exclusive, byte offset after `>`) of an HTML tag starting
/// at `start` (where `bytes[start] == b'<'`), respecting single/double quoted
/// attribute values.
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

/// Check if an HTML tag at `start` is an HTML comment `<!-- ... -->` and return
/// the byte offset immediately after `-->`.
fn skip_html_comment(html: &str, start: usize) -> Option<usize> {
    if html[start..].starts_with("<!--") {
        let rest = &html[start + 4..];
        if let Some(end_rel) = rest.find("-->") {
            return Some(start + 4 + end_rel + 3);
        }
        return Some(html.len());
    }
    None
}

/// Check whether `tag_bytes` (starting right after `<` or `</`) matches `name`
/// case-insensitively followed by a valid tag-name boundary (`>`, `/`, or ASCII whitespace).
fn is_tag_name(s: &str, name: &str) -> bool {
    if s.len() < name.len() {
        return false;
    }
    if !s.as_bytes()[..name.len()].eq_ignore_ascii_case(name.as_bytes()) {
        return false;
    }
    match s.as_bytes().get(name.len()) {
        None => true,
        Some(&b) => b == b'>' || b == b'/' || b.is_ascii_whitespace(),
    }
}

/// Extract an attribute value (case-insensitive attribute name) from the
/// attribute slice of an HTML opening tag (everything between `<tagname` and `>`).
fn get_attr(attrs: &str, target_name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip whitespace and `/`
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }

        // Read attribute name
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &attrs[name_start..i];

        // Skip whitespace before optional `=`
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let value = if i < len && bytes[i] == b'=' {
            i += 1; // skip '='
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let val_start = i;
                while i < len && bytes[i] != q {
                    i += 1;
                }
                let val = &attrs[val_start..i];
                if i < len {
                    i += 1; // skip closing quote
                }
                Some(val.to_string())
            } else {
                let val_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                Some(attrs[val_start..i].to_string())
            }
        } else {
            Some(String::new())
        };

        if name.eq_ignore_ascii_case(target_name) {
            return value;
        }
    }

    None
}

/// Check if an HTML element's `class` attribute contains `token` as a
/// whitespace-separated class name.
fn has_class(attrs: &str, token: &str) -> bool {
    get_attr(attrs, "class")
        .map(|cls| cls.split_whitespace().any(|c| c == token))
        .unwrap_or(false)
}

/// Decode common named and numeric HTML entities in a single pass (so `&amp;lt;`
/// becomes `&lt;`, never double-decoded to `<`).
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    let len = bytes.len();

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
                    // Normalize non-breaking space U+00A0 to ASCII space for consistent whitespace collapse.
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

/// Strip HTML tags, optionally inserting a separator space where a tag was removed.
fn strip_html_tags(html: &str, replace_with_space: bool) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'<' {
            if let Some(comment_end) = skip_html_comment(html, i) {
                if replace_with_space {
                    out.push(' ');
                }
                i = comment_end;
                continue;
            }
            if let Some(tag_end) = find_tag_end(html, i) {
                if replace_with_space {
                    out.push(' ');
                }
                i = tag_end;
                continue;
            }
        }
        let ch = html[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Collapse all Unicode whitespace runs into single ASCII spaces and trim ends.
fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for ch in s.chars() {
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

/// Strip HTML tags, decode HTML entities, and collapse whitespace (parity with
/// `stripHtml` in `packages/mcp/tutorial-step-slicer.js`).
pub fn strip_html_to_text(html: &str) -> String {
    let stripped = strip_html_tags(html, true);
    let decoded = decode_html_entities(&stripped);
    collapse_whitespace(&decoded)
}

/// Extract text of the first `<h2 ... class="...step-title..." ...>` or
/// `<span ... class="...step-title-text..." ...>` inside `section_html`
/// (tag-stripped + HTML-entity-decoded + trimmed).
fn extract_step_title(section_html: &str) -> String {
    let bytes = section_html.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some(comment_end) = skip_html_comment(section_html, i) {
            i = comment_end;
            continue;
        }
        let Some(tag_end) = find_tag_end(section_html, i) else {
            break;
        };
        let after_lt = &section_html[i + 1..tag_end];
        let matched_tag = if !after_lt.starts_with('/') && is_tag_name(after_lt, "h2") {
            let attrs = &section_html[i + 3..tag_end - 1];
            if has_class(attrs, "step-title") {
                Some("h2")
            } else {
                None
            }
        } else if !after_lt.starts_with('/') && is_tag_name(after_lt, "span") {
            let attrs = &section_html[i + 5..tag_end - 1];
            if has_class(attrs, "step-title-text") {
                Some("span")
            } else {
                None
            }
        } else {
            None
        };

        if let Some(closing_tag) = matched_tag {
            let inner_start = tag_end;
            let mut j = inner_start;
            while j < len {
                if bytes[j] == b'<' {
                    if let Some(c_end) = skip_html_comment(section_html, j) {
                        j = c_end;
                        continue;
                    }
                    if let Some(close_end) = find_tag_end(section_html, j) {
                        let close_inner = &section_html[j + 1..close_end];
                        if let Some(rest) = close_inner.strip_prefix('/')
                            && is_tag_name(rest.trim_start(), closing_tag)
                        {
                            let inner = &section_html[inner_start..j];
                            let stripped = strip_html_tags(inner, false);
                            return decode_html_entities(&stripped).trim().to_string();
                        }
                        j = close_end;
                        continue;
                    }
                }
                j += 1;
            }
        }
        i = tag_end;
    }

    String::new()
}

/// Parse all `div.tutorial-step[data-step]` (Hugo / U1 Object Page) and legacy
/// `section.step[data-step-number]` sections from rendered tutorial HTML.
///
/// Each returned `ParsedStep` carries the full step container HTML in
/// `markdown` (matching the unified `StepSliceCache` entry type) and the
/// tag-stripped, entity-decoded plaintext in `text`.
pub fn parse_html_steps(html: &str) -> Vec<ParsedStep> {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut steps = Vec::new();
    let mut i = 0;

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if let Some(comment_end) = skip_html_comment(html, i) {
            i = comment_end;
            continue;
        }
        let Some(tag_end) = find_tag_end(html, i) else {
            break;
        };

        let after_lt = &html[i + 1..tag_end];
        let matched = if !after_lt.starts_with('/') && is_tag_name(after_lt, "section") {
            let tag_inner = &html[i + 1..tag_end - 1];
            let self_closing = tag_inner.trim_end().ends_with('/');
            let attrs = &html[i + 1 + "section".len()..tag_end - 1];
            if !self_closing
                && has_class(attrs, "step")
                && let Some(num_str) = get_attr(attrs, "data-step-number")
                && let Ok(step_num) = num_str.trim().parse::<usize>()
            {
                Some(("section", step_num))
            } else {
                None
            }
        } else if !after_lt.starts_with('/') && is_tag_name(after_lt, "div") {
            let tag_inner = &html[i + 1..tag_end - 1];
            let self_closing = tag_inner.trim_end().ends_with('/');
            let attrs = &html[i + 1 + "div".len()..tag_end - 1];
            if !self_closing
                && has_class(attrs, "tutorial-step")
                && let Some(num_str) =
                    get_attr(attrs, "data-step").or_else(|| get_attr(attrs, "data-step-number"))
                && let Ok(step_num) = num_str.trim().parse::<usize>()
            {
                Some(("div", step_num))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((tag_name, step_num)) = matched {
            let section_start = i;
            let mut depth: usize = 1;
            let mut j = tag_end;

            while j < len && depth > 0 {
                if bytes[j] != b'<' {
                    j += 1;
                    continue;
                }
                if let Some(c_end) = skip_html_comment(html, j) {
                    j = c_end;
                    continue;
                }
                let Some(inner_tag_end) = find_tag_end(html, j) else {
                    break;
                };
                let inner_after_lt = &html[j + 1..inner_tag_end];
                if let Some(rest) = inner_after_lt.strip_prefix('/') {
                    if is_tag_name(rest.trim_start(), tag_name) {
                        depth -= 1;
                    }
                } else if is_tag_name(inner_after_lt, tag_name) {
                    let inner_self_closing =
                        html[j + 1..inner_tag_end - 1].trim_end().ends_with('/');
                    if !inner_self_closing {
                        depth += 1;
                    }
                }
                j = inner_tag_end;
            }

            if depth == 0 {
                let section_html = &html[section_start..j];
                let title = extract_step_title(section_html);
                let text = strip_html_to_text(section_html);
                steps.push(ParsedStep {
                    number: step_num,
                    title,
                    markdown: section_html.to_string(),
                    text,
                    time_minutes: None,
                    optional: false,
                });
                i = j;
                continue;
            }
        }

        i = tag_end;
    }

    steps
}

/// Build an HTML `StepSlice` from already-parsed HTML steps.
pub(crate) fn slice_from_parsed_html(
    slug: &str,
    steps: &[ParsedStep],
    step_number: usize,
) -> Option<StepSlice> {
    if step_number == 0 || steps.is_empty() {
        return None;
    }
    let step = steps.iter().find(|s| s.number == step_number)?;
    Some(StepSlice {
        slug: slug.to_lowercase(),
        step_number,
        step_title: step.title.clone(),
        content: step.markdown.clone(),
        content_format: "html".to_string(),
        text_length: step.text.chars().count(),
        total_steps: steps.len(),
        time_minutes: None,
        optional: None,
    })
}

/// Slice a single 1-indexed step from rendered tutorial HTML.
///
/// Finds `<section ... class="...step..." ... data-step-number="N" ...>...</section>`
/// with full nested `<section>` depth tracking, counts `total_steps`, extracts
/// `step_title` from the first `h2.step-title`, and computes `text_length` from
/// tag-stripped, entity-decoded plaintext.
pub fn slice_html_step(slug: &str, html: &str, step_number: usize) -> Option<StepSlice> {
    if step_number == 0 {
        return None;
    }
    let steps = parse_html_steps(html);
    slice_from_parsed_html(slug, &steps, step_number)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    const FIXTURE_HTML: &str = r#"
<main class="tutorial-body">
  <section class="step" data-step-number="1">
    <h2 class="step-title">Install &amp; Configure <code>CAP</code> &lt;v10&gt;</h2>
    <p>Run <code>npm install -g @sap/cds-dk</code> &nbsp; today.</p>
    <section class="callout nested-info">
      <p>Nested section content must stay inside step 1!</p>
      <section class="deeply-nested">
        <p>Deeply nested content.</p>
      </section>
    </section>
    <p>Trailing paragraph after nested sections.</p>
  </section>
  <!-- <section class="step" data-step-number="99"><h2 class="step-title">Commented</h2></section> -->
  <section data-step-number="2" class="tutorial-card step active">
    <h2 class="heading step-title" id="s2">Init &quot;Bookshop&quot; &#39;App&#39;</h2>
    <p data-hint="a > b">Run <code>cds init bookshop</code>.</p>
  </section>
  <section class="step" data-step-number="3">
    <h2 class="step-title">Start the server</h2>
    <p>Run <code>cds watch</code>.</p>
  </section>
</main>"#;

    #[test]
    fn nested_sections_do_not_truncate_step() {
        let slice = slice_html_step("hello-cap", FIXTURE_HTML, 1).unwrap();
        assert_eq!(slice.slug, "hello-cap");
        assert_eq!(slice.step_number, 1);
        assert_eq!(slice.content_format, "html");
        assert_eq!(slice.total_steps, 3);
        assert_eq!(slice.step_title, "Install & Configure CAP <v10>");
        assert!(
            slice
                .content
                .contains("Nested section content must stay inside step 1!")
        );
        assert!(slice.content.contains("Deeply nested content."));
        assert!(
            slice
                .content
                .contains("Trailing paragraph after nested sections.")
        );
        assert!(slice.content.ends_with("</section>"));
        assert!(!slice.content.contains("cds init bookshop"));
    }

    #[test]
    fn attributes_in_any_order_and_entity_decoding() {
        let slice = slice_html_step("hello-cap", FIXTURE_HTML, 2).unwrap();
        assert_eq!(slice.step_title, "Init \"Bookshop\" 'App'");
        assert_eq!(slice.total_steps, 3);
        assert!(slice.content.contains("cds init bookshop"));
        assert!(slice.text_length > 0);
        let text = strip_html_to_text(&slice.content);
        assert!(text.contains("Init \"Bookshop\" 'App'"));
        assert!(text.contains("Run cds init bookshop ."));
        assert!(!text.contains("<code>"));
    }

    #[test]
    fn out_of_range_and_zero_return_none() {
        assert!(slice_html_step("hello-cap", FIXTURE_HTML, 0).is_none());
        assert!(slice_html_step("hello-cap", FIXTURE_HTML, 4).is_none());
        assert!(slice_html_step("hello-cap", FIXTURE_HTML, 99).is_none());
        assert!(slice_html_step("hello-cap", "<div>no steps</div>", 1).is_none());
    }

    #[test]
    fn decode_html_entities_single_pass_no_double_decode() {
        assert_eq!(decode_html_entities("&amp;lt;tag&amp;gt;"), "&lt;tag&gt;");
        assert_eq!(decode_html_entities("a&#39;b&#x27;c&nbsp;d"), "a'b'c d");
    }

    #[test]
    fn gunzip_utf8_round_trip_and_invalid_bytes() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(FIXTURE_HTML.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();

        let decompressed = gunzip_utf8(&compressed).unwrap();
        assert_eq!(decompressed, FIXTURE_HTML);

        let slice = slice_html_step("hello-cap", &decompressed, 3).unwrap();
        assert_eq!(slice.step_title, "Start the server");

        assert!(gunzip_utf8(b"not valid gzip").is_err());

        // Non-UTF-8 gzipped payload -> InvalidUtf8
        let mut bad_utf8_enc = GzEncoder::new(Vec::new(), Compression::default());
        bad_utf8_enc.write_all(&[0xff, 0xfe, 0xfd]).unwrap();
        let bad_utf8_gz = bad_utf8_enc.finish().unwrap();
        assert!(matches!(
            gunzip_utf8(&bad_utf8_gz),
            Err(StepSlicerError::InvalidUtf8(_))
        ));
    }

    #[test]
    fn ignores_non_step_sections_and_handles_self_closing_nested_section() {
        let html = r#"
<main>
  <section class="step-header" data-step-number="1">
    <h2 class="step-title">Not a step class</h2>
  </section>
  <section-custom class="step" data-step-number="1">
    <h2 class="step-title">Not a section tag</h2>
  </section-custom>
  <section class="step" data-step-number="bad">
    <h2 class="step-title">Non-numeric</h2>
  </section>
  <section class="step" data-step-number="1">
    <h2 class="step-title">Real Step</h2>
    <section class="divider" />
    <p>Still inside real step.</p>
  </section>
</main>"#;
        let slice = slice_html_step("edge", html, 1).unwrap();
        assert_eq!(slice.total_steps, 1);
        assert_eq!(slice.step_title, "Real Step");
        assert!(slice.content.contains("Still inside real step."));
    }
}

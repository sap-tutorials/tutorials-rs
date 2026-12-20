//! Exact port of `extractCode` and `replaceCdsBlocks` from `scripts/highlight-cds.ts`.
//!
//! Preserves `#1657` `<div>` balance, `#2228` collapsible `data-collapsed=true`
//! code-block bodies, and Chroma `diff-(highlight|focus|added|removed)` blocks.

use std::sync::OnceLock;

use regex::Regex;

const BODY_OPEN_PREFIX: &str = "<div class=code-block-body";
const BODY_END_TAG: &str = "</div></div>";
const CLOSE_DIV: &str = "</div>";

/// Outcome returned by [`replace_cds_blocks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaceOutcome {
    pub result: String,
    pub changed: bool,
    pub processed_blocks: usize,
    pub skipped_diff_blocks: usize,
}

fn code_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<code[^>]*>(.*?)</code>").expect("valid regex"))
}

fn span_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<span[^>]*>").expect("valid regex"))
}

fn diff_class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\bdiff-(highlight|focus|added|removed)\b").expect("valid regex"))
}

/// Extract raw CDS source code from a Chroma `<div class=highlight>...<code>...</code>...` body.
#[must_use]
pub fn extract_code(body_html: &str) -> String {
    let Some(caps) = code_tag_re().captures(body_html) else {
        return String::new();
    };
    let inner = &caps[1];
    let stripped = span_open_re().replace_all(inner, "");
    let mut unescaped = stripped
        .replace("</span>", "")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#34;", "\"");

    if unescaped.ends_with('\n') {
        unescaped.pop();
    }
    unescaped
}

/// Replace each CDS code block (marked `marker`, default `data-lang=cds`) in `html`
/// with the output of `highlight_fn(raw_code)` (a bare `<pre>...</pre>` with NO
/// wrapping `<div>`).
///
/// The input body is Chroma's `<div class=highlight><pre...>...</pre></div>` inside
/// `<div class=code-block-body...>`. We discard that whole `<div class=highlight>...`
/// body and splice `<pre>` in its place, consuming Chroma's matching closing `</div>`
/// so `<div>` open/close counts stay 100% balanced (`#1657`).
pub fn replace_cds_blocks<F>(html: &str, mut highlight_fn: F, marker: &str) -> ReplaceOutcome
where
    F: FnMut(&str) -> String,
{
    if marker.is_empty() {
        return ReplaceOutcome {
            result: html.to_owned(),
            changed: false,
            processed_blocks: 0,
            skipped_diff_blocks: 0,
        };
    }

    let mut result = String::with_capacity(html.len());
    let mut cursor: usize = 0;
    let mut changed = false;
    let mut processed_blocks: usize = 0;
    let mut skipped_diff_blocks: usize = 0;

    while let Some(rel_marker) = html[cursor..].find(marker) {
        let marker_idx = cursor + rel_marker;
        let next_after_marker = advance_one_char(html, marker_idx);

        if html[..marker_idx].rfind("<div").is_none() {
            result.push_str(&html[cursor..next_after_marker]);
            cursor = next_after_marker;
            continue;
        }

        // Prefix-match `<div class=code-block-body` then find its own closing `>`
        // to tolerate trailing attributes such as `data-collapsed=true` (#2228).
        let Some(rel_body_start) = html[marker_idx..].find(BODY_OPEN_PREFIX) else {
            result.push_str(&html[cursor..next_after_marker]);
            cursor = next_after_marker;
            continue;
        };
        let body_start = marker_idx + rel_body_start;

        let after_prefix = body_start + BODY_OPEN_PREFIX.len();
        let Some(rel_tag_end) = html[after_prefix..].find('>') else {
            result.push_str(&html[cursor..next_after_marker]);
            cursor = next_after_marker;
            continue;
        };
        let body_content_start = after_prefix + rel_tag_end + 1;

        let Some(rel_body_end) = html[body_content_start..].find(BODY_END_TAG) else {
            result.push_str(&html[cursor..next_after_marker]);
            cursor = next_after_marker;
            continue;
        };
        let body_end = body_content_start + rel_body_end;

        let body_content = &html[body_content_start..body_end];

        // Preserve Chroma's diff/highlight markup verbatim so inline
        // `// [!code highlight|focus|++|--]` line classes survive.
        if diff_class_re().is_match(body_content) {
            skipped_diff_blocks += 1;
            let block_end = body_end + BODY_END_TAG.len();
            result.push_str(&html[cursor..block_end]);
            cursor = block_end;
            continue;
        }

        let raw_code = extract_code(body_content);
        if raw_code.is_empty() {
            let block_end = body_end + BODY_END_TAG.len();
            result.push_str(&html[cursor..block_end]);
            cursor = block_end;
            continue;
        }

        let highlighted = highlight_fn(&raw_code);

        result.push_str(&html[cursor..body_content_start]);
        result.push_str(&highlighted);
        // Consume Chroma's orphaned closing `</div>` for `<div class=highlight>`
        // so the remaining `</div></div>` closes `code-block-body` + `code-block` (#1657).
        cursor = body_end + CLOSE_DIV.len();
        changed = true;
        processed_blocks += 1;
    }

    result.push_str(&html[cursor..]);
    ReplaceOutcome {
        result,
        changed,
        processed_blocks,
        skipped_diff_blocks,
    }
}

fn advance_one_char(s: &str, idx: usize) -> usize {
    s[idx..]
        .chars()
        .next()
        .map_or(s.len(), |ch| idx + ch.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::highlight_cds;

    const DEFAULT_MARKER: &str = "data-lang=cds";

    const CDS_BLOCK: &str = concat!(
        "<div class=code-block data-lang=cds>",
        "<div class=code-block-header><span class=code-block-lang>CDS</span></div>",
        "<div class=code-block-body>",
        "<div class=highlight><pre tabindex=0 class=chroma><code>entity Foo { key ID : Integer; }</code></pre></div>",
        "</div>",
        "</div>"
    );

    const CDS_BLOCK_LONG: &str = concat!(
        "<div class=code-block code-block-long data-lang=cds>",
        "<div class=code-block-header><span class=code-block-lang>CDS</span></div>",
        "<div class=code-block-body data-collapsed=true>",
        "<div class=highlight><pre tabindex=0 class=chroma><code>entity Foo { key ID : Integer; }</code></pre></div>",
        "</div>",
        "<button class=code-block-toggle>Show more</button>",
        "</div>"
    );

    fn step_div(n: usize) -> String {
        format!("<div id=step-{n} class=tutorial-step><h2>Step {n}</h2><p>body {n}</p></div>")
    }

    fn count_divs(html: &str) -> (usize, usize) {
        let open_re = Regex::new(r"<div\b").unwrap();
        let open = open_re.find_iter(html).count();
        let close = html.matches("</div>").count();
        (open, close)
    }

    #[test]
    fn extract_code_strips_spans_unescapes_entities_and_trims_single_trailing_newline() {
        let body = concat!(
            "<div class=highlight><pre class=chroma><code class=language-cds>",
            "<span class=line><span class=cl>entity &lt;A&gt; &amp; &quot;B&quot; &#39;C&#39; &#34;D&#34;</span></span>\n",
            "</code></pre></div>"
        );
        assert_eq!(extract_code(body), "entity <A> & \"B\" 'C' \"D\"");
    }

    #[test]
    fn keeps_divs_balanced_for_single_short_cds_block() {
        let (before_open, before_close) = count_divs(CDS_BLOCK);
        assert_eq!(before_open, before_close);

        let out = replace_cds_blocks(CDS_BLOCK, highlight_cds, DEFAULT_MARKER);
        assert!(out.changed);
        assert_eq!(out.processed_blocks, 1);
        assert_eq!(out.skipped_diff_blocks, 0);
        assert!(
            out.result
                .contains(r#"class="shiki shiki-themes github-light github-dark""#)
        );
        assert!(!out.result.contains("class=chroma"));

        let (after_open, after_close) = count_divs(&out.result);
        assert_eq!(
            after_open, after_close,
            "<div> must stay balanced (got {after_open} open / {after_close} close)"
        );
    }

    #[test]
    fn stays_balanced_across_three_cds_blocks() {
        let three = format!("{CDS_BLOCK}<p>a</p>{CDS_BLOCK}<p>b</p>{CDS_BLOCK}");
        let out = replace_cds_blocks(&three, highlight_cds, DEFAULT_MARKER);
        assert_eq!(out.processed_blocks, 3);
        let (open, close) = count_divs(&out.result);
        assert_eq!(open, close, "3 blocks must stay balanced ({open}/{close})");
    }

    #[test]
    fn preserves_all_chroma_diff_highlight_variants_untouched() {
        for cls in ["diff-highlight", "diff-focus", "diff-added", "diff-removed"] {
            let diff_block = format!(
                concat!(
                    "<div class=code-block data-lang=cds>",
                    "<div class=code-block-body data-diff=true>",
                    "<div class=highlight><pre tabindex=0 class=chroma><code>",
                    "<span class=line>entity Books {{</span>",
                    "<span class=\"line {cls}\">key ID : UUID;</span>",
                    "</code></pre></div>",
                    "</div>",
                    "</div>"
                ),
                cls = cls
            );

            let out = replace_cds_blocks(&diff_block, highlight_cds, DEFAULT_MARKER);
            assert!(!out.changed, "{cls} block must not mark file changed");
            assert_eq!(out.processed_blocks, 0, "{cls} must not be replaced");
            assert_eq!(
                out.skipped_diff_blocks, 1,
                "{cls} must be counted as skipped"
            );
            assert_eq!(out.result, diff_block, "{cls} block must survive verbatim");
            let (open, close) = count_divs(&out.result);
            assert_eq!(open, close);
        }
    }

    #[test]
    fn processes_long_collapsible_block_and_preserves_div_balance() {
        let (before_open, before_close) = count_divs(CDS_BLOCK_LONG);
        assert_eq!(before_open, before_close);

        let out = replace_cds_blocks(CDS_BLOCK_LONG, highlight_cds, DEFAULT_MARKER);
        assert!(out.changed);
        assert_eq!(out.processed_blocks, 1);
        assert!(out.result.contains(r#"class="shiki"#));
        assert!(!out.result.contains("class=chroma"));
        assert!(out.result.contains("code-block-toggle"));

        let (after_open, after_close) = count_divs(&out.result);
        assert_eq!(
            after_open, after_close,
            "long block must stay balanced ({after_open}/{after_close})"
        );
    }

    #[test]
    fn does_not_delete_step_divs_between_long_block_and_short_block() {
        let html = format!(
            "{}{}{}{}{}{}{}{}{}{}",
            step_div(7),
            CDS_BLOCK_LONG,
            step_div(8),
            step_div(9),
            step_div(10),
            step_div(11),
            step_div(12),
            step_div(13),
            step_div(14),
            CDS_BLOCK
        );
        let out = replace_cds_blocks(&html, highlight_cds, DEFAULT_MARKER);
        assert_eq!(out.processed_blocks, 2);
        for n in 7..=14 {
            assert!(
                out.result.contains(&format!("id=step-{n}")),
                "step-{n} div must survive"
            );
        }
        let (open, close) = count_divs(&out.result);
        assert_eq!(
            open, close,
            "mixed blocks must stay balanced ({open}/{close})"
        );
    }
}

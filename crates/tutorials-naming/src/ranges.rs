//! Protected Markdown byte-range calculation and UTF-8 -> UTF-16/line/column indexing.
//!
//! Mirrors `packages/core/naming-queries.js#computeProtectedMarkdownRanges` and
//! `buildLineOffsetIndex`.

use regex::Regex;
use std::sync::LazyLock;

static RE_FRONTMATTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\A---\r?\n.*?\r?\n---").unwrap());
static RE_EDITABLE_FM_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(\s*(?:title|description)\s*:\s*)(.+)$").unwrap());
static RE_FENCED_CODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)```.*?```|~~~.*?~~~").unwrap());
static RE_INLINE_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`[^`\n]+`").unwrap());
static RE_HTML_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());
static RE_RAW_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://[^\s<>"')]+"#).unwrap());
static RE_MD_LINK_DEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\]\([^)]*\)").unwrap());

/// Compute sorted, merged protected UTF-8 byte ranges `(start, end)` in Tutorial Markdown
/// that must never be flagged or auto-replaced by naming rules:
///
/// 1. YAML frontmatter (`---\n...\n---` or `\r\n`): every line is protected EXCEPT
///    nonempty `title:` / `description:` values (case-insensitive key with optional
///    leading whitespace; the key + colon + whitespace prefix is protected, leaving
///    the value auditable).
/// 2. Fenced code blocks (```` ```...``` ```` or `~~~...~~~`).
/// 3. Inline code spans (`` `...` ``).
/// 4. HTML tags (`<...>`).
/// 5. Raw URLs (`http://...`, `https://...`).
/// 6. Markdown link destinations (`](...)`), leaving link labels auditable.
pub fn compute_protected_markdown_ranges(markdown: &str) -> Vec<(usize, usize)> {
    if markdown.is_empty() {
        return Vec::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();

    // 1) YAML frontmatter
    if let Some(fm) = RE_FRONTMATTER.find(markdown) {
        let fm_block = fm.as_str();
        let mut offset = 0usize;
        while offset < fm_block.len() {
            let rest = &fm_block[offset..];
            let (line, advance) = match rest.find('\n') {
                Some(nl) => {
                    let line_end = if nl > 0 && rest.as_bytes()[nl - 1] == b'\r' {
                        nl - 1
                    } else {
                        nl
                    };
                    (&rest[..line_end], nl + 1)
                }
                None => {
                    let line = rest.strip_suffix('\r').unwrap_or(rest);
                    (line, rest.len())
                }
            };

            if let Some(caps) = RE_EDITABLE_FM_LINE.captures(line) {
                let prefix_len = caps.get(1).map_or(0, |m| m.len());
                if prefix_len > 0 {
                    ranges.push((offset, offset + prefix_len));
                }
            } else if !line.is_empty() {
                ranges.push((offset, offset + line.len()));
            }

            offset += advance;
        }
    }

    // 2) Code fences, inline code, HTML tags, raw URLs, markdown link destinations
    for re in [
        &*RE_FENCED_CODE,
        &*RE_INLINE_CODE,
        &*RE_HTML_TAG,
        &*RE_RAW_URL,
        &*RE_MD_LINK_DEST,
    ] {
        for m in re.find_iter(markdown) {
            if m.start() < m.end() {
                ranges.push((m.start(), m.end()));
            }
        }
    }

    merge_ranges(ranges)
}

fn merge_ranges(mut ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(start, end)| (start, end));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

/// Return `true` if `[start, end)` overlaps any protected range in `protected_ranges`.
///
/// Works on any slice (sorted or unsorted).
pub fn is_range_protected(start: usize, end: usize, protected_ranges: &[(usize, usize)]) -> bool {
    protected_ranges
        .iter()
        .any(|&(p_start, p_end)| start < p_end && end > p_start)
}

/// O(log P) overlap check on sorted, merged ranges returned by [`compute_protected_markdown_ranges`].
pub(crate) fn is_range_protected_sorted(
    start: usize,
    end: usize,
    protected_ranges: &[(usize, usize)],
) -> bool {
    if protected_ranges.is_empty() || start >= end {
        return false;
    }
    // First range whose end > start
    let idx = protected_ranges.partition_point(|&(_, p_end)| p_end <= start);
    if let Some(&(p_start, p_end)) = protected_ranges.get(idx) {
        start < p_end && end > p_start
    } else {
        false
    }
}

/// 0-based UTF-16 code unit offset plus 1-based `(line, column)` matching JS / VS Code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextPosition {
    pub utf16_offset: usize,
    pub line: usize,
    pub column: usize,
}

/// Precomputed index mapping UTF-8 byte offsets to 1-based `(line, column)` and
/// 0-based UTF-16 code unit offsets (matching JavaScript `String` and VS Code).
#[derive(Debug, Clone)]
pub struct TextOffsetIndex<'a> {
    text: &'a str,
    line_byte_starts: Vec<usize>,
    line_utf16_starts: Vec<usize>,
    line_is_ascii: Vec<bool>,
}

impl<'a> TextOffsetIndex<'a> {
    /// Build a line/UTF-16 index in a single linear pass over `text`.
    pub fn new(text: &'a str) -> Self {
        let mut line_byte_starts = vec![0usize];
        let mut line_utf16_starts = vec![0usize];
        let mut line_is_ascii = vec![true];
        let mut utf16 = 0usize;

        for (i, &b) in text.as_bytes().iter().enumerate() {
            if b < 0x80 {
                utf16 += 1;
                if b == b'\n' {
                    line_byte_starts.push(i + 1);
                    line_utf16_starts.push(utf16);
                    line_is_ascii.push(true);
                }
            } else if b >= 0xF0 {
                // 4-byte UTF-8 sequence (U+10000..=U+10FFFF) => 2 UTF-16 code units
                utf16 += 2;
                if let Some(flag) = line_is_ascii.last_mut() {
                    *flag = false;
                }
            } else if b >= 0xC0 {
                // 2- or 3-byte UTF-8 sequence (U+0080..=U+FFFF) => 1 UTF-16 code unit
                utf16 += 1;
                if let Some(flag) = line_is_ascii.last_mut() {
                    *flag = false;
                }
            }
            // Continuation bytes (0x80..=0xBF) contribute 0 UTF-16 code units.
        }

        Self {
            text,
            line_byte_starts,
            line_utf16_starts,
            line_is_ascii,
        }
    }

    /// Convert a UTF-8 byte offset in `text` to a [`TextPosition`].
    pub fn position(&self, byte_offset: usize) -> TextPosition {
        let mut clamped = byte_offset.min(self.text.len());
        while clamped > 0 && !self.text.is_char_boundary(clamped) {
            clamped -= 1;
        }

        let line_idx = self
            .line_byte_starts
            .partition_point(|&start| start <= clamped)
            .saturating_sub(1);

        let line_byte_start = self.line_byte_starts[line_idx];
        let line_utf16_start = self.line_utf16_starts[line_idx];

        let delta_utf16 = if self.line_is_ascii[line_idx] {
            clamped - line_byte_start
        } else {
            self.text[line_byte_start..clamped]
                .chars()
                .map(char::len_utf16)
                .sum()
        };

        TextPosition {
            utf16_offset: line_utf16_start + delta_utf16,
            line: line_idx + 1,
            column: delta_utf16 + 1,
        }
    }

    /// Convenience tuple `(utf16_offset, line, column)`.
    pub fn resolve(&self, byte_offset: usize) -> (usize, usize, usize) {
        let pos = self.position(byte_offset);
        (pos.utf16_offset, pos.line, pos.column)
    }
}

/// Build a [`TextOffsetIndex`] for converting UTF-8 byte offsets into exact 1-based
/// `(line, column)` and UTF-16 `start_offset`/`end_offset` values.
pub fn byte_offset_to_utf16_and_line_col(text: &str) -> TextOffsetIndex<'_> {
    TextOffsetIndex::new(text)
}

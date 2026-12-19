//! CommonMark block-level line classifier, inline-code masker, and fence health
//! checker — pure-Rust parity port of `scripts/parsers/md-grammar.ts`,
//! `scripts/parsers/fence-indent-normalize.ts`, and `scripts/parsers/html-comment-lines.ts`.

use std::sync::LazyLock;

use regex::Regex;

/// Per-line block classification derived from CommonMark block rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineKind {
    Code,
    Heading,
    Html,
    Other,
}

/// Classification of a single source line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineClass {
    pub kind: LineKind,
    /// Heading level (1–6) when `kind == LineKind::Heading`; 0 otherwise.
    pub level: u8,
}

impl LineClass {
    pub const OTHER: Self = Self {
        kind: LineKind::Other,
        level: 0,
    };
    pub const CODE: Self = Self {
        kind: LineKind::Code,
        level: 0,
    };
    pub const HTML: Self = Self {
        kind: LineKind::Html,
        level: 0,
    };
    #[must_use]
    pub const fn heading(level: u8) -> Self {
        Self {
            kind: LineKind::Heading,
            level,
        }
    }
}

/// Structural fence health summary used by the `fence-indent-discipline` lint rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FenceHealth {
    pub raw_atx_headings: usize,
    pub classified_headings: usize,
    pub swallowed_headings: usize,
}

/// Normalize CRLF and CR-only line endings to LF.
#[must_use]
pub fn normalize_line_endings(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            // Advance by UTF-8 char
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Replace any leading YAML frontmatter (`---\n...\n---`) with empty lines so
/// line indices remain aligned.
pub(crate) fn blank_frontmatter<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    if lines.is_empty() {
        return Vec::new();
    }
    let first = lines[0].trim_end_matches('\r');
    if first != "---" {
        return lines.to_vec();
    }
    for (i, line) in lines.iter().enumerate().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("---") && trimmed[3..].chars().all(|c| c == ' ' || c == '\t') {
            let mut out = lines.to_vec();
            for item in out.iter_mut().take(i + 1) {
                *item = "";
            }
            return out;
        }
    }
    lines.to_vec()
}

/// Blank `$$ ... $$` math passthrough blocks (preserving line indices).
fn mask_passthrough_blocks<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    let mut out = lines.to_vec();
    let mut open: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        let spaces = trimmed.bytes().take_while(|&b| b == b' ').count();
        let is_delim = spaces <= 3 && trimmed[spaces..].trim_end() == "$$";
        if !is_delim {
            continue;
        }
        if let Some(start) = open {
            for item in out.iter_mut().take(i + 1).skip(start) {
                *item = "";
            }
            open = None;
        } else {
            open = Some(i);
        }
    }
    out
}

/// Compute leading indentation in spaces (tabs expand to tab-stop 4).
fn leading_indent_cols(line: &str) -> (usize, usize) {
    let mut cols = 0usize;
    let mut byte_idx = 0usize;
    for (idx, ch) in line.char_indices() {
        match ch {
            ' ' => {
                cols += 1;
                byte_idx = idx + 1;
            }
            '\t' => {
                cols += 4 - (cols % 4);
                byte_idx = idx + 1;
            }
            _ => break,
        }
    }
    (cols, byte_idx)
}

/// Parse a fenced code block opener (` ``` ` or ` ~~~ `).
/// Returns `(fence_char, fence_len, info)` when `rest` starts with 3+ fence chars.
fn parse_fence_open_at(rest: &str) -> Option<(u8, usize, &str)> {
    let bytes = rest.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let ch = bytes[0];
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let len = bytes.iter().take_while(|&&b| b == ch).count();
    if len < 3 {
        return None;
    }
    let info = &rest[len..];
    // CommonMark §4.5: backtick fence info string cannot contain backticks.
    if ch == b'`' && info.contains('`') {
        return None;
    }
    Some((ch, len, info))
}

fn is_fence_close_at(rest: &str, fence_char: u8, fence_len: usize) -> bool {
    let bytes = rest.as_bytes();
    if bytes.len() < fence_len || bytes[0] != fence_char {
        return false;
    }
    let len = bytes.iter().take_while(|&&b| b == fence_char).count();
    len >= fence_len && rest[len..].chars().all(|c| c == ' ' || c == '\t')
}

/// Detect a list marker (`- `, `* `, `+ `, or `N. ` / `N) `) at `rest`.
/// Returns the content column offset relative to the start of `rest`.
fn list_marker_width(rest: &str) -> Option<usize> {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    // Unordered list marker
    if matches!(bytes[0], b'-' | b'*' | b'+') {
        if bytes.len() == 1 {
            return Some(2);
        }
        if matches!(bytes[1], b' ' | b'\t') {
            let spaces = rest[1..].bytes().take_while(|&b| b == b' ').count();
            return Some(1 + spaces.clamp(1, 4));
        }
        return None;
    }
    // Ordered list marker: 1..=9 digits followed by '.' or ')' and whitespace/EOL
    let digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if (1..=9).contains(&digits) && digits < bytes.len() && matches!(bytes[digits], b'.' | b')') {
        let after = digits + 1;
        if after == bytes.len() {
            return Some(after + 1);
        }
        if matches!(bytes[after], b' ' | b'\t') {
            let spaces = rest[after..].bytes().take_while(|&b| b == b' ').count();
            return Some(after + spaces.clamp(1, 4));
        }
    }
    None
}

/// CommonMark §4.6 HTML block type 6 tag names.
const HTML_BLOCK_TYPE6_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "base",
    "basefont",
    "blockquote",
    "body",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dialog",
    "dir",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hr",
    "html",
    "iframe",
    "legend",
    "li",
    "link",
    "main",
    "menu",
    "menuitem",
    "nav",
    "noframes",
    "ol",
    "optgroup",
    "option",
    "p",
    "param",
    "search",
    "section",
    "summary",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "ul",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HtmlBlockEnd {
    Type1(&'static str),
    Comment,
    ProcessingInstruction,
    Declaration,
    Cdata,
    BlankLine,
}

fn detect_html_block_start(rest: &str, in_paragraph: bool) -> Option<HtmlBlockEnd> {
    if !rest.starts_with('<') {
        return None;
    }
    if rest.starts_with("<!--") {
        return Some(HtmlBlockEnd::Comment);
    }
    if rest.starts_with("<?") {
        return Some(HtmlBlockEnd::ProcessingInstruction);
    }
    if rest.starts_with("<![CDATA[") {
        return Some(HtmlBlockEnd::Cdata);
    }
    if rest.len() >= 3 && rest.starts_with("<!") && rest.as_bytes()[2].is_ascii_uppercase() {
        return Some(HtmlBlockEnd::Declaration);
    }

    let lower = rest.to_ascii_lowercase();
    // Type 1: <pre, <script, <style, <textarea
    for (tag, closer) in [
        ("pre", "</pre>"),
        ("script", "</script>"),
        ("style", "</style>"),
        ("textarea", "</textarea>"),
    ] {
        let prefix = format!("<{tag}");
        if let Some(after) = lower.strip_prefix(&prefix)
            && (after.is_empty()
                || after.starts_with(' ')
                || after.starts_with('\t')
                || after.starts_with('>'))
        {
            return Some(HtmlBlockEnd::Type1(closer));
        }
    }

    // Type 6: block tag opener/closer
    let after_lt = lower
        .strip_prefix("</")
        .or_else(|| lower.strip_prefix('<'))?;
    let name_len = after_lt
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
        .count();
    if name_len > 0 {
        let tag_name = &after_lt[..name_len];
        let tail = &after_lt[name_len..];
        let valid_delim = tail.is_empty()
            || tail.starts_with(' ')
            || tail.starts_with('\t')
            || tail.starts_with('>')
            || tail.starts_with("/>");
        if valid_delim && HTML_BLOCK_TYPE6_TAGS.binary_search(&tag_name).is_ok() {
            return Some(HtmlBlockEnd::BlankLine);
        }
    }

    // Type 7: complete open/close tag alone on a line when not interrupting a paragraph
    if !in_paragraph {
        let trimmed = rest.trim_end();
        if trimmed.ends_with('>') && !trimmed[1..trimmed.len() - 1].contains('<') && name_len > 0 {
            let tag_name = &after_lt[..name_len];
            if !matches!(tag_name, "pre" | "script" | "style" | "textarea") {
                return Some(HtmlBlockEnd::BlankLine);
            }
        }
    }

    None
}

fn html_block_closes_on_line(kind: HtmlBlockEnd, line: &str) -> bool {
    match kind {
        HtmlBlockEnd::Type1(closer) => line.to_ascii_lowercase().contains(closer),
        HtmlBlockEnd::Comment => line.contains("-->"),
        HtmlBlockEnd::ProcessingInstruction => line.contains("?>"),
        HtmlBlockEnd::Declaration => line.contains('>'),
        HtmlBlockEnd::Cdata => line.contains("]]>"),
        HtmlBlockEnd::BlankLine => false, // closes on next blank line
    }
}

fn parse_atx_heading(rest: &str) -> Option<u8> {
    let hashes = rest.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let after = &rest[hashes..];
    if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
        Some(hashes as u8)
    } else {
        None
    }
}

fn parse_setext_underline(rest: &str) -> Option<u8> {
    let trimmed = rest.trim_end_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b == b'=') {
        Some(1)
    } else if trimmed.bytes().all(|b| b == b'-') {
        Some(2)
    } else {
        None
    }
}

/// Classify every source line of `md` by the CommonMark block it belongs to.
#[must_use]
pub fn classify_lines(md: &str) -> Vec<LineClass> {
    let raw_lines: Vec<&str> = md.split('\n').collect();
    let mut classes = vec![LineClass::OTHER; raw_lines.len()];

    let de_fm = blank_frontmatter(&raw_lines);
    let lines = mask_passthrough_blocks(&de_fm);

    // Active fenced code block: (fence_char, fence_len, list_base_indent)
    let mut active_fence: Option<(u8, usize, usize)> = None;
    // Active HTML block: (HtmlBlockEnd, list_base_indent)
    let mut active_html: Option<(HtmlBlockEnd, usize)> = None;
    // Active list container indentation stack (content column of open list items)
    let mut list_stack: Vec<usize> = Vec::new();
    // Whether the previous line was part of an open paragraph (prevents indented code & type-7 HTML)
    let mut in_paragraph = false;
    let mut paragraph_start: Option<usize> = None;

    for (i, raw) in lines.iter().enumerate() {
        let line = raw.trim_end_matches('\r');
        let is_blank = line.trim().is_empty();

        // 1. Active HTML block
        if let Some((html_end, base_indent)) = active_html {
            if html_end == HtmlBlockEnd::BlankLine && is_blank {
                active_html = None;
                in_paragraph = false;
                paragraph_start = None;
                continue;
            }
            let (cols, _) = leading_indent_cols(line);
            if !is_blank && cols < base_indent {
                active_html = None;
                // Fall through to re-process line outside the closed list item
            } else {
                classes[i] = LineClass::HTML;
                if html_block_closes_on_line(html_end, line) {
                    active_html = None;
                }
                in_paragraph = false;
                paragraph_start = None;
                continue;
            }
        }

        // 2. Active fenced code block
        if let Some((f_char, f_len, base_indent)) = active_fence {
            if is_blank {
                classes[i] = LineClass::CODE;
                continue;
            }
            let (cols, byte_idx) = leading_indent_cols(line);
            // If this fence was opened inside a list item, a line shallower than
            // the list item's content column terminates BOTH the list item and its
            // nested fence (the exact CommonMark mechanism behind #2720).
            if base_indent > 0 && cols < base_indent {
                active_fence = None;
                while let Some(&top) = list_stack.last() {
                    if cols < top {
                        list_stack.pop();
                    } else {
                        break;
                    }
                }
                // Fall through so this line is classified at the outer level!
            } else {
                classes[i] = LineClass::CODE;
                let rel_cols = cols - base_indent;
                if rel_cols <= 3 && is_fence_close_at(&line[byte_idx..], f_char, f_len) {
                    active_fence = None;
                }
                in_paragraph = false;
                paragraph_start = None;
                continue;
            }
        }

        if is_blank {
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        let (cols, byte_idx) = leading_indent_cols(line);
        let rest = &line[byte_idx..];

        // Update list stack when indentation drops below open list items
        while let Some(&top) = list_stack.last() {
            if cols < top {
                list_stack.pop();
            } else {
                break;
            }
        }
        let base_indent = list_stack.last().copied().unwrap_or(0);
        let rel_cols = cols.saturating_sub(base_indent);

        // 3. Indented code block (4+ spaces past active container when not in a paragraph)
        if !in_paragraph && rel_cols >= 4 {
            classes[i] = LineClass::CODE;
            continue;
        }

        // 4. Blockquote line: skip leading `>` markers for classification of normal lines?
        // Note: a `### ` inside a blockquote is NOT a top-level step heading (v2 only matches `^### `),
        // and blockquoted fences are handled separately by blockquote-fence.
        if rest.starts_with('>') && rel_cols <= 3 {
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // 5. Setext heading underline (when immediately following paragraph lines at same container)
        if in_paragraph
            && rel_cols <= 3
            && let Some(level) = parse_setext_underline(rest)
        {
            if let Some(start) = paragraph_start {
                for item in classes.iter_mut().take(i + 1).skip(start) {
                    *item = LineClass::heading(level);
                }
            }
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // 6. ATX heading (only at 0–3 spaces relative to container; top-level step H3 requires base_indent == 0 or list?
        // In markdown-it, even an H3 inside a list item is heading_open h3, though v2.ts strips `^###\s+`.)
        if rel_cols <= 3
            && let Some(level) = parse_atx_heading(rest)
        {
            classes[i] = LineClass::heading(level);
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // 7. Fenced code block opener
        if rel_cols <= 3
            && let Some((f_char, f_len, _info)) = parse_fence_open_at(rest)
        {
            classes[i] = LineClass::CODE;
            active_fence = Some((f_char, f_len, base_indent));
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // 8. HTML block opener
        if rel_cols <= 3
            && let Some(html_end) = detect_html_block_start(rest, in_paragraph)
        {
            classes[i] = LineClass::HTML;
            if !html_block_closes_on_line(html_end, line) {
                active_html = Some((html_end, base_indent));
            }
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // 9. List item opener
        if rel_cols <= 3
            && let Some(marker_w) = list_marker_width(rest)
        {
            let new_content_col = cols + marker_w;
            if list_stack.last().copied() != Some(new_content_col) {
                list_stack.push(new_content_col);
            }
            in_paragraph = true;
            paragraph_start = Some(i);
            continue;
        }

        // 10. Thematic break (---, ***, ___)
        if rel_cols <= 3 && is_thematic_break(rest) {
            in_paragraph = false;
            paragraph_start = None;
            continue;
        }

        // Ordinary paragraph line
        if !in_paragraph {
            in_paragraph = true;
            paragraph_start = Some(i);
        }
    }

    classes
}

pub(crate) fn is_thematic_break(rest: &str) -> bool {
    let mut marker: Option<u8> = None;
    let mut count = 0usize;
    for b in rest.bytes() {
        match b {
            b' ' | b'\t' => {}
            b'-' | b'*' | b'_' => {
                if let Some(m) = marker {
                    if m != b {
                        return false;
                    }
                } else {
                    marker = Some(b);
                }
                count += 1;
            }
            _ => return false,
        }
    }
    count >= 3
}

/// True when line `idx` is inside a code or HTML block and must NOT be treated
/// as a step, directive, or branch delimiter.
#[must_use]
pub fn is_non_delimiter_line(classes: &[LineClass], idx: usize) -> bool {
    matches!(
        classes.get(idx).map(|c| c.kind),
        Some(LineKind::Code | LineKind::Html)
    )
}

/// Replace all CommonMark inline code spans (`...`, ``...``) with ASCII spaces,
/// preserving exact UTF-8 byte offsets for every character outside code spans.
#[must_use]
pub fn mask_inline_code(line: &str) -> String {
    if !line.contains('`') {
        return line.to_string();
    }
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'`' {
            let start = i;
            while i < len && bytes[i] == b'`' {
                i += 1;
            }
            let run_len = i - start;
            // Search for matching closing run of exact length `run_len`
            let mut j = i;
            let mut found = false;
            while j < len {
                if bytes[j] == b'`' {
                    let close_start = j;
                    while j < len && bytes[j] == b'`' {
                        j += 1;
                    }
                    if j - close_start == run_len {
                        for b in out.iter_mut().take(j).skip(start) {
                            *b = b' ';
                        }
                        i = j;
                        found = true;
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            if !found {
                i = start + run_len;
            }
        } else {
            i += 1;
        }
    }
    // Safety: we only replaced complete UTF-8 sequences between ASCII backticks
    // with ASCII spaces (0x20), so `out` is always valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|_| line.to_string())
}

/// Stateful line-by-line fenced code block tracker (0–3 space CommonMark fences).
#[derive(Debug, Default)]
pub(crate) struct FenceTracker {
    in_fence: bool,
    fence_char: u8,
    fence_len: usize,
}

impl FenceTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Feed the next line; returns `true` if this line is a fence delimiter or
    /// lies inside an open fenced code block.
    pub(crate) fn step(&mut self, line: &str) -> bool {
        let trimmed = line.trim_end_matches('\r');
        let spaces = trimmed.bytes().take_while(|&b| b == b' ').count();
        if !self.in_fence {
            if spaces <= 3
                && let Some((ch, len, _info)) = parse_fence_open_at(&trimmed[spaces..])
            {
                self.in_fence = true;
                self.fence_char = ch;
                self.fence_len = len;
                return true;
            }
            false
        } else {
            if spaces <= 3 && is_fence_close_at(&trimmed[spaces..], self.fence_char, self.fence_len)
            {
                self.in_fence = false;
                self.fence_char = 0;
                self.fence_len = 0;
            }
            true
        }
    }

    pub(crate) fn is_inside(&self) -> bool {
        self.in_fence
    }
}

/// Return a per-line boolean indicating whether each line is inside a *multi-line*
/// HTML comment (`<!-- ... -->` spanning >1 line), fence-aware.
/// Single-line comments (`<!-- description -->`) are NOT flagged.
pub(crate) fn multiline_html_comment_flags(lines: &[&str]) -> Vec<bool> {
    let mut tracker = FenceTracker::new();
    let mut flags = vec![false; lines.len()];
    let mut in_comment = false;

    for (i, line) in lines.iter().enumerate() {
        if tracker.step(line) {
            continue;
        }
        if in_comment {
            flags[i] = true;
            if line.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if let Some(open) = line.find("<!--") {
            if line[open + 4..].contains("-->") {
                continue;
            }
            flags[i] = true;
            in_comment = true;
        }
    }
    flags
}

fn parse_fence_line_norm(line: &str) -> Option<(usize, u8, usize, &str)> {
    if line.trim_start().starts_with('>') {
        return None;
    }
    let indent = line
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let rest = &line[indent..];
    let b = rest.as_bytes();
    if b.len() < 3 || (b[0] != b'`' && b[0] != b'~') {
        return None;
    }
    let run = b.iter().take_while(|&&c| c == b[0]).count();
    if run < 3 {
        return None;
    }
    Some((indent, b[0], run, &rest[run..]))
}

/// Normalize fenced-code-block indentation (exact port of `fence-indent-normalize.ts`).
#[must_use]
pub fn normalize_fence_indent(markdown: &str) -> String {
    let lines: Vec<&str> = markdown.split('\n').collect();
    let mut out: Vec<String> = lines.iter().map(|s| (*s).to_string()).collect();

    let leading_spaces = |line: &str| -> usize { line.bytes().take_while(|&b| b == b' ').count() };

    let mut i = 0usize;
    while i < lines.len() {
        let Some((open_indent, open_char, open_run, open_info)) = parse_fence_line_norm(lines[i])
        else {
            i += 1;
            continue;
        };
        if open_indent > 3 {
            i += 1;
            continue;
        }
        let mut close_idx: Option<usize> = None;
        for (j, line) in lines.iter().enumerate().skip(i + 1) {
            if let Some((c_indent, c_char, c_run, c_info)) = parse_fence_line_norm(line)
                && c_char == open_char
                && c_run >= open_run
                && c_indent <= 3
                && c_info.trim().is_empty()
            {
                close_idx = Some(j);
                break;
            }
        }
        let Some(close) = close_idx else {
            i += 1;
            continue;
        };
        let (close_indent, close_char, close_run, _) = parse_fence_line_norm(lines[close]).unwrap();

        let mut body_min: Option<usize> = None;
        for line in &lines[i + 1..close] {
            if line.trim().is_empty() {
                continue;
            }
            let sp = leading_spaces(line);
            body_min = Some(body_min.map_or(sp, |cur| cur.min(sp)));
        }
        let body_min = body_min.unwrap_or(open_indent);
        let base = open_indent.min(close_indent).min(body_min).min(3);

        if open_indent == base && close_indent == base && body_min >= base {
            i = close + 1;
            continue;
        }

        let pad = " ".repeat(base);
        let open_ch = open_char as char;
        let close_ch = close_char as char;
        out[i] = format!(
            "{pad}{}{open_info}",
            std::iter::repeat_n(open_ch, open_run).collect::<String>()
        );
        out[close] = format!(
            "{pad}{}",
            std::iter::repeat_n(close_ch, close_run).collect::<String>()
        );

        let delta = body_min.saturating_sub(base);
        if delta > 0 {
            for j in (i + 1)..close {
                if lines[j].trim().is_empty() {
                    continue;
                }
                let cur = leading_spaces(lines[j]);
                let remove = delta.min(cur);
                out[j] = lines[j][remove..].to_string();
            }
        }

        i = close + 1;
    }

    out.join("\n")
}

fn has_malformed_fence(md: &str) -> bool {
    if normalize_fence_indent(md) != md {
        return true;
    }
    // Mixed line endings: lone CR, or mix of CRLF and bare LF
    let bytes = md.as_bytes();
    let mut saw_crlf = false;
    let mut saw_bare_lf = false;
    for i in 0..bytes.len() {
        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                saw_crlf = true;
            } else {
                return true; // lone CR
            }
        } else if bytes[i] == b'\n' && (i == 0 || bytes[i - 1] != b'\r') {
            saw_bare_lf = true;
        }
    }
    if saw_crlf && saw_bare_lf {
        return true;
    }

    // Check for unterminated fences
    let lines: Vec<&str> = md.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut i = 0usize;
    while i < lines.len() {
        let spaces = lines[i].bytes().take_while(|&b| b == b' ').count();
        if spaces <= 3
            && let Some((f_char, f_len, _)) = parse_fence_open_at(&lines[i][spaces..])
        {
            let mut closed = None;
            for (j, line) in lines.iter().enumerate().skip(i + 1) {
                let c_spaces = line.bytes().take_while(|&b| b == b' ').count();
                if c_spaces <= 3 && is_fence_close_at(&line[c_spaces..], f_char, f_len) {
                    closed = Some(j);
                    break;
                }
            }
            if let Some(c) = closed {
                i = c + 1;
            } else {
                return true;
            }
        } else {
            i += 1;
        }
    }

    false
}

static ATX_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^ {0,3}#{1,6}\s").unwrap());
static H3_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^ {0,3}### ").unwrap());

/// Compute structural fence health (exact port of `fenceHealth` in `md-grammar.ts`).
#[must_use]
pub fn fence_health(md: &str) -> FenceHealth {
    let raw_lines: Vec<&str> = md.split('\n').collect();
    let classes = classify_lines(md);
    let de_fm = blank_frontmatter(&raw_lines);
    let malformed = has_malformed_fence(md);
    let mut raw_atx_headings = 0usize;
    let mut swallowed_headings = 0usize;

    for (i, raw) in de_fm.iter().enumerate() {
        let line = raw.trim_end_matches('\r');
        if !ATX_RE.is_match(line) {
            continue;
        }
        raw_atx_headings += 1;
        let kind = classes.get(i).map(|c| c.kind);
        if matches!(kind, Some(LineKind::Code | LineKind::Html))
            && H3_RE.is_match(line)
            && malformed
        {
            swallowed_headings += 1;
        }
    }

    FenceHealth {
        raw_atx_headings,
        classified_headings: raw_atx_headings.saturating_sub(swallowed_headings),
        swallowed_headings,
    }
}

/// Slugify a heading or name to lowercase `[a-z0-9-]+` matching `srv/lib/slug-utils.js`.
#[must_use]
pub(crate) fn slugify(input: &str) -> String {
    let lower = input
        .to_lowercase()
        .replace('ß', "ss")
        .replace('æ', "ae")
        .replace('œ', "oe")
        .replace('ø', "o")
        .replace('ð', "d")
        .replace('þ', "th");

    let mut out = String::with_capacity(lower.len());
    let mut last_dash = true;
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.chars().take(200).collect()
    }
}

//! Pure-Rust SAP CAP CDS syntax lexer and Shiki-compatible dual-theme HTML emitter.
//!
//! Emits `<pre class="shiki shiki-themes github-light github-dark" ...>` markup
//! using only `--shiki-light` / `--shiki-dark` CSS custom properties (no inline
//! `color:` rules, matching `defaultColor: false` in `scripts/highlight-cds.ts`).

const PRE_OPEN: &str = r#"<pre class="shiki shiki-themes github-light github-dark" style="--shiki-light:#24292e;--shiki-dark:#e1e4e8;--shiki-light-bg:#fff;--shiki-dark-bg:#24292e" tabindex="0"><code>"#;
const PRE_CLOSE: &str = "</code></pre>";

const STYLE_COMMENT: &str = "--shiki-light:#6a737d;--shiki-dark:#6a737d";
const STYLE_ANNOTATION: &str = "--shiki-light:#6f42c1;--shiki-dark:#b392f0";
const STYLE_STRING: &str = "--shiki-light:#032f62;--shiki-dark:#9ecbff";
const STYLE_NUMBER: &str = "--shiki-light:#005cc5;--shiki-dark:#79b8ff";
const STYLE_KEYWORD: &str = "--shiki-light:#d73a49;--shiki-dark:#f97583";
const STYLE_BUILTIN_TYPE: &str = "--shiki-light:#005cc5;--shiki-dark:#79b8ff";
const STYLE_ENTITY_NAME: &str = "--shiki-light:#6f42c1;--shiki-dark:#b392f0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Plain,
    Comment,
    Annotation,
    String,
    Number,
    Keyword,
    BuiltinType,
    EntityName,
}

impl TokenKind {
    const fn style(self) -> Option<&'static str> {
        match self {
            Self::Plain => None,
            Self::Comment => Some(STYLE_COMMENT),
            Self::Annotation => Some(STYLE_ANNOTATION),
            Self::String => Some(STYLE_STRING),
            Self::Number => Some(STYLE_NUMBER),
            Self::Keyword => Some(STYLE_KEYWORD),
            Self::BuiltinType => Some(STYLE_BUILTIN_TYPE),
            Self::EntityName => Some(STYLE_ENTITY_NAME),
        }
    }
}

/// Highlight SAP CAP CDS source code into Shiki-compatible dual-theme HTML.
#[must_use]
pub fn highlight_cds(raw_code: &str) -> String {
    let mut out = String::with_capacity(raw_code.len() * 3 + PRE_OPEN.len() + PRE_CLOSE.len());
    out.push_str(PRE_OPEN);

    let mut state = LexerState::default();
    for (idx, raw_line) in raw_code.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        out.push_str(r#"<span class="line">"#);
        state.lex_line(line, &mut out);
        out.push_str("</span>");
    }

    out.push_str(PRE_CLOSE);
    out
}

#[derive(Debug, Default)]
struct LexerState {
    in_block_comment: bool,
    in_backtick_string: bool,
    expect_decl_name: bool,
    decl_name_dot_cont: bool,
    prev_was_dot: bool,
}

impl LexerState {
    fn lex_line(&mut self, line: &str, out: &mut String) {
        let bytes = line.as_bytes();
        let len = bytes.len();
        let mut i = 0;

        while i < len {
            if self.in_block_comment {
                if let Some(rel_end) = line[i..].find("*/") {
                    let end = i + rel_end + 2;
                    emit_token(out, TokenKind::Comment, &line[i..end]);
                    self.in_block_comment = false;
                    i = end;
                    continue;
                }
                emit_token(out, TokenKind::Comment, &line[i..]);
                return;
            }

            if self.in_backtick_string {
                let end = scan_backtick_body(bytes, i);
                if end < len && bytes[end] == b'`' {
                    emit_token(out, TokenKind::String, &line[i..=end]);
                    self.in_backtick_string = false;
                    i = end + 1;
                    continue;
                }
                emit_token(out, TokenKind::String, &line[i..]);
                return;
            }

            let b = bytes[i];

            // Whitespace (preserve expect_decl_name across spaces/newlines, clear dot chaining)
            if b.is_ascii_whitespace() {
                let start = i;
                while i < len && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                emit_token(out, TokenKind::Plain, &line[start..i]);
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                continue;
            }

            // Line comment: //...
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                emit_token(out, TokenKind::Comment, &line[i..]);
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                return;
            }

            // Block / doc comment: /* ... */ or /** ... */
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                if let Some(rel_end) = line[i + 2..].find("*/") {
                    let end = i + 2 + rel_end + 2;
                    emit_token(out, TokenKind::Comment, &line[i..end]);
                    i = end;
                    continue;
                }
                emit_token(out, TokenKind::Comment, &line[i..]);
                self.in_block_comment = true;
                return;
            }

            // Annotation: @identifier.path#variant or bare @ before (...)
            if b == b'@' {
                let start = i;
                i += 1;
                if i < len && is_ident_start_at(line, i) {
                    i = scan_annotation_path(line, i);
                }
                emit_token(out, TokenKind::Annotation, &line[start..i]);
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                continue;
            }

            // Single-quoted string: '...' with '' escape
            if b == b'\'' {
                let end = scan_single_quoted(bytes, i);
                emit_token(out, TokenKind::String, &line[i..end]);
                i = end;
                self.expect_decl_name = false;
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                continue;
            }

            // Double-quoted string: "..." with \" and "" escape
            if b == b'"' {
                let end = scan_double_quoted(bytes, i);
                emit_token(out, TokenKind::String, &line[i..end]);
                i = end;
                self.expect_decl_name = false;
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                continue;
            }

            // Backtick template string: `...` with `` and \` escape (may span lines)
            if b == b'`' {
                let body_end = scan_backtick_body(bytes, i + 1);
                self.expect_decl_name = false;
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                if body_end < len && bytes[body_end] == b'`' {
                    emit_token(out, TokenKind::String, &line[i..=body_end]);
                    i = body_end + 1;
                    continue;
                }
                emit_token(out, TokenKind::String, &line[i..]);
                self.in_backtick_string = true;
                return;
            }

            // Numbers: hex (0x...), binary (0b...), octal (0o...), decimal / float
            if b.is_ascii_digit() {
                let end = scan_number(bytes, i);
                emit_token(out, TokenKind::Number, &line[i..end]);
                i = end;
                self.expect_decl_name = false;
                self.decl_name_dot_cont = false;
                self.prev_was_dot = false;
                continue;
            }

            // Identifiers, keywords, built-in types, declared entity/service/type names
            if is_ident_start_at(line, i) {
                let start = i;
                i = scan_ident(line, i);
                let word = &line[start..i];
                let rest = &line[i..];

                let kind = self.classify_word(word, rest);
                emit_token(out, kind, word);
                continue;
            }

            // Dot: continues dotted entity/service names (e.g. CatalogService.Books)
            if b == b'.' {
                emit_token(out, TokenKind::Plain, ".");
                i += 1;
                if self.decl_name_dot_cont {
                    self.expect_decl_name = true;
                    self.decl_name_dot_cont = false;
                }
                self.prev_was_dot = true;
                continue;
            }

            // Any other punctuation / operator / UTF-8 character
            let ch = line[i..].chars().next().expect("i < len");
            let next = i + ch.len_utf8();
            emit_token(out, TokenKind::Plain, &line[i..next]);
            i = next;
            self.expect_decl_name = false;
            self.decl_name_dot_cont = false;
            self.prev_was_dot = false;
        }
    }

    fn classify_word(&mut self, word: &str, rest_of_line: &str) -> TokenKind {
        let was_dot = self.prev_was_dot;
        self.prev_was_dot = false;

        if self.expect_decl_name {
            if is_decl_modifier_keyword(word) {
                // e.g. `extend entity Books`, `extend projection Foo`, `abstract entity Bar`
                self.decl_name_dot_cont = false;
                return TokenKind::Keyword;
            }
            if word == "of" {
                // e.g. `type of Authors:name`
                self.expect_decl_name = false;
                self.decl_name_dot_cont = false;
                return TokenKind::Keyword;
            }
            self.expect_decl_name = false;
            self.decl_name_dot_cont = true;
            return TokenKind::EntityName;
        }

        self.decl_name_dot_cont = false;

        let colon_follows = is_followed_by_colon(rest_of_line);

        // Keywords: never match immediately after `.` (member access like `Books.order`).
        // Non-boolean keywords also don't match when immediately followed by `:` (field
        // definitions like `type : String;` or `order : Integer;`), matching cds.tmLanguage.json.
        if !was_dot && is_keyword(word) && (!colon_follows || is_constant_keyword(word)) {
            if is_decl_introducer(word) {
                self.expect_decl_name = true;
            }
            return TokenKind::Keyword;
        }

        if !was_dot && is_builtin_type(word) && !colon_follows {
            return TokenKind::BuiltinType;
        }

        TokenKind::Plain
    }
}

fn emit_token(out: &mut String, kind: TokenKind, text: &str) {
    if text.is_empty() {
        return;
    }
    if let Some(style) = kind.style() {
        out.push_str(r#"<span style=""#);
        out.push_str(style);
        out.push_str(r#"">"#);
        push_html_escaped(out, text);
        out.push_str("</span>");
    } else {
        push_html_escaped(out, text);
    }
}

pub(crate) fn push_html_escaped(out: &mut String, s: &str) {
    let mut last = 0;
    for (idx, b) in s.bytes().enumerate() {
        let replacement = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        out.push_str(&s[last..idx]);
        out.push_str(replacement);
        last = idx + 1;
    }
    out.push_str(&s[last..]);
}

fn is_ident_start_char(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}

fn is_ident_continue_char(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

fn is_ident_start_at(s: &str, idx: usize) -> bool {
    s[idx..].chars().next().is_some_and(is_ident_start_char)
}

fn scan_ident(s: &str, start: usize) -> usize {
    let mut i = start;
    for ch in s[start..].chars() {
        if is_ident_continue_char(ch) {
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    i
}

fn scan_annotation_path(s: &str, start: usize) -> usize {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = scan_ident(s, start);
    while i < len {
        let sep = bytes[i];
        if sep == b'.' || sep == b'#' {
            let mut next = i + 1;
            // Support `.@` nested annotation syntax from cds.tmLanguage.json
            if sep == b'.' && next < len && bytes[next] == b'@' {
                next += 1;
            }
            if next < len && is_ident_start_at(s, next) {
                i = scan_ident(s, next);
                continue;
            }
        }
        break;
    }
    i
}

fn scan_single_quoted(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == b'\'' {
            if i + 1 < len && bytes[i + 1] == b'\'' {
                i += 2; // escaped ''
                continue;
            }
            return i + 1;
        }
        i += 1;
    }
    len
}

fn scan_double_quoted(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        match bytes[i] {
            b'\\' if i + 1 < len => {
                i += 2;
            }
            b'"' => {
                if i + 1 < len && bytes[i + 1] == b'"' {
                    i += 2; // SQL/CDS doubled "" escape
                    continue;
                }
                return i + 1;
            }
            _ => i += 1,
        }
    }
    len
}

/// Scans until an unescaped closing `` ` ``, returning its index or `bytes.len()`.
fn scan_backtick_body(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;
    while i < len {
        match bytes[i] {
            b'\\' if i + 1 < len => {
                i += 2;
            }
            b'`' => {
                if i + 1 < len && bytes[i + 1] == b'`' {
                    i += 2; // escaped ``
                    continue;
                }
                return i;
            }
            _ => i += 1,
        }
    }
    len
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    let len = bytes.len();
    let mut i = start;

    // 0x / 0X hex, 0b / 0B binary, 0o / 0O octal
    if bytes[i] == b'0' && i + 2 < len {
        match bytes[i + 1] {
            b'x' | b'X' if bytes[i + 2].is_ascii_hexdigit() => {
                i += 2;
                while i < len && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                }
                return i;
            }
            b'b' | b'B' if matches!(bytes[i + 2], b'0' | b'1') => {
                i += 2;
                while i < len && matches!(bytes[i], b'0' | b'1') {
                    i += 1;
                }
                return i;
            }
            b'o' | b'O' if matches!(bytes[i + 2], b'0'..=b'7') => {
                i += 2;
                while i < len && matches!(bytes[i], b'0'..=b'7') {
                    i += 1;
                }
                return i;
            }
            _ => {}
        }
    }

    while i < len && bytes[i].is_ascii_digit() {
        i += 1;
    }

    // Decimal fraction (only if followed by a digit)
    if i + 1 < len && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
        i += 1;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }

    // Scientific exponent: e[+-]?digits
    if i < len && matches!(bytes[i], b'e' | b'E') {
        let mut exp = i + 1;
        if exp < len && matches!(bytes[exp], b'+' | b'-') {
            exp += 1;
        }
        if exp < len && bytes[exp].is_ascii_digit() {
            i = exp;
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
    }

    i
}

fn is_followed_by_colon(rest_of_line: &str) -> bool {
    let trimmed = rest_of_line.trim_start_matches([' ', '\t']);
    trimmed.starts_with(':')
}

fn is_decl_introducer(word: &str) -> bool {
    matches!(
        word,
        "entity"
            | "service"
            | "aspect"
            | "type"
            | "event"
            | "annotate"
            | "extend"
            | "context"
            | "action"
            | "function"
    )
}

fn is_decl_modifier_keyword(word: &str) -> bool {
    matches!(
        word,
        "entity" | "service" | "aspect" | "type" | "event" | "projection" | "view"
    )
}

fn is_constant_keyword(word: &str) -> bool {
    matches!(word, "null" | "true" | "false" | "NULL" | "TRUE" | "FALSE")
}

fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        // CDL & CQL keywords (lowercase)
        "using"
            | "from"
            | "as"
            | "namespace"
            | "context"
            | "service"
            | "entity"
            | "aspect"
            | "type"
            | "event"
            | "extend"
            | "annotate"
            | "with"
            | "projection"
            | "on"
            | "select"
            | "distinct"
            | "where"
            | "group"
            | "by"
            | "having"
            | "order"
            | "asc"
            | "desc"
            | "limit"
            | "offset"
            | "union"
            | "all"
            | "join"
            | "left"
            | "right"
            | "inner"
            | "outer"
            | "cross"
            | "full"
            | "action"
            | "actions"
            | "function"
            | "returns"
            | "key"
            | "virtual"
            | "localized"
            | "many"
            | "to"
            | "one"
            | "of"
            | "redirected"
            | "excluding"
            | "null"
            | "true"
            | "false"
            | "not"
            | "and"
            | "or"
            | "in"
            | "like"
            | "between"
            | "is"
            | "exists"
            | "case"
            | "when"
            | "then"
            | "else"
            | "end"
            | "cast"
            | "default"
            | "enum"
            | "array"
            | "define"
            | "view"
            | "mixin"
            | "into"
            | "nulls"
            | "first"
            | "last"
            | "abstract"
            | "except"
            | "intersect"
            | "minus"
            | "stored"
            | "masked"
            | "elements"
            | "definitions"
            // Uppercase CQL query keywords (never TitleCase, so `entity Order` stays EntityName)
            | "SELECT"
            | "FROM"
            | "AS"
            | "ON"
            | "KEY"
            | "DISTINCT"
            | "WHERE"
            | "GROUP"
            | "BY"
            | "HAVING"
            | "ORDER"
            | "ASC"
            | "DESC"
            | "LIMIT"
            | "OFFSET"
            | "UNION"
            | "ALL"
            | "JOIN"
            | "LEFT"
            | "RIGHT"
            | "INNER"
            | "OUTER"
            | "CROSS"
            | "FULL"
            | "NULL"
            | "TRUE"
            | "FALSE"
            | "NOT"
            | "AND"
            | "OR"
            | "IN"
            | "LIKE"
            | "BETWEEN"
            | "IS"
            | "EXISTS"
            | "CASE"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "END"
            | "CAST"
            | "INTO"
            | "WITH"
            | "NULLS"
            | "FIRST"
            | "LAST"
            | "MANY"
            | "ONE"
            | "TO"
            | "OF"
            | "EXCLUDING"
            | "MIXIN"
            | "REDIRECTED"
            | "EXCEPT"
            | "INTERSECT"
            | "MINUS"
    )
}

fn is_builtin_type(word: &str) -> bool {
    matches!(
        word,
        "UUID"
            | "Boolean"
            | "UInt8"
            | "Int16"
            | "Int32"
            | "Int64"
            | "Integer"
            | "Integer64"
            | "Decimal"
            | "DecimalFloat"
            | "Double"
            | "Number"
            | "Date"
            | "Time"
            | "DateTime"
            | "Timestamp"
            | "String"
            | "LargeString"
            | "Binary"
            | "LargeBinary"
            | "Vector"
            | "Association"
            | "Composition"
            | "cuid"
            | "managed"
            | "temporal"
            | "Currency"
            | "Country"
            | "Language"
            | "User"
            | "CodeList"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_exact_shiki_dual_theme_wrapper_without_inline_color() {
        let html = highlight_cds("entity Books { key ID : UUID; }");
        assert!(html.starts_with(PRE_OPEN));
        assert!(html.ends_with(PRE_CLOSE));
        // defaultColor: false — never emit inline `color:` properties
        assert!(
            !html.contains("style=\"color:"),
            "must not emit inline color: rules: {html}"
        );
        assert!(html.contains(r#"<span class="line">"#));
    }

    #[test]
    fn highlights_keywords_entity_names_and_builtin_types() {
        let html = highlight_cds(
            "using { cuid, managed, Currency } from '@sap/cds/common';\nentity Books : cuid, managed {\n  key ID : UUID;\n  title  : localized String(111);\n  price  : Decimal(9, 2);\n  currency : Currency;\n}",
        );

        // Keywords
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">using</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">from</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">entity</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">key</span>"#)));
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_KEYWORD}">localized</span>"#
        )));

        // Entity name following `entity`
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_ENTITY_NAME}">Books</span>"#
        )));

        // Built-in types
        for ty in ["cuid", "managed", "Currency", "UUID", "String", "Decimal"] {
            assert!(
                html.contains(&format!(
                    r#"<span style="{STYLE_BUILTIN_TYPE}">{ty}</span>"#
                )),
                "missing built-in type {ty} in: {html}"
            );
        }

        // String & numbers
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_STRING}">&#39;@sap/cds/common&#39;</span>"#
        )));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">111</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">9</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">2</span>"#)));
    }

    #[test]
    fn preserves_multiline_block_comments_across_lines() {
        let src = "/**\n * Bookshop schema\n * @readonly is inside a comment\n */\nentity Order { // inline comment\n  amount : Integer;\n}";
        let html = highlight_cds(src);
        let lines: Vec<&str> = html
            .strip_prefix(PRE_OPEN)
            .unwrap()
            .strip_suffix(PRE_CLOSE)
            .unwrap()
            .split('\n')
            .collect();
        assert_eq!(lines.len(), 7);
        assert_eq!(
            lines[0],
            format!(r#"<span class="line"><span style="{STYLE_COMMENT}">/**</span></span>"#)
        );
        assert_eq!(
            lines[1],
            format!(
                r#"<span class="line"><span style="{STYLE_COMMENT}"> * Bookshop schema</span></span>"#
            )
        );
        assert_eq!(
            lines[2],
            format!(
                r#"<span class="line"><span style="{STYLE_COMMENT}"> * @readonly is inside a comment</span></span>"#
            )
        );
        assert_eq!(
            lines[3],
            format!(r#"<span class="line"><span style="{STYLE_COMMENT}"> */</span></span>"#)
        );
        // After comment closes, `entity Order` highlights properly (`Order` is EntityName, not Keyword!)
        assert!(lines[4].contains(&format!(r#"<span style="{STYLE_KEYWORD}">entity</span>"#)));
        assert!(lines[4].contains(&format!(
            r#"<span style="{STYLE_ENTITY_NAME}">Order</span>"#
        )));
        assert!(lines[4].contains(&format!(
            r#"<span style="{STYLE_COMMENT}">// inline comment</span>"#
        )));
    }

    #[test]
    fn highlights_annotations_and_dotted_declarations() {
        let src = "@readonly\n@odata.draft.enabled\n@assert.range\nannotate CatalogService.Books with @(requires: 'admin');";
        let html = highlight_cds(src);

        for anno in ["@readonly", "@odata.draft.enabled", "@assert.range"] {
            assert!(
                html.contains(&format!(
                    r#"<span style="{STYLE_ANNOTATION}">{anno}</span>"#
                )),
                "missing annotation {anno} in: {html}"
            );
        }
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_ENTITY_NAME}">CatalogService</span>"#
        )));
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_ENTITY_NAME}">Books</span>"#
        )));
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_STRING}">&#39;admin&#39;</span>"#
        )));
    }

    #[test]
    fn highlights_strings_with_escapes_and_hex_decimal_numbers() {
        let src = "x = 'it''s ok' + \"a \\\"b\\\"\" + `tpl` + 0xFF + 3.14 + 1e-5;";
        let html = highlight_cds(src);

        assert!(html.contains(&format!(
            r#"<span style="{STYLE_STRING}">&#39;it&#39;&#39;s ok&#39;</span>"#
        )));
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_STRING}">&quot;a \&quot;b\&quot;&quot;</span>"#
        )));
        assert!(html.contains(&format!(r#"<span style="{STYLE_STRING}">`tpl`</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">0xFF</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">3.14</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_NUMBER}">1e-5</span>"#)));
    }

    #[test]
    fn escapes_html_special_characters_in_all_tokens() {
        let src = "// a < b & c > d \"e\" 'f'\nwhere x < 10 and y > 2 & 'a<b>&\"c\"'";
        let html = highlight_cds(src);

        assert!(html.contains("a &lt; b &amp; c &gt; d &quot;e&quot; &#39;f&#39;"));
        assert!(html.contains(" &lt; "));
        assert!(html.contains(" &gt; "));
        assert!(html.contains(" &amp; "));
        assert!(html.contains("&#39;a&lt;b&gt;&amp;&quot;c&quot;&#39;"));
    }

    #[test]
    fn handles_extend_entity_and_field_named_type() {
        let src = "extend entity Books with {\n  type : String;\n  order : Integer default 0;\n}";
        let html = highlight_cds(src);

        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">extend</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">entity</span>"#)));
        assert!(html.contains(&format!(
            r#"<span style="{STYLE_ENTITY_NAME}">Books</span>"#
        )));
        // `type` followed by `:` is a field name, not a keyword
        assert!(!html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">type</span>"#)));
        assert!(!html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">order</span>"#)));
        assert!(html.contains(&format!(r#"<span style="{STYLE_KEYWORD}">default</span>"#)));
    }
}

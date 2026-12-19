//! Safe Markdown renderer mirroring `packages/core/markdown.js`
//! (`markdown-it` configured with `{ html: false, breaks: true, linkify: true }`).

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use regex::Regex;
use std::sync::LazyLock;

static RE_BARE_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"https?://[^\s<>"'`]+"#).expect("valid bare URL regex"));

/// Escape HTML special characters matching `markdown-it`'s `escapeHtml` (`& < > "`).
fn escape_md_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            other => out.push(other),
        }
    }
    out
}

/// Validate a Markdown link destination against dangerous schemes, matching
/// `markdown-it`'s default `validateLink` (with WHATWG URL normalization via `url::Url`).
fn is_safe_md_link(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    match url::Url::parse(trimmed) {
        Ok(parsed) => match parsed.scheme() {
            "javascript" | "vbscript" | "file" => false,
            "data" => {
                let lower = trimmed.to_ascii_lowercase();
                lower.starts_with("data:image/gif;base64,")
                    || lower.starts_with("data:image/png;base64,")
                    || lower.starts_with("data:image/jpeg;base64,")
                    || lower.starts_with("data:image/webp;base64,")
            }
            _ => true,
        },
        Err(url::ParseError::RelativeUrlWithoutBase) => true,
        Err(_) => {
            let lower = trimmed.to_ascii_lowercase();
            !(lower.starts_with("javascript:")
                || lower.starts_with("vbscript:")
                || lower.starts_with("file:")
                || lower.starts_with("data:"))
        }
    }
}

/// Trim trailing punctuation / unmatched closing parens from a matched bare URL.
fn trim_bare_url(raw: &str) -> &str {
    let mut end = raw.len();
    loop {
        let slice = &raw[..end];
        let Some(last) = slice.chars().next_back() else {
            break;
        };
        match last {
            '.' | ',' | ';' | ':' | '!' | '?' => {
                end -= last.len_utf8();
            }
            ')' => {
                let opens = slice.bytes().filter(|&b| b == b'(').count();
                let closes = slice.bytes().filter(|&b| b == b')').count();
                if closes > opens {
                    end -= 1;
                } else {
                    break;
                }
            }
            ']' => {
                let opens = slice.bytes().filter(|&b| b == b'[').count();
                let closes = slice.bytes().filter(|&b| b == b']').count();
                if closes > opens {
                    end -= 1;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    &raw[..end]
}

/// Escape text and auto-link bare `http://` and `https://` URLs (matching `linkify: true`).
fn push_linkified_text(out: &mut String, text: &str) {
    let mut cursor = 0;
    for m in RE_BARE_URL.find_iter(text) {
        let raw_url = m.as_str();
        let url = trim_bare_url(raw_url);
        if url.is_empty() {
            continue;
        }
        if m.start() > cursor {
            out.push_str(&escape_md_html(&text[cursor..m.start()]));
        }
        let escaped = escape_md_html(url);
        out.push_str(r#"<a href=""#);
        out.push_str(&escaped);
        out.push_str(r#"">"#);
        out.push_str(&escaped);
        out.push_str("</a>");
        cursor = m.start() + url.len();
    }
    if cursor < text.len() {
        out.push_str(&escape_md_html(&text[cursor..]));
    }
}

enum LinkState {
    Safe,
    Unsafe { dest_url: String },
}

struct ImageState {
    dest_url: String,
    title: String,
    alt: String,
}

/// Render Markdown to safe HTML matching `markdown-it({ html: false, breaks: true, linkify: true })`.
///
/// - Raw HTML blocks and inline HTML tags are escaped (no raw HTML passthrough).
/// - Soft line breaks become `<br>\n`.
/// - Bare `http://` and `https://` URLs in plain text are auto-linked.
/// - Dangerous link schemes (`javascript:`, `vbscript:`, `file:`, non-image `data:`) are blocked.
/// - Leading and trailing whitespace is trimmed.
pub fn render_markdown(md: &str) -> String {
    if md.is_empty() {
        return String::new();
    }

    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH;
    let parser = Parser::new_ext(md, options);

    let mut out = String::with_capacity(md.len() + 32);
    let mut link_stack: Vec<LinkState> = Vec::new();
    let mut image_stack: Vec<ImageState> = Vec::new();
    let mut in_code_block = false;
    let mut in_html_block = false;
    let mut html_block_buf = String::new();
    let mut in_table_head = false;

    for event in parser {
        // When inside an image tag, accumulate plain text for the `alt` attribute.
        if let Some(img) = image_stack.last_mut() {
            match event {
                Event::Text(t) | Event::Code(t) => {
                    img.alt.push_str(&t);
                    continue;
                }
                Event::SoftBreak | Event::HardBreak => {
                    img.alt.push(' ');
                    continue;
                }
                Event::End(TagEnd::Image) => {
                    let img = image_stack.pop().expect("image stack non-empty");
                    if is_safe_md_link(&img.dest_url) {
                        out.push_str(r#"<img src=""#);
                        out.push_str(&escape_md_html(&img.dest_url));
                        out.push_str(r#"" alt=""#);
                        out.push_str(&escape_md_html(&img.alt));
                        out.push('"');
                        if !img.title.is_empty() {
                            out.push_str(r#" title=""#);
                            out.push_str(&escape_md_html(&img.title));
                            out.push('"');
                        }
                        out.push('>');
                    } else {
                        out.push_str(&escape_md_html(&img.alt));
                    }
                    continue;
                }
                _ => continue,
            }
        }

        match event {
            Event::Start(tag) => match tag {
                Tag::Paragraph => out.push_str("<p>"),
                Tag::Heading { level, .. } => {
                    let n = heading_level_num(level);
                    out.push('<');
                    out.push('h');
                    out.push(char::from(b'0' + n));
                    out.push('>');
                }
                Tag::BlockQuote(_) => out.push_str("<blockquote>\n"),
                Tag::CodeBlock(kind) => {
                    in_code_block = true;
                    out.push_str("<pre><code");
                    if let CodeBlockKind::Fenced(info) = kind {
                        let lang = info.split_whitespace().next().unwrap_or("");
                        if !lang.is_empty() {
                            out.push_str(r#" class="language-"#);
                            out.push_str(&escape_md_html(lang));
                            out.push('"');
                        }
                    }
                    out.push('>');
                }
                Tag::HtmlBlock => {
                    in_html_block = true;
                    html_block_buf.clear();
                }
                Tag::List(None) => out.push_str("<ul>\n"),
                Tag::List(Some(1)) => out.push_str("<ol>\n"),
                Tag::List(Some(start)) => {
                    out.push_str(&format!(r#"<ol start="{start}">"#));
                    out.push('\n');
                }
                Tag::Item => out.push_str("<li>"),
                Tag::Emphasis => out.push_str("<em>"),
                Tag::Strong => out.push_str("<strong>"),
                Tag::Strikethrough => out.push_str("<s>"),
                Tag::Link {
                    dest_url, title, ..
                } => {
                    if is_safe_md_link(&dest_url) {
                        out.push_str(r#"<a href=""#);
                        out.push_str(&escape_md_html(&dest_url));
                        out.push('"');
                        if !title.is_empty() {
                            out.push_str(r#" title=""#);
                            out.push_str(&escape_md_html(&title));
                            out.push('"');
                        }
                        out.push('>');
                        link_stack.push(LinkState::Safe);
                    } else {
                        out.push('[');
                        link_stack.push(LinkState::Unsafe {
                            dest_url: dest_url.into_string(),
                        });
                    }
                }
                Tag::Image {
                    dest_url, title, ..
                } => {
                    image_stack.push(ImageState {
                        dest_url: dest_url.into_string(),
                        title: title.into_string(),
                        alt: String::new(),
                    });
                }
                Tag::Table(_) => out.push_str("<table>\n"),
                Tag::TableHead => {
                    in_table_head = true;
                    out.push_str("<thead>\n<tr>\n");
                }
                Tag::TableRow => out.push_str("<tr>\n"),
                Tag::TableCell => {
                    if in_table_head {
                        out.push_str("<th>");
                    } else {
                        out.push_str("<td>");
                    }
                }
                _ => {}
            },
            Event::End(tag_end) => match tag_end {
                TagEnd::Paragraph => out.push_str("</p>\n"),
                TagEnd::Heading(level) => {
                    let n = heading_level_num(level);
                    out.push_str("</h");
                    out.push(char::from(b'0' + n));
                    out.push_str(">\n");
                }
                TagEnd::BlockQuote(_) => out.push_str("</blockquote>\n"),
                TagEnd::CodeBlock => {
                    in_code_block = false;
                    out.push_str("</code></pre>\n");
                }
                TagEnd::HtmlBlock => {
                    in_html_block = false;
                    let trimmed = html_block_buf.trim_end_matches('\n');
                    if !trimmed.is_empty() {
                        out.push_str("<p>");
                        let mut first = true;
                        for line in trimmed.split('\n') {
                            if !first {
                                out.push_str("<br>\n");
                            }
                            first = false;
                            push_linkified_text(&mut out, line);
                        }
                        out.push_str("</p>\n");
                    }
                    html_block_buf.clear();
                }
                TagEnd::List(false) => out.push_str("</ul>\n"),
                TagEnd::List(true) => out.push_str("</ol>\n"),
                TagEnd::Item => out.push_str("</li>\n"),
                TagEnd::Emphasis => out.push_str("</em>"),
                TagEnd::Strong => out.push_str("</strong>"),
                TagEnd::Strikethrough => out.push_str("</s>"),
                TagEnd::Link => {
                    if let Some(state) = link_stack.pop() {
                        match state {
                            LinkState::Safe => out.push_str("</a>"),
                            LinkState::Unsafe { dest_url } => {
                                out.push_str("](");
                                out.push_str(&escape_md_html(&dest_url));
                                out.push(')');
                            }
                        }
                    }
                }
                TagEnd::Table => out.push_str("</tbody>\n</table>\n"),
                TagEnd::TableHead => {
                    in_table_head = false;
                    out.push_str("</tr>\n</thead>\n<tbody>\n");
                }
                TagEnd::TableRow => out.push_str("</tr>\n"),
                TagEnd::TableCell => {
                    if in_table_head {
                        out.push_str("</th>\n");
                    } else {
                        out.push_str("</td>\n");
                    }
                }
                _ => {}
            },
            Event::Text(text) => {
                if in_code_block || !link_stack.is_empty() {
                    out.push_str(&escape_md_html(&text));
                } else {
                    push_linkified_text(&mut out, &text);
                }
            }
            Event::Code(code) => {
                out.push_str("<code>");
                out.push_str(&escape_md_html(&code));
                out.push_str("</code>");
            }
            Event::Html(html) => {
                if in_html_block {
                    html_block_buf.push_str(&html);
                } else {
                    out.push_str(&escape_md_html(&html));
                }
            }
            Event::InlineHtml(html) => {
                out.push_str(&escape_md_html(&html));
            }
            Event::SoftBreak | Event::HardBreak => {
                out.push_str("<br>\n");
            }
            Event::Rule => {
                out.push_str("<hr>\n");
            }
            Event::TaskListMarker(checked) => {
                if checked {
                    out.push_str(r#"<input disabled="" type="checkbox" checked="">"#);
                } else {
                    out.push_str(r#"<input disabled="" type="checkbox">"#);
                }
            }
            Event::FootnoteReference(_) | Event::InlineMath(_) | Event::DisplayMath(_) => {}
        }
    }

    out.trim().to_owned()
}

fn heading_level_num(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

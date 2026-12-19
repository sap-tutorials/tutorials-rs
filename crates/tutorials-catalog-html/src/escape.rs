//! HTML escaping and JavaScript-compatible `encodeURIComponent`.

/// Escape HTML special characters `&`, `<`, `>`, `"`, `'` into named/numeric entities.
///
/// Matches `escapeHtml` in `concept-detail-render.js` and `esc` in
/// `topic-detail-render.js` and `channel-detail-render.js`.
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

/// Percent-encode a string identically to JavaScript's `encodeURIComponent`.
///
/// Leaves ECMA-262 unreserved characters `A-Z a-z 0-9 - _ . ! ~ * ' ( )` untouched
/// and percent-encodes all other UTF-8 bytes with uppercase hex (`%XX`).
pub fn encode_uri_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
        }
    }
    out
}

/// Shared owner-type badge label mapping used by topic and channel detail renderers.
pub(crate) fn owner_badge(owner_type: Option<&str>) -> &'static str {
    match owner_type {
        Some("SAP_Official") => "SAP",
        Some("SAP_Developer_Advocate") => "SAP Advocate",
        Some("User_Group") => "User Group",
        Some("Community_Member" | "Community_Organization") => "Community",
        _ => "Third-party",
    }
}

//! Extraction and classification helpers for tutorial `/img-cdn` image URLs.
//!
//! Mirrors the validation and extraction contract of:
//! - `scripts/backfill-images.ts`
//! - `packages/content/image-warm-utils.js`
//! - `packages/content/media-policy.cjs`

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use url::Url;

/// Maximum allowed image payload size (25 MiB), matching `srv/lib/image-ingest-handler.js`.
pub const MAX_IMAGE_BYTES: usize = 25 * 1024 * 1024;

/// A single tutorial image reference extracted from rendered tutorial HTML.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageRef {
    /// Tutorial slug that references this image.
    pub slug: String,
    /// Decoded raw upstream source URL (e.g. `https://raw.githubusercontent.com/...`).
    pub source_url: String,
}

static IMG_CDN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"/img-cdn[^"'\s>]*"#).expect("valid img-cdn regex"));

/// Extract unique `/img-cdn?u=...` source URLs from rendered tutorial HTML.
///
/// Handles:
/// - Double-quoted (`src="/img-cdn?u=..."`), single-quoted (`src='/img-cdn?u=...'`),
///   and unquoted (`src=/img-cdn?u=...`) HTML attributes.
/// - Prefixed paths such as `/content/img-cdn?u=...` and `/media-qa/img-cdn?u=...`.
/// - HTML-entity-encoded query separators (`&amp;u=...` and `u=...&amp;w=800`).
/// - Both `?u=` (first query parameter) and `&u=` (subsequent query parameter).
/// - Percent-decoding via RFC 3986 `decodeURIComponent` semantics (preserving `+` literally).
/// - Deduplication preserving first-seen order.
#[must_use]
pub fn extract_img_cdn_urls(html: &str, slug: &str) -> Vec<ImageRef> {
    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for m in IMG_CDN_RE.find_iter(html) {
        let raw_path = m.as_str();
        let unescaped = unescape_html_amp(raw_path);

        let Some((_, query_and_frag)) = unescaped.split_once('?') else {
            continue;
        };
        let query = query_and_frag
            .split_once('#')
            .map_or(query_and_frag, |(q, _)| q);

        for pair in query.split('&') {
            let Some(encoded_val) = pair.strip_prefix("u=") else {
                continue;
            };
            if encoded_val.is_empty() {
                continue;
            }
            if let Some(decoded) = percent_decode_uri_component(encoded_val)
                && !decoded.is_empty()
                && seen.insert(decoded.clone())
            {
                results.push(ImageRef {
                    slug: slug.to_string(),
                    source_url: decoded,
                });
            }
        }
    }

    results
}

/// Detect whether `url` is a GitHub raw content URL eligible for authenticated retry on 404/403.
///
/// Only HTTPS URLs on `raw.githubusercontent.com` or raw file paths on `github.com`
/// (`/{owner}/{repo}/raw/{ref}/{path...}` or `/{owner}/{repo}/blob/{ref}/{path...}?raw=true|1`)
/// return `true`, preventing GitHub Bearer tokens from ever being sent to non-GitHub hosts
/// or over plaintext HTTP.
#[must_use]
pub fn is_github_raw_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    if let Some(port) = parsed.port()
        && port != 443
    {
        return false;
    }

    let Some(host) = parsed.host_str() else {
        return false;
    };

    match host {
        "raw.githubusercontent.com" => {
            let segments: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|seg| !seg.is_empty()).collect())
                .unwrap_or_default();
            // Minimum: /{owner}/{repo}/{ref}/{file}
            segments.len() >= 4
        }
        "github.com" => {
            let segments: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|seg| !seg.is_empty()).collect())
                .unwrap_or_default();
            if segments.len() < 5 {
                return false;
            }
            if segments[2] == "raw" {
                return true;
            }
            if segments[2] == "blob" {
                return parsed
                    .query_pairs()
                    .any(|(k, v)| k == "raw" && (v == "true" || v == "1"));
            }
            false
        }
        _ => false,
    }
}

/// Resolve a clean image MIME type from an HTTP `Content-Type` header and/or source URL extension.
///
/// If `content_type_header` already specifies an `image/*` MIME type (ignoring parameters such as
/// `; charset=...`), that normalized MIME type is returned (`image/jpg` is normalized to
/// `image/jpeg`). Otherwise — for example when GitHub returns `text/plain` for SVGs or
/// `application/octet-stream` — falls back to the URL file extension
/// (`png`, `jpg`, `jpeg`, `gif`, `webp`, `svg`, `avif`, `ico`, `bmp`).
#[must_use]
pub fn detect_image_mime(content_type_header: Option<&str>, url: &str) -> String {
    if let Some(raw_ct) = content_type_header {
        let base = raw_ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if let Some(sub) = base.strip_prefix("image/")
            && !sub.is_empty()
        {
            if sub == "jpg" {
                return "image/jpeg".to_string();
            }
            return base;
        }
    }

    if let Some(ext) = extract_url_extension(url) {
        let mapped = match ext.as_str() {
            "png" => Some("image/png"),
            "jpg" | "jpeg" => Some("image/jpeg"),
            "gif" => Some("image/gif"),
            "webp" => Some("image/webp"),
            "svg" => Some("image/svg+xml"),
            "avif" => Some("image/avif"),
            "ico" => Some("image/x-icon"),
            "bmp" => Some("image/bmp"),
            _ => None,
        };
        if let Some(mime) = mapped {
            return mime.to_string();
        }
    }

    if let Some(raw_ct) = content_type_header {
        let base = raw_ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !base.is_empty() {
            return base;
        }
    }

    "application/octet-stream".to_string()
}

/// Derive the storage channel (`"qa"` vs `"prod"`) from a raw source URL, matching `channelFor`
/// in `packages/content/image-warm-utils.js`.
#[must_use]
pub fn channel_for(url: &str) -> &'static str {
    if url.to_ascii_lowercase().contains("-contribution/") {
        "qa"
    } else {
        "prod"
    }
}

/// Return `true` if `mime` is in the platform's safe image allowlist (`media-policy.cjs`).
#[must_use]
pub fn is_safe_image_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "image/avif"
            | "image/svg+xml"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
            | "image/bmp"
    )
}

fn unescape_html_amp(input: &str) -> String {
    // Handle both lowercase `&amp;` and uppercase `&AMP;` (as well as numeric `&#38;` / `&#x26;`).
    input
        .replace("&amp;", "&")
        .replace("&AMP;", "&")
        .replace("&#38;", "&")
        .replace("&#x26;", "&")
        .replace("&#X26;", "&")
}

/// Percent-decode a URI component using JavaScript `decodeURIComponent` semantics:
/// `%HH` sequences are decoded to raw bytes and validated as UTF-8, while `+` is kept literally.
fn percent_decode_uri_component(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_url_extension(url: &str) -> Option<String> {
    let path = Url::parse(url)
        .ok()
        .map(|u| u.path().to_string())
        .unwrap_or_else(|| url.split(['?', '#']).next().unwrap_or("").to_string());

    let filename = path.rsplit('/').next()?;
    let (_, ext) = filename.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_quoted_unquoted_and_html_entity_urls_with_dedupe() {
        let html = r#"
            <p>
                <img src="/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fcap-101%2Fstep1.png&amp;w=800">
                <img src='/content/img-cdn?w=400&amp;u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fcap-101%2Fstep2.jpg&amp;q=80'>
                <img src=/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fcap-101%2Fstep3.svg>
                <img src="/media-qa/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fcap-101%2Fstep1.png&w=1200">
                <img src="/img-cdn?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmaster%2Ftutorials%2Fcap-101%2Fc%2B%2B+diagram.png">
                <img src="/img-cdn?u=%ZZmalformed">
                <img src="/img-cdn?w=200">
            </p>
        "#;

        let refs = extract_img_cdn_urls(html, "cap-101");
        assert_eq!(refs.len(), 4);
        assert_eq!(
            refs[0],
            ImageRef {
                slug: "cap-101".to_string(),
                source_url: "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/cap-101/step1.png".to_string(),
            }
        );
        assert_eq!(
            refs[1].source_url,
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/cap-101/step2.jpg"
        );
        assert_eq!(
            refs[2].source_url,
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/cap-101/step3.svg"
        );
        // Preserves literal '+' while decoding %2B to '+'.
        assert_eq!(
            refs[3].source_url,
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/cap-101/c+++diagram.png"
        );
    }

    #[test]
    fn github_raw_url_detection_is_strict() {
        assert!(is_github_raw_url(
            "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/foo/bar.png"
        ));
        assert!(is_github_raw_url(
            "https://github.com/sap-tutorials/cap-Contribution/raw/main/tutorials/foo/bar.png"
        ));
        assert!(is_github_raw_url(
            "https://github.com/sap-tutorials/cap-Contribution/blob/main/tutorials/foo/bar.png?raw=true"
        ));
        assert!(is_github_raw_url(
            "https://github.com/sap-tutorials/cap-Contribution/blob/main/tutorials/foo/bar.png?raw=1"
        ));

        // Plaintext HTTP must not receive GitHub Bearer tokens.
        assert!(!is_github_raw_url(
            "http://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/foo/bar.png"
        ));
        // Non-raw GitHub pages must not match.
        assert!(!is_github_raw_url(
            "https://github.com/sap-tutorials/Tutorials/blob/master/tutorials/foo/bar.png"
        ));
        assert!(!is_github_raw_url(
            "https://github.com/sap-tutorials/Tutorials/issues/42"
        ));
        // Lookalike / third-party hosts must not match.
        assert!(!is_github_raw_url(
            "https://raw.githubusercontent.com.attacker.example/sap-tutorials/Tutorials/master/a.png"
        ));
        assert!(!is_github_raw_url("https://example.com/img.png"));
        assert!(!is_github_raw_url("not-a-url"));
    }

    #[test]
    fn detect_image_mime_handles_headers_and_extension_fallbacks() {
        assert_eq!(
            detect_image_mime(Some("image/png; charset=binary"), "https://example.com/x"),
            "image/png"
        );
        assert_eq!(
            detect_image_mime(Some("IMAGE/JPG"), "https://example.com/x"),
            "image/jpeg"
        );
        assert_eq!(
            detect_image_mime(
                Some("text/plain; charset=utf-8"),
                "https://raw.githubusercontent.com/o/r/main/diagram.svg"
            ),
            "image/svg+xml"
        );
        assert_eq!(
            detect_image_mime(
                Some("application/octet-stream"),
                "https://raw.githubusercontent.com/o/r/main/photo.WEBP?v=2"
            ),
            "image/webp"
        );
        assert_eq!(
            detect_image_mime(None, "https://raw.githubusercontent.com/o/r/main/anim.gif"),
            "image/gif"
        );
        assert_eq!(
            detect_image_mime(None, "https://raw.githubusercontent.com/o/r/main/pic.JPEG"),
            "image/jpeg"
        );
        assert_eq!(
            detect_image_mime(None, "https://raw.githubusercontent.com/o/r/main/noext"),
            "application/octet-stream"
        );
    }

    #[test]
    fn channel_for_matches_js_convention() {
        assert_eq!(
            channel_for(
                "https://raw.githubusercontent.com/sap-tutorials/cap-Contribution/main/tutorials/a/1.png"
            ),
            "qa"
        );
        assert_eq!(
            channel_for(
                "https://raw.githubusercontent.com/sap-tutorials/Tutorials/master/tutorials/a/1.png"
            ),
            "prod"
        );
    }
}

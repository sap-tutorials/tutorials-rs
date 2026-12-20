//! SSRF-safe SAP news article fetcher for `/mcp/homepage` (`get_news_detail`).
//!
//! Strictly allowlists `news.sap.com`, `community.sap.com`, and `blogs.sap.com` over HTTPS
//! (matching `srv/lib/mcp-news-detail.js`).

use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;
use std::time::Duration;
use url::Url;

const ALLOWED_NEWS_HOSTS: &[&str] = &["news.sap.com", "community.sap.com", "blogs.sap.com"];
const MAX_CONTENT_CHARS: usize = 8_000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewsDetailResult {
    pub title: String,
    pub url: String,
    pub published_at: Option<String>,
    pub summary: String,
    pub content: String,
    pub fetched_at: String,
}

static RE_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static RE_META_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']"#).unwrap()
});
static RE_SCRIPT_STYLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>").unwrap()
});
static RE_TAGS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s)<[^>]+>").unwrap());
static RE_WS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());

/// Validate that `raw_url` targets an allowlisted SAP news host over HTTPS.
pub fn validate_news_url(raw_url: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| "Invalid URL".to_owned())?;
    if parsed.scheme() != "https" {
        return Err("Only HTTPS URLs on allowlisted SAP news hosts are permitted".into());
    }
    let host = parsed
        .host_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if !ALLOWED_NEWS_HOSTS.iter().any(|h| *h == host) {
        return Err(format!(
            "Host '{host}' is not allowlisted (allowed: news.sap.com, community.sap.com, blogs.sap.com)"
        ));
    }
    Ok(parsed)
}

/// Fetch and extract clean text/title/summary from an allowlisted SAP news URL.
pub async fn fetch_news_detail(
    client: &reqwest::Client,
    raw_url: &str,
) -> Result<NewsDetailResult, String> {
    let parsed = validate_news_url(raw_url)?;
    let resp = client
        .get(parsed.as_str())
        .timeout(Duration::from_secs(10))
        .header("User-Agent", "tutorials-mcp-rs/0.1")
        .send()
        .await
        .map_err(|e| format!("Failed to fetch news article: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Upstream news host returned HTTP {}",
            resp.status()
        ));
    }
    let html = resp
        .text()
        .await
        .map_err(|e| format!("Failed to read news article body: {e}"))?;

    let title = RE_TITLE
        .captures(&html)
        .and_then(|c| c.get(1))
        .map(|m| collapse_ws(m.as_str()))
        .unwrap_or_default();
    let summary = RE_META_DESC
        .captures(&html)
        .and_then(|c| c.get(1))
        .map(|m| collapse_ws(m.as_str()))
        .unwrap_or_default();

    let stripped = RE_SCRIPT_STYLE.replace_all(&html, " ");
    let stripped = RE_TAGS.replace_all(&stripped, " ");
    let clean = collapse_ws(&stripped);
    let content: String = clean.chars().take(MAX_CONTENT_CHARS).collect();
    let final_summary = if summary.is_empty() {
        content.chars().take(280).collect()
    } else {
        summary
    };

    Ok(NewsDetailResult {
        title,
        url: parsed.into(),
        published_at: None,
        summary: final_summary,
        content,
        fetched_at: chrono_utc_now_iso(),
    })
}

const SAP_NEWS_RSS_URL: &str = "https://news.sap.com/feed/";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentNewsItem {
    pub title: String,
    pub link: String,
    pub published_at: Option<String>,
    pub summary: String,
}

static RE_RSS_ITEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<item\b[^>]*>(.*?)</item>").unwrap());
static RE_RSS_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
static RE_RSS_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<link[^>]*>(.*?)</link>").unwrap());
static RE_RSS_PUBDATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<pubDate[^>]*>(.*?)</pubDate>").unwrap());
static RE_RSS_DESC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<description[^>]*>(.*?)</description>").unwrap());

fn strip_cdata_and_tags(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(trimmed);
    let no_tags = RE_TAGS.replace_all(inner, " ");
    collapse_ws(&no_tags)
}

/// Fetch recent SAP News Center RSS items (`get_recent_news`), fail-open to `[]` on error.
pub async fn fetch_recent_news(client: &reqwest::Client, limit: usize) -> Vec<RecentNewsItem> {
    let cap = limit.clamp(1, 50);
    let resp = match client
        .get(SAP_NEWS_RSS_URL)
        .timeout(Duration::from_secs(10))
        .header("User-Agent", "tutorials-mcp-rs/0.1")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        _ => return Vec::new(),
    };
    let xml = match resp.text().await {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    RE_RSS_ITEM
        .captures_iter(&xml)
        .take(cap)
        .filter_map(|cap_item| {
            let block = &cap_item[1];
            let title = RE_RSS_TITLE
                .captures(block)
                .map(|c| strip_cdata_and_tags(&c[1]))
                .unwrap_or_default();
            let link = RE_RSS_LINK
                .captures(block)
                .map(|c| strip_cdata_and_tags(&c[1]))
                .unwrap_or_default();
            if title.is_empty() && link.is_empty() {
                return None;
            }
            let published_at = RE_RSS_PUBDATE
                .captures(block)
                .map(|c| strip_cdata_and_tags(&c[1]))
                .filter(|s| !s.is_empty());
            let summary = RE_RSS_DESC
                .captures(block)
                .map(|c| strip_cdata_and_tags(&c[1]))
                .unwrap_or_default();
            Some(RecentNewsItem {
                title,
                link,
                published_at,
                summary,
            })
        })
        .collect()
}

fn collapse_ws(s: &str) -> String {
    RE_WS.replace_all(s, " ").trim().to_owned()
}

fn chrono_utc_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}Z")
}

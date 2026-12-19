//! Version-keyed async step-slice cache backed by `moka::future::Cache`.
//!
//! Keys are `(manifest_version, slug, format)` so publishing a new manifest
//! version automatically orphans stale entries without requiring global clears.

use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;

use crate::html_slicer::{parse_html_steps, slice_from_parsed_html};
use crate::markdown_slicer::{
    ParsedStep, RepoProvenance, StepSlice, parse_markdown_steps, slice_from_parsed_markdown,
};
use crate::option_filter::VariantPreferences;

/// Default maximum cached `(manifest_version, slug, format)` entries.
pub const DEFAULT_MAX_CAPACITY: u64 = 512;

/// Default TTL matching `TTL_MS = 30 * 60 * 1000` in `packages/mcp/tutorial-step-slicer.js`.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);

/// Cache key: `(manifest_version, canonical_lowercase_slug, format)`.
pub type SliceCacheKey = (i32, String, String);

/// Async in-memory step-slice cache backed by `moka::future::Cache`.
#[derive(Clone, Debug)]
pub struct StepSliceCache {
    inner: Cache<SliceCacheKey, Arc<Vec<ParsedStep>>>,
}

impl Default for StepSliceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl StepSliceCache {
    /// Create a cache with default capacity (512 entries) and 30-minute TTL.
    pub fn new() -> Self {
        Self::with_config(DEFAULT_MAX_CAPACITY, DEFAULT_TTL)
    }

    /// Create a cache with a custom maximum capacity and default 30-minute TTL.
    pub fn with_capacity(max_capacity: u64) -> Self {
        Self::with_config(max_capacity, DEFAULT_TTL)
    }

    /// Create a cache with a custom maximum capacity and TTL.
    pub fn with_config(max_capacity: u64, ttl: Duration) -> Self {
        let inner = Cache::builder()
            .max_capacity(max_capacity)
            .time_to_live(ttl)
            .build();
        Self { inner }
    }

    /// Fetch cached parsed steps for `(manifest_version, slug, format)` if present.
    pub async fn get(
        &self,
        manifest_version: i32,
        slug: &str,
        format: &str,
    ) -> Option<Arc<Vec<ParsedStep>>> {
        let key = (manifest_version, slug.to_lowercase(), format.to_string());
        self.inner.get(&key).await
    }

    /// Insert parsed steps for `(manifest_version, slug, format)`.
    pub async fn insert(
        &self,
        manifest_version: i32,
        slug: &str,
        format: &str,
        steps: Arc<Vec<ParsedStep>>,
    ) {
        let key = (manifest_version, slug.to_lowercase(), format.to_string());
        self.inner.insert(key, steps).await;
    }

    /// Slice a markdown step, populating and reusing the version-keyed cache.
    ///
    /// On a cache hit, `markdown` is NOT re-parsed; OPTION variant filtering is
    /// applied on top of the cached parsed step so different callers' `variants`
    /// preferences share the same cached parse.
    pub async fn slice_markdown_cached(
        &self,
        manifest_version: i32,
        slug: &str,
        markdown: &str,
        step_number: usize,
        variants: Option<&VariantPreferences>,
        provenance: Option<&RepoProvenance>,
    ) -> Option<StepSlice> {
        if step_number == 0 {
            return None;
        }
        let lc_slug = slug.to_lowercase();
        let key = (manifest_version, lc_slug.clone(), "markdown".to_string());

        let steps = if let Some(hit) = self.inner.get(&key).await {
            hit
        } else {
            let parsed = parse_markdown_steps(markdown, provenance);
            if parsed.is_empty() {
                return None;
            }
            let arc = Arc::new(parsed);
            self.inner.insert(key, Arc::clone(&arc)).await;
            arc
        };

        slice_from_parsed_markdown(&lc_slug, &steps, step_number, variants)
    }

    /// Slice an HTML step, populating and reusing the version-keyed cache.
    pub async fn slice_html_cached(
        &self,
        manifest_version: i32,
        slug: &str,
        html: &str,
        step_number: usize,
    ) -> Option<StepSlice> {
        if step_number == 0 {
            return None;
        }
        let lc_slug = slug.to_lowercase();
        let key = (manifest_version, lc_slug.clone(), "html".to_string());

        let steps = if let Some(hit) = self.inner.get(&key).await {
            hit
        } else {
            let parsed = parse_html_steps(html);
            if parsed.is_empty() {
                return None;
            }
            let arc = Arc::new(parsed);
            self.inner.insert(key, Arc::clone(&arc)).await;
            arc
        };

        slice_from_parsed_html(&lc_slug, &steps, step_number)
    }

    /// Invalidate every cached entry (all manifest versions and formats) for `slug`.
    pub async fn invalidate_slug(&self, slug: &str) {
        let lc_slug = slug.to_lowercase();
        let matching_keys: Vec<SliceCacheKey> = self
            .inner
            .iter()
            .filter_map(|(k, _)| {
                if k.1 == lc_slug {
                    Some((*k).clone())
                } else {
                    None
                }
            })
            .collect();

        for key in matching_keys {
            self.inner.invalidate(&key).await;
        }
    }

    /// Clear all entries from the cache.
    pub fn clear(&self) {
        self.inner.invalidate_all();
    }

    /// Return the approximate number of entries currently in the cache.
    pub fn entry_count(&self) -> u64 {
        self.inner.entry_count()
    }

    /// Execute any pending moka maintenance tasks (useful in tests before checking `entry_count`).
    pub async fn run_pending_tasks(&self) {
        self.inner.run_pending_tasks().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD_V1: &str = "### Step One v1\n\nFirst version.\n\n### Step Two v1\n\nSecond.";
    const MD_V2: &str = "### Step One v2\n\nUpdated version.";

    const HTML_V1: &str = r#"
<main>
  <section class="step" data-step-number="1">
    <h2 class="step-title">HTML Step v1</h2>
    <p>Original body.</p>
  </section>
</main>"#;

    const HTML_V2: &str = r#"
<main>
  <section class="step" data-step-number="1">
    <h2 class="step-title">HTML Step v2</h2>
    <p>Refreshed body.</p>
  </section>
</main>"#;

    #[tokio::test]
    async fn markdown_cache_hit_and_version_bump_invalidation() {
        let cache = StepSliceCache::new();

        // Populate v1
        let first = cache
            .slice_markdown_cached(1, "hello-cap", MD_V1, 1, None, None)
            .await
            .unwrap();
        assert_eq!(first.step_title, "Step One v1");
        assert_eq!(first.total_steps, 2);

        // Hit v1 even if a different markdown string is passed -> proves cache hit
        let cached = cache
            .slice_markdown_cached(1, "HELLO-CAP", "### Should Not Be Parsed", 2, None, None)
            .await
            .unwrap();
        assert_eq!(cached.step_title, "Step Two v1");
        assert_eq!(cached.total_steps, 2);

        // Bump manifest version to 2 -> automatic miss and fresh parse
        let v2 = cache
            .slice_markdown_cached(2, "hello-cap", MD_V2, 1, None, None)
            .await
            .unwrap();
        assert_eq!(v2.step_title, "Step One v2");
        assert_eq!(v2.total_steps, 1);
    }

    #[tokio::test]
    async fn html_cache_hit_invalidate_slug_and_clear() {
        let cache = StepSliceCache::with_capacity(64);

        let s1 = cache
            .slice_html_cached(10, "demo", HTML_V1, 1)
            .await
            .unwrap();
        assert_eq!(s1.step_title, "HTML Step v1");

        // Cache hit on same version
        let s1_hit = cache
            .slice_html_cached(10, "demo", HTML_V2, 1)
            .await
            .unwrap();
        assert_eq!(s1_hit.step_title, "HTML Step v1");

        // Invalidate slug -> re-parses HTML_V2 on same version
        cache.invalidate_slug("DEMO").await;
        let s1_refreshed = cache
            .slice_html_cached(10, "demo", HTML_V2, 1)
            .await
            .unwrap();
        assert_eq!(s1_refreshed.step_title, "HTML Step v2");

        // Also cache another slug and clear everything
        cache
            .slice_markdown_cached(10, "other", MD_V1, 1, None, None)
            .await
            .unwrap();
        cache.clear();
        cache.run_pending_tasks().await;
        assert_eq!(cache.entry_count(), 0);
        assert!(cache.get(10, "demo", "html").await.is_none());
        assert!(cache.get(10, "other", "markdown").await.is_none());
    }

    #[tokio::test]
    async fn cached_markdown_supports_distinct_variant_filters_per_caller() {
        let cache = StepSliceCache::new();
        let md = "\
### Build

[OPTION BEGIN [Java] sync=runtime]
Run `mvn package`.
[OPTION END]

[OPTION BEGIN [Node.js] sync=runtime]
Run `npm run build`.
[OPTION END]";

        let mut java_prefs = VariantPreferences::new();
        java_prefs.insert("runtime".into(), "java".into());
        let mut node_prefs = VariantPreferences::new();
        node_prefs.insert("runtime".into(), "nodejs".into());

        let s_java = cache
            .slice_markdown_cached(1, "build-tut", md, 1, Some(&java_prefs), None)
            .await
            .unwrap();
        assert!(s_java.content.contains("mvn package"));
        assert!(!s_java.content.contains("npm run build"));

        // Pass bogus markdown to prove cache hit, with different variant preference!
        let s_node = cache
            .slice_markdown_cached(1, "build-tut", "### Ignored", 1, Some(&node_prefs), None)
            .await
            .unwrap();
        assert!(s_node.content.contains("npm run build"));
        assert!(!s_node.content.contains("mvn package"));
        assert_eq!(s_java.text_length, s_node.text_length);
    }
}

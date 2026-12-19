//! Compact ETag-versioned SAP Naming Center bundle builder for SAGE's local engine.
//!
//! Mirrors `packages/core/naming-queries.js#buildNamingBundle`.

use crate::models::{NamingBundleEntry, NamingBundleResponse, NamingEntry, NamingRule};
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BundleHashInput<'a> {
    rules_count: usize,
    entries_count: usize,
    rules: &'a [NamingRule],
    bundle_entries: &'a [NamingBundleEntry],
}

/// Compute the weak ETag `W/"naming-<first 16 hex chars of sha256>"` for a naming bundle.
///
/// Field names and serialization order match `naming-queries.js#buildNamingBundle`.
pub fn compute_bundle_etag(rules: &[NamingRule], entries: &[NamingBundleEntry]) -> String {
    let input = BundleHashInput {
        rules_count: rules.len(),
        entries_count: entries.len(),
        rules,
        bundle_entries: entries,
    };
    let json = serde_json::to_string(&input).unwrap_or_default();
    let hex = tutorials_shell::sha256_hex(json.as_bytes());
    format!("W/\"naming-{}\"", &hex[..16])
}

/// Build an ETag-versioned [`NamingBundleResponse`].
///
/// When `client_etag == Some(etag.as_str())`, returns `not_modified: true` with empty
/// `rules` and `entries` vectors while preserving `rules_count` and `entries_count`.
pub fn build_naming_bundle(
    rules: Vec<NamingRule>,
    entries: Vec<NamingBundleEntry>,
    generated_at: impl Into<String>,
    client_etag: Option<&str>,
) -> NamingBundleResponse {
    let rules_count = rules.len();
    let entries_count = entries.len();
    let etag = compute_bundle_etag(&rules, &entries);
    let generated_at = generated_at.into();

    if client_etag == Some(etag.as_str()) {
        return NamingBundleResponse {
            etag,
            not_modified: true,
            generated_at,
            rules_count,
            entries_count,
            rules: Vec::new(),
            entries: Vec::new(),
        };
    }

    NamingBundleResponse {
        etag,
        not_modified: false,
        generated_at,
        rules_count,
        entries_count,
        rules,
        entries,
    }
}

/// Convenience wrapper converting full [`NamingEntry`] records into compact
/// [`NamingBundleEntry`] items before calling [`build_naming_bundle`].
pub fn build_naming_bundle_from_entries(
    rules: Vec<NamingRule>,
    entries: &[NamingEntry],
    generated_at: impl Into<String>,
    client_etag: Option<&str>,
) -> NamingBundleResponse {
    let bundle_entries: Vec<NamingBundleEntry> =
        entries.iter().map(NamingBundleEntry::from).collect();
    build_naming_bundle(rules, bundle_entries, generated_at, client_etag)
}

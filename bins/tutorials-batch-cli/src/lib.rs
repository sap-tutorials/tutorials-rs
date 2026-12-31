//! Parallel pure-Rust batch CLI library for `tutorials-ims` (`fetch-tutorials` and `publish-content`).
//!
//! Reuses `tutorials-parser`, `tutorials-renderer`, `tutorials-rules-vr`, and `tutorials-shell`
//! with `rayon` parallelism, deterministic `flate2` (`miniz_oxide`) gzip framing, and lowercase
//! hex SHA-256 hashing.

#![forbid(unsafe_code)]

pub mod hash_gzip;
pub mod parse;

use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;

/// Fatal CLI / I/O errors returned by batch subcommands.
#[derive(Debug, Error)]
pub enum BatchError {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("input directory does not exist or is not a directory: {0}")]
    InvalidInputDir(String),
    #[error("invalid shell HTML ({path}): {message}")]
    InvalidShellHtml { path: String, message: String },
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid compression level {0} (expected 1..=9)")]
    InvalidCompressionLevel(u32),
    #[error("unsafe slug rejected: {0}")]
    UnsafeSlug(String),
}

impl BatchError {
    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.display().to_string(),
            source,
        }
    }
}

/// Normalize a list of CLI `--slugs` filters into a canonical lowercase set.
/// Returns `None` when no non-empty slugs were provided.
#[must_use]
pub fn normalize_slug_filter(slugs: &[String]) -> Option<BTreeSet<String>> {
    let set: BTreeSet<String> = slugs
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if set.is_empty() { None } else { Some(set) }
}

/// Convert a path to a deterministic forward-slash string.
#[must_use]
pub(crate) fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Guard against path traversal when constructing output filenames from slugs.
pub(crate) fn validate_safe_slug(slug: &str) -> Result<(), BatchError> {
    if slug.is_empty()
        || slug.contains('/')
        || slug.contains('\\')
        || slug.contains("..")
        || slug.contains('\0')
    {
        return Err(BatchError::UnsafeSlug(slug.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_slug_filter_splits_trims_and_lowercases() {
        assert_eq!(normalize_slug_filter(&[]), None);
        assert_eq!(normalize_slug_filter(&["  , ".to_owned()]), None);
        let set = normalize_slug_filter(&[" Alpha, BETA ".to_owned(), "gamma".to_owned()]).unwrap();
        let items: Vec<&str> = set.iter().map(String::as_str).collect();
        assert_eq!(items, vec!["alpha", "beta", "gamma"]);
    }

    #[test]
    fn validate_safe_slug_blocks_traversal_and_separators() {
        assert!(validate_safe_slug("cap-node-demo").is_ok());
        assert!(validate_safe_slug("page-sitemap.xml").is_ok());
        assert!(validate_safe_slug("__shell__").is_ok());
        assert!(validate_safe_slug("").is_err());
        assert!(validate_safe_slug("../escape").is_err());
        assert!(validate_safe_slug("a/b").is_err());
        assert!(validate_safe_slug(r"a\b").is_err());
        assert!(validate_safe_slug("bad\0slug").is_err());
    }
}

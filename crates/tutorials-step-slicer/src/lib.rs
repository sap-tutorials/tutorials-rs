//! Pure-Rust tutorial markdown & HTML step slicer, OPTION variant filter, and
//! version-keyed `moka` cache.
//!
//! Replaces `packages/mcp/tutorial-step-slicer.js`, `packages/mcp/option-filter.js`,
//! and Cheerio in the SAP Developers Tutorials MCP server.

pub mod cache;
pub mod html_slicer;
pub mod markdown_slicer;
pub mod option_filter;

/// Errors returned by gzip decompression / UTF-8 decoding helpers.
#[derive(Debug, thiserror::Error)]
pub enum StepSlicerError {
    #[error("failed to decompress gzipped tutorial content: {0}")]
    GzipDecompress(#[from] std::io::Error),
    #[error("decompressed tutorial content is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
}

pub use cache::{DEFAULT_MAX_CAPACITY, DEFAULT_TTL, SliceCacheKey, StepSliceCache};
pub use html_slicer::{
    decode_html_entities, gunzip_utf8, parse_html_steps, slice_html_step, strip_html_to_text,
};
pub use markdown_slicer::{
    ParsedStep, RepoProvenance, StepSlice, absolutize_image_paths, parse_markdown_steps,
    render_directives_as_text, slice_markdown_step, strip_image_directive_comments,
    strip_markdown_to_text,
};
pub use option_filter::{
    VariantPreferences, canonicalize_variant, filter_variants, parse_variants_json,
};

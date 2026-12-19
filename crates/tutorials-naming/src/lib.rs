//! WASM-ready SAP Naming Center markdown auditor, bundle ETag builder, and lexical lookup engine.
//!
//! Pure Rust port of `packages/core/naming-queries.js` from `tutorials-ims` with zero OS,
//! async, network, or filesystem dependencies so it runs natively across `tutorials-sage-rs`,
//! `tutorials-mcp-rs`, and `tutorials-publisher-rs` and compiles cleanly for
//! `wasm32-unknown-unknown` inside the SAGE VS Code extension.

pub mod auditor;
pub mod bundle;
pub mod lookup;
pub mod models;
pub mod ranges;

pub use auditor::{NamingAuditor, audit_markdown_naming};
pub use bundle::{build_naming_bundle, build_naming_bundle_from_entries, compute_bundle_etag};
pub use lookup::lookup_naming_terms;
pub use models::{
    NamingBundleEntry, NamingBundleResponse, NamingDiagnostic, NamingEntry, NamingLookupHit,
    NamingRule, NamingTermMappingItem,
};
pub use ranges::{
    TextOffsetIndex, TextPosition, byte_offset_to_utf16_and_line_col,
    compute_protected_markdown_ranges, is_range_protected,
};

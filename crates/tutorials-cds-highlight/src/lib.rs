//! Pure-Rust, WASM-ready SAP CAP CDS syntax highlighter.
//!
//! Zero OS, async, network, or filesystem dependencies (`#![forbid(unsafe_code)]`)
//! so this crate runs natively in `tutorials-highlight-cds`, `tutorials-renderer`,
//! `tutorials-publisher-rs`, and `tutorials-sage-rs`, AND compiles cleanly to
//! `wasm32-unknown-unknown` inside the SAGE VS Code extension.

#![forbid(unsafe_code)]

pub mod lexer;
pub mod replace;

pub use lexer::highlight_cds;
pub use replace::{ReplaceOutcome, extract_code, replace_cds_blocks};

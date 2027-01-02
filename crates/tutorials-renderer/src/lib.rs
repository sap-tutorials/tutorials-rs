//! Pure-Rust, WASM-ready SAP developer tutorial HTML renderer and SEO/LLM catalog generator.
//!
//! Zero OS, async, network, or filesystem dependencies (`#![forbid(unsafe_code)]`) so this
//! crate runs natively in `tutorials-publisher-rs` and `tutorials-sage-rs`, AND compiles
//! cleanly to `wasm32-unknown-unknown` inside the SAGE VS Code extension.
//!
//! Matches the exact U1 Object Page DOM contract (`<main>` + `<h1>` outside `<main>`,
//! NO `<article>`, `<section id="step-N" class="step" data-step="N" data-step-number="N">`).

#![forbid(unsafe_code)]

pub mod markdown;
pub mod seo_feeds;
pub mod tutorial_page;
pub mod u1_assets;

pub use markdown::{
    escape_html, extract_plain_body_text, find_unrendered_artifacts, render_step_markdown,
};
pub use seo_feeds::{
    LlmsCategoryCount, LlmsIndexInput, LlmsTutorialEntry, SitemapEntry, SitemapKind,
    generate_llms_full_txt, generate_llms_txt, generate_sitemap_xml,
};
pub use tutorial_page::{
    RelatedTutorialCard, RenderedTutorial, RenderedTutorialDoc, TutorialRenderOptions,
    render_rules_vr_script_tag, render_standalone_preview_html, render_tutorial_body,
    render_tutorial_full_doc, safe_script_json,
};
pub use u1_assets::TutorialAssetManifest;

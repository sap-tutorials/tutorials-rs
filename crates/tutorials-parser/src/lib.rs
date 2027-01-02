//! Pure-Rust, WASM-ready SAP tutorial parser, directive expander, branch/option
//! engine, allowlist HTML sanitizer, and 12-rule linter.
//!
//! Zero OS, async, network, or filesystem dependencies (`#![forbid(unsafe_code)]`)
//! so this crate runs identically in `tutorials-publisher-rs`, `tutorials-lint-cli`,
//! `tutorials-sage-rs`, and compiled to `wasm32-unknown-unknown` inside the SAGE
//! VS Code extension.

#![forbid(unsafe_code)]

pub mod branches;
pub mod compose;
pub mod directives;
pub mod frontmatter;
pub mod lint;
pub mod md_grammar;
pub mod models;
pub mod options;
pub mod sanitize;
pub mod steps;
pub mod variables;

pub use branches::{
    BranchExtractResult, BranchGroup, BranchParseError, ConditionAst, ConditionParseError,
    build_branch_specs, extract_branch_groups, parse_condition, validate_condition,
};
pub use compose::{compose_tutorial, render_hugo_frontmatter};
pub use directives::{
    AttrValue, DirectiveKind, DirectiveNode, DirectiveOutputFormat, DirectiveWarning,
    ExpandDirectivesContext, ParsedAttrs, escape_shortcode_param, expand_directives,
    normalize_blockquote_alerts, parse_directives, registered_directive_names, tokenize_attrs,
};
pub use frontmatter::{
    CustomSyncGroup, FrontmatterExtraction, clean_prerequisites, extract_frontmatter,
    extract_intro, resolve_merge_conflicts_ours, sanitize_frontmatter_yaml,
};
pub use lint::{LintFinding, LintSeverity, lint_tutorial_markdown};
pub use md_grammar::{
    FenceHealth, LineClass, LineKind, classify_lines, fence_health, is_non_delimiter_line,
    mask_inline_code, normalize_fence_indent, normalize_line_endings,
};
pub use models::{
    BranchOption, BranchSpecBranch, BranchSpecPoint, BranchSpecs, Channel, ComposeOptions,
    ComposedTutorial, ParserError, SkipSpecPoint, TutorialFrontmatter, TutorialStep,
    TutorialVariable, VariableDefault,
};
pub use options::{
    OS_VALUES, OptionConvertConfig, OptionConvertResult, canonical_for_sync_label, classify_os_tab,
    convert_option_blocks, dedent_block,
};
pub use sanitize::{ALLOWED_IFRAME_HOSTNAMES, strip_dangerous_html};
pub use steps::{
    StepHeadingAttrs, V2StepsResult, parse_step_heading_attrs, parse_v1_steps, parse_v2_steps,
};
pub use variables::{
    PlaceholderDef, detect_auto_placeholders, escape_html, humanise_placeholder_token,
    placeholder_token_to_name, placeholders_to_variables, sentinel_for, validate_variables,
    wrap_placeholders, wrap_tokens,
};

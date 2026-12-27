//! Zero-Hugo U1 Object Page tutorial HTML renderer.
//!
//! Emits the exact U1 Object Page DOM contract (`<main>` + `<h1>` outside `<main>`,
//! NO `<article>`, `<section id="step-N" class="step" data-step="N" data-step-number="N"><h2 class="step-title">...</h2></section>`)
//! compatible with `tutorials-shell::compose_shell`, `tutorials-step-slicer::slice_html_step`,
//! and all Vue 3 tutorial islands.

use std::fmt::Write as _;

use serde::Serialize;
use tutorials_parser::ComposedTutorial;
use tutorials_shell::{PageMeta, ParsedShell, compose_shell, compute_body_hash, sha256_hex};

use crate::markdown::{
    escape_html, extract_plain_body_text, is_safe_link_url, render_inline_markdown,
    render_step_markdown,
};
use crate::u1_assets::{TutorialAssetManifest, U1_OBJECT_PAGE_CSS, U1_OBJECT_PAGE_SCRIPT};

/// Lightweight recommendation card rendered inside the Related Tutorials rail (`next-steps.html`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelatedTutorialCard {
    pub slug: String,
    pub title: String,
    #[serde(default)]
    pub time_minutes: Option<u32>,
}

/// Options controlling tutorial HTML rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TutorialRenderOptions {
    /// Allow raster `data:image/{png,jpeg,jpg,gif,webp};` URLs (for SAGE live preview).
    /// `data:image/svg+xml` is always blocked regardless of this flag.
    pub allow_preview_data_urls: bool,
    /// Include Vue 3 island mount points (validation, code-check, branches, skip,
    /// rating, reset, community threads, progress bar, PiP launcher, related-graph).
    /// Defaults to `true`.
    pub include_vue_mounts: bool,
    /// Optional mission slug context (forwarded to `#tutorial-variables-panel`).
    pub mission_slug: Option<String>,
    /// Render in author preview mode (adds `data-preview="true"` on applicable mounts).
    pub is_preview: bool,
    /// Up to 3 server-rendered Related Tutorials cards (`next-steps.html` / `next-steps-card.html`).
    pub related_tutorials: Vec<RelatedTutorialCard>,
    /// Fingerprinted tutorial-specific CSS & Vue island paths discovered from the live deploy.
    pub assets: TutorialAssetManifest,
}

impl Default for TutorialRenderOptions {
    fn default() -> Self {
        Self {
            allow_preview_data_urls: false,
            include_vue_mounts: true,
            mission_slug: None,
            is_preview: false,
            related_tutorials: Vec::new(),
            assets: TutorialAssetManifest::default(),
        }
    }
}

/// Rendered `<div class="op-page">` tutorial body plus delta hash and plain search text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedTutorial {
    pub body_html: String,
    pub body_hash: String,
    pub body_text: String,
    pub step_count: usize,
}

/// Full HTML document composed with `__shell__`, plus body and full-document SHA-256 hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedTutorialDoc {
    pub full_html: String,
    pub body_html: String,
    pub body_hash: String,
    pub content_hash: String,
    pub body_text: String,
    pub step_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StepDataEntry<'a> {
    number: usize,
    title: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    time_minutes: Option<u32>,
    #[serde(skip_serializing_if = "is_false")]
    optional: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_group: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    branch_point_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_if: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    skip_reason: Option<&'a str>,
    has_validation: bool,
    has_code_check: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// Serialize a value to JSON safe for embedding inside `<script type="application/json">`.
///
/// Escapes every `<` as `\u003c` and `>` as `\u003e` so mixed-case `</ScRiPt>`, `</script >`,
/// `<!--`, and `<script>` sequences can never break out of an HTML raw-text `<script>` element,
/// while `JSON.parse(el.textContent)` recovers the exact original value 100% losslessly.
#[must_use]
pub fn safe_script_json<T: Serialize>(value: &T) -> String {
    let raw = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
    raw.replace('<', "\\u003c").replace('>', "\\u003e")
}

/// Serialize raw `rules.vr` into a `<script id="rules-vr-source" type="application/json">`
/// element matching Hugo's `baseof.html` (`jsonify`) and `Validation.vue` (`JSON.parse(el.textContent)`).
#[must_use]
pub fn render_rules_vr_script_tag(rules_vr: &str) -> String {
    let safe_json = safe_script_json(&rules_vr);
    format!(r#"<script id="rules-vr-source" type="application/json">{safe_json}</script>"#)
}

/// Minimal percent-encoding for a query-parameter value (e.g. `?level=...`).
fn encode_query_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

fn build_page_meta(composed: &ComposedTutorial) -> PageMeta {
    PageMeta {
        kind: "tutorial".to_string(),
        slug: composed.slug.clone(),
        title: composed.frontmatter.title.clone(),
        description: if composed.frontmatter.description.is_empty() {
            None
        } else {
            Some(composed.frontmatter.description.clone())
        },
        canonical_url: None,
        sm_tech_ids: Vec::new(),
    }
}

/// Render a [`ComposedTutorial`] into the pixel-identical U1 Object Page HTML matching
/// `hugo/layouts/tutorials/u1-object-page.html` and `hugo/layouts/shortcodes/tutorial-step.html`.
#[must_use]
pub fn render_tutorial_body(
    composed: &ComposedTutorial,
    opts: &TutorialRenderOptions,
) -> RenderedTutorial {
    let fm = &composed.frontmatter;
    let slug_esc = escape_html(&composed.slug);
    let title_esc = escape_html(&fm.title);
    let step_count = composed.steps.len();
    let has_prereqs = composed
        .prerequisites
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty());
    let has_os_options = composed
        .steps
        .iter()
        .any(|s| s.content.contains("os-options") || s.content.contains("data-os="));
    let has_sync_groups = composed
        .steps
        .iter()
        .any(|s| s.content.contains("data-sync-key"));

    let mut html = String::with_capacity(16_384);

    // ── Outer .site-main wrapper (matches hugo/layouts/_default/baseof.html) ──
    // Required because `body` is `display: flex; flex-direction: column` — without
    // `.site-main`, direct children with `margin: 0 auto` (such as `.tutorial-breadcrumbs`)
    // shrink-wrap and center horizontally instead of spanning full width.
    html.push_str(r#"<div class="site-main">"#);

    // ── Breadcrumbs (hugo/layouts/partials/breadcrumbs.html) ──
    let _ = write!(
        html,
        r#"<nav class="tutorial-breadcrumbs" aria-label="Breadcrumb"><ul class="fd-breadcrumb"><li class="fd-breadcrumb__item"><a class="fd-breadcrumb__link" href="/tutorial-navigator/">Tutorial Navigator</a></li><li class="fd-breadcrumb__separator" aria-hidden="true"></li><li class="fd-breadcrumb__item fd-breadcrumb__item--current"><button type="button" id="nav-dropdown-toggle" class="breadcrumb-dropdown-toggle" aria-expanded="false" aria-haspopup="true">{title_esc} <span class="breadcrumb-chevron">▾</span></button></li></ul><div id="nav-dropdown-mount" data-slug="{slug_esc}" class="nav-dropdown-container"></div></nav>"#
    );

    // ── Scoped U1 Object Page CSS (hugo/layouts/tutorials/u1-object-page.html) ──
    html.push_str("<style>");
    html.push_str(U1_OBJECT_PAGE_CSS);
    html.push_str("</style>");

    // ── Outer wrapper & U1 Object Page Header (<h1> sits outside <main>) ──
    let _ = write!(html, r#"<div class="op-page" data-slug="{slug_esc}">"#);
    html.push_str(r#"<div class="op-header">"#);
    html.push_str(r#"<div class="op-header__titlerow">"#);
    let _ = write!(
        html,
        r#"<h1 class="op-header__title tutorial-hero-title">{title_esc}</h1>"#
    );
    html.push_str(
        r#"<button type="button" class="tutorial-print-btn" data-action="print-tutorial" aria-label="Print this tutorial" title="Print / Save as PDF"><svg class="tutorial-print-icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><path d="M4 1h8v3h1.5A1.5 1.5 0 0 1 15 5.5V11h-3v4H4v-4H1V5.5A1.5 1.5 0 0 1 2.5 4H4V1zm1 3h6V2H5v2zm0 7v3h6v-3H5zm7.5-4.5a.75.75 0 1 0 0-1.5.75.75 0 0 0 0 1.5z" fill="currentColor"/></svg><span>Print</span></button>"#,
    );
    html.push_str("</div>");

    if !fm.description.trim().is_empty() {
        let _ = write!(
            html,
            r#"<p class="op-header__description">{}</p>"#,
            escape_html(fm.description.trim())
        );
    }

    // Header chips: level, time, primaryTag/tags, progress ring, remaining time
    html.push_str(r#"<div class="op-header__chips">"#);
    if !fm.level.trim().is_empty() {
        let lvl = fm.level.trim();
        let mut chars = lvl.chars();
        let lvl_display = match chars.next() {
            Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
            None => String::new(),
        };
        let lvl_esc = escape_html(&lvl_display);
        let lvl_q = encode_query_component(&lvl.to_ascii_lowercase());
        let _ = write!(
            html,
            r#"<a class="op-chip op-chip--link" href="/tutorial-navigator/?level={lvl_q}" aria-label="Filter tutorials by experience: {lvl_esc}"><span class="op-chip__icon">🎓</span>{lvl_esc}</a>"#
        );
    }
    if let Some(minutes) = fm.time
        && minutes > 0
    {
        let _ = write!(
            html,
            r#"<span class="op-chip"><span class="op-chip__icon">⏱</span>{minutes} min</span>"#
        );
    }
    if let Some(ref ptag) = fm.primary_tag
        && !ptag.trim().is_empty()
    {
        let label = ptag
            .split('>')
            .next_back()
            .unwrap_or(ptag)
            .replace('-', " ");
        let ptag_esc = escape_html(&label);
        let ptag_q = encode_query_component(ptag.trim());
        let _ = write!(
            html,
            r#"<a class="op-chip op-chip--tag op-chip--link" href="/tutorial-navigator/?tag={ptag_q}" aria-label="Filter tutorials by {ptag_esc}">{ptag_esc}</a>"#
        );
    }
    if step_count > 0 {
        let _ = write!(
            html,
            r#"<span class="op-progress" id="op-progress" data-step-count="{step_count}"><span class="op-progress__ring" id="op-progress-ring" style="--pct: 0"><span class="op-progress__label" id="op-progress-label">0/{step_count}</span></span></span><span id="remaining-time" class="op-chip op-chip--remaining-time" hidden></span>"#
        );
    }
    html.push_str("</div>");

    // Anchor bar
    html.push_str(r#"<div class="op-anchor">"#);
    html.push_str(
        r#"<ui5-tabcontainer id="op-anchor" content-background-design="Transparent" header-background-design="Transparent" no-auto-selection>"#,
    );
    html.push_str(r#"<ui5-tab data-section="overview" text="Overview" selected></ui5-tab>"#);
    if has_prereqs {
        html.push_str(r#"<ui5-tab data-section="prerequisites" text="Prerequisites"></ui5-tab>"#);
    }
    if step_count > 0 {
        html.push_str(r#"<ui5-tab data-section="steps" text="Steps"></ui5-tab>"#);
    }
    html.push_str(r#"<ui5-tab data-section="resources" text="Resources"></ui5-tab>"#);
    html.push_str(
        r#"<ui5-tab data-section="discussion" text="Feedback, Issues &amp; Q&amp;A"></ui5-tab>"#,
    );
    html.push_str("</ui5-tabcontainer></div>");
    html.push_str("</div>"); // .op-header

    // ── Body & <main class="tutorial-main op-twocol"> (NO <article>) ──
    html.push_str(r#"<div class="op-body"><main class="tutorial-main op-twocol">"#);

    // Left column
    html.push_str("<div>");

    // Overview section
    html.push_str(r#"<section id="op-overview" class="op-section" data-op-section>"#);
    html.push_str(r#"<h2 class="op-section__heading">Overview</h2>"#);
    if opts.include_vue_mounts {
        let _ = write!(
            html,
            r#"<div class="tutorial-reset-mount" data-slug="{slug_esc}"></div>"#
        );
    }
    // Metadata strip (hugo/layouts/partials/tutorial-meta.html)
    html.push_str(r#"<div class="tutorial-meta">"#);
    if !fm.level.trim().is_empty() {
        let lvl = fm.level.trim();
        let mut chars = lvl.chars();
        let lvl_display = match chars.next() {
            Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
            None => String::new(),
        };
        let _ = write!(
            html,
            r#"<span class="meta-item"><span class="meta-icon">&#127891;</span><span class="meta-level">{}</span></span>"#,
            escape_html(&lvl_display)
        );
    }
    if let Some(minutes) = fm.time
        && minutes > 0
    {
        let _ = write!(
            html,
            r#"<span class="meta-item"><span class="meta-icon">&#9201;</span><span>{minutes} min.</span></span>"#
        );
    }
    if !fm.tags.is_empty() {
        html.push_str(r#"<span class="meta-tags"><svg class="meta-icon-svg" viewBox="0 0 16 16" width="14" height="14"><path d="M2 2h5.5l6.5 6.5-5.5 5.5L2 7.5V2zm3 1.5a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z" fill="currentColor" opacity="0.6"/></svg>"#);
        for tag in &fm.tags {
            let trimmed = tag.trim();
            if trimmed.is_empty() || trimmed == "tutorial>license" {
                continue;
            }
            let raw_label = trimmed.split('>').next_back().unwrap_or(trimmed);
            let label: String = raw_label
                .split('-')
                .map(|w| {
                    let mut c = w.chars();
                    match c.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), c.as_str()),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            let label_esc = escape_html(&label);
            let tag_q = encode_query_component(trimmed);
            let _ = write!(
                html,
                r#"<a class="tutorial-tag tutorial-tag--link" href="/tutorial-navigator/?tag={tag_q}" aria-label="Filter tutorials by {label_esc}">{label_esc}</a>"#
            );
        }
        html.push_str("</span>");
    }
    html.push_str("</div>");
    if !composed.you_will_learn.is_empty() {
        html.push_str(r#"<div class="you-will-learn"><h3>You will learn</h3><ul>"#);
        for item in &composed.you_will_learn {
            let rendered_item = render_inline_markdown(item, opts.allow_preview_data_urls);
            let _ = write!(
                html,
                r#"<li><span class="check-icon">✔</span><span class="check-text">{rendered_item}</span></li>"#
            );
        }
        html.push_str("</ul></div>");
    }
    if !fm.tested_with.is_empty() {
        html.push_str(
            r#"<div class="tut-tested-with"><details><summary>Tested with</summary><ul>"#,
        );
        for (pkg, ver) in &fm.tested_with {
            let _ = write!(
                html,
                r#"<li><span class="pkg">{}</span> <span class="ver">{}</span></li>"#,
                escape_html(pkg),
                escape_html(ver)
            );
        }
        html.push_str("</ul></details></div>");
    }
    // Author line (hugo/layouts/partials/tutorial-author.html)
    if let Some(author_name) = fm
        .author_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "Unknown")
    {
        let author_esc = escape_html(author_name);
        let initial = author_name
            .chars()
            .next()
            .map(|c| c.to_uppercase().to_string())
            .unwrap_or_else(|| "S".to_owned());
        let github_login = fm
            .author_profile
            .as_deref()
            .and_then(|u| u.trim().trim_end_matches('/').rsplit('/').next())
            .filter(|s| !s.is_empty() && !s.contains(':'));
        html.push_str(r#"<div class="tutorial-author-line"><div class="author-line-section">"#);
        if let Some(login) = github_login {
            let login_esc = escape_html(login);
            let _ = write!(
                html,
                r#"<a href="https://github.com/{login_esc}" class="author-line-avatar-link" target="_blank" rel="noopener" aria-label="{author_esc} on GitHub"><img src="https://github.com/{login_esc}.png?size=32" srcset="https://github.com/{login_esc}.png?size=32 1x, https://github.com/{login_esc}.png?size=64 2x" width="32" height="32" alt="{author_esc}" class="author-line-avatar" onerror="this.classList.add('tutorial-hidden');this.nextElementSibling.classList.remove('tutorial-hidden')" /><span class="author-line-avatar author-line-avatar-placeholder tutorial-hidden">{initial}</span></a>"#
            );
        } else {
            let _ = write!(
                html,
                r#"<span class="author-line-avatar author-line-avatar-placeholder">{initial}</span>"#
            );
        }
        let _ = write!(
            html,
            r#"<span class="author-line-name">{author_esc}</span></div></div>"#
        );
    }
    html.push_str("</section>");

    // Optional Prerequisites section
    if let Some(prereqs) = composed
        .prerequisites
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        let rendered_prereqs = render_step_markdown(prereqs, opts.allow_preview_data_urls);
        html.push_str(r#"<section id="op-prerequisites" class="op-section" data-op-section>"#);
        html.push_str(r#"<h2 class="op-section__heading">Prerequisites</h2>"#);
        let _ = write!(
            html,
            r#"<div class="tutorial-prerequisites"><div class="tutorial-prerequisites__body">{rendered_prereqs}</div></div>"#
        );
        html.push_str("</section>");
    }

    // Steps section
    html.push_str(r#"<section id="op-steps" class="op-section" data-op-section>"#);
    if !fm.variables.is_empty() {
        let mission_attr = opts
            .mission_slug
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|m| format!(r#" data-mission-slug="{}""#, escape_html(m)))
            .unwrap_or_default();
        let _ = write!(
            html,
            r#"<div id="tutorial-variables-panel" data-slug="{slug_esc}"{mission_attr}></div>"#
        );
    }
    if step_count > 0 {
        html.push_str(r#"<h2 class="op-section__heading">Steps</h2>"#);
    }
    if has_os_options {
        html.push_str(r#"<div class="os-picker" data-os-picker><span class="os-picker__label" id="os-picker-label">Platform:</span><ui5-segmented-button accessible-name="Platform"><ui5-segmented-button-item data-os="Windows">Windows</ui5-segmented-button-item><ui5-segmented-button-item data-os="macOS">macOS</ui5-segmented-button-item><ui5-segmented-button-item data-os="Linux">Linux</ui5-segmented-button-item><ui5-segmented-button-item data-os="BAS">BAS</ui5-segmented-button-item></ui5-segmented-button></div>"#);
    }
    if step_count >= 3 {
        html.push_str(
            r#"<div class="op-wizard-wrap"><ui5-wizard id="op-step-wizard" accessible-name="Steps">"#,
        );
        for step in &composed.steps {
            let n = step.number;
            let sel = if n == 1 { " selected" } else { "" };
            let _ = write!(
                html,
                r#"<ui5-wizard-step data-step-target="step-{n}" title-text="Step {n}" subtitle-text="{}"{sel}></ui5-wizard-step>"#,
                escape_html(&step.title)
            );
        }
        html.push_str("</ui5-wizard></div>");
    }
    if step_count > 0 {
        if opts.include_vue_mounts && !opts.is_preview {
            let pip_src = escape_html(&opts.assets.island_src("tutorial-pip"));
            let _ = write!(
                html,
                r#"<div id="progress-bar" data-step-count="{step_count}" data-slug="{slug_esc}"></div><div id="tutorial-pip-launcher" data-slug="{slug_esc}" data-active-step="1" data-pip-src="{pip_src}"></div>"#
            );
        }
        html.push_str(r#"<div class="step-controls"><button type="button" onclick="expandAllSteps()">Open all</button><button type="button" onclick="collapseAllSteps()">Close all</button></div>"#);
    }

    html.push_str(r#"<div class="tutorial-steps">"#);
    if !composed.intro.trim().is_empty() {
        let rendered_intro = render_step_markdown(&composed.intro, opts.allow_preview_data_urls);
        let _ = write!(
            html,
            r#"<div class="tutorial-intro">{rendered_intro}</div>"#
        );
    }

    let mut step_data: Vec<StepDataEntry<'_>> = Vec::with_capacity(step_count);
    for step in &composed.steps {
        let n = step.number;
        let is_first = n == 1;
        let opt_attr = if step.optional {
            r#" data-optional="true""#
        } else {
            ""
        };
        let time_seconds = step
            .time_minutes
            .filter(|&m| m > 0)
            .map(|m| u64::from(m) * 60);
        let time_attr = time_seconds
            .map(|s| format!(r#" data-time-seconds="{s}""#))
            .unwrap_or_default();
        let step_title_esc = escape_html(&step.title);
        let toggle_icon = if is_first { "—" } else { "+" };
        let body_hidden = if is_first { "" } else { " hidden" };

        // Exact hugo/layouts/shortcodes/tutorial-step.html accordion DOM
        let _ = write!(
            html,
            r#"<div id="step-{n}" class="tutorial-step" data-step="{n}"{opt_attr}{time_attr}><div class="step-header" data-action="toggle-step"><span class="step-check-circle"></span><div class="step-header-text"><span class="step-label">Step {n}</span> <span class="step-title-text">{step_title_esc}</span>"#
        );
        if let Some(mins) = step.time_minutes.filter(|&m| m > 0) {
            let _ = write!(
                html,
                r#"<span class="step-time-chip" aria-label="Approximately {mins} minutes">⏱ {mins} min</span>"#
            );
        }
        if step.optional {
            html.push_str(r#"<span class="step-optional-badge">Optional</span>"#);
        }
        let _ = write!(
            html,
            r#"</div><span class="step-toggle-icon">{toggle_icon}</span></div><div class="step-body"{body_hidden}><hr class="step-divider" />"#
        );

        let step_html = render_step_markdown(&step.content, opts.allow_preview_data_urls);
        let _ = write!(html, r#"<div class="step-content">{step_html}</div>"#);

        let has_validation = composed
            .rules_vr
            .as_ref()
            .is_some_and(|rv| rv.validations.iter().any(|v| v.step_number == n as i32));
        let code_check = composed
            .rules_vr
            .as_ref()
            .and_then(|rv| rv.code_checks.iter().find(|cc| cc.step_number == n as i32));

        if opts.include_vue_mounts {
            let preview_attr = if opts.is_preview {
                r#" data-preview="true" data-rules-block-id="rules-vr-source""#
            } else {
                ""
            };
            let _ = write!(
                html,
                r#"<div class="step-validation-mount" data-step="{n}"{preview_attr}></div>"#
            );

            if let Some(cc) = code_check {
                let lang_esc = escape_html(cc.language.as_deref().unwrap_or(""));
                let goal_esc = escape_html(&cc.goal);
                let has_ref = if cc.reference_solution.is_some() {
                    "true"
                } else {
                    "false"
                };
                let allow_upload = if cc.allow_upload || !cc.files.is_empty() {
                    "true"
                } else {
                    "false"
                };
                let cc_preview = if opts.is_preview {
                    r#" data-preview="true""#
                } else {
                    ""
                };
                let _ = write!(
                    html,
                    r#"<div class="step-codecheck-mount" data-slug="{slug_esc}" data-step="{n}" data-goal="{goal_esc}" data-language="{lang_esc}" data-has-reference="{has_ref}" data-allow-file-upload="{allow_upload}"{cc_preview}></div>"#
                );
            }

            if let Some(ref bp_id) = step.branch_point_id {
                let _ = write!(
                    html,
                    r#"<div class="tutorial-branch-mount" data-branch-point-id="{}" data-step="{n}"></div>"#,
                    escape_html(bp_id)
                );
            }

            if step.skip_if.is_some() {
                let _ = write!(
                    html,
                    r#"<div class="tutorial-skip-mount" data-step="{n}"></div>"#
                );
            }
        }

        let _ = write!(
            html,
            r#"<div class="step-actions"><button class="fd-button fd-button--emphasized" data-action="mark-done" data-step="{n}">Done</button>"#
        );
        if step.optional {
            let _ = write!(
                html,
                r#"<button class="fd-button" data-action="skip-step" data-step="{n}">Skip</button>"#
            );
        }
        html.push_str("</div></div></div>"); // .step-actions, .step-body, .tutorial-step

        step_data.push(StepDataEntry {
            number: n,
            title: &step.title,
            time_minutes: step.time_minutes,
            optional: step.optional,
            branch_group: step.branch_group.as_deref(),
            branch_point_id: step.branch_point_id.as_deref(),
            skip_if: step.skip_if.as_deref(),
            skip_label: step.skip_label.as_deref(),
            skip_reason: step.skip_reason.as_deref(),
            has_validation,
            has_code_check: code_check.is_some(),
        });
    }

    html.push_str("</div>"); // .tutorial-steps
    html.push_str("</section>"); // #op-steps

    // Resources section (includes Next Steps / Related Tutorials rail per u1-object-page.html)
    html.push_str(r#"<section id="op-resources" class="op-section" data-op-section>"#);
    html.push_str(r#"<h2 class="op-section__heading">Resources</h2>"#);
    if !opts.is_preview {
        html.push_str(r#"<div class="next-steps"><h3 class="next-steps-heading">Next Steps</h3>"#);
        let _ = write!(
            html,
            r#"<div class="next-steps-rail" data-recommend-slug="{slug_esc}"><h4 class="next-steps-rail-heading">Related Tutorials</h4><div class="next-steps-grid" data-recommend-target>"#
        );
        for rec in opts.related_tutorials.iter().take(3) {
            let rec_slug = escape_html(&rec.slug);
            let rec_title = escape_html(&rec.title);
            let _ = write!(
                html,
                r#"<a href="/tutorials/{rec_slug}" class="next-steps-rail-card" data-recommend-card><span class="next-steps-label">TUTORIAL</span><span class="next-steps-title" data-recommend-title>{rec_title}</span>"#
            );
            if let Some(mins) = rec.time_minutes
                && mins > 0
            {
                let _ = write!(
                    html,
                    r#"<span class="next-steps-meta" data-recommend-meta><span class="next-steps-time-icon">&#9201;</span> {mins} min.</span>"#
                );
            }
            html.push_str("</a>");
        }
        html.push_str(r#"</div><template data-recommend-template><a href="/tutorials/__placeholder__" class="next-steps-rail-card" data-recommend-card><span class="next-steps-label">TUTORIAL</span><span class="next-steps-title" data-recommend-title>__placeholder__</span></a></template></div></div>"#);
    }
    html.push_str("</section>");

    // Discussion section (matches u1-object-page.html lines 487-532)
    html.push_str(r#"<section id="op-discussion" class="op-section" data-op-section>"#);
    html.push_str(r#"<h2 class="op-section__heading">Feedback, Issues &amp; Q&amp;A</h2>"#);
    html.push_str(r#"<p class="op-discussion__hint">Choose the right channel so your feedback, bug report, or question reaches the right place:</p>"#);
    if opts.include_vue_mounts && !opts.is_preview {
        let _ = write!(
            html,
            r#"<div id="tutorial-rating-mount" data-slug="{slug_esc}"></div>"#
        );
    }
    let _ = write!(
        html,
        r#"<div class="op-feedback-channels" data-testid="feedback-channels"><div class="op-feedback-card"><div><h3 class="op-feedback-card__title">1. Rate this tutorial</h3><p class="op-feedback-card__desc">Share how well this tutorial worked for your use case. <strong>Your identity stays hidden</strong> — signed-in learners can opt in to receive a blind email reply from the author.</p></div><div class="op-feedback-card__actions"><ui5-button design="Default" icon="discussion-2" onclick="openTutorialFeedbackPopup('{slug_esc}')">Submit detailed feedback</ui5-button></div></div><div class="op-feedback-card"><div><h3 class="op-feedback-card__title">2. Report a content issue</h3><p class="op-feedback-card__desc">Found a broken step, outdated screenshot, or typo? Open a pre-filled GitHub issue with this tutorial and step attached.</p></div><div class="op-feedback-card__actions"><ui5-button design="Default" icon="write-new-document" onclick="openTutorialGithubIssue('{slug_esc}')">Report issue on GitHub</ui5-button></div></div><div class="op-feedback-card"><div><h3 class="op-feedback-card__title">3. Ask a question</h3><p class="op-feedback-card__desc">Stuck on a step or troubleshooting an error? Search discussions or ask a question in SAP Community for a 2-way conversation.</p></div><div class="op-feedback-card__actions"><ui5-button design="Default" icon="post" onclick="openTutorialCommunitySearch('{slug_esc}')">Discuss in Community</ui5-button><ui5-button design="Transparent" icon="question-mark" onclick="openTutorialCommunityAsk()">Ask a question</ui5-button></div></div></div>"#
    );
    if opts.include_vue_mounts && !opts.is_preview {
        let thread_attr = fm
            .community_thread_url
            .as_deref()
            .filter(|u| is_safe_link_url(u))
            .map(|u| format!(r#" data-canonical-url="{}""#, escape_html(u)))
            .unwrap_or_default();
        let _ = write!(
            html,
            r#"<div id="tutorial-community-threads-mount" data-kind="tutorial" data-slug="{slug_esc}"{thread_attr}></div>"#
        );
    }
    html.push_str("</section>");

    if opts.include_vue_mounts && !opts.is_preview {
        html.push_str(r#"<div data-vue-island="related-graph" class="kg-sidebar-mobile"></div><div data-vue-island="learning-path" data-goal-type="tutorial"></div>"#);
    }

    html.push_str("</div>"); // left column

    // Right column (<aside class="tutorial-right-col">, matches tutorial-sidebar.html)
    html.push_str(r#"<aside class="tutorial-right-col"><aside class="tutorial-sidebar"><nav class="step-toc" aria-label="Steps"><h4>Steps</h4><ul class="step-toc-list">"#);
    for step in &composed.steps {
        let n = step.number;
        let _ = write!(
            html,
            r##"<li class="step-toc-item" data-toc-step="{n}"><a href="#step-{n}"><span class="step-toc-circle">{n}</span><span class="step-toc-text"><span class="step-toc-label">Step {n}:</span> {}</span></a></li>"##,
            escape_html(&step.title)
        );
    }
    html.push_str(r##"</ul><a href="#top" class="step-toc-back" onclick="window.scrollTo({top:0,behavior:'smooth'});return false">Back to Top</a></nav></aside>"##);
    if opts.include_vue_mounts && !opts.is_preview {
        let _ = write!(
            html,
            r#"<div class="kg-sidebar-desktop" data-vue-island="related-graph" data-slug="{slug_esc}"></div>"#
        );
    }
    html.push_str("</aside>"); // .tutorial-right-col

    html.push_str("</main>");
    if opts.include_vue_mounts && !opts.is_preview {
        html.push_str(r#"<div id="kg-expanded-root"></div>"#);
    }
    html.push_str("</div></div>"); // .op-body, .op-page

    // Mobile FAB & bottom-sheet navigator (U18)
    html.push_str(
        r#"<ui5-button id="op-mobile-fab" design="Emphasized" icon="menu2">Steps</ui5-button>"#,
    );
    if step_count > 0 {
        let _ = write!(
            html,
            r#"<ui5-dialog id="op-mobile-sheet" accessible-name="Tutorial step navigator"><div slot="header" class="op-sheet__header"><span id="op-sheet-title">Step <span id="op-sheet-current">1</span> of <span id="op-sheet-total">{step_count}</span></span><ui5-button id="op-sheet-close" design="Transparent" icon="decline" accessible-name="Close step list"></ui5-button></div><ui5-busy-indicator id="op-mobile-busy" delay="0"><ui5-list id="op-mobile-step-list" mode="None">"#
        );
        for step in &composed.steps {
            let n = step.number;
            let _ = write!(
                html,
                r#"<ui5-li data-step-number="{n}" data-step-target="step-{n}" type="Active" icon="">{n}. {}</ui5-li>"#,
                escape_html(&step.title)
            );
        }
        html.push_str(r#"</ui5-list></ui5-busy-indicator><div slot="footer" class="op-sheet__footer"><ui5-button id="op-sheet-prev" design="Transparent">Previous</ui5-button>"#);
        if !opts.is_preview {
            html.push_str(
                r#"<ui5-button id="op-sheet-mark" design="Emphasized">Mark Done</ui5-button>"#,
            );
        }
        html.push_str(
            r#"<ui5-button id="op-sheet-next" design="Default">Next</ui5-button></div></ui5-dialog>"#,
        );
    }

    // Embedded step & variable metadata JSON
    let tutorial_data_json = safe_script_json(&step_data);
    let _ = write!(
        html,
        r#"<script id="tutorial-data" type="application/json">{tutorial_data_json}</script>"#
    );
    if !fm.variables.is_empty() {
        let vars_json = safe_script_json(&fm.variables);
        let _ = write!(
            html,
            r#"<script id="tutorial-variables" type="application/json">{vars_json}</script>"#
        );
    }

    // Tutorial-specific CSS, runtime scripts, fingerprinted Vue islands, and inline U1 wiring
    if let Some(ref rm_css) = opts.assets.rich_media_css {
        let _ = write!(
            html,
            r#"<link rel="stylesheet" href="{}">"#,
            escape_html(rm_css)
        );
    }
    if !opts.is_preview {
        html.push_str(r#"<script src="/js/tutorial.js" defer></script><script src="/js/task-lists.js" defer></script>"#);
        if has_os_options {
            html.push_str(r#"<script src="/js/os-toggle.js" defer></script>"#);
        }
        if has_sync_groups {
            html.push_str(r#"<script src="/js/sync-groups.js" defer></script>"#);
        }
        html.push_str(r#"<script src="/js/kbd-os.js" defer></script>"#);
    }
    html.push_str(r#"<script src="/js/hotspots.js" defer></script><script src="/js/compare.js" defer></script><script src="/js/cast.js" defer></script><script src="/js/code-walkthrough.js" defer></script>"#);

    if opts.include_vue_mounts {
        let nav_dd = escape_html(&opts.assets.island_src("nav-dropdown"));
        let validation = escape_html(&opts.assets.island_src("validation"));
        let _ = write!(html, r#"<script type="module" src="{nav_dd}"></script>"#);
        if !opts.is_preview {
            let pip_l = escape_html(&opts.assets.island_src("tutorial-pip-launcher"));
            let rating = escape_html(&opts.assets.island_src("tutorial-rating"));
            let code_chk = escape_html(&opts.assets.island_src("code-check"));
            let branches = escape_html(&opts.assets.island_src("tutorial-branches"));
            let rel_g = escape_html(&opts.assets.island_src("related-graph"));
            let l_path = escape_html(&opts.assets.island_src("learning-path"));
            let _ = write!(
                html,
                r#"<script type="module" src="{pip_l}"></script><script type="module" src="{rating}" defer></script><script type="module" src="{code_chk}" defer></script><script type="module" src="{branches}" defer></script><script type="module" src="{rel_g}" defer></script><script type="module" src="{l_path}" defer></script>"#
            );
        }
        if !fm.variables.is_empty() {
            let vars_js = escape_html(&opts.assets.island_src("tutorial-variables"));
            let _ = write!(
                html,
                r#"<script type="module" src="{vars_js}" defer></script>"#
            );
        }
        let _ = write!(
            html,
            r#"<script type="module" src="{validation}" defer></script>"#
        );
    }

    if opts.include_vue_mounts {
        html.push_str(r#"<script type="module">"#);
        html.push_str(U1_OBJECT_PAGE_SCRIPT);
        html.push_str("</script>");
    }

    html.push_str("</div>"); // .site-main

    let meta = build_page_meta(composed);
    let body_hash = compute_body_hash(&html, &meta);
    let body_text = extract_plain_body_text(&html);

    RenderedTutorial {
        body_html: html,
        body_hash,
        body_text,
        step_count,
    }
}

/// Build the HowTo JSON-LD script payload matching Hugo's `head-jsonld.html`.
fn build_howto_json_ld(composed: &ComposedTutorial) -> String {
    let url = format!("https://developers.sap.com/tutorials/{}/", composed.slug);
    let steps: Vec<serde_json::Value> = composed
        .steps
        .iter()
        .map(|s| {
            serde_json::json!({
                "@type": "HowToStep",
                "position": s.number,
                "name": s.title,
                "url": format!("{url}#step-{}", s.number),
            })
        })
        .collect();
    let mut obj = serde_json::json!({
        "@context": "https://schema.org",
        "@type": "HowTo",
        "name": composed.frontmatter.title,
        "description": composed.frontmatter.description,
        "url": url,
        "step": steps,
    });
    if let Some(mins) = composed.frontmatter.time
        && mins > 0
    {
        obj["totalTime"] = serde_json::Value::String(format!("PT{mins}M"));
    }
    serde_json::to_string(&obj)
        .unwrap_or_else(|_| "{}".to_owned())
        .replace('<', "\\u003c")
}

/// Patch tutorial-specific `<head>` SEO tags (`| SAP Developer Center` title suffix,
/// `og:type=article`, `<meta name="author">`, and `HowTo` + `BreadcrumbList` JSON-LD)
/// onto a composed `__shell__` HTML document so zero-Hugo tutorials match Hugo's
/// `head-meta.html` & `head-jsonld.html` smoke contracts.
fn enrich_tutorial_head(mut html: String, composed: &ComposedTutorial, meta: &PageMeta) -> String {
    let title_esc = tutorials_shell::escape_attr(&composed.frontmatter.title);
    let plain_title_tag = format!("<title>{title_esc}</title>");
    let branded_title_tag = format!("<title>{title_esc} | SAP Developer Center</title>");
    if html.contains(&plain_title_tag) {
        html = html.replacen(&plain_title_tag, &branded_title_tag, 1);
    }

    // Upgrade og:type from website -> article (or inject before </head>).
    let mut has_og_article = false;
    for pat in [
        r#"<meta property="og:type" content="website">"#,
        r#"<meta property=og:type content=website>"#,
        r#"<meta property="og:type" content="website"/>"#,
        r#"<meta property='og:type' content='website'>"#,
    ] {
        if html.contains(pat) {
            html = html.replacen(pat, r#"<meta property="og:type" content="article">"#, 1);
            has_og_article = true;
            break;
        }
    }

    let mut head_extra = String::new();
    if !has_og_article && !html.contains(r#"og:type" content="article""#) {
        head_extra.push_str(r#"<meta property="og:type" content="article">"#);
    }

    let author_raw = composed
        .frontmatter
        .author_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SAP Developers");
    let author_esc = tutorials_shell::escape_attr(author_raw);
    let _ = write!(head_extra, r#"<meta name="author" content="{author_esc}">"#);

    let howto_ld = build_howto_json_ld(composed);
    let _ = write!(
        head_extra,
        r#"<script type="application/ld+json">{howto_ld}</script>"#
    );

    if !html.contains(r#""@type":"BreadcrumbList""#)
        && let Some(bc) = tutorials_shell::build_breadcrumb_json_ld(
            meta,
            tutorials_shell::canonical_url_for(meta).as_deref(),
        )
    {
        let _ = write!(
            head_extra,
            r#"<script type="application/ld+json">{bc}</script>"#
        );
    }

    if let Some(pos) = html.find("</head>") {
        html.insert_str(pos, &head_extra);
    }
    html
}

/// Render a [`ComposedTutorial`] and splice it into a pre-parsed `__shell__` chrome document.
#[must_use]
pub fn render_tutorial_full_doc(
    composed: &ComposedTutorial,
    shell: &ParsedShell,
    opts: &TutorialRenderOptions,
) -> RenderedTutorialDoc {
    let rendered = render_tutorial_body(composed, opts);
    let meta = build_page_meta(composed);
    let full_html = enrich_tutorial_head(
        compose_shell(shell, &rendered.body_html, &meta),
        composed,
        &meta,
    );
    let content_hash = sha256_hex(full_html.as_bytes());

    RenderedTutorialDoc {
        full_html,
        body_html: rendered.body_html,
        body_hash: rendered.body_hash,
        content_hash,
        body_text: rendered.body_text,
        step_count: rendered.step_count,
    }
}

/// Render a self-contained HTML5 document for standalone SAGE/QA preview without `__shell__`.
#[must_use]
pub fn render_standalone_preview_html(
    composed: &ComposedTutorial,
    opts: &TutorialRenderOptions,
) -> String {
    let rendered = render_tutorial_body(composed, opts);
    let slug_esc = escape_html(&composed.slug);
    let title_esc = escape_html(&composed.frontmatter.title);
    let desc_esc = escape_html(&composed.frontmatter.description);
    let preview_attr = if opts.is_preview {
        r#" data-preview="true""#
    } else {
        ""
    };

    format!(
        r#"<!doctype html>
<html lang="en" data-page-kind="tutorial" data-page-slug="{slug_esc}" data-page-title="{title_esc}"{preview_attr}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title_esc}</title>
<meta name="description" content="{desc_esc}">
<style>
body {{ font-family: "72", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; color: #1d2d3e; background: #f5f6f7; line-height: 1.5; }}
.op-page {{ max-width: 1200px; margin: 0 auto; background: #fff; }}
.op-header {{ padding: 1.25rem 1.5rem 0.75rem; border-bottom: 1px solid #d9e0e6; }}
.op-header__titlerow {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 1rem; }}
.op-header__title {{ margin: 0 0 0.25rem; font-size: 1.625rem; }}
.op-header__chips {{ display: flex; flex-wrap: wrap; gap: 0.5rem; margin: 0.5rem 0; }}
.op-chip {{ display: inline-flex; align-items: center; gap: 0.25rem; padding: 0.125rem 0.625rem; border-radius: 999px; border: 1px solid #d9e0e6; font-size: 0.8125rem; text-decoration: none; color: inherit; }}
.op-body {{ padding: 1.5rem; }}
.op-twocol {{ display: grid; grid-template-columns: minmax(0, 1fr) 280px; gap: 1.5rem; align-items: start; }}
@media (max-width: 960px) {{ .op-twocol {{ grid-template-columns: minmax(0, 1fr); }} .tutorial-right-col {{ display: none; }} }}
.step {{ border: 1px solid #e5e9ed; border-radius: 0.5rem; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
.code-block {{ border: 1px solid #d9e0e6; border-radius: 0.375rem; overflow: hidden; margin: 0.75rem 0; }}
.code-block-header {{ background: #f0f2f5; padding: 0.25rem 0.75rem; font-size: 0.75rem; font-weight: 600; }}
.code-block-body pre {{ margin: 0; padding: 0.75rem; overflow-x: auto; }}
.shiki, .shiki span {{ color: var(--shiki-light); }}
@media (prefers-color-scheme: dark) {{ .shiki, .shiki span {{ color: var(--shiki-dark); }} }}
.alert {{ border-left: 4px solid #0070f2; background: #f5f9ff; padding: 0.75rem 1rem; border-radius: 0.25rem; margin: 0.75rem 0; }}
</style>
</head>
<body>
{}
</body>
</html>"#,
        rendered.body_html
    )
}

//! WASM-ready JSON facade bundling `tutorials-naming`, `tutorials-rules-vr`,
//! `tutorials-parser`, and `tutorials-renderer` for local <5 ms linting, rules.vr
//! validation, and zero-Hugo preview inside the SAGE VS Code extension.
//!
//! Zero OS, async, network, or filesystem dependencies (`#![forbid(unsafe_code)]`).
//! Every entrypoint accepts and returns UTF-8 JSON strings so it can be exposed
//! directly via `wasm-bindgen`, WASI, or N-API with zero marshalling boilerplate.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use tutorials_naming::{NamingEntry, NamingRule, audit_markdown_naming, lookup_naming_terms};
use tutorials_parser::{Channel, ComposeOptions, compose_tutorial, lint_tutorial_markdown};
use tutorials_renderer::{TutorialRenderOptions, render_standalone_preview_html};
use tutorials_rules_vr::{
    StoredRulesSnapshot, hydrate_rules_vr, parse_rules_vr, sanitize_and_prepare_stage,
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonErr {
    error: String,
    status_code: u16,
}

fn err_json(status_code: u16, msg: impl Into<String>) -> String {
    serde_json::to_string(&JsonErr {
        error: msg.into(),
        status_code,
    })
    .unwrap_or_else(|_| r#"{"error":"serialization failed","statusCode":500}"#.into())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditNamingRequest {
    markdown: String,
    rules: Vec<NamingRule>,
}

/// Audit tutorial markdown locally against a cached SAP Naming Center rule bundle (`JSON -> JSON`).
pub fn audit_markdown_naming_json(req_json: &str) -> String {
    let req: AuditNamingRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid audit request JSON: {e}")),
    };
    let diags = audit_markdown_naming(&req.markdown, &req.rules);
    serde_json::to_string(&diags).unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LookupNamingRequest {
    query: String,
    entries: Vec<NamingEntry>,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default = "default_true")]
    include_author_fields: bool,
}

fn default_limit() -> usize {
    15
}

fn default_true() -> bool {
    true
}

/// Perform local 7-tier lexical SAP Naming Center lookup (`JSON -> JSON`).
pub fn lookup_naming_terms_json(req_json: &str) -> String {
    let req: LookupNamingRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid lookup request JSON: {e}")),
    };
    let hits = lookup_naming_terms(
        &req.entries,
        &req.query,
        req.limit,
        req.include_author_fields,
    );
    serde_json::to_string(&hits).unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LintMarkdownRequest {
    slug: String,
    #[serde(default)]
    file: String,
    markdown: String,
    #[serde(default = "default_channel")]
    channel: String,
}

fn default_channel() -> String {
    "prod".into()
}

fn parse_channel(raw: &str) -> Channel {
    match raw.to_ascii_lowercase().as_str() {
        "qa" => Channel::Qa,
        "preview" => Channel::Preview,
        _ => Channel::Prod,
    }
}

/// Run all 12 offline tutorial markdown lint rules locally (`JSON -> JSON`).
pub fn lint_tutorial_markdown_json(req_json: &str) -> String {
    let req: LintMarkdownRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid lint request JSON: {e}")),
    };
    let file = if req.file.is_empty() {
        format!("{}.md", req.slug)
    } else {
        req.file
    };
    let findings =
        lint_tutorial_markdown(&req.slug, &file, &req.markdown, parse_channel(&req.channel));
    serde_json::to_string(&findings).unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewRequest {
    #[serde(default = "default_preview_slug")]
    slug: String,
    markdown: String,
    #[serde(default)]
    rules_vr: Option<String>,
    #[serde(default = "default_true")]
    allow_preview_data_urls: bool,
}

fn default_preview_slug() -> String {
    "sage-preview".into()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewResponse {
    html: String,
    title: String,
    step_count: usize,
    warnings: Vec<String>,
}

/// Compose and render full U1 Object Page preview HTML locally with zero Hugo (`JSON -> JSON`).
pub fn render_preview_html_json(req_json: &str) -> String {
    let req: PreviewRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid preview request JSON: {e}")),
    };
    let compose_opts = ComposeOptions {
        slug: req.slug,
        channel: Channel::Preview,
        repo_name: None,
        branch: None,
        allow_preview_data_urls: req.allow_preview_data_urls,
    };
    let composed = match compose_tutorial(&req.markdown, req.rules_vr.as_deref(), &compose_opts) {
        Ok(c) => c,
        Err(e) => return err_json(400, e.to_string()),
    };
    let render_opts = TutorialRenderOptions {
        allow_preview_data_urls: req.allow_preview_data_urls,
        include_vue_mounts: true,
        mission_slug: None,
        is_preview: true,
        related_tutorials: Vec::new(),
    };
    let html = render_standalone_preview_html(&composed, &render_opts);
    serde_json::to_string(&PreviewResponse {
        html,
        title: composed.frontmatter.title,
        step_count: composed.steps.len(),
        warnings: composed.warnings,
    })
    .unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RulesVrHydrateRequest {
    #[serde(default)]
    source_content: Option<String>,
    #[serde(default)]
    staged: StoredRulesSnapshot,
    #[serde(default)]
    live: Option<StoredRulesSnapshot>,
}

/// Hydrate `@stored-in-ims` sentinels in `rules.vr` with SHA-256 fingerprint verification (`JSON -> JSON`).
pub fn hydrate_rules_vr_json(req_json: &str) -> String {
    let req: RulesVrHydrateRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid hydrate request JSON: {e}")),
    };
    match hydrate_rules_vr(
        req.source_content.as_deref(),
        &req.staged,
        req.live.as_ref(),
    ) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| err_json(500, e.to_string())),
        Err(e) => err_json(e.status_code(), e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RulesVrSanitizeRequest {
    source_content: String,
    #[serde(default)]
    existing_staged: StoredRulesSnapshot,
    #[serde(default)]
    live: Option<StoredRulesSnapshot>,
}

/// Sanitize cleartext answers in `rules.vr` into `@stored-in-ims` + `# @ims-stage: <rev>` (`JSON -> JSON`).
pub fn sanitize_rules_vr_json(req_json: &str) -> String {
    let req: RulesVrSanitizeRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid sanitize request JSON: {e}")),
    };
    match sanitize_and_prepare_stage(&req.source_content, &req.existing_staged, req.live.as_ref()) {
        Ok(res) => serde_json::to_string(&res).unwrap_or_else(|e| err_json(500, e.to_string())),
        Err(e) => err_json(e.status_code(), e.to_string()),
    }
}

/// Parse `rules.vr` locally into structured validations, code-checks, and grading context (`str -> JSON`).
pub fn parse_rules_vr_json(raw_rules_vr: &str) -> String {
    let parsed = parse_rules_vr(raw_rules_vr);
    serde_json::to_string(&parsed).unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn wasm_facade_runs_naming_lint_preview_and_rules_vr_roundtrip() {
        // 1. Naming audit
        let naming_out: Value = serde_json::from_str(&audit_markdown_naming_json(
            &json!({
                "markdown": "Use SAP Cloud Platform today.",
                "rules": [{
                    "term": "SAP Cloud Platform",
                    "kind": "DEPRECATED_NAME",
                    "canonicalName": "SAP Business Technology Platform",
                    "replacementText": "SAP Business Technology Platform",
                    "confidence": "HIGH",
                    "caseSensitive": false
                }]
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(naming_out.as_array().unwrap().len(), 1);

        // 2. Lint
        let lint_out: Value = serde_json::from_str(&lint_tutorial_markdown_json(
            &json!({
                "slug": "demo",
                "markdown": "---\ntitle: Demo\nparser: v2\n---\n\n### Step 1\n\nClick **Save**.\n"
            })
            .to_string(),
        ))
        .unwrap();
        assert!(
            lint_out
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "directive-suggest-ui")
        );

        // 3. Zero-Hugo preview
        let preview_out: Value = serde_json::from_str(&render_preview_html_json(
            &json!({
                "slug": "demo",
                "markdown": "---\ntitle: WASM Preview\nparser: v2\n---\n\n### Step 1 {time=2m}\n\nClick :ui[Run]{type=button}.\n"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(preview_out["title"], "WASM Preview");
        assert_eq!(preview_out["stepCount"], 1);
        assert!(
            preview_out["html"]
                .as_str()
                .unwrap()
                .contains(r#"<main class="tutorial-main op-twocol">"#)
        );

        // 4. rules.vr sanitize → hydrate round-trip
        let vr = "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] Yes\n[ ] No\n[VALIDATE_1]\n";
        let sanitized: Value = serde_json::from_str(&sanitize_rules_vr_json(
            &json!({ "sourceContent": vr }).to_string(),
        ))
        .unwrap();
        assert_eq!(sanitized["hadCleartextAnswers"], true);
        let hydrated: Value = serde_json::from_str(&hydrate_rules_vr_json(
            &json!({
                "sourceContent": sanitized["sanitizedContent"],
                "staged": {
                    "validations": sanitized["stagedValidations"],
                    "codeChecks": sanitized["stagedCodeChecks"],
                    "gradingContext": sanitized["stagedGradingContext"]
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(hydrated["foundRules"], 1);
        assert!(
            hydrated["hydratedContent"]
                .as_str()
                .unwrap()
                .contains("[x] Yes")
        );
    }
}

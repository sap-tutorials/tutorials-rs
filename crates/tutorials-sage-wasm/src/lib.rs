//! WASM-ready JSON facade bundling `tutorials-naming`, `tutorials-rules-vr`,
//! `tutorials-parser`, `tutorials-renderer`, `tutorials-shell`, and
//! `tutorials-cds-highlight` for local `< 5 ms` linting, Aho-Corasick naming
//! diagnostics, `rules.vr` validation/fingerprinting, and zero-Hugo preview
//! inside the SAGE VS Code extension.
//!
//! Zero OS, async, network, or filesystem dependencies.
//! Every entrypoint accepts and returns UTF-8 JSON strings so it can be exposed
//! directly via `wasm-bindgen`, WASI, or N-API with zero marshalling boilerplate.

#![deny(unsafe_code)]

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
pub mod wasm;

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use serde::{Deserialize, Serialize};
use tutorials_cds_highlight::highlight_cds;
use tutorials_naming::{
    NamingAuditor, NamingEntry, NamingRule, audit_markdown_naming, lookup_naming_terms,
};
use tutorials_parser::{
    Channel, ComposeOptions, DirectiveOutputFormat, ExpandDirectivesContext, compose_tutorial,
    expand_directives, lint_tutorial_markdown, normalize_line_endings,
};
use tutorials_renderer::{
    TutorialRenderOptions, render_standalone_preview_html, render_tutorial_full_doc,
};
use tutorials_rules_vr::{
    StoredRulesSnapshot, compute_question_fingerprint, hydrate_rules_vr, normalize_codecheck_files,
    parse_rules_vr, sanitize_and_prepare_stage,
};
use tutorials_shell::{ParsedShell, parse_shell};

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

fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_ascii_word_boundaries(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let left_ok = start == 0 || !is_ascii_word_byte(bytes[start - 1]);
    let right_ok = end >= bytes.len() || !is_ascii_word_byte(bytes[end]);
    left_ok && right_ok
}

fn byte_to_utf16_col(line: &str, byte_idx: usize) -> usize {
    line[..byte_idx.min(line.len())].encode_utf16().count()
}

fn build_ac(patterns: &[String], case_insensitive: bool) -> Option<AhoCorasick> {
    if patterns.is_empty() {
        return None;
    }
    AhoCorasickBuilder::new()
        .ascii_case_insensitive(case_insensitive)
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .ok()
}

// ─── Stateful Precompiled Naming Engine ──────────────────────────────────────

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HoverHitResponse<'a> {
    entry: &'a NamingEntry,
    matched_text: String,
    start_col: usize,
    end_col: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    violated_rule: Option<&'a NamingRule>,
}

/// Stateful precompiled SAP Naming Center engine.
///
/// Compile once when SAGE loads or syncs its ETag naming bundle, then reuse across
/// unlimited `< 0.2 ms` keystroke audits, 7-tier lookups, and O(line_len) hover checks.
pub struct CompiledNamingEngine {
    rules: Vec<NamingRule>,
    entries: Vec<NamingEntry>,
    auditor: NamingAuditor,
    entry_by_request_id: HashMap<String, usize>,
    entry_by_term_lower: HashMap<String, usize>,
    // Precompiled hover candidates for canonical names (CI) and approved abbreviations (CS)
    hover_ci_entry_idx: Vec<usize>,
    hover_ci_ac: Option<AhoCorasick>,
    hover_cs_entry_idx: Vec<usize>,
    hover_cs_ac: Option<AhoCorasick>,
    // Rule lookup by (lowercase term, case_sensitive) for hover attribution
    rule_by_term_lower: HashMap<String, usize>,
}

impl CompiledNamingEngine {
    /// Compile rules and entries from JSON arrays (`NamingRule[]`, `NamingEntry[]`).
    pub fn from_json(rules_json: &str, entries_json: &str) -> Result<Self, String> {
        let rules: Vec<NamingRule> = serde_json::from_str(rules_json)
            .map_err(|e| format!("invalid naming rules JSON: {e}"))?;
        let entries: Vec<NamingEntry> = serde_json::from_str(entries_json)
            .map_err(|e| format!("invalid naming entries JSON: {e}"))?;
        Ok(Self::new(rules, entries))
    }

    /// Compile rules and entries into Aho-Corasick automata + hover/lookup indices.
    #[must_use]
    pub fn new(rules: Vec<NamingRule>, entries: Vec<NamingEntry>) -> Self {
        let auditor = NamingAuditor::compile(rules.clone());

        let mut entry_by_request_id = HashMap::with_capacity(entries.len());
        let mut entry_by_term_lower = HashMap::with_capacity(entries.len() * 2);
        let mut hover_ci_patterns: Vec<String> = Vec::new();
        let mut hover_ci_entry_idx: Vec<usize> = Vec::new();
        let mut hover_cs_patterns: Vec<String> = Vec::new();
        let mut hover_cs_entry_idx: Vec<usize> = Vec::new();

        for (idx, entry) in entries.iter().enumerate() {
            if let Some(ref req_id) = entry.request_id
                && !req_id.is_empty()
            {
                entry_by_request_id.insert(req_id.clone(), idx);
            }
            if let Some(ref canon) = entry.canonical_name {
                let clean = canon.trim();
                if !clean.is_empty() {
                    entry_by_term_lower.insert(clean.to_ascii_lowercase(), idx);
                    hover_ci_patterns.push(clean.to_owned());
                    hover_ci_entry_idx.push(idx);
                }
            }
            if let Some(ref abbrs) = entry.approved_abbreviation {
                for abbr in abbrs.split(';') {
                    let clean = abbr.trim();
                    if !clean.is_empty() {
                        entry_by_term_lower.insert(clean.to_ascii_lowercase(), idx);
                        if clean.chars().count() >= 3 {
                            hover_cs_patterns.push(clean.to_owned());
                            hover_cs_entry_idx.push(idx);
                        }
                    }
                }
            }
            if let Some(ref bads) = entry.incorrect_terms_raw {
                for bad in bads.split(';') {
                    let clean = bad.trim();
                    if !clean.is_empty() {
                        entry_by_term_lower
                            .entry(clean.to_ascii_lowercase())
                            .or_insert(idx);
                    }
                }
            }
        }

        let mut rule_by_term_lower = HashMap::with_capacity(rules.len());
        for (idx, rule) in rules.iter().enumerate() {
            if !rule.term.is_empty() {
                rule_by_term_lower
                    .entry(rule.term.to_ascii_lowercase())
                    .or_insert(idx);
            }
        }

        let hover_ci_ac = build_ac(&hover_ci_patterns, true);
        let hover_cs_ac = build_ac(&hover_cs_patterns, false);

        Self {
            rules,
            entries,
            auditor,
            entry_by_request_id,
            entry_by_term_lower,
            hover_ci_entry_idx,
            hover_ci_ac,
            hover_cs_entry_idx,
            hover_cs_ac,
            rule_by_term_lower,
        }
    }

    /// Audit a full Markdown document using the precompiled Aho-Corasick automata (`JSON`).
    #[must_use]
    pub fn audit_markdown_json(&self, markdown: &str) -> String {
        let diags = self.auditor.audit(markdown);
        serde_json::to_string(&diags).unwrap_or_else(|e| err_json(500, e.to_string()))
    }

    /// 7-tier lexical lookup over the cached entries (`JSON`).
    #[must_use]
    pub fn lookup_json(&self, query: &str, limit: usize, include_author_fields: bool) -> String {
        let hits = lookup_naming_terms(&self.entries, query, limit, include_author_fields);
        serde_json::to_string(&hits).unwrap_or_else(|e| err_json(500, e.to_string()))
    }

    /// Find the longest known SAP Naming Center entry or violated rule covering
    /// `utf16_col_0based` on a single (already masked) prose line (`JSON` or `"null"`).
    #[must_use]
    pub fn find_at_position_json(&self, line_text: &str, utf16_col_0based: usize) -> String {
        if line_text.is_empty() {
            return "null".to_owned();
        }

        // 1) Flagged rule matches take precedence (exact parity with NamingCenterManager).
        let line_diags = self.auditor.audit(line_text);
        for d in &line_diags {
            let start_col = d.column.saturating_sub(1);
            let end_col = d.end_column.saturating_sub(1);
            if utf16_col_0based >= start_col && utf16_col_0based <= end_col {
                let entry_idx = d
                    .request_id
                    .as_deref()
                    .and_then(|id| self.entry_by_request_id.get(id).copied())
                    .or_else(|| {
                        d.canonical_name.as_deref().and_then(|c| {
                            self.entry_by_term_lower
                                .get(&c.to_ascii_lowercase())
                                .copied()
                        })
                    })
                    .or_else(|| {
                        self.entry_by_term_lower
                            .get(&d.matched_text.to_ascii_lowercase())
                            .copied()
                    });

                let violated_rule = self
                    .rule_by_term_lower
                    .get(&d.matched_text.to_ascii_lowercase())
                    .and_then(|&i| self.rules.get(i));

                if let Some(idx) = entry_idx
                    && let Some(entry) = self.entries.get(idx)
                {
                    let hit = HoverHitResponse {
                        entry,
                        matched_text: d.matched_text.clone(),
                        start_col,
                        end_col,
                        violated_rule,
                    };
                    return serde_json::to_string(&hit).unwrap_or_else(|_| "null".to_owned());
                }

                // Synthesize a lightweight entry from the diagnostic when the parent entry
                // was not in the local bundle.
                let synth = NamingEntry {
                    request_id: d.request_id.clone(),
                    canonical_name: d.canonical_name.clone(),
                    usage_guidance: d.rule_summary.clone(),
                    incorrect_terms_raw: Some(d.matched_text.clone()),
                    brand_url: d.brand_url.clone(),
                    ..Default::default()
                };
                let hit = HoverHitResponse {
                    entry: &synth,
                    matched_text: d.matched_text.clone(),
                    start_col,
                    end_col,
                    violated_rule,
                };
                return serde_json::to_string(&hit).unwrap_or_else(|_| "null".to_owned());
            }
        }

        // 2) Longest canonical name or approved abbreviation covering the cursor.
        let mut best: Option<(usize, usize, usize, usize)> = None; // (utf16_len, start_col, end_col, entry_idx)
        let mut consider = |ac: &Option<AhoCorasick>, idx_map: &[usize]| {
            if let Some(ac) = ac {
                for m in ac.find_overlapping_iter(line_text) {
                    if !has_ascii_word_boundaries(line_text, m.start(), m.end()) {
                        continue;
                    }
                    let start_col = byte_to_utf16_col(line_text, m.start());
                    let end_col = byte_to_utf16_col(line_text, m.end());
                    if utf16_col_0based >= start_col && utf16_col_0based <= end_col {
                        let span_len = end_col.saturating_sub(start_col);
                        if best.is_none_or(|(best_len, _, _, _)| span_len > best_len) {
                            best = Some((
                                span_len,
                                start_col,
                                end_col,
                                idx_map[m.pattern().as_usize()],
                            ));
                        }
                    }
                }
            }
        };

        consider(&self.hover_ci_ac, &self.hover_ci_entry_idx);
        consider(&self.hover_cs_ac, &self.hover_cs_entry_idx);

        if let Some((_, start_col, end_col, entry_idx)) = best
            && let Some(entry) = self.entries.get(entry_idx)
        {
            let matched_text: String = line_text
                .encode_utf16()
                .skip(start_col)
                .take(end_col.saturating_sub(start_col))
                .collect::<Vec<u16>>()
                .into_iter()
                .collect::<Vec<u16>>()
                .pipe_utf16_lossy();
            let hit = HoverHitResponse {
                entry,
                matched_text,
                start_col,
                end_col,
                violated_rule: None,
            };
            return serde_json::to_string(&hit).unwrap_or_else(|_| "null".to_owned());
        }

        "null".to_owned()
    }
}

trait Utf16SliceExt {
    fn pipe_utf16_lossy(self) -> String;
}

impl Utf16SliceExt for Vec<u16> {
    fn pipe_utf16_lossy(self) -> String {
        String::from_utf16_lossy(&self)
    }
}

// ─── Stateful Pre-Parsed Preview Shell ───────────────────────────────────────

/// Pre-parsed SAP Horizon `__shell__` chrome for instant `< 5 ms` local preview rendering.
pub struct CompiledPreviewShell {
    shell: ParsedShell,
}

impl CompiledPreviewShell {
    /// Parse a cached `__shell__` HTML document once.
    pub fn from_html(shell_html: &str) -> Result<Self, String> {
        let shell = parse_shell(shell_html).map_err(|e| format!("invalid __shell__ HTML: {e}"))?;
        Ok(Self { shell })
    }

    /// Render a tutorial preview spliced into this pre-parsed `__shell__` (`JSON -> JSON`).
    #[must_use]
    pub fn render_preview_json(&self, req_json: &str) -> String {
        render_preview_impl(req_json, Some(&self.shell))
    }
}

fn finalize_preview_html(mut html: String, rules_vr: Option<&str>) -> String {
    // Parity with `bins/tutorials-sage-rs/src/preview.rs`:
    // mark preview mode & embed verbatim rules.vr source for PreviewAINotice (#655).
    if !html.contains(r#"data-preview="true""#)
        && let Some(pos) = html.find("<html")
        && let Some(end) = html[pos..].find('>')
    {
        html.insert_str(pos + end, r#" data-preview="true""#);
    }
    if let Some(vr) = rules_vr
        && !vr.trim().is_empty()
    {
        let script_tag = tutorials_renderer::render_rules_vr_script_tag(vr);
        if let Some(pos) = html.rfind("</body>") {
            html.insert_str(pos, &script_tag);
        } else {
            html.push_str(&script_tag);
        }
    }
    html
}

// ─── Stateless JSON Entrypoints ──────────────────────────────────────────────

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
struct CheckDirectivesRequest {
    #[serde(default = "default_preview_slug")]
    slug: String,
    markdown: String,
    #[serde(default = "default_channel")]
    channel: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DirectiveCheckWarning {
    code: String,
    line: usize,
    message: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CheckDirectivesResponse {
    ok: bool,
    warnings: Vec<DirectiveCheckWarning>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_line: Option<usize>,
}

fn extract_trailing_line_from_error(msg: &str) -> Option<usize> {
    // Matches `... (<slug>:42)` emitted by `tutorials-parser::directives`.
    let open = msg.rfind(':')?;
    let rest = &msg[open + 1..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<usize>().ok().filter(|&n| n > 0)
}

/// Validate all v2 directives (including the 703-entry UI5 `:icon[...]` allowlist
/// with fuzzy suggestions and required attributes) (`JSON -> JSON`).
pub fn check_directives_json(req_json: &str) -> String {
    let req: CheckDirectivesRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid directive check request JSON: {e}")),
    };
    let normalized = normalize_line_endings(&req.markdown);
    let ctx = ExpandDirectivesContext {
        slug: req.slug,
        channel: parse_channel(&req.channel),
        repo: None,
        branch: None,
        output_format: DirectiveOutputFormat::Html,
    };
    match expand_directives(&normalized, &ctx) {
        Ok((_, warnings)) => {
            let mapped = warnings
                .into_iter()
                .map(|w| DirectiveCheckWarning {
                    code: w.code,
                    line: w.line,
                    message: w.message,
                })
                .collect();
            serde_json::to_string(&CheckDirectivesResponse {
                ok: true,
                warnings: mapped,
                error: None,
                error_line: None,
            })
            .unwrap_or_else(|e| err_json(500, e.to_string()))
        }
        Err(err) => {
            let msg = err.to_string();
            let error_line = extract_trailing_line_from_error(&msg);
            serde_json::to_string(&CheckDirectivesResponse {
                ok: false,
                warnings: Vec::new(),
                error: Some(msg),
                error_line,
            })
            .unwrap_or_else(|e| err_json(500, e.to_string()))
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreviewRequest {
    #[serde(default = "default_preview_slug")]
    slug: String,
    markdown: String,
    #[serde(default)]
    rules_vr: Option<String>,
    #[serde(default)]
    shell_html: Option<String>,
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
    used_shell: bool,
}

fn render_preview_impl(req_json: &str, pre_parsed_shell: Option<&ParsedShell>) -> String {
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
        ..Default::default()
    };

    let inline_shell = if pre_parsed_shell.is_none() {
        req.shell_html
            .as_deref()
            .and_then(|raw| parse_shell(raw).ok())
    } else {
        None
    };

    let active_shell = pre_parsed_shell.or(inline_shell.as_ref());
    let (raw_html, used_shell) = if let Some(shell) = active_shell {
        (
            render_tutorial_full_doc(&composed, shell, &render_opts).full_html,
            true,
        )
    } else {
        (
            render_standalone_preview_html(&composed, &render_opts),
            false,
        )
    };

    let html = finalize_preview_html(raw_html, req.rules_vr.as_deref());

    serde_json::to_string(&PreviewResponse {
        html,
        title: composed.frontmatter.title,
        step_count: composed.steps.len(),
        warnings: composed.warnings,
        used_shell,
    })
    .unwrap_or_else(|e| err_json(500, e.to_string()))
}

/// Compose and render full U1 Object Page preview HTML locally with zero Hugo (`JSON -> JSON`).
///
/// Accepts an optional `shellHtml` in the request JSON to splice into the live SAP Horizon
/// `__shell__` chrome; falls back to standalone offline HTML5 preview otherwise.
pub fn render_preview_html_json(req_json: &str) -> String {
    render_preview_impl(req_json, None)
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QuestionFingerprintRequest {
    rule_type: String,
    question_text: String,
    #[serde(default)]
    options: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuestionFingerprintResponse {
    fingerprint: String,
}

/// Compute the canonical SHA-256 question fingerprint matching `tutorials-sage-rs` (`JSON -> JSON`).
pub fn compute_question_fingerprint_json(req_json: &str) -> String {
    let req: QuestionFingerprintRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid fingerprint request JSON: {e}")),
    };
    let fingerprint =
        compute_question_fingerprint(&req.rule_type, &req.question_text, &req.options);
    serde_json::to_string(&QuestionFingerprintResponse { fingerprint })
        .unwrap_or_else(|e| err_json(500, e.to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NormalizeCodeCheckFilesRequest {
    files: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct NormalizeCodeCheckFilesResponse {
    files: Vec<String>,
}

/// Normalize `[CODECHECK_N]` `###Files` paths (rejecting traversal/absolute/NUL, capping at 5) (`JSON -> JSON`).
pub fn normalize_codecheck_files_json(req_json: &str) -> String {
    let req: NormalizeCodeCheckFilesRequest = match serde_json::from_str(req_json) {
        Ok(r) => r,
        Err(e) => return err_json(400, format!("invalid normalize files request JSON: {e}")),
    };
    let refs: Vec<&str> = req.files.iter().map(String::as_str).collect();
    let files = normalize_codecheck_files(&refs);
    serde_json::to_string(&NormalizeCodeCheckFilesResponse { files })
        .unwrap_or_else(|e| err_json(500, e.to_string()))
}

/// Highlight SAP CAP CDS source into dual-theme Shiki CSS-variable `<pre>` HTML (`str -> str`).
#[must_use]
pub fn highlight_cds_html(raw_code: &str) -> String {
    highlight_cds(raw_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const SAMPLE_SHELL: &str = concat!(
        "<!doctype html><html lang=\"en\" data-page-kind=\"generic\" data-page-slug=\"\" data-page-title=\"_shell\">",
        "<head><meta charset=\"utf-8\"><title>_shell</title>",
        "<link rel=\"stylesheet\" href=\"/css/sap-fundamental.css\"></head>",
        "<body><header id=\"app-shellbar\"></header><!-- MAIN --><footer></footer></body></html>"
    );

    #[test]
    fn wasm_facade_runs_naming_lint_preview_and_rules_vr_roundtrip() {
        // 1. Naming audit (stateless + stateful)
        let rules_json = json!([
            {
                "requestId": "10022",
                "term": "SAP Cloud Platform",
                "kind": "DEPRECATED_NAME",
                "canonicalName": "SAP Business Technology Platform",
                "replacementText": "SAP Business Technology Platform",
                "firstMentionText": "SAP Business Technology Platform (SAP BTP)",
                "confidence": "HIGH",
                "caseSensitive": false,
                "ruleSummary": "Use SAP Business Technology Platform."
            },
            {
                "requestId": "7815",
                "term": "CAP",
                "kind": "APPROVED_ABBR",
                "canonicalName": "SAP Cloud Application Programming Model",
                "replacementText": "SAP Cloud Application Programming Model (CAP)",
                "firstMentionText": "SAP Cloud Application Programming Model (CAP)",
                "confidence": "HIGH",
                "caseSensitive": true,
                "ruleSummary": "Spell out at first mention."
            }
        ])
        .to_string();

        let entries_json = json!([
            {
                "requestId": "10022",
                "slug": "sap-business-technology-platform",
                "canonicalName": "SAP Business Technology Platform",
                "approvedAbbreviation": "SAP BTP",
                "incorrectTermsRaw": "SAP Cloud Platform"
            },
            {
                "requestId": "7815",
                "slug": "sap-cloud-application-programming-model",
                "canonicalName": "SAP Cloud Application Programming Model",
                "approvedAbbreviation": "CAP",
                "incorrectTermsRaw": "SAP CAP"
            }
        ])
        .to_string();

        let engine = CompiledNamingEngine::from_json(&rules_json, &entries_json).unwrap();
        let diags: Value = serde_json::from_str(&engine.audit_markdown_json(
            "---\ntitle: Using SAP Cloud Platform\n---\n\nBuild services with CAP today.\n",
        ))
        .unwrap();
        let arr = diags.as_array().unwrap();
        assert_eq!(
            arr.len(),
            2,
            "expected frontmatter deprecated name + first-mention CAP abbr"
        );

        // Hover over canonical name & over violated term
        let hover_canon: Value = serde_json::from_str(
            &engine.find_at_position_json("Deploy to SAP Business Technology Platform now.", 16),
        )
        .unwrap();
        assert_eq!(
            hover_canon["entry"]["canonicalName"],
            "SAP Business Technology Platform"
        );
        assert_eq!(hover_canon["startCol"], 10);
        assert_eq!(hover_canon["endCol"], 42);

        let hover_bad: Value =
            serde_json::from_str(&engine.find_at_position_json("Use SAP Cloud Platform.", 8))
                .unwrap();
        assert_eq!(hover_bad["violatedRule"]["term"], "SAP Cloud Platform");

        // 7-tier local lookup
        let hits: Value = serde_json::from_str(&engine.lookup_json("CAP", 5, true)).unwrap();
        assert_eq!(
            hits[0]["canonicalName"],
            "SAP Cloud Application Programming Model"
        );

        // 2. Lint with UTF-16 column ranges
        let lint_out: Value = serde_json::from_str(&lint_tutorial_markdown_json(
            &json!({
                "slug": "demo",
                "markdown": "---\ntitle: Demo\nparser: v2\n---\n\n### Step 1\n\nClick **Save**.\n"
            })
            .to_string(),
        ))
        .unwrap();
        let ui_finding = lint_out
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["rule"] == "directive-suggest-ui")
            .expect("directive-suggest-ui finding");
        assert_eq!(ui_finding["column"], 7);
        assert_eq!(ui_finding["endColumn"], 15);

        // 3. Directive check catches unknown UI5 icon with suggestions
        let icon_check: Value = serde_json::from_str(&check_directives_json(
            &json!({
                "slug": "demo",
                "markdown": "Click :icon[not-a-real-sap-icon-xyz] now."
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(icon_check["ok"], false);
        assert!(
            icon_check["error"]
                .as_str()
                .unwrap()
                .contains("Unknown icon")
        );

        // 4. Zero-Hugo preview (standalone + CDS highlighting + cached __shell__)
        let md_with_cds = "---\ntitle: WASM Preview\nparser: v2\n---\n\n### Step 1 {time=2m}\n\nClick :ui[Run]{type=button}.\n\n```cds\nservice CatalogService {\n  entity Books { key ID : UUID; }\n}\n```\n";
        let preview_standalone: Value = serde_json::from_str(&render_preview_html_json(
            &json!({
                "slug": "demo",
                "markdown": md_with_cds
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(preview_standalone["title"], "WASM Preview");
        assert_eq!(preview_standalone["stepCount"], 1);
        assert_eq!(preview_standalone["usedShell"], false);
        let standalone_html = preview_standalone["html"].as_str().unwrap();
        assert!(standalone_html.contains(r#"<main class="tutorial-main op-twocol">"#));
        assert!(
            standalone_html.contains(r#"class="shiki shiki-themes github-light github-dark""#),
            "CDS code fence should be dual-theme highlighted in local preview"
        );

        let shell = CompiledPreviewShell::from_html(SAMPLE_SHELL).unwrap();
        let preview_with_shell: Value = serde_json::from_str(&shell.render_preview_json(
            &json!({
                "slug": "demo",
                "markdown": md_with_cds,
                "rulesVr": "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] Yes\n[VALIDATE_1]"
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(preview_with_shell["usedShell"], true);
        let shell_html = preview_with_shell["html"].as_str().unwrap();
        assert!(shell_html.contains("/css/sap-fundamental.css"));
        assert!(shell_html.contains(r#"data-preview="true""#));
        assert!(shell_html.contains(r#"id="rules-vr-source""#));

        // 5. rules.vr sanitize → hydrate round-trip + fingerprint + codecheck normalization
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

        let fp: Value = serde_json::from_str(&compute_question_fingerprint_json(
            &json!({
                "ruleType": "single-choice",
                "questionText": "Q?",
                "options": ["Yes", "No"]
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(fp["fingerprint"].as_str().unwrap().len(), 64);

        let norm_files: Value = serde_json::from_str(&normalize_codecheck_files_json(
            &json!({
                "files": ["../etc/passwd", "./srv/cat-service.cds", "db/schema.cds"]
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(
            norm_files["files"],
            json!(["srv/cat-service.cds", "db/schema.cds"])
        );
    }

    #[test]
    fn preview_rules_vr_script_escapes_mixed_case_script_breakouts_and_roundtrips_json() {
        let md = "---\ntitle: Sec\nparser: v2\n---\n\n### Step 1\n\nBody.\n[VALIDATE_1]\n";
        let malicious_vr = concat!(
            "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\n",
            "Breakout? </ScRiPt><script>window.__pwned=1;</script> </SCRIPT > <!-- <script>\n",
            "###Match\n[x] Yes\n[ ] No\n[VALIDATE_1]\n"
        );
        let preview: Value = serde_json::from_str(&render_preview_html_json(
            &json!({
                "slug": "sec-test",
                "markdown": md,
                "rulesVr": malicious_vr
            })
            .to_string(),
        ))
        .unwrap();
        let html = preview["html"].as_str().unwrap();

        assert!(!html.contains("</ScRiPt>"));
        assert!(!html.contains("</SCRIPT >"));
        assert!(!html.contains("<script>window.__pwned=1;</script>"));

        let open_marker = r#"<script id="rules-vr-source" type="application/json">"#;
        let start = html.find(open_marker).expect("rules-vr-source tag") + open_marker.len();
        let end = html[start..].find("</script>").expect("closing tag") + start;
        let payload = &html[start..end];
        assert!(
            !payload.contains('<') && !payload.contains('>'),
            "JSON script payload must not contain raw angle brackets: {payload}"
        );
        let decoded: String = serde_json::from_str(payload).unwrap();
        assert_eq!(decoded, malicious_vr);
    }
}

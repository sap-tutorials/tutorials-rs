//! `wasm-bindgen` FFI shim compiled exclusively for `wasm32-unknown-unknown`.

use wasm_bindgen::prelude::*;

use crate::{CompiledNamingEngine, CompiledPreviewShell};

/// Stateful precompiled SAP Naming Center auditor & lookup index for SAGE.
#[wasm_bindgen]
pub struct WasmNamingAuditor {
    inner: CompiledNamingEngine,
}

#[wasm_bindgen]
impl WasmNamingAuditor {
    /// Compile rules and entries once per ETag bundle sync.
    #[wasm_bindgen(constructor)]
    pub fn new(rules_json: &str, entries_json: &str) -> Result<Self, JsValue> {
        CompiledNamingEngine::from_json(rules_json, entries_json)
            .map(|inner| Self { inner })
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Audit a full Markdown document (`JSON -> NamingDiagnostic[]`).
    #[wasm_bindgen(js_name = auditMarkdown)]
    pub fn audit_markdown(&self, markdown: &str) -> String {
        self.inner.audit_markdown_json(markdown)
    }

    /// Run 7-tier lexical lookup over cached entries (`JSON -> NamingLookupHit[]`).
    #[wasm_bindgen(js_name = lookup)]
    pub fn lookup(&self, query: &str, limit: usize, include_author_fields: bool) -> String {
        self.inner.lookup_json(query, limit, include_author_fields)
    }

    /// Find the longest known SAP product/rule at 0-based UTF-16 column on a prose line.
    #[wasm_bindgen(js_name = findAtPosition)]
    pub fn find_at_position(&self, line_text: &str, utf16_col_0based: usize) -> String {
        self.inner
            .find_at_position_json(line_text, utf16_col_0based)
    }
}

/// Pre-parsed SAP Horizon `__shell__` chrome for `< 5 ms` local preview rendering.
#[wasm_bindgen]
pub struct WasmPreviewShell {
    inner: CompiledPreviewShell,
}

#[wasm_bindgen]
impl WasmPreviewShell {
    #[wasm_bindgen(constructor)]
    pub fn new(shell_html: &str) -> Result<Self, JsValue> {
        CompiledPreviewShell::from_html(shell_html)
            .map(|inner| Self { inner })
            .map_err(|e| JsValue::from_str(&e))
    }

    #[wasm_bindgen(js_name = renderPreview)]
    pub fn render_preview(&self, req_json: &str) -> String {
        self.inner.render_preview_json(req_json)
    }
}

#[wasm_bindgen(js_name = auditMarkdownNamingJson)]
pub fn audit_markdown_naming_json(req_json: &str) -> String {
    crate::audit_markdown_naming_json(req_json)
}

#[wasm_bindgen(js_name = lookupNamingTermsJson)]
pub fn lookup_naming_terms_json(req_json: &str) -> String {
    crate::lookup_naming_terms_json(req_json)
}

#[wasm_bindgen(js_name = lintTutorialMarkdownJson)]
pub fn lint_tutorial_markdown_json(req_json: &str) -> String {
    crate::lint_tutorial_markdown_json(req_json)
}

#[wasm_bindgen(js_name = checkDirectivesJson)]
pub fn check_directives_json(req_json: &str) -> String {
    crate::check_directives_json(req_json)
}

#[wasm_bindgen(js_name = renderPreviewHtmlJson)]
pub fn render_preview_html_json(req_json: &str) -> String {
    crate::render_preview_html_json(req_json)
}

#[wasm_bindgen(js_name = parseRulesVrJson)]
pub fn parse_rules_vr_json(raw_rules_vr: &str) -> String {
    crate::parse_rules_vr_json(raw_rules_vr)
}

#[wasm_bindgen(js_name = sanitizeRulesVrJson)]
pub fn sanitize_rules_vr_json(req_json: &str) -> String {
    crate::sanitize_rules_vr_json(req_json)
}

#[wasm_bindgen(js_name = hydrateRulesVrJson)]
pub fn hydrate_rules_vr_json(req_json: &str) -> String {
    crate::hydrate_rules_vr_json(req_json)
}

#[wasm_bindgen(js_name = computeQuestionFingerprintJson)]
pub fn compute_question_fingerprint_json(req_json: &str) -> String {
    crate::compute_question_fingerprint_json(req_json)
}

#[wasm_bindgen(js_name = normalizeCodeCheckFilesJson)]
pub fn normalize_codecheck_files_json(req_json: &str) -> String {
    crate::normalize_codecheck_files_json(req_json)
}

#[wasm_bindgen(js_name = highlightCdsHtml)]
pub fn highlight_cds_html(raw_code: &str) -> String {
    crate::highlight_cds_html(raw_code)
}

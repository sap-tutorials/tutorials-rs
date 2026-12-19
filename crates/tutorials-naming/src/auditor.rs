//! Precompiled `aho-corasick` SAP Naming Center Markdown auditor.
//!
//! Mirrors `packages/core/naming-queries.js#auditMarkdownNaming` with 50–200× higher
//! throughput via multi-pattern Aho-Corasick automata.

use crate::models::{NamingDiagnostic, NamingRule};
use crate::ranges::{
    byte_offset_to_utf16_and_line_col, compute_protected_markdown_ranges, is_range_protected_sorted,
};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::cmp::Reverse;

/// Precompiled multi-pattern SAP Naming Center auditor.
///
/// Compile once per naming bundle update and reuse across unlimited Markdown audits.
#[derive(Debug, Clone)]
pub struct NamingAuditor {
    error_rules: Vec<NamingRule>,
    error_term_utf16_lens: Vec<usize>,
    err_cs_indices: Vec<usize>,
    err_ci_indices: Vec<usize>,
    ac_err_cs: Option<AhoCorasick>,
    ac_err_ci: Option<AhoCorasick>,
    abbr_rules: Vec<NamingRule>,
    ac_abbr_cs: Option<AhoCorasick>,
}

impl NamingAuditor {
    /// Compile `rules` into case-sensitive and ASCII case-insensitive Aho-Corasick automata.
    ///
    /// - Error rules: `confidence == "HIGH" && kind != "APPROVED_ABBR" && !term.is_empty()`,
    ///   sorted longest-term-first.
    /// - First-mention abbreviation rules: `kind == "APPROVED_ABBR" && term.chars().count() >= 3`
    ///   with a non-empty `canonical_name`, matched case-sensitively.
    pub fn compile(rules: Vec<NamingRule>) -> Self {
        let mut error_rules: Vec<NamingRule> = Vec::new();
        let mut abbr_rules: Vec<NamingRule> = Vec::new();

        for rule in rules {
            if rule.confidence == "HIGH" && rule.kind != "APPROVED_ABBR" && !rule.term.is_empty() {
                error_rules.push(rule);
            } else if rule.kind == "APPROVED_ABBR"
                && rule.term.chars().count() >= 3
                && rule
                    .canonical_name
                    .as_deref()
                    .is_some_and(|c| !c.is_empty())
            {
                abbr_rules.push(rule);
            }
        }

        // Stable sort longest-term-first (UTF-16 code units matching JS `term.length`)
        error_rules.sort_by_key(|r| Reverse(r.term.encode_utf16().count()));
        let error_term_utf16_lens: Vec<usize> = error_rules
            .iter()
            .map(|r| r.term.encode_utf16().count())
            .collect();

        let mut err_cs_indices: Vec<usize> = Vec::new();
        let mut err_cs_patterns: Vec<&str> = Vec::new();
        let mut err_ci_indices: Vec<usize> = Vec::new();
        let mut err_ci_patterns: Vec<&str> = Vec::new();

        for (idx, rule) in error_rules.iter().enumerate() {
            if rule.case_sensitive {
                err_cs_indices.push(idx);
                err_cs_patterns.push(rule.term.as_str());
            } else {
                err_ci_indices.push(idx);
                err_ci_patterns.push(rule.term.as_str());
            }
        }

        let ac_err_cs = build_automaton(&err_cs_patterns, false);
        let ac_err_ci = build_automaton(&err_ci_patterns, true);

        let abbr_patterns: Vec<&str> = abbr_rules.iter().map(|r| r.term.as_str()).collect();
        let ac_abbr_cs = build_automaton(&abbr_patterns, false);

        Self {
            error_rules,
            error_term_utf16_lens,
            err_cs_indices,
            err_ci_indices,
            ac_err_cs,
            ac_err_ci,
            abbr_rules,
            ac_abbr_cs,
        }
    }

    /// Number of compiled HIGH-confidence error rules.
    pub fn error_rules_count(&self) -> usize {
        self.error_rules.len()
    }

    /// Number of compiled `APPROVED_ABBR` first-mention rules.
    pub fn abbr_rules_count(&self) -> usize {
        self.abbr_rules.len()
    }

    /// Audit a Tutorial Markdown document and return diagnostics sorted by `start_offset`.
    pub fn audit(&self, markdown: &str) -> Vec<NamingDiagnostic> {
        if markdown.trim().is_empty() {
            return Vec::new();
        }
        if self.error_rules.is_empty() && self.abbr_rules.is_empty() {
            return Vec::new();
        }

        let protected_ranges = compute_protected_markdown_ranges(markdown);
        let offset_index = byte_offset_to_utf16_and_line_col(markdown);
        let bytes = markdown.as_bytes();

        // 1) Collect candidate HIGH-confidence error matches outside protected ranges
        let mut candidates: Vec<(usize, usize, usize, usize)> = Vec::new(); // (term_len, rule_idx, start, end)

        if let Some(ref ac) = self.ac_err_cs {
            for m in ac.find_overlapping_iter(markdown) {
                let start = m.start();
                let end = m.end();
                if !has_ascii_word_boundaries(bytes, start, end) {
                    continue;
                }
                if is_range_protected_sorted(start, end, &protected_ranges) {
                    continue;
                }
                let rule_idx = self.err_cs_indices[m.pattern().as_usize()];
                candidates.push((self.error_term_utf16_lens[rule_idx], rule_idx, start, end));
            }
        }

        if let Some(ref ac) = self.ac_err_ci {
            for m in ac.find_overlapping_iter(markdown) {
                let start = m.start();
                let end = m.end();
                if !has_ascii_word_boundaries(bytes, start, end) {
                    continue;
                }
                if is_range_protected_sorted(start, end, &protected_ranges) {
                    continue;
                }
                let rule_idx = self.err_ci_indices[m.pattern().as_usize()];
                candidates.push((self.error_term_utf16_lens[rule_idx], rule_idx, start, end));
            }
        }

        // Deterministic longest-first precedence matching JS auditMarkdownNaming
        candidates.sort_unstable_by_key(|&(term_len, rule_idx, start, _)| {
            (Reverse(term_len), rule_idx, start)
        });

        let mut diagnostics: Vec<NamingDiagnostic> = Vec::new();
        let mut occupied_spans: Vec<(usize, usize)> = Vec::new();

        for (_, rule_idx, start, end) in candidates {
            if occupied_spans.iter().any(|&(s, e)| start < e && end > s) {
                continue;
            }

            let rule = &self.error_rules[rule_idx];

            // Canonical-name suppression: skip if matched span sits inside its parent's canonical name
            if let Some(canon) = rule.canonical_name.as_deref()
                && rule.term.len() < canon.len()
            {
                let win_start = floor_char_boundary(markdown, start.saturating_sub(canon.len()));
                let win_end = ceil_char_boundary(markdown, (end + canon.len()).min(markdown.len()));
                if contains_case_insensitive(&markdown[win_start..win_end], canon) {
                    continue;
                }
            }

            occupied_spans.push((start, end));
            let start_pos = offset_index.position(start);
            let end_pos = offset_index.position(end);

            diagnostics.push(NamingDiagnostic {
                kind: rule.kind.clone(),
                confidence: rule.confidence.clone(),
                matched_text: markdown[start..end].to_owned(),
                replacement_text: rule.replacement_text.clone(),
                first_mention_text: rule.first_mention_text.clone(),
                canonical_name: rule
                    .canonical_name
                    .clone()
                    .or_else(|| rule.replacement_text.clone()),
                request_id: rule.request_id.clone(),
                brand_url: rule.brand_url.clone(),
                rule_summary: rule.rule_summary.clone(),
                line: start_pos.line,
                column: start_pos.column,
                end_line: end_pos.line,
                end_column: end_pos.column,
                start_offset: start_pos.utf16_offset,
                end_offset: end_pos.utf16_offset,
            });
        }

        // 2) Case-sensitive first-mention check for APPROVED_ABBR
        if let Some(ref ac_abbr) = self.ac_abbr_cs {
            let mut first_match: Vec<Option<(usize, usize)>> = vec![None; self.abbr_rules.len()];

            for m in ac_abbr.find_overlapping_iter(markdown) {
                let idx = m.pattern().as_usize();
                if first_match[idx].is_some() {
                    continue;
                }
                let start = m.start();
                let end = m.end();
                if !has_ascii_word_boundaries(bytes, start, end) {
                    continue;
                }
                if is_range_protected_sorted(start, end, &protected_ranges) {
                    continue;
                }
                if occupied_spans.iter().any(|&(s, e)| start < e && end > s) {
                    continue;
                }
                first_match[idx] = Some((start, end));
            }

            for (idx, span) in first_match.into_iter().enumerate() {
                let Some((start, end)) = span else {
                    continue;
                };
                let rule = &self.abbr_rules[idx];
                let Some(canonical) = rule.canonical_name.as_deref() else {
                    continue;
                };

                let prefix_end =
                    ceil_char_boundary(markdown, (end + canonical.len() + 5).min(markdown.len()));
                if !contains_case_insensitive(&markdown[..prefix_end], canonical) {
                    let start_pos = offset_index.position(start);
                    let end_pos = offset_index.position(end);
                    let expanded = format!("{canonical} ({})", rule.term);

                    diagnostics.push(NamingDiagnostic {
                        kind: "APPROVED_ABBR".to_owned(),
                        confidence: "CONTEXTUAL".to_owned(),
                        matched_text: markdown[start..end].to_owned(),
                        replacement_text: Some(expanded.clone()),
                        first_mention_text: Some(expanded),
                        canonical_name: Some(canonical.to_owned()),
                        request_id: rule.request_id.clone(),
                        brand_url: rule.brand_url.clone(),
                        rule_summary: Some(format!(
                            "Spell out \"{canonical} ({term})\" on first mention before using the abbreviation \"{term}\".",
                            term = rule.term
                        )),
                        line: start_pos.line,
                        column: start_pos.column,
                        end_line: end_pos.line,
                        end_column: end_pos.column,
                        start_offset: start_pos.utf16_offset,
                        end_offset: end_pos.utf16_offset,
                    });
                }
            }
        }

        diagnostics.sort_by_key(|d| d.start_offset);
        diagnostics
    }
}

/// Convenience one-shot Markdown naming audit.
///
/// For auditing multiple documents against the same ruleset, prefer [`NamingAuditor::compile`]
/// and calling [`NamingAuditor::audit`] repeatedly.
pub fn audit_markdown_naming(markdown: &str, rules: &[NamingRule]) -> Vec<NamingDiagnostic> {
    NamingAuditor::compile(rules.to_vec()).audit(markdown)
}

fn build_automaton(patterns: &[&str], ascii_case_insensitive: bool) -> Option<AhoCorasick> {
    if patterns.is_empty() {
        return None;
    }
    Some(
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(ascii_case_insensitive)
            .build(patterns)
            .expect("aho-corasick automaton construction failed"),
    )
}

#[inline]
fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn has_ascii_word_boundaries(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_ok = start == 0 || !is_ascii_word_byte(bytes[start - 1]);
    let right_ok = end >= bytes.len() || !is_ascii_word_byte(bytes[end]);
    left_ok && right_ok
}

#[inline]
fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

#[inline]
fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn contains_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    // Fast zero-allocation path when needle has no non-ASCII alphabetic characters
    if needle.chars().all(|c| c.is_ascii() || !c.is_alphabetic()) {
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.len() > h.len() {
            return false;
        }
        return h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

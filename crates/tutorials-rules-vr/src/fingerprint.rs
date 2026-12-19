//! Canonical SHA-256 content fingerprinting for `[VALIDATE_n]` questions (#3422).
//!
//! Produces byte-for-byte identical hashes to `computeQuestionFingerprint` in
//! `packages/core/rules-vr-ops.js`.

use crate::models::McqOption;
use tutorials_shell::sha256_hex;

/// Maximum character count retained per text field before whitespace normalization.
pub const MAX_FINGERPRINT_TEXT_CHARS: usize = 2_000;

/// Normalize a text field matching `normalizeTextForFingerprint` in `rules-vr-ops.js`:
/// cap at 2,000 characters, trim, and collapse runs of Unicode whitespace to a single space.
#[must_use]
pub fn normalize_text_for_fingerprint(input: &str) -> String {
    let capped: String = input.chars().take(MAX_FINGERPRINT_TEXT_CHARS).collect();
    capped.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Compute the canonical SHA-256 fingerprint over `(rule_type, question_text, options)`.
///
/// Matches `packages/core/rules-vr-ops.js#computeQuestionFingerprint` byte-for-byte:
/// `sha256(JSON.stringify([norm(ruleType).toLowerCase(), norm(questionText), options.map(norm)]))`.
#[must_use]
pub fn compute_question_fingerprint(
    rule_type: &str,
    question_text: &str,
    options: &[String],
) -> String {
    let norm_rule = normalize_text_for_fingerprint(rule_type).to_lowercase();
    let norm_question = normalize_text_for_fingerprint(question_text);
    let norm_options: Vec<String> = options
        .iter()
        .map(|opt| normalize_text_for_fingerprint(opt))
        .collect();

    let canonical =
        serde_json::to_string(&(&norm_rule, &norm_question, &norm_options)).unwrap_or_default();
    sha256_hex(canonical.as_bytes())
}

/// Convenience helper computing [`compute_question_fingerprint`] directly from [`McqOption`]s.
#[must_use]
pub fn compute_validation_fingerprint(
    rule_type: &str,
    question_text: &str,
    options: &[McqOption],
) -> String {
    let labels: Vec<String> = options.iter().map(|opt| opt.label.clone()).collect();
    compute_question_fingerprint(rule_type, question_text, &labels)
}

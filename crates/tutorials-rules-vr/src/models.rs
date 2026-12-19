//! Data models and error types for `rules.vr` parsing, sanitization, and hydration.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use thiserror::Error;

/// Sentinel placed in sanitized single-repo `rules.vr` files in place of cleartext answers.
pub const STORED_SENTINEL: &str = "@stored-in-ims";

/// Header prefix stamped at the top of sanitized `rules.vr` files to bind a PR commit to
/// its staged HANA answer revision (`# @ims-stage: <16-hex>`).
pub const STAGE_REV_PREFIX: &str = "# @ims-stage: ";

/// Errors returned by `rules.vr` parsing, fingerprint verification, hydration, and staging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "camelCase")]
pub enum RulesVrError {
    /// Malformed input (maps to HTTP 400).
    #[error("invalid rules.vr input: {0}")]
    InvalidInput(String),
    /// Question wording, option labels, option order, or step/question order changed while
    /// still referencing `@stored-in-ims` (maps to HTTP 409).
    #[error("fingerprint mismatch: {0}")]
    FingerprintMismatch(String),
    /// `@stored-in-ims` sentinel has no stored baseline answer in staged or live tables
    /// (maps to HTTP 409).
    #[error("unresolved @stored-in-ims sentinel: {0}")]
    UnresolvedSentinel(String),
}

impl RulesVrError {
    /// HTTP status code corresponding to this error (`400` or `409`).
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::InvalidInput(_) => 400,
            Self::FingerprintMismatch(_) | Self::UnresolvedSentinel(_) => 409,
        }
    }
}

/// Artifact kinds persisted in `StagedRulesVrAnswers` (`STAGED_ARTIFACT_KINDS`).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactKind {
    #[default]
    VALIDATION_RULE,
    VALIDATE_ANSWER_SPEC,
    CODECHECK_SPEC,
    GRADING_CONTEXT,
    STAGE_META,
}

impl ArtifactKind {
    /// Canonical HANA `artifactKind` string value.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::VALIDATION_RULE => "VALIDATION_RULE",
            Self::VALIDATE_ANSWER_SPEC => "VALIDATE_ANSWER_SPEC",
            Self::CODECHECK_SPEC => "CODECHECK_SPEC",
            Self::GRADING_CONTEXT => "GRADING_CONTEXT",
            Self::STAGE_META => "STAGE_META",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ArtifactKind {
    type Err = RulesVrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "VALIDATION_RULE" => Ok(Self::VALIDATION_RULE),
            "VALIDATE_ANSWER_SPEC" => Ok(Self::VALIDATE_ANSWER_SPEC),
            "CODECHECK_SPEC" => Ok(Self::CODECHECK_SPEC),
            "GRADING_CONTEXT" => Ok(Self::GRADING_CONTEXT),
            "STAGE_META" => Ok(Self::STAGE_META),
            other => Err(RulesVrError::InvalidInput(format!(
                "unknown artifact kind: '{other}'"
            ))),
        }
    }
}

/// Single option inside a `single-choice` or `multiple-choice` `[VALIDATE_n]` block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McqOption {
    pub label: String,
    #[serde(default)]
    pub is_correct: bool,
}

/// Parsed `[VALIDATE_n]` block extracted from a `rules.vr` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedValidationBlock {
    pub step_number: i32,
    pub question_id: String,
    pub rule_type: String,
    pub question_text: String,
    #[serde(default)]
    pub options: Vec<McqOption>,
    #[serde(default)]
    pub match_text: Option<String>,
    #[serde(default)]
    pub grading: Option<String>,
    #[serde(default)]
    pub is_ai_spec: bool,
    #[serde(default)]
    pub has_sentinel: bool,
    pub fingerprint: String,
}

/// Parsed `[CODECHECK_n]` block extracted from a `rules.vr` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedCodeCheckBlock {
    pub step_number: i32,
    pub goal: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub hints: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub allow_upload: bool,
    #[serde(default)]
    pub reference_solution: Option<String>,
    #[serde(default)]
    pub has_sentinel: bool,
}

/// Complete parsed representation of a `rules.vr` document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedRulesVr {
    #[serde(default)]
    pub validations: Vec<ParsedValidationBlock>,
    #[serde(default)]
    pub code_checks: Vec<ParsedCodeCheckBlock>,
    #[serde(default)]
    pub grading_context: Option<String>,
    #[serde(default)]
    pub stage_revision: Option<String>,
}

/// Validation rule persisted in HANA (either in live grading tables or `StagedRulesVrAnswers`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredValidationRule {
    pub step_number: i32,
    pub question_id: String,
    pub rule_type: String,
    pub question_text: String,
    #[serde(default)]
    pub options: Vec<McqOption>,
    #[serde(default)]
    pub match_text: Option<String>,
    #[serde(default)]
    pub grading: Option<String>,
    #[serde(default)]
    pub is_ai_spec: bool,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

/// Code-check specification persisted in HANA (live or staged).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredCodeCheck {
    pub step_number: i32,
    pub goal: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub hints: Option<String>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub allow_upload: bool,
    #[serde(default)]
    pub reference_solution: Option<String>,
}

/// Snapshot of stored validation rules, code-check specs, and grading context for one tutorial.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRulesSnapshot {
    #[serde(default)]
    pub validations: Vec<StoredValidationRule>,
    #[serde(default)]
    pub code_checks: Vec<StoredCodeCheck>,
    #[serde(default)]
    pub grading_context: Option<String>,
}

/// Output of [`crate::ops::hydrate_rules_vr`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HydrateResult {
    pub hydrated_content: String,
    pub found_rules: usize,
}

/// Output of [`crate::ops::sanitize_and_prepare_stage`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeAndStageResult {
    pub sanitized_content: String,
    pub stage_revision: String,
    pub saved_validation_rules: usize,
    pub saved_ai_specs: usize,
    pub had_cleartext_answers: bool,
    #[serde(default)]
    pub staged_validations: Vec<StoredValidationRule>,
    #[serde(default)]
    pub staged_code_checks: Vec<StoredCodeCheck>,
    #[serde(default)]
    pub staged_grading_context: Option<String>,
}

//! Core data models and error types for `tutorials-parser`.
//!
//! All serializable structures use `#[serde(rename_all = "camelCase")]` for
//! byte-compatible JSON interchange with the SAP Developers platform, Hugo
//! frontmatter, and the SAGE VS Code extension (WASM).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned during tutorial parsing, directive expansion, branch/option
/// processing, and composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "camelCase")]
pub enum ParserError {
    /// Frontmatter YAML is malformed or invalid.
    #[error("invalid frontmatter: {0}")]
    InvalidFrontmatter(String),
    /// A declared `variables:` entry or body `{{var:...}}` reference is invalid.
    #[error("invalid variable: {0}")]
    InvalidVariable(String),
    /// A v2 step heading `{time=...}` attribute has an invalid or out-of-range duration.
    #[error("invalid step time: {0}")]
    InvalidStepTime(String),
    /// Every step in the tutorial is marked `{optional}` (at least one step must be required).
    #[error("all steps optional: {0}")]
    AllStepsOptional(String),
    /// A `[BRANCH_BEGIN]` / `[BRANCH_END]` marker or `condition=` expression is invalid.
    #[error("invalid branch: {0}")]
    InvalidBranch(String),
    /// A registered directive or `> [!DETAILS]` callout violated its schema.
    #[error("invalid directive: {0}")]
    InvalidDirective(String),
    /// An `[OPTION BEGIN ... sync=...]` group has conflicting or undeclared sync keys.
    #[error("invalid option sync: {0}")]
    InvalidOptionSync(String),
}

/// Target publishing channel controlling QA-only blocks, author notes, and lint rules.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Channel {
    #[default]
    Prod,
    Qa,
    Preview,
}

/// Options passed to [`crate::compose::compose_tutorial`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeOptions {
    pub slug: String,
    #[serde(default)]
    pub channel: Channel,
    #[serde(default)]
    pub repo_name: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub allow_preview_data_urls: bool,
}

/// Automatic default derivation for a [`TutorialVariable`] from user profile fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VariableDefault {
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Interactive variable declared in tutorial frontmatter (or synthesized from `placeholders: auto`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialVariable {
    pub name: String,
    #[serde(rename = "type", alias = "varType")]
    pub var_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default = "default_true")]
    pub display: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<VariableDefault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
}

impl Default for TutorialVariable {
    fn default() -> Self {
        Self {
            name: String::new(),
            var_type: "string".to_string(),
            label: None,
            display: true,
            value: None,
            default: None,
            placeholder: None,
            max_length: None,
            required: None,
        }
    }
}

/// Parsed and normalized tutorial source frontmatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialFrontmatter {
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<i32>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser: Option<String>,
    pub level: String,
    #[serde(default)]
    pub tested_with: Vec<(String, String)>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_thread_url: Option<String>,
    #[serde(default)]
    pub variables: Vec<TutorialVariable>,
    #[serde(default)]
    pub placeholders_auto: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_tabs: Option<String>,
}

impl Default for TutorialFrontmatter {
    fn default() -> Self {
        Self {
            title: String::new(),
            description: String::new(),
            time: None,
            tags: Vec::new(),
            primary_tag: None,
            author_name: None,
            author_profile: None,
            parser: None,
            level: "beginner".to_string(),
            tested_with: Vec::new(),
            requires: Vec::new(),
            community_thread_url: None,
            variables: Vec::new(),
            placeholders_auto: false,
            sync_tabs: None,
        }
    }
}

/// One branch alternative attached to a parent tutorial step.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchOption {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    pub embedding_hint: String,
    #[serde(default)]
    pub steps: Vec<TutorialStep>,
}

/// Slim branch entry emitted in the `BranchSpecs` sidecar JSON.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchSpecBranch {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    pub embedding_hint: String,
}

/// A fork point attached to a parent step inside [`BranchSpecs`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchSpecPoint {
    pub id: String,
    pub parent_step_number: usize,
    pub group_key: String,
    #[serde(default)]
    pub branches: Vec<BranchSpecBranch>,
}

/// A step-level skip recommendation inside [`BranchSpecs`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkipSpecPoint {
    pub step_number: usize,
    pub skip_if: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

/// Sidecar branch & skip specification consumed by runtime decision endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchSpecs {
    #[serde(default)]
    pub branch_points: Vec<BranchSpecPoint>,
    #[serde(default)]
    pub skip_points: Vec<SkipSpecPoint>,
}

/// A single parsed tutorial step (v2 H3 or v1 accordion).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialStep {
    pub number: usize,
    pub title: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_minutes: Option<u32>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_if: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_point_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<BranchOption>,
}

/// Complete composed tutorial output produced by [`crate::compose::compose_tutorial`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposedTutorial {
    pub slug: String,
    pub parser_version: String,
    pub frontmatter: TutorialFrontmatter,
    pub intro: String,
    #[serde(default)]
    pub you_will_learn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerequisites: Option<String>,
    #[serde(default)]
    pub steps: Vec<TutorialStep>,
    #[serde(default)]
    pub has_os_options: bool,
    #[serde(default)]
    pub os_list: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_specs: Option<BranchSpecs>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_vr: Option<tutorials_rules_vr::ParsedRulesVr>,
}

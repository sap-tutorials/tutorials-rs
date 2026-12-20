//! Parsers and changed-slug classifiers for GitHub `repository_dispatch` (`tutorial-updated`)
//! and direct GitHub `push` webhook payloads.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::WebhookError;

/// Maximum number of tutorial slugs eligible for a fast slug-targeted rebuild.
///
/// Mirrors `tutorial-repo-dispatch.yml`:
/// - `1` slug → targeted (`slug`)
/// - `2..=20` slugs → targeted (`slugs`)
/// - `0`, `>20`, or any invalid slug → full rebuild ([`RebuildScope::Full`]).
pub const MAX_TARGETED_SLUGS: usize = 20;

/// Expected `repository_dispatch` `event_type` for tutorial content rebuilds.
pub const TUTORIAL_UPDATED_EVENT_TYPE: &str = "tutorial-updated";

/// Maximum permitted length of a tutorial slug.
pub const MAX_SLUG_LEN: usize = 128;

const ALLOWED_TUTORIAL_EXTENSIONS: &[&str] = &["md", "vr", "png", "jpg", "gif"];

/// Scope of a tutorial rebuild derived from a webhook or dispatch event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RebuildScope {
    /// Rebuild only the listed validated, deduplicated tutorial slugs (`1..=MAX_TARGETED_SLUGS`).
    SlugTargeted(Vec<String>),
    /// Rebuild the full tutorial corpus.
    Full,
}

/// Normalized representation of either a `repository_dispatch` (`tutorial-updated`) event
/// or a direct GitHub `push` webhook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedDispatchEvent {
    /// GitHub repository full name (`owner/repo`).
    pub repository: String,
    /// Normalized branch name (with any leading `refs/heads/` stripped).
    pub branch: String,
    /// Git commit SHA associated with the update.
    pub sha: String,
    /// GitHub username / pusher who triggered the update.
    pub actor: String,
    /// Target environment (`"dev"`, `"qa"`, or `"prod"`; defaults to `"prod"`).
    pub environment: String,
    /// Computed rebuild scope (targeted 1..=20 slugs vs full rebuild).
    pub scope: RebuildScope,
    /// Validated tutorial slugs whose `<slug>.md` was deleted (routed to the unpublish lane).
    pub deleted_slugs: Vec<String>,
    /// Changed `_snippets/*.md` repository-relative file paths.
    pub snippet_files: Vec<String>,
    /// Optional CI GitHub Actions run ID (forwarded when invoked from `rebuild-content.yml`).
    #[serde(default)]
    pub github_run_id: Option<String>,
    /// Optional CI GitHub Actions run number.
    #[serde(default)]
    pub github_run_number: Option<i32>,
    /// Optional CI GitHub Actions run URL.
    #[serde(default)]
    pub github_run_url: Option<String>,
    /// Optional source PR number.
    #[serde(default)]
    pub pr_number: Option<i32>,
    /// Optional source PR URL.
    #[serde(default)]
    pub pr_url: Option<String>,
}

/// Validate a tutorial slug against the canonical charset `^[a-z0-9][a-z0-9-]*$` (length `1..=128`).
///
/// Rejects empty strings, leading hyphens, uppercase letters, path separators, dots/traversal,
/// underscores, whitespace, non-ASCII characters, and slugs longer than 128 bytes.
#[must_use]
pub fn is_valid_tutorial_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_SLUG_LEN {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Normalize a Git ref such as `refs/heads/main` to `main`.
#[must_use]
fn normalize_branch(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("refs/heads/")
        .unwrap_or(trimmed)
        .to_string()
}

/// Normalize target environment against the allowlist (`dev`, `qa`, `prod`), defaulting to `"prod"`.
#[must_use]
fn normalize_environment(raw: Option<&str>) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("dev") => "dev".to_string(),
        Some("qa") => "qa".to_string(),
        Some("prod") => "prod".to_string(),
        _ => "prod".to_string(),
    }
}

/// Return `true` if `path` is a safe repository-relative `_snippets/*.md` file path.
#[must_use]
fn is_snippet_markdown_path(path: &str) -> bool {
    let p = path.trim();
    let Some(rest) = p.strip_prefix("_snippets/") else {
        return false;
    };
    if rest.contains('\\')
        || rest
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    let filename = rest.rsplit('/').next().unwrap_or("");
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".md") && filename.len() > 3
}

/// Extract `(slug, relative_file_path)` from `tutorials/<slug>/<path>.<ext>` when `<ext>` is one
/// of `md`, `vr`, `png`, `jpg`, `gif` (case-insensitive).
fn extract_tutorial_asset_path(path: &str) -> Option<(&str, &str)> {
    let p = path.trim();
    let rest = p.strip_prefix("tutorials/")?;
    let (slug, file_rel) = rest.split_once('/')?;
    if slug.is_empty()
        || file_rel.is_empty()
        || file_rel.contains('\\')
        || file_rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }

    let filename = file_rel.rsplit('/').next()?;
    let (stem, ext) = filename.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    let ext_lower = ext.to_ascii_lowercase();
    if !ALLOWED_TUTORIAL_EXTENSIONS.contains(&ext_lower.as_str()) {
        return None;
    }

    Some((slug, file_rel))
}

/// Helper deserializing either a comma-separated string or a JSON array of strings.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    Single(String),
    List(Vec<String>),
}

impl StringOrVec {
    fn into_tokens(self) -> Vec<String> {
        match self {
            Self::Single(s) => s
                .split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
            Self::List(items) => items
                .into_iter()
                .flat_map(|item| {
                    item.split(',')
                        .map(|part| part.trim().to_string())
                        .filter(|part| !part.is_empty())
                        .collect::<Vec<_>>()
                })
                .collect(),
        }
    }

    fn into_file_paths(self) -> Vec<String> {
        match self {
            Self::Single(s) => s
                .split([',', '\n'])
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
            Self::List(items) => items
                .into_iter()
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct DispatchClientPayload {
    #[serde(default)]
    repository: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default, rename = "ref")]
    git_ref: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    slugs: Option<StringOrVec>,
    #[serde(default, alias = "deletedSlugs")]
    deleted_slugs: Option<StringOrVec>,
    #[serde(default, alias = "changedFiles")]
    changed_files: Option<StringOrVec>,
    #[serde(default, alias = "githubRunId")]
    github_run_id: Option<String>,
    #[serde(default, alias = "githubRunNumber")]
    github_run_number: Option<i32>,
    #[serde(default, alias = "githubRunUrl")]
    github_run_url: Option<String>,
    #[serde(default, alias = "prNumber")]
    pr_number: Option<i32>,
    #[serde(default, alias = "prUrl")]
    pr_url: Option<String>,
}

/// Parse a GitHub `repository_dispatch` (`event_type: "tutorial-updated"`) payload or a bare
/// `client_payload` JSON object into a [`NormalizedDispatchEvent`].
///
/// Behavior:
/// - Accepts `{ "event_type": "tutorial-updated", "client_payload": { ... } }`, GitHub webhook
///   deliveries with `{ "action": "tutorial-updated", "client_payload": { ... } }`, or a bare
///   `client_payload` object directly.
/// - Normalizes `refs/heads/<branch>` → `<branch>`.
/// - Defaults `environment` to `"prod"` when absent or outside `{"dev", "qa", "prod"}`.
/// - Unions `slug` + comma-separated `slugs`, deduplicates & validates every slug, and falls back
///   to [`RebuildScope::Full`] if empty, `> MAX_TARGETED_SLUGS` (20), or if any entry fails
///   [`is_valid_tutorial_slug`].
/// - Independently validates `deleted_slugs` (keeping valid slugs only).
/// - Extracts `_snippets/*.md` paths from `changed_files`.
pub fn parse_repository_dispatch(raw_json: &[u8]) -> Result<NormalizedDispatchEvent, WebhookError> {
    let root: Value = serde_json::from_slice(raw_json)?;
    let obj = root.as_object().ok_or_else(|| {
        WebhookError::InvalidPayload("repository_dispatch payload must be a JSON object".into())
    })?;

    // Check explicit event_type (REST dispatch body) or action (GitHub webhook delivery)
    if let Some(ev_val) = obj.get("event_type") {
        let ev = ev_val.as_str().ok_or_else(|| {
            WebhookError::InvalidPayload("event_type must be a JSON string".into())
        })?;
        if ev != TUTORIAL_UPDATED_EVENT_TYPE {
            return Err(WebhookError::UnsupportedEventType(ev.to_string()));
        }
    } else if obj.contains_key("client_payload")
        && let Some(action_val) = obj.get("action")
    {
        let action = action_val
            .as_str()
            .ok_or_else(|| WebhookError::InvalidPayload("action must be a JSON string".into()))?;
        if action != TUTORIAL_UPDATED_EVENT_TYPE {
            return Err(WebhookError::UnsupportedEventType(action.to_string()));
        }
    }

    // Fallback metadata from outer GitHub webhook envelope if present
    let outer_repo = obj
        .get("repository")
        .and_then(|v| v.get("full_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let outer_actor = obj
        .get("sender")
        .and_then(|v| v.get("login"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let payload_value = if let Some(cp) = obj.get("client_payload") {
        if !cp.is_object() {
            return Err(WebhookError::InvalidPayload(
                "client_payload must be a JSON object".into(),
            ));
        }
        cp.clone()
    } else {
        root
    };

    let payload: DispatchClientPayload = serde_json::from_value(payload_value)?;

    let repository = first_non_empty([
        payload.repository.as_deref(),
        payload.repo.as_deref(),
        outer_repo.as_deref(),
    ]);

    let raw_ref = first_non_empty([payload.git_ref.as_deref(), payload.branch.as_deref()]);
    let branch = normalize_branch(&raw_ref);

    let sha = payload.sha.as_deref().unwrap_or("").trim().to_string();
    let actor = first_non_empty([payload.actor.as_deref(), outer_actor.as_deref()]);
    let environment = normalize_environment(payload.environment.as_deref());

    // Validate & union `slug` + `slugs`. Any invalid entry forces RebuildScope::Full.
    let mut slug_candidates = Vec::new();
    if let Some(single) = payload.slug {
        let trimmed = single.trim();
        if !trimmed.is_empty() {
            slug_candidates.push(trimmed.to_string());
        }
    }
    if let Some(multi) = payload.slugs {
        slug_candidates.extend(multi.into_tokens());
    }

    let mut unique_slugs = BTreeSet::new();
    let mut all_valid = true;
    for candidate in slug_candidates {
        if is_valid_tutorial_slug(&candidate) {
            unique_slugs.insert(candidate);
        } else {
            all_valid = false;
        }
    }

    let scope = if all_valid && !unique_slugs.is_empty() && unique_slugs.len() <= MAX_TARGETED_SLUGS
    {
        RebuildScope::SlugTargeted(unique_slugs.into_iter().collect())
    } else {
        RebuildScope::Full
    };

    // Independently validate deleted_slugs
    let mut deleted_set = BTreeSet::new();
    if let Some(deleted) = payload.deleted_slugs {
        for cand in deleted.into_tokens() {
            if is_valid_tutorial_slug(&cand) {
                deleted_set.insert(cand);
            }
        }
    }

    // Extract _snippets/*.md paths from changed_files
    let mut snippet_set = BTreeSet::new();
    if let Some(files) = payload.changed_files {
        for path in files.into_file_paths() {
            if is_snippet_markdown_path(&path) {
                snippet_set.insert(path);
            }
        }
    }

    Ok(NormalizedDispatchEvent {
        repository,
        branch,
        sha,
        actor,
        environment,
        scope,
        deleted_slugs: deleted_set.into_iter().collect(),
        snippet_files: snippet_set.into_iter().collect(),
        github_run_id: payload
            .github_run_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        github_run_number: payload.github_run_number.filter(|&n| n > 0),
        github_run_url: payload
            .github_run_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        pr_number: payload.pr_number.filter(|&n| n > 0),
        pr_url: payload
            .pr_url
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    })
}

fn first_non_empty<const N: usize>(candidates: [Option<&str>; N]) -> String {
    for cand in candidates.into_iter().flatten() {
        let trimmed = cand.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

#[derive(Debug, Deserialize)]
struct GitHubPushPayload {
    repository: GitHubPushRepository,
    #[serde(default, rename = "ref")]
    git_ref: String,
    #[serde(default)]
    after: String,
    #[serde(default)]
    pusher: Option<GitHubPusher>,
    #[serde(default)]
    sender: Option<GitHubSender>,
    #[serde(default)]
    commits: Vec<GitHubPushCommit>,
}

#[derive(Debug, Deserialize)]
struct GitHubPushRepository {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct GitHubPusher {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct GitHubSender {
    #[serde(default)]
    login: String,
}

#[derive(Debug, Default, Deserialize)]
struct GitHubPushCommit {
    #[serde(default)]
    added: Vec<String>,
    #[serde(default)]
    modified: Vec<String>,
    #[serde(default)]
    removed: Vec<String>,
}

/// Parse a standard GitHub `push` webhook payload into a [`NormalizedDispatchEvent`].
///
/// - Extracts changed tutorial slugs from `tutorials/<slug>/*.{md,vr,png,jpg,gif}`.
/// - Marks a slug as deleted when `tutorials/<slug>/<slug>.md` appears in `removed` and is not
///   re-added or modified later in the push.
/// - Captures `_snippets/*.md` changes across `added`, `modified`, and `removed`.
/// - Enforces the `1..=MAX_TARGETED_SLUGS` (20) targeted vs [`RebuildScope::Full`] threshold
///   (falling back to `Full` if empty, `>20`, or if any changed tutorial directory name is an
///   invalid slug).
pub fn parse_github_push_webhook(raw_json: &[u8]) -> Result<NormalizedDispatchEvent, WebhookError> {
    let payload: GitHubPushPayload = serde_json::from_slice(raw_json)?;

    let repository = payload.repository.full_name.trim().to_string();
    if repository.is_empty() {
        return Err(WebhookError::InvalidPayload(
            "push webhook missing repository.full_name".into(),
        ));
    }

    let branch = normalize_branch(&payload.git_ref);
    let sha = payload.after.trim().to_string();
    let actor = first_non_empty([
        payload.pusher.as_ref().map(|p| p.name.as_str()),
        payload.sender.as_ref().map(|s| s.login.as_str()),
    ]);

    let mut changed_slugs = BTreeSet::new();
    let mut deleted_slugs = BTreeSet::new();
    let mut snippet_files = BTreeSet::new();
    let mut has_invalid_changed_slug = false;

    for commit in &payload.commits {
        // Process removals first within a commit so same-commit add/modify wins over remove.
        for path in &commit.removed {
            let p = path.trim();
            if is_snippet_markdown_path(p) {
                snippet_files.insert(p.to_string());
                continue;
            }
            if let Some((slug, file_rel)) = extract_tutorial_asset_path(p) {
                let main_md = format!("{slug}.md");
                if file_rel == main_md {
                    if is_valid_tutorial_slug(slug) {
                        deleted_slugs.insert(slug.to_string());
                        changed_slugs.remove(slug);
                    }
                } else if !deleted_slugs.contains(slug) {
                    if is_valid_tutorial_slug(slug) {
                        changed_slugs.insert(slug.to_string());
                    } else {
                        has_invalid_changed_slug = true;
                    }
                }
            }
        }

        for path in commit.added.iter().chain(commit.modified.iter()) {
            let p = path.trim();
            if is_snippet_markdown_path(p) {
                snippet_files.insert(p.to_string());
                continue;
            }
            if let Some((slug, file_rel)) = extract_tutorial_asset_path(p) {
                if is_valid_tutorial_slug(slug) {
                    changed_slugs.insert(slug.to_string());
                    if file_rel == format!("{slug}.md") {
                        deleted_slugs.remove(slug);
                    }
                } else {
                    has_invalid_changed_slug = true;
                }
            }
        }
    }

    // Ensure any deleted tutorial (whose main <slug>.md is gone) is excluded from changed_slugs
    // even when auxiliary files (e.g. screenshots) appeared earlier in the same commit's `removed`.
    changed_slugs.retain(|slug| !deleted_slugs.contains(slug));

    let scope = if !has_invalid_changed_slug
        && !changed_slugs.is_empty()
        && changed_slugs.len() <= MAX_TARGETED_SLUGS
    {
        RebuildScope::SlugTargeted(changed_slugs.into_iter().collect())
    } else {
        RebuildScope::Full
    };

    Ok(NormalizedDispatchEvent {
        repository,
        branch,
        sha,
        actor,
        environment: "prod".to_string(),
        scope,
        deleted_slugs: deleted_slugs.into_iter().collect(),
        snippet_files: snippet_files.into_iter().collect(),
        github_run_id: None,
        github_run_number: None,
        github_run_url: None,
        pr_number: None,
        pr_url: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tutorial_slugs_strictly() {
        assert!(is_valid_tutorial_slug("a"));
        assert!(is_valid_tutorial_slug("0"));
        assert!(is_valid_tutorial_slug("cap-nodejs-start-1"));
        assert!(is_valid_tutorial_slug(&"a".repeat(128)));

        assert!(!is_valid_tutorial_slug(""));
        assert!(!is_valid_tutorial_slug(&"a".repeat(129)));
        assert!(!is_valid_tutorial_slug("-leading-dash"));
        assert!(!is_valid_tutorial_slug("Upper-Case"));
        assert!(!is_valid_tutorial_slug("under_score"));
        assert!(!is_valid_tutorial_slug("../etc/passwd"));
        assert!(!is_valid_tutorial_slug("foo/bar"));
        assert!(!is_valid_tutorial_slug("foo.bar"));
        assert!(!is_valid_tutorial_slug("foo bar"));
    }

    #[test]
    fn dispatch_single_slug_and_ref_normalization() {
        let raw = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "repository": "sap-tutorials/Tutorials",
                "ref": "refs/heads/master",
                "sha": "abc123def",
                "actor": "octocat",
                "environment": "dev",
                "slug": "cap-nodejs-start",
                "slugs": "",
                "deleted_slugs": ""
            }
        });
        let ev = parse_repository_dispatch(raw.to_string().as_bytes()).expect("parse ok");
        assert_eq!(ev.repository, "sap-tutorials/Tutorials");
        assert_eq!(ev.branch, "master");
        assert_eq!(ev.sha, "abc123def");
        assert_eq!(ev.actor, "octocat");
        assert_eq!(ev.environment, "dev");
        assert_eq!(
            ev.scope,
            RebuildScope::SlugTargeted(vec!["cap-nodejs-start".to_string()])
        );
        assert!(ev.deleted_slugs.is_empty());
        assert!(ev.snippet_files.is_empty());
    }

    #[test]
    fn dispatch_bare_client_payload_with_repo_alias_union_and_snippets() {
        let raw = serde_json::json!({
            "repo": "sap-tutorials/btp-dev-guidance",
            "ref": "refs/heads/main",
            "sha": "deadbeef",
            "actor": "author1",
            "environment": "QA",
            "slug": "tut-b",
            "slugs": "tut-a, tut-b, tut-c",
            "deleted_slugs": "old-tut, ../bad-deleted, old-tut-2",
            "changed_files": [
                "tutorials/tut-a/tut-a.md",
                "_snippets/btp-trial-setup.md",
                "_snippets/not-markdown.txt",
                "_snippets/../escape.md",
                "_snippets/shared/login.md",
                "README.md"
            ]
        });
        let ev = parse_repository_dispatch(raw.to_string().as_bytes()).expect("parse ok");
        assert_eq!(ev.repository, "sap-tutorials/btp-dev-guidance");
        assert_eq!(ev.branch, "main");
        assert_eq!(ev.environment, "qa");
        assert_eq!(
            ev.scope,
            RebuildScope::SlugTargeted(vec![
                "tut-a".to_string(),
                "tut-b".to_string(),
                "tut-c".to_string()
            ])
        );
        assert_eq!(
            ev.deleted_slugs,
            vec!["old-tut".to_string(), "old-tut-2".to_string()]
        );
        assert_eq!(
            ev.snippet_files,
            vec![
                "_snippets/btp-trial-setup.md".to_string(),
                "_snippets/shared/login.md".to_string()
            ]
        );
    }

    #[test]
    fn dispatch_over_20_slugs_falls_back_to_full() {
        let exact_20: String = (1..=20)
            .map(|i| format!("tut-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let raw_20 = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": { "slugs": exact_20 }
        });
        let ev_20 = parse_repository_dispatch(raw_20.to_string().as_bytes()).expect("parse 20");
        match ev_20.scope {
            RebuildScope::SlugTargeted(list) => assert_eq!(list.len(), 20),
            RebuildScope::Full => panic!("20 slugs must stay SlugTargeted"),
        }

        let over_20: String = (1..=21)
            .map(|i| format!("tut-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let raw_21 = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": { "slugs": over_20 }
        });
        let ev_21 = parse_repository_dispatch(raw_21.to_string().as_bytes()).expect("parse 21");
        assert_eq!(ev_21.scope, RebuildScope::Full);
    }

    #[test]
    fn dispatch_invalid_slug_falls_back_to_full_while_preserving_deleted_slugs() {
        let raw = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": {
                "slugs": "good-slug,Bad_Slug",
                "deleted_slugs": "removed-ok"
            }
        });
        let ev = parse_repository_dispatch(raw.to_string().as_bytes()).expect("parse ok");
        assert_eq!(ev.scope, RebuildScope::Full);
        assert_eq!(ev.deleted_slugs, vec!["removed-ok".to_string()]);
    }

    #[test]
    fn dispatch_unknown_or_missing_environment_defaults_to_prod() {
        let raw_missing = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": { "slug": "cap-start" }
        });
        let ev_missing = parse_repository_dispatch(raw_missing.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_missing.environment, "prod");

        let raw_unknown = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": { "slug": "cap-start", "environment": "staging" }
        });
        let ev_unknown = parse_repository_dispatch(raw_unknown.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_unknown.environment, "prod");
    }

    #[test]
    fn dispatch_rejects_unsupported_event_type() {
        let raw = serde_json::json!({
            "event_type": "other-event",
            "client_payload": { "slug": "cap-start" }
        });
        let err = parse_repository_dispatch(raw.to_string().as_bytes()).unwrap_err();
        assert!(matches!(err, WebhookError::UnsupportedEventType(ev) if ev == "other-event"));
    }

    #[test]
    fn push_webhook_extracts_added_modified_removed_and_snippets() {
        let raw = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "0123456789abcdef",
            "repository": { "full_name": "sap-tutorials/hana-cloud" },
            "pusher": { "name": "devrel-bot" },
            "commits": [
                {
                    "added": [
                        "tutorials/hana-new/hana-new.md",
                        "tutorials/hana-new/screen1.png",
                        "README.md"
                    ],
                    "modified": [
                        "tutorials/hana-quiz/rules.vr",
                        "tutorials/hana-img/diagram.JPG",
                        "tutorials/hana-gif/anim.gif",
                        "_snippets/hana-login.md",
                        "docs/notes.md"
                    ],
                    "removed": [
                        "tutorials/hana-retired/screen.png",
                        "tutorials/hana-retired/hana-retired.md",
                        "tutorials/hana-keep/unused.png"
                    ]
                }
            ]
        });

        let ev = parse_github_push_webhook(raw.to_string().as_bytes()).expect("parse push ok");
        assert_eq!(ev.repository, "sap-tutorials/hana-cloud");
        assert_eq!(ev.branch, "main");
        assert_eq!(ev.sha, "0123456789abcdef");
        assert_eq!(ev.actor, "devrel-bot");
        assert_eq!(ev.environment, "prod");
        assert_eq!(
            ev.scope,
            RebuildScope::SlugTargeted(vec![
                "hana-gif".to_string(),
                "hana-img".to_string(),
                "hana-keep".to_string(),
                "hana-new".to_string(),
                "hana-quiz".to_string(),
            ])
        );
        assert_eq!(ev.deleted_slugs, vec!["hana-retired".to_string()]);
        assert_eq!(
            ev.snippet_files,
            vec!["_snippets/hana-login.md".to_string()]
        );
    }

    #[test]
    fn push_webhook_readded_slug_is_not_deleted() {
        let raw = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "ffff",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "pusher": { "name": "alice" },
            "commits": [
                {
                    "removed": ["tutorials/revived-tut/revived-tut.md"]
                },
                {
                    "added": ["tutorials/revived-tut/revived-tut.md"]
                }
            ]
        });
        let ev = parse_github_push_webhook(raw.to_string().as_bytes()).expect("parse ok");
        assert_eq!(
            ev.scope,
            RebuildScope::SlugTargeted(vec!["revived-tut".to_string()])
        );
        assert!(ev.deleted_slugs.is_empty());
    }

    #[test]
    fn push_webhook_ignores_non_tutorial_files_and_enforces_threshold() {
        let raw_non_tut = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "1111",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "pusher": { "name": "bob" },
            "commits": [{
                "added": ["LICENSE", "tutorials/foo/notes.txt", ".github/workflows/ci.yml"]
            }]
        });
        let ev = parse_github_push_webhook(raw_non_tut.to_string().as_bytes()).expect("ok");
        assert_eq!(ev.scope, RebuildScope::Full);
        assert!(ev.deleted_slugs.is_empty());
        assert!(ev.snippet_files.is_empty());

        let added_21: Vec<String> = (1..=21)
            .map(|i| format!("tutorials/s-{i}/s-{i}.md"))
            .collect();
        let raw_21 = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "2222",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "pusher": { "name": "bob" },
            "commits": [{ "added": added_21 }]
        });
        let ev_21 = parse_github_push_webhook(raw_21.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_21.scope, RebuildScope::Full);
    }

    #[test]
    fn dispatch_empty_slugs_array_slugs_webhook_envelope_and_invalid_json() {
        let empty = serde_json::json!({
            "event_type": "tutorial-updated",
            "client_payload": { "slug": "", "slugs": "" }
        });
        let ev_empty = parse_repository_dispatch(empty.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_empty.scope, RebuildScope::Full);

        let gh_delivery = serde_json::json!({
            "action": "tutorial-updated",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "sender": { "login": "gh-bot" },
            "client_payload": {
                "slugs": ["tut-2", "tut-1"],
                "ref": "main"
            }
        });
        let ev_gh = parse_repository_dispatch(gh_delivery.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_gh.repository, "sap-tutorials/Tutorials");
        assert_eq!(ev_gh.actor, "gh-bot");
        assert_eq!(ev_gh.branch, "main");
        assert_eq!(
            ev_gh.scope,
            RebuildScope::SlugTargeted(vec!["tut-1".to_string(), "tut-2".to_string()])
        );

        assert!(matches!(
            parse_repository_dispatch(b"[]"),
            Err(WebhookError::InvalidPayload(_))
        ));
        assert!(matches!(
            parse_repository_dispatch(b"{not-json"),
            Err(WebhookError::InvalidJson(_))
        ));

        // Verify camelCase serialization contract
        let serialized = serde_json::to_value(&ev_gh).expect("serialize");
        assert!(serialized.get("deletedSlugs").is_some());
        assert!(serialized.get("snippetFiles").is_some());
    }

    #[test]
    fn push_webhook_handles_invalid_slug_later_removal_and_missing_repo() {
        let raw_bad_slug = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "aaaa",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "commits": [{
                "added": ["tutorials/good-slug/good-slug.md", "tutorials/Bad_Slug/Bad_Slug.md"]
            }]
        });
        let ev_bad = parse_github_push_webhook(raw_bad_slug.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_bad.scope, RebuildScope::Full);

        let raw_mod_then_rm = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "bbbb",
            "repository": { "full_name": "sap-tutorials/Tutorials" },
            "commits": [
                { "modified": ["tutorials/foo/foo.md"] },
                { "removed": ["tutorials/foo/foo.md"] }
            ]
        });
        let ev_rm = parse_github_push_webhook(raw_mod_then_rm.to_string().as_bytes()).expect("ok");
        assert_eq!(ev_rm.scope, RebuildScope::Full);
        assert_eq!(ev_rm.deleted_slugs, vec!["foo".to_string()]);

        let raw_empty_repo = serde_json::json!({
            "ref": "refs/heads/main",
            "after": "cccc",
            "repository": { "full_name": "   " },
            "commits": []
        });
        assert!(matches!(
            parse_github_push_webhook(raw_empty_repo.to_string().as_bytes()),
            Err(WebhookError::InvalidPayload(_))
        ));
    }
}

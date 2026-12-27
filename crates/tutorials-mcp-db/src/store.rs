//! Storage trait [`McpStore`] and shared dialect-agnostic domain helpers
//! (tag formatting, persona scoring, Kahn learning-path reasoner, timestamp & JSON parsing).

use crate::error::McpDbError;
use crate::models::{
    ChannelHit, CommunityEventHit, CompletedStepsResult, ConceptResource, JwtPrincipalClaims,
    JwtTokenKind, KgCommunityResult, KgLearningPathResult, KgLearningPathStep,
    KgNeighborhoodResult, KgSearchConceptsResult, MissionDetail, MissionListItem, MyEventItem,
    MyMemoriesResult, MyMissionItem, MyTutorialItem, OwnedTutorialItem, PatValidationResult,
    RecommendedItem, ResolvedUser, ResourceListEntry, SapTermHit, SearchTutorialHit,
    SharedConceptItem, SlugAvailability, TaxonomyTagItem, TechEdSessionHit, TutorialContentBlob,
    TutorialFeedbackItem, TutorialResource, TutorialSummary,
};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use std::collections::{HashMap, HashSet};

/// Canonical Joule Memory categories in deterministic display order.
pub const MEMORY_CATEGORIES: [&str; 4] = [
    "tech_stack",
    "environment_tooling",
    "response_preferences",
    "learning_goals",
];

/// Privileged application roles stripped from non-`sap.default` human tokens
/// (exact parity with `PRIVILEGED_PRINCIPAL_ROLES` in `packages/core/provider-principal.js`).
pub const PRIVILEGED_PRINCIPAL_ROLES: [&str; 9] = [
    "Admin",
    "SuperAdmin",
    "ContentAuthor",
    "Tutorial.Author",
    "KnowledgeGraph.Admin",
    "PersonalDataManagerUser",
    "DataRetentionManagerUser",
    "ConsolidationScope",
    "MobileApp",
];

/// Maximum rows returned by `list_resource_slugs` (matches `mcp-resources.js#RESOURCE_LIST_CAP`).
pub const RESOURCE_LIST_CAP: usize = 500;

/// Backend store abstraction implemented by [`crate::HanaMcpStore`] (production SAP HANA)
/// and [`crate::InMemoryMcpStore`] (offline unit & HTTP integration testing).
#[async_trait]
pub trait McpStore: Send + Sync {
    /// Verify database connectivity (`SELECT 1 FROM DUMMY` on HANA).
    async fn health_check(&self) -> Result<(), McpDbError>;

    /// Perform a fresh (non-cached) PAT validation against `PATs` + `Users` + `AdminGrants`.
    ///
    /// Checks SHA-256 hex digest, non-revoked, non-expired, non-anonymized user, maps
    /// `read`/`write`/`admin` scopes, and triggers a non-blocking `LASTUSEDAT` update.
    async fn validate_pat(&self, raw_pat: &str) -> Result<PatValidationResult, McpDbError>;

    /// Resolve a JWT caller via `(issuer, subject)` in `UserIdentities`, falling back to
    /// `Users.sapId` ONLY when `claims` satisfies [`is_sap_default_principal`] (#3306).
    /// Strips privileged roles when `claims` is not an XSUAA `sap.default` principal.
    async fn resolve_jwt_user(
        &self,
        claims: &JwtPrincipalClaims,
    ) -> Result<ResolvedUser, McpDbError>;

    /// Check whether a tutorial slug exists, is not `INACTIVE`, and is visible to the caller
    /// (`VISIBILITY != 'ROLE_GATED'` unless `has_prerelease`).
    async fn tutorial_visible_to(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<bool, McpDbError>;

    /// List the signed-in user's tutorials filtered by `status` (`in_progress` | `completed` | `all`).
    async fn get_my_tutorials(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyTutorialItem>, McpDbError>;

    /// List the signed-in user's missions filtered by `status` (`in_progress` | `completed` | `not_started` | `all`).
    async fn get_my_missions(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyMissionItem>, McpDbError>;

    /// List events for the signed-in user filtered by `when` (`upcoming` | `past` | `registered`).
    async fn get_my_events(
        &self,
        user_id: &str,
        when: &str,
        limit: usize,
    ) -> Result<Vec<MyEventItem>, McpDbError>;

    /// Return completed step numbers for one tutorial, honoring `ROLE_GATED` visibility.
    async fn get_my_completed_steps(
        &self,
        user_id: &str,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<CompletedStepsResult, McpDbError>;

    /// Load the raw gzipped tutorial content BLOB for step slicing.
    ///
    /// `format = "markdown"` reads `SOURCECONTENT` only; `format = "html"` reads `CONTENT` only.
    /// Zero cross-format fallback. Reads `ContentCurrent` first, then active `ContentFiles`,
    /// and attaches optional `RepoCatalog` provenance (`repo_name`, `repo_branch`).
    async fn load_tutorial_blob(
        &self,
        slug: &str,
        format: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialContentBlob>, McpDbError>;

    /// List tutorials owned/authored by `user` (`filter`: `all` | `needs_review`).
    async fn get_my_owned_tutorials(
        &self,
        user: &ResolvedUser,
        filter: &str,
        limit: usize,
    ) -> Result<Vec<OwnedTutorialItem>, McpDbError>;

    /// Return learner feedback for a tutorial owned by `user` (or any tutorial for Admins).
    async fn get_my_tutorial_feedback(
        &self,
        user: &ResolvedUser,
        slug: &str,
        limit: usize,
    ) -> Result<Vec<TutorialFeedbackItem>, McpDbError>;

    /// Case-insensitive slug availability check against `Tutorials`.
    async fn check_slug_available(&self, slug: &str) -> Result<SlugAvailability, McpDbError>;

    /// Substring search over canonical `Tags` taxonomy (`name`, `label`, `titlePath`, `mdFormat`).
    async fn search_taxonomy_tags(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<TaxonomyTagItem>, McpDbError>;

    /// Return the developer's Joule Memory settings and active items (optionally filtered by category).
    async fn get_my_memories(
        &self,
        user_id: &str,
        category: Option<&str>,
    ) -> Result<MyMemoriesResult, McpDbError>;

    // ---- Public /mcp/search ----

    /// Search active, visible tutorials by free-text query, primary tags, and experience level.
    async fn search_tutorials(
        &self,
        query: Option<&str>,
        tags: &[String],
        experience: Option<&str>,
        limit: usize,
        has_prerelease: bool,
    ) -> Result<Vec<SearchTutorialHit>, McpDbError>;

    /// List published missions with tutorial counts, optionally filtered by `primaryTag`.
    async fn list_missions(
        &self,
        tags: &[String],
        limit: usize,
    ) -> Result<Vec<MissionListItem>, McpDbError>;

    /// Fetch a published mission by slug with its ordered, visible tutorial list.
    async fn get_mission(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<MissionDetail>, McpDbError>;

    /// Fetch an active, visible tutorial by slug with its ordered active steps.
    async fn get_tutorial(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialSummary>, McpDbError>;

    /// Search the public `CommunityEvents` catalog.
    async fn search_events(
        &self,
        query: Option<&str>,
        event_type: Option<&str>,
        region: Option<&str>,
        upcoming_only: bool,
        limit: usize,
    ) -> Result<Vec<CommunityEventHit>, McpDbError>;

    /// Search the public SAP TechEd session catalog (separate NCLOB `abstract` read on HANA).
    async fn search_teched(
        &self,
        query: Option<&str>,
        venue: Option<&str>,
        track: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TechEdSessionHit>, McpDbError>;

    /// Search the published, non-BROKEN external `Channels` catalog.
    async fn search_channels(
        &self,
        query: Option<&str>,
        category: Option<&str>,
        platform: Option<&str>,
        owner_scope: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ChannelHit>, McpDbError>;

    /// Public-safe lexical lookup against SAP Naming Center (`NamingEntries` + `NamingTermMappings`).
    async fn lookup_sap_term(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SapTermHit>, McpDbError>;

    // ---- Public /mcp/graph ----

    /// Concepts taught by BOTH `slug_a` and `slug_b`.
    async fn kg_shared_concepts(
        &self,
        slug_a: &str,
        slug_b: &str,
    ) -> Result<Vec<SharedConceptItem>, McpDbError>;

    /// Four-arm KG neighborhood (`prerequisites`, `what_to_learn_next`, `shared_concepts`, `teaches`).
    async fn kg_neighborhood(
        &self,
        slug: &str,
        depth: usize,
        has_prerelease: bool,
    ) -> Result<KgNeighborhoodResult, McpDbError>;

    /// Free-text search over ACTIVE KG concepts and the visible tutorials that teach them.
    async fn kg_search_concepts(
        &self,
        query: &str,
        max_concepts: usize,
        max_tutorials: usize,
        has_prerelease: bool,
    ) -> Result<KgSearchConceptsResult, McpDbError>;

    /// Read-only Louvain community lookup by stable `communityFingerprint`.
    async fn kg_community(
        &self,
        community_fingerprint: &str,
    ) -> Result<KgCommunityResult, McpDbError>;

    /// Ordered prerequisite chain / `next-best` frontier for a goal (`tutorial` | `mission` | `group` | `next-best`).
    async fn kg_learning_path(
        &self,
        goal: &str,
        goal_type: &str,
        user_id: Option<&str>,
        has_prerelease: bool,
    ) -> Result<KgLearningPathResult, McpDbError>;

    // ---- Authenticated /mcp/homepage recommendations ----

    /// Persona-ranked tutorial recommendations from `HomepageForYouCandidates`.
    async fn get_my_recommended_tutorials(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError>;

    /// Persona-ranked mission recommendations from `HomepageForYouCandidates`.
    async fn get_my_recommended_missions(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError>;

    /// Recent SAP Developer YouTube videos from `com.sap.developers.ims.external.Videos`.
    async fn get_recent_videos(
        &self,
        _limit: usize,
    ) -> Result<Vec<crate::models::RecentVideoItem>, McpDbError> {
        Ok(Vec::new())
    }

    // ---- MCP Resources (`tutorial://`, `mission://`, `concept://`) ----

    /// List resource slugs/URIs for `kind` in `("tutorial" | "mission" | "concept")`.
    async fn list_resource_slugs(
        &self,
        kind: &str,
        has_prerelease: bool,
        limit: usize,
    ) -> Result<Vec<ResourceListEntry>, McpDbError>;

    /// Read a `tutorial://{slug}` resource envelope (fail-open empty envelope when absent/hidden).
    async fn read_tutorial_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<TutorialResource, McpDbError>;

    /// Read a `mission://{slug}` resource envelope (fail-open empty envelope when absent/unpublished).
    async fn read_mission_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<MissionDetail, McpDbError>;

    /// Read a `concept://{id}` resource envelope by UUID first, then lowercase slug (`status='ACTIVE'`).
    async fn read_concept_resource(&self, id_or_slug: &str) -> Result<ConceptResource, McpDbError>;
}

// ---------------------------------------------------------------------------
// Shared pure domain helpers (used by both InMemoryMcpStore and HanaMcpStore)
// ---------------------------------------------------------------------------

/// Return sort order index for a Joule Memory category.
#[must_use]
pub fn memory_category_order(category: &str) -> usize {
    MEMORY_CATEGORIES
        .iter()
        .position(|&c| c == category)
        .unwrap_or(99)
}

/// Returns `true` when `scopes` includes bare `Tutorial.PreRelease` (PAT scope).
#[must_use]
pub fn has_prerelease_scope(scopes: &[String]) -> bool {
    scopes.iter().any(|s| s == "Tutorial.PreRelease")
}

/// Returns `true` when `scopes` grants `Tutorial.PreRelease` for this caller:
/// - PAT callers (`is_pat == true`): exact `"Tutorial.PreRelease"`
/// - JWT callers (`is_pat == false`): exact `<xsappname>.Tutorial.PreRelease` (never foreign apps).
#[must_use]
pub fn has_local_prerelease_scope(
    scopes: &[String],
    xsappname: Option<&str>,
    is_pat: bool,
) -> bool {
    if is_pat {
        return has_prerelease_scope(scopes);
    }
    let Some(app) = xsappname.filter(|a| !a.is_empty()) else {
        return false;
    };
    let expected = format!("{app}.Tutorial.PreRelease");
    scopes.iter().any(|s| s == &expected)
}

/// Returns `true` when `s` matches a hyphenated UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
/// Used to reject SCIM-UUID-shaped IAS `user_uuid` claims from being treated as canonical SAP IDs.
#[must_use]
pub fn is_scim_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// Returns `true` iff `s` matches the canonical SAP ID regex `^[CIDPS][0-9]{5,12}$`
/// (`SAP_ID` in `packages/core/provider-principal.js`).
#[must_use]
pub fn is_canonical_sap_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if !(6..=13).contains(&bytes.len()) {
        return false;
    }
    matches!(bytes[0], b'C' | b'I' | b'D' | b'P' | b'S')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

/// Port of `isSapDefaultPrincipal` (`packages/core/provider-principal.js`):
/// returns `true` iff the token was issued by XSUAA with signed `origin == "sap.default"`
/// AND its raw `user_uuid` (never `user_name` / `preferred_username`) matches `^[CIDPS][0-9]{5,12}$`.
#[must_use]
pub fn is_sap_default_principal(claims: &JwtPrincipalClaims) -> bool {
    claims.kind == JwtTokenKind::Xsuaa
        && claims.origin.as_deref() == Some("sap.default")
        && claims.user_uuid.as_deref().is_some_and(is_canonical_sap_id)
}

/// Return the canonical `Users.sapId` eligible for Tier-2 lookup (`#3306`), or `None` when
/// the caller is not a verified XSUAA `sap.default` principal.
#[must_use]
pub fn tier2_sap_id_for_principal(claims: &JwtPrincipalClaims) -> Option<&str> {
    if is_sap_default_principal(claims) {
        claims.user_uuid.as_deref()
    } else {
        None
    }
}

/// Enforce `enforceSapDefaultPrivilegedRoles` (`packages/core/provider-principal.js`) on JWT scopes:
/// strips all [`PRIVILEGED_PRINCIPAL_ROLES`] when the caller is not an XSUAA `sap.default` principal.
#[must_use]
pub fn sanitize_jwt_scopes(claims: &JwtPrincipalClaims) -> Vec<String> {
    if is_sap_default_principal(claims) {
        return claims.scopes.clone();
    }
    claims
        .scopes
        .iter()
        .filter(|scope| !is_privileged_role_scope(scope, claims.xsappname.as_deref()))
        .cloned()
        .collect()
}

fn is_privileged_role_scope(scope: &str, xsappname: Option<&str>) -> bool {
    for role in PRIVILEGED_PRINCIPAL_ROLES {
        if scope == role {
            return true;
        }
        if let Some(app) = xsappname.filter(|a| !a.is_empty())
            && let Some(local) = scope.strip_prefix(app).and_then(|r| r.strip_prefix('.'))
            && local == role
        {
            return true;
        }
        if scope
            .strip_suffix(role)
            .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return true;
        }
    }
    false
}

/// Convert a tag's `titlePath` into the canonical IMS markdown key (`mdFormat`).
///
/// Mirrors `packages/core/tag-md-format.js#titlePathToMdFormat`:
/// splits on `:` or `/`, takes first and last segments, trims each, replaces every
/// non-ASCII-alphanumeric character with `-`, lowercases, and joins with `>`.
#[must_use]
pub fn title_path_to_md_format(title_path: &str) -> String {
    if title_path.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = title_path.split([':', '/']).collect();
    let normalize = |seg: &str| -> String {
        seg.trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect()
    };
    if parts.len() == 1 {
        normalize(parts[0])
    } else {
        format!(
            "{}>{}",
            normalize(parts[0]),
            normalize(parts[parts.len() - 1])
        )
    }
}

/// Parse a CDS `array of String` column stored as a JSON string array on HANA/SQLite.
#[must_use]
pub fn parse_json_string_array(raw: Option<&str>) -> Vec<String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    if s.starts_with('[')
        && let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(s)
    {
        return arr
            .into_iter()
            .filter_map(|v| match v {
                serde_json::Value::String(st) => Some(st),
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect();
    }
    Vec::new()
}

/// Parse RFC3339 or HANA timestamp/date strings into a UTC `DateTime`.
#[must_use]
pub fn parse_timestamp_utc(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(ndt.and_utc());
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        return nd.and_hms_opt(0, 0, 0).map(|ndt| ndt.and_utc());
    }
    None
}

/// Compute `(days_since_review, needs_review)` matching `mcp-progress-store.js` (`>= 120` days or unreviewed).
#[must_use]
pub fn compute_review_freshness(
    reviewed_date: Option<&str>,
    now: DateTime<Utc>,
) -> (Option<i32>, bool) {
    let days = reviewed_date
        .and_then(parse_timestamp_utc)
        .map(|dt| ((now - dt).num_seconds().max(0) / 86_400) as i32);
    let needs_review = days.is_none_or(|d| d >= 120);
    (days, needs_review)
}

// ---------------------------------------------------------------------------
// Shared persona scoring (matches srv/lib/homepage/persona-scoring.js)
// ---------------------------------------------------------------------------

/// User learning preferences used to score `HomepageForYouCandidates`.
#[derive(Debug, Clone, Default)]
pub struct PersonaProfile {
    pub role: Option<String>,
    pub deployment: Option<String>,
}

/// Normalized candidate row from `HomepageForYouCandidates`.
#[derive(Debug, Clone, Default)]
pub struct ForYouCandidateRow {
    pub kind: String,
    pub target_slug: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub persona_tags: Vec<String>,
    pub persona_weight: i32,
    pub persona_hidden: Vec<String>,
    pub sort_order: Option<i32>,
    pub active: bool,
}

fn any_tag_matches_profile(tags: &[String], profile: &PersonaProfile) -> bool {
    for tag in tags {
        if let Some((field, value)) = tag.split_once(':') {
            if field.is_empty() {
                continue;
            }
            let matched = match field {
                "role" => profile.role.as_deref() == Some(value),
                "deployment" => profile.deployment.as_deref() == Some(value),
                _ => false,
            };
            if matched {
                return true;
            }
        }
    }
    false
}

/// Rank active `HomepageForYouCandidates` for `kind` (`"tutorial"` or `"mission"`).
///
/// Mirrors `srv/lib/mcp-homepage-tools.js#fetchRankedCandidates`:
/// 1. Filter active candidates for `kind`, excluding `persona_hidden` matches.
/// 2. If any match `persona_tags`, sort by `(persona_weight DESC, sort_order ASC, title ASC)`.
/// 3. Fallback when no persona tags match: unweighted active non-hidden pool sorted by `sort_order ASC`.
#[must_use]
pub fn rank_for_you_candidates(
    candidates: &[ForYouCandidateRow],
    profile: &PersonaProfile,
    kind: &str,
    limit: usize,
) -> Vec<RecommendedItem> {
    let active_for_kind: Vec<&ForYouCandidateRow> = candidates
        .iter()
        .filter(|c| {
            c.active && c.kind == kind && !any_tag_matches_profile(&c.persona_hidden, profile)
        })
        .collect();

    let mut matched: Vec<(&ForYouCandidateRow, i32)> = active_for_kind
        .iter()
        .copied()
        .filter(|c| any_tag_matches_profile(&c.persona_tags, profile))
        .map(|c| (c, c.persona_weight))
        .collect();

    let to_item = |c: &ForYouCandidateRow| RecommendedItem {
        slug: c.target_slug.clone(),
        title: c.title.clone(),
        description: c.description.clone(),
    };

    if !matched.is_empty() {
        matched.sort_by(|(a, sa), (b, sb)| {
            sb.cmp(sa)
                .then_with(|| {
                    a.sort_order
                        .unwrap_or(100)
                        .cmp(&b.sort_order.unwrap_or(100))
                })
                .then_with(|| {
                    a.title
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.title.as_deref().unwrap_or(""))
                })
        });
        return matched
            .into_iter()
            .take(limit)
            .map(|(c, _)| to_item(c))
            .collect();
    }

    let mut fallback = active_for_kind;
    fallback.sort_by(|a, b| {
        a.sort_order
            .unwrap_or(100)
            .cmp(&b.sort_order.unwrap_or(100))
            .then_with(|| {
                a.title
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.title.as_deref().unwrap_or(""))
            })
    });
    fallback.into_iter().take(limit).map(to_item).collect()
}

// ---------------------------------------------------------------------------
// Shared Kahn learning-path reasoner (matches packages/kg/learning-path.js)
// ---------------------------------------------------------------------------

const LP_MAX_DEPTH: usize = 6;
const LP_MAX_NODES: usize = 200;
const LP_DEFAULT_NEXT_BEST_LIMIT: usize = 5;

/// Concept `requires` edge (`source` requires `target` as a prerequisite).
#[derive(Debug, Clone)]
pub struct RequiresEdge {
    pub source: String,
    pub target: String,
    pub confidence: f64,
}

/// Graph snapshot passed to [`compute_learning_path`].
#[derive(Debug, Clone, Default)]
pub struct LearningPathGraph {
    pub goal_concepts: Vec<String>,
    pub requires: Vec<RequiresEdge>,
    /// Map from concept slug -> tutorial slugs teaching that concept.
    pub teaches: HashMap<String, Vec<String>>,
    /// Optional PageRank / quality score per tutorial slug.
    pub tutorial_rank: HashMap<String, f64>,
    pub completed_tutorials: HashSet<String>,
}

/// Pure, deterministic Kahn topological-sort learning-path reasoner.
///
/// Mirrors `packages/kg/learning-path.js#computeLearningPath`.
#[must_use]
pub fn compute_learning_path(
    goal_type: &str,
    goal: &str,
    learned_concepts: &[String],
    partial_concepts: &[String],
    graph: &LearningPathGraph,
    next_best_limit: Option<usize>,
) -> KgLearningPathResult {
    let learned: HashSet<&str> = learned_concepts.iter().map(String::as_str).collect();
    let partial: HashSet<&str> = partial_concepts.iter().map(String::as_str).collect();
    let personalized = !learned.is_empty() || !partial.is_empty();
    let cap = next_best_limit
        .filter(|&n| n > 0)
        .unwrap_or(LP_DEFAULT_NEXT_BEST_LIMIT);

    // prereq_of: source -> [(target, confidence)]
    let mut prereq_of: HashMap<&str, Vec<(&str, f64)>> = HashMap::new();
    for edge in &graph.requires {
        prereq_of
            .entry(edge.source.as_str())
            .or_default()
            .push((edge.target.as_str(), edge.confidence));
    }

    if goal_type == "next-best" {
        let mut candidates: Vec<&str> = graph
            .teaches
            .keys()
            .map(String::as_str)
            .filter(|&c| {
                !learned.contains(c)
                    && prereq_of
                        .get(c)
                        .map(|ps| ps.iter().all(|(p, _)| learned.contains(p)))
                        .unwrap_or(true)
            })
            .collect();
        candidates.sort_unstable();

        let mut steps: Vec<KgLearningPathStep> = Vec::new();
        let mut placed: HashSet<String> = HashSet::new();
        for concept in candidates {
            if steps.len() >= cap {
                break;
            }
            let Some(best) = pick_best_tutorial(
                graph.teaches.get(concept),
                &graph.tutorial_rank,
                &graph.completed_tutorials,
            ) else {
                continue;
            };
            if !placed.insert(best.clone()) {
                continue;
            }
            steps.push(KgLearningPathStep {
                order: (steps.len() + 1) as i32,
                tutorial_slug: best,
                teaches_concepts: vec![concept.to_owned()],
                satisfies_prereq_for: Vec::new(),
                already_partial: partial.contains(concept),
            });
        }
        return KgLearningPathResult {
            goal_type: goal_type.to_owned(),
            goal: goal.to_owned(),
            total_steps: steps.len() as i32,
            cycles_broken: 0,
            truncated: false,
            personalized,
            steps,
        };
    }

    // 1. Backward requires-closure from goal_concepts (bounded by depth & node count).
    let mut closure: HashSet<&str> = HashSet::new();
    let mut frontier: Vec<&str> = graph.goal_concepts.iter().map(String::as_str).collect();
    frontier.sort_unstable();
    frontier.dedup();
    let mut depth = 0usize;
    let mut truncated = false;

    while !frontier.is_empty() && depth <= LP_MAX_DEPTH && closure.len() < LP_MAX_NODES {
        let mut next: Vec<&str> = Vec::new();
        for c in frontier {
            if closure.len() >= LP_MAX_NODES {
                truncated = true;
                break;
            }
            if closure.insert(c)
                && let Some(prereqs) = prereq_of.get(c)
            {
                for &(target, _) in prereqs {
                    if !closure.contains(target) {
                        next.push(target);
                    }
                }
            }
        }
        next.sort_unstable();
        next.dedup();
        frontier = next;
        depth += 1;
    }
    if !frontier.is_empty() {
        truncated = true;
    }

    // 2. Subtract learned concepts.
    let remaining: HashSet<&str> = closure
        .into_iter()
        .filter(|c| !learned.contains(c))
        .collect();

    // 3. Kahn topological sort with lowest-confidence edge breaking on cycles.
    let (ordered, cycles_broken) = topo_sort(&remaining, &prereq_of);

    // 4. Map ordered concepts -> best tutorial, deduplicating to earliest position.
    let mut placed_idx: HashMap<String, usize> = HashMap::new();
    let mut steps: Vec<KgLearningPathStep> = Vec::new();

    for concept in ordered {
        let Some(best) = pick_best_tutorial(
            graph.teaches.get(concept),
            &graph.tutorial_rank,
            &graph.completed_tutorials,
        ) else {
            continue;
        };
        if let Some(&idx) = placed_idx.get(&best) {
            let step = &mut steps[idx];
            if !step.teaches_concepts.iter().any(|c| c == concept) {
                step.teaches_concepts.push(concept.to_owned());
            }
            if partial.contains(concept) {
                step.already_partial = true;
            }
            continue;
        }
        let idx = steps.len();
        placed_idx.insert(best.clone(), idx);
        steps.push(KgLearningPathStep {
            order: (idx + 1) as i32,
            tutorial_slug: best,
            teaches_concepts: vec![concept.to_owned()],
            satisfies_prereq_for: Vec::new(),
            already_partial: partial.contains(concept),
        });
    }

    // Populate satisfies_prereq_for (concept slugs in the returned path that require one of this step's concepts).
    let mut concept_to_step: HashMap<String, usize> = HashMap::new();
    for (idx, step) in steps.iter().enumerate() {
        for c in &step.teaches_concepts {
            concept_to_step.insert(c.clone(), idx);
        }
    }
    let path_concepts: Vec<String> = concept_to_step.keys().cloned().collect();
    for source in path_concepts {
        if let Some(prereqs) = prereq_of.get(source.as_str()) {
            for &(target, _) in prereqs {
                if let Some(&target_step_idx) = concept_to_step.get(target) {
                    let s = &mut steps[target_step_idx];
                    if !s.satisfies_prereq_for.iter().any(|x| x == &source) {
                        s.satisfies_prereq_for.push(source.clone());
                    }
                }
            }
        }
    }
    for s in &mut steps {
        s.satisfies_prereq_for.sort();
    }

    KgLearningPathResult {
        goal_type: goal_type.to_owned(),
        goal: goal.to_owned(),
        total_steps: steps.len() as i32,
        cycles_broken,
        truncated,
        personalized,
        steps,
    }
}

fn pick_best_tutorial(
    tutorial_slugs: Option<&Vec<String>>,
    tutorial_rank: &HashMap<String, f64>,
    completed: &HashSet<String>,
) -> Option<String> {
    let mut candidates: Vec<&String> = tutorial_slugs?
        .iter()
        .filter(|t| !completed.contains(t.as_str()))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| {
        let ra = tutorial_rank.get(a.as_str()).copied().unwrap_or(0.0);
        let rb = tutorial_rank.get(b.as_str()).copied().unwrap_or(0.0);
        rb.total_cmp(&ra).then_with(|| a.cmp(b))
    });
    Some(candidates[0].clone())
}

fn topo_sort<'a>(
    remaining: &HashSet<&'a str>,
    prereq_of: &HashMap<&'a str, Vec<(&'a str, f64)>>,
) -> (Vec<&'a str>, i32) {
    #[derive(Clone)]
    struct Edge<'a> {
        from: &'a str,
        to: &'a str,
        confidence: f64,
    }

    let mut edges: Vec<Edge<'a>> = Vec::new();
    for &source in remaining {
        if let Some(prereqs) = prereq_of.get(source) {
            for &(target, confidence) in prereqs {
                if remaining.contains(target) && target != source {
                    edges.push(Edge {
                        from: target,
                        to: source,
                        confidence,
                    });
                }
            }
        }
    }

    let mut ordered: Vec<&'a str> = Vec::with_capacity(remaining.len());
    let mut remaining_nodes: HashSet<&'a str> = remaining.clone();
    let mut cycles_broken = 0i32;

    while !remaining_nodes.is_empty() {
        let mut indeg: HashMap<&'a str, usize> =
            remaining_nodes.iter().map(|&n| (n, 0usize)).collect();
        for e in &edges {
            if remaining_nodes.contains(e.from)
                && remaining_nodes.contains(e.to)
                && let Some(cnt) = indeg.get_mut(e.to)
            {
                *cnt += 1;
            }
        }

        let mut ready: Vec<&'a str> = remaining_nodes
            .iter()
            .copied()
            .filter(|n| indeg.get(n).copied().unwrap_or(0) == 0)
            .collect();
        ready.sort_unstable();

        if ready.is_empty() {
            // Cycle: drop the lowest-confidence active edge and retry.
            let drop_idx = edges
                .iter()
                .enumerate()
                .filter(|(_, e)| remaining_nodes.contains(e.from) && remaining_nodes.contains(e.to))
                .min_by(|(_, a), (_, b)| {
                    a.confidence
                        .total_cmp(&b.confidence)
                        .then_with(|| a.from.cmp(b.from))
                        .then_with(|| a.to.cmp(b.to))
                })
                .map(|(i, _)| i);

            let Some(idx) = drop_idx else {
                break;
            };
            edges.remove(idx);
            cycles_broken += 1;
            continue;
        }

        for n in ready {
            ordered.push(n);
            remaining_nodes.remove(n);
        }
    }

    (ordered, cycles_broken)
}

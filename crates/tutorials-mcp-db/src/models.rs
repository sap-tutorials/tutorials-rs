//! Wire models for `tutorials-mcp-db` matching the CAP MCP CDS contracts.

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

// ---------------------------------------------------------------------------
// Auth / Identity models
// ---------------------------------------------------------------------------

/// Token provider provenance for an SDK-verified JWT.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JwtTokenKind {
    #[default]
    Xsuaa,
    Ias,
}

/// Validated JWT claims and provenance passed into [`crate::McpStore::resolve_jwt_user`].
///
/// Mirrors `packages/core/provider-principal.js` & `packages/core/resolve-db-user.js`:
/// keeps `kind`, signed `origin`, and raw `user_uuid` strictly distinct from
/// `user_name` / `preferred_username` so Tier-2 `Users.sapId` resolution only runs
/// for verified XSUAA `sap.default` principals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtPrincipalClaims {
    pub kind: JwtTokenKind,
    pub issuer: String,
    pub subject: String,
    pub origin: Option<String>,
    /// Raw signed `user_uuid` claim (never `user_name` or `preferred_username`).
    pub user_uuid: Option<String>,
    /// Username (`user_name` / `preferred_username`), retained for diagnostics only.
    pub user_name: Option<String>,
    pub email: Option<String>,
    pub scopes: Vec<String>,
    pub xsappname: Option<String>,
    pub raw_token: Option<String>,
}

/// Authenticated developer identity resolved from either a PAT or an XSUAA/IAS JWT.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedUser {
    pub db_user_id: String,
    pub sap_id: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub xsappname: Option<String>,
    pub is_pat: bool,
    pub has_pat_write: bool,
    pub has_prerelease: bool,
    pub raw_actor_token: Option<String>,
}

impl ResolvedUser {
    /// Returns `true` when this user holds the verified local `Admin` role:
    /// - For PAT callers (`is_pat == true`): `"Admin"` granted via an active `AdminGrants` row.
    /// - For JWT callers (`is_pat == false`): exact `<xsappname>.Admin` (never arbitrary
    ///   `.Admin` suffixes such as `KnowledgeGraph.Admin` or foreign `<other-app>.Admin`).
    #[must_use]
    pub fn is_admin(&self) -> bool {
        if self.is_pat {
            return self.scopes.iter().any(|s| s == "Admin");
        }
        let Some(app) = self.xsappname.as_deref().filter(|a| !a.is_empty()) else {
            return false;
        };
        let expected = format!("{app}.Admin");
        self.scopes.iter().any(|s| s == &expected)
    }
}

/// Successful fresh PAT validation result from [`crate::McpStore::validate_pat`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatValidationResult {
    pub pat_id: String,
    pub user: ResolvedUser,
}

// ---------------------------------------------------------------------------
// Raw content blob for step slicing
// ---------------------------------------------------------------------------

/// Raw gzipped tutorial content BLOB (`SOURCECONTENT` for markdown, `CONTENT` for HTML)
/// plus optional `RepoCatalog` provenance for absolutizing relative image paths.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialContentBlob {
    pub version: i32,
    pub slug: String,
    pub gzipped_bytes: Vec<u8>,
    pub repo_name: Option<String>,
    pub repo_branch: Option<String>,
}

// ---------------------------------------------------------------------------
// Authenticated DeveloperService read models
// ---------------------------------------------------------------------------

/// Item returned by `get_my_tutorials`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyTutorialItem {
    pub slug: String,
    pub title: Option<String>,
    pub status: String,
    pub last_activity_at: Option<String>,
    pub attempt_number: Option<i32>,
}

/// Item returned by `get_my_missions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyMissionItem {
    pub slug: String,
    pub title: Option<String>,
    pub status: String,
    pub completed_count: Option<i32>,
    pub total_count: Option<i32>,
    pub next_tutorial_slug: Option<String>,
}

/// Item returned by `get_my_events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyEventItem {
    pub slug: Option<String>,
    pub name: String,
    pub event_type: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub registered: bool,
}

/// Result returned by `get_my_completed_steps`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletedStepsResult {
    pub slug: String,
    pub completed_steps: Vec<i32>,
    pub attempt_number: i32,
    pub last_activity_at: Option<String>,
}

/// Item returned by `get_my_owned_tutorials`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnedTutorialItem {
    #[serde(rename = "ID")]
    pub id: String,
    pub slug: String,
    pub title: String,
    pub status: String,
    pub primary_tag: Option<String>,
    pub repository_name: Option<String>,
    pub reviewed_date: Option<String>,
    pub days_since_review: Option<i32>,
    pub needs_review: bool,
}

/// Item returned by `get_my_tutorial_feedback`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialFeedbackItem {
    #[serde(rename = "ID")]
    pub id: String,
    pub tutorial_slug: String,
    pub submitted_at: Option<String>,
    pub nps_score: Option<i32>,
    pub rating_use_case: Option<i32>,
    pub rating_relevance: Option<i32>,
    pub rating_duration: Option<i32>,
    pub rating_structure: Option<i32>,
    pub rating_interesting: Option<i32>,
    pub rating_visuals: Option<i32>,
    pub comment: Option<String>,
    pub is_irrelevant: bool,
    pub irrelevant_reason: Option<String>,
}

/// Result returned by `check_slug_available`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlugAvailability {
    pub slug: String,
    pub available: bool,
}

/// Item returned by `search_taxonomy_tags`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaxonomyTagItem {
    pub name: Option<String>,
    pub label: Option<String>,
    pub title_path: Option<String>,
    pub md_format: Option<String>,
}

/// Individual atomic Joule Memory fact returned inside [`MyMemoriesResult`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeveloperMemoryItem {
    #[serde(rename = "ID")]
    pub id: String,
    pub category: String,
    pub content: String,
    pub source: String,
    pub revision: i32,
    pub last_confirmed_at: Option<String>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub concept_slug: Option<String>,
    pub concept_name: Option<String>,
}

/// Result returned by `get_my_memories`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MyMemoriesResult {
    pub feature_enabled: bool,
    pub implicit_capture_available: bool,
    pub memory_enabled: bool,
    pub auto_capture_enabled: bool,
    pub max_memories: i32,
    pub count: i32,
    pub items: Vec<DeveloperMemoryItem>,
}

// ---------------------------------------------------------------------------
// Public /mcp/search, /mcp/graph, /mcp/homepage & Resources models
// ---------------------------------------------------------------------------

/// Item returned by `search_tutorials`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchTutorialHit {
    pub slug: String,
    pub title: String,
    pub snippet: String,
    pub tags: Vec<String>,
}

/// Item returned by `list_missions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionListItem {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub tutorial_count: i32,
}

/// Ordered tutorial entry inside [`MissionDetail`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionTutorialEntry {
    pub slug: String,
    pub title: String,
    pub order: i32,
}

/// Result returned by `get_mission` and `read_mission_resource`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MissionDetail {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub tutorials: Vec<MissionTutorialEntry>,
}

/// Ordered step summary inside [`TutorialSummary`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialStepSummary {
    pub number: i32,
    pub title: String,
}

/// Result returned by `get_tutorial`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialSummary {
    pub slug: String,
    pub title: String,
    pub description: String,
    pub tags: Vec<String>,
    pub steps: Vec<TutorialStepSummary>,
}

/// Item returned by `search_events`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommunityEventHit {
    pub slug: String,
    pub title: String,
    pub event_type: String,
    pub description: String,
    pub location: String,
    pub region: String,
    pub is_virtual: bool,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub url: Option<String>,
}

/// Item returned by `search_teched`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TechEdSessionHit {
    pub slug: String,
    pub title: String,
    #[serde(rename = "abstract")]
    pub abstract_text: Option<String>,
    pub venue: String,
    pub track: Option<String>,
    pub scheduled_start: Option<String>,
    pub room: Option<String>,
    pub url: Option<String>,
    pub speakers: Vec<String>,
}

/// Item returned by `search_channels`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChannelHit {
    pub name: String,
    pub url: String,
    pub purpose: String,
    pub category: String,
    pub subcategory: String,
    pub platform: String,
    pub is_sap_owned: bool,
    pub owner_type: String,
    pub owner_name: String,
    pub status: String,
    pub focus_areas: Vec<String>,
    pub tags: Vec<String>,
    pub slug: String,
}

/// Public-safe SAP Naming Center entry returned by `lookup_sap_term`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SapTermHit {
    pub request_id: Option<String>,
    pub slug: Option<String>,
    pub canonical_name: Option<String>,
    pub name_type: Option<String>,
    pub product_category: Option<String>,
    pub approved_abbreviation: Option<String>,
    pub descriptors: Option<String>,
    pub trademark: Option<String>,
    pub definition: Option<String>,
    pub formerly_known_as: Vec<String>,
    pub short_tooltip: Option<String>,
    pub public_docs_url: Option<String>,
    pub match_reason: String,
    pub score: i32,
}

/// Item returned by `kg_shared_concepts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedConceptItem {
    pub concept_slug: String,
    pub name: String,
}

/// Single entry in a [`KgNeighborhoodResult`] arm.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgArmEntry {
    pub slug: String,
    pub title: String,
    pub score: f64,
    pub isolated: bool,
}

/// Result returned by `kg_neighborhood`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgNeighborhoodResult {
    pub prerequisites: Vec<KgArmEntry>,
    pub what_to_learn_next: Vec<KgArmEntry>,
    pub shared_concepts: Vec<KgArmEntry>,
    pub teaches: Vec<KgArmEntry>,
}

/// Concept match returned inside [`KgSearchConceptsResult`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgConceptSearchHit {
    pub slug: String,
    pub name: String,
    pub score: f64,
}

/// Tutorial match returned inside [`KgSearchConceptsResult`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgTutorialSearchHit {
    pub slug: String,
    pub title: String,
    pub score: f64,
}

/// Result returned by `kg_search_concepts`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgSearchConceptsResult {
    pub concepts: Vec<KgConceptSearchHit>,
    pub tutorials: Vec<KgTutorialSearchHit>,
}

/// Tutorial member inside [`KgCommunityResult`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgCommunityMember {
    pub slug: String,
    pub title: String,
}

/// Result returned by `kg_community`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgCommunityResult {
    pub community_id: String,
    pub label: Option<String>,
    pub member_tutorials: Vec<KgCommunityMember>,
    pub size: i32,
    pub promoted_to_mission_slug: Option<String>,
}

/// Single step in a [`KgLearningPathResult`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgLearningPathStep {
    pub order: i32,
    pub tutorial_slug: String,
    pub teaches_concepts: Vec<String>,
    pub satisfies_prereq_for: Vec<String>,
    pub already_partial: bool,
}

/// Result returned by `kg_learning_path`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgLearningPathResult {
    pub goal_type: String,
    pub goal: String,
    pub total_steps: i32,
    pub cycles_broken: i32,
    pub truncated: bool,
    pub personalized: bool,
    pub steps: Vec<KgLearningPathStep>,
}

/// Item returned by `get_my_recommended_tutorials` and `get_my_recommended_missions`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecommendedItem {
    pub slug: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
}

/// Recent SAP Developer YouTube video entry returned by `/mcp/homepage` `get_recent_videos`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentVideoItem {
    pub video_id: String,
    pub title: String,
    pub thumbnail: String,
    pub published_at: Option<String>,
}

/// Resource list entry returned by `list_resource_slugs`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceListEntry {
    pub uri: String,
    pub slug: String,
    pub name: String,
}

/// Step entry inside [`TutorialResource`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceStepEntry {
    pub n: i32,
    pub title: String,
}

/// Resource body returned by `read_tutorial_resource` (`tutorial://{slug}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialResource {
    pub slug: String,
    pub title: String,
    pub total_steps: i32,
    pub steps: Vec<ResourceStepEntry>,
    pub tags: Vec<String>,
}

/// Resource body returned by `read_concept_resource` (`concept://{id}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConceptResource {
    pub id: String,
    pub slug: Option<String>,
    pub name: Option<String>,
    pub teaching_tutorials: Vec<String>,
    pub related_concepts: Vec<String>,
}

// ---------------------------------------------------------------------------
// Write-forwarding input payloads (OData V4 actions on tutorials-main-srv-api)
// ---------------------------------------------------------------------------

/// Actor identity forwarded to `tutorials-main-srv-api` `*For` actions.
///
/// Serializes directly as either:
/// - `{ "actingSapId": "..." }` for [`ForwardActor::LegacySapId`]
/// - `{ "actingOwnerId": "...", "actorToken": "..." }` for [`ForwardActor::ManagedPrincipal`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardActor {
    /// Legacy SAP ID attribution (`PROVIDER_PRINCIPAL_MODE` not `capture`/`strict`).
    LegacySapId(String),
    /// Managed principal attribution (`PROVIDER_PRINCIPAL_MODE` in `capture`/`strict`).
    ManagedPrincipal {
        acting_owner_id: String,
        actor_token: String,
    },
}

impl Default for ForwardActor {
    fn default() -> Self {
        Self::LegacySapId(String::new())
    }
}

impl Serialize for ForwardActor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::LegacySapId(sap_id) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("actingSapId", sap_id)?;
                map.end()
            }
            Self::ManagedPrincipal {
                acting_owner_id,
                actor_token,
            } => {
                let mut map = serializer.serialize_map(Some(2))?;
                map.serialize_entry("actingOwnerId", acting_owner_id)?;
                map.serialize_entry("actorToken", actor_token)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for ForwardActor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ActorVisitor;

        impl<'de> Visitor<'de> for ActorVisitor {
            type Value = ForwardActor;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with actingSapId or actingOwnerId + actorToken")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut acting_sap_id: Option<String> = None;
                let mut acting_owner_id: Option<String> = None;
                let mut actor_token: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "actingSapId" => acting_sap_id = map.next_value()?,
                        "actingOwnerId" => acting_owner_id = map.next_value()?,
                        "actorToken" => actor_token = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }

                if let (Some(owner), Some(token)) = (acting_owner_id, actor_token) {
                    Ok(ForwardActor::ManagedPrincipal {
                        acting_owner_id: owner,
                        actor_token: token,
                    })
                } else if let Some(sap_id) = acting_sap_id {
                    Ok(ForwardActor::LegacySapId(sap_id))
                } else {
                    Err(de::Error::missing_field(
                        "actingSapId or actingOwnerId+actorToken",
                    ))
                }
            }
        }

        deserializer.deserialize_map(ActorVisitor)
    }
}

/// OData V4 payload for `POST /api/completeStepFor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteStepForward {
    #[serde(flatten)]
    pub actor: ForwardActor,
    pub slug: String,
    pub step_number: i32,
}

/// OData V4 payload for `POST /api/resetTutorialProgressFor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetProgressForward {
    #[serde(flatten)]
    pub actor: ForwardActor,
    pub slug: String,
}

/// OData V4 payload for `POST /api/manageDeveloperMemoryFor`.
///
/// Explicitly serializes `null` for `None` values of `category`, `content`, and `memoryId`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManageMemoryForward {
    #[serde(flatten)]
    pub actor: ForwardActor,
    pub action: String,
    pub category: Option<String>,
    pub content: Option<String>,
    pub memory_id: Option<String>,
}

/// OData V4 payload for `POST /api/optimizeSapPromptFor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OptimizePromptForward {
    #[serde(flatten)]
    pub actor: ForwardActor,
    pub prompt: String,
    pub target_runtime: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub pillars: Vec<String>,
    #[serde(default)]
    pub guardrails: Vec<String>,
    pub include_developer_memory: Option<bool>,
    pub joule_wizard_json: Option<String>,
}

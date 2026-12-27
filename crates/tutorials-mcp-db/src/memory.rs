//! In-memory [`McpStore`] implementation for offline unit & HTTP integration testing.

use crate::error::McpDbError;
use crate::models::{
    ChannelHit, CommunityEventHit, CompletedStepsResult, ConceptResource, DeveloperMemoryItem,
    JwtPrincipalClaims, KgArmEntry, KgCommunityMember, KgCommunityResult, KgConceptSearchHit,
    KgLearningPathResult, KgNeighborhoodResult, KgSearchConceptsResult, KgTutorialSearchHit,
    MissionDetail, MissionListItem, MissionTutorialEntry, MyEventItem, MyMemoriesResult,
    MyMissionItem, MyTutorialItem, OwnedTutorialItem, PatValidationResult, RecommendedItem,
    ResolvedUser, ResourceListEntry, ResourceStepEntry, SapTermHit, SearchTutorialHit,
    SharedConceptItem, SlugAvailability, TaxonomyTagItem, TechEdSessionHit, TutorialContentBlob,
    TutorialFeedbackItem, TutorialResource, TutorialStepSummary, TutorialSummary,
};
use crate::store::{
    ForYouCandidateRow, LearningPathGraph, McpStore, PersonaProfile, RESOURCE_LIST_CAP,
    RequiresEdge, compute_learning_path, compute_review_freshness, has_local_prerelease_scope,
    has_prerelease_scope, memory_category_order, parse_timestamp_utc, rank_for_you_candidates,
    sanitize_jwt_scopes, tier2_sap_id_for_principal, title_path_to_md_format,
};
use async_trait::async_trait;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tutorials_shell::sha256_hex;

// ---------------------------------------------------------------------------
// Seed record types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SeedUser {
    pub id: String,
    pub sap_id: Option<String>,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub anonymized_at: Option<String>,
}

impl SeedUser {
    fn computed_display_name(&self) -> Option<String> {
        if let Some(dn) = self.display_name.as_deref().map(str::trim)
            && !dn.is_empty()
        {
            return Some(dn.to_owned());
        }
        let full = format!(
            "{} {}",
            self.first_name.as_deref().unwrap_or(""),
            self.last_name.as_deref().unwrap_or("")
        );
        let trimmed = full.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedPat {
    pub id: String,
    pub user_id: String,
    pub hash_hex: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
}

impl SeedPat {
    /// Helper that hashes `raw_token` with SHA-256 hex.
    #[must_use]
    pub fn from_raw_token(
        id: impl Into<String>,
        user_id: impl Into<String>,
        raw_token: &str,
        scopes: Vec<String>,
    ) -> Self {
        Self {
            id: id.into(),
            user_id: user_id.into(),
            hash_hex: sha256_hex(raw_token.as_bytes()),
            scopes,
            expires_at: None,
            revoked_at: None,
            last_used_at: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedIdentity {
    pub user_id: String,
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, Clone, Default)]
pub struct SeedAdminGrant {
    pub user_id: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct SeedTutorial {
    pub id: String,
    pub legacy_id: i32,
    pub slug: String,
    pub title: String,
    pub description: Option<String>,
    pub primary_tag: Option<String>,
    pub experience_tag: Option<String>,
    pub status: Option<String>,
    pub visibility: Option<String>,
    pub author_id: Option<String>,
    pub owner: Option<String>,
    pub owner_email: Option<String>,
    pub reviewed_date: Option<String>,
    pub repo_name: Option<String>,
    pub repo_branch: Option<String>,
}

impl Default for SeedTutorial {
    fn default() -> Self {
        Self {
            id: String::new(),
            legacy_id: 0,
            slug: String::new(),
            title: String::new(),
            description: None,
            primary_tag: None,
            experience_tag: None,
            status: Some("ACTIVE".to_owned()),
            visibility: Some("LISTED".to_owned()),
            author_id: None,
            owner: None,
            owner_email: None,
            reviewed_date: None,
            repo_name: None,
            repo_branch: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SeedStep {
    pub tutorial_id: String,
    pub legacy_id: i32,
    pub step_order: i32,
    pub title: String,
    pub status: Option<String>,
}

impl Default for SeedStep {
    fn default() -> Self {
        Self {
            tutorial_id: String::new(),
            legacy_id: 0,
            step_order: 1,
            title: String::new(),
            status: Some("ACTIVE".to_owned()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedBlob {
    pub slug: String,
    pub version: i32,
    pub gzipped_html: Option<Vec<u8>>,
    pub gzipped_source: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct SeedTaskRecord {
    pub user_id: String,
    pub task_legacy_id: i32,
    pub task_type: String,
    pub status: String,
    pub progress: i32,
    pub attempt_number: Option<i32>,
    pub modified_at: Option<String>,
    pub completion_date: Option<String>,
    pub title_snapshot: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SeedEvent {
    pub id: String,
    pub legacy_id: Option<i32>,
    pub name: String,
    pub event_type: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SeedFeedback {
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

#[derive(Debug, Clone)]
pub struct SeedChatSettings {
    pub memory_enabled: bool,
    pub memory_implicit_capture_enabled: bool,
    pub max_memories_per_user: i32,
}

impl Default for SeedChatSettings {
    fn default() -> Self {
        Self {
            memory_enabled: false,
            memory_implicit_capture_enabled: true,
            max_memories_per_user: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SeedMemorySettings {
    pub user_id: String,
    pub memory_enabled: bool,
    pub auto_capture_enabled: bool,
}

impl Default for SeedMemorySettings {
    fn default() -> Self {
        Self {
            user_id: String::new(),
            memory_enabled: true,
            auto_capture_enabled: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SeedMemory {
    pub id: String,
    pub user_id: String,
    pub category: String,
    pub content: String,
    pub source: String,
    pub status: String,
    pub revision: i32,
    pub last_confirmed_at: Option<String>,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub concept_id: Option<String>,
}

impl Default for SeedMemory {
    fn default() -> Self {
        Self {
            id: String::new(),
            user_id: String::new(),
            category: "tech_stack".to_owned(),
            content: String::new(),
            source: "manual".to_owned(),
            status: "ACTIVE".to_owned(),
            revision: 1,
            last_confirmed_at: None,
            created_at: None,
            modified_at: None,
            concept_id: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedTag {
    pub name: Option<String>,
    pub label: Option<String>,
    pub title_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SeedMission {
    pub id: String,
    pub legacy_id: i32,
    pub slug: String,
    pub title: String,
    pub description: Option<String>,
    pub primary_tag: Option<String>,
    pub published: bool,
    pub status: Option<String>,
    pub source_kg_community_fingerprint: Option<String>,
    /// Pairs of `(tutorial_id, item_order)`.
    pub tutorial_items: Vec<(String, i32)>,
}

impl Default for SeedMission {
    fn default() -> Self {
        Self {
            id: String::new(),
            legacy_id: 0,
            slug: String::new(),
            title: String::new(),
            description: None,
            primary_tag: None,
            published: true,
            status: Some("ACTIVE".to_owned()),
            source_kg_community_fingerprint: None,
            tutorial_items: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedGroup {
    pub id: String,
    pub slug: String,
    pub title: String,
    pub tutorial_ids: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SeedCommunityEvent {
    pub slug: String,
    pub title: String,
    pub event_type: String,
    pub description: String,
    pub location: String,
    pub region: String,
    pub virtual_or_in_person: String,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SeedTechEdSession {
    pub slug: String,
    pub title: String,
    pub abstract_text: Option<String>,
    pub venue: String,
    pub track_slug: Option<String>,
    pub track_name: Option<String>,
    pub scheduled_start: Option<String>,
    pub room: Option<String>,
    pub url: Option<String>,
    pub speakers: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SeedChannel {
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
    pub is_published: bool,
    pub link_status: Option<String>,
    pub link_status_override: Option<String>,
}

impl Default for SeedChannel {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            purpose: String::new(),
            category: String::new(),
            subcategory: String::new(),
            platform: String::new(),
            is_sap_owned: false,
            owner_type: String::new(),
            owner_name: String::new(),
            status: "Active".to_owned(),
            focus_areas: Vec::new(),
            tags: Vec::new(),
            slug: String::new(),
            is_published: true,
            link_status: Some("OK".to_owned()),
            link_status_override: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedSapTerm {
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
    /// Pairs of `(trigger_term, rule_kind)` mirroring `NamingTermMappings`.
    pub mapped_terms: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct SeedConcept {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub status: String,
    pub alias_search_blob: Option<String>,
}

impl Default for SeedConcept {
    fn default() -> Self {
        Self {
            id: String::new(),
            slug: String::new(),
            name: String::new(),
            description: None,
            status: "ACTIVE".to_owned(),
            alias_search_blob: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SeedTutorialConceptLink {
    pub tutorial_id: String,
    pub concept_id: Option<String>,
    pub predicate: String,
    pub extends_tutorial_id: Option<String>,
    pub confidence: f64,
}

impl Default for SeedTutorialConceptLink {
    fn default() -> Self {
        Self {
            tutorial_id: String::new(),
            concept_id: None,
            predicate: "teaches".to_owned(),
            extends_tutorial_id: None,
            confidence: 1.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SeedConceptEdge {
    pub source_concept_id: String,
    pub target_concept_id: String,
    pub predicate: String,
    pub confidence: f64,
    pub status: String,
}

impl Default for SeedConceptEdge {
    fn default() -> Self {
        Self {
            source_concept_id: String::new(),
            target_concept_id: String::new(),
            predicate: "requires".to_owned(),
            confidence: 0.9,
            status: "ACTIVE".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SeedCoCompletion {
    pub source_slug: String,
    pub target_slug: String,
    pub score: i32,
}

#[derive(Debug, Clone, Default)]
pub struct SeedCommunity {
    pub fingerprint: String,
    pub label: Option<String>,
    pub member_tutorial_slugs: Vec<String>,
}

// ---------------------------------------------------------------------------
// Store state & seeding API
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct InMemoryState {
    users: Vec<SeedUser>,
    pats: Vec<SeedPat>,
    identities: Vec<SeedIdentity>,
    admin_grants: Vec<SeedAdminGrant>,
    tutorials: Vec<SeedTutorial>,
    steps: Vec<SeedStep>,
    blobs: HashMap<String, SeedBlob>,
    task_records: Vec<SeedTaskRecord>,
    events: Vec<SeedEvent>,
    event_registrations: HashSet<(String, String)>, // (user_id, event_id)
    feedback: Vec<SeedFeedback>,
    chat_settings: SeedChatSettings,
    memory_settings: HashMap<String, SeedMemorySettings>,
    memories: Vec<SeedMemory>,
    tags: Vec<SeedTag>,
    missions: Vec<SeedMission>,
    groups: Vec<SeedGroup>,
    community_events: Vec<SeedCommunityEvent>,
    teched_sessions: Vec<SeedTechEdSession>,
    channels: Vec<SeedChannel>,
    sap_terms: Vec<SeedSapTerm>,
    concepts: Vec<SeedConcept>,
    tutorial_concept_links: Vec<SeedTutorialConceptLink>,
    concept_edges: Vec<SeedConceptEdge>,
    co_completions: Vec<SeedCoCompletion>,
    tutorial_ranks: HashMap<String, f64>,
    communities: Vec<SeedCommunity>,
    for_you_candidates: Vec<ForYouCandidateRow>,
    learning_preferences: HashMap<String, PersonaProfile>,
}

/// Thread-safe, fully-featured in-memory [`McpStore`] for offline tests.
#[derive(Debug, Clone, Default)]
pub struct InMemoryMcpStore {
    state: Arc<RwLock<InMemoryState>>,
}

impl InMemoryMcpStore {
    /// Create an empty [`InMemoryMcpStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_user(&self, user: SeedUser) {
        self.state.write().expect("lock").users.push(user);
    }

    pub fn add_pat(&self, pat: SeedPat) {
        self.state.write().expect("lock").pats.push(pat);
    }

    pub fn pat_last_used_at(&self, pat_id: &str) -> Option<String> {
        self.state
            .read()
            .expect("lock")
            .pats
            .iter()
            .find(|p| p.id == pat_id)
            .and_then(|p| p.last_used_at.clone())
    }

    pub fn add_identity(&self, identity: SeedIdentity) {
        self.state.write().expect("lock").identities.push(identity);
    }

    pub fn add_admin_grant(&self, grant: SeedAdminGrant) {
        self.state.write().expect("lock").admin_grants.push(grant);
    }

    pub fn add_tutorial(&self, mut tutorial: SeedTutorial) {
        tutorial.slug = tutorial.slug.to_lowercase();
        self.state.write().expect("lock").tutorials.push(tutorial);
    }

    pub fn add_step(&self, step: SeedStep) {
        self.state.write().expect("lock").steps.push(step);
    }

    pub fn add_blob(&self, mut blob: SeedBlob) {
        blob.slug = blob.slug.to_lowercase();
        self.state
            .write()
            .expect("lock")
            .blobs
            .insert(blob.slug.clone(), blob);
    }

    pub fn add_task_record(&self, record: SeedTaskRecord) {
        self.state.write().expect("lock").task_records.push(record);
    }

    pub fn add_event(&self, event: SeedEvent) {
        self.state.write().expect("lock").events.push(event);
    }

    pub fn register_event(&self, user_id: impl Into<String>, event_id: impl Into<String>) {
        self.state
            .write()
            .expect("lock")
            .event_registrations
            .insert((user_id.into(), event_id.into()));
    }

    pub fn add_feedback(&self, fb: SeedFeedback) {
        self.state.write().expect("lock").feedback.push(fb);
    }

    pub fn set_chat_settings(&self, settings: SeedChatSettings) {
        self.state.write().expect("lock").chat_settings = settings;
    }

    pub fn set_memory_settings(&self, settings: SeedMemorySettings) {
        self.state
            .write()
            .expect("lock")
            .memory_settings
            .insert(settings.user_id.clone(), settings);
    }

    pub fn add_memory(&self, memory: SeedMemory) {
        self.state.write().expect("lock").memories.push(memory);
    }

    pub fn add_tag(&self, tag: SeedTag) {
        self.state.write().expect("lock").tags.push(tag);
    }

    pub fn add_mission(&self, mut mission: SeedMission) {
        mission.slug = mission.slug.to_lowercase();
        self.state.write().expect("lock").missions.push(mission);
    }

    pub fn add_group(&self, mut group: SeedGroup) {
        group.slug = group.slug.to_lowercase();
        self.state.write().expect("lock").groups.push(group);
    }

    pub fn add_community_event(&self, event: SeedCommunityEvent) {
        self.state
            .write()
            .expect("lock")
            .community_events
            .push(event);
    }

    pub fn add_teched_session(&self, session: SeedTechEdSession) {
        self.state
            .write()
            .expect("lock")
            .teched_sessions
            .push(session);
    }

    pub fn add_channel(&self, channel: SeedChannel) {
        self.state.write().expect("lock").channels.push(channel);
    }

    pub fn add_sap_term(&self, term: SeedSapTerm) {
        self.state.write().expect("lock").sap_terms.push(term);
    }

    pub fn add_concept(&self, mut concept: SeedConcept) {
        concept.slug = concept.slug.to_lowercase();
        self.state.write().expect("lock").concepts.push(concept);
    }

    pub fn add_tutorial_concept_link(&self, link: SeedTutorialConceptLink) {
        self.state
            .write()
            .expect("lock")
            .tutorial_concept_links
            .push(link);
    }

    pub fn add_concept_edge(&self, edge: SeedConceptEdge) {
        self.state.write().expect("lock").concept_edges.push(edge);
    }

    pub fn add_co_completion(&self, mut co: SeedCoCompletion) {
        co.source_slug = co.source_slug.to_lowercase();
        co.target_slug = co.target_slug.to_lowercase();
        self.state.write().expect("lock").co_completions.push(co);
    }

    pub fn set_tutorial_rank(&self, slug: impl Into<String>, score: f64) {
        self.state
            .write()
            .expect("lock")
            .tutorial_ranks
            .insert(slug.into().to_lowercase(), score);
    }

    pub fn add_community(&self, community: SeedCommunity) {
        self.state
            .write()
            .expect("lock")
            .communities
            .push(community);
    }

    pub fn add_for_you_candidate(&self, candidate: ForYouCandidateRow) {
        self.state
            .write()
            .expect("lock")
            .for_you_candidates
            .push(candidate);
    }

    pub fn set_learning_preferences(
        &self,
        user_id: impl Into<String>,
        role: Option<String>,
        deployment: Option<String>,
    ) {
        self.state
            .write()
            .expect("lock")
            .learning_preferences
            .insert(user_id.into(), PersonaProfile { role, deployment });
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn tutorial_is_active(t: &SeedTutorial) -> bool {
    t.status.as_deref() != Some("INACTIVE") && t.status.as_deref() != Some("DELETED")
}

fn tutorial_is_visible(t: &SeedTutorial, has_prerelease: bool) -> bool {
    tutorial_is_active(t) && (has_prerelease || t.visibility.as_deref() != Some("ROLE_GATED"))
}

fn resolve_owned_tutorial_ids(st: &InMemoryState, user: &ResolvedUser) -> HashSet<String> {
    let db_user = st.users.iter().find(|u| u.id == user.db_user_id);
    let email = db_user
        .and_then(|u| u.email.as_deref())
        .or(user.email.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let full_name = db_user.and_then(|u| {
        let s = format!(
            "{} {}",
            u.first_name.as_deref().unwrap_or(""),
            u.last_name.as_deref().unwrap_or("")
        );
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    });
    let display_name = db_user
        .and_then(|u| u.display_name.as_deref())
        .or(user.display_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut owner_candidates: HashSet<&str> = HashSet::new();
    if let Some(e) = email {
        owner_candidates.insert(e);
    }
    if let Some(ref f) = full_name {
        owner_candidates.insert(f.as_str());
    }
    if let Some(d) = display_name {
        owner_candidates.insert(d);
    }

    let mut owned = HashSet::new();
    for t in &st.tutorials {
        if t.author_id.as_deref() == Some(user.db_user_id.as_str()) {
            owned.insert(t.id.clone());
            continue;
        }
        if let (Some(e), Some(oe)) = (email, t.owner_email.as_deref())
            && oe.trim() == e
        {
            owned.insert(t.id.clone());
            continue;
        }
        if let Some(o) = t.owner.as_deref()
            && owner_candidates.contains(o.trim())
        {
            owned.insert(t.id.clone());
        }
    }
    owned
}

// ---------------------------------------------------------------------------
// McpStore implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl McpStore for InMemoryMcpStore {
    async fn health_check(&self) -> Result<(), McpDbError> {
        Ok(())
    }

    async fn validate_pat(&self, raw_pat: &str) -> Result<PatValidationResult, McpDbError> {
        if raw_pat.is_empty() || !raw_pat.starts_with("pat_") {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }
        let hash_hex = sha256_hex(raw_pat.as_bytes());
        let now = Utc::now();

        let mut st = self.state.write().expect("lock");
        let pat_idx = st
            .pats
            .iter()
            .position(|p| p.hash_hex == hash_hex)
            .ok_or_else(|| McpDbError::Unauthorized("invalid_token".into()))?;

        let pat = st.pats[pat_idx].clone();
        if pat.revoked_at.is_some() {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }
        if let Some(exp) = pat.expires_at.as_deref()
            && let Some(exp_dt) = parse_timestamp_utc(exp)
            && exp_dt <= now
        {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }

        let user = st
            .users
            .iter()
            .find(|u| u.id == pat.user_id)
            .cloned()
            .ok_or_else(|| McpDbError::Unauthorized("invalid_token".into()))?;
        if user.anonymized_at.is_some() {
            return Err(McpDbError::Unauthorized("invalid_token".into()));
        }

        let mut roles: Vec<String> = Vec::new();
        let mut has_pat_write = false;
        if pat.scopes.iter().any(|s| s == "read") {
            roles.push("pat-read".to_owned());
        }
        if pat.scopes.iter().any(|s| s == "write") {
            roles.push("pat-write".to_owned());
            has_pat_write = true;
        }
        if pat.scopes.iter().any(|s| s == "admin") {
            let has_active_grant = st.admin_grants.iter().any(|g| {
                g.user_id == user.id
                    && parse_timestamp_utc(&g.expires_at).is_some_and(|exp| exp > now)
            });
            if has_active_grant {
                roles.push("Admin".to_owned());
                roles.push("Tutorial.API".to_owned());
            }
        }
        for s in &pat.scopes {
            if s == "Tutorial.PreRelease" && !roles.contains(s) {
                roles.push(s.clone());
            }
        }

        st.pats[pat_idx].last_used_at = Some(now.to_rfc3339());
        let has_prerelease = has_prerelease_scope(&roles);

        Ok(PatValidationResult {
            pat_id: pat.id,
            user: ResolvedUser {
                db_user_id: user.id.clone(),
                sap_id: user.sap_id.clone(),
                email: user.email.clone(),
                display_name: user.computed_display_name(),
                scopes: roles,
                xsappname: None,
                is_pat: true,
                has_pat_write,
                has_prerelease,
                raw_actor_token: None,
            },
        })
    }

    async fn resolve_jwt_user(
        &self,
        claims: &JwtPrincipalClaims,
    ) -> Result<ResolvedUser, McpDbError> {
        let st = self.state.read().expect("lock");

        // Tier 1: (issuer, subject) in UserIdentities
        let mut found_user: Option<&SeedUser> = None;
        if !claims.issuer.is_empty()
            && !claims.subject.is_empty()
            && let Some(link) = st
                .identities
                .iter()
                .find(|i| i.issuer == claims.issuer && i.subject == claims.subject)
        {
            found_user = st.users.iter().find(|u| u.id == link.user_id);
        }

        // Tier 2: canonical sapId fast-path ONLY for verified XSUAA `sap.default` principals
        // whose raw `user_uuid` matches `^[CIDPS][0-9]{5,12}$` (#3306; never `user_name` or email).
        if found_user.is_none()
            && let Some(sap_id) = tier2_sap_id_for_principal(claims)
        {
            found_user = st
                .users
                .iter()
                .find(|u| u.sap_id.as_deref() == Some(sap_id));
        }

        let user = found_user
            .filter(|u| u.anonymized_at.is_none())
            .ok_or_else(|| McpDbError::Unauthorized("unable to resolve user".into()))?;

        let effective_scopes = sanitize_jwt_scopes(claims);
        let has_prerelease =
            has_local_prerelease_scope(&effective_scopes, claims.xsappname.as_deref(), false);

        Ok(ResolvedUser {
            db_user_id: user.id.clone(),
            sap_id: user.sap_id.clone(),
            email: user.email.clone().or_else(|| claims.email.clone()),
            display_name: user.computed_display_name(),
            scopes: effective_scopes,
            xsappname: claims.xsappname.clone(),
            is_pat: false,
            has_pat_write: false,
            has_prerelease,
            raw_actor_token: claims.raw_token.clone(),
        })
    }

    async fn tutorial_visible_to(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<bool, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(false);
        }
        let st = self.state.read().expect("lock");
        let matching: Vec<&SeedTutorial> = st
            .tutorials
            .iter()
            .filter(|t| t.slug.eq_ignore_ascii_case(&lc))
            .collect();
        let Some(tut) = matching
            .iter()
            .copied()
            .find(|t| tutorial_is_active(t))
            .or_else(|| matching.first().copied())
        else {
            return Ok(false);
        };
        Ok(tutorial_is_visible(tut, has_prerelease))
    }

    async fn get_my_tutorials(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyTutorialItem>, McpDbError> {
        let st = self.state.read().expect("lock");
        let tut_by_legacy: HashMap<i32, &SeedTutorial> = st
            .tutorials
            .iter()
            .filter(|t| tutorial_is_active(t))
            .map(|t| (t.legacy_id, t))
            .collect();

        let mut in_progress: Vec<MyTutorialItem> = Vec::new();
        let mut completed_raw: Vec<(String, Option<String>)> = Vec::new();

        for rec in st
            .task_records
            .iter()
            .filter(|r| r.user_id == user_id && r.task_type == "TUTORIAL")
        {
            let Some(meta) = tut_by_legacy.get(&rec.task_legacy_id) else {
                continue;
            };
            if rec.status == "COMPLETED" || rec.status == "SUPERSEDED" {
                let completed_at = rec
                    .completion_date
                    .clone()
                    .or_else(|| rec.modified_at.clone());
                completed_raw.push((meta.slug.clone(), completed_at));
            } else if rec.status == "IN_PROGRESS" {
                in_progress.push(MyTutorialItem {
                    slug: meta.slug.clone(),
                    title: Some(if !meta.title.is_empty() {
                        meta.title.clone()
                    } else {
                        rec.title_snapshot
                            .clone()
                            .unwrap_or_else(|| meta.slug.clone())
                    }),
                    status: "in_progress".to_owned(),
                    last_activity_at: rec.modified_at.clone(),
                    attempt_number: Some(rec.attempt_number.unwrap_or(1)),
                });
            }
        }

        in_progress.sort_by(|a, b| b.last_activity_at.cmp(&a.last_activity_at));
        completed_raw.sort_by(|a, b| b.1.cmp(&a.1));

        let mut seen = HashSet::new();
        let mut completed: Vec<MyTutorialItem> = Vec::new();
        for (slug, _) in completed_raw {
            if seen.insert(slug.clone()) {
                completed.push(MyTutorialItem {
                    slug,
                    title: None,
                    status: "completed".to_owned(),
                    last_activity_at: None,
                    attempt_number: None,
                });
            }
        }

        let mut rows = Vec::with_capacity(in_progress.len() + completed.len());
        rows.extend(in_progress);
        rows.extend(completed);

        let filtered: Vec<MyTutorialItem> = if status == "all" {
            rows
        } else {
            rows.into_iter().filter(|r| r.status == status).collect()
        };
        Ok(filtered.into_iter().take(limit).collect())
    }

    async fn get_my_missions(
        &self,
        user_id: &str,
        status: &str,
        limit: usize,
    ) -> Result<Vec<MyMissionItem>, McpDbError> {
        if status != "all" && status != "completed" {
            return Ok(Vec::new());
        }
        let st = self.state.read().expect("lock");
        let mission_by_legacy: HashMap<i32, &SeedMission> =
            st.missions.iter().map(|m| (m.legacy_id, m)).collect();

        let mut seen = HashSet::new();
        let mut rows = Vec::new();
        for rec in st.task_records.iter().filter(|r| {
            r.user_id == user_id
                && r.task_type == "MISSION"
                && (r.status == "COMPLETED" || r.status == "SUPERSEDED")
        }) {
            if let Some(m) = mission_by_legacy.get(&rec.task_legacy_id)
                && seen.insert(m.slug.clone())
            {
                rows.push(MyMissionItem {
                    slug: m.slug.clone(),
                    title: None,
                    status: "completed".to_owned(),
                    completed_count: None,
                    total_count: None,
                    next_tutorial_slug: None,
                });
            }
        }
        Ok(rows.into_iter().take(limit).collect())
    }

    async fn get_my_events(
        &self,
        user_id: &str,
        when: &str,
        limit: usize,
    ) -> Result<Vec<MyEventItem>, McpDbError> {
        let st = self.state.read().expect("lock");
        let now = Utc::now();
        let registered_ids: HashSet<&str> = st
            .event_registrations
            .iter()
            .filter(|(uid, _)| uid == user_id)
            .map(|(_, eid)| eid.as_str())
            .collect();

        let mut filtered: Vec<&SeedEvent> = match when {
            "upcoming" => st
                .events
                .iter()
                .filter(|e| {
                    e.start_date
                        .as_deref()
                        .and_then(parse_timestamp_utc)
                        .is_some_and(|sd| sd >= now)
                })
                .collect(),
            "past" => st
                .events
                .iter()
                .filter(|e| {
                    e.end_date
                        .as_deref()
                        .and_then(parse_timestamp_utc)
                        .is_some_and(|ed| ed < now)
                })
                .collect(),
            "registered" => st
                .events
                .iter()
                .filter(|e| registered_ids.contains(e.id.as_str()))
                .collect(),
            _ => Vec::new(),
        };

        if when == "upcoming" {
            filtered.sort_by(|a, b| a.start_date.cmp(&b.start_date));
        } else {
            filtered.sort_by(|a, b| b.start_date.cmp(&a.start_date));
        }

        Ok(filtered
            .into_iter()
            .take(limit)
            .map(|e| MyEventItem {
                slug: e.legacy_id.map(|id| id.to_string()),
                name: e.name.clone(),
                event_type: e.event_type.clone(),
                start_date: e.start_date.clone(),
                end_date: e.end_date.clone(),
                registered: registered_ids.contains(e.id.as_str()),
            })
            .collect())
    }

    async fn get_my_completed_steps(
        &self,
        user_id: &str,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<CompletedStepsResult, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let Some(tut) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&lc))
        else {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        };
        if !tutorial_is_visible(tut, has_prerelease) {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        }

        let step_map: HashMap<i32, i32> = st
            .steps
            .iter()
            .filter(|s| s.tutorial_id == tut.id)
            .map(|s| (s.legacy_id, s.step_order))
            .collect();

        if step_map.is_empty() {
            return Ok(CompletedStepsResult {
                slug: lc,
                completed_steps: Vec::new(),
                attempt_number: 1,
                last_activity_at: None,
            });
        }

        let mut completed_steps: Vec<i32> = Vec::new();
        let mut max_attempt = 1i32;
        let mut last_activity_at: Option<String> = None;

        for rec in st.task_records.iter().filter(|r| {
            r.user_id == user_id
                && r.task_type == "STEP"
                && r.status == "COMPLETED"
                && step_map.contains_key(&r.task_legacy_id)
        }) {
            if let Some(&order) = step_map.get(&rec.task_legacy_id) {
                completed_steps.push(order);
            }
            if let Some(att) = rec.attempt_number {
                max_attempt = max_attempt.max(att);
            }
            let ts = rec
                .modified_at
                .as_deref()
                .or(rec.completion_date.as_deref());
            if let Some(t) = ts {
                let is_newer = match last_activity_at.as_deref() {
                    None => true,
                    Some(prev) => t > prev,
                };
                if is_newer {
                    last_activity_at = Some(t.to_owned());
                }
            }
        }

        completed_steps.sort_unstable();
        Ok(CompletedStepsResult {
            slug: lc,
            completed_steps,
            attempt_number: max_attempt,
            last_activity_at,
        })
    }

    async fn load_tutorial_blob(
        &self,
        slug: &str,
        format: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialContentBlob>, McpDbError> {
        if format != "markdown" && format != "html" {
            return Err(McpDbError::BadRequest(format!(
                "format must be 'markdown' or 'html', got {format:?}"
            )));
        }
        let lc = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let Some(tut) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&lc))
        else {
            return Ok(None);
        };
        if !tutorial_is_visible(tut, has_prerelease) {
            return Ok(None);
        }
        let Some(blob) = st.blobs.get(&lc) else {
            return Ok(None);
        };
        // Zero cross-format fallback!
        let bytes = match format {
            "markdown" => blob.gzipped_source.clone(),
            "html" => blob.gzipped_html.clone(),
            _ => None,
        };
        let Some(gzipped_bytes) = bytes.filter(|b| !b.is_empty()) else {
            return Ok(None);
        };
        Ok(Some(TutorialContentBlob {
            version: blob.version,
            slug: lc,
            gzipped_bytes,
            repo_name: tut.repo_name.clone(),
            repo_branch: tut.repo_branch.clone(),
        }))
    }

    async fn get_my_owned_tutorials(
        &self,
        user: &ResolvedUser,
        filter: &str,
        limit: usize,
    ) -> Result<Vec<OwnedTutorialItem>, McpDbError> {
        let st = self.state.read().expect("lock");
        let owned_ids = resolve_owned_tutorial_ids(&st, user);
        if owned_ids.is_empty() {
            return Ok(Vec::new());
        }

        let now = Utc::now();
        let mut shaped: Vec<OwnedTutorialItem> = st
            .tutorials
            .iter()
            .filter(|t| owned_ids.contains(&t.id) && tutorial_is_active(t))
            .map(|t| {
                let (days_since_review, needs_review) =
                    compute_review_freshness(t.reviewed_date.as_deref(), now);
                OwnedTutorialItem {
                    id: t.id.clone(),
                    slug: t.slug.clone(),
                    title: t.title.clone(),
                    status: t.status.clone().unwrap_or_else(|| "ACTIVE".to_owned()),
                    primary_tag: t.primary_tag.clone(),
                    repository_name: t.repo_name.clone(),
                    reviewed_date: t.reviewed_date.clone(),
                    days_since_review,
                    needs_review,
                }
            })
            .collect();

        if filter == "needs_review" {
            shaped.retain(|r| r.needs_review);
        }
        shaped.sort_by(|a, b| {
            b.needs_review
                .cmp(&a.needs_review)
                .then_with(|| a.slug.cmp(&b.slug))
        });
        Ok(shaped.into_iter().take(limit).collect())
    }

    async fn get_my_tutorial_feedback(
        &self,
        user: &ResolvedUser,
        slug: &str,
        limit: usize,
    ) -> Result<Vec<TutorialFeedbackItem>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let Some(tut) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&lc))
        else {
            return Err(McpDbError::NotFound(format!("tutorial not found: {slug}")));
        };

        if !user.is_admin() {
            let owned_ids = resolve_owned_tutorial_ids(&st, user);
            if !owned_ids.contains(&tut.id) {
                return Err(McpDbError::Forbidden(
                    "not the owner of this tutorial".into(),
                ));
            }
        }

        let mut rows: Vec<TutorialFeedbackItem> = st
            .feedback
            .iter()
            .filter(|f| f.tutorial_slug.eq_ignore_ascii_case(&tut.slug))
            .map(|f| TutorialFeedbackItem {
                id: f.id.clone(),
                tutorial_slug: f.tutorial_slug.clone(),
                submitted_at: f.submitted_at.clone(),
                nps_score: f.nps_score,
                rating_use_case: f.rating_use_case,
                rating_relevance: f.rating_relevance,
                rating_duration: f.rating_duration,
                rating_structure: f.rating_structure,
                rating_interesting: f.rating_interesting,
                rating_visuals: f.rating_visuals,
                comment: f.comment.clone(),
                is_irrelevant: f.is_irrelevant,
                irrelevant_reason: f.irrelevant_reason.clone(),
            })
            .collect();

        rows.sort_by(|a, b| b.submitted_at.cmp(&a.submitted_at));
        Ok(rows.into_iter().take(limit).collect())
    }

    async fn check_slug_available(&self, slug: &str) -> Result<SlugAvailability, McpDbError> {
        let lc = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let exists = st
            .tutorials
            .iter()
            .any(|t| t.slug.eq_ignore_ascii_case(&lc));
        Ok(SlugAvailability {
            slug: lc,
            available: !exists,
        })
    }

    async fn search_taxonomy_tags(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<TaxonomyTagItem>, McpDbError> {
        let q = query.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let mut out = Vec::new();
        for t in &st.tags {
            let md_format = t
                .title_path
                .as_deref()
                .map(title_path_to_md_format)
                .filter(|s| !s.is_empty())
                .or_else(|| t.name.clone());
            let matched = q.is_empty()
                || t.name
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || t.label
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || t.title_path
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q))
                || md_format
                    .as_deref()
                    .is_some_and(|s| s.to_lowercase().contains(&q));
            if matched {
                out.push(TaxonomyTagItem {
                    name: t.name.clone(),
                    label: t.label.clone(),
                    title_path: t.title_path.clone(),
                    md_format,
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    async fn get_my_memories(
        &self,
        user_id: &str,
        category: Option<&str>,
    ) -> Result<MyMemoriesResult, McpDbError> {
        let st = self.state.read().expect("lock");
        let max_memories = st.chat_settings.max_memories_per_user.clamp(10, 250);
        let feature_enabled = st.chat_settings.memory_enabled;
        let implicit_capture_available = st.chat_settings.memory_implicit_capture_enabled;

        let (memory_enabled, auto_capture_enabled) = st
            .memory_settings
            .get(user_id)
            .map(|s| (s.memory_enabled, s.auto_capture_enabled))
            .unwrap_or((true, false));

        let concept_by_id: HashMap<&str, &SeedConcept> =
            st.concepts.iter().map(|c| (c.id.as_str(), c)).collect();

        let mut items: Vec<DeveloperMemoryItem> = st
            .memories
            .iter()
            .filter(|m| {
                m.user_id == user_id
                    && m.status == "ACTIVE"
                    && category.is_none_or(|c| m.category == c)
            })
            .map(|m| {
                let concept = m
                    .concept_id
                    .as_deref()
                    .and_then(|cid| concept_by_id.get(cid).copied());
                DeveloperMemoryItem {
                    id: m.id.clone(),
                    category: m.category.clone(),
                    content: m.content.clone(),
                    source: m.source.clone(),
                    revision: m.revision,
                    last_confirmed_at: m.last_confirmed_at.clone(),
                    created_at: m.created_at.clone(),
                    modified_at: m.modified_at.clone(),
                    concept_slug: concept.map(|c| c.slug.clone()),
                    concept_name: concept.map(|c| c.name.clone()),
                }
            })
            .collect();

        items.sort_by(|a, b| {
            memory_category_order(&a.category)
                .cmp(&memory_category_order(&b.category))
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(MyMemoriesResult {
            feature_enabled,
            implicit_capture_available,
            memory_enabled,
            auto_capture_enabled,
            max_memories,
            count: items.len() as i32,
            items,
        })
    }

    async fn search_tutorials(
        &self,
        query: Option<&str>,
        tags: &[String],
        experience: Option<&str>,
        limit: usize,
        has_prerelease: bool,
    ) -> Result<Vec<SearchTutorialHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let tag_set: HashSet<String> = tags.iter().take(50).map(|t| t.to_lowercase()).collect();
        let exp = experience.map(|e| e.trim().to_lowercase());

        let st = self.state.read().expect("lock");
        let mut hits: Vec<SearchTutorialHit> = st
            .tutorials
            .iter()
            .filter(|t| tutorial_is_visible(t, has_prerelease))
            .filter(|t| {
                if !tag_set.is_empty() {
                    let ok = t
                        .primary_tag
                        .as_deref()
                        .is_some_and(|pt| tag_set.contains(&pt.to_lowercase()));
                    if !ok {
                        return false;
                    }
                }
                if let Some(ref e) = exp
                    && !e.is_empty()
                    && t.experience_tag
                        .as_deref()
                        .map(str::to_lowercase)
                        .as_deref()
                        != Some(e.as_str())
                {
                    return false;
                }
                if !q.is_empty() {
                    let title_hit = t.title.to_lowercase().contains(&q);
                    let slug_hit = t.slug.to_lowercase().contains(&q);
                    let desc_hit = t
                        .description
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(&q));
                    let tag_hit = t
                        .primary_tag
                        .as_deref()
                        .is_some_and(|pt| pt.to_lowercase().contains(&q));
                    if !(title_hit || slug_hit || desc_hit || tag_hit) {
                        return false;
                    }
                }
                true
            })
            .map(|t| SearchTutorialHit {
                slug: t.slug.clone(),
                title: t.title.clone(),
                snippet: t
                    .description
                    .as_deref()
                    .unwrap_or("")
                    .chars()
                    .take(240)
                    .collect(),
                tags: t.primary_tag.clone().into_iter().collect(),
            })
            .collect();

        hits.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(hits.into_iter().take(limit).collect())
    }

    async fn list_missions(
        &self,
        tags: &[String],
        limit: usize,
    ) -> Result<Vec<MissionListItem>, McpDbError> {
        let tag_set: HashSet<String> = tags.iter().take(50).map(|t| t.to_lowercase()).collect();
        let st = self.state.read().expect("lock");
        let mut items: Vec<MissionListItem> = st
            .missions
            .iter()
            .filter(|m| m.published)
            .filter(|m| {
                tag_set.is_empty()
                    || m.primary_tag
                        .as_deref()
                        .is_some_and(|pt| tag_set.contains(&pt.to_lowercase()))
            })
            .map(|m| MissionListItem {
                slug: m.slug.clone(),
                title: m.title.clone(),
                description: m.description.clone().unwrap_or_default(),
                tutorial_count: m.tutorial_items.len() as i32,
            })
            .collect();

        items.sort_by(|a, b| a.title.cmp(&b.title));
        Ok(items.into_iter().take(limit).collect())
    }

    async fn get_mission(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<MissionDetail>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(None);
        }
        let st = self.state.read().expect("lock");
        let Some(m) = st
            .missions
            .iter()
            .find(|m| m.published && m.slug.eq_ignore_ascii_case(&lc))
        else {
            return Ok(None);
        };
        let tut_by_id: HashMap<&str, &SeedTutorial> =
            st.tutorials.iter().map(|t| (t.id.as_str(), t)).collect();

        let mut entries: Vec<MissionTutorialEntry> = m
            .tutorial_items
            .iter()
            .filter_map(|(tid, order)| {
                let t = tut_by_id.get(tid.as_str())?;
                if !tutorial_is_visible(t, has_prerelease) {
                    return None;
                }
                Some(MissionTutorialEntry {
                    slug: t.slug.clone(),
                    title: t.title.clone(),
                    order: *order,
                })
            })
            .collect();
        entries.sort_by_key(|e| e.order);

        Ok(Some(MissionDetail {
            slug: m.slug.clone(),
            title: m.title.clone(),
            description: m.description.clone().unwrap_or_default(),
            tutorials: entries,
        }))
    }

    async fn get_tutorial(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<Option<TutorialSummary>, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(None);
        }
        let st = self.state.read().expect("lock");
        let Some(t) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&lc) && tutorial_is_visible(t, has_prerelease))
        else {
            return Ok(None);
        };

        let mut steps: Vec<TutorialStepSummary> = st
            .steps
            .iter()
            .filter(|s| s.tutorial_id == t.id && s.status.as_deref() != Some("INACTIVE"))
            .map(|s| TutorialStepSummary {
                number: s.step_order,
                title: s.title.clone(),
            })
            .collect();
        steps.sort_by_key(|s| s.number);

        Ok(Some(TutorialSummary {
            slug: t.slug.clone(),
            title: t.title.clone(),
            description: t.description.clone().unwrap_or_default(),
            tags: t.primary_tag.clone().into_iter().collect(),
            steps,
        }))
    }

    async fn search_events(
        &self,
        query: Option<&str>,
        event_type: Option<&str>,
        region: Option<&str>,
        upcoming_only: bool,
        limit: usize,
    ) -> Result<Vec<CommunityEventHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let et = event_type.map(|s| s.trim().to_lowercase()).filter(|s| {
            matches!(
                s.as_str(),
                "codejam" | "teched" | "devtoberfest" | "usergroup"
            )
        });
        let reg = region
            .map(|s| s.trim().to_uppercase())
            .unwrap_or_else(|| "ALL".to_owned());
        let today = Utc::now().format("%Y-%m-%d").to_string();

        let st = self.state.read().expect("lock");
        let mut rows: Vec<CommunityEventHit> = st
            .community_events
            .iter()
            .filter(|e| {
                if upcoming_only {
                    let ok = match e.end_date.as_deref() {
                        Some(ed) => ed >= today.as_str(),
                        None => e
                            .start_date
                            .as_deref()
                            .is_some_and(|sd| sd >= today.as_str()),
                    };
                    if !ok {
                        return false;
                    }
                }
                if let Some(ref et_val) = et
                    && e.event_type.to_lowercase() != *et_val
                {
                    return false;
                }
                if reg == "VIRTUAL" {
                    if e.virtual_or_in_person != "virtual" {
                        return false;
                    }
                } else if reg != "ALL"
                    && matches!(reg.as_str(), "AMERICAS" | "EMEA" | "APJ")
                    && !e.region.eq_ignore_ascii_case(&reg)
                {
                    return false;
                }
                q.is_empty()
                    || e.title.to_lowercase().contains(&q)
                    || e.description.to_lowercase().contains(&q)
            })
            .map(|e| CommunityEventHit {
                slug: e.slug.clone(),
                title: e.title.clone(),
                event_type: e.event_type.clone(),
                description: e.description.clone(),
                location: e.location.clone(),
                region: if e.region.is_empty() {
                    "UNKNOWN".to_owned()
                } else {
                    e.region.clone()
                },
                is_virtual: e.virtual_or_in_person == "virtual",
                start_date: e.start_date.clone(),
                end_date: e.end_date.clone(),
                url: e.url.clone(),
            })
            .collect();

        rows.sort_by(|a, b| a.start_date.cmp(&b.start_date));
        Ok(rows.into_iter().take(limit).collect())
    }

    async fn search_teched(
        &self,
        query: Option<&str>,
        venue: Option<&str>,
        track: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TechEdSessionHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let v = venue.map(|s| s.trim().to_uppercase()).unwrap_or_default();
        if !v.is_empty() && v != "BERLIN" && v != "VIRTUAL" {
            return Ok(Vec::new());
        }
        let tr = track.map(|s| s.trim().to_lowercase()).unwrap_or_default();

        let st = self.state.read().expect("lock");
        let mut rows: Vec<TechEdSessionHit> = st
            .teched_sessions
            .iter()
            .filter(|s| {
                if !v.is_empty() && !s.venue.eq_ignore_ascii_case(&v) {
                    return false;
                }
                if !tr.is_empty() {
                    let slug_ok = s
                        .track_slug
                        .as_deref()
                        .is_some_and(|ts| ts.eq_ignore_ascii_case(&tr));
                    let name_ok = s
                        .track_name
                        .as_deref()
                        .is_some_and(|tn| tn.to_lowercase().contains(&tr));
                    if !slug_ok && !name_ok {
                        return false;
                    }
                }
                if !q.is_empty() {
                    let t_ok = s.title.to_lowercase().contains(&q);
                    let a_ok = s
                        .abstract_text
                        .as_deref()
                        .is_some_and(|a| a.to_lowercase().contains(&q));
                    if !t_ok && !a_ok {
                        return false;
                    }
                }
                true
            })
            .map(|s| {
                let mut speakers = s.speakers.clone();
                speakers.sort();
                TechEdSessionHit {
                    slug: s.slug.clone(),
                    title: s.title.clone(),
                    abstract_text: s.abstract_text.clone(),
                    venue: s.venue.clone(),
                    track: s.track_slug.clone(),
                    scheduled_start: s.scheduled_start.clone(),
                    room: s.room.clone(),
                    url: s.url.clone(),
                    speakers,
                }
            })
            .collect();

        rows.sort_by(|a, b| a.scheduled_start.cmp(&b.scheduled_start));
        Ok(rows.into_iter().take(limit).collect())
    }

    async fn search_channels(
        &self,
        query: Option<&str>,
        category: Option<&str>,
        platform: Option<&str>,
        owner_scope: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ChannelHit>, McpDbError> {
        let q = query.map(|s| s.trim().to_lowercase()).unwrap_or_default();
        let cat = category.map(str::trim).filter(|s| !s.is_empty());
        let plat = platform.map(str::trim).filter(|s| !s.is_empty());
        let scope = owner_scope
            .map(|s| s.trim().to_lowercase())
            .filter(|s| matches!(s.as_str(), "sap" | "community" | "all"))
            .unwrap_or_else(|| "all".to_owned());

        let st = self.state.read().expect("lock");
        let mut rows: Vec<ChannelHit> = st
            .channels
            .iter()
            .filter(|c| c.is_published)
            .filter(|c| {
                let effective = c
                    .link_status_override
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(c.link_status.as_deref());
                effective != Some("BROKEN")
            })
            .filter(|c| cat.is_none_or(|v| c.category == v))
            .filter(|c| plat.is_none_or(|v| c.platform == v))
            .filter(|c| match scope.as_str() {
                "sap" => c.is_sap_owned,
                "community" => !c.is_sap_owned,
                _ => true,
            })
            .filter(|c| {
                q.is_empty()
                    || c.name.to_lowercase().contains(&q)
                    || c.purpose.to_lowercase().contains(&q)
                    || c.tags.iter().any(|t| t.to_lowercase().contains(&q))
            })
            .map(|c| ChannelHit {
                name: c.name.clone(),
                url: c.url.clone(),
                purpose: c.purpose.clone(),
                category: c.category.clone(),
                subcategory: c.subcategory.clone(),
                platform: c.platform.clone(),
                is_sap_owned: c.is_sap_owned,
                owner_type: c.owner_type.clone(),
                owner_name: c.owner_name.clone(),
                status: c.status.clone(),
                focus_areas: c.focus_areas.clone(),
                tags: c.tags.clone(),
                slug: c.slug.clone(),
            })
            .collect();

        rows.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(rows.into_iter().take(limit).collect())
    }

    async fn lookup_sap_term(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<Vec<SapTermHit>, McpDbError> {
        let q = query.trim();
        if q.is_empty() {
            return Ok(Vec::new());
        }
        let q_lower = q.to_lowercase();
        let st = self.state.read().expect("lock");
        let mut hits: Vec<SapTermHit> = Vec::new();

        for term in &st.sap_terms {
            let mut best: Option<(String, i32)> = None;
            let mut record = |reason: String, score: i32| {
                if best.as_ref().is_none_or(|(_, s)| score > *s) {
                    best = Some((reason, score));
                }
            };

            let exact = term
                .canonical_name
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(q))
                || term
                    .approved_abbreviation
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(q))
                || term.request_id.as_deref() == Some(q)
                || term
                    .slug
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&q_lower));
            if exact {
                record("EXACT_CANONICAL".to_owned(), 100);
            }

            for (trigger, kind) in &term.mapped_terms {
                let tl = trigger.to_lowercase();
                if tl == q_lower {
                    record(format!("MAPPED_{kind}:{trigger}"), 95);
                } else if tl.contains(&q_lower) {
                    record(format!("MAPPED_{kind}:{trigger}"), 80);
                }
            }

            if let Some(cn) = term.canonical_name.as_deref() {
                let cnl = cn.to_lowercase();
                if cnl.starts_with(&q_lower) {
                    record("NAME_SUBSTRING".to_owned(), 85);
                } else if cnl.contains(&q_lower) {
                    record("NAME_SUBSTRING".to_owned(), 75);
                }
            }
            if q_lower.len() >= 3
                && term
                    .formerly_known_as
                    .iter()
                    .any(|f| f.to_lowercase().contains(&q_lower))
            {
                record("FORMER_NAME_MATCH".to_owned(), 78);
            }
            if term
                .definition
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&q_lower))
            {
                record("DEFINITION_MATCH".to_owned(), 50);
            }

            if let Some((match_reason, score)) = best {
                hits.push(SapTermHit {
                    request_id: term.request_id.clone(),
                    slug: term.slug.clone(),
                    canonical_name: term.canonical_name.clone(),
                    name_type: term.name_type.clone(),
                    product_category: term.product_category.clone(),
                    approved_abbreviation: term.approved_abbreviation.clone(),
                    descriptors: term.descriptors.clone(),
                    trademark: term.trademark.clone(),
                    definition: term.definition.clone(),
                    formerly_known_as: term.formerly_known_as.clone(),
                    short_tooltip: term.short_tooltip.clone(),
                    public_docs_url: term.public_docs_url.clone(),
                    match_reason,
                    score,
                });
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.canonical_name.cmp(&b.canonical_name))
        });
        Ok(hits.into_iter().take(limit).collect())
    }

    async fn kg_shared_concepts(
        &self,
        slug_a: &str,
        slug_b: &str,
    ) -> Result<Vec<SharedConceptItem>, McpDbError> {
        let a = slug_a.trim().to_lowercase();
        let b = slug_b.trim().to_lowercase();
        if a.is_empty() || b.is_empty() {
            return Ok(Vec::new());
        }
        let st = self.state.read().expect("lock");
        let id_a = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&a))
            .map(|t| t.id.as_str());
        let id_b = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&b))
            .map(|t| t.id.as_str());
        let (Some(id_a), Some(id_b)) = (id_a, id_b) else {
            return Ok(Vec::new());
        };

        let concepts_a: HashSet<&str> = st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.tutorial_id == id_a && l.predicate == "teaches")
            .filter_map(|l| l.concept_id.as_deref())
            .collect();
        let concepts_b: HashSet<&str> = st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.tutorial_id == id_b && l.predicate == "teaches")
            .filter_map(|l| l.concept_id.as_deref())
            .collect();

        let mut out: Vec<SharedConceptItem> = st
            .concepts
            .iter()
            .filter(|c| {
                c.status == "ACTIVE"
                    && concepts_a.contains(c.id.as_str())
                    && concepts_b.contains(c.id.as_str())
            })
            .map(|c| SharedConceptItem {
                concept_slug: c.slug.clone(),
                name: c.name.clone(),
            })
            .collect();
        out.sort_by(|x, y| x.concept_slug.cmp(&y.concept_slug));
        Ok(out)
    }

    async fn kg_neighborhood(
        &self,
        slug: &str,
        depth: usize,
        has_prerelease: bool,
    ) -> Result<KgNeighborhoodResult, McpDbError> {
        let lc = slug.trim().to_lowercase();
        if lc.is_empty() {
            return Ok(KgNeighborhoodResult::default());
        }
        let st = self.state.read().expect("lock");
        let Some(anchor) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&lc) && tutorial_is_visible(t, has_prerelease))
        else {
            return Ok(KgNeighborhoodResult::default());
        };

        let active_concepts: HashMap<&str, &SeedConcept> = st
            .concepts
            .iter()
            .filter(|c| c.status == "ACTIVE")
            .map(|c| (c.id.as_str(), c))
            .collect();
        let visible_tuts: HashMap<&str, &SeedTutorial> = st
            .tutorials
            .iter()
            .filter(|t| tutorial_is_visible(t, has_prerelease))
            .map(|t| (t.id.as_str(), t))
            .collect();

        let mut anchor_concept_ids: HashSet<&str> = HashSet::new();
        let mut teaches: Vec<KgArmEntry> = Vec::new();
        for link in st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.tutorial_id == anchor.id && l.predicate == "teaches")
        {
            if let Some(cid) = link.concept_id.as_deref()
                && let Some(c) = active_concepts.get(cid)
                && anchor_concept_ids.insert(cid)
            {
                teaches.push(KgArmEntry {
                    slug: c.slug.clone(),
                    title: c.name.clone(),
                    score: link.confidence,
                    isolated: false,
                });
            }
        }
        teaches.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.slug.cmp(&b.slug))
        });
        teaches.truncate(depth);

        // Build concept_id -> teaching visible tutorials
        let mut tuts_by_concept: HashMap<&str, Vec<&SeedTutorial>> = HashMap::new();
        for link in st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.predicate == "teaches")
        {
            if let (Some(cid), Some(tut)) = (
                link.concept_id.as_deref(),
                visible_tuts.get(link.tutorial_id.as_str()),
            ) {
                tuts_by_concept.entry(cid).or_default().push(tut);
            }
        }

        // Prerequisites: anchor teaches `source`, ConceptEdges(source -requires-> target), other tut teaches `target`.
        let mut prereq_scores: HashMap<&str, f64> = HashMap::new();
        let mut next_scores: HashMap<&str, f64> = HashMap::new();
        for edge in st
            .concept_edges
            .iter()
            .filter(|e| e.status == "ACTIVE" && e.predicate == "requires")
        {
            if anchor_concept_ids.contains(edge.source_concept_id.as_str())
                && let Some(tuts) = tuts_by_concept.get(edge.target_concept_id.as_str())
            {
                for tut in tuts {
                    if tut.id != anchor.id {
                        *prereq_scores.entry(tut.id.as_str()).or_insert(0.0) += edge.confidence;
                    }
                }
            }
            if anchor_concept_ids.contains(edge.target_concept_id.as_str())
                && let Some(tuts) = tuts_by_concept.get(edge.source_concept_id.as_str())
            {
                for tut in tuts {
                    if tut.id != anchor.id {
                        *next_scores.entry(tut.id.as_str()).or_insert(0.0) += edge.confidence;
                    }
                }
            }
        }

        // Include co-completions in what_to_learn_next
        let visible_by_slug: HashMap<&str, &SeedTutorial> = visible_tuts
            .values()
            .map(|t| (t.slug.as_str(), *t))
            .collect();
        for co in st
            .co_completions
            .iter()
            .filter(|c| c.source_slug == anchor.slug)
        {
            if let Some(tut) = visible_by_slug.get(co.target_slug.as_str())
                && tut.id != anchor.id
            {
                *next_scores.entry(tut.id.as_str()).or_insert(0.0) += f64::from(co.score);
            }
        }

        // Shared concepts: other visible tutorials teaching any concept in anchor_concept_ids
        let mut shared_scores: HashMap<&str, f64> = HashMap::new();
        for &cid in &anchor_concept_ids {
            if let Some(tuts) = tuts_by_concept.get(cid) {
                for tut in tuts {
                    if tut.id != anchor.id {
                        *shared_scores.entry(tut.id.as_str()).or_insert(0.0) += 1.0;
                    }
                }
            }
        }

        let to_arm = |scores: HashMap<&str, f64>| -> Vec<KgArmEntry> {
            let mut out: Vec<KgArmEntry> = scores
                .into_iter()
                .filter_map(|(tid, score)| {
                    let t = visible_tuts.get(tid)?;
                    Some(KgArmEntry {
                        slug: t.slug.clone(),
                        title: t.title.clone(),
                        score,
                        isolated: false,
                    })
                })
                .collect();
            out.sort_by(|a, b| {
                b.score
                    .total_cmp(&a.score)
                    .then_with(|| a.slug.cmp(&b.slug))
            });
            out.truncate(depth);
            out
        };

        Ok(KgNeighborhoodResult {
            prerequisites: to_arm(prereq_scores),
            what_to_learn_next: to_arm(next_scores),
            shared_concepts: to_arm(shared_scores),
            teaches,
        })
    }

    async fn kg_search_concepts(
        &self,
        query: &str,
        max_concepts: usize,
        max_tutorials: usize,
        has_prerelease: bool,
    ) -> Result<KgSearchConceptsResult, McpDbError> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Ok(KgSearchConceptsResult::default());
        }
        let st = self.state.read().expect("lock");
        let mut concept_hits: Vec<(String, KgConceptSearchHit)> = Vec::new();
        for c in st.concepts.iter().filter(|c| c.status == "ACTIVE") {
            let sl = c.slug.to_lowercase();
            let nl = c.name.to_lowercase();
            let score = if sl == q || nl == q {
                Some(1.0)
            } else if sl.starts_with(&q) || nl.starts_with(&q) {
                Some(0.85)
            } else if sl.contains(&q) || nl.contains(&q) {
                Some(0.70)
            } else if c
                .alias_search_blob
                .as_deref()
                .is_some_and(|a| a.to_lowercase().contains(&q))
                || c.description
                    .as_deref()
                    .is_some_and(|d| d.to_lowercase().contains(&q))
            {
                Some(0.50)
            } else {
                None
            };
            if let Some(sc) = score {
                concept_hits.push((
                    c.id.clone(),
                    KgConceptSearchHit {
                        slug: c.slug.clone(),
                        name: c.name.clone(),
                        score: sc,
                    },
                ));
            }
        }
        concept_hits.sort_by(|a, b| {
            b.1.score
                .total_cmp(&a.1.score)
                .then_with(|| a.1.slug.cmp(&b.1.slug))
        });
        concept_hits.truncate(max_concepts);

        let matched_concept_scores: HashMap<&str, f64> = concept_hits
            .iter()
            .map(|(cid, hit)| (cid.as_str(), hit.score))
            .collect();

        let visible_tuts: HashMap<&str, &SeedTutorial> = st
            .tutorials
            .iter()
            .filter(|t| tutorial_is_visible(t, has_prerelease))
            .map(|t| (t.id.as_str(), t))
            .collect();

        let mut tut_scores: HashMap<&str, f64> = HashMap::new();
        for link in st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.predicate == "teaches")
        {
            if let Some(cid) = link.concept_id.as_deref()
                && let Some(&c_score) = matched_concept_scores.get(cid)
                && visible_tuts.contains_key(link.tutorial_id.as_str())
            {
                *tut_scores.entry(link.tutorial_id.as_str()).or_insert(0.0) +=
                    c_score * link.confidence;
            }
        }

        let mut tutorials: Vec<KgTutorialSearchHit> = tut_scores
            .into_iter()
            .filter_map(|(tid, score)| {
                let t = visible_tuts.get(tid)?;
                Some(KgTutorialSearchHit {
                    slug: t.slug.clone(),
                    title: t.title.clone(),
                    score,
                })
            })
            .collect();
        tutorials.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.slug.cmp(&b.slug))
        });
        tutorials.truncate(max_tutorials);

        Ok(KgSearchConceptsResult {
            concepts: concept_hits.into_iter().map(|(_, h)| h).collect(),
            tutorials,
        })
    }

    async fn kg_community(
        &self,
        community_fingerprint: &str,
    ) -> Result<KgCommunityResult, McpDbError> {
        let fp = community_fingerprint.trim();
        if fp.is_empty() {
            return Ok(KgCommunityResult::default());
        }
        let st = self.state.read().expect("lock");
        let promoted = st
            .missions
            .iter()
            .find(|m| m.source_kg_community_fingerprint.as_deref() == Some(fp))
            .map(|m| m.slug.clone());

        let Some(comm) = st.communities.iter().find(|c| c.fingerprint == fp) else {
            return Ok(KgCommunityResult {
                community_id: fp.to_owned(),
                label: None,
                member_tutorials: Vec::new(),
                size: 0,
                promoted_to_mission_slug: promoted,
            });
        };

        let members: Vec<KgCommunityMember> = comm
            .member_tutorial_slugs
            .iter()
            .map(|s| KgCommunityMember {
                slug: s.clone(),
                title: s.clone(),
            })
            .collect();
        Ok(KgCommunityResult {
            community_id: fp.to_owned(),
            label: comm.label.clone(),
            size: members.len() as i32,
            member_tutorials: members,
            promoted_to_mission_slug: promoted,
        })
    }

    async fn kg_learning_path(
        &self,
        goal: &str,
        goal_type: &str,
        user_id: Option<&str>,
        has_prerelease: bool,
    ) -> Result<KgLearningPathResult, McpDbError> {
        let gt = goal_type.trim();
        let g = goal.trim().to_lowercase();
        if !matches!(gt, "tutorial" | "mission" | "group" | "next-best") {
            return Err(McpDbError::BadRequest(format!("Invalid goalType: {gt}")));
        }
        if gt != "next-best" && g.is_empty() {
            return Err(McpDbError::BadRequest("goal is required".into()));
        }

        let st = self.state.read().expect("lock");
        let concept_by_id: HashMap<&str, &SeedConcept> = st
            .concepts
            .iter()
            .filter(|c| c.status == "ACTIVE")
            .map(|c| (c.id.as_str(), c))
            .collect();
        let visible_tuts: HashMap<&str, &SeedTutorial> = st
            .tutorials
            .iter()
            .filter(|t| tutorial_is_visible(t, has_prerelease))
            .map(|t| (t.id.as_str(), t))
            .collect();

        // Build teaches map: concept_slug -> Vec<tutorial_slug>
        let mut teaches: HashMap<String, Vec<String>> = HashMap::new();
        let mut concepts_by_tut_id: HashMap<&str, Vec<String>> = HashMap::new();
        for link in st
            .tutorial_concept_links
            .iter()
            .filter(|l| l.predicate == "teaches")
        {
            if let (Some(cid), Some(tut)) = (
                link.concept_id.as_deref(),
                visible_tuts.get(link.tutorial_id.as_str()),
            ) && let Some(concept) = concept_by_id.get(cid)
            {
                teaches
                    .entry(concept.slug.clone())
                    .or_default()
                    .push(tut.slug.clone());
                concepts_by_tut_id
                    .entry(tut.id.as_str())
                    .or_default()
                    .push(concept.slug.clone());
            }
        }

        // Resolve goal tutorial IDs
        let goal_tut_ids: Vec<&str> = match gt {
            "tutorial" => visible_tuts
                .values()
                .filter(|t| t.slug == g)
                .map(|t| t.id.as_str())
                .collect(),
            "mission" => st
                .missions
                .iter()
                .find(|m| m.slug == g && m.published)
                .map(|m| {
                    m.tutorial_items
                        .iter()
                        .map(|(tid, _)| tid.as_str())
                        .collect()
                })
                .unwrap_or_default(),
            "group" => st
                .groups
                .iter()
                .find(|grp| grp.slug == g)
                .map(|grp| grp.tutorial_ids.iter().map(String::as_str).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        };

        let mut goal_concepts: Vec<String> = Vec::new();
        for tid in goal_tut_ids {
            if let Some(cs) = concepts_by_tut_id.get(tid) {
                goal_concepts.extend(cs.iter().cloned());
            }
        }

        let requires: Vec<RequiresEdge> = st
            .concept_edges
            .iter()
            .filter(|e| e.status == "ACTIVE" && e.predicate == "requires")
            .filter_map(|e| {
                let src = concept_by_id.get(e.source_concept_id.as_str())?;
                let tgt = concept_by_id.get(e.target_concept_id.as_str())?;
                Some(RequiresEdge {
                    source: src.slug.clone(),
                    target: tgt.slug.clone(),
                    confidence: e.confidence,
                })
            })
            .collect();

        // Derive learned / partial concepts for authenticated caller from TaskRecords
        let mut learned_concepts: Vec<String> = Vec::new();
        let mut partial_concepts: Vec<String> = Vec::new();
        if let Some(uid) = user_id {
            let tut_by_legacy: HashMap<i32, &SeedTutorial> =
                visible_tuts.values().map(|t| (t.legacy_id, *t)).collect();
            for rec in st
                .task_records
                .iter()
                .filter(|r| r.user_id == uid && r.task_type == "TUTORIAL")
            {
                if let Some(tut) = tut_by_legacy.get(&rec.task_legacy_id)
                    && let Some(cs) = concepts_by_tut_id.get(tut.id.as_str())
                {
                    if rec.status == "COMPLETED" || rec.status == "SUPERSEDED" {
                        learned_concepts.extend(cs.iter().cloned());
                    } else if rec.status == "IN_PROGRESS" {
                        partial_concepts.extend(cs.iter().cloned());
                    }
                }
            }
        }

        let graph = LearningPathGraph {
            goal_concepts,
            requires,
            teaches,
            tutorial_rank: st.tutorial_ranks.clone(),
            completed_tutorials: HashSet::new(),
        };

        Ok(compute_learning_path(
            gt,
            &g,
            &learned_concepts,
            &partial_concepts,
            &graph,
            None,
        ))
    }

    async fn get_my_recommended_tutorials(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError> {
        let st = self.state.read().expect("lock");
        let profile = st
            .learning_preferences
            .get(user_id)
            .cloned()
            .unwrap_or_default();
        Ok(rank_for_you_candidates(
            &st.for_you_candidates,
            &profile,
            "tutorial",
            limit,
        ))
    }

    async fn get_my_recommended_missions(
        &self,
        user_id: &str,
        limit: usize,
    ) -> Result<Vec<RecommendedItem>, McpDbError> {
        let st = self.state.read().expect("lock");
        let profile = st
            .learning_preferences
            .get(user_id)
            .cloned()
            .unwrap_or_default();
        Ok(rank_for_you_candidates(
            &st.for_you_candidates,
            &profile,
            "mission",
            limit,
        ))
    }

    async fn list_resource_slugs(
        &self,
        kind: &str,
        has_prerelease: bool,
        limit: usize,
    ) -> Result<Vec<ResourceListEntry>, McpDbError> {
        let cap = limit.min(RESOURCE_LIST_CAP);
        let st = self.state.read().expect("lock");
        let items: Vec<ResourceListEntry> = match kind {
            "tutorial" => st
                .tutorials
                .iter()
                .filter(|t| tutorial_is_visible(t, has_prerelease))
                .take(cap)
                .map(|t| ResourceListEntry {
                    uri: format!("tutorial://{}", t.slug),
                    slug: t.slug.clone(),
                    name: if t.title.is_empty() {
                        t.slug.clone()
                    } else {
                        t.title.clone()
                    },
                })
                .collect(),
            "mission" => st
                .missions
                .iter()
                .filter(|m| m.published && m.status.as_deref() == Some("ACTIVE"))
                .take(cap)
                .map(|m| ResourceListEntry {
                    uri: format!("mission://{}", m.slug),
                    slug: m.slug.clone(),
                    name: if m.title.is_empty() {
                        m.slug.clone()
                    } else {
                        m.title.clone()
                    },
                })
                .collect(),
            "concept" => st
                .concepts
                .iter()
                .filter(|c| c.status == "ACTIVE")
                .take(cap)
                .map(|c| {
                    let key = if c.id.is_empty() { &c.slug } else { &c.id };
                    ResourceListEntry {
                        uri: format!("concept://{key}"),
                        slug: c.slug.clone(),
                        name: if c.name.is_empty() {
                            c.slug.clone()
                        } else {
                            c.name.clone()
                        },
                    }
                })
                .collect(),
            _ => {
                return Err(McpDbError::BadRequest(format!(
                    "unknown resource kind: {kind}"
                )));
            }
        };
        Ok(items)
    }

    async fn read_tutorial_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<TutorialResource, McpDbError> {
        let s = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let Some(tut) = st
            .tutorials
            .iter()
            .find(|t| t.slug.eq_ignore_ascii_case(&s) && tutorial_is_visible(t, has_prerelease))
        else {
            return Ok(TutorialResource {
                slug: s.clone(),
                title: s,
                total_steps: 0,
                steps: Vec::new(),
                tags: Vec::new(),
            });
        };

        let mut steps: Vec<ResourceStepEntry> = st
            .steps
            .iter()
            .filter(|st_row| {
                st_row.tutorial_id == tut.id && st_row.status.as_deref() != Some("INACTIVE")
            })
            .map(|st_row| ResourceStepEntry {
                n: st_row.step_order,
                title: st_row.title.clone(),
            })
            .collect();
        steps.sort_by_key(|e| e.n);

        Ok(TutorialResource {
            slug: s,
            title: tut.title.clone(),
            total_steps: steps.len() as i32,
            steps,
            tags: Vec::new(),
        })
    }

    async fn read_mission_resource(
        &self,
        slug: &str,
        has_prerelease: bool,
    ) -> Result<MissionDetail, McpDbError> {
        let s = slug.trim().to_lowercase();
        let st = self.state.read().expect("lock");
        let Some(m) = st.missions.iter().find(|m| {
            m.published && m.status.as_deref() == Some("ACTIVE") && m.slug.eq_ignore_ascii_case(&s)
        }) else {
            return Ok(MissionDetail {
                slug: s.clone(),
                title: s,
                description: String::new(),
                tutorials: Vec::new(),
            });
        };

        let tut_by_id: HashMap<&str, &SeedTutorial> =
            st.tutorials.iter().map(|t| (t.id.as_str(), t)).collect();
        let mut tutorials: Vec<MissionTutorialEntry> = m
            .tutorial_items
            .iter()
            .filter_map(|(tid, order)| {
                let t = tut_by_id.get(tid.as_str())?;
                if !tutorial_is_visible(t, has_prerelease) {
                    return None;
                }
                Some(MissionTutorialEntry {
                    slug: t.slug.clone(),
                    title: t.title.clone(),
                    order: *order,
                })
            })
            .collect();
        tutorials.sort_by_key(|e| e.order);

        Ok(MissionDetail {
            slug: s,
            title: m.title.clone(),
            description: m.description.clone().unwrap_or_default(),
            tutorials,
        })
    }

    async fn read_concept_resource(&self, id_or_slug: &str) -> Result<ConceptResource, McpDbError> {
        let st = self.state.read().expect("lock");
        let lc = id_or_slug.to_lowercase();
        let found = st
            .concepts
            .iter()
            .find(|c| c.status == "ACTIVE" && c.id == id_or_slug)
            .or_else(|| {
                st.concepts
                    .iter()
                    .find(|c| c.status == "ACTIVE" && c.slug.eq_ignore_ascii_case(&lc))
            });

        match found {
            Some(c) => Ok(ConceptResource {
                id: c.id.clone(),
                slug: Some(c.slug.clone()),
                name: Some(c.name.clone()),
                teaching_tutorials: Vec::new(),
                related_concepts: Vec::new(),
            }),
            None => Ok(ConceptResource {
                id: id_or_slug.to_owned(),
                slug: None,
                name: None,
                teaching_tutorials: Vec::new(),
                related_concepts: Vec::new(),
            }),
        }
    }
}

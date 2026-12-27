//! SAP HANA data store, PAT validator, tiered JWT identity resolver, and
//! SAP BTP Destination write-forwarder for `tutorials-mcp-rs`.

pub mod error;
pub mod forward;
pub mod hana;
pub mod memory;
pub mod models;
pub mod store;

pub use error::McpDbError;
pub use forward::{DestinationWriteForwarder, HttpWriteForwarder, WriteForwarder};
pub use hana::HanaMcpStore;
pub use memory::{
    InMemoryMcpStore, SeedAdminGrant, SeedBlob, SeedChannel, SeedChatSettings, SeedCoCompletion,
    SeedCommunity, SeedCommunityEvent, SeedConcept, SeedConceptEdge, SeedEvent, SeedFeedback,
    SeedGroup, SeedIdentity, SeedMemory, SeedMemorySettings, SeedMission, SeedPat, SeedSapTerm,
    SeedStep, SeedTag, SeedTaskRecord, SeedTechEdSession, SeedTutorial, SeedTutorialConceptLink,
    SeedUser,
};
pub use models::{
    ChannelHit, CommunityEventHit, CompleteStepForward, CompletedStepsResult, ConceptResource,
    DeveloperMemoryItem, ForwardActor, JwtPrincipalClaims, JwtTokenKind, KgArmEntry,
    KgCommunityMember, KgCommunityResult, KgConceptSearchHit, KgLearningPathResult,
    KgLearningPathStep, KgNeighborhoodResult, KgSearchConceptsResult, KgTutorialSearchHit,
    ManageMemoryForward, MissionDetail, MissionListItem, MissionTutorialEntry, MyEventItem,
    MyMemoriesResult, MyMissionItem, MyTutorialItem, OptimizePromptForward, OwnedTutorialItem,
    PatValidationResult, RecentVideoItem, RecommendedItem, ResetProgressForward, ResolvedUser,
    ResourceListEntry, ResourceStepEntry, SapTermHit, SearchTutorialHit, SharedConceptItem,
    SlugAvailability, TaxonomyTagItem, TechEdSessionHit, TutorialContentBlob, TutorialFeedbackItem,
    TutorialResource, TutorialStepSummary, TutorialSummary,
};
pub use store::{
    ForYouCandidateRow, LearningPathGraph, MEMORY_CATEGORIES, McpStore, PRIVILEGED_PRINCIPAL_ROLES,
    PersonaProfile, RESOURCE_LIST_CAP, RequiresEdge, compute_learning_path,
    compute_review_freshness, has_local_prerelease_scope, has_prerelease_scope,
    is_canonical_sap_id, is_sap_default_principal, is_scim_uuid, memory_category_order,
    parse_json_string_array, parse_timestamp_utc, rank_for_you_candidates, sanitize_jwt_scopes,
    tier2_sap_id_for_principal, title_path_to_md_format,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use sap_btp_destination::DestinationClient;
    use sap_btp_env::MtaDestination;
    use serde_json::json;
    use std::collections::HashMap;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // -----------------------------------------------------------------------
    // Helper / model unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn title_path_to_md_format_matches_ims_rules() {
        assert_eq!(title_path_to_md_format(""), "");
        assert_eq!(title_path_to_md_format("Path"), "path");
        assert_eq!(
            title_path_to_md_format("Software Product : SAP HANA Cloud"),
            "software-product>sap-hana-cloud"
        );
        assert_eq!(
            title_path_to_md_format("Path : Second path / Third Long (Path)"),
            "path>third-long--path-"
        );
    }

    #[test]
    fn forward_actor_serializes_and_deserializes_exact_fields() {
        let legacy = ForwardActor::LegacySapId("I809764".into());
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert_eq!(legacy_json, json!({ "actingSapId": "I809764" }));
        assert_eq!(
            serde_json::from_value::<ForwardActor>(legacy_json).unwrap(),
            legacy
        );

        let managed = ForwardActor::ManagedPrincipal {
            acting_owner_id: "user-uuid-1".into(),
            actor_token: "eyJhbGciOiJSUzI1NiJ9.payload.sig".into(),
        };
        let managed_json = serde_json::to_value(&managed).unwrap();
        assert_eq!(
            managed_json,
            json!({
                "actingOwnerId": "user-uuid-1",
                "actorToken": "eyJhbGciOiJSUzI1NiJ9.payload.sig"
            })
        );
        assert_eq!(
            serde_json::from_value::<ForwardActor>(managed_json).unwrap(),
            managed
        );
    }

    // -----------------------------------------------------------------------
    // InMemoryMcpStore: PAT validation & JWT resolution
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn pat_validation_checks_active_revoked_expired_anonymized_and_scopes() {
        let store = InMemoryMcpStore::new();
        store.add_user(SeedUser {
            id: "u-active".into(),
            sap_id: Some("I100001".into()),
            email: Some("alice@sap.com".into()),
            first_name: Some("Alice".into()),
            last_name: Some("Dev".into()),
            ..Default::default()
        });
        store.add_user(SeedUser {
            id: "u-anon".into(),
            sap_id: Some("I100002".into()),
            anonymized_at: Some("2026-01-01T00:00:00Z".into()),
            ..Default::default()
        });

        let future = (Utc::now() + Duration::days(30)).to_rfc3339();
        let past = (Utc::now() - Duration::days(1)).to_rfc3339();

        // 1. Read-only PAT
        let mut pat_ro = SeedPat::from_raw_token(
            "pat-ro",
            "u-active",
            "pat_readonly_123",
            vec!["read".into()],
        );
        pat_ro.expires_at = Some(future.clone());
        store.add_pat(pat_ro);

        // 2. Read+write+admin PAT with active AdminGrant
        let mut pat_rw = SeedPat::from_raw_token(
            "pat-rw",
            "u-active",
            "pat_readwrite_456",
            vec!["read".into(), "write".into(), "admin".into()],
        );
        pat_rw.expires_at = Some(future.clone());
        store.add_pat(pat_rw);
        store.add_admin_grant(SeedAdminGrant {
            user_id: "u-active".into(),
            expires_at: future.clone(),
        });

        // 3. Revoked PAT
        let mut pat_rev = SeedPat::from_raw_token(
            "pat-rev",
            "u-active",
            "pat_revoked_789",
            vec!["read".into()],
        );
        pat_rev.revoked_at = Some(past.clone());
        store.add_pat(pat_rev);

        // 4. Expired PAT
        let mut pat_exp = SeedPat::from_raw_token(
            "pat-exp",
            "u-active",
            "pat_expired_000",
            vec!["read".into()],
        );
        pat_exp.expires_at = Some(past);
        store.add_pat(pat_exp);

        // 5. Anonymized user's PAT
        store.add_pat(SeedPat::from_raw_token(
            "pat-anon",
            "u-anon",
            "pat_anonymized_111",
            vec!["read".into()],
        ));

        // Verify valid read-only PAT
        let res_ro = store.validate_pat("pat_readonly_123").await.unwrap();
        assert_eq!(res_ro.pat_id, "pat-ro");
        assert_eq!(res_ro.user.db_user_id, "u-active");
        assert_eq!(res_ro.user.display_name.as_deref(), Some("Alice Dev"));
        assert!(res_ro.user.is_pat);
        assert!(!res_ro.user.has_pat_write);
        assert!(res_ro.user.scopes.contains(&"pat-read".to_owned()));
        assert!(!res_ro.user.scopes.contains(&"pat-write".to_owned()));
        assert!(store.pat_last_used_at("pat-ro").is_some());

        // Verify valid read+write+admin PAT
        let res_rw = store.validate_pat("pat_readwrite_456").await.unwrap();
        assert!(res_rw.user.has_pat_write);
        assert!(res_rw.user.scopes.contains(&"pat-write".to_owned()));
        assert!(res_rw.user.is_admin());
        assert!(res_rw.user.scopes.contains(&"Tutorial.API".to_owned()));

        // Verify rejections
        assert!(matches!(
            store.validate_pat("pat_revoked_789").await,
            Err(McpDbError::Unauthorized(_))
        ));
        assert!(matches!(
            store.validate_pat("pat_expired_000").await,
            Err(McpDbError::Unauthorized(_))
        ));
        assert!(matches!(
            store.validate_pat("pat_anonymized_111").await,
            Err(McpDbError::Unauthorized(_))
        ));
        assert!(matches!(
            store.validate_pat("not_a_pat_prefix").await,
            Err(McpDbError::Unauthorized(_))
        ));
        assert!(matches!(
            store.validate_pat("pat_unknown_zzz").await,
            Err(McpDbError::Unauthorized(_))
        ));
    }

    #[tokio::test]
    async fn jwt_resolution_uses_iss_sub_then_canonical_sap_id_and_never_autolinks_email() {
        let store = InMemoryMcpStore::new();
        store.add_user(SeedUser {
            id: "u-sap".into(),
            sap_id: Some("I809764".into()),
            email: Some("thomas@sap.com".into()),
            display_name: Some("Thomas".into()),
            ..Default::default()
        });
        store.add_user(SeedUser {
            id: "u-social".into(),
            sap_id: None,
            email: Some("ghuser@example.com".into()),
            display_name: Some("GH Dev".into()),
            ..Default::default()
        });
        store.add_identity(SeedIdentity {
            user_id: "u-social".into(),
            issuer: "https://github.com".into(),
            subject: "1234567".into(),
        });

        // Tier 1: (iss, sub) resolves social user even with sap_id = None
        let social = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Ias,
                issuer: "https://github.com".into(),
                subject: "1234567".into(),
                origin: Some("ias".into()),
                user_uuid: None,
                user_name: Some("ghuser".into()),
                email: Some("ghuser@example.com".into()),
                scopes: vec!["tutorials!t1.Tutorial.PreRelease".into()],
                xsappname: Some("tutorials!t1".into()),
                raw_token: Some("raw-jwt-1".into()),
            })
            .await
            .unwrap();
        assert_eq!(social.db_user_id, "u-social");
        assert!(social.sap_id.is_none());
        assert!(social.has_prerelease);
        assert_eq!(social.raw_actor_token.as_deref(), Some("raw-jwt-1"));

        // HIGH-05 four-case `sap.default` Tier-2 matrix (#3306 parity):
        // (a) XSUAA with non-`sap.default` origin (`sap.ids`) + `user_name = I809764` -> Unauthorized
        let case_a = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://auth.example.com".into(),
                subject: "unlinked-ids-sub".into(),
                origin: Some("sap.ids".into()),
                user_uuid: None,
                user_name: Some("I809764".into()),
                email: Some("thomas@sap.com".into()),
                scopes: vec![],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await;
        assert!(matches!(case_a, Err(McpDbError::Unauthorized(_))));

        // (b) IAS token with `preferred_username = I809764` (even if origin claims `sap.default`) -> Unauthorized
        let case_b = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Ias,
                issuer: "https://ias.example.com".into(),
                subject: "unlinked-ias-sub".into(),
                origin: Some("sap.default".into()),
                user_uuid: Some("I809764".into()),
                user_name: Some("I809764".into()),
                email: Some("thomas@sap.com".into()),
                scopes: vec![],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await;
        assert!(matches!(case_b, Err(McpDbError::Unauthorized(_))));

        // (c) XSUAA + `origin == "sap.default"` + `user_uuid == "I809764"` -> resolves!
        let sap = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://auth.example.com".into(),
                subject: "unlinked-sub".into(),
                origin: Some("sap.default".into()),
                user_uuid: Some("I809764".into()),
                user_name: Some("thomas@sap.com".into()),
                email: Some("thomas@sap.com".into()),
                scopes: vec![],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await
            .unwrap();
        assert_eq!(sap.db_user_id, "u-sap");
        assert!(!sap.has_prerelease);

        // (d) XSUAA + `origin == "sap.default"` + `user_uuid = None`, `user_name = "I809764"` -> Unauthorized!
        let case_d = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://auth.example.com".into(),
                subject: "unlinked-no-uuid".into(),
                origin: Some("sap.default".into()),
                user_uuid: None,
                user_name: Some("I809764".into()),
                email: Some("thomas@sap.com".into()),
                scopes: vec![],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await;
        assert!(matches!(case_d, Err(McpDbError::Unauthorized(_))));

        // Security invariant (#3306): matching email or SCIM UUID NEVER resolves Tier 2!
        for bad_uuid in [
            "thomas@sap.com",
            "fbf099e2-f1b5-4cda-b590-866fed970a2a",
            "i809764",
        ] {
            let rejected = store
                .resolve_jwt_user(&JwtPrincipalClaims {
                    kind: JwtTokenKind::Xsuaa,
                    issuer: "https://auth.example.com".into(),
                    subject: "attacker-sub".into(),
                    origin: Some("sap.default".into()),
                    user_uuid: Some(bad_uuid.into()),
                    user_name: None,
                    email: Some("thomas@sap.com".into()),
                    scopes: vec![],
                    xsappname: Some("tutorials!t1".into()),
                    raw_token: None,
                })
                .await;
            assert!(
                matches!(rejected, Err(McpDbError::Unauthorized(_))),
                "expected Tier-2 rejection for non-canonical user_uuid {bad_uuid:?}"
            );
        }
    }

    #[tokio::test]
    async fn trs_02_exact_local_admin_scope_and_non_sap_default_role_stripping() {
        let store = InMemoryMcpStore::new();
        store.add_user(SeedUser {
            id: "u-linked".into(),
            sap_id: None,
            email: Some("ext@example.com".into()),
            ..Default::default()
        });
        store.add_identity(SeedIdentity {
            user_id: "u-linked".into(),
            issuer: "https://uaa.example.com".into(),
            subject: "sub-linked".into(),
        });
        store.add_user(SeedUser {
            id: "u-sap-admin".into(),
            sap_id: Some("D123456".into()),
            email: Some("admin@sap.com".into()),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t-other".into(),
            legacy_id: 77,
            slug: "someone-elses-tutorial".into(),
            title: "Other".into(),
            author_id: Some("u-author".into()),
            ..Default::default()
        });
        store.add_feedback(SeedFeedback {
            id: "fb-secret".into(),
            tutorial_slug: "someone-elses-tutorial".into(),
            comment: Some("Private learner comment".into()),
            ..Default::default()
        });

        // 1. `.Admin` suffix (`KnowledgeGraph.Admin`) and foreign `<other-app>.Admin` NEVER grant `is_admin()`
        let kg_admin = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://uaa.example.com".into(),
                subject: "sub-sap-admin".into(),
                origin: Some("sap.default".into()),
                user_uuid: Some("D123456".into()),
                user_name: None,
                email: Some("admin@sap.com".into()),
                scopes: vec![
                    "tutorials!t1.KnowledgeGraph.Admin".into(),
                    "other-app!t9.Admin".into(),
                ],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await
            .unwrap();
        assert!(!kg_admin.is_admin());
        assert!(matches!(
            store
                .get_my_tutorial_feedback(&kg_admin, "someone-elses-tutorial", 10)
                .await,
            Err(McpDbError::Forbidden(_))
        ));

        // 2. Non-`sap.default` human token with exact `<xsappname>.Admin` has privileged roles STRIPPED!
        let stripped = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://uaa.example.com".into(),
                subject: "sub-linked".into(),
                origin: Some("sap.ids".into()),
                user_uuid: Some("fbf099e2-f1b5-4cda-b590-866fed970a2a".into()),
                user_name: None,
                email: Some("ext@example.com".into()),
                scopes: vec![
                    "tutorials!t1.Admin".into(),
                    "tutorials!t1.Tutorial.Author".into(),
                    "tutorials!t1.Tutorial.API".into(),
                ],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await
            .unwrap();
        assert!(!stripped.is_admin());
        assert!(!stripped.scopes.iter().any(|s| s.ends_with(".Admin")));
        assert!(
            !stripped
                .scopes
                .iter()
                .any(|s| s.ends_with(".Tutorial.Author"))
        );
        assert!(
            stripped
                .scopes
                .contains(&"tutorials!t1.Tutorial.API".to_owned())
        );
        assert!(matches!(
            store
                .get_my_tutorial_feedback(&stripped, "someone-elses-tutorial", 10)
                .await,
            Err(McpDbError::Forbidden(_))
        ));

        // 3. Verified XSUAA `sap.default` principal with exact `<xsappname>.Admin` IS admin!
        let real_admin = store
            .resolve_jwt_user(&JwtPrincipalClaims {
                kind: JwtTokenKind::Xsuaa,
                issuer: "https://uaa.example.com".into(),
                subject: "sub-sap-admin".into(),
                origin: Some("sap.default".into()),
                user_uuid: Some("D123456".into()),
                user_name: None,
                email: Some("admin@sap.com".into()),
                scopes: vec!["tutorials!t1.Admin".into()],
                xsappname: Some("tutorials!t1".into()),
                raw_token: None,
            })
            .await
            .unwrap();
        assert!(real_admin.is_admin());
        assert_eq!(
            store
                .get_my_tutorial_feedback(&real_admin, "someone-elses-tutorial", 10)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    // -----------------------------------------------------------------------
    // InMemoryMcpStore: visibility, blobs, progress, memories, tags, search, KG, resources
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn role_gated_visibility_and_strict_blob_format_loading() {
        let store = InMemoryMcpStore::new();
        store.add_tutorial(SeedTutorial {
            id: "t-pub".into(),
            legacy_id: 10,
            slug: "cap-node-start".into(),
            title: "CAP Node Start".into(),
            description: Some("Build your first CAP app".into()),
            primary_tag: Some("software-product>sap-btp".into()),
            experience_tag: Some("beginner".into()),
            repo_name: Some("sap-tutorials/btp-cap".into()),
            repo_branch: Some("main".into()),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t-gated".into(),
            legacy_id: 11,
            slug: "secret-prerelease".into(),
            title: "Pre-release Feature".into(),
            visibility: Some("ROLE_GATED".into()),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t-dead".into(),
            legacy_id: 12,
            slug: "retired-tut".into(),
            title: "Retired".into(),
            status: Some("INACTIVE".into()),
            ..Default::default()
        });
        store.add_blob(SeedBlob {
            slug: "cap-node-start".into(),
            version: 42,
            gzipped_html: Some(vec![1, 2, 3]),
            gzipped_source: None, // no markdown source -> must NOT fall back to html!
        });
        store.add_blob(SeedBlob {
            slug: "secret-prerelease".into(),
            version: 42,
            gzipped_html: Some(vec![9, 9]),
            gzipped_source: Some(vec![7, 7]),
        });

        assert!(
            store
                .tutorial_visible_to("cap-node-start", false)
                .await
                .unwrap()
        );
        assert!(
            !store
                .tutorial_visible_to("secret-prerelease", false)
                .await
                .unwrap()
        );
        assert!(
            store
                .tutorial_visible_to("secret-prerelease", true)
                .await
                .unwrap()
        );
        assert!(
            !store
                .tutorial_visible_to("retired-tut", true)
                .await
                .unwrap()
        );

        // Zero cross-format fallback
        assert!(
            store
                .load_tutorial_blob("cap-node-start", "markdown", false)
                .await
                .unwrap()
                .is_none()
        );
        let html_blob = store
            .load_tutorial_blob("cap-node-start", "html", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(html_blob.version, 42);
        assert_eq!(html_blob.gzipped_bytes, vec![1, 2, 3]);
        assert_eq!(
            html_blob.repo_name.as_deref(),
            Some("sap-tutorials/btp-cap")
        );
        assert_eq!(html_blob.repo_branch.as_deref(), Some("main"));

        // ROLE_GATED blob hidden without prerelease, returned with prerelease
        assert!(
            store
                .load_tutorial_blob("secret-prerelease", "markdown", false)
                .await
                .unwrap()
                .is_none()
        );
        let gated_md = store
            .load_tutorial_blob("secret-prerelease", "markdown", true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gated_md.gzipped_bytes, vec![7, 7]);

        // Bad format rejected
        assert!(matches!(
            store
                .load_tutorial_blob("cap-node-start", "pdf", false)
                .await,
            Err(McpDbError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn developer_progress_ownership_feedback_tags_and_memories() {
        let store = InMemoryMcpStore::new();
        store.add_user(SeedUser {
            id: "u1".into(),
            sap_id: Some("I1".into()),
            email: Some("author@sap.com".into()),
            display_name: Some("Author One".into()),
            ..Default::default()
        });
        let author = ResolvedUser {
            db_user_id: "u1".into(),
            sap_id: Some("I1".into()),
            email: Some("author@sap.com".into()),
            display_name: Some("Author One".into()),
            scopes: vec![],
            xsappname: None,
            is_pat: false,
            has_pat_write: false,
            has_prerelease: false,
            raw_actor_token: None,
        };
        let other = ResolvedUser {
            db_user_id: "u2".into(),
            email: Some("other@sap.com".into()),
            ..Default::default()
        };

        let stale_date = (Utc::now() - Duration::days(150)).to_rfc3339();
        let fresh_date = (Utc::now() - Duration::days(10)).to_rfc3339();

        store.add_tutorial(SeedTutorial {
            id: "t1".into(),
            legacy_id: 100,
            slug: "cap-basics".into(),
            title: "CAP Basics".into(),
            author_id: Some("u1".into()),
            reviewed_date: Some(stale_date),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t2".into(),
            legacy_id: 101,
            slug: "hana-vectors".into(),
            title: "HANA Vectors".into(),
            owner_email: Some("author@sap.com".into()),
            reviewed_date: Some(fresh_date),
            ..Default::default()
        });
        store.add_step(SeedStep {
            tutorial_id: "t1".into(),
            legacy_id: 1001,
            step_order: 1,
            title: "Setup".into(),
            ..Default::default()
        });
        store.add_step(SeedStep {
            tutorial_id: "t1".into(),
            legacy_id: 1002,
            step_order: 2,
            title: "Deploy".into(),
            ..Default::default()
        });
        store.add_task_record(SeedTaskRecord {
            user_id: "u1".into(),
            task_legacy_id: 100,
            task_type: "TUTORIAL".into(),
            status: "IN_PROGRESS".into(),
            attempt_number: Some(2),
            modified_at: Some("2026-12-10T12:00:00Z".into()),
            ..Default::default()
        });
        store.add_task_record(SeedTaskRecord {
            user_id: "u1".into(),
            task_legacy_id: 101,
            task_type: "TUTORIAL".into(),
            status: "COMPLETED".into(),
            completion_date: Some("2026-12-01T10:00:00Z".into()),
            ..Default::default()
        });
        store.add_task_record(SeedTaskRecord {
            user_id: "u1".into(),
            task_legacy_id: 1002,
            task_type: "STEP".into(),
            status: "COMPLETED".into(),
            attempt_number: Some(2),
            modified_at: Some("2026-12-10T12:00:00Z".into()),
            ..Default::default()
        });

        let tuts = store.get_my_tutorials("u1", "all", 10).await.unwrap();
        assert_eq!(tuts.len(), 2);
        assert_eq!(tuts[0].slug, "cap-basics");
        assert_eq!(tuts[0].status, "in_progress");
        assert_eq!(tuts[1].slug, "hana-vectors");
        assert_eq!(tuts[1].status, "completed");

        let steps = store
            .get_my_completed_steps("u1", "cap-basics", false)
            .await
            .unwrap();
        assert_eq!(steps.completed_steps, vec![2]);
        assert_eq!(steps.attempt_number, 2);

        // Owned tutorials + needs_review filter
        let owned = store
            .get_my_owned_tutorials(&author, "needs_review", 10)
            .await
            .unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].slug, "cap-basics");
        assert!(owned[0].needs_review);

        // Feedback ownership enforcement
        store.add_feedback(SeedFeedback {
            id: "fb1".into(),
            tutorial_slug: "cap-basics".into(),
            submitted_at: Some("2026-12-11T00:00:00Z".into()),
            nps_score: Some(9),
            comment: Some("Great tutorial!".into()),
            ..Default::default()
        });
        let fb = store
            .get_my_tutorial_feedback(&author, "cap-basics", 10)
            .await
            .unwrap();
        assert_eq!(fb.len(), 1);
        assert_eq!(fb[0].nps_score, Some(9));
        assert!(matches!(
            store
                .get_my_tutorial_feedback(&other, "cap-basics", 10)
                .await,
            Err(McpDbError::Forbidden(_))
        ));

        // Slug availability
        assert!(
            !store
                .check_slug_available("CAP-BASICS")
                .await
                .unwrap()
                .available
        );
        assert!(
            store
                .check_slug_available("brand-new-slug")
                .await
                .unwrap()
                .available
        );

        // Taxonomy tags
        store.add_tag(SeedTag {
            name: Some("sap-btp".into()),
            label: Some("SAP BTP".into()),
            title_path: Some("Software Product : SAP Business Technology Platform".into()),
        });
        let tags = store
            .search_taxonomy_tags("business-technology", 10)
            .await
            .unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(
            tags[0].md_format.as_deref(),
            Some("software-product>sap-business-technology-platform")
        );

        // Memories
        store.set_chat_settings(SeedChatSettings {
            memory_enabled: true,
            memory_implicit_capture_enabled: true,
            max_memories_per_user: 50,
        });
        store.set_memory_settings(SeedMemorySettings {
            user_id: "u1".into(),
            memory_enabled: true,
            auto_capture_enabled: true,
        });
        store.add_concept(SeedConcept {
            id: "c-cap".into(),
            slug: "sap-cap".into(),
            name: "SAP CAP".into(),
            ..Default::default()
        });
        store.add_memory(SeedMemory {
            id: "m1".into(),
            user_id: "u1".into(),
            category: "learning_goals".into(),
            content: "Learning HANA vector engine".into(),
            created_at: Some("2026-12-02T00:00:00Z".into()),
            ..Default::default()
        });
        store.add_memory(SeedMemory {
            id: "m2".into(),
            user_id: "u1".into(),
            category: "tech_stack".into(),
            content: "Uses CAP Node.js on SAP BTP".into(),
            created_at: Some("2026-12-03T00:00:00Z".into()),
            concept_id: Some("c-cap".into()),
            ..Default::default()
        });
        let mems = store.get_my_memories("u1", None).await.unwrap();
        assert!(mems.feature_enabled);
        assert!(mems.auto_capture_enabled);
        assert_eq!(mems.max_memories, 50);
        assert_eq!(mems.count, 2);
        // tech_stack sorts before learning_goals
        assert_eq!(mems.items[0].category, "tech_stack");
        assert_eq!(mems.items[0].concept_slug.as_deref(), Some("sap-cap"));
        assert_eq!(mems.items[1].category, "learning_goals");

        let filtered = store
            .get_my_memories("u1", Some("tech_stack"))
            .await
            .unwrap();
        assert_eq!(filtered.count, 1);
    }

    #[tokio::test]
    async fn public_search_kg_homepage_and_resources_queries() {
        let store = InMemoryMcpStore::new();

        // Seed tutorials & concepts for KG + search + resources
        store.add_tutorial(SeedTutorial {
            id: "t1".into(),
            legacy_id: 1,
            slug: "btp-setup".into(),
            title: "Set Up SAP BTP".into(),
            description: Some("Configure subaccount".into()),
            primary_tag: Some("sap-btp".into()),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t2".into(),
            legacy_id: 2,
            slug: "cap-service".into(),
            title: "Build CAP Service".into(),
            description: Some("Create CDS models".into()),
            primary_tag: Some("cap".into()),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "t3".into(),
            legacy_id: 3,
            slug: "cap-secret".into(),
            title: "Pre-release CAP".into(),
            visibility: Some("ROLE_GATED".into()),
            ..Default::default()
        });
        store.add_step(SeedStep {
            tutorial_id: "t2".into(),
            legacy_id: 21,
            step_order: 1,
            title: "Init CDS".into(),
            ..Default::default()
        });

        store.add_mission(SeedMission {
            id: "m1".into(),
            legacy_id: 50,
            slug: "cap-mission".into(),
            title: "CAP Mission".into(),
            description: Some("End-to-end CAP".into()),
            published: true,
            source_kg_community_fingerprint: Some("fp-abc".into()),
            tutorial_items: vec![("t1".into(), 1), ("t2".into(), 2), ("t3".into(), 3)],
            ..Default::default()
        });

        store.add_concept(SeedConcept {
            id: "c1".into(),
            slug: "btp-subaccount".into(),
            name: "BTP Subaccount".into(),
            ..Default::default()
        });
        store.add_concept(SeedConcept {
            id: "c2".into(),
            slug: "cds-modeling".into(),
            name: "CDS Modeling".into(),
            alias_search_blob: Some("Core Data Services".into()),
            ..Default::default()
        });
        store.add_tutorial_concept_link(SeedTutorialConceptLink {
            tutorial_id: "t1".into(),
            concept_id: Some("c1".into()),
            confidence: 0.95,
            ..Default::default()
        });
        store.add_tutorial_concept_link(SeedTutorialConceptLink {
            tutorial_id: "t2".into(),
            concept_id: Some("c2".into()),
            confidence: 0.90,
            ..Default::default()
        });
        store.add_tutorial_concept_link(SeedTutorialConceptLink {
            tutorial_id: "t2".into(),
            concept_id: Some("c1".into()),
            confidence: 0.80,
            ..Default::default()
        });
        // cds-modeling requires btp-subaccount
        store.add_concept_edge(SeedConceptEdge {
            source_concept_id: "c2".into(),
            target_concept_id: "c1".into(),
            predicate: "requires".into(),
            confidence: 0.9,
            ..Default::default()
        });
        store.add_community(SeedCommunity {
            fingerprint: "fp-abc".into(),
            label: Some("CAP Foundations".into()),
            member_tutorial_slugs: vec!["btp-setup".into(), "cap-service".into()],
        });

        // Search & mission visibility
        let hits = store
            .search_tutorials(Some("CAP"), &[], None, 10, false)
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].slug, "cap-service");

        let mission_anon = store
            .get_mission("cap-mission", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mission_anon.tutorials.len(), 2); // t3 ROLE_GATED omitted
        let mission_pre = store
            .get_mission("cap-mission", true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mission_pre.tutorials.len(), 3);

        // Channels (excludes BROKEN unless overridden)
        store.add_channel(SeedChannel {
            name: "SAP Developers YouTube".into(),
            url: "https://youtube.com/@sapdevs".into(),
            purpose: "Official videos".into(),
            category: "Video".into(),
            platform: "YouTube".into(),
            is_sap_owned: true,
            tags: vec!["cap".into(), "hana".into()],
            slug: "sap-devs-yt".into(),
            link_status: Some("BROKEN".into()),
            link_status_override: Some("OK".into()),
            ..Default::default()
        });
        store.add_channel(SeedChannel {
            name: "Dead Blog".into(),
            url: "https://dead.example".into(),
            category: "Blog".into(),
            platform: "Blog".into(),
            slug: "dead-blog".into(),
            link_status: Some("BROKEN".into()),
            ..Default::default()
        });
        let ch = store
            .search_channels(Some("cap"), None, Some("YouTube"), Some("sap"), 10)
            .await
            .unwrap();
        assert_eq!(ch.len(), 1);
        assert_eq!(ch[0].slug, "sap-devs-yt");

        // TechEd search
        store.add_teched_session(SeedTechEdSession {
            slug: "ad100".into(),
            title: "CAP Deep Dive".into(),
            abstract_text: Some("Learn about HANA Cloud vectors".into()),
            venue: "BERLIN".into(),
            track_slug: Some("app-dev".into()),
            track_name: Some("Application Development".into()),
            speakers: vec!["Zoe".into(), "Ada".into()],
            ..Default::default()
        });
        let te = store
            .search_teched(Some("vectors"), Some("berlin"), Some("Development"), 10)
            .await
            .unwrap();
        assert_eq!(te.len(), 1);
        assert_eq!(te[0].speakers, vec!["Ada", "Zoe"]);
        assert!(
            store
                .search_teched(None, Some("MARS"), None, 10)
                .await
                .unwrap()
                .is_empty()
        );

        // Naming Center lookup
        store.add_sap_term(SeedSapTerm {
            request_id: Some("16248".into()),
            slug: Some("sap-cap".into()),
            canonical_name: Some("SAP Cloud Application Programming Model".into()),
            approved_abbreviation: Some("CAP".into()),
            formerly_known_as: vec!["SAP Application Programming Model".into()],
            mapped_terms: vec![("SAP CAP".into(), "INCORRECT_TERM".into())],
            ..Default::default()
        });
        let terms = store.lookup_sap_term("SAP CAP", 10).await.unwrap();
        assert_eq!(terms.len(), 1);
        assert_eq!(terms[0].match_reason, "MAPPED_INCORRECT_TERM:SAP CAP");
        assert_eq!(terms[0].score, 95);

        // KG queries
        let shared = store
            .kg_shared_concepts("btp-setup", "cap-service")
            .await
            .unwrap();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].concept_slug, "btp-subaccount");

        let nb = store
            .kg_neighborhood("cap-service", 10, false)
            .await
            .unwrap();
        assert_eq!(nb.prerequisites.len(), 1);
        assert_eq!(nb.prerequisites[0].slug, "btp-setup");
        assert_eq!(nb.teaches.len(), 2);

        let search_kg = store
            .kg_search_concepts("Core Data Services", 10, 10, false)
            .await
            .unwrap();
        assert_eq!(search_kg.concepts.len(), 1);
        assert_eq!(search_kg.concepts[0].slug, "cds-modeling");
        assert_eq!(search_kg.tutorials[0].slug, "cap-service");

        let comm = store.kg_community("fp-abc").await.unwrap();
        assert_eq!(comm.size, 2);
        assert_eq!(comm.label.as_deref(), Some("CAP Foundations"));
        assert_eq!(
            comm.promoted_to_mission_slug.as_deref(),
            Some("cap-mission")
        );

        let lp = store
            .kg_learning_path("cap-service", "tutorial", None, false)
            .await
            .unwrap();
        assert_eq!(lp.goal_type, "tutorial");
        assert_eq!(lp.total_steps, 2);
        assert_eq!(lp.steps[0].tutorial_slug, "btp-setup");
        assert_eq!(lp.steps[1].tutorial_slug, "cap-service");
        assert_eq!(lp.steps[0].satisfies_prereq_for, vec!["cds-modeling"]);

        // Persona recommendations (honors personaHidden in fallback too)
        store.set_learning_preferences("u-dev", Some("developer".into()), Some("cloud".into()));
        store.add_for_you_candidate(ForYouCandidateRow {
            kind: "tutorial".into(),
            target_slug: Some("hidden-for-dev".into()),
            title: Some("Hidden".into()),
            persona_hidden: vec!["role:developer".into()],
            sort_order: Some(1),
            active: true,
            ..Default::default()
        });
        store.add_for_you_candidate(ForYouCandidateRow {
            kind: "tutorial".into(),
            target_slug: Some("cap-service".into()),
            title: Some("CAP".into()),
            persona_tags: vec!["role:developer".into()],
            persona_weight: 10,
            sort_order: Some(5),
            active: true,
            ..Default::default()
        });
        let recs = store
            .get_my_recommended_tutorials("u-dev", 5)
            .await
            .unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].slug.as_deref(), Some("cap-service"));

        // Resources
        let res_list = store
            .list_resource_slugs("tutorial", false, 100)
            .await
            .unwrap();
        assert_eq!(res_list.len(), 2);
        let tut_res = store
            .read_tutorial_resource("cap-service", false)
            .await
            .unwrap();
        assert_eq!(tut_res.total_steps, 1);
        let hidden_res = store
            .read_tutorial_resource("cap-secret", false)
            .await
            .unwrap();
        assert_eq!(hidden_res.total_steps, 0);
        let concept_by_slug = store.read_concept_resource("cds-modeling").await.unwrap();
        assert_eq!(concept_by_slug.id, "c2");
        assert_eq!(concept_by_slug.name.as_deref(), Some("CDS Modeling"));
    }

    // -----------------------------------------------------------------------
    // WriteForwarder wiremock tests (exact OData V4 payloads + error mapping)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn http_write_forwarder_sends_exact_payloads_for_legacy_and_managed_actors() {
        let server = MockServer::start().await;

        // 1. completeStepFor (LegacySapId)
        Mock::given(method("POST"))
            .and(path("/api/completeStepFor"))
            .and(header("authorization", "Bearer cc-token"))
            .and(body_json(json!({
                "actingSapId": "I809764",
                "slug": "cap-node-start",
                "stepNumber": 3
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "completedSteps": [1, 2, 3],
                "points": 15
            })))
            .expect(1)
            .mount(&server)
            .await;

        // 2. resetTutorialProgressFor (ManagedPrincipal)
        Mock::given(method("POST"))
            .and(path("/api/resetTutorialProgressFor"))
            .and(body_json(json!({
                "actingOwnerId": "owner-uuid-42",
                "actorToken": "user-jwt-abc",
                "slug": "cap-node-start"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "newAttemptNumber": 2,
                "supersededRecordCount": 4
            })))
            .expect(1)
            .mount(&server)
            .await;

        // 3. manageDeveloperMemoryFor — MUST explicitly send `null` for None fields!
        Mock::given(method("POST"))
            .and(path("/api/manageDeveloperMemoryFor"))
            .and(body_json(json!({
                "actingSapId": "I809764",
                "action": "clear_all",
                "category": null,
                "content": null,
                "memoryId": null
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "ok",
                "action": "clear_all",
                "deletedCount": 3
            })))
            .expect(1)
            .mount(&server)
            .await;

        // 4. optimizeSapPromptFor (ManagedPrincipal + arrays + defaults)
        Mock::given(method("POST"))
            .and(path("/api/optimizeSapPromptFor"))
            .and(body_json(json!({
                "actingOwnerId": "owner-uuid-42",
                "actorToken": "user-jwt-abc",
                "prompt": "Build a CAP service on BTP",
                "targetRuntime": "coding-agent",
                "domains": ["finance"],
                "pillars": null,
                "guardrails": ["clean-core-tier1"],
                "includeDeveloperMemory": true,
                "jouleWizardJson": null
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "synthesisMode": "ai",
                "targetRuntime": "coding-agent"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let fwd = HttpWriteForwarder::new(server.uri(), Some("cc-token".into())).unwrap();

        let r1 = fwd
            .complete_step(CompleteStepForward {
                actor: ForwardActor::LegacySapId("I809764".into()),
                slug: "cap-node-start".into(),
                step_number: 3,
            })
            .await
            .unwrap();
        assert_eq!(r1["points"], 15);

        let r2 = fwd
            .reset_tutorial_progress(ResetProgressForward {
                actor: ForwardActor::ManagedPrincipal {
                    acting_owner_id: "owner-uuid-42".into(),
                    actor_token: "user-jwt-abc".into(),
                },
                slug: "cap-node-start".into(),
            })
            .await
            .unwrap();
        assert_eq!(r2["newAttemptNumber"], 2);

        let r3 = fwd
            .manage_my_memories(ManageMemoryForward {
                actor: ForwardActor::LegacySapId("I809764".into()),
                action: "clear_all".into(),
                category: None,
                content: None,
                memory_id: None,
            })
            .await
            .unwrap();
        assert_eq!(r3["deletedCount"], 3);

        let r4 = fwd
            .optimize_sap_prompt(OptimizePromptForward {
                actor: ForwardActor::ManagedPrincipal {
                    acting_owner_id: "owner-uuid-42".into(),
                    actor_token: "user-jwt-abc".into(),
                },
                prompt: "Build a CAP service on BTP".into(),
                target_runtime: None,
                domains: vec!["finance".into()],
                pillars: vec![],
                guardrails: vec!["clean-core-tier1".into()],
                include_developer_memory: Some(true),
                joule_wizard_json: None,
            })
            .await
            .unwrap();
        assert_eq!(r4["synthesisMode"], "ai");
    }

    #[tokio::test]
    async fn write_forwarder_passes_odata_400_404_and_degrades_html_500_and_transport_to_503() {
        let server = MockServer::start().await;

        // OData JSON 400 -> UpstreamError { status: 400 }
        Mock::given(method("POST"))
            .and(path("/api/manageDeveloperMemoryFor"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": { "code": "400", "message": "Content violates secret guardrail" }
            })))
            .mount(&server)
            .await;

        // OData JSON 404 -> UpstreamError { status: 404 }
        Mock::given(method("POST"))
            .and(path("/api/completeStepFor"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": { "code": "404", "message": "Tutorial not found" }
            })))
            .mount(&server)
            .await;

        // Raw HTML CF-router 404 -> UpstreamUnavailable (503)
        Mock::given(method("POST"))
            .and(path("/api/resetTutorialProgressFor"))
            .respond_with(
                ResponseTemplate::new(404)
                    .insert_header("content-type", "text/html")
                    .set_body_string("<html>404 Not Found: Requested route does not exist.</html>"),
            )
            .mount(&server)
            .await;

        // 500 -> UpstreamUnavailable (503)
        Mock::given(method("POST"))
            .and(path("/api/optimizeSapPromptFor"))
            .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
            .mount(&server)
            .await;

        // Also verify trailing `/api` in base_url doesn't produce `/api/api/...`
        let fwd = HttpWriteForwarder::new(format!("{}/api", server.uri()), None).unwrap();

        let err_400 = fwd
            .manage_my_memories(ManageMemoryForward {
                actor: ForwardActor::LegacySapId("I1".into()),
                action: "create".into(),
                category: Some("tech_stack".into()),
                content: Some("bad".into()),
                memory_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err_400,
            McpDbError::UpstreamError { status: 400, .. }
        ));

        let err_404 = fwd
            .complete_step(CompleteStepForward {
                actor: ForwardActor::LegacySapId("I1".into()),
                slug: "missing".into(),
                step_number: 1,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err_404,
            McpDbError::UpstreamError { status: 404, .. }
        ));

        let err_html_404 = fwd
            .reset_tutorial_progress(ResetProgressForward {
                actor: ForwardActor::LegacySapId("I1".into()),
                slug: "cap".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err_html_404, McpDbError::UpstreamUnavailable(_)));

        let err_500 = fwd
            .optimize_sap_prompt(OptimizePromptForward {
                actor: ForwardActor::LegacySapId("I1".into()),
                prompt: "test".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err_500, McpDbError::UpstreamUnavailable(_)));

        // Transport failure (unreachable port) -> UpstreamUnavailable (503)
        let dead_fwd = HttpWriteForwarder::new("http://127.0.0.1:1", None).unwrap();
        let err_conn = dead_fwd
            .complete_step(CompleteStepForward {
                actor: ForwardActor::LegacySapId("I1".into()),
                slug: "cap".into(),
                step_number: 1,
            })
            .await
            .unwrap_err();
        assert!(matches!(err_conn, McpDbError::UpstreamUnavailable(_)));
    }

    #[tokio::test]
    async fn destination_write_forwarder_resolves_destination_and_handles_missing() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/completeStepFor"))
            .and(body_json(json!({
                "actingSapId": "I999999",
                "slug": "hana-cloud",
                "stepNumber": 1
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "completedSteps": [1],
                "points": 5
            })))
            .expect(1)
            .mount(&server)
            .await;

        let dest_client = DestinationClient::from_mta_only(vec![MtaDestination {
            name: "tutorials-main-srv-api".into(),
            url: server.uri(),
            forward_auth_token: false,
            strict_ssl: true,
            timeout: None,
            extra: HashMap::new(),
        }]);

        let fwd =
            DestinationWriteForwarder::new(dest_client.clone(), "tutorials-main-srv-api").unwrap();
        let res = fwd
            .complete_step(CompleteStepForward {
                actor: ForwardActor::LegacySapId("I999999".into()),
                slug: "hana-cloud".into(),
                step_number: 1,
            })
            .await
            .unwrap();
        assert_eq!(res["points"], 5);

        // Missing destination degrades cleanly to UpstreamUnavailable (503)
        let missing_fwd = DestinationWriteForwarder::new(dest_client, "does-not-exist").unwrap();
        let err = missing_fwd
            .complete_step(CompleteStepForward {
                actor: ForwardActor::LegacySapId("I999999".into()),
                slug: "hana-cloud".into(),
                step_number: 1,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, McpDbError::UpstreamUnavailable(_)));
    }

    #[tokio::test]
    async fn events_missions_learning_path_cycles_and_personalization() {
        let store = InMemoryMcpStore::new();
        let future = (Utc::now() + Duration::days(10)).to_rfc3339();
        let future_end = (Utc::now() + Duration::days(12)).to_rfc3339();
        let past_start = (Utc::now() - Duration::days(20)).to_rfc3339();
        let past_end = (Utc::now() - Duration::days(18)).to_rfc3339();

        // User events (upcoming / past / registered)
        store.add_event(SeedEvent {
            id: "ev-up".into(),
            legacy_id: Some(701),
            name: "Devtoberfest 2026".into(),
            event_type: Some("DEVTOBERFEST".into()),
            start_date: Some(future.clone()),
            end_date: Some(future_end.clone()),
        });
        store.add_event(SeedEvent {
            id: "ev-past".into(),
            legacy_id: Some(700),
            name: "Past CodeJam".into(),
            event_type: Some("CODEJAM".into()),
            start_date: Some(past_start),
            end_date: Some(past_end),
        });
        store.register_event("u1", "ev-up");

        let upcoming = store.get_my_events("u1", "upcoming", 10).await.unwrap();
        assert_eq!(upcoming.len(), 1);
        assert_eq!(upcoming[0].slug.as_deref(), Some("701"));
        assert!(upcoming[0].registered);

        let past = store.get_my_events("u1", "past", 10).await.unwrap();
        assert_eq!(past.len(), 1);
        assert!(!past[0].registered);

        let registered = store.get_my_events("u1", "registered", 10).await.unwrap();
        assert_eq!(registered.len(), 1);
        assert_eq!(registered[0].name, "Devtoberfest 2026");

        // Community events search
        let future_day = (Utc::now() + Duration::days(5))
            .format("%Y-%m-%d")
            .to_string();
        let past_day = (Utc::now() - Duration::days(5))
            .format("%Y-%m-%d")
            .to_string();
        store.add_community_event(SeedCommunityEvent {
            slug: "ce-cap-emea".into(),
            title: "CAP CodeJam Berlin".into(),
            event_type: "codejam".into(),
            description: "Hands-on CAP".into(),
            location: "Berlin".into(),
            region: "EMEA".into(),
            virtual_or_in_person: "in-person".into(),
            start_date: Some(future_day.clone()),
            end_date: Some(future_day),
            url: Some("https://community.sap.com/ce-cap-emea".into()),
        });
        store.add_community_event(SeedCommunityEvent {
            slug: "ce-old".into(),
            title: "Old CAP Event".into(),
            event_type: "codejam".into(),
            description: "Past".into(),
            location: "Virtual".into(),
            region: "UNKNOWN".into(),
            virtual_or_in_person: "virtual".into(),
            start_date: Some(past_day.clone()),
            end_date: Some(past_day),
            url: None,
        });

        let ev_up = store
            .search_events(Some("CAP"), Some("codejam"), Some("EMEA"), true, 10)
            .await
            .unwrap();
        assert_eq!(ev_up.len(), 1);
        assert_eq!(ev_up[0].slug, "ce-cap-emea");
        assert!(!ev_up[0].is_virtual);

        let ev_all_virt = store
            .search_events(None, None, Some("VIRTUAL"), false, 10)
            .await
            .unwrap();
        assert_eq!(ev_all_virt.len(), 1);
        assert!(ev_all_virt[0].is_virtual);

        // Learning path: cycle breaking + personalization + next-best
        store.add_tutorial(SeedTutorial {
            id: "ta".into(),
            legacy_id: 1,
            slug: "tut-a".into(),
            title: "A".into(),
            ..Default::default()
        });
        store.add_tutorial(SeedTutorial {
            id: "tb".into(),
            legacy_id: 2,
            slug: "tut-b".into(),
            title: "B".into(),
            ..Default::default()
        });
        store.add_concept(SeedConcept {
            id: "ca".into(),
            slug: "concept-a".into(),
            name: "Concept A".into(),
            ..Default::default()
        });
        store.add_concept(SeedConcept {
            id: "cb".into(),
            slug: "concept-b".into(),
            name: "Concept B".into(),
            ..Default::default()
        });
        store.add_tutorial_concept_link(SeedTutorialConceptLink {
            tutorial_id: "ta".into(),
            concept_id: Some("ca".into()),
            ..Default::default()
        });
        store.add_tutorial_concept_link(SeedTutorialConceptLink {
            tutorial_id: "tb".into(),
            concept_id: Some("cb".into()),
            ..Default::default()
        });
        // Cycle: cb requires ca (0.9), ca requires cb (0.2 -> weaker edge broken)
        store.add_concept_edge(SeedConceptEdge {
            source_concept_id: "cb".into(),
            target_concept_id: "ca".into(),
            predicate: "requires".into(),
            confidence: 0.9,
            ..Default::default()
        });
        store.add_concept_edge(SeedConceptEdge {
            source_concept_id: "ca".into(),
            target_concept_id: "cb".into(),
            predicate: "requires".into(),
            confidence: 0.2,
            ..Default::default()
        });

        let lp_cycle = store
            .kg_learning_path("tut-b", "tutorial", None, false)
            .await
            .unwrap();
        assert_eq!(lp_cycle.cycles_broken, 1);
        assert_eq!(lp_cycle.total_steps, 2);
        assert_eq!(lp_cycle.steps[0].tutorial_slug, "tut-a");
        assert_eq!(lp_cycle.steps[1].tutorial_slug, "tut-b");

        // Personalization: user already completed tut-a -> only tut-b remains!
        store.add_task_record(SeedTaskRecord {
            user_id: "u1".into(),
            task_legacy_id: 1,
            task_type: "TUTORIAL".into(),
            status: "COMPLETED".into(),
            ..Default::default()
        });
        let lp_pers = store
            .kg_learning_path("tut-b", "tutorial", Some("u1"), false)
            .await
            .unwrap();
        assert!(lp_pers.personalized);
        assert_eq!(lp_pers.total_steps, 1);
        assert_eq!(lp_pers.steps[0].tutorial_slug, "tut-b");

        let next_best = store
            .kg_learning_path("", "next-best", Some("u1"), false)
            .await
            .unwrap();
        assert_eq!(next_best.total_steps, 1);
        assert_eq!(next_best.steps[0].tutorial_slug, "tut-b");
    }
}

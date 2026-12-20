//! SAP HANA store, SAP-default author policy, CredStore HMAC-SHA-256 principal keyring,
//! and in-memory test store for `tutorials-sage-rs` (pure-Rust replacement for `srv-sage`).

pub mod error;
pub mod hana;
pub mod memory;
pub mod models;
pub mod policy;
pub mod s3;
pub mod store;

pub use error::SageDbError;
pub use hana::HanaSageStore;
pub use memory::{InMemorySageStore, SeedAuthorUser, SeedTutorial};
pub use models::{
    MyOwnedTutorialRow, PublishMonitorLogEntry, PublishMonitorQuery, PublishMonitorRunDetail,
    PublishMonitorRunDto, PublishMonitorRunsResponse, ReviewTutorialResult, SageReleaseAsset,
    SageReleaseChange, SageVersionResponse, SaveRulesVrResponse, SnoozeTutorialResult, TagRow,
};
pub use policy::{
    MAX_KEYRING_KEYS, MIN_KEYRING_KEY_BYTES, PRINCIPAL_FINGERPRINT_DOMAIN, PrincipalKeyring,
    ResolvedAuthor, SAP_DEFAULT_ORIGIN, TUTORIAL_AUTHOR_SCOPE, check_sap_default_author,
    is_valid_sap_id,
};
pub use s3::S3ObjectStore;
pub use store::{
    ACTIVE_POLL_INTERVAL_MS, DEFAULT_LIST_LIMIT, DEFAULT_MAX_CHANGES_SINCE,
    DEFAULT_SAGE_WEB_DOWNLOAD_URL, IDLE_POLL_INTERVAL_MS, MAX_DETAIL_LOGS, MAX_LIST_LIMIT,
    RawPublishRunRow, STALE_HEARTBEAT_SECS, SageReleaseRecord, SageStore, StagedRowEntry,
    build_staged_row_entries, compare_semver, compute_min_required_sage_version,
    decode_staged_rows_to_snapshot, default_preview_url, evaluate_sage_version,
    render_safe_markdown, select_effective_latest_release, shape_publish_monitor_response,
    try_normalize_sage_version,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use chrono::{Duration, Utc};
    use hmac::{Hmac, KeyInit, Mac};
    use sap_btp_xssec::{AuthProvider, AuthenticatedPrincipal};
    use serde_json::json;
    use sha2::Sha256;
    use std::cmp::Ordering;
    use tutorials_naming::{NamingEntry, NamingRule};
    use tutorials_rules_vr::{STORED_SENTINEL, StoredRulesSnapshot, sanitize_and_prepare_stage};

    fn make_principal(
        provider: AuthProvider,
        origin: Option<&str>,
        user_name: Option<&str>,
        subject: &str,
        scopes: Vec<&str>,
        xsappname: Option<&str>,
    ) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            provider,
            subject: subject.to_owned(),
            user_uuid: None,
            user_name: user_name.map(ToOwned::to_owned),
            email: Some("author@sap.com".to_owned()),
            given_name: Some("Thomas".to_owned()),
            family_name: Some("Jung".to_owned()),
            origin: origin.map(ToOwned::to_owned),
            zone_uuid: Some("zone-123".to_owned()),
            client_id: Some("sb-tutorials!t1".to_owned()),
            issuer: "https://sub.authentication.eu10.hana.ondemand.com/oauth/token".to_owned(),
            scopes: scopes.into_iter().map(ToOwned::to_owned).collect(),
            xsappname: xsappname.map(ToOwned::to_owned),
        }
    }

    // -----------------------------------------------------------------------
    // policy.rs tests
    // -----------------------------------------------------------------------

    #[test]
    fn sap_id_validation_matches_canonical_regex() {
        for valid in ["I809764", "D012345", "C5001234", "P12345", "S123456789012"] {
            assert!(is_valid_sap_id(valid), "expected {valid} to be valid");
        }
        for invalid in [
            "",
            "i809764",
            "I1234",          // too short (4 digits)
            "I1234567890123", // too long (13 digits)
            "X809764",        // disallowed prefix
            " I809764",
            "I809764 ",
            "user@sap.com",
        ] {
            assert!(!is_valid_sap_id(invalid), "expected {invalid} to fail");
        }
    }

    #[test]
    fn check_sap_default_author_accepts_valid_xsuaa_and_rejects_violations() {
        // 1. Valid XSUAA sap.default + local scope + SAP ID in user_name
        let ok_p = make_principal(
            AuthProvider::Xsuaa,
            Some("sap.default"),
            Some("I809764"),
            "uuid-sub-1",
            vec!["openid", "tutorials!t1.Tutorial.Author"],
            Some("tutorials!t1"),
        );
        assert_eq!(check_sap_default_author(&ok_p).unwrap(), "I809764");

        // 1b. Canonical BTP XSUAA sap.default token: sub is UUID, user_name is email, user_uuid is SAP ID
        let mut ok_user_uuid = make_principal(
            AuthProvider::Xsuaa,
            Some("sap.default"),
            Some("thomas.jung@sap.com"),
            "3c9f1a2b-4d5e-4f6a-8b9c-0d1e2f3a4b5c",
            vec!["openid", "tutorials-prod!t676072.Tutorial.Author"],
            Some("tutorials-prod!t676072"),
        );
        ok_user_uuid.user_uuid = Some("I809764".to_owned());
        assert_eq!(check_sap_default_author(&ok_user_uuid).unwrap(), "I809764");

        // 2. Valid direct scope + SAP ID in subject (when user_name is email)
        let ok_subject = make_principal(
            AuthProvider::Ias,
            Some("sap.default"),
            Some("thomas.jung@sap.com"),
            "I809764",
            vec!["Tutorial.Author"],
            None,
        );
        assert_eq!(check_sap_default_author(&ok_subject).unwrap(), "I809764");

        // 3. Missing Tutorial.Author role -> 403
        let no_role = make_principal(
            AuthProvider::Xsuaa,
            Some("sap.default"),
            Some("I809764"),
            "I809764",
            vec!["openid", "tutorials!t1.Viewer"],
            Some("tutorials!t1"),
        );
        let err = check_sap_default_author(&no_role).unwrap_err();
        assert_eq!(err.http_status_code(), 403);

        // 4. Non-sap.default origin -> 403
        let bad_origin = make_principal(
            AuthProvider::Xsuaa,
            Some("sap.custom"),
            Some("I809764"),
            "I809764",
            vec!["tutorials!t1.Tutorial.Author"],
            Some("tutorials!t1"),
        );
        assert_eq!(
            check_sap_default_author(&bad_origin)
                .unwrap_err()
                .http_status_code(),
            403
        );

        let missing_origin = make_principal(
            AuthProvider::Ias,
            None,
            Some("I809764"),
            "I809764",
            vec!["Tutorial.Author"],
            None,
        );
        assert_eq!(
            check_sap_default_author(&missing_origin)
                .unwrap_err()
                .http_status_code(),
            403
        );

        // 5. Invalid SAP ID in both user_name and subject -> 403
        let bad_sap_id = make_principal(
            AuthProvider::Xsuaa,
            Some("sap.default"),
            Some("external.user@example.com"),
            "00000000-0000-4000-8000-000000000001",
            vec!["tutorials!t1.Tutorial.Author"],
            Some("tutorials!t1"),
        );
        assert_eq!(
            check_sap_default_author(&bad_sap_id)
                .unwrap_err()
                .http_status_code(),
            403
        );
    }

    #[test]
    fn principal_keyring_parses_validates_and_computes_deterministic_hmac_across_rotation() {
        let key_v1 = [0x11u8; 32];
        let key_v2 = [0x22u8; 48];
        let b64_v1 = BASE64_STANDARD.encode(key_v1);
        let b64_v2 = BASE64_STANDARD.encode(key_v2);

        let ring_json = json!({
            "active": "k2",
            "keys": {
                "k1": b64_v1,
                "k2": b64_v2,
            }
        })
        .to_string();

        let ring = PrincipalKeyring::from_json(&ring_json).unwrap();
        assert_eq!(ring.active_key_id(), "k2");
        assert_eq!(ring.len(), 2);

        let iss = "https://auth.example.com/oauth/token";
        let zid = "zone-abc";
        let orig = "sap.default";
        let pid = "I809764";

        // Verify exact byte-for-byte parity with JS HMAC-SHA-256 over
        // "granite-principal-v1\0" + JSON.stringify([iss, zid, orig, pid])
        let mut expected_mac = Hmac::<Sha256>::new_from_slice(&key_v2).unwrap();
        expected_mac.update(b"granite-principal-v1\0");
        expected_mac.update(
            br#"["https://auth.example.com/oauth/token","zone-abc","sap.default","I809764"]"#,
        );
        let expected_bytes = expected_mac.finalize().into_bytes();
        let expected_hex: String = expected_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let active_fp = ring.fingerprint(iss, zid, orig, pid).unwrap();
        assert_eq!(active_fp, expected_hex);
        assert_eq!(active_fp.len(), 64);

        let all_fps = ring.all_fingerprints(iss, zid, orig, pid);
        assert_eq!(all_fps.len(), 2);
        assert_eq!(all_fps[0], active_fp);
        assert_ne!(all_fps[0], all_fps[1]);

        // Reject <32-byte key
        let short_json = json!({
            "active": "k1",
            "keys": { "k1": BASE64_STANDARD.encode([0xAAu8; 31]) }
        })
        .to_string();
        assert_eq!(
            PrincipalKeyring::from_json(&short_json)
                .unwrap_err()
                .http_status_code(),
            400
        );

        // Reject >16 keys
        let mut too_many = serde_json::Map::new();
        for i in 0..17 {
            too_many.insert(
                format!("k{i}"),
                json!(BASE64_STANDARD.encode([i as u8; 32])),
            );
        }
        let many_json = json!({ "active": "k0", "keys": too_many }).to_string();
        assert_eq!(
            PrincipalKeyring::from_json(&many_json)
                .unwrap_err()
                .http_status_code(),
            400
        );

        // Reject missing active key in map
        let missing_active = json!({
            "active": "k99",
            "keys": { "k1": b64_v1 }
        })
        .to_string();
        assert!(PrincipalKeyring::from_json(&missing_active).is_err());

        // Reject non-canonical base64 (missing padding)
        let unpadded = b64_v1.trim_end_matches('=');
        let non_canonical = json!({
            "active": "k1",
            "keys": { "k1": unpadded }
        })
        .to_string();
        assert!(PrincipalKeyring::from_json(&non_canonical).is_err());
    }

    // -----------------------------------------------------------------------
    // InMemorySageStore tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn resolve_author_user_tiers_anonymization_and_erasure() {
        let store = InMemorySageStore::new();
        store
            .add_user(SeedAuthorUser {
                id: "u-1".into(),
                sap_id: Some("I809764".into()),
                email: Some("thomas@sap.com".into()),
                first_name: Some("Thomas".into()),
                last_name: Some("Jung".into()),
                ..Default::default()
            })
            .add_user(SeedAuthorUser {
                id: "u-anon".into(),
                sap_id: Some("D099999".into()),
                anonymized_at: Some("2026-01-01T00:00:00Z".into()),
                ..Default::default()
            })
            .add_user_identity("https://iss.example", "sub-1", "u-1")
            .add_erased_principal("deadbeef");

        // Tier 1 (issuer, subject)
        let resolved = store
            .resolve_author_user(
                "https://iss.example",
                "sub-1",
                "I809764",
                None,
                Some("fp-ok"),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved.db_user_id, "u-1");
        assert_eq!(resolved.display_name.as_deref(), Some("Thomas Jung"));
        assert_eq!(resolved.principal_fingerprint.as_deref(), Some("fp-ok"));

        // Tier 2 (sap_id fallback)
        let by_sap = store
            .resolve_author_user("https://other.example", "sub-x", "I809764", None, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_sap.db_user_id, "u-1");

        // Anonymized user is hidden
        assert!(
            store
                .resolve_author_user("https://other.example", "sub-y", "D099999", None, None)
                .await
                .unwrap()
                .is_none()
        );

        // Erased principal fails closed with 403
        let err = store
            .resolve_author_user(
                "https://iss.example",
                "sub-1",
                "I809764",
                None,
                Some("deadbeef"),
            )
            .await
            .unwrap_err();
        assert_eq!(err.http_status_code(), 403);
    }

    #[tokio::test]
    async fn owned_tutorials_slug_availability_review_and_snooze() {
        let store = InMemorySageStore::new();
        store
            .add_owned_tutorial(
                "u-1",
                MyOwnedTutorialRow {
                    id: "tut-1".into(),
                    slug: "Cap-Hello-World".into(),
                    title: "CAP Hello World".into(),
                    status: Some("ACTIVE".into()),
                    primary_tag: Some("software-product>sap-btp".into()),
                    repository_name: Some("Tutorials".into()),
                    reviewed_date: Some("2026-01-01T00:00:00Z".into()),
                    notification_date: Some("2026-06-01T00:00:00Z".into()),
                    notification_number: 2,
                    best_priority: 1,
                },
            )
            .add_owned_tutorial(
                "u-1",
                MyOwnedTutorialRow {
                    id: "tut-contrib".into(),
                    slug: "contributor-only".into(),
                    title: "Contributor Only".into(),
                    status: Some("ACTIVE".into()),
                    best_priority: 2, // excluded from MyOwnedTutorials (only 1, 3, 4)
                    ..Default::default()
                },
            )
            .add_tutorial(SeedTutorial {
                id: "tut-nometa".into(),
                slug: "no-meta-slug".into(),
                title: "No Meta".into(),
                has_meta: false,
                ..Default::default()
            })
            .add_ownership("u-1", "tut-nometa", 1)
            .add_tag(TagRow {
                id: "tag-1".into(),
                name: Some("software-product>sap-btp".into()),
                label: Some("SAP BTP".into()),
                title_path: Some("Software Product > SAP BTP".into()),
                semaphore_id: Some("12345".into()),
            });

        // Owned tutorials excludes priority 2 & missing-meta rows
        let owned = store.get_my_owned_tutorials("u-1").await.unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].slug, "cap-hello-world");
        assert_eq!(owned[0].notification_number, 2);

        // Tags
        assert_eq!(store.list_tags(Some(1), None).await.unwrap().len(), 1);
        assert!(
            store
                .list_tags(Some(5000), Some(100))
                .await
                .unwrap()
                .is_empty()
        );

        // Slug availability is case-insensitive
        assert!(!store.is_slug_available("CAP-HELLO-WORLD").await.unwrap());
        assert!(store.is_slug_available("brand-new-slug").await.unwrap());
        assert_eq!(
            store
                .is_slug_available("   ")
                .await
                .unwrap_err()
                .http_status_code(),
            400
        );

        // Review: 403 non-owner, 404 missing TutorialMeta, 200 owner resets notification_number
        assert_eq!(
            store
                .review_tutorial("u-other", "tut-1")
                .await
                .unwrap_err()
                .http_status_code(),
            403
        );
        assert_eq!(
            store
                .review_tutorial("u-1", "tut-nometa")
                .await
                .unwrap_err()
                .http_status_code(),
            404
        );
        let rev = store.review_tutorial("u-1", "tut-1").await.unwrap();
        assert_eq!(rev.notification_number, 0);
        let owned_after = store.get_my_owned_tutorials("u-1").await.unwrap();
        assert_eq!(owned_after[0].notification_number, 0);
        assert_eq!(owned_after[0].notification_date, None);

        // Snooze: 400 out-of-range, 403 non-owner, 404 missing TutorialMeta, 200 valid
        assert_eq!(
            store
                .snooze_tutorial("u-1", "tut-1", 0)
                .await
                .unwrap_err()
                .http_status_code(),
            400
        );
        assert_eq!(
            store
                .snooze_tutorial("u-1", "tut-1", 366)
                .await
                .unwrap_err()
                .http_status_code(),
            400
        );
        assert_eq!(
            store
                .snooze_tutorial("u-other", "tut-1", 14)
                .await
                .unwrap_err()
                .http_status_code(),
            403
        );
        assert_eq!(
            store
                .snooze_tutorial("u-1", "tut-nometa", 14)
                .await
                .unwrap_err()
                .http_status_code(),
            404
        );
        let snz = store.snooze_tutorial("u-1", "tut-1", 30).await.unwrap();
        assert_eq!(snz.notification_number, 0);
        assert!(!snz.notification_date.is_empty());
    }

    #[tokio::test]
    async fn rules_vr_save_hydrate_roundtrip_409_mismatch_and_403_non_owner() {
        let store = InMemorySageStore::new();
        store.add_owned_tutorial(
            "u-owner",
            MyOwnedTutorialRow {
                id: "t-1".into(),
                slug: "my-quiz-tut".into(),
                title: "My Quiz".into(),
                status: Some("ACTIVE".into()),
                best_priority: 1,
                ..Default::default()
            },
        );

        let cleartext = r#"[VALIDATE_1]
###Rule
single-choice
###Question
Which runtime hosts CAP Node.js?
###Match
[ ] ABAP
[x] Cloud Foundry
[VALIDATE_1]

[VALIDATE_2]
###Rule
exact-match
###Grading
ai-judged
###Question
Define CDS aspects.
###Match
Reusable field templates.
[VALIDATE_2]
"#;

        // 404 unknown slug
        assert_eq!(
            store
                .save_rules_vr_answers("u-owner", "unknown-slug", cleartext)
                .await
                .unwrap_err()
                .http_status_code(),
            404
        );

        // 403 non-owner
        assert_eq!(
            store
                .save_rules_vr_answers("u-intruder", "my-quiz-tut", cleartext)
                .await
                .unwrap_err()
                .http_status_code(),
            403
        );
        assert_eq!(
            store
                .hydrate_rules_vr("u-intruder", "my-quiz-tut", None)
                .await
                .unwrap_err()
                .http_status_code(),
            403
        );

        // 200 save -> sanitizes cleartext and stages rows
        let saved = store
            .save_rules_vr_answers("u-owner", "my-quiz-tut", cleartext)
            .await
            .unwrap();
        assert!(saved.had_cleartext_answers);
        assert_eq!(saved.saved_validation_rules, 2);
        assert_eq!(saved.saved_ai_specs, 1);
        assert!(saved.sanitized_content.contains(STORED_SENTINEL));
        assert!(!saved.sanitized_content.contains("[x]"));
        assert!(
            !saved
                .sanitized_content
                .contains("Reusable field templates.")
        );

        // 200 hydrate restores cleartext verbatim
        let hydrated = store
            .hydrate_rules_vr("u-owner", "my-quiz-tut", Some(&saved.sanitized_content))
            .await
            .unwrap();
        assert_eq!(hydrated.found_rules, 2);
        assert_eq!(hydrated.hydrated_content, cleartext);

        // 409 fingerprint mismatch when wording changes while @stored-in-ims remains
        let tampered = saved
            .sanitized_content
            .replace("Which runtime hosts CAP Node.js?", "Edited wording?");
        let err_save = store
            .save_rules_vr_answers("u-owner", "my-quiz-tut", &tampered)
            .await
            .unwrap_err();
        assert_eq!(err_save.http_status_code(), 409);

        let err_hyd = store
            .hydrate_rules_vr("u-owner", "my-quiz-tut", Some(&tampered))
            .await
            .unwrap_err();
        assert_eq!(err_hyd.http_status_code(), 409);

        // Verify HANA JSON staging codec round-trip
        let stage_res =
            sanitize_and_prepare_stage(cleartext, &StoredRulesSnapshot::default(), None).unwrap();
        let rows = build_staged_row_entries(&stage_res);
        let pairs: Vec<(String, String)> = rows
            .into_iter()
            .map(|r| (r.artifact_kind.as_str().to_owned(), r.payload_json))
            .collect();
        let decoded = decode_staged_rows_to_snapshot(&pairs);
        assert_eq!(decoded.validations.len(), 2);
        assert!(decoded.validations[0].options[1].is_correct);
        assert_eq!(
            decoded.validations[1].match_text.as_deref(),
            Some("Reusable field templates.")
        );
    }

    #[tokio::test]
    async fn publish_monitor_filtering_kpis_and_detail_logs() {
        let store = InMemorySageStore::new();
        let now = Utc::now();
        let recent = (now - Duration::minutes(10)).to_rfc3339();
        let old = (now - Duration::hours(48)).to_rfc3339();

        store
            .add_user(SeedAuthorUser {
                id: "u-1".into(),
                sap_id: Some("I809764".into()),
                email: Some("thomas.jung@sap.com".into()),
                github_login: Some("jung-thomas".into()),
                ..Default::default()
            })
            .add_owned_tutorial(
                "u-1",
                MyOwnedTutorialRow {
                    id: "t-1".into(),
                    slug: "cap-intro".into(),
                    title: "CAP Intro".into(),
                    status: Some("ACTIVE".into()),
                    best_priority: 1,
                    ..Default::default()
                },
            )
            .add_publish_run(RawPublishRunRow {
                id: "run-1".into(),
                github_run_id: Some("90001".into()),
                channel: "qa".into(),
                status: "RUNNING".into(),
                phase: Some("hugo_build".into()),
                progress_pct: 60,
                trigger_source: Some("author-ui:I809764".into()),
                slugs: vec!["cap-intro".into()],
                actor: Some("jung-thomas".into()),
                started_at: Some(recent.clone()),
                last_heartbeat_at: Some(recent.clone()),
                ..Default::default()
            })
            .add_publish_run(RawPublishRunRow {
                id: "run-2".into(),
                github_run_id: Some("90002".into()),
                channel: "prod".into(),
                status: "SUCCESS".into(),
                phase: Some("complete".into()),
                progress_pct: 100,
                slugs: vec!["abap-basics".into()],
                actor: Some("other-dev".into()),
                started_at: Some(recent.clone()),
                ..Default::default()
            })
            .add_publish_run(RawPublishRunRow {
                id: "run-3".into(),
                github_run_id: Some("90003".into()),
                channel: "prod".into(),
                status: "FAILED".into(),
                phase: Some("validate".into()),
                progress_pct: 40,
                slugs: vec!["hana-sql".into()],
                error_summary: Some("frontmatter missing primary_tag".into()),
                started_at: Some(recent.clone()),
                ..Default::default()
            })
            .add_publish_run(RawPublishRunRow {
                id: "run-old".into(),
                github_run_id: Some("80000".into()),
                channel: "prod".into(),
                status: "FAILED".into(),
                started_at: Some(old),
                ..Default::default()
            })
            .add_publish_log(
                "run-1",
                PublishMonitorLogEntry {
                    id: "log-2".into(),
                    seq: 2,
                    timestamp: Some("2026-12-19T10:01:00Z".into()),
                    phase: Some("hugo_build".into()),
                    level: "INFO".into(),
                    slug: Some("cap-intro".into()),
                    message: "Hugo built 1 page".into(),
                    details: None,
                },
            )
            .add_publish_log(
                "run-1",
                PublishMonitorLogEntry {
                    id: "log-1".into(),
                    seq: 1,
                    timestamp: Some("2026-12-19T10:00:00Z".into()),
                    phase: Some("fetch".into()),
                    level: "INFO".into(),
                    slug: Some("cap-intro".into()),
                    message: "Fetched markdown".into(),
                    details: None,
                },
            );

        // Scope = mine + global KPIs across all channels
        let mine = store
            .get_publish_monitor_runs(
                "u-1",
                "I809764",
                PublishMonitorQuery {
                    scope: "mine".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(mine.total_matched, 1);
        assert_eq!(mine.runs[0].id, "run-1");
        assert_eq!(
            mine.runs[0].preview_url.as_deref(),
            Some("https://developers.sap.com/tutorials-qa/cap-intro")
        );
        assert_eq!(mine.active_count, 1);
        assert_eq!(mine.my_active_count, 1);
        assert_eq!(mine.succeeded_24h, 1);
        assert_eq!(mine.failed_24h, 1);
        assert_eq!(mine.poll_interval_ms, ACTIVE_POLL_INTERVAL_MS);

        // Verify camelCase JSON uses succeeded24h / failed24h
        let json_val = serde_json::to_value(&mine).unwrap();
        assert_eq!(json_val["succeeded24h"], 1);
        assert_eq!(json_val["failed24h"], 1);

        // Search filter
        let searched = store
            .get_publish_monitor_runs(
                "u-1",
                "I809764",
                PublishMonitorQuery {
                    scope: "all".into(),
                    search: Some("primary_tag".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(searched.total_matched, 1);
        assert_eq!(searched.runs[0].id, "run-3");

        // Detail lookup by githubRunId returns ordered logs
        let detail = store.get_publish_monitor_run_detail("90001").await.unwrap();
        assert_eq!(detail.run.id, "run-1");
        assert_eq!(detail.logs.len(), 2);
        assert_eq!(detail.logs[0].seq, 1);
        assert_eq!(detail.logs[1].seq, 2);

        // Missing run -> 404
        assert_eq!(
            store
                .get_publish_monitor_run_detail("does-not-exist")
                .await
                .unwrap_err()
                .http_status_code(),
            404
        );
    }

    #[tokio::test]
    async fn sage_version_comparison_policy_and_vsix_asset_retrieval() {
        assert_eq!(compare_semver("2.1.0", "2.2.0"), Some(Ordering::Less));
        assert_eq!(compare_semver("2.2.0-rc.1", "2.2.0"), Some(Ordering::Less));
        assert_eq!(
            compare_semver("2.2.0-beta.2", "2.2.0-beta.10"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("v2.2.0+build1", "2.2.0+build9"),
            Some(Ordering::Equal)
        );

        let store = InMemorySageStore::new();
        store
            .add_sage_release(
                SageReleaseRecord {
                    version: "2.1.0".into(),
                    title: Some("SAGE 2.1.0".into()),
                    release_notes: "- Initial release".into(),
                    is_latest: false,
                    is_required: false,
                    published_at: Some("2026-09-01T00:00:00Z".into()),
                    filename: Some("sage-2.1.0.vsix".into()),
                    has_asset: true,
                    ..Default::default()
                },
                Some(b"vsix-2.1.0".to_vec()),
            )
            .add_sage_release(
                SageReleaseRecord {
                    version: "2.2.0".into(),
                    title: Some("SAGE 2.2.0 Security".into()),
                    release_notes: "## Security\n- **Required** fix <script>alert(1)</script>"
                        .into(),
                    is_latest: false,
                    is_required: true,
                    published_at: Some("2026-10-01T00:00:00Z".into()),
                    filename: Some("sage-2.2.0.vsix".into()),
                    content_hash: Some("hash220".into()),
                    has_asset: true,
                    ..Default::default()
                },
                Some(b"vsix-2.2.0".to_vec()),
            )
            .add_sage_release(
                SageReleaseRecord {
                    version: "2.2.1".into(),
                    title: Some("SAGE 2.2.1 Polish".into()),
                    release_notes: "- Polish `rules.vr` UI".into(),
                    is_latest: true,
                    is_required: false,
                    published_at: Some("2026-11-01T00:00:00Z".into()),
                    filename: Some("sage-2.2.1.vsix".into()),
                    content_hash: Some("hash221".into()),
                    has_asset: true,
                    ..Default::default()
                },
                Some(b"vsix-2.2.1".to_vec()),
            );

        assert_eq!(
            store
                .get_min_required_sage_version()
                .await
                .unwrap()
                .as_deref(),
            Some("2.2.0")
        );

        // Client on 2.1.0 -> updateRequired = true (below 2.2.0), advertised latest = 2.2.1, changesSince = [2.2.1, 2.2.0]
        let req_info = store.get_sage_version_info(Some("v2.1.0")).await.unwrap();
        assert!(req_info.has_release);
        assert_eq!(req_info.latest_version.as_deref(), Some("2.2.1"));
        assert_eq!(req_info.min_required_version.as_deref(), Some("2.2.0"));
        assert_eq!(req_info.update_available, Some(true));
        assert_eq!(req_info.update_required, Some(true));
        assert_eq!(req_info.update_level.as_deref(), Some("required"));
        assert_eq!(req_info.changes_since.len(), 2);
        assert_eq!(req_info.changes_since[0].version, "2.2.1");
        assert_eq!(req_info.changes_since[1].version, "2.2.0");
        // Verify raw HTML in release notes is escaped (XSS-safe)
        assert!(
            req_info.changes_since[1]
                .release_notes_html
                .contains("&lt;script&gt;")
        );
        assert!(
            !req_info.changes_since[1]
                .release_notes_html
                .contains("<script>")
        );

        // Client on 2.2.0 -> recommended update to 2.2.1 (not required)
        let rec_info = store.get_sage_version_info(Some("2.2.0")).await.unwrap();
        assert_eq!(rec_info.update_available, Some(true));
        assert_eq!(rec_info.update_required, Some(false));
        assert_eq!(rec_info.update_level.as_deref(), Some("recommended"));
        assert_eq!(rec_info.changes_since.len(), 1);

        // Client on 2.2.1 -> up to date
        let up_to_date = store.get_sage_version_info(Some("2.2.1")).await.unwrap();
        assert_eq!(up_to_date.update_available, Some(false));
        assert_eq!(up_to_date.update_required, Some(false));
        assert_eq!(up_to_date.update_level.as_deref(), Some("none"));
        assert!(up_to_date.changes_since.is_empty());

        // Download "latest" and explicit version
        let latest_asset = store.load_sage_release_asset("latest").await.unwrap();
        assert_eq!(latest_asset.version, "2.2.1");
        assert_eq!(latest_asset.bytes, b"vsix-2.2.1");
        assert_eq!(latest_asset.filename, "sage-2.2.1.vsix");

        let explicit_asset = store.load_sage_release_asset("v2.2.0").await.unwrap();
        assert_eq!(explicit_asset.version, "2.2.0");
        assert_eq!(explicit_asset.bytes, b"vsix-2.2.0");

        // Missing version -> 404
        assert_eq!(
            store
                .load_sage_release_asset("9.9.9")
                .await
                .unwrap_err()
                .http_status_code(),
            404
        );
    }

    #[tokio::test]
    async fn sage_version_empty_catalog_and_required_overrides_stale_is_latest() {
        let empty = InMemorySageStore::new();
        let info = empty.get_sage_version_info(Some("1.0.0")).await.unwrap();
        assert!(!info.has_release);
        assert_eq!(info.latest_version, None);
        assert_eq!(info.update_level.as_deref(), Some("none"));

        // Admin left isLatest=true on 2.0.0 while 2.1.0 is marked isRequired=true ->
        // advertised latest MUST be 2.1.0 so upgrading unlocks the client.
        let store = InMemorySageStore::new();
        store
            .add_sage_release(
                SageReleaseRecord {
                    version: "2.0.0".into(),
                    is_latest: true,
                    is_required: false,
                    has_asset: true,
                    ..Default::default()
                },
                Some(b"old".to_vec()),
            )
            .add_sage_release(
                SageReleaseRecord {
                    version: "2.1.0".into(),
                    is_latest: false,
                    is_required: true,
                    has_asset: true,
                    ..Default::default()
                },
                Some(b"required".to_vec()),
            );

        let eval = store.get_sage_version_info(Some("1.9.0")).await.unwrap();
        assert_eq!(eval.latest_version.as_deref(), Some("2.1.0"));
        assert_eq!(eval.min_required_version.as_deref(), Some("2.1.0"));
        assert_eq!(
            eval.download_url.as_deref(),
            Some("/api/sage/releases/2.1.0/download")
        );
        let asset = store.load_sage_release_asset("latest").await.unwrap();
        assert_eq!(asset.version, "2.1.0");
        assert_eq!(asset.bytes, b"required");
    }

    #[tokio::test]
    async fn publish_monitor_stale_heartbeat_and_channel_slug_status_filters() {
        let store = InMemorySageStore::new();
        let stale_ts = (Utc::now() - Duration::minutes(60)).to_rfc3339();
        let fresh_ts = (Utc::now() - Duration::minutes(5)).to_rfc3339();

        store
            .add_publish_run(RawPublishRunRow {
                id: "run-stale".into(),
                github_run_id: Some("70001".into()),
                channel: "qa".into(),
                status: "RUNNING".into(),
                slugs: vec!["stale-tut".into()],
                started_at: Some(stale_ts.clone()),
                last_heartbeat_at: Some(stale_ts),
                ..Default::default()
            })
            .add_publish_run(RawPublishRunRow {
                id: "run-dev-ok".into(),
                github_run_id: Some("70002".into()),
                channel: "dev".into(),
                status: "SUCCESS".into(),
                slugs: vec!["dev-tut".into()],
                started_at: Some(fresh_ts),
                ..Default::default()
            });

        let res = store
            .get_publish_monitor_runs(
                "u-1",
                "I809764",
                PublishMonitorQuery {
                    scope: "all".into(),
                    channel: Some("dev".into()),
                    status: Some("SUCCESS".into()),
                    slug: Some("DEV-TUT".into()),
                    limit: 10,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.total_matched, 1);
        assert_eq!(res.runs[0].id, "run-dev-ok");
        // Stale RUNNING run does not count as active and leaves poll interval idle
        assert_eq!(res.active_count, 0);
        assert_eq!(res.poll_interval_ms, IDLE_POLL_INTERVAL_MS);
    }

    #[tokio::test]
    async fn rules_vr_synthesis_and_codecheck_grading_context_stage_codec() {
        let store = InMemorySageStore::new();
        store.add_owned_tutorial(
            "u-1",
            MyOwnedTutorialRow {
                id: "t-cc".into(),
                slug: "codecheck-tut".into(),
                title: "CodeCheck Tutorial".into(),
                status: Some("ACTIVE".into()),
                best_priority: 1,
                ..Default::default()
            },
        );

        let raw = r#"[GRADING_CONTEXT]
Prefer clean CDS syntax.

[CODECHECK_1]
###Goal
Define Books entity.
###Language
cds
###Hints
- Add key ID
###Files
- db/schema.cds
###ReferenceSolution
entity Books { key ID : UUID; }
"#;
        let saved = store
            .save_rules_vr_answers("u-1", "codecheck-tut", raw)
            .await
            .unwrap();
        assert!(saved.had_cleartext_answers);
        assert!(saved.sanitized_content.contains(STORED_SENTINEL));
        assert!(!saved.sanitized_content.contains("key ID : UUID;"));

        // Hydrate with None synthesizes complete rules.vr from staged rows
        let synthesized = store
            .hydrate_rules_vr("u-1", "codecheck-tut", None)
            .await
            .unwrap();
        assert_eq!(synthesized.found_rules, 1);
        assert!(
            synthesized
                .hydrated_content
                .contains("Prefer clean CDS syntax.")
        );
        assert!(
            synthesized
                .hydrated_content
                .contains("entity Books { key ID : UUID; }")
        );

        // Verify HANA staging JSON codec round-trips CODECHECK + GRADING_CONTEXT
        let stage_res =
            sanitize_and_prepare_stage(raw, &StoredRulesSnapshot::default(), None).unwrap();
        let pairs: Vec<(String, String)> = build_staged_row_entries(&stage_res)
            .into_iter()
            .map(|r| (r.artifact_kind.as_str().to_owned(), r.payload_json))
            .collect();
        let decoded = decode_staged_rows_to_snapshot(&pairs);
        assert_eq!(
            decoded.grading_context.as_deref(),
            Some("Prefer clean CDS syntax.")
        );
        assert_eq!(decoded.code_checks.len(), 1);
        assert_eq!(decoded.code_checks[0].files, vec!["db/schema.cds"]);
        assert_eq!(
            decoded.code_checks[0].reference_solution.as_deref(),
            Some("entity Books { key ID : UUID; }")
        );
    }

    #[tokio::test]
    async fn naming_corpus_round_trips_from_memory_store() {
        let store = InMemorySageStore::new();
        store
            .add_naming_entry(NamingEntry {
                id: Some("e-1".into()),
                request_id: Some("16248".into()),
                slug: Some("sap-cap".into()),
                canonical_name: Some("SAP Cloud Application Programming Model".into()),
                is_in_local_bundle: true,
                ..Default::default()
            })
            .add_naming_rule(NamingRule {
                request_id: Some("16248".into()),
                canonical_name: Some("SAP Cloud Application Programming Model".into()),
                term: "SAP CAP".into(),
                kind: "INCORRECT_TERM".into(),
                replacement_text: Some("CAP".into()),
                confidence: "HIGH".into(),
                ..Default::default()
            });

        let (rules, entries) = store.load_naming_corpus().await.unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(rules[0].term, "SAP CAP");
    }
}

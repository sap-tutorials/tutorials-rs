//! Pure-Rust, WASM-ready `rules.vr` parser, answer sanitizer (`@stored-in-ims`),
//! SHA-256 question fingerprint verifier, and hydrator for SAP Developers tutorials.
//!
//! Parity port of `packages/core/rules-vr-ops.js` with zero OS, async, network, or
//! filesystem dependencies so it compiles cleanly on both native targets and
//! `wasm32-unknown-unknown` (inside the SAGE VS Code extension).

pub mod fingerprint;
pub mod models;
pub mod ops;
pub mod parser;

pub use fingerprint::{
    MAX_FINGERPRINT_TEXT_CHARS, compute_question_fingerprint, compute_validation_fingerprint,
    normalize_text_for_fingerprint,
};
pub use models::{
    ArtifactKind, HydrateResult, McqOption, ParsedCodeCheckBlock, ParsedRulesVr,
    ParsedValidationBlock, RulesVrError, STAGE_REV_PREFIX, STORED_SENTINEL, SanitizeAndStageResult,
    StoredCodeCheck, StoredRulesSnapshot, StoredValidationRule,
};
pub use ops::{
    can_promote_staged_set, hydrate_rules_vr, sanitize_and_prepare_stage, stamp_stage_rev,
    strip_stage_rev, synthesize_rules_vr_from_stored,
};
pub use parser::{
    MAX_CODECHECK_FILES, extract_stage_rev, normalize_codecheck_files, parse_rules_vr,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_matches_js_canonical_sha256() {
        // Exact JS computation:
        // sha256(JSON.stringify(["single-choice","What is 2+2?",["4","5"]]))
        let fp = compute_question_fingerprint(
            "  Single-Choice ",
            "  What   is\n\t2+2? ",
            &["  4 ".into(), "5\n".into()],
        );
        let expected =
            tutorials_shell::sha256_hex(br#"["single-choice","What is 2+2?",["4","5"]]"#);
        assert_eq!(fp, expected);
        assert_eq!(fp.len(), 64);
    }

    #[test]
    fn fingerprint_caps_question_text_at_2000_chars() {
        let long_a = format!("{}EXTRA_A", "a".repeat(2_000));
        let long_b = format!("{}EXTRA_B", "a".repeat(2_000));
        assert_eq!(
            compute_question_fingerprint("exact-match", &long_a, &[]),
            compute_question_fingerprint("exact-match", &long_b, &[]),
        );
    }

    #[test]
    fn fingerprint_changes_on_reordered_options() {
        let fp1 = compute_question_fingerprint(
            "single-choice",
            "Pick one",
            &["Alpha".into(), "Beta".into()],
        );
        let fp2 = compute_question_fingerprint(
            "single-choice",
            "Pick one",
            &["Beta".into(), "Alpha".into()],
        );
        assert_ne!(fp1, fp2);
    }

    #[test]
    fn normalize_codecheck_files_rejects_traversal_abs_drive_nul_and_caps_at_five() {
        let raw = vec![
            "../etc/passwd",
            "src/../../secret.txt",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:\\Users\\dev\\app.js",
            "c:/temp/file.txt",
            ".//etc/hosts",
            "bad\0file.js",
            "",
            "   ",
            "./srv/cat-service.cds",
            "SRV\\cat-service.cds", // case-insensitive duplicate
            "db/schema.cds",
            "app/index.html",
            "package.json",
            "mta.yaml",
            "extra-sixth-file.js",
        ];
        let normalized = normalize_codecheck_files(&raw);
        assert_eq!(
            normalized,
            vec![
                "srv/cat-service.cds",
                "db/schema.cds",
                "app/index.html",
                "package.json",
                "mta.yaml",
            ]
        );
    }

    #[test]
    fn parse_all_block_types_and_multi_question_step_ordinals() {
        let raw = r#"# @ims-stage: 0123456789abcdef
[GRADING_CONTEXT]
###Domain
SAP CAP & CDS modeling
###CommonMistakes
Missing key keyword

[VALIDATE_1]
###Rule
single-choice
###Question
What is 2+2?
###Match
[x] 4
[ ] 5
[VALIDATE_1]

[VALIDATE_2]
###Rule
multiple-choice
###Question
Select CAP artifacts:
###Match
[x] db/schema.cds
[x] srv/cat-service.cds
[ ] pom.xml
[VALIDATE_2]

[VALIDATE_2]
###Rule
exact-match
###Question
HTTP status for Unauthorized?
###Match
401
[VALIDATE_2]

[VALIDATE_2]
###Rule
regex
###Question
Write a CDS entity name starting with Books:
###Match
^Books\w*$
[VALIDATE_2]

[VALIDATE_3]
###Rule
exact-match
###Grading: ai-judged
###Question
Explain CAP CQL in one sentence.
###Match
CQL is a fluent query language for CDS entities.
[VALIDATE_3]

[CODECHECK_4]
###Goal
Define a Books entity in CDS.
###Language
cds
###Hints
- Use `key ID : UUID;`
- Add `title : String;`
###Files
- ../etc/passwd
- /abs/path.cds
- C:\win\path.cds
- bad<NUL>nul.cds
- ./db/schema.cds
- db/schema.cds (optional)
- srv/cat-service.cds?
- app/fiori.cds
- package.json
- mta.yaml
- seventh.cds
###ReferenceSolution
entity Books { key ID : UUID; title : String; }
[CODECHECK_4]
"#;

        let raw = raw.replace("<NUL>", "\0");
        let parsed = parse_rules_vr(&raw);
        assert_eq!(parsed.stage_revision.as_deref(), Some("0123456789abcdef"));
        assert_eq!(
            parsed.grading_context.as_deref(),
            Some("###Domain\nSAP CAP & CDS modeling\n###CommonMistakes\nMissing key keyword")
        );

        assert_eq!(parsed.validations.len(), 5);

        // Step 1 single-choice
        let v1 = &parsed.validations[0];
        assert_eq!(v1.step_number, 1);
        assert_eq!(v1.question_id, "validate-1");
        assert_eq!(v1.rule_type, "single-choice");
        assert!(!v1.is_ai_spec);
        assert!(!v1.has_sentinel);
        assert_eq!(
            v1.options,
            vec![
                McqOption {
                    label: "4".into(),
                    is_correct: true
                },
                McqOption {
                    label: "5".into(),
                    is_correct: false
                },
            ]
        );
        assert_eq!(v1.match_text, None);

        // Step 2: 3 questions -> validate-2, validate-2-1, validate-2-2 (exact rules-vr-ops.js parity)
        assert_eq!(parsed.validations[1].question_id, "validate-2");
        assert_eq!(parsed.validations[1].rule_type, "multiple-choice");
        assert_eq!(
            parsed.validations[1]
                .options
                .iter()
                .filter(|o| o.is_correct)
                .count(),
            2
        );

        assert_eq!(parsed.validations[2].question_id, "validate-2-1");
        assert_eq!(parsed.validations[2].rule_type, "exact-match");
        assert_eq!(parsed.validations[2].match_text.as_deref(), Some("401"));
        assert!(!parsed.validations[2].is_ai_spec);

        assert_eq!(parsed.validations[3].question_id, "validate-2-2");
        assert_eq!(parsed.validations[3].rule_type, "regex");
        assert_eq!(
            parsed.validations[3].match_text.as_deref(),
            Some(r"^Books\w*$")
        );
        assert!(parsed.validations[3].is_ai_spec);

        // Step 3: inline ###Grading: ai-judged
        let v3 = &parsed.validations[4];
        assert_eq!(v3.step_number, 3);
        assert_eq!(v3.question_id, "validate-3");
        assert_eq!(v3.grading.as_deref(), Some("ai-judged"));
        assert!(v3.is_ai_spec);

        // Step 4: CODECHECK with path traversal / NUL / >5 cap
        assert_eq!(parsed.code_checks.len(), 1);
        let cc = &parsed.code_checks[0];
        assert_eq!(cc.step_number, 4);
        assert_eq!(cc.goal, "Define a Books entity in CDS.");
        assert_eq!(cc.language.as_deref(), Some("cds"));
        assert!(cc.hints.as_deref().unwrap().contains("key ID : UUID;"));
        assert!(cc.allow_upload);
        assert_eq!(
            cc.files,
            vec![
                "db/schema.cds",
                "srv/cat-service.cds",
                "app/fiori.cds",
                "package.json",
                "mta.yaml",
            ]
        );
        assert_eq!(
            cc.reference_solution.as_deref(),
            Some("entity Books { key ID : UUID; title : String; }")
        );
        assert!(!cc.has_sentinel);
    }

    #[test]
    fn round_trip_sanitize_and_hydrate_preserves_all_answers_and_stamps_stage_rev() {
        let cleartext = r#"[GRADING_CONTEXT]
Focus on SAP BTP best practices.

[VALIDATE_1]
###Rule
single-choice

###Question
Which runtime hosts CAP Node.js apps?

###Match
[ ] ABAP Environment
[x] Cloud Foundry
[VALIDATE_1]

[VALIDATE_2]
###Rule
multiple-choice

###Question
Pick two CAP features:

###Match
[x] CDS modeling
[ ] Flash Player
[x] OData V4
[VALIDATE_2]

[VALIDATE_3]
###Rule
exact-match
###Grading
ai-judged

###Question
Explain CDS aspects.

###Match
Reusable field templates mixed into entities.
[VALIDATE_3]

[CODECHECK_4]
###Goal
Write a Books entity.

###Language
cds

###AllowUpload
true

###ReferenceSolution
entity Books {
  key ID : UUID;
  title  : String;
}
"#;

        let empty = StoredRulesSnapshot::default();
        let staged = sanitize_and_prepare_stage(cleartext, &empty, None).unwrap();

        assert!(staged.had_cleartext_answers);
        assert_eq!(staged.saved_validation_rules, 3);
        assert_eq!(staged.saved_ai_specs, 1);
        assert_eq!(staged.stage_revision.len(), 16);
        assert!(
            staged
                .stage_revision
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(
            staged
                .sanitized_content
                .starts_with(&format!("{STAGE_REV_PREFIX}{}\n", staged.stage_revision))
        );
        assert!(!staged.sanitized_content.contains("[x]"));
        assert!(
            !staged
                .sanitized_content
                .contains("Reusable field templates")
        );
        assert!(!staged.sanitized_content.contains("key ID : UUID;"));
        assert!(staged.sanitized_content.contains(STORED_SENTINEL));
        assert_eq!(
            staged.staged_grading_context.as_deref(),
            Some("Focus on SAP BTP best practices.")
        );

        // Build snapshot from staged result and re-sanitize (sentinel-only save, no cleartext).
        let snapshot = StoredRulesSnapshot {
            validations: staged.staged_validations.clone(),
            code_checks: staged.staged_code_checks.clone(),
            grading_context: staged.staged_grading_context.clone(),
        };

        let resaved =
            sanitize_and_prepare_stage(&staged.sanitized_content, &snapshot, None).unwrap();
        assert!(!resaved.had_cleartext_answers);
        assert_eq!(resaved.stage_revision, staged.stage_revision);
        assert_eq!(resaved.staged_validations, staged.staged_validations);
        assert_eq!(resaved.staged_code_checks, staged.staged_code_checks);

        // Hydrate sanitized content back to cleartext and verify byte-for-byte parity!
        let hydrated = hydrate_rules_vr(Some(&staged.sanitized_content), &snapshot, None).unwrap();
        assert_eq!(hydrated.found_rules, 4); // 3 validations + 1 codecheck ref solution
        assert_eq!(hydrated.hydrated_content, cleartext);
    }

    #[test]
    fn fingerprint_mismatch_on_edited_wording_and_reordered_options() {
        let cleartext = r#"[VALIDATE_1]
###Rule
single-choice
###Question
Original question?
###Match
[x] Alpha
[ ] Beta
[VALIDATE_1]
"#;
        let staged =
            sanitize_and_prepare_stage(cleartext, &StoredRulesSnapshot::default(), None).unwrap();
        let snapshot = StoredRulesSnapshot {
            validations: staged.staged_validations,
            code_checks: staged.staged_code_checks,
            grading_context: staged.staged_grading_context,
        };

        // 1. Edited question wording while still using @stored-in-ims -> 409 FingerprintMismatch
        let edited_wording = staged
            .sanitized_content
            .replace("Original question?", "Changed question wording?");

        let err_hydrate = hydrate_rules_vr(Some(&edited_wording), &snapshot, None).unwrap_err();
        assert!(matches!(err_hydrate, RulesVrError::FingerprintMismatch(_)));
        assert_eq!(err_hydrate.status_code(), 409);

        let err_stage = sanitize_and_prepare_stage(&edited_wording, &snapshot, None).unwrap_err();
        assert!(matches!(err_stage, RulesVrError::FingerprintMismatch(_)));
        assert_eq!(err_stage.status_code(), 409);

        // 2. Reordered options while still using @stored-in-ims -> 409 FingerprintMismatch
        let reordered_opts = staged
            .sanitized_content
            .replace("[ ] Alpha\n[ ] Beta", "[ ] Beta\n[ ] Alpha");

        let err_reordered = hydrate_rules_vr(Some(&reordered_opts), &snapshot, None).unwrap_err();
        assert!(matches!(
            err_reordered,
            RulesVrError::FingerprintMismatch(_)
        ));
        assert_eq!(err_reordered.status_code(), 409);

        // 3. Moved to a different step number while still using @stored-in-ims -> 409 FingerprintMismatch
        let moved_step = staged
            .sanitized_content
            .replace("[VALIDATE_1]", "[VALIDATE_9]");
        let err_moved = sanitize_and_prepare_stage(&moved_step, &snapshot, None).unwrap_err();
        assert!(matches!(err_moved, RulesVrError::FingerprintMismatch(_)));
        assert_eq!(err_moved.status_code(), 409);
    }

    #[test]
    fn hydrate_and_stage_fall_back_to_live_snapshot_when_reverted() {
        let live_cleartext = r#"[VALIDATE_1]
###Rule
exact-match
###Question
Live wording?
###Match
LIVE_ANSWER
[VALIDATE_1]
"#;
        let staged_cleartext = r#"[VALIDATE_1]
###Rule
exact-match
###Question
Draft wording?
###Match
DRAFT_ANSWER
[VALIDATE_1]
"#;

        let live_res =
            sanitize_and_prepare_stage(live_cleartext, &StoredRulesSnapshot::default(), None)
                .unwrap();
        let live_snap = StoredRulesSnapshot {
            validations: live_res.staged_validations,
            ..Default::default()
        };

        let draft_res =
            sanitize_and_prepare_stage(staged_cleartext, &StoredRulesSnapshot::default(), None)
                .unwrap();
        let staged_snap = StoredRulesSnapshot {
            validations: draft_res.staged_validations,
            ..Default::default()
        };

        // Author reverted rules.vr back to live wording while keeping @stored-in-ims.
        let hydrated = hydrate_rules_vr(
            Some(&live_res.sanitized_content),
            &staged_snap,
            Some(&live_snap),
        )
        .unwrap();
        assert!(hydrated.hydrated_content.contains("LIVE_ANSWER"));

        let resaved =
            sanitize_and_prepare_stage(&live_res.sanitized_content, &staged_snap, Some(&live_snap))
                .unwrap();
        assert_eq!(
            resaved.staged_validations[0].match_text.as_deref(),
            Some("LIVE_ANSWER")
        );
    }

    #[test]
    fn unresolved_sentinel_without_stored_baseline_returns_409() {
        let sanitized_without_db = r#"[VALIDATE_1]
###Rule
single-choice
###Question
Where is my answer?
###Match
@stored-in-ims
[ ] A
[ ] B
[VALIDATE_1]
"#;
        let err =
            sanitize_and_prepare_stage(sanitized_without_db, &StoredRulesSnapshot::default(), None)
                .unwrap_err();
        assert!(matches!(err, RulesVrError::UnresolvedSentinel(_)));
        assert_eq!(err.status_code(), 409);

        let cc_sentinel = r#"[CODECHECK_2]
###Goal
Implement handler.
###ReferenceSolution
@stored-in-ims
"#;
        let cc_err = sanitize_and_prepare_stage(cc_sentinel, &StoredRulesSnapshot::default(), None)
            .unwrap_err();
        assert!(matches!(cc_err, RulesVrError::UnresolvedSentinel(_)));
        assert_eq!(cc_err.status_code(), 409);
    }

    #[test]
    fn synthesize_rules_vr_when_source_content_is_none_or_empty() {
        let live = StoredRulesSnapshot {
            validations: vec![
                StoredValidationRule {
                    step_number: 1,
                    question_id: "validate-1".into(),
                    rule_type: "single-choice".into(),
                    question_text: "Pick one?".into(),
                    options: vec![
                        McqOption {
                            label: "First".into(),
                            is_correct: false,
                        },
                        McqOption {
                            label: "Second".into(),
                            is_correct: true,
                        },
                    ],
                    match_text: None,
                    grading: None,
                    is_ai_spec: false,
                    fingerprint: None,
                },
                StoredValidationRule {
                    step_number: 2,
                    question_id: "validate-2".into(),
                    rule_type: "exact-match".into(),
                    question_text: "Explain CAP.".into(),
                    options: vec![],
                    match_text: Some("SAP Cloud Application Programming Model".into()),
                    grading: Some("ai-judged".into()),
                    is_ai_spec: true,
                    fingerprint: None,
                },
            ],
            code_checks: vec![StoredCodeCheck {
                step_number: 3,
                goal: "Write schema.".into(),
                language: Some("cds".into()),
                hints: Some("- Add key ID".into()),
                files: vec!["db/schema.cds".into()],
                allow_upload: true,
                reference_solution: Some("entity Books { key ID : Integer; }".into()),
            }],
            grading_context: Some("Grade strictly on CDS syntax.".into()),
        };

        let result = hydrate_rules_vr(None, &StoredRulesSnapshot::default(), Some(&live)).unwrap();
        assert_eq!(result.found_rules, 3);
        assert!(
            result
                .hydrated_content
                .contains("[GRADING_CONTEXT]\nGrade strictly on CDS syntax.")
        );
        assert!(result.hydrated_content.contains("[ ] First\n[x] Second"));
        assert!(result.hydrated_content.contains("###Grading\nai-judged"));
        assert!(
            result
                .hydrated_content
                .contains("SAP Cloud Application Programming Model")
        );
        assert!(result.hydrated_content.contains("[CODECHECK_3]"));
        assert!(result.hydrated_content.contains("- db/schema.cds"));
        assert!(
            result
                .hydrated_content
                .contains("entity Books { key ID : Integer; }")
        );

        // Re-parsing synthesized output round-trips all blocks cleanly.
        let reparsed = parse_rules_vr(&result.hydrated_content);
        assert_eq!(reparsed.validations.len(), 2);
        assert_eq!(reparsed.code_checks.len(), 1);
        assert_eq!(
            reparsed.grading_context.as_deref(),
            Some("Grade strictly on CDS syntax.")
        );

        // Blank source_content also triggers synthesis.
        let result_blank = hydrate_rules_vr(
            Some("   \n  "),
            &StoredRulesSnapshot::default(),
            Some(&live),
        )
        .unwrap();
        assert_eq!(result_blank.hydrated_content, result.hydrated_content);
    }

    #[test]
    fn can_promote_staged_set_matches_js_rules() {
        assert!(can_promote_staged_set(
            Some("0123456789abcdef"),
            Some("0123456789abcdef"),
            true
        ));
        assert!(can_promote_staged_set(
            Some("0123456789ABCDEF"),
            Some("0123456789abcdef"),
            true
        ));
        assert!(!can_promote_staged_set(
            Some("fedcba9876543210"),
            Some("0123456789abcdef"),
            false
        ));
        assert!(!can_promote_staged_set(
            None,
            Some("0123456789abcdef"),
            false
        ));
        assert!(can_promote_staged_set(None, None, false));
        assert!(!can_promote_staged_set(None, None, true));
    }

    #[test]
    fn artifact_kind_round_trips_serde_and_str() {
        for kind in [
            ArtifactKind::VALIDATION_RULE,
            ArtifactKind::VALIDATE_ANSWER_SPEC,
            ArtifactKind::CODECHECK_SPEC,
            ArtifactKind::GRADING_CONTEXT,
            ArtifactKind::STAGE_META,
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{}\"", kind.as_str()));
            let back: ArtifactKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
            assert_eq!(kind.to_string().parse::<ArtifactKind>().unwrap(), kind);
        }
        assert!(matches!(
            "UNKNOWN".parse::<ArtifactKind>(),
            Err(RulesVrError::InvalidInput(_))
        ));
    }

    #[test]
    fn regex_begins_with_and_crlf_and_other_markers_preserved() {
        let raw = "# Author comment\r\n[AUTOAUTHOR_STEP_1]\r\n\r\n[VALIDATE_2]\r\n###Rule\r\nregex-begins-with\r\n###Question\r\nEnter URL prefix\r\n###Match\r\nhttps://developers.sap.com/\r\n[VALIDATE_END_2]\r\n\r\n[ASSERT_3]\r\n###Command\r\ncds --version\r\n";

        let parsed = parse_rules_vr(raw);
        assert_eq!(parsed.validations.len(), 1);
        assert_eq!(parsed.validations[0].rule_type, "regex-begins-with");
        assert!(parsed.validations[0].is_ai_spec);
        assert_eq!(
            parsed.validations[0].match_text.as_deref(),
            Some("https://developers.sap.com/")
        );

        let staged =
            sanitize_and_prepare_stage(raw, &StoredRulesSnapshot::default(), None).unwrap();
        assert_eq!(staged.saved_validation_rules, 1);
        assert_eq!(staged.saved_ai_specs, 1);
        assert!(staged.sanitized_content.contains("# Author comment"));
        assert!(staged.sanitized_content.contains("[AUTOAUTHOR_STEP_1]"));
        assert!(staged.sanitized_content.contains("[VALIDATE_END_2]"));
        assert!(
            staged
                .sanitized_content
                .contains("[ASSERT_3]\n###Command\ncds --version")
        );
        assert!(
            !staged
                .sanitized_content
                .contains("https://developers.sap.com/")
        );

        let snap = StoredRulesSnapshot {
            validations: staged.staged_validations,
            ..Default::default()
        };
        let hydrated = hydrate_rules_vr(Some(&staged.sanitized_content), &snap, None).unwrap();
        assert!(
            hydrated
                .hydrated_content
                .contains("https://developers.sap.com/")
        );
        assert!(
            hydrated
                .hydrated_content
                .contains("[ASSERT_3]\n###Command\ncds --version")
        );
    }

    #[test]
    fn answer_only_edit_over_sentinel_updates_answer_and_changes_stage_revision() {
        let initial = r#"[VALIDATE_1]
###Rule
single-choice
###Question
Pick one:
###Match
[x] Option A
[ ] Option B
[VALIDATE_1]
"#;
        let first =
            sanitize_and_prepare_stage(initial, &StoredRulesSnapshot::default(), None).unwrap();
        let snap1 = StoredRulesSnapshot {
            validations: first.staged_validations.clone(),
            ..Default::default()
        };

        // Author marks [x] Option B directly in the sanitized file (even while @stored-in-ims remains).
        let edited = first
            .sanitized_content
            .replace("[ ] Option B", "[x] Option B");
        let second = sanitize_and_prepare_stage(&edited, &snap1, None).unwrap();

        assert!(second.had_cleartext_answers);
        assert_ne!(second.stage_revision, first.stage_revision);
        assert!(!second.staged_validations[0].options[0].is_correct);
        assert!(second.staged_validations[0].options[1].is_correct);
    }

    #[test]
    fn models_serialize_to_camel_case_json() {
        let res = sanitize_and_prepare_stage(
            "[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] Yes\n[ ] No\n[VALIDATE_1]\n",
            &StoredRulesSnapshot::default(),
            None,
        )
        .unwrap();
        let val = serde_json::to_value(&res).unwrap();
        assert!(val.get("sanitizedContent").is_some());
        assert!(val.get("stageRevision").is_some());
        assert!(val.get("savedValidationRules").is_some());
        assert!(val.get("savedAiSpecs").is_some());
        assert!(val.get("hadCleartextAnswers").is_some());
        let first_rule = &val["stagedValidations"][0];
        assert!(first_rule.get("stepNumber").is_some());
        assert!(first_rule.get("questionId").is_some());
        assert!(first_rule.get("ruleType").is_some());
        assert!(first_rule.get("questionText").is_some());
        assert!(first_rule.get("isAiSpec").is_some());
        assert!(first_rule["options"][0].get("isCorrect").is_some());
    }
}

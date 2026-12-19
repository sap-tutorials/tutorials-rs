//! Sanitization, staging preparation, fingerprint verification, hydration, and synthesis
//! operations for single-repo `rules.vr` files (#1729, #3422, #3483).

use crate::fingerprint::compute_validation_fingerprint;
use crate::models::{
    HydrateResult, McqOption, ParsedValidationBlock, RulesVrError, STAGE_REV_PREFIX,
    STORED_SENTINEL, SanitizeAndStageResult, StoredCodeCheck, StoredRulesSnapshot,
    StoredValidationRule,
};
use crate::parser::{
    RE_ANY_TOP_MARKER, RE_CODECHECK_END_MARKER, RE_CODECHECK_MARKER, RE_GRADING_CONTEXT_END_MARKER,
    RE_GRADING_CONTEXT_MARKER, RE_MCQ_ANY, RE_STAGE_REV_LINE, RE_VALIDATE_END_MARKER,
    RE_VALIDATE_MARKER, is_mcq_rule_type, is_regex_rule_type, normalize_newlines,
    parse_codecheck_block, parse_section_header, parse_validate_block,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use tutorials_shell::sha256_hex;

/// Remove any `# @ims-stage: <rev>` header line(s) from `rules.vr` content.
#[must_use]
pub fn strip_stage_rev(content: &str) -> String {
    if content.is_empty() {
        return String::new();
    }
    let normalized = normalize_newlines(content);
    let mut out = String::with_capacity(normalized.len());
    for segment in normalized.split_inclusive('\n') {
        let line_no_nl = segment.strip_suffix('\n').unwrap_or(segment);
        if RE_STAGE_REV_LINE.is_match(line_no_nl) {
            continue;
        }
        out.push_str(segment);
    }
    out
}

/// Stamp `# @ims-stage: <rev>` at the top of sanitized `rules.vr` content
/// (replacing any previous stage-rev header).
#[must_use]
pub fn stamp_stage_rev(content: &str, rev: &str) -> String {
    let clean = strip_stage_rev(content);
    let clean_rev = rev.trim().to_ascii_lowercase();
    if clean_rev.is_empty() {
        return clean;
    }
    format!("{STAGE_REV_PREFIX}{clean_rev}\n{clean}")
}

/// Decide whether a Production publish may promote staged rows into live Production grading tables.
///
/// Exact parity with `packages/core/rules-vr-ops.js#canPromoteStagedSet`.
#[must_use]
pub fn can_promote_staged_set(
    incoming_stage_rev: Option<&str>,
    staged_rev: Option<&str>,
    has_live_rows: bool,
) -> bool {
    let inc = incoming_stage_rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let stg = staged_rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    if let Some(expected) = stg {
        inc.as_deref() == Some(expected.as_str())
    } else {
        !has_live_rows
    }
}

/// Canonical answer representation extracted from a [`StoredValidationRule`].
#[derive(Debug, Clone)]
enum StoredAnswer {
    Mcq(Vec<String>),
    Text(String),
}

fn is_sentinel_str(val: &str) -> bool {
    val.trim() == STORED_SENTINEL
}

fn extract_stored_answer(rule: &StoredValidationRule) -> Option<StoredAnswer> {
    if is_mcq_rule_type(&rule.rule_type.trim().to_lowercase()) || !rule.options.is_empty() {
        let mut correct: Vec<String> = rule
            .options
            .iter()
            .filter(|o| o.is_correct)
            .map(|o| o.label.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();

        // Fallback if a DB adapter populated `match_text` with newline-separated correct labels.
        if correct.is_empty()
            && let Some(ref mt) = rule.match_text
            && !is_sentinel_str(mt)
        {
            correct = mt
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }

        if correct.is_empty() {
            None
        } else {
            Some(StoredAnswer::Mcq(correct))
        }
    } else {
        let mt = rule.match_text.as_deref()?.trim();
        if mt.is_empty() || is_sentinel_str(mt) {
            None
        } else {
            Some(StoredAnswer::Text(mt.to_owned()))
        }
    }
}

fn effective_stored_fingerprint(rule: &StoredValidationRule) -> String {
    if let Some(ref fp) = rule.fingerprint {
        let trimmed = fp.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    compute_validation_fingerprint(&rule.rule_type, &rule.question_text, &rule.options)
}

#[derive(Debug, Clone)]
struct IndexedStoredRule {
    answer: StoredAnswer,
    fingerprint: String,
}

struct StoredLookup {
    primary_by_key: HashMap<(i32, String), IndexedStoredRule>,
    primary_keys_by_fp: HashMap<String, Vec<(i32, String)>>,
    fallback_by_key: HashMap<(i32, String), IndexedStoredRule>,
    fallback_keys_by_fp: HashMap<String, Vec<(i32, String)>>,
    codecheck_ref_by_step: HashMap<i32, String>,
    effective_answer_count: usize,
}

impl StoredLookup {
    fn build(staged: &StoredRulesSnapshot, live: Option<&StoredRulesSnapshot>) -> Self {
        let has_staged_validations = !staged.validations.is_empty();
        let (primary_rules, fallback_rules): (&[StoredValidationRule], &[StoredValidationRule]) =
            if has_staged_validations {
                (
                    &staged.validations,
                    live.map_or(&[], |l| l.validations.as_slice()),
                )
            } else {
                (live.map_or(&[], |l| l.validations.as_slice()), &[])
            };

        let mut primary_by_key = HashMap::new();
        let mut primary_keys_by_fp: HashMap<String, Vec<(i32, String)>> = HashMap::new();
        let mut sorted_primary: Vec<&StoredValidationRule> = primary_rules.iter().collect();
        sorted_primary.sort_by(|a, b| {
            a.step_number
                .cmp(&b.step_number)
                .then_with(|| a.question_id.cmp(&b.question_id))
        });

        for rule in sorted_primary {
            let Some(answer) = extract_stored_answer(rule) else {
                continue;
            };
            let fp = effective_stored_fingerprint(rule);
            let key = (rule.step_number, rule.question_id.clone());
            primary_keys_by_fp
                .entry(fp.clone())
                .or_default()
                .push(key.clone());
            primary_by_key.insert(
                key,
                IndexedStoredRule {
                    answer,
                    fingerprint: fp,
                },
            );
        }

        let mut fallback_by_key = HashMap::new();
        let mut fallback_keys_by_fp: HashMap<String, Vec<(i32, String)>> = HashMap::new();
        for rule in fallback_rules {
            let Some(answer) = extract_stored_answer(rule) else {
                continue;
            };
            let fp = effective_stored_fingerprint(rule);
            let key = (rule.step_number, rule.question_id.clone());
            fallback_keys_by_fp
                .entry(fp.clone())
                .or_default()
                .push(key.clone());
            fallback_by_key.insert(
                key,
                IndexedStoredRule {
                    answer,
                    fingerprint: fp,
                },
            );
        }

        // Code-check reference solutions: live first, then staged overrides live (matching JS).
        let mut codecheck_ref_by_step = HashMap::new();
        if let Some(live_snap) = live {
            for cc in &live_snap.code_checks {
                if let Some(ref sol) = cc.reference_solution {
                    let trimmed = sol.trim();
                    if !trimmed.is_empty() && !is_sentinel_str(trimmed) {
                        codecheck_ref_by_step.insert(cc.step_number, trimmed.to_owned());
                    }
                }
            }
        }
        for cc in &staged.code_checks {
            if let Some(ref sol) = cc.reference_solution {
                let trimmed = sol.trim();
                if !trimmed.is_empty() && !is_sentinel_str(trimmed) {
                    codecheck_ref_by_step.insert(cc.step_number, trimmed.to_owned());
                }
            }
        }

        let effective_answer_count = primary_by_key.len() + codecheck_ref_by_step.len();

        Self {
            primary_by_key,
            primary_keys_by_fp,
            fallback_by_key,
            fallback_keys_by_fp,
            codecheck_ref_by_step,
            effective_answer_count,
        }
    }

    /// Resolve a validation block's sentinel answer by `(step_number, question_id)` and verify
    /// its SHA-256 question fingerprint against primary (staged) and fallback (live) rows.
    ///
    /// Returns:
    /// - `Ok(Some(answer))` when a matching stored answer is found
    /// - `Ok(None)` when no stored row exists and the question was not moved from another key
    /// - `Err(RulesVrError::FingerprintMismatch(_))` when wording, options, or order changed
    fn resolve_validation(
        &self,
        block: &ParsedValidationBlock,
    ) -> Result<Option<StoredAnswer>, RulesVrError> {
        let key = (block.step_number, block.question_id.clone());

        if let Some(primary) = self.primary_by_key.get(&key)
            && primary.fingerprint == block.fingerprint
        {
            return Ok(Some(primary.answer.clone()));
        }

        // [#3483] If a staged draft modified wording/options and the author later reverted
        // `rules.vr` back to the exact live Production wording, fall back to the live row.
        if let Some(fb) = self.fallback_by_key.get(&key)
            && fb.fingerprint == block.fingerprint
        {
            return Ok(Some(fb.answer.clone()));
        }

        let moved_from = self
            .primary_keys_by_fp
            .get(&block.fingerprint)
            .and_then(|keys| keys.iter().find(|k| *k != &key))
            .or_else(|| {
                self.fallback_keys_by_fp
                    .get(&block.fingerprint)
                    .and_then(|keys| keys.iter().find(|k| *k != &key))
            });

        if let Some((old_step, old_qid)) = moved_from {
            return Err(RulesVrError::FingerprintMismatch(format!(
                "Question '{}' (step {}) was moved/reordered from '{old_step}:{old_qid}' while still using {STORED_SENTINEL}. Re-mark [x] or provide the cleartext ###Match answer.",
                block.question_id, block.step_number
            )));
        }

        if self.primary_by_key.contains_key(&key) || self.fallback_by_key.contains_key(&key) {
            return Err(RulesVrError::FingerprintMismatch(format!(
                "Question text or options changed for '{}' (step {}) while ###Match still uses {STORED_SENTINEL}. Re-mark [x] or provide the cleartext ###Match answer.",
                block.question_id, block.step_number
            )));
        }

        Ok(None)
    }
}

/// Replace the body of a `###SectionName` section inside a block's lines.
///
/// Preserves any trailing blank line immediately preceding the next `###` section or block end.
fn replace_section_body(lines: &[String], section_name: &str, new_body: &str) -> Vec<String> {
    let Some(start) = lines
        .iter()
        .position(|l| parse_section_header(l).is_some_and(|(name, _)| name == section_name))
    else {
        return lines.to_vec();
    };

    let end = lines[start + 1..]
        .iter()
        .position(|l| l.trim_start().starts_with("###"))
        .map_or(lines.len(), |offset| start + 1 + offset);

    let has_trailing_blank = end > start + 1 && lines[end - 1].trim().is_empty();

    let mut out = Vec::with_capacity(lines.len() + 4);
    out.extend_from_slice(&lines[..start]);
    // If the original header was inline (`###Match: foo`), normalize header to `###Match`.
    if parse_section_header(&lines[start]).is_some_and(|(_, inline)| inline.is_some()) {
        out.push(format!("###{section_name}"));
    } else {
        out.push(lines[start].clone());
    }
    for body_line in new_body.split('\n') {
        out.push(body_line.to_owned());
    }
    if has_trailing_blank {
        out.push(String::new());
    }
    out.extend_from_slice(&lines[end..]);
    out
}

/// Synthesize a complete cleartext `rules.vr` document from a stored snapshot.
///
/// Exact parity with `packages/core/rules-vr-ops.js#synthesizeRulesVrFromStored`.
#[must_use]
pub fn synthesize_rules_vr_from_stored(snapshot: &StoredRulesSnapshot) -> String {
    let mut blocks: Vec<String> = Vec::new();

    if let Some(ref gc) = snapshot.grading_context {
        let trimmed = gc.trim();
        if !trimmed.is_empty() {
            blocks.push(format!("[GRADING_CONTEXT]\n{trimmed}"));
        }
    }

    let mut sorted_rules: Vec<&StoredValidationRule> = snapshot.validations.iter().collect();
    sorted_rules.sort_by(|a, b| {
        a.step_number
            .cmp(&b.step_number)
            .then_with(|| a.question_id.cmp(&b.question_id))
    });

    for rule in sorted_rules {
        let rule_type = if rule.rule_type.trim().is_empty() {
            if !rule.options.is_empty() {
                "single-choice".to_owned()
            } else {
                "exact-match".to_owned()
            }
        } else {
            rule.rule_type.trim().to_lowercase()
        };
        let is_mcq = is_mcq_rule_type(&rule_type) || !rule.options.is_empty();

        let mut lines: Vec<String> = vec![
            format!("[VALIDATE_{}]", rule.step_number),
            "###Rule".to_owned(),
            rule_type.clone(),
        ];

        if let Some(ref g) = rule.grading
            && !g.trim().is_empty()
        {
            lines.push("###Grading".to_owned());
            lines.push(g.trim().to_lowercase());
        } else if rule.is_ai_spec && !is_regex_rule_type(&rule_type) {
            lines.push("###Grading".to_owned());
            lines.push("ai-judged".to_owned());
        }

        lines.push("###Question".to_owned());
        lines.push(rule.question_text.trim().to_owned());
        lines.push("###Match".to_owned());

        if is_mcq {
            let fallback_correct: HashSet<String> = if rule.options.iter().any(|o| o.is_correct) {
                HashSet::new()
            } else {
                rule.match_text
                    .as_deref()
                    .unwrap_or("")
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !is_sentinel_str(s))
                    .map(ToOwned::to_owned)
                    .collect()
            };

            for opt in &rule.options {
                let label = opt.label.trim();
                let is_right = opt.is_correct || fallback_correct.contains(label);
                let marker = if is_right { "[x]" } else { "[ ]" };
                lines.push(format!("{marker} {label}"));
            }
        } else {
            let ans = rule.match_text.as_deref().unwrap_or("").trim();
            lines.push(ans.to_owned());
        }

        lines.push(format!("[VALIDATE_{}]", rule.step_number));
        blocks.push(lines.join("\n"));
    }

    let mut sorted_cc: Vec<&StoredCodeCheck> = snapshot.code_checks.iter().collect();
    sorted_cc.sort_by_key(|c| c.step_number);

    for cc in sorted_cc {
        let mut lines: Vec<String> = vec![
            format!("[CODECHECK_{}]", cc.step_number),
            "###Goal".to_owned(),
            cc.goal.trim().to_owned(),
        ];
        if let Some(ref lang) = cc.language
            && !lang.trim().is_empty()
        {
            lines.push("###Language".to_owned());
            lines.push(lang.trim().to_owned());
        }
        if cc.allow_upload && cc.files.is_empty() {
            lines.push("###AllowFileUpload".to_owned());
            lines.push("true".to_owned());
        }
        if !cc.files.is_empty() {
            lines.push("###Files".to_owned());
            for path in &cc.files {
                let trimmed = path.trim();
                if !trimmed.is_empty() {
                    lines.push(format!("- {trimmed}"));
                }
            }
        }
        if let Some(ref hints) = cc.hints
            && !hints.trim().is_empty()
        {
            lines.push("###Hints".to_owned());
            lines.push(hints.trim().to_owned());
        }
        if let Some(ref sol) = cc.reference_solution {
            let trimmed = sol.trim();
            if !trimmed.is_empty() && !is_sentinel_str(trimmed) {
                lines.push("###ReferenceSolution".to_owned());
                lines.push(trimmed.to_owned());
            }
        }
        blocks.push(lines.join("\n"));
    }

    if blocks.is_empty() {
        String::new()
    } else {
        format!("{}\n", blocks.join("\n\n"))
    }
}

/// Merge `staged` over `live` per artifact kind (matching `rules-vr-ops.js:898-904`).
fn merge_snapshots(
    staged: &StoredRulesSnapshot,
    live: Option<&StoredRulesSnapshot>,
) -> StoredRulesSnapshot {
    let validations = if !staged.validations.is_empty() {
        staged.validations.clone()
    } else {
        live.map_or_else(Vec::new, |l| l.validations.clone())
    };
    let code_checks = if !staged.code_checks.is_empty() {
        staged.code_checks.clone()
    } else {
        live.map_or_else(Vec::new, |l| l.code_checks.clone())
    };
    let grading_context = staged
        .grading_context
        .clone()
        .or_else(|| live.and_then(|l| l.grading_context.clone()));

    StoredRulesSnapshot {
        validations,
        code_checks,
        grading_context,
    }
}

fn hydrate_validate_block_lines(
    block_lines: &[String],
    block: &ParsedValidationBlock,
    lookup: &StoredLookup,
) -> Result<Vec<String>, RulesVrError> {
    let is_mcq = is_mcq_rule_type(&block.rule_type);
    let has_cleartext = if is_mcq {
        block.options.iter().any(|o| o.is_correct)
    } else {
        block.match_text.as_deref().is_some_and(|s| !s.is_empty())
    };

    // Only hydrate blocks that use `@stored-in-ims` or lack a cleartext answer.
    if has_cleartext && !block.has_sentinel {
        return Ok(block_lines.to_vec());
    }
    // If an author marked a new `[x]` even while `@stored-in-ims` was still present, keep their cleartext.
    if has_cleartext {
        return Ok(block_lines.to_vec());
    }

    let Some(answer) = lookup.resolve_validation(block)? else {
        return Ok(block_lines.to_vec());
    };

    if is_mcq {
        let correct_set: HashSet<String> = match answer {
            StoredAnswer::Mcq(labels) => labels.into_iter().collect(),
            StoredAnswer::Text(text) => text
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
        };

        let mut hydrated_lines = Vec::new();
        // Rebuild from the original `###Match` body lines to preserve any non-option lines.
        let match_start = block_lines
            .iter()
            .position(|l| parse_section_header(l).is_some_and(|(name, _)| name == "Match"));
        if let Some(start) = match_start {
            let end = block_lines[start + 1..]
                .iter()
                .position(|l| l.trim_start().starts_with("###"))
                .map_or(block_lines.len(), |offset| start + 1 + offset);
            for line in &block_lines[start + 1..end] {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed == STORED_SENTINEL {
                    continue;
                }
                if let Some(caps) = RE_MCQ_ANY.captures(trimmed) {
                    let opt = caps[1].trim();
                    let marker = if correct_set.contains(opt) {
                        "[x]"
                    } else {
                        "[ ]"
                    };
                    hydrated_lines.push(format!("{marker} {opt}"));
                } else {
                    hydrated_lines.push(line.clone());
                }
            }
        } else {
            for opt in &block.options {
                let marker = if correct_set.contains(opt.label.as_str()) {
                    "[x]"
                } else {
                    "[ ]"
                };
                hydrated_lines.push(format!("{marker} {}", opt.label));
            }
        }

        Ok(replace_section_body(
            block_lines,
            "Match",
            &hydrated_lines.join("\n"),
        ))
    } else {
        let ans_text = match answer {
            StoredAnswer::Text(t) => t,
            StoredAnswer::Mcq(labels) => labels.join("\n"),
        };
        Ok(replace_section_body(block_lines, "Match", &ans_text))
    }
}

/// Hydrate a sanitized `rules.vr` file by replacing `@stored-in-ims` sentinels with stored
/// answers from `staged` (falling back to `live`), verifying SHA-256 question fingerprints.
///
/// If `source_content` is `None` or blank, synthesizes a full cleartext `rules.vr` from the
/// merged stored snapshot.
///
/// # Errors
/// Returns [`RulesVrError::FingerprintMismatch`] (HTTP 409) when a block using
/// `@stored-in-ims` has changed question wording, option labels, option order, or step/question
/// ordering relative to both `staged` and `live` baselines.
pub fn hydrate_rules_vr(
    source_content: Option<&str>,
    staged: &StoredRulesSnapshot,
    live: Option<&StoredRulesSnapshot>,
) -> Result<HydrateResult, RulesVrError> {
    let lookup = StoredLookup::build(staged, live);

    let Some(raw) = source_content.filter(|s| !s.trim().is_empty()) else {
        let merged = merge_snapshots(staged, live);
        return Ok(HydrateResult {
            hydrated_content: synthesize_rules_vr_from_stored(&merged),
            found_rules: lookup.effective_answer_count,
        });
    };

    let normalized = normalize_newlines(raw);
    let mut out_lines: Vec<String> = Vec::new();
    let mut ordinal_by_step: HashMap<i32, usize> = HashMap::new();
    let mut current_validate_step: Option<i32> = None;
    let mut current_codecheck_step: Option<i32> = None;
    let mut block_lines: Vec<String> = Vec::new();

    let flush_validate = |current_step: &mut Option<i32>,
                          buf: &mut Vec<String>,
                          ordinals: &mut HashMap<i32, usize>,
                          out: &mut Vec<String>|
     -> Result<(), RulesVrError> {
        if let Some(step) = current_step.take() {
            let ord = *ordinals.get(&step).unwrap_or(&0);
            ordinals.insert(step, ord + 1);
            if let Some(block) = parse_validate_block(buf, step, ord) {
                let rewritten = hydrate_validate_block_lines(buf, &block, &lookup)?;
                out.extend(rewritten);
            } else {
                out.extend(buf.iter().cloned());
            }
            buf.clear();
        }
        Ok(())
    };

    let flush_codecheck =
        |current_step: &mut Option<i32>, buf: &mut Vec<String>, out: &mut Vec<String>| {
            if let Some(step) = current_step.take() {
                if let Some(block) = parse_codecheck_block(buf, step)
                    && block.has_sentinel
                    && let Some(stored_ref) = lookup.codecheck_ref_by_step.get(&step)
                {
                    let rewritten = replace_section_body(buf, "ReferenceSolution", stored_ref);
                    out.extend(rewritten);
                } else {
                    out.extend(buf.iter().cloned());
                }
                buf.clear();
            }
        };

    for line in normalized.split('\n') {
        if let Some(caps) = RE_VALIDATE_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut out_lines,
            );
            if current_validate_step.is_none() {
                current_validate_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            } else if current_validate_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut out_lines,
                )?;
                out_lines.push(line.to_owned());
            } else {
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut out_lines,
                )?;
                current_validate_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            }
            continue;
        }

        if let Some(caps) = RE_CODECHECK_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut out_lines,
            )?;
            if current_codecheck_step.is_none() {
                current_codecheck_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            } else if current_codecheck_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut out_lines,
                );
                out_lines.push(line.to_owned());
            } else {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut out_lines,
                );
                current_codecheck_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            }
            continue;
        }

        if RE_VALIDATE_END_MARKER.is_match(line)
            || RE_CODECHECK_END_MARKER.is_match(line)
            || RE_ANY_TOP_MARKER.is_match(line)
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut out_lines,
            )?;
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut out_lines,
            );
            out_lines.push(line.to_owned());
            continue;
        }

        if current_validate_step.is_some() || current_codecheck_step.is_some() {
            block_lines.push(line.to_owned());
        } else {
            out_lines.push(line.to_owned());
        }
    }

    flush_validate(
        &mut current_validate_step,
        &mut block_lines,
        &mut ordinal_by_step,
        &mut out_lines,
    )?;
    flush_codecheck(
        &mut current_codecheck_step,
        &mut block_lines,
        &mut out_lines,
    );

    Ok(HydrateResult {
        hydrated_content: strip_stage_rev(&out_lines.join("\n")),
        found_rules: lookup.effective_answer_count,
    })
}

#[derive(Serialize)]
struct StageHashPayload<'a> {
    validations: &'a [StoredValidationRule],
    code_checks: &'a [StoredCodeCheck],
    grading_context: &'a Option<String>,
    sanitized_body: &'a str,
}

fn compute_deterministic_stage_rev(
    validations: &[StoredValidationRule],
    code_checks: &[StoredCodeCheck],
    grading_context: &Option<String>,
    sanitized_body: &str,
) -> String {
    let payload = StageHashPayload {
        validations,
        code_checks,
        grading_context,
        sanitized_body,
    };
    let json = serde_json::to_string(&payload).unwrap_or_default();
    let full_hex = sha256_hex(json.as_bytes());
    full_hex[..16].to_owned()
}

/// Sanitize a `rules.vr` document by stripping cleartext answers and code-check reference
/// solutions into staged structs, verifying any `@stored-in-ims` sentinels against
/// `existing_staged` / `live`, and stamping a deterministic 16-hex-char `# @ims-stage: <rev>`.
///
/// # Errors
/// - [`RulesVrError::FingerprintMismatch`] (HTTP 409) when a `@stored-in-ims` question's
///   wording, options, option order, or step/question ordering changed.
/// - [`RulesVrError::UnresolvedSentinel`] (HTTP 409) when a `@stored-in-ims` validation or
///   code-check reference solution has no stored answer in either `existing_staged` or `live`.
pub fn sanitize_and_prepare_stage(
    source_content: &str,
    existing_staged: &StoredRulesSnapshot,
    live: Option<&StoredRulesSnapshot>,
) -> Result<SanitizeAndStageResult, RulesVrError> {
    let lookup = StoredLookup::build(existing_staged, live);
    let cleaned_input = strip_stage_rev(source_content);

    let mut out_lines: Vec<String> = Vec::new();
    let mut staged_validations: Vec<StoredValidationRule> = Vec::new();
    let mut staged_code_checks: Vec<StoredCodeCheck> = Vec::new();
    let mut staged_grading_context: Option<String> = None;
    let mut had_cleartext_answers = false;

    let mut ordinal_by_step: HashMap<i32, usize> = HashMap::new();
    let mut current_validate_step: Option<i32> = None;
    let mut current_codecheck_step: Option<i32> = None;
    let mut capturing_grading_context = false;
    let mut block_lines: Vec<String> = Vec::new();
    let mut grading_context_lines: Vec<String> = Vec::new();

    let flush_validate = |current_step: &mut Option<i32>,
                          buf: &mut Vec<String>,
                          ordinals: &mut HashMap<i32, usize>,
                          out: &mut Vec<String>,
                          staged_vr: &mut Vec<StoredValidationRule>,
                          had_cleartext: &mut bool|
     -> Result<(), RulesVrError> {
        let Some(step) = current_step.take() else {
            return Ok(());
        };
        let ord = *ordinals.get(&step).unwrap_or(&0);
        ordinals.insert(step, ord + 1);

        let Some(block) = parse_validate_block(buf, step, ord) else {
            out.extend(buf.iter().cloned());
            buf.clear();
            return Ok(());
        };

        let is_mcq = is_mcq_rule_type(&block.rule_type);

        if is_mcq {
            let has_new_answer = block.options.iter().any(|o| o.is_correct);
            let resolved_options: Vec<McqOption> = if has_new_answer {
                *had_cleartext = true;
                block.options.clone()
            } else {
                let Some(stored) = lookup.resolve_validation(&block)? else {
                    return Err(RulesVrError::UnresolvedSentinel(format!(
                        "No stored answer found for '{}' (step {}). Mark [x] on the correct option(s).",
                        block.question_id, block.step_number
                    )));
                };
                let correct_set: HashSet<String> = match stored {
                    StoredAnswer::Mcq(labels) => labels.into_iter().collect(),
                    StoredAnswer::Text(text) => text
                        .lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect(),
                };
                block
                    .options
                    .iter()
                    .map(|opt| McqOption {
                        label: opt.label.clone(),
                        is_correct: correct_set.contains(opt.label.as_str()),
                    })
                    .collect()
            };

            // Rewrite ###Match to `@stored-in-ims` followed by `[ ] <opt>` lines (exact JS parity).
            let mut sanitized_match_lines = Vec::with_capacity(block.options.len() + 1);
            sanitized_match_lines.push(STORED_SENTINEL.to_owned());
            for opt in &block.options {
                sanitized_match_lines.push(format!("[ ] {}", opt.label));
            }
            let rewritten = replace_section_body(buf, "Match", &sanitized_match_lines.join("\n"));
            out.extend(rewritten);

            staged_vr.push(StoredValidationRule {
                step_number: block.step_number,
                question_id: block.question_id,
                rule_type: block.rule_type,
                question_text: block.question_text,
                options: resolved_options,
                match_text: None,
                grading: block.grading,
                is_ai_spec: block.is_ai_spec,
                fingerprint: Some(block.fingerprint),
            });
        } else {
            let resolved_text = if !block.has_sentinel
                && let Some(ref mt) = block.match_text
                && !mt.is_empty()
            {
                *had_cleartext = true;
                mt.clone()
            } else {
                let Some(stored) = lookup.resolve_validation(&block)? else {
                    return Err(RulesVrError::UnresolvedSentinel(format!(
                        "No stored answer found for '{}' (step {}). Provide the cleartext ###Match answer.",
                        block.question_id, block.step_number
                    )));
                };
                match stored {
                    StoredAnswer::Text(t) => t,
                    StoredAnswer::Mcq(labels) => labels.join("\n"),
                }
            };

            let rewritten = replace_section_body(buf, "Match", STORED_SENTINEL);
            out.extend(rewritten);

            staged_vr.push(StoredValidationRule {
                step_number: block.step_number,
                question_id: block.question_id,
                rule_type: block.rule_type,
                question_text: block.question_text,
                options: Vec::new(),
                match_text: Some(resolved_text),
                grading: block.grading,
                is_ai_spec: block.is_ai_spec,
                fingerprint: Some(block.fingerprint),
            });
        }

        buf.clear();
        Ok(())
    };

    let flush_codecheck = |current_step: &mut Option<i32>,
                           buf: &mut Vec<String>,
                           out: &mut Vec<String>,
                           staged_cc: &mut Vec<StoredCodeCheck>,
                           had_cleartext: &mut bool|
     -> Result<(), RulesVrError> {
        let Some(step) = current_step.take() else {
            return Ok(());
        };

        let Some(block) = parse_codecheck_block(buf, step) else {
            out.extend(buf.iter().cloned());
            buf.clear();
            return Ok(());
        };

        let resolved_ref = if block.has_sentinel {
            let Some(stored_ref) = lookup.codecheck_ref_by_step.get(&step) else {
                return Err(RulesVrError::UnresolvedSentinel(format!(
                    "No stored ###ReferenceSolution found for [CODECHECK_{step}]. Provide the cleartext reference solution."
                )));
            };
            let rewritten = replace_section_body(buf, "ReferenceSolution", STORED_SENTINEL);
            out.extend(rewritten);
            Some(stored_ref.clone())
        } else if let Some(ref ref_sol) = block.reference_solution {
            *had_cleartext = true;
            let rewritten = replace_section_body(buf, "ReferenceSolution", STORED_SENTINEL);
            out.extend(rewritten);
            Some(ref_sol.clone())
        } else {
            out.extend(buf.iter().cloned());
            None
        };

        staged_cc.push(StoredCodeCheck {
            step_number: block.step_number,
            goal: block.goal,
            language: block.language,
            hints: block.hints,
            files: block.files,
            allow_upload: block.allow_upload,
            reference_solution: resolved_ref,
        });

        buf.clear();
        Ok(())
    };

    let flush_grading_context =
        |capturing: &mut bool, buf: &mut Vec<String>, out_gc: &mut Option<String>| {
            if *capturing {
                let joined = buf.join("\n").trim().to_owned();
                if !joined.is_empty() {
                    *out_gc = Some(joined);
                }
                buf.clear();
                *capturing = false;
            }
        };

    for line in cleaned_input.split('\n') {
        if let Some(caps) = RE_VALIDATE_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut out_lines,
                &mut staged_code_checks,
                &mut had_cleartext_answers,
            )?;
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut staged_grading_context,
            );
            if current_validate_step.is_none() {
                current_validate_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            } else if current_validate_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut out_lines,
                    &mut staged_validations,
                    &mut had_cleartext_answers,
                )?;
                out_lines.push(line.to_owned());
            } else {
                flush_validate(
                    &mut current_validate_step,
                    &mut block_lines,
                    &mut ordinal_by_step,
                    &mut out_lines,
                    &mut staged_validations,
                    &mut had_cleartext_answers,
                )?;
                current_validate_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            }
            continue;
        }

        if let Some(caps) = RE_CODECHECK_MARKER.captures(line)
            && let Ok(step_num) = caps[1].parse::<i32>()
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut out_lines,
                &mut staged_validations,
                &mut had_cleartext_answers,
            )?;
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut staged_grading_context,
            );
            if current_codecheck_step.is_none() {
                current_codecheck_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            } else if current_codecheck_step == Some(step_num)
                && block_lines
                    .iter()
                    .any(|l| l.trim_start().starts_with("###"))
            {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut out_lines,
                    &mut staged_code_checks,
                    &mut had_cleartext_answers,
                )?;
                out_lines.push(line.to_owned());
            } else {
                flush_codecheck(
                    &mut current_codecheck_step,
                    &mut block_lines,
                    &mut out_lines,
                    &mut staged_code_checks,
                    &mut had_cleartext_answers,
                )?;
                current_codecheck_step = Some(step_num);
                block_lines.clear();
                out_lines.push(line.to_owned());
            }
            continue;
        }

        if RE_GRADING_CONTEXT_MARKER.is_match(line) {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut out_lines,
                &mut staged_validations,
                &mut had_cleartext_answers,
            )?;
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut out_lines,
                &mut staged_code_checks,
                &mut had_cleartext_answers,
            )?;
            if capturing_grading_context && !grading_context_lines.is_empty() {
                flush_grading_context(
                    &mut capturing_grading_context,
                    &mut grading_context_lines,
                    &mut staged_grading_context,
                );
            } else {
                capturing_grading_context = true;
                grading_context_lines.clear();
            }
            out_lines.push(line.to_owned());
            continue;
        }

        if RE_VALIDATE_END_MARKER.is_match(line)
            || RE_CODECHECK_END_MARKER.is_match(line)
            || RE_GRADING_CONTEXT_END_MARKER.is_match(line)
            || RE_ANY_TOP_MARKER.is_match(line)
        {
            flush_validate(
                &mut current_validate_step,
                &mut block_lines,
                &mut ordinal_by_step,
                &mut out_lines,
                &mut staged_validations,
                &mut had_cleartext_answers,
            )?;
            flush_codecheck(
                &mut current_codecheck_step,
                &mut block_lines,
                &mut out_lines,
                &mut staged_code_checks,
                &mut had_cleartext_answers,
            )?;
            flush_grading_context(
                &mut capturing_grading_context,
                &mut grading_context_lines,
                &mut staged_grading_context,
            );
            out_lines.push(line.to_owned());
            continue;
        }

        if current_validate_step.is_some() || current_codecheck_step.is_some() {
            block_lines.push(line.to_owned());
        } else {
            if capturing_grading_context {
                grading_context_lines.push(line.to_owned());
            }
            out_lines.push(line.to_owned());
        }
    }

    flush_validate(
        &mut current_validate_step,
        &mut block_lines,
        &mut ordinal_by_step,
        &mut out_lines,
        &mut staged_validations,
        &mut had_cleartext_answers,
    )?;
    flush_codecheck(
        &mut current_codecheck_step,
        &mut block_lines,
        &mut out_lines,
        &mut staged_code_checks,
        &mut had_cleartext_answers,
    )?;
    flush_grading_context(
        &mut capturing_grading_context,
        &mut grading_context_lines,
        &mut staged_grading_context,
    );

    let raw_sanitized_body = out_lines.join("\n");
    let stage_revision = compute_deterministic_stage_rev(
        &staged_validations,
        &staged_code_checks,
        &staged_grading_context,
        &raw_sanitized_body,
    );
    let sanitized_content = stamp_stage_rev(&raw_sanitized_body, &stage_revision);

    let saved_validation_rules = staged_validations.len();
    let saved_ai_specs = staged_validations.iter().filter(|v| v.is_ai_spec).count();

    Ok(SanitizeAndStageResult {
        sanitized_content,
        stage_revision,
        saved_validation_rules,
        saved_ai_specs,
        had_cleartext_answers,
        staged_validations,
        staged_code_checks,
        staged_grading_context,
    })
}

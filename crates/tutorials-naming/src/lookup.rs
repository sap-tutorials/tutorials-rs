//! Lexical SAP Naming Center term lookup with priority scoring and visibility projection.
//!
//! Mirrors `packages/core/naming-queries.js#lookupNamingTerms` (lexical tiers 1–3).

use crate::models::{NamingEntry, NamingLookupHit};
use std::collections::HashMap;

const DEFAULT_LIMIT: usize = 15;
const MAX_LIMIT: usize = 50;

/// Search `entries` using the exact lexical priority scoring from `naming-queries.js`:
///
/// - Exact canonical name / approved abbreviation / requestId / slug: `100` (`EXACT_CANONICAL`)
/// - Exact mapped term: `95` (`MAPPED_<kind>:<term>`)
/// - Canonical name starts with query: `85` (`NAME_SUBSTRING`)
/// - Mapped term substring: `80` (`MAPPED_<kind>:<term>`)
/// - Former-name substring (`formerly_known_as`): `78` (`FORMER_NAME_MATCH`)
/// - Canonical name substring: `75` (`NAME_SUBSTRING`)
/// - Definition substring: `50` (`DEFINITION_MATCH`)
///
/// Keeps each entry's best score/reason, sorts descending by score with a stable
/// tie-break by canonical name, clamps `limit` to `1..=50` (0 defaults to 15), and
/// enforces the public vs. author field boundary via `include_author_fields`.
pub fn lookup_naming_terms(
    entries: &[NamingEntry],
    query: &str,
    limit: usize,
    include_author_fields: bool,
) -> Vec<NamingLookupHit> {
    let q = query.trim();
    if q.is_empty() || entries.is_empty() {
        return Vec::new();
    }

    let clamped_limit = if limit == 0 {
        DEFAULT_LIMIT
    } else {
        limit.clamp(1, MAX_LIMIT)
    };
    let q_lower = q.to_lowercase();

    // Dedup entries sharing a non-empty `id` (keeping highest score), while treating
    // entries without an `id` as distinct by slice index.
    let mut best_by_id: HashMap<&str, (usize, i32, String)> = HashMap::new();
    let mut anonymous_hits: Vec<(usize, i32, String)> = Vec::new();

    for (idx, entry) in entries.iter().enumerate() {
        let Some((score, reason)) = score_entry(entry, q, &q_lower) else {
            continue;
        };

        if let Some(id) = entry.id.as_deref().filter(|id| !id.is_empty()) {
            best_by_id
                .entry(id)
                .and_modify(|existing| {
                    if score > existing.1 {
                        *existing = (idx, score, reason.clone());
                    }
                })
                .or_insert((idx, score, reason));
        } else {
            anonymous_hits.push((idx, score, reason));
        }
    }

    let mut ranked: Vec<(usize, i32, String)> =
        Vec::with_capacity(best_by_id.len() + anonymous_hits.len());
    ranked.extend(best_by_id.into_values());
    ranked.extend(anonymous_hits);

    // Ensure deterministic order prior to stable tie-breaking
    ranked.sort_by_key(|&(idx, _, _)| idx);

    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| {
                let ac = entries[a.0].canonical_name.as_deref().unwrap_or("");
                let bc = entries[b.0].canonical_name.as_deref().unwrap_or("");
                ac.to_lowercase().cmp(&bc.to_lowercase())
            })
            .then_with(|| {
                let ac = entries[a.0].canonical_name.as_deref().unwrap_or("");
                let bc = entries[b.0].canonical_name.as_deref().unwrap_or("");
                ac.cmp(bc)
            })
    });

    ranked
        .into_iter()
        .take(clamped_limit)
        .map(|(idx, score, reason)| {
            NamingLookupHit::from_entry(&entries[idx], reason, score, include_author_fields)
        })
        .collect()
}

fn score_entry(entry: &NamingEntry, q: &str, q_lower: &str) -> Option<(i32, String)> {
    let mut best: Option<(i32, String)> = None;

    let mut consider = |score: i32, reason: String| {
        if best.as_ref().is_none_or(|(prev, _)| score > *prev) {
            best = Some((score, reason));
        }
    };

    // 1) Exact match on canonicalName, approvedAbbreviation, requestId, or slug -> 100
    let exact_canonical = entry
        .canonical_name
        .as_deref()
        .is_some_and(|s| s.to_lowercase() == q_lower)
        || entry
            .approved_abbreviation
            .as_deref()
            .is_some_and(|s| s.to_lowercase() == q_lower)
        || entry.request_id.as_deref().is_some_and(|s| s == q)
        || entry
            .slug
            .as_deref()
            .is_some_and(|s| s.to_lowercase() == q_lower);
    if exact_canonical {
        consider(100, "EXACT_CANONICAL".to_owned());
        return best;
    }

    // 2) Exact (95) or substring (80) match on mapped terms
    for m in &entry.mappings {
        let term_lower = m.term.to_lowercase();
        if term_lower == q_lower {
            consider(95, format!("MAPPED_{}:{}", m.kind, m.term));
        } else if term_lower.contains(q_lower) {
            consider(80, format!("MAPPED_{}:{}", m.kind, m.term));
        }
    }

    // 3) Canonical name starts-with (85) or substring (75)
    if let Some(canon) = entry.canonical_name.as_deref() {
        let canon_lower = canon.to_lowercase();
        if canon_lower.starts_with(q_lower) {
            consider(85, "NAME_SUBSTRING".to_owned());
        } else if canon_lower.contains(q_lower) {
            consider(75, "NAME_SUBSTRING".to_owned());
        }
    }

    // 4) Former-name substring (78)
    if entry
        .formerly_known_as
        .iter()
        .any(|f| f.to_lowercase().contains(q_lower))
    {
        consider(78, "FORMER_NAME_MATCH".to_owned());
    }

    // 5) Definition substring (50)
    if entry
        .definition
        .as_deref()
        .is_some_and(|d| d.to_lowercase().contains(q_lower))
    {
        consider(50, "DEFINITION_MATCH".to_owned());
    }

    best
}

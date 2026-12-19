//! Data models for SAP Naming Center rules, entries, bundles, diagnostics, and lookup hits.

use serde::{Deserialize, Serialize};

/// A flattened naming rule joining `NamingTermMappings` with parent `NamingEntries` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingRule {
    pub request_id: Option<String>,
    pub canonical_name: Option<String>,
    pub brand_url: Option<String>,
    pub term: String,
    pub kind: String,
    pub replacement_text: Option<String>,
    pub first_mention_text: Option<String>,
    pub confidence: String,
    #[serde(default)]
    pub case_sensitive: bool,
    pub rule_summary: Option<String>,
}

/// Child term mapping attached to an author-projected [`NamingEntry`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingTermMappingItem {
    pub term: String,
    pub kind: String,
    pub replacement_text: Option<String>,
    pub first_mention_text: Option<String>,
    pub confidence: String,
    #[serde(default)]
    pub case_sensitive: bool,
    pub rule_summary: Option<String>,
}

/// Full SAP Naming Center catalog entry (public + author fields and term mappings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingEntry {
    pub id: Option<String>,
    pub request_id: Option<String>,
    pub slug: Option<String>,
    pub canonical_name: Option<String>,
    pub status: Option<String>,
    pub name_type: Option<String>,
    pub product_category: Option<String>,
    pub approved_abbreviation: Option<String>,
    pub descriptors: Option<String>,
    pub trademark: Option<String>,
    pub definition: Option<String>,
    #[serde(default)]
    pub formerly_known_as: Vec<String>,
    pub short_tooltip: Option<String>,
    pub public_docs_url: Option<String>,
    pub usage_guidance: Option<String>,
    pub usage_notes: Option<String>,
    pub naming_history: Option<String>,
    pub incorrect_terms_raw: Option<String>,
    pub brand_url: Option<String>,
    pub ppms_number: Option<String>,
    pub translatable: Option<String>,
    pub translation_note: Option<String>,
    pub on_price_list: Option<bool>,
    #[serde(default)]
    pub forbid_sap_prefix: bool,
    #[serde(default)]
    pub forbid_abbreviation: bool,
    #[serde(default)]
    pub requires_lowercase: bool,
    #[serde(default)]
    pub is_in_local_bundle: bool,
    #[serde(default)]
    pub mappings: Vec<NamingTermMappingItem>,
}

/// Markdown naming diagnostic matching `auditMarkdownNaming` (15 fields).
///
/// Line and column numbers are 1-based (`end_column` is exclusive).
/// `start_offset` and `end_offset` are 0-based UTF-16 code unit offsets matching
/// JavaScript `String` indexing and VS Code `TextDocument.positionAt`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingDiagnostic {
    pub kind: String,
    pub confidence: String,
    pub matched_text: String,
    pub replacement_text: Option<String>,
    pub first_mention_text: Option<String>,
    pub canonical_name: Option<String>,
    pub request_id: Option<String>,
    pub brand_url: Option<String>,
    pub rule_summary: Option<String>,
    pub line: usize,
    pub column: usize,
    pub end_line: usize,
    pub end_column: usize,
    pub start_offset: usize,
    pub end_offset: usize,
}

/// Compact dictionary entry shipped inside [`NamingBundleResponse`] for SAGE's local engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingBundleEntry {
    pub request_id: Option<String>,
    pub slug: Option<String>,
    pub canonical_name: Option<String>,
    pub name_type: Option<String>,
    pub product_category: Option<String>,
    pub approved_abbreviation: Option<String>,
    pub descriptors: Option<String>,
    pub trademark: Option<String>,
    pub short_tooltip: Option<String>,
    pub usage_guidance: Option<String>,
    pub incorrect_terms_raw: Option<String>,
    pub brand_url: Option<String>,
    #[serde(default)]
    pub forbid_sap_prefix: bool,
    #[serde(default)]
    pub forbid_abbreviation: bool,
    #[serde(default)]
    pub requires_lowercase: bool,
}

impl From<&NamingEntry> for NamingBundleEntry {
    fn from(entry: &NamingEntry) -> Self {
        let usage_guidance = entry.usage_guidance.as_deref().and_then(|s| {
            if s.is_empty() {
                None
            } else {
                Some(truncate_utf16(s, 1200))
            }
        });
        Self {
            request_id: entry.request_id.clone(),
            slug: entry.slug.clone(),
            canonical_name: entry.canonical_name.clone(),
            name_type: entry.name_type.clone(),
            product_category: entry.product_category.clone(),
            approved_abbreviation: entry.approved_abbreviation.clone(),
            descriptors: entry.descriptors.clone(),
            trademark: entry.trademark.clone(),
            short_tooltip: entry.short_tooltip.clone(),
            usage_guidance,
            incorrect_terms_raw: entry.incorrect_terms_raw.clone(),
            brand_url: entry.brand_url.clone(),
            forbid_sap_prefix: entry.forbid_sap_prefix,
            forbid_abbreviation: entry.forbid_abbreviation,
            requires_lowercase: entry.requires_lowercase,
        }
    }
}

/// Truncate `s` to at most `max_units` UTF-16 code units without splitting any Unicode scalar.
fn truncate_utf16(s: &str, max_units: usize) -> String {
    let mut units = 0usize;
    let mut end_byte = 0usize;
    for (idx, ch) in s.char_indices() {
        let w = ch.len_utf16();
        if units + w > max_units {
            return s[..idx].to_owned();
        }
        units += w;
        end_byte = idx + ch.len_utf8();
    }
    s[..end_byte].to_owned()
}

/// ETag-versioned response returned by `build_naming_bundle`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingBundleResponse {
    pub etag: String,
    pub not_modified: bool,
    pub generated_at: String,
    pub rules_count: usize,
    pub entries_count: usize,
    #[serde(default)]
    pub rules: Vec<NamingRule>,
    #[serde(default)]
    pub entries: Vec<NamingBundleEntry>,
}

/// Ranked lookup result enforcing the public vs. author visibility boundary.
///
/// When `include_author_fields` is `false`, all author-only fields are `None` and
/// omitted from serialized JSON via `skip_serializing_if = "Option::is_none"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamingLookupHit {
    // Public projection fields
    pub request_id: Option<String>,
    pub slug: Option<String>,
    pub canonical_name: Option<String>,
    pub name_type: Option<String>,
    pub product_category: Option<String>,
    pub approved_abbreviation: Option<String>,
    pub descriptors: Option<String>,
    pub trademark: Option<String>,
    pub definition: Option<String>,
    #[serde(default)]
    pub formerly_known_as: Vec<String>,
    pub short_tooltip: Option<String>,
    pub public_docs_url: Option<String>,

    // Author-only projection fields (strictly omitted on public projection)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppms_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_guidance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub naming_history: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incorrect_terms_raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translatable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translation_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_price_list: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_sap_prefix: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forbid_abbreviation: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_lowercase: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mappings: Option<Vec<NamingTermMappingItem>>,

    // Match ranking metadata
    pub match_reason: String,
    pub score: i32,
}

impl NamingLookupHit {
    /// Project a [`NamingEntry`] into a public or author [`NamingLookupHit`].
    pub fn from_entry(
        entry: &NamingEntry,
        match_reason: String,
        score: i32,
        include_author_fields: bool,
    ) -> Self {
        let mut hit = Self {
            request_id: entry.request_id.clone(),
            slug: entry.slug.clone(),
            canonical_name: entry.canonical_name.clone(),
            name_type: entry.name_type.clone(),
            product_category: entry.product_category.clone(),
            approved_abbreviation: entry.approved_abbreviation.clone(),
            descriptors: entry.descriptors.clone(),
            trademark: entry.trademark.clone(),
            definition: entry.definition.clone(),
            formerly_known_as: entry.formerly_known_as.clone(),
            short_tooltip: entry.short_tooltip.clone(),
            public_docs_url: entry.public_docs_url.clone(),
            brand_url: None,
            ppms_number: None,
            usage_guidance: None,
            usage_notes: None,
            naming_history: None,
            incorrect_terms_raw: None,
            translatable: None,
            translation_note: None,
            on_price_list: None,
            forbid_sap_prefix: None,
            forbid_abbreviation: None,
            requires_lowercase: None,
            mappings: None,
            match_reason,
            score,
        };

        if include_author_fields {
            hit.brand_url = entry.brand_url.clone();
            hit.ppms_number = entry.ppms_number.clone();
            hit.usage_guidance = entry.usage_guidance.clone();
            hit.usage_notes = entry.usage_notes.clone();
            hit.naming_history = entry.naming_history.clone();
            hit.incorrect_terms_raw = entry.incorrect_terms_raw.clone();
            hit.translatable = entry.translatable.clone();
            hit.translation_note = entry.translation_note.clone();
            hit.on_price_list = entry.on_price_list;
            hit.forbid_sap_prefix = Some(entry.forbid_sap_prefix);
            hit.forbid_abbreviation = Some(entry.forbid_abbreviation);
            hit.requires_lowercase = Some(entry.requires_lowercase);
            hit.mappings = Some(entry.mappings.clone());
        }

        hit
    }
}

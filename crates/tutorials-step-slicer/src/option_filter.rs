//! Pure OPTION-block variant filter for tutorial markdown source.
//!
//! Direct port of `packages/mcp/option-filter.js` (plus the fail-open JSON
//! parser from `handleGetTutorialStep`).
//!
//! OPTION block syntax (Hugo shortcode / tutorial parser v2):
//! ```text
//! [OPTION BEGIN [Label] sync=key]
//! ... content ...
//! [OPTION END]
//! ```
//!
//! When a `variants` preference map is provided (e.g. `{"runtime": "java"}`)
//! and a consecutive group of OPTION blocks carries a `sync=key` attribute
//! whose key exists in `variants` with a recognized alias matching a block in
//! that group, only the matching variant's inner content is emitted (without
//! OPTION markers or headings). Otherwise every block in the group is emitted
//! with `#### Option: <label>` headers. Non-OPTION prose passes through verbatim.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

/// Caller variant preferences keyed by lowercase sync key (e.g. `"runtime"` -> `"java"`).
pub type VariantPreferences = HashMap<String, String>;

/// Preset alias tables matching `packages/mcp/option-filter.js` (`SYNC_PRESETS`).
const RUNTIME_PRESETS: &[(&str, &[&str])] = &[
    (
        "Node.js",
        &[
            "node",
            "nodejs",
            "node.js",
            "javascript",
            "typescript",
            "cap node.js",
        ],
    ),
    ("Java", &["java", "cap java", "spring"]),
    ("Python", &["python", "py"]),
];

const ACCOUNT_PRESETS: &[(&str, &[&str])] = &[
    ("Trial", &["trial", "btp trial", "trial account"]),
    ("Free Tier", &["free tier"]),
    (
        "Enterprise",
        &["enterprise", "pay-as-you-go", "payg", "cpea", "btpea"],
    ),
];

const IDE_PRESETS: &[(&str, &[&str])] = &[
    (
        "BAS",
        &[
            "bas",
            "business application studio",
            "sap bas",
            "sap business application studio",
        ],
    ),
    ("VS Code", &["vs code", "visual studio code", "vscode"]),
];

static BEGIN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[OPTION BEGIN \[([^\]]+)\]([^\]]*)\]").unwrap());
static END_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\[OPTION END\]").unwrap());
static SYNC_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"sync=(\S+)").unwrap());

/// Parse an optional JSON object string (e.g. `r#"{"runtime":"java"}"#`) into a
/// lowercase key -> value map.
///
/// Fail-open: `None`, empty input, malformed JSON, non-object JSON values
/// (arrays, primitives, null), and non-string property values are ignored.
pub fn parse_variants_json(raw: Option<&str>) -> VariantPreferences {
    let Some(s) = raw else {
        return VariantPreferences::new();
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return VariantPreferences::new();
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
    else {
        return VariantPreferences::new();
    };

    let mut out = VariantPreferences::with_capacity(map.len());
    for (k, v) in map {
        if let Some(val) = v.as_str() {
            let key = k.trim().to_lowercase();
            let val_trimmed = val.trim();
            if !key.is_empty() && !val_trimmed.is_empty() {
                out.insert(key, val_trimmed.to_string());
            }
        }
    }
    out
}

/// Return the canonical label for `value` within a recognized `sync_key` preset
/// (`runtime`, `account`, `ide`). Case-insensitive; returns `None` when either
/// the preset key or value alias is unrecognized.
pub fn canonicalize_variant(sync_key: &str, value: &str) -> Option<&'static str> {
    let key = sync_key.trim().to_lowercase();
    let table: &[(&str, &[&str])] = match key.as_str() {
        "runtime" => RUNTIME_PRESETS,
        "account" => ACCOUNT_PRESETS,
        "ide" => IDE_PRESETS,
        _ => return None,
    };

    let lower_val = value.trim().to_lowercase();
    for &(canonical, aliases) in table {
        if aliases.iter().any(|&alias| alias == lower_val) {
            return Some(canonical);
        }
    }
    None
}

#[derive(Debug)]
struct OptionBlock<'a> {
    label: String,
    sync_key: Option<String>,
    lines: Vec<&'a str>,
}

#[derive(Debug)]
enum Segment<'a> {
    Text(Vec<&'a str>),
    Group(Vec<OptionBlock<'a>>),
}

/// Parse markdown into alternating segments of non-OPTION text and OPTION groups
/// (consecutive OPTION blocks separated by at most blank lines).
fn parse_segments(markdown: &str) -> Vec<Segment<'_>> {
    let lines: Vec<&str> = markdown.split('\n').collect();
    let mut segments: Vec<Segment<'_>> = Vec::new();

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let clean_line = line.trim_end_matches('\r');
        let Some(begin_caps) = BEGIN_RE.captures(clean_line) else {
            if let Some(Segment::Text(text_lines)) = segments.last_mut() {
                text_lines.push(line);
            } else {
                segments.push(Segment::Text(vec![line]));
            }
            i += 1;
            continue;
        };

        let label = begin_caps[1].trim().to_string();
        let attrs = begin_caps[2].trim();
        let sync_key = SYNC_RE.captures(attrs).map(|c| c[1].to_string());

        let mut block_lines = Vec::new();
        i += 1; // move past [OPTION BEGIN ...]
        while i < lines.len() && !END_RE.is_match(lines[i].trim_end_matches('\r')) {
            block_lines.push(lines[i]);
            i += 1;
        }
        if i < lines.len() {
            i += 1; // skip [OPTION END]
        }

        let block = OptionBlock {
            label,
            sync_key,
            lines: block_lines,
        };

        // Consecutive OPTION blocks (with only blank lines in between) belong to
        // the SAME group, matching `packages/mcp/option-filter.js`.
        match segments.last() {
            Some(Segment::Group(_)) => {
                if let Some(Segment::Group(blocks)) = segments.last_mut() {
                    blocks.push(block);
                }
            }
            Some(Segment::Text(text_lines)) => {
                let all_blank = text_lines.iter().all(|l| l.trim().is_empty());
                if all_blank {
                    let prev_is_group = segments.len() >= 2
                        && matches!(segments[segments.len() - 2], Segment::Group(_));
                    segments.pop(); // drop blank separator
                    if prev_is_group {
                        if let Some(Segment::Group(blocks)) = segments.last_mut() {
                            blocks.push(block);
                        }
                    } else {
                        segments.push(Segment::Group(vec![block]));
                    }
                } else {
                    segments.push(Segment::Group(vec![block]));
                }
            }
            None => {
                segments.push(Segment::Group(vec![block]));
            }
        }
    }

    segments
}

/// Look up a sync key in `variants` (exact match first, then case-insensitive fallback).
fn lookup_preference<'a>(variants: &'a VariantPreferences, sync_key: &str) -> Option<&'a str> {
    if let Some(val) = variants.get(sync_key) {
        return Some(val.as_str());
    }
    let lower = sync_key.to_lowercase();
    if let Some(val) = variants.get(&lower) {
        return Some(val.as_str());
    }
    variants
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(sync_key))
        .map(|(_, v)| v.as_str())
}

/// Filter OPTION-block variants in tutorial markdown by the given preferences.
///
/// - Consecutive OPTION blocks separated only by blank lines form a group.
/// - Non-OPTION lines pass through verbatim.
/// - When a group has a recognized `sync=` key AND `variants` provides a
///   preference that canonicalizes to a value matching at least one block in
///   the group, only the matching block(s)' inner content is emitted (without
///   OPTION markers or headers).
/// - Otherwise every block in the group is emitted with `#### Option: <label>`
///   headers.
pub fn filter_variants(markdown: &str, variants: &VariantPreferences) -> String {
    if markdown.is_empty() {
        return String::new();
    }

    let segments = parse_segments(markdown);
    let mut output_parts: Vec<String> = Vec::new();

    for seg in segments {
        match seg {
            Segment::Text(lines) => {
                output_parts.push(lines.join("\n"));
            }
            Segment::Group(blocks) => {
                let mut preference: Option<(&str, &'static str)> = None;

                for block in &blocks {
                    let Some(sync_key) = block.sync_key.as_deref() else {
                        continue;
                    };
                    let Some(pref_value) = lookup_preference(variants, sync_key) else {
                        continue;
                    };
                    if pref_value.trim().is_empty() {
                        continue;
                    }
                    if let Some(canonical) = canonicalize_variant(sync_key, pref_value) {
                        preference = Some((sync_key, canonical));
                        break; // First matching sync key wins.
                    }
                }

                if let Some((pref_key, pref_canonical)) = preference {
                    let matches: Vec<&OptionBlock<'_>> = blocks
                        .iter()
                        .filter(|b| {
                            b.sync_key.as_deref() == Some(pref_key)
                                && canonicalize_variant(pref_key, &b.label) == Some(pref_canonical)
                        })
                        .collect();

                    if !matches.is_empty() {
                        for m in matches {
                            output_parts.push(m.lines.join("\n"));
                        }
                        continue;
                    }
                }

                // Fallback: no preference applied or no block matched -> emit all with headers.
                for b in &blocks {
                    output_parts.push(format!("#### Option: {}", b.label));
                    output_parts.push(b.lines.join("\n"));
                }
            }
        }
    }

    output_parts.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNC_RUNTIME_MD: &str = "\
Some intro text.

[OPTION BEGIN [Java] sync=runtime]
Run `mvn spring-boot:run`.
[OPTION END]

[OPTION BEGIN [Node.js] sync=runtime]
Run `npm start`.
[OPTION END]

Some footer text.";

    #[test]
    fn canonicalize_runtime_aliases() {
        for alias in [
            "Node",
            "node",
            "NodeJS",
            "Node.js",
            "JavaScript",
            "TypeScript",
            "CAP Node.js",
        ] {
            assert_eq!(canonicalize_variant("runtime", alias), Some("Node.js"));
        }
        for alias in ["Java", "java", "CAP Java", "Spring"] {
            assert_eq!(canonicalize_variant("runtime", alias), Some("Java"));
        }
        for alias in ["Python", "python", "py", " PY "] {
            assert_eq!(canonicalize_variant("runtime", alias), Some("Python"));
        }
        assert_eq!(canonicalize_variant("runtime", "Rust"), None);
    }

    #[test]
    fn canonicalize_account_and_ide_aliases() {
        assert_eq!(canonicalize_variant("account", "Trial"), Some("Trial"));
        assert_eq!(canonicalize_variant("account", "BTP Trial"), Some("Trial"));
        assert_eq!(
            canonicalize_variant("account", "trial account"),
            Some("Trial")
        );
        assert_eq!(
            canonicalize_variant("account", "Free Tier"),
            Some("Free Tier")
        );
        for alias in ["Enterprise", "Pay-As-You-Go", "PAYG", "CPEA", "BTPEA"] {
            assert_eq!(canonicalize_variant("account", alias), Some("Enterprise"));
        }

        for alias in [
            "BAS",
            "Business Application Studio",
            "SAP BAS",
            "SAP Business Application Studio",
        ] {
            assert_eq!(canonicalize_variant("ide", alias), Some("BAS"));
        }
        for alias in ["VS Code", "Visual Studio Code", "VSCode", "vscode"] {
            assert_eq!(canonicalize_variant("ide", alias), Some("VS Code"));
        }
        assert_eq!(canonicalize_variant("unknown", "Java"), None);
    }

    #[test]
    fn parse_variants_json_valid_and_fail_open() {
        let parsed = parse_variants_json(Some(r#"{"Runtime": "Java", "IDE": "vscode"}"#));
        assert_eq!(parsed.get("runtime").map(String::as_str), Some("Java"));
        assert_eq!(parsed.get("ide").map(String::as_str), Some("vscode"));

        // Fail-open cases
        assert!(parse_variants_json(None).is_empty());
        assert!(parse_variants_json(Some("")).is_empty());
        assert!(parse_variants_json(Some("{bad json")).is_empty());
        assert!(parse_variants_json(Some(r#"["java"]"#)).is_empty());
        assert!(parse_variants_json(Some("null")).is_empty());
        assert!(parse_variants_json(Some("42")).is_empty());

        // Non-string values skipped
        let mixed = parse_variants_json(Some(r#"{"runtime":"node","count":3,"flag":true}"#));
        assert_eq!(mixed.len(), 1);
        assert_eq!(mixed.get("runtime").map(String::as_str), Some("node"));
    }

    #[test]
    fn filter_variants_matches_preference_and_strips_markers() {
        let mut prefs = VariantPreferences::new();
        prefs.insert("runtime".into(), "java".into());

        let result = filter_variants(SYNC_RUNTIME_MD, &prefs);
        assert!(result.contains("Run `mvn spring-boot:run`."));
        assert!(!result.contains("Run `npm start`."));
        assert!(!result.contains("[OPTION BEGIN"));
        assert!(!result.contains("[OPTION END]"));
        assert!(!result.contains("#### Option:"));
        assert!(result.contains("Some intro text."));
        assert!(result.contains("Some footer text."));
    }

    #[test]
    fn filter_variants_matches_alias() {
        let mut prefs = VariantPreferences::new();
        prefs.insert("runtime".into(), "typescript".into());

        let result = filter_variants(SYNC_RUNTIME_MD, &prefs);
        assert!(result.contains("Run `npm start`."));
        assert!(!result.contains("Run `mvn spring-boot:run`."));
    }

    #[test]
    fn filter_variants_empty_or_unmatched_emits_option_headers() {
        let empty = VariantPreferences::new();
        let res_empty = filter_variants(SYNC_RUNTIME_MD, &empty);
        assert!(res_empty.contains("#### Option: Java"));
        assert!(res_empty.contains("Run `mvn spring-boot:run`."));
        assert!(res_empty.contains("#### Option: Node.js"));
        assert!(res_empty.contains("Run `npm start`."));
        assert!(!res_empty.contains("[OPTION BEGIN"));
        assert!(!res_empty.contains("[OPTION END]"));

        // Unmatched preference value (Python not present in group)
        let mut py = VariantPreferences::new();
        py.insert("runtime".into(), "python".into());
        let res_py = filter_variants(SYNC_RUNTIME_MD, &py);
        assert!(res_py.contains("#### Option: Java"));
        assert!(res_py.contains("#### Option: Node.js"));
    }

    #[test]
    fn filter_variants_preserves_plain_prose_verbatim() {
        let plain = "Just plain text.\n\nNo options here.\n";
        let mut prefs = VariantPreferences::new();
        prefs.insert("runtime".into(), "java".into());
        assert_eq!(filter_variants(plain, &prefs), plain);
    }

    #[test]
    fn filter_variants_mixed_sync_and_nonsync_groups() {
        let md = "\
[OPTION BEGIN [Java] sync=runtime]
Java content.
[OPTION END]

[OPTION BEGIN [Node.js] sync=runtime]
Node content.
[OPTION END]

Gap paragraph.

[OPTION BEGIN [Trial]]
Trial account.
[OPTION END]

[OPTION BEGIN [Free Tier]]
Free tier.
[OPTION END]";

        let mut prefs = VariantPreferences::new();
        prefs.insert("runtime".into(), "spring".into());
        let result = filter_variants(md, &prefs);
        assert!(result.contains("Java content."));
        assert!(!result.contains("Node content."));
        assert!(result.contains("Gap paragraph."));
        assert!(result.contains("#### Option: Trial"));
        assert!(result.contains("Trial account."));
        assert!(result.contains("#### Option: Free Tier"));
        assert!(result.contains("Free tier."));
    }
}

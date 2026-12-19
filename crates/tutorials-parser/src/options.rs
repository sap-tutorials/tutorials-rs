//! `[OPTION BEGIN [Label] sync=key] ... [OPTION END]` group parser, OS classifier,
//! synced-tab preset engine, and Hugo shortcode emitter.
//!
//! Parity port of `scripts/parsers/options.ts`, `scripts/parsers/os-classifier.ts`,
//! and `scripts/parsers/sync-presets.ts`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::frontmatter::CustomSyncGroup;
use crate::md_grammar::{LineKind, classify_lines, slugify};
use crate::models::ParserError;
use crate::steps::parse_step_heading_attrs;

/// Canonical OS list in deterministic UI order.
pub const OS_VALUES: &[&str] = &["Windows", "macOS", "Linux", "BAS"];

/// Configuration passed to [`convert_option_blocks`].
#[derive(Debug, Clone, Default)]
pub struct OptionConvertConfig {
    pub os_overrides: BTreeMap<String, String>,
    pub sync_tabs: Option<String>,
    pub sync_overrides: BTreeMap<String, String>,
    pub sync_groups: BTreeMap<String, CustomSyncGroup>,
}

/// Output returned by [`convert_option_blocks`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionConvertResult {
    pub content: String,
    pub has_os_options: bool,
    pub os_list: Vec<String>,
    pub sync_keys_used: Vec<String>,
    pub warnings: Vec<String>,
}

// ─── OS Classifier (`os-classifier.ts`) ─────────────────────────────────────

struct OsRule {
    re: Regex,
    oses: &'static [&'static str],
}

static OS_RULES: LazyLock<Vec<OsRule>> = LazyLock::new(|| {
    vec![
        OsRule {
            re: Regex::new(r"(?i)^(mac\s*(?:os)?|os\s*x)\s*(?:and|&|/|,)\s*linux$").unwrap(),
            oses: &["macOS", "Linux"],
        },
        OsRule {
            re: Regex::new(r"(?i)^linux\s*(?:and|&|/|,)\s*(?:mac\s*(?:os)?|os\s*x)$").unwrap(),
            oses: &["Linux", "macOS"],
        },
        OsRule {
            re: Regex::new(
                r"(?i)^(?:windows|win)\s*(?:and|&|/|,)\s*(?:mac\s*(?:os)?|os\s*x)\s*(?:and|&|/|,)\s*linux$",
            )
            .unwrap(),
            oses: &["Windows", "macOS", "Linux"],
        },
        OsRule {
            re: Regex::new(
                r"(?i)^(?:windows|win)\s*(?:and|&|/|,)\s*linux\s*(?:and|&|/|,)\s*(?:mac\s*(?:os)?|os\s*x)$",
            )
            .unwrap(),
            oses: &["Windows", "Linux", "macOS"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:windows|win)\s*(?:and|&|/|,)\s*(?:mac\s*(?:os)?|os\s*x)$")
                .unwrap(),
            oses: &["Windows", "macOS"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:mac\s*(?:os)?|os\s*x)\s*(?:and|&|/|,)\s*(?:windows|win)$")
                .unwrap(),
            oses: &["macOS", "Windows"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:windows|win)\s*(?:and|&|/|,)\s*linux$").unwrap(),
            oses: &["Windows", "Linux"],
        },
        OsRule {
            re: Regex::new(r"(?i)^linux\s*(?:and|&|/|,)\s*(?:windows|win)$").unwrap(),
            oses: &["Linux", "Windows"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:mac\s*os|macos|mac|os\s*x|darwin)$").unwrap(),
            oses: &["macOS"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:windows|win|win32|win64)$").unwrap(),
            oses: &["Windows"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:linux|ubuntu|debian|fedora|unix)$").unwrap(),
            oses: &["Linux"],
        },
        OsRule {
            re: Regex::new(r"(?i)^(?:bas|business\s*application\s*studio|sap\s*bas)$").unwrap(),
            oses: &["BAS"],
        },
    ]
});

/// Classify a single option tab label into canonical OSes, if recognized.
#[must_use]
pub fn classify_os_tab(label: &str) -> Option<Vec<&'static str>> {
    let trimmed = label.trim();
    for rule in OS_RULES.iter() {
        if rule.re.is_match(trimmed) {
            return Some(rule.oses.to_vec());
        }
    }
    None
}

fn classify_os_group(labels: &[&str], force: bool) -> Option<HashMap<String, Vec<&'static str>>> {
    let mut assignments = HashMap::new();
    let mut distinct = HashSet::new();
    for &label in labels {
        let oses = classify_os_tab(label)?;
        for &os in &oses {
            distinct.insert(os);
        }
        assignments.insert(label.to_string(), oses);
    }
    if !force && distinct.len() < 2 {
        return None;
    }
    Some(assignments)
}

// ─── Sync Presets (`sync-presets.ts`) ───────────────────────────────────────

const BUILT_IN_PRESET_KEYS: &[&str] = &["runtime", "account", "ide"];

const RUNTIME_PRESET: &[(&str, &[&str])] = &[
    (
        "Node.js",
        &[
            "Node",
            "NodeJS",
            "Node.js",
            "JavaScript",
            "TypeScript",
            "CAP Node.js",
        ],
    ),
    ("Java", &["Java", "CAP Java", "Spring"]),
    ("Python", &["Python"]),
];

const ACCOUNT_PRESET: &[(&str, &[&str])] = &[
    ("Trial", &["Trial", "BTP Trial", "Trial account"]),
    ("Free Tier", &["Free Tier"]),
    (
        "Enterprise",
        &["Enterprise", "Pay-As-You-Go", "PAYG", "CPEA", "BTPEA"],
    ),
];

const IDE_PRESET: &[(&str, &[&str])] = &[
    ("BAS", &["BAS", "Business Application Studio", "SAP BAS"]),
    ("VS Code", &["VS Code", "Visual Studio Code", "VSCode"]),
];

fn preset_table(key: &str) -> Option<&'static [(&'static str, &'static [&'static str])]> {
    match key {
        "runtime" => Some(RUNTIME_PRESET),
        "account" => Some(ACCOUNT_PRESET),
        "ide" => Some(IDE_PRESET),
        _ => None,
    }
}

/// Resolve a tab label to its canonical value within a built-in sync preset.
#[must_use]
pub fn canonical_for_sync_label(key: &str, label: &str) -> Option<&'static str> {
    let table = preset_table(key)?;
    let lower = label.trim().to_ascii_lowercase();
    for &(canonical, aliases) in table {
        for &alias in aliases {
            if alias.to_ascii_lowercase() == lower {
                return Some(canonical);
            }
        }
    }
    None
}

fn classify_group_to_preset(labels: &[&str]) -> Option<&'static str> {
    if labels.is_empty() {
        return None;
    }
    let mut assigned: Option<&'static str> = None;
    for &label in labels {
        let mut found = None;
        for &key in BUILT_IN_PRESET_KEYS {
            if canonical_for_sync_label(key, label).is_some() {
                found = Some(key);
                break;
            }
        }
        let preset_key = found?;
        if let Some(prev) = assigned {
            if prev != preset_key {
                return None;
            }
        } else {
            assigned = Some(preset_key);
        }
    }
    assigned
}

// ─── Option Block Parsing & Shortcode Conversion (`options.ts`) ─────────────

static OPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\[OPTION BEGIN \[([^\]]+)\](?:\s+sync=([a-z][a-z0-9-]*))?\][ \t]*\n([\s\S]*?)\[OPTION END\]",
    )
    .unwrap()
});

static WRAPPER_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\{\{[<%]\s*/?\s*(?:os-options|os-panel|option-tabs|tab)\b)").unwrap()
});

struct RawOptionMatch {
    start: usize,
    end: usize,
    tab_name: String,
    sync_key: Option<String>,
    content: String,
}

fn line_of_index(content: &str, index: usize) -> usize {
    content[..index.min(content.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

fn prior_step_slug(content: &str, index: usize) -> Option<String> {
    let before = &content[..index.min(content.len())];
    let classes = classify_lines(before);
    let lines: Vec<&str> = before.split('\n').collect();
    let mut last: Option<String> = None;
    for (i, line) in lines.iter().enumerate() {
        if classes[i].kind == LineKind::Heading && classes[i].level == 3 {
            let trimmed = line.trim_start();
            let raw_title = trimmed
                .strip_prefix("###")
                .map_or(trimmed, |s| s.trim_start())
                .trim_end();
            let parsed_title = parse_step_heading_attrs(raw_title)
                .map(|a| a.title)
                .unwrap_or_else(|_| raw_title.to_string());
            last = Some(parsed_title);
        }
    }
    last.map(|t| slugify(&t))
}

/// Strip common leading indentation shared by all non-blank lines, then drop
/// leading and trailing blank lines.
#[must_use]
pub fn dedent_block(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let mut min_indent: Option<usize> = None;
    for line in &lines {
        if line.trim().is_empty() {
            continue;
        }
        let ind = line
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        min_indent = Some(min_indent.map_or(ind, |m| m.min(ind)));
    }
    let min = min_indent.unwrap_or(0);
    let mut dedented: Vec<&str> = if min == 0 {
        lines
    } else {
        lines
            .into_iter()
            .map(|l| if l.trim().is_empty() { l } else { &l[min..] })
            .collect()
    };
    while dedented.first().is_some_and(|l| l.trim().is_empty()) {
        dedented.remove(0);
    }
    while dedented.last().is_some_and(|l| l.trim().is_empty()) {
        dedented.pop();
    }
    dedented.join("\n")
}

fn indent_wrapper_lines(block: &str, indent: &str) -> String {
    block
        .split('\n')
        .map(|line| {
            if WRAPPER_LINE_RE.is_match(line) {
                format!("{indent}{line}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn resolve_group_sync_key(
    group: &[&RawOptionMatch],
    step_slug: Option<&str>,
    cfg: &OptionConvertConfig,
    content: &str,
    first_start: usize,
) -> Result<Option<String>, ParserError> {
    let line = line_of_index(content, first_start);

    // 1. Collect explicit sync= keys from the group
    let mut unique_keys: Vec<&str> = Vec::new();
    for entry in group {
        if let Some(k) = entry.sync_key.as_deref()
            && !unique_keys.contains(&k)
        {
            unique_keys.push(k);
        }
    }
    if unique_keys.len() > 1 {
        return Err(ParserError::InvalidOptionSync(format!(
            "[options] conflicting sync= keys in one option group at line {line}: {}. Only the first block needs sync=; other blocks must omit it or use the same key.",
            unique_keys.join(", ")
        )));
    }
    let explicit_key = unique_keys.first().copied();

    // 1b. Validate explicit key BEFORE syncOverrides
    if let Some(key) = explicit_key {
        let is_built_in = BUILT_IN_PRESET_KEYS.contains(&key);
        let is_declared = cfg.sync_groups.contains_key(key);
        if !is_built_in && !is_declared {
            return Err(ParserError::InvalidOptionSync(format!(
                "[options] sync key \"{key}\" at line {line} is not a built-in preset ({}) and is not declared in syncGroups.",
                BUILT_IN_PRESET_KEYS.join(", ")
            )));
        }
    }

    // 2. Per-step syncOverrides
    let step_override = step_slug
        .and_then(|s| cfg.sync_overrides.get(s))
        .map(String::as_str);
    if step_override == Some("none") {
        return Ok(None);
    }
    let forced_key = step_override.filter(|&v| v != "none");

    // 3. Priority: forced > explicit > auto
    let mut effective_key = forced_key.or(explicit_key).map(ToString::to_string);

    if effective_key.is_none() && cfg.sync_tabs.as_deref() == Some("auto") {
        let labels: Vec<&str> = group.iter().map(|e| e.tab_name.as_str()).collect();
        if let Some(preset) = classify_group_to_preset(&labels) {
            effective_key = Some(preset.to_string());
        }
    }

    let Some(final_key) = effective_key else {
        return Ok(None);
    };

    // 4. Validate final effective key
    let is_built_in = BUILT_IN_PRESET_KEYS.contains(&final_key.as_str());
    let is_declared = cfg.sync_groups.contains_key(&final_key);
    if !is_built_in && !is_declared {
        return Err(ParserError::InvalidOptionSync(format!(
            "[options] sync key \"{final_key}\" at line {line} is not a built-in preset ({}) and is not declared in syncGroups.",
            BUILT_IN_PRESET_KEYS.join(", ")
        )));
    }

    Ok(Some(final_key))
}

fn compute_sync_value(tab_name: &str, sync_key: &str) -> String {
    canonical_for_sync_label(sync_key, tab_name)
        .map_or_else(|| tab_name.to_string(), ToString::to_string)
}

/// Convert `[OPTION BEGIN [Label] sync=key] ... [OPTION END]` groups into Hugo
/// `{{< os-options >}}` / `{{% option-tabs %}}` shortcodes.
pub fn convert_option_blocks(
    content: &str,
    cfg: &OptionConvertConfig,
) -> Result<OptionConvertResult, ParserError> {
    if !content.contains("[OPTION BEGIN") {
        return Ok(OptionConvertResult {
            content: content.to_string(),
            ..Default::default()
        });
    }

    // Collect matches outside fenced code blocks
    let classes = classify_lines(content);
    let mut line_starts = vec![0usize];
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' {
            line_starts.push(idx + 1);
        }
    }

    let line_idx_of = |byte_pos: usize| -> usize {
        match line_starts.binary_search(&byte_pos) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        }
    };

    let mut matches: Vec<RawOptionMatch> = Vec::new();
    for caps in OPTION_RE.captures_iter(content) {
        let full = caps.get(0).unwrap();
        let lidx = line_idx_of(full.start());
        if matches!(classes.get(lidx).map(|c| c.kind), Some(LineKind::Code)) {
            continue;
        }
        matches.push(RawOptionMatch {
            start: full.start(),
            end: full.end(),
            tab_name: caps[1].to_string(),
            sync_key: caps.get(2).map(|m| m.as_str().to_string()),
            content: caps[3].trim_end().to_string(),
        });
    }

    if matches.is_empty() {
        return Ok(OptionConvertResult {
            content: content.to_string(),
            ..Default::default()
        });
    }

    // Group consecutive blocks separated only by whitespace
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    for i in 0..matches.len() {
        if let Some(&prev_idx) = current.last() {
            let gap = content[matches[prev_idx].end..matches[i].start].trim();
            if !gap.is_empty() {
                groups.push(std::mem::take(&mut current));
            }
        }
        current.push(i);
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut has_os_options = false;
    let mut os_set: HashSet<&'static str> = HashSet::new();
    let mut sync_keys_used: BTreeSet<String> = BTreeSet::new();
    let mut resolved_step_slugs: HashSet<String> = HashSet::new();
    let mut warnings: Vec<String> = Vec::new();

    // Process groups in reverse so byte offsets remain valid
    let mut result = content.to_string();
    for group_indices in groups.iter().rev() {
        let group: Vec<&RawOptionMatch> = group_indices.iter().map(|&idx| &matches[idx]).collect();
        let start = group.first().unwrap().start;
        let end = group.last().unwrap().end;

        let line_start = result[..start].rfind('\n').map_or(0, |p| p + 1);
        let prefix = &result[line_start..start];
        let block_indent = if prefix.bytes().all(|b| b == b' ' || b == b'\t') {
            prefix.to_string()
        } else {
            String::new()
        };

        let labels: Vec<&str> = group.iter().map(|e| e.tab_name.as_str()).collect();
        let step_slug = prior_step_slug(content, start);
        if let Some(ref slug) = step_slug {
            resolved_step_slugs.insert(slug.clone());
        }
        let os_override = step_slug
            .as_deref()
            .and_then(|s| cfg.os_overrides.get(s))
            .map(String::as_str);

        let os_decision = match os_override {
            Some("regular") => None,
            Some("os") => {
                let d = classify_os_group(&labels, true);
                if d.is_none()
                    && let Some(ref s) = step_slug
                {
                    warnings.push(format!(
                        "[options] osOverrides: 'os' on step \"{s}\" fell back to regular — no classifier rule matched: {}",
                        labels.join(", ")
                    ));
                }
                d
            }
            _ => classify_os_group(&labels, false),
        };

        let mut replacement = if let Some(assignments) = os_decision {
            has_os_options = true;
            let mut panels = Vec::new();
            for entry in &group {
                if let Some(oses) = assignments.get(&entry.tab_name) {
                    for &os in oses {
                        os_set.insert(os);
                        panels.push(format!(
                            "{{{{< os-panel os=\"{os}\" >}}}}\n\n{}\n\n{{{{< /os-panel >}}}}",
                            dedent_block(&entry.content)
                        ));
                    }
                }
            }
            format!(
                "{{{{< os-options >}}}}\n{}\n{{{{< /os-options >}}}}",
                panels.join("\n")
            )
        } else {
            let sync_key =
                resolve_group_sync_key(&group, step_slug.as_deref(), cfg, content, start)?;
            if let Some(ref k) = sync_key {
                sync_keys_used.insert(k.clone());
            }

            let tab_names = group
                .iter()
                .map(|b| b.tab_name.as_str())
                .collect::<Vec<_>>()
                .join(",");
            let sync_tabs_attr = sync_key
                .as_deref()
                .map_or_else(String::new, |k| format!(r#" sync="{k}""#));
            let sync_values_attr = sync_key.as_deref().map_or_else(String::new, |k| {
                let vals = group
                    .iter()
                    .map(|b| compute_sync_value(&b.tab_name, k))
                    .collect::<Vec<_>>()
                    .join(",");
                format!(r#" syncValues="{vals}""#)
            });
            let tabs = group
                .iter()
                .enumerate()
                .map(|(idx, b)| {
                    let sv_attr = sync_key.as_deref().map_or_else(String::new, |k| {
                        format!(r#" syncValue="{}""#, compute_sync_value(&b.tab_name, k))
                    });
                    format!(
                        "{{{{% tab index=\"{idx}\" name=\"{}\"{sv_attr} %}}}}\n\n{}\n\n{{{{% /tab %}}}}",
                        b.tab_name,
                        dedent_block(&b.content)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");

            format!(
                "{{{{% option-tabs tabs=\"{tab_names}\"{sync_tabs_attr}{sync_values_attr} %}}}}\n{tabs}\n{{{{% /option-tabs %}}}}"
            )
        };

        if !block_indent.is_empty() {
            replacement = indent_wrapper_lines(&replacement, &block_indent);
        }

        let after_raw = result[end..].to_string();
        let mut rebuilt = String::with_capacity(result.len() + replacement.len());
        rebuilt.push_str(&result[..line_start]);
        rebuilt.push_str(&replacement);

        // Dedent trailing 4-space / tab-indented substep continuation lines (#2820)
        let mut stopped = false;
        let tail_lines: Vec<&str> = after_raw.split('\n').collect();
        let mut dedented_tail = Vec::with_capacity(tail_lines.len());
        for line in tail_lines {
            if stopped || line.trim().is_empty() {
                dedented_tail.push(line);
                continue;
            }
            if let Some(stripped) = line.strip_prefix("    ") {
                dedented_tail.push(stripped);
            } else if let Some(stripped) = line.strip_prefix('\t') {
                dedented_tail.push(stripped);
            } else {
                stopped = true;
                dedented_tail.push(line);
            }
        }
        rebuilt.push_str(&dedented_tail.join("\n"));
        result = rebuilt;
    }

    // Warn on unmatched osOverrides keys
    let unmatched: Vec<&str> = cfg
        .os_overrides
        .keys()
        .filter(|k| !resolved_step_slugs.contains(k.as_str()))
        .map(String::as_str)
        .collect();
    if !unmatched.is_empty() {
        warnings.push(format!(
            "[options] osOverrides has unmatched step slug(s): {}",
            unmatched.join(", ")
        ));
    }

    let os_list: Vec<String> = OS_VALUES
        .iter()
        .filter(|&&os| os_set.contains(os))
        .map(|&s| s.to_string())
        .collect();

    Ok(OptionConvertResult {
        content: result,
        has_os_options,
        os_list,
        sync_keys_used: sync_keys_used.into_iter().collect(),
        warnings,
    })
}

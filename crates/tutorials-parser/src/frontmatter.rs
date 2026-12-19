//! Frontmatter extraction, raw-markdown pre-cleanups, section extraction
//! (`## You will learn`, `## Prerequisites`), and pre-step intro extraction.
//!
//! Parity port of `scripts/parsers/frontmatter.ts`, `scripts/parsers/intro.ts`,
//! and `scripts/parsers/frontmatter-utils.ts`.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use url::Url;
use yaml_rust2::{Yaml, YamlLoader};

use crate::md_grammar::{
    LineKind, classify_lines, is_thematic_break, multiline_html_comment_flags,
    normalize_line_endings,
};
use crate::models::{ParserError, TutorialFrontmatter, TutorialVariable, VariableDefault};
use crate::variables::PlaceholderDef;

/// Custom sync-group declaration from frontmatter `syncGroups:`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomSyncGroup {
    pub label: String,
    pub values: Vec<String>,
    pub aliases: BTreeMap<String, Vec<String>>,
    pub default: Option<String>,
}

/// Complete output of [`extract_frontmatter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmatterExtraction {
    pub frontmatter: TutorialFrontmatter,
    pub you_will_learn: Vec<String>,
    pub prerequisites: Option<String>,
    pub body: String,
    pub warnings: Vec<String>,
    pub explicit_placeholders: Vec<PlaceholderDef>,
    pub os_overrides: BTreeMap<String, String>,
    pub sync_overrides: BTreeMap<String, String>,
    pub sync_groups: BTreeMap<String, CustomSyncGroup>,
}

static FIRST_INT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-?\d+").unwrap());
static H1_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^# (.+)$").unwrap());
static DESC_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)<!--\s*description\s*-->\s*(.+)$").unwrap());
static YAML_KEY_BRACKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(\w+):(\[)").unwrap());
static BULLET_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*-\s+(.*)$").unwrap());
static V1_STEP_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[ACCORDION-BEGIN \[Step \d+:\s*\]\(.+?\)\]").unwrap());
static DESC_MARKER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<!--\s*description\s*-->").unwrap());

/// Resolve git merge conflict markers (`<<<<<<< ...`, `=======`, `>>>>>>> ...`),
/// keeping the "ours" (HEAD) side.
#[must_use]
pub fn resolve_merge_conflicts_ours(md: &str) -> String {
    if !md.contains("<<<<<<<") {
        return md.to_string();
    }
    let lines: Vec<&str> = md.split('\n').collect();
    let mut out: Vec<&str> = Vec::with_capacity(lines.len());
    let mut i = 0usize;
    while i < lines.len() {
        if lines[i].starts_with("<<<<<<< ") {
            // Find matching ======= and >>>>>>>
            let mut eq_idx = None;
            let mut end_idx = None;
            for (j, line) in lines.iter().enumerate().skip(i + 1) {
                if eq_idx.is_none() && *line == "=======" {
                    eq_idx = Some(j);
                } else if eq_idx.is_some() && line.starts_with(">>>>>>> ") {
                    end_idx = Some(j);
                    break;
                }
            }
            if let (Some(eq), Some(end)) = (eq_idx, end_idx) {
                // Keep "ours" lines between i+1 and eq
                out.extend_from_slice(&lines[i + 1..eq]);
                i = end + 1;
                continue;
            }
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

/// Pre-clean YAML frontmatter string before feeding it to `yaml-rust2`.
#[must_use]
pub fn sanitize_frontmatter_yaml(yaml: &str) -> String {
    let fixed = YAML_KEY_BRACKET_RE.replace_all(yaml, "$1: $2").into_owned();
    let mut collapsed = fixed;
    while collapsed.contains(",,") {
        collapsed = collapsed.replace(",,", ",");
    }
    collapsed
}

/// Split leading `---\n...\n---` YAML frontmatter from markdown body.
/// Returns `(Option<raw_yaml>, body)`.
fn split_frontmatter(md: &str) -> (Option<String>, String) {
    let stripped = md.strip_prefix('\u{feff}').unwrap_or(md);
    let lines: Vec<&str> = stripped.split('\n').collect();
    if lines.is_empty() || lines[0].trim_end_matches([' ', '\t']) != "---" {
        return (None, stripped.to_string());
    }
    for (i, line) in lines.iter().enumerate().skip(1) {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == "---" || trimmed == "..." {
            let yaml = lines[1..i].join("\n");
            let body = if i + 1 < lines.len() {
                lines[i + 1..].join("\n")
            } else {
                String::new()
            };
            return (Some(yaml), body);
        }
    }
    (None, stripped.to_string())
}

fn yaml_as_string(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(n) => Some(n.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn yaml_get<'a>(hash: &'a yaml_rust2::yaml::Hash, key: &str) -> Option<&'a Yaml> {
    hash.get(&Yaml::String(key.to_string()))
}

fn coerce_time(raw: &Yaml) -> Option<i32> {
    match raw {
        Yaml::Integer(n) => i32::try_from(*n).ok(),
        Yaml::Real(r) => r.parse::<f64>().ok().map(|f| f.round() as i32),
        Yaml::String(s) => FIRST_INT_RE
            .find(s)
            .and_then(|m| m.as_str().parse::<i32>().ok()),
        _ => None,
    }
}

fn normalize_level(tags: &[String]) -> String {
    for tag in tags {
        if tag.contains("tutorial>beginner") {
            return "beginner".to_string();
        }
        if tag.contains("tutorial>intermediate") {
            return "intermediate".to_string();
        }
        if tag.contains("tutorial>advanced") {
            return "advanced".to_string();
        }
    }
    "beginner".to_string()
}

fn parse_yaml_variables(raw: &Yaml) -> Result<Vec<TutorialVariable>, ParserError> {
    let Yaml::Array(items) = raw else {
        return Err(ParserError::InvalidVariable(
            "tutorial variables: expected an array".to_string(),
        ));
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Yaml::Hash(map) = item else {
            return Err(ParserError::InvalidVariable(
                "tutorial variables: each entry must be an object".to_string(),
            ));
        };

        let name = match yaml_get(map, "name") {
            Some(Yaml::String(s)) if !s.is_empty() => s.clone(),
            _ => {
                return Err(ParserError::InvalidVariable(
                    "tutorial variables: entry is missing required field \"name\"".to_string(),
                ));
            }
        };

        let display = match yaml_get(map, "display") {
            None | Some(Yaml::Null) => true,
            Some(Yaml::Boolean(b)) => *b,
            Some(_) => {
                return Err(ParserError::InvalidVariable(format!(
                    "tutorial variables \"{name}\": display must be a boolean"
                )));
            }
        };

        let label = match yaml_get(map, "label") {
            None | Some(Yaml::Null) => None,
            Some(Yaml::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ParserError::InvalidVariable(format!(
                    "tutorial variables \"{name}\": label must be a string"
                )));
            }
        };

        let value = match yaml_get(map, "value") {
            None | Some(Yaml::Null) => None,
            Some(Yaml::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ParserError::InvalidVariable(format!(
                    "tutorial variables \"{name}\": value must be a string"
                )));
            }
        };

        let var_type = match yaml_get(map, "type") {
            Some(Yaml::String(s)) => s.clone(),
            _ => String::new(),
        };

        let max_length = match yaml_get(map, "maxLength") {
            Some(Yaml::Integer(n)) if *n >= 0 => u32::try_from(*n).ok(),
            _ => None,
        };

        let required = match yaml_get(map, "required") {
            Some(Yaml::Boolean(b)) => Some(*b),
            _ => None,
        };

        let placeholder = match yaml_get(map, "placeholder") {
            Some(Yaml::String(s)) => Some(s.clone()),
            _ => None,
        };

        let default = match yaml_get(map, "default") {
            None | Some(Yaml::Null) => None,
            Some(Yaml::Hash(def_map)) => {
                let from = match yaml_get(def_map, "from") {
                    Some(Yaml::String(s)) => s.clone(),
                    _ => String::new(),
                };
                let pattern = match yaml_get(def_map, "pattern") {
                    Some(Yaml::String(s)) => Some(s.clone()),
                    None | Some(Yaml::Null) => None,
                    Some(_) => {
                        return Err(ParserError::InvalidVariable(format!(
                            "tutorial variables \"{name}\": default.pattern must be a string"
                        )));
                    }
                };
                Some(VariableDefault { from, pattern })
            }
            Some(_) => {
                return Err(ParserError::InvalidVariable(format!(
                    "tutorial variables \"{name}\": default must be an object with \"from\" and \"pattern\""
                )));
            }
        };

        out.push(TutorialVariable {
            name,
            var_type,
            label,
            display,
            value,
            default,
            placeholder,
            max_length,
            required,
        });
    }

    Ok(out)
}

fn parse_yaml_placeholders(raw: &Yaml) -> Result<(bool, Vec<PlaceholderDef>), ParserError> {
    match raw {
        Yaml::String(s) if s == "auto" => Ok((true, Vec::new())),
        Yaml::Array(arr) => {
            let mut defs = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for item in arr {
                let Yaml::Hash(map) = item else {
                    return Err(ParserError::InvalidVariable(
                        "tutorial placeholders: each entry must have a \"token\" string field"
                            .to_string(),
                    ));
                };
                let Some(Yaml::String(token)) = yaml_get(map, "token") else {
                    return Err(ParserError::InvalidVariable(
                        "tutorial placeholders: each entry must have a \"token\" string field"
                            .to_string(),
                    ));
                };
                let label = match yaml_get(map, "label") {
                    Some(Yaml::String(l)) => l.clone(),
                    _ => crate::variables::humanise_placeholder_token(token),
                };
                if seen.insert(token.clone()) {
                    defs.push(PlaceholderDef {
                        token: token.clone(),
                        label,
                    });
                }
            }
            Ok((false, defs))
        }
        Yaml::Null => Ok((false, Vec::new())),
        _ => Err(ParserError::InvalidVariable(
            "tutorial placeholders: expected \"auto\" or an array of {token, label?} objects"
                .to_string(),
        )),
    }
}

/// Extract a `## Heading` section from masked markdown, stopping at any ATX heading
/// (`#`..`###### `) or thematic break (`---`, `***`, `___`) or EOF.
fn extract_section_raw(masked_content: &str, heading: &str) -> Option<String> {
    let lines: Vec<&str> = masked_content.split('\n').collect();
    let target = format!("## {heading}");
    let mut start_idx = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed == target {
            start_idx = Some(i + 1);
            break;
        }
    }
    let start = start_idx?;
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(start) {
        let is_atx = {
            let hashes = line.bytes().take_while(|&b| b == b'#').count();
            (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ')
        };
        if is_atx || is_thematic_break(line.trim_start()) {
            end = i;
            break;
        }
    }
    Some(lines[start..end].join("\n"))
}

fn extract_bullet_list(masked_content: &str, heading: &str) -> Vec<String> {
    let Some(section) = extract_section_raw(masked_content, heading) else {
        return Vec::new();
    };
    let mut items: Vec<String> = Vec::new();
    for raw_line in section.split('\n') {
        if let Some(caps) = BULLET_RE.captures(raw_line) {
            items.push(caps[1].trim().to_string());
        } else if let Some(last) = items.last_mut() {
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() && !is_dash_rule(raw_line) {
                last.push(' ');
                last.push_str(trimmed);
                let cleaned = last.trim().to_string();
                *last = cleaned;
            }
        }
    }
    items
}

fn is_dash_rule(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 3 && t.bytes().all(|b| b == b'-')
}

/// Remove standalone `---` horizontal rule lines from a prerequisites block and trim.
#[must_use]
pub fn clean_prerequisites(prereq_text: &str) -> String {
    if prereq_text.is_empty() {
        return String::new();
    }
    prereq_text
        .split('\n')
        .filter(|line| !is_dash_rule(line))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// Parse tutorial frontmatter, `## You will learn`, and `## Prerequisites` from raw markdown.
pub fn extract_frontmatter(md: &str) -> Result<FrontmatterExtraction, ParserError> {
    let normalized = normalize_line_endings(md);
    let conflict_free = resolve_merge_conflicts_ours(&normalized);
    let (raw_yaml, body) = split_frontmatter(&conflict_free);

    let mut warnings = Vec::new();
    let mut explicit_placeholders = Vec::new();
    let mut os_overrides = BTreeMap::new();
    let mut sync_overrides = BTreeMap::new();
    let mut sync_groups = BTreeMap::new();

    let empty_hash = yaml_rust2::yaml::Hash::new();
    let doc_root;
    let map: &yaml_rust2::yaml::Hash = if let Some(yaml_str) = raw_yaml {
        let cleaned_yaml = sanitize_frontmatter_yaml(&yaml_str);
        if cleaned_yaml.trim().is_empty() {
            &empty_hash
        } else {
            let docs = YamlLoader::load_from_str(&cleaned_yaml)
                .map_err(|e| ParserError::InvalidFrontmatter(e.to_string()))?;
            doc_root = docs.into_iter().next().unwrap_or(Yaml::Null);
            match &doc_root {
                Yaml::Hash(h) => h,
                Yaml::Null => &empty_hash,
                _ => {
                    return Err(ParserError::InvalidFrontmatter(
                        "frontmatter root must be a YAML mapping".to_string(),
                    ));
                }
            }
        }
    } else {
        &empty_hash
    };

    let title = yaml_get(map, "title")
        .and_then(yaml_as_string)
        .filter(|s| !s.is_empty())
        .or_else(|| H1_RE.captures(&body).map(|c| c[1].trim().to_string()))
        .unwrap_or_default();

    let description = yaml_get(map, "description")
        .and_then(yaml_as_string)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            DESC_COMMENT_RE
                .captures(&body)
                .map(|c| c[1].trim().to_string())
        })
        .unwrap_or_default();

    let time = yaml_get(map, "time").and_then(coerce_time);

    let tags: Vec<String> = match yaml_get(map, "tags") {
        Some(Yaml::Array(arr)) => arr.iter().filter_map(yaml_as_string).collect(),
        _ => Vec::new(),
    };

    let primary_tag = yaml_get(map, "primary_tag").and_then(yaml_as_string);
    let author_name = yaml_get(map, "author_name").and_then(yaml_as_string);
    let author_profile = yaml_get(map, "author_profile").and_then(yaml_as_string);
    let parser = yaml_get(map, "parser").and_then(yaml_as_string);
    let level = normalize_level(&tags);

    // testedWith: non-array object, max 10 non-empty string key/value pairs
    let mut tested_with: Vec<(String, String)> = Vec::new();
    if let Some(Yaml::Hash(tw_map)) = yaml_get(map, "testedWith") {
        for (k, v) in tw_map {
            if tested_with.len() >= 10 {
                warnings.push(format!(
                    "[frontmatter] testedWith exceeds 10 entries in \"{}\"; extra entries dropped",
                    if title.is_empty() { "unknown" } else { &title }
                ));
                break;
            }
            let Yaml::String(ks) = k else {
                warnings.push(
                    "[frontmatter] testedWith: skipping entry with non-string or empty key"
                        .to_string(),
                );
                continue;
            };
            if ks.trim().is_empty() {
                warnings.push(
                    "[frontmatter] testedWith: skipping entry with non-string or empty key"
                        .to_string(),
                );
                continue;
            }
            let Yaml::String(vs) = v else {
                warnings.push(format!(
                    "[frontmatter] testedWith: skipping entry \"{ks}\" with non-string or empty value"
                ));
                continue;
            };
            if vs.trim().is_empty() {
                warnings.push(format!(
                    "[frontmatter] testedWith: skipping entry \"{ks}\" with non-string or empty value"
                ));
                continue;
            }
            tested_with.push((ks.clone(), vs.clone()));
        }
    }

    // requires: array of non-empty strings
    let requires: Vec<String> = match yaml_get(map, "requires") {
        Some(Yaml::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                Yaml::String(s) if !s.trim().is_empty() => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    // community_thread_url / communityThreadUrl: HTTPS only on community.sap.com or pages.community.sap.com
    let raw_community_url = yaml_get(map, "community_thread_url")
        .or_else(|| yaml_get(map, "communityThreadUrl"))
        .and_then(|v| match v {
            Yaml::String(s) => Some(s.trim()),
            _ => None,
        })
        .filter(|s| !s.is_empty());

    let community_thread_url = raw_community_url.and_then(|raw| {
        let parsed = Url::parse(raw).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        let host = parsed.host_str()?.to_ascii_lowercase();
        if host == "community.sap.com" || host == "pages.community.sap.com" {
            Some(parsed.to_string())
        } else {
            None
        }
    });

    // variables
    let variables = if let Some(raw_vars) = yaml_get(map, "variables") {
        if matches!(raw_vars, Yaml::Null) {
            Vec::new()
        } else {
            parse_yaml_variables(raw_vars)?
        }
    } else {
        Vec::new()
    };

    // placeholders
    let placeholders_auto = if let Some(raw_ph) = yaml_get(map, "placeholders") {
        let (is_auto, defs) = parse_yaml_placeholders(raw_ph)?;
        explicit_placeholders = defs;
        is_auto
    } else {
        false
    };

    // syncTabs
    let sync_tabs = yaml_get(map, "syncTabs").and_then(|v| match v {
        Yaml::String(s) => Some(s.clone()),
        _ => None,
    });

    // osOverrides
    if let Some(Yaml::Hash(ov)) = yaml_get(map, "osOverrides") {
        for (k, v) in ov {
            if let (Yaml::String(ks), Yaml::String(vs)) = (k, v) {
                os_overrides.insert(ks.clone(), vs.clone());
            }
        }
    }

    // syncOverrides
    if let Some(Yaml::Hash(ov)) = yaml_get(map, "syncOverrides") {
        for (k, v) in ov {
            if let (Yaml::String(ks), Yaml::String(vs)) = (k, v) {
                sync_overrides.insert(ks.clone(), vs.clone());
            }
        }
    }

    // syncGroups
    if let Some(Yaml::Hash(sg)) = yaml_get(map, "syncGroups") {
        for (k, v) in sg {
            if let (Yaml::String(key), Yaml::Hash(gmap)) = (k, v) {
                let label = yaml_get(gmap, "label")
                    .and_then(yaml_as_string)
                    .unwrap_or_default();
                let values = match yaml_get(gmap, "values") {
                    Some(Yaml::Array(arr)) => arr.iter().filter_map(yaml_as_string).collect(),
                    _ => Vec::new(),
                };
                let mut aliases = BTreeMap::new();
                if let Some(Yaml::Hash(amap)) = yaml_get(gmap, "aliases") {
                    for (ak, av) in amap {
                        if let (Yaml::String(aks), Yaml::Array(aarr)) = (ak, av) {
                            aliases.insert(
                                aks.clone(),
                                aarr.iter().filter_map(yaml_as_string).collect(),
                            );
                        }
                    }
                }
                let default = yaml_get(gmap, "default").and_then(yaml_as_string);
                sync_groups.insert(
                    key.clone(),
                    CustomSyncGroup {
                        label,
                        values,
                        aliases,
                        default,
                    },
                );
            }
        }
    }

    // Mask lines inside multi-line HTML comments before extracting sections.
    let content_lines: Vec<&str> = body.split('\n').collect();
    let commented = multiline_html_comment_flags(&content_lines);
    let masked_content = content_lines
        .iter()
        .enumerate()
        .map(|(i, line)| if commented[i] { "" } else { *line })
        .collect::<Vec<_>>()
        .join("\n");

    let you_will_learn = extract_bullet_list(&masked_content, "You will learn");
    let raw_prereq = extract_section_raw(&masked_content, "Prerequisites")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let frontmatter = TutorialFrontmatter {
        title,
        description,
        time,
        tags,
        primary_tag,
        author_name,
        author_profile,
        parser,
        level,
        tested_with,
        requires,
        community_thread_url,
        variables,
        placeholders_auto,
        sync_tabs,
    };

    Ok(FrontmatterExtraction {
        frontmatter,
        you_will_learn,
        prerequisites: raw_prereq,
        body,
        warnings,
        explicit_placeholders,
        os_overrides,
        sync_overrides,
        sync_groups,
    })
}

/// Extract content appearing before the first tutorial step, excluding sections
/// already lifted into frontmatter (`# Title`, `<!-- description -->`,
/// `## You will learn`, `## Prerequisites`, and HTML comments).
#[must_use]
pub fn extract_intro(body: &str, is_v2: bool) -> String {
    let lines: Vec<&str> = body.split('\n').collect();
    let classes = classify_lines(body);

    let mut first_step = lines.len();
    for (i, line) in lines.iter().enumerate() {
        let kind = classes[i].kind;
        if kind == LineKind::Code || kind == LineKind::Html {
            continue;
        }
        let is_step = if is_v2 {
            kind == LineKind::Heading && classes[i].level == 3
        } else {
            V1_STEP_RE.is_match(line)
        };
        if is_step {
            first_step = i;
            break;
        }
    }

    let mut out: Vec<&str> = Vec::new();
    let mut skip_section_until_heading = false;
    let mut in_html_comment = false;

    for (i, line) in lines[..first_step].iter().enumerate() {
        let class = classes[i];
        if class.kind == LineKind::Html {
            let opens_comment = line.contains("<!--");
            let closes_comment = line.contains("-->");
            if in_html_comment {
                if closes_comment {
                    in_html_comment = false;
                }
                continue;
            }
            if opens_comment {
                if !closes_comment {
                    in_html_comment = true;
                }
                continue;
            }
            // Non-comment raw HTML block (e.g. ## Video Version iframe) — preserve verbatim.
            out.push(line);
            continue;
        }

        let is_h2_or_h3 = class.kind == LineKind::Heading && (class.level == 2 || class.level == 3);
        if skip_section_until_heading {
            if is_h2_or_h3 {
                skip_section_until_heading = false;
            } else {
                continue;
            }
        }

        if class.kind == LineKind::Heading && class.level == 1 {
            continue;
        }
        if DESC_MARKER_RE.is_match(line) {
            continue;
        }
        let trimmed = line.trim_end();
        if trimmed == "## You will learn" || trimmed == "## Prerequisites" {
            skip_section_until_heading = true;
            continue;
        }
        out.push(line);
    }

    out.join("\n").trim().to_string()
}

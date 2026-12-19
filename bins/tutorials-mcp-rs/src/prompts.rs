//! Curated MCP prompts embedded verbatim from `srv/mcp/prompts/*.md` in `tutorials-ims`.

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, Serialize)]
pub struct PromptArg {
    pub name: &'static str,
    pub description: &'static str,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub struct PromptEntry {
    pub name: &'static str,
    pub description: &'static str,
    pub arguments: &'static [PromptArg],
    pub template: &'static str,
}

static PROMPTS: &[PromptEntry] = &[
    PromptEntry {
        name: "explain_concept",
        description: "Explain a knowledge-graph concept and how it connects to tutorials that teach it.",
        arguments: &[PromptArg {
            name: "concept_id",
            description: "Concept id or slug",
            required: true,
        }],
        template: "Read the concept://{{concept_id}} resource. Explain the concept in two paragraphs: first what it\nis, then why it matters for an SAP developer. End with a bulleted list of the tutorials that teach it.",
    },
    PromptEntry {
        name: "generate_lab_exercise",
        description: "Generate a hands-on lab exercise derived from a tutorial (optionally a single step).",
        arguments: &[
            PromptArg {
                name: "tutorial_slug",
                description: "Lowercase canonical tutorial slug",
                required: true,
            },
            PromptArg {
                name: "step",
                description: "Optional 1-indexed step number to focus on",
                required: false,
            },
        ],
        template: "Using the tutorial://{{tutorial_slug}} resource{{step}}, design one hands-on lab exercise that\nreinforces the key skill. Include: a short scenario, the task, the expected outcome, and a hint.\nKeep it doable in under 20 minutes.",
    },
    PromptEntry {
        name: "optimize_sap_prompt",
        description: "Ground and optimize a rough SAP developer idea using SAP Naming Center, the SAP Developer Knowledge Graph, Clean Core guardrails, and verified developers.sap.com tutorials.",
        arguments: &[
            PromptArg {
                name: "prompt",
                description: "Rough SAP developer prompt or goal to optimize",
                required: true,
            },
            PromptArg {
                name: "target_runtime",
                description: "Target runtime ('coding-agent', 'joule-studio', or 'architecture-qa')",
                required: false,
            },
            PromptArg {
                name: "clean_core",
                description: "Enforce Clean Core Tier-1 released APIs ('true' or 'false')",
                required: false,
            },
        ],
        template: "You are optimizing the following SAP developer prompt for target runtime `{{target_runtime}}` (Clean Core enforcement: `{{clean_core}}`):\n\n> {{prompt}}\n\nFollow this grounded workflow before presenting the final prompt:\n1. Call `analyze_and_ground_sap_prompt` (on `/mcp/search`) with `prompt`, `targetRuntime`, and appropriate SAP guardrails (include `clean-core-tier1` when Clean Core is enabled) to obtain canonical SAP Naming Center replacements, published Knowledge Graph concepts, prerequisites, and verified `developers.sap.com` tutorial citations.\n2. If any ambiguous SAP product or service name remains, verify it with `lookup_sap_term` and inspect prerequisite chains with `kg_prerequisites`.\n3. If authenticated access to `/mcp-pat/api` or `/mcp-auth/api` is available, you may also call `optimize_sap_prompt` for full AI synthesis + deterministic post-verification.\n4. Return the final prompt organized into the 5 canonical sections (**Context & Architecture**, **SAP Naming & SDK Grounding**, **Technical Constraints & Clean Core**, **Step-by-Step Deliverables**, **Verification & Edge Cases**) with `{{VARIABLE}}` placeholders for tenant-specific values, clickable `developers.sap.com` citation links from the tool response only (never invent URLs), and—when `target_runtime` is `joule-studio`—both the **Intent-Based Build Prompt** and **Copy-Ready Runtime Agent & Skill Configuration Pack**.",
    },
    PromptEntry {
        name: "suggest_learning_path",
        description: "Suggest an ordered learning path between two tutorials using the knowledge graph.",
        arguments: &[
            PromptArg {
                name: "from_slug",
                description: "Starting tutorial slug",
                required: true,
            },
            PromptArg {
                name: "to_slug",
                description: "Target tutorial slug",
                required: true,
            },
        ],
        template: "The learner knows \"{{from_slug}}\" and wants to reach \"{{to_slug}}\". Use the kg_neighborhood tool on\neach and the kg_shared_concepts tool to propose an ordered path of tutorials, explaining why each\nstep is a prerequisite for the next.",
    },
    PromptEntry {
        name: "summarize_mission_for_beginner",
        description: "Summarize a mission's arc and learning outcomes for a complete beginner.",
        arguments: &[PromptArg {
            name: "mission_slug",
            description: "Lowercase canonical mission slug",
            required: true,
        }],
        template: "You are helping a complete beginner decide whether to start the \"{{mission_slug}}\" mission.\nRead the mission://{{mission_slug}} resource, then in 3-5 sentences explain what the mission\nteaches, the order of its tutorials, and who it is for. Avoid jargon; define any SAP-specific term.",
    },
];

static RE_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{(\w+)\}\}").unwrap());

/// Build the `prompts/list` JSON array matching `mcp-prompt-loader.js#listPrompts`.
pub fn list_prompts_json() -> Value {
    let items: Vec<Value> = PROMPTS
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "description": p.description,
                "arguments": p.arguments,
            })
        })
        .collect();
    json!({ "prompts": items })
}

/// Render a prompt by name with `{{arg}}` substitution, enforcing required arguments.
pub fn get_prompt_json(name: &str, args: &HashMap<String, String>) -> Result<Value, String> {
    let Some(prompt) = PROMPTS.iter().find(|p| p.name == name) else {
        return Err(format!("unknown prompt: {name}"));
    };
    for arg in prompt.arguments {
        if arg.required && args.get(arg.name).map(|v| v.is_empty()).unwrap_or(true) {
            return Err(format!("missing required argument: {}", arg.name));
        }
    }
    let text = RE_PLACEHOLDER
        .replace_all(prompt.template, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            args.get(key).cloned().unwrap_or_default()
        })
        .into_owned();
    Ok(json!({
        "description": prompt.description,
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": text }
        }]
    }))
}

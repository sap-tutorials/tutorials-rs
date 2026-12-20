//! Curated MCP tool definitions and dispatchers for `/mcp-auth/api`, `/mcp-pat/*`,
//! `/mcp/search`, `/mcp/graph`, and `/mcp/homepage`.

use crate::news::{fetch_news_detail, fetch_recent_news};
use crate::protocol::{ToolDefinition, tool_error, tool_result_json};
use serde_json::{Value, json};
use std::sync::Arc;
use tutorials_mcp_db::{
    CompleteStepForward, ForwardActor, ManageMemoryForward, McpDbError, McpStore,
    OptimizePromptForward, ResetProgressForward, ResolvedUser, WriteForwarder,
};
use tutorials_step_slicer::{RepoProvenance, StepSliceCache, gunzip_utf8, parse_variants_json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSurface {
    DeveloperApi,
    Search,
    Graph,
    Homepage,
}

impl McpSurface {
    pub fn label(self) -> &'static str {
        match self {
            Self::DeveloperApi => "api",
            Self::Search => "search",
            Self::Graph => "graph",
            Self::Homepage => "homepage",
        }
    }
}

/// Shared execution context passed into tool dispatchers.
pub struct ToolContext<'a> {
    pub store: &'a Arc<dyn McpStore>,
    pub forwarder: &'a Arc<dyn WriteForwarder>,
    pub slice_cache: &'a StepSliceCache,
    pub http_client: &'a reqwest::Client,
    pub kg_step_slicer_enabled: bool,
    pub prompt_optimizer_enabled: bool,
    pub user: Option<&'a ResolvedUser>,
}

/// Return the MCP `tools/list` catalog for `surface`.
pub fn list_tools_for_surface(surface: McpSurface) -> Vec<ToolDefinition> {
    match surface {
        McpSurface::DeveloperApi => developer_api_tools(),
        McpSurface::Search => search_tools(),
        McpSurface::Graph => graph_tools(),
        McpSurface::Homepage => homepage_tools(),
    }
}

fn developer_api_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "get_my_tutorials",
            description: "List the signed-in developer's tutorial progress (in_progress, completed, or all).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["in_progress", "completed", "all"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_missions",
            description: "List the signed-in developer's mission progress.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["in_progress", "completed", "not_started", "all"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_events",
            description: "List upcoming, past, or registered developer events.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "when": { "type": "string", "enum": ["upcoming", "past", "registered"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_completed_steps",
            description: "Return completed 1-based step numbers for a specific tutorial.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "get_tutorial_step",
            description: "Retrieve a single 1-indexed tutorial step in markdown or html format.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "stepNumber": { "type": "integer", "minimum": 1 },
                    "format": { "type": "string", "enum": ["markdown", "html"] }
                }
            }),
        },
        ToolDefinition {
            name: "complete_step",
            description: "Mark a 1-indexed tutorial step complete for the signed-in developer.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "stepNumber": { "type": "integer", "minimum": 1 }
                }
            }),
        },
        ToolDefinition {
            name: "reset_tutorial_progress",
            description: "Reset tutorial progress to start a new attempt.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_owned_tutorials",
            description: "List tutorials owned or authored by the signed-in developer.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filter": { "type": "string", "enum": ["all", "needs_review"] },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_tutorial_feedback",
            description: "Read learner feedback for a tutorial owned by the signed-in developer.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "check_slug_available",
            description: "Check whether a candidate tutorial slug is unused (case-insensitive).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "search_taxonomy_tags",
            description: "Search canonical SAP Developers taxonomy tags.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "get_my_memories",
            description: "Read the signed-in developer's Joule Memory items and settings.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "enum": ["tech_stack", "environment_tooling", "response_preferences", "learning_goals"] }
                }
            }),
        },
        ToolDefinition {
            name: "manage_my_memories",
            description: "Create, update, delete, or clear Joule Memory items.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["create", "update", "delete", "clear_all"] },
                    "category": { "type": "string" },
                    "content": { "type": "string" },
                    "memoryId": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "optimize_sap_prompt",
            description: "Run authenticated AI-synthesized SAP prompt optimization grounded in Naming Center & Knowledge Graph.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "prompt": { "type": "string" },
                    "targetRuntime": { "type": "string" },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "pillars": { "type": "array", "items": { "type": "string" } },
                    "guardrails": { "type": "array", "items": { "type": "string" } },
                    "includeDeveloperMemory": { "type": "boolean" },
                    "jouleWizardJson": { "type": "string" }
                }
            }),
        },
    ]
}

fn search_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "search_tutorials",
            description: "Search active SAP developer tutorials by keyword, tags, and experience level.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "experience": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "list_missions",
            description: "List published SAP learning missions with tutorial counts.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "get_mission",
            description: "Fetch a published mission by slug with its ordered tutorial list.",
            input_schema: json!({
                "type": "object",
                "properties": { "slug": { "type": "string" } }
            }),
        },
        ToolDefinition {
            name: "get_tutorial",
            description: "Fetch tutorial overview metadata and ordered step titles by slug.",
            input_schema: json!({
                "type": "object",
                "properties": { "slug": { "type": "string" } }
            }),
        },
        ToolDefinition {
            name: "get_tutorial_step",
            description: "Retrieve a single 1-indexed tutorial step (markdown or html) with optional OPTION variant filtering.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "stepNumber": { "type": "integer", "minimum": 1 },
                    "format": { "type": "string", "enum": ["markdown", "html"] },
                    "variants": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "search_events",
            description: "Search upcoming or past SAP community events.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "eventType": { "type": "string" },
                    "region": { "type": "string" },
                    "upcomingOnly": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "search_teched",
            description: "Search SAP TechEd sessions by keyword, venue, and track.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "venue": { "type": "string" },
                    "track": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "search_channels",
            description: "Search published SAP and community developer channels.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "category": { "type": "string" },
                    "platform": { "type": "string" },
                    "ownerScope": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "lookup_sap_term",
            description: "Look up canonical SAP product/service naming in SAP Naming Center.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "analyze_and_ground_sap_prompt",
            description: "Analyze and ground an SAP developer prompt with SAP Naming Center fixes, Knowledge Graph concepts, prerequisites, and a deterministic structured blueprint.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "prompt": { "type": "string" },
                    "targetRuntime": { "type": "string" },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "pillars": { "type": "array", "items": { "type": "string" } },
                    "guardrails": { "type": "array", "items": { "type": "string" } },
                    "jouleSolutionType": { "type": "string" }
                }
            }),
        },
    ]
}

fn graph_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "kg_shared_concepts",
            description: "List Knowledge Graph concepts taught by both tutorial slugs.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug_a": { "type": "string" },
                    "slug_b": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "kg_neighborhood",
            description: "Inspect prerequisites, what-to-learn-next, shared concepts, and taught concepts for a tutorial.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 3 }
                }
            }),
        },
        ToolDefinition {
            name: "kg_search_concepts",
            description: "Search published Knowledge Graph concepts and matching tutorials.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "maxConcepts": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "maxTutorials": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "kg_community",
            description: "Fetch a Louvain Knowledge Graph community and its member tutorials.",
            input_schema: json!({
                "type": "object",
                "properties": { "id": { "type": "string" } }
            }),
        },
        ToolDefinition {
            name: "kg_learning_path",
            description: "Compute an ordered prerequisite learning path for a tutorial, mission, group, or next-best goal.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "goal": { "type": "string" },
                    "goal_type": { "type": "string", "enum": ["tutorial", "mission", "group", "next-best"] }
                }
            }),
        },
        ToolDefinition {
            name: "kg_prerequisites",
            description: "List prerequisite tutorials to learn before a target tutorial slug.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tutorial_slug": { "type": "string" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
        ToolDefinition {
            name: "kg_what_to_learn_next",
            description: "Recommend follow-up tutorials to learn after a completed tutorial slug.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tutorial_slug": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                }
            }),
        },
    ]
}

fn homepage_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "get_recent_news",
            description: "Fetch recent SAP News Center developer announcements and articles.",
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 50 } }
            }),
        },
        ToolDefinition {
            name: "get_news_detail",
            description: "Fetch and extract clean text from an allowlisted SAP news article URL.",
            input_schema: json!({
                "type": "object",
                "properties": { "url": { "type": "string" } }
            }),
        },
        ToolDefinition {
            name: "get_recent_videos",
            description: "List recent SAP Developers YouTube videos.",
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 50 } }
            }),
        },
        ToolDefinition {
            name: "get_my_recommended_tutorials",
            description: "Return personalized tutorial recommendations for the signed-in developer.",
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 50 } }
            }),
        },
        ToolDefinition {
            name: "get_my_recommended_missions",
            description: "Return personalized mission recommendations for the signed-in developer.",
            input_schema: json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 50 } }
            }),
        },
    ]
}

/// Return `true` when `name` is handled natively in Rust on `surface`.
fn is_native_public_tool(surface: McpSurface, name: &str) -> bool {
    match surface {
        McpSurface::Search => matches!(
            name,
            "search_tutorials"
                | "list_missions"
                | "get_mission"
                | "get_tutorial"
                | "get_tutorial_step"
                | "search_events"
                | "search_teched"
                | "search_channels"
                | "lookup_sap_term"
        ),
        McpSurface::Graph => matches!(
            name,
            "kg_shared_concepts"
                | "kg_neighborhood"
                | "kg_search_concepts"
                | "kg_community"
                | "kg_learning_path"
                | "kg_prerequisites"
                | "kg_what_to_learn_next"
        ),
        McpSurface::Homepage => matches!(
            name,
            "get_recent_news"
                | "get_news_detail"
                | "get_recent_videos"
                | "get_my_recommended_tutorials"
                | "get_my_recommended_missions"
        ),
        McpSurface::DeveloperApi => true,
    }
}

/// Dispatch a `tools/call` invocation on `surface`.
///
/// Native Rust tools execute directly against HANA; any CAP-only tool on `/mcp/{search,graph,homepage}`
/// (e.g. `semantic_search`, `analyze_and_ground_sap_prompt`, Ontology Studio SPARQL/bundle tools,
/// OData `describe`/`query`, homepage shelves) is transparently forwarded to `tutorials-srv` so
/// zero capabilities are lost during `/mcp/*` offload.
pub async fn dispatch_tool(
    surface: McpSurface,
    name: &str,
    args: &Value,
    ctx: &ToolContext<'_>,
) -> Value {
    if !is_native_public_tool(surface, name) {
        if name == "analyze_and_ground_sap_prompt" && !ctx.prompt_optimizer_enabled {
            return tool_error("Prompt Optimizer is currently disabled.");
        }
        return match ctx
            .forwarder
            .forward_mcp_tool_call(surface.label(), name, args.clone())
            .await
        {
            Ok(raw_result) if raw_result.get("content").is_some() => raw_result,
            Ok(val) => tool_result_json(&val),
            Err(err) => tool_error(fmt_db_err(err)),
        };
    }

    let result = match surface {
        McpSurface::DeveloperApi => dispatch_developer_tool(name, args, ctx).await,
        McpSurface::Search => dispatch_search_tool(name, args, ctx).await,
        McpSurface::Graph => dispatch_graph_tool(name, args, ctx).await,
        McpSurface::Homepage => dispatch_homepage_tool(name, args, ctx).await,
    };
    match result {
        Ok(val) => tool_result_json(&val),
        Err(err) => tool_error(err),
    }
}

fn str_arg(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn i64_arg(args: &Value, key: &str) -> Option<i64> {
    args.get(key).and_then(Value::as_i64)
}

fn usize_clamped(args: &Value, key: &str, default: usize, min: usize, max: usize) -> usize {
    let raw = i64_arg(args, key).unwrap_or(default as i64);
    let clamped = raw.clamp(min as i64, max as i64);
    clamped as usize
}

fn string_vec_arg(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn require_user<'a>(ctx: &'a ToolContext<'a>) -> Result<&'a ResolvedUser, String> {
    ctx.user
        .ok_or_else(|| "Authentication required for this tool".to_owned())
}

fn require_pat_write_scope(user: &ResolvedUser) -> Result<(), String> {
    if user.is_pat && !user.has_pat_write {
        return Err("Forbidden (403): this token lacks write scope".to_owned());
    }
    Ok(())
}

fn build_forward_actor(user: &ResolvedUser) -> Result<ForwardActor, String> {
    if let Some(ref sap_id) = user.sap_id
        && !sap_id.is_empty()
    {
        return Ok(ForwardActor::LegacySapId(sap_id.clone()));
    }
    if let Some(ref raw_token) = user.raw_actor_token
        && !raw_token.is_empty()
    {
        return Ok(ForwardActor::ManagedPrincipal {
            acting_owner_id: user.db_user_id.clone(),
            actor_token: raw_token.clone(),
        });
    }
    Err("Cannot forward write: resolved user has neither sapId nor actor token".to_owned())
}

fn fmt_db_err(err: McpDbError) -> String {
    match err {
        McpDbError::UpstreamError { status, body } => format!("Upstream error ({status}): {body}"),
        other => other.to_string(),
    }
}

async fn run_step_slicer(
    ctx: &ToolContext<'_>,
    slug: &str,
    step_number: usize,
    format: &str,
    variants_json: Option<&str>,
    has_prerelease: bool,
) -> Result<Value, String> {
    if !ctx.kg_step_slicer_enabled {
        return Err("Step slicer is disabled (KG_STEP_SLICER_ENABLED=false)".into());
    }
    if step_number == 0 {
        return Err("stepNumber must be >= 1".into());
    }
    let fmt = match format {
        "html" => "html",
        "markdown" | "" => "markdown",
        other => {
            return Err(format!(
                "Unsupported format '{other}' (expected markdown or html)"
            ));
        }
    };
    let lower_slug = slug.to_ascii_lowercase();
    let blob = ctx
        .store
        .load_tutorial_blob(&lower_slug, fmt, has_prerelease)
        .await
        .map_err(fmt_db_err)?
        .ok_or_else(|| format!("Tutorial step not found: {lower_slug} step {step_number}"))?;

    let decompressed =
        gunzip_utf8(&blob.gzipped_bytes).map_err(|e| format!("Failed to decompress BLOB: {e}"))?;

    let slice = if fmt == "html" {
        ctx.slice_cache
            .slice_html_cached(blob.version, &lower_slug, &decompressed, step_number)
            .await
    } else {
        let provenance = RepoProvenance {
            repo_name: blob.repo_name,
            branch: blob.repo_branch,
            slug: lower_slug.clone(),
        };
        let variants = parse_variants_json(variants_json);
        let variants_opt = if variants.is_empty() {
            None
        } else {
            Some(&variants)
        };
        ctx.slice_cache
            .slice_markdown_cached(
                blob.version,
                &lower_slug,
                &decompressed,
                step_number,
                variants_opt,
                Some(&provenance),
            )
            .await
    };

    let Some(s) = slice else {
        return Err(format!(
            "Tutorial step not found: {lower_slug} step {step_number}"
        ));
    };
    serde_json::to_value(s).map_err(|e| e.to_string())
}

async fn dispatch_developer_tool(
    name: &str,
    args: &Value,
    ctx: &ToolContext<'_>,
) -> Result<Value, String> {
    let user = require_user(ctx)?;
    match name {
        "get_my_tutorials" => {
            let status = str_arg(args, "status").unwrap_or_else(|| "all".into());
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .get_my_tutorials(&user.db_user_id, &status, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_missions" => {
            let status = str_arg(args, "status").unwrap_or_else(|| "all".into());
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let rows = ctx
                .store
                .get_my_missions(&user.db_user_id, &status, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_events" => {
            let when = str_arg(args, "when").unwrap_or_else(|| "upcoming".into());
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .get_my_events(&user.db_user_id, &when, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_completed_steps" => {
            let slug = str_arg(args, "slug")
                .ok_or_else(|| "slug is required".to_owned())?
                .to_ascii_lowercase();
            let res = ctx
                .store
                .get_my_completed_steps(&user.db_user_id, &slug, user.has_prerelease)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "get_tutorial_step" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let step_number = i64_arg(args, "stepNumber")
                .filter(|&n| n >= 1)
                .ok_or_else(|| "stepNumber (>= 1) is required".to_owned())?
                as usize;
            let format = str_arg(args, "format").unwrap_or_else(|| "markdown".into());
            // Authenticated signature intentionally does NOT expose `variants`.
            run_step_slicer(ctx, &slug, step_number, &format, None, user.has_prerelease).await
        }
        "complete_step" => {
            require_pat_write_scope(user)?;
            let slug = str_arg(args, "slug")
                .ok_or_else(|| "slug is required".to_owned())?
                .to_ascii_lowercase();
            let step_number = i64_arg(args, "stepNumber")
                .filter(|&n| n >= 1)
                .ok_or_else(|| "stepNumber (>= 1) is required".to_owned())?
                as i32;
            if !ctx
                .store
                .tutorial_visible_to(&slug, user.has_prerelease)
                .await
                .map_err(fmt_db_err)?
            {
                return Err(format!("Tutorial not found: {slug}"));
            }
            let actor = build_forward_actor(user)?;
            ctx.forwarder
                .complete_step(CompleteStepForward {
                    actor,
                    slug,
                    step_number,
                })
                .await
                .map_err(fmt_db_err)
        }
        "reset_tutorial_progress" => {
            require_pat_write_scope(user)?;
            let slug = str_arg(args, "slug")
                .ok_or_else(|| "slug is required".to_owned())?
                .to_ascii_lowercase();
            if !ctx
                .store
                .tutorial_visible_to(&slug, user.has_prerelease)
                .await
                .map_err(fmt_db_err)?
            {
                return Err(format!("Tutorial not found: {slug}"));
            }
            let actor = build_forward_actor(user)?;
            ctx.forwarder
                .reset_tutorial_progress(ResetProgressForward { actor, slug })
                .await
                .map_err(fmt_db_err)
        }
        "get_my_owned_tutorials" => {
            let filter = str_arg(args, "filter").unwrap_or_else(|| "all".into());
            let limit = usize_clamped(args, "limit", 50, 1, 100);
            let rows = ctx
                .store
                .get_my_owned_tutorials(user, &filter, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_tutorial_feedback" => {
            let slug = str_arg(args, "slug")
                .ok_or_else(|| "slug is required".to_owned())?
                .to_ascii_lowercase();
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .get_my_tutorial_feedback(user, &slug, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "check_slug_available" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let res = ctx
                .store
                .check_slug_available(&slug)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "search_taxonomy_tags" => {
            let query = str_arg(args, "query").unwrap_or_default();
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .search_taxonomy_tags(&query, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_memories" => {
            let category = str_arg(args, "category");
            let res = ctx
                .store
                .get_my_memories(&user.db_user_id, category.as_deref())
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "manage_my_memories" => {
            require_pat_write_scope(user)?;
            let action = str_arg(args, "action")
                .ok_or_else(|| "action (create|update|delete|clear_all) is required".to_owned())?;
            let category = str_arg(args, "category");
            let content = str_arg(args, "content");
            let memory_id = str_arg(args, "memoryId");
            let actor = build_forward_actor(user)?;
            ctx.forwarder
                .manage_my_memories(ManageMemoryForward {
                    actor,
                    action,
                    category,
                    content,
                    memory_id,
                })
                .await
                .map_err(fmt_db_err)
        }
        "optimize_sap_prompt" => {
            if !ctx.prompt_optimizer_enabled {
                return Err("Prompt optimizer is disabled (PROMPT_OPTIMIZER_ENABLED=false)".into());
            }
            let prompt = str_arg(args, "prompt").ok_or_else(|| "prompt is required".to_owned())?;
            let actor = build_forward_actor(user)?;
            ctx.forwarder
                .optimize_sap_prompt(OptimizePromptForward {
                    actor,
                    prompt,
                    target_runtime: str_arg(args, "targetRuntime"),
                    domains: string_vec_arg(args, "domains"),
                    pillars: string_vec_arg(args, "pillars"),
                    guardrails: string_vec_arg(args, "guardrails"),
                    include_developer_memory: args
                        .get("includeDeveloperMemory")
                        .and_then(Value::as_bool),
                    joule_wizard_json: str_arg(args, "jouleWizardJson"),
                })
                .await
                .map_err(fmt_db_err)
        }
        _ => Err(format!("Unknown developer tool: {name}")),
    }
}

async fn dispatch_search_tool(
    name: &str,
    args: &Value,
    ctx: &ToolContext<'_>,
) -> Result<Value, String> {
    let has_prerelease = ctx.user.map(|u| u.has_prerelease).unwrap_or(false);
    match name {
        "search_tutorials" => {
            let query = str_arg(args, "query");
            let tags = string_vec_arg(args, "tags");
            let experience = str_arg(args, "experience");
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .search_tutorials(
                    query.as_deref(),
                    &tags,
                    experience.as_deref(),
                    limit,
                    has_prerelease,
                )
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "list_missions" => {
            let tags = string_vec_arg(args, "tags");
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .list_missions(&tags, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_mission" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let mission = ctx
                .store
                .get_mission(&slug, has_prerelease)
                .await
                .map_err(fmt_db_err)?
                .ok_or_else(|| format!("Mission not found: {slug}"))?;
            serde_json::to_value(mission).map_err(|e| e.to_string())
        }
        "get_tutorial" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let tut = ctx
                .store
                .get_tutorial(&slug, has_prerelease)
                .await
                .map_err(fmt_db_err)?
                .ok_or_else(|| format!("Tutorial not found: {slug}"))?;
            serde_json::to_value(tut).map_err(|e| e.to_string())
        }
        "get_tutorial_step" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let step_number = i64_arg(args, "stepNumber")
                .filter(|&n| n >= 1)
                .ok_or_else(|| "stepNumber (>= 1) is required".to_owned())?
                as usize;
            let format = str_arg(args, "format").unwrap_or_else(|| "markdown".into());
            let variants = str_arg(args, "variants");
            run_step_slicer(
                ctx,
                &slug,
                step_number,
                &format,
                variants.as_deref(),
                has_prerelease,
            )
            .await
        }
        "search_events" => {
            let query = str_arg(args, "query");
            let event_type = str_arg(args, "eventType");
            let region = str_arg(args, "region");
            let upcoming_only = args
                .get("upcomingOnly")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .search_events(
                    query.as_deref(),
                    event_type.as_deref(),
                    region.as_deref(),
                    upcoming_only,
                    limit,
                )
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "search_teched" => {
            let query = str_arg(args, "query");
            let venue = str_arg(args, "venue");
            let track = str_arg(args, "track");
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .search_teched(query.as_deref(), venue.as_deref(), track.as_deref(), limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "search_channels" => {
            let query = str_arg(args, "query");
            let category = str_arg(args, "category");
            let platform = str_arg(args, "platform");
            let owner_scope = str_arg(args, "ownerScope");
            let limit = usize_clamped(args, "limit", 20, 1, 50);
            let rows = ctx
                .store
                .search_channels(
                    query.as_deref(),
                    category.as_deref(),
                    platform.as_deref(),
                    owner_scope.as_deref(),
                    limit,
                )
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "lookup_sap_term" => {
            let query = str_arg(args, "query").unwrap_or_default();
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let rows = ctx
                .store
                .lookup_sap_term(&query, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        _ => Err(format!("Unknown search tool: {name}")),
    }
}

async fn dispatch_graph_tool(
    name: &str,
    args: &Value,
    ctx: &ToolContext<'_>,
) -> Result<Value, String> {
    let has_prerelease = ctx.user.map(|u| u.has_prerelease).unwrap_or(false);
    let user_id = ctx.user.map(|u| u.db_user_id.as_str());
    match name {
        "kg_shared_concepts" => {
            let slug_a = str_arg(args, "slug_a").ok_or_else(|| "slug_a is required".to_owned())?;
            let slug_b = str_arg(args, "slug_b").ok_or_else(|| "slug_b is required".to_owned())?;
            let rows = ctx
                .store
                .kg_shared_concepts(&slug_a, &slug_b)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "kg_neighborhood" => {
            let slug = str_arg(args, "slug").ok_or_else(|| "slug is required".to_owned())?;
            let depth = usize_clamped(args, "depth", 1, 1, 3);
            let res = ctx
                .store
                .kg_neighborhood(&slug, depth, has_prerelease)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "kg_search_concepts" => {
            let query = str_arg(args, "query").unwrap_or_default();
            let max_c = usize_clamped(args, "maxConcepts", 10, 1, 50);
            let max_t = usize_clamped(args, "maxTutorials", 10, 1, 50);
            let res = ctx
                .store
                .kg_search_concepts(&query, max_c, max_t, has_prerelease)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "kg_community" => {
            let id = str_arg(args, "id").ok_or_else(|| "id is required".to_owned())?;
            let res = ctx.store.kg_community(&id).await.map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "kg_learning_path" => {
            let goal = str_arg(args, "goal").unwrap_or_default();
            let goal_type = str_arg(args, "goal_type").unwrap_or_else(|| "tutorial".into());
            let res = ctx
                .store
                .kg_learning_path(&goal, &goal_type, user_id, has_prerelease)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "kg_prerequisites" => {
            let slug = str_arg(args, "tutorial_slug")
                .or_else(|| str_arg(args, "slug"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let depth = usize_clamped(args, "depth", 10, 1, 50);
            if slug.is_empty() {
                return Ok(json!([]));
            }
            match ctx.store.kg_neighborhood(&slug, 1, has_prerelease).await {
                Ok(nb) => {
                    let slice: Vec<_> = nb.prerequisites.into_iter().take(depth).collect();
                    serde_json::to_value(slice).map_err(|e| e.to_string())
                }
                Err(_) => Ok(json!([])),
            }
        }
        "kg_what_to_learn_next" => {
            let slug = str_arg(args, "tutorial_slug")
                .or_else(|| str_arg(args, "slug"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            if slug.is_empty() {
                return Ok(json!([]));
            }
            match ctx.store.kg_neighborhood(&slug, 1, has_prerelease).await {
                Ok(nb) => {
                    let slice: Vec<_> = nb.what_to_learn_next.into_iter().take(limit).collect();
                    serde_json::to_value(slice).map_err(|e| e.to_string())
                }
                Err(_) => Ok(json!([])),
            }
        }
        _ => Err(format!("Unknown graph tool: {name}")),
    }
}

async fn dispatch_homepage_tool(
    name: &str,
    args: &Value,
    ctx: &ToolContext<'_>,
) -> Result<Value, String> {
    match name {
        "get_recent_news" => {
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let items = fetch_recent_news(ctx.http_client, limit).await;
            serde_json::to_value(items).map_err(|e| e.to_string())
        }
        "get_news_detail" => {
            let url = str_arg(args, "url").ok_or_else(|| "url is required".to_owned())?;
            let res = fetch_news_detail(ctx.http_client, &url).await?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "get_recent_videos" => {
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let rows = ctx.store.get_recent_videos(limit).await.unwrap_or_default();
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_recommended_tutorials" => {
            let user = require_user(ctx)?;
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let rows = ctx
                .store
                .get_my_recommended_tutorials(&user.db_user_id, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        "get_my_recommended_missions" => {
            let user = require_user(ctx)?;
            let limit = usize_clamped(args, "limit", 10, 1, 50);
            let rows = ctx
                .store
                .get_my_recommended_missions(&user.db_user_id, limit)
                .await
                .map_err(fmt_db_err)?;
            serde_json::to_value(rows).map_err(|e| e.to_string())
        }
        _ => Err(format!("Unknown homepage tool: {name}")),
    }
}

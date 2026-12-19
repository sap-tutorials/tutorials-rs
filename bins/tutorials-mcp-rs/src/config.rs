//! Runtime configuration for `tutorials-mcp-rs`.

use clap::Parser;

#[derive(Debug, Clone, Parser)]
#[command(name = "tutorials-mcp-rs", version, about)]
pub struct McpServerArgs {
    /// Listen port (defaults to CF `PORT` or 8080).
    #[arg(long, env = "PORT", default_value_t = 8080)]
    pub port: u16,

    /// Bind address.
    #[arg(long, env = "BIND_ADDR", default_value = "0.0.0.0")]
    pub bind_addr: String,

    /// CDS content namespace.
    #[arg(
        long,
        env = "CONTENT_NAMESPACE",
        default_value = "com.sap.developers.ims"
    )]
    pub content_namespace: String,

    /// BTP HANA service binding name in `VCAP_SERVICES`.
    #[arg(long, env = "HANA_SERVICE_NAME", default_value = "tutorials-hana")]
    pub hana_service_name: String,

    /// BTP Destination name for write-forwarding to main `tutorials-srv`.
    #[arg(
        long,
        env = "MAIN_SRV_DESTINATION",
        default_value = "tutorials-main-srv-api"
    )]
    pub main_srv_destination: String,

    /// Optional static main-srv base URL override for local development without Destination Service.
    #[arg(long, env = "MAIN_SRV_BASE_URL")]
    pub main_srv_base_url: Option<String>,

    /// Enable authenticated `/mcp-auth/*` surface.
    #[arg(long, env = "MCP_AUTH_ENABLED", default_value_t = true)]
    pub mcp_auth_enabled: bool,

    /// Enable MCP resources on `/mcp/graph`.
    #[arg(long, env = "MCP_RESOURCES_ENABLED", default_value_t = true)]
    pub mcp_resources_enabled: bool,

    /// Enable MCP prompts on `/mcp/graph`.
    #[arg(long, env = "MCP_PROMPTS_ENABLED", default_value_t = true)]
    pub mcp_prompts_enabled: bool,

    /// Enable `get_tutorial_step` markdown/HTML step slicer.
    #[arg(long, env = "KG_STEP_SLICER_ENABLED", default_value_t = true)]
    pub kg_step_slicer_enabled: bool,

    /// Enable `optimize_sap_prompt` write-forward action.
    #[arg(long, env = "PROMPT_OPTIMIZER_ENABLED", default_value_t = true)]
    pub prompt_optimizer_enabled: bool,

    /// Use an in-memory store instead of HANA (for local testing without HANA).
    #[arg(long, env = "USE_IN_MEMORY_STORE", default_value_t = false)]
    pub use_in_memory_store: bool,
}

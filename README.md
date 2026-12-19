# tutorials-rs

Pure-Rust domain services and shared crates for the SAP Developers Tutorials platform (`sap-tutorials/tutorials-ims`), built on top of [`sap-tutorials/sap-btp-rs`](https://github.com/sap-tutorials/sap-btp-rs).

## Workspace Structure

### Track 1A — Server-Side Publish & Render Engine (`tutorials-publisher-rs`)
- **`crates/tutorials-shell`** — `__shell__` chrome parser & metadata/SEO/JSON-LD compositor (byte-parity with `packages/content/chrome-shell.js`), `shellHash`, and `bodyHash` helpers.
- **`crates/tutorials-catalog-html`** — Byte-parity HTML renderers for Concepts, Topics, and Channels + `rayon` parallel batch renderer with true `bodyHash` delta skip (#2802 Finding 1) and `flate2` gzip compression.
- **`crates/tutorials-publish-db`** — `PublishStore` trait + pooled HANA implementation (`sap-hdbhelper-pool`) featuring set-based `MERGE INTO` metadata upserts (#2802 Finding 2), zero-copy in-HANA `carryForward` (`INSERT...SELECT`) and Option B `dualWriteCurrentAndHistory` (`UPSERT...SELECT`), verbatim `BULK_RECOMPUTE_MERGE_SQL`, 13-table `concept-input-digest`, and an `InMemoryPublishStore` for offline testing.
- **`crates/tutorials-images`** — Async GitHub image fetcher (anonymous + GitHub App JWT / token fallback) and raw-binary `/content/image` backfill worker.
- **`bins/tutorials-publisher-rs`** — Standalone static Linux (`cflinuxfs5`) Axum HTTP service implementing `/content/publish/{begin,append,render-concepts,render-topics,render-channels,commit,abort}`, optional binary batch framing (`application/x-tutorials-batch-bin`), `/content/images/backfill`, and `/health/ready`.

### Track 2 — Unified Pure-Rust MCP Server (`tutorials-mcp-rs`, #3531)
- **`crates/tutorials-step-slicer`** — Pure-Rust markdown & nested-`<section>`-safe HTML step slicer (replaces Cheerio), `[OPTION BEGIN ... sync=runtime|account|ide]` variant filter, v2 directive-to-text normalization, and 30-min version-keyed `moka` cache.
- **`crates/tutorials-mcp-db`** — `McpStore` trait + `HanaMcpStore` (`sap-hdbhelper-pool`) + `InMemoryMcpStore`, fresh HANA `PATs` SHA-256 validation, `(iss, sub)` JWT identity resolution, all 10 authenticated `DeveloperService` reads, public `/mcp/{search,graph,homepage}` & MCP resources, plus `DestinationWriteForwarder` (`sap-btp-destination` → `tutorials-main-srv-api` `/api/*For`).
- **`bins/tutorials-mcp-rs`** — Standalone static Linux (`cflinuxfs5`, **128M RAM**, replacing the 1,024M CAP `tutorials-srv-mcp` app) Axum Streamable HTTP (JSON & SSE) MCP server exposing `/mcp-auth/{api,homepage}`, `/mcp-pat/{api,search,graph,homepage}`, `/mcp/{search,graph,homepage}`, resources (`tutorial://`, `mission://`, `concept://`), all 5 curated prompts, and SSRF-safe `get_news_detail`.

## Development

```bash
# Requires sibling checkout at ../sap-btp-rs
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Cloud Foundry Deployment

See `mta/tutorials-publisher/mta.yaml` for the standalone `binary_buildpack` (`cflinuxfs5`, 256M RAM) MTA descriptor.

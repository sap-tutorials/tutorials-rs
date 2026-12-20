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

### Track 3 — Pure-Rust SAGE Backend & WASM-Ready Naming/Rules Core (`tutorials-sage-rs`, #3532)
- **`crates/tutorials-naming`** — Pure-Rust, WASM-ready `aho-corasick` SAP Naming Center markdown auditor (**0.141 ms** for a 15 KB tutorial × 500 rules), protected-range masking (frontmatter `title`/`description` auditable, fenced/inline code, HTML tags, URLs, link destinations skipped), ASCII word boundaries, longest-first canonical-name suppression, case-sensitive `APPROVED_ABBR` first-mention check, weak ETag bundle builder, and 7-tier lexical lookup.
- **`crates/tutorials-rules-vr`** — Pure-Rust, WASM-ready `rules.vr` parser, `@stored-in-ims` answer sanitizer, SHA-256 question fingerprint verifier (409 guard), path-traversal-safe code-check file normalizer, `# @ims-stage: <16-hex>` revision stamper, and hydrator.
- **`crates/tutorials-sage-db`** — `SageStore` trait + `HanaSageStore` (`sap-hdbhelper-pool`) + `InMemorySageStore`, `sap.default` + `Tutorial.Author` policy enforcement, CredStore HMAC-SHA-256 `PRINCIPAL_FINGERPRINT_KEYRING` (with rotation keys), atomic `StagedRulesVrAnswers` persistence, Publish Monitor queries, and SemVer 2.0.0 release policy + `.vsix` asset retrieval.
- **`bins/tutorials-sage-rs`** — Standalone static Linux (`cflinuxfs5`, **128M RAM**, replacing the 1,024M CAP `tutorials-srv-sage` app + 248 MB mounted `hugo/static` + per-request Hugo spawns) Axum server exposing all 12 `/author/*` OData endpoints (bare & `AuthorSageService.`-qualified, wildcard-safe for `W/"..."` ETags), `X-Sage-Version` HTTP 426 version gate, `/healthz`, `/api/sage/version`, `/api/sage/releases/:version/download`, and **backpressure-fixed `/preview/render`** (acquires semaphore permit *before* reading the 50 MiB body stream).

### Track 5 — Standalone Parallel CDS Syntax Highlighter (`tutorials-highlight-cds`, #3534)
- **`bins/tutorials-highlight-cds`** — Zero-C, pure-Rust parallel `rayon` SAP CAP CDS syntax highlighter CLI replacing `scripts/highlight-cds.ts` (Shiki WASM): emits dual-theme `--shiki-light` / `--shiki-dark` CSS-variable spans compatible with `sap-fundamental.src.css`, enforces exact `#1657` / `#2228` div-balance parity (including collapsible `data-collapsed=true` blocks and `diff-*` Chroma preservation), and preserves the `#1657` markup-drift exit-1 guard.

### Track 1B — Shared Rust v2 Tutorial Parser, Linter & Webhook Pipeline (`tutorials-parser`, #3529)
- **`crates/tutorials-parser`** *(WASM-ready, 0 OS deps)* — Pure-Rust port of `scripts/parsers/` (~11.3k LOC TS): YAML frontmatter cleanup/normalization (`testedWith`, `communityThreadUrl`, `level`, `You will learn`, `Prerequisites`), `{{var:NAME}}` & `placeholders: "auto"` wrapping, all 12 inline + 11 block v2 directives (`:ui`, `:menu`, `:kbd`, `:icon` w/ 703-entry UI5 allowlist, `:ask`, `:spoiler`, `:tutorial`, `:mission`, `:group`, `:note`, `:help`, `:api`, `:since`, `:::details`/`troubleshoot`/`hint`/`solution`/`result`/`figure`/`walkthrough`/`qa-only`, `::requires`/`diagram`/`cast`/`compare`), `[OPTION BEGIN]` OS & synced tabs, `[BRANCH_BEGIN]` + recursive-descent condition DSL + `BranchSpecs`, v2 `{time=... optional}` + v1 accordions, allowlist HTML/iframe sanitizer, and all 12 offline lint rules.
- **`crates/tutorials-webhook`** — Constant-time `X-Hub-Signature-256` HMAC-SHA-256 verifier, `tutorial-updated` `repository_dispatch` & GitHub `push` changed/deleted-slug classifier (1..=20 targeted vs >20 full rebuild + `_snippets/*.md`), and async `raw.githubusercontent.com` `.md` + `rules.vr` batch fetcher.
- **`bins/tutorials-lint-cli`** — Standalone **2.9 MB** parallel `rayon` CLI replacing `tsx scripts/lint-tutorial-markdown.ts` (`--dir`, `--channel prod|qa`, `--strict`, `--errors-only`, `lint-report.json`).
- **`bins/tutorials-publisher-rs` (`POST /content/webhook/tutorial-updated`)** — Server-side GitHub webhook/dispatch endpoint authenticating via HMAC-SHA-256 or Bearer `CONTENT_API_KEY`, concurrently fetching changed tutorials, composing v2 markdown + `rules.vr`, and linting in milliseconds.

### Track 1C — Zero-Hugo Tutorial Renderer & SEO Feed Generator (`tutorials-renderer`, #3530)
- **`crates/tutorials-renderer`** *(WASM-ready, 0 OS deps)* — Pure-Rust U1 Object Page `<main>` HTML renderer matching `hugo/layouts/tutorials/u1-object-page.html` + Goldmark hooks + shortcodes (`.op-page`, `<h1>` outside `<main>`, NO `<article>`, `<section id="step-N" class="step" data-step="N" data-step-number="N"><h2 class="step-title">`, Vue island mounts, `<script id="tutorial-data">`, ARIA `option-tabs`/`os-options`, collapsible & GFM alerts, `data-collapsed="true"` & `diff-*` code blocks, raster preview data-URLs w/ SVG blocked), verified cross-crate with `tutorials-step-slicer`, plus zero-Hugo `sitemap.xml`, `llms.txt`, and `llms-full.txt` generators.
- **Wired into `bins/tutorials-sage-rs`** (`/preview/render` now renders full U1 Object Page HTML + v2 directives + `rules.vr` validation mounts in pure Rust — zero Hugo subprocesses, zero 248 MB `hugo/static` disk mount!).
- **Wired into `bins/tutorials-publisher-rs`** (`POST /content/webhook/tutorial-updated` now executes end-to-end **zero-Hugo server-side single-slug publishing**: GitHub fetch → `compose_tutorial` → `render_tutorial_full_doc` into `__shell__` → gzip → `begin`/`append`/`commit` + `cap-edge-rs` invalidation!).

## Development

```bash
# Requires sibling checkout at ../sap-btp-rs
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Cloud Foundry Deployment

See `mta/tutorials-publisher/mta.yaml` for the standalone `binary_buildpack` (`cflinuxfs5`, 256M RAM) MTA descriptor.

## Licensing

Copyright 2026 SAP SE or an SAP affiliate company and tutorials-rs contributors. Please see our [LICENSE](LICENSE) for copyright and license information. Detailed information including third-party components and their licensing/copyright information is available [via the REUSE tool](https://api.reuse.software/info/github.com/sap-tutorials/tutorials-rs).

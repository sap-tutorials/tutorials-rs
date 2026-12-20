# `@sap-tutorials/sage-wasm`

Platform-agnostic WebAssembly engine compiled from [`sap-tutorials/tutorials-rs`](https://github.com/sap-tutorials/tutorials-rs) (`crates/tutorials-sage-wasm`) for the **SAGE VS Code Extension** and local SAP Developers tutorial authoring tooling.

## Included Capabilities

- **SAP Naming Center Auditor (`WasmNamingAuditor`)** — precompiled Aho-Corasick multi-pattern auditor (`< 0.2 ms` per tutorial), protected-range masking (auditing frontmatter `title`/`description`), case-sensitive `APPROVED_ABBR` first-mention checks, 7-tier lexical lookup, and O(line) hover lookup.
- **v2 Tutorial Parser & 12-Rule Linter (`lintTutorialMarkdownJson`, `checkDirectivesJson`)** — byte-parity with `tutorials-publisher-rs` and `tutorials-lint-cli`, including `fence-indent-discipline`, `indented-numbered-list-item`, `iframe-non-allowlisted-host`, recursive-descent `[BRANCH_BEGIN]` DSL, and the 703-entry UI5 `:icon[...]` allowlist.
- **Zero-Hugo U1 Object Page Renderer (`WasmPreviewShell`, `renderPreviewHtmlJson`)** — `< 5 ms` local preview rendering with optional cached SAP Horizon `__shell__` chrome and automatic standalone offline fallback, including built-in dual-theme CAP CDS syntax highlighting (`highlightCdsHtml`).
- **`rules.vr` Parity (`parseRulesVrJson`, `sanitizeRulesVrJson`, `hydrateRulesVrJson`, `computeQuestionFingerprintJson`, `normalizeCodeCheckFilesJson`)** — exact SHA-256 question fingerprinting, `@stored-in-ims` sanitization, and path-traversal-safe `[CODECHECK_N]` file normalization.

## Usage (Node.js / VS Code Extension Host)

```js
const wasm = require('@sap-tutorials/sage-wasm');

const auditor = new wasm.WasmNamingAuditor(JSON.stringify(rules), JSON.stringify(entries));
const diagnostics = JSON.parse(auditor.auditMarkdown(markdown));
auditor.free();
```

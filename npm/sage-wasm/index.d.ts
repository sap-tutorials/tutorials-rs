export class WasmNamingAuditor {
  free(): void;
  constructor(rulesJson: string, entriesJson: string);
  auditMarkdown(markdown: string): string;
  lookup(query: string, limit: number, includeAuthorFields: boolean): string;
  findAtPosition(lineText: string, utf16Col0Based: number): string;
}

export class WasmPreviewShell {
  free(): void;
  constructor(shellHtml: string);
  renderPreview(reqJson: string): string;
}

export function auditMarkdownNamingJson(reqJson: string): string;
export function lookupNamingTermsJson(reqJson: string): string;
export function lintTutorialMarkdownJson(reqJson: string): string;
export function checkDirectivesJson(reqJson: string): string;
export function renderPreviewHtmlJson(reqJson: string): string;
export function parseRulesVrJson(rawRulesVr: string): string;
export function sanitizeRulesVrJson(reqJson: string): string;
export function hydrateRulesVrJson(reqJson: string): string;
export function computeQuestionFingerprintJson(reqJson: string): string;
export function normalizeCodeCheckFilesJson(reqJson: string): string;
export function highlightCdsHtml(rawCode: string): string;

export const wasmBinaryPath: string;

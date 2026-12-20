import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';

const require = createRequire(import.meta.url);
const wasm = require('../index.cjs');

const SAMPLE_SHELL =
  '<!doctype html><html lang="en" data-page-kind="generic" data-page-slug="" data-page-title="_shell">' +
  '<head><meta charset="utf-8"><title>_shell</title>' +
  '<link rel="stylesheet" href="/css/sap-fundamental.css"></head>' +
  '<body><header id="app-shellbar"></header><!-- MAIN --><footer></footer></body></html>';

// 1. Stateful WasmNamingAuditor: audit, first-mention ABBR, lookup, hover
const rules = [
  {
    requestId: '10022',
    term: 'SAP Cloud Platform',
    kind: 'DEPRECATED_NAME',
    canonicalName: 'SAP Business Technology Platform',
    replacementText: 'SAP Business Technology Platform',
    firstMentionText: 'SAP Business Technology Platform (SAP BTP)',
    confidence: 'HIGH',
    caseSensitive: false,
    ruleSummary: 'Use SAP Business Technology Platform.',
  },
  {
    requestId: '7815',
    term: 'CAP',
    kind: 'APPROVED_ABBR',
    canonicalName: 'SAP Cloud Application Programming Model',
    replacementText: 'SAP Cloud Application Programming Model (CAP)',
    firstMentionText: 'SAP Cloud Application Programming Model (CAP)',
    confidence: 'HIGH',
    caseSensitive: true,
    ruleSummary: 'Spell out at first mention.',
  },
];

const entries = [
  {
    requestId: '10022',
    slug: 'sap-business-technology-platform',
    canonicalName: 'SAP Business Technology Platform',
    approvedAbbreviation: 'SAP BTP',
    incorrectTermsRaw: 'SAP Cloud Platform',
  },
  {
    requestId: '7815',
    slug: 'sap-cloud-application-programming-model',
    canonicalName: 'SAP Cloud Application Programming Model',
    approvedAbbreviation: 'CAP',
    incorrectTermsRaw: 'SAP CAP',
  },
];

const auditor = new wasm.WasmNamingAuditor(JSON.stringify(rules), JSON.stringify(entries));
const t0 = performance.now();
const diags = JSON.parse(
  auditor.auditMarkdown(
    '---\ntitle: Migrate from SAP Cloud Platform\n---\n\nBuild apps with CAP.\n',
  ),
);
const namingMs = performance.now() - t0;
assert.equal(diags.length, 2, 'Expected frontmatter deprecated term + first-mention CAP abbr');
assert.equal(diags[0].matchedText, 'SAP Cloud Platform');
assert.equal(diags[1].kind, 'APPROVED_ABBR');
assert.equal(diags[1].matchedText, 'CAP');

const hoverHit = JSON.parse(
  auditor.findAtPosition('Deploy to SAP Business Technology Platform today.', 15),
);
assert.equal(hoverHit.entry.canonicalName, 'SAP Business Technology Platform');
assert.equal(hoverHit.startCol, 10);
assert.equal(hoverHit.endCol, 42);

const lookupHits = JSON.parse(auditor.lookup('CAP', 5, true));
assert.equal(lookupHits[0].canonicalName, 'SAP Cloud Application Programming Model');
auditor.free();

// 2. Lint with UTF-16 column ranges + directive allowlist check
const lintFindings = JSON.parse(
  wasm.lintTutorialMarkdownJson(
    JSON.stringify({
      slug: 'demo',
      markdown: '---\ntitle: Demo\nparser: v2\n---\n\n### Step 1\n\nClick **Save**.\n',
      channel: 'prod',
    }),
  ),
);
const uiSuggestion = lintFindings.find((f) => f.rule === 'directive-suggest-ui');
assert.ok(uiSuggestion, 'Expected directive-suggest-ui finding');
assert.equal(uiSuggestion.column, 7);
assert.equal(uiSuggestion.endColumn, 15);

const dirCheck = JSON.parse(
  wasm.checkDirectivesJson(
    JSON.stringify({
      slug: 'demo',
      markdown: 'Click :icon[not-a-valid-ui5-icon-xyz] now.',
    }),
  ),
);
assert.equal(dirCheck.ok, false);
assert.match(dirCheck.error, /Unknown icon/);

// 3. Preview (standalone + cached __shell__ + CDS syntax highlighting)
const md = [
  '---',
  'title: WASM Preview Test',
  'parser: v2',
  '---',
  '',
  '### Step 1 {time=2m}',
  '',
  'Click :ui[Run]{type=button}.',
  '',
  '```cds',
  'service CatalogService {',
  '  entity Books { key ID : UUID; }',
  '}',
  '```',
  '',
].join('\n');

const t1 = performance.now();
const standalone = JSON.parse(wasm.renderPreviewHtmlJson(JSON.stringify({ slug: 'demo', markdown: md })));
const standaloneMs = performance.now() - t1;
assert.equal(standalone.title, 'WASM Preview Test');
assert.equal(standalone.stepCount, 1);
assert.equal(standalone.usedShell, false);
assert.ok(standalone.html.includes('class="shiki shiki-themes github-light github-dark"'));

const shell = new wasm.WasmPreviewShell(SAMPLE_SHELL);
const t2 = performance.now();
const withShell = JSON.parse(
  shell.renderPreview(
    JSON.stringify({
      slug: 'demo',
      markdown: md,
      rulesVr: '[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] A\n[VALIDATE_1]\n',
    }),
  ),
);
const shellMs = performance.now() - t2;
assert.equal(withShell.usedShell, true);
assert.ok(withShell.html.includes('/css/sap-fundamental.css'));
assert.ok(withShell.html.includes('data-preview="true"'));
assert.ok(withShell.html.includes('id="rules-vr-source"'));
shell.free();

// 4. rules.vr sanitize -> hydrate + fingerprint + codecheck path normalization
const rawVr =
  '[VALIDATE_1]\n###Rule\nsingle-choice\n###Question\nQ?\n###Match\n[x] Yes\n[ ] No\n[VALIDATE_1]\n';
const sanitized = JSON.parse(wasm.sanitizeRulesVrJson(JSON.stringify({ sourceContent: rawVr })));
assert.equal(sanitized.hadCleartextAnswers, true);

const hydrated = JSON.parse(
  wasm.hydrateRulesVrJson(
    JSON.stringify({
      sourceContent: sanitized.sanitizedContent,
      staged: {
        validations: sanitized.stagedValidations,
        codeChecks: sanitized.stagedCodeChecks,
        gradingContext: sanitized.stagedGradingContext,
      },
    }),
  ),
);
assert.equal(hydrated.foundRules, 1);
assert.ok(hydrated.hydratedContent.includes('[x] Yes'));

const fp = JSON.parse(
  wasm.computeQuestionFingerprintJson(
    JSON.stringify({ ruleType: 'single-choice', questionText: 'Q?', options: ['Yes', 'No'] }),
  ),
);
assert.equal(fp.fingerprint.length, 64);

const norm = JSON.parse(
  wasm.normalizeCodeCheckFilesJson(
    JSON.stringify({ files: ['../etc/passwd', './srv/cat-service.cds', 'db/schema.cds'] }),
  ),
);
assert.deepEqual(norm.files, ['srv/cat-service.cds', 'db/schema.cds']);

console.log(
  `sage-wasm smoke test PASSED (naming=${namingMs.toFixed(2)}ms, standalonePreview=${standaloneMs.toFixed(2)}ms, shellPreview=${shellMs.toFixed(2)}ms)`,
);

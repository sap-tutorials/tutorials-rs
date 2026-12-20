//! Verbatim U1 Object Page inline CSS, wiring script, and fingerprinted asset manifest
//! matching `hugo/layouts/tutorials/u1-object-page.html`.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

/// Scoped U1 Object Page CSS embedded by `hugo/layouts/tutorials/u1-object-page.html`.
pub const U1_OBJECT_PAGE_CSS: &str = r#"
  .op-page { max-width: 1200px; margin: 0 auto; padding: 0; }
  .op-header {
    position: sticky;
    top: 0;
    z-index: 30;
    background: var(--sapObjectHeader_Background, var(--sapBackgroundColor));
    border-bottom: 1px solid var(--sapObjectHeader_BorderColor, var(--sapList_BorderColor));
    padding: 1rem 1.5rem 0.5rem;
  }
  .op-header__title {
    font-size: 1.625rem;
    font-weight: 600;
    margin: 0 0 0.25rem;
    color: var(--sapObjectHeader_TitleTextColor, var(--sapTextColor));
    line-height: 1.25;
  }
  .op-header__titlerow {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 1rem;
  }
  .op-header__titlerow .op-header__title { flex: 1 1 auto; }
  .op-header__titlerow .tutorial-print-btn { flex: 0 0 auto; }
  .op-header__description {
    margin: 0 0 0.75rem;
    color: var(--sapObjectHeader_TextColor, var(--sapContent_LabelColor));
    font-size: 0.9375rem;
  }
  .op-header__chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    align-items: center;
    margin-bottom: 0.75rem;
  }
  .op-chip {
    display: inline-flex;
    align-items: center;
    gap: 0.25rem;
    padding: 0.125rem 0.625rem;
    border-radius: 999px;
    background: var(--sapInfobar_Background, var(--sapList_Background));
    color: var(--sapTextColor);
    border: 1px solid var(--sapList_BorderColor);
    font-size: 0.8125rem;
    line-height: 1.5;
  }
  .op-chip__icon { opacity: 0.7; font-size: 0.875rem; }
  .op-chip--tag {
    background: var(--sapButton_Lite_Background, transparent);
    border-color: var(--sapButton_Lite_BorderColor, var(--sapList_BorderColor));
  }
  .op-chip--link {
    color: inherit;
    text-decoration: none;
    cursor: pointer;
    transition: background-color 120ms ease-out, border-color 120ms ease-out;
  }
  .op-chip--link:hover {
    background-color: var(--sapList_Hover_Background, rgba(0, 0, 0, 0.04));
    border-color: var(--sapList_BorderColor);
  }
  .op-chip--link:focus-visible {
    outline: 2px solid var(--sapContent_FocusColor, #0070f2);
    outline-offset: 2px;
  }
  .op-progress {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    margin-left: auto;
    font-size: 0.8125rem;
    color: var(--sapContent_LabelColor);
  }
  .op-progress__ring {
    --size: 32px;
    --pct: 0;
    width: var(--size);
    height: var(--size);
    border-radius: 50%;
    background: conic-gradient(var(--sapBrandColor, #0070f2) calc(var(--pct) * 1%), var(--sapList_BorderColor) 0);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    position: relative;
  }
  .op-progress__ring::after {
    content: "";
    width: calc(var(--size) - 6px);
    height: calc(var(--size) - 6px);
    border-radius: 50%;
    background: var(--sapObjectHeader_Background, var(--sapBackgroundColor));
    position: absolute;
  }
  .op-progress__label {
    position: relative;
    z-index: 1;
    font-size: 0.6875rem;
    font-weight: 600;
    color: var(--sapTextColor);
  }
  .op-anchor { margin: 0 -1.5rem; }
  .op-anchor ui5-tabcontainer {
    --_ui5-v2_0_0-rc_3_TabContainer_default_overflow_button_padding: 0;
  }
  .op-body { padding: 1.5rem; }
  .op-section { scroll-margin-top: 180px; padding-top: 2.5rem; }
  .op-page .tutorial-step { scroll-margin-top: calc(var(--op-header-h, 110px) + 1rem); }
  .op-section:first-child { padding-top: 1rem; }
  .op-section + .op-section { border-top: 1px solid var(--sapList_BorderColor); margin-top: 1.5rem; }
  .op-section__heading {
    font-size: 1.125rem;
    font-weight: 600;
    margin: 0 0 0.75rem;
    color: var(--sapTextColor);
  }
  .op-discussion__cta { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1rem; }
  .op-discussion__hint { color: var(--sapContent_LabelColor); font-size: 0.9375rem; margin: 0 0 0.75rem; }
  .op-feedback-channels {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 1rem;
    margin-top: 1rem;
  }
  .op-feedback-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 1rem 1.25rem;
    background: var(--sapList_Background, var(--sapBackgroundColor, #fff));
    border: 1px solid var(--sapList_BorderColor);
    border-radius: 0.5rem;
  }
  .op-feedback-card__title {
    margin: 0 0 0.375rem;
    font-size: 0.9375rem;
    font-weight: 600;
    color: var(--sapTextColor);
  }
  .op-feedback-card__desc {
    margin: 0 0 0.875rem;
    font-size: 0.8125rem;
    line-height: 1.45;
    color: var(--sapContent_LabelColor);
  }
  .op-feedback-card__actions {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  .op-wizard-wrap { margin: 0 0 1rem; }
  .op-wizard-wrap ui5-wizard::part(step-content) { display: none; }
  .op-twocol { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 1.5rem; align-items: start; }
  .op-twocol > .tutorial-right-col {
    position: sticky;
    top: var(--op-header-h, 110px);
    align-self: start;
  }
  @media (max-width: 960px) {
    .op-twocol { grid-template-columns: minmax(0, 1fr); }
    .op-twocol > .tutorial-right-col { display: none; }
  }
  #op-mobile-fab {
    position: fixed;
    right: 1rem;
    bottom: 1rem;
    z-index: 40;
    display: none;
  }
  @media (max-width: 960px) {
    #op-mobile-fab { display: inline-flex; }
  }
  #op-mobile-sheet::part(content) {
    padding: 0;
    max-height: 70vh;
    overflow-y: auto;
  }
  #op-mobile-sheet::part(header),
  #op-mobile-sheet::part(footer) {
    padding: 0.5rem 1rem;
  }
  .op-sheet__header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    font-weight: 600;
  }
  .op-sheet__footer {
    display: flex;
    gap: 0.5rem;
    justify-content: space-between;
    width: 100%;
  }
  @media (prefers-reduced-motion: reduce) {
    :root { --u18-reduce-motion: 1; }
  }
  #op-mobile-sheet::part(root) {
    position: fixed;
    bottom: 0;
    left: 0;
    right: 0;
    width: 100%;
    max-width: 100%;
    max-height: 80vh;
    border-radius: 0.75rem 0.75rem 0 0;
    margin: 0;
    transform: none;
    top: auto;
  }
"#;

/// Verbatim U1 Object Page inline `<script type="module">` wiring header height,
/// anchor scroll-spy, progress ring, wizard step indicator, and mobile bottom-sheet.
pub const U1_OBJECT_PAGE_SCRIPT: &str = r#"
  const opHeaderEl = document.querySelector('.op-page > .op-header');
  if (opHeaderEl) {
    const setHeaderHeight = () => {
      const h = Math.round(opHeaderEl.getBoundingClientRect().height);
      if (h > 0) document.documentElement.style.setProperty('--op-header-h', h + 'px');
    };
    setHeaderHeight();
    if (typeof ResizeObserver === 'function') {
      new ResizeObserver(setHeaderHeight).observe(opHeaderEl);
    }
    if (document.fonts?.ready) document.fonts.ready.then(setHeaderHeight);
  }
  const tabs = document.getElementById('op-anchor');
  const sections = Array.from(document.querySelectorAll('[data-op-section]'));
  if (tabs && sections.length) {
    tabs.addEventListener('tab-select', (e) => {
      const id = e.detail?.tab?.dataset?.section;
      if (!id) return;
      const target = document.getElementById('op-' + id);
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    const tabBySection = new Map();
    tabs.querySelectorAll('ui5-tab').forEach(t => tabBySection.set(t.dataset.section, t));
    let active = null;
    const io = new IntersectionObserver((entries) => {
      const visible = entries.filter(e => e.isIntersecting)
        .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
      if (!visible.length) return;
      const id = visible[0].target.id.replace(/^op-/, '');
      if (id === active) return;
      active = id;
      tabBySection.forEach((tab, key) => {
        if (key === id) tab.setAttribute('selected', '');
        else tab.removeAttribute('selected');
      });
    }, { rootMargin: '-160px 0px -50% 0px', threshold: 0 });
    sections.forEach(s => io.observe(s));
  }
  function updateRing() {
    const ring = document.getElementById('op-progress-ring');
    const label = document.getElementById('op-progress-label');
    const wrap = document.getElementById('op-progress');
    if (!ring || !label || !wrap) return;
    const rawTotal = parseInt(wrap.dataset.stepCount || '0', 10) || 0;
    const optionalCount = document.querySelectorAll('.tutorial-step[data-optional="true"]').length;
    const total = Math.max(0, rawTotal - optionalCount);
    const completed = document.querySelectorAll('.tutorial-step.completed:not([data-optional="true"])').length;
    const pct = total ? Math.round((completed / total) * 100) : 0;
    ring.style.setProperty('--pct', String(pct));
    label.textContent = `${completed}/${total}`;
  }
  const stepsRoot = document.querySelector('.tutorial-steps');
  if (stepsRoot) {
    new MutationObserver(updateRing).observe(stepsRoot, { subtree: true, attributes: true, attributeFilter: ['class'] });
  }
  setTimeout(updateRing, 250);
  function getCurrentStep() {
    const els = Array.from(document.querySelectorAll('.tutorial-step'));
    if (!els.length) return 1;
    const center = window.innerHeight / 2;
    let bestIdx = 0, bestDist = Infinity;
    els.forEach((el, i) => {
      const rect = el.getBoundingClientRect();
      if (rect.bottom < 0 || rect.top > window.innerHeight) return;
      const dist = Math.abs(rect.top - center);
      if (dist < bestDist) { bestDist = dist; bestIdx = i; }
    });
    return bestIdx + 1;
  }
  const wizard = document.getElementById('op-step-wizard');
  if (wizard) {
    let isProgrammaticScroll = false, scrollTimer = null;
    wizard.addEventListener('step-change', (e) => {
      if (isProgrammaticScroll) return;
      const targetId = e.detail?.step?.dataset?.stepTarget;
      const anchor = targetId ? document.getElementById(targetId) : null;
      if (!anchor) return;
      isProgrammaticScroll = true;
      anchor.scrollIntoView({ behavior: 'smooth', block: 'start' });
      clearTimeout(scrollTimer);
      scrollTimer = setTimeout(() => { isProgrammaticScroll = false; }, 800);
    });
    const wizardSteps = new Map();
    wizard.querySelectorAll('ui5-wizard-step').forEach(ws => {
      if (ws.dataset.stepTarget) wizardSteps.set(ws.dataset.stepTarget, ws);
    });
    function syncCompletion() {
      wizardSteps.forEach((ws, targetId) => {
        const stepEl = document.getElementById(targetId);
        if (stepEl?.classList.contains('completed')) ws.setAttribute('icon', 'complete');
        else ws.removeAttribute('icon');
      });
    }
    if (stepsRoot) {
      new MutationObserver(syncCompletion).observe(stepsRoot, { subtree: true, attributes: true, attributeFilter: ['class'] });
    }
    setTimeout(syncCompletion, 250);
    const wizardStepEls = Array.from(wizard.querySelectorAll('ui5-wizard-step'));
    let mirrorRaf = null;
    function mirrorScrollToWizard() {
      if (isProgrammaticScroll) return;
      const n = getCurrentStep();
      const target = wizardStepEls[n - 1];
      if (!target || target.selected) return;
      wizardStepEls.forEach((s, i) => { s.selected = (i === n - 1); });
    }
    window.addEventListener('scroll', () => {
      if (mirrorRaf) return;
      mirrorRaf = requestAnimationFrame(() => { mirrorRaf = null; mirrorScrollToWizard(); });
    }, { passive: true });
    setTimeout(mirrorScrollToWizard, 250);
  }
  const fab = document.getElementById('op-mobile-fab');
  const sheet = document.getElementById('op-mobile-sheet');
  const list = document.getElementById('op-mobile-step-list');
  const busy = document.getElementById('op-mobile-busy');
  const closeBtn = document.getElementById('op-sheet-close');
  const prevBtn = document.getElementById('op-sheet-prev');
  const nextBtn = document.getElementById('op-sheet-next');
  const markBtn = document.getElementById('op-sheet-mark');
  const currentLabel = document.getElementById('op-sheet-current');
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const SCROLL_DELAY = reduceMotion ? 0 : 400;
  const tutorialSlug =
    document.querySelector('#progress-bar')?.getAttribute('data-slug') ||
    document.querySelector('#tutorial-rating-mount')?.getAttribute('data-slug') || '';
  function getStepCount() { return list?.querySelectorAll('ui5-li').length || 0; }
  function setBoundaryDisabled(current, total) {
    if (prevBtn) prevBtn.disabled = current <= 1;
    if (nextBtn) nextBtn.disabled = current >= total;
  }
  function syncListFromDom() {
    if (!list) return;
    const total = getStepCount();
    const current = getCurrentStep();
    const completed = new Set(Array.from(document.querySelectorAll('.tutorial-step.completed'))
      .map(el => Number(el.dataset.step || el.id.replace(/^step-/, ''))));
    list.querySelectorAll('ui5-li').forEach(li => {
      const n = Number(li.dataset.stepNumber);
      li.toggleAttribute('selected', n === current);
      if (completed.has(n)) li.setAttribute('icon', 'accept');
      else li.removeAttribute('icon');
    });
    if (currentLabel) currentLabel.textContent = String(current);
    setBoundaryDisabled(current, total);
  }
  function scrollToStep(n) {
    const el = document.getElementById('step-' + n);
    if (!el) return false;
    el.scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth', block: 'start' });
    return true;
  }
  function openSheet() { if (!sheet) return; syncListFromDom(); sheet.setAttribute('open', ''); }
  function closeSheet() { sheet?.removeAttribute('open'); }
  fab?.addEventListener('click', openSheet);
  closeBtn?.addEventListener('click', closeSheet);
  window.opOpenStepSheet = openSheet;
  document.getElementById('embed-steps-btn')?.addEventListener('click', openSheet);
  list?.addEventListener('item-click', (e) => {
    const n = Number(e.detail?.item?.dataset?.stepNumber);
    if (!n || !scrollToStep(n)) return;
    if (busy) busy.active = true;
    setTimeout(() => { if (busy) busy.active = false; closeSheet(); }, SCROLL_DELAY);
  });
  prevBtn?.addEventListener('click', () => {
    const current = getCurrentStep();
    if (current > 1 && scrollToStep(current - 1)) requestAnimationFrame(() => requestAnimationFrame(syncListFromDom));
  });
  nextBtn?.addEventListener('click', () => {
    const current = getCurrentStep(), total = getStepCount();
    if (current < total && scrollToStep(current + 1)) requestAnimationFrame(() => requestAnimationFrame(syncListFromDom));
  });
  window.opStepNav = function (dir) {
    const total = document.querySelectorAll('.tutorial-step').length;
    if (!total) return false;
    const target = getCurrentStep() + (dir === 'next' ? 1 : -1);
    if (target < 1 || target > total || !scrollToStep(target)) return false;
    requestAnimationFrame(() => requestAnimationFrame(syncListFromDom));
    return true;
  };
  markBtn?.addEventListener('click', () => {
    const current = getCurrentStep();
    if (typeof window.completeStep === 'function' && tutorialSlug) {
      window.completeStep(tutorialSlug, current);
      syncListFromDom();
    }
  });
  const latestBranchState = new Map();
  document.addEventListener('branch:state-change', (e) => {
    if (e.detail?.branchPointId) latestBranchState.set(e.detail.branchPointId, e.detail);
  });
  function getStepBranchContext(stepNum) {
    const mount = document.getElementById('step-' + stepNum)?.querySelector('.tutorial-branch-mount[data-branch-point-id]');
    return mount ? (latestBranchState.get(mount.dataset.branchPointId) || null) : null;
  }
  window.opGetCurrentStep = function () {
    const n = getCurrentStep();
    const heading = document.getElementById('step-' + n)?.querySelector('.step-title-text')?.textContent?.trim() || '';
    const ctx = { slug: tutorialSlug, n, heading };
    const bc = getStepBranchContext(n);
    if (bc) ctx.branchContext = bc;
    return ctx;
  };
  window.opGetCurrentStepBranchContext = getStepBranchContext;
"#;

/// Fingerprinted tutorial-specific CSS & Vue island URLs discovered from the live deployed
/// Hugo site (so zero-Hugo pages always pair with the exact current deploy's hashed bundles).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TutorialAssetManifest {
    /// Fingerprinted `/css/rich-media.min.<hash>.css` path (if discovered).
    #[serde(default)]
    pub rich_media_css: Option<String>,
    /// Map of island entry name (e.g. `"validation"`, `"nav-dropdown"`, `"tutorial-pip"`)
    /// to its fingerprinted `/js/<name>-<hash>.js` path.
    #[serde(default)]
    pub islands: BTreeMap<String, String>,
}

static RE_RICH_MEDIA_CSS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"/css/rich-media\.min\.[a-f0-9]+\.css"#).unwrap());
static RE_PIP_SRC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"data-pip-src=["']?(/js/tutorial-pip-[A-Za-z0-9_-]+\.js)["']?"#).unwrap()
});

const KNOWN_ISLANDS: &[&str] = &[
    "nav-dropdown",
    "tutorial-pip-launcher",
    "tutorial-pip",
    "tutorial-rating",
    "tutorial-variables",
    "code-check",
    "validation",
    "tutorial-branches",
    "related-graph",
    "learning-path",
];

impl TutorialAssetManifest {
    /// Extract live deployed fingerprinted CSS & Vue island paths from any Hugo-rendered
    /// tutorial HTML document in `ContentCurrent`.
    #[must_use]
    pub fn from_reference_html(html: &str) -> Self {
        let rich_media_css = RE_RICH_MEDIA_CSS.find(html).map(|m| m.as_str().to_owned());

        let mut islands = BTreeMap::new();
        for &name in KNOWN_ISLANDS {
            let prefix = format!("/js/{name}-");
            let mut search_from = 0usize;
            while let Some(rel) = html[search_from..].find(&prefix) {
                let start = search_from + rel;
                let hash_start = start + prefix.len();
                let tail = &html[hash_start..];
                if let Some(js_pos) = tail.find(".js") {
                    let hash = &tail[..js_pos];
                    if (6..=16).contains(&hash.len())
                        && hash
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        islands.insert(
                            name.to_owned(),
                            html[start..hash_start + js_pos + 3].to_owned(),
                        );
                        break;
                    }
                }
                search_from = hash_start;
            }
        }
        if let Some(caps) = RE_PIP_SRC.captures(html) {
            islands.insert("tutorial-pip".to_owned(), caps[1].to_owned());
        }

        Self {
            rich_media_css,
            islands,
        }
    }

    /// Resolve a Vite island entry name to its fingerprinted `/js/...` URL,
    /// falling back to `/js/<name>.js` when absent (matching `island-src.html`).
    #[must_use]
    pub fn island_src(&self, name: &str) -> String {
        self.islands
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("/js/{name}.js"))
    }
}

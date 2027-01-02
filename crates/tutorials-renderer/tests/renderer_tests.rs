use tutorials_parser::{Channel, ComposeOptions, compose_tutorial};
use tutorials_renderer::{
    LlmsCategoryCount, LlmsIndexInput, LlmsTutorialEntry, SitemapEntry, SitemapKind,
    TutorialRenderOptions, escape_html, extract_plain_body_text, find_unrendered_artifacts,
    generate_llms_full_txt, generate_llms_txt, generate_sitemap_xml,
    render_standalone_preview_html, render_step_markdown, render_tutorial_body,
    render_tutorial_full_doc,
};
use tutorials_shell::{PageMeta, compute_body_hash, parse_shell, sha256_hex};
use tutorials_step_slicer::slice_html_step;

const SAMPLE_SHELL: &str = r#"<!doctype html><html data-page-kind=generic data-page-slug data-page-title=_shell><head><title>_shell</title><meta name=description content="Default"><meta name=robots content="noindex, nofollow"><link rel=canonical href=https://developers.sap.com/_shell/><meta property=og:title content="_shell"><meta name=twitter:title content="_shell"><meta property=og:description content="Default"><meta name=twitter:description content="Default"><meta property=og:url content="https://developers.sap.com/_shell/"><script type=application/ld+json>{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"name":"Home","item":"https://developers.sap.com/"}]}</script></head><body><span class=embed-bar__title>_shell</span><!-- MAIN --><footer>SAP Developers</footer></body></html>"#;

#[test]
fn end_to_end_compose_to_full_doc_u1_contract_and_slicer_compat() {
    let md = r#"---
parser: v2
title: Build a CAP App </script> & More
description: Learn how to build and run a CAP service.
time: 15
author_name: Jane Doe
primary_tag: software-product>sap-btp--cloud-foundry-environment
tags:
  - tutorial>beginner
  - software-product>sap-btp--cloud-foundry-environment
testedWith:
  "@sap/cds": "10.1.0"
  node: "22.x"
communityThreadUrl: https://community.sap.com/t5/cap/123
variables:
  - name: APP_NAME
    type: string
    label: Application Name
    placeholder: my-bookshop
---

## You will learn
- How to scaffold a **CAP** project with `cds init`
- How to run `cds watch` locally

## Prerequisites
- Install Node.js 22+
- Review [CAP basics](cap-basics)

## Video Version
Welcome to the hands-on walkthrough before step one.

### Initialize the project {time=5m}

Click :ui[New Project]{type=button} or press :kbd[Mod+S] via :menu[File > New] with :icon[save]{label="Save"}.

Use your app name `{{var:APP_NAME}}` and also prose {{var:APP_NAME}}.

Ask for help: :ask[How does cds init work?]

See :tutorial[cap-hello]{label="Hello CAP"}, :note[1234567], :help[btp/setup], :api[cds.serve]{lib=cap-node}, :since[CAP 10], and :spoiler[secret answer].

:::details[Why CAP 10?]{open=true}
CAP 10 simplifies service bootstrapping.
:::

:::result
You now have a working `bookshop` folder.
:::

[OPTION BEGIN [Node.js] sync=runtime]
Run `npm start` for Node.
[OPTION END]

[OPTION BEGIN [Java] sync=runtime]
Run `mvn spring-boot:run` for Java.
[OPTION END]

### Configure your OS {time=5m}

[OPTION BEGIN [Windows]]
Run `choco install cds` on Windows.
[OPTION END]

[OPTION BEGIN [macOS]]
Run `brew install cds` on macOS.
[OPTION END]

[BRANCH_BEGIN group="db" key="sqlite" label="SQLite"]
### Configure SQLite
Use in-memory SQLite.
[BRANCH_END]

[BRANCH_BEGIN group="db" key="hana" label="SAP HANA Cloud"]
### Configure HANA
Bind to HANA Cloud.
[BRANCH_END]

### Verify the service {time=5m optional}

> [!TIP]
> Open `http://localhost:4004` to inspect the service index.

```js
const cds = require('@sap/cds'); // [!code highlight]
const oldVal = 1; // [!code --]
const newVal = 2; // [!code ++]
module.exports = cds.service.impl(async function () {}); // [!code focus]
```
"#;

    let rules_vr = r#"[VALIDATE_1]
###Rule
single-choice

###Question
Which command starts local CAP dev mode?

###Match
[x] cds watch
[ ] cds destroy

[VALIDATE_1]

[CODECHECK_3]
###Goal
Implement a basic CAP service handler.

###Language
javascript

###Reference
module.exports = () => {};
[CODECHECK_3]
"#;

    let mut composed = compose_tutorial(
        md,
        Some(rules_vr),
        &ComposeOptions {
            slug: "cap-demo".to_string(),
            channel: Channel::Prod,
            repo_name: Some("Tutorials".to_string()),
            branch: Some("main".to_string()),
            allow_preview_data_urls: false,
        },
    )
    .expect("compose_tutorial should succeed");
    composed.steps[1].skip_if = Some("already_installed".to_string());

    let opts = TutorialRenderOptions {
        allow_preview_data_urls: false,
        include_vue_mounts: true,
        mission_slug: Some("mission-cap".to_string()),
        is_preview: false,
        related_tutorials: Vec::new(),
        ..Default::default()
    };

    let body = render_tutorial_body(&composed, &opts);
    assert_eq!(body.step_count, 3);

    // U1 Object Page DOM contract: <main> + <h1> OUTSIDE <main>, NO <article>
    assert!(
        body.body_html
            .contains(r#"<div class="op-page" data-slug="cap-demo">"#)
    );
    assert!(
        body.body_html
            .contains("<main class=\"tutorial-main op-twocol\">")
    );
    assert!(
        !body.body_html.contains("<article"),
        "U1 Object Page must NOT contain <article>"
    );
    let h1_pos = body
        .body_html
        .find(r#"<h1 class="op-header__title tutorial-hero-title">"#)
        .expect("missing <h1>");
    let main_pos = body.body_html.find("<main ").expect("missing <main>");
    assert!(h1_pos < main_pos, "<h1> must appear outside/before <main>");

    // Header chips, print button, anchor tabs
    assert!(body.body_html.contains(r#"data-action="print-tutorial""#));
    assert!(
        body.body_html
            .contains(r#"<ui5-tabcontainer id="op-anchor""#)
    );
    assert!(body.body_html.contains(r#"data-section="overview""#));
    assert!(body.body_html.contains(r#"data-section="prerequisites""#));
    assert!(body.body_html.contains(r#"data-section="steps""#));
    assert!(body.body_html.contains(r#"data-section="resources""#));
    assert!(body.body_html.contains(r#"data-section="discussion""#));
    assert!(body.body_html.contains("@sap/cds"));
    assert!(body.body_html.contains("10.1.0"));

    // Variables panel + JSON
    assert!(
        body.body_html
            .contains(r#"<div id="tutorial-variables-panel" data-slug="cap-demo" data-mission-slug="mission-cap"></div>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<script id="tutorial-variables" type="application/json">"#)
    );
    assert!(
        body.body_html
            .contains(r#"<span class="tut-var" data-tut-var="APP_NAME">"#)
    );

    // Overview, prerequisites, intro
    assert!(
        body.body_html
            .contains(r#"<span class="check-icon">✔</span>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="tutorial-prerequisites__body">"#)
    );
    assert!(body.body_html.contains(r#"<div class="tutorial-intro">"#));
    assert!(
        body.body_html
            .contains("Welcome to the hands-on walkthrough")
    );

    // Step sections + Vue mounts (exact Hugo tutorial-step.html accordion DOM)
    assert!(
        body.body_html
            .contains(r#"<div id="step-1" class="tutorial-step" data-step="1""#)
    );
    assert!(
        body.body_html
            .contains(r#"<span class="step-title-text">Initialize the project</span>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="step-validation-mount" data-step="1"></div>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="step-codecheck-mount" data-slug="cap-demo" data-step="3""#)
    );
    // Code-check reference solution must NEVER leak into rendered HTML!
    assert!(!body.body_html.contains("module.exports = () => {};"));
    assert!(
        body.body_html
            .contains(r#"<div class="tutorial-branch-mount""#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="tutorial-skip-mount" data-step="2"></div>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div id="tutorial-rating-mount" data-slug="cap-demo"></div>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="tutorial-reset-mount" data-slug="cap-demo"></div>"#)
    );
    assert!(body.body_html.contains(
        r#"<div id="tutorial-community-threads-mount" data-kind="tutorial" data-slug="cap-demo" data-canonical-url="https://community.sap.com/t5/cap/123"></div>"#
    ));

    // Right rail sidebar, progress bar, PiP launcher, TOC, KG desktop island
    assert!(
        body.body_html
            .contains(r#"<aside class="tutorial-right-col">"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div id="progress-bar" data-step-count="3" data-slug="cap-demo"></div>"#)
    );
    assert!(
        body.body_html.contains(
            r#"<div id="tutorial-pip-launcher" data-slug="cap-demo" data-active-step="1""#
        )
    );
    assert!(
        body.body_html
            .contains(r#"<nav class="step-toc" aria-label="Steps">"#)
    );
    assert!(
        body.body_html
            .contains(r##"<li class="step-toc-item" data-toc-step="1"><a href="#step-1">"##)
    );
    assert!(
        body.body_html
            .contains(r##"<li class="step-toc-item" data-toc-step="3"><a href="#step-3">"##)
    );
    assert!(body.body_html.contains(r#"<div class="kg-sidebar-desktop" data-vue-island="related-graph" data-slug="cap-demo"></div>"#));

    // v2 shortcodes rendered cleanly
    assert!(body.body_html.contains(
        r#"<span class="tut-ui tut-ui--button" data-ui-type="button">New Project</span>"#
    ));
    assert!(body.body_html.contains(r#"<kbd class="tut-kbd" data-kbd data-win="Ctrl+S" data-mac="⌘S" data-linux="Ctrl+S" aria-label="Ctrl+S">Ctrl+S</kbd>"#));
    assert!(body.body_html.contains(
        r#"<span class="tut-menu" role="text" aria-label="File, then New"><span class="tut-menu__item">File</span><span class="tut-menu__sep" aria-hidden="true">›</span><span class="tut-menu__item">New</span></span>"#
    ));
    assert!(body.body_html.contains(
        r#"<span class="tut-icon-wrap"><ui5-icon name="save" accessible-name="Save"></ui5-icon></span>"#
    ));
    assert!(body.body_html.contains(
        r#"<button type="button" class="tut-ask-btn" data-ask-prompt="How does cds init work?">Ask Joule</button>"#
    ));
    assert!(body.body_html.contains(
        r#"<a class="tut-xref" href="/tutorials/cap-hello" data-slug="cap-hello">Hello CAP</a>"#
    ));
    assert!(body.body_html.contains(
        r#"<a class="tut-xref tut-xref--external" href="https://me.sap.com/notes/1234567" target="_blank" rel="noopener noreferrer">SAP Note 1234567</a>"#
    ));
    assert!(body.body_html.contains(
        r#"<a class="tut-xref tut-xref--api" href="https://cap.cloud.sap/docs/node.js/api#cds.serve" target="_blank" rel="noopener noreferrer"><code>cds.serve</code></a>"#
    ));
    assert!(
        body.body_html
            .contains(r#"<span class="tut-since-tag">CAP 10</span>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<span class="tut-spoiler">secret answer</span>"#)
    );

    // Collapsible <details> alert & non-collapsible <aside> result alert
    assert!(body.body_html.contains(
        r#"<details class="alert alert-details" open><summary class="alert__summary">Why CAP 10?</summary><div class="alert__body">"#
    ));
    assert!(
        body.body_html
            .contains(r#"<aside class="alert alert-result" role="note"><div class="alert__body">"#)
    );

    // Synced option-tabs ARIA tablist / tabpanel
    assert!(
        body.body_html
            .contains(r#"<div class="option-tabs" data-component="tabs">"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="fd-tabs" role="tablist" data-sync-key="runtime">"#)
    );
    assert!(body.body_html.contains(r#"role="tab""#));
    assert!(body.body_html.contains(r#"aria-selected="true""#));
    assert!(body.body_html.contains(r#"aria-selected="false""#));
    assert!(body.body_html.contains(r#"data-sync-value="Node.js""#));
    assert!(body.body_html.contains(r#"role="tabpanel""#));
    assert!(
        body.body_html
            .contains(r#"data-tab-panel="1" data-tab-name="Java" data-sync-value="Java" hidden>"#)
    );

    // OS options wrapper
    assert!(
        body.body_html
            .contains(r#"<div class="os-options" data-os-options>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="os-panel" data-os="Windows">"#)
    );
    assert!(
        body.body_html
            .contains(r#"<div class="os-panel" data-os="macOS">"#)
    );

    // GFM alert blockquote & diff markers
    assert!(
        body.body_html
            .contains(r#"<aside class="alert alert-tip" role="note">"#)
    );
    assert!(
        body.body_html
            .contains(r#"data-lang="js" data-diff="true""#)
    );
    assert!(body.body_html.contains(
        r#"<span class="code-line diff-highlight">const cds = require(&#39;@sap/cds&#39;);</span>"#
    ));
    assert!(
        body.body_html
            .contains(r#"<span class="code-line diff-removed">const oldVal = 1;</span>"#)
    );
    assert!(
        body.body_html
            .contains(r#"<span class="code-line diff-added">const newVal = 2;</span>"#)
    );
    assert!(body.body_html.contains(r#"<span class="code-line diff-focus">module.exports = cds.service.impl(async function () {});</span>"#));

    // Tutorial JSON script block must never allow raw `</script>` breakout
    assert!(
        body.body_html
            .contains(r#"<script id="tutorial-data" type="application/json">"#)
    );
    assert!(!body.body_html.contains("</script> & More"));

    // Verify body_hash parity with tutorials-shell
    let expected_meta = PageMeta {
        kind: "tutorial".into(),
        slug: "cap-demo".into(),
        title: "Build a CAP App </script> & More".into(),
        description: Some("Learn how to build and run a CAP service.".into()),
        canonical_url: None,
        sm_tech_ids: vec![],
    };
    assert_eq!(
        body.body_hash,
        compute_body_hash(&body.body_html, &expected_meta)
    );

    // Plain body text excludes <script> JSON and HTML tags
    assert!(body.body_text.contains("Initialize the project"));
    assert!(
        body.body_text
            .contains("CAP 10 simplifies service bootstrapping.")
    );
    assert!(!body.body_text.contains("<section"));
    assert!(!body.body_text.contains("hasValidation"));

    // Full document composition with __shell__
    let shell = parse_shell(SAMPLE_SHELL).unwrap();
    let full = render_tutorial_full_doc(&composed, &shell, &opts);
    assert_eq!(full.body_hash, body.body_hash);
    assert_eq!(full.content_hash, sha256_hex(full.full_html.as_bytes()));
    assert!(full.full_html.contains(r#"data-page-kind="tutorial""#));
    assert!(full.full_html.contains(r#"data-page-slug="cap-demo""#));
    assert!(full.full_html.contains(
        r#"<link rel="canonical" href="https://developers.sap.com/tutorials/cap-demo/">"#
    ));

    // Cross-crate DOM compatibility: tutorials-step-slicer MUST slice every step!
    for (n, expected_title) in [
        (1, "Initialize the project"),
        (2, "Configure your OS"),
        (3, "Verify the service"),
    ] {
        let slice_body = slice_html_step("cap-demo", &body.body_html, n)
            .expect("step slicer should slice body_html");
        assert_eq!(slice_body.step_number, n);
        assert_eq!(slice_body.total_steps, 3);
        assert_eq!(slice_body.step_title, expected_title);
        assert!(slice_body.text_length > 10);

        let slice_full = slice_html_step("cap-demo", &full.full_html, n)
            .expect("step slicer should slice full_html");
        assert_eq!(slice_full.step_title, expected_title);
        assert_eq!(slice_full.total_steps, 3);
    }

    // Standalone preview HTML
    let preview = render_standalone_preview_html(
        &composed,
        &TutorialRenderOptions {
            is_preview: true,
            include_vue_mounts: false,
            ..Default::default()
        },
    );
    assert!(preview.starts_with("<!doctype html>"));
    assert!(preview.contains(r#"data-preview="true""#));
    assert!(!preview.contains("step-validation-mount"));
    assert!(!preview.contains("tutorial-rating-mount"));
}

#[test]
fn markdown_long_code_blocks_and_fenced_shortcodes_not_expanded() {
    let mut lines = Vec::new();
    lines.push("```ts".to_string());
    for i in 1..=26 {
        lines.push(format!("const line{i} = {i};"));
    }
    lines.push("```".to_string());
    lines.push(String::new());
    lines.push("```markdown".to_string());
    lines.push(r#"{{< tut-ui label="Literal" >}}"#.to_string());
    lines.push("```".to_string());
    lines.push(String::new());
    lines.push(r#"Inline code `{{< tut-ui label="Inline" >}}` stays literal."#.to_string());

    let html = render_step_markdown(&lines.join("\n"), false);
    assert!(html.contains(r#"<div class="code-block code-block-long" data-lang="ts">"#));
    assert!(html.contains(r#"<div class="code-block-body" data-collapsed="true">"#));
    assert!(html.contains("&lt; tut-ui label=&quot;Literal&quot; &gt;"));
    assert!(html.contains(r#"<code>{{&lt; tut-ui label="Inline" &gt;}}</code>"#));
    assert!(!html.contains(r#"<span class="tut-ui">Inline</span>"#));
    assert!(!html.contains(r#"<span class="tut-ui">Literal</span>"#));
}

#[test]
fn markdown_images_links_and_raw_html_security() {
    let png_data = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let svg_data = "data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+";

    let md = format!(
        "![Diagram Alt]({png_data})\n\n![Evil SVG]({svg_data})\n\n![JS Img](javascript:alert(1))\n\n[Bad Link](javascript:alert(1)) and [VB](vbscript:msgbox(1)) and [Good](https://developers.sap.com)\n\n<span class=\"tut-var\" data-tut-var=\"HOST\">my-host</span>\n\n<iframe class=\"lazy-embed\" data-src=\"https://www.youtube.com/embed/abc\"></iframe>\n\n<script>alert('xss')</script>\n\n<div onclick=\"evil()\">click</div>\n\n<iframe src=\"https://evil.example\"></iframe>"
    );

    // Without preview data URLs: PNG data URL is blocked too
    let prod_html = render_step_markdown(&md, false);
    assert!(!prod_html.contains("data:image/png"));
    assert!(!prod_html.contains("data:image/svg"));
    assert!(!prod_html.contains("javascript:"));
    assert!(!prod_html.contains("vbscript:"));
    assert!(prod_html.contains(r#"<a href="https://developers.sap.com">Good</a>"#));
    assert!(prod_html.contains(r#"<span class="tut-var" data-tut-var="HOST">my-host</span>"#));
    assert!(prod_html.contains(
        r#"<iframe class="lazy-embed" data-src="https://www.youtube.com/embed/abc"></iframe>"#
    ));
    assert!(!prod_html.contains("<script>"));
    assert!(prod_html.contains("&lt;script&gt;"));
    assert!(!prod_html.contains(r#"onclick="evil()""#));
    assert!(!prod_html.contains(r#"<iframe src="https://evil.example">"#));

    // With preview data URLs: raster PNG allowed + rendered as captioned <figure>, SVG STILL blocked!
    let preview_html = render_step_markdown(&md, true);
    assert!(
        preview_html
            .contains(r#"<figure class="tutorial-figure"><img src="data:image/png;base64,"#)
    );
    assert!(preview_html.contains(r#"loading="lazy" decoding="async" data-zoomable="true" tabindex="0" role="button" aria-label="View larger image: Diagram Alt"><figcaption class="tutorial-figcaption">Diagram Alt</figcaption></figure>"#));
    assert!(!preview_html.contains("data:image/svg"));
    assert!(!preview_html.contains("javascript:"));

    // GitHub raw images rewrite to /img-cdn/?u=...&w=1440 + responsive srcset (Hugo render-image parity)
    let gh_html = render_step_markdown(
        "![Step shot](https://raw.githubusercontent.com/sap-tutorials/Tutorials/main/tutorials/a/01.png)",
        false,
    );
    assert!(gh_html.contains(r#"src="/img-cdn/?u=https%3A%2F%2Fraw.githubusercontent.com%2Fsap-tutorials%2FTutorials%2Fmain%2Ftutorials%2Fa%2F01.png&amp;w=1440""#));
    assert!(gh_html.contains("480w"));
    assert!(gh_html.contains("960w"));
    assert!(gh_html.contains("1440w"));
    assert!(
        gh_html.contains(r#"sizes="(max-width: 640px) 100vw, (max-width: 1024px) 90vw, 1440px""#)
    );
}

#[test]
fn markdown_all_leaf_and_container_shortcodes() {
    let md = r#"
{{< tut-requires slug="cap-setup" title="CAP Setup" time="10" optional="true" >}}

{{< tut-diagram src="https://example.com/arch.svg" alt="Architecture" caption="System view" theme="auto" >}}

{{< tut-cast src="https://example.com/demo.cast" rows="24" cols="80" speed="1.5" poster="npt:0:02" >}}

{{< tut-compare before="https://example.com/old.png" after="https://example.com/new.png" labels="Old|New" >}}

{{% tut-figure label="My Figure" align="center" %}}
![Inner](https://example.com/pic.png)
{{% /tut-figure %}}

{{% tut-qa-only reason="Draft review" %}}
QA check **notes**.
{{% /tut-qa-only %}}

{{% tut-alert type="troubleshoot" title="Build failed?" %}}
Run `npm ci`.
{{% /tut-alert %}}

> [!WARNING]
> Do not commit secrets.

> Plain blockquote stays intact.

| Col A | Col B |
| --- | --- |
| ~~old~~ | **new** |

- [x] Done task
- [ ] Pending task
"#;

    let html = render_step_markdown(md, false);
    assert!(
        html.contains(r#"<div class="tut-requires" data-slug="cap-setup" data-optional="true">"#)
    );
    assert!(html.contains(r#"<figure class="tut-diagram" data-theme="auto">"#));
    assert!(html.contains(r#"<figcaption>System view</figcaption>"#));
    assert!(html.contains(r#"<div class="tut-cast" data-tut-cast="https://example.com/demo.cast" data-rows="24" data-cols="80" data-speed="1.5" data-poster="npt:0:02">"#));
    assert!(html.contains(r#"<div class="tut-compare" data-compare data-labels="Old|New">"#));
    assert!(html.contains(r#"<figure class="tut-figure" data-figure-align="center">"#));
    assert!(html.contains(r#"<figcaption class="tut-figure__caption">My Figure</figcaption>"#));
    assert!(html.contains(r#"<aside class="tut-qa-only" role="note">"#));
    assert!(html.contains(r#"<details class="alert alert-troubleshoot"><summary class="alert__summary">Build failed?</summary>"#));
    assert!(html.contains(r#"<aside class="alert alert-warning" role="note">"#));
    assert!(html.contains("<blockquote>"));
    assert!(html.contains("<table>"));
    assert!(html.contains("<del>old</del>"));
    assert!(html.contains(r#"type="checkbox""#));
}

#[test]
fn escape_html_and_extract_plain_body_text() {
    assert_eq!(
        escape_html(r#"<a & "b" 'c'>"#),
        "&lt;a &amp; &quot;b&quot; &#39;c&#39;&gt;"
    );

    let html = r#"<div><h1>Hello &amp; Welcome</h1><!-- hidden --><script>{"secret":1}</script><style>.x{}</style><p>Line 1<br>Line 2 &nbsp; &lt;ok&gt;</p></div>"#;
    assert_eq!(
        extract_plain_body_text(html),
        "Hello & Welcome Line 1 Line 2 <ok>"
    );
}

#[test]
fn seo_sitemap_xml_matches_smoke_and_guard_contracts() {
    let entries = vec![
        SitemapEntry {
            path: "/".into(),
            kind: SitemapKind::Homepage,
            lastmod: Some("2026-12-19T00:00:00+00:00".into()),
            is_private: false,
        },
        // Bare /tutorials/ index MUST be excluded
        SitemapEntry {
            path: "/tutorials/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/tutorials/cap-hello/".into(),
            kind: SitemapKind::Tutorial,
            lastmod: Some("2026-12-18T12:00:00+00:00".into()),
            is_private: false,
        },
        // Private tutorial MUST be excluded
        SitemapEntry {
            path: "/tutorials/secret-draft/".into(),
            kind: SitemapKind::Tutorial,
            lastmod: Some("2026-12-18T12:00:00+00:00".into()),
            is_private: true,
        },
        SitemapEntry {
            path: "/tutorials/mission-cap/".into(),
            kind: SitemapKind::Mission,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/tutorials/group-cap/".into(),
            kind: SitemapKind::Group,
            lastmod: None,
            is_private: false,
        },
        SitemapEntry {
            path: "/concepts/sap-cap/".into(),
            kind: SitemapKind::Other,
            lastmod: None,
            is_private: false,
        },
    ];

    let xml = generate_sitemap_xml("https://developers.sap.com/", &entries);
    assert!(xml.starts_with(r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>"#));
    assert!(xml.contains(
        r#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">"#
    ));
    assert!(xml.contains("<loc>https://developers.sap.com/</loc>"));
    assert!(xml.contains("<changefreq>daily</changefreq><priority>1.0</priority>"));
    assert!(xml.contains("<loc>https://developers.sap.com/tutorials/cap-hello/</loc>"));
    assert!(xml.contains(
        r#"<xhtml:link rel="alternate" type="text/markdown" href="https://developers.sap.com/tutorials/cap-hello.md"/>"#
    ));
    assert!(xml.contains("<lastmod>2026-12-18T12:00:00+00:00</lastmod>"));
    assert!(xml.contains("<changefreq>weekly</changefreq><priority>0.8</priority>"));
    assert!(xml.contains("<changefreq>weekly</changefreq><priority>0.7</priority>"));
    assert!(xml.contains("<changefreq>monthly</changefreq><priority>0.5</priority>"));
    // Exclusions verified
    assert!(!xml.contains("<loc>https://developers.sap.com/tutorials/</loc>"));
    assert!(!xml.contains("secret-draft"));
}

#[test]
fn seo_llms_txt_and_llms_full_txt_contracts() {
    let categories: Vec<LlmsCategoryCount> = (1..=35)
        .map(|i| LlmsCategoryCount {
            slug: format!("cat-{i}"),
            label: format!("Category {i}"),
            count: 100 - i,
        })
        .collect();

    let llms = generate_llms_txt(&LlmsIndexInput {
        origin: "https://developers.sap.com/".into(),
        categories,
    });
    assert!(llms.starts_with("# SAP Developers Tutorials\n"));
    assert!(llms.contains("Content policy:"));
    assert!(llms.contains("https://developers.sap.com/AGENTS.md"));
    assert!(llms.contains("## Missions"));
    assert!(llms.contains("## Tutorial Categories"));
    assert!(llms.contains("## Reference"));
    assert!(llms.contains("- [Category 1](https://developers.sap.com/tags/cat-1/) — 99 tutorials"));
    assert!(
        llms.contains("- [Category 30](https://developers.sap.com/tags/cat-30/) — 70 tutorials")
    );
    // Capped at 30 categories
    assert!(!llms.contains("Category 31"));

    let tutorials = vec![
        LlmsTutorialEntry {
            slug: "cap-hello".into(),
            title: "Hello CAP".into(),
            level: "beginner".into(),
            time_minutes: 15,
            tags: vec!["cap".into(), "btp".into()],
            description: "Build a <b>CAP</b> service.".into(),
            author: "Jane Doe".into(),
            lastmod_date: Some("2026-12-19".into()),
            is_private: false,
        },
        LlmsTutorialEntry {
            slug: "private-tut".into(),
            title: "Secret".into(),
            level: "advanced".into(),
            time_minutes: 30,
            tags: vec!["internal".into()],
            description: "Hidden".into(),
            author: "Nobody".into(),
            lastmod_date: None,
            is_private: true,
        },
    ];

    let full = generate_llms_full_txt("https://developers.sap.com", &tutorials);
    assert!(full.starts_with("# SAP Developers Tutorials — Full Catalog\n"));
    assert!(full.contains("# Missions"));
    assert!(full.contains("# Tutorials"));
    assert!(full.contains("URL: https://developers.sap.com/tutorials/cap-hello/\n"));
    assert!(full.contains("Markdown: https://developers.sap.com/tutorials/cap-hello.md\n"));
    assert!(full.contains("Title: Hello CAP\n"));
    assert!(full.contains("Type: Tutorial\n"));
    assert!(full.contains("Level: beginner\n"));
    assert!(full.contains("Time: 15 minutes\n"));
    assert!(full.contains("Tags: cap, btp\n"));
    assert!(full.contains("Description: Build a CAP service.\n"));
    assert!(full.contains("Author: Jane Doe\n"));
    assert!(full.contains("Last updated: 2026-12-19\n"));
    assert!(!full.contains("private-tut"));
}

#[test]
fn playground_abap_and_baip_platform_rendering_and_gfm_alerts() {
    let md = r#"---
parser: v2
title: Interactive Playground Parity Test
primary_tag: tutorial>tutorial
tags:
  - tutorial>beginner
time: 15
author_name: Thomas Jung
author_profile: https://github.com/jung-thomas
---

# Interactive Playground Parity Test
<!-- description --> Verify ABAP and BAIP playground rendering plus GFM RESULT/TROUBLESHOOT/HINT/SOLUTION alerts.

---

### Step 1: ABAP Playground after 4-backtick example {time=5m}

````markdown
:::playground{title="Literal Example Only"}
```abap
out->write( `literal` ).
```
:::
````

:::playground{title="Live ABAP" entity="/DMO/FLIGHT" unit=true}
```abap [zcl_demo.abap]
out->write( `Hello <ABAP>` ).
```
:::

> [!RESULT]
> Prints `Hello <ABAP>`.

### Step 2: BAIP CAP, Notebook, Terminal, REPL, and Mesh {time=10m}

:::playground{runtime="cap" title="Bookshop OData" request="GET /odata/v4/catalog/Books" persona="viewer"}
```cds [db/schema.cds]
entity Books { key ID : Integer; title : String; }
```
:::

:::playground{mode="notebook"}
```python [analysis.py]
# %% [markdown]
# ## Demo
# %%
print(42)
```
:::

:::playground{mode="terminal" command="cf apps"}
```sh [commands.sh]
cf apps
```
:::

:::playground{mode="repl"}
```cds [db/schema.cds]
entity Books { key ID : Integer; }
```
:::

:::playground{runtime="mesh" request="GET /api/catalog/Books" persona="admin"}
```json [xs-app.json]
{"routes": []}
```
```cds [srv/service.cds]
service CatalogService { entity Books { key ID : Integer; } }
```
:::

> [!TROUBLESHOOT] Missing destination
> Configure `cap-bookshop` in `xs-app.json`.

> [!HINT]
> Check the Persona selector.

> [!SOLUTION+]
> Switch Persona to `admin`.
"#;

    let opts = ComposeOptions {
        slug: "playground-render-parity".into(),
        channel: Channel::Prod,
        ..Default::default()
    };
    let composed = compose_tutorial(md, None, &opts).unwrap();
    let html = render_standalone_preview_html(&composed, &TutorialRenderOptions::default());

    // Step 1: 4-backtick example stayed literal inside code block; live ABAP block rendered as data-abap-playground
    assert!(html.contains(r#"<div class="tut-abap-playground" data-abap-playground data-title="Live ABAP" data-entity="/DMO/FLIGHT" data-unit="true">"#));
    assert!(html.contains(r#"\u003cABAP>"#));
    assert!(!html.contains("<p>:::playground"));

    // Step 2: All 5 BAIP platform playgrounds rendered with data-platform-playground & exact default titles
    assert_eq!(html.matches("data-platform-playground").count(), 5);
    assert!(html.contains(r#"<div class="tut-platform-playground" data-platform-playground data-runtime="cap" data-title="Bookshop OData" data-request="GET /odata/v4/catalog/Books" data-persona="viewer">"#));
    assert!(html.contains(r#"<div class="tut-platform-playground" data-platform-playground data-runtime="python" data-title="Python Notebook — SAP Business AI Platform" data-mode="notebook">"#));
    assert!(html.contains(r#"<div class="tut-platform-playground" data-platform-playground data-runtime="platform" data-title="SAP Business AI Platform CLI Terminal" data-mode="terminal" data-command="cf apps">"#));
    assert!(html.contains(r#"<div class="tut-platform-playground" data-platform-playground data-runtime="cap" data-title="SAP CAP Interactive REPL" data-mode="repl">"#));
    assert!(html.contains(r#"<div class="tut-platform-playground" data-platform-playground data-runtime="mesh" data-title="SAP Business AI Platform Mesh Playground" data-request="GET /api/catalog/Books" data-persona="admin">"#));
    assert!(html.contains(r#"class="tut-platform-playground-files""#));
    assert!(html.contains(r#"class="tut-platform-playground__pre""#));

    // GFM alerts: RESULT, TROUBLESHOOT, HINT, SOLUTION+
    assert!(html.contains(r#"<aside class="alert alert-result" role="note"><p class="alert__title">You should see</p>"#));
    assert!(html.contains(r#"<details class="alert alert-troubleshoot"><summary class="alert__summary">Missing destination</summary>"#));
    assert!(html.contains(
        r#"<details class="alert alert-hint"><summary class="alert__summary">Hint</summary>"#
    ));
    assert!(html.contains(r#"<details class="alert alert-solution" open><summary class="alert__summary">Solution</summary>"#));
    assert!(
        find_unrendered_artifacts(&html).is_empty(),
        "valid playground/alert tutorial with literal 4-backtick examples must pass render guard cleanly"
    );
}

#[test]
fn find_unrendered_artifacts_catches_raw_directives_alerts_and_shortcodes_while_ignoring_code() {
    // Literal examples inside <pre>, <code>, and <script> MUST NOT false-positive
    let safe_html = r#"
<pre><code>:::future-widget{a="1"}
[!RESULT]
{{% tut-future %}}</code></pre>
<p>Inline <code>::future[arg]</code> and <code>[!TROUBLESHOOT]</code> are safe.</p>
<script type="application/json">{"content":":::playground\n[!RESULT]"}</script>
"#;
    assert!(find_unrendered_artifacts(safe_html).is_empty());

    // Raw unexpanded artifacts outside code/pre/script MUST be flagged
    let broken_html = r#"
<div class="step-content">
<p>:::future-widget{mode="demo"}</p>
<p>::future-leaf[label]</p>
<blockquote>
<p>[!RESULT]
Expected output.</p>
</blockquote>
<p>{{% tut-future foo="bar" %}}</p>
</div>
"#;
    let findings = find_unrendered_artifacts(broken_html);
    assert!(
        findings.iter().any(|f| f.contains(":::future-widget")),
        "expected :::future-widget finding, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("::future-leaf[")),
        "expected ::future-leaf finding, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("[!RESULT]")),
        "expected [!RESULT] finding, got {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.contains("{{% tut-future")),
        "expected tut-future shortcode finding, got {findings:?}"
    );
}

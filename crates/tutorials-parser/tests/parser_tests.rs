use tutorials_parser::{
    Channel, ComposeOptions, DirectiveOutputFormat, ExpandDirectivesContext, LintSeverity,
    OptionConvertConfig, ParserError, TutorialVariable, VariableDefault, compose_tutorial,
    convert_option_blocks, detect_auto_placeholders, escape_shortcode_param, expand_directives,
    extract_branch_groups, extract_frontmatter, lint_tutorial_markdown,
    normalize_blockquote_alerts, parse_condition, parse_step_heading_attrs, parse_v1_steps,
    parse_v2_steps, render_hugo_frontmatter, strip_dangerous_html, validate_variables,
    wrap_placeholders, wrap_tokens,
};

// ─── 1. Frontmatter ─────────────────────────────────────────────────────────

#[test]
fn frontmatter_cleanup_merge_conflicts_brackets_double_commas_and_fallbacks() {
    let md = "\
---
<<<<<<< HEAD
time: \"30 mins\"
=======
time: 99
>>>>>>> feature
tags:[tutorial>intermediate,, topic>cloud,, software-product>sap-btp]
primary_tag: topic>cloud
author_name: Jane Doe
author_profile: https://github.com/janedoe
parser: v2
community_thread_url: https://community.sap.com/t5/tech/123
requires:
  - prereq-one
  - \"\"
  - prereq-two
testedWith:
  \"@sap/cds\": \"9.x\"
  node: \"22\"
  emptyVal: \"\"
---

# Fallback H1 Title

<!-- description --> Fallback description from comment.

## You will learn
- How to model CDS entities
  with wrapped continuation lines
- How to deploy to SAP BTP
---

## Prerequisites
You need an SAP BTP trial account.
- Node.js 22

<!--
## Prerequisites
Commented out prereq should be ignored.
-->

#### Sub-heading stops prerequisites
Should not be included in prerequisites.

### Step 1
Body.
";

    let ext = extract_frontmatter(md).expect("frontmatter should parse");
    assert_eq!(ext.frontmatter.title, "Fallback H1 Title");
    assert_eq!(
        ext.frontmatter.description,
        "Fallback description from comment."
    );
    assert_eq!(ext.frontmatter.time, Some(30));
    assert_eq!(ext.frontmatter.level, "intermediate");
    assert_eq!(ext.frontmatter.tags.len(), 3);
    assert_eq!(ext.frontmatter.primary_tag.as_deref(), Some("topic>cloud"));
    assert_eq!(ext.frontmatter.author_name.as_deref(), Some("Jane Doe"));
    assert_eq!(
        ext.frontmatter.author_profile.as_deref(),
        Some("https://github.com/janedoe")
    );
    assert_eq!(ext.frontmatter.parser.as_deref(), Some("v2"));
    assert_eq!(
        ext.frontmatter.community_thread_url.as_deref(),
        Some("https://community.sap.com/t5/tech/123")
    );
    assert_eq!(ext.frontmatter.requires, vec!["prereq-one", "prereq-two"]);
    assert_eq!(
        ext.frontmatter.tested_with,
        vec![
            ("@sap/cds".to_string(), "9.x".to_string()),
            ("node".to_string(), "22".to_string()),
        ]
    );
    assert_eq!(
        ext.you_will_learn,
        vec![
            "How to model CDS entities with wrapped continuation lines",
            "How to deploy to SAP BTP",
        ]
    );
    let prereq = ext.prerequisites.as_deref().unwrap_or("");
    assert!(prereq.contains("SAP BTP trial account"));
    assert!(!prereq.contains("Should not be included"));
    assert!(!prereq.contains("Commented out prereq"));
}

#[test]
fn frontmatter_tested_with_caps_at_ten_and_community_url_rejects_bad_hosts() {
    let md = "\
---
title: Test
communityThreadUrl: http://community.sap.com/insecure
testedWith:
  k1: v1
  k2: v2
  k3: v3
  k4: v4
  k5: v5
  k6: v6
  k7: v7
  k8: v8
  k9: v9
  k10: v10
  k11: v11
---
Body.
";
    let ext = extract_frontmatter(md).unwrap();
    assert_eq!(ext.frontmatter.tested_with.len(), 10);
    assert!(ext.frontmatter.community_thread_url.is_none());
    assert!(ext.warnings.iter().any(|w| w.contains("exceeds 10")));

    // pages.community.sap.com over HTTPS is accepted
    let md_pages =
        "---\ntitle: T\ncommunityThreadUrl: https://pages.community.sap.com/topics/cap\n---\n";
    let ext2 = extract_frontmatter(md_pages).unwrap();
    assert_eq!(
        ext2.frontmatter.community_thread_url.as_deref(),
        Some("https://pages.community.sap.com/topics/cap")
    );

    // Non-SAP host rejected
    let md_evil = "---\ntitle: T\ncommunity_thread_url: https://evil.example.com/t5\n---\n";
    let ext3 = extract_frontmatter(md_evil).unwrap();
    assert!(ext3.frontmatter.community_thread_url.is_none());
}

#[test]
fn frontmatter_commented_you_will_learn_is_ignored() {
    let md = "\
---
title: Commented
tags: [tutorial>advanced]
---
<!--
## You will learn
- Should never appear
-->

### First Step
Hello.
";
    let ext = extract_frontmatter(md).unwrap();
    assert_eq!(ext.frontmatter.level, "advanced");
    assert!(ext.you_will_learn.is_empty());
}

// ─── 2. Variables & Auto Placeholders ───────────────────────────────────────

#[test]
fn variables_validation_and_wrapping_prose_inline_and_fenced() {
    let vars = vec![
        TutorialVariable {
            name: "groupNum".into(),
            var_type: "string".into(),
            label: Some("Group Number".into()),
            display: true,
            placeholder: Some("<000>".into()),
            default: Some(VariableDefault {
                from: "email".into(),
                pattern: Some(r"^([a-z]+)".into()),
            }),
            ..Default::default()
        },
        TutorialVariable {
            name: "secretFixed".into(),
            var_type: "string".into(),
            label: None,
            display: false, // hidden variable needs no label
            value: Some("fixed-val".into()),
            ..Default::default()
        },
    ];

    let body = "\
Enter {{var:groupNum}} in the form or run `cf target -s {{var:groupNum}}`.

```bash
export GROUP={{var:groupNum}}
echo {{var:secretFixed}}
```
";

    let validated = validate_variables(&vars, body).unwrap();
    let wrapped = wrap_tokens(body, &validated);

    // Prose gets escaped HTML span
    assert!(
        wrapped.contains(r#"<span class="tut-var" data-tut-var="groupNum">&lt;000&gt;</span>"#)
    );
    // Inline code gets sentinel
    assert!(wrapped.contains("`cf target -s TUTVARxgroupNumx`"));
    // Fenced code gets sentinel
    assert!(wrapped.contains("export GROUP=TUTVARxgroupNumx"));
    assert!(wrapped.contains("echo TUTVARxsecretFixedx"));
}

#[test]
fn variables_reject_undeclared_duplicate_bad_from_and_bad_regex() {
    let valid_var = TutorialVariable {
        name: "userId".into(),
        var_type: "string".into(),
        label: Some("User ID".into()),
        display: true,
        ..Default::default()
    };

    // Undeclared token in body
    let err =
        validate_variables(std::slice::from_ref(&valid_var), "Hi {{var:missing}}").unwrap_err();
    assert!(matches!(err, ParserError::InvalidVariable(_)));

    // Duplicate name
    let err = validate_variables(&[valid_var.clone(), valid_var], "").unwrap_err();
    assert!(matches!(err, ParserError::InvalidVariable(_)));

    // Invalid default.from
    let bad_from = TutorialVariable {
        name: "v1".into(),
        var_type: "string".into(),
        label: Some("V1".into()),
        display: true,
        default: Some(VariableDefault {
            from: "password".into(),
            pattern: Some(".*".into()),
        }),
        ..Default::default()
    };
    assert!(matches!(
        validate_variables(&[bad_from], ""),
        Err(ParserError::InvalidVariable(_))
    ));

    // Invalid regex pattern
    let bad_re = TutorialVariable {
        name: "v2".into(),
        var_type: "string".into(),
        label: Some("V2".into()),
        display: true,
        default: Some(VariableDefault {
            from: "email".into(),
            pattern: Some("[unclosed".into()),
        }),
        ..Default::default()
    };
    assert!(matches!(
        validate_variables(&[bad_re], ""),
        Err(ParserError::InvalidVariable(_))
    ));
}

#[test]
fn auto_placeholders_detect_tokens_and_skip_html_and_generics() {
    let body = "\
Use <YOUR_SUBACCOUNT> and <MY-space> and <BTP_TRIAL> in `cf login -a <YOUR_SUBACCOUNT>`.
Ignore <String>, <T>, <AB>, <DIV>, <IMG>, and List<ITEM>.
```bash
echo <YOUR_SUBACCOUNT>
```
";
    let defs = detect_auto_placeholders(body);
    let tokens: Vec<&str> = defs.iter().map(|d| d.token.as_str()).collect();
    assert_eq!(
        tokens,
        vec!["<YOUR_SUBACCOUNT>", "<MY-space>", "<BTP_TRIAL>"]
    );
    assert_eq!(defs[0].label, "Your Subaccount");
    assert_eq!(defs[1].label, "My Space");

    let wrapped = wrap_placeholders(body, &defs);
    assert!(wrapped.contains(
        r#"<span class="tut-var" data-tut-var="YOUR_SUBACCOUNT">&lt;YOUR_SUBACCOUNT&gt;</span>"#
    ));
    assert!(wrapped.contains("`cf login -a TUTVARxYOUR_SUBACCOUNTx`"));
    assert!(wrapped.contains("echo TUTVARxYOUR_SUBACCOUNTx"));
    assert!(wrapped.contains("List<ITEM>"));
}

// ─── 3. Directives & Blockquote Alerts ──────────────────────────────────────

#[test]
fn directives_inline_all_twelve_plus_and_unknown_warning() {
    let md = "\
Click :ui[Save]{type=button} and open :menu[File > New > Project].
Press :kbd[Mod+Shift+P] or :kbd[Mod+T]{mac=\"Ctrl+Option+T\"}.
Icon :icon[add] and :icon[action-settings]{label=\"Settings\"}.
Ask :ask[How does CAP work?] and reveal :spoiler[42].
Refs: :tutorial[cap-intro]{label=\"Intro\"} :mission[mission-btp-start] :group[group-cap-1].
More: :note[2471802] :help[hana-cloud/guide] :api[cds.ql.SELECT]{lib=cap-node} :since[CAP 9].
Unknown :foobar[keep me] stays untouched.
Code `:ui[NotADirective]` stays untouched.
```md
:ui[AlsoNotADirective]
```
";
    let ctx = ExpandDirectivesContext {
        slug: "test-slug".into(),
        channel: Channel::Prod,
        repo: Some("Tutorials".into()),
        branch: Some("main".into()),
        output_format: DirectiveOutputFormat::Shortcode,
    };
    let (out, warnings) = expand_directives(md, &ctx).unwrap();

    assert!(out.contains(r#"{{< tut-ui label="Save" type="button" >}}"#));
    assert!(out.contains(r#"{{< tut-menu label="File &gt; New &gt; Project" >}}"#));
    assert!(out.contains(
        r#"{{< tut-kbd label="Mod+Shift+P" win="Ctrl+Shift+P" mac="⌘⇧P" linux="Ctrl+Shift+P" >}}"#
    ));
    assert!(out.contains(r#"mac="Ctrl+Option+T""#));
    assert!(out.contains(r#"{{< tut-icon name="add" label="Add" >}}"#));
    assert!(out.contains(r#"{{< tut-icon name="action-settings" label="Settings" >}}"#));
    assert!(
        out.contains(r#"{{< tut-ask label="How does CAP work?" prompt="How does CAP work?" >}}"#)
    );
    assert!(out.contains(r#"{{< tut-spoiler label="42" text="42" >}}"#));
    assert!(out.contains(
        r#"{{< tut-tutorial label="Intro" slug="cap-intro" href="/tutorials/cap-intro" >}}"#
    ));
    assert!(out.contains(
        r#"{{< tut-mission label="btp-start" slug="btp-start" href="/tutorials/mission-btp-start" >}}"#
    ));
    assert!(
        out.contains(
            r#"{{< tut-group label="cap-1" slug="cap-1" href="/tutorials/group-cap-1" >}}"#
        )
    );
    assert!(out.contains(
        r#"{{< tut-note label="SAP Note 2471802" href="https://me.sap.com/notes/2471802" >}}"#
    ));
    assert!(out.contains(
        r#"{{< tut-help label="hana-cloud/guide" href="https://help.sap.com/docs/hana-cloud/guide" >}}"#
    ));
    assert!(out.contains(
        r#"{{< tut-api symbol="cds.ql.SELECT" lib="cap-node" href="https://cap.cloud.sap/docs/node.js/api#cds.ql.SELECT" >}}"#
    ));
    assert!(out.contains(r#"{{< tut-since label="CAP 9" >}}"#));
    assert!(out.contains(":foobar[keep me]"));
    assert!(out.contains("`:ui[NotADirective]`"));
    assert!(out.contains(":ui[AlsoNotADirective]"));
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "directive/unknown");
}

#[test]
fn directives_block_and_leaf_and_validation_errors() {
    let md = "\
:::details[Why this works]{open}
Deep explanation.
:::

:::troubleshoot[Port conflict]
Kill the old process.
:::

:::hint
Check your config.
:::

:::solution
Set port to 4005.
:::

:::result
Server started.
:::

:::figure[Architecture]{width=\"80%\" align=center columns=2}
![a](a.png)
:::

:::walkthrough
```js
const a = 1
const b = 2
```

1. {1} Declares a
2. {1-2} Both lines
:::

:::qa-only[Staging note]
Only visible on QA.
:::

::requires[cap-intro]{optional}
::diagram[arch.svg]{alt=\"System architecture\" theme=auto}
::cast[demo.cast]{rows=24 speed=2}
::compare{before=\"old.png\" after=\"new.png\" labels=\"Old|New\"}

:::playground{title=\"Try ABAP 2611\" entity=\"/DMO/FLIGHT\"}
```abap [demo.abap]
out->write( string`Hello 2611` ).
```
:::
";
    let prod_ctx = ExpandDirectivesContext {
        slug: "demo".into(),
        channel: Channel::Prod,
        repo: Some("Tutorials".into()),
        branch: Some("main".into()),
        output_format: DirectiveOutputFormat::Shortcode,
    };
    let (prod_out, _) = expand_directives(md, &prod_ctx).unwrap();
    assert!(prod_out.contains(r#"{{% tut-alert label="Why this works" type="details" title="Why this works" open="true" %}}"#));
    assert!(prod_out.contains(r#"type="troubleshoot""#));
    assert!(prod_out.contains(r#"type="hint""#));
    assert!(prod_out.contains(r#"type="solution""#));
    assert!(prod_out.contains(r#"type="result""#));
    assert!(prod_out.contains(
        r#"{{% tut-figure label="Architecture" width="80%" align="center" columns="2" %}}"#
    ));
    assert!(prod_out.contains("{{% tut-walkthrough code="));
    assert!(!prod_out.contains("Only visible on QA")); // stripped on Prod!
    assert!(prod_out.contains(r#"{{< tut-requires label="cap-intro" slug="cap-intro" title="cap-intro" time="0" optional="true" >}}"#));
    assert!(prod_out.contains(r#"{{< tut-diagram label="arch.svg""#));
    assert!(prod_out.contains(r#"{{< tut-cast label="demo.cast""#));
    assert!(prod_out.contains(r#"{{< tut-compare before="https://raw.githubusercontent.com/sap-tutorials/Tutorials/main/tutorials/demo/old.png""#));
    assert!(prod_out.contains(r#"{{% tut-playground files="#));
    assert!(prod_out.contains(r#"title="Try ABAP 2611" entity="/DMO/FLIGHT""#));

    // On QA channel, qa-only renders shortcode
    let qa_ctx = ExpandDirectivesContext {
        channel: Channel::Qa,
        ..prod_ctx.clone()
    };
    let (qa_out, _) = expand_directives(md, &qa_ctx).unwrap();
    assert!(qa_out.contains(r#"{{% tut-qa-only label="Staging note" reason="Staging note" %}}"#));
    assert!(qa_out.contains("Only visible on QA."));

    // Error cases:
    // 1. :::details without label
    assert!(matches!(
        expand_directives(":::details\nBody\n:::", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 2. :::result with open
    assert!(matches!(
        expand_directives(":::result{open}\nBody\n:::", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 3. :::qa-only with inner heading
    assert!(matches!(
        expand_directives(":::qa-only[Note]\n### Hidden Step\n:::", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 4. ::diagram without alt
    assert!(matches!(
        expand_directives("::diagram[arch.svg]", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 5. ::compare without after
    assert!(matches!(
        expand_directives("::compare{before=\"a.png\"}", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 6. :ask > 300 chars
    let long_ask = format!(":ask[{}]", "x".repeat(301));
    assert!(matches!(
        expand_directives(&long_ask, &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 7. :note non-digits
    assert!(matches!(
        expand_directives(":note[abc123]", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 8. :icon unknown suggests closest
    let icon_err = expand_directives(":icon[plusss]", &prod_ctx).unwrap_err();
    assert!(icon_err.to_string().contains("Did you mean"));
    // 9. :kbd unknown token
    assert!(matches!(
        expand_directives(":kbd[Mod+Banana]", &prod_ctx),
        Err(ParserError::InvalidDirective(_))
    ));
    // 10. escape_shortcode_param backslash + newlines
    assert_eq!(
        escape_shortcode_param("a & \"b\"\\\nc"),
        "a &amp; &quot;b&quot;&#92;&#10;c"
    );
}

#[test]
fn blockquote_alerts_require_details_title_and_pass_gfm_alerts() {
    let ok = "> [!NOTE]\n> Helpful.\n\n> [!WARNING]\n> Careful.\n\n> [!DETAILS] Custom title\n> Hidden.\n\n```md\n> [!DETAILS]\n```\n";
    assert_eq!(normalize_blockquote_alerts(ok, "test").unwrap(), ok);

    let bad = "> [!DETAILS]\n> Missing title.\n";
    assert!(matches!(
        normalize_blockquote_alerts(bad, "test"),
        Err(ParserError::InvalidDirective(_))
    ));

    let bad_plus = "> [!DETAILS+]\n> Missing title.\n";
    assert!(matches!(
        normalize_blockquote_alerts(bad_plus, "test"),
        Err(ParserError::InvalidDirective(_))
    ));
}

// ─── 4. Options & OS Groups ─────────────────────────────────────────────────

#[test]
fn options_os_group_and_synced_tabs_and_sync_conflicts() {
    let md = "\
### Install tools

[OPTION BEGIN [Windows]]
    Run `winget install`.
[OPTION END]

[OPTION BEGIN [macOS and Linux]]
    Run `brew install`.
[OPTION END]

### Choose runtime

[OPTION BEGIN [Node.js] sync=runtime]
npm install
[OPTION END]

[OPTION BEGIN [CAP Java]]
mvn install
[OPTION END]
";
    let res = convert_option_blocks(md, &OptionConvertConfig::default()).unwrap();
    assert!(res.has_os_options);
    assert_eq!(res.os_list, vec!["Windows", "macOS", "Linux"]);
    assert_eq!(res.sync_keys_used, vec!["runtime"]);
    assert!(res.content.contains("{{< os-options >}}"));
    assert!(
        res.content
            .contains("{{< os-panel os=\"Windows\" >}}\n\nRun `winget install`.")
    );
    assert!(res.content.contains("{{< os-panel os=\"macOS\" >}}"));
    assert!(res.content.contains("{{< os-panel os=\"Linux\" >}}"));
    assert!(res.content.contains(
        r#"{{% option-tabs tabs="Node.js,CAP Java" sync="runtime" syncValues="Node.js,Java" %}}"#
    ));
    assert!(
        res.content
            .contains(r#"{{% tab index="1" name="CAP Java" syncValue="Java" %}}"#)
    );

    // Conflicting explicit sync= keys error
    let conflict = "\
[OPTION BEGIN [A] sync=runtime]
a
[OPTION END]
[OPTION BEGIN [B] sync=ide]
b
[OPTION END]
";
    assert!(matches!(
        convert_option_blocks(conflict, &OptionConvertConfig::default()),
        Err(ParserError::InvalidOptionSync(_))
    ));

    // Undeclared sync= key errors
    let undeclared = "\
[OPTION BEGIN [A] sync=database]
a
[OPTION END]
";
    assert!(matches!(
        convert_option_blocks(undeclared, &OptionConvertConfig::default()),
        Err(ParserError::InvalidOptionSync(_))
    ));
}

// ─── 5. Branches & Condition DSL ────────────────────────────────────────────

#[test]
fn branches_condition_dsl_and_extraction_and_errors() {
    // Valid condition expressions
    assert!(parse_condition("true").is_ok());
    assert!(parse_condition("false").is_ok());
    assert!(parse_condition("!completed:cap-intro && completedMission:btp-start").is_ok());
    assert!(
        parse_condition("(profile.role == 'developer') and profile.os in ['macOS', 'Linux']")
            .is_ok()
    );
    // Invalid conditions
    assert!(parse_condition("profile.role == \"double-quoted\"").is_err());
    assert!(parse_condition("completed:slug trailing").is_err());
    assert!(parse_condition("unknown_fn()").is_err());

    let md = "\
### Step 1: Setup
Base setup instructions.

[BRANCH_BEGIN group=\"db\" key=\"hana\" label=\"SAP HANA Cloud\" condition=\"profile.db == 'hana'\"]
### Configure HANA
Run `cds add hana`.
[BRANCH_END]

[BRANCH_BEGIN group=\"db\" key=\"pg\" label=\"PostgreSQL\" condition=\"!completed:hana-setup\"]
### Configure PostgreSQL
Run `cds add postgres`.
[BRANCH_END]

### Step 2: Deploy
Deploy app.
";
    let res = extract_branch_groups(md, "branch-demo").unwrap();
    assert!(!res.rewritten_body.contains("[BRANCH_BEGIN"));
    assert!(res.rewritten_body.contains("### Step 1: Setup"));
    assert!(res.rewritten_body.contains("### Step 2: Deploy"));
    assert_eq!(res.branch_groups.len(), 1);
    let grp = &res.branch_groups[0];
    assert_eq!(grp.id, "1-db");
    assert_eq!(grp.parent_step_number, 1);
    assert_eq!(grp.group_key, "db");
    assert_eq!(grp.branches.len(), 2);
    assert_eq!(grp.branches[0].key, "hana");
    assert_eq!(grp.branches[0].embedding_hint, "Configure HANA");
    assert_eq!(grp.branches[0].steps.len(), 1);

    // Duplicate key error
    let dup = "\
### Step 1
[BRANCH_BEGIN group=\"db\" key=\"hana\" label=\"A\"]
### Sub A
a
[BRANCH_END]
[BRANCH_BEGIN group=\"db\" key=\"hana\" label=\"B\"]
### Sub B
b
[BRANCH_END]
";
    assert!(extract_branch_groups(dup, "dup").is_err());

    // Nested branch error
    let nested = "\
[BRANCH_BEGIN group=\"db\" key=\"a\" label=\"A\"]
[BRANCH_BEGIN group=\"db\" key=\"b\" label=\"B\"]
### Sub
[BRANCH_END]
[BRANCH_END]
";
    assert!(extract_branch_groups(nested, "nested").is_err());

    // Empty branch (no H3 sub-steps) error
    let empty =
        "[BRANCH_BEGIN group=\"db\" key=\"a\" label=\"A\"]\nPlain text only.\n[BRANCH_END]\n";
    assert!(extract_branch_groups(empty, "empty").is_err());

    // Mismatched sibling groups error
    let mismatch = "\
### Step 1
[BRANCH_BEGIN group=\"db\" key=\"a\" label=\"A\"]
### Sub A
[BRANCH_END]
[BRANCH_BEGIN group=\"ide\" key=\"b\" label=\"B\"]
### Sub B
[BRANCH_END]
";
    assert!(extract_branch_groups(mismatch, "mismatch").is_err());
}

// ─── 6. Steps (v2 & v1) ─────────────────────────────────────────────────────

#[test]
fn steps_v2_heading_attrs_fences_markers_and_v1_accordions() {
    let a = parse_step_heading_attrs("Deploy app {time=1h30m optional}").unwrap();
    assert_eq!(a.title, "Deploy app");
    assert_eq!(a.time_seconds, Some(5400));
    assert_eq!(a.time_minutes, Some(90));
    assert!(a.optional);

    // Unknown attr keeps brace block and warns
    let u = parse_step_heading_attrs("Return {status: ok}").unwrap();
    assert_eq!(u.title, "Return {status: ok}");
    assert_eq!(u.warnings.len(), 1);
    assert!(u.warnings[0].starts_with("step-attr/unknown"));

    // Invalid time (>8h or 0s) errors
    assert!(matches!(
        parse_step_heading_attrs("Too long {time=9h}"),
        Err(ParserError::InvalidStepTime(_))
    ));
    assert!(matches!(
        parse_step_heading_attrs("Zero {time=0m}"),
        Err(ParserError::InvalidStepTime(_))
    ));

    let v2_body = "\
### First step {time=5m}
Do work.
[VALIDATE_1]
```md
### Not a step
[DONE]
```
[DONE]

<!--
### Commented step
-->

### Optional step {time=90s optional}
Bonus task.
";
    let parsed = parse_v2_steps(v2_body).unwrap();
    assert_eq!(parsed.steps.len(), 2);
    assert_eq!(parsed.steps[0].title, "First step");
    assert_eq!(parsed.steps[0].time_minutes, Some(5));
    assert!(!parsed.steps[0].optional);
    assert!(!parsed.steps[0].content.contains("[VALIDATE_1]"));
    assert!(parsed.steps[0].content.contains("### Not a step"));
    assert!(parsed.steps[0].content.contains("[DONE]")); // preserved inside fence!
    assert_eq!(parsed.steps[1].title, "Optional step");
    assert_eq!(parsed.steps[1].time_minutes, Some(2)); // 90s -> 2m
    assert!(parsed.steps[1].optional);

    // All steps optional errors
    let all_opt = "### A {optional}\na\n### B {optional}\nb\n";
    assert!(matches!(
        parse_v2_steps(all_opt),
        Err(ParserError::AllStepsOptional(_))
    ));

    // v1 accordion steps retain authored numbers
    let v1_body = "\
[ACCORDION-BEGIN [Step 2: ](Create project)]
Run `cds init`.
[VALIDATE_2]
[ACCORDION-END]

[ACCORDION-BEGIN [Step 5: ](Deploy)]
Run `cf push`.
[DONE]
[ACCORDION-END]
";
    let v1_steps = parse_v1_steps(v1_body);
    assert_eq!(v1_steps.len(), 2);
    assert_eq!(v1_steps[0].number, 2);
    assert_eq!(v1_steps[0].title, "Create project");
    assert!(!v1_steps[0].content.contains("[VALIDATE_2]"));
    assert_eq!(v1_steps[1].number, 5);
    assert_eq!(v1_steps[1].title, "Deploy");
    assert!(!v1_steps[1].content.contains("[DONE]"));
}

// ─── 7. HTML Sanitizer ──────────────────────────────────────────────────────

#[test]
fn sanitize_html_xss_iframes_data_urls_shortcodes_and_pseudo_tags() {
    let input = "\
Safe <strong>bold</strong> and <a href=\"https://sap.com\" onclick=\"alert(1)\">link</a>.
Bad <a href=\"javascript:alert(1)\">js</a> and <a href=\"java&#x09;script:alert(2)\">obf</a>.
<script>alert('xss')</script>
<style>body { display: none }</style>
<textarea>secret</textarea>
<form>Keep inner text</form>
<svg><script>evil()</script></svg>
<iframe src=\"https://www.youtube.com/embed/dQw4w9WgXcQ\" width=\"560\"></iframe>
<iframe src=\"https://evil.example.com/phish\"></iframe>
Placeholder <YOUR_SYSTEM_ID> and shortcode {{< tut-ui label=\"Save\" >}} and `<b>inline</b>` and <https://sap.com>.
```html
<script>kept_in_fence()</script>
```
";
    let out = strip_dangerous_html(input, false);
    assert!(out.contains("<strong>bold</strong>"));
    assert!(out.contains(r#"<a href="https://sap.com">link</a>"#));
    assert!(!out.contains("onclick"));
    assert!(!out.contains("javascript:"));
    assert!(!out.contains("alert('xss')"));
    assert!(!out.contains("display: none"));
    assert!(!out.contains("secret"));
    assert!(out.contains("Keep inner text"));
    assert!(!out.contains("<form>"));
    assert!(!out.contains("evil()"));
    // Valid YouTube iframe rewritten to lazy-embed + data-src
    assert!(out.contains(
        r#"<iframe width="560" class="lazy-embed" data-src="https://www.youtube.com/embed/dQw4w9WgXcQ"></iframe>"#
    ));
    // Off-allowlist iframe completely dropped
    assert!(!out.contains("evil.example.com"));
    // Pseudo-tag escaped, shortcode/inline-code/autolink/fenced code preserved
    assert!(out.contains("&lt;YOUR_SYSTEM_ID&gt;"));
    assert!(out.contains(r#"{{< tut-ui label="Save" >}}"#));
    assert!(out.contains("`<b>inline</b>`"));
    assert!(out.contains("<https://sap.com>"));
    assert!(out.contains("<script>kept_in_fence()</script>"));

    // Idempotent on already-rewritten lazy iframe
    let out2 = strip_dangerous_html(&out, false);
    assert!(out2.contains(r#"data-src="https://www.youtube.com/embed/dQw4w9WgXcQ""#));

    // Preview data URLs: raster PNG allowed only when allow_data_urls=true; SVG ALWAYS blocked
    let png = r#"<img src="data:image/png;base64,iVBORw0KGgo=" alt="shot">"#;
    let svg = r#"<img src="data:image/svg+xml;base64,PHN2Zz4=" alt="bad">"#;
    assert!(!strip_dangerous_html(png, false).contains("data:image/png"));
    assert!(strip_dangerous_html(png, true).contains("data:image/png"));
    assert!(!strip_dangerous_html(svg, true).contains("data:image/svg"));
    assert!(!strip_dangerous_html(svg, true).contains("<img"));
}

// ─── 8. All 12 Offline Lint Rules ───────────────────────────────────────────

#[test]
fn lint_all_twelve_rules_fire_with_exact_ids_and_severities() {
    // Rules 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12
    let md = "\
---
title: Lint Showcase
author_name: Author Without Profile
parser: v2
---

### Step 1

1. First item
   2. Indented sibling item

<iframe src=\"https://not-allowed.example.com/embed/1\"></iframe>

Unknown :mystery[value] directive.

```bash
$ cf push app --hostname old-host
PS> cf push app --no-hostname
> cf map-route app domain --hostname h
# cf create-route space domain --hostname h
cf push app --no-route
cds serve --in-memory
cds run
npm install --save express
npm install -g @sap/cds
```

```json
{\"cmd\": \"cds run\"}
```

%% @author: remove me before prod %%

:::qa-only[QA note]
Staging only.
:::

:::promotion-warning[Wait for release]
Hold off.
:::

Please click **Save** to continue.
Already migrated: click **OK** with :ui[OK]{type=button}.

Press Ctrl+S to save.
Ignore URL https://example.com/?Shift+param=1 and already migrated :kbd[Mod+S] Ctrl+K.

[BRANCH_BEGIN group=\"db\" key=\"only\" label=\"Only\"]
### Unclosed branch
";

    let findings = lint_tutorial_markdown("lint-showcase", "lint-showcase.md", md, Channel::Prod);
    let find_rule = |id: &str| findings.iter().filter(|f| f.rule == id).collect::<Vec<_>>();

    // 1. indented-numbered-list-item (warning)
    assert_eq!(find_rule("indented-numbered-list-item").len(), 1);
    assert_eq!(
        find_rule("indented-numbered-list-item")[0].severity,
        LintSeverity::Warning
    );

    // 3. iframe-non-allowlisted-host (warning)
    assert_eq!(find_rule("iframe-non-allowlisted-host").len(), 1);
    assert_eq!(
        find_rule("iframe-non-allowlisted-host")[0].severity,
        LintSeverity::Warning
    );

    // 4. author-name-without-profile (warning)
    assert_eq!(find_rule("author-name-without-profile").len(), 1);
    assert_eq!(
        find_rule("author-name-without-profile")[0].severity,
        LintSeverity::Warning
    );

    // 5. directive-unknown (warning) — catches `:mystery[value]` (and `:::promotion-warning`,
    //    which is an unregistered pre-declared authoring marker).
    let unknown_dirs = find_rule("directive-unknown");
    assert!(unknown_dirs.iter().any(|f| f.message.contains(":mystery")));
    assert!(
        unknown_dirs
            .iter()
            .all(|f| f.severity == LintSeverity::Warning)
    );

    // 6. deprecated-cli (warning) — all 9 patterns matched in bash fence, 0 in json fence!
    // Note: cf map-route/create-route lines also match `--hostname\s+\S+`, so >= 9 findings.
    let cli_findings = find_rule("deprecated-cli");
    assert!(cli_findings.len() >= 9);
    assert!(
        cli_findings
            .iter()
            .all(|f| f.severity == LintSeverity::Warning)
    );
    assert!(!cli_findings.iter().any(|f| f.excerpt.contains("\"cmd\"")));

    // 7, 8, 9. Prod-only authoring aids
    assert_eq!(find_rule("author-notes-in-prod-source").len(), 1);
    assert_eq!(
        find_rule("author-notes-in-prod-source")[0].severity,
        LintSeverity::Warning
    );
    assert_eq!(find_rule("qa-only-in-prod-source").len(), 1);
    assert_eq!(
        find_rule("qa-only-in-prod-source")[0].severity,
        LintSeverity::Warning
    );
    assert_eq!(find_rule("promotion-warning-in-prod-source").len(), 1);
    assert_eq!(
        find_rule("promotion-warning-in-prod-source")[0].severity,
        LintSeverity::Notice
    );

    // On QA channel, rules 7, 8, 9 do NOT fire!
    let qa_findings = lint_tutorial_markdown("lint-showcase", "lint-showcase.md", md, Channel::Qa);
    assert!(
        !qa_findings
            .iter()
            .any(|f| f.rule == "author-notes-in-prod-source")
    );
    assert!(
        !qa_findings
            .iter()
            .any(|f| f.rule == "qa-only-in-prod-source")
    );
    assert!(
        !qa_findings
            .iter()
            .any(|f| f.rule == "promotion-warning-in-prod-source")
    );

    // 10. directive-suggest-ui (notice) — only the unmigrated line fires
    assert_eq!(find_rule("directive-suggest-ui").len(), 1);
    assert_eq!(
        find_rule("directive-suggest-ui")[0].severity,
        LintSeverity::Notice
    );

    // 11. directive-suggest-kbd (notice) — URL ?Shift+param and :kbd[ line skipped
    assert_eq!(find_rule("directive-suggest-kbd").len(), 1);
    assert_eq!(
        find_rule("directive-suggest-kbd")[0].severity,
        LintSeverity::Notice
    );

    // 12. branch-syntax (error)
    assert_eq!(find_rule("branch-syntax").len(), 1);
    assert_eq!(find_rule("branch-syntax")[0].severity, LintSeverity::Error);

    // 2. fence-indent-discipline (error) — drifted fence swallowing H3 step
    let drifted = "\
### Step 1

1. Run this SQL:

   ```sql
SELECT 1;
```

### Step 2 Swallowed
Done.
";
    let drift_findings = lint_tutorial_markdown("drifted", "drifted.md", drifted, Channel::Prod);
    let f2: Vec<_> = drift_findings
        .iter()
        .filter(|f| f.rule == "fence-indent-discipline")
        .collect();
    assert_eq!(f2.len(), 1);
    assert_eq!(f2[0].severity, LintSeverity::Error);
    assert!(f2[0].excerpt.contains("Step 2 Swallowed"));
}

// ─── 9. End-to-End compose_tutorial + render_hugo_frontmatter ───────────────

#[test]
fn compose_tutorial_v2_end_to_end_and_hugo_frontmatter() {
    let raw_md = r#"---
tags:[tutorial>beginner,, topic>cap]
primary_tag: topic>cap
author_name: Thomas Jung
author_profile: https://github.com/jung-thomas
parser: v2
placeholders: auto
variables:
  - name: appName
    label: Application Name
    type: string
    placeholder: my-cap-app
testedWith:
  "@sap/cds": "9.x"
requires:
  - cap-setup
community_thread_url: https://community.sap.com/t5/cap/999
---

# Build a CAP Service

<!-- description --> Create and deploy your first CAP service.

## You will learn
- How to initialize a CAP project with :ui[CDS]{type=field}
- How to link [another tutorial](cap-setup)

## Prerequisites
Complete [Setup](cap-setup) first.

## Video Version
<iframe src="https://www.youtube.com/embed/abc123"></iframe>

%% @reviewer: check step 1 %%

### Initialize project {time=5m}
Create {{var:appName}} in <YOUR_SUBACCOUNT> and click :ui[Create]{type=button}.
![Shot](shot.png)
Download [sample](data.json).
<script>alert(1)</script>

```HTTP[1, 3]
GET /books/{{var:appName}}
Host: localhost
Accept: application/json
```

[BRANCH_BEGIN group="db" key="hana" label="SAP HANA Cloud" condition="true"]
### Add HANA
Run `cds add hana`.
[BRANCH_END]

[BRANCH_BEGIN group="db" key="sqlite" label="SQLite"]
### Use SQLite
Run `cds watch`.
[BRANCH_END]

### Optional cleanup {time=2m optional}
[OPTION BEGIN [Windows]]
del temp.txt
[OPTION END]
[OPTION BEGIN [macOS]]
rm temp.txt
[OPTION END]
[DONE]
"#
    .replace('\n', "\r\n");

    let rules_vr = "\
[VALIDATE_1]
###Rule
single-choice
###Question
Which command runs CAP locally?
###Match
[x] cds watch
[ ] mvn clean
[VALIDATE_1]
";

    let opts = ComposeOptions {
        slug: "cap-first-service".into(),
        channel: Channel::Prod,
        repo_name: Some("Tutorials".into()),
        branch: Some("main".into()),
        allow_preview_data_urls: false,
    };

    let composed =
        compose_tutorial(&raw_md, Some(rules_vr), &opts).expect("compose should succeed");

    assert_eq!(composed.slug, "cap-first-service");
    assert_eq!(composed.parser_version, "v2");
    assert_eq!(composed.frontmatter.title, "Build a CAP Service");
    assert_eq!(
        composed.frontmatter.description,
        "Create and deploy your first CAP service."
    );
    // Derived total time = 5m + 2m = 7m
    assert_eq!(composed.frontmatter.time, Some(7));
    // Declared var + auto-detected YOUR_SUBACCOUNT
    assert_eq!(composed.frontmatter.variables.len(), 2);
    // Intro preserved video iframe (sanitized to lazy-embed) and stripped author note
    assert!(composed.intro.contains("class=\"lazy-embed\""));
    assert!(!composed.intro.contains("@reviewer"));
    // You will learn & Prerequisites expanded HTML directives + bare slug links
    assert!(composed.you_will_learn[0].contains("<span class=\"tut-ui"));
    assert!(composed.you_will_learn[1].contains("(/tutorials/cap-setup)"));
    assert!(
        composed
            .prerequisites
            .as_deref()
            .unwrap()
            .contains("(/tutorials/cap-setup)")
    );

    assert_eq!(composed.steps.len(), 2);
    let s1 = &composed.steps[0];
    assert_eq!(s1.number, 1);
    assert_eq!(s1.title, "Initialize project");
    assert_eq!(s1.time_minutes, Some(5));
    assert!(!s1.optional);
    assert!(s1.content.contains(r#"data-tut-var="appName""#));
    assert!(s1.content.contains(r#"data-tut-var="YOUR_SUBACCOUNT""#));
    assert!(
        s1.content
            .contains(r#"{{< tut-ui label="Create" type="button" >}}"#)
    );
    assert!(s1.content.contains(
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/main/tutorials/cap-first-service/shot.png"
    ));
    assert!(s1.content.contains(
        "https://raw.githubusercontent.com/sap-tutorials/Tutorials/main/tutorials/cap-first-service/data.json"
    ));
    assert!(s1.content.contains("```HTTP {hl_lines=\"1 3\"}"));
    assert!(s1.content.contains("GET /books/TUTVARxappNamex"));
    assert!(!s1.content.contains("<script>"));
    assert_eq!(s1.branch_group.as_deref(), Some("db"));
    assert_eq!(s1.branch_point_id.as_deref(), Some("1-db"));
    assert_eq!(s1.branches.len(), 2);

    let s2 = &composed.steps[1];
    assert_eq!(s2.number, 2);
    assert!(s2.optional);
    assert!(s2.content.contains("{{< os-options >}}"));
    assert!(!s2.content.contains("[DONE]"));

    // BranchSpecs sidecar
    let specs = composed
        .branch_specs
        .as_ref()
        .expect("branch_specs expected");
    assert_eq!(specs.branch_points.len(), 1);
    assert_eq!(specs.branch_points[0].id, "1-db");

    // rules.vr parsed
    let vr = composed.rules_vr.as_ref().expect("rules_vr expected");
    assert_eq!(vr.validations.len(), 1);
    assert_eq!(vr.validations[0].step_number, 1);

    // camelCase JSON serialization check
    let json = serde_json::to_value(&composed).unwrap();
    assert_eq!(json["parserVersion"], "v2");
    assert!(json.get("youWillLearn").is_some());
    assert!(json.get("branchSpecs").is_some());
    assert!(json.get("rulesVr").is_some());
    assert!(json["frontmatter"].get("primaryTag").is_some());
    assert!(json["frontmatter"].get("testedWith").is_some());
    assert!(json["frontmatter"].get("communityThreadUrl").is_some());
    assert_eq!(json["frontmatter"]["variables"][0]["type"], "string");

    // Hugo frontmatter YAML rendering is valid YAML
    let hugo_fm = render_hugo_frontmatter(&composed);
    assert!(hugo_fm.starts_with("---\n"));
    assert!(hugo_fm.ends_with("---\n"));
    assert!(hugo_fm.contains("stepCount: 2\n"));
    assert!(hugo_fm.contains("optionalSteps:\n  - 2\n"));
    assert!(hugo_fm.contains("branchPointId: \"1-db\"\n"));
    // Verify emitted YAML parses cleanly with yaml-rust2
    let yaml_body = hugo_fm
        .strip_prefix("---\n")
        .unwrap()
        .strip_suffix("---\n")
        .unwrap();
    assert!(yaml_rust2::YamlLoader::load_from_str(yaml_body).is_ok());
}

#[test]
fn compose_tutorial_v1_and_qa_author_notes_and_walkthrough_bounds() {
    let v1_md = "\
---
title: Legacy V1 Tutorial
description: Accordion steps tutorial
time: 15
tags: [tutorial>beginner]
---

%% @editor: verify screenshot %%

[ACCORDION-BEGIN [Step 1: ](Open cockpit)]
Welcome to BTP.
[DONE]
[ACCORDION-END]

[ACCORDION-BEGIN [Step 3: ](Finish)]
All done.
[ACCORDION-END]
";
    let opts = ComposeOptions {
        slug: "legacy-v1".into(),
        channel: Channel::Qa,
        ..Default::default()
    };
    let composed = compose_tutorial(v1_md, None, &opts).unwrap();
    assert_eq!(composed.parser_version, "v1");
    assert_eq!(composed.steps.len(), 2);
    assert_eq!(composed.steps[0].number, 1);
    assert_eq!(composed.steps[1].number, 3);
    assert!(composed.intro.contains(r#"class="tut-author-note""#));
    assert!(composed.intro.contains(r#"data-author="editor""#));

    // Multi-line <script> dropped completely
    let ml_xss = "Before\n<script>\nconst evil = 1;\nalert(evil);\n</script>\nAfter";
    let cleaned = strip_dangerous_html(ml_xss, false);
    assert!(cleaned.contains("Before"));
    assert!(cleaned.contains("After"));
    assert!(!cleaned.contains("evil"));
    assert!(!cleaned.contains("<script"));

    // Walkthrough out-of-range line reference errors
    let bad_wt = "\
:::walkthrough
```js
const x = 1
```
1. {5} Out of bounds
:::
";
    let ctx = ExpandDirectivesContext {
        slug: "wt-test".into(),
        ..Default::default()
    };
    assert!(matches!(
        expand_directives(bad_wt, &ctx),
        Err(ParserError::InvalidDirective(_))
    ));
}

#[test]
fn playground_multi_runtime_modes_and_autodetection_parity() {
    let ctx = ExpandDirectivesContext {
        slug: "playground-parity".into(),
        ..Default::default()
    };

    // 1. ABAP default omits runtime= and mode= for 100% backward compatibility
    let abap_md = "\
:::playground{title=\"CDS + ABAP SQL Live\" entity=\"ZI_Carrier\"}
```cds [zi_carrier.ddls.asddls]
define view entity ZI_Carrier as select from /dmo/carrier { key carrier_id as Id }
```

```abap [zcl_demo.abap]
SELECT FROM ZI_Carrier FIELDS Id INTO TABLE @FINAL(rows).
out->write( rows ).
```
:::
";
    let (abap_out, _) = expand_directives(abap_md, &ctx).unwrap();
    assert!(abap_out.contains("{{% tut-playground files="));
    assert!(abap_out.contains(r#"title="CDS + ABAP SQL Live""#));
    assert!(abap_out.contains(r#"entity="ZI_Carrier""#));
    assert!(!abap_out.contains("runtime="));
    assert!(!abap_out.contains("mode="));

    // 2. CAP auto-detection from CDS + JS + CSV with inferred filenames
    let cap_md = "\
:::playground{title=\"Bookshop OData V4\" request=\"GET /odata/v4/catalog/Books?$top=3\" persona=\"viewer\"}
```cds
namespace my.bookshop;
entity Books { key ID : Integer; title : String; stock : Integer; }
```

```cds
using { my.bookshop as db } from '../db/schema';
service CatalogService {
  @readonly entity Books as projection on db.Books;
}
```

```js
module.exports = (srv) => { srv.after('READ', 'Books', (rows) => rows); };
```

```csv
ID,title,stock
1,Clean Core with CAP,12
```
:::
";
    let (cap_out, _) = expand_directives(cap_md, &ctx).unwrap();
    assert!(cap_out.contains(r#"runtime="cap""#));
    assert!(cap_out.contains(r#"request="GET /odata/v4/catalog/Books?$top=3""#));
    assert!(cap_out.contains(r#"persona="viewer""#));
    assert!(cap_out.contains("db/schema.cds"));
    assert!(cap_out.contains("srv/service.cds"));
    assert!(cap_out.contains("srv/service.js"));
    assert!(cap_out.contains("db/data/Books.csv"));

    // 3. Python multi-cell `# %%` auto-detects runtime="python" & mode="notebook"
    let nb_md = "\
:::playground{title=\"Vector Notebook\"}
```python [analysis.py]
# %% [markdown]
# ## Summary
# %%
rows = [10, 20]
# %%
print(sum(rows))
```
:::
";
    let (nb_out, _) = expand_directives(nb_md, &ctx).unwrap();
    assert!(nb_out.contains(r#"runtime="python""#));
    assert!(nb_out.contains(r#"mode="notebook""#));

    // Explicit mode="standard" overrides multi-cell notebook detection
    let nb_std = nb_md.replace(
        r#"title="Vector Notebook""#,
        r#"title="Vector Notebook" mode="standard""#,
    );
    let (nb_std_out, _) = expand_directives(&nb_std, &ctx).unwrap();
    assert!(nb_std_out.contains(r#"runtime="python""#));
    assert!(!nb_std_out.contains("mode="));

    // 4. Platform CLI terminal mode
    let term_md = "\
:::playground{mode=\"terminal\" title=\"SAP Business AI Platform CLI\" command=\"cf apps\" persona=\"admin\"}
```sh
cf apps
```
:::
";
    let (term_out, _) = expand_directives(term_md, &ctx).unwrap();
    assert!(term_out.contains(r#"runtime="platform""#));
    assert!(term_out.contains(r#"mode="terminal""#));
    assert!(term_out.contains(r#"command="cf apps""#));
    assert!(term_out.contains("commands.sh"));

    // 5. CAP REPL mode
    let repl_md = "\
:::playground{mode=\"repl\" title=\"CAP REPL\"}
```cds [db/schema.cds]
entity Books { key ID : Integer; title : String; }
```
:::
";
    let (repl_out, _) = expand_directives(repl_md, &ctx).unwrap();
    assert!(repl_out.contains(r#"runtime="cap""#));
    assert!(repl_out.contains(r#"mode="repl""#));

    // 6. Mixed CAP + xs-app.json automatically upgrades to runtime="mesh"
    let mesh_md = "\
:::playground{title=\"Mesh Trace\" request=\"GET /api/catalog/Books\"}
```cds [srv/service.cds]
service CatalogService { entity Books { key ID : Integer; } }
```

```json [xs-app.json]
{\"routes\": [{\"source\": \"^/api/(.*)$\", \"destination\": \"cap-bookshop\"}]}
```
:::
";
    let (mesh_out, _) = expand_directives(mesh_md, &ctx).unwrap();
    assert!(mesh_out.contains(r#"runtime="mesh""#));
    assert!(mesh_out.contains(r#"request="GET /api/catalog/Books""#));

    // 7. Invalid runtime / mode rejected by schema validation
    let bad_rt = ":::playground{runtime=\"cobol\"}\n```abap\nout->write( `x` ).\n```\n:::\n";
    assert!(matches!(
        expand_directives(bad_rt, &ctx),
        Err(ParserError::InvalidDirective(_))
    ));
}

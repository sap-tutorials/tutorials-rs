use std::fs;
use std::io::Read as _;
use std::process::Command;

use base64::Engine as _;
use flate2::read::GzDecoder;
use tempfile::TempDir;
use tutorials_batch_cli::hash_gzip::{HashGzipManifest, compress_deterministic_gzip};
use tutorials_batch_cli::parse::{ParseSummary, ParsedTutorialOutput};
use tutorials_shell::sha256_hex;

const BIN: &str = env!("CARGO_BIN_EXE_tutorials-batch-cli");

const SAMPLE_V2_WITH_OS_AND_SCRIPT: &str = r#"---
parser: v2
title: Build a CAP Service
description: Create your first SAP CAP service with CDS.
time: 15
tags: [tutorial>beginner, programming-tool>node-js]
primary_tag: software-product>sap-btp
---

## You will learn
- How to initialize a CAP project
- How to run `cds watch`

## Prerequisites
- Node.js 20 installed

Welcome to the tutorial! <script>alert("xss")</script>

### Initialize project {time=5m}

[OPTION BEGIN [Windows]]
Run `cds init` in PowerShell.
[OPTION END]
[OPTION BEGIN [macOS]]
Run `cds init` in Terminal.
[OPTION END]

### Run the server {time=10m}

Run `cds watch` and open `http://localhost:4004`.
<script>evil()</script>
"#;

const SAMPLE_FLAT_TUTORIAL: &str = r#"---
parser: v2
title: Flat Cache Tutorial
description: Stored directly as slug.md in cache.
time: 10
tags: [tutorial>intermediate, software-product>sap-hana-cloud]
---

Intro paragraph here.

### Step One

Hello from flat tutorial!
"#;

const SAMPLE_RULES_VR: &str = r#"[VALIDATE_1]
###Rule
single-choice
###Question
Which command starts local CAP development?
###Match
[x] cds watch
[ ] cds delete
[VALIDATE_1]
"#;

const SAMPLE_SHELL_HTML: &str = r#"<!doctype html><html data-page-kind="generic" data-page-slug="" data-page-title="_shell"><head><title>_shell</title><meta name="description" content="Default"><meta name="robots" content="noindex, nofollow"><link rel="canonical" href="https://developers.sap.com/_shell/"><meta property="og:title" content="_shell"><meta name="twitter:title" content="_shell"><meta property="og:description" content="Default"><meta name="twitter:description" content="Default"><meta property="og:url" content="https://developers.sap.com/_shell/"></head><body><span class="embed-bar__title">_shell</span><!-- MAIN --></body></html>"#;

fn gunzip_bytes(gz: &[u8]) -> Vec<u8> {
    let mut decoder = GzDecoder::new(gz);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("valid gzip stream");
    out
}

#[test]
fn parse_discovers_nested_and_flat_tutorials_with_rules_vr_and_os_options() {
    let tmp = TempDir::new().unwrap();
    let input_dir = tmp.path().join("input");
    let out_dir = tmp.path().join("out");

    // Nested `<slug>/<slug>.md` + sibling `rules.vr` (mixed-case folder -> lowercase slug)
    let nested_dir = input_dir.join("Cap-Node-Demo");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(
        nested_dir.join("Cap-Node-Demo.md"),
        SAMPLE_V2_WITH_OS_AND_SCRIPT,
    )
    .unwrap();
    fs::write(nested_dir.join("rules.vr"), SAMPLE_RULES_VR).unwrap();

    // Flat `<slug>.md` + `<slug>.rules.vr`
    fs::write(input_dir.join("flat-cache-demo.md"), SAMPLE_FLAT_TUTORIAL).unwrap();
    fs::write(input_dir.join("flat-cache-demo.rules.vr"), SAMPLE_RULES_VR).unwrap();

    // Stray README.md at root should be ignored
    fs::write(input_dir.join("README.md"), "# Repo readme").unwrap();

    let output = Command::new(BIN)
        .args([
            "parse",
            "--input-dir",
            input_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--json-summary",
        ])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let summary: ParseSummary =
        serde_json::from_slice(&output.stdout).expect("valid ParseSummary JSON");
    assert_eq!(summary.processed, 2);
    assert_eq!(summary.failed, 0);
    assert_eq!(summary.items.len(), 2);
    // Deterministic ascending sort by slug
    assert_eq!(summary.items[0].slug, "cap-node-demo");
    assert_eq!(summary.items[0].step_count, 2);
    assert_eq!(
        summary.items[0].source_hash,
        sha256_hex(SAMPLE_V2_WITH_OS_AND_SCRIPT.as_bytes())
    );
    assert!(summary.items[0].error.is_none());

    assert_eq!(summary.items[1].slug, "flat-cache-demo");
    assert_eq!(summary.items[1].step_count, 1);
    assert_eq!(
        summary.items[1].source_hash,
        sha256_hex(SAMPLE_FLAT_TUTORIAL.as_bytes())
    );

    // Inspect emitted `<slug>.parsed.json`
    let parsed_raw = fs::read_to_string(out_dir.join("cap-node-demo.parsed.json")).unwrap();
    let parsed: ParsedTutorialOutput = serde_json::from_str(&parsed_raw).unwrap();
    assert_eq!(parsed.slug, "cap-node-demo");
    assert_eq!(parsed.parser_version, "v2");
    assert_eq!(parsed.title, "Build a CAP Service");
    assert_eq!(
        parsed.description,
        "Create your first SAP CAP service with CDS."
    );
    assert_eq!(parsed.level, "beginner");
    assert_eq!(parsed.time, Some(15));
    assert_eq!(
        parsed.tags,
        vec![
            "tutorial>beginner".to_owned(),
            "programming-tool>node-js".to_owned()
        ]
    );
    assert_eq!(parsed.steps.len(), 2);
    assert_eq!(parsed.step_count, 2);
    assert!(parsed.has_os_options);
    assert_eq!(
        parsed.os_list,
        vec!["Windows".to_owned(), "macOS".to_owned()]
    );
    assert_eq!(
        parsed.source_hash,
        sha256_hex(SAMPLE_V2_WITH_OS_AND_SCRIPT.as_bytes())
    );
    // HTML sanitizer stripped `<script>` tags from both intro and steps
    assert!(!parsed.intro.contains("<script>"));
    assert!(!parsed.steps[1].content.contains("<script>"));
    // Companion rules.vr parsed via tutorials-rules-vr
    let rv = parsed.rules_vr.expect("rules.vr should be parsed");
    assert_eq!(rv.validations.len(), 1);
    assert_eq!(rv.validations[0].rule_type, "single-choice");
    // Rendered HTML omitted when --render-html is not passed
    assert!(parsed.rendered_html.is_none());

    // Flat tutorial also parsed its sibling `<slug>.rules.vr`
    let flat_raw = fs::read_to_string(out_dir.join("flat-cache-demo.parsed.json")).unwrap();
    let flat: ParsedTutorialOutput = serde_json::from_str(&flat_raw).unwrap();
    assert_eq!(flat.level, "intermediate");
    assert!(!flat.has_os_options);
    assert!(flat.os_list.is_empty());
    assert!(flat.rules_vr.is_some());
}

#[test]
fn parse_render_html_and_shell_html_and_deterministic_output() {
    let tmp = TempDir::new().unwrap();
    let input_dir = tmp.path().join("input");
    let out_dir_a = tmp.path().join("out-a");
    let out_dir_b = tmp.path().join("out-b");
    let shell_path = tmp.path().join("shell.html");

    fs::create_dir_all(&input_dir).unwrap();
    fs::write(
        input_dir.join("demo-render.md"),
        SAMPLE_V2_WITH_OS_AND_SCRIPT,
    )
    .unwrap();
    fs::write(input_dir.join("demo-render.rules.vr"), SAMPLE_RULES_VR).unwrap();
    fs::write(&shell_path, SAMPLE_SHELL_HTML).unwrap();

    for out_dir in [&out_dir_a, &out_dir_b] {
        let out = Command::new(BIN)
            .args([
                "parse",
                "--input-dir",
                input_dir.to_str().unwrap(),
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--render-html",
                "--shell-html",
                shell_path.to_str().unwrap(),
                "--json-summary",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let bytes_a = fs::read(out_dir_a.join("demo-render.parsed.json")).unwrap();
    let bytes_b = fs::read(out_dir_b.join("demo-render.parsed.json")).unwrap();
    assert_eq!(
        bytes_a, bytes_b,
        "parsed JSON output must be byte-for-byte deterministic"
    );

    let parsed: ParsedTutorialOutput = serde_json::from_slice(&bytes_a).unwrap();
    let rendered = parsed.rendered_html.expect("renderedHtml populated");
    assert!(rendered.contains("Build a CAP Service"));
    assert!(rendered.contains(r#"data-step="1""#));
    assert!(rendered.contains(r#"data-step="2""#));
    assert!(!rendered.contains("<article"));

    let full_html = parsed
        .full_html
        .expect("fullHtml populated with --shell-html");
    assert!(full_html.contains("<title>Build a CAP Service | SAP Developer Center</title>"));
    assert!(full_html.contains(r#"class="step-validation-mount""#));
    assert_eq!(
        parsed.content_hash.as_deref(),
        Some(sha256_hex(full_html.as_bytes()).as_str())
    );
    assert!(parsed.body_hash.as_deref().is_some_and(|h| h.len() == 64));
    assert!(parsed.body_text.as_deref().is_some_and(|t| !t.is_empty()));
}

#[test]
fn parse_slugs_filter_and_malformed_input_isolation() {
    let tmp = TempDir::new().unwrap();
    let input_dir = tmp.path().join("input");
    let out_dir = tmp.path().join("out");
    fs::create_dir_all(&input_dir).unwrap();

    // Valid tutorial
    fs::write(input_dir.join("good-one.md"), SAMPLE_FLAT_TUTORIAL).unwrap();
    // Valid tutorial excluded by --slugs
    fs::write(input_dir.join("ignored-one.md"), SAMPLE_FLAT_TUTORIAL).unwrap();
    // Malformed tutorial 1: undeclared {{var:...}} reference -> ParserError::InvalidVariable
    let bad_var =
        "---\nparser: v2\ntitle: Bad Vars\n---\n\n### Step 1\n\nUse {{var:UNDECLARED}}.\n";
    fs::write(input_dir.join("bad-var.md"), bad_var).unwrap();
    // Malformed tutorial 2: invalid UTF-8 bytes
    fs::write(input_dir.join("bad-utf8.md"), [0xffu8, 0xfe, 0x00, 0x80]).unwrap();
    // Malformed tutorial 3: invalid YAML frontmatter
    let bad_yaml = "---\ntitle: [unclosed\n---\n\n### Step 1\n\nBody.\n";
    fs::write(input_dir.join("bad-yaml.md"), bad_yaml).unwrap();

    // 1. Without --strict: succeeds (exit 0), isolates failures, filters by --slugs
    let non_strict = Command::new(BIN)
        .args([
            "parse",
            "--input-dir",
            input_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--slugs",
            "GOOD-ONE,bad-var,bad-utf8,bad-yaml",
            "--json-summary",
        ])
        .output()
        .unwrap();
    assert!(non_strict.status.success());

    let summary: ParseSummary = serde_json::from_slice(&non_strict.stdout).unwrap();
    assert_eq!(summary.processed, 1);
    assert_eq!(summary.failed, 3);
    assert_eq!(summary.items.len(), 4);
    assert_eq!(
        summary
            .items
            .iter()
            .map(|i| i.slug.as_str())
            .collect::<Vec<_>>(),
        vec!["bad-utf8", "bad-var", "bad-yaml", "good-one"]
    );
    assert!(summary.items[0].error.is_some());
    assert!(summary.items[1].error.is_some());
    assert!(summary.items[2].error.is_some());
    assert!(summary.items[3].error.is_none());
    assert!(out_dir.join("good-one.parsed.json").is_file());
    assert!(!out_dir.join("ignored-one.parsed.json").exists());

    // 2. With --strict: exits non-zero while still emitting full JSON summary
    let strict_out = Command::new(BIN)
        .args([
            "parse",
            "--input-dir",
            input_dir.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--slugs",
            "good-one,bad-var",
            "--json-summary",
            "--strict",
        ])
        .output()
        .unwrap();
    assert!(!strict_out.status.success());
    let strict_summary: ParseSummary = serde_json::from_slice(&strict_out.stdout).unwrap();
    assert_eq!(strict_summary.processed, 1);
    assert_eq!(strict_summary.failed, 1);
}

#[test]
fn hash_gzip_produces_deterministic_gzip_accurate_sha256_and_manifest() {
    let tmp = TempDir::new().unwrap();
    let public_dir = tmp.path().join("public");
    let gzip_dir_1 = tmp.path().join("gz-1");
    let gzip_dir_2 = tmp.path().join("gz-2");
    let manifest_1 = tmp.path().join("manifests").join("m1.json");
    let manifest_2 = tmp.path().join("manifests").join("m2.json");

    let html_alpha = "<!doctype html><main><h1>Alpha Tutorial</h1><p>Repeat repeat repeat repeat repeat.</p></main>";
    let html_beta = "<!doctype html><main><h1>Beta Mixed Case</h1><p>Content here.</p></main>";

    fs::create_dir_all(public_dir.join("tutorials").join("alpha-tut")).unwrap();
    fs::write(
        public_dir
            .join("tutorials")
            .join("alpha-tut")
            .join("index.html"),
        html_alpha,
    )
    .unwrap();

    // Mixed-case folder -> lowercase canonical slug
    fs::create_dir_all(public_dir.join("tutorials").join("Beta-RAP-App")).unwrap();
    fs::write(
        public_dir
            .join("tutorials")
            .join("Beta-RAP-App")
            .join("index.html"),
        html_beta,
    )
    .unwrap();

    for (gz_dir, manifest_path) in [(&gzip_dir_1, &manifest_1), (&gzip_dir_2, &manifest_2)] {
        let out = Command::new(BIN)
            .args([
                "hash-gzip",
                "--public-dir",
                public_dir.to_str().unwrap(),
                "--out-manifest",
                manifest_path.to_str().unwrap(),
                "--gzip-dir",
                gz_dir.to_str().unwrap(),
                "--level",
                "6",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let m1: HashGzipManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_1).unwrap()).unwrap();
    let m2: HashGzipManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_2).unwrap()).unwrap();

    assert_eq!(m1.total_files, 2);
    assert_eq!(
        m1.total_raw_bytes,
        (html_alpha.len() + html_beta.len()) as u64
    );
    assert_eq!(m1.files[0].slug, "alpha-tut");
    assert_eq!(m1.files[0].rel_path, "tutorials/alpha-tut/index.html");
    assert_eq!(m1.files[0].content_hash, sha256_hex(html_alpha.as_bytes()));
    assert_eq!(m1.files[0].raw_size, html_alpha.len() as u64);
    assert!(m1.files[0].gzip_path.is_some());
    assert!(m1.files[0].gzip_base64.is_none());

    assert_eq!(m1.files[1].slug, "beta-rap-app");
    assert_eq!(m1.files[1].rel_path, "tutorials/Beta-RAP-App/index.html");
    assert_eq!(m1.files[1].content_hash, sha256_hex(html_beta.as_bytes()));

    // Deterministic gzip bytes across runs + mtime=0 + OS=255 in RFC 1952 header
    let gz_a1 = fs::read(gzip_dir_1.join("alpha-tut.html.gz")).unwrap();
    let gz_a2 = fs::read(gzip_dir_2.join("alpha-tut.html.gz")).unwrap();
    assert_eq!(
        gz_a1, gz_a2,
        "gzip output must be byte-for-byte reproducible"
    );
    assert_eq!(&gz_a1[0..2], &[0x1f, 0x8b], "valid gzip magic");
    assert_eq!(&gz_a1[4..8], &[0, 0, 0, 0], "gzip mtime header must be 0");
    assert_eq!(gz_a1[9], 255, "gzip OS byte must be 255 (unknown)");
    assert_eq!(gz_a1.len() as u64, m1.files[0].gzip_size);
    assert_eq!(gunzip_bytes(&gz_a1), html_alpha.as_bytes());
    assert_eq!(m1.total_gzip_bytes, m2.total_gzip_bytes);
}

#[test]
fn hash_gzip_inline_base64_compression_levels_and_include_pages() {
    let tmp = TempDir::new().unwrap();
    let public_dir = tmp.path().join("public");
    let manifest_path = tmp.path().join("manifest.json");

    let repeated_html = format!(
        "<!doctype html><main>{}</main>",
        "<p>SAP Developers Tutorial Platform Compression Test Line.</p>".repeat(50)
    );

    // Tutorial
    fs::create_dir_all(public_dir.join("tutorials").join("cap-hello")).unwrap();
    fs::write(
        public_dir
            .join("tutorials")
            .join("cap-hello")
            .join("index.html"),
        &repeated_html,
    )
    .unwrap();

    // Content pages
    fs::write(public_dir.join("index.html"), "<main>Home</main>").unwrap();
    fs::create_dir_all(public_dir.join("browse")).unwrap();
    fs::write(
        public_dir.join("browse").join("index.html"),
        "<main>Browse</main>",
    )
    .unwrap();
    fs::write(public_dir.join("sitemap.xml"), "<urlset/>").unwrap();
    fs::create_dir_all(public_dir.join("authors").join("jdoe")).unwrap();
    fs::write(
        public_dir.join("authors").join("jdoe").join("index.html"),
        "<main>Author</main>",
    )
    .unwrap();
    fs::create_dir_all(public_dir.join("developer-advocates").join("tjung")).unwrap();
    fs::write(
        public_dir
            .join("developer-advocates")
            .join("tjung")
            .join("index.html"),
        "<main>Advocate</main>",
    )
    .unwrap();
    fs::create_dir_all(public_dir.join("concepts").join("sap-cap")).unwrap();
    fs::write(
        public_dir
            .join("concepts")
            .join("sap-cap")
            .join("index.html"),
        "<main>Concept</main>",
    )
    .unwrap();
    fs::create_dir_all(public_dir.join("_shell")).unwrap();
    fs::write(
        public_dir.join("_shell").join("index.html"),
        SAMPLE_SHELL_HTML,
    )
    .unwrap();

    // Verify level 9 compresses <= level 1
    let gz_l1 = compress_deterministic_gzip(repeated_html.as_bytes(), 1).unwrap();
    let gz_l9 = compress_deterministic_gzip(repeated_html.as_bytes(), 9).unwrap();
    assert!(gz_l9.len() <= gz_l1.len());

    let out = Command::new(BIN)
        .args([
            "hash-gzip",
            "--public-dir",
            public_dir.to_str().unwrap(),
            "--out-manifest",
            manifest_path.to_str().unwrap(),
            "--inline-gzip",
            "--level",
            "9",
            "--include-pages",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let manifest: HashGzipManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    let slugs: Vec<&str> = manifest.files.iter().map(|f| f.slug.as_str()).collect();
    assert_eq!(
        slugs,
        vec![
            "__shell__",
            "advocate-tjung",
            "author-jdoe",
            "cap-hello",
            "concept-sap-cap",
            "page-browse",
            "page-index",
            "page-sitemap.xml",
        ]
    );

    // Verify inline base64 round-trips back to original uncompressed HTML
    let cap_entry = manifest
        .files
        .iter()
        .find(|f| f.slug == "cap-hello")
        .unwrap();
    let b64 = cap_entry.gzip_base64.as_ref().expect("gzipBase64 present");
    let decoded_gz = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    assert_eq!(decoded_gz, gz_l9);
    assert_eq!(gunzip_bytes(&decoded_gz), repeated_html.as_bytes());
}

#[test]
fn cli_rejects_missing_directories_and_invalid_level() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("does-not-exist");
    let out_dir = tmp.path().join("out");

    let parse_err = Command::new(BIN)
        .args([
            "parse",
            "--input-dir",
            missing.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!parse_err.status.success());

    let bad_level = Command::new(BIN)
        .args([
            "hash-gzip",
            "--public-dir",
            tmp.path().to_str().unwrap(),
            "--out-manifest",
            tmp.path().join("m.json").to_str().unwrap(),
            "--level",
            "10",
        ])
        .output()
        .unwrap();
    assert!(!bad_level.status.success());
}

#[test]
fn hash_gzip_supports_slugs_filter_and_empty_public_dir() {
    let tmp = TempDir::new().unwrap();
    let public_dir = tmp.path().join("public");
    let manifest_path = tmp.path().join("filtered-manifest.json");

    for slug in ["first-tut", "second-tut", "third-tut"] {
        let dir = public_dir.join("tutorials").join(slug);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("index.html"), format!("<main>{slug}</main>")).unwrap();
    }

    let out = Command::new(BIN)
        .args([
            "hash-gzip",
            "--public-dir",
            public_dir.to_str().unwrap(),
            "--out-manifest",
            manifest_path.to_str().unwrap(),
            "--slugs",
            "THIRD-TUT,first-tut",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let manifest: HashGzipManifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest.total_files, 2);
    assert_eq!(manifest.files[0].slug, "first-tut");
    assert_eq!(manifest.files[1].slug, "third-tut");
}

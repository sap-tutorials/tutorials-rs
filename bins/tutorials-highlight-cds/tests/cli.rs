use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "tutorials-highlight-cds-cli-{name}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, body).unwrap();
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn cli_highlights_directory_and_prints_summary() {
    let dir = TempDir::new("ok");
    let page = dir.write(
        "tutorials/demo/index.html",
        concat!(
            "<div class=code-block data-lang=cds>",
            "<div class=code-block-header><span>CDS</span></div>",
            "<div class=code-block-body>",
            "<div class=highlight><pre class=chroma><code>",
            "/* multi\nline */ entity Books : cuid { key ID : UUID; }",
            "</code></pre></div>",
            "</div></div>"
        ),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_tutorials-highlight-cds"))
        .arg("--dir")
        .arg(&dir.path)
        .output()
        .expect("run tutorials-highlight-cds");

    assert!(
        output.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "CDS highlighting: 1 blocks in 1 files (0 diff/highlight block(s) kept as Chroma)"
        ),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains(" ms)"),
        "missing timing in stdout: {stdout}"
    );

    let html = fs::read_to_string(&page).unwrap();
    assert!(html.contains(r#"class="shiki shiki-themes github-light github-dark""#));
    assert_eq!(html.matches("<div").count(), html.matches("</div>").count());
}

#[test]
fn cli_respects_highlight_dir_env_var() {
    let dir = TempDir::new("env");
    dir.write(
        "tutorials/long/index.html",
        concat!(
            "<div class=code-block code-block-long data-lang=cds>",
            "<div class=code-block-header><span>CDS</span></div>",
            "<div class=code-block-body data-collapsed=true>",
            "<div class=highlight><pre class=chroma><code>service S { entity E { key ID : Integer; } }</code></pre></div>",
            "</div><button class=code-block-toggle>Show more</button></div>"
        ),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_tutorials-highlight-cds"))
        .env("HIGHLIGHT_DIR", &dir.path)
        .output()
        .expect("run tutorials-highlight-cds");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("CDS highlighting: 1 blocks in 1 files"));
}

#[test]
fn cli_exits_nonzero_on_1657_markup_drift() {
    let dir = TempDir::new("drift");
    dir.write(
        "tutorials/broken/index.html",
        "<div class=code-block data-lang=cds><div class=changed-body><code>entity X {}</code></div></div>",
    );

    let output = Command::new(env!("CARGO_BIN_EXE_tutorials-highlight-cds"))
        .arg("--dir")
        .arg(&dir.path)
        .output()
        .expect("run tutorials-highlight-cds");

    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit code 1 on #1657 drift"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("replaced 0 CDS blocks"),
        "expected drift message on stderr, got: {stderr}"
    );
}

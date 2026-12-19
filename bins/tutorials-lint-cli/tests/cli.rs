use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("tutorials-lint-cli-{label}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_writes_lint_report_json_and_enforces_strict_vs_errors_only() {
    let dir = temp_dir("strict");
    let md = "---\ntitle: Lint Test\nparser: v2\nauthor_name: Jane Doe\n---\n\n### Step 1\n\nClick **Save** and press Ctrl+S.\n\n```bash\n$ cds run\n```\n";
    fs::write(dir.join("lint-sample.md"), md).unwrap();

    let bin = env!("CARGO_BIN_EXE_tutorials-lint-cli");
    let report_path = dir.join("lint-report.json");

    // Default mode is non-blocking (exit 0) and writes lint-report.json
    let out = Command::new(bin)
        .args(["--dir", dir.to_str().unwrap(), "--channel", "prod"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let report_raw = fs::read_to_string(&report_path).unwrap();
    let report: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
    assert_eq!(report["fileCount"], 1);
    assert_eq!(report["channel"], "prod");
    assert!(report["findingCount"].as_u64().unwrap() >= 3);

    // --strict fails because of warnings (author-name-without-profile, deprecated-cli)
    let strict_out = Command::new(bin)
        .args(["--dir", dir.to_str().unwrap(), "--strict", "--no-report"])
        .output()
        .unwrap();
    assert!(!strict_out.status.success());

    // --errors-only passes because there are only warnings & notices (no errors)
    let err_only_out = Command::new(bin)
        .args([
            "--dir",
            dir.to_str().unwrap(),
            "--errors-only",
            "--no-report",
        ])
        .output()
        .unwrap();
    assert!(err_only_out.status.success());

    let _ = fs::remove_dir_all(&dir);
}

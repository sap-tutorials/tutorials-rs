use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=TUTORIALS_RS_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    println!("cargo:rerun-if-env-changed=TUTORIALS_RS_RELEASE_TAG");

    let sha = std::env::var("TUTORIALS_RS_BUILD_SHA")
        .or_else(|_| std::env::var("GITHUB_SHA"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown".to_string());
    let short_sha: String = sha.chars().take(12).collect();

    let release_tag = std::env::var("TUTORIALS_RS_RELEASE_TAG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("v{}", env!("CARGO_PKG_VERSION")));

    println!("cargo:rustc-env=TUTORIALS_RS_BUILD_SHA={short_sha}");
    println!("cargo:rustc-env=TUTORIALS_RS_RELEASE_TAG={release_tag}");
}

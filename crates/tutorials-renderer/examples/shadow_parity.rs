//! Shadow-parity diagnostic comparing pure-Rust `tutorials-parser` + `tutorials-renderer`
//! against real Hugo-rendered HTML in `hugo/public/tutorials/<slug>/index.html`.

use regex::Regex;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;
use tutorials_parser::{Channel, ComposeOptions, compose_tutorial};
use tutorials_renderer::{TutorialRenderOptions, render_tutorial_body};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cache_dir = PathBuf::from(
        args.get(1)
            .map(String::as_str)
            .unwrap_or("/mnt/d/projects/tutorials-ims-dw-dev/.tutorial-cache"),
    );
    let hugo_dir = PathBuf::from(
        args.get(2)
            .map(String::as_str)
            .unwrap_or("/mnt/d/projects/tutorials-ims-dw-dev/hugo/public/tutorials"),
    );
    let limit: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(25);

    let step_re = Regex::new(r#"id="?step-\d+"?"#).unwrap();
    let h1_re = Regex::new(r"(?s)<h1[^>]*>(.*?)</h1>").unwrap();
    let img_tag_re = Regex::new(r"<img\b[^>]*src=").unwrap();
    let img_cdn_re = Regex::new(r"/img-cdn/\?u=").unwrap();
    let code_re = Regex::new(r"<pre\b").unwrap();

    let mut pairs: Vec<(String, PathBuf, Option<PathBuf>, PathBuf)> = Vec::new();
    let mut stack = vec![cache_dir];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some("md")
                && let Some(stem) = p.file_stem().and_then(|s| s.to_str())
            {
                let slug = stem.to_ascii_lowercase();
                let hugo_html = hugo_dir.join(&slug).join("index.html");
                if hugo_html.is_file() {
                    let rules = p
                        .parent()
                        .map(|d| d.join("rules.vr"))
                        .filter(|r| r.is_file());
                    pairs.push((slug, p, rules, hugo_html));
                }
            }
        }
    }
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs.truncate(limit);

    println!(
        "Shadow-testing {} real SAP tutorials (Rust parser+renderer vs Hugo HTML):",
        pairs.len()
    );

    let t0 = Instant::now();
    let mut ok_count = 0usize;
    let mut step_match = 0usize;
    let mut img_match = 0usize;
    let mut dom_contract_ok = 0usize;
    let mut mismatches: Vec<String> = Vec::new();

    for (slug, md_path, rules_path, hugo_path) in &pairs {
        let md = fs::read_to_string(md_path).unwrap();
        let rules = rules_path.as_ref().and_then(|r| fs::read_to_string(r).ok());
        let hugo = fs::read_to_string(hugo_path).unwrap();

        let opts = ComposeOptions {
            slug: slug.clone(),
            channel: Channel::Prod,
            repo_name: Some("sap-tutorials/Tutorials".into()),
            branch: Some("main".into()),
            allow_preview_data_urls: false,
        };
        let composed = match compose_tutorial(&md, rules.as_deref(), &opts) {
            Ok(c) => c,
            Err(err) => {
                mismatches.push(format!("{slug}: compose error: {err}"));
                continue;
            }
        };
        let rendered = render_tutorial_body(&composed, &TutorialRenderOptions::default());
        let rust_html = &rendered.body_html;
        ok_count += 1;

        let has_main = rust_html.contains("<main");
        let has_h1 = h1_re.is_match(rust_html);
        let no_article = !rust_html.contains("<article");
        if has_main && has_h1 && no_article {
            dom_contract_ok += 1;
        }

        let r_steps = step_re.find_iter(rust_html).count();
        let h_steps = step_re.find_iter(&hugo).count();
        if r_steps == h_steps {
            step_match += 1;
        } else {
            mismatches.push(format!("{slug}: steps rust={r_steps} hugo={h_steps}"));
        }

        let r_imgs = img_tag_re.find_iter(rust_html).count();
        let h_imgs = img_tag_re.find_iter(&hugo).count();
        let r_cdn = img_cdn_re.find_iter(rust_html).count();
        let h_cdn = img_cdn_re.find_iter(&hugo).count();
        if r_cdn == h_cdn {
            img_match += 1;
        } else {
            mismatches.push(format!(
                "{slug}: <img> rust={r_imgs} (img-cdn={r_cdn}) hugo={h_imgs} (img-cdn={h_cdn})"
            ));
        }

        let r_code = code_re.find_iter(rust_html).count();
        let h_code = code_re.find_iter(&hugo).count();
        if r_code != h_code {
            mismatches.push(format!("{slug}: <pre> blocks rust={r_code} hugo={h_code}"));
        }
    }

    let elapsed = t0.elapsed();
    println!(
        "Parsed + rendered: {ok_count}/{} in {:.1}ms ({:.2}ms/tutorial)",
        pairs.len(),
        elapsed.as_secs_f64() * 1000.0,
        elapsed.as_secs_f64() * 1000.0 / (pairs.len().max(1) as f64)
    );
    println!("DOM contract (<main> + <h1> + no <article>): {dom_contract_ok}/{ok_count}");
    println!("Exact step count parity (id=\"step-N\"):       {step_match}/{ok_count}");
    println!("Exact /img-cdn/?u= count parity:             {img_match}/{ok_count}");
    if !mismatches.is_empty() {
        println!("\nSample differences (up to 15):");
        for m in mismatches.iter().take(15) {
            println!("  - {m}");
        }
    }
}

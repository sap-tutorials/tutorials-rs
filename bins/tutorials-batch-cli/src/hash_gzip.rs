//! `hash-gzip` subcommand: `rayon`-parallel SHA-256 content hashing and deterministic
//! (`mtime = 0`, `OS = 255`) gzip compression for `scripts/publish-content.ts`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use chrono::Utc;
use flate2::{Compression, GzBuilder};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tutorials_shell::sha256_hex;

use crate::{BatchError, normalize_rel_path, validate_safe_slug};

/// Fixed in-scope content pages matching `packages/core/page-key-map.js` (`IN_SCOPE_PAGES`).
const IN_SCOPE_PAGES: &[(&str, &str)] = &[
    ("page-index", "index.html"),
    ("page-browse", "browse/index.html"),
    ("page-tutorial-navigator", "tutorial-navigator/index.html"),
    ("page-developer-advocates", "developer-advocates/index.html"),
    ("page-devtoberfest", "devtoberfest/index.html"),
    ("page-teched", "teched/index.html"),
    ("page-teched-schedule", "teched/schedule/index.html"),
    ("page-teched-calendar", "teched/calendar/index.html"),
    ("page-ai", "ai/index.html"),
    ("page-build", "build/index.html"),
    ("page-connect", "connect/index.html"),
    ("page-integrate", "integrate/index.html"),
    ("page-learn", "learn/index.html"),
    ("page-model", "model/index.html"),
    ("page-operate", "operate/index.html"),
    ("page-sitemap.xml", "sitemap.xml"),
    ("page-index.xml", "index.xml"),
    ("page-llms.txt", "llms.txt"),
    ("page-llms-full.txt", "llms-full.txt"),
];

/// Top-level directories under `public/` that are handled specially or hold static assets.
const RESERVED_TOP_LEVEL_DIRS: &[&str] = &[
    "tutorials",
    "authors",
    "developer-advocates",
    "concepts",
    "topics",
    "_shell",
    "js",
    "css",
    "images",
    "assets",
    "fonts",
    "static",
];

/// Discovered built HTML/content file ready for hashing and gzipping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredBuiltFile {
    pub slug: String,
    pub rel_path: String,
    pub abs_path: PathBuf,
}

/// Configuration for [`run_hash_gzip_batch`].
#[derive(Debug, Clone)]
pub struct HashGzipConfig {
    pub public_dir: PathBuf,
    pub out_manifest: PathBuf,
    pub gzip_dir: Option<PathBuf>,
    pub inline_gzip: bool,
    pub level: u32,
    pub include_pages: bool,
    pub slugs: Option<BTreeSet<String>>,
}

/// One entry in [`HashGzipManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashGzipFileEntry {
    pub slug: String,
    pub rel_path: String,
    pub content_hash: String,
    pub raw_size: u64,
    pub gzip_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gzip_base64: Option<String>,
}

/// Deterministic sorted JSON manifest written to `--out-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashGzipManifest {
    pub generated_at: String,
    pub total_files: usize,
    pub total_raw_bytes: u64,
    pub total_gzip_bytes: u64,
    pub files: Vec<HashGzipFileEntry>,
}

fn is_valid_dynamic_slug(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Compress bytes deterministically using `flate2` (`miniz_oxide` pure-Rust backend)
/// with `mtime = 0` and RFC 1952 `OS = 255` (unknown) so output bytes are identical
/// across runs and platforms.
pub fn compress_deterministic_gzip(raw: &[u8], level: u32) -> Result<Vec<u8>, BatchError> {
    if !(1..=9).contains(&level) {
        return Err(BatchError::InvalidCompressionLevel(level));
    }
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(level));
    encoder
        .write_all(raw)
        .map_err(|e| BatchError::io(Path::new("<gzip-buffer>"), e))?;
    encoder
        .finish()
        .map_err(|e| BatchError::io(Path::new("<gzip-buffer>"), e))
}

fn collect_prefixed_index_dirs(
    public_dir: &Path,
    subdir: &str,
    prefix: &str,
    out: &mut BTreeMap<String, DiscoveredBuiltFile>,
) -> Result<(), BatchError> {
    let base = public_dir.join(subdir);
    if !base.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(&base).map_err(|e| BatchError::io(&base, e))? {
        let entry = entry.map_err(|e| BatchError::io(&base, e))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !is_valid_dynamic_slug(&lower) {
            continue;
        }
        let index_path = path.join("index.html");
        if index_path.is_file() {
            let slug = format!("{prefix}{lower}");
            let rel =
                normalize_rel_path(index_path.strip_prefix(public_dir).unwrap_or(&index_path));
            out.entry(slug.clone()).or_insert(DiscoveredBuiltFile {
                slug,
                rel_path: rel,
                abs_path: index_path,
            });
        }
    }
    Ok(())
}

/// Discover built tutorial HTML files (`<public-dir>/tutorials/<slug>/index.html`)
/// and optionally content pages (`--include-pages`), returning them sorted by lowercase slug.
pub fn discover_built_files(
    public_dir: &Path,
    include_pages: bool,
    slug_filter: Option<&BTreeSet<String>>,
) -> Result<Vec<DiscoveredBuiltFile>, BatchError> {
    if !public_dir.is_dir() {
        return Err(BatchError::InvalidInputDir(
            public_dir.display().to_string(),
        ));
    }

    let mut discovered: BTreeMap<String, DiscoveredBuiltFile> = BTreeMap::new();

    // 1. Tutorial pages: `<public-dir>/tutorials/<slug>/index.html`
    let tutorials_dir = public_dir.join("tutorials");
    if tutorials_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&tutorials_dir)
            .map_err(|e| BatchError::io(&tutorials_dir, e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| BatchError::io(&tutorials_dir, e))?
            .into_iter()
            .map(|e| e.path())
            .collect();
        entries.sort();

        for path in entries {
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let index_path = path.join("index.html");
            if index_path.is_file() {
                let slug = name.to_ascii_lowercase();
                let rel =
                    normalize_rel_path(index_path.strip_prefix(public_dir).unwrap_or(&index_path));
                discovered
                    .entry(slug.clone())
                    .or_insert(DiscoveredBuiltFile {
                        slug,
                        rel_path: rel,
                        abs_path: index_path,
                    });
            }
        }
    }

    // 2. Optional content pages (`--include-pages`)
    if include_pages {
        for &(key, rel_file) in IN_SCOPE_PAGES {
            let abs = public_dir.join(rel_file);
            if abs.is_file() {
                discovered
                    .entry(key.to_owned())
                    .or_insert(DiscoveredBuiltFile {
                        slug: key.to_owned(),
                        rel_path: rel_file.to_owned(),
                        abs_path: abs,
                    });
            }
        }

        // Utility chrome pages (`__shell__`, `__404__`)
        let shell_index = public_dir.join("_shell").join("index.html");
        if shell_index.is_file() {
            discovered
                .entry("__shell__".to_owned())
                .or_insert(DiscoveredBuiltFile {
                    slug: "__shell__".to_owned(),
                    rel_path: "_shell/index.html".to_owned(),
                    abs_path: shell_index,
                });
        }
        let not_found = public_dir.join("404.html");
        if not_found.is_file() {
            discovered
                .entry("__404__".to_owned())
                .or_insert(DiscoveredBuiltFile {
                    slug: "__404__".to_owned(),
                    rel_path: "404.html".to_owned(),
                    abs_path: not_found,
                });
        }

        // Index pages for concepts/ and topics/
        for &(key, rel_file) in &[
            ("page-concepts", "concepts/index.html"),
            ("page-topics", "topics/index.html"),
        ] {
            let abs = public_dir.join(rel_file);
            if abs.is_file() {
                discovered
                    .entry(key.to_owned())
                    .or_insert(DiscoveredBuiltFile {
                        slug: key.to_owned(),
                        rel_path: rel_file.to_owned(),
                        abs_path: abs,
                    });
            }
        }

        // Dynamic detail pages: authors, advocates, concepts, topics
        collect_prefixed_index_dirs(public_dir, "authors", "author-", &mut discovered)?;
        collect_prefixed_index_dirs(
            public_dir,
            "developer-advocates",
            "advocate-",
            &mut discovered,
        )?;
        collect_prefixed_index_dirs(public_dir, "concepts", "concept-", &mut discovered)?;
        collect_prefixed_index_dirs(public_dir, "topics", "topic-", &mut discovered)?;

        // Any other top-level `<dir>/index.html` mapped to `page-<dir>`
        for entry in fs::read_dir(public_dir).map_err(|e| BatchError::io(public_dir, e))? {
            let entry = entry.map_err(|e| BatchError::io(public_dir, e))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if RESERVED_TOP_LEVEL_DIRS.contains(&lower.as_str()) || !is_valid_dynamic_slug(&lower) {
                continue;
            }
            let index_path = path.join("index.html");
            if index_path.is_file() {
                let key = format!("page-{lower}");
                let rel =
                    normalize_rel_path(index_path.strip_prefix(public_dir).unwrap_or(&index_path));
                discovered
                    .entry(key.clone())
                    .or_insert(DiscoveredBuiltFile {
                        slug: key,
                        rel_path: rel,
                        abs_path: index_path,
                    });
            }
        }
    }

    let files = discovered
        .into_values()
        .filter(|item| slug_filter.is_none_or(|f| f.contains(&item.slug)))
        .collect();
    Ok(files)
}

/// Execute the parallel `hash-gzip` batch and write the deterministic JSON manifest.
pub fn run_hash_gzip_batch(cfg: &HashGzipConfig) -> Result<HashGzipManifest, BatchError> {
    if !(1..=9).contains(&cfg.level) {
        return Err(BatchError::InvalidCompressionLevel(cfg.level));
    }

    let discovered = discover_built_files(&cfg.public_dir, cfg.include_pages, cfg.slugs.as_ref())?;

    if let Some(ref gzip_dir) = cfg.gzip_dir {
        fs::create_dir_all(gzip_dir).map_err(|e| BatchError::io(gzip_dir, e))?;
    }

    let results: Result<Vec<HashGzipFileEntry>, BatchError> = discovered
        .par_iter()
        .map(|file| hash_and_gzip_single(file, cfg))
        .collect();

    let mut files = results?;
    files.sort_by(|a, b| a.slug.cmp(&b.slug));

    let total_files = files.len();
    let total_raw_bytes: u64 = files.iter().map(|f| f.raw_size).sum();
    let total_gzip_bytes: u64 = files.iter().map(|f| f.gzip_size).sum();

    let manifest = HashGzipManifest {
        generated_at: Utc::now().to_rfc3339(),
        total_files,
        total_raw_bytes,
        total_gzip_bytes,
        files,
    };

    if let Some(parent) = cfg.out_manifest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| BatchError::io(parent, e))?;
    }

    let manifest_json = serde_json::to_string_pretty(&manifest)?;
    fs::write(&cfg.out_manifest, manifest_json)
        .map_err(|e| BatchError::io(&cfg.out_manifest, e))?;

    Ok(manifest)
}

fn hash_and_gzip_single(
    file: &DiscoveredBuiltFile,
    cfg: &HashGzipConfig,
) -> Result<HashGzipFileEntry, BatchError> {
    validate_safe_slug(&file.slug)?;

    let raw = fs::read(&file.abs_path).map_err(|e| BatchError::io(&file.abs_path, e))?;
    let content_hash = sha256_hex(&raw);
    let raw_size = raw.len() as u64;
    let gzipped = compress_deterministic_gzip(&raw, cfg.level)?;
    let gzip_size = gzipped.len() as u64;

    let gzip_path = if let Some(ref gzip_dir) = cfg.gzip_dir {
        let out_file = gzip_dir.join(format!("{}.html.gz", file.slug));
        fs::write(&out_file, &gzipped).map_err(|e| BatchError::io(&out_file, e))?;
        Some(normalize_rel_path(&out_file))
    } else {
        None
    };

    let gzip_base64 = if cfg.inline_gzip {
        Some(base64::engine::general_purpose::STANDARD.encode(&gzipped))
    } else {
        None
    };

    Ok(HashGzipFileEntry {
        slug: file.slug.clone(),
        rel_path: file.rel_path.clone(),
        content_hash,
        raw_size,
        gzip_size,
        gzip_path,
        gzip_base64,
    })
}

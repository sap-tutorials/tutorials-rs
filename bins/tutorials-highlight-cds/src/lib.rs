//! Parallel pure-Rust SAP CAP CDS syntax highlighter library.

pub use tutorials_cds_highlight::{lexer, replace};

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rayon::prelude::*;

use tutorials_cds_highlight::{highlight_cds, replace_cds_blocks};

/// Aggregate counters returned by [`process_directory`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunSummary {
    pub files_scanned: usize,
    pub files_with_marker: usize,
    pub processed_files: usize,
    pub processed_blocks: usize,
    pub skipped_diff_blocks: usize,
}

impl RunSummary {
    /// `#1657` drift guard: marker appeared in HTML files, yet zero blocks were
    /// replaced and zero were intentionally preserved as Chroma diff blocks.
    #[must_use]
    pub const fn is_markup_drift(&self) -> bool {
        self.files_with_marker > 0 && self.processed_blocks == 0 && self.skipped_diff_blocks == 0
    }
}

/// Recursively collect all `.html` files under `dir`.
pub fn find_html_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_html_files(dir, &mut files)?;
    Ok(files)
}

fn collect_html_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_html_files(&path, out)?;
        } else if file_type.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext == "html")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Process all `.html` files under `dir` in parallel with `rayon`, replacing CDS
/// code blocks matching `marker` and writing back only changed files.
pub fn process_directory(dir: &Path, marker: &str) -> io::Result<RunSummary> {
    let html_files = find_html_files(dir)?;
    let files_scanned = html_files.len();

    let per_file: Vec<io::Result<FileStats>> = html_files
        .par_iter()
        .map(|path| process_file(path, marker))
        .collect();

    let mut summary = RunSummary {
        files_scanned,
        ..RunSummary::default()
    };

    for item in per_file {
        let stats = item?;
        summary.files_with_marker += usize::from(stats.had_marker);
        summary.processed_files += usize::from(stats.written);
        summary.processed_blocks += stats.processed_blocks;
        summary.skipped_diff_blocks += stats.skipped_diff_blocks;
    }

    Ok(summary)
}

#[derive(Debug, Default)]
struct FileStats {
    had_marker: bool,
    written: bool,
    processed_blocks: usize,
    skipped_diff_blocks: usize,
}

fn process_file(path: &Path, marker: &str) -> io::Result<FileStats> {
    let html = fs::read_to_string(path)?;
    if !html.contains(marker) {
        return Ok(FileStats::default());
    }

    let outcome = replace_cds_blocks(&html, highlight_cds, marker);
    if outcome.changed {
        fs::write(path, &outcome.result)?;
    }

    Ok(FileStats {
        had_marker: true,
        written: outcome.changed,
        processed_blocks: outcome.processed_blocks,
        skipped_diff_blocks: outcome.skipped_diff_blocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempTree {
        root: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "tutorials-highlight-cds-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&root).unwrap();
            Self { root }
        }

        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let full = self.root.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&full, content).unwrap();
            full
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn parallel_directory_runner_highlights_only_cds_files_and_skips_diff_blocks() {
        let tree = TempTree::new("parallel");

        let cds_html = concat!(
            "<html><body>",
            "<div class=code-block data-lang=cds>",
            "<div class=code-block-header><span>CDS</span></div>",
            "<div class=code-block-body>",
            "<div class=highlight><pre class=chroma><code>service CatalogService { entity Books : cuid { key ID : UUID; } }</code></pre></div>",
            "</div></div>",
            "</body></html>"
        );
        let diff_html = concat!(
            "<html><body>",
            "<div class=code-block data-lang=cds>",
            "<div class=code-block-body data-diff=true>",
            "<div class=highlight><pre class=chroma><code><span class=\"line diff-added\">entity Added {}</span></code></pre></div>",
            "</div></div>",
            "</body></html>"
        );
        let plain_html = "<html><body><p>No CDS blocks here</p></body></html>";

        let f1 = tree.write("tutorials/cap-intro/index.html", cds_html);
        let f2 = tree.write("tutorials/cap-diff/index.html", diff_html);
        let f3 = tree.write("tutorials/other/index.html", plain_html);
        let f4 = tree.write("tutorials/notes.txt", cds_html);

        let summary = process_directory(&tree.root, "data-lang=cds").unwrap();
        assert_eq!(summary.files_scanned, 3);
        assert_eq!(summary.files_with_marker, 2);
        assert_eq!(summary.processed_files, 1);
        assert_eq!(summary.processed_blocks, 1);
        assert_eq!(summary.skipped_diff_blocks, 1);
        assert!(!summary.is_markup_drift());

        let updated = fs::read_to_string(&f1).unwrap();
        assert!(updated.contains(r#"class="shiki shiki-themes github-light github-dark""#));
        assert!(!updated.contains("class=chroma"));
        // Verify div balance
        assert_eq!(
            updated.matches("<div").count(),
            updated.matches("</div>").count()
        );

        // Diff file & plain file & non-html file remain untouched
        assert_eq!(fs::read_to_string(&f2).unwrap(), diff_html);
        assert_eq!(fs::read_to_string(&f3).unwrap(), plain_html);
        assert_eq!(fs::read_to_string(&f4).unwrap(), cds_html);
    }

    #[test]
    fn drift_guard_triggers_when_marker_exists_but_markup_drifted() {
        let tree = TempTree::new("drift");
        tree.write(
            "tutorials/drifted/index.html",
            "<div class=code-block data-lang=cds><div class=drifted-body><pre><code>entity A {}</code></pre></div></div>",
        );

        let summary = process_directory(&tree.root, "data-lang=cds").unwrap();
        assert_eq!(summary.files_with_marker, 1);
        assert_eq!(summary.processed_blocks, 0);
        assert_eq!(summary.skipped_diff_blocks, 0);
        assert!(
            summary.is_markup_drift(),
            "#1657 drift guard must fire when marker exists with 0 processed and 0 skipped blocks"
        );
    }

    #[test]
    fn drift_guard_does_not_trigger_when_only_diff_blocks_exist() {
        let tree = TempTree::new("diff-only");
        tree.write(
            "tutorials/diff-only/index.html",
            concat!(
                "<div class=code-block data-lang=cds>",
                "<div class=code-block-body>",
                "<div class=highlight><pre class=chroma><code><span class=\"line diff-highlight\">entity A {}</span></code></pre></div>",
                "</div></div>"
            ),
        );

        let summary = process_directory(&tree.root, "data-lang=cds").unwrap();
        assert_eq!(summary.files_with_marker, 1);
        assert_eq!(summary.processed_blocks, 0);
        assert_eq!(summary.skipped_diff_blocks, 1);
        assert!(!summary.is_markup_drift());
    }
}

//! # DiffGuard Core
//!
//! Zero-dependency Rust engine for auditing AI-generated unified `git diff` patches and source files.
//! Catches hardcoded secrets, hallucinated dependencies, lazy AI placeholders, dangerous code patterns,
//! destructive file wipes, and leftover debug statements.

pub mod detectors;
pub mod diff;
pub mod entropy;
pub mod json;
pub mod manifests;
pub mod mcp;
pub mod report;
pub mod rules;

use detectors::run_all_detectors;
use diff::{parse_unified_diff, synthesize_new_file_diff, FileDiff};
pub use manifests::ManifestContext;
pub use report::{
    format_json, format_markdown, format_report, format_sarif, format_terminal, OutputFormat,
};
pub use rules::{rules_catalog, AuditReport, AuditStats, Finding, RuleId, RuleSpec, Severity, Verdict};

/// Audits a unified `git diff` string against the 6 DiffGuard detectors and optional project manifests.
pub fn scan_diff(diff_text: &str, manifests: &ManifestContext) -> AuditReport {
    let files = parse_unified_diff(diff_text);
    audit_parsed_files(&files, manifests)
}

/// Audits a single newly generated or modified source file as a synthetic added-file diff.
pub fn check_code(file_path: &str, content: &str, manifests: &ManifestContext) -> AuditReport {
    let synthetic = synthesize_new_file_diff(file_path, content);
    audit_parsed_files(&[synthetic], manifests)
}

/// Computes an [`AuditReport`] from pre-parsed [`FileDiff`] entries.
pub fn audit_parsed_files(files: &[FileDiff], manifests: &ManifestContext) -> AuditReport {
    let files_changed = files.len();
    let mut hunks = 0usize;
    let mut lines_added = 0usize;
    let mut lines_removed = 0usize;

    for f in files {
        hunks += f.hunks.len();
        lines_added += f.added_lines_count;
        lines_removed += f.removed_lines_count;
    }

    let findings = run_all_detectors(files, manifests);
    AuditReport::from_findings(files_changed, hunks, lines_added, lines_removed, findings)
}

//! Rule specifications, findings, Trust Score calculation, and Gate Verdicts.

use std::fmt;

/// The 6 deterministic AI-coding safety & hallucination rule identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleId {
    SecretLeak,
    PhantomDependency,
    LazyPlaceholder,
    DangerousPattern,
    DestructiveWipe,
    DebugLeftover,
}

impl RuleId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretLeak => "SECRET_LEAK",
            Self::PhantomDependency => "PHANTOM_DEPENDENCY",
            Self::LazyPlaceholder => "LAZY_PLACEHOLDER",
            Self::DangerousPattern => "DANGEROUS_PATTERN",
            Self::DestructiveWipe => "DESTRUCTIVE_WIPE",
            Self::DebugLeftover => "DEBUG_LEFTOVER",
        }
    }

    pub fn sarif_name(self) -> &'static str {
        match self {
            Self::SecretLeak => "HardcodedSecretLeak",
            Self::PhantomDependency => "HallucinatedPhantomDependency",
            Self::LazyPlaceholder => "LazyPlaceholderStub",
            Self::DangerousPattern => "DangerousCodePattern",
            Self::DestructiveWipe => "DestructiveFileTruncation",
            Self::DebugLeftover => "StrayDebugLeftover",
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }

    pub fn sarif_security_score(self) -> &'static str {
        match self {
            Self::Critical => "9.5",
            Self::High => "7.8",
            Self::Medium => "5.0",
            Self::Low => "2.5",
        }
    }

    /// Trust Score penalty points subtracted per finding.
    pub fn score_penalty(self) -> u32 {
        match self {
            Self::Critical => 45,
            Self::High => 30,
            Self::Medium => 15,
            Self::Low => 5,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Overall gate verdict computed from findings and Trust Score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Warn,
    Block,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Block => "BLOCK",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata describing an active DiffGuard detection rule.
#[derive(Debug, Clone)]
pub struct RuleSpec {
    pub id: RuleId,
    pub default_severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
    pub tags: &'static [&'static str],
}

/// A single actionable finding pinpointed to `file:line`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: RuleId,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
    pub snippet: String,
    pub remediation: String,
}

/// Summary statistics for an audited diff.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditStats {
    pub files_changed: usize,
    pub hunks: usize,
    pub lines_added: usize,
    pub lines_removed: usize,
    pub findings_total: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

/// Complete result of a DiffGuard audit run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub verdict: Verdict,
    pub trust_score: u8,
    pub stats: AuditStats,
    pub findings: Vec<Finding>,
}

impl AuditReport {
    /// Builds an [`AuditReport`] from diff stats and raw findings, computing the exact
    /// Trust Score (`0..=100`) and Gate Verdict (`PASS` | `WARN` | `BLOCK`).
    pub fn from_findings(
        files_changed: usize,
        hunks: usize,
        lines_added: usize,
        lines_removed: usize,
        mut findings: Vec<Finding>,
    ) -> Self {
        // Sort deterministically: highest severity first, then file path, then line number
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.rule_id.as_str().cmp(b.rule_id.as_str()))
        });

        let mut critical = 0usize;
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut low = 0usize;
        let mut total_penalty: u32 = 0;

        for f in &findings {
            total_penalty = total_penalty.saturating_add(f.severity.score_penalty());
            match f.severity {
                Severity::Critical => critical += 1,
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
            }
        }

        let capped_penalty = total_penalty.min(100) as u8;
        let trust_score = 100u8.saturating_sub(capped_penalty);

        let verdict = if critical > 0 || high > 0 || trust_score < 60 {
            Verdict::Block
        } else if !findings.is_empty() {
            Verdict::Warn
        } else {
            Verdict::Pass
        };

        let stats = AuditStats {
            files_changed,
            hunks,
            lines_added,
            lines_removed,
            findings_total: findings.len(),
            critical,
            high,
            medium,
            low,
        };

        Self {
            verdict,
            trust_score,
            stats,
            findings,
        }
    }
}

/// Returns the canonical catalog of all 6 DiffGuard rules.
pub fn rules_catalog() -> Vec<RuleSpec> {
    vec![
        RuleSpec {
            id: RuleId::SecretLeak,
            default_severity: Severity::Critical,
            title: "Hardcoded Secret or High-Entropy Credential",
            description: "Detects hardcoded API keys (sk-, ghp_, AIza, AKIA, xoxb-), PEM private keys, and high-Shannon-entropy secret assignments on added lines.",
            remediation: "Remove the hardcoded secret immediately, load credentials from environment variables or a secret manager, and rotate the exposed key.",
            tags: &["security", "secrets", "credentials", "ai-gate"],
        },
        RuleSpec {
            id: RuleId::PhantomDependency,
            default_severity: Severity::High,
            title: "Hallucinated or Unlisted Dependency Import",
            description: "Cross-checks added JS/TS import/require, Rust use/extern crate, and Python import/from statements against project manifests (package.json, Cargo.toml, pyproject.toml, requirements.txt) and standard library allowlists.",
            remediation: "Verify the package exists, add it explicitly to your project manifest, or replace the hallucinated import with an installed dependency or stdlib API.",
            tags: &["hallucination", "dependencies", "supply-chain", "ai-gate"],
        },
        RuleSpec {
            id: RuleId::LazyPlaceholder,
            default_severity: Severity::Medium,
            title: "AI Lazy Placeholder or Elided Code Stub",
            description: "Catches unfinished AI stubs and elided code comments such as todo!(), unimplemented!(), '// ... rest of code', '# TODO: implement', 'pass # placeholder', and 'throw new Error(\"not implemented\")'.",
            remediation: "Replace placeholder comments and runtime panic stubs with the complete, working implementation before committing.",
            tags: &["completeness", "ai-laziness", "quality", "ai-gate"],
        },
        RuleSpec {
            id: RuleId::DangerousPattern,
            default_severity: Severity::High,
            title: "Dangerous Security or Memory-Safety Pattern",
            description: "Detects eval(), SQL string-concatenation injection patterns, catastrophic 'rm -rf /', disabled TLS/SSL verification (rejectUnauthorized: false, verify=False), and unsafe Rust raw pointer operations without '// SAFETY:' justification.",
            remediation: "Eliminate dynamic code evaluation, use parameterized SQL queries, keep TLS verification enabled, and document invariants with '// SAFETY:' above unsafe pointer operations.",
            tags: &["security", "injection", "tls", "unsafe-rust", "ai-gate"],
        },
        RuleSpec {
            id: RuleId::DestructiveWipe,
            default_severity: Severity::High,
            title: "Accidental File Truncation or Destructive Wipe",
            description: "Flags hunks or files where >70% of lines (>30 lines) were deleted without matching additions, catching accidental AI file overwrites and truncations.",
            remediation: "Inspect the deleted lines carefully to confirm the removal is intentional rather than an accidental partial-file overwrite by an AI agent.",
            tags: &["data-loss", "truncation", "ai-safety", "ai-gate"],
        },
        RuleSpec {
            id: RuleId::DebugLeftover,
            default_severity: Severity::Low,
            title: "Stray Debug Statement or Breakpoint",
            description: "Flags leftover debugging artifacts on added lines including dbg!(), console.log(\"DEBUG...\"), debugger;, breakpoint(), and pdb.set_trace().",
            remediation: "Remove temporary debug print statements and interactive debugger breakpoints, or replace them with structured application logging.",
            tags: &["hygiene", "debugging", "quality", "ai-gate"],
        },
    ]
}

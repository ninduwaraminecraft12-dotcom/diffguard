//! Output formatters for DiffGuard audit reports: JSON, OASIS SARIF v2.1.0, Markdown, and ANSI CLI.

use crate::json::JsonValue;
use crate::rules::{rules_catalog, AuditReport, RuleId, Severity, Verdict};

/// Output format selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    JsonPretty,
    Sarif,
    Markdown,
    Terminal,
}

impl OutputFormat {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "json" => Some(Self::JsonPretty),
            "json-compact" => Some(Self::Json),
            "sarif" => Some(Self::Sarif),
            "markdown" | "md" => Some(Self::Markdown),
            "terminal" | "text" | "cli" => Some(Self::Terminal),
            _ => None,
        }
    }
}

/// Converts an [`AuditReport`] into a structured [`JsonValue`].
pub fn report_to_json_value(report: &AuditReport) -> JsonValue {
    let findings_json: Vec<JsonValue> = report
        .findings
        .iter()
        .map(|f| {
            JsonValue::object(vec![
                ("rule_id", JsonValue::String(f.rule_id.as_str().to_string())),
                ("severity", JsonValue::String(f.severity.as_str().to_string())),
                ("file", JsonValue::String(f.file.clone())),
                ("line", JsonValue::Number(f.line as f64)),
                ("column", JsonValue::Number(f.column as f64)),
                ("message", JsonValue::String(f.message.clone())),
                ("snippet", JsonValue::String(f.snippet.clone())),
                ("remediation", JsonValue::String(f.remediation.clone())),
            ])
        })
        .collect();

    JsonValue::object(vec![
        (
            "verdict",
            JsonValue::String(report.verdict.as_str().to_string()),
        ),
        ("trust_score", JsonValue::Number(report.trust_score as f64)),
        (
            "stats",
            JsonValue::object(vec![
                (
                    "files_changed",
                    JsonValue::Number(report.stats.files_changed as f64),
                ),
                ("hunks", JsonValue::Number(report.stats.hunks as f64)),
                (
                    "lines_added",
                    JsonValue::Number(report.stats.lines_added as f64),
                ),
                (
                    "lines_removed",
                    JsonValue::Number(report.stats.lines_removed as f64),
                ),
                (
                    "findings_total",
                    JsonValue::Number(report.stats.findings_total as f64),
                ),
                ("critical", JsonValue::Number(report.stats.critical as f64)),
                ("high", JsonValue::Number(report.stats.high as f64)),
                ("medium", JsonValue::Number(report.stats.medium as f64)),
                ("low", JsonValue::Number(report.stats.low as f64)),
            ]),
        ),
        ("findings", JsonValue::Array(findings_json)),
    ])
}

/// Serializes an [`AuditReport`] to JSON.
pub fn format_json(report: &AuditReport, pretty: bool) -> String {
    let val = report_to_json_value(report);
    if pretty {
        val.to_json_pretty()
    } else {
        val.to_json_string()
    }
}

/// Converts the DiffGuard rules catalog into a [`JsonValue`].
pub fn rules_catalog_to_json_value(filter_rule_id: Option<&str>) -> JsonValue {
    let catalog = rules_catalog();
    let rules_arr: Vec<JsonValue> = catalog
        .into_iter()
        .filter(|r| {
            filter_rule_id
                .map(|flt| flt.is_empty() || r.id.as_str().eq_ignore_ascii_case(flt.trim()))
                .unwrap_or(true)
        })
        .map(|r| {
            JsonValue::object(vec![
                ("id", JsonValue::String(r.id.as_str().to_string())),
                (
                    "default_severity",
                    JsonValue::String(r.default_severity.as_str().to_string()),
                ),
                (
                    "score_penalty",
                    JsonValue::Number(r.default_severity.score_penalty() as f64),
                ),
                ("title", JsonValue::String(r.title.to_string())),
                ("description", JsonValue::String(r.description.to_string())),
                ("remediation", JsonValue::String(r.remediation.to_string())),
                (
                    "tags",
                    JsonValue::Array(
                        r.tags
                            .iter()
                            .map(|t| JsonValue::String((*t).to_string()))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    JsonValue::object(vec![
        ("tool", JsonValue::String("DiffGuard".to_string())),
        (
            "version",
            JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
        ),
        ("rules", JsonValue::Array(rules_arr)),
    ])
}

/// Converts an [`AuditReport`] to an OASIS SARIF v2.1.0 [`JsonValue`] ready for GitHub Code Scanning.
pub fn report_to_sarif_value(report: &AuditReport) -> JsonValue {
    let catalog = rules_catalog();

    let rule_index_of = |id: RuleId| -> usize {
        catalog.iter().position(|r| r.id == id).unwrap_or(0)
    };

    let sarif_rules: Vec<JsonValue> = catalog
        .iter()
        .map(|r| {
            JsonValue::object(vec![
                ("id", JsonValue::String(r.id.as_str().to_string())),
                ("name", JsonValue::String(r.id.sarif_name().to_string())),
                (
                    "shortDescription",
                    JsonValue::object(vec![("text", JsonValue::String(r.title.to_string()))]),
                ),
                (
                    "fullDescription",
                    JsonValue::object(vec![(
                        "text",
                        JsonValue::String(r.description.to_string()),
                    )]),
                ),
                (
                    "help",
                    JsonValue::object(vec![
                        ("text", JsonValue::String(r.remediation.to_string())),
                        (
                            "markdown",
                            JsonValue::String(format!(
                                "**Remediation:** {}",
                                r.remediation
                            )),
                        ),
                    ]),
                ),
                (
                    "defaultConfiguration",
                    JsonValue::object(vec![(
                        "level",
                        JsonValue::String(r.default_severity.sarif_level().to_string()),
                    )]),
                ),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "tags",
                            JsonValue::Array(
                                r.tags
                                    .iter()
                                    .map(|t| JsonValue::String((*t).to_string()))
                                    .collect(),
                            ),
                        ),
                        (
                            "security-severity",
                            JsonValue::String(
                                r.default_severity.sarif_security_score().to_string(),
                            ),
                        ),
                    ]),
                ),
            ])
        })
        .collect();

    let sarif_results: Vec<JsonValue> = report
        .findings
        .iter()
        .map(|f| {
            let idx = rule_index_of(f.rule_id);
            JsonValue::object(vec![
                ("ruleId", JsonValue::String(f.rule_id.as_str().to_string())),
                ("ruleIndex", JsonValue::Number(idx as f64)),
                (
                    "level",
                    JsonValue::String(f.severity.sarif_level().to_string()),
                ),
                (
                    "message",
                    JsonValue::object(vec![("text", JsonValue::String(f.message.clone()))]),
                ),
                (
                    "locations",
                    JsonValue::Array(vec![JsonValue::object(vec![(
                        "physicalLocation",
                        JsonValue::object(vec![
                            (
                                "artifactLocation",
                                JsonValue::object(vec![
                                    ("uri", JsonValue::String(f.file.replace('\\', "/"))),
                                    (
                                        "uriBaseId",
                                        JsonValue::String("%SRCROOT%".to_string()),
                                    ),
                                ]),
                            ),
                            (
                                "region",
                                JsonValue::object(vec![
                                    ("startLine", JsonValue::Number(f.line.max(1) as f64)),
                                    ("startColumn", JsonValue::Number(f.column.max(1) as f64)),
                                    (
                                        "snippet",
                                        JsonValue::object(vec![(
                                            "text",
                                            JsonValue::String(f.snippet.clone()),
                                        )]),
                                    ),
                                ]),
                            ),
                        ]),
                    )])]),
                ),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "severity",
                            JsonValue::String(f.severity.as_str().to_string()),
                        ),
                        ("remediation", JsonValue::String(f.remediation.clone())),
                    ]),
                ),
            ])
        })
        .collect();

    JsonValue::object(vec![
        (
            "$schema",
            JsonValue::String("https://json.schemastore.org/sarif-2.1.0.json".to_string()),
        ),
        ("version", JsonValue::String("2.1.0".to_string())),
        (
            "runs",
            JsonValue::Array(vec![JsonValue::object(vec![
                (
                    "tool",
                    JsonValue::object(vec![(
                        "driver",
                        JsonValue::object(vec![
                            ("name", JsonValue::String("DiffGuard".to_string())),
                            (
                                "version",
                                JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
                            ),
                            (
                                "informationUri",
                                JsonValue::String(
                                    "https://github.com/diffguard/diffguard".to_string(),
                                ),
                            ),
                            ("rules", JsonValue::Array(sarif_rules)),
                        ]),
                    )]),
                ),
                ("results", JsonValue::Array(sarif_results)),
                (
                    "properties",
                    JsonValue::object(vec![
                        (
                            "verdict",
                            JsonValue::String(report.verdict.as_str().to_string()),
                        ),
                        (
                            "trustScore",
                            JsonValue::Number(report.trust_score as f64),
                        ),
                    ]),
                ),
            ])]),
        ),
    ])
}

/// Serializes an [`AuditReport`] to OASIS SARIF v2.1.0 JSON.
pub fn format_sarif(report: &AuditReport, pretty: bool) -> String {
    let val = report_to_sarif_value(report);
    if pretty {
        val.to_json_pretty()
    } else {
        val.to_json_string()
    }
}

/// Formats an [`AuditReport`] as clean GitHub-flavored Markdown for PR reviews and AI agents.
pub fn format_markdown(report: &AuditReport) -> String {
    let badge = match report.verdict {
        Verdict::Pass => "PASS",
        Verdict::Warn => "WARN",
        Verdict::Block => "BLOCK",
    };

    let mut out = String::new();
    out.push_str(&format!(
        "## DiffGuard Audit Report — `{badge}` (Trust Score: **{}/100**)\n\n",
        report.trust_score
    ));
    out.push_str(&format!(
        "- **Files Changed:** {} (`+{}` / `-{}` across {} hunks)\n",
        report.stats.files_changed,
        report.stats.lines_added,
        report.stats.lines_removed,
        report.stats.hunks
    ));
    out.push_str(&format!(
        "- **Findings:** {} total ({} critical, {} high, {} medium, {} low)\n\n",
        report.stats.findings_total,
        report.stats.critical,
        report.stats.high,
        report.stats.medium,
        report.stats.low
    ));

    if report.findings.is_empty() {
        out.push_str("No secrets, hallucinated dependencies, lazy stubs, or dangerous patterns detected.\n");
        return out;
    }

    out.push_str("| Severity | Rule | Location | Message |\n");
    out.push_str("| :--- | :--- | :--- | :--- |\n");
    for f in &report.findings {
        let escaped_msg = f.message.replace('|', "\\|");
        out.push_str(&format!(
            "| **{}** | `{}` | `{}:{}` | {} |\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id.as_str(),
            f.file,
            f.line,
            escaped_msg
        ));
    }

    out.push_str("\n### Remediation Details\n\n");
    for (idx, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "{}. **`{}`** at `{}:{}:{}`\n   - **Snippet:** `{}`\n   - **Fix:** {}\n",
            idx + 1,
            f.rule_id.as_str(),
            f.file,
            f.line,
            f.column,
            f.snippet.replace('`', "'"),
            f.remediation
        ));
    }

    out
}

/// Formats an [`AuditReport`] for terminal output (with optional ANSI color codes).
pub fn format_terminal(report: &AuditReport, color: bool) -> String {
    let (c_reset, c_bold, c_green, c_yellow, c_red, c_cyan, c_dim) = if color {
        (
            "\x1b[0m", "\x1b[1m", "\x1b[32m", "\x1b[33m", "\x1b[31m", "\x1b[36m", "\x1b[2m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let verdict_color = match report.verdict {
        Verdict::Pass => c_green,
        Verdict::Warn => c_yellow,
        Verdict::Block => c_red,
    };

    let mut out = String::new();
    out.push_str(&format!(
        "{c_bold}DiffGuard Gate:{c_reset} {verdict_color}{c_bold}[{}]{c_reset}  Trust Score: {verdict_color}{c_bold}{}/100{c_reset}\n",
        report.verdict.as_str(),
        report.trust_score
    ));
    out.push_str(&format!(
        "{c_dim}Scanned {} file(s), {} hunk(s) (+{} / -{}){c_reset}\n",
        report.stats.files_changed,
        report.stats.hunks,
        report.stats.lines_added,
        report.stats.lines_removed
    ));

    if report.findings.is_empty() {
        out.push_str(&format!(
            "\n{c_green}Clean diff — 0 findings across all 6 AI safety & hallucination detectors.{c_reset}\n"
        ));
        return out;
    }

    out.push('\n');
    for f in &report.findings {
        let sev_color = match f.severity {
            Severity::Critical | Severity::High => c_red,
            Severity::Medium => c_yellow,
            Severity::Low => c_cyan,
        };
        out.push_str(&format!(
            "{sev_color}{c_bold}[{}]{c_reset} {c_bold}{}{c_reset} at {c_cyan}{}:{}:{}{c_reset}\n",
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id.as_str(),
            f.file,
            f.line,
            f.column
        ));
        out.push_str(&format!("  {}\n", f.message));
        out.push_str(&format!("  {c_dim}| {}{c_reset}\n", f.snippet));
        out.push_str(&format!("  {c_green}fix:{c_reset} {}\n\n", f.remediation));
    }

    out
}

/// Renders an [`AuditReport`] using the chosen [`OutputFormat`].
pub fn format_report(report: &AuditReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Json => format_json(report, false),
        OutputFormat::JsonPretty => format_json(report, true),
        OutputFormat::Sarif => format_sarif(report, true),
        OutputFormat::Markdown => format_markdown(report),
        OutputFormat::Terminal => format_terminal(report, false),
    }
}

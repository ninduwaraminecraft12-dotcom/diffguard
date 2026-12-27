//! Deterministic detectors for all 6 DiffGuard AI-code safety & hallucination rules.

use std::collections::HashSet;

use crate::diff::{DiffHunk, FileDiff, LineKind};
use crate::entropy::{
    char_class_diversity, is_placeholder_or_non_secret, redact_line_token, shannon_entropy,
};
use crate::manifests::{
    extract_npm_package_name, is_python_stdlib, is_rust_builtin_root, normalize_python_pkg,
    ManifestContext,
};
use crate::rules::{Finding, RuleId, Severity};

const REMEDIATION_SECRET: &str = "Remove the hardcoded credential, read it from environment variables or a secret vault, and rotate the exposed secret.";
const REMEDIATION_PHANTOM: &str = "Verify this package exists, declare it in your project manifest (package.json / Cargo.toml / pyproject.toml), or use an installed dependency.";
const REMEDIATION_LAZY: &str = "Replace AI placeholder comments and unimplemented runtime stubs with complete production logic before merging.";
const REMEDIATION_DANGEROUS: &str = "Avoid dynamic eval(), parameterize SQL queries, keep TLS certificate validation enabled, and document unsafe blocks with '// SAFETY:'.";
const REMEDIATION_WIPE: &str = "Review deleted lines carefully to ensure an AI agent did not accidentally truncate or overwrite the existing file.";
const REMEDIATION_DEBUG: &str = "Remove temporary debugging statements or interactive debugger breakpoints before committing.";

/// Runs all 6 DiffGuard detectors across parsed [`FileDiff`] entries.
pub fn run_all_detectors(files: &[FileDiff], manifests: &ManifestContext) -> Vec<Finding> {
    let mut active_manifests = manifests.clone();
    active_manifests.absorb_diff_manifest_additions(files);

    let local_rust_mods = collect_rust_mod_declarations(files);
    let local_python_modules = collect_local_python_modules(files);

    let mut findings = Vec::new();

    for file in files {
        if file.is_binary || file.is_deleted_file {
            continue;
        }

        let path = &file.display_path;
        let is_doc = is_documentation_file(path);
        let is_lock = is_lockfile(path);

        // Rule 5: DESTRUCTIVE_WIPE (file/hunk truncation heuristic)
        detect_destructive_wipe(file, &mut findings);

        for hunk in &file.hunks {
            for (line_idx, diff_line) in hunk.lines.iter().enumerate() {
                if diff_line.kind != LineKind::Added {
                    continue;
                }
                let lineno = diff_line.new_lineno.unwrap_or(1);
                let text = &diff_line.content;

                // Rule 1: SECRET_LEAK
                if !is_lock {
                    if let Some(finding) = detect_secret_leak(path, lineno, text) {
                        findings.push(finding);
                    }
                }

                // Rule 2: PHANTOM_DEPENDENCY
                detect_phantom_dependency(
                    path,
                    lineno,
                    text,
                    &active_manifests,
                    &local_rust_mods,
                    &local_python_modules,
                    &mut findings,
                );

                if !is_doc && !is_lock {
                    // Rule 3: LAZY_PLACEHOLDER
                    if let Some(finding) = detect_lazy_placeholder(path, lineno, text) {
                        findings.push(finding);
                    }

                    // Rule 4: DANGEROUS_PATTERN
                    if let Some(finding) =
                        detect_dangerous_pattern(path, lineno, text, hunk, line_idx)
                    {
                        findings.push(finding);
                    }

                    // Rule 6: DEBUG_LEFTOVER
                    if let Some(finding) = detect_debug_leftover(path, lineno, text) {
                        findings.push(finding);
                    }
                }
            }
        }
    }

    findings
}

// ============================================================================
// 1. SECRET_LEAK
// ============================================================================

fn detect_secret_leak(file: &str, line: usize, content: &str) -> Option<Finding> {
    // 1a. PEM private key headers
    const PEM_HEADERS: &[&str] = &[
        "-----BEGIN RSA PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN DSA PRIVATE KEY-----",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    ];
    for pem in PEM_HEADERS {
        if let Some(col_idx) = content.find(pem) {
            return Some(Finding {
                rule_id: RuleId::SecretLeak,
                severity: Severity::Critical,
                file: file.to_string(),
                line,
                column: col_idx + 1,
                message: format!("Private key header '{pem}' detected in added line."),
                snippet: "-----BEGIN [REDACTED] PRIVATE KEY-----".to_string(),
                remediation: REMEDIATION_SECRET.to_string(),
            });
        }
    }

    // 1b. Known provider token prefixes
    const KNOWN_PREFIXES: &[(&str, usize, &str)] = &[
        ("sk-ant-", 24, "Anthropic API key"),
        ("sk-proj-", 24, "OpenAI Project API key"),
        ("sk_live_", 24, "Stripe Live Secret key"),
        ("rk_live_", 24, "Stripe Live Restricted key"),
        ("sk-", 24, "Secret API key (sk-)"),
        ("ghp_", 30, "GitHub Personal Access Token"),
        ("gho_", 30, "GitHub OAuth Access Token"),
        ("ghu_", 30, "GitHub User-to-Server Token"),
        ("ghs_", 30, "GitHub Server-to-Server Token"),
        ("ghr_", 30, "GitHub Refresh Token"),
        ("github_pat_", 30, "GitHub Fine-Grained Personal Access Token"),
        ("AIza", 35, "Google Cloud / Gemini API key"),
        ("AKIA", 20, "AWS IAM Access Key ID"),
        ("ASIA", 20, "AWS STS Temporary Access Key ID"),
        ("xoxb-", 24, "Slack Bot Token"),
        ("xoxp-", 24, "Slack User Token"),
        ("xoxa-", 24, "Slack App Token"),
        ("hf_", 30, "Hugging Face Access Token"),
        ("npm_", 30, "npm Automation/Publish Token"),
        ("SG.", 35, "SendGrid API key"),
    ];

    for &(prefix, min_len, label) in KNOWN_PREFIXES {
        let mut search_from = 0;
        while let Some(rel_idx) = content[search_from..].find(prefix) {
            let abs_idx = search_from + rel_idx;
            // Ensure prefix starts at a token boundary
            let prev_ok = abs_idx == 0
                || !content.as_bytes()[abs_idx - 1].is_ascii_alphanumeric();
            if prev_ok {
                let token = take_token_chars(&content[abs_idx..]);
                if token.len() >= min_len
                    && !is_placeholder_or_non_secret(token)
                    && token != "AKIAIOSFODNN7EXAMPLE"
                {
                    return Some(Finding {
                        rule_id: RuleId::SecretLeak,
                        severity: Severity::Critical,
                        file: file.to_string(),
                        line,
                        column: abs_idx + 1,
                        message: format!("Hardcoded {label} detected on added line."),
                        snippet: redact_line_token(content, token),
                        remediation: REMEDIATION_SECRET.to_string(),
                    });
                }
            }
            search_from = abs_idx + prefix.len();
        }
    }

    // 1c. High-Shannon-entropy secret assignment (`API_KEY = "..."`, `clientSecret: '...'`)
    let lower = content.to_ascii_lowercase();
    const SECRET_KEYWORDS: &[&str] = &[
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "access_token",
        "auth_token",
        "client_secret",
        "private_key",
        "password",
        "passwd",
        "jwt_secret",
        "webhook_secret",
        "signing_key",
        "encryption_key",
        "bearer",
    ];
    let has_secret_keyword = SECRET_KEYWORDS.iter().any(|kw| lower.contains(kw));
    if has_secret_keyword && (content.contains('=') || content.contains(':')) {
        for (col_idx, literal) in extract_string_literals_with_offset(content) {
            if literal.len() >= 20 && !is_placeholder_or_non_secret(&literal) {
                let entropy = shannon_entropy(&literal);
                let classes = char_class_diversity(&literal);
                let is_high_entropy =
                    (entropy >= 3.85 && classes >= 3) || (literal.len() >= 32 && entropy >= 3.60);
                if is_high_entropy {
                    return Some(Finding {
                        rule_id: RuleId::SecretLeak,
                        severity: Severity::Critical,
                        file: file.to_string(),
                        line,
                        column: col_idx + 1,
                        message: format!(
                            "High-entropy hardcoded secret literal ({:.2} bits/byte) assigned to credential identifier.",
                            entropy
                        ),
                        snippet: redact_line_token(content, &literal),
                        remediation: REMEDIATION_SECRET.to_string(),
                    });
                }
            }
        }
    }

    None
}

fn take_token_chars(s: &str) -> &str {
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .unwrap_or(s.len());
    &s[..end]
}

fn extract_string_literals_with_offset(line: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    out.push((start, line[start..i].to_string()));
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

// ============================================================================
// 2. PHANTOM_DEPENDENCY
// ============================================================================

fn detect_phantom_dependency(
    file: &str,
    line: usize,
    content: &str,
    manifests: &ManifestContext,
    local_rust_mods: &HashSet<String>,
    local_python_modules: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let trimmed = content.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
        || trimmed.starts_with("/*")
    {
        return;
    }

    if is_js_ts_file(file) && manifests.has_npm_manifest {
        for (col, spec) in extract_js_import_specifiers(content) {
            if let Some(pkg) = extract_npm_package_name(&spec) {
                if !manifests.npm_packages.contains(&pkg) {
                    findings.push(Finding {
                        rule_id: RuleId::PhantomDependency,
                        severity: Severity::High,
                        file: file.to_string(),
                        line,
                        column: col + 1,
                        message: format!(
                            "Imported npm package '{pkg}' is not declared in package.json (possible AI hallucination)."
                        ),
                        snippet: trimmed.to_string(),
                        remediation: REMEDIATION_PHANTOM.to_string(),
                    });
                }
            }
        }
    } else if is_rust_file(file) && manifests.has_cargo_manifest {
        if let Some((col, root_crate)) = extract_rust_crate_import(content) {
            if !is_rust_builtin_root(&root_crate)
                && !local_rust_mods.contains(&root_crate)
                && !manifests.cargo_crates.contains(&root_crate)
            {
                findings.push(Finding {
                    rule_id: RuleId::PhantomDependency,
                    severity: Severity::High,
                    file: file.to_string(),
                    line,
                    column: col + 1,
                    message: format!(
                        "Rust crate '{root_crate}' is not declared in Cargo.toml (possible AI hallucination)."
                    ),
                    snippet: trimmed.to_string(),
                    remediation: REMEDIATION_PHANTOM.to_string(),
                });
            }
        }
    } else if is_python_file(file) && manifests.has_python_manifest {
        for (col, py_mod) in extract_python_root_imports(content) {
            let norm = normalize_python_pkg(&py_mod);
            if !is_python_stdlib(&py_mod)
                && !is_python_stdlib(&norm)
                && !local_python_modules.contains(&py_mod)
                && !manifests.python_packages.contains(&norm)
            {
                findings.push(Finding {
                    rule_id: RuleId::PhantomDependency,
                    severity: Severity::High,
                    file: file.to_string(),
                    line,
                    column: col + 1,
                    message: format!(
                        "Python package '{py_mod}' is not declared in pyproject.toml / requirements.txt (possible AI hallucination)."
                    ),
                    snippet: trimmed.to_string(),
                    remediation: REMEDIATION_PHANTOM.to_string(),
                });
            }
        }
    }
}

fn extract_js_import_specifiers(line: &str) -> Vec<(usize, String)> {
    let mut specs = Vec::new();
    let trimmed = line.trim_start();
    let lead_ws = line.len() - trimmed.len();

    // 1. `import ... from 'pkg'` or `export ... from 'pkg'`
    if trimmed.starts_with("import ")
        || trimmed.starts_with("import{")
        || trimmed.starts_with("import\"")
        || trimmed.starts_with("import'")
        || trimmed.starts_with("export ")
    {
        if let Some(from_pos) = find_keyword_outside_quotes(trimmed, "from") {
            let after_from = &trimmed[from_pos + 4..];
            if let Some((q_off, val)) = first_quoted_literal(after_from) {
                specs.push((lead_ws + from_pos + 4 + q_off, val));
                return specs;
            }
        } else if let Some(stripped) = trimmed.strip_prefix("import") {
            // Side-effect import: `import 'pkg';`
            let after_import = stripped.trim_start();
            if after_import.starts_with('"') || after_import.starts_with('\'') {
                let offset_in_trimmed = trimmed.len() - after_import.len();
                if let Some((q_off, val)) = first_quoted_literal(after_import) {
                    specs.push((lead_ws + offset_in_trimmed + q_off, val));
                    return specs;
                }
            }
        }
    }

    // 2. `require('pkg')` or dynamic `import('pkg')`
    for call_kw in ["require(", "import("] {
        let mut start = 0;
        while let Some(rel) = line[start..].find(call_kw) {
            let abs = start + rel;
            let prev_ok = abs == 0
                || !(line.as_bytes()[abs - 1].is_ascii_alphanumeric()
                    || line.as_bytes()[abs - 1] == b'_'
                    || line.as_bytes()[abs - 1] == b'.');
            if prev_ok {
                let inside = &line[abs + call_kw.len()..];
                let inside_trimmed = inside.trim_start();
                if inside_trimmed.starts_with('"') || inside_trimmed.starts_with('\'') {
                    let ws_delta = inside.len() - inside_trimmed.len();
                    if let Some((q_off, val)) = first_quoted_literal(inside_trimmed) {
                        specs.push((abs + call_kw.len() + ws_delta + q_off, val));
                    }
                }
            }
            start = abs + call_kw.len();
        }
    }

    specs
}

fn find_keyword_outside_quotes(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kw_bytes = kw.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0;
    while i + kw_bytes.len() <= bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if &bytes[i..i + kw_bytes.len()] == kw_bytes {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            let next_ok = i + kw_bytes.len() == bytes.len()
                || !is_ident_byte(bytes[i + kw_bytes.len()]);
            if prev_ok && next_ok {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn first_quoted_literal(s: &str) -> Option<(usize, String)> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' || b == b'\'' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == b {
                    return Some((start, s[start..j].to_string()));
                }
                j += 1;
            }
            return None;
        }
    }
    None
}

fn extract_rust_crate_import(line: &str) -> Option<(usize, String)> {
    let trimmed = line.trim_start();
    let lead_ws = line.len() - trimmed.len();

    let rest = if let Some(r) = trimmed.strip_prefix("pub use ") {
        (lead_ws + "pub use ".len(), r)
    } else if let Some(r) = trimmed.strip_prefix("pub(crate) use ") {
        (lead_ws + "pub(crate) use ".len(), r)
    } else if let Some(r) = trimmed.strip_prefix("use ") {
        (lead_ws + "use ".len(), r)
    } else {
        let r = trimmed.strip_prefix("extern crate ")?;
        let clean = r.trim_start();
        let ident: String = clean
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() {
            return Some((lead_ws + "extern crate ".len(), ident));
        }
        return None;
    };

    let (base_col, path_expr) = rest;
    let clean = path_expr.trim_start().trim_start_matches("::");
    // Require `::` so single-ident `use Foo;` (e.g. enum variant bring-in-scope) is not treated as a crate
    let (root, _) = clean.split_once("::")?;
    let root_trimmed = root.trim();
    if root_trimmed.is_empty()
        || !root_trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    // Crate names in Rust use lowercase snake_case; PascalCase (`use MyEnum::Variant;`) is an in-scope type!
    if root_trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase())
    {
        return None;
    }
    Some((base_col, root_trimmed.to_string()))
}

fn extract_python_root_imports(line: &str) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    let trimmed = line.trim_start();
    let lead_ws = line.len() - trimmed.len();

    if let Some(rest) = trimmed.strip_prefix("from ") {
        let mod_part = rest.trim_start();
        // Relative imports start with `.` (`from .utils import foo`)
        if mod_part.starts_with('.') {
            return results;
        }
        if let Some((pkg_spec, _)) = mod_part.split_once(" import ") {
            let root = pkg_spec.trim().split('.').next().unwrap_or("");
            if is_valid_py_ident(root) {
                results.push((lead_ws + "from ".len(), root.to_string()));
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("import ") {
        let clean = rest.split('#').next().unwrap_or(rest);
        for item in clean.split(',') {
            let tok = item.split_whitespace().next().unwrap_or("");
            let root = tok.split('.').next().unwrap_or("");
            if is_valid_py_ident(root) {
                results.push((lead_ws + "import ".len(), root.to_string()));
            }
        }
    }

    results
}

fn collect_rust_mod_declarations(files: &[FileDiff]) -> HashSet<String> {
    let mut mods = HashSet::new();
    for file in files {
        // Also add file stems inside `src/` as potential sibling modules
        if let Some(stem) = file
            .display_path
            .rsplit(['/', '\\'])
            .next()
            .and_then(|name| name.strip_suffix(".rs"))
        {
            if !matches!(stem, "main" | "lib" | "mod") {
                mods.insert(stem.to_string());
            }
        }
        if !is_rust_file(&file.display_path) {
            continue;
        }
        for hunk in &file.hunks {
            for line in &hunk.lines {
                if line.kind == LineKind::Removed {
                    continue;
                }
                let t = line.content.trim();
                let after_mod = t
                    .strip_prefix("mod ")
                    .or_else(|| t.strip_prefix("pub mod "))
                    .or_else(|| t.strip_prefix("pub(crate) mod "));
                if let Some(rest) = after_mod {
                    let ident: String = rest
                        .trim_start()
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !ident.is_empty() {
                        mods.insert(ident);
                    }
                }
            }
        }
    }
    mods
}

fn collect_local_python_modules(files: &[FileDiff]) -> HashSet<String> {
    let mut mods = HashSet::new();
    for file in files {
        let parts: Vec<&str> = file.display_path.split(['/', '\\']).collect();
        if let Some(first) = parts.first() {
            if let Some(stem) = first.strip_suffix(".py") {
                mods.insert(stem.to_string());
            } else if parts.len() > 1 && file.display_path.ends_with(".py") {
                mods.insert((*first).to_string());
            }
        }
        if let Some(last) = parts.last() {
            if let Some(stem) = last.strip_suffix(".py") {
                if stem != "__init__" {
                    mods.insert(stem.to_string());
                }
            }
        }
    }
    mods
}

// ============================================================================
// 3. LAZY_PLACEHOLDER
// ============================================================================

fn detect_lazy_placeholder(file: &str, line: usize, content: &str) -> Option<Finding> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 3a. Rust runtime panic stubs
    for macro_stub in ["todo!(", "unimplemented!("] {
        if let Some(col) = find_call_token(content, macro_stub) {
            return Some(Finding {
                rule_id: RuleId::LazyPlaceholder,
                severity: Severity::Medium,
                file: file.to_string(),
                line,
                column: col + 1,
                message: format!(
                    "Unfinished Rust stub '{}...)' left in added code.",
                    macro_stub
                ),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_LAZY.to_string(),
            });
        }
    }

    // 3b. Python / JS not-implemented exceptions
    if let Some(col) = content.find("NotImplementedError") {
        if trimmed.starts_with("raise ") {
            return Some(Finding {
                rule_id: RuleId::LazyPlaceholder,
                severity: Severity::Medium,
                file: file.to_string(),
                line,
                column: col + 1,
                message: "Unfinished 'raise NotImplementedError' stub left in added code."
                    .to_string(),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_LAZY.to_string(),
            });
        }
    }

    let lower = content.to_ascii_lowercase();
    if lower.contains("throw new error(") && lower.contains("not implemented") {
        let col = lower.find("throw new error(").unwrap_or(0);
        return Some(Finding {
            rule_id: RuleId::LazyPlaceholder,
            severity: Severity::Medium,
            file: file.to_string(),
            line,
            column: col + 1,
            message: "Unfinished 'throw new Error(\"not implemented\")' stub left in added code."
                .to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_LAZY.to_string(),
        });
    }

    // 3c. Python `pass # placeholder` / `pass # TODO`
    if lower.starts_with("pass")
        && lower.contains('#')
        && (lower.contains("placeholder")
            || lower.contains("todo")
            || lower.contains("implement"))
    {
        return Some(Finding {
            rule_id: RuleId::LazyPlaceholder,
            severity: Severity::Medium,
            file: file.to_string(),
            line,
            column: 1,
            message: "Python 'pass' placeholder stub left in added code.".to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_LAZY.to_string(),
        });
    }

    // 3d. Elided AI code comments (`// ... rest of code`, `# TODO: implement`, etc.)
    let lower_trimmed = trimmed.to_ascii_lowercase();
    let is_comment = lower_trimmed.starts_with("//")
        || lower_trimmed.starts_with('#')
        || lower_trimmed.starts_with("/*")
        || lower_trimmed.starts_with('*');

    if is_comment {
        const LAZY_COMMENT_PATTERNS: &[(&str, &str)] = &[
            ("... rest of", "Elided AI comment ('... rest of ...')"),
            ("...rest of", "Elided AI comment ('... rest of ...')"),
            ("... existing code", "Elided AI comment ('... existing code')"),
            ("...existing code", "Elided AI comment ('... existing code')"),
            ("... remaining", "Elided AI comment ('... remaining ...')"),
            ("... implementation", "Elided AI comment ('... implementation')"),
            ("rest of implementation", "Incomplete AI placeholder comment"),
            ("todo: implement", "Unfinished 'TODO: implement' stub"),
            ("fixme: implement", "Unfinished 'FIXME: implement' stub"),
            ("implement logic here", "Unfinished AI placeholder comment"),
            ("add implementation here", "Unfinished AI placeholder comment"),
            ("your implementation here", "Unfinished AI placeholder comment"),
            ("placeholder implementation", "Unfinished AI placeholder comment"),
        ];
        for &(pat, label) in LAZY_COMMENT_PATTERNS {
            if let Some(col) = lower.find(pat) {
                return Some(Finding {
                    rule_id: RuleId::LazyPlaceholder,
                    severity: Severity::Medium,
                    file: file.to_string(),
                    line,
                    column: col + 1,
                    message: format!("{label} detected on added line."),
                    snippet: trimmed.to_string(),
                    remediation: REMEDIATION_LAZY.to_string(),
                });
            }
        }
    }

    None
}

// ============================================================================
// 4. DANGEROUS_PATTERN
// ============================================================================

fn detect_dangerous_pattern(
    file: &str,
    line: usize,
    content: &str,
    hunk: &DiffHunk,
    line_idx: usize,
) -> Option<Finding> {
    let trimmed = content.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
    {
        return None;
    }

    // 4a. Catastrophic `rm -rf /`
    if let Some(col) = detect_catastrophic_rm_rf(content) {
        return Some(Finding {
            rule_id: RuleId::DangerousPattern,
            severity: Severity::Critical,
            file: file.to_string(),
            line,
            column: col + 1,
            message: "Catastrophic filesystem wipe command ('rm -rf /') detected.".to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_DANGEROUS.to_string(),
        });
    }

    // 4b. Dynamic code execution: standalone `eval(...)` or `new Function(...)`
    if let Some(col) = find_standalone_call(content, "eval(") {
        return Some(Finding {
            rule_id: RuleId::DangerousPattern,
            severity: Severity::High,
            file: file.to_string(),
            line,
            column: col + 1,
            message: "Dynamic code execution via 'eval()' introduces code injection risks."
                .to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_DANGEROUS.to_string(),
        });
    }
    if let Some(col) = content.find("new Function(") {
        return Some(Finding {
            rule_id: RuleId::DangerousPattern,
            severity: Severity::High,
            file: file.to_string(),
            line,
            column: col + 1,
            message: "Dynamic code generation via 'new Function()' is equivalent to eval()."
                .to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_DANGEROUS.to_string(),
        });
    }

    // 4c. Disabled TLS/SSL certificate validation
    const TLS_BYPASS_PATTERNS: &[(&str, &str)] = &[
        (
            "rejectUnauthorized: false",
            "TLS certificate validation disabled ('rejectUnauthorized: false')",
        ),
        (
            "rejectUnauthorized:false",
            "TLS certificate validation disabled ('rejectUnauthorized: false')",
        ),
        (
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "Disabling NODE_TLS_REJECT_UNAUTHORIZED bypasses all TLS verification",
        ),
        (
            "verify=False",
            "TLS certificate verification disabled ('verify=False')",
        ),
        (
            "verify = False",
            "TLS certificate verification disabled ('verify = False')",
        ),
        (
            "InsecureSkipVerify: true",
            "TLS certificate verification disabled ('InsecureSkipVerify: true')",
        ),
        (
            "danger_accept_invalid_certs(true)",
            "TLS certificate validation disabled ('danger_accept_invalid_certs(true)')",
        ),
    ];
    for &(pat, desc) in TLS_BYPASS_PATTERNS {
        if let Some(col) = content.find(pat) {
            if pat == "NODE_TLS_REJECT_UNAUTHORIZED" && !content.contains('0') {
                continue;
            }
            return Some(Finding {
                rule_id: RuleId::DangerousPattern,
                severity: Severity::High,
                file: file.to_string(),
                line,
                column: col + 1,
                message: format!("{desc}."),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_DANGEROUS.to_string(),
            });
        }
    }

    // 4d. SQL string concatenation / template interpolation injection
    if let Some(col) = detect_sql_concat_injection(content) {
        return Some(Finding {
            rule_id: RuleId::DangerousPattern,
            severity: Severity::High,
            file: file.to_string(),
            line,
            column: col + 1,
            message: "Potential SQL injection: raw string concatenation or interpolation inside SQL query."
                .to_string(),
            snippet: trimmed.to_string(),
            remediation: REMEDIATION_DANGEROUS.to_string(),
        });
    }

    // 4e. Unsafe Rust pointer dereference / transmute without `// SAFETY:` comment
    if is_rust_file(file) {
        let has_unsafe_op = content.contains("transmute")
            || content.contains("from_raw_parts")
            || (content.contains("unsafe") && content.contains('{') && content.contains('*'));
        if has_unsafe_op && !has_safety_justification(hunk, line_idx) {
            let col = content
                .find("unsafe")
                .or_else(|| content.find("transmute"))
                .or_else(|| content.find("from_raw_parts"))
                .unwrap_or(0);
            return Some(Finding {
                rule_id: RuleId::DangerousPattern,
                severity: Severity::High,
                file: file.to_string(),
                line,
                column: col + 1,
                message: "Unsafe Rust memory/pointer operation lacks a preceding '// SAFETY:' invariant comment."
                    .to_string(),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_DANGEROUS.to_string(),
            });
        }
    }

    None
}

fn detect_catastrophic_rm_rf(line: &str) -> Option<usize> {
    for pat in ["rm -rf /", "rm -fr /", "rm --no-preserve-root -rf /"] {
        if let Some(idx) = line.find(pat) {
            let after = &line[idx + pat.len()..];
            // Flag `rm -rf /`, `rm -rf /*`, `rm -rf / `, `rm -rf /"` etc.,
            // while allowing safe scoped paths like `rm -rf /tmp/build_dir`
            let next_ch = after.chars().next();
            let is_root_wipe = matches!(
                next_ch,
                None | Some('*') | Some(' ') | Some('"') | Some('\'') | Some(';') | Some('&') | Some('|')
            );
            if is_root_wipe {
                return Some(idx);
            }
        }
    }
    None
}

fn detect_sql_concat_injection(line: &str) -> Option<usize> {
    let upper = line.to_ascii_uppercase();
    const SQL_VERBS: &[&str] = &[
        "SELECT ",
        "INSERT INTO ",
        "UPDATE ",
        "DELETE FROM ",
        "DROP TABLE ",
    ];
    for verb in SQL_VERBS {
        if let Some(v_idx) = upper.find(verb) {
            // Confirm SQL verb appears inside quotes/backticks
            let before = &line[..v_idx];
            let in_str_context =
                before.contains('"') || before.contains('\'') || before.contains('`');
            if !in_str_context {
                continue;
            }
            let after = &line[v_idx..];
            let has_concat_or_interp = after.contains("${")
                || ((before.ends_with("f\"") || before.ends_with("f'") || before.contains("format!("))
                    && after.contains('{'))
                || (after.contains('+') && (after.contains('"') || after.contains('\'')))
                || after.contains(".format(");
            if has_concat_or_interp {
                return Some(v_idx);
            }
        }
    }
    None
}

fn has_safety_justification(hunk: &DiffHunk, line_idx: usize) -> bool {
    let start = line_idx.saturating_sub(3);
    for i in start..=line_idx {
        if let Some(l) = hunk.lines.get(i) {
            if l.kind != LineKind::Removed {
                let upper = l.content.to_ascii_uppercase();
                if upper.contains("// SAFETY:") || upper.contains("/* SAFETY:") {
                    return true;
                }
            }
        }
    }
    false
}

// ============================================================================
// 5. DESTRUCTIVE_WIPE
// ============================================================================

fn detect_destructive_wipe(file: &FileDiff, findings: &mut Vec<Finding>) {
    if file.is_new_file || file.is_deleted_file || file.is_binary {
        return;
    }

    let removed = file.removed_lines_count;
    let added = file.added_lines_count;
    let total_changed = removed + added;

    if removed > 30 && total_changed > 0 {
        let deletion_ratio = (removed as f64) / (total_changed as f64);
        if deletion_ratio > 0.70 {
            let first_line = file
                .hunks
                .first()
                .map(|h| h.new_start.max(1))
                .unwrap_or(1);
            findings.push(Finding {
                rule_id: RuleId::DestructiveWipe,
                severity: Severity::High,
                file: file.display_path.clone(),
                line: first_line,
                column: 1,
                message: format!(
                    "Destructive wipe suspected: {removed} lines deleted vs {added} added ({:.0}% net deletion).",
                    deletion_ratio * 100.0
                ),
                snippet: format!("-{removed} lines / +{added} lines"),
                remediation: REMEDIATION_WIPE.to_string(),
            });
            return;
        }
    }

    // Also inspect individual hunks in case one large section was wiped while another section added code
    for hunk in &file.hunks {
        let h_rem = hunk.removed_count;
        let h_add = hunk.added_count;
        let h_tot = h_rem + h_add;
        if h_rem > 30 && h_tot > 0 {
            let ratio = (h_rem as f64) / (h_tot as f64);
            if ratio > 0.70 {
                findings.push(Finding {
                    rule_id: RuleId::DestructiveWipe,
                    severity: Severity::High,
                    file: file.display_path.clone(),
                    line: hunk.new_start.max(1),
                    column: 1,
                    message: format!(
                        "Large hunk wipe: {h_rem} lines deleted vs {h_add} added ({:.0}% deletion in hunk).",
                        ratio * 100.0
                    ),
                    snippet: hunk.header.clone(),
                    remediation: REMEDIATION_WIPE.to_string(),
                });
                break;
            }
        }
    }
}

// ============================================================================
// 6. DEBUG_LEFTOVER
// ============================================================================

fn detect_debug_leftover(file: &str, line: usize, content: &str) -> Option<Finding> {
    let trimmed = content.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with('*')
    {
        return None;
    }

    // Rust `dbg!(...)`
    if is_rust_file(file) {
        if let Some(col) = find_call_token(content, "dbg!(") {
            return Some(Finding {
                rule_id: RuleId::DebugLeftover,
                severity: Severity::Low,
                file: file.to_string(),
                line,
                column: col + 1,
                message: "Stray Rust 'dbg!()' macro left in added line.".to_string(),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_DEBUG.to_string(),
            });
        }
    }

    // JS/TS `debugger;` or `console.log("DEBUG...")`
    if is_js_ts_file(file) {
        if trimmed == "debugger;" || trimmed == "debugger" {
            let col = content.find("debugger").unwrap_or(0);
            return Some(Finding {
                rule_id: RuleId::DebugLeftover,
                severity: Severity::Low,
                file: file.to_string(),
                line,
                column: col + 1,
                message: "Interactive 'debugger' breakpoint statement left in added code."
                    .to_string(),
                snippet: trimmed.to_string(),
                remediation: REMEDIATION_DEBUG.to_string(),
            });
        }
        for pat in [
            "console.log(\"DEBUG",
            "console.log('DEBUG",
            "console.log(`DEBUG",
            "console.log(\"[DEBUG",
            "console.log('[DEBUG",
        ] {
            if let Some(col) = content.find(pat) {
                return Some(Finding {
                    rule_id: RuleId::DebugLeftover,
                    severity: Severity::Low,
                    file: file.to_string(),
                    line,
                    column: col + 1,
                    message: "Temporary debug console.log statement left in added code."
                        .to_string(),
                    snippet: trimmed.to_string(),
                    remediation: REMEDIATION_DEBUG.to_string(),
                });
            }
        }
    }

    // Python `breakpoint()`, `pdb.set_trace()`, `print("DEBUG...")`
    if is_python_file(file) {
        for (pat, label) in [
            ("breakpoint()", "Python 'breakpoint()' call"),
            ("pdb.set_trace()", "Python 'pdb.set_trace()' breakpoint"),
            ("ipdb.set_trace()", "Python 'ipdb.set_trace()' breakpoint"),
            ("print(\"DEBUG", "Temporary debug print() statement"),
            ("print('DEBUG", "Temporary debug print() statement"),
            ("print(f\"DEBUG", "Temporary debug print() statement"),
            ("print(f'DEBUG", "Temporary debug print() statement"),
        ] {
            if let Some(col) = content.find(pat) {
                return Some(Finding {
                    rule_id: RuleId::DebugLeftover,
                    severity: Severity::Low,
                    file: file.to_string(),
                    line,
                    column: col + 1,
                    message: format!("{label} left in added line."),
                    snippet: trimmed.to_string(),
                    remediation: REMEDIATION_DEBUG.to_string(),
                });
            }
        }
    }

    None
}

// ============================================================================
// Helpers
// ============================================================================

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn find_call_token(line: &str, token: &str) -> Option<usize> {
    let idx = line.find(token)?;
    if idx == 0 || !is_ident_byte(line.as_bytes()[idx - 1]) {
        Some(idx)
    } else {
        None
    }
}

fn find_standalone_call(line: &str, call_open: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(rel) = line[start..].find(call_open) {
        let abs = start + rel;
        let prev_ok = abs == 0 || (!is_ident_byte(bytes[abs - 1]) && bytes[abs - 1] != b'.');
        if prev_ok {
            return Some(abs);
        }
        start = abs + call_open.len();
    }
    None
}

fn is_valid_py_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_js_ts_file(path: &str) -> bool {
    const EXTS: &[&str] = &[
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
    ];
    EXTS.iter().any(|ext| path.ends_with(ext))
}

fn is_rust_file(path: &str) -> bool {
    path.ends_with(".rs")
}

fn is_python_file(path: &str) -> bool {
    path.ends_with(".py")
}

fn is_documentation_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".md")
        || lower.ends_with(".mdx")
        || lower.ends_with(".txt")
        || lower.ends_with(".rst")
}

fn is_lockfile(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    matches!(
        base,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lockb"
            | "bun.lock"
            | "Cargo.lock"
            | "poetry.lock"
            | "uv.lock"
    )
}

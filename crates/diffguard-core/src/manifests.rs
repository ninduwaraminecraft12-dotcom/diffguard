//! Project manifest parsers (`package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`)
//! and standard library allowlists for phantom dependency detection.

use std::collections::HashSet;

use crate::diff::{FileDiff, LineKind};
use crate::json::{parse_json, JsonValue};

/// Parsed dependency manifests used to validate imports in added diff lines.
#[derive(Debug, Clone, Default)]
pub struct ManifestContext {
    pub has_npm_manifest: bool,
    pub npm_packages: HashSet<String>,
    pub has_cargo_manifest: bool,
    pub cargo_crates: HashSet<String>,
    pub has_python_manifest: bool,
    pub python_packages: HashSet<String>,
}

impl ManifestContext {
    /// Creates an empty manifest context (phantom dependency checks stay inactive
    /// for ecosystems without a manifest).
    pub fn new() -> Self {
        Self::default()
    }

    /// Populates manifest context from optional manifest file contents.
    pub fn from_sources(
        package_json: Option<&str>,
        cargo_toml: Option<&str>,
        pyproject_toml: Option<&str>,
        requirements_txt: Option<&str>,
    ) -> Self {
        let mut ctx = Self::new();
        if let Some(pkg) = package_json {
            if !pkg.trim().is_empty() {
                ctx.load_package_json(pkg);
            }
        }
        if let Some(cargo) = cargo_toml {
            if !cargo.trim().is_empty() {
                ctx.load_cargo_toml(cargo);
            }
        }
        if let Some(pyproj) = pyproject_toml {
            if !pyproj.trim().is_empty() {
                ctx.load_pyproject_toml(pyproj);
            }
        }
        if let Some(reqs) = requirements_txt {
            if !reqs.trim().is_empty() {
                ctx.load_requirements_txt(reqs);
            }
        }
        ctx
    }

    /// Parses `package.json` dependencies, devDependencies, peerDependencies, and optionalDependencies.
    pub fn load_package_json(&mut self, content: &str) {
        self.has_npm_manifest = true;
        let Ok(root) = parse_json(content) else {
            return;
        };
        if let Some(self_name) = root.get("name").and_then(JsonValue::as_str) {
            self.npm_packages.insert(self_name.to_string());
        }
        const DEP_FIELDS: &[&str] = &[
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ];
        for field in DEP_FIELDS {
            if let Some(entries) = root.get(field).and_then(JsonValue::as_object) {
                for (pkg_name, _) in entries {
                    self.insert_npm_package(pkg_name);
                }
            }
        }
        for bundle_field in ["bundledDependencies", "bundleDependencies"] {
            if let Some(arr) = root.get(bundle_field).and_then(JsonValue::as_array) {
                for item in arr {
                    if let Some(name) = item.as_str() {
                        self.insert_npm_package(name);
                    }
                }
            }
        }
    }

    fn insert_npm_package(&mut self, pkg_name: &str) {
        self.npm_packages.insert(pkg_name.to_string());
        // `@types/foo` implies `foo` may be imported for types, and `@types/@scope__bar` -> `@scope/bar`
        if let Some(typed) = pkg_name.strip_prefix("@types/") {
            if let Some((scope, rest)) = typed.split_once("__") {
                self.npm_packages.insert(format!("@{scope}/{rest}"));
            } else {
                self.npm_packages.insert(typed.to_string());
            }
        }
    }

    /// Parses `Cargo.toml` sections (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
    /// `[workspace.dependencies]`, `[target.*.dependencies]`, `[package]`).
    pub fn load_cargo_toml(&mut self, content: &str) {
        self.has_cargo_manifest = true;
        let mut current_section = String::new();

        for raw_line in content.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let header = line.trim_matches(|c| c == '[' || c == ']').trim();
                current_section = header.to_string();
                // Handle inline table sections like `[dependencies.serde]` or `[dev-dependencies.tokio]`
                if let Some(crate_name) = extract_cargo_subtable_dep(header) {
                    self.insert_cargo_crate(crate_name);
                }
                continue;
            }

            if current_section == "package" {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "name" {
                        if let Some(pkg_name) = unquote_toml_str(v.trim()) {
                            self.insert_cargo_crate(pkg_name);
                        }
                    }
                }
                continue;
            }

            if is_cargo_dependency_section(&current_section) {
                if let Some((key_raw, val_raw)) = line.split_once('=') {
                    let key = key_raw.trim().trim_matches('"').trim_matches('\'');
                    if !key.is_empty() {
                        self.insert_cargo_crate(key);
                    }
                    // Also check `package = "actual-crate-name"` inside inline table `{ package = "...", ... }`
                    if let Some(actual_pkg) = extract_inline_package_rename(val_raw) {
                        self.insert_cargo_crate(&actual_pkg);
                    }
                }
            }
        }
    }

    fn insert_cargo_crate(&mut self, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        self.cargo_crates.insert(trimmed.to_string());
        self.cargo_crates.insert(trimmed.replace('-', "_"));
    }

    /// Parses `pyproject.toml` PEP 621 `dependencies`, `optional-dependencies`, `dependency-groups`,
    /// and Poetry `[tool.poetry.*dependencies]`.
    pub fn load_pyproject_toml(&mut self, content: &str) {
        self.has_python_manifest = true;
        let mut current_section = String::new();
        let mut in_array = false;

        for raw_line in content.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if !in_array && line.starts_with('[') && line.ends_with(']') {
                current_section = line
                    .trim_matches(|c| c == '[' || c == ']')
                    .trim()
                    .to_string();
                continue;
            }

            if in_array {
                for quoted in extract_quoted_strings(line) {
                    if let Some(pkg) = parse_pep508_package_name(&quoted) {
                        self.insert_python_package(&pkg);
                    }
                }
                if line.contains(']') {
                    in_array = false;
                }
                continue;
            }

            if let Some((k_raw, v_raw)) = line.split_once('=') {
                let key = k_raw.trim().trim_matches('"').trim_matches('\'');
                let val = v_raw.trim();

                if current_section == "project" && key == "name" {
                    if let Some(self_pkg) = unquote_toml_str(val) {
                        self.insert_python_package(self_pkg);
                    }
                } else if (current_section == "project" && key == "dependencies")
                    || current_section == "project.optional-dependencies"
                    || current_section == "dependency-groups"
                {
                    if val.starts_with('[') {
                        for quoted in extract_quoted_strings(val) {
                            if let Some(pkg) = parse_pep508_package_name(&quoted) {
                                self.insert_python_package(&pkg);
                            }
                        }
                        if !val.contains(']') {
                            in_array = true;
                        }
                    }
                } else if is_poetry_dependency_section(&current_section) && key != "python" {
                    self.insert_python_package(key);
                }
            }
        }
    }

    /// Parses `requirements.txt` lines.
    pub fn load_requirements_txt(&mut self, content: &str) {
        self.has_python_manifest = true;
        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('-') || line.starts_with("git+") {
                continue;
            }
            if let Some(pkg) = parse_pep508_package_name(line) {
                self.insert_python_package(&pkg);
            }
        }
    }

    fn insert_python_package(&mut self, raw_name: &str) {
        let norm = normalize_python_pkg(raw_name);
        if norm.is_empty() {
            return;
        }
        // Map common PyPI distribution names to their top-level import module names
        match norm.as_str() {
            "pillow" => {
                self.python_packages.insert("pil".to_string());
            }
            "pyyaml" => {
                self.python_packages.insert("yaml".to_string());
            }
            "beautifulsoup4" | "bs4" => {
                self.python_packages.insert("bs4".to_string());
            }
            "scikit_learn" => {
                self.python_packages.insert("sklearn".to_string());
            }
            "opencv_python" | "opencv_python_headless" | "opencv_contrib_python" => {
                self.python_packages.insert("cv2".to_string());
            }
            "python_dotenv" => {
                self.python_packages.insert("dotenv".to_string());
            }
            "pyjwt" => {
                self.python_packages.insert("jwt".to_string());
            }
            "python_dateutil" => {
                self.python_packages.insert("dateutil".to_string());
            }
            "psycopg2_binary" => {
                self.python_packages.insert("psycopg2".to_string());
            }
            "pymysql" => {
                self.python_packages.insert("pymysql".to_string());
            }
            "google_generativeai" => {
                self.python_packages.insert("google".to_string());
            }
            "google_genai" => {
                self.python_packages.insert("google".to_string());
            }
            _ => {}
        }
        if let Some((first_seg, _)) = norm.split_once('_') {
            // Namespace packages like `opentelemetry_api` -> `opentelemetry` if needed?
            // Only map explicit `google_*` -> `google` to avoid masking hallucinated packages.
            if first_seg == "google" {
                self.python_packages.insert("google".to_string());
            }
        }
        self.python_packages.insert(norm);
    }

    /// Incorporates any dependencies added inside manifest files within the diff itself
    /// so adding a dependency + importing it in the same diff passes cleanly.
    pub fn absorb_diff_manifest_additions(&mut self, files: &[FileDiff]) {
        for file in files {
            let basename = file
                .display_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&file.display_path);
            match basename {
                "package.json" => {
                    for hunk in &file.hunks {
                        for line in &hunk.lines {
                            if line.kind == LineKind::Added {
                                // Match `"pkg-name": "^1.2.3"`
                                let trimmed = line.content.trim();
                                if let Some(rest) = trimmed.strip_prefix('"') {
                                    if let Some((key, after)) = rest.split_once('"') {
                                        if after.trim_start().starts_with(':')
                                            && !matches!(
                                                key,
                                                "name"
                                                    | "version"
                                                    | "description"
                                                    | "main"
                                                    | "type"
                                                    | "license"
                                                    | "private"
                                                    | "scripts"
                                                    | "dependencies"
                                                    | "devDependencies"
                                                    | "peerDependencies"
                                                    | "optionalDependencies"
                                            )
                                        {
                                            self.insert_npm_package(key);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                "Cargo.toml" => {
                    let mut reconstructed = String::new();
                    for hunk in &file.hunks {
                        for line in &hunk.lines {
                            if line.kind != LineKind::Removed {
                                reconstructed.push_str(&line.content);
                                reconstructed.push('\n');
                            }
                        }
                    }
                    if self.has_cargo_manifest {
                        self.load_cargo_toml(&reconstructed);
                    }
                }
                "pyproject.toml" => {
                    let mut reconstructed = String::new();
                    for hunk in &file.hunks {
                        for line in &hunk.lines {
                            if line.kind != LineKind::Removed {
                                reconstructed.push_str(&line.content);
                                reconstructed.push('\n');
                            }
                        }
                    }
                    if self.has_python_manifest {
                        self.load_pyproject_toml(&reconstructed);
                    }
                }
                "requirements.txt" => {
                    let mut added = String::new();
                    for hunk in &file.hunks {
                        for line in &hunk.lines {
                            if line.kind == LineKind::Added {
                                added.push_str(&line.content);
                                added.push('\n');
                            }
                        }
                    }
                    if self.has_python_manifest {
                        self.load_requirements_txt(&added);
                    }
                }
                _ => {}
            }
        }
    }
}

/// Returns true if `specifier` is a Node.js, Bun, Deno, or platform builtin module.
pub fn is_js_builtin_module(specifier: &str) -> bool {
    if specifier.starts_with("node:")
        || specifier.starts_with("bun:")
        || specifier.starts_with("deno:")
        || specifier.starts_with("cloudflare:")
        || specifier.starts_with("virtual:")
        || specifier == "bun"
    {
        return true;
    }
    const NODE_BUILTINS: &[&str] = &[
        "assert",
        "assert/strict",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "dns/promises",
        "domain",
        "events",
        "fs",
        "fs/promises",
        "http",
        "http2",
        "https",
        "inspector",
        "inspector/promises",
        "module",
        "net",
        "os",
        "path",
        "path/posix",
        "path/win32",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "readline/promises",
        "repl",
        "sqlite",
        "stream",
        "stream/consumers",
        "stream/promises",
        "stream/web",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "timers/promises",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "util/types",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    ];
    let base = specifier.split('/').next().unwrap_or(specifier);
    NODE_BUILTINS.contains(&specifier) || NODE_BUILTINS.contains(&base)
}

/// Extracts the npm package name (`react`, `@scope/pkg`) from a JS/TS module specifier,
/// returning `None` for relative paths, URLs, subpath imports (`#...`), or path aliases (`@/...`, `~/...`).
pub fn extract_npm_package_name(specifier: &str) -> Option<String> {
    let s = specifier.trim();
    if s.is_empty()
        || s.starts_with('.')
        || s.starts_with('/')
        || s.starts_with('#')
        || s.starts_with("~/")
        || s.starts_with("@/")
        || s.starts_with("$lib/")
        || s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("data:")
        || s.starts_with("file:")
    {
        return None;
    }
    if is_js_builtin_module(s) {
        return None;
    }
    if s.starts_with('@') {
        let mut parts = s.split('/');
        let scope = parts.next()?;
        let name = parts.next()?;
        if scope.len() <= 1 || name.is_empty() {
            return None;
        }
        let clean_name = name.split('?').next().unwrap_or(name);
        Some(format!("{scope}/{clean_name}"))
    } else {
        let base = s.split('/').next()?;
        let clean_base = base.split('?').next().unwrap_or(base);
        if clean_base.is_empty() || clean_base.contains(':') {
            return None;
        }
        Some(clean_base.to_string())
    }
}

/// Returns true if `ident` is a Rust standard crate or language path keyword.
pub fn is_rust_builtin_root(ident: &str) -> bool {
    matches!(
        ident,
        "std" | "core" | "alloc" | "proc_macro" | "test" | "crate" | "self" | "super"
    )
}

/// Returns true if `module_root` is in the Python 3 standard library.
pub fn is_python_stdlib(module_root: &str) -> bool {
    const PY_STDLIB: &[&str] = &[
        "__future__",
        "_thread",
        "abc",
        "aifc",
        "argparse",
        "array",
        "ast",
        "asyncio",
        "atexit",
        "base64",
        "bdb",
        "binascii",
        "bisect",
        "builtins",
        "bz2",
        "calendar",
        "cgi",
        "cgitb",
        "chunk",
        "cmath",
        "cmd",
        "code",
        "codecs",
        "codeop",
        "collections",
        "colorsys",
        "compileall",
        "concurrent",
        "configparser",
        "contextlib",
        "contextvars",
        "copy",
        "copyreg",
        "cProfile",
        "crypt",
        "csv",
        "ctypes",
        "curses",
        "dataclasses",
        "datetime",
        "dbm",
        "decimal",
        "difflib",
        "dis",
        "doctest",
        "email",
        "encodings",
        "ensurepip",
        "enum",
        "errno",
        "faulthandler",
        "fcntl",
        "filecmp",
        "fileinput",
        "fnmatch",
        "fractions",
        "ftplib",
        "functools",
        "gc",
        "getopt",
        "getpass",
        "gettext",
        "glob",
        "graphlib",
        "grp",
        "gzip",
        "hashlib",
        "heapq",
        "hmac",
        "html",
        "http",
        "idlelib",
        "imaplib",
        "imghdr",
        "importlib",
        "inspect",
        "io",
        "ipaddress",
        "itertools",
        "json",
        "keyword",
        "lib2to3",
        "linecache",
        "locale",
        "logging",
        "lzma",
        "mailbox",
        "mailcap",
        "marshal",
        "math",
        "mimetypes",
        "mmap",
        "modulefinder",
        "msvcrt",
        "multiprocessing",
        "netrc",
        "nis",
        "nntplib",
        "numbers",
        "operator",
        "optparse",
        "os",
        "ossaudiodev",
        "pathlib",
        "pdb",
        "pickle",
        "pickletools",
        "pipes",
        "pkgutil",
        "platform",
        "plistlib",
        "poplib",
        "posix",
        "pprint",
        "profile",
        "pstats",
        "pty",
        "pwd",
        "py_compile",
        "pyclbr",
        "pydoc",
        "queue",
        "quopri",
        "random",
        "re",
        "readline",
        "reprlib",
        "resource",
        "rlcompleter",
        "runpy",
        "sched",
        "secrets",
        "select",
        "selectors",
        "shelve",
        "shlex",
        "shutil",
        "signal",
        "site",
        "smtplib",
        "sndhdr",
        "socket",
        "socketserver",
        "spwd",
        "sqlite3",
        "ssl",
        "stat",
        "statistics",
        "string",
        "stringprep",
        "struct",
        "subprocess",
        "sunau",
        "symtable",
        "sys",
        "sysconfig",
        "syslog",
        "tabnanny",
        "tarfile",
        "telnetlib",
        "tempfile",
        "termios",
        "test",
        "textwrap",
        "threading",
        "time",
        "timeit",
        "tkinter",
        "token",
        "tokenize",
        "tomllib",
        "trace",
        "traceback",
        "tracemalloc",
        "tty",
        "turtle",
        "turtledemo",
        "types",
        "typing",
        "unicodedata",
        "unittest",
        "urllib",
        "uu",
        "uuid",
        "venv",
        "warnings",
        "wave",
        "weakref",
        "webbrowser",
        "winreg",
        "winsound",
        "wsgiref",
        "xdrlib",
        "xml",
        "xmlrpc",
        "zipapp",
        "zipfile",
        "zipimport",
        "zlib",
        "zoneinfo",
    ];
    PY_STDLIB.contains(&module_root)
}

pub fn normalize_python_pkg(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.trim().chars() {
        if ch == '-' || ch == '.' {
            if !out.ends_with('_') {
                out.push('_');
            }
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && in_double {
            i += 2;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'#' && !in_single && !in_double {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote_toml_str(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        Some(&trimmed[1..trimmed.len() - 1])
    } else {
        None
    }
}

fn is_cargo_dependency_section(section: &str) -> bool {
    matches!(
        section,
        "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
    ) || (section.starts_with("target.")
        && (section.ends_with(".dependencies")
            || section.ends_with(".dev-dependencies")
            || section.ends_with(".build-dependencies")))
}

fn extract_cargo_subtable_dep(header: &str) -> Option<&str> {
    for prefix in [
        "dependencies.",
        "dev-dependencies.",
        "build-dependencies.",
        "workspace.dependencies.",
    ] {
        if let Some(rest) = header.strip_prefix(prefix) {
            let crate_name = rest.split('.').next().unwrap_or(rest).trim();
            if !crate_name.is_empty() {
                return Some(crate_name);
            }
        }
    }
    None
}

fn extract_inline_package_rename(val_raw: &str) -> Option<String> {
    let idx = val_raw.find("package")?;
    let after = val_raw[idx + "package".len()..].trim_start();
    let after_eq = after.strip_prefix('=')?.trim_start();
    let quote = after_eq.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &after_eq[1..];
    let end = rest.find(quote)?;
    Some(rest[..end].to_string())
}

fn is_poetry_dependency_section(section: &str) -> bool {
    section == "tool.poetry.dependencies"
        || section == "tool.poetry.dev-dependencies"
        || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"))
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut results = Vec::new();
    let bytes = s.as_bytes();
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
                    results.push(s[start..i].to_string());
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    results
}

fn parse_pep508_package_name(spec: &str) -> Option<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    Some(trimmed[..end].to_string())
}

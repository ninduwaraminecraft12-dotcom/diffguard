//! DiffGuard native CLI & MCP stdio server (`diffguard`).

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use diffguard_core::mcp::run_stdio_server;
use diffguard_core::report::{format_report, format_terminal, rules_catalog_to_json_value, OutputFormat};
use diffguard_core::{rules_catalog, scan_diff, ManifestContext, Verdict};

const PRE_COMMIT_HOOK_SCRIPT: &str = r#"#!/usr/bin/env sh
# Managed by DiffGuard — AI Code Review, Hallucination & Secret Gate
if command -v diffguard >/dev/null 2>&1; then
  exec diffguard check-staged
elif command -v npx >/dev/null 2>&1; then
  exec npx --no-install diffguard check-staged
else
  echo "diffguard: binary not found in PATH; skipping pre-commit gate." >&2
  exit 0
fi
"#;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "-V" | "--version" | "version" => {
            println!("diffguard {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "mcp" => match run_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("diffguard mcp error: {err}");
                ExitCode::from(2)
            }
        },
        "rules" => cmd_rules(&args[1..]),
        "install-hook" => cmd_install_hook(&args[1..]),
        "check-staged" => cmd_check_staged(&args[1..]),
        "sarif" => cmd_scan(&args[1..], Some(OutputFormat::Sarif)),
        "scan" => cmd_scan(&args[1..], None),
        other => {
            eprintln!("Unknown command '{other}'. Run 'diffguard --help' for usage.");
            ExitCode::from(2)
        }
    }
}

#[derive(Default)]
struct ScanCliOpts {
    input_target: Option<String>,
    repo_dir: Option<PathBuf>,
    package_json: Option<PathBuf>,
    cargo_toml: Option<PathBuf>,
    pyproject_toml: Option<PathBuf>,
    requirements_txt: Option<PathBuf>,
    output_file: Option<PathBuf>,
    format: Option<OutputFormat>,
    no_color: bool,
    strict: bool,
}

fn parse_scan_opts(args: &[String]) -> Result<ScanCliOpts, String> {
    let mut opts = ScanCliOpts::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--no-color" => opts.no_color = true,
            "--strict" => opts.strict = true,
            "--json" => opts.format = Some(OutputFormat::JsonPretty),
            "--markdown" | "--md" => opts.format = Some(OutputFormat::Markdown),
            "--sarif" => opts.format = Some(OutputFormat::Sarif),
            "-f" | "--format" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --format")?;
                opts.format = Some(
                    OutputFormat::from_name(val)
                        .ok_or_else(|| format!("Unsupported format '{val}'"))?,
                );
            }
            "-o" | "--output" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --output")?;
                opts.output_file = Some(PathBuf::from(val));
            }
            "--repo" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --repo")?;
                opts.repo_dir = Some(PathBuf::from(val));
            }
            "--package-json" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --package-json")?;
                opts.package_json = Some(PathBuf::from(val));
            }
            "--cargo-toml" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --cargo-toml")?;
                opts.cargo_toml = Some(PathBuf::from(val));
            }
            "--pyproject-toml" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --pyproject-toml")?;
                opts.pyproject_toml = Some(PathBuf::from(val));
            }
            "--requirements-txt" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value after --requirements-txt")?;
                opts.requirements_txt = Some(PathBuf::from(val));
            }
            arg if arg.starts_with('-') && arg != "-" => {
                return Err(format!("Unknown flag '{arg}'"));
            }
            positional => {
                if opts.input_target.is_some() {
                    return Err(format!("Unexpected extra argument '{positional}'"));
                }
                opts.input_target = Some(positional.to_string());
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn cmd_scan(args: &[String], forced_format: Option<OutputFormat>) -> ExitCode {
    let opts = match parse_scan_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("diffguard error: {e}");
            return ExitCode::from(2);
        }
    };

    let repo_root = opts
        .repo_dir
        .clone()
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let diff_text = match load_diff_input(opts.input_target.as_deref(), &repo_root) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("diffguard error: {e}");
            return ExitCode::from(2);
        }
    };

    let manifests = load_manifests_from_disk(&repo_root, &opts);
    let format = forced_format
        .or(opts.format)
        .unwrap_or(OutputFormat::Terminal);

    let report = scan_diff(&diff_text, &manifests);
    let use_color = !opts.no_color && env::var_os("NO_COLOR").is_none() && opts.output_file.is_none();

    let rendered = if format == OutputFormat::Terminal {
        format_terminal(&report, use_color)
    } else {
        format_report(&report, format)
    };

    if let Some(out_path) = opts.output_file {
        if let Err(err) = fs::write(&out_path, rendered) {
            eprintln!("Failed to write report to '{}': {err}", out_path.display());
            return ExitCode::from(2);
        }
    } else {
        print!("{rendered}");
    }

    exit_code_for_verdict(report.verdict, opts.strict)
}

fn cmd_check_staged(args: &[String]) -> ExitCode {
    let opts = match parse_scan_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("diffguard error: {e}");
            return ExitCode::from(2);
        }
    };

    let repo_root = opts
        .repo_dir
        .clone()
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let git_out = Command::new("git")
        .args(["diff", "--cached", "--unified=3", "--no-color"])
        .current_dir(&repo_root)
        .output();

    let diff_text = match git_out {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Ok(output) => {
            eprintln!(
                "diffguard: git diff --cached failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("diffguard: failed to invoke git: {err}");
            return ExitCode::from(2);
        }
    };

    let manifests = load_manifests_from_disk(&repo_root, &opts);
    let format = opts.format.unwrap_or(OutputFormat::Terminal);
    let report = scan_diff(&diff_text, &manifests);
    let use_color = !opts.no_color && env::var_os("NO_COLOR").is_none();

    let rendered = if format == OutputFormat::Terminal {
        format_terminal(&report, use_color)
    } else {
        format_report(&report, format)
    };
    print!("{rendered}");

    exit_code_for_verdict(report.verdict, opts.strict)
}

fn cmd_install_hook(args: &[String]) -> ExitCode {
    let mut repo_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" | "-f" => force = true,
            "--repo" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    repo_dir = PathBuf::from(p);
                } else {
                    eprintln!("diffguard install-hook: missing path after --repo");
                    return ExitCode::from(2);
                }
            }
            other => {
                eprintln!("diffguard install-hook: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let git_dir = repo_dir.join(".git");
    if !git_dir.is_dir() {
        eprintln!(
            "diffguard install-hook: no .git directory found at '{}'",
            git_dir.display()
        );
        return ExitCode::from(2);
    }

    let hooks_dir = git_dir.join("hooks");
    if let Err(err) = fs::create_dir_all(&hooks_dir) {
        eprintln!("diffguard install-hook: failed to create hooks dir: {err}");
        return ExitCode::from(2);
    }

    let hook_path = hooks_dir.join("pre-commit");
    if hook_path.exists() && !force {
        if let Ok(existing) = fs::read_to_string(&hook_path) {
            if !existing.contains("DiffGuard") {
                eprintln!(
                    "diffguard install-hook: existing pre-commit hook at '{}' was not created by DiffGuard. Pass --force to overwrite.",
                    hook_path.display()
                );
                return ExitCode::from(1);
            }
        }
    }

    if let Err(err) = fs::write(&hook_path, PRE_COMMIT_HOOK_SCRIPT) {
        eprintln!("diffguard install-hook: failed to write hook: {err}");
        return ExitCode::from(2);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&hook_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&hook_path, perms);
        }
    }

    println!(
        "Installed DiffGuard pre-commit hook at '{}'",
        hook_path.display()
    );
    ExitCode::SUCCESS
}

fn cmd_rules(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json" || a == "json");
    if as_json {
        println!("{}", rules_catalog_to_json_value(None).to_json_pretty());
        return ExitCode::SUCCESS;
    }

    println!("DiffGuard Rule Catalog (v{}):\n", env!("CARGO_PKG_VERSION"));
    for r in rules_catalog() {
        println!(
            "  {:<20} [{:<8} | -{} pts] {}",
            r.id.as_str(),
            r.default_severity.as_str().to_ascii_uppercase(),
            r.default_severity.score_penalty(),
            r.title
        );
        println!("    {}", r.description);
        println!("    Fix: {}\n", r.remediation);
    }
    ExitCode::SUCCESS
}

fn load_diff_input(target: Option<&str>, repo_root: &Path) -> Result<String, String> {
    match target {
        Some("-") => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("Failed reading stdin: {e}"))?;
            Ok(buf)
        }
        Some(path_str) => fs::read_to_string(path_str)
            .map_err(|e| format!("Failed reading diff file '{path_str}': {e}")),
        None => {
            let output = Command::new("git")
                .args(["diff", "HEAD", "--unified=3", "--no-color"])
                .current_dir(repo_root)
                .output()
                .or_else(|_| {
                    Command::new("git")
                        .args(["diff", "--unified=3", "--no-color"])
                        .current_dir(repo_root)
                        .output()
                })
                .map_err(|e| format!("No diff file provided and failed to run git diff: {e}"))?;
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            } else {
                // Fallback to unstaged `git diff` when repo has no HEAD commit yet
                let fallback = Command::new("git")
                    .args(["diff", "--unified=3", "--no-color"])
                    .current_dir(repo_root)
                    .output()
                    .map_err(|e| format!("Failed running git diff: {e}"))?;
                Ok(String::from_utf8_lossy(&fallback.stdout).into_owned())
            }
        }
    }
}

fn load_manifests_from_disk(repo_root: &Path, opts: &ScanCliOpts) -> ManifestContext {
    let read_opt = |explicit: &Option<PathBuf>, default_name: &str| -> Option<String> {
        let candidate = explicit
            .clone()
            .unwrap_or_else(|| repo_root.join(default_name));
        fs::read_to_string(candidate).ok()
    };

    let pkg_json = read_opt(&opts.package_json, "package.json");
    let cargo_toml = read_opt(&opts.cargo_toml, "Cargo.toml");
    let pyproject = read_opt(&opts.pyproject_toml, "pyproject.toml");
    let reqs = read_opt(&opts.requirements_txt, "requirements.txt");

    ManifestContext::from_sources(
        pkg_json.as_deref(),
        cargo_toml.as_deref(),
        pyproject.as_deref(),
        reqs.as_deref(),
    )
}

fn exit_code_for_verdict(verdict: Verdict, strict: bool) -> ExitCode {
    match verdict {
        Verdict::Block => ExitCode::from(1),
        Verdict::Warn if strict => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}

fn print_help() {
    println!(
        "DiffGuard v{} — AI Code Review, Hallucination & Secret Gate

USAGE:
  diffguard <COMMAND> [OPTIONS]

COMMANDS:
  scan [diff_file|-]   Audit a unified diff file, stdin ('-'), or current git working tree
  check-staged         Audit staged git changes ('git diff --cached') for pre-commit gating
  sarif [diff_file|-]  Output OASIS SARIF v2.1.0 report for GitHub Code Scanning
  install-hook         Install DiffGuard into .git/hooks/pre-commit
  rules                Display all 6 deterministic AI safety & hallucination detectors
  mcp                  Start the Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio

OPTIONS:
  -f, --format <FMT>         Output format: terminal | json | markdown | sarif
  -o, --output <FILE>        Write formatted report to a file instead of stdout
      --repo <DIR>           Repository root for manifest auto-discovery (default: '.')
      --package-json <FILE>  Explicit package.json path
      --cargo-toml <FILE>    Explicit Cargo.toml path
      --pyproject-toml <F>   Explicit pyproject.toml path
      --requirements-txt <F> Explicit requirements.txt path
      --strict               Exit with code 1 on WARN as well as BLOCK
      --no-color             Disable ANSI colors in terminal output
  -h, --help                 Print help information
  -V, --version              Print version",
        env!("CARGO_PKG_VERSION")
    );
}

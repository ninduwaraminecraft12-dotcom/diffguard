#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { resolve, join } from "node:path";
import { loadDiffGuardWasm } from "../js/index.mjs";

const VERSION = "0.1.0";

const PRE_COMMIT_HOOK_SCRIPT = `#!/usr/bin/env sh
# Managed by DiffGuard — AI Code Review, Hallucination & Secret Gate
if command -v diffguard >/dev/null 2>&1; then
  exec diffguard check-staged
elif command -v npx >/dev/null 2>&1; then
  exec npx --no-install diffguard check-staged
else
  echo "diffguard: binary not found in PATH; skipping pre-commit gate." >&2
  exit 0
fi
`;

function printHelp() {
  process.stdout.write(`DiffGuard v${VERSION} (WASM CLI) — AI Code Review, Hallucination & Secret Gate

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
  -V, --version              Print version
`);
}

function parseOpts(args) {
  const opts = {
    target: null,
    repo: process.cwd(),
    packageJson: null,
    cargoToml: null,
    pyprojectToml: null,
    requirementsTxt: null,
    output: null,
    format: null,
    noColor: false,
    strict: false,
    force: false,
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") {
      printHelp();
      process.exit(0);
    } else if (a === "--no-color") {
      opts.noColor = true;
    } else if (a === "--strict") {
      opts.strict = true;
    } else if (a === "--force") {
      opts.force = true;
    } else if (a === "--json") {
      opts.format = "json";
    } else if (a === "--markdown" || a === "--md") {
      opts.format = "markdown";
    } else if (a === "--sarif") {
      opts.format = "sarif";
    } else if (a === "-f" || a === "--format") {
      opts.format = args[++i];
    } else if (a === "-o" || a === "--output") {
      opts.output = args[++i];
    } else if (a === "--repo") {
      opts.repo = resolve(args[++i]);
    } else if (a === "--package-json") {
      opts.packageJson = resolve(args[++i]);
    } else if (a === "--cargo-toml") {
      opts.cargoToml = resolve(args[++i]);
    } else if (a === "--pyproject-toml") {
      opts.pyprojectToml = resolve(args[++i]);
    } else if (a === "--requirements-txt") {
      opts.requirementsTxt = resolve(args[++i]);
    } else if (a.startsWith("-") && a !== "-") {
      throw new Error(`Unknown flag '${a}'`);
    } else if (!opts.target) {
      opts.target = a;
    } else {
      throw new Error(`Unexpected positional argument '${a}'`);
    }
  }
  return opts;
}

function readOptionalFile(explicitPath, repoDir, defaultName) {
  const target = explicitPath ?? join(repoDir, defaultName);
  return existsSync(target) ? readFileSync(target, "utf8") : undefined;
}

function readDiffSource(target, repoDir, stagedOnly = false) {
  if (stagedOnly) {
    return execFileSync("git", ["diff", "--cached", "--unified=3", "--no-color"], {
      cwd: repoDir,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
  }
  if (target === "-") {
    return readFileSync(0, "utf8");
  }
  if (target) {
    return readFileSync(resolve(target), "utf8");
  }
  try {
    return execFileSync("git", ["diff", "HEAD", "--unified=3", "--no-color"], {
      cwd: repoDir,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
  } catch {
    return execFileSync("git", ["diff", "--unified=3", "--no-color"], {
      cwd: repoDir,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
    });
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help" || args[0] === "help") {
    printHelp();
    return;
  }
  if (args[0] === "-V" || args[0] === "--version" || args[0] === "version") {
    process.stdout.write(`diffguard ${VERSION}\n`);
    return;
  }
  if (args[0] === "mcp") {
    await import("./diffguard-mcp.mjs");
    return;
  }

  const dg = await loadDiffGuardWasm();
  const cmd = args[0];
  const rest = args.slice(1);

  if (cmd === "rules") {
    const catalog = dg.listRules();
    if (rest.includes("--json") || rest.includes("json")) {
      process.stdout.write(`${JSON.stringify(catalog, null, 2)}\n`);
    } else {
      process.stdout.write(`DiffGuard Rule Catalog (v${catalog.version}):\n\n`);
      for (const r of catalog.rules) {
        process.stdout.write(
          `  ${r.id.padEnd(20)} [${r.default_severity.toUpperCase().padEnd(8)} | -${r.score_penalty} pts] ${r.title}\n` +
            `    ${r.description}\n` +
            `    Fix: ${r.remediation}\n\n`
        );
      }
    }
    return;
  }

  if (cmd === "install-hook") {
    const opts = parseOpts(rest);
    const gitDir = join(opts.repo, ".git");
    if (!existsSync(gitDir)) {
      process.stderr.write(`diffguard install-hook: no .git directory at '${gitDir}'\n`);
      process.exit(2);
    }
    const hooksDir = join(gitDir, "hooks");
    mkdirSync(hooksDir, { recursive: true });
    const hookPath = join(hooksDir, "pre-commit");
    if (existsSync(hookPath) && !opts.force) {
      const existing = readFileSync(hookPath, "utf8");
      if (!existing.includes("DiffGuard")) {
        process.stderr.write(
          `diffguard install-hook: existing pre-commit hook at '${hookPath}' was not created by DiffGuard. Pass --force to overwrite.\n`
        );
        process.exit(1);
      }
    }
    writeFileSync(hookPath, PRE_COMMIT_HOOK_SCRIPT, "utf8");
    try {
      chmodSync(hookPath, 0o755);
    } catch {
      // chmod is a no-op on Windows NTFS
    }
    process.stdout.write(`Installed DiffGuard pre-commit hook at '${hookPath}'\n`);
    return;
  }

  if (cmd === "scan" || cmd === "check-staged" || cmd === "sarif") {
    const opts = parseOpts(rest);
    const diffText = readDiffSource(opts.target, opts.repo, cmd === "check-staged");
    const manifestOpts = {
      packageJson: readOptionalFile(opts.packageJson, opts.repo, "package.json"),
      cargoToml: readOptionalFile(opts.cargoToml, opts.repo, "Cargo.toml"),
      pyprojectToml: readOptionalFile(opts.pyprojectToml, opts.repo, "pyproject.toml"),
      requirementsTxt: readOptionalFile(opts.requirementsTxt, opts.repo, "requirements.txt"),
    };

    const jsonReport = dg.scanDiff(diffText, { ...manifestOpts, format: "json" });
    const fmt = cmd === "sarif" ? "sarif" : opts.format ?? "terminal";
    const useColor =
      !opts.noColor && !process.env.NO_COLOR && !opts.output && Boolean(process.stdout.isTTY);

    const outputText =
      fmt === "json"
        ? `${JSON.stringify(jsonReport, null, 2)}\n`
        : dg.scanDiff(diffText, { ...manifestOpts, format: fmt, color: useColor });

    if (opts.output) {
      writeFileSync(resolve(opts.output), outputText, "utf8");
    } else {
      process.stdout.write(outputText.endsWith("\n") ? outputText : `${outputText}\n`);
    }

    if (jsonReport.verdict === "BLOCK" || (opts.strict && jsonReport.verdict === "WARN")) {
      process.exit(1);
    }
    return;
  }

  process.stderr.write(`Unknown command '${cmd}'. Run 'diffguard --help' for usage.\n`);
  process.exit(2);
}

main().catch((err) => {
  process.stderr.write(`diffguard error: ${err.message ?? err}\n`);
  process.exit(2);
});

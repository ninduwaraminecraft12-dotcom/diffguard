# DiffGuard

[![CI](https://github.com/ninduwaraminecraft12-dotcom/diffguard/actions/workflows/ci.yml/badge.svg)](https://github.com/ninduwaraminecraft12-dotcom/diffguard/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(std%20only)-brightgreen.svg)

> **Deterministic AI Code Review, Hallucination & Secret Gate for Unified Git Diffs**  
> *100% Pure Rust (`std` only, 0 external crates) • Zero-Import WebAssembly • Native CLI • OASIS SARIF 2.1.0 • Model Context Protocol (MCP) Server*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Rust: Zero Dependencies](https://img.shields.io/badge/Rust-0%20dependencies-orange.svg)](./Cargo.toml)
[![WASM: Zero Imports](https://img.shields.io/badge/WASM-0%20host%20imports-654FF0.svg)](./wasm/diffguard.wasm)
[![MCP: Ready](https://img.shields.io/badge/MCP-JSON--RPC%202.0-00A67E.svg)](#model-context-protocol-mcp-integration)

AI coding agents move fast—and occasionally hallucinate non-existent npm/Cargo/PyPI packages, leave `// ... rest of implementation` or `todo!()` stubs, bypass TLS verification to silence errors, truncate 80% of an existing file, or hardcode live API keys.

**DiffGuard** is an instant, zero-dependency deterministic safety gate that audits unified `git diff` patches and newly generated source files in microseconds—as a **pre-commit hook**, **CI/GitHub Code Scanning SARIF gate**, **zero-import WebAssembly SDK**, or **MCP server** for Claude Code, Cursor, Antigravity, and Windsurf.

---

## Architecture

```text
                        ┌─────────────────────────────────────────┐
                        │           diffguard-core (std)          │
                        │  • Unified Git Diff Parser (line-exact) │
                        │  • RFC 8259 JSON + TOML Manifest Parser │
                        │  • 6 Deterministic Safety Detectors     │
                        │  • Trust Score (0..100) & Gate Verdict  │
                        │  • JSON / Markdown / SARIF 2.1.0 / MCP  │
                        └───────────┬─────────────────┬───────────┘
                                    │                 │
                   ┌────────────────▼───┐         ┌───▼────────────────────┐
                   │   diffguard-cli    │         │    diffguard-wasm      │
                   │ Native binary +    │         │ wasm32-unknown-unknown │
                   │ stdio MCP server   │         │ 0 host imports (~100K) │
                   └────────────────────┘         └───────────┬────────────┘
                                                              │
                                                  ┌───────────▼────────────┐
                                                  │ Node / Bun / Deno /    │
                                                  │ Workers / Browser SDK  │
                                                  │ npx diffguard(-mcp)    │
                                                  └────────────────────────┘
```

---

## The 6 Deterministic AI Safety & Hallucination Detectors

| Rule ID | Default Severity | Penalty | What It Catches |
| :--- | :---: | :---: | :--- |
| `SECRET_LEAK` | **Critical** | `-45` | Hardcoded credentials (`sk-proj-`, `sk-ant-`, `ghp_`, `github_pat_`, `AIza`, `AKIA`, `xoxb-`, `hf_`, `npm_`), PEM private keys, and high-Shannon-entropy secret assignments (automatically redacted in output). |
| `PHANTOM_DEPENDENCY` | **High** | `-30` | Hallucinated or undeclared JS/TS (`import` / `require`), Rust (`use` / `extern crate`), and Python (`import` / `from`) packages cross-checked against `package.json`, `Cargo.toml`, `pyproject.toml`, `requirements.txt`, and stdlib allowlists. |
| `LAZY_PLACEHOLDER` | **Medium** | `-15` | Unfinished AI stubs & elided blocks: `todo!()`, `unimplemented!()`, `raise NotImplementedError`, `throw new Error("not implemented")`, `// ... rest of code`, `# TODO: implement`, `pass # placeholder`. |
| `DANGEROUS_PATTERN` | **High / Critical** | `-30` / `-45` | `eval()`, `new Function()`, SQL string-concatenation/interpolation injection, catastrophic `rm -rf /`, disabled TLS verification (`rejectUnauthorized: false`, `verify=False`), and unjustified Rust `unsafe` pointer/transmute blocks lacking `// SAFETY:`. |
| `DESTRUCTIVE_WIPE` | **High** | `-30` | Accidental AI file overwrites & truncations where `>30` lines and `>70%` of touched lines in a file or hunk are deleted without replacement. |
| `DEBUG_LEFTOVER` | **Low** | `-5` | Stray `dbg!()`, `debugger;`, `breakpoint()`, `pdb.set_trace()`, and `console.log("DEBUG...")` / `print("DEBUG...")` artifacts. |

### Trust Score & Gate Verdict

Every scan starts at a **Trust Score of `100`** and subtracts penalties per finding (clamped to `0..=100`):

- **`PASS`** (Exit `0`): `0` findings (`100/100`).
- **`WARN`** (Exit `0`, or `1` with `--strict`): Medium/Low findings only and Trust Score `>= 60`.
- **`BLOCK`** (Exit `1`): Any **Critical** or **High** finding, or Trust Score `< 60`.

---

## Quick Start

### CLI (`npx` or Native Rust Binary)

```bash
# Audit current working tree git diff (auto-discovers package.json / Cargo.toml / pyproject.toml)
npx diffguard scan

# Audit staged changes before committing
npx diffguard check-staged

# Install automatic .git/hooks/pre-commit gate
npx diffguard install-hook

# Export OASIS SARIF 2.1.0 for GitHub Code Scanning
npx diffguard sarif -o diffguard.sarif

# Pipe an arbitrary patch and render GitHub Markdown
git show HEAD | npx diffguard scan - --format markdown

# List all 6 rules and penalties
npx diffguard rules
```

### Build Native Binary from Source

```bash
cargo build --release
./target/release/diffguard scan
```

---

## Model Context Protocol (MCP) Integration

DiffGuard ships a built-in JSON-RPC 2.0 `stdio` MCP server in both the native binary (`diffguard mcp`) and the zero-import WASM runner (`diffguard-mcp`), exposing 3 deterministic tools:

1. **`diffguard_scan`** — Audits a unified `git diff` string with optional `package_json`, `cargo_toml`, `pyproject_toml`, and `requirements_txt` manifest contents.
2. **`diffguard_check_code`** — Audits a newly generated file (`file_path` + `content`) *before* an AI agent writes or commits it.
3. **`diffguard_rules`** — Returns the rule catalog, severities, Trust Score penalties, and remediation instructions.

### Claude Code / Cursor / Antigravity (`mcpServers` config)

```json
{
  "mcpServers": {
    "diffguard": {
      "command": "node",
      "args": ["/path/to/diffguard/bin/diffguard-mcp.mjs"]
    }
  }
}
```

Or using the native Rust binary:

```json
{
  "mcpServers": {
    "diffguard": {
      "command": "diffguard",
      "args": ["mcp"]
    }
  }
}
```

---

## JavaScript / TypeScript / Edge WASM SDK

Because `wasm/diffguard.wasm` compiles to `wasm32-unknown-unknown` with **zero host imports**, it runs identically in Node.js, Bun, Deno, Cloudflare Workers, and browsers:

```js
import { scanDiff, checkCode, listRules } from "diffguard";

const report = await checkCode(
  "src/payment.ts",
  `import { chargeCard } from "@hallucinated/stripe-v99";
   export const pay = (amt) => chargeCard(amt);`,
  {
    packageJson: JSON.stringify({ dependencies: { stripe: "^17.0.0" } }),
  }
);

console.log(report.verdict);     // "BLOCK"
console.log(report.trust_score); // 70
console.log(report.findings[0]); // { rule_id: "PHANTOM_DEPENDENCY", severity: "high", line: 1, ... }
```

---

## GitHub Actions & Code Scanning (SARIF 2.1.0)

```yaml
name: DiffGuard AI Gate
on: [pull_request]

jobs:
  diffguard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - name: Generate PR diff & run DiffGuard SARIF gate
        run: |
          git diff origin/${{ github.base_ref }}...HEAD > pr.diff
          node ./bin/diffguard.mjs sarif pr.diff -o diffguard.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: diffguard.sarif
```

---

## License

MIT © DiffGuard Contributors

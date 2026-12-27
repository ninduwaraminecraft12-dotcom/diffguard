import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadDiffGuardWasm, scanDiff, checkCode, listRules } from "./index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const WASM_PATH = resolve(ROOT, "wasm", "diffguard.wasm");
const CLI_BIN = resolve(ROOT, "bin", "diffguard.mjs");
const MCP_BIN = resolve(ROOT, "bin", "diffguard-mcp.mjs");

let passed = 0;

async function test(name, fn) {
  await fn();
  passed += 1;
  console.log(`  [PASS] ${name}`);
}

function runNodeProcess(scriptPath, args = [], stdinData = "") {
  return new Promise((resolveProc, rejectProc) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd: ROOT,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", rejectProc);
    child.on("close", (code) => {
      resolveProc({ code, stdout, stderr });
    });
    if (stdinData) {
      child.stdin.write(stdinData);
    }
    child.stdin.end();
  });
}

console.log("=== DiffGuard End-to-End WASM, Detector, SARIF & MCP Verification ===\n");

// 1. Zero-import WASM binary validation
await test("Zero-import WASM ABI verification (imports === 0)", async () => {
  const bytes = readFileSync(WASM_PATH);
  assert.ok(bytes.byteLength > 1024, "WASM binary should be non-empty");
  const mod = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(mod);
  assert.equal(imports.length, 0, `Expected 0 WASM imports, got ${JSON.stringify(imports)}`);
  const exports = WebAssembly.Module.exports(mod).map((e) => e.name);
  for (const required of [
    "memory",
    "dg_alloc",
    "dg_free",
    "dg_scan_json",
    "dg_check_code_json",
    "dg_rules_json",
    "dg_mcp_handle",
  ]) {
    assert.ok(exports.includes(required), `Missing required WASM export '${required}'`);
  }
});

// 2. Clean diff -> PASS (100/100)
await test("Clean unified diff scores 100/100 and returns PASS", async () => {
  const cleanDiff = [
    "diff --git a/src/math.ts b/src/math.ts",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/src/math.ts",
    "@@ -0,0 +1,6 @@",
    "+import { createHash } from 'node:crypto';",
    "+import { z } from 'zod';",
    "+",
    "+export function sha256Hex(input: string): string {",
    "+  return createHash('sha256').update(z.string().parse(input)).digest('hex');",
    "+}",
  ].join("\n");

  const pkgJson = JSON.stringify({
    name: "demo-app",
    dependencies: { zod: "^3.23.8" },
  });

  const report = await scanDiff(cleanDiff, { packageJson: pkgJson });
  assert.equal(report.verdict, "PASS");
  assert.equal(report.trust_score, 100);
  assert.equal(report.findings.length, 0);
  assert.equal(report.stats.files_changed, 1);
  assert.equal(report.stats.lines_added, 6);
});

// 3. Hardcoded secret leak -> BLOCK + redacted snippet
await test("SECRET_LEAK detects hardcoded API key, triggers BLOCK, and redacts token", async () => {
  // Construct fake test token dynamically so source repo itself has no literal secret string
  const fakeKey = ["sk", "proj", "9fK3mP8xQ2vL7nR4wT6yB1cZ5hJ0dG8sA3uE"].join("-");
  const secretDiff = [
    "diff --git a/src/client.ts b/src/client.ts",
    "--- a/src/client.ts",
    "+++ b/src/client.ts",
    "@@ -1,2 +1,3 @@",
    " export const endpoint = 'https://api.example.com';",
    `+const OPENAI_KEY = "${fakeKey}";`,
    " export default endpoint;",
  ].join("\n");

  const report = await scanDiff(secretDiff);
  assert.equal(report.verdict, "BLOCK");
  assert.equal(report.trust_score, 55);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].rule_id, "SECRET_LEAK");
  assert.equal(report.findings[0].severity, "critical");
  assert.equal(report.findings[0].line, 2);
  assert.ok(
    !report.findings[0].snippet.includes(fakeKey),
    "Raw secret must be redacted in finding snippet"
  );
  assert.ok(report.findings[0].snippet.includes("REDACTED"));
});

// 4. Phantom npm, Cargo, and Python dependency detection -> BLOCK
await test("PHANTOM_DEPENDENCY catches hallucinated npm, Cargo, and Python imports -> BLOCK", async () => {
  const multiLangDiff = [
    "diff --git a/src/agent.ts b/src/agent.ts",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/src/agent.ts",
    "@@ -0,0 +1,3 @@",
    "+import { readFile } from 'node:fs/promises';",
    "+import { magicAudit } from '@ai-hallucinated/turbo-sdk';",
    "+export const run = () => magicAudit(readFile);",
    "diff --git a/src/engine.rs b/src/engine.rs",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/src/engine.rs",
    "@@ -0,0 +1,4 @@",
    "+use std::collections::HashMap;",
    "+use serde_json::Value;",
    "+use quantum_hyper_parser::parse_ast;",
    "+pub fn check() { let _ = parse_ast(); }",
    "diff --git a/app.py b/app.py",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/app.py",
    "@@ -0,0 +1,3 @@",
    "+import json",
    "+import requests",
    "+from neural_ghost_framework import AutoPipeline",
  ].join("\n");

  const packageJson = JSON.stringify({
    dependencies: { react: "^19.0.0" },
  });
  const cargoToml = [
    "[package]",
    'name = "demo-rs"',
    'version = "0.1.0"',
    "[dependencies]",
    'serde-json = "1.0"',
  ].join("\n");
  const pyprojectToml = [
    "[project]",
    'name = "demo-py"',
    'dependencies = ["requests>=2.31.0"]',
  ].join("\n");

  const report = await scanDiff(multiLangDiff, {
    packageJson,
    cargoToml,
    pyprojectToml,
  });

  assert.equal(report.verdict, "BLOCK");
  const phantomFindings = report.findings.filter((f) => f.rule_id === "PHANTOM_DEPENDENCY");
  assert.equal(phantomFindings.length, 3);
  const messages = phantomFindings.map((f) => f.message).join("\n");
  assert.ok(messages.includes("@ai-hallucinated/turbo-sdk"));
  assert.ok(messages.includes("quantum_hyper_parser"));
  assert.ok(messages.includes("neural_ghost_framework"));
});

// 5. Lazy stub, dangerous pattern, destructive wipe, and debug leftover detectors
await test("Detects LAZY_PLACEHOLDER, DANGEROUS_PATTERN, DESTRUCTIVE_WIPE, and DEBUG_LEFTOVER", async () => {
  // Check LAZY_PLACEHOLDER + DEBUG_LEFTOVER -> WARN
  const lazyReport = await checkCode(
    "src/handler.rs",
    [
      "pub fn process_order(id: u64) {",
      "    dbg!(id);",
      "    // ... rest of implementation",
      "    todo!(\"finish payment logic\")",
      "}",
    ].join("\n")
  );
  assert.equal(lazyReport.verdict, "WARN");
  const lazyRules = new Set(lazyReport.findings.map((f) => f.rule_id));
  assert.ok(lazyRules.has("LAZY_PLACEHOLDER"));
  assert.ok(lazyRules.has("DEBUG_LEFTOVER"));

  // Check DANGEROUS_PATTERN (SQL injection + TLS bypass) -> BLOCK
  const dangerReport = await checkCode(
    "src/db.ts",
    [
      "export async function findUser(db: any, email: string) {",
      "  const tlsOpts = { rejectUnauthorized: false };",
      "  return db.query(`SELECT * FROM users WHERE email = '${email}'`, tlsOpts);",
      "}",
    ].join("\n")
  );
  assert.equal(dangerReport.verdict, "BLOCK");
  assert.equal(
    dangerReport.findings.filter((f) => f.rule_id === "DANGEROUS_PATTERN").length,
    2
  );

  // Check DESTRUCTIVE_WIPE (>30 lines removed, >70% deletion ratio) -> BLOCK
  const removedLines = Array.from({ length: 40 }, (_, i) => `-const line${i} = ${i};`).join("\n");
  const wipeDiff = [
    "diff --git a/src/core.ts b/src/core.ts",
    "--- a/src/core.ts",
    "+++ b/src/core.ts",
    "@@ -1,40 +1,2 @@",
    removedLines,
    "+export const stub = true;",
    "+export default stub;",
  ].join("\n");
  const wipeReport = await scanDiff(wipeDiff);
  assert.equal(wipeReport.verdict, "BLOCK");
  assert.ok(wipeReport.findings.some((f) => f.rule_id === "DESTRUCTIVE_WIPE"));
});

// 6. SARIF 2.1.0 & Markdown output validation
await test("Generates valid OASIS SARIF 2.1.0 and Markdown reports", async () => {
  const diff = [
    "diff --git a/src/app.js b/src/app.js",
    "--- a/src/app.js",
    "+++ b/src/app.js",
    "@@ -1,1 +1,2 @@",
    " const x = 1;",
    "+eval(userInput);",
  ].join("\n");

  const sarifRaw = await scanDiff(diff, { format: "sarif" });
  const sarif = JSON.parse(sarifRaw);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "DiffGuard");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 6);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, "DANGEROUS_PATTERN");
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "src/app.js"
  );
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine,
    2
  );

  const md = await scanDiff(diff, { format: "markdown" });
  assert.ok(md.includes("## DiffGuard Audit Report — `BLOCK`"));
  assert.ok(md.includes("`DANGEROUS_PATTERN`"));
});

// 7. Rules catalog API
await test("listRules() exposes all 6 deterministic detectors", async () => {
  const catalog = await listRules();
  assert.equal(catalog.tool, "DiffGuard");
  assert.equal(catalog.rules.length, 6);
});

// 8. CLI binary (`bin/diffguard.mjs`) exit codes
await test("CLI wrapper returns exit code 0 on PASS and exit code 1 on BLOCK", async () => {
  const okDiff = [
    "diff --git a/hello.js b/hello.js",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/hello.js",
    "@@ -0,0 +1,1 @@",
    "+export const answer = 42;",
  ].join("\n");
  const okRes = await runNodeProcess(CLI_BIN, ["scan", "-", "--format", "json"], okDiff);
  assert.equal(okRes.code, 0);
  assert.equal(JSON.parse(okRes.stdout).verdict, "PASS");

  const badDiff = [
    "diff --git a/bad.js b/bad.js",
    "new file mode 100644",
    "--- /dev/null",
    "+++ b/bad.js",
    "@@ -0,0 +1,1 @@",
    "+eval(untrustedPayload);",
  ].join("\n");
  const badRes = await runNodeProcess(CLI_BIN, ["scan", "-", "--format", "json"], badDiff);
  assert.equal(badRes.code, 1);
  assert.equal(JSON.parse(badRes.stdout).verdict, "BLOCK");
});

// 9. MCP stdio server (`bin/diffguard-mcp.mjs`) end-to-end JSON-RPC 2.0 session
await test("MCP stdio server handles initialize, tools/list, and tools/call end-to-end", async () => {
  const requests = [
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "e2e-test", version: "1.0.0" },
      },
    }),
    // Notification (no id) -> must produce NO response line
    JSON.stringify({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "diffguard_check_code",
        arguments: {
          file_path: "src/index.ts",
          content: "import { ghost } from 'nonexistent-ai-pkg';\nexport const x = ghost();\n",
          package_json: JSON.stringify({ dependencies: { zod: "^3.23.0" } }),
        },
      },
    }),
    JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "diffguard_rules",
        arguments: {},
      },
    }),
  ].join("\n") + "\n";

  const mcpRes = await runNodeProcess(MCP_BIN, [], requests);
  assert.equal(mcpRes.code, 0, `MCP stderr: ${mcpRes.stderr}`);

  const lines = mcpRes.stdout
    .trim()
    .split("\n")
    .filter((l) => l.trim().length > 0)
    .map((l) => JSON.parse(l));

  assert.equal(lines.length, 4, "Notification must not emit a response frame");
  assert.equal(lines[0].id, 1);
  assert.equal(lines[0].result.serverInfo.name, "diffguard");

  assert.equal(lines[1].id, 2);
  const toolNames = lines[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, ["diffguard_scan", "diffguard_check_code", "diffguard_rules"]);

  assert.equal(lines[2].id, 3);
  assert.equal(lines[2].result.isError, false);
  const checkPayload = JSON.parse(lines[2].result.content[0].text);
  assert.equal(checkPayload.verdict, "BLOCK");
  assert.equal(checkPayload.findings[0].rule_id, "PHANTOM_DEPENDENCY");

  assert.equal(lines[3].id, 4);
  const rulesPayload = JSON.parse(lines[3].result.content[0].text);
  assert.equal(rulesPayload.rules.length, 6);
});

const dg = await loadDiffGuardWasm();
assert.ok(dg);

console.log(`\nAll ${passed} end-to-end verification suites passed!`);

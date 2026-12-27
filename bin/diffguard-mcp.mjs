#!/usr/bin/env node
import { createInterface } from "node:readline";
import { loadDiffGuardWasm } from "../js/index.mjs";

const dg = await loadDiffGuardWasm();

const rl = createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

for await (const line of rl) {
  const trimmed = line.trim();
  if (!trimmed) {
    continue;
  }
  const response = dg.handleMcpMessage(trimmed);
  if (response !== null && response.length > 0) {
    process.stdout.write(`${response}\n`);
  }
}

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_WASM_PATH = resolve(__dirname, "..", "wasm", "diffguard.wasm");

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8");

let cachedInstancePromise = null;

/**
 * Loads and instantiates the zero-import DiffGuard WebAssembly module.
 * @param {BufferSource} [wasmBytes] Optional raw `.wasm` bytes (defaults to `wasm/diffguard.wasm`).
 */
export async function loadDiffGuardWasm(wasmBytes) {
  if (!wasmBytes && cachedInstancePromise) {
    return cachedInstancePromise;
  }

  const initPromise = (async () => {
    const bytes = wasmBytes ?? readFileSync(DEFAULT_WASM_PATH);
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      throw new Error(
        `Expected zero-import WASM module, found ${imports.length} imports`
      );
    }
    const instance = await WebAssembly.instantiate(mod, {});
    return createBindingWrapper(instance.exports);
  })();

  if (!wasmBytes) {
    cachedInstancePromise = initPromise;
  }
  return initPromise;
}

function createBindingWrapper(exports) {
  const {
    memory,
    dg_alloc,
    dg_free,
    dg_result_ptr,
    dg_result_len,
    dg_scan_json,
    dg_check_code_json,
    dg_rules_json,
    dg_mcp_handle,
  } = exports;

  function callWithString(fn, payloadStr) {
    const encoded = encoder.encode(payloadStr);
    const len = encoded.byteLength;
    const ptr = len > 0 ? dg_alloc(len) : 0;
    if (len > 0 && ptr === 0) {
      throw new Error("DiffGuard WASM allocation failed");
    }
    try {
      if (len > 0) {
        new Uint8Array(memory.buffer, ptr, len).set(encoded);
      }
      const outLen = fn(ptr, len);
      if (outLen === 0) {
        return "";
      }
      const outPtr = dg_result_ptr();
      const actualLen = dg_result_len();
      const slice = new Uint8Array(memory.buffer, outPtr, actualLen);
      return decoder.decode(slice);
    } finally {
      if (len > 0 && ptr !== 0) {
        dg_free(ptr, len);
      }
    }
  }

  return {
    exports,

    /**
     * Audits a unified git diff patch.
     * @param {string} diff Unified git diff string.
     * @param {object} [options] Optional manifests and format (`packageJson`, `cargoToml`, `pyprojectToml`, `requirementsTxt`, `format`, `color`).
     */
    scanDiff(diff, options = {}) {
      const req = {
        diff: String(diff ?? ""),
        package_json: options.packageJson ?? options.package_json,
        cargo_toml: options.cargoToml ?? options.cargo_toml,
        pyproject_toml: options.pyprojectToml ?? options.pyproject_toml,
        requirements_txt: options.requirementsTxt ?? options.requirements_txt,
        format: options.format ?? "json",
        color: Boolean(options.color),
      };
      const raw = callWithString(dg_scan_json, JSON.stringify(req));
      return (options.format ?? "json") === "json" ? JSON.parse(raw) : raw;
    },

    /**
     * Audits a newly written or updated source file before staging/committing.
     * @param {string} filePath Relative file path (e.g. `src/api.ts`, `src/lib.rs`, `main.py`).
     * @param {string} content Full file content.
     * @param {object} [options] Optional manifests and format.
     */
    checkCode(filePath, content, options = {}) {
      const req = {
        file_path: String(filePath ?? ""),
        content: String(content ?? ""),
        package_json: options.packageJson ?? options.package_json,
        cargo_toml: options.cargoToml ?? options.cargo_toml,
        pyproject_toml: options.pyprojectToml ?? options.pyproject_toml,
        requirements_txt: options.requirementsTxt ?? options.requirements_txt,
        format: options.format ?? "json",
        color: Boolean(options.color),
      };
      const raw = callWithString(dg_check_code_json, JSON.stringify(req));
      return (options.format ?? "json") === "json" ? JSON.parse(raw) : raw;
    },

    /**
     * Returns the catalog of all 6 deterministic DiffGuard detectors.
     */
    listRules() {
      dg_rules_json();
      const outPtr = dg_result_ptr();
      const outLen = dg_result_len();
      const text = decoder.decode(new Uint8Array(memory.buffer, outPtr, outLen));
      return JSON.parse(text);
    },

    /**
     * Handles a single JSON-RPC 2.0 MCP message string, returning `null` for notifications.
     * @param {string} rawJsonRpc
     * @returns {string | null}
     */
    handleMcpMessage(rawJsonRpc) {
      const resp = callWithString(dg_mcp_handle, String(rawJsonRpc ?? ""));
      return resp.length > 0 ? resp : null;
    },
  };
}

export async function scanDiff(diff, options = {}) {
  const dg = await loadDiffGuardWasm();
  return dg.scanDiff(diff, options);
}

export async function checkCode(filePath, content, options = {}) {
  const dg = await loadDiffGuardWasm();
  return dg.checkCode(filePath, content, options);
}

export async function listRules() {
  const dg = await loadDiffGuardWasm();
  return dg.listRules();
}

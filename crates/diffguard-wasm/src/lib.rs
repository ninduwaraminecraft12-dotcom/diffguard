//! Zero-import WebAssembly bindings (`wasm32-unknown-unknown`) for DiffGuard.
//!
//! Exports a minimal linear-memory ABI requiring zero host imports (`WebAssembly.Module.imports(m).length === 0`),
//! usable identically in Node.js, Deno, Bun, Cloudflare Workers, and browsers.

use std::alloc::{alloc, dealloc, Layout};
use std::slice;
use std::sync::Mutex;

use diffguard_core::json::{parse_json, JsonValue};
use diffguard_core::mcp::{handle_mcp_message, manifests_from_json_args};
use diffguard_core::report::{
    format_report, format_terminal, rules_catalog_to_json_value, OutputFormat,
};
use diffguard_core::{check_code, scan_diff};

static RESULT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn store_result(text: String) -> usize {
    let bytes = text.into_bytes();
    let len = bytes.len();
    if let Ok(mut guard) = RESULT_BUF.lock() {
        *guard = bytes;
    }
    len
}

fn store_error_json(msg: &str) -> usize {
    let err_obj = JsonValue::object(vec![("error", JsonValue::String(msg.to_string()))]);
    store_result(err_obj.to_json_string())
}

/// Allocates `size` bytes in WASM linear memory for passing UTF-8 strings from the host.
#[no_mangle]
pub extern "C" fn dg_alloc(size: usize) -> *mut u8 {
    if size == 0 {
        return std::ptr::null_mut();
    }
    let Ok(layout) = Layout::from_size_align(size, 1) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero `size` and valid alignment 1.
    unsafe { alloc(layout) }
}

/// Frees `size` bytes previously allocated with [`dg_alloc`].
///
/// # Safety
/// `ptr` must have been allocated by [`dg_alloc`] with the exact same `size`.
#[no_mangle]
pub unsafe extern "C" fn dg_free(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(size, 1) {
        // SAFETY: Caller guarantees `ptr` was allocated via `dg_alloc(size)`.
        unsafe { dealloc(ptr, layout) };
    }
}

/// Returns the pointer to the latest serialized result buffer in WASM linear memory.
#[no_mangle]
pub extern "C" fn dg_result_ptr() -> *const u8 {
    match RESULT_BUF.lock() {
        Ok(guard) => guard.as_ptr(),
        Err(_) => std::ptr::null(),
    }
}

/// Returns the byte length of the latest serialized result buffer.
#[no_mangle]
pub extern "C" fn dg_result_len() -> usize {
    match RESULT_BUF.lock() {
        Ok(guard) => guard.len(),
        Err(_) => 0,
    }
}

/// Audits a unified diff passed via a JSON envelope `{ diff, package_json?, cargo_toml?, pyproject_toml?, requirements_txt?, format?, color? }`.
/// Writes the formatted output into `RESULT_BUF` and returns its byte length.
///
/// # Safety
/// `req_ptr` must reference `req_len` readable bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn dg_scan_json(req_ptr: *const u8, req_len: usize) -> usize {
    // SAFETY: Host passes a valid `(req_ptr, req_len)` slice allocated via `dg_alloc`.
    let slice = unsafe { read_input_slice(req_ptr, req_len) };
    let Ok(input_str) = std::str::from_utf8(slice) else {
        return store_error_json("Request payload is not valid UTF-8");
    };
    let Ok(req) = parse_json(input_str) else {
        return store_error_json("Request payload is not valid JSON");
    };
    let Some(diff_text) = req.get("diff").and_then(JsonValue::as_str) else {
        return store_error_json("Missing required 'diff' string field");
    };

    let manifests = manifests_from_json_args(&req);
    let report = scan_diff(diff_text, &manifests);
    let rendered = render_with_req_options(&report, &req);
    store_result(rendered)
}

/// Audits a source file passed via a JSON envelope `{ file_path, content, package_json?, cargo_toml?, pyproject_toml?, requirements_txt?, format?, color? }`.
/// Writes the formatted output into `RESULT_BUF` and returns its byte length.
///
/// # Safety
/// `req_ptr` must reference `req_len` readable bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn dg_check_code_json(req_ptr: *const u8, req_len: usize) -> usize {
    // SAFETY: Host passes a valid `(req_ptr, req_len)` slice allocated via `dg_alloc`.
    let slice = unsafe { read_input_slice(req_ptr, req_len) };
    let Ok(input_str) = std::str::from_utf8(slice) else {
        return store_error_json("Request payload is not valid UTF-8");
    };
    let Ok(req) = parse_json(input_str) else {
        return store_error_json("Request payload is not valid JSON");
    };
    let Some(file_path) = req.get("file_path").and_then(JsonValue::as_str) else {
        return store_error_json("Missing required 'file_path' string field");
    };
    let Some(content) = req.get("content").and_then(JsonValue::as_str) else {
        return store_error_json("Missing required 'content' string field");
    };

    let manifests = manifests_from_json_args(&req);
    let report = check_code(file_path, content, &manifests);
    let rendered = render_with_req_options(&report, &req);
    store_result(rendered)
}

/// Writes the DiffGuard 6-rule catalog JSON into `RESULT_BUF` and returns its byte length.
#[no_mangle]
pub extern "C" fn dg_rules_json() -> usize {
    let json = rules_catalog_to_json_value(None).to_json_pretty();
    store_result(json)
}

/// Processes a single JSON-RPC 2.0 MCP message and stores the response JSON line in `RESULT_BUF`.
/// Returns `0` when the message is a notification requiring no response.
///
/// # Safety
/// `req_ptr` must reference `req_len` readable bytes in WASM linear memory.
#[no_mangle]
pub unsafe extern "C" fn dg_mcp_handle(req_ptr: *const u8, req_len: usize) -> usize {
    // SAFETY: Host passes a valid `(req_ptr, req_len)` slice allocated via `dg_alloc`.
    let slice = unsafe { read_input_slice(req_ptr, req_len) };
    let Ok(input_str) = std::str::from_utf8(slice) else {
        return 0;
    };
    match handle_mcp_message(input_str) {
        Some(resp) => store_result(resp),
        None => {
            let _ = store_result(String::new());
            0
        }
    }
}

unsafe fn read_input_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: Validated non-null pointer with host-provided byte length.
        unsafe { slice::from_raw_parts(ptr, len) }
    }
}

fn render_with_req_options(report: &diffguard_core::AuditReport, req: &JsonValue) -> String {
    let fmt = req
        .get("format")
        .and_then(JsonValue::as_str)
        .and_then(OutputFormat::from_name)
        .unwrap_or(OutputFormat::JsonPretty);
    let color = req
        .get("color")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    if fmt == OutputFormat::Terminal {
        format_terminal(report, color)
    } else {
        format_report(report, fmt)
    }
}

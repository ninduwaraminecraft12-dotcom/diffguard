//! Model Context Protocol (MCP) JSON-RPC 2.0 server engine (`stdio` + WASM transport).
//!
//! Exposes 3 deterministic tools for AI coding agents (Claude Code, Cursor, Antigravity, Windsurf):
//! - `diffguard_scan`: Audits a unified git diff against project manifests.
//! - `diffguard_check_code`: Audits newly written source code before writing/staging.
//! - `diffguard_rules`: Lists all active DiffGuard rules, severities, and remediations.

use std::io::{self, BufRead, Write};

use crate::json::{parse_json, JsonValue};
use crate::manifests::ManifestContext;
use crate::report::{format_report, rules_catalog_to_json_value, OutputFormat};
use crate::{check_code, scan_diff};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// Processes a single JSON-RPC 2.0 request or notification payload.
/// Returns `Some(json_response_line)` for requests with an `id` (or parse errors),
/// and `None` for JSON-RPC notifications (such as `notifications/initialized`).
pub fn handle_mcp_message(raw_message: &str) -> Option<String> {
    let trimmed = raw_message.trim();
    if trimmed.is_empty() {
        return None;
    }

    let msg = match parse_json(trimmed) {
        Ok(v) => v,
        Err(err) => {
            let resp = jsonrpc_error(
                JsonValue::Null,
                -32700,
                &format!("Invalid JSON payload: {err}"),
            );
            return Some(resp.to_json_string());
        }
    };

    let id_opt = msg.get("id").cloned();
    let method = match msg.get("method").and_then(JsonValue::as_str) {
        Some(m) => m,
        None => {
            let id = id_opt.unwrap_or(JsonValue::Null);
            let resp = jsonrpc_error(id, -32600, "Missing 'method' field in JSON-RPC request");
            return Some(resp.to_json_string());
        }
    };

    // Notifications (no `id` field) must not receive a response frame in MCP
    let id = id_opt?;

    let params = msg.get("params");
    let response = dispatch_method(id, method, params);
    Some(response.to_json_string())
}

fn dispatch_method(id: JsonValue, method: &str, params: Option<&JsonValue>) -> JsonValue {
    match method {
        "initialize" => {
            let client_version = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(JsonValue::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let negotiated = match client_version {
                "2024-11-05" | "2025-03-26" | "2025-06-18" => client_version,
                _ => DEFAULT_PROTOCOL_VERSION,
            };
            jsonrpc_result(
                id,
                JsonValue::object(vec![
                    ("protocolVersion", JsonValue::String(negotiated.to_string())),
                    (
                        "capabilities",
                        JsonValue::object(vec![("tools", JsonValue::object(vec![]))]),
                    ),
                    (
                        "serverInfo",
                        JsonValue::object(vec![
                            ("name", JsonValue::String("diffguard".to_string())),
                            (
                                "version",
                                JsonValue::String(env!("CARGO_PKG_VERSION").to_string()),
                            ),
                        ]),
                    ),
                ]),
            )
        }
        "ping" => jsonrpc_result(id, JsonValue::object(vec![])),
        "tools/list" => jsonrpc_result(id, JsonValue::object(vec![("tools", tool_definitions())])),
        "tools/call" => handle_tool_call(id, params),
        _ => jsonrpc_error(id, -32601, &format!("Method not found: {method}")),
    }
}

fn handle_tool_call(id: JsonValue, params: Option<&JsonValue>) -> JsonValue {
    let Some(params) = params else {
        return jsonrpc_error(id, -32602, "Missing 'params' object for tools/call");
    };
    let Some(tool_name) = params.get("name").and_then(JsonValue::as_str) else {
        return jsonrpc_error(id, -32602, "Missing tool 'name' in tools/call");
    };
    let empty_args = JsonValue::object(vec![]);
    let args = params.get("arguments").unwrap_or(&empty_args);

    match tool_name {
        "diffguard_scan" => {
            let Some(diff_text) = args.get("diff").and_then(JsonValue::as_str) else {
                return tool_error_result(
                    id,
                    "Missing required string argument 'diff' for diffguard_scan.",
                );
            };
            let manifests = manifests_from_json_args(args);
            let out_fmt = args
                .get("format")
                .and_then(JsonValue::as_str)
                .and_then(OutputFormat::from_name)
                .unwrap_or(OutputFormat::JsonPretty);

            let report = scan_diff(diff_text, &manifests);
            let rendered = format_report(&report, out_fmt);
            tool_text_result(id, rendered, false)
        }
        "diffguard_check_code" => {
            let Some(file_path) = args.get("file_path").and_then(JsonValue::as_str) else {
                return tool_error_result(
                    id,
                    "Missing required string argument 'file_path' for diffguard_check_code.",
                );
            };
            let Some(content) = args.get("content").and_then(JsonValue::as_str) else {
                return tool_error_result(
                    id,
                    "Missing required string argument 'content' for diffguard_check_code.",
                );
            };
            let manifests = manifests_from_json_args(args);
            let out_fmt = args
                .get("format")
                .and_then(JsonValue::as_str)
                .and_then(OutputFormat::from_name)
                .unwrap_or(OutputFormat::JsonPretty);

            let report = check_code(file_path, content, &manifests);
            let rendered = format_report(&report, out_fmt);
            tool_text_result(id, rendered, false)
        }
        "diffguard_rules" => {
            let filter = args.get("rule_id").and_then(JsonValue::as_str);
            let catalog_json = rules_catalog_to_json_value(filter).to_json_pretty();
            tool_text_result(id, catalog_json, false)
        }
        _ => jsonrpc_error(id, -32602, &format!("Unknown tool: {tool_name}")),
    }
}

pub fn manifests_from_json_args(args: &JsonValue) -> ManifestContext {
    ManifestContext::from_sources(
        args.get("package_json").and_then(JsonValue::as_str),
        args.get("cargo_toml").and_then(JsonValue::as_str),
        args.get("pyproject_toml").and_then(JsonValue::as_str),
        args.get("requirements_txt").and_then(JsonValue::as_str),
    )
}

fn tool_text_result(id: JsonValue, text: String, is_error: bool) -> JsonValue {
    jsonrpc_result(
        id,
        JsonValue::object(vec![
            (
                "content",
                JsonValue::Array(vec![JsonValue::object(vec![
                    ("type", JsonValue::String("text".to_string())),
                    ("text", JsonValue::String(text)),
                ])]),
            ),
            ("isError", JsonValue::Bool(is_error)),
        ]),
    )
}

fn tool_error_result(id: JsonValue, message: &str) -> JsonValue {
    tool_text_result(id, message.to_string(), true)
}

fn jsonrpc_result(id: JsonValue, result: JsonValue) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::String("2.0".to_string())),
        ("id", id),
        ("result", result),
    ])
}

fn jsonrpc_error(id: JsonValue, code: i64, message: &str) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::String("2.0".to_string())),
        ("id", id),
        (
            "error",
            JsonValue::object(vec![
                ("code", JsonValue::Number(code as f64)),
                ("message", JsonValue::String(message.to_string())),
            ]),
        ),
    ])
}

fn tool_definitions() -> JsonValue {
    let manifest_props = || {
        vec![
            (
                "package_json",
                JsonValue::object(vec![
                    ("type", JsonValue::String("string".to_string())),
                    (
                        "description",
                        JsonValue::String(
                            "Optional package.json contents to verify JS/TS npm imports against hallucinated packages."
                                .to_string(),
                        ),
                    ),
                ]),
            ),
            (
                "cargo_toml",
                JsonValue::object(vec![
                    ("type", JsonValue::String("string".to_string())),
                    (
                        "description",
                        JsonValue::String(
                            "Optional Cargo.toml contents to verify Rust crate imports against hallucinated crates."
                                .to_string(),
                        ),
                    ),
                ]),
            ),
            (
                "pyproject_toml",
                JsonValue::object(vec![
                    ("type", JsonValue::String("string".to_string())),
                    (
                        "description",
                        JsonValue::String(
                            "Optional pyproject.toml contents to verify Python imports against hallucinated packages."
                                .to_string(),
                        ),
                    ),
                ]),
            ),
            (
                "requirements_txt",
                JsonValue::object(vec![
                    ("type", JsonValue::String("string".to_string())),
                    (
                        "description",
                        JsonValue::String(
                            "Optional requirements.txt contents to verify Python imports."
                                .to_string(),
                        ),
                    ),
                ]),
            ),
            (
                "format",
                JsonValue::object(vec![
                    ("type", JsonValue::String("string".to_string())),
                    (
                        "enum",
                        JsonValue::Array(vec![
                            JsonValue::String("json".to_string()),
                            JsonValue::String("markdown".to_string()),
                            JsonValue::String("sarif".to_string()),
                        ]),
                    ),
                    (
                        "description",
                        JsonValue::String(
                            "Output report format (default: 'json').".to_string(),
                        ),
                    ),
                ]),
            ),
        ]
    };

    let mut scan_props = vec![(
        "diff",
        JsonValue::object(vec![
            ("type", JsonValue::String("string".to_string())),
            (
                "description",
                JsonValue::String("Unified git diff patch text to audit.".to_string()),
            ),
        ]),
    )];
    scan_props.extend(manifest_props());

    let mut check_props = vec![
        (
            "file_path",
            JsonValue::object(vec![
                ("type", JsonValue::String("string".to_string())),
                (
                    "description",
                    JsonValue::String(
                        "Relative path of the source file (e.g. 'src/auth.ts', 'src/lib.rs', 'app.py')."
                            .to_string(),
                    ),
                ),
            ]),
        ),
        (
            "content",
            JsonValue::object(vec![
                ("type", JsonValue::String("string".to_string())),
                (
                    "description",
                    JsonValue::String("Full source code content to inspect.".to_string()),
                ),
            ]),
        ),
    ];
    check_props.extend(manifest_props());

    JsonValue::Array(vec![
        JsonValue::object(vec![
            ("name", JsonValue::String("diffguard_scan".to_string())),
            (
                "description",
                JsonValue::String(
                    "Audits a unified git diff for hardcoded secrets, hallucinated dependencies, lazy AI stubs, dangerous patterns, destructive wipes, and debug leftovers. Returns Trust Score (0-100) and PASS/WARN/BLOCK verdict."
                        .to_string(),
                ),
            ),
            (
                "inputSchema",
                JsonValue::object(vec![
                    ("type", JsonValue::String("object".to_string())),
                    ("properties", JsonValue::object(scan_props)),
                    (
                        "required",
                        JsonValue::Array(vec![JsonValue::String("diff".to_string())]),
                    ),
                ]),
            ),
        ]),
        JsonValue::object(vec![
            (
                "name",
                JsonValue::String("diffguard_check_code".to_string()),
            ),
            (
                "description",
                JsonValue::String(
                    "Audits a newly generated or modified source file before committing, verifying imports against project manifests and checking for secrets, stubs, and unsafe patterns."
                        .to_string(),
                ),
            ),
            (
                "inputSchema",
                JsonValue::object(vec![
                    ("type", JsonValue::String("object".to_string())),
                    ("properties", JsonValue::object(check_props)),
                    (
                        "required",
                        JsonValue::Array(vec![
                            JsonValue::String("file_path".to_string()),
                            JsonValue::String("content".to_string()),
                        ]),
                    ),
                ]),
            ),
        ]),
        JsonValue::object(vec![
            ("name", JsonValue::String("diffguard_rules".to_string())),
            (
                "description",
                JsonValue::String(
                    "Lists all 6 deterministic DiffGuard rules, default severities, Trust Score penalties, and remediation guidance."
                        .to_string(),
                ),
            ),
            (
                "inputSchema",
                JsonValue::object(vec![
                    ("type", JsonValue::String("object".to_string())),
                    (
                        "properties",
                        JsonValue::object(vec![(
                            "rule_id",
                            JsonValue::object(vec![
                                ("type", JsonValue::String("string".to_string())),
                                (
                                    "description",
                                    JsonValue::String(
                                        "Optional rule ID filter (e.g. 'SECRET_LEAK', 'PHANTOM_DEPENDENCY')."
                                            .to_string(),
                                    ),
                                ),
                            ]),
                        )]),
                    ),
                ]),
            ),
        ]),
    ])
}

/// Runs the blocking MCP JSON-RPC 2.0 server over `stdin`/`stdout` (newline-delimited JSON-RPC,
/// with automatic `Content-Length:` header fallback).
pub fn run_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    let mut line_buf = String::new();
    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf)?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Support optional `Content-Length: N` framing as well as standard MCP newline JSON
        if let Some(len_str) = trimmed
            .strip_prefix("Content-Length:")
            .or_else(|| trimmed.strip_prefix("content-length:"))
        {
            if let Ok(content_len) = len_str.trim().parse::<usize>() {
                // Consume remaining headers until empty line
                loop {
                    let mut hdr = String::new();
                    let n = reader.read_line(&mut hdr)?;
                    if n == 0 || hdr.trim().is_empty() {
                        break;
                    }
                }
                let mut body = vec![0u8; content_len];
                io::Read::read_exact(&mut reader, &mut body)?;
                if let Ok(body_str) = std::str::from_utf8(&body) {
                    if let Some(resp) = handle_mcp_message(body_str) {
                        write!(
                            writer,
                            "Content-Length: {}\r\n\r\n{}",
                            resp.len(),
                            resp
                        )?;
                        writer.flush()?;
                    }
                }
                continue;
            }
        }

        if let Some(resp) = handle_mcp_message(trimmed) {
            writeln!(writer, "{resp}")?;
            writer.flush()?;
        }
    }

    Ok(())
}

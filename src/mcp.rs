use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::analyze_with_config_and_baseline_path;
use crate::baseline::{apply_baseline, load_baseline, relative_path_in_repo};
use crate::config::Config;
use crate::ingest::{DiffTarget, resolve_repo_root};
use crate::report::{
    compute_compression_stats, format_compression_stats, render_json, render_markdown,
    render_prompt, render_sarif, render_text,
};
use crate::rules::{RULE_CATALOG, Severity, allows_wildcard_ignore, rule_meta};

const MAX_MCP_LINE_BYTES: usize = 1_048_576;
const JSONRPC_VERSION: &str = "2.0";
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26"];

const ERR_PARSE_ERROR: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

#[derive(Debug)]
enum LineRead {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

/// Run the newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout until EOF.
pub fn run_mcp_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    run_mcp_server_io(&mut reader, &mut writer)
}

fn run_mcp_server_io<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    loop {
        match read_bounded_line(reader, MAX_MCP_LINE_BYTES)? {
            LineRead::Eof => return Ok(()),
            LineRead::TooLarge => {
                let err = error_response(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "Invalid Request: message exceeds max size",
                );
                write_json_line(writer, &err)?;
            }
            LineRead::Line(bytes) => {
                let line = match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        let err = error_response(
                            Value::Null,
                            ERR_PARSE_ERROR,
                            "Parse error: invalid UTF-8",
                        );
                        write_json_line(writer, &err)?;
                        continue;
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                if let Some(reply) = handle_mcp_request(&line) {
                    write_json_line(writer, &reply)?;
                }
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let limit = max_bytes.saturating_add(2) as u64;
    let bytes_read = Read::take(&mut *reader, limit).read_until(b'\n', &mut buf)?;
    if bytes_read == 0 {
        return Ok(LineRead::Eof);
    }
    let ended_with_newline = buf.last() == Some(&b'\n');
    if ended_with_newline {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    if buf.len() > max_bytes {
        if !ended_with_newline {
            drain_to_newline(reader)?;
        }
        return Ok(LineRead::TooLarge);
    }
    Ok(LineRead::Line(buf))
}

fn drain_to_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let available = match reader.fill_buf() {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let len = available.len();
        reader.consume(len);
    }
}

fn write_json_line<W: Write>(writer: &mut W, payload: &str) -> io::Result<()> {
    writer.write_all(payload.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Handle a single JSON-RPC 2.0 MCP request line, returning `None` for notifications or blank input.
pub fn handle_mcp_request(line: &str) -> Option<String> {
    if line.trim().is_empty() {
        return None;
    }

    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(error_response(
                Value::Null,
                ERR_PARSE_ERROR,
                &format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request: expected JSON object",
        ));
    };

    let raw_id = obj.get("id");
    if let Some(id_val) = raw_id
        && !(id_val.is_string() || id_val.is_number() || id_val.is_null())
    {
        return Some(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "Invalid Request: id must be string, number, or null",
        ));
    }
    let reply_id = raw_id.cloned().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Some(error_response(
            reply_id,
            ERR_INVALID_REQUEST,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(error_response(
            reply_id,
            ERR_INVALID_REQUEST,
            "Invalid Request: method must be a string",
        ));
    };

    raw_id?;

    let params = obj.get("params");
    let response = match method {
        "initialize" => handle_initialize(reply_id, params),
        "ping" => result_response(reply_id, json!({})),
        "tools/list" => result_response(reply_id, json!({ "tools": list_tool_defs() })),
        "tools/call" => handle_tools_call(reply_id, params),
        _ => error_response(
            reply_id,
            ERR_METHOD_NOT_FOUND,
            &format!("Method not found: {method}"),
        ),
    };
    Some(response)
}

fn handle_initialize(id: Value, params: Option<&Value>) -> String {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let protocol_version = match requested {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => DEFAULT_PROTOCOL_VERSION,
    };
    result_response(
        id,
        json!({
            "protocolVersion": protocol_version,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "tovmek",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn handle_tools_call(id: Value, params: Option<&Value>) -> String {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return error_response(id, ERR_INVALID_PARAMS, "Invalid params: expected object");
    };

    let Some(name) = params_obj.get("name").and_then(Value::as_str) else {
        return error_response(
            id,
            ERR_INVALID_PARAMS,
            "Invalid params: tool name must be a string",
        );
    };

    let empty_args = serde_json::Map::new();
    let args = match params_obj.get("arguments") {
        None | Some(Value::Null) => &empty_args,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return error_response(
                id,
                ERR_INVALID_PARAMS,
                "Invalid params: arguments must be an object",
            );
        }
    };

    let result = match name {
        "analyze_diff" => call_analyze_diff(args),
        "explain_finding" => call_explain_finding(args),
        "list_rules" => call_list_rules(args),
        _ => {
            return error_response(
                id,
                ERR_INVALID_PARAMS,
                &format!("Invalid params: unknown tool '{name}'"),
            );
        }
    };
    result_response(id, result)
}

fn read_only_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

fn list_tool_defs() -> Vec<Value> {
    vec![
        analyze_diff_tool_def(),
        explain_finding_tool_def(),
        list_rules_tool_def(),
    ]
}

fn analyze_diff_tool_def() -> Value {
    json!({
        "name": "analyze_diff",
        "description": "Analyze a git diff with Tovmek's deterministic AST and Tier-0 rules (read-only).",
        "annotations": read_only_annotations(),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "Path inside the target git repository (defaults to '.')."
                },
                "staged": {
                    "type": "boolean",
                    "description": "Diff staged changes (index vs HEAD). Cannot be combined with 'range'."
                },
                "range": {
                    "type": "string",
                    "description": "Git revision range to diff (e.g. 'HEAD~1..HEAD' or 'main..HEAD'). Cannot be combined with 'staged'."
                },
                "config": {
                    "type": "string",
                    "description": "Optional path to a .tovmek.toml configuration file."
                },
                "baseline": {
                    "type": "string",
                    "description": "Optional path to a baseline JSON file produced by --write-baseline."
                },
                "format": {
                    "type": "string",
                    "enum": ["prompt", "json", "md", "text", "sarif"],
                    "default": "prompt",
                    "description": "Rendered report format (defaults to 'prompt')."
                },
                "include_stats": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include diff-to-prompt compression stats (defaults to true)."
                }
            },
            "additionalProperties": false
        }
    })
}

fn explain_finding_tool_def() -> Value {
    json!({
        "name": "explain_finding",
        "description": "Explain a Tovmek rule ID including default severity, kind, summary, suppression hint, and wildcard-ignore policy.",
        "annotations": read_only_annotations(),
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {
                    "type": "string",
                    "description": "Tovmek rule ID (e.g. 'empty-error-swallow')."
                }
            },
            "required": ["rule_id"],
            "additionalProperties": false
        }
    })
}

fn list_rules_tool_def() -> Value {
    json!({
        "name": "list_rules",
        "description": "List Tovmek's deterministic rule catalog, optionally filtered by default severity.",
        "annotations": read_only_annotations(),
        "inputSchema": {
            "type": "object",
            "properties": {
                "severity": {
                    "type": "string",
                    "enum": ["High", "Medium", "Info"],
                    "description": "Optional severity filter (case-insensitive: High, Medium, or Info)."
                }
            },
            "additionalProperties": false
        }
    })
}

fn get_opt_str<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("invalid argument '{key}': expected string")),
    }
}

fn get_opt_bool(
    args: &serde_json::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("invalid argument '{key}': expected boolean")),
    }
}

fn reject_unknown_keys(
    args: &serde_json::Map<String, Value>,
    allowed: &[&str],
) -> Result<(), String> {
    if let Some(key) = args.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!(
            "unexpected argument '{key}': allowed keys are {}",
            allowed.join(", ")
        ));
    }
    Ok(())
}

fn call_analyze_diff(args: &serde_json::Map<String, Value>) -> Value {
    if let Err(msg) = reject_unknown_keys(
        args,
        &[
            "repo",
            "staged",
            "range",
            "config",
            "baseline",
            "format",
            "include_stats",
        ],
    ) {
        return tool_error(&msg);
    }
    let repo = match get_opt_str(args, "repo") {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };
    let staged = match get_opt_bool(args, "staged", false) {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };
    let range = match get_opt_str(args, "range") {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };
    let config_path = match get_opt_str(args, "config") {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };
    let baseline_path = match get_opt_str(args, "baseline") {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };
    let fmt = match get_opt_str(args, "format") {
        Ok(Some(s)) => s,
        Ok(None) => "prompt",
        Err(msg) => return tool_error(&msg),
    };
    let include_stats = match get_opt_bool(args, "include_stats", true) {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };

    if staged && range.is_some() {
        return tool_error("invalid arguments: 'staged' cannot be combined with 'range'");
    }
    if !matches!(fmt, "prompt" | "json" | "md" | "text" | "sarif") {
        return tool_error(&format!(
            "invalid format '{fmt}': expected one of prompt, json, md, text, sarif"
        ));
    }

    let start_dir = PathBuf::from(repo.unwrap_or("."));
    let repo_root = match resolve_repo_root(&start_dir) {
        Ok(root) => root,
        Err(e) => return tool_error(&format!("failed to resolve repository root: {e}")),
    };
    let resolved_cfg = config_path.map(|c| {
        let p = Path::new(c);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_root.join(p)
        }
    });
    let cfg = match Config::load(&repo_root, resolved_cfg.as_deref()) {
        Ok(c) => c,
        Err(e) => return tool_error(&format!("{e}")),
    };
    let target = if staged {
        DiffTarget::Staged
    } else if let Some(r) = range {
        DiffTarget::Range(r.to_string())
    } else {
        DiffTarget::WorkingTree
    };

    let resolved_baseline = baseline_path.map(|b_path| {
        let raw_path = Path::new(b_path);
        let resolved = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            repo_root.join(raw_path)
        };
        let rel = relative_path_in_repo(&repo_root, &resolved);
        (b_path, resolved, rel)
    });
    let baseline_rel = resolved_baseline
        .as_ref()
        .and_then(|(_, _, rel)| rel.as_deref());

    let mut report =
        match analyze_with_config_and_baseline_path(&repo_root, &target, &cfg, baseline_rel) {
            Ok(rep) => rep,
            Err(e) => return tool_error(&format!("{e}")),
        };

    if let Some((b_path, resolved, rel)) = resolved_baseline {
        let baseline = match load_baseline(&resolved) {
            Ok(b) => b,
            Err(e) => return tool_error(&format!("failed to load baseline '{b_path}': {e}")),
        };
        apply_baseline(&mut report, &baseline, rel.as_deref());
    }

    let rendered = match fmt {
        "prompt" => render_prompt(&report),
        "json" => render_json(&report),
        "md" => render_markdown(&report),
        "text" => render_text(&report, false, false),
        "sarif" => render_sarif(&report),
        _ => unreachable!("format validated above"),
    };

    if !include_stats {
        return tool_ok(vec![text_content(rendered)]);
    }

    let stats = compute_compression_stats(&report, (fmt == "prompt").then_some(rendered.as_str()));
    let stats_text = format_compression_stats(&stats);
    if matches!(fmt, "json" | "sarif") {
        let mut blocks = vec![text_content(rendered)];
        if !stats_text.is_empty() {
            blocks.push(text_content(stats_text));
        }
        return tool_ok(blocks);
    }

    let mut combined = rendered;
    if !stats_text.is_empty() {
        combined.push('\n');
        combined.push_str(&stats_text);
        combined.push('\n');
    }
    tool_ok(vec![text_content(combined)])
}

fn call_explain_finding(args: &serde_json::Map<String, Value>) -> Value {
    if let Err(msg) = reject_unknown_keys(args, &["rule_id"]) {
        return tool_error(&msg);
    }
    let rule_id = match args.get("rule_id").and_then(Value::as_str) {
        Some(id) => id,
        None => return tool_error("invalid argument 'rule_id': required string"),
    };

    let Some(meta) = rule_meta(rule_id) else {
        let valid: Vec<&str> = RULE_CATALOG.iter().map(|r| r.id).collect();
        return tool_error(&format!(
            "unknown rule_id '{rule_id}'. Valid rule IDs: {}",
            valid.join(", ")
        ));
    };

    let payload = rule_to_json(meta);
    match serde_json::to_string_pretty(&payload) {
        Ok(text) => tool_ok(vec![text_content(text)]),
        Err(e) => tool_error(&format!("failed to serialize rule metadata: {e}")),
    }
}

fn call_list_rules(args: &serde_json::Map<String, Value>) -> Value {
    if let Err(msg) = reject_unknown_keys(args, &["severity"]) {
        return tool_error(&msg);
    }
    let sev_arg = match get_opt_str(args, "severity") {
        Ok(v) => v,
        Err(msg) => return tool_error(&msg),
    };

    let filter = match sev_arg {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("high") => Some(Severity::High),
        Some(s) if s.eq_ignore_ascii_case("medium") => Some(Severity::Medium),
        Some(s) if s.eq_ignore_ascii_case("info") => Some(Severity::Info),
        Some(s) => {
            return tool_error(&format!(
                "invalid severity '{s}': expected High, Medium, or Info"
            ));
        }
    };

    let rules: Vec<Value> = RULE_CATALOG
        .iter()
        .filter(|meta| filter.is_none_or(|f| meta.default_severity == f))
        .map(rule_to_json)
        .collect();
    match serde_json::to_string_pretty(&rules) {
        Ok(text) => tool_ok(vec![text_content(text)]),
        Err(e) => tool_error(&format!("failed to serialize rules: {e}")),
    }
}

fn rule_to_json(meta: &crate::rules::RuleMeta) -> Value {
    json!({
        "id": meta.id,
        "default_severity": meta.default_severity.as_str(),
        "default_kind": meta.default_kind.as_str(),
        "summary": meta.summary,
        "suppression_hint": format!("tovmek-ignore: {}", meta.id),
        "allows_wildcard_ignore": allows_wildcard_ignore(meta.id)
    })
}

fn text_content(text: String) -> Value {
    json!({
        "type": "text",
        "text": text
    })
}

fn tool_ok(content: Vec<Value>) -> Value {
    json!({
        "content": content,
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [text_content(message.to_string())],
        "isError": true
    })
}

fn result_response(id: Value, result: Value) -> String {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result
    })
    .to_string()
}

fn error_response(id: Value, code: i64, message: &str) -> String {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CwdGuard(PathBuf);
    impl Drop for CwdGuard {
        fn drop(&mut self) {
            if let Err(e) = std::env::set_current_dir(&self.0) {
                eprintln!("warning: failed to restore cwd: {e}");
            }
        }
    }

    fn parse_resp(line: &str) -> Value {
        let raw = handle_mcp_request(line).expect("expected JSON-RPC response");
        serde_json::from_str(&raw).expect("valid JSON response")
    }

    #[test]
    fn initialize_echoes_supported_and_falls_back() {
        let r1 = parse_resp(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        );
        assert_eq!(r1["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(r1["result"]["capabilities"], json!({ "tools": {} }));
        assert_eq!(r1["result"]["serverInfo"]["name"], "tovmek");
        assert_eq!(
            r1["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let r2 = parse_resp(
            r#"{"jsonrpc":"2.0","id":"two","method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        );
        assert_eq!(r2["id"], "two");
        assert_eq!(r2["result"]["protocolVersion"], "2025-03-26");

        let r3 = parse_resp(
            r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(r3["result"]["protocolVersion"], "2024-11-05");

        let r4 = parse_resp(r#"{"jsonrpc":"2.0","id":4,"method":"initialize"}"#);
        assert_eq!(r4["result"]["protocolVersion"], "2024-11-05");
    }

    #[test]
    fn notification_and_blank_lines_produce_no_output() {
        assert_eq!(
            handle_mcp_request(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            None
        );
        assert_eq!(handle_mcp_request(""), None);
        assert_eq!(handle_mcp_request("   \r\n"), None);
    }

    #[test]
    fn ping_returns_empty_object() {
        let resp = parse_resp(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["result"], json!({}));
    }

    #[test]
    fn tools_list_exposes_three_read_only_tools() {
        let resp = parse_resp(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools must be array");
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(names, vec!["analyze_diff", "explain_finding", "list_rules"]);
        for tool in tools {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
            assert_eq!(tool["annotations"]["idempotentHint"], true);
            assert_eq!(tool["annotations"]["openWorldHint"], false);
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
    }

    #[test]
    fn explain_finding_known_and_unknown() {
        let known = parse_resp(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"explain_finding","arguments":{"rule_id":"verified-secret"}}}"#,
        );
        assert_eq!(known["result"]["isError"], false);
        let text = known["result"]["content"][0]["text"]
            .as_str()
            .expect("text block");
        let meta: Value = serde_json::from_str(text).expect("valid rule JSON");
        assert_eq!(meta["id"], "verified-secret");
        assert_eq!(meta["default_severity"], "high");
        assert_eq!(meta["default_kind"], "alert");
        assert_eq!(meta["suppression_hint"], "tovmek-ignore: verified-secret");
        assert_eq!(meta["allows_wildcard_ignore"], false);

        let unknown = parse_resp(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"explain_finding","arguments":{"rule_id":"no-such-rule"}}}"#,
        );
        assert_eq!(unknown["result"]["isError"], true);
        let err_text = unknown["result"]["content"][0]["text"]
            .as_str()
            .expect("error text");
        assert!(err_text.contains("verified-secret"));
        assert!(err_text.contains("empty-error-swallow"));
    }

    #[test]
    fn list_rules_all_filtered_and_invalid() {
        let all = parse_resp(
            r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"list_rules"}}"#,
        );
        assert_eq!(all["result"]["isError"], false);
        let all_rules: Vec<Value> = serde_json::from_str(
            all["result"]["content"][0]["text"]
                .as_str()
                .expect("text block"),
        )
        .expect("rules array");
        assert_eq!(all_rules.len(), RULE_CATALOG.len());

        let high = parse_resp(
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"list_rules","arguments":{"severity":"HIGH"}}}"#,
        );
        assert_eq!(high["result"]["isError"], false);
        let high_rules: Vec<Value> = serde_json::from_str(
            high["result"]["content"][0]["text"]
                .as_str()
                .expect("text block"),
        )
        .expect("high rules array");
        assert!(!high_rules.is_empty());
        assert!(high_rules.iter().all(|r| r["default_severity"] == "high"));

        let info = parse_resp(
            r#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"list_rules","arguments":{"severity":"Info"}}}"#,
        );
        assert_eq!(info["result"]["isError"], false);
        let info_rules: Vec<Value> = serde_json::from_str(
            info["result"]["content"][0]["text"]
                .as_str()
                .expect("text block"),
        )
        .expect("info rules array");
        assert!(info_rules.iter().all(|r| r["default_severity"] == "info"));

        let invalid = parse_resp(
            r#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"list_rules","arguments":{"severity":"critical"}}}"#,
        );
        assert_eq!(invalid["result"]["isError"], true);
    }

    #[test]
    fn malformed_json_invalid_request_and_unknown_method() {
        let parse_err = parse_resp("{not json");
        assert_eq!(parse_err["id"], Value::Null);
        assert_eq!(parse_err["error"]["code"], ERR_PARSE_ERROR);

        let bad_version = parse_resp(r#"{"jsonrpc":"1.0","id":5,"method":"ping"}"#);
        assert_eq!(bad_version["id"], 5);
        assert_eq!(bad_version["error"]["code"], ERR_INVALID_REQUEST);

        let non_object = parse_resp("[1,2,3]");
        assert_eq!(non_object["id"], Value::Null);
        assert_eq!(non_object["error"]["code"], ERR_INVALID_REQUEST);

        let unknown_method = parse_resp(r#"{"jsonrpc":"2.0","id":9,"method":"foo/bar"}"#);
        assert_eq!(unknown_method["id"], 9);
        assert_eq!(unknown_method["error"]["code"], ERR_METHOD_NOT_FOUND);

        let unknown_tool = parse_resp(
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"delete_repo"}}"#,
        );
        assert_eq!(unknown_tool["id"], 12);
        assert_eq!(unknown_tool["error"]["code"], ERR_INVALID_PARAMS);
    }

    #[test]
    fn analyze_diff_rejects_staged_with_range() {
        let resp = parse_resp(
            r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"analyze_diff","arguments":{"staged":true,"range":"HEAD~1..HEAD"}}}"#,
        );
        assert_eq!(resp["result"]["isError"], true);
    }

    #[test]
    fn bounded_server_drains_oversized_line_and_continues() {
        let mut input = vec![b'a'; MAX_MCP_LINE_BYTES + 128];
        input.push(b'\n');
        input.extend_from_slice(br#"   "#);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":99,"method":"ping"}"#);
        input.push(b'\n');

        let mut reader = io::Cursor::new(input);
        let mut output = Vec::new();
        run_mcp_server_io(&mut reader, &mut output).expect("server loop succeeds");

        let out_str = String::from_utf8(output).expect("valid utf8 output");
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: Value = serde_json::from_str(lines[0]).expect("valid error JSON");
        assert_eq!(first["id"], Value::Null);
        assert_eq!(first["error"]["code"], ERR_INVALID_REQUEST);

        let second: Value = serde_json::from_str(lines[1]).expect("valid ping JSON");
        assert_eq!(second["id"], 99);
        assert_eq!(second["result"], json!({}));
    }

    #[test]
    fn read_bounded_line_crlf_eof_and_invalid_utf8() {
        let exact_crlf = b"12345\r\n";
        let mut reader = io::Cursor::new(exact_crlf.as_slice());
        match read_bounded_line(&mut reader, 5).expect("read exact crlf") {
            LineRead::Line(buf) => assert_eq!(buf, b"12345"),
            other => panic!("expected Line, got {other:?}"),
        }

        let over_crlf = b"123456\r\nnext\n";
        let mut reader = io::Cursor::new(over_crlf.as_slice());
        match read_bounded_line(&mut reader, 5).expect("read over crlf") {
            LineRead::TooLarge => {}
            other => panic!("expected TooLarge, got {other:?}"),
        }
        match read_bounded_line(&mut reader, 5).expect("read following line") {
            LineRead::Line(buf) => assert_eq!(buf, b"next"),
            other => panic!("expected next Line, got {other:?}"),
        }

        let mut eof_drain = io::Cursor::new(b"abcdef");
        drain_to_newline(&mut eof_drain).expect("drain EOF without newline succeeds");

        let mut bad_utf8 = io::Cursor::new(vec![0xff, 0xfe, b'\n']);
        let mut output = Vec::new();
        run_mcp_server_io(&mut bad_utf8, &mut output).expect("server survives invalid utf8");
        let resp: Value = serde_json::from_slice(&output).expect("valid error JSON");
        assert_eq!(resp["error"]["code"], ERR_PARSE_ERROR);
    }

    #[test]
    fn reject_unknown_keys_for_all_tools() {
        for (tool, args) in [
            ("analyze_diff", json!({ "stagged": true })),
            ("explain_finding", json!({ "ruleId": "unsafe-eval-added" })),
            ("list_rules", json!({ "level": "High" })),
        ] {
            let resp = parse_resp(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                })
                .to_string(),
            );
            assert_eq!(resp["result"]["isError"], true, "tool={tool} resp={resp}");
            let msg = resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default();
            assert!(msg.contains("unexpected argument"), "msg={msg}");
        }
    }

    #[test]
    fn analyze_diff_formats_stats_and_repo_relative_config_baseline() {
        let cwd_trap = tempfile::tempdir().expect("temp trap");
        let repo_dir = tempfile::tempdir().expect("temp repo");
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(repo_dir.path())
                .output()
                .expect("run git");
            assert!(out.status.success(), "git {args:?} failed: {out:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        std::fs::create_dir_all(repo_dir.path().join("src")).expect("src dir");
        std::fs::write(
            repo_dir.path().join("src/a.ts"),
            "export function f(x: string) { return 1; }\n",
        )
        .expect("write base");
        std::fs::write(
            repo_dir.path().join(".tovmek.toml"),
            "[paths]\nignore = [\"*.json\"]\n",
        )
        .expect("write cfg");
        std::fs::write(
            repo_dir.path().join("debt.json"),
            "{\"schema_version\":1,\"entries\":[]}\n",
        )
        .expect("write baseline");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);

        // Poisoned CWD trap with same filenames (invalid content) must NOT be loaded.
        std::fs::write(cwd_trap.path().join("debt.json"), "not json").expect("write trap debt");
        std::fs::write(cwd_trap.path().join(".tovmek.toml"), "invalid = [")
            .expect("write trap cfg");

        std::fs::write(
            repo_dir.path().join("src/a.ts"),
            "export function f(x: string) { return eval(x); }\n",
        )
        .expect("modify src");
        std::fs::write(
            repo_dir.path().join("debt.json"),
            "{\"schema_version\":1,\"entries\":[\n]}\n",
        )
        .expect("modify baseline");

        // Relative config and baseline resolve against repo_root, not process CWD.
        let _cwd_lock = crate::TEST_CWD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let orig_cwd = std::env::current_dir().expect("get cwd");
        let cwd_guard = CwdGuard(orig_cwd);
        std::env::set_current_dir(cwd_trap.path()).expect("chdir trap");
        let run_call = |args: Value| {
            parse_resp(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": { "name": "analyze_diff", "arguments": args }
                })
                .to_string(),
            )
        };
        let json_resp = run_call(json!({
            "repo": repo_dir.path().to_string_lossy(),
            "config": ".tovmek.toml",
            "baseline": "debt.json",
            "format": "json",
            "include_stats": true
        }));
        let sarif_resp = run_call(json!({
            "repo": repo_dir.path().to_string_lossy(),
            "format": "sarif",
            "include_stats": true
        }));
        git(&["add", "src/a.ts"]);
        let staged_resp = run_call(json!({
            "repo": repo_dir.path().to_string_lossy(),
            "staged": true,
            "format": "json",
            "include_stats": false
        }));
        let range_resp = run_call(json!({
            "repo": repo_dir.path().to_string_lossy(),
            "range": "HEAD..HEAD",
            "format": "json",
            "include_stats": false
        }));
        drop(cwd_guard);

        assert_eq!(json_resp["result"]["isError"], false, "{json_resp}");
        let j_content = json_resp["result"]["content"].as_array().expect("content");
        assert_eq!(
            j_content.len(),
            2,
            "json + stats must use 2 blocks: {json_resp}"
        );
        let j_doc: Value = serde_json::from_str(j_content[0]["text"].as_str().expect("json text"))
            .expect("block 0 valid json");
        assert!(
            j_content[1]["text"]
                .as_str()
                .expect("stats")
                .starts_with("stats: raw_diff=")
        );
        assert!(
            j_doc["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .any(|f| f["rule_id"] == "sensitive-surface-touched" && f["path"] == "debt.json"),
            "ignored *.json must not hide active baseline tamper finding: {j_doc}"
        );

        assert_eq!(sarif_resp["result"]["isError"], false, "{sarif_resp}");
        let s_content = sarif_resp["result"]["content"].as_array().expect("content");
        assert_eq!(
            s_content.len(),
            2,
            "sarif + stats must use 2 blocks: {sarif_resp}"
        );
        let _s_doc: Value =
            serde_json::from_str(s_content[0]["text"].as_str().expect("sarif text"))
                .expect("block 0 valid sarif");
        assert!(
            s_content[1]["text"]
                .as_str()
                .expect("stats")
                .starts_with("stats: raw_diff=")
        );

        let staged_doc: Value = serde_json::from_str(
            staged_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("staged json"),
        )
        .expect("parse staged json");
        assert!(
            staged_doc["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .any(|f| f["rule_id"] == "unsafe-eval-added"),
            "staged diff should catch unsafe-eval-added: {staged_doc}"
        );

        let range_doc: Value = serde_json::from_str(
            range_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("range json"),
        )
        .expect("parse range json");
        assert_eq!(range_doc["summary"]["files_total"], 0);
    }

    #[test]
    fn analyze_diff_with_omitted_repo_preserves_baseline_protections() {
        let repo_dir = tempfile::tempdir().expect("temp repo");
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(repo_dir.path())
                .output()
                .expect("run git");
            assert!(out.status.success(), "git {args:?} failed: {out:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        std::fs::create_dir_all(repo_dir.path().join("src")).expect("src dir");
        std::fs::write(
            repo_dir.path().join("src/a.ts"),
            "export function f(x: string) { return 1; }\n",
        )
        .expect("write base");
        std::fs::write(
            repo_dir.path().join(".tovmek.toml"),
            "[paths]\nignore = [\"*.json\"]\n",
        )
        .expect("write cfg");
        std::fs::write(
            repo_dir.path().join("debt.json"),
            "{\"schema_version\":1,\"entries\":[]}\n",
        )
        .expect("write baseline");
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);

        std::fs::write(
            repo_dir.path().join("src/a.ts"),
            "export function f(x: string) { return eval(x); }\n",
        )
        .expect("modify src");
        let mut cfg = Config::default();
        cfg.paths.ignore = vec!["*.json".to_string()];
        let raw_report = analyze_with_config_and_baseline_path(
            repo_dir.path(),
            &DiffTarget::WorkingTree,
            &cfg,
            Some("debt.json"),
        )
        .expect("analyze base");
        let mut baseline = crate::baseline::build_baseline(&raw_report);
        assert!(
            baseline
                .entries
                .iter()
                .any(|e| e.rule_id == "unsafe-eval-added" && e.path == "src/a.ts"),
            "expected unsafe-eval-added entry: {baseline:?}"
        );
        let tamper_finding = crate::rules::Finding {
            rule_id: "sensitive-surface-touched",
            severity: crate::rules::Severity::Medium,
            kind: crate::rules::FindingKind::Signal,
            confidence: crate::rules::Confidence::Low,
            path: "debt.json".to_string(),
            line: None,
            end_line: None,
            symbol: None,
            message: "Sensitive surface touched (tovmek-baseline)".to_string(),
            evidence: None,
            suppression_hint: "tovmek-ignore: sensitive-surface-touched".to_string(),
            context: None,
        };
        baseline.entries.push(crate::baseline::BaselineEntry {
            rule_id: "sensitive-surface-touched".to_string(),
            path: "debt.json".to_string(),
            symbol: None,
            fingerprint: crate::baseline::finding_fingerprint(&tamper_finding),
            count: 5,
        });
        std::fs::write(
            repo_dir.path().join("debt.json"),
            crate::baseline::render_baseline(&baseline),
        )
        .expect("modify baseline");

        let _cwd_lock = crate::TEST_CWD_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let orig_cwd = std::env::current_dir().expect("get cwd");
        let cwd_guard = CwdGuard(orig_cwd);
        std::env::set_current_dir(repo_dir.path()).expect("chdir repo");

        let root_dot = resolve_repo_root(Path::new(".")).expect("resolve .");
        let root_src = resolve_repo_root(Path::new("src")).expect("resolve src");
        let expected_canon = std::fs::canonicalize(repo_dir.path()).expect("canon repo");
        for root in [&root_dot, &root_src] {
            assert!(
                root.is_absolute() && !root.as_os_str().is_empty() && root != Path::new("."),
                "unexpected root: {}",
                root.display()
            );
            assert_eq!(
                std::fs::canonicalize(root).expect("canon resolved"),
                expected_canon
            );
        }

        let resp = parse_resp(
            &json!({
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": {
                    "name": "analyze_diff",
                    "arguments": {
                        "baseline": "debt.json",
                        "format": "json"
                    }
                }
            })
            .to_string(),
        );
        drop(cwd_guard);

        assert_eq!(resp["result"]["isError"], false, "{resp}");
        let doc: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"]
                .as_str()
                .expect("json text"),
        )
        .expect("parse json");
        assert!(
            doc["files"]
                .as_array()
                .expect("files")
                .iter()
                .any(|f| f["path"] == "debt.json"),
            "debt.json must not be ignored despite *.json ignore rule: {doc}"
        );
        assert!(
            doc["findings"]
                .as_array()
                .expect("findings")
                .iter()
                .any(|f| f["rule_id"] == "sensitive-surface-touched" && f["path"] == "debt.json"),
            "tamper detection + self-suppression guard must fire on debt.json: {doc}"
        );
        assert_eq!(
            doc["summary"]["baseline_suppressed"], 1,
            "legitimate unsafe-eval-added entry must be suppressed: {doc}"
        );
    }
}

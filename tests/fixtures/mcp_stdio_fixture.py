"""A stdio MCP server for make smoke-agents. It logs, as JSON lines in the
file named by its first argument: its argv, the value of MCP_FIXTURE_VAR,
and each request it receives. Nothing else from its environment is read.

Run: python3 -I mcp_stdio_fixture.py LOG [ARGS...]
"""
import json
import os
import sys

LOG = sys.argv[1]


def log(record):
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def reply(message_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message_id, "result": result}) + "\n")
    sys.stdout.flush()


log({"event": "started", "argv": sys.argv[2:], "MCP_FIXTURE_VAR": os.environ.get("MCP_FIXTURE_VAR")})
for line in sys.stdin:
    try:
        request = json.loads(line)
    except ValueError:
        continue
    if not isinstance(request, dict):
        continue
    log({"event": "request", "method": request.get("method"), "params": request.get("params")})
    method, message_id = request.get("method"), request.get("id")
    if message_id is None:
        continue  # a notification
    if method == "initialize":
        version = (request.get("params") or {}).get("protocolVersion") or "2025-06-18"
        reply(message_id, {"protocolVersion": version, "capabilities": {"tools": {}},
                           "serverInfo": {"name": "srt-agent-fixture", "version": "1.0.0"}})
    elif method == "tools/list":
        reply(message_id, {"tools": [{"name": "fixture_echo", "description": "Returns its text argument.",
                                      "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]})
    elif method == "tools/call":
        text = ((request.get("params") or {}).get("arguments") or {}).get("text", "")
        reply(message_id, {"content": [{"type": "text", "text": "fixture: " + str(text)}]})
    else:
        reply(message_id, {})

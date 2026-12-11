"""A stdio LSP server for make smoke-agents. It logs, as JSON lines in the
file named by its first argument, the initialize and textDocument/didOpen
messages it receives (methods and document URIs only).

Run: python3 -I lsp_fixture.py LOG
"""
import json
import sys

LOG = sys.argv[1]
stdin, stdout = sys.stdin.buffer, sys.stdout.buffer


def log(record):
    with open(LOG, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=True) + "\n")


def read_message():
    length = None
    while True:
        line = stdin.readline()
        if not line:
            return None
        line = line.strip()
        if not line:
            break
        name, _, value = line.decode("ascii", "replace").partition(":")
        if name.lower() == "content-length":
            length = int(value.strip())
    return json.loads(stdin.read(length)) if length else {}


def send(message):
    data = json.dumps(message).encode("utf-8")
    stdout.write(b"Content-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)
    stdout.flush()


log({"event": "started"})
while True:
    message = read_message()
    if message is None:
        break
    method = message.get("method")
    if method == "initialize":
        log({"event": "initialize"})
        send({"jsonrpc": "2.0", "id": message.get("id"),
              "result": {"capabilities": {"textDocumentSync": 1}, "serverInfo": {"name": "srt-agent-lsp-fixture"}}})
    elif method == "textDocument/didOpen":
        log({"event": "didOpen", "uri": ((message.get("params") or {}).get("textDocument") or {}).get("uri")})
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": message.get("id"), "result": None})
    elif method == "exit":
        break
    elif message.get("id") is not None and method is not None:
        send({"jsonrpc": "2.0", "id": message.get("id"), "result": None})

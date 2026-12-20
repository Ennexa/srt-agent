#!/bin/sh
# Probe: can a sandboxed Node program reach a listener on 127.0.0.1 by the
# name localhost.localdomain through srt's proxy, WITHOUT allowLocalBinding?
#
# Run it OUTSIDE any sandbox (the stub listeners must run on the host):
#     sh tests/probe_localdomain_route.sh
#
# Each case runs one Node client under srt with its own settings file and
# allowLocalBinding off. The client:
#   name   fetch http://localhost.localdomain:PORT/echo (through srt's proxy,
#          since NO_PROXY's "localhost" does not match this name), sending
#          Authorization: Bearer probe-token
#   other  the same name on a second listening port that is never allowed
#   direct a plain TCP connect to 127.0.0.1:PORT (must stay EPERM)
#   stream a chunked response sent in 3 parts 600 ms apart: the first part
#          must arrive well before the last (no buffering in the proxy)
set -u

command -v srt >/dev/null || { echo "srt not found on PATH"; exit 2; }
command -v node >/dev/null || { echo "node not found on PATH"; exit 2; }
if [ -n "${http_proxy:-}${HTTP_PROXY:-}" ]; then
    echo "Run this outside srt / srt-agent (http_proxy is set here)."; exit 2
fi

resolved=$(python3 -c 'import socket; print(socket.gethostbyname("localhost.localdomain"))' 2>&1)
if [ "$resolved" != "127.0.0.1" ]; then
    echo "localhost.localdomain resolves to '$resolved', not 127.0.0.1."
    echo "Add this line to /etc/hosts:  127.0.0.1 localhost.localdomain"; exit 2
fi
echo "srt $(srt --version 2>/dev/null), node $(node --version), localhost.localdomain -> $resolved"

work=$(mktemp -d "${TMPDIR:-/tmp}/probe-localdomain.XXXXXX")
pids=""
cleanup() { for p in $pids; do kill "$p" 2>/dev/null; done; rm -rf "$work"; }
trap cleanup EXIT INT TERM

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT=$(free_port)
OTHER=$(free_port)

# Stub listener: /echo returns the path and the Authorization header it got;
# /stream sends 3 chunks 600 ms apart.
cat >"$work/stub.py" <<'EOF'
import sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(3):
                data = ("data: part%d\n\n" % i).encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()
                time.sleep(0.6)
            self.wfile.write(b"0\r\n\r\n")
            return
        body = ("path=%s auth=%s" % (self.path, self.headers.get("Authorization", "-"))).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
EOF
python3 "$work/stub.py" "$PORT" & pids="$pids $!"
python3 "$work/stub.py" "$OTHER" & pids="$pids $!"
sleep 0.5

cat >"$work/client.mjs" <<'EOF'
import net from "node:net";
const [port, other] = process.argv.slice(2);
const host = "localhost.localdomain";
const err = (e) => "ERR " + (e.cause?.code || e.code || e.message);

async function get(p, path, headers = {}) {
    try {
        const r = await fetch(`http://${host}:${p}${path}`, { headers, signal: AbortSignal.timeout(8000) });
        return `${r.status} ${(await r.text()).replace(/\s+/g, " ").trim().slice(0, 80)}`;
    } catch (e) { return err(e); }
}

console.log("name=" + await get(port, "/echo", { Authorization: "Bearer probe-token" }));
console.log("other=" + await get(other, "/echo"));
console.log("direct=" + await new Promise((done) => {
    const s = net.connect({ host: "127.0.0.1", port: Number(port), family: 4 });
    s.setTimeout(5000, () => { s.destroy(); done("ERR timeout"); });
    s.on("connect", () => { s.destroy(); done("connected"); });
    s.on("error", (e) => done(err(e)));
}));
try {
    const t0 = Date.now();
    const r = await fetch(`http://${host}:${port}/stream`, { signal: AbortSignal.timeout(8000) });
    if (r.status !== 200) throw new Error("status " + r.status);
    let first = -1, parts = 0;
    for await (const chunk of r.body) {
        if (first < 0) first = Date.now() - t0;
        parts += (Buffer.from(chunk).toString().match(/data:/g) || []).length;
    }
    console.log(`stream=first ${first}ms total ${Date.now() - t0}ms parts ${parts}`);
} catch (e) { console.log("stream=" + err(e)); }
EOF

fail=0
check() { # case label actual pattern
    if printf '%s' "$3" | grep -Eq "$4"; then echo "  PASS $2: $3"
    else echo "  FAIL $2: $3   (expected /$4/)"; fail=1; fi
}

run_case() { # name allowedDomains-json
    name=$1; allowed=$2
    settings="$work/$name.json"
    cat >"$settings" <<EOF
{"network": {"allowedDomains": $allowed, "deniedDomains": [], "allowLocalBinding": false},
 "filesystem": {"denyRead": [], "allowWrite": ["$work"], "denyWrite": []}}
EOF
    echo "== $name: allowedDomains $allowed"
    out=$(NODE_USE_ENV_PROXY=1 srt -s "$settings" node "$work/client.mjs" "$PORT" "$OTHER" 2>&1)
    get() { printf '%s\n' "$out" | sed -n "s/^$1=//p" | head -1; }
    if [ -z "$(get name)" ]; then echo "  FAIL client produced no result:"; printf '%s\n' "$out" | sed 's/^/    /'; fail=1; return; fi
    shift 2
    while [ $# -gt 0 ]; do check "$name" "$1" "$(get "$1")" "$2"; shift 2; done
}

refused='^(403|ERR )'
run_case none "[]" \
    name "$refused" other "$refused" direct 'EPERM|EACCES'
run_case name-only "[\"localhost.localdomain:$PORT\"]" \
    name "$refused" other "$refused" direct 'EPERM|EACCES'
run_case ip-only "[\"127.0.0.1:$PORT\"]" \
    name "$refused" other "$refused" direct 'EPERM|EACCES'
run_case name-and-ip "[\"localhost.localdomain:$PORT\", \"127.0.0.1:$PORT\"]" \
    name "^200 path=/echo auth=Bearer probe-token" other "$refused" direct 'EPERM|EACCES' \
    stream '^first ([0-9]|[1-7][0-9]|[1-7][0-9][0-9])ms total (1[2-9][0-9][0-9]|[2-9][0-9][0-9][0-9])ms parts 3'

echo
if [ $fail -eq 0 ]; then
    echo "ALL PASS: localhost.localdomain:$PORT is reachable through srt's proxy only when both"
    echo "the name and 127.0.0.1:$PORT are allowed; no other loopback port opens; streaming is unbuffered."
else
    echo "SOME CHECKS FAILED (see above)."
fi
exit $fail

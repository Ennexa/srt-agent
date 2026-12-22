"""Tests for srt-agent proxy: the forwarder (PROXY_CODE) against a fake srt
proxy on loopback, and the command's sandbox, port and arguments against a
scratch account home with fake binaries. Nothing is launched by the command
tests: os.execve is caught. The forwarder runs unsandboxed here; the
integration probes cover it inside srt.

Run: make test   (or: /usr/bin/python3 -I tests/test_srt_agent_proxy.py)
"""
import base64
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import pty
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "srt-agent"
SRT_EDGE = Path(__file__).resolve().parent.parent / "examples" / "groups" / "tool" / "srt-edge"
GROUP = SRT_EDGE.parent / "browser.jsonc"


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("srt_agent", str(SCRIPT))
    spec = importlib.util.spec_from_loader("srt_agent", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_head(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head, rest


class FakeSrtProxy:
    # Stands in for srt's proxy: requires the credentials, allows CONNECT
    # to allowed.test:443 (then echoes), refuses other hosts with 403, and
    # answers plain http requests with what it received.
    def __init__(self, user="srt.user", password="p@ss:word"):
        self.user, self.password = user, password
        self.expected = "Basic " + base64.b64encode((user + ":" + password).encode()).decode()
        self.requests = []
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def url(self):
        quote = lambda s: s.replace("%", "%25").replace("@", "%40").replace(":", "%3A")
        return "http://" + quote(self.user) + ":" + quote(self.password) + "@127.0.0.1:" + str(self.port)

    def serve(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with conn:
            head, rest = read_head(conn)
            lines = head.decode("latin-1").split("\r\n")
            headers = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
            self.requests.append({"line": lines[0], "headers": headers, "raw": head})
            if headers.get("proxy-authorization") != self.expected:
                conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                return
            method, target, _ = lines[0].split(" ")
            if method == "CONNECT":
                if target != "allowed.test:443":
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nX-Proxy-Error: blocked-by-allowlist\r\n\r\n")
                    return
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                data = rest
                while True:
                    if data:
                        conn.sendall(b"echo:" + data)
                    data = conn.recv(4096)
                    if not data:
                        return
            body = json.dumps({"line": lines[0], "headers": headers}).encode()
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)

    def close(self):
        self.listener.close()


class ForwarderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # As in its sandbox, where Python cannot fstat a log file or terminal.
        cls.code = "import sys\nsys.stdout = sys.stderr = None\n" + load_launcher().PROXY_CODE

    def setUp(self):
        self.upstream = FakeSrtProxy()
        self.addCleanup(self.upstream.close)
        self.start()

    def start(self, stderr=subprocess.PIPE, **limits):
        # The forwarder on a free port, with the given limits shortened.
        code = self.code
        for name, value in limits.items():
            code, count = re.subn("(?m)^" + name + r" = \d+", name + " = " + str(value), code)
            self.assertEqual(count, 1, name)
        self.port = free_port()
        env = {"PATH": "/usr/bin:/bin", "HTTPS_PROXY": self.upstream.url()}
        self.process = subprocess.Popen([sys.executable, "-I", "-c", code, "127.0.0.1", str(self.port)],
                                        env=env, stdout=subprocess.PIPE, stderr=stderr)
        if self.process.stderr is not None:
            self.addCleanup(self.process.stderr.close)
        self.addCleanup(self.process.stdout.close)
        self.addCleanup(self.stop, self.process)
        ready, _, _ = select.select([self.process.stdout], [], [], 20)
        self.assertTrue(ready, "the forwarder did not say that it listens")
        line = self.process.stdout.readline().decode()
        self.assertIn("listening on http://127.0.0.1:" + str(self.port), line)

    def stop(self, process=None):
        process = process or self.process
        if process.poll() is None:
            process.kill()
            process.wait()

    def connect(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(sock.close)
        return sock

    def test_connect_tunnel_adds_credentials_and_splices(self):
        sock = self.connect()
        sock.sendall(b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n"
                     b"Proxy-Authorization: Basic bm9wZQ==\r\n\r\nhello")
        head, rest = read_head(sock)
        self.assertEqual(head, b"HTTP/1.1 200 Connection Established")
        data = rest
        while len(data) < len(b"echo:hello"):
            data += sock.recv(4096)
        self.assertEqual(data, b"echo:hello")
        sock.sendall(b"again")
        self.assertEqual(sock.recv(4096), b"echo:again")
        request = self.upstream.requests[-1]
        self.assertEqual(request["line"], "CONNECT allowed.test:443 HTTP/1.1")
        self.assertEqual(request["headers"]["proxy-authorization"], self.upstream.expected)
        # The client's own credentials are never passed on.
        self.assertNotIn(b"bm9wZQ==", request["raw"])

    def test_refusal_reaches_the_client_as_srt_sent_it(self):
        sock = self.connect()
        sock.sendall(b"CONNECT blocked.test:443 HTTP/1.1\r\nHost: blocked.test:443\r\n\r\n")
        head, _ = read_head(sock)
        self.assertTrue(head.startswith(b"HTTP/1.1 403 Forbidden"), head)
        self.assertIn(b"blocked-by-allowlist", head)
        self.assertEqual(sock.recv(4096), b"")
        self.stop()
        self.assertIn(b"srt-agent proxy: refused blocked.test:443 (403 Forbidden)", self.process.stderr.read())

    def test_plain_http_adds_credentials_and_closes(self):
        sock = self.connect()
        sock.sendall(b"GET http://allowed.test/x HTTP/1.1\r\nHost: allowed.test\r\nAccept: */*\r\n"
                     b"Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic bm9wZQ==\r\n\r\n")
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 200 OK"))
        seen = json.loads(body)
        self.assertEqual(seen["line"], "GET http://allowed.test/x HTTP/1.1")
        self.assertEqual(seen["headers"]["proxy-authorization"], self.upstream.expected)
        self.assertEqual(seen["headers"]["connection"], "close")
        self.assertEqual(seen["headers"]["accept"], "*/*")
        self.assertNotIn("proxy-connection", seen["headers"])

    def test_bad_requests_never_reach_srt(self):
        for request in (b"GET /relative HTTP/1.1\r\n\r\n", b"CONNECT a b c HTTP/1.1\r\n\r\n",
                        b"GET ftp://x/ HTTP/1.1\r\n\r\n"):
            sock = self.connect()
            sock.sendall(request)
            head, _ = read_head(sock)
            self.assertTrue(head.startswith(b"HTTP/1.1 400"), (request, head))
        self.assertEqual(self.upstream.requests, [])

    def tunnel(self, host=b"allowed.test:443"):
        sock = self.connect()
        sock.sendall(b"CONNECT " + host + b" HTTP/1.1\r\n\r\n")
        head, _ = read_head(sock)
        return sock, head

    def closed_after(self, sock):
        # Seconds until the forwarder closed sock without sending anything.
        started = time.monotonic()
        self.assertEqual(sock.recv(4096), b"")
        return time.monotonic() - started

    def test_the_limits_are_the_documented_ones(self):
        for line in ("HEAD_LIMIT = 65536", "MAX_CONNECTIONS = 64", "HEAD_SECONDS = 2", "IDLE_SECONDS = 600"):
            self.assertIn("\n" + line + "\n", self.code)

    def test_srts_localhost_needs_no_name_lookup(self):
        self.stop()
        with mock.patch.object(self.upstream, "url", lambda: FakeSrtProxy.url(self.upstream)
                               .replace("@127.0.0.1:", "@localhost:")):
            self.start()
        self.assertIn(b"200", self.tunnel()[1])
        self.assertIn('"127.0.0.1" if upstream.hostname == "localhost"', self.code)

    def test_a_request_head_must_arrive_in_time_however_it_is_split(self):
        silent = self.connect()
        started = time.monotonic()
        self.assertLess(self.closed_after(silent), 4)
        self.assertGreater(time.monotonic() - started, 1)
        dripping = self.connect()
        started = time.monotonic()
        with self.assertRaises(OSError):
            while time.monotonic() - started < 6:
                dripping.sendall(b"C")
                time.sleep(0.2)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.upstream.requests, [])

    def test_a_head_over_the_limit_never_reaches_srt(self):
        sock = self.connect()
        with contextlib.suppress(OSError):
            sock.sendall(b"CONNECT allowed.test:443 HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n")
        with contextlib.suppress(ConnectionError):
            self.assertEqual(sock.recv(4096), b"")
        self.assertEqual(self.upstream.requests, [])

    def test_the_head_limit_does_not_count_what_follows_the_head(self):
        head = b"CONNECT allowed.test:443 HTTP/1.1\r\nX: "
        head += b"a" * (65535 - len(head))
        sock = self.connect()
        sock.sendall(head + b"\r\n\r\n" + b"b" * 5000)
        self.assertEqual(read_head(sock)[0], b"HTTP/1.1 200 Connection Established")

    def test_a_log_nobody_reads_stops_nothing(self):
        self.stop()
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        os.set_blocking(writer, False)
        with contextlib.suppress(BlockingIOError):
            while True:
                os.write(writer, b"x" * 512)
        os.set_blocking(writer, True)
        self.start(stderr=writer, MAX_CONNECTIONS=1)
        os.close(writer)
        self.assertIn(b"403", self.tunnel(b"blocked.test:443")[1])  # logged, or would be
        deadline = time.monotonic() + 5
        while b"200" not in (held := self.tunnel_or_refusal())[1]:
            self.assertLess(time.monotonic(), deadline)
        for _ in range(2):  # the first of these logs
            self.assertTrue(read_head(self.connect())[0].startswith(b"HTTP/1.1 503"))
        held[0].close()

    def tunnel_or_refusal(self):
        try:
            return self.tunnel()
        except ConnectionError:
            return None, b""

    def test_connections_over_the_limit_get_503_until_one_ends(self):
        self.stop()
        self.start(MAX_CONNECTIONS=2)
        first, head = self.tunnel()
        self.assertIn(b"200", head)
        self.assertIn(b"200", self.tunnel()[1])
        for _ in range(2):
            self.assertTrue(read_head(self.connect())[0].startswith(b"HTTP/1.1 503"))
        first.sendall(b"still here")
        self.assertEqual(first.recv(4096), b"echo:still here")
        first.close()
        deadline = time.monotonic() + 5
        while True:
            # Refused before the request is read, so the client may see a reset.
            try:
                head = self.tunnel()[1]
            except ConnectionError:
                head = b""
            if b"200" in head or time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self.assertIn(b"200", head)
        self.stop()
        self.assertGreaterEqual(self.process.stderr.read().count(b"connections are in use"), 1)

    def test_an_idle_tunnel_is_closed_and_a_busy_one_is_not(self):
        self.stop()
        self.start(IDLE_SECONDS=1)
        idle, _ = self.tunnel()
        busy, _ = self.tunnel()
        started = time.monotonic()
        while time.monotonic() - started < 2.5:
            busy.sendall(b"x")
            self.assertEqual(busy.recv(4096), b"echo:x")
            time.sleep(0.2)
        idle.settimeout(0.5)
        self.assertEqual(idle.recv(4096), b"")

    def test_a_large_transfer_with_a_slow_reader_is_complete(self):
        sock, _ = self.tunnel()
        data = os.urandom(3 * 1024 * 1024)

        def send():
            sock.sendall(data)
            sock.shutdown(socket.SHUT_WR)
        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        time.sleep(0.3)  # both directions fill up first
        received = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            received += chunk
        sender.join(5)
        self.assertEqual(received.replace(b"echo:", b""), data.replace(b"echo:", b""))

    def test_port_in_use_is_explained(self):
        result = subprocess.run([sys.executable, "-I", "-c", self.code, "127.0.0.1", str(self.port)],
                                env={"PATH": "/usr/bin:/bin", "HTTPS_PROXY": self.upstream.url()},
                                capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"already running", result.stderr)

    def test_no_srt_proxy_is_an_error(self):
        result = subprocess.run([sys.executable, "-I", "-c", self.code, "127.0.0.1", str(free_port())],
                                env={"PATH": "/usr/bin:/bin"}, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"HTTPS_PROXY", result.stderr)


class Launched(Exception):
    pass


class ProxyProject(unittest.TestCase):
    # A scratch account home and project; nothing is launched.

    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = self.base / "home"
        self.config = self.home / ".config/srt-agent"
        self.config.mkdir(parents=True)
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com"]},
            "agents": {"claude": {"network": {"allowedDomains": ["claude-only.example"]}}},
        }))
        self.bindir = self.base / "bin"
        self.bindir.mkdir()
        for name in ("srt", "claude"):
            (self.bindir / name).write_text("#!/bin/sh\n")
            (self.bindir / name).chmod(0o755)
        self.project = self.base / "proj"
        (self.project / ".git").mkdir(parents=True)
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({
            "filesystem": {}, "network": {"allowedDomains": ["shop.example"]}}))
        self.sa = load_launcher()
        self.sa.account_home = lambda: self.home
        self.sa.find_binary = lambda binary, agent, project: str(self.bindir / binary)
        self.sa.temp_base = lambda: self.base / "sa-tmp"
        real_short_tmp = self.sa.short_tmp
        self.sa.short_tmp = lambda root, kind, name, target, create=True: real_short_tmp(
            root, kind, name, target, create=False)
        self.sa.require_approval = lambda *args, **kwargs: "none"
        # It would take this test's own terminal and folder; see TerminalTest.
        self.sa.leave_terminal = lambda: None
        cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, cwd)

    def launch(self, *arguments):
        captured = {}

        def execve(path, command, env):
            captured["command"], captured["env"] = command, env
            raise Launched()
        with mock.patch.object(self.sa.os, "execve", execve), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Launched):
                self.sa.main(["proxy"] + list(arguments))
        return captured["command"]

    def show(self, *arguments):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["proxy", "--show"] + list(arguments))
        return json.loads(out.getvalue())


class ProxyCommandTest(ProxyProject):
    def test_runs_the_forwarder_on_the_project_port(self):
        command = self.launch()
        self.assertIn(self.sa.PROXY_CODE, command)
        expected = 30000 + int(hashlib.sha256(os.fsencode(str(self.project))).hexdigest()[:8], 16) % 10000
        self.assertEqual(self.sa.proxy_port(self.project), expected)
        self.assertEqual(command[-2:], ["127.0.0.1", str(expected)])
        self.assertEqual(self.launch("--port", "41234")[-2:], ["127.0.0.1", "41234"])
        # Straight on the framework interpreter: no agent wrapper, no stub.
        separator = command.index("--")
        self.assertEqual(command[separator + 1:separator + 4], [os.path.realpath(sys.executable), "-I", "-c"])
        self.assertNotIn(self.sa.EXEC_CODE, command)

    def grant_everything(self):
        # Something of every kind an agent could get, from every layer.
        (self.home / "notes").mkdir()
        (self.home / "tools").mkdir()
        (self.config / "groups/agent").mkdir(parents=True)
        (self.config / "groups/agent/proxy.jsonc").write_text(json.dumps(
            {"network": {"allowedDomains": ["agent-group.example"]}}))
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com", "dropped.example"], "deniedDomains": ["bad.example"],
                        "allowUnixSockets": ["/private/var/run/mDNSResponder"],
                        "allowMachLookup": ["com.apple.trustd.agent"], "allowLocalPorts": [7878],
                        "allowAllUnixSockets": True},
            "filesystem": {"allowRead": ["/usr", "~/notes"]},
            "allowAppleEvents": True, "enableWeakerNetworkIsolation": True, "enableWeakerNestedSandbox": True,
            "passEnv": ["PROXY_TEST_SECRET"], "setEnv": {"FROM_SET_ENV": "1"}, "path": ["~/tools"],
        }))
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({
            "filesystem": {"allowRead": ["."], "allowWrite": ["."]},
            "network": {"allowedDomains": ["shop.example"], "deniedDomains": ["worse.example"],
                        "allowLocalPorts": [7879]},
            "remove": {"network": {"allowedDomains": ["dropped.example"]}}}))

    def test_the_policy_is_the_projects_domains_and_nothing_else(self):
        self.grant_everything()
        framework = next(p for p in Path(os.path.realpath(sys.executable)).parents if p.name.endswith(".framework"))
        with mock.patch.dict(os.environ, {"PROXY_TEST_SECRET": "leaked"}):
            shown = self.show()
        self.assertEqual(shown["policy"], {
            "network": {"allowedDomains": ["example.com", "shop.example"],
                        "deniedDomains": ["bad.example", "worse.example"],
                        "allowUnixSockets": [], "allowMachLookup": [],
                        "allowLocalBinding": True, "allowAllUnixSockets": False},
            "filesystem": {"denyRead": ["/"], "allowRead": [str(framework), "/dev/urandom"],
                           "allowWrite": [], "denyWrite": ["/"]},
            "allowPty": False, "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False,
            "allowAppleEvents": False})
        self.assertEqual(shown["agent"], "proxy")
        self.assertIn("<inline python>", shown["command"])

    def test_the_environment_is_srts_own(self):
        self.grant_everything()
        captured = {}

        def execve(path, command, env):
            captured.update(env=env, policy=json.loads(Path(command[2]).read_text()))
            raise Launched()
        with mock.patch.dict(os.environ, {"PROXY_TEST_SECRET": "leaked", "ANTHROPIC_API_KEY": "leaked"}), \
                mock.patch.object(self.sa.os, "execve", execve), contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(Launched):
            self.sa.main(["proxy"])
        self.assertEqual(sorted(captured["env"]), ["HOME", "LC_ALL", "PATH", "TMPDIR"])
        self.assertNotIn("leaked", json.dumps(captured["env"]))
        self.assertEqual(captured["policy"], self.show()["policy"], "--show differs from the policy srt gets")

    def test_show_creates_nothing(self):
        before = sorted(self.base.rglob("*"))
        self.show()
        self.assertEqual(sorted(self.base.rglob("*")), before)

    def test_a_python_outside_a_framework_is_refused(self):
        with mock.patch.object(self.sa.sys, "executable", "/bin/sh"), self.assertRaisesRegex(RuntimeError, "framework"):
            self.show()

    def test_a_service_grant_over_the_state_folder_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "overlaps"):
            self.sa.service_policy(self.home / ".local/state")

    def test_it_has_no_agent_home_and_srts_folder_is_write_protected_for_agents(self):
        self.launch()
        storage = self.sa.project_storage_path(self.project)
        self.assertFalse((storage / "agents").exists())
        self.assertTrue((storage / "srt-tmp/proxy").is_dir())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "claude"])
        denied = json.loads(out.getvalue())["policy"]["filesystem"]["denyWrite"]
        self.assertIn(str(storage / "srt-tmp"), denied)

    def test_name_is_reserved_for_agents(self):
        for command in (["run", "proxy"], ["exec", "proxy"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.sa.main(command)
        (self.config / "config.jsonc").write_text(json.dumps({"agents": {"proxy": {"binary": "proxy"}}}))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(Exception):
            self.sa.main(["run", "--show", "claude"])

    def test_bad_port_and_arguments_are_refused(self):
        for arguments in (["--port", "80"], ["--port", "70000"], ["--", "x"]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.sa.main(["proxy"] + arguments)

    @unittest.skipUnless(shutil.which("shasum"), "needs shasum")
    def test_srt_edge_computes_the_same_ports(self):
        # srt-edge's own arithmetic, run against this project folder.
        script = SRT_EDGE.read_text()
        start = script.index('project=$(cd')
        end = script.index('profile=')
        snippet = script[start:end] + 'echo "$((20000 + n)) $((30000 + n))"\n'
        result = subprocess.run(["/bin/sh", "-c", "set -eu\n" + snippet, "srt-edge", str(self.project)],
                                capture_output=True, text=True, check=True)
        devtools, proxy = map(int, result.stdout.split())
        self.assertEqual(proxy, self.sa.proxy_port(self.project))
        self.assertEqual(devtools, proxy - 10000)

    def test_the_cdn_group_is_valid(self):
        path = SRT_EDGE.parent.parent / "net" / "cdn.jsonc"
        layer = self.sa.flat_layer(self.sa.parse_jsonc(path.read_bytes(), str(path)), str(path),
                                   self.sa.GROUP_LAUNCHER_KEYS, ("remove", "extends"))
        domains = layer["network"]["allowedDomains"]
        self.assertIn("code.jquery.com:443", domains)
        self.assertTrue(all(entry.endswith(":443") and "*" not in entry for entry in domains), domains)
        self.assertFalse([entry for entry in domains if "polyfill" in entry])

    def test_the_browser_group_is_valid_and_connects_to_the_devtools_port(self):
        # The example group as srt-agent reads it; its script run with a fake
        # npx that prints what it was given.
        group = GROUP.read_text()
        self.sa.flat_layer(self.sa.parse_jsonc(group.encode(), str(GROUP)), str(GROUP),
                           self.sa.GROUP_LAUNCHER_KEYS, ("remove", "extends"))
        entry = self.sa.parse_jsonc(group.encode(), str(GROUP))["mcpServers"]["browser"]
        resolved = self.sa.resolve_server(entry, self.project)
        self.assertIsNone(self.sa.adapter_problem("mcpServers", resolved, "claude", "claude"))
        fake = self.base / "fake-npx"
        fake.mkdir()
        (fake / "npx").write_text('#!/bin/sh\necho "$@"\n')
        (fake / "npx").chmod(0o755)
        result = subprocess.run([resolved["command"]] + resolved["args"], capture_output=True, text=True,
                                env={"PATH": str(fake) + ":/usr/bin:/bin"}, check=True)
        devtools = self.sa.proxy_port(self.project) - 10000
        self.assertEqual(result.stdout.split(),
                         ["-y", "@playwright/mcp@latest", "--cdp-endpoint", "http://127.0.0.1:" + str(devtools)])


class DetachTest(ProxyProject):
    """proxy --detach: approval in the terminal, then a detached child."""

    def test_detach_cannot_be_shown(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.sa.main(["proxy", "--detach", "--show"])

    def test_the_proxy_takes_live_changes_without_a_terminal(self):
        def args(**extra):
            values = {"command": "proxy", "check": False, "show": False, "no_pty_isolation": True, "detach": True}
            values.update(extra)
            return type("Args", (), values)()
        on = {"networkApproval": {"live": True}}
        blocker = self.sa.live_control_blocker
        with mock.patch.object(os, "isatty", lambda fd: False):
            self.assertIsNone(blocker(args(), on, {"network": {}}))
            # In the foreground too: leave_terminal takes the terminal away.
            self.assertIsNone(blocker(args(detach=False), on, {"network": {}}))
            # For an agent, the usual rule: a terminal and pty isolation.
            self.assertEqual(blocker(args(command="run", no_pty_isolation=False), on, {}),
                             "needs pty isolation and a terminal")
            self.assertIn("strictAllowlist", blocker(args(), on, {"network": {"strictAllowlist": True}}))

    def log(self):
        log = self.base / "proxy.log"
        return log

    def test_the_parent_prints_the_pid_once_the_proxy_listens(self):
        answers = iter([False, False, True])
        out = io.StringIO()
        with mock.patch.object(self.sa.os, "fork", lambda: 4242), \
                mock.patch.object(self.sa.os, "waitpid", lambda pid, flags: (0, 0)), \
                mock.patch.object(self.sa, "proxy_listening", lambda port: next(answers)), \
                mock.patch.object(self.sa.time, "sleep", lambda seconds: None), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as stopped:
                self.sa.detach_proxy(41234, self.log())
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(out.getvalue(), "4242\n")

    def test_the_parent_fails_with_the_log_when_the_proxy_stops(self):
        def waitpid(pid, flags):
            self.log().write_text("srt-agent proxy: cannot listen on 127.0.0.1:41234: in use\n")
            return pid, 256
        with mock.patch.object(self.sa.os, "fork", lambda: 4242), \
                mock.patch.object(self.sa.os, "waitpid", waitpid), \
                mock.patch.object(self.sa, "proxy_listening", lambda port: False):
            with self.assertRaises(RuntimeError) as failed:
                self.sa.detach_proxy(41234, self.log())
        self.assertIn("did not start", str(failed.exception))
        self.assertIn("cannot listen", str(failed.exception))

    def test_a_port_in_use_fails_before_forking(self):
        def fork():
            raise AssertionError("forked")
        with mock.patch.object(self.sa.os, "fork", fork), \
                mock.patch.object(self.sa, "proxy_listening", lambda port: True):
            with self.assertRaises(RuntimeError) as failed:
                self.sa.detach_proxy(41234, self.log())
        self.assertIn("already in use", str(failed.exception))

    def detached_launch(self, settings_extra=None):
        # main(["proxy", "--detach"]) as the detached child sees it: fork
        # returns 0, setsid and the descriptor moves are recorded, not done.
        if settings_extra:
            config = json.loads((self.config / "config.jsonc").read_text())
            config.update(settings_extra)
            (self.config / "config.jsonc").write_text(json.dumps(config))
        calls, captured = [], {}

        def execve(path, command, env):
            captured["command"], captured["env"] = command, env
            raise Launched()
        relay = mock.Mock(return_value=None)

        def start_relay(command, temp, agent, project, control=None):
            relay(command, agent, control is not None)
            if control:
                os.close(control["writer"])
                control["helper_pid"] = os.getpid()
            return None
        with mock.patch.object(self.sa.os, "fork", lambda: 0), \
                mock.patch.object(self.sa.os, "setsid", lambda: calls.append("setsid")), \
                mock.patch.object(self.sa.os, "dup2", lambda a, b, *rest: calls.append(("dup2", b))), \
                mock.patch.object(self.sa, "proxy_listening", lambda port: False), \
                mock.patch.object(self.sa, "srt_control_blocker", lambda srt, env: None), \
                mock.patch.object(self.sa, "start_notify_relay", start_relay), \
                mock.patch.object(self.sa, "confirm_live_registration", lambda *a: True), \
                mock.patch.object(self.sa.os, "execve", execve), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(Launched):
                self.sa.main(["proxy", "--detach"])
        return calls, captured, relay

    def test_the_child_leaves_the_terminal_and_runs_the_forwarder(self):
        calls, captured, relay = self.detached_launch()
        self.assertEqual(calls, ["setsid", ("dup2", 0), ("dup2", 1), ("dup2", 2)])
        self.assertIn(self.sa.PROXY_CODE, captured["command"])
        self.assertNotIn("SRT_AGENT_PTY", captured["env"])
        self.assertNotIn("--control-fd", captured["command"])
        relay.assert_not_called()
        self.assertTrue(self.sa.proxy_log_path(self.project).is_file())

    def test_the_child_registers_for_live_changes_after_detaching(self):
        calls, captured, relay = self.detached_launch({"networkApproval": {"live": True}})
        self.assertIn("--control-fd", captured["command"])
        relay.assert_called_once_with(None, "proxy", True)  # no notify, live control only
        self.assertEqual(calls[0], "setsid")


class TerminalTest(unittest.TestCase):
    """leave_terminal, on a real pseudo-terminal: what follows it (srt and
    the proxy) can print to the terminal but neither read nor type into it."""

    CHILD = r'''
import errno, fcntl, os, sys, termios
def attempt(name, action):
    try:
        action()
        print(name + "=ALLOWED")
    except OSError as error:
        print(name + "=" + errno.errorcode[error.errno])
print("CWD=" + os.getcwd())
print("STDIN=" + repr(os.read(0, 1)))
for fd in (1, 2):
    attempt("TYPE%d" % fd, lambda: fcntl.ioctl(fd, termios.TIOCSTI, b"x"))
    attempt("READ%d" % fd, lambda: os.read(fd, 1))
print("DONE")
'''

    def run_child(self, leave):
        sa = load_launcher()
        pid, master = pty.fork()
        if pid == 0:
            try:
                if leave:
                    sa.leave_terminal()
                else:
                    os.set_blocking(1, False)
                os.execv(sys.executable, [sys.executable, "-I", "-c", self.CHILD])
            finally:
                os._exit(97)
        output = b""
        os.write(master, b"" if leave else b"y\n")
        while True:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
        os.close(master)
        self.assertEqual(os.waitpid(pid, 0)[1], 0, output)
        return dict(line.strip().split("=", 1) for line in output.decode().splitlines() if "=" in line)

    def test_the_terminal_can_only_be_written(self):
        found = self.run_child(leave=True)
        self.assertEqual(found, {"CWD": "/", "STDIN": "b''", "TYPE1": "EPERM", "READ1": "EBADF",
                                 "TYPE2": "EPERM", "READ2": "EBADF"})

    def test_the_probe_sees_a_terminal_that_was_not_taken_away(self):
        # READ only: macOS, or a sandbox around these tests, may refuse
        # typing whatever the descriptor, so TYPE cannot be the control.
        found = self.run_child(leave=False)
        self.assertEqual(found.get("READ1"), "ALLOWED", found)

    def test_a_closed_stdin_does_not_cost_the_control_pipe(self):
        # The pipe is made before leave_terminal replaces descriptor 0.
        code = ("import importlib.machinery, importlib.util, os, stat, sys\n"
                "loader = importlib.machinery.SourceFileLoader('s', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(importlib.util.spec_from_loader('s', loader))\n"
                "loader.exec_module(m)\nos.close(0)\n"
                "class Stop(Exception): pass\n"
                "def prepare(*a, **k):\n    global pipe; pipe = os.pipe(); raise Stop\n"
                "m.prepare_project_proxy = prepare\n"
                "args = type('A', (), {'allow_home': 0, 'venv_mode': None, 'show': 0})()\n"
                "try: m.launch_project_proxy(args, None, None)\nexcept Stop: pass\n"
                "m.leave_terminal()\n"
                "print(all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in pipe))\n")
        result = subprocess.run([sys.executable, "-I", "-c", code, str(SCRIPT)], capture_output=True, timeout=60)
        self.assertEqual(result.stdout, b"True\n", result.stderr)

    def test_plain_files_are_kept(self):
        result = subprocess.run(
            [sys.executable, "-I", "-c", "import importlib.machinery, importlib.util, os, sys\n"
             "loader = importlib.machinery.SourceFileLoader('s', sys.argv[1])\n"
             "m = importlib.util.module_from_spec(importlib.util.spec_from_loader('s', loader))\n"
             "loader.exec_module(m); m.leave_terminal(); print(os.getcwd(), os.read(0, 9)); os.write(2, b'log')",
             str(SCRIPT)], input=b"typed", capture_output=True, timeout=60)
        self.assertEqual((result.stdout, result.stderr[-3:]), (b"/ b''\n", b"log"), result.stderr)


if __name__ == "__main__":
    unittest.main()

"""Tests for srt-agent key-proxy: its config, the request rewrite, the server
against a fake plain-HTTP upstream on loopback, the command's start checks,
and the allowlist entries agents get. Nothing is sandboxed here; whether
srt's proxy forwards localhost.localdomain is tests/probe_localdomain_route.sh.

Run: make test   (or: /usr/bin/python3 -I tests/test_srt_agent_key_proxy.py)
"""
import contextlib
import fcntl
import hashlib
import http.client
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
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


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("srt_agent", str(SCRIPT))
    spec = importlib.util.spec_from_loader("srt_agent", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sa = load_launcher()

CONFIG = {
    "port": 40123,
    "keys": {
        "openai": {"upstream": "https://api.openai.com/v1/", "env": "TEST_OPENAI_KEY"},
        "google": {"upstream": "https://generativelanguage.googleapis.com", "env": "TEST_GOOGLE_KEY"},
    },
}


def keys_for(config, values):
    checked = sa.validate_key_proxy(config)
    return {name: (entry["upstream"], values[name]) for name, entry in checked["keys"].items()}


class ConfigTest(unittest.TestCase):
    def test_normalizes(self):
        checked = sa.validate_key_proxy(CONFIG)
        self.assertEqual(checked["port"], 40123)
        self.assertIsNone(checked["agents"])
        openai = checked["keys"]["openai"]["upstream"]
        self.assertEqual((openai["host"], openai["port"], openai["path"]), ("api.openai.com", 443, "/v1"))
        self.assertEqual(sa.validate_key_proxy({"keys": CONFIG["keys"]})["port"], sa.KEY_PROXY_DEFAULT_PORT)
        self.assertEqual(sa.validate_key_proxy({**CONFIG, "agents": ["pi", "deepseek"]})["agents"], ["dsh", "pi"])

    def test_refuses(self):
        bad = [
            "not an object",
            {"keys": {}},
            {**CONFIG, "extra": 1},
            {**CONFIG, "port": 80},
            {**CONFIG, "port": "40000"},
            {**CONFIG, "agents": []},
            {**CONFIG, "agents": ["Not An Agent"]},
            {"keys": {"Bad Name": {"upstream": "https://a.example", "env": "K"}}},
            {"keys": {"a": {"upstream": "https://a.example"}}},
            {"keys": {"a": {"upstream": "https://a.example", "env": "K", "header": "x"}}},
            {"keys": {"a": {"upstream": "https://a.example", "env": "not a name"}}},
        ]
        for upstream in ("http://api.example.com", "https://user@api.example.com", "https://api.example.com/?q=1",
                         "https://API.example.com", "https://localhost", "https://api.example.com:99999",
                         "https://api.example.com/#frag", 5):
            bad.append({"keys": {"a": {"upstream": upstream, "env": "K"}}})
        for value in bad:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                sa.validate_key_proxy(value)

    def test_domains_per_agent(self):
        options = {"keyProxy": sa.validate_key_proxy({**CONFIG, "agents": ["pi"]})}
        self.assertEqual(sa.key_proxy_domains(options, "pi"), ["localhost.localdomain:40123", "127.0.0.1:40123"])
        self.assertEqual(sa.key_proxy_domains(options, "claude"), [])
        self.assertEqual(sa.key_proxy_domains(options, sa.PROXY_PROFILE), [])
        self.assertEqual(sa.key_proxy_domains({}, "pi"), [])
        every = {"keyProxy": sa.validate_key_proxy(CONFIG)}
        self.assertEqual(len(sa.key_proxy_domains(every, "claude")), 2)


class RewriteTest(unittest.TestCase):
    keys = keys_for(CONFIG, {"openai": "sk-real-openai", "google": "g-real"})
    host = [("Host", "localhost.localdomain:40123"), ("X-SRT-Agent-Key-Proxy", "session-token")]
    urls = {name: upstream["url"] for name, (upstream, _) in keys.items()}
    sessions = {hashlib.sha256(b"session-token").hexdigest(): dict(urls),
                hashlib.sha256(b"openai-only").hexdigest(): {"openai": urls["openai"]},
                hashlib.sha256(b"before-reload").hexdigest(): {"openai": "https://old.example.com/v1"}}

    def rewrite(self, target, headers):
        return sa.key_proxy_rewrite(target, self.host + headers, self.keys, 40123, self.sessions)

    def refused(self, target, headers, status, host=None):
        with self.assertRaises(sa.KeyProxyRefusal) as caught:
            sa.key_proxy_rewrite(target, (host if host is not None else self.host) + headers, self.keys, 40123,
                                 self.sessions)
        self.assertEqual(caught.exception.status, status, str(caught.exception))
        return str(caught.exception)

    def test_bearer_marker(self):
        name, upstream, path, headers = self.rewrite("/chat/completions", [
            ("Authorization", "Bearer srt-agent-key-proxy:openai"), ("Content-Type", "application/json"),
            ("Connection", "keep-alive"), ("Content-Length", "2"), ("Proxy-Authorization", "Basic x")])
        self.assertEqual((name, upstream["host"], path), ("openai", "api.openai.com", "/v1/chat/completions"))
        self.assertIn(("Authorization", "Bearer sk-real-openai"), headers)
        self.assertIn(("Host", "api.openai.com"), headers)
        lowered = [h.lower() for h, _ in headers]
        for dropped in ("connection", "content-length", "proxy-authorization"):
            self.assertNotIn(dropped, lowered)
        self.assertEqual(lowered.count("host"), 1)

    def test_header_and_query_forms(self):
        headers = self.rewrite("/v1beta/models?alt=sse", [("x-goog-api-key", "srt-agent-key-proxy:google")])[3]
        self.assertIn(("x-goog-api-key", "g-real"), headers)
        # Never in the URL: a redirect or an error could carry it back.
        self.refused("/v1beta/models/x:stream?alt=sse&key=srt-agent-key-proxy%3Agoogle", [], 401)
        _, _, path, _ = self.rewrite("/m?alt=sse", [("x-api-key", "srt-agent-key-proxy:google")])
        self.assertEqual(path, "/m?alt=sse")  # a query without a marker is kept as sent

    def test_absolute_form_target(self):
        _, _, path, _ = self.rewrite("http://localhost.localdomain:40123/models?x=1",
                                     [("Authorization", "Bearer srt-agent-key-proxy:openai")])
        self.assertEqual(path, "/v1/models?x=1")

    def test_real_key_is_never_replaced_or_forwarded(self):
        message = self.refused("/models", [("Authorization", "Bearer sk-someone-elses")], 401)
        self.assertNotIn("sk-someone-elses", message)
        # A real key next to a marker stays as it is; only the marker changes.
        headers = self.rewrite("/models", [("Authorization", "Bearer sk-mine"),
                                           ("x-api-key", "srt-agent-key-proxy:openai")])[3]
        self.assertIn(("Authorization", "Bearer sk-mine"), headers)
        self.assertIn(("x-api-key", "sk-real-openai"), headers)

    def test_marker_only_in_known_places(self):
        self.refused("/models", [("X-Other", "srt-agent-key-proxy:openai")], 401)
        self.refused("/models?api_key=srt-agent-key-proxy:openai", [], 401)

    def test_upstream_changed_since_launch(self):
        # A reload that points a name at another host must not inherit the
        # policy check made for the old one.
        headers = [("Host", "localhost.localdomain:40123"), ("X-SRT-Agent-Key-Proxy", "before-reload"),
                   ("Authorization", "Bearer srt-agent-key-proxy:openai")]
        with self.assertRaises(sa.KeyProxyRefusal) as refused:
            sa.key_proxy_rewrite("/m", headers, self.keys, 40123, self.sessions)
        self.assertEqual(refused.exception.status, 403)
        self.assertIn("changed after this session started", str(refused.exception))

    def test_leases_without_upstreams_serve_nothing(self):
        self.assertEqual(sa.key_proxy_session_map([{"token": "t", "names": ["openai"]}]), {})
        self.assertEqual(sa.key_proxy_session_map([{"token": "t", "names": {"openai": "https://x"}}]),
                         {"t": {"openai": "https://x"}})

    def test_unknown_and_conflicting_names(self):
        message = self.refused("/m", [("Authorization", "Bearer srt-agent-key-proxy:nope")], 401)
        self.assertIn("google, openai", message)
        self.refused("/m", [("Authorization", "Bearer srt-agent-key-proxy:openai"),
                            ("x-goog-api-key", "srt-agent-key-proxy:google")], 400)

    def test_browsers_and_other_hosts(self):
        marker = [("Authorization", "Bearer srt-agent-key-proxy:openai")]
        self.refused("/m", marker + [("Origin", "https://evil.example")], 403)
        self.refused("/m", marker + [("Sec-Fetch-Site", "cross-site")], 403)
        self.refused("/m", marker, 403, host=[("Host", "evil.example:40123")])
        self.refused("/m", marker, 403, host=[])
        self.assertEqual(sa.key_proxy_rewrite("/m", [("Host", "127.0.0.1:40123"), self.host[1]] + marker, self.keys,
                                              40123, self.sessions)[0], "openai")
        # Node's fetch sends sec-fetch-mode: cors; that alone is fine.
        self.assertEqual(self.rewrite("/m", marker + [("sec-fetch-mode", "cors")])[0], "openai")

    def test_session_tokens(self):
        marker = [("Authorization", "Bearer srt-agent-key-proxy:openai")]
        host = self.host[:1]
        self.refused("/m", marker, 401, host=host)
        self.refused("/m", marker + [("X-SRT-Agent-Key-Proxy", "guessed")], 401, host=host)
        self.refused("/m", marker + [("X-SRT-Agent-Key-Proxy", "session-token")] * 2, 401, host=host)
        only = host + [("X-SRT-Agent-Key-Proxy", "openai-only")]
        self.assertEqual(sa.key_proxy_rewrite("/m", only + marker, self.keys, 40123, self.sessions)[0], "openai")
        message = self.refused("/m", [("x-goog-api-key", "srt-agent-key-proxy:google")], 403, host=only)
        self.assertIn("generativelanguage.googleapis.com", message)
        # The token never goes upstream.
        headers = self.rewrite("/m", marker)[3]
        self.assertNotIn("x-srt-agent-key-proxy", [h.lower() for h, _ in headers])

    def test_bad_targets(self):
        marker = [("Authorization", "Bearer srt-agent-key-proxy:openai")]
        self.refused("models", marker, 400)
        self.refused("*", marker, 400)


class FakeUpstream:
    # Plain HTTP on loopback: /echo returns what arrived; /stream sends three
    # chunks 400 ms apart; /sized has a Content-Length.
    def __init__(self):
        received = self.received = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                received.append((self.path, dict(self.headers.items()), body))
                if self.path.endswith(("/cut", "/short")):
                    # A reply that ends early: inside a chunk, or its length.
                    self.close_connection = True
                    self.send_response(200)
                    self.send_header(*(("Transfer-Encoding", "chunked") if self.path.endswith("/cut")
                                       else ("Content-Length", "10")))
                    self.end_headers()
                    self.wfile.write(b"10\r\nabc" if self.path.endswith("/cut") else b"abc")
                    return
                if self.path.endswith(("/stream", "/slow", "/long")):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for i in range({"stream": 3, "slow": 10, "long": 40}[self.path.rpartition("/")[2]]):
                        data = b"data: part%d\n\n" % i
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                        self.wfile.flush()
                        time.sleep(0.4)
                    self.wfile.write(b"0\r\n\r\n")
                    return
                reply = json.dumps({"path": self.path, "body": body.decode()}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.send_header("X-Upstream", "yes")
                self.send_header("X-Echo-Auth", self.headers.get("Authorization", ""))
                self.end_headers()
                self.wfile.write(reply)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.handle_error = lambda *_: None  # tests cut replies off on purpose
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.upstream = FakeUpstream()
        self.addCleanup(self.upstream.close)
        self.keys = keys_for(CONFIG, {"openai": "sk-real-openai", "google": "g-real"})
        self.keys["openai"][0]["port"] = self.upstream.port
        self.connect = lambda upstream: http.client.HTTPConnection("127.0.0.1", upstream["port"], timeout=5)
        log = io.StringIO()
        patch = mock.patch.object(sa, "key_proxy_log", lambda message: log.write(message + "\n"))
        patch.start()
        self.addCleanup(patch.stop)
        self.log = log
        self.sessions = {hashlib.sha256(b"session-token").hexdigest(): {"openai": self.keys["openai"][0]["url"]}}
        self.lookup = lambda: self.sessions
        self.server = sa.make_key_proxy_server(0, self.keys, lambda: self.lookup(),
                                                connect=lambda upstream: self.connect(upstream))
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, path, headers, body=b"{}"):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(connection.close)
        connection.request("POST", path, body=body, headers={"Host": "127.0.0.1:" + str(self.port),
                                                             "X-SRT-Agent-Key-Proxy": "session-token", **headers})
        return connection.getresponse()

    def test_forwards_with_the_real_key(self):
        with mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port):
            response = self.request("/chat/completions", {"Authorization": "Bearer srt-agent-key-proxy:openai"},
                                    body=b'{"model": "x"}')
            reply = json.loads(response.read())
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("X-Upstream"), "yes")
        self.assertEqual(reply, {"path": "/v1/chat/completions", "body": '{"model": "x"}'})
        path, headers, _ = self.upstream.received[0]
        self.assertEqual(headers["Authorization"], "Bearer sk-real-openai")
        # An upstream that repeats the key in a header does not hand it back.
        self.assertEqual(response.getheader("X-Echo-Auth"), "Bearer srt-agent-key-proxy:openai")
        # The log line is written once the reply is relayed: allow for that.
        deadline = time.monotonic() + 3
        while "-> 200" not in self.log.getvalue() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIn("openai api.openai.com/v1/chat/completions -> 200", self.log.getvalue())
        self.assertNotIn("sk-real-openai", self.log.getvalue())

    def test_refuses_before_reading_the_body(self):
        # No token: refused at once, without waiting for a body never sent.
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(connection.close)
        connection.putrequest("POST", "/chat/completions", skip_host=True)
        connection.putheader("Host", "127.0.0.1:" + str(self.port))
        connection.putheader("Authorization", "Bearer srt-agent-key-proxy:openai")
        connection.putheader("Content-Length", "1000000")
        with mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port):
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 401)

    def test_streams_without_buffering(self):
        with mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port):
            started = time.monotonic()
            response = self.request("/stream", {"Authorization": "Bearer srt-agent-key-proxy:openai"})
            self.assertEqual(response.status, 200)
            first = response.read1(65536) if hasattr(response, "read1") else response.read(1)
            first_at = time.monotonic() - started
            rest = response.read()
        self.assertIn(b"part0", first)
        self.assertLess(first_at, 0.35)
        self.assertEqual((first + rest).count(b"data:"), 3)
        self.assertGreater(time.monotonic() - started, 0.7)

    def test_refusals_reach_the_client_as_json(self):
        with mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port):
            response = self.request("/m", {"Authorization": "Bearer sk-not-a-marker"})
            body = json.loads(response.read())
        self.assertEqual(response.status, 401)
        self.assertIn("srt-agent key-proxy", body["error"]["message"])
        self.assertEqual(self.upstream.received, [])

    def test_upstream_down_is_502(self):
        self.upstream.close()
        with mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port):
            response = self.request("/m", {"Authorization": "Bearer srt-agent-key-proxy:openai"})
            response.read()
        self.assertEqual(response.status, 502)

    HEAD = (b"POST /chat/completions HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nX-SRT-Agent-Key-Proxy: session-token\r\n"
            b"Authorization: Bearer srt-agent-key-proxy:openai\r\n")

    def raw(self, data):
        # A client that sends exactly data, authorized unless data says otherwise.
        patch = mock.patch.object(sa, "key_proxy_rewrite", self.rewrite_any_port)
        patch.start()
        self.addCleanup(patch.stop)
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall(data)
        return sock

    def head(self, *lines):
        return self.HEAD % self.port + b"".join(line + b"\r\n" for line in lines) + b"\r\n"

    def status(self, sock):
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return int(data[9:12] or b"0")
            data += chunk

    def until(self, condition):
        deadline = time.monotonic() + 5
        while not condition():
            self.assertLess(time.monotonic(), deadline, "timed out")
            time.sleep(0.01)

    def test_framing_must_be_exact(self):
        chunked = b"Transfer-Encoding: chunked"
        good = (self.head(chunked) + b"2\r\n{}\r\n0\r\n\r\n",
                self.head(chunked) + b"1;x=y\r\n{\r\n1\r\n}\r\n0\r\nTrailer: x\r\n\r\n",
                self.head(b"Content-Length: 2") + b"{}")
        for data in good:
            self.assertEqual(self.status(self.raw(data)), 200, data)
            self.assertEqual(self.upstream.received.pop()[2], b"{}")
        bad = (self.head(b"Content-Length: 2", chunked) + b"2\r\n{}\r\n0\r\n\r\n",
               self.head(b"Content-Length: 2", b"Content-Length: 3") + b"{}",
               self.head(b"Content-Length: +2") + b"{}", self.head(b"Content-Length: 2, 2") + b"{}",
               self.head(b"Transfer-Encoding: gzip, chunked") + b"0\r\n\r\n",
               self.head(b"Transfer-Encoding: identity") + b"0\r\n\r\n",
               self.head(chunked) + b"0x2\r\n{}\r\n0\r\n\r\n", self.head(chunked) + b"-1\r\n",
               self.head(chunked) + b"2\r\n{}}\r\n0\r\n\r\n", self.head(chunked) + b"\r\n")
        for data in bad:
            self.assertEqual(self.status(self.raw(data)), 400, data)
        # A client that stops halfway: never forwarded as if complete.
        for data in (self.head(b"Content-Length: 9") + b"{}", self.head(chunked) + b"2\r\n{}\r\n"):
            sock = self.raw(data)
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(self.status(sock), 400, data)
        self.assertEqual(self.upstream.received, [])

    def test_a_session_that_ends_while_its_body_arrives_is_refused(self):
        sock = self.raw(self.head(b"Content-Length: 2") + b"{")
        self.until(lambda: self.server.body_bytes == 2)
        self.sessions.clear()
        sock.sendall(b"}")
        self.assertEqual(self.status(sock), 401)
        self.assertEqual(self.upstream.received, [])

    def test_a_request_must_arrive_in_time_however_it_is_split(self):
        with mock.patch.object(sa, "KEY_PROXY_ADMISSION_SECONDS", 1):
            sock = self.raw(self.head(b"Content-Length: 1000"))
            started = time.monotonic()

            def drip():
                with contextlib.suppress(OSError):
                    while time.monotonic() - started < 4:
                        sock.sendall(b"x")
                        time.sleep(0.1)
            threading.Thread(target=drip, daemon=True).start()
            self.assertEqual(self.status(sock), 408)
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(self.upstream.received, [])

    def test_bodies_share_one_budget(self):
        with mock.patch.object(sa, "KEY_PROXY_BODY_BUDGET", 10):
            first = self.raw(self.head(b"Content-Length: 8") + b"{}")
            self.until(lambda: self.server.body_bytes == 8)
            self.assertEqual(self.status(self.raw(self.head(b"Content-Length: 8") + b"12345678")), 503)
            self.assertEqual(self.status(self.raw(
                self.head(b"Transfer-Encoding: chunked") + b"3\r\nabc\r\n0\r\n\r\n")), 503)
            first.sendall(b"      ")
            self.assertEqual(self.status(first), 200)
            self.until(lambda: self.server.body_bytes == 0)
            self.assertEqual(self.status(self.raw(self.head(b"Content-Length: 8") + b"12345678")), 200)

    def test_connections_over_the_limit_get_503_until_one_ends(self):
        self.assertEqual(sa.KEY_PROXY_CONNECTIONS, 64)
        silent = [socket.create_connection(("127.0.0.1", self.port), timeout=5) for _ in range(64)]
        for sock in silent:
            self.addCleanup(sock.close)
        self.until(lambda: len(self.server.receiving) == 64)
        extra = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.addCleanup(extra.close)
        self.assertEqual(self.status(extra), 503)
        silent[0].close()
        self.until(lambda: len(self.server.receiving) == 63)
        time.sleep(0.05)  # its slot is freed right after
        self.assertEqual(self.status(self.raw(self.head(b"Content-Length: 2") + b"{}")), 200)

    def test_a_drain_refuses_what_is_not_admitted_and_finishes_the_rest(self):
        admitted = self.raw(self.head(b"Content-Length: 2").replace(b"/chat/completions", b"/slow") + b"{}")
        self.until(lambda: self.upstream.received)
        waiting = {"silent": self.raw(b""), "request line": self.raw(b"POST /cha"),
                   "headers": self.raw(self.head()[:-20]), "body": self.raw(self.head(b"Content-Length: 9") + b"{}"),
                   "chunks": self.raw(self.head(b"Transfer-Encoding: chunked") + b"2\r\n{}\r\n")}
        self.until(lambda: len(self.server.receiving) == 5)
        time.sleep(0.1)
        started = time.monotonic()
        self.server.begin_drain()
        self.assertEqual({name: self.status(sock) for name, sock in waiting.items()},
                         {"silent": 503, "request line": 503, "headers": 503, "body": 503, "chunks": 503})
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(self.server.admitted, 1)
        # Accepted after the drain began (the listener is about to close):
        # refused, or reset as its request is never read.
        with contextlib.suppress(ConnectionError):
            self.assertIn(self.status(self.raw(self.head(b"Content-Length: 2") + b"{}")), (0, 503))
        self.server.finish_requests(10)
        self.assertEqual(self.server.admitted, 0)
        self.assertEqual(self.status(admitted), 200)
        self.assertEqual(len(self.upstream.received), 1)

    def test_admission_and_drain_are_one_decision(self):
        # The lock is held from the second authorization on, so the request
        # is at its admission when the drain begins. Whatever it decided
        # without the lock (not draining yet) must not count.
        authorizing, held = threading.Event(), threading.Event()
        calls = []

        def lookup():
            calls.append(1)
            if len(calls) == 2:
                authorizing.set()
                held.wait(5)
            return self.sessions
        self.lookup = lookup
        sock = self.raw(self.head(b"Content-Length: 2") + b"{}")
        self.assertTrue(authorizing.wait(5))
        with self.server.lock:
            held.set()
            time.sleep(0.3)
            self.assertEqual(self.upstream.received, [], "admitted without the lock")
            self.server.begin_drain()
        self.assertEqual(self.status(sock), 503)
        self.assertEqual(self.upstream.received, [])

    def test_a_drain_waits_for_a_connection_whose_thread_has_not_started(self):
        entered, go = threading.Event(), threading.Event()
        real = self.server.finish_request

        def finish_request(request, address):
            entered.set()
            go.wait(5)
            real(request, address)
        self.server.finish_request = finish_request
        sock = self.raw(b"")
        self.assertTrue(entered.wait(5))
        self.server.begin_drain()
        drained = threading.Thread(target=self.server.finish_requests, args=(5,), daemon=True)
        drained.start()
        drained.join(0.3)
        self.assertTrue(drained.is_alive(), "the drain ended without this connection")
        go.set()
        self.assertEqual(self.status(sock), 503)
        drained.join(5)
        self.assertFalse(drained.is_alive())

    def test_nothing_is_sent_once_connecting_took_too_long(self):
        # As a slow name lookup would: no socket timeout covers it.
        real = self.connect

        def connect(upstream):
            connection = real(upstream)
            opened = connection.connect

            def slow():
                time.sleep(1.2)
                opened()
            connection.connect = slow
            return connection
        self.connect = connect
        with mock.patch.object(sa, "KEY_PROXY_ADMISSION_SECONDS", 1):
            self.assertEqual(self.status(self.raw(self.head(b"Content-Length: 2") + b"{}")), 504)
        time.sleep(0.1)
        self.assertEqual(self.upstream.received, [])

    def test_a_reply_that_ends_early_is_logged(self):
        for path in (b"/cut", b"/short"):
            self.log.truncate(self.log.seek(0))
            self.status(self.raw(self.head(b"Content-Length: 2").replace(b"/chat/completions", path) + b"{}"))
            self.until(lambda: "-> 200" in self.log.getvalue())
            self.assertIn("ended early", self.log.getvalue(), path)

    def test_an_internal_error_is_logged_without_the_request(self):
        def broken():
            raise KeyError("session-token")
        self.lookup = broken
        self.assertEqual(self.status(self.raw(self.head(b"Content-Length: 2") + b"{}")), 0)
        self.until(lambda: "internal error" in self.log.getvalue())
        self.assertIn("KeyError", self.log.getvalue())
        self.assertNotIn("session-token", self.log.getvalue())

    def rewrite_any_port(self, target, headers, keys, port, sessions, real=sa.key_proxy_rewrite):
        return real(target, headers, keys, self.port, sessions)


# Inside a sandbox (an agent running these tests) ps does not start, and the
# key proxy then rightly refuses to work. Stand in for it there: a process's
# start time is a constant for as long as it runs. Used by the launcher under
# test here and in the spawned key proxies (as source).
WITHOUT_PS = """
def without_ps(module):
    import os
    if module.process_start(os.getpid()) != "unknown":
        return
    real = module.process_start
    module.process_start = lambda pid: None if real(pid) is None else "started"
    class Table:
        def get(self, pid):
            return module.process_start(pid) if type(pid) is int else None
    module.process_table = Table
"""
exec(WITHOUT_PS)


# Runs the launcher in a spawned key proxy with a scratch account home and
# short timers, so tests never touch your real state folder.
WRAPPER = WITHOUT_PS + """
import importlib.machinery, importlib.util, sys
from pathlib import Path
script, home = sys.argv[1], sys.argv[2]
loader = importlib.machinery.SourceFileLoader("srt_agent", script)
module = importlib.util.module_from_spec(importlib.util.spec_from_loader("srt_agent", loader))
loader.exec_module(module)
module.account_home = lambda: Path(home)
import json, os
(Path(home) / ("environ-" + str(os.getpid()) + ".json")).write_text(json.dumps(sorted(os.environ)))
module.short_tmp = lambda root, kind, name, target, create=True: target  # not in /tmp
write = module.key_proxy_write
def noted(name, data):  # which processes ever published themselves
    if name == module.KEY_PROXY_RECORD:
        (Path(home) / ("published-" + str(os.getpid()))).touch()
    write(name, data)
module.key_proxy_write = noted
without_ps(module)
module.KEY_PROXY_WATCH_SECONDS = 0.2
try:
    module.main(sys.argv[3:])
except RuntimeError as error:
    print("srt-agent: " + str(error), file=sys.stderr)
    sys.exit(1)
"""


# In srt's place: runs the real key server, as srt would, but without a
# sandbox and with a stand-in for every provider (or none). Keeps the policy.
FAKE_SRT = """#!%s -I
import http.client, importlib.machinery, importlib.util, os, shutil, sys
from pathlib import Path
loader = importlib.machinery.SourceFileLoader("srt_agent", sys.argv[6])
module = importlib.util.module_from_spec(importlib.util.spec_from_loader("srt_agent", loader))
loader.exec_module(module)
assert sys.argv[1] == "--settings" and sys.argv[3] == "--" and sys.argv[7:] == [module.KEY_SERVER_ARGUMENT], sys.argv
home = Path(os.environ["HOME"])
shutil.copyfile(sys.argv[2], home / "key-server-policy.json")
(home / "key-server-environ").write_text("\\n".join(sorted(os.environ)))
def connect(proxy, roots):
    assert "BEGIN CERTIFICATE" in roots
    def open(upstream):
        try:
            return http.client.HTTPConnection("127.0.0.1", int((home / "upstream-port").read_text()), timeout=5)
        except FileNotFoundError:
            return http.client.HTTPConnection("127.0.0.1", 1, timeout=5)
    return open
module.key_server_connect = connect
module.run_key_server()
""" % os.path.realpath(sys.executable)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Scratch(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = self.base / "home"
        self.home.mkdir()
        self.port = free_port()
        self.config = self.base / "config.jsonc"
        self.config.write_text(json.dumps({"keyProxy": {**CONFIG, "port": self.port}}))
        environment = {k: v for k, v in os.environ.items()
                       if k not in ("SANDBOX_RUNTIME", "TEST_OPENAI_KEY", "TEST_GOOGLE_KEY")}
        patch = mock.patch.dict(os.environ, environment, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.sa = load_launcher()
        self.sa.account_home = lambda: self.home
        without_ps(self.sa)
        self.sa.short_tmp = lambda root, kind, name, target, create=True: target
        srt = self.base / "srt"
        srt.write_text(FAKE_SRT)
        srt.chmod(0o755)
        os.environ["SRT_AGENT_SRT"] = str(srt)
        self.sa.key_proxy_command = lambda settings, auto: [
            sys.executable, "-I", "-c", WRAPPER, str(SCRIPT), str(self.home), "--settings", str(settings),
            "key-proxy", "--serve", "auto" if auto else "manual"]
        self.addCleanup(self.stop_any)

    def stop_any(self):
        record = self.sa.key_proxy_read(self.sa.KEY_PROXY_RECORD)
        if isinstance(record, dict) and type(record.get("pid")) is int:
            with contextlib.suppress(OSError):
                os.kill(record["pid"], 9)

    def command(self, *arguments):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.sa.main(["--settings", str(self.config), "key-proxy"] + list(arguments))
        return errors.getvalue()

    def wait_for(self, condition, seconds=10):
        deadline = time.monotonic() + seconds
        while not condition():
            if time.monotonic() > deadline:
                self.fail("timed out; log:\n" + self.log())
            time.sleep(0.05)

    def log(self):
        try:
            return self.sa.key_proxy_log_path().read_text()
        except OSError:
            return ""

    def listening(self):
        return self.sa.proxy_listening(self.port)

    def leases(self):
        return self.sa.key_proxy_read(self.sa.KEY_PROXY_LEASES) or []

    def record(self):
        return self.sa.key_proxy_read(self.sa.KEY_PROXY_RECORD)


    def add_lease(self, token):
        # A live session: this process.
        self.sa.key_proxy_write(self.sa.KEY_PROXY_LEASES, [{
            "pid": os.getpid(), "start": self.sa.process_start(os.getpid()),
            "token": hashlib.sha256(token).hexdigest(),
            "names": {"openai": CONFIG["keys"]["openai"]["upstream"]}}])

    def stopped(self):
        return self.sa.key_proxy_running() is None and not self.listening()


class CommandTest(Scratch):
    def test_refused_inside_the_sandbox(self):
        os.environ["SANDBOX_RUNTIME"] = "1"
        for arguments in ([], ["--detach"], ["--reload"]):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(RuntimeError, "outside the sandbox"):
                self.command(*arguments)

    def test_needs_config_and_a_key(self):
        for arguments in ([], ["--detach"], ["--reload"]):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(RuntimeError, "None of the keyProxy"):
                self.command(*arguments)
        self.config.write_text("{}")
        with self.assertRaisesRegex(RuntimeError, "No keyProxy"):
            self.command("--detach")

    def test_refuses_a_key_with_a_line_break(self):
        os.environ["TEST_OPENAI_KEY"] = "sk-real\r\nX-Injected: 1"
        with self.assertRaisesRegex(RuntimeError, "line break"):
            self.command("--detach")

    def test_detach_reload_stop(self):
        os.environ["TEST_OPENAI_KEY"] = "sk-first"
        errors = self.command("--detach")
        self.assertIn("no key for google (TEST_GOOGLE_KEY)", errors)
        self.assertNotIn("TEST_OPENAI_KEY", os.environ)
        self.assertTrue(self.listening())
        first = self.record()
        self.assertEqual((first["port"], first["auto"]), (self.port, False))
        self.assertIn("listening on http://localhost.localdomain:" + str(self.port), self.log())
        self.assertNotIn("sk-first", self.log())

        os.environ["TEST_OPENAI_KEY"] = "sk-again"
        with self.assertRaisesRegex(RuntimeError, "already runs"):
            self.command("--detach")

        os.environ["TEST_OPENAI_KEY"] = "sk-second"
        self.assertIn("reloaded", self.command("--reload"))
        second = self.record()
        self.assertNotEqual(second["pid"], first["pid"])
        self.assertFalse(second["auto"])
        self.assertTrue(self.listening())
        self.wait_for(lambda: self.sa.process_start(first["pid"]) is None)

        self.assertIn("stopped", self.command("--stop"))
        self.assertTrue(self.stopped())
        self.wait_for(lambda: self.record()["state"] == "stopped")
        self.assertEqual(list(self.sa.key_proxy_state().glob("key-proxy-fresh-*")), [])
        self.assertIn("not running", self.command("--stop"))

    def test_reload_finishes_admitted_requests_and_refuses_the_others(self):
        upstream = FakeUpstream()
        self.addCleanup(upstream.close)
        (self.home / "upstream-port").write_text(str(upstream.port))
        os.environ["TEST_OPENAI_KEY"] = "sk"
        self.command("--detach")
        old = self.record()["pid"]
        # A live session (this process), so its requests are authorized.
        self.add_lease(b"reload-token")

        def send(path, length):
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=30)
            self.addCleanup(sock.close)
            sock.sendall(b"POST " + path + b" HTTP/1.1\r\nHost: 127.0.0.1:" + str(self.port).encode()
                         + b"\r\nX-SRT-Agent-Key-Proxy: reload-token"
                         + b"\r\nAuthorization: Bearer srt-agent-key-proxy:openai\r\nContent-Length: "
                         + str(length).encode() + b"\r\n\r\n{}")
            return sock
        half_sent = send(b"/models", 4)
        time.sleep(0.3)
        streaming = send(b"/stream", 2)  # takes 1.2 s to answer
        self.wait_for(lambda: upstream.received)
        os.environ["TEST_OPENAI_KEY"] = "sk-new"
        self.command("--reload")
        self.assertNotEqual(self.record()["pid"], old)
        reply = half_sent.recv(4096)
        self.assertTrue(reply.startswith(b"HTTP/1.1 503 "), reply)
        answer = b""
        while True:
            chunk = streaming.recv(4096)
            if not chunk:
                break
            answer += chunk
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 ") and answer.endswith(b"0\r\n\r\n"), answer)
        self.assertEqual([path for path, _, _ in upstream.received], ["/v1/stream"])
        self.wait_for(lambda: self.sa.process_start(old) is None)

    def streaming(self):
        # A running key proxy with a request whose reply takes 16 seconds.
        upstream = FakeUpstream()
        self.addCleanup(upstream.close)
        (self.home / "upstream-port").write_text(str(upstream.port))
        os.environ["TEST_OPENAI_KEY"] = "sk"
        self.command("--detach")
        self.add_lease(b"token")
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        self.addCleanup(sock.close)
        sock.sendall(b"POST /long HTTP/1.1\r\nHost: 127.0.0.1:" + str(self.port).encode()
                     + b"\r\nX-SRT-Agent-Key-Proxy: token\r\nAuthorization: Bearer srt-agent-key-proxy:openai"
                     + b"\r\nContent-Length: 2\r\n\r\n{}")
        self.assertTrue(sock.recv(4096).startswith(b"HTTP/1.1 200 "))
        return self.record()["pid"], sock

    def test_stop_finishes_admitted_requests_and_a_new_one_can_start(self):
        old, sock = self.streaming()
        self.addCleanup(self.kill, old)
        self.assertIn("stopped", self.command("--stop"))
        self.assertFalse(self.listening())
        os.environ["TEST_OPENAI_KEY"] = "sk"
        self.command("--detach")
        self.assertNotEqual(self.record()["pid"], old)
        time.sleep(0.5)
        sock.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            while True:
                self.assertNotEqual(sock.recv(65536), b"", "the reply was cut off")
                time.sleep(0.01)
        # A second signal ends it at once.
        self.assertIsNotNone(self.sa.process_start(old))
        os.kill(old, 15)
        self.wait_for(lambda: self.sa.process_start(old) is None, seconds=3)
        self.assertTrue(self.listening())

    def kill(self, pid):
        with contextlib.suppress(OSError):
            os.kill(pid, 9)

    def test_in_the_terminal_it_restarts_without_the_keys_in_its_environment(self):
        os.environ["TEST_OPENAI_KEY"] = "sk-secret"
        os.environ["TERM"] = "xterm"
        captured = {}

        class Started(Exception):
            pass

        def dup2(fd, target):
            captured["stdin"] = os.read(fd, 65536)

        def execve(path, command, env):
            captured["command"], captured["env"] = command, env
            raise Started()
        with mock.patch.object(self.sa.os, "dup2", dup2), mock.patch.object(self.sa.os, "execve", execve), \
                self.assertRaises(Started):
            self.command()
        self.assertEqual(captured["command"][-2:], ["--serve", "manual"])
        self.assertNotIn("TEST_OPENAI_KEY", captured["env"])
        self.assertNotIn("sk-secret", json.dumps(captured["env"]))
        self.assertEqual(captured["env"].get("TERM"), "xterm")
        given = json.loads(captured["stdin"])
        self.assertEqual(given["keys"], {"TEST_OPENAI_KEY": "sk-secret"})
        # This process goes on as that instance.
        record = self.record()
        self.assertEqual((record["instance"], record["state"], record["pid"]),
                         (given["instance"], "starting", os.getpid()))
        (self.sa.key_proxy_state() / self.sa.KEY_PROXY_RECORD).unlink()  # stop_any would kill this process

    def test_serve_refuses_a_terminal_for_its_keys(self):
        with mock.patch.object(self.sa.sys.stdin, "isatty", lambda: True), \
                self.assertRaisesRegex(RuntimeError, "internal"):
            self.command("--serve", "manual")

    def test_reload_starts_one_when_none_runs(self):
        os.environ["TEST_OPENAI_KEY"] = "sk"
        self.assertIn("started", self.command("--reload"))
        self.assertTrue(self.listening())


class AutoStartTest(Scratch):
    def session(self):
        # Stands in for a launched session: the lease names its pid.
        process = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process

    def ensure(self, process, keys, names=("openai",)):
        config = self.sa.key_proxy_required(str(self.config))
        errors = io.StringIO()
        with mock.patch.object(self.sa.os, "getpid", lambda: process.pid), contextlib.redirect_stderr(errors):
            self.token = self.sa.ensure_key_proxy(str(self.config), config, keys, list(names),
                                                      self.base)
        return errors.getvalue()

    def send(self, headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        self.addCleanup(connection.close)
        connection.request("POST", "/models", body=b"{}", headers={"Host": "127.0.0.1:" + str(self.port), **headers})
        response = connection.getresponse()
        return response.status, response.read()

    def test_serves_live_sessions_only_for_their_names(self):
        session = self.session()
        self.ensure(session, {"TEST_OPENAI_KEY": "sk", "TEST_GOOGLE_KEY": "g"})
        token = {"X-SRT-Agent-Key-Proxy": self.token}
        openai = {"Authorization": "Bearer srt-agent-key-proxy:openai"}
        google = {"x-goog-api-key": "srt-agent-key-proxy:google"}
        self.assertEqual(self.send(openai)[0], 401)  # no token
        self.assertEqual(self.send({**openai, "X-SRT-Agent-Key-Proxy": "guessed"})[0], 401)
        self.assertEqual(self.send({**google, **token})[0], 403)  # not this session's
        # Accepted: forwarded upstream, whatever that answers (502 without network).
        self.assertNotIn(self.send({**openai, **token})[0], (401, 403))
        lease = self.leases()[-1]
        self.assertEqual(lease["names"], {"openai": CONFIG["keys"]["openai"]["upstream"]})
        session.kill()
        session.wait()
        # A token stops working once its session has ended.
        self.wait_for(lambda: self.leases() == [] and not self.listening())

    def test_another_program_on_the_port_stops_the_launch(self):
        # Something else listening there is not the key proxy: the agent
        # would send it its requests, so the launch does not go ahead.
        other = socket.socket()
        self.addCleanup(other.close)
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", self.port))
        other.listen()
        with self.assertRaisesRegex(RuntimeError, "not the key proxy"):
            self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        self.assertEqual(self.leases(), [])
        self.assertIsNone(self.sa.key_proxy_running())

    def test_a_key_proxy_on_another_port_stops_the_launch(self):
        # Starting a second one would overwrite the first one's record.
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        first = self.record()
        new_port = free_port()
        self.config.write_text(json.dumps({"keyProxy": {**CONFIG, "port": new_port}}))
        with self.assertRaisesRegex(RuntimeError, "--stop"):
            self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        self.assertEqual(self.record(), first)
        self.assertFalse(self.sa.proxy_listening(new_port))

    def test_an_instance_nobody_waits_for_does_not_serve(self):
        # The record names another instance: whatever this one's port, it
        # would overwrite the running one's record.
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        first = self.record()
        self.config.write_text(json.dumps({"keyProxy": {**CONFIG, "port": free_port()}}))
        with mock.patch.object(self.sa, "read_key_proxy_keys", lambda config: ("0" * 24, os.environ["SRT_AGENT_SRT"], {"TEST_OPENAI_KEY": "sk"}, [])), \
                mock.patch.object(self.sa.resource, "setrlimit"), mock.patch.object(self.sa, "leave_terminal"), \
                mock.patch.object(self.sa, "key_proxy_log"), self.assertRaisesRegex(RuntimeError, "no longer wanted"):
            self.sa.serve_key_proxy(str(self.config), auto=False)
        self.assertEqual(self.record(), first)

    def test_an_instance_authorizes_nothing_without_its_own_fresh_look(self):
        session = self.session()
        self.ensure(session, {"TEST_OPENAI_KEY": "sk"})
        headers = {"Authorization": "Bearer srt-agent-key-proxy:openai", "X-SRT-Agent-Key-Proxy": self.token}
        self.assertNotIn(self.send(headers)[0], (401, 403, 503))
        instance = self.record()["instance"]
        with self.sa.key_proxy_lock():  # its watcher waits meanwhile
            now = self.sa.key_proxy_clock()
            for data in ({"instance": instance, "began": now - 16}, {"instance": instance, "began": now + 60},
                         {"instance": "0" * 24, "began": now}, {"instance": instance}, []):
                self.sa.key_proxy_write(self.sa.KEY_PROXY_FRESH + instance, data)
                self.assertEqual(self.send(headers)[0], 503, data)
            self.sa.key_proxy_write(self.sa.KEY_PROXY_FRESH + "0" * 24, {"instance": "0" * 24, "began": now})
            self.assertEqual(self.send(headers)[0], 503, "another instance's look counted")
        # Its next look restores it: the sessions were never dropped.
        self.wait_for(lambda: self.send(headers)[0] not in (401, 403, 503))

    def test_a_launch_right_after_sleep_waits_for_a_usable_token(self):
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        instance, real = self.record()["instance"], self.sa.key_proxy_running

        def running():
            # Found serving, but its last look was before the sleep.
            self.sa.key_proxy_write(self.sa.KEY_PROXY_FRESH + instance, {
                "instance": instance, "began": self.sa.key_proxy_clock() - 3600})
            return real()
        with mock.patch.object(self.sa, "key_proxy_running", running):
            self.ensure(self.session(), {})
        self.assertNotIn(self.send({"Authorization": "Bearer srt-agent-key-proxy:openai",
                                    "X-SRT-Agent-Key-Proxy": self.token})[0], (401, 403, 503))

    def test_a_failed_look_drops_no_session_and_refreshes_nothing(self):
        session = self.session()
        self.ensure(session, {"TEST_OPENAI_KEY": "sk"})
        instance = self.record()["instance"]
        with self.sa.key_proxy_lock():
            # One whose session is gone: only a good look may drop it.
            self.sa.key_proxy_write(self.sa.KEY_PROXY_LEASES, self.leases() + [{**self.leases()[0], "pid": 2 ** 30}])
            leases, fresh = self.leases(), self.sa.key_proxy_read(self.sa.KEY_PROXY_FRESH + instance)
            with mock.patch.object(self.sa, "process_table", lambda: None):
                self.assertIsNone(self.sa.key_proxy_observe(instance))
            clock = iter([100.0, 106.0])  # a look that took too long
            with mock.patch.object(self.sa, "key_proxy_clock", lambda: next(clock)):
                self.assertIsNone(self.sa.key_proxy_observe(instance))
            self.assertEqual(self.leases(), leases)
            self.assertEqual(self.sa.key_proxy_read(self.sa.KEY_PROXY_FRESH + instance), fresh)
            self.assertEqual(len(self.sa.key_proxy_observe(instance)), 1)

    def test_a_launch_whose_start_time_is_unknown_is_refused(self):
        with mock.patch.object(self.sa, "process_start", lambda pid: "unknown"), \
                self.assertRaisesRegex(RuntimeError, "start time"):
            self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        self.assertIsNone(self.record())

    def test_one_started_by_an_older_version_can_be_replaced(self):
        # Its record has no state; it removes it when it ends.
        old = subprocess.Popen([sys.executable, "-c", "import signal, socket, sys\n"
                                "signal.signal(signal.SIGHUP, lambda *_: sys.exit())\n"
                                "s = socket.create_server(('127.0.0.1', int(sys.argv[1])))\n"
                                "print('up', flush=True)\nwhile True: s.accept()", str(self.port)],
                               stdout=subprocess.PIPE)
        self.addCleanup(old.stdout.close)
        self.addCleanup(old.wait)
        self.addCleanup(old.kill)
        old.stdout.readline()
        self.sa.key_proxy_write(self.sa.KEY_PROXY_RECORD, {
            "pid": old.pid, "start": self.sa.process_start(old.pid), "port": self.port, "auto": True})
        for keys in ({"TEST_OPENAI_KEY": "sk"}, {}):  # a launch usually has none
            with self.assertRaisesRegex(RuntimeError, "older srt-agent.*--reload"):
                self.ensure(self.session(), keys)
        os.environ["TEST_OPENAI_KEY"] = "sk"
        self.ensure_lease()
        self.assertIn("reloaded", self.command("--reload"))
        self.assertTrue(self.record()["auto"])
        self.assertEqual(self.record()["state"], "serving")
        self.assertEqual(old.wait(5), 0)

    def ensure_lease(self):
        self.add_lease(b"some-session")  # an automatic one would stop without

    def test_the_key_servers_sandbox_and_environment(self):
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk-secret"})
        policy = json.loads((self.home / "key-server-policy.json").read_text())
        framework = next(p for p in Path(os.path.realpath(sys.executable)).parents if p.name.endswith(".framework"))
        state = self.sa.key_proxy_state().resolve()
        self.assertEqual(policy["network"], {
            # Only the providers it has a key for.
            "allowedDomains": ["api.openai.com:443"], "deniedDomains": [], "allowUnixSockets": [],
            "allowMachLookup": [], "allowLocalBinding": False, "allowAllUnixSockets": False})
        self.assertEqual(policy["filesystem"], {
            "denyRead": ["/"], "allowWrite": [], "denyWrite": ["/"],
            "allowRead": [str(framework), "/dev/urandom", str(SCRIPT), str(state / "key-proxy-leases.json"),
                          str(state / ("key-proxy-fresh-" + self.record()["instance"]))]})
        self.assertNotIn("sk-secret", json.dumps(policy))
        names = set((self.home / "key-server-environ").read_text().split("\n")) - {"__CF_USER_TEXT_ENCODING"}
        self.assertEqual(names, {"HOME", "LC_ALL", "PATH", "TMPDIR"})
        # srt's settings file is not kept.
        self.assertEqual(list((state.parent / "policies/key-proxy").iterdir()), [])

    def test_a_key_server_that_dies_is_not_advertised(self):
        # Its supervisor still runs at that moment, says so and ends.
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        record = self.record()
        self.assertNotEqual(record["pid"], record["server_pid"])
        os.kill(record["server_pid"], 9)
        self.wait_for(lambda: self.record()["state"] == "stopped")
        self.wait_for(lambda: self.sa.process_start(record["pid"]) is None)
        self.assertFalse(self.listening())
        self.assertIn("ended unexpectedly", self.log())

    def test_a_key_server_that_never_starts_is_an_error(self):
        Path(os.environ["SRT_AGENT_SRT"]).write_text("#!/bin/sh\necho srt is broken >&2\nexit 3\n")
        with self.assertRaisesRegex(RuntimeError, "(?s)did not start.*srt is broken"):
            self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk"})
        self.assertFalse(self.listening())
        self.assertEqual(self.record()["state"], "stopped")

    def test_keys_are_not_in_the_proxys_environment(self):
        self.ensure(self.session(), {"TEST_OPENAI_KEY": "sk-secret"})
        pid = self.record()["pid"]
        names = json.loads((self.home / ("environ-" + str(pid) + ".json")).read_text())
        self.assertNotIn("TEST_OPENAI_KEY", names)
        self.assertNotIn("sk-secret", self.log())

    def test_starts_once_and_stops_with_the_last_session(self):
        first, second = self.session(), self.session()
        self.assertIn("started the key proxy", self.ensure(first, {"TEST_OPENAI_KEY": "sk"}))
        self.assertTrue(self.record()["auto"])
        pid = self.record()["pid"]
        # A second launch finds it running and only leases.
        self.assertEqual(self.ensure(second, {"TEST_OPENAI_KEY": "sk"}), "")
        self.assertEqual(self.record()["pid"], pid)
        self.assertEqual(len(self.leases()), 2)
        first.kill()
        first.wait()
        time.sleep(1)
        self.assertTrue(self.listening())
        second.kill()
        second.wait()
        self.wait_for(lambda: not self.listening())
        self.wait_for(lambda: self.record()["state"] == "stopped")
        self.assertIn("no session uses the key proxy any more", self.log())

    def test_reload_keeps_auto_mode(self):
        session = self.session()
        self.ensure(session, {"TEST_OPENAI_KEY": "sk"})
        os.environ["TEST_OPENAI_KEY"] = "sk-new"
        self.command("--reload")
        self.assertTrue(self.record()["auto"])
        session.kill()
        session.wait()
        self.wait_for(lambda: not self.listening())

    def test_without_keys_the_launch_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "no keys to start it"):
            self.ensure(self.session(), {})
        self.assertFalse(self.listening())
        self.assertEqual(self.leases(), [])

    def test_the_process_table_agrees_with_single_lookups(self):
        table = load_launcher().process_table()
        if table is None:
            self.skipTest("ps does not run here")
        self.assertEqual(table[os.getpid()], load_launcher().process_start(os.getpid()))


class ContractTest(Scratch):
    """The startup and reload contract of the sandboxed key proxy (plan 7.2),
    by behaviour only: which instance serves, what a returned token can do,
    what is left behind. Real processes; launches are forked, each with its
    own pid."""

    SLOW = "import time; time.sleep(2)\n"
    BROKEN = "raise SystemExit('broken on purpose')\n"
    KEYS = {"TEST_OPENAI_KEY": "sk"}

    def setUp(self):
        super().setUp()
        self.upstream = FakeUpstream()
        self.addCleanup(self.upstream.close)
        (self.home / "upstream-port").write_text(str(self.upstream.port))
        self.prelude = ""  # run first by every server started from now on
        real = self.sa.key_proxy_command

        def command(settings, auto):
            argv = real(settings, auto)
            return [self.note_pid() + self.prelude + part if part == WRAPPER else part for part in argv]
        self.sa.key_proxy_command = command
        self.addCleanup(self.stop_servers)

    def note_pid(self):
        return "import os, sys; open(sys.argv[2] + '/server-' + str(os.getpid()), 'w').close()\n"

    def servers(self):
        # Every server process started, and those still running.
        pids = [int(path.name.split("-")[1]) for path in self.home.glob("server-*")]
        return pids, [pid for pid in pids if self.sa.process_start(pid) is not None]

    def stop_servers(self):
        for pid in self.servers()[1]:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)

    def known(self, token):
        # Whether the serving instance forwards this session's request to the
        # provider it may use (a stand-in answers). None: nothing listens.
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("POST", "/models", body=b"{}", headers={
                "Host": "127.0.0.1:" + str(self.port), "X-SRT-Agent-Key-Proxy": token,
                "Authorization": "Bearer srt-agent-key-proxy:openai"})
            return connection.getresponse().status == 200
        except OSError:
            return None
        finally:
            connection.close()

    def fork(self, action):
        # action in a process of its own, which then lives on like a session.
        # Returns (pid, a function that waits for the action's result).
        reader, writer = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(reader)
                sys.stderr = io.StringIO()
                try:
                    result = action()
                except (Exception, SystemExit) as error:
                    result = {"error": repr(error)}
                os.write(writer, json.dumps(result).encode())
                os.close(writer)
                time.sleep(120)
            finally:
                os._exit(0)
        os.close(writer)
        self.addCleanup(self.end, pid)
        output = os.fdopen(reader, "rb")
        self.addCleanup(output.close)

        def result(seconds=30):
            ready, _, _ = select.select([output], [], [], seconds)
            self.assertTrue(ready, "no result; log:\n" + self.log())
            return json.loads(output.read() or b"{}")
        return pid, result

    def end(self, pid):
        with contextlib.suppress(OSError):
            os.kill(pid, 9)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)

    def launch(self, keys=True):
        # A launch, as main() makes one; its token is tried at once.
        config = self.sa.key_proxy_required(str(self.config))

        def action():
            token = self.sa.ensure_key_proxy(str(self.config), config, self.KEYS if keys else {},
                                             ["openai"], self.base)
            return {"token": token, "known": self.known(token)}
        return self.fork(action)

    def reload(self):
        os.environ.update(self.KEYS)
        return self.command("--reload")

    def assertOneServer(self):
        self.wait_for(lambda: len(self.servers()[1]) == 1)
        self.assertEqual(self.record()["pid"], self.servers()[1][0])

    # 1. Concurrent launches produce exactly one serving instance.
    def test_concurrent_launches_share_one_instance(self):
        started = time.monotonic()
        launches = [self.launch()[1] for _ in range(4)]
        results = [result() for result in launches]
        self.assertTrue(all(r.get("known") for r in results), results)
        self.assertLess(time.monotonic() - started, self.sa.KEY_PROXY_START_SECONDS)
        self.assertEqual(len(self.servers()[0]), 1)
        self.assertOneServer()
        self.assertTrue(all(self.known(r["token"]) for r in results))

    # 2. No process waits for a lock that the process it waits on needs.
    def test_the_lock_is_free_while_an_instance_starts(self):
        self.prelude = self.SLOW
        _, result = self.launch()
        self.wait_for(lambda: self.servers()[0])
        fd = os.open(self.sa.key_proxy_state() / self.sa.KEY_PROXY_LOCK, os.O_RDWR)
        self.addCleanup(os.close, fd)

        def free():
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                return True
            except BlockingIOError:
                return False
        # The server sleeps for 2 s first: all that while nobody may hold it.
        time.sleep(0.5)
        samples = []
        while len(samples) < 20:
            samples.append(free())
            time.sleep(0.05)
        self.assertFalse(self.listening(), "the start was not slow enough for this test")
        self.assertTrue(result().get("known"))
        self.assertTrue(all(samples), samples)

    # 3, 4. A returned token works at once, however long the start took.
    def test_a_token_works_as_soon_as_it_is_returned(self):
        self.prelude = self.SLOW
        first = self.launch()[1]
        self.wait_for(lambda: self.servers()[0])
        second = self.launch(keys=False)[1]  # waits for the first one's start
        self.assertEqual((first().get("known"), second().get("known")), (True, True))

    # 3. No token is returned without an instance that can authorize it.
    def test_no_token_without_an_instance(self):
        self.sa.KEY_PROXY_START_SECONDS = 2
        self.prelude = self.BROKEN
        result = self.launch()[1]()
        self.assertNotIn("token", result)
        self.assertRegex(result.get("error", ""), r"^RuntimeError\(.*key proxy")  # refused, not crashed

    # 5. A failed initialization leaves no serving record.
    def test_a_failed_start_leaves_nothing_serving(self):
        self.sa.KEY_PROXY_START_SECONDS = 2
        self.prelude = self.BROKEN
        os.environ.update(self.KEYS)
        with self.assertRaisesRegex(RuntimeError, "did not start"):
            self.command("--detach")
        self.assertIsNone(self.sa.key_proxy_running())
        self.assertFalse(self.sa.key_proxy_serving(self.port))
        # Nor anything that stops the next one.
        self.sa.KEY_PROXY_START_SECONDS = 10
        self.prelude = ""
        self.assertTrue(self.launch()[1]().get("known"))
        self.assertOneServer()

    # 6. Reload keeps the mode and the leases.
    def test_reload_keeps_the_mode_and_the_sessions(self):
        for auto in (True, False):
            with self.subTest(auto=auto):
                if not auto:
                    os.environ.update(self.KEYS)
                    self.command("--stop")
                    self.wait_for(lambda: not self.servers()[1])
                    self.command("--detach")
                token = self.launch()[1]()["token"]
                old = self.record()["pid"]
                self.reload()
                self.assertTrue(self.known(token), "the reloaded instance does not know the session")
                self.assertNotEqual(self.record()["pid"], old)
                self.assertIs(self.record()["auto"], auto)
                self.assertOneServer()

    def test_a_failed_reload_serves_nothing_and_keeps_the_sessions(self):
        token = self.launch()[1]()["token"]
        self.sa.KEY_PROXY_START_SECONDS = 2
        self.prelude = self.BROKEN
        with self.assertRaisesRegex(RuntimeError, "did not start"):
            self.reload()
        self.assertFalse(self.listening())
        self.assertFalse(self.sa.key_proxy_serving(self.port))
        self.assertEqual(len(self.leases()), 1)
        self.sa.KEY_PROXY_START_SECONDS = 10
        self.prelude = ""
        self.reload()
        self.assertTrue(self.known(token))
        self.assertOneServer()

    def test_a_second_reload_during_one_is_refused(self):
        self.assertTrue(self.launch()[1]().get("known"))
        self.prelude = self.SLOW
        first = self.fork(lambda: {"said": self.reload()})[1]
        self.wait_for(lambda: len(self.servers()[0]) == 2)
        error = None
        try:
            self.reload()
        except (RuntimeError, SystemExit) as refused:
            error = refused
        during = not self.listening()
        self.assertIn("said", first())
        self.assertIsInstance(error, RuntimeError)
        self.assertTrue(during, "it waited for the first reload to finish")
        self.assertEqual(len(self.servers()[0]), 2, "it started another replacement")
        self.assertOneServer()

    # 7. An instance whose server is gone is not advertised as usable.
    def test_a_killed_server_is_replaced_by_the_next_launch(self):
        token = self.launch()[1]()["token"]
        old = self.record()["pid"]
        os.kill(old, 9)
        self.wait_for(lambda: self.sa.process_start(old) is None)
        self.assertFalse(self.sa.key_proxy_serving(self.port))
        self.assertTrue(self.launch()[1]().get("known"))
        self.assertTrue(self.known(token), "the earlier session was lost with the server")
        self.assertOneServer()

    def test_a_live_pid_and_another_listener_are_not_an_instance(self):
        # A record as the current code writes it, whose server is gone; its
        # pid is that of a live process, and something else has the port.
        self.assertTrue(self.launch()[1]().get("known"))
        record = self.record()
        for pid in self.servers()[1]:
            os.kill(pid, 9)
        self.wait_for(lambda: not self.servers()[1] and not self.listening())
        alive = subprocess.Popen(["/bin/sleep", "60"])
        self.addCleanup(alive.wait)
        self.addCleanup(alive.kill)
        self.sa.key_proxy_write(self.sa.KEY_PROXY_RECORD, {
            **record, "pid": alive.pid, "start": self.sa.process_start(alive.pid)})
        other = socket.create_server(("127.0.0.1", self.port))
        self.addCleanup(other.close)
        config = self.sa.key_proxy_required(str(self.config))
        with self.assertRaisesRegex(RuntimeError, "not the key proxy"):
            self.sa.ensure_key_proxy(str(self.config), config, self.KEYS, ["openai"], self.base)

    # 8. A starter that dies after spawning, and a second one.
    def test_a_starter_that_dies_leaves_one_instance_in_the_end(self):
        self.prelude = self.SLOW
        dying, _ = self.launch()
        self.wait_for(lambda: self.servers()[0])
        abandoned = self.servers()[0][0]
        self.end(dying)
        self.assertFalse(self.listening(), "the first server was not slow enough for this test")
        self.prelude = ""
        result = self.launch()[1]()
        self.assertTrue(result.get("known"), result)
        time.sleep(2.5)  # the first server has woken up by now
        self.assertOneServer()
        self.assertTrue(self.known(result["token"]))
        self.assertNotEqual(self.record()["pid"], abandoned)
        self.assertEqual([path.name for path in self.home.glob("published-*")],
                         ["published-" + str(self.record()["pid"])], "the abandoned server published itself")


class LaunchScratch(unittest.TestCase):
    # srt-agent run --show: the agents keyProxy names get both entries.
    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = self.base / "home"
        config = self.home / ".config/srt-agent"
        config.mkdir(parents=True)
        (config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com", "api.openai.com"]},
            "agents": {"pi": {"network": {"allowedDomains": ["api.anthropic.com"]}, "passEnv": ["TEST_OPENAI_KEY"]},
                       "claude": {"passEnv": ["TEST_OPENAI_KEY"]}},
            "keyProxy": {**CONFIG, "agents": ["pi"]},
        }))
        bindir = self.base / "bin"
        bindir.mkdir()
        for name in ("srt", "claude", "pi"):
            (bindir / name).write_text("#!/bin/sh\n")
            (bindir / name).chmod(0o755)
        self.project = self.base / "proj"
        (self.project / ".git").mkdir(parents=True)
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({"filesystem": {}, "network": {}}))
        self.sa = load_launcher()
        self.sa.account_home = lambda: self.home
        self.sa.find_binary = lambda binary, agent, project: str(bindir / binary)
        self.sa.temp_base = lambda: self.base / "sa-tmp"
        real_short_tmp = self.sa.short_tmp
        self.sa.short_tmp = lambda root, kind, name, target, create=True: real_short_tmp(
            root, kind, name, target, create=False)
        self.sa.require_approval = lambda *args, **kwargs: "none"
        cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, cwd)

    def show(self, agent):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"TEST_OPENAI_KEY": "sk-real"}), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", agent])
        return json.loads(out.getvalue())

    def allowed(self, agent):
        network = self.show(agent)["policy"]["network"]
        self.assertFalse(network.get("allowLocalBinding", False))
        return network["allowedDomains"]


class LaunchTest(LaunchScratch):
    def test_names_follow_the_sessions_policy(self):
        shown = self.show("pi")
        self.assertEqual(shown["key_proxy"]["names"], ["openai"])  # google's host is not allowed
        self.assertEqual(shown["environment"]["SRT_AGENT_KEY_PROXY_TOKEN"], "<new for each launch>")
        for project in ({"remove": {"network": {"allowedDomains": ["api.openai.com"]}}},
                        {"network": {"deniedDomains": ["api.openai.com"]}}):
            with self.subTest(project=project):
                (self.project / ".srt-agent.jsonc").write_text(json.dumps({"filesystem": {}, "network": {}, **project}))
                shown = self.show("pi")
                self.assertEqual(shown["key_proxy"]["names"], [])
                self.assertNotIn("SRT_AGENT_KEY_PROXY_TOKEN", shown["environment"])

    def test_relative_settings_are_read_from_the_project(self):
        # As load_base_policy reads them: the key proxy config must come
        # from the same file, whatever the current directory.
        (self.project / "other.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["api.openai.com"]},
            "keyProxy": {**CONFIG, "port": 40124, "agents": ["pi"]}}))
        os.chdir(self.base)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--project", str(self.project), "--settings", "other.jsonc", "--show", "pi"])
        shown = json.loads(out.getvalue())
        self.assertEqual(shown["key_proxy"]["url"], "http://localhost.localdomain:40124")
        self.assertIn("localhost.localdomain:40124", shown["policy"]["network"]["allowedDomains"])

    def test_keys_never_reach_a_served_agent(self):
        # passEnv names the variable for both; only the unserved agent gets it.
        pi, claude = self.show("pi"), self.show("claude")
        self.assertNotIn("TEST_OPENAI_KEY", pi["passed_host_variables"])
        self.assertNotIn("TEST_OPENAI_KEY", pi["environment"])
        self.assertIn("TEST_OPENAI_KEY", claude["passed_host_variables"])

    def test_only_named_agents_get_the_entries(self):
        self.assertIn("localhost.localdomain:40123", self.allowed("pi"))
        self.assertIn("127.0.0.1:40123", self.allowed("pi"))
        self.assertNotIn("localhost.localdomain:40123", self.allowed("claude"))


class Restarted(Exception):
    pass


class KeyEnvironmentTest(LaunchScratch):
    # macOS lets every process of yours, sandboxed ones included, read the
    # environment another process was started with (sysctl KERN_PROCARGS2,
    # E9), and os.environ.pop does not erase it there. With keyProxy keys in
    # its environment, the command restarts itself at once without them,
    # the keys on a pipe.

    def as_command(self, arguments, environment):
        # main() as the srt-agent command (argv from sys.argv), with execve
        # captured: returns (path, argv, env, keys read from the pipe) or
        # None when it did not restart.
        captured = {}

        def execve(path, argv, env):
            captured.update(path=path, argv=argv, env=env)
            fd = int(env[self.sa.KEY_HANDOVER_ENV])
            captured["keys"] = json.loads(os.read(fd, 65536))
            captured["inheritable"] = os.get_inheritable(fd)
            os.close(fd)
            raise Restarted()

        with mock.patch.dict(os.environ, environment), mock.patch.object(self.sa.sys, "argv", ["srt-agent"] + arguments), \
                mock.patch.object(self.sa.os, "execve", execve), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                self.sa.main()
            except Restarted:
                return captured
        return None

    def test_a_served_launch_restarts_without_the_keys(self):
        restarted = self.as_command(["run", "--show", "pi"], {"TEST_OPENAI_KEY": "sk-real", "TEST_GOOGLE_KEY": "g"})
        self.assertIsNotNone(restarted, "a launch with keys in its environment did not restart")
        self.assertEqual(restarted["path"], sys.executable)
        self.assertEqual(restarted["argv"], [sys.executable, "-I", str(SCRIPT.resolve()), "run", "--show", "pi"])
        self.assertNotIn("TEST_OPENAI_KEY", restarted["env"])
        self.assertNotIn("TEST_GOOGLE_KEY", restarted["env"])
        self.assertNotIn("sk-real", json.dumps(restarted["env"]))
        self.assertEqual(restarted["keys"], {"TEST_OPENAI_KEY": "sk-real", "TEST_GOOGLE_KEY": "g"})
        self.assertTrue(restarted["inheritable"])

    def test_without_keys_or_for_an_unserved_agent_it_does_not_restart(self):
        self.assertIsNone(self.as_command(["run", "--show", "pi"], {}))
        # claude is not served: its passEnv still gets the variable.
        self.assertIsNone(self.as_command(["run", "--show", "claude"], {"TEST_OPENAI_KEY": "sk-real"}))

    def test_called_in_process_it_never_restarts(self):
        def execve(*args):
            raise AssertionError("restarted")
        with mock.patch.object(self.sa.os, "execve", execve):
            self.show("pi")  # main(["run", ...]) with TEST_OPENAI_KEY set

    def test_the_restarted_process_takes_the_keys_from_the_pipe(self):
        reader, writer = os.pipe()
        os.write(writer, json.dumps({"TEST_OPENAI_KEY": "sk-piped"}).encode())
        os.close(writer)
        with mock.patch.dict(os.environ, {self.sa.KEY_HANDOVER_ENV: str(reader)}):
            self.sa.adopt_handed_over_keys()
            self.assertNotIn(self.sa.KEY_HANDOVER_ENV, os.environ)
        with self.assertRaises(OSError):
            os.fstat(reader)  # closed once read
        config = self.sa.key_proxy_required(str(self.home / ".config/srt-agent/config.jsonc"))
        found, missing = self.sa.take_key_proxy_keys(config)
        self.assertEqual(found, {"TEST_OPENAI_KEY": "sk-piped"})
        self.assertNotIn("TEST_OPENAI_KEY", os.environ)
        self.assertEqual(self.sa.take_key_proxy_keys(config)[0], {}, "the keys were kept after being taken")

    def test_a_handover_descriptor_must_be_a_pipe(self):
        path = self.base / "not-a-pipe"
        path.write_text(json.dumps({"TEST_OPENAI_KEY": "sk"}))
        fd = os.open(path, os.O_RDONLY)
        self.addCleanup(lambda: os.close(fd) if self.is_open(fd) else None)
        for value in (str(fd), "x", "-1"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {self.sa.KEY_HANDOVER_ENV: value}), \
                    self.assertRaisesRegex(RuntimeError, "handover"):
                self.sa.adopt_handed_over_keys()

    @staticmethod
    def is_open(fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False

    def test_key_proxy_detach_restarts_before_anything_else(self):
        def locked():
            raise AssertionError("took the key-proxy lock before restarting")
        with mock.patch.object(self.sa, "key_proxy_lock", locked):
            restarted = self.as_command(["key-proxy", "--detach"], {"TEST_OPENAI_KEY": "sk-real",
                                                                     "SANDBOX_RUNTIME": "0"})
        self.assertIsNotNone(restarted)
        self.assertEqual(restarted["argv"][3:], ["key-proxy", "--detach"])
        self.assertNotIn("TEST_OPENAI_KEY", restarted["env"])
        self.assertEqual(restarted["keys"], {"TEST_OPENAI_KEY": "sk-real"})


if __name__ == "__main__":
    unittest.main(verbosity=1)

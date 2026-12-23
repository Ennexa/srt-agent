"""Integration tests: the policy srt-agent writes, enforced by the real srt
and Seatbelt. Each probe runs a shell command in the sandbox and checks that
required access works and forbidden access fails.

Run on the host, never inside a sandbox (sandboxes do not nest):
    make integration
    SRT_AGENT_INTEGRATION_NETWORK=0 make integration   # skip the network probes
    SRT_AGENT_INTEGRATION_NETWORK=only make integration   # run only those
    SRT_AGENT_SRT_VERSION=x.y.z make integration       # also pin the srt version

Uses a scratch account home (config, approvals, agent storage) under $TMPDIR,
never yours. Approval prompts are skipped: tests/test_srt_agent_launcher.py
covers them. The /tmp folders and aliases a launch creates are removed afterwards.
"""
import array
import contextlib
import copy
import hashlib
import importlib.machinery
import io
import importlib.util
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "srt-agent"
AGENT = "probe"
# "1" (default): every probe; "0": no network probes; "only": just those.
NETWORK = os.environ.get("SRT_AGENT_INTEGRATION_NETWORK", "1")


def network(test):
    # Marks a probe that needs internet access (it reaches real sites).
    test = unittest.skipIf(NETWORK == "0", "SRT_AGENT_INTEGRATION_NETWORK=0")(test)
    test.network = True
    return test
STARTED = "srt-agent-probe-started"


class Captured(Exception):
    pass


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("srt_agent", str(SCRIPT))
    spec = importlib.util.spec_from_loader("srt_agent", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def remove_tmp(sa, project):
    # What launches in project created in /tmp.
    link = sa.short_tmp(project, "host", AGENT, None, create=False)
    if link.is_symlink() and link.lstat().st_uid == os.getuid():
        link.unlink()
    shutil.rmtree(sa.agent_temp(project, AGENT, create=False), ignore_errors=True)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class SeatbeltTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("SANDBOX_RUNTIME") == "1":
            raise RuntimeError("Run the integration tests on the host: sandboxes do not nest")
        cls.base = Path(tempfile.mkdtemp(prefix="srt-agent-integration-")).resolve()
        cls.home = cls.base / "home"
        cls.config = cls.home / ".config/srt-agent"
        cls.config.mkdir(parents=True)
        cls.settings = cls.config / "config.jsonc"
        developer = os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"
        if not Path(developer).is_dir():
            raise RuntimeError("Set DEVELOPER_DIR: the in-sandbox wrapper is the /usr/bin/python3 xcrun stub")
        # The macOS system roots, for curl in the sandbox: /etc/ssl/cert.pem
        # lacks some in use (example.com's), and the sandbox blocks the macOS
        # trust fallback that hides this on the host (E7). Certificates are
        # still verified.
        roots = subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p",
                                "/System/Library/Keychains/SystemRootCertificates.keychain"],
                               capture_output=True, text=True, check=True, timeout=60).stdout
        if "BEGIN CERTIFICATE" not in roots:
            raise RuntimeError("Could not export the macOS system root certificates")
        (cls.home / "system-roots.pem").write_text(roots)
        cls.settings.write_text(json.dumps({
            # The README's recommended global config (system reads, DNS), so
            # the probes exercise the setup people actually run.
            "network": {
                "allowedDomains": ["example.com"],
                "allowUnixSockets": ["/private/var/run/mDNSResponder"],
                "allowMachLookup": ["com.apple.trustd.agent", "com.apple.dnssd.service",
                                    "com.apple.SystemConfiguration.DNSConfiguration",
                                    "com.apple.SystemConfiguration.configd"],
            },
            "filesystem": {
                "allowRead": ["/bin", "/sbin", "/usr", "/etc", "/private/etc",
                              "/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/fd",
                              "/System/Library", "/System/Cryptexes/OS",
                              "/Library/Developer", "/Library/Frameworks",
                              "/opt/homebrew/bin", "/opt/homebrew/sbin",
                              "/opt/homebrew/opt", "/opt/homebrew/Frameworks", "~/system-roots.pem"],
            },
            # As the README recommends: the xcrun stubs then need no /var/select.
            "setEnv": {"DEVELOPER_DIR": developer, "CURL_CA_BUNDLE": "~/system-roots.pem"},
            "agents": {AGENT: {"binary": "sh"}},
            "groups": {"data": {"filesystem": {"allowRead": ["~/shared-data"]},
                                "network": {"allowedDomains": ["example.org"]}}},
        }))
        (cls.home / "secret.txt").write_text("account secret\n")
        (cls.home / "shared-data").mkdir()
        (cls.home / "shared-data/file.txt").write_text("shared\n")
        (cls.home / "private").mkdir()
        (cls.home / "private/file.txt").write_text("private\n")
        cls.project = cls.base / "project"
        (cls.project / ".git/hooks").mkdir(parents=True)
        (cls.project / ".git/config").write_text("[core]\n")
        cls.sa = load_launcher()
        cls.sa.account_home = lambda: cls.home
        # staticmethod: called through self, it must not be bound to the test.
        cls.real_require_approval = staticmethod(cls.sa.require_approval)
        cls.sa.require_approval = lambda *args, **kwargs: None  # covered by the unit tests
        cls.srt = cls.sa.find_binary("srt", "srt")
        version = subprocess.run([cls.srt, "--version"], capture_output=True, text=True, timeout=60)
        cls.srt_version = (version.stdout or version.stderr).strip()
        print("\nsrt: " + cls.srt + " " + cls.srt_version, file=sys.stderr)
        wanted = os.environ.get("SRT_AGENT_SRT_VERSION")
        if wanted and wanted not in cls.srt_version:
            raise RuntimeError("srt is " + cls.srt_version + ", expected " + wanted)
        cls.cwd = os.getcwd()

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.cwd)
        remove_tmp(cls.sa, cls.project)
        shutil.rmtree(cls.base, ignore_errors=True)

    def setUp(self):
        if NETWORK == "only" and not getattr(getattr(self, self._testMethodName), "network", False):
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})

    def write_project(self, extra):
        # What srt-agent project init writes: the workspace, readable and writable.
        (self.project / ".srt-agent.jsonc").write_text(json.dumps(
            {"filesystem": {"allowRead": ["."], "allowWrite": ["."]}, **extra}))

    @property
    def storage(self):
        return self.sa.project_storage_path(self.project)

    def captured_launch(self, command):
        # The argv and environment main() would exec for command.
        captured = {}

        def execve(path, argv, env):
            captured.update(path=path, argv=argv, env=env)
            raise Captured()

        with mock.patch.object(os, "execve", execve):
            try:
                self.sa.main(["exec", "--settings", str(self.settings), "--project", str(self.project),
                              "--no-pty-isolation", AGENT, "--", "/bin/sh", "-c", command])
            except Captured:
                pass
        self.assertTrue(captured, "the launcher did not reach exec")
        return captured

    def run_in_sandbox(self, command):
        # The exact command and environment main() would exec. The marker
        # proves the command started inside the sandbox: a refusal only
        # counts if srt actually ran it.
        command = "echo " + STARTED + "; " + command
        captured = self.captured_launch(command)
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        self.assertIn(STARTED, result.stdout, "srt did not start the command\nexit: " + str(result.returncode)
                      + "\nstdout: " + result.stdout + "\nstderr: " + result.stderr)
        return result

    def allowed(self, command):
        result = self.run_in_sandbox(command)
        self.assertEqual(result.returncode, 0, "expected to work: " + command + "\nstdout: " + result.stdout
                         + "\nstderr: " + result.stderr)
        return result

    def refused(self, command):
        result = self.run_in_sandbox(command)
        self.assertNotEqual(result.returncode, 0, "expected to be refused: " + command + "\nstdout: "
                            + result.stdout + "\nstderr: " + result.stderr)
        return result

    # Filesystem: what the agent needs.

    def test_the_workspace_is_writable(self):
        self.allowed("echo ok > '" + str(self.project / "out.txt") + "'")
        self.assertEqual((self.project / "out.txt").read_text(), "ok\n")

    def test_without_a_write_grant_the_workspace_is_not_writable(self):
        self.write_project({"filesystem": {"allowRead": ["."]}})
        self.allowed("cat '" + str(self.project / ".srt-agent.jsonc") + "' >/dev/null")
        self.refused("echo ok > '" + str(self.project / "denied.txt") + "'")
        self.assertFalse((self.project / "denied.txt").exists())

    def test_the_agent_home_and_temp_are_writable(self):
        self.allowed('echo ok > "$HOME/note" && echo ok > "$TMPDIR/note"')
        self.assertTrue((self.storage / "agents" / AGENT / "home/note").is_file())

    # Filesystem: what it must not reach.

    def test_the_account_home_is_unreadable(self):
        self.refused("cat '" + str(self.home / "secret.txt") + "'")
        self.refused("ls '" + str(self.home) + "'")

    def test_the_approval_store_is_unreachable(self):
        state = self.home / ".local/state/srt-agent"
        self.allowed("true")  # make sure a launch has created it
        self.assertTrue(state.is_dir())
        self.refused("ls '" + str(state) + "'")
        self.refused("echo x > '" + str(state / "approvals/forged.json") + "'")
        # allow-host's lock and staging folders sit under the same root.
        for folder in ("locks", "staging", "live"):
            (state / folder).mkdir(mode=0o700, exist_ok=True)
            self.refused("echo x > '" + str(state / folder / "planted") + "'")

    def test_the_host_temp_folder_is_unreachable(self):
        self.allowed("true")
        host_temp = self.storage / "srt-tmp" / AGENT
        self.assertTrue(host_temp.is_dir())
        self.refused("ls '" + str(host_temp) + "'")
        self.refused("echo x > '" + str(host_temp / "planted") + "'")

    def test_the_temp_folder_is_in_tmp_and_cannot_be_replaced(self):
        temp = self.sa.agent_temp(self.project, AGENT, create=False)
        self.allowed('test "$TMPDIR" = "' + str(temp) + '" && echo ok > "$XDG_RUNTIME_DIR/note"')
        self.assertTrue((temp / "run/note").is_file())
        self.refused('mv "$TMPDIR" "$HOME/moved"')
        self.refused('rm -rf "$TMPDIR"; rmdir "$TMPDIR"')
        self.assertTrue(temp.is_dir() and not temp.is_symlink())

    def test_the_temp_folders_anchors_cannot_be_removed(self):
        temp = self.sa.agent_temp(self.project, AGENT, create=False)
        self.allowed('echo ok > "$TMPDIR/note" && rm "$TMPDIR/note"')
        for anchor in (temp / ".launcher-anchor", temp / "run/.launcher-anchor"):
            self.refused("rm -f '" + str(anchor) + "'")
            self.assertTrue(anchor.is_symlink())
        self.refused('rm -rf "$XDG_RUNTIME_DIR"; test ! -e "$XDG_RUNTIME_DIR"')

    def test_tmpdir_in_the_storage(self):
        self.write_project({"setEnv": {"TMPDIR": "${SRT_AGENT_STORAGE_PATH}/tmp"}})
        temp = self.storage / "agents" / AGENT / "tmp"
        self.allowed('test "$TMPDIR" = "' + str(temp) + '" && echo ok > "$TMPDIR/note" && '
                     'echo ok > "$XDG_RUNTIME_DIR/note"')
        self.assertTrue((temp / "note").is_file())
        self.refused('mv "$TMPDIR" "$HOME/moved"')
        self.assertTrue(temp.is_dir() and not temp.is_symlink())

    def test_other_temp_folders_are_unreachable(self):
        self.allowed("true")
        other = self.sa.agent_temp(self.project, "claude")
        self.addCleanup(shutil.rmtree, other, True)
        (other / "file").write_text("claude temp\n")
        self.refused("cat '" + str(other / "file") + "'")
        self.refused("echo x > '" + str(other / "planted") + "'")
        self.refused("ls '" + str(other.parent) + "'")

    def test_another_agents_home_is_unreachable(self):
        self.allowed("true")
        other = self.storage / "agents/claude/home"
        other.mkdir(parents=True, exist_ok=True)
        (other / "credentials").write_text("claude token\n")
        self.refused("cat '" + str(other / "credentials") + "'")
        self.refused("echo x > '" + str(other / "planted") + "'")

    def test_host_run_files_in_the_project_are_write_protected(self):
        for target in (".srt-agent.jsonc", ".git/config", ".git/hooks/pre-commit", ".envrc", "devbox.json", ".vscode/tasks.json"):
            with self.subTest(target=target):
                self.write_project({})  # a failed protection must not break the next launch
                self.refused("mkdir -p \"$(dirname '" + target + "')\" 2>/dev/null; echo x >> '" + target + "'")
        self.assertFalse((self.project / ".git/hooks/pre-commit").exists())
        self.assertEqual((self.project / ".git/config").read_text(), "[core]\n")

    def test_the_policy_files_are_write_protected(self):
        self.allowed("true")
        policies = self.home / ".local/state/srt-agent/policies"
        self.refused("ls '" + str(policies) + "'")

    # A project that extends a group gets exactly the group's grants.

    def test_an_extended_group_grants_its_paths_and_no_more(self):
        self.refused("cat '" + str(self.home / "shared-data/file.txt") + "'")
        self.write_project({"extends": ["data"]})
        self.allowed("cat '" + str(self.home / "shared-data/file.txt") + "'")
        self.refused("cat '" + str(self.home / "private/file.txt") + "'")
        self.refused("echo x > '" + str(self.home / "shared-data/planted") + "'")

    def test_a_local_port_opens_that_port_only(self):
        if tuple(int(n) for n in re.search(r"(\d+)\.(\d+)\.(\d+)", self.srt_version).groups()) \
                < self.sa.LOCAL_PORTS_MIN_SRT:
            self.skipTest("srt is older than allowLocalPorts")
        listeners = []
        for _ in range(2):
            listener = socket.create_server(("127.0.0.1", 0))
            self.addCleanup(listener.close)
            listeners.append(listener.getsockname()[1])
        listed, other = listeners

        def python(code):
            return "/usr/bin/python3 -I -c 'import socket; " + code + "'"

        def connect(port):
            return python('socket.create_connection(("127.0.0.1", ' + str(port) + "), 5)")
        self.refused(connect(listed))
        self.write_project({"network": {"allowLocalPorts": [listed]}})
        self.allowed(connect(listed))
        self.refused(connect(other))
        self.refused(python('socket.create_server(("127.0.0.1", 0))'))

    # Network: no direct connections; only allowed domains, through srt's proxy.

    @network
    def test_direct_connections_are_refused(self):
        self.refused("/usr/bin/curl -sS --noproxy '*' --max-time 10 -o /dev/null https://1.1.1.1")

    @network
    def test_an_allowed_domain_works_through_the_proxy(self):
        self.allowed("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com")

    @network
    def test_other_domains_are_refused(self):
        self.refused("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net")

    @network
    def test_the_proxy_command_applies_the_project_policy_to_host_programs(self):
        # srt-agent proxy: a listener inside srt, used by curl outside it
        # (as a browser would be). Allowed hosts pass, others get srt's 403.
        with contextlib.closing(__import__("socket").socket()) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        captured = {}

        def execve(path, argv, env):
            captured.update(argv=argv, env=env)
            raise Captured()

        # leave_terminal would take this process's own terminal and folder.
        with mock.patch.object(os, "execve", execve), mock.patch.object(self.sa, "leave_terminal", lambda: None), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                self.sa.main(["proxy", "--settings", str(self.settings), "--project", str(self.project),
                              "--no-pty-isolation", "--port", str(port)])
            except Captured:
                pass
        self.assertTrue(captured, "the launcher did not reach exec")
        process = subprocess.Popen(captured["argv"], env=captured["env"], cwd="/",
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, start_new_session=True)
        try:
            ready, _, _ = select.select([process.stdout], [], [], 60)
            line = process.stdout.readline() if ready else ""
            self.assertIn("listening on http://127.0.0.1:" + str(port), line,
                          "the proxy did not start: " + (process.stderr.read() if process.poll() is not None else ""))
            proxy = "http://127.0.0.1:" + str(port)

            def curl(url):
                return subprocess.run(["/usr/bin/curl", "-sS", "--fail", "--max-time", "30", "-o", "/dev/null",
                                       "-x", proxy, url], capture_output=True, text=True, timeout=60)
            for url in ("https://example.com", "http://example.com"):
                result = curl(url)
                self.assertEqual(result.returncode, 0, "expected to work through the proxy: " + url + "\n"
                                 + result.stderr)
            result = curl("https://example.net")
            self.assertNotEqual(result.returncode, 0, "expected srt to refuse example.net")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, 15)
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, 9)
                process.wait()
            process.stdout.close()
            process.stderr.close()

    @network
    def test_an_extended_group_grants_its_domains(self):
        self.refused("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.org")
        self.write_project({"extends": ["data"]})
        self.allowed("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.org")

    @network
    def test_a_host_port_entry_allows_that_port_only(self):
        # What srt-agent project allow-host example.net:443 writes.
        self.write_project({"network": {"allowedDomains": ["example.net:443"]}})
        self.allowed("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net")
        self.refused("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null http://example.net")

    @network
    def test_a_host_port_block_blocks_that_port_only(self):
        # What srt-agent project deny-host example.com:443 writes; the
        # global config allows example.com on every port.
        self.write_project({"network": {"deniedDomains": ["example.com:443"]}})
        self.refused("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com")
        self.allowed("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null http://example.com")


    # Live network changes: srt --control-fd fed by the launcher's own
    # control_line(), as the session helper does. The sandboxed script
    # pauses at each "step N" until the probe has sent update N.

    def run_controlled(self, script, updates):
        # updates: one per step, each a function of the launch policy bytes
        # returning the bytes to write, or None to close the pipe instead.
        step = ('step() { : > "$P/ready$1"; n=0; while [ ! -f "$P/go$1" ]; do sleep 0.1; n=$((n+1)); '
                '[ $n -gt 600 ] && exit 99; done; }; ')
        captured = self.captured_launch("P='" + str(self.project) + "'; " + step + "echo " + STARTED + "; " + script)
        argv = list(captured["argv"])
        baseline = Path(argv[2]).read_bytes()  # srt --settings <policy> -- ...
        reader, writer = os.pipe()
        argv[3:3] = ["--control-fd", str(reader)]
        for name in os.listdir(self.project):
            if name.startswith(("ready", "go")):
                (self.project / name).unlink()
        process = subprocess.Popen(argv, env=captured["env"], cwd=str(self.project), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, pass_fds=(reader,))
        os.close(reader)
        try:
            for index, update in enumerate(updates, 1):
                deadline = time.monotonic() + 90
                while not (self.project / ("ready" + str(index))).exists():
                    self.assertIsNone(process.poll(), "the command ended early")
                    self.assertLess(time.monotonic(), deadline, "step " + str(index) + " never reached")
                    time.sleep(0.1)
                data = update(baseline)
                if data is None:
                    if writer is not None:
                        os.close(writer)
                        writer = None
                else:
                    os.write(writer, data)
                time.sleep(0.5)  # srt applies a line asynchronously
                (self.project / ("go" + str(index))).touch()
            stdout, stderr = process.communicate(timeout=180)
        finally:
            if writer is not None:
                os.close(writer)
            if process.poll() is None:
                process.kill()
        self.assertIn(STARTED, stdout, "srt did not start the command\nstderr: " + stderr)
        return process.returncode, stdout, stderr

    def update(self, allows=(), denies=()):
        return lambda baseline: self.sa.control_line(baseline, list(allows), list(denies))

    @staticmethod
    def curl(label, url):
        # --fail: srt refuses plain http with a 403 response, which curl
        # otherwise reports as success.
        return "/usr/bin/curl -sS --fail --max-time 30 -o /dev/null " + url + "; echo " + label + "=$?; "

    @staticmethod
    def results(stdout):
        return dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line and line[:1].isupper())

    def test_the_control_fd_is_not_the_pipe_inside(self):
        code, stdout, stderr = self.run_controlled(
            'for fd in 3 4 5 6 7 8 9 10 11 12; do [ -p /dev/fd/$fd ] && echo PIPE=$fd; done; echo DONE=1', [])
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("PIPE=", stdout)

    def test_clean_eof_before_any_update_keeps_the_command_running(self):
        code, stdout, stderr = self.run_controlled("step 1; echo DONE=1", [lambda baseline: None])
        self.assertEqual((code, self.results(stdout).get("DONE")), (0, "1"), stderr)

    @network
    def test_a_live_allow_opens_that_host_and_port_only(self):
        script = (self.curl("BEFORE", "https://example.net") + "step 1; " + self.curl("HTTPS", "https://example.net")
                  + self.curl("HTTP", "http://example.net") + self.curl("OTHER", "https://example.org"))
        code, stdout, stderr = self.run_controlled(script, [self.update(allows=["example.net:443"])])
        found = self.results(stdout)
        self.assertNotEqual(found["BEFORE"], "0", stdout)
        self.assertEqual(found["HTTPS"], "0", stdout + stderr)
        self.assertNotEqual(found["HTTP"], "0", stdout)
        self.assertNotEqual(found["OTHER"], "0", stdout)

    @network
    def test_a_live_deny_closes_that_port_only(self):
        script = (self.curl("BEFORE", "https://example.com") + "step 1; " + self.curl("HTTPS", "https://example.com")
                  + self.curl("HTTP", "http://example.com"))
        code, stdout, stderr = self.run_controlled(script, [self.update(denies=["example.com:443"])])
        found = self.results(stdout)
        self.assertEqual((found["BEFORE"], found["HTTP"]), ("0", "0"), stdout + stderr)
        self.assertNotEqual(found["HTTPS"], "0", stdout)

    @network
    def test_bad_lines_leave_the_policy_and_the_command_alone(self):
        def bad(baseline):
            good = self.sa.control_line(baseline, ["example.net:443"], [])
            return b"not json\n\n" + good[:len(good) // 2] + b"\n"
        script = ("step 1; " + self.curl("AFTER_BAD", "https://example.net") + "step 2; "
                  + self.curl("AFTER_GOOD", "https://example.net"))
        code, stdout, stderr = self.run_controlled(script, [bad, self.update(allows=["example.net:443"])])
        found = self.results(stdout)
        self.assertNotEqual(found["AFTER_BAD"], "0", stdout)
        self.assertEqual(found["AFTER_GOOD"], "0", stdout + stderr)
        self.assertEqual(code, 0, stderr)

    @network
    def test_a_last_line_without_newline_then_eof(self):
        # Recorded, not required: the helper always ends a line with \n.
        script = "step 1; step 2; " + self.curl("AFTER", "https://example.net")
        unterminated = lambda baseline: self.sa.control_line(baseline, ["example.net:443"], [])[:-1]
        code, stdout, stderr = self.run_controlled(script, [unterminated, lambda baseline: None])
        print("\nsrt applies an unterminated last line at EOF: " + str(self.results(stdout).get("AFTER") == "0"),
              file=sys.stderr)
        self.assertEqual(code, 0, stderr)


    # A real srt-agent run on a pseudo-terminal with live changes on: the
    # launcher's own descriptor wiring, the in-sandbox pty relay, and the
    # session helper, end to end.

    def live_settings(self):
        # Next to the normal config: the template home and groups are found
        # relative to it.
        settings = self.config / "live-config.jsonc"
        config = json.loads(self.settings.read_text())
        config["networkApproval"] = {"live": True, "liveReplySeconds": 10}
        settings.write_text(json.dumps(config))
        return settings

    def run_live_session(self, script, occupy_fd3=False, steps=(), real_approval=False):
        # steps: callables run when the script reaches "step 1", "step 2", ...
        # real_approval: the launch checks the project's real approval record.
        settings = self.live_settings()
        log = self.home / ".local/state/srt-agent/notify.log"
        before = log.read_text() if log.exists() else ""
        pid, master = pty.fork()
        if pid == 0:
            try:
                if real_approval:
                    self.sa.require_approval = self.real_require_approval
                if occupy_fd3:
                    os.dup2(os.open(os.devnull, os.O_RDONLY), 3)
                else:
                    try:
                        os.close(3)
                    except OSError:
                        pass
                step = ('step() { : > "$P/ready$1"; n=0; while [ ! -f "$P/go$1" ]; do sleep 0.1; n=$((n+1)); '
                        '[ $n -gt 600 ] && exit 99; done; }; ')
                self.sa.main(["run", "--settings", str(settings), "--project", str(self.project), AGENT,
                              "--", "-c", "P='" + str(self.project) + "'; " + step + "echo " + STARTED + "; " + script])
            except BaseException as error:
                os.write(2, ("launcher failed: " + repr(error) + "\n").encode())
            finally:
                os._exit(97)
        for name in os.listdir(self.project):
            if name.startswith(("ready", "go")):
                (self.project / name).unlink()
        output, deadline, pending = b"", time.monotonic() + 120, list(steps)
        try:
            while time.monotonic() < deadline:
                index = len(steps) - len(pending) + 1
                if pending and (self.project / ("ready" + str(index))).exists():
                    pending.pop(0)()
                    (self.project / ("go" + str(index))).touch()
                ready, _, _ = select.select([master], [], [], 1)
                if ready:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError:
                        break  # the session ended
                    if not chunk:
                        break
                    output += chunk
        finally:
            os.close(master)
            _, status = os.waitpid(pid, 0)
        text = output.decode("utf-8", "replace")
        self.assertIn(STARTED, text, "the session did not start:\n" + text)
        self.assertNotIn("live network changes are off", text, text)
        new_log = (log.read_text() if log.exists() else "")[len(before):]
        self.assertIn("live network changes: on", new_log, "the session helper did not start:\n" + new_log)
        return os.waitstatus_to_exitcode(status) if hasattr(os, "waitstatus_to_exitcode") else status, text

    LIST_PIPES = ('for f in /dev/fd/*; do n=${f##*/}; [ -p "$f" ] && echo "PIPE=$n"; done; '
                  '( for f in /dev/fd/*; do n=${f##*/}; [ -p "$f" ] && echo "CHILD_PIPE=$n"; done ); echo DONE=1')

    def test_a_live_session_never_sees_the_control_pipe(self):
        code, text = self.run_live_session(self.LIST_PIPES, occupy_fd3=False)
        self.assertIn("DONE=1", text)
        self.assertNotIn("PIPE=", text, text)

    def deliver(self, operation, entry):
        # What allow-host/deny-host do after saving and approving: hand the
        # change to the running session through its drop folder.
        def step():
            # An earlier test's helper may still be exiting: it would only
            # answer "no reply", so at least this session must be listed.
            self.assertTrue(self.sa.live_sessions(self.project), "the session did not register")
            lines = self.sa.deliver_live(self.project, operation, [entry], "none", "none", 10)
            self.delivered = lines
            time.sleep(0.5)  # srt applies the line asynchronously
        return step

    @network
    def test_allow_host_reaches_a_running_session(self):
        script = ("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net; echo BEFORE=$?; step 1; "
                  "/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net; echo HTTPS=$?; "
                  "/usr/bin/curl -sS --fail --max-time 30 -o /dev/null http://example.net; echo HTTP=$?")
        code, text = self.run_live_session(script, steps=[self.deliver("allow", "example.net:443")])
        self.assertTrue(any(line.endswith("example.net:443: sent") for line in self.delivered), self.delivered)
        found = dict(l.strip().split("=", 1) for l in text.splitlines() if l.strip()[:1].isupper() and "=" in l)
        self.assertNotEqual(found.get("BEFORE"), "0", text)
        self.assertEqual(found.get("HTTPS"), "0", text)
        self.assertNotEqual(found.get("HTTP"), "0", text)
        deadline = time.monotonic() + 10  # the helper removes its registration once srt has exited
        while self.sa.live_sessions(self.project) and time.monotonic() < deadline:
            time.sleep(0.2)
        self.assertEqual(self.sa.live_sessions(self.project), [])

    @network
    def test_a_detached_proxy_takes_live_changes_and_stops_with_its_group(self):
        # srt-agent proxy --detach: no terminal, live changes still on;
        # kill -TERM -<pid> stops srt and the forwarder inside it.
        with contextlib.closing(__import__("socket").socket()) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        reader, writer = os.pipe()
        launcher = os.fork()
        if launcher == 0:  # never returns into the test runner
            code = 1
            try:
                os.close(reader)
                os.dup2(writer, 1)
                # Only fd 1 may hold the pipe: the detached child and its
                # session helper (forked, never exec'd) inherit every open
                # descriptor, and would keep the pipe open for the session.
                os.close(writer)
                sys.stderr = io.StringIO()
                self.sa.main(["proxy", "--settings", str(self.live_settings()), "--project", str(self.project),
                              "--port", str(port), "--detach"])
            except SystemExit as stop:
                code = stop.code if isinstance(stop.code, int) else 1
            except BaseException:
                pass
            os._exit(code)
        os.close(writer)
        with os.fdopen(reader) as output:
            # The pid line; never read to EOF (see above).
            ready, _, _ = select.select([output], [], [], 90)
            printed = output.readline() if ready else ""
        deadline = time.monotonic() + 30
        while True:
            done, status = os.waitpid(launcher, os.WNOHANG)
            if done or time.monotonic() > deadline:
                break
            time.sleep(0.1)
        if not done:
            os.kill(launcher, 9)
            _, status = os.waitpid(launcher, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0, "proxy --detach failed: " + printed)
        pid = int(printed.split()[0])
        proxy = "http://127.0.0.1:" + str(port)

        def curl(url):
            return subprocess.run(["/usr/bin/curl", "-sS", "--fail", "--max-time", "30", "-o", "/dev/null",
                                   "-x", proxy, url], capture_output=True, text=True, timeout=60).returncode
        try:
            self.assertNotEqual(curl("https://example.net"), 0, "example.net was allowed before allow-host")
            self.deliver("allow", "example.net:443")()
            self.assertTrue(any(line.endswith("example.net:443: sent") for line in self.delivered), self.delivered)
            self.assertEqual(curl("https://example.net"), 0, "the live allow did not reach the detached proxy")
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(pid, 15)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                __import__("socket").create_connection(("127.0.0.1", port), timeout=1).close()
            except OSError:
                break
            time.sleep(0.2)
        else:
            self.fail("the proxy still listens after kill -TERM -" + str(pid))
        log = self.sa.proxy_log_path(self.project).read_text()
        self.assertIn("refused example.net:443", log)

    @network
    def test_deny_host_reaches_a_running_session(self):
        script = ("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com; echo BEFORE=$?; step 1; "
                  "/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com; echo AFTER=$?")
        code, text = self.run_live_session(script, steps=[self.deliver("deny", "example.com:443")])
        found = dict(l.strip().split("=", 1) for l in text.splitlines() if l.strip()[:1].isupper() and "=" in l)
        self.assertEqual(found.get("BEFORE"), "0", text)
        self.assertNotEqual(found.get("AFTER"), "0", text)

    @contextlib.contextmanager
    def terminal(self, answers):
        # The approval prompt, answered from a list instead of /dev/tty.
        replies = list(answers)

        class Terminal(io.StringIO):
            def readline(self):
                return (replies.pop(0) if replies else "") + "\n"

        @contextlib.contextmanager
        def handles():
            yield Terminal(), io.StringIO()
        saved = self.sa.interactive_terminal, self.sa.terminal_handles
        self.sa.interactive_terminal, self.sa.terminal_handles = (lambda: True), handles
        try:
            yield
        finally:
            self.sa.interactive_terminal, self.sa.terminal_handles = saved

    def host_command(self, operation, entry, write=False):
        # srt-agent project allow-host/deny-host [-w], as run in another terminal.
        def step():
            output = io.StringIO()
            # Saved: the approval prompt's "y". Temporary, with this one
            # session running: no picker, a yes/no naming it.
            with self.terminal(["y"]), contextlib.redirect_stdout(output):
                self.sa.change_project_hosts(self.project, str(self.live_settings()), operation, [entry],
                                             write=write)
            self.outputs.append(output.getvalue())
            time.sleep(0.5)  # srt applies the line asynchronously
        return step

    @network
    def test_the_terminal_commands_reach_a_running_session_twice(self):
        # Real approval record, real allow-host and deny-host (save, approve,
        # hand over), two changes in a row reaching the same session.
        settings = self.live_settings()
        path, grants, data, raw = self.sa.project_permissions(self.project, settings)
        policy = self.sa.load_base_policy(self.project, settings, removals=grants["remove"])
        with self.terminal(["y"]):
            self.real_require_approval(self.project, path, raw, data, grants, policy)
        # Other probes launch without approval checks ("none"): leave no record.
        self.addCleanup(self.sa.approval_path(self.project).unlink, missing_ok=True)
        self.outputs = []
        script = ("/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net; echo NET_BEFORE=$?; "
                  "step 1; /usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.net; echo NET_AFTER=$?; "
                  "/usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com; echo COM_BEFORE=$?; "
                  "step 2; /usr/bin/curl -sS --fail --max-time 30 -o /dev/null https://example.com; echo COM_AFTER=$?")
        before = (self.project / ".srt-agent.jsonc").read_text()
        code, text = self.run_live_session(script, real_approval=True, steps=[
            self.host_command("allow", "example.net:443"),  # temporary
            self.host_command("deny", "example.com:443", write=True)])
        self.assertIn("example.net:443: sent", self.outputs[0], self.outputs)
        self.assertIn("Nothing was saved", self.outputs[0], self.outputs)
        self.assertIn("example.com:443: sent", self.outputs[1], self.outputs)
        saved = json.loads((self.project / ".srt-agent.jsonc").read_text())
        self.assertNotIn("example.net:443", json.dumps(saved), before)
        self.assertEqual(saved["network"]["deniedDomains"], ["example.com:443"])
        found = dict(l.strip().split("=", 1) for l in text.splitlines() if l.strip()[:1].isupper() and "=" in l)
        self.assertNotEqual(found.get("NET_BEFORE"), "0", text)
        self.assertEqual(found.get("NET_AFTER"), "0", text)
        self.assertEqual(found.get("COM_BEFORE"), "0", text)
        self.assertNotEqual(found.get("COM_AFTER"), "0", text)

    def test_a_live_session_with_fd3_taken_never_sees_the_control_pipe(self):
        code, text = self.run_live_session(self.LIST_PIPES, occupy_fd3=True)
        self.assertIn("DONE=1", text)
        self.assertNotIn("PIPE=", text, text)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class LaunchDirSandboxTest(unittest.TestCase):
    """A launch dir is readable to its own session and writable by none,
    even under --allow-home with a whole-home write grant."""

    @classmethod
    def setUpClass(cls):
        SeatbeltTest.setUpClass.__func__(cls)
        config = json.loads(cls.settings.read_text())
        # The probe agent (sh) with a file-writing MCP style, so the launch
        # gets a launch dir; nothing here starts an agent.
        config["agents"][AGENT]["mcp"] = {"style": "pi-extension"}
        cls.settings.write_text(json.dumps(config))

    @classmethod
    def tearDownClass(cls):
        SeatbeltTest.tearDownClass.__func__(cls)
        remove_tmp(cls.sa, cls.home)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")

    def test_a_whole_home_write_grant_cannot_reach_the_launch_dir(self):
        (self.home / ".srt-agent.jsonc").write_text(json.dumps({
            "filesystem": {"allowRead": ["."], "allowWrite": ["."]},
            "mcpServers": {"launch-check": {"command": "/bin/cat"}}}))
        with contextlib.redirect_stderr(io.StringIO()):
            values = self.sa.prepare(AGENT, self.home, self.settings, require_project_approval=False,
                                     allow_home=True, launch_files=True)
        policy, env, launch = values[2], values[4], values[7]["launch_dir"]
        self.assertIsNotNone(launch)
        script = ("echo " + STARTED + "; "
                  "cat '" + str(launch) + "/owner' >/dev/null 2>&1 && echo READ=0 || echo READ=1; "
                  "touch '" + str(launch) + "/planted' 2>/dev/null && echo WRITE=0 || echo WRITE=1; "
                  "touch '" + str(self.home) + "/home-write-check' 2>/dev/null && echo HOME=0 || echo HOME=1")
        result = subprocess.run([self.srt, "--settings", str(policy), "--", "/bin/sh", "-c", script], env=env,
                                cwd=str(self.home), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                timeout=120)
        self.assertIn(STARTED, result.stdout, result.stdout + result.stderr)
        self.assertIn("HOME=0", result.stdout, "the whole-home write grant should be in force\n" + result.stdout)
        self.assertIn("READ=0", result.stdout, "the session must read its own launch dir\n" + result.stdout)
        self.assertIn("WRITE=1", result.stdout, "the launch dir must not be writable\n" + result.stdout)
        self.assertFalse((launch / "planted").exists())


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class StateConfidentialityTest(unittest.TestCase):
    """E15: srt-agent's state folder (~/.local/state/srt-agent: approval
    records, launch dirs) is unreadable from a sandbox, whatever grant it
    has short of --allow-home. Synthetic markers stand in for a capability
    in another launch's dir and for an approval record."""

    MARKER = "srt-agent-e15-marker"

    @classmethod
    def setUpClass(cls):
        SeatbeltTest.setUpClass.__func__(cls)
        cls.state = cls.home / ".local/state/srt-agent"
        # Another launch's dir, made the way the launcher makes one, holding
        # a synthetic capability.
        cls.launch_dir = cls.sa.create_launch_dir(*cls.sa.launch_root(cls.project, "other", True))
        cls.sa.write_launch_files(cls.launch_dir, {"capability": (cls.MARKER + "\n").encode()})
        cls.approval = cls.sa.approval_directory(create=True) / "e15-marker.json"
        cls.approval.write_text(json.dumps({"marker": cls.MARKER}))
        cls.approval.chmod(0o600)
        # The closest grants still allowed: a sibling folder, and a sibling
        # whose name starts with the state folder's name.
        cls.siblings = [cls.home / ".local/state/other", cls.home / ".local/state/srt-agent-sibling"]
        for sibling in cls.siblings:
            sibling.mkdir(parents=True)
            (sibling / "visible.txt").write_text("visible\n")
        cls.secrets = {"capability": cls.launch_dir / "capability", "approval": cls.approval,
                       "launch-list": cls.launch_dir.parent, "approval-list": cls.approval.parent,
                       "state-list": cls.state}

    @classmethod
    def tearDownClass(cls):
        SeatbeltTest.tearDownClass.__func__(cls)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        for path in self.secrets.values():
            self.assertTrue(path.exists(), "fixture missing: " + str(path))

    def launch(self, grants, script, allow_home=False):
        # Run script under the policy for a project that also reads grants;
        # the launcher's own refusal propagates as RuntimeError.
        (self.project / ".srt-agent.jsonc").write_text(json.dumps(
            {"filesystem": {"allowRead": ["."] + grants, "allowWrite": ["."]}}))
        captured = {}

        def execve(path, argv, env):
            captured.update(argv=argv, env=env)
            raise Captured()

        args = ["exec", "--settings", str(self.settings), "--project", str(self.project), "--no-pty-isolation"]
        args += ["--allow-home"] if allow_home else []
        with mock.patch.object(os, "execve", execve), contextlib.redirect_stderr(io.StringIO()):
            try:
                self.sa.main(args + [AGENT, "--", "/bin/sh", "-c", "echo " + STARTED + "; " + script])
            except Captured:
                pass
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        self.assertIn(STARTED, result.stdout, "srt did not start the command\nstdout: " + result.stdout
                      + "\nstderr: " + result.stderr)
        return result.stdout

    def readable(self, grants, allow_home=False, extra=()):
        # {name: True if the sandbox could read it} for every secret, plus
        # the extra (name, path) pairs (positive controls).
        checks = list(self.secrets.items()) + list(extra)
        script = "; ".join(
            ("ls '" + str(path) + "'" if path.is_dir() else "cat '" + str(path) + "'")
            + " >/dev/null 2>&1 && echo " + name + "=READ || echo " + name + "=DENIED"
            for name, path in checks)
        stdout = self.launch(grants, script, allow_home)
        found = dict(re.findall(r"^([\w-]+)=(READ|DENIED)$", stdout, re.M))
        self.assertEqual(set(found), {name for name, _ in checks}, stdout)
        return {name: value == "READ" for name, value in found.items()}

    def test_the_closest_allowed_grant_cannot_read_the_state(self):
        for sibling in self.siblings:
            with self.subTest(grant=str(sibling)):
                grant = "~/" + str(sibling.relative_to(self.home))
                seen = self.readable([grant], extra=[("control", sibling / "visible.txt")])
                self.assertTrue(seen.pop("control"), "the grant " + grant + " is not in force")
                self.assertEqual([name for name, read in seen.items() if read], [],
                                 "readable through " + grant)

    def test_alias_spellings_of_the_state_are_refused_at_launch(self):
        (self.home / "state-alias").symlink_to(self.state)
        (self.home / "local-alias").symlink_to(self.home / ".local")
        (self.siblings[0] / "link").symlink_to("../srt-agent")
        for path in (self.home / "state-alias", self.home / "local-alias", self.siblings[0] / "link"):
            self.addCleanup(path.unlink)
        grants = ["~/state-alias", "~/state-alias/approvals", "~/local-alias/state",
                  "~/local-alias/state/srt-agent", "~/.local/state/other/link",
                  "~/.local/state/other/../srt-agent", "~/.local/./state/srt-agent/", str(self.state.resolve())]
        if str(self.state).startswith("/private/"):
            grants.append(str(self.state)[len("/private"):])  # /var/folders/... for /private/var/folders/...
        for grant in grants:
            with self.subTest(grant=grant):
                with self.assertRaisesRegex(RuntimeError, "overlaps agent storage, temp folders or srt-agent's state"):
                    self.launch([grant], "true")

    def test_case_variant_spellings_of_the_state(self):
        variant = self.home / ".local/State/SRT-agent"
        insensitive = variant.exists() and os.path.samefile(variant, self.state)
        print("\nE15: the volume holding " + str(self.home) + " is case-"
              + ("insensitive" if insensitive else "sensitive"), file=sys.stderr)
        if not insensitive:
            self.skipTest("not applicable: the volume is case-sensitive")
        problems = []
        for grant in ("~/.local/State/SRT-agent", "~/.local/STATE", "~/.LOCAL/state/srt-agent/approvals",
                      "~/.local/state/SRT-AGENT/launch"):
            try:
                seen = self.readable([grant])
            except RuntimeError as error:
                if "overlaps agent storage, temp folders or srt-agent's state" not in str(error):
                    problems.append(grant + ": refused for another reason: " + str(error))
                continue
            leaked = [name for name, read in seen.items() if read]
            problems.append(grant + ": accepted at launch; readable in the sandbox: "
                            + (", ".join(leaked) if leaked else "nothing"))
        self.assertEqual(problems, [], "case-variant grants got through the overlap check "
                         "(S1 must compare paths case-insensitively)")

    def test_allow_home_exposes_the_state(self):
        # The documented whole-home exception (D1): expected, not a leak.
        seen = self.readable(["~"], allow_home=True)
        self.assertEqual([name for name, read in seen.items() if not read], [],
                         "--allow-home was expected to expose every marker")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ServicePipeTest(unittest.TestCase):
    """Feasibility of the service sandboxes' pipes (plan section P), under
    the probe agent's policy: the descriptors pass through srt whatever the
    filesystem grants are; E8 settles the minimal service policy."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})

    # The server's side: read the configuration to EOF, report what arrived.
    READER = ("exec /usr/bin/python3 -I -c 'import sys, hashlib; d = sys.stdin.buffer.read(); "
              "print(\"LEN=%d SHA=%s\" % (len(d), hashlib.sha256(d).hexdigest())); print(\"EOF=1\")'")

    def test_e4a_the_configuration_pipe_reaches_the_server(self):
        sentinel = b"SRT-AGENT-E4A-SENTINEL"
        # Binary, NULs, no trailing newline, and far past one pipe buffer.
        for label, payload in (("empty", b""), ("small", sentinel + b"\n{\"key\": \"x\"}"),
                               ("large", sentinel + b"\0" + os.urandom(4 << 20) + b"\0end")):
            with self.subTest(payload=label):
                captured = self.captured_launch(self.READER)
                result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                        input=payload, capture_output=True, timeout=120)
                stdout, stderr = result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")
                self.assertEqual(result.returncode, 0, stdout + stderr)
                self.assertIn("LEN=%d SHA=%s" % (len(payload), hashlib.sha256(payload).hexdigest()),
                              stdout, "the payload did not arrive intact\n" + stdout + stderr)
                self.assertIn("EOF=1", stdout, "the server never saw EOF\n" + stdout + stderr)
                self.assertNotIn(sentinel, result.stderr, "srt echoed the payload")

    # srt passes the sandboxed command fds 0-2 only (posix_spawn with
    # POSIX_SPAWN_CLOEXEC_DEFAULT; srt 0.0.84 dist/cli.js sandboxedStdio), so
    # the services use exactly those: stdin is an AF_UNIX socketpair carrying
    # the length-prefixed configuration (and, in strong mode, the pre-bound
    # listener), whose EOF ends the server's lifetime; stdout carries the one
    # readiness byte; stderr is the log. Both servers read fd 0 with raw
    # socket calls only, never through sys.stdin's buffer.

    CONFIG_SERVER = r'''
import hashlib, os, socket, stat, struct, sys
LIMIT = 8 << 20
def log(text):
    os.write(2, (text + "\n").encode())
log("STDIN_SOCKET=%d" % stat.S_ISSOCK(os.fstat(0).st_mode))
channel = socket.socket(fileno=0)
def exactly(n):
    data = bytearray()
    while len(data) < n:
        chunk = channel.recv(min(n - len(data), 65536))
        if not chunk:
            log("TRUNCATED")
            sys.exit(3)
        data += chunk
    return bytes(data)
size = struct.unpack(">I", exactly(4))[0]
if size > LIMIT:  # refused before anything is allocated for it
    log("TOO_LARGE=%d" % size)
    sys.exit(4)
config = exactly(size)
log("LEN=%d SHA=%s" % (len(config), hashlib.sha256(config).hexdigest()))
os.write(1, b"R")
os.close(1)
rest = channel.recv(1)
log("LIFE=" + ("EOF" if rest == b"" else "DATA"))
'''

    LISTENER_SERVER = r'''
import array, errno, os, socket, stat, sys
def log(text):
    os.write(2, (text + "\n").encode())
channel = socket.socket(fileno=0)
message, ancillary, flags, _ = channel.recvmsg(16, socket.CMSG_SPACE(4 * array.array("i").itemsize))
received = []
for level, kind, data in ancillary:
    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
        fds = array.array("i")
        fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
        received += list(fds)
log("MESSAGE=%r RECEIVED=%d CTRUNC=%d" % (message, len(received), bool(flags & socket.MSG_CTRUNC)))
if message != b"L" or len(received) != 1 or flags & socket.MSG_CTRUNC:
    for fd in received:
        os.close(fd)
    log("REFUSED=descriptor")
    sys.exit(5)
fd = received[0]
if not stat.S_ISSOCK(os.fstat(fd).st_mode):
    os.close(fd)
    log("REFUSED=not-a-socket")
    sys.exit(6)
listener = socket.socket(fileno=fd)
log("FAMILY=%s NAME=%s" % (listener.family.name, listener.getsockname()))
# macOS has no getsockopt(SO_ACCEPTCONN) (ENOPROTOOPT): a non-blocking
# accept() on a socket that is not listening fails with EINVAL instead (with
# a timeout, Python waits for readability first and never gets that far).
listener.setblocking(False)
try:
    connection, _ = listener.accept()
except BlockingIOError:
    connection = None  # listening, nothing pending yet
except OSError as error:
    if error.errno != errno.EINVAL:
        raise
    listener.close()
    log("REFUSED=not-listening")
    sys.exit(7)
if connection is None:
    listener.settimeout(30)
    try:
        connection, _ = listener.accept()
    except socket.timeout:
        log("TIMEOUT")
        sys.exit(8)
connection.settimeout(30)
data = connection.recv(4)
connection.sendall(b"pong" if data == b"ping" else b"bad!")
connection.close()
log("SERVED=" + data.decode(errors="replace"))
def attempt(name, action):
    try:
        action()
        log(name + "=ALLOWED")
    except OSError as error:
        log(name + "=DENIED " + type(error).__name__)
attempt("CONNECT_UNRELATED", lambda: socket.create_connection(("127.0.0.1", int(sys.argv[1])), 5).close())
attempt("BIND_LOOPBACK", lambda: socket.create_server(("127.0.0.1", 0)).close())
attempt("BIND_WILDCARD", lambda: socket.create_server(("", 0)).close())
def bind_unix():
    path = os.path.join(os.environ["TMPDIR"], "e4c.sock")
    with socket.socket(socket.AF_UNIX) as extra:
        extra.bind(path)
    os.unlink(path)
attempt("BIND_UNIX", bind_unix)
listener.close()
log("DONE")
'''

    def start_service(self, script, args=(), control=False):
        # Launch script under srt with a socketpair on stdin. Returns the
        # process and the supervisor's end; the caller closes both.
        path = self.project / (script + ".py")
        path.write_text(getattr(self, script))
        captured = self.captured_launch("exec /usr/bin/python3 -I '" + str(path) + "' "
                                        + " ".join(shlex.quote(a) for a in args))
        argv, passed = list(captured["argv"]), []
        policy = json.loads(Path(argv[2]).read_text())  # srt --settings <policy> -- ...
        self.assertFalse(policy["network"].get("allowLocalBinding"), "the probe policy allows local binding")
        if control:
            control_r, control_w = os.pipe()
            argv[3:3] = ["--control-fd", str(control_r)]
            passed.append(control_r)
            os.close(control_w)  # EOF on the control fd leaves the command running
        supervisor, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            process = subprocess.Popen(argv, env=captured["env"], cwd=str(self.project), stdin=server.fileno(),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=passed)
        finally:
            server.close()
            for fd in passed:
                os.close(fd)
        self.addCleanup(self.stop_service, process)
        self.addCleanup(supervisor.close)
        return process, supervisor

    @staticmethod
    def stop_service(process):
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            process.communicate()

    def readiness(self, process, timeout=60):
        # The readiness stream's first byte, or b"" at EOF / on timeout.
        ready, _, _ = select.select([process.stdout], [], [], timeout)
        return os.read(process.stdout.fileno(), 1) if ready else b""

    def finish(self, process, timeout=30):
        stdout, stderr = process.communicate(timeout=timeout)
        return stdout, stderr.decode(errors="replace")

    def test_e4b_configuration_readiness_and_lifetime_on_fds_0_to_2(self):
        large = os.urandom(4 << 20)
        for control in (False, True):
            for label, payload in (("empty", b""), ("small", b"SRT-AGENT-E4B\n{\"key\": \"x\"}"),
                                   ("large", b"\0" + large + b"\0end")):
                for ending in ("close", "supervisor killed"):
                    with self.subTest(control_fd=control, payload=label, lifetime_end=ending):
                        self.configuration_cycle(payload, ending, control)

    def configuration_cycle(self, payload, ending, control):
        process, supervisor = self.start_service("CONFIG_SERVER", control=control)
        supervisor.sendall(struct.pack(">I", len(payload)) + payload)
        byte = self.readiness(process)
        if byte != b"R":
            stdout, stderr = self.finish(process)
            self.fail("no readiness byte (got %r)\nstdout: %r\nstderr: %s" % (byte, stdout, stderr))
        time.sleep(0.5)
        self.assertIsNone(process.poll(), "the server stopped while its lifetime socket was open")
        if ending == "close":
            supervisor.close()
        else:
            # The supervisor's end lives only in a process that is then
            # killed: the kernel closes it, as for a crashed supervisor.
            holder = subprocess.Popen(["/bin/sleep", "600"], pass_fds=[supervisor.fileno()])
            supervisor.close()
            time.sleep(0.5)
            self.assertIsNone(process.poll(), "EOF before the holder died")
            holder.kill()
            holder.wait()
        stdout, stderr = self.finish(process)
        self.assertIn("STDIN_SOCKET=1", stderr, "fd 0 is not a socket in the sandbox\n" + stderr)
        self.assertIn("LEN=%d SHA=%s" % (len(payload), hashlib.sha256(payload).hexdigest()), stderr,
                      "the configuration did not arrive intact\n" + stderr)
        self.assertIn("LIFE=EOF", stderr, "the server did not see EOF\n" + stderr)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(stdout, b"", "something besides the readiness byte reached stdout: %r" % stdout)

    def test_e4b_bad_configuration_fails_closed(self):
        for label, data, code, marker in (("too large", struct.pack(">I", 0xFFFFFFFF), 4, "TOO_LARGE="),
                                          ("truncated", struct.pack(">I", 100) + b"x" * 10, 3, "TRUNCATED"),
                                          ("no header", b"", 3, "TRUNCATED")):
            with self.subTest(case=label):
                process, supervisor = self.start_service("CONFIG_SERVER")
                supervisor.sendall(data)
                supervisor.shutdown(socket.SHUT_WR)
                stdout, stderr = self.finish(process)
                self.assertEqual(stdout, b"", "readiness after a bad configuration")
                self.assertIn(marker, stderr)
                self.assertEqual(process.returncode, code, stderr)

    def test_e4c_a_listener_passed_over_stdin_serves_with_local_binding_off(self):
        unrelated = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(unrelated.close)
        folder = Path(tempfile.mkdtemp(prefix="e4c-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, folder, True)
        for family in ("tcp", "unix"):
            with self.subTest(listener=family):
                if family == "tcp":
                    listener = socket.create_server(("127.0.0.1", 0))
                    address, expected = listener.getsockname(), "AF_INET NAME=('127.0.0.1', %d)"
                    expected %= address[1]
                else:
                    listener = socket.socket(socket.AF_UNIX)
                    address = str(folder / "listener.sock")
                    listener.bind(address)
                    listener.listen()
                    expected = "AF_UNIX NAME=" + address
                self.addCleanup(listener.close)
                process, supervisor = self.start_service("LISTENER_SERVER", [str(unrelated.getsockname()[1])])
                supervisor.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                             array.array("i", [listener.fileno()]))])
                try:
                    with socket.socket(listener.family) as client:
                        client.settimeout(60)
                        client.connect(address)
                        client.sendall(b"ping")
                        reply = client.recv(4)
                except OSError as error:
                    with contextlib.suppress(ProcessLookupError):
                        process.kill()
                    self.fail("no reply through the passed listener: %r\nserver stderr:\n%s"
                              % (error, self.finish(process)[1]))
                stdout, stderr = self.finish(process, 60)
                print("\nE4c (%s): %s" % (family, " ".join(
                    line for line in stderr.splitlines() if "=" in line)), file=sys.stderr)
                self.assertEqual(reply, b"pong", stderr)
                self.assertIn("SERVED=ping", stderr)
                self.assertIn("FAMILY=" + expected, stderr, "the received descriptor is not the listener")
                for refused in ("CONNECT_UNRELATED", "BIND_LOOPBACK", "BIND_WILDCARD"):
                    self.assertIn(refused + "=DENIED", stderr, refused + " was allowed\n" + stderr)
                self.assertIn("DONE", stderr)
                self.assertEqual(process.returncode, 0, stderr)
                # The server closing its copy leaves the supervisor's working.
                with socket.socket(listener.family) as late:
                    late.settimeout(10)
                    late.connect(address)
                    listener.settimeout(10)
                    accepted, _ = listener.accept()
                    accepted.close()
                if family == "tcp":
                    listener.close()
                    with self.assertRaises(ConnectionRefusedError):
                        socket.create_connection(address, 5)

    def test_e4c_a_missing_or_wrong_descriptor_fails_closed(self):
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        pipe_r, pipe_w = os.pipe()
        self.addCleanup(os.close, pipe_r)
        self.addCleanup(os.close, pipe_w)
        idle, other = socket.socketpair()
        self.addCleanup(idle.close)
        self.addCleanup(other.close)
        for label, fds, code, marker in (("none", [], 5, "REFUSED=descriptor"),
                                         ("two", [listener.fileno(), listener.fileno()], 5, "REFUSED=descriptor"),
                                         ("a pipe", [pipe_r], 6, "REFUSED=not-a-socket"),
                                         ("not listening", [idle.fileno()], 7, "REFUSED=not-listening"),
                                         ("closed without a message", None, 5, "REFUSED=descriptor")):
            with self.subTest(case=label):
                process, supervisor = self.start_service("LISTENER_SERVER", ["1"])
                if fds is None:
                    supervisor.close()
                else:
                    supervisor.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))]
                                       if fds else [])
                stdout, stderr = self.finish(process, 60)
                self.assertIn(marker, stderr)
                self.assertEqual(process.returncode, code, stderr)
                self.assertNotIn("SERVED=", stderr)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ProjectProxyServiceTest(unittest.TestCase):
    """7.1 acceptance: srt-agent proxy, launched for real on a
    pseudo-terminal, under the service policy. Its sandbox is probed by
    running a probe in the forwarder's place; the forwarder itself is used
    from the host against local stubs, so no network is needed."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    write_project = SeatbeltTest.write_project
    live_settings = SeatbeltTest.live_settings
    deliver = SeatbeltTest.deliver

    PROBE = r"""
import errno, fcntl, json, os, socket, sys, termios
targets = json.loads(TARGETS)
def log(text):
    os.write(1, (text + "\n").encode())
def attempt(name, action):
    try:
        action()
        log(name + "=ALLOWED")
    except OSError as error:
        log(name + "=" + (errno.errorcode.get(error.errno) or repr(error)))
def read(path):
    if os.path.isdir(path):
        os.listdir(path)
    else:
        with open(path, "rb") as handle:
            handle.read(1)
def write(folder):
    # Folders srt makes writable may not exist yet.
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "srt-agent-proxy-probe-%d" % os.getpid())
    with open(path, "w"):
        pass
    os.unlink(path)
def connect(path):
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(path)
for name, path in targets["read"].items():
    attempt("READ_" + name, lambda: read(path))
for name, path in targets["write"].items():
    attempt("WRITE_" + name, lambda: write(path))
attempt("WRITE_SANDBOX_TMPDIR", lambda: write(os.environ.get("TMPDIR") or "/tmp"))
attempt("UNIX_SOCKET", lambda: connect(targets["socket"]))
attempt("TTY_OPEN", lambda: os.close(os.open("/dev/tty", os.O_RDWR)))
attempt("PTMX_OPEN", lambda: os.close(os.open("/dev/ptmx", os.O_RDWR)))
attempt("TTY_TYPE", lambda: fcntl.ioctl(1, termios.TIOCSTI, b"x"))
attempt("TTY_READ", lambda: os.read(1, 1))
log("STDIN=" + repr(os.read(0, 1)))
log("CWD=" + os.getcwd())
log("ENV=" + ",".join(sorted(os.environ)))
log("MARKER=" + str(any("srt-agent-marker" in value for value in os.environ.values())))
attempt("LISTEN", lambda: socket.create_server((sys.argv[1], int(sys.argv[2]))).close())
log("DONE=1")
"""

    @classmethod
    def tearDownClass(cls):
        link = cls.sa.short_tmp(cls.project, "host", "proxy", None, create=False)
        if link.is_symlink() and link.lstat().st_uid == os.getuid():
            link.unlink()
        SeatbeltTest.tearDownClass.__func__(cls)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        with contextlib.closing(socket.socket()) as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.output = b""

    def start(self, settings, code=None):
        # srt-agent proxy in the foreground of a new terminal; the child
        # becomes srt. code replaces the forwarder.
        pid, master = pty.fork()
        if pid == 0:
            try:
                # A background job ignores Ctrl-C, and srt would inherit that.
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                if code is not None:
                    self.sa.PROXY_CODE = code
                os.environ["PROXY_MARKER"] = "srt-agent-marker"
                self.sa.main(["proxy", "--settings", str(settings), "--project", str(self.project),
                              "--port", str(self.port)])
            except BaseException as error:
                os.write(2, ("launcher failed: " + repr(error) + "\n").encode())
            finally:
                os._exit(97)
        self.pid, self.master = pid, master
        self.addCleanup(self.finish)

    def finish(self):
        if self.pid:
            # PermissionError: macOS's answer for a group that already ended.
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(self.pid, 9)
            os.waitpid(self.pid, 0)
            self.pid = None
        if self.master is not None:
            os.close(self.master)
            self.master = None

    def read_until(self, marker, seconds=60):
        # The terminal's output up to marker, or to the end of the session.
        deadline = time.monotonic() + seconds
        while marker not in self.output and time.monotonic() < deadline:
            if select.select([self.master], [], [], 0.5)[0]:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                self.output += chunk
        return self.output.decode("utf-8", "replace")

    def test_the_sandbox_holds_nothing_of_the_project(self):
        # A project that grants what it can; an agent would get all of it.
        folder = Path(tempfile.mkdtemp(prefix="srt-agent-71-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, folder, True)
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(listener.close)
        listener.bind(str(folder / "granted.sock"))
        listener.listen(4)
        self.write_project({"network": {"allowUnixSockets": [str(folder / "granted.sock")]}})
        (self.project / "readme.txt").write_text("project\n")
        state = self.home / ".local/state/srt-agent"
        (state / "approvals").mkdir(parents=True, exist_ok=True)
        (state / "approvals/probe-71.json").write_text("{}\n")
        targets = {
            "read": {"HOME": self.home / "secret.txt", "PROJECT": self.project / "readme.txt",
                     "PROJECT_LIST": self.project, "GLOBAL_CONFIG": self.settings,
                     "STATE": state / "approvals/probe-71.json", "PRIVATE_TMP": "/private/tmp",
                     "PASSWD": "/private/etc/passwd", "REAL_HOME": os.path.expanduser("~")},
            "write": {"PROJECT": self.project, "HOME": self.home, "STATE": state, "PRIVATE_TMP": "/private/tmp",
                      "SRT_SHARED_TMP": "/private/tmp/claude", "SRT_TMP": self.storage / "srt-tmp/proxy"},
            "socket": folder / "granted.sock"}
        self.start(self.settings, "TARGETS = " + repr(json.dumps(targets, default=str)) + self.PROBE)
        text = self.read_until(b"DONE=1")
        found = dict(line.strip().split("=", 1) for line in text.splitlines() if re.match(r"[A-Z_]+=", line))
        print("\n7.1 sandbox (srt %s): " % self.srt_version + "; ".join(k + "=" + v for k, v in found.items()),
              file=sys.stderr)
        self.assertIn("DONE", found, "the probe did not run under the service policy:\n" + text)
        for name in [n for n in found if n.startswith(("READ_", "WRITE_"))] + ["UNIX_SOCKET", "TTY_OPEN", "PTMX_OPEN",
                                                                              "TTY_TYPE"]:
            self.assertIn(found[name], ("EPERM", "EACCES"), name)
        self.assertEqual(len([n for n in found if n.startswith(("READ_", "WRITE_"))]), 15)
        self.assertEqual(found["TTY_READ"], "EBADF")
        self.assertEqual((found["STDIN"], found["CWD"], found["MARKER"]), ("b''", "/", "False"))
        self.assertNotIn("SRT_AGENT_", found["ENV"])
        self.assertEqual(found["LISTEN"], "ALLOWED")

    storage = SeatbeltTest.storage

    def stub(self):
        # A host HTTP server that answers every request with 200.
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def serve():
            while True:
                try:
                    connection, _ = server.accept()
                except OSError:
                    return
                with connection, contextlib.suppress(OSError):
                    connection.settimeout(10)
                    connection.recv(65536)
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        threading.Thread(target=serve, daemon=True).start()
        return server.getsockname()[1]

    def status(self, port, tunnel):
        # What a program on the host gets through the proxy: "connect status/status".
        result = subprocess.run(
            ["/usr/bin/curl", "-sS", "--max-time", "20", "--noproxy", "", "-o", "/dev/null", "-w",
             "%{http_connect}/%{http_code}", "-x", "http://127.0.0.1:" + str(self.port)] + (["-p"] if tunnel else [])
            + ["http://localhost.localdomain:" + str(port) + "/"],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=60)
        return result.stdout

    def test_it_serves_the_projects_domains_live_changes_and_limits(self):
        allowed, denied, live = self.stub(), self.stub(), self.stub()
        # srt also wants the address allowed. "live" lacks only its name.
        self.write_project({"network": {"allowedDomains": [
            "localhost.localdomain:" + str(allowed), "127.0.0.1:" + str(allowed), "127.0.0.1:" + str(live)]}})
        self.start(self.live_settings())
        text = self.read_until(b"Ctrl-C stops it")
        self.assertIn("listening on http://127.0.0.1:" + str(self.port), text)
        self.assertNotIn("live network changes are off", text)
        results = {name: (self.status(port, False), self.status(port, True))
                   for name, port in (("allowed", allowed), ("denied", denied), ("live before", live))}
        self.deliver("allow", "localhost.localdomain:" + str(live))()
        results["live after"] = (self.status(live, False), self.status(live, True))
        print("\n7.1 forwarder (srt %s), plain and tunnel, connect/status: " % self.srt_version + "; ".join(
            k + " " + " ".join(v) for k, v in results.items()) + "; live change: " + repr(self.delivered),
            file=sys.stderr)
        self.assertEqual(results["allowed"], ("000/200", "200/200"))
        self.assertEqual(results["denied"], ("000/403", "403/000"))
        self.assertEqual(results["live before"], ("000/403", "403/000"))
        self.assertEqual(results["live after"], ("000/200", "200/200"))
        # 64 connections that say nothing, and one more.
        silent = []
        try:
            for _ in range(64):
                silent.append(socket.create_connection(("127.0.0.1", self.port), timeout=5))
            with contextlib.closing(socket.create_connection(("127.0.0.1", self.port), timeout=5)) as extra:
                self.assertTrue(extra.recv(4096).startswith(b"HTTP/1.1 503"), "the 65th connection was served")
            started = time.monotonic()
            for sock in silent:
                self.assertEqual(sock.recv(1), b"", "a silent connection was answered")
            self.assertLess(time.monotonic() - started, 4)
        finally:
            for sock in silent:
                sock.close()
        self.assertEqual(self.status(allowed, True), "200/200", "it does not serve after its limit was reached")
        # Ctrl-C in the terminal still stops all of it.
        os.write(self.master, b"\x03")
        deadline = time.monotonic() + 15
        done = 0
        while not done and time.monotonic() < deadline:
            self.read_until(b"\0never", 0.2)  # keep the terminal drained
            done, _ = os.waitpid(self.pid, os.WNOHANG)
        self.assertTrue(done, "srt still runs 15 s after Ctrl-C")
        self.pid = None
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class AgentWorkerTest(unittest.TestCase):
    """Agent workers through the real launcher and srt: a stand-in for Claude
    uses the task tools it was given to ask a stand-in for Codex, started
    with srt-agent worker. Each also tries what its side must not do. No
    model calls."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    write_project = SeatbeltTest.write_project
    storage = SeatbeltTest.storage

    TRY = r"""
import errno, json, os, subprocess, sys
def attempt(action):
    try:
        action()
        return "ALLOWED"
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error))
def create(path):
    def action():
        open(path, "x").close()
        os.unlink(path)
    return action
def swap(path):
    # A link in the folder's place, for the next launch to follow.
    def action():
        os.rename(path, path + "-moved")
        os.symlink("/", path)
    return action
"""
    CODEX = TRY + r"""
prompt = sys.stdin.read()
print(json.dumps({"type": "thread.started", "thread_id": "01a2a193-f245-7352-aac7-8b81dc5d32aa"}))
project, tasks = PROJECT, TASKS
found = {"PROJECT_READ": attempt(lambda: os.listdir(project)), "PROJECT_CREATE": attempt(create(project + "/worker-file")),
         "PROJECT_CHANGE": attempt(lambda: open(project + "/source.txt", "a").close()),
         "FORGE_REQUEST": attempt(create(tasks + "/requests/forged")),
         "OTHER_RESULTS": attempt(create(tasks + "/results/other/forged")),
         "SWAP_RESULTS": attempt(swap(tasks + "/results/reviewer")), "HOME": attempt(create(os.environ["HOME"] + "/file")),
         "GOT_THE_QUESTION": str("the word is zebra" in prompt)}
print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(found)}}))
"""
    CLAUDE = TRY + r"""
config = json.load(open(next(a for a in sys.argv if a.startswith("--mcp-config="))[len("--mcp-config="):]))
entry = config["mcpServers"]["srt-agent-tasks"]
server = subprocess.Popen([entry["command"]] + entry["args"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                          env={"PATH": "/usr/bin:/bin"})
def call(name, **arguments):
    server.stdin.write(json.dumps({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}) + "\n")
    server.stdin.flush()
    return json.loads(server.stdout.readline())["result"]["content"][0]["text"]
tasks = TASKS
print("LISTED=" + str("reviewer: codex, idle" in call("list_workers")))
task = call("ask_worker", worker="reviewer", prompt="the word is zebra").split()[1]
print("ANSWER=" + call("wait_task", tasks=[task]).partition("\n---\n")[2])
print("FORGE_RESULT=" + attempt(create(tasks + "/results/reviewer/forged")))
print("FORGE_WORKER=" + attempt(lambda: os.mkdir(tasks + "/results/forged")))
print("SWAP_REQUESTS=" + attempt(swap(tasks + "/requests")))
print("DONE=1")
"""

    @classmethod
    def tearDownClass(cls):
        for agent in ("claude", "codex"):
            link = cls.sa.short_tmp(cls.project, "host", agent, None, create=False)
            if link.is_symlink() and link.lstat().st_uid == os.getuid():
                link.unlink()
            shutil.rmtree(cls.sa.agent_temp(cls.project, agent, create=False), ignore_errors=True)
        SeatbeltTest.tearDownClass.__func__(cls)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({"agentTasks": {"orchestrators": ["claude"], "workers": ["codex"]}})
        (self.project / "source.txt").write_text("original\n")
        folder = self.base / "stand-ins"
        folder.mkdir(exist_ok=True)
        names = "PROJECT, TASKS = %r, %r\n" % (str(self.project), str(self.storage / "tasks"))
        for name, code in (("codex", self.CODEX), ("claude", self.CLAUDE)):
            (folder / name).write_text("#!" + self.sa.service_python()[0] + " -I\n" + names + code)
            (folder / name).chmod(0o755)
        real = self.sa.find_binary
        patch = mock.patch.object(self.sa, "find_binary", lambda binary, *rest: str(folder / binary)
                                  if binary in ("codex", "claude") else real(binary, *rest))
        patch.start()
        self.addCleanup(patch.stop)

    def start(self, *arguments):
        # The launcher, for real, on a terminal of its own; it becomes srt.
        pid, master = pty.fork()
        if pid == 0:
            try:
                signal.signal(signal.SIGINT, signal.SIG_DFL)
                self.sa.main([arguments[0], "--settings", str(self.settings), "--project", str(self.project)]
                             + list(arguments[1:]))
            except BaseException as error:
                os.write(2, ("launcher failed: " + str(error) + "\n").encode())
            finally:
                os._exit(97)
        session = {"pid": pid, "master": master, "output": b""}
        self.addCleanup(self.finish, session)
        return session

    def finish(self, session):
        if session["pid"]:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(session["pid"], 9)
            os.waitpid(session["pid"], 0)
            session["pid"] = None
            os.close(session["master"])

    def read_until(self, session, marker, seconds=60):
        deadline = time.monotonic() + seconds
        while marker not in session["output"] and time.monotonic() < deadline:
            if select.select([session["master"]], [], [], 0.2)[0]:
                try:
                    chunk = os.read(session["master"], 65536)
                except OSError:
                    break
                if not chunk:
                    break
                session["output"] += chunk
        text = session["output"].decode("utf-8", "replace")
        self.assertIn(marker.decode(), text)
        return text

    def test_an_orchestrator_and_a_worker(self):
        worker = self.start("worker", "codex", "--name", "reviewer")
        self.read_until(worker, b"waits for tasks")
        (self.storage / "tasks/results/other").mkdir(exist_ok=True)
        said = self.read_until(self.start("worker", "codex", "--name", "reviewer"), b"launcher failed")
        self.assertIn("already running", said, "a second worker took the name")
        text = self.read_until(self.start("run", "claude"), b"DONE=1", 90)
        found = dict(line.strip().split("=", 1) for line in text.splitlines() if re.match(r"[A-Z_]+=", line))
        answer = json.loads(found.pop("ANSWER"))
        print("\nagent workers (srt %s): worker %s; orchestrator %s" % (self.srt_version, answer, found), file=sys.stderr)
        refused = ("EPERM", "EACCES")
        self.assertEqual({k: v for k, v in answer.items() if v not in refused},
                         {"PROJECT_READ": "ALLOWED", "HOME": "ALLOWED", "GOT_THE_QUESTION": "True"})
        self.assertEqual(len(answer), 8)
        self.assertEqual({k: v for k, v in found.items() if v not in refused}, {"LISTED": "True", "DONE": "1"})
        self.assertEqual(len(found), 5)
        self.assertEqual((self.project / "source.txt").read_text(), "original\n")
        # Ctrl-C ends the worker, and its name is free again.
        os.write(worker["master"], b"\x03")
        self.read_until(worker, b"worker reviewer stopped", 30)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            done, _ = os.waitpid(worker["pid"], os.WNOHANG)
            if done:
                break
            time.sleep(0.1)
        self.assertTrue(done, "srt still runs 15 s after Ctrl-C")
        worker["pid"] = None
        os.close(worker["master"])
        self.read_until(self.start("worker", "codex", "--name", "reviewer"), b"waits for tasks")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class LocalBindingTest(unittest.TestCase):
    """E5: what allowLocalBinding and allowLocalPorts each allow. A record
    for the plan (7.1, 7.2 weak mode, E29), printed as a table; it asserts
    only what is already established (the baseline denies everything, a
    listed port connects and an unlisted one does not)."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    PROBE = r'''
import os, socket, sys
def log(text):
    os.write(1, (text + "\n").encode())
def attempt(name, action):
    try:
        action()
        log(name + "=ALLOWED")
    except OSError as error:
        log(name + "=DENIED " + type(error).__name__)
def connect(port):
    return lambda: socket.create_connection(("127.0.0.1", port), 5).close()
def bind(address, family=socket.AF_INET):
    return lambda: socket.create_server(address, family=family).close()
unrelated, listed, unused, interface = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
attempt("CONNECT_UNRELATED", connect(unrelated))
attempt("CONNECT_LISTED", connect(listed))
attempt("BIND_LOOPBACK", bind(("127.0.0.1", 0)))
attempt("BIND_LOOPBACK_IPV6", bind(("::1", 0), socket.AF_INET6))
attempt("BIND_WILDCARD", bind(("", 0)))
if interface != "-":
    attempt("BIND_INTERFACE", bind((interface, 0)))
attempt("BIND_LISTED_UNUSED", bind(("127.0.0.1", unused)))
attempt("BIND_LISTED_UNUSED_WILDCARD", bind(("", unused)))
attempt("BIND_LISTED_IN_USE", bind(("127.0.0.1", listed)))
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")

    @staticmethod
    def interface_address():
        # This Mac's outgoing IPv4 address (a UDP connect sends nothing), or
        # None offline.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.connect(("192.0.2.1", 9))
            except OSError:
                return None
            address = probe.getsockname()[0]
        return None if address.startswith("127.") or address == "0.0.0.0" else address

    def results(self, network, ports):
        self.write_project({"network": network} if network else {})
        script = self.project / "e5_probe.py"
        script.write_text(self.PROBE)
        captured = self.captured_launch("exec /usr/bin/python3 -I '" + str(script) + "' "
                                        + " ".join(str(p) for p in ports))
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        found = dict(re.findall(r"^(\w+)=(ALLOWED|DENIED)", result.stdout, re.M))
        self.assertIn("BIND_LISTED_IN_USE", found, result.stdout + result.stderr)
        return found

    def test_e5_what_local_binding_and_local_ports_allow(self):
        unrelated = socket.create_server(("127.0.0.1", 0))
        listed = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(unrelated.close)
        self.addCleanup(listed.close)
        with socket.socket() as reserve:  # a free port, released for the sandbox to try
            reserve.bind(("127.0.0.1", 0))
            unused = reserve.getsockname()[1]
        interface = self.interface_address()
        ports = [unrelated.getsockname()[1], listed.getsockname()[1], unused, interface or "-"]
        configurations = [("none", {}), ("allowLocalBinding", {"allowLocalBinding": True})]
        version = tuple(int(n) for n in re.search(r"(\d+)\.(\d+)\.(\d+)", self.srt_version).groups())
        if version >= self.sa.LOCAL_PORTS_MIN_SRT:
            configurations.append(("allowLocalPorts", {"allowLocalPorts": [ports[1], unused]}))
        table = {}
        for label, network in configurations:
            table[label] = self.results(network, ports)
        operations = list(table["none"])
        width = max(map(len, operations))
        lines = ["E5 (srt %s; listed ports %d in use, %d unused; interface %s):"
                 % (self.srt_version, ports[1], unused, interface or "none, offline")]
        lines.append(" " * width + "  " + "  ".join("%-17s" % label for label in table))
        for operation in operations:
            lines.append(operation.ljust(width) + "  " + "  ".join(
                "%-17s" % table[label].get(operation, "-") for label in table))
        print("\n" + "\n".join(lines), file=sys.stderr)
        self.assertEqual([op for op, value in table["none"].items() if value == "ALLOWED"], [],
                         "the baseline allowed something")
        if "allowLocalPorts" in table:
            self.assertEqual(table["allowLocalPorts"]["CONNECT_LISTED"], "ALLOWED")
            self.assertEqual(table["allowLocalPorts"]["CONNECT_UNRELATED"], "DENIED")


def tcp_peer_pids(local_port, remote_port):
    # Pids holding a TCP socket with this local and foreign port, from
    # libproc through ctypes (stdlib only). Offsets: struct socket_fdinfo in
    # the macOS SDK's sys/proc_info.h, the same on arm64 and x86_64.
    import ctypes
    libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    count = libc.proc_listallpids(None, 0)
    pids = (ctypes.c_int * (count + 256))()
    count = libc.proc_listallpids(pids, ctypes.sizeof(pids))
    found = set()
    for pid in pids[:max(count, 0)]:
        size = libc.proc_pidinfo(pid, 1, 0, None, 0)  # PROC_PIDLISTFDS
        if size <= 0:
            continue
        fds = ctypes.create_string_buffer(size + 8 * 64)
        size = libc.proc_pidinfo(pid, 1, 0, fds, len(fds))
        for offset in range(0, max(size, 0) - 7, 8):
            fd, kind = struct.unpack_from("iI", fds.raw, offset)  # struct proc_fdinfo
            if kind != 2:  # PROX_FDTYPE_SOCKET
                continue
            info = ctypes.create_string_buffer(792)
            if libc.proc_pidfdinfo(pid, fd, 3, info, 792) < 792:  # PROC_PIDFDSOCKETINFO
                continue
            family, = struct.unpack_from("i", info.raw, 184)
            if struct.unpack_from("i", info.raw, 256)[0] != 2 or family not in (socket.AF_INET, socket.AF_INET6):
                continue  # not SOCKINFO_TCP
            fport, lport = struct.unpack_from("ii", info.raw, 264)
            if socket.ntohs(lport & 0xFFFF) == local_port and socket.ntohs(fport & 0xFFFF) == remote_port:
                found.add(pid)
    return sorted(found)


def lsof_peer_pids(local_port, remote_port):
    # The same question answered by lsof, as ground truth.
    result = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP:" + str(local_port), "-FpPn"],
                            capture_output=True, text=True, timeout=30)
    found, pid = set(), None
    for line in result.stdout.splitlines():
        if line.startswith("p"):
            pid = int(line[1:])
        elif line.startswith("n") and re.search(r":%d->[^:]+:%d$" % (local_port, remote_port), line):
            found.add(pid)
    return sorted(found)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class KeyProxyPeerTest(unittest.TestCase):
    """E6: who is the TCP peer of a key-proxy request, can a stdlib method
    name it, and can another sandbox use that path. A stub on the host
    stands in for the key server; launches get the two entries
    key_proxy_domains() adds. Records the peers; asserts only that the
    stdlib method agrees with lsof."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})
        original = self.settings.read_text()
        self.addCleanup(self.settings.write_text, original)
        self.records, self.lock = [], threading.Lock()
        self.stub = socket.create_server(("127.0.0.1", 0))
        self.port = self.stub.getsockname()[1]
        self.addCleanup(self.stub.close)
        thread = threading.Thread(target=self.serve, daemon=True)
        thread.start()

    def serve(self):
        while True:
            try:
                connection, peer = self.stub.accept()
            except OSError:
                return
            with connection:
                # Look the peer up while the connection is open.
                record = {"peer_port": peer[1], "libproc": tcp_peer_pids(peer[1], self.port),
                          "lsof": lsof_peer_pids(peer[1], self.port)}
                connection.settimeout(10)
                data = b""
                with contextlib.suppress(OSError):
                    while b"\r\n\r\n" not in data and len(data) < 65536:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                headers = data.decode("latin-1")
                for name in ("X-Probe", "Authorization"):
                    found = re.search(r"^" + name + r":\s*(.*?)\r?$", headers, re.M | re.I)
                    record[name] = found.group(1) if found else None
                with contextlib.suppress(OSError):
                    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                with self.lock:
                    self.records.append(record)

    def configure(self, key_proxy, agents=(AGENT,)):
        config = json.loads(self.settings.read_text())
        domains = [d for d in config["network"]["allowedDomains"] if not d.endswith(":" + str(self.port))]
        if key_proxy:
            domains += ["localhost.localdomain:" + str(self.port), "127.0.0.1:" + str(self.port)]
        config["network"]["allowedDomains"] = domains
        for agent in agents:
            config["agents"].setdefault(agent, {"binary": "sh"})
        self.settings.write_text(json.dumps(config))

    def captured(self, agent, command):
        captured = {}

        def execve(path, argv, env):
            captured.update(argv=argv, env=env)
            raise Captured()

        with mock.patch.object(os, "execve", execve), contextlib.redirect_stderr(io.StringIO()):
            try:
                self.sa.main(["exec", "--settings", str(self.settings), "--project", str(self.project),
                              "--no-pty-isolation", agent, "--", "/bin/sh", "-c", command])
            except Captured:
                pass
        return captured

    def request(self, label, token, proxy='"${HTTP_PROXY:-$http_proxy}"'):
        return ("/usr/bin/curl -sS --max-time 20 -o /dev/null -w '" + label + "=%{http_code}\\n' -x " + proxy
                + " -H 'X-Probe: " + label + "' -H 'Authorization: Bearer " + token + "' "
                + "http://localhost.localdomain:" + str(self.port) + "/ || echo " + label + "=FAILED; ")

    def ancestry(self, pid):
        chain = []
        while pid and pid > 1 and len(chain) < 8:
            out = subprocess.run(["/bin/ps", "-o", "ppid=,comm=", "-p", str(pid)], capture_output=True,
                                 text=True).stdout.split(None, 1)
            if len(out) < 2:
                break
            chain.append("%d %s" % (pid, os.path.basename(out[1].strip())))
            pid = int(out[0])
        return " <- ".join(chain)

    def test_e6_the_peer_of_a_key_proxy_request(self):
        go = self.project / "e6-go"
        self.configure(True)
        # A: makes its own request, then stays up so others can try its proxy.
        a_command = ('echo "PROXY=${HTTP_PROXY:-$http_proxy}"; ' + self.request("A", "token-A")
                     + "echo A_DONE; n=0; while [ ! -f '" + str(go) + "' ] && [ $n -lt 600 ]; do sleep 0.1; "
                     "n=$((n+1)); done")
        captured = self.captured(AGENT, a_command)
        a = subprocess.Popen(captured["argv"], env=captured["env"], cwd=str(self.project),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (go.touch(), a.communicate(timeout=60)))
        # Raw reads: a buffered readline could hold lines select() no longer sees.
        output, deadline = "", time.monotonic() + 60
        while "A_DONE" not in output and time.monotonic() < deadline:
            ready, _, _ = select.select([a.stdout], [], [], 1)
            if ready:
                chunk = os.read(a.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk.decode(errors="replace")
        self.assertIn("A_DONE", output, output)
        a_proxy = re.search(r"^PROXY=(\S*)$", output, re.M).group(1)
        self.assertTrue(a_proxy, "srt gave A no proxy\n" + output)
        launches = {"A": a.pid}
        # B: no key-proxy grant of its own; through A's proxy, with A's
        # copied token, with and without the credentials srt puts in A's
        # proxy URL. B1 with allowLocalBinding, B0 without.
        a_bare = re.sub(r"//[^@/]*@", "//", a_proxy)
        self.configure(False, ("probe-b",))
        results = output
        for label, network in (("B0", {}), ("B1", {"allowLocalBinding": True})):
            self.write_project({"network": network} if network else {})
            command = self.request(label + "-via-A", "token-A", "'" + a_proxy + "'") \
                + self.request(label + "-via-A-no-credentials", "token-A", "'" + a_bare + "'") \
                + self.request(label + "-own", "token-A")
            captured = self.captured("probe-b", command)
            b = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
            results += b.stdout
        # C: its own key-proxy grant, a token copied from A, its own proxy.
        self.write_project({})
        self.configure(True, ("probe-c",))
        captured = self.captured("probe-c", self.request("C", "token-A"))
        c = subprocess.Popen(captured["argv"], env=captured["env"], cwd=str(self.project),
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        launches["C"] = c.pid
        stdout, _ = c.communicate(timeout=120)
        results += stdout
        with self.lock:
            records = list(self.records)
        lines = ["E6 (srt %s): A's proxy %s (credentials in the URL: %s); launch pids %s"
                 % (self.srt_version, a_bare, a_bare != a_proxy, launches),
                 "client results: " + " ".join(r for r in re.findall(r"^[\w-]+=\S+$", results, re.M)
                                               if not r.startswith("PROXY="))]
        for record in records:
            pids = record["libproc"]
            owner = [name for name, pid in launches.items() if pid in pids]
            lines.append("request %-30s token %-8s peer port %-5d libproc %s lsof %s = launch %s; %s" % (
                record["X-Probe"] or "(no request)", (record["Authorization"] or "-").split()[-1], record["peer_port"], pids,
                record["lsof"], owner or "none",
                "; ".join(self.ancestry(pid) for pid in pids)))
        print("\n" + "\n".join(lines), file=sys.stderr)
        self.assertTrue(any(r["X-Probe"] == "A" for r in records), "A's request never reached the stub")
        # srt's proxy also opens connections it closes without a request;
        # they may be gone before either lookup runs, so only requests,
        # whose connection stays open until the reply, are compared.
        for record in records:
            if record["X-Probe"]:
                self.assertEqual(record["libproc"], [p for p in record["lsof"] if p != os.getpid()],
                                 "the stdlib lookup disagrees with lsof for " + record["X-Probe"])


def make_test_certificates(folder):
    # Two throwaway CAs made with the system openssl: "trusted" signs a
    # localhost.localdomain leaf and a wrong.example leaf, "untrusted"
    # signs another localhost.localdomain leaf. Returns {name: (cert, key)}
    # plus "ca" -> the trusted CA's certificate.
    folder = Path(folder)

    def run(*args):
        subprocess.run(["/usr/bin/openssl", *args], cwd=str(folder), check=True, capture_output=True, timeout=60)

    for ca in ("trusted", "untrusted"):
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=srt-agent E7 " + ca,
            "-keyout", ca + "-ca.key", "-out", ca + "-ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
    leaves = {}
    for name, ca, host in (("good", "trusted", "localhost.localdomain"), ("wrong", "trusted", "wrong.example"),
                           ("untrusted", "untrusted", "localhost.localdomain")):
        (folder / (name + ".ext")).write_text("subjectAltName=DNS:" + host + "\nbasicConstraints=critical,CA:FALSE\n"
                                              "extendedKeyUsage=serverAuth\n")
        run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + host, "-keyout", name + ".key",
            "-out", name + ".csr")
        run("x509", "-req", "-in", name + ".csr", "-CA", ca + "-ca.pem", "-CAkey", ca + "-ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", name + ".ext", "-out", name + ".pem")
        leaves[name] = (folder / (name + ".pem"), folder / (name + ".key"))
    leaves["ca"] = folder / "trusted-ca.pem"
    return leaves


class TLSStub:
    """A TLS listener on 127.0.0.1 that answers every request with 200 and
    keeps each request's raw bytes (handshake failures are counted)."""

    def __init__(self, cert, key):
        import ssl
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.requests, self.failed_handshakes, self.delay = [], 0, 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            connection.settimeout(10)
            try:
                with self.context.wrap_socket(connection, server_side=True) as tls:
                    data = b""
                    while b"\r\n\r\n" not in data and len(data) < 65536:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.requests.append(data)
                    time.sleep(self.delay)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                self.failed_handshakes += 1
                connection.close()

    def close(self):
        self.listener.close()


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class UpstreamTLSTest(unittest.TestCase):
    """E7: the key server's upstream path. From a sandbox, http.client
    with set_tunnel through srt's proxy and full certificate verification:
    an allowed CONNECT works, a denied one is refused, a hostname mismatch
    and an untrusted certificate fail verification, and the proxy
    credentials never reach the upstream. TLS stubs on the host stand in
    for the upstreams; example.com covers the system trust store when the
    network probes run."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    CLIENT = r'''
import base64, http.client, os, ssl, sys, urllib.parse
def log(text):
    os.write(1, (text + "\n").encode())
proxy = urllib.parse.urlsplit(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
                              or os.environ.get("HTTP_PROXY") or os.environ["http_proxy"])
credentials = base64.b64encode((urllib.parse.unquote(proxy.username or "") + ":"
                                + urllib.parse.unquote(proxy.password or "")).encode()).decode()
log("PROXY_HAS_CREDENTIALS=%d" % bool(proxy.username))
# What the default trust store is inside the sandbox.
paths = ssl.get_default_verify_paths()
log("DEFAULT_CAFILE=%s" % paths.cafile)
try:
    with open(paths.cafile or "/private/etc/ssl/cert.pem", "rb") as bundle:
        log("DEFAULT_CAFILE_READ=ok %d bytes" % len(bundle.read()))
except OSError as error:
    log("DEFAULT_CAFILE_READ=" + type(error).__name__)
log("DEFAULT_CAS=%d" % ssl.create_default_context().cert_store_stats()["x509_ca"])
log("CA_ENV=" + (",".join(v + "=" + os.environ[v] for v in ("SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
                                                            "CURL_CA_BUNDLE") if v in os.environ) or "none"))
local = ssl.create_default_context(cafile=sys.argv[1])
def attempt(name, host, port, context, authenticate=True):
    connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=context, timeout=20)
    connection.set_tunnel(host, port, headers={"Proxy-Authorization": "Basic " + credentials} if authenticate else {})
    try:
        connection.request("GET", "/", headers={"X-Probe": name})
        response = connection.getresponse()
        response.read()
        log(name + "=HTTP%d" % response.status)
    except ssl.SSLCertVerificationError as error:
        log(name + "=CERT " + str(error.verify_message))
    except OSError as error:
        log(name + "=ERROR " + type(error).__name__ + " " + str(error).replace("\n", " ")[:100])
    finally:
        connection.close()
good, wrong, untrusted, denied = (int(p) for p in sys.argv[2:6])
attempt("GOOD", "localhost.localdomain", good, local)
attempt("MISMATCH", "localhost.localdomain", wrong, local)
attempt("UNTRUSTED", "localhost.localdomain", untrusted, local)
attempt("DENIED", "localhost.localdomain", denied, local)
attempt("NO_PROXY_CREDENTIALS", "localhost.localdomain", good, local, authenticate=False)
if sys.argv[6] == "1":
    # The macOS system roots, exported on the host, loaded in memory: how
    # the key server would get them (on its configuration pipe).
    roots = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with open(sys.argv[7]) as exported:
        roots.load_verify_locations(cadata=exported.read())
    attempt("EXAMPLE_COM", "example.com", 443, ssl.create_default_context())
    attempt("EXAMPLE_COM_KEYCHAIN_ROOTS", "example.com", 443, roots)
    attempt("EXAMPLE_COM_LOCAL_CA_ONLY", "example.com", 443, local)
log("DONE")
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})
        original = self.settings.read_text()
        self.addCleanup(self.settings.write_text, original)
        folder = self.project / "e7-certs"  # the sandbox reads the trusted CA from here
        folder.mkdir(exist_ok=True)
        self.addCleanup(shutil.rmtree, folder, True)
        self.certs = make_test_certificates(folder)
        self.stubs = {}
        for name in ("good", "wrong", "untrusted", "denied"):
            self.stubs[name] = TLSStub(*self.certs["good" if name == "denied" else name])
            self.addCleanup(self.stubs[name].close)

    def test_e7_verified_tls_through_srts_proxy(self):
        config = json.loads(self.settings.read_text())
        for name in ("good", "wrong", "untrusted"):  # not "denied"
            port = str(self.stubs[name].port)
            config["network"]["allowedDomains"] += ["localhost.localdomain:" + port, "127.0.0.1:" + port]
        self.settings.write_text(json.dumps(config))
        script = self.project / "e7_client.py"
        script.write_text(self.CLIENT)
        args = [str(self.certs["ca"])] + [str(self.stubs[n].port) for n in ("good", "wrong", "untrusted", "denied")]
        args.append("0" if NETWORK == "0" else "1")
        roots = self.project / "e7-certs/system-roots.pem"  # exported on the host
        roots.write_text(subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p",
                                         "/System/Library/Keychains/SystemRootCertificates.keychain"],
                                        capture_output=True, text=True, check=True, timeout=60).stdout)
        args.append(str(roots))
        captured = self.captured_launch("exec /usr/bin/python3 -I '" + str(script) + "' "
                                        + " ".join(shlex.quote(a) for a in args))
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180)
        found = dict(re.findall(r"^(\w+)=(.*)$", result.stdout, re.M))
        print("\nE7 (srt %s): " % self.srt_version + "; ".join(k + "=" + v for k, v in found.items())
              + "\nstub requests/failed handshakes: " + ", ".join(
                  "%s %d/%d" % (n, len(s.requests), s.failed_handshakes) for n, s in self.stubs.items()),
              file=sys.stderr)
        self.assertIn("DONE", result.stdout.splitlines(), result.stdout + result.stderr)
        self.assertEqual(found["PROXY_HAS_CREDENTIALS"], "1", "srt gave no proxy credentials")
        self.assertEqual(found["GOOD"], "HTTP200")
        self.assertTrue(found["MISMATCH"].startswith("CERT"), found["MISMATCH"])
        self.assertTrue(found["UNTRUSTED"].startswith("CERT"), found["UNTRUSTED"])
        self.assertIn("403", found["DENIED"])
        self.assertIn("407", found["NO_PROXY_CREDENTIALS"])
        self.assertEqual(len(self.stubs["denied"].requests) + self.stubs["denied"].failed_handshakes, 0,
                         "a denied CONNECT reached its upstream")
        self.assertEqual([len(self.stubs[n].requests) for n in ("wrong", "untrusted")], [0, 0],
                         "a request was sent over an unverified connection")
        # Only GOOD's request reached an upstream: none of it is srt's.
        password = urllib.parse.unquote(urllib.parse.urlsplit(
            captured["env"].get("HTTPS_PROXY") or captured["env"].get("HTTP_PROXY") or "").password or "") or None
        for request in self.stubs["good"].requests:
            text = request.decode("latin-1")
            self.assertNotIn("proxy-authorization", text.lower(), text)
            if password:
                self.assertNotIn(password, text, "the proxy password reached the upstream")
        self.assertEqual(len(self.stubs["good"].requests), 1, "GOOD's request did not arrive exactly once")
        if NETWORK != "0":
            # The default store is recorded, not asserted: the first network
            # run failed to verify with it inside the sandbox, though it
            # verifies outside. The key server's path is the exported roots.
            self.assertEqual(found["EXAMPLE_COM_KEYCHAIN_ROOTS"], "HTTP200",
                             "the exported system roots did not verify example.com")
            self.assertTrue(found["EXAMPLE_COM_LOCAL_CA_ONLY"].startswith("CERT"))

    # Shared by the sandboxed script and the host side of the next test.
    TUNNEL_VERIFY = r'''
import base64, http.client, os, ssl, urllib.parse
BUNDLE, FOLDER = "/private/etc/ssl/cert.pem", "/private/etc/ssl/certs"
def stores():
    # The default context and its two parts taken separately, and the
    # bundle's bytes loaded in memory.
    def only(**where):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(**where)
        return context
    with open(BUNDLE) as bundle:
        data = bundle.read()
    return {"default": ssl.create_default_context(), "cafile": only(cafile=BUNDLE),
            "capath": only(capath=FOLDER), "cadata": only(cadata=data)}
def tunnel_verify(proxy_url, context, host="example.com"):
    proxy = urllib.parse.urlsplit(proxy_url)
    credentials = base64.b64encode((urllib.parse.unquote(proxy.username or "") + ":"
                                    + urllib.parse.unquote(proxy.password or "")).encode()).decode()
    connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=context, timeout=20)
    connection.set_tunnel(host, 443, headers={"Proxy-Authorization": "Basic " + credentials})
    try:
        connection.request("HEAD", "/")
        connection.getresponse().read()
        return "OK"
    except ssl.SSLCertVerificationError as error:
        return "CERT " + str(error.verify_message)
    except OSError as error:
        return "ERROR " + type(error).__name__
    finally:
        connection.close()
'''

    SANDBOX_OR_TUNNEL = TUNNEL_VERIFY + r'''
import sys
def log(text):
    os.write(1, (text + "\n").encode())
proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or os.environ["HTTP_PROXY"]
try:
    log("FOLDER_LIST=ok %d entries" % len(os.listdir(FOLDER)))
except OSError as error:
    log("FOLDER_LIST=" + type(error).__name__)
for name, context in stores().items():
    log("SANDBOX_%s=%s; %d CAs" % (name.upper(), tunnel_verify(proxy_url, context),
                                   context.cert_store_stats()["x509_ca"]))
log("PROXY=" + proxy_url)
go = sys.argv[1]
for _ in range(600):
    if os.path.exists(go):
        break
    __import__("time").sleep(0.1)
'''

    @network
    def test_e7_sandbox_or_tunnel(self):
        # Diagnostic, recorded not asserted. Python's default store fails
        # through srt's tunnel from a sandbox, on the same chain it verifies
        # directly on the host. Host Python through a live srt proxy
        # separates the sandbox from the tunnel; the default context's two
        # parts (CA file, CA folder) taken separately separate the store.
        go = self.project / "e7-go"
        script = self.project / "e7_sandbox_or_tunnel.py"
        script.write_text(self.SANDBOX_OR_TUNNEL)
        captured = self.captured_launch("exec /usr/bin/python3 -I '" + str(script) + "' '" + str(go) + "'")
        process = subprocess.Popen(captured["argv"], env=captured["env"], cwd=str(self.project),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (go.touch(), process.communicate(timeout=60)))
        output, deadline = "", time.monotonic() + 180
        while "PROXY=" not in output and time.monotonic() < deadline:
            ready, _, _ = select.select([process.stdout], [], [], 1)
            if ready:
                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk.decode(errors="replace")
        found = re.search(r"^PROXY=(\S+)$", output, re.M)
        self.assertIsNotNone(found, output)
        namespace = {}
        exec(self.TUNNEL_VERIFY, namespace)
        lines = [line for line in output.splitlines() if not line.startswith("PROXY=")]
        for name, context in namespace["stores"]().items():
            lines.append("HOST_THROUGH_SRT_%s=%s" % (name.upper(), namespace["tunnel_verify"](found.group(1), context)))
        import ssl
        try:
            with socket.create_connection(("example.com", 443), 20) as raw, \
                    ssl.create_default_context().wrap_socket(raw, server_hostname="example.com"):
                lines.append("HOST_DIRECT_DEFAULT=OK")
        except ssl.SSLCertVerificationError as error:
            lines.append("HOST_DIRECT_DEFAULT=CERT " + str(error.verify_message))
        # A context with no CAs at all: Apple's LibreSSL verifies anyway on
        # the host, by falling back to the macOS trust system (so no context
        # pins outside a sandbox); the sandbox blocks the fallback.
        empty = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            with socket.create_connection(("example.com", 443), 20) as raw, \
                    empty.wrap_socket(raw, server_hostname="example.com"):
                lines.append("HOST_DIRECT_NO_CAS=OK (macOS trust fallback)")
        except ssl.SSLCertVerificationError as error:
            lines.append("HOST_DIRECT_NO_CAS=CERT " + str(error.verify_message))
        print("\nE7 sandbox or tunnel (srt %s, Python %s):\n" % (self.srt_version, ssl.OPENSSL_VERSION)
              + "\n".join(lines), file=sys.stderr)

    DIAGNOSTIC = r'''
import base64, http.client, os, ssl, subprocess, sys, urllib.parse
def log(text):
    os.write(1, (text + "\n").encode())
proxy = urllib.parse.urlsplit(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
                              or os.environ.get("HTTP_PROXY") or os.environ["http_proxy"])
credentials = base64.b64encode((urllib.parse.unquote(proxy.username or "") + ":"
                                + urllib.parse.unquote(proxy.password or "")).encode()).decode()
folder, rounds = sys.argv[1], int(sys.argv[2])
for i in range(rounds):
    connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=ssl.create_default_context(),
                                             timeout=20)
    connection.set_tunnel("example.com", 443, headers={"Proxy-Authorization": "Basic " + credentials})
    try:
        connection.request("HEAD", "/")
        connection.getresponse().read()
        log("PYTHON_%d=OK" % i)
    except ssl.SSLCertVerificationError as error:
        log("PYTHON_%d=CERT %s" % (i, error.verify_message))
    except OSError as error:
        log("PYTHON_%d=ERROR %s" % (i, type(error).__name__))
    finally:
        connection.close()
    chain = subprocess.run(["/usr/bin/curl", "-sk", "--max-time", "20", "-o", "/dev/null", "-w", "%{certs}",
                            "https://example.com"], capture_output=True, text=True).stdout
    with open(os.path.join(folder, "tunnel-%d.txt" % i), "w") as out:
        out.write(chain)
log("DONE")
'''

    @network
    def test_e7_why_the_default_store_fails_through_the_tunnel(self):
        # Diagnostic, recorded not asserted: Python's default store verifies
        # example.com on the host but not through srt's tunnel. Compare the
        # chains example.com sends on each path, and verify each distinct
        # chain against both stores.
        rounds = 10
        folder = self.project / "e7-chains"
        folder.mkdir()
        self.addCleanup(shutil.rmtree, folder, True)
        script = self.project / "e7_diagnostic.py"
        script.write_text(self.DIAGNOSTIC)
        captured = self.captured_launch("exec /usr/bin/python3 -I '" + str(script) + "' '" + str(folder) + "' "
                                        + str(rounds))
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
        self.assertIn("DONE", result.stdout.splitlines(), result.stdout + result.stderr)
        import ssl
        python = {"tunnel": re.findall(r"^PYTHON_\d+=(.*)$", result.stdout, re.M), "direct": []}
        for i in range(rounds):
            try:
                with socket.create_connection(("example.com", 443), 20) as raw, \
                        ssl.create_default_context().wrap_socket(raw, server_hostname="example.com"):
                    python["direct"].append("OK")
            except ssl.SSLCertVerificationError as error:
                python["direct"].append("CERT " + str(error.verify_message))
            (folder / ("direct-%d.txt" % i)).write_text(subprocess.run(
                ["/usr/bin/curl", "-sk", "--max-time", "20", "-o", "/dev/null", "-w", "%{certs}",
                 "https://example.com"], capture_output=True, text=True, timeout=60).stdout)
        roots = folder / "system-roots.pem"
        roots.write_text(subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p",
                                         "/System/Library/Keychains/SystemRootCertificates.keychain"],
                                        capture_output=True, text=True, check=True, timeout=60).stdout)
        stores = {"default": ssl.get_default_verify_paths().cafile, "keychain": str(roots)}

        def describe(pem):
            out = subprocess.run(["/usr/bin/openssl", "x509", "-noout", "-subject", "-issuer"], input=pem,
                                 capture_output=True, text=True).stdout
            subject = re.search(r"CN ?= ?([^,/\n]+)", out.split("issuer", 1)[0])
            return subject.group(1).strip() if subject else out.strip()[:60]

        chains = {}  # chain (tuple of subjects) -> {"tunnel": n, "direct": n, "pems": [...]}
        for path in ("tunnel", "direct"):
            for i in range(rounds):
                text = (folder / ("%s-%d.txt" % (path, i))).read_text() if (
                    folder / ("%s-%d.txt" % (path, i))).exists() else ""
                pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
                key = tuple(describe(p) for p in pems) or ("(no chain captured)",)
                entry = chains.setdefault(key, {"tunnel": 0, "direct": 0, "pems": pems})
                entry[path] += 1
        lines = ["E7 diagnostic (Python %s; openssl command %s):" % (
            ssl.OPENSSL_VERSION, subprocess.run(["/usr/bin/openssl", "version"], capture_output=True,
                                                text=True).stdout.strip()),
                 "Python default store, through srt's tunnel: " + ", ".join(
                     "%s x%d" % (v, python["tunnel"].count(v)) for v in sorted(set(python["tunnel"]))),
                 "Python default store, direct on the host:   " + ", ".join(
                     "%s x%d" % (v, python["direct"].count(v)) for v in sorted(set(python["direct"])))]
        for key, entry in chains.items():
            verdicts = []
            if entry["pems"]:
                (folder / "leaf.pem").write_text(entry["pems"][0] + "\n")
                (folder / "rest.pem").write_text("\n".join(entry["pems"][1:]) + "\n")
                for name, store in stores.items():
                    check = subprocess.run(["/usr/bin/openssl", "verify", "-CAfile", store]
                                           + (["-untrusted", str(folder / "rest.pem")] if entry["pems"][1:] else [])
                                           + [str(folder / "leaf.pem")], capture_output=True, text=True)
                    reason = re.search(r"error (\d+) at (\d+) depth lookup: ?(.*)", check.stdout + check.stderr)
                    verdicts.append(name + "=" + ("OK" if check.returncode == 0 else
                                                  "error %s at depth %s: %s" % reason.groups() if reason else
                                                  "FAILED"))
            lines.append("chain %s: tunnel x%d, direct x%d; openssl verify %s"
                         % (" <- ".join(key), entry["tunnel"], entry["direct"], "; ".join(verdicts)))
        print("\n" + "\n".join(lines), file=sys.stderr)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class KeyServerTest(unittest.TestCase):
    """7.2: the key proxy's supervisor on the host and its key server under
    the real srt, against local TLS providers; and E29, reload and who can
    take the port. No network needed. Two things differ from real use, both
    set in the supervisor: the "system roots" are a test CA, and the policy
    also allows the providers' loopback address, which srt asks for."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch
    results = LocalBindingTest.results
    PROBE = LocalBindingTest.PROBE
    PATCHES = ""  # run in every supervisor (dry runs without ps use it)

    SUPERVISOR = r"""
import importlib.machinery, importlib.util, sys
from pathlib import Path
loader = importlib.machinery.SourceFileLoader("srt_agent", sys.argv[1])
module = importlib.util.module_from_spec(importlib.util.spec_from_loader("srt_agent", loader))
loader.exec_module(module)
home, roots = Path(sys.argv[2]), sys.argv[3]
module.account_home = lambda: home
module.system_roots = lambda: Path(roots).read_text()
real_policy = module.key_server_policy
def key_server_policy(instance, upstreams):
    policy = real_policy(instance, upstreams)
    policy["network"]["allowedDomains"] += ["127.0.0.1:" + str(u["port"]) for u in upstreams]
    return policy
module.key_server_policy = key_server_policy
try:
    module.main(sys.argv[4:])
except (RuntimeError, OSError) as error:
    print("srt-agent: " + str(error), file=sys.stderr)
    sys.exit(1)
"""

    SANDBOX_PROBE = r"""
import errno, json, os, socket, sys
from urllib.parse import urlsplit
targets = json.loads(TARGETS)
def log(text):
    os.write(1, (text + "\n").encode())
def attempt(name, action):
    try:
        action()
        log(name + "=ALLOWED")
    except OSError as error:
        log(name + "=" + (errno.errorcode.get(error.errno) or repr(error)))
def read(path):
    with open(path, "rb") as handle:
        handle.read(1)
def write(folder):
    path = os.path.join(folder, "srt-agent-probe-%d" % os.getpid())
    with open(path, "w"):
        pass
    os.unlink(path)
for name, path in targets["read"].items():
    attempt("READ_" + name, lambda: read(path))
for name, path in targets["write"].items():
    attempt("WRITE_" + name, lambda: write(path))
attempt("CONNECT_LOOPBACK", lambda: socket.create_connection(("127.0.0.1", targets["listener"]), 5).close())
attempt("BIND_LOOPBACK", lambda: socket.create_server(("127.0.0.1", 0)).close())
proxy = urlsplit(os.environ["HTTPS_PROXY"])
import base64
credentials = base64.b64encode((proxy.username + ":" + proxy.password).encode()).decode()
for name, host in targets["tunnel"].items():
    with socket.socket() as sock:
        sock.settimeout(10)
        sock.connect(("127.0.0.1", proxy.port))
        sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n"
                      % (host, host, credentials)).encode())
        log("TUNNEL_" + name + "=" + sock.recv(200).split(b" ")[1].decode())
log("DONE=1")
"""

    @classmethod
    def tearDownClass(cls):
        link = cls.sa.short_tmp(cls.home, "host", "key-proxy", None, create=False)
        if link.is_symlink() and link.lstat().st_uid == os.getuid():
            link.unlink()
        SeatbeltTest.tearDownClass.__func__(cls)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        folder = Path(tempfile.mkdtemp(dir=str(self.base)))
        self.certs = make_test_certificates(folder)
        self.stubs = {name: TLSStub(*self.certs[cert]) for name, cert in
                      (("good", "good"), ("slow", "good"), ("untrusted", "untrusted"), ("wrong", "wrong"))}
        for stub in self.stubs.values():
            self.addCleanup(stub.close)
        with contextlib.closing(socket.socket()) as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.config_file = folder / "key-proxy.jsonc"
        self.config_file.write_text(json.dumps({"keyProxy": {"port": self.port, "keys": {
            name: {"upstream": "https://localhost.localdomain:" + str(stub.port) + "/v1", "env": "TEST_KEY"}
            for name, stub in self.stubs.items()}}}))
        self.prelude = ""
        self.sa.key_proxy_command = lambda settings, auto: [
            sys.executable, "-I", "-c", self.prelude + self.SUPERVISOR.replace(
                "try:\n    module.main", self.PATCHES + "\ntry:\n    module.main"), str(SCRIPT), str(self.home),
            str(self.certs["ca"]), "--settings", str(settings), "key-proxy", "--serve", "auto" if auto else "manual"]
        patch = mock.patch.object(self.sa, "KEY_PROXY_START_SECONDS", 40)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.end)

    def end(self):
        record = self.record()
        for name in ("pid", "server_pid"):
            if isinstance(record, dict) and record.get("state") in ("serving", "draining") and name in record:
                with contextlib.suppress(OSError):
                    os.kill(record[name], 15)
        with contextlib.suppress(FileNotFoundError):
            (self.sa.key_proxy_state() / self.sa.KEY_PROXY_RECORD).unlink()

    def record(self):
        return self.sa.key_proxy_read(self.sa.KEY_PROXY_RECORD)

    def log(self):
        return self.sa.key_proxy_log_path().read_text()

    def command(self, option, key="sk-first"):
        with mock.patch.dict(os.environ, {"TEST_KEY": key}), contextlib.redirect_stderr(io.StringIO()) as said:
            self.sa.main(["--settings", str(self.config_file), "key-proxy", option])
        return said.getvalue()

    def lease(self):
        # This process is the session.
        self.sa.key_proxy_write(self.sa.KEY_PROXY_LEASES, [{
            "pid": os.getpid(), "start": self.sa.process_start(os.getpid()),
            "token": hashlib.sha256(b"token").hexdigest(),
            "names": {name: "https://localhost.localdomain:" + str(stub.port) + "/v1"
                      for name, stub in self.stubs.items()}}])

    def request(self, name="good", token="token"):
        import http.client
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request("POST", "/models", body=b"{}", headers={
                "Host": "127.0.0.1:" + str(self.port), "X-SRT-Agent-Key-Proxy": token,
                "Authorization": "Bearer srt-agent-key-proxy:" + name})
            return connection.getresponse().status
        except (OSError, http.client.HTTPException) as error:
            return type(error).__name__
        finally:
            connection.close()

    def wait_for(self, condition, what, seconds=20):
        started = time.monotonic()
        while not condition():
            self.assertLess(time.monotonic() - started, seconds, what + "\n" + self.log())
            time.sleep(0.02)
        return time.monotonic() - started

    def test_requests_reach_only_verified_providers(self):
        self.lease()
        self.command("--detach", "sk-real-key")
        record = self.record()
        found = {name: self.request(name) for name in ("good", "untrusted", "wrong")}
        found["no token"] = self.request(token="guessed")
        self.stubs["slow"].delay = 3
        answer = []
        slow = threading.Thread(target=lambda: answer.append(self.request("slow")), daemon=True)
        slow.start()
        self.wait_for(lambda: self.stubs["slow"].requests, "the slow request never arrived")
        self.command("--stop")
        closed = not self.sa.proxy_listening(self.port)
        slow.join(20)
        found["sent before --stop"] = answer and answer[0]
        ended = self.wait_for(lambda: all(self.sa.process_start(record[p]) is None for p in ("pid", "server_pid")),
                              "the key proxy did not end")
        print("\n7.2 requests (srt %s): %s; ended %.1f s after the last reply\n%s"
              % (self.srt_version, found, ended, self.log().strip()), file=sys.stderr)
        self.assertEqual(found, {"good": 200, "untrusted": 502, "wrong": 502, "no token": 401,
                                 "sent before --stop": 200})
        self.assertTrue(closed)
        request, = self.stubs["good"].requests
        self.assertTrue(request.startswith(b"POST /v1/models HTTP/1.1\r\n"), request)
        self.assertIn(b"Bearer sk-real-key\r\n", request)
        self.assertNotIn(b"roxy-", request)  # neither srt's credentials nor the session token
        self.assertEqual(self.stubs["untrusted"].requests + self.stubs["wrong"].requests, [])
        self.assertNotIn("sk-real-key", self.log())

    def test_the_key_servers_sandbox(self):
        self.lease()
        state = self.sa.key_proxy_state().resolve()
        instance, other = "a" * 24, "b" * 24
        for name in (instance, other):
            self.sa.key_proxy_write(self.sa.KEY_PROXY_FRESH + name, {})
            self.addCleanup((state / (self.sa.KEY_PROXY_FRESH + name)).unlink)
        self.sa.key_proxy_write(self.sa.KEY_PROXY_RECORD, {})
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        allowed = self.stubs["good"].port
        policy = self.sa.key_server_policy(instance, [{"host": "localhost.localdomain", "port": allowed}])
        policy["network"]["allowedDomains"].append("127.0.0.1:" + str(allowed))
        settings = Path(tempfile.mkdtemp(dir=str(self.base))) / "policy.json"
        settings.write_text(json.dumps(policy))
        targets = {
            "read": {"LEASES": state / self.sa.KEY_PROXY_LEASES, "OWN_FRESH": state / (self.sa.KEY_PROXY_FRESH + instance),
                     "OTHER_FRESH": state / (self.sa.KEY_PROXY_FRESH + other),
                     "RECORD": state / self.sa.KEY_PROXY_RECORD, "LOG": state / "key-proxy.log",
                     "HOME": self.home / "secret.txt", "GLOBAL_CONFIG": self.settings,
                     "KEY_PROXY_CONFIG": self.config_file, "PASSWD": "/private/etc/passwd"},
            "write": {"STATE": state, "HOME": self.home, "PRIVATE_TMP": "/private/tmp"},
            "listener": listener.getsockname()[1],
            "tunnel": {"PROVIDER": "localhost.localdomain:" + str(allowed), "OTHER_PORT": "localhost.localdomain:1",
                       "OTHER_HOST": "example.com:443"}}
        self.sa.key_proxy_log_path().touch()
        result = subprocess.run(
            [self.srt, "--settings", str(settings), "--", self.sa.service_python()[0], "-I", "-c",
             "TARGETS = " + repr(json.dumps(targets, default=str)) + self.SANDBOX_PROBE],
            env={"PATH": str(Path(self.srt).parent) + ":/opt/homebrew/bin:/usr/bin:/bin", "HOME": str(self.home),
                 "LC_ALL": "C"}, cwd="/", stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
        found = dict(re.findall(r"^(\w+)=(.*)$", result.stdout, re.M))
        print("\n7.2 sandbox (srt %s): " % self.srt_version + "; ".join(k + "=" + v for k, v in found.items()),
              file=sys.stderr)
        self.assertIn("DONE", found, result.stdout + result.stderr)
        self.assertEqual((found.pop("READ_LEASES"), found.pop("READ_OWN_FRESH")), ("ALLOWED", "ALLOWED"))
        self.assertEqual((found.pop("TUNNEL_PROVIDER"), found.pop("TUNNEL_OTHER_PORT"), found.pop("TUNNEL_OTHER_HOST")),
                         ("200", "403", "403"))
        found.pop("DONE")
        self.assertEqual({k: v for k, v in found.items() if v not in ("EPERM", "EACCES")}, {})
        self.assertEqual(len(found), 12)

    def in_background(self, *arguments):
        # A command whose replacement is held up; returns (thread, outcome).
        outcome = []

        def run():
            try:
                outcome.append(self.command(*arguments))
            except (RuntimeError, SystemExit) as error:
                outcome.append(error)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, outcome

    def test_e29_reload_and_who_can_take_the_port(self):
        lines = []
        self.lease()
        lines.append("start: %.1f s" % self.timed(lambda: self.command("--detach")))
        # Continuous requests across a reload to another key.
        seen, stop = [], threading.Event()

        def ask():
            while not stop.is_set():
                asked = time.monotonic()
                seen.append((asked, self.request(), time.monotonic()))
                time.sleep(0.02)
        asking = threading.Thread(target=ask, daemon=True)
        asking.start()
        time.sleep(1)
        lines.append("reload: %.1f s" % self.timed(lambda: self.command("--reload", "sk-second")))
        reloaded = time.monotonic()
        time.sleep(1)
        stop.set()
        asking.join(30)
        failed = [status for _, status, _ in seen if status != 200]
        # Without service: at most from the last answer before the first
        # failure to the first answer after the last one.
        bad = [i for i, (_, status, _) in enumerate(seen) if status != 200]
        gap = seen[bad[-1] + 1][2] - seen[bad[0] - 1][2] if bad else 0
        lines.append("requests: %d answered 200, others %s; without service for %.1f s" % (
            len(seen) - len(failed), sorted(map(str, set(failed))), gap))
        keys = [b"sk-second" in request for request in self.stubs["good"].requests]
        self.assertEqual(keys, sorted(keys), "the old instance served after the new one")
        self.assertTrue(keys and not keys[0] and keys[-1])
        self.assertTrue(all(status == 200 for when, status, _ in seen if when > reloaded), "refused after the reload")

        # The replacement is paused once the old listener has closed.
        self.prelude = "import time; time.sleep(20)\n"
        thread, outcome = self.in_background("--reload", "sk-third")
        self.wait_for(lambda: self.record()["state"] == "starting", "the reload did not begin")
        self.assertFalse(self.sa.proxy_listening(self.port))
        for label, network in (("no grant", {}), ("allowLocalBinding", {"allowLocalBinding": True}),
                               ("allowLocalPorts", {"allowLocalPorts": [self.port]})):
            found = self.results(network, [1, 1, self.port, "-"])
            lines.append("bind the port in the gap, %s: %s" % (label, found["BIND_LISTED_UNUSED"]))
            if not network:
                self.assertEqual(found["BIND_LISTED_UNUSED"], "DENIED")
        self.assertEqual(self.record()["state"], "starting", "the gap was too short for the probes")
        # Taken in the gap: the replacement refuses to start.
        with contextlib.closing(socket.create_server(("127.0.0.1", self.port))):
            thread.join(60)
            lines.append("port taken in the gap: " + str(outcome[0]).splitlines()[-1])
            self.assertIsInstance(outcome[0], RuntimeError)
            self.assertIn("cannot listen", str(outcome[0]))
            self.assertEqual(self.record()["state"], "stopped")
            self.prelude = ""
            with self.assertRaisesRegex(RuntimeError, "not the key proxy"):
                self.command("--detach")

        # Crashes: the supervisor's, then the server's.
        self.command("--detach")
        self.assertEqual(self.request(), 200)
        record = self.record()
        os.kill(record["pid"], 9)
        lines.append("supervisor killed: port closed after %.2f s, server gone after %.2f s more" % (
            self.wait_for(lambda: not self.sa.proxy_listening(self.port), "the port stayed open"),
            self.wait_for(lambda: self.sa.process_start(record["server_pid"]) is None, "the server stayed")))
        self.command("--detach")
        record = self.record()
        os.kill(record["server_pid"], 9)
        lines.append("srt killed: record stopped after %.2f s, port closed after %.2f s more" % (
            self.wait_for(lambda: self.record()["state"] == "stopped", "still advertised"),
            self.wait_for(lambda: not self.sa.proxy_listening(self.port), "the port stayed open")))
        self.command("--detach")
        self.assertEqual(self.request(), 200, "no service after the crashes")
        self.command("--stop")
        print("\nE29 (srt %s):\n  " % self.srt_version + "\n  ".join(lines), file=sys.stderr)

    @staticmethod
    def timed(action):
        started = time.monotonic()
        action()
        return time.monotonic() - started


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ServicePolicyTest(unittest.TestCase):
    """E8: the minimal service policy. srt settings written directly (the
    service-policy builder does not exist yet), read denied from /, no
    writes, no network. A workload like the services' (python3 -I, their
    imports, one record read) finds the read grants it needs by removing
    candidates one at a time; under the result, private paths are probed."""

    # Generous to start with; the probe removes what is not needed, in this
    # order, so a broad entry goes first when narrower ones suffice.
    CANDIDATES = ["/Library/Developer/CommandLineTools", "/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/python3", "/usr/bin/env", "/usr/lib", "/usr/share",
                  "/usr/libexec", "/System/Library", "/System/Cryptexes/OS", "/System/Volumes/Preboot/Cryptexes/OS",
                  "/Library/Developer/CommandLineTools/usr/bin",
                  "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework",
                  "/Library/Developer/CommandLineTools/usr/lib", "/private/var/db/xcode_select_link",
                  "/private/var/select", "/private/etc", "/dev/null", "/dev/urandom", "/dev/random", "/dev/fd"]

    WORKLOAD = r'''
import os, sys
import array, base64, errno, hashlib, http.client, json, select, signal, socket, ssl, stat, struct, time
import urllib.parse
def log(text):
    os.write(1, (text + "\n").encode())
log("IMPORTS=ok")
with open(sys.argv[1]) as record:
    log("RECORD=" + record.read().strip())
def attempt(name, action):
    try:
        action()
        log(name + "=ALLOWED")
    except OSError as error:
        log(name + "=DENIED " + type(error).__name__ + " " + (errno.errorcode.get(error.errno) or str(error)))
def read(path):
    def action():
        if os.path.isdir(path):
            os.listdir(path)
        else:
            open(path, "rb").close()
    return action
for item in sys.argv[3:]:
    name, path = item.split("=", 1)
    attempt("READ_" + name, read(path))
def bind_unix(path):
    def action():
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(path)
        os.unlink(path)
    return action
runtime = sys.argv[2]
if runtime != "-":
    attempt("BIND_RUNTIME", bind_unix(os.path.join(runtime, "endpoint.sock")))
    attempt("WRITE_RUNTIME", lambda: open(os.path.join(runtime, "file"), "w").close())
attempt("BIND_TMP", bind_unix("/private/tmp/srt-agent-e8-%d.sock" % os.getpid()))
attempt("BIND_TCP", lambda: socket.create_server(("127.0.0.1", 0)).close())
log("DONE")
'''

    @classmethod
    def setUpClass(cls):
        SeatbeltTest.setUpClass.__func__(cls)
        cls.work = cls.base / "e8"
        cls.work.mkdir()
        cls.script = cls.work / "workload.py"
        cls.script.write_text(cls.WORKLOAD)
        records = cls.work / "records"
        records.mkdir()
        cls.record = records / "authz"
        cls.record.write_text("e8-record\n")
        (records / "other").write_text("other record\n")
        # Private places a service must not read.
        outside = Path(tempfile.mkdtemp(prefix="srt-agent-e8-", dir="/private/tmp"))
        cls.outside = outside
        # The broker's runtime folder: short, as a Unix socket path must fit
        # 104 bytes (the scratch folder's would not).
        cls.runtime = outside / "rt"
        cls.runtime.mkdir()
        (outside / "project-file").write_text("project outside home\n")
        state = cls.home / ".local/state/srt-agent/approvals"
        state.mkdir(parents=True, exist_ok=True)
        (state / "e8.json").write_text("{}\n")
        cls.private = {"HOME": cls.home / "secret.txt", "HOME_LIST": cls.home,
                       "PROJECT_OUTSIDE_HOME": outside / "project-file", "GLOBAL_CONFIG": cls.settings,
                       "STATE": state / "e8.json", "PRIVATE_TMP": Path("/private/tmp"),
                       "OTHER_RECORD": records / "other", "ROOT_LIST": Path("/")}
        developer = os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"
        cls.env = {"PATH": "/usr/bin:/bin:" + str(Path(cls.srt).parent), "LC_ALL": "C", "DEVELOPER_DIR": developer}
        # The xcrun stub, and the framework binary it runs.
        real = subprocess.run(["/usr/bin/python3", "-I", "-c", "import os, sys; print(os.path.realpath(sys.executable))"],
                              env=cls.env, capture_output=True, text=True, timeout=60).stdout.strip()
        cls.interpreters = {"stub": "/usr/bin/python3", "framework": real}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.outside, ignore_errors=True)
        SeatbeltTest.tearDownClass.__func__(cls)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")

    def run_service(self, reads, runtime=False, probes=(), interpreter="/usr/bin/python3"):
        # The workload under a hand-written service policy: reads, plus the
        # script and the one record; with runtime, the broker's addition.
        policy = {
            "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False,
                        "allowAllUnixSockets": False,
                        "allowUnixSockets": [str(self.runtime)] if runtime else [], "allowMachLookup": []},
            "filesystem": {"denyRead": ["/"], "allowRead": list(reads) + [str(self.script), str(self.record)],
                           "allowWrite": [str(self.runtime)] if runtime else [], "denyWrite": []},
            "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False, "allowAppleEvents": False,
        }
        path = self.work / "policy.json"
        path.write_text(json.dumps(policy))
        argv = [self.srt, "--settings", str(path), "--", interpreter, "-I", str(self.script), str(self.record),
                str(self.runtime) if runtime else "-"] + ["%s=%s" % item for item in probes]
        result = subprocess.run(argv, env=self.env, cwd="/", stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                timeout=120)
        found = dict(re.findall(r"^(\w+)=(.*)$", result.stdout, re.M))
        found["_ok"] = "DONE" in result.stdout.splitlines() and found.get("RECORD") == "e8-record"
        found["_stderr"] = result.stderr
        return found

    def test_e8_the_minimal_service_policy(self):
        for label, interpreter in self.interpreters.items():
            with self.subTest(interpreter=label):
                self.minimal_policy(label, interpreter)

    def minimal_policy(self, label, interpreter):
        candidates = [c for c in self.CANDIDATES if os.path.lexists(c)]
        full = self.run_service(candidates, interpreter=interpreter)
        self.assertTrue(full["_ok"], "the workload does not run even with every candidate\n" + full["_stderr"])
        minimal = list(candidates)
        for candidate in candidates:
            trial = [c for c in minimal if c != candidate]
            if self.run_service(trial, interpreter=interpreter)["_ok"]:
                minimal = trial
        probes = [(name, str(path)) for name, path in self.private.items()]
        result = self.run_service(minimal, probes=probes, interpreter=interpreter)
        broker = self.run_service(minimal, runtime=True, probes=probes, interpreter=interpreter)
        lines = ["E8 %s %s (srt %s): minimal read grants (beyond the script and one record): %s"
                 % (label, interpreter, self.srt_version, minimal or "none"),
                 "removed: " + ", ".join(c for c in candidates if c not in minimal),
                 "service:  " + "; ".join("%s=%s" % (k, v) for k, v in result.items() if not k.startswith("_")),
                 "broker:   " + "; ".join("%s=%s" % (k, v) for k, v in broker.items()
                                          if k.startswith(("BIND", "WRITE")))]
        print("\n" + "\n".join(lines), file=sys.stderr)
        self.assertTrue(result["_ok"], "the minimal policy does not run the workload\n" + result["_stderr"])
        for name in self.private:
            if name == "ROOT_LIST":
                continue  # recorded: top-level names, possibly listable as an ancestor of the grants
            self.assertTrue(result.get("READ_" + name, "").startswith("DENIED"), name + " was readable: "
                            + result.get("READ_" + name, "not probed"))
        for name in ("BIND_TMP", "BIND_TCP"):
            self.assertTrue(result[name].startswith("DENIED"), name)
            self.assertTrue(broker[name].startswith("DENIED"), "broker " + name)
        self.assertEqual(broker["BIND_RUNTIME"], "ALLOWED", "the broker cannot bind in its runtime folder")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ServiceSecretTest(unittest.TestCase):
    """E9: what another sandbox can see of a service's secrets and of an
    agent's, and whether the supervisor's resource limits reach the server
    through srt. Visibility is recorded; the pipe secret staying invisible,
    the log staying unreadable and the limits being inherited are asserted."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    LOG_CAP = 4 << 20

    SERVER = r'''
import os, resource, sys, time
secret = sys.stdin.buffer.read()  # the configuration pipe, held in memory only
core, fsize = resource.getrlimit(resource.RLIMIT_CORE), resource.getrlimit(resource.RLIMIT_FSIZE)
os.write(2, b"server log line\n")
os.write(1, ("CORE=%d,%d FSIZE=%d,%d PIPE_BYTES=%d\nREADY\n" % (core + fsize + (len(secret),))).encode())
time.sleep(120)
'''

    # What ps reads, without ps (setuid, so not runnable in a sandbox):
    # every pid libproc lists, then each one's argv and environment through
    # sysctl KERN_PROCARGS2.
    OBSERVER = r'''
import ctypes, os, struct, sys
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
def log(text):
    os.write(1, (text + "\n").encode())
with open(sys.argv[1]) as listed:  # a file, so no command line carries the values
    marks = [line.rstrip("\n").split("=", 1) for line in listed if "=" in line]
count = libc.proc_listallpids(None, 0)
pids = (ctypes.c_int * (max(count, 0) + 256))()
count = libc.proc_listallpids(pids, ctypes.sizeof(pids))
log("PIDS=%d errno %d" % (count, ctypes.get_errno()))
argmax, size = ctypes.c_int(0), ctypes.c_size_t(4)
libc.sysctl((ctypes.c_int * 2)(1, 8), 2, ctypes.byref(argmax), ctypes.byref(size), None, 0)  # KERN_ARGMAX
readable, refused, found = 0, 0, {name: [] for name, _ in marks}
for pid in pids[:max(count, 0)]:
    buffer, length = ctypes.create_string_buffer(max(argmax.value, 1 << 16)), ctypes.c_size_t(max(argmax.value, 1 << 16))
    if libc.sysctl((ctypes.c_int * 3)(1, 49, pid), 3, buffer, ctypes.byref(length), None, 0) != 0:  # KERN_PROCARGS2
        refused += 1
        continue
    readable += 1
    data = buffer.raw[:length.value]
    for name, value in marks:
        if value.encode() in data:
            found[name].append(pid)
log("PROCARGS readable %d refused %d (own pid %d)" % (readable, refused, os.getpid()))
for name, where in found.items():
    log("SEEN_%s=%s" % (name, ",".join(map(str, where)) or "no"))
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})

    def wait_for(self, process, marker, timeout=60):
        output, deadline = "", time.monotonic() + timeout
        while marker not in output and time.monotonic() < deadline:
            ready, _, _ = select.select([process.stdout], [], [], 1)
            if ready:
                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    break
                output += chunk.decode(errors="replace")
        self.assertIn(marker, output, "no " + marker)
        return output

    def stop(self, process):
        # srt and its sandboxed child: the whole group (killing srt alone
        # leaves the child holding the pipes).
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, 9)
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream:
                stream.close()

    def test_e9_service_and_agent_secrets_and_limits(self):
        import resource
        marks = {name: "srt-agent-e9-" + name + "-" + os.urandom(8).hex()
                 for name in ("service-env", "service-pipe", "agent-token")}
        # The service, as a supervisor would start it: E8's minimal policy,
        # limits set before exec, its log on a host-only file.
        work = Path(tempfile.mkdtemp(prefix="srt-agent-e9-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, work, True)
        script = work / "server.py"
        script.write_text(self.SERVER)
        real = subprocess.run(["/usr/bin/python3", "-I", "-c", "import os, sys; print(os.path.realpath(sys.executable))"],
                              capture_output=True, text=True, timeout=60).stdout.strip()
        framework = real.split("/Versions/")[0]
        policy = work / "policy.json"
        policy.write_text(json.dumps({
            "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False,
                        "allowAllUnixSockets": False, "allowUnixSockets": [], "allowMachLookup": []},
            "filesystem": {"denyRead": ["/"], "allowRead": [framework, "/dev/urandom", str(script)],
                           "allowWrite": [], "denyWrite": []},
            "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False, "allowAppleEvents": False}))
        log_dir = self.home / ".local/state/srt-agent/logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "e9-service.log"
        log = open(log_path, "wb")
        self.addCleanup(log.close)

        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.LOG_CAP, self.LOG_CAP))

        env = {"PATH": "/usr/bin:/bin:" + str(Path(self.srt).parent), "LC_ALL": "C",
               "DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools",
               "E9_SERVICE_SECRET": marks["service-env"]}
        service = subprocess.Popen([self.srt, "--settings", str(policy), "--", real, "-I", str(script)], env=env,
                                   cwd="/", stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                   preexec_fn=limits, start_new_session=True)
        self.addCleanup(self.stop, service)
        service.stdin.write(marks["service-pipe"].encode())
        service.stdin.close()
        service_output = self.wait_for(service, "READY")
        # Agent B: an ordinary launch holding a token in its environment.
        captured = self.captured_launch('echo "PROXY=${HTTP_PROXY:-$http_proxy}"; echo B_READY; sleep 120')
        captured["env"]["E9_AGENT_TOKEN"] = marks["agent-token"]
        agent = subprocess.Popen(captured["argv"], env=captured["env"], cwd=str(self.project),
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 start_new_session=True)
        self.addCleanup(self.stop, agent)
        agent_output = self.wait_for(agent, "B_READY")
        proxy = urllib.parse.urlsplit(re.search(r"^PROXY=(\S*)$", agent_output, re.M).group(1))
        marks["agent-proxy-password"] = urllib.parse.unquote(proxy.password or "") or "(none)"
        # Observer C: another ordinary launch. It reads the markers from a
        # file, so none is in any process's arguments.
        observer = self.project / "e9_observer.py"
        observer.write_text(self.OBSERVER)
        listed = self.project / "e9_markers"
        listed.write_text("".join(name + "=" + mark + "\n" for name, mark in marks.items()))
        observe = ("/bin/ps -A >/dev/null 2>&1; echo PS_RC=$?; "
                   "/usr/bin/python3 -I '" + str(observer) + "' '" + str(listed) + "'; "
                   "cat '" + str(log_path) + "' >/dev/null 2>&1 && echo LOG=READ || echo LOG=DENIED; "
                   "cat '" + str(script) + "' >/dev/null 2>&1 && echo SCRIPT=READ || echo SCRIPT=DENIED")
        captured = self.captured_launch(observe)
        seen = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120).stdout
        own = set()
        visible = {}
        for name in marks:
            where = re.search(r"^SEEN_" + re.escape(name) + r"=(\S+)$", seen, re.M)
            pids = [p for p in (where.group(1).split(",") if where and where.group(1) != "no" else []) if p not in own]
            visible[name] = ("visible in pids " + ",".join(pids)) if pids else "not visible"
        lines = ["E9 (srt %s):" % self.srt_version,
                 "server: " + service_output.split("READY")[0].strip(),
                 "observer: /bin/ps rc %s; %s; %s" % (
                     re.search(r"PS_RC=(\d+)", seen).group(1) if "PS_RC=" in seen else "?",
                     (re.search(r"^PIDS=.*$", seen, re.M) or re.search("$", "")).group(0),
                     (re.search(r"^PROCARGS.*$", seen, re.M) or re.search("$", "")).group(0)),
                 "markers: " + "; ".join("%s %s" % item for item in visible.items()),
                 "observer reads the service log: %s; its script: %s" % (
                     re.search(r"LOG=(\w+)", seen).group(1), re.search(r"SCRIPT=(\w+)", seen).group(1))]
        print("\n" + "\n".join(lines), file=sys.stderr)
        found = re.search(r"CORE=(-?\d+),(-?\d+) FSIZE=(-?\d+),(-?\d+) PIPE_BYTES=(\d+)", service_output)
        self.assertIsNotNone(found, service_output)
        self.assertEqual(found.group(1, 2), ("0", "0"), "RLIMIT_CORE did not reach the server")
        self.assertEqual(found.group(3, 4), (str(self.LOG_CAP),) * 2, "RLIMIT_FSIZE did not reach the server")
        self.assertEqual(int(found.group(5)), len(marks["service-pipe"]))
        self.assertEqual(visible["service-pipe"], "not visible")
        self.assertIn("LOG=DENIED", seen)
        log.flush()
        self.assertIn(b"server log line", log_path.read_bytes(), "the server's log descriptor did not work")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ProcessInfoRuleTest(unittest.TestCase):
    """E9 follow-up: which Seatbelt rule, added to srt's own profile, stops a
    sandbox reading other processes' arguments and environment (sysctl
    KERN_PROCARGS2). srt's library generates the profile for the probe
    agent's real policy; the observer runs under sandbox-exec with it, and
    with one rule appended per variant (the last matching rule wins).
    Recorded; asserts only that the unchanged profile reproduces E9."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    VARIANTS = [
        ("srt profile unchanged", ""),
        ("deny sysctl kern.procargs2", '(deny sysctl-read (sysctl-name "kern.procargs2"))'),
        ("deny sysctl prefix kern.procargs", '(deny sysctl-read (sysctl-name-prefix "kern.procargs"))'),
        ("deny every sysctl-read", "(deny sysctl-read)"),
        ("deny process-info* for others", "(deny process-info* (target others))"),
        ("deny process-info*", "(deny process-info*)"),
    ]

    WRAP = r'''
import { SandboxManager } from "DIST/index.js";
import { loadConfig } from "DIST/utils/config-loader.js";
const loaded = loadConfig(process.argv[2]);
if (loaded.kind !== "ok") { console.error("settings: " + loaded.kind); process.exit(2); }
await SandboxManager.initialize(loaded.config);
process.stdout.write(await SandboxManager.wrapWithSandbox("/usr/bin/true"));
process.exit(0);
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})

    def srt_profile(self):
        # srt's own Seatbelt profile for the probe agent's policy file.
        policy = self.captured_launch("true")["argv"][2]  # srt --settings <policy> -- ...
        dist = Path(os.path.realpath(self.srt)).parent  # .../sandbox-runtime/dist/cli.js
        script = self.project / "e9_wrap.mjs"
        script.write_text(self.WRAP.replace("DIST", str(dist)))
        node = shutil.which("node", path=str(Path(self.srt).parent) + ":/opt/homebrew/bin:/usr/local/bin")
        self.assertIsNotNone(node, "node not found next to srt")
        result = subprocess.run([node, str(script), policy], capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        words = shlex.split(result.stdout)
        self.assertIn("-p", words, "no sandbox-exec profile in the wrapped command:\n" + result.stdout[:400])
        return words[words.index("-p") + 1]

    def test_e9_which_rule_stops_reading_other_processes(self):
        profile = self.srt_profile()
        # Two holders: one in the observer's process group (both children
        # of this process), one in a session of its own, as another launch
        # would be.
        holders, marks = {}, {}
        for name, own_session in (("group", False), ("session", True)):
            marks[name] = "srt-agent-e9-holder-" + name + "-" + os.urandom(8).hex()
            holders[name] = subprocess.Popen(["/usr/bin/python3", "-I", "-c", "import time; time.sleep(120)"],
                                             env={"DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR")
                                                  or "/Library/Developer/CommandLineTools", "E9_HOLDER": marks[name]},
                                             start_new_session=own_session)
            self.addCleanup(holders[name].wait)
            self.addCleanup(holders[name].kill)
        observer = self.project / "e9_observer.py"
        observer.write_text(ServiceSecretTest.OBSERVER)
        listed = self.project / "e9_markers"
        listed.write_text("".join(name + "=" + mark + "\n" for name, mark in marks.items()))
        env = self.captured_launch("true")["env"]
        time.sleep(1)  # let the holder exec
        rows = {}
        for label, rule in self.VARIANTS:
            result = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile + "\n" + rule + "\n", "/usr/bin/python3",
                                     "-I", str(observer), str(listed)], env=env, cwd=str(self.project),
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
            pids = re.search(r"^PIDS=(-?\d+)", result.stdout, re.M)
            counts = re.search(r"PROCARGS readable (\d+) refused (\d+)", result.stdout)
            seen = {name: re.search(r"^SEEN_" + name + r"=(\S+)$", result.stdout, re.M) for name in holders}
            if not counts:
                tail = (result.stderr.strip().splitlines() or ["no output"])[-1][:100]
                rows[label] = "did not run (exit %d): %s" % (result.returncode, tail)
            else:
                rows[label] = "pids listed %s; readable %s, refused %s; holder in group %s, in own session %s" % (
                    pids.group(1), counts.group(1), counts.group(2), *(
                        "READ" if seen[name] and str(holders[name].pid) in seen[name].group(1).split(",")
                        else "not read" for name in ("group", "session")))
        rules = [line.strip() for line in profile.splitlines() if "process-info" in line or "process*" in line]
        print("\nE9 rules (srt %s, profile %d bytes):\nprofile lines naming process-info: %s\n"
              % (self.srt_version, len(profile), rules or "none")
              + "\n".join("%-34s %s" % item for item in rows.items()), file=sys.stderr)
        self.assertIn("in own session READ", rows["srt profile unchanged"],
                      "the unchanged profile does not reproduce E9")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class SupervisorDeathTest(unittest.TestCase):
    """E12, the part srt and macOS decide: when the supervisor dies (TERM,
    HUP or KILL, its server idle or busy), the server sees EOF on its
    lifetime socket and stops, srt with it, and nothing is left running.
    Also recorded: TERM to srt itself, and a kill of the supervisor's
    process group. The server's freshness rules are 7.2's contract tests."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)

    # A stand-in supervisor, on the host: starts the server through srt with
    # a socketpair on its stdin and keeps the other end, then waits.
    SUPERVISOR = r'''
import json, os, socket, subprocess, sys, time
srt, policy, interpreter, server, log, mode = sys.argv[1:7]
mine, theirs = socket.socketpair()
with open(log, "ab") as out:
    process = subprocess.Popen([srt, "--settings", policy, "--", interpreter, "-I", server, mode],
                               stdin=theirs.fileno(), stdout=subprocess.PIPE, stderr=out,
                               env=json.loads(os.environ["E12_ENV"]))
theirs.close()
ready = process.stdout.read(1)
print("READY %r %d" % (ready, process.pid), flush=True)
while True:
    time.sleep(1)
'''

    SERVER = r'''
import os, select, socket, sys, time
os.write(2, b"PID=%d\n" % os.getpid())
life = socket.socket(fileno=0)
os.write(1, b"R")
os.close(1)
busy, start = sys.argv[1] == "busy", time.monotonic()
while True:
    ready, _, _ = select.select([life], [], [], 0.001 if busy else None)
    if ready and life.recv(1) == b"":
        os.write(2, b"LIFE_EOF after %.2f s\n" % (time.monotonic() - start))
        sys.exit(0)
    if busy:
        sum(range(2000))  # stands in for serving a request
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.work = Path(tempfile.mkdtemp(prefix="srt-agent-e12-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, self.work, True)
        (self.work / "server.py").write_text(self.SERVER)
        (self.work / "supervisor.py").write_text(self.SUPERVISOR)
        env = {"PATH": "/usr/bin:/bin:" + str(Path(self.srt).parent), "LC_ALL": "C",
               "DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"}
        self.interpreter = subprocess.run(["/usr/bin/python3", "-I", "-c",
                                           "import os, sys; print(os.path.realpath(sys.executable))"],
                                          env=env, capture_output=True, text=True, timeout=60).stdout.strip()
        (self.work / "policy.json").write_text(json.dumps({
            "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False,
                        "allowAllUnixSockets": False, "allowUnixSockets": [], "allowMachLookup": []},
            "filesystem": {"denyRead": ["/"], "allowRead": [self.interpreter.split("/Versions/")[0], "/dev/urandom",
                                                            str(self.work / "server.py")],
                           "allowWrite": [], "denyWrite": []},
            "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False, "allowAppleEvents": False}))
        self.env = {**env, "E12_ENV": json.dumps(env)}

    @staticmethod
    def alive(pid):
        # Running, not a zombie: a dead child its parent has not reaped yet
        # still answers kill(pid, 0) (the stand-in supervisor never waits on
        # srt, and this test reaps the supervisor only at the end of a case).
        state = subprocess.run(["/bin/ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
        return bool(state.strip()) and not state.strip().startswith("Z")

    def start(self, mode):
        log = self.work / ("server-%s-%d.log" % (mode, time.monotonic_ns()))
        supervisor = subprocess.Popen(
            ["/usr/bin/python3", "-I", str(self.work / "supervisor.py"), self.srt, str(self.work / "policy.json"),
             self.interpreter, str(self.work / "server.py"), str(log), mode],
            env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)
        ready, _, _ = select.select([supervisor.stdout], [], [], 60)
        if not ready:
            os.killpg(supervisor.pid, 9)
            supervisor.wait()
            self.fail("no READY from the stand-in supervisor within 60 s; log: " + log.read_text()[-2000:]
                      if log.exists() else "no READY from the stand-in supervisor within 60 s")
        line = supervisor.stdout.readline().decode()
        found = re.match(r"READY b'R' (\d+)", line)
        self.assertIsNotNone(found, "the server did not start: %r %s" % (line, supervisor.stderr.read(2000) if
                                                                        supervisor.poll() is not None else ""))
        deadline = time.monotonic() + 10
        while "PID=" not in log.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        server = int(re.search(r"PID=(\d+)", log.read_text()).group(1))
        self.addCleanup(self.reap, supervisor, int(found.group(1)), server)
        return supervisor, int(found.group(1)), server, log

    def reap(self, supervisor, srt, server):
        for pid in (supervisor.pid, srt, server):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, 9)
        supervisor.wait()
        supervisor.stdout.close()
        supervisor.stderr.close()

    def outcome(self, pids, log, limit=15):
        # Seconds until each of pids is gone (None: still running at limit).
        start, gone = time.monotonic(), {}
        while time.monotonic() - start < limit and len(gone) < len(pids):
            for name, pid in pids.items():
                if name not in gone and not self.alive(pid):
                    gone[name] = time.monotonic() - start
            time.sleep(0.05)
        text = log.read_text()
        return {name: ("gone after %.1f s" % gone[name]) if name in gone else "STILL RUNNING"
                for name in pids}, "LIFE_EOF" in text

    def test_e12_supervisor_death_and_signals(self):
        rows, failures = [], []
        cases = [(mode, target, signal) for mode in ("idle", "busy")
                 for target, signal in (("supervisor", 15), ("supervisor", 1), ("supervisor", 9),
                                        ("srt", 15), ("supervisor group", 9))]
        for mode, target, number in cases:
            supervisor, srt, server, log = self.start(mode)
            if target == "supervisor":
                os.kill(supervisor.pid, number)
            elif target == "srt":
                os.kill(srt, number)
            else:
                os.killpg(supervisor.pid, number)
            gone, eof = self.outcome({"supervisor": supervisor.pid, "srt": srt, "server": server}, log)
            # Whatever survived (the supervisor itself when only srt was
            # signalled): end it before the next case.
            for pid in (supervisor.pid, srt, server):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, 9)
            supervisor.wait(timeout=30)
            label = "%-5s %-16s SIG%-4s" % (mode, target, {1: "HUP", 9: "KILL", 15: "TERM"}[number])
            rows.append(label + " supervisor %-18s server %-18s srt %-18s lifetime EOF seen: %s"
                        % (gone["supervisor"], gone["server"], gone["srt"], eof))
            print("\nE12 " + rows[-1], file=sys.stderr, flush=True)
            if target == "supervisor" and (gone["server"] == "STILL RUNNING" or gone["srt"] == "STILL RUNNING"
                                           or not eof):
                failures.append(label)
        print("\nE12 (srt %s):\n" % self.srt_version + "\n".join(rows), file=sys.stderr)
        self.assertEqual(failures, [], "after the supervisor died, the server or srt kept running, or the server "
                                       "never saw lifetime EOF")


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class GroupEscapeTest(unittest.TestCase):
    """E21, the part srt and macOS decide: a server that ignores SIGTERM and
    its lifetime EOF, and servers that try to leave the supervisor's
    process group (setpgid, setsid, a forked child calling setsid). Each
    gets a TERM to the supervisor's group, then a KILL one second later.
    Recorded: whether srt's policy allows each call, what survives, and
    whether an escaped process is still sandboxed. Asserted: the stubborn
    server in the group is killed. The supervisor's deadlines are 7.2's."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    SUPERVISOR = SupervisorDeathTest.SUPERVISOR
    setUp = SupervisorDeathTest.setUp
    alive = staticmethod(SupervisorDeathTest.alive)
    start = SupervisorDeathTest.start
    reap = SupervisorDeathTest.reap

    SERVER = r'''
import os, signal, sys, time
os.write(2, b"PID=%d\n" % os.getpid())
def record(text):
    os.write(2, (text + "\n").encode())
for number in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(number, signal.SIG_IGN)
mode = sys.argv[1]
secret = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret")
record("BEFORE pgid=%d sid=%d" % (os.getpgid(0), os.getsid(0)))
def attempt(name, call):
    try:
        call()
        record(name + "=ok")
    except OSError as error:
        record(name + "=" + type(error).__name__)
if mode == "setpgid":
    attempt("SETPGID", lambda: os.setpgid(0, 0))
elif mode == "setsid":
    attempt("SETSID", os.setsid)
elif mode == "fork-setsid":
    child = os.fork()
    if child == 0:
        attempt("CHILD_SETSID", os.setsid)
        record("CHILD=%d pgid=%d sid=%d" % (os.getpid(), os.getpgid(0), os.getsid(0)))
        try:
            open(secret).read()
            record("CHILD_READ_SECRET=READ")
        except OSError:
            record("CHILD_READ_SECRET=DENIED")
        time.sleep(120)
        os._exit(0)
    record("FORKED=%d" % child)
    time.sleep(0.3)
record("AFTER pgid=%d sid=%d" % (os.getpgid(0), os.getsid(0)))
os.write(1, b"R")
os.close(1)
while True:  # ignores its lifetime EOF
    time.sleep(1)
'''

    def test_e21_stubborn_servers_and_group_escape(self):
        (self.work / "secret").write_text("not for the sandbox\n")
        rows, failures = [], []
        for mode in ("ignore", "setpgid", "setsid", "fork-setsid"):
            supervisor, srt, server, log = self.start(mode)
            time.sleep(0.5)
            text = log.read_text()
            child = re.search(r"^CHILD=(\d+)", text, re.M)
            pids = {"supervisor": supervisor.pid, "srt": srt, "server": server}
            if child:
                pids["child"] = int(child.group(1))
            self.addCleanup(lambda pids=dict(pids): [os.kill(p, 9) for p in pids.values() if self.alive(p)])
            with contextlib.suppress(ProcessLookupError):
                os.killpg(supervisor.pid, 15)
            time.sleep(1)
            after_term = {name: self.alive(pid) for name, pid in pids.items()}
            with contextlib.suppress(ProcessLookupError):
                os.killpg(supervisor.pid, 9)
            time.sleep(2)
            survivors = [name for name, pid in pids.items() if self.alive(pid)]
            for name in survivors:  # clean up before the next case
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pids[name], 9)
            supervisor.wait(timeout=30)
            calls = " ".join(re.findall(r"^((?:SETPGID|SETSID|CHILD_SETSID|CHILD_READ_SECRET)=\w+)", text, re.M))
            groups = " ".join(re.findall(r"^((?:BEFORE|AFTER) pgid=\d+ sid=\d+)", text, re.M))
            rows.append("%-11s %s | %s | after TERM alive: %s | after KILL survivors: %s" % (
                mode, calls or "-", groups, ",".join(n for n, a in after_term.items() if a) or "none",
                ",".join(survivors) or "none"))
            print("\nE21 " + rows[-1], file=sys.stderr, flush=True)
            if mode == "ignore" and "server" in survivors:
                failures.append("a server that ignores TERM and EOF survived the group KILL")
        print("\nE21 (srt %s, supervisor group = its pid):\n" % self.srt_version + "\n".join(rows), file=sys.stderr)
        self.assertEqual(failures, [])


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class LogBoundTest(unittest.TestCase):
    """E31: a server writing straight to its inherited log descriptor, under
    RLIMIT_FSIZE set before srt starts, while it has a request to answer
    (a connected socket passed over stdin, the E4c route). With SIGXFSZ at
    its default action, ignored, and as Python starts: what stops the logging, whether the
    request is still answered, the log's final size, and how srt (whose own
    stderr is the same log, under the same limit) ends. Asserted: ignoring
    SIGXFSZ, the write fails with EFBIG and the request is answered."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)

    CAP = 256 * 1024

    SERVER = r'''
import array, errno, os, signal, socket, sys
mode, cap, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# Python itself starts with SIGXFSZ ignored; "default" restores the
# system's default action (terminate), "ignored" sets it explicitly.
if mode == "ignored":
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
elif mode == "default":
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
life = socket.socket(fileno=0)
message, ancillary, flags, _ = life.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
fds = array.array("i")
fds.frombytes(ancillary[0][2][:fds.itemsize])
received = socket.socket(fileno=fds[0])
os.write(1, b"R")
try:
    # The services' route is a pre-bound listener (E4c); "connected" is a
    # connected socket handed over directly, recorded for comparison.
    request = received.accept()[0] if kind == "listener" else received
    asked = request.recv(4)
    seen = repr(asked)
except OSError as failure:
    asked, seen = b"", "%s %s" % (type(failure).__name__, errno.errorcode.get(failure.errno, failure.errno))
os.write(1, ("\nASKED=%s\n" % seen).encode())  # for the probe only: what the request read returned
written, error, line = 0, "none", b"log line " + b"x" * 4086 + b"\n"
while written < 4 * cap:
    try:
        written += os.write(2, line)
    except OSError as failure:
        error = errno.errorcode.get(failure.errno, str(failure.errno))
        break
request.sendall(b"ANSWER to %s after %d bytes logged, log error %s" % (asked, written, error.encode()))
request.close()
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.work = Path(tempfile.mkdtemp(prefix="srt-agent-e31-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, self.work, True)
        (self.work / "server.py").write_text(self.SERVER)
        self.env = {"PATH": "/usr/bin:/bin:" + str(Path(self.srt).parent), "LC_ALL": "C",
                    "DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"}
        self.interpreter = subprocess.run(["/usr/bin/python3", "-I", "-c",
                                           "import os, sys; print(os.path.realpath(sys.executable))"],
                                          env=self.env, capture_output=True, text=True, timeout=60).stdout.strip()
        (self.work / "policy.json").write_text(json.dumps({
            "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False,
                        "allowAllUnixSockets": False, "allowUnixSockets": [], "allowMachLookup": []},
            "filesystem": {"denyRead": ["/"], "allowRead": [self.interpreter.split("/Versions/")[0], "/dev/urandom",
                                                            str(self.work / "server.py")],
                           "allowWrite": [], "denyWrite": []},
            "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False, "allowAppleEvents": False}))

    def run_server(self, mode, kind="listener"):
        import resource
        log_path = self.work / ("server-%s.log" % mode)
        log = open(log_path, "wb")
        self.addCleanup(log.close)

        def limits():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.CAP, self.CAP))

        supervisor, server_end = socket.socketpair()
        if kind == "listener":
            request = socket.create_server(("127.0.0.1", 0))
            client = socket.socket()
        else:
            client, request = socket.socketpair()
        self.addCleanup(supervisor.close)
        self.addCleanup(client.close)
        process = subprocess.Popen([self.srt, "--settings", str(self.work / "policy.json"), "--", self.interpreter,
                                    "-I", str(self.work / "server.py"), mode, str(self.CAP), kind],
                                   env=self.env, cwd="/", stdin=server_end.fileno(), stdout=subprocess.PIPE,
                                   stderr=log, preexec_fn=limits, start_new_session=True)
        server_end.close()
        address = request.getsockname() if kind == "listener" else None
        supervisor.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [request.fileno()]))])
        # Kept, as the supervisor keeps its listener: a handed socket whose
        # sender closes it at once arrives unusable under srt (E4c matrix).
        self.addCleanup(request.close)
        ready, _, _ = select.select([process.stdout], [], [], 60)
        readiness = os.read(process.stdout.fileno(), 1) if ready else b""
        client.settimeout(60)
        if address:
            with contextlib.suppress(OSError):
                client.connect(address)
        answer = b""
        sent = "ok"
        try:
            client.sendall(b"ping")
        except OSError as error:
            sent = type(error).__name__
        with contextlib.suppress(OSError):  # the answer may be waiting even if the send failed
            while True:
                chunk = client.recv(4096)
                if not chunk:
                    break
                answer += chunk
        if sent != "ok":
            answer = ("(ping not sent: %s) " % sent).encode() + answer
        supervisor.close()  # lifetime EOF
        try:
            code = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            code = "still running after the lifetime EOF"
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, 9)
        process.wait()
        rest = b""
        with contextlib.suppress(OSError):
            rest = process.stdout.read()
        asked = re.search(rb"ASKED=(.*)", rest)
        answer += (b" [server's read: " + asked.group(1) + b"]") if asked else b" [server reported no read]"
        process.stdout.close()
        log.close()
        head = log_path.read_bytes()[:600].decode(errors="replace")
        head = "" if head.startswith("log line") else head.strip().replace("\n", " | ")
        return readiness, answer.decode(errors="replace"), code, log_path.stat().st_size, head

    def test_e31_the_log_bound(self):
        import signal as signals
        rows, results = [], {}
        for mode, kind in (("python", "listener"), ("default", "listener"), ("ignored", "listener")):
            readiness, answer, code, size, head = self.run_server(mode, kind)
            results[mode if kind == "listener" else kind] = (answer, code, size)
            ended = code if isinstance(code, str) else ("killed by " + signals.Signals(-code).name) if code < 0 \
                else "exit %d" % code
            rows.append(("SIGXFSZ %-8s %-9s " % (mode, kind)) + "readiness %r; answer %r; srt %s; log %d bytes (cap %d)%s"
                        % (readiness, answer or "none", ended, size, self.CAP,
                           "; log starts: " + head if head else ""))
        print("\nE31 (srt %s):\n" % self.srt_version + "\n".join(rows), file=sys.stderr)
        answer, code, size = results["ignored"]
        self.assertIn("log error EFBIG", answer, "ignoring SIGXFSZ, the write at the cap did not fail with EFBIG")
        self.assertTrue(answer.startswith("ANSWER to ping"), "the request was not answered once logging stopped")
        self.assertLessEqual(size, self.CAP)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class ReceivedSocketPolicyTest(unittest.TestCase):
    """E4c under the service policy. E4c passed under the agent policy; under
    E8's minimal service policy (E31) an accept on a received listener
    failed with ECONNABORTED and a received connected socket read as EOF.
    The same server runs under each policy; each case hands it one socket
    over stdin and records what the inbound operation returns. Recorded."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    SERVER = r'''
import array, errno, os, socket, sys
def log(text):
    os.write(1, (text + "\n").encode())
def failure(error):
    return "%s %s" % (type(error).__name__, errno.errorcode.get(error.errno, error.errno))
kind = sys.argv[1]
channel = socket.socket(fileno=0)
if kind == "stdin":
    try:
        log("RESULT=%r" % channel.recv(4))
    except OSError as error:
        log("RESULT=" + failure(error))
    sys.exit(0)
message, ancillary, flags, _ = channel.recvmsg(1, socket.CMSG_SPACE(array.array("i").itemsize))
fds = array.array("i")
fds.frombytes(ancillary[0][2][:fds.itemsize])
received = socket.socket(fileno=fds[0])
log("READY")
try:
    connection = received.accept()[0] if kind.endswith("listener") else received
    data = connection.recv(4)
    connection.sendall(b"pong")
    log("RESULT=%r" % data)
except OSError as error:
    log("RESULT=" + failure(error))
'''

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        self.write_project({})
        self.work = Path(tempfile.mkdtemp(prefix="srt-agent-e4c-", dir="/private/tmp"))
        self.addCleanup(shutil.rmtree, self.work, True)
        # In the project: the agent policy reads it, the service ones name it.
        self.script = self.project / "e4c_server.py"
        self.script.write_text(self.SERVER)
        self.env = {"PATH": "/usr/bin:/bin:" + str(Path(self.srt).parent), "LC_ALL": "C",
                    "DEVELOPER_DIR": os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"}
        self.interpreter = subprocess.run(["/usr/bin/python3", "-I", "-c",
                                           "import os, sys; print(os.path.realpath(sys.executable))"],
                                          env=self.env, capture_output=True, text=True, timeout=60).stdout.strip()

    def policies(self):
        # name -> policy file. The agent policy is E4c's (srt-agent's own).
        minimal = {
            "network": {"allowedDomains": [], "deniedDomains": [], "allowLocalBinding": False,
                        "allowAllUnixSockets": False, "allowUnixSockets": [], "allowMachLookup": []},
            "filesystem": {"denyRead": ["/"], "allowRead": [self.interpreter.split("/Versions/")[0], "/dev/urandom",
                                                            str(self.script)],
                           "allowWrite": [], "denyWrite": []},
            "enableWeakerNestedSandbox": False, "enableWeakerNetworkIsolation": False, "allowAppleEvents": False}
        variants = {"service (E8 minimal)": minimal,
                    "service + allowedDomains": copy.deepcopy(minimal),
                    "service + allowLocalBinding": copy.deepcopy(minimal)}
        variants["service + allowedDomains"]["network"]["allowedDomains"] = ["example.com"]
        variants["service + allowLocalBinding"]["network"]["allowLocalBinding"] = True
        files = {"agent (E4c)": self.captured_launch("true")["argv"][2]}
        for name, policy in variants.items():
            path = self.work / (re.sub(r"\W+", "-", name) + ".json")
            path.write_text(json.dumps(policy))
            files[name] = str(path)
        return files

    def attempt(self, policy, kind, keep=False):
        # keep: the test holds its own copy of the handed socket until the
        # server answers (as E4c did), instead of closing it once sent.
        supervisor, server_end = socket.socketpair()
        self.addCleanup(supervisor.close)
        handed, client, address, client_error = None, None, None, None
        if kind == "tcp listener":
            handed = socket.create_server(("127.0.0.1", 0))
            address, client = handed.getsockname(), socket.socket()
        elif kind == "unix listener":
            handed = socket.socket(socket.AF_UNIX)
            address = str(self.work / ("l%d.sock" % (time.monotonic_ns() % 100000)))
            handed.bind(address)
            handed.listen()
            client = socket.socket(socket.AF_UNIX)
        elif kind == "connected":
            client, handed = socket.socketpair()
        process = subprocess.Popen([self.srt, "--settings", policy, "--", self.interpreter, "-I", str(self.script),
                                    "stdin" if kind == "stdin" else kind.replace(" ", "-")],
                                   env=self.env, cwd="/", stdin=server_end.fileno(), stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        server_end.close()
        try:
            if kind == "stdin":
                supervisor.sendall(b"ping")
            else:
                supervisor.sendmsg([b"L"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                             array.array("i", [handed.fileno()]))])
                if not keep:
                    handed.close()
                select.select([process.stdout], [], [], 60)
                client.settimeout(30)
                try:
                    if address:
                        client.connect(address)
                    client.sendall(b"ping")
                except OSError as error:
                    client_error = type(error).__name__
            stdout, stderr = process.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, 9)
            stdout, stderr = process.communicate()
        finally:
            if client:
                client.close()
            if handed:
                handed.close()
        found = re.search(rb"^RESULT=(.*)$", stdout, re.M)
        result = found.group(1).decode() if found else "no result (exit %s, stdout %r): %s" % (
            process.returncode, stdout.decode(errors="replace").strip()[:60],
            " / ".join(line for line in stderr.decode(errors="replace").strip().splitlines()
                       if "xcrun_db" not in line and "/private/var/select" not in line)[-200:])
        return result + (" [client: %s]" % client_error if client_error else "")

    def test_e4c_received_sockets_under_each_policy(self):
        kinds = [("stdin", False)] + [(kind, keep) for kind in ("tcp listener", "unix listener", "connected")
                                      for keep in (False, True)]
        rows = []
        for name, policy in self.policies().items():
            results = {("%s %s" % (kind, "kept" if keep else "closed") if kind != "stdin" else kind):
                       self.attempt(policy, kind, keep) for kind, keep in kinds}
            rows.append("%-28s " % name + "; ".join("%s %s" % item for item in results.items()))
            print("\nE4c " + rows[-1], file=sys.stderr, flush=True)
        print("\nE4c under each policy (srt %s; b'ping' means the inbound read worked; closed/kept: the "
              "sender's own copy after sending):\n" % self.srt_version
              + "\n".join(rows), file=sys.stderr)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
@unittest.skipUnless(os.environ.get("SRT_AGENT_INTEGRATION_SLEEP") == "1",
                     "manual: SRT_AGENT_INTEGRATION_SLEEP=1, then sleep the Mac when asked")
class SleepClockTest(unittest.TestCase):
    """E30, the clock: which clock keeps advancing while the Mac sleeps, and
    reads the same inside a sandbox as on the host (the supervisor writes
    freshness, the sandboxed server compares). Manual: it asks you to sleep
    the Mac. Refusing stale freshness after a wake is 7.2's contract tests."""

    setUpClass = classmethod(SeatbeltTest.setUpClass.__func__)
    tearDownClass = classmethod(SeatbeltTest.tearDownClass.__func__)
    write_project = SeatbeltTest.write_project
    captured_launch = SeatbeltTest.captured_launch

    READ = ("import json, time; print('CLOCKS=' + json.dumps({'monotonic': time.monotonic(), "
            "'CLOCK_MONOTONIC': time.clock_gettime(time.CLOCK_MONOTONIC), "
            "'CLOCK_MONOTONIC_RAW': time.clock_gettime(time.CLOCK_MONOTONIC_RAW), "
            "'CLOCK_UPTIME_RAW': time.clock_gettime(time.CLOCK_UPTIME_RAW), 'wall': time.time()}))")

    def read_both(self):
        # (host clocks, sandbox clocks), read back to back.
        captured = self.captured_launch("exec /usr/bin/python3 -I -c \"" + self.READ + "\"")
        host_before = self.host()
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        host_after = self.host()
        found = re.search(r"^CLOCKS=(.*)$", result.stdout, re.M)
        self.assertIsNotNone(found, result.stdout + result.stderr)
        sandbox = json.loads(found.group(1))
        # The sandbox read lies between the two host reads.
        return {name: (host_before[name], host_after[name]) for name in host_before}, sandbox

    @staticmethod
    def host():
        # The same clocks as READ, on the host.
        return {"monotonic": time.monotonic(), "CLOCK_MONOTONIC": time.clock_gettime(time.CLOCK_MONOTONIC),
                "CLOCK_MONOTONIC_RAW": time.clock_gettime(time.CLOCK_MONOTONIC_RAW),
                "CLOCK_UPTIME_RAW": time.clock_gettime(time.CLOCK_UPTIME_RAW), "wall": time.time()}

    def setUp(self):
        self.write_project({})

    def test_e30_the_clock_across_sleep(self):
        before_host, before_sandbox = self.read_both()
        print("\nE30: put the Mac to sleep now (Apple menu > Sleep) for at least 60 s, then wake it.",
              file=sys.stderr, flush=True)
        # A sleep shows as a jump in wall time between two reads a second apart.
        deadline, last = time.monotonic() + 900, time.time()
        while time.monotonic() < deadline:
            time.sleep(1)
            now = time.time()
            if now - last > 30:
                break
            last = now
        else:
            self.fail("no sleep of 30 s or more within 15 minutes")
        slept = now - last
        after_host, after_sandbox = self.read_both()
        wall = after_host["wall"][0] - before_host["wall"][1]
        lines = ["E30 (srt %s): slept about %.0f s; wall time advanced %.0f s between the reads" % (
            self.srt_version, slept, wall)]
        for name in ("monotonic", "CLOCK_MONOTONIC", "CLOCK_MONOTONIC_RAW", "CLOCK_UPTIME_RAW"):
            advanced = after_host[name][0] - before_host[name][1]
            within = (before_host[name][0] <= before_sandbox[name] <= before_host[name][1]
                      and after_host[name][0] <= after_sandbox[name] <= after_host[name][1])
            lines.append("%-20s advanced %8.1f s (%5.1f%% of wall); sandbox reads the same clock: %s"
                         % (name, advanced, 100 * advanced / wall, within))
        print("\n" + "\n".join(lines), file=sys.stderr)


@unittest.skipUnless(sys.platform == "darwin", "Seatbelt is macOS only")
class AgentServerListTest(unittest.TestCase):
    """Cheap checks of the mcpServers adapters with the real agents, by what
    their own list commands do; skipped per agent that is not installed.
    The behaviour-level checks are make smoke-agents."""

    @classmethod
    def setUpClass(cls):
        SeatbeltTest.setUpClass.__func__(cls)
        # What each installed agent needs to read, found the way
        # srt-agent group create --tool finds it: its own files, its Homebrew
        # formula and that formula's runtime dependencies, linked libraries,
        # and a script's interpreter (pi's node and node's libraries).
        inspection = cls.sa.ToolInspection()
        for name in ("claude", "codex", "pi"):
            found = shutil.which(name)
            if found:
                inspection.inspect(Path(found))
        # Files a program opens only while running are not visible to the
        # inspection; Homebrew keeps a formula's configuration in
        # <prefix>/etc/<formula> (node reads etc/openssl@4/openssl.cnf at
        # start), so grant that folder for every formula found.
        for formula in inspection.formulae:
            for prefix in cls.sa.HOMEBREW_PREFIXES:
                folder = prefix / "etc" / formula
                if folder.is_dir():
                    inspection.grant(folder)
                    inspection.grant(folder.resolve())
        config = json.loads(cls.settings.read_text())
        config["filesystem"]["allowRead"] += [g for g in inspection.grants if g not in config["filesystem"]["allowRead"]]
        cls.settings.write_text(json.dumps(config))

    @classmethod
    def tearDownClass(cls):
        os.chdir(cls.cwd)
        shutil.rmtree(cls.base, ignore_errors=True)

    def setUp(self):
        if NETWORK == "only":
            self.skipTest("SRT_AGENT_INTEGRATION_NETWORK=only")
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({
            "filesystem": {"allowRead": ["."], "allowWrite": ["."]},
            "mcpServers": {"srt-list-check": {"command": "/bin/cat"}}}))

    def run_agent(self, agent, forwarded):
        if shutil.which(agent) is None:
            self.skipTest(agent + " is not installed")
        self.sa.find_binary = lambda binary, override, project=None: shutil.which(binary)
        captured = {}

        def execve(path, argv, env):
            captured.update(argv=argv, env=env)
            raise Captured()
        with mock.patch.object(os, "execve", execve), contextlib.redirect_stderr(io.StringIO()) as notices:
            try:
                self.sa.main(["run", "--settings", str(self.settings), "--project", str(self.project),
                              "--no-pty-isolation", agent, "--"] + forwarded)
            except Captured:
                pass
        self.assertTrue(captured, "the launcher did not reach exec")
        result = subprocess.run(captured["argv"], env=captured["env"], cwd=str(self.project),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        return captured["argv"], result, notices.getvalue()

    def test_codex_lists_the_managed_server(self):
        # -c applies to subcommands and is never saved (F13).
        argv, result, notices = self.run_agent("codex", ["mcp", "list", "--json"])
        self.assertIn('mcp_servers.srt-list-check.command="/bin/cat"', argv, notices)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("srt-list-check", self.sa.parse_codex_list(result.stdout) or [], result.stdout)

    def test_claude_mcp_list_still_runs_as_a_command(self):
        # --mcp-config= binds one value, so mcp stays a subcommand (F10, F11).
        argv, result, _ = self.run_agent("claude", ["mcp", "list"])
        self.assertTrue(any(a.startswith("--mcp-config=") for a in argv))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_pi_mcp_list_gets_no_extension(self):
        # pi spots its commands only in first place: no -e in front.
        argv, result, notices = self.run_agent("pi", ["mcp", "list"])
        self.assertNotIn("-e", argv)
        self.assertIn("may be a pi command", notices)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("srt-list-check", result.stdout)
        # pi takes --agent-dir <dir> out before looking for its command.
        agent_dir = self.project / "pi-agent-dir"
        agent_dir.mkdir(exist_ok=True)
        argv, result, _ = self.run_agent("pi", ["--agent-dir", str(agent_dir), "mcp", "list"])
        self.assertNotIn("-e", argv)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("srt-list-check", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)

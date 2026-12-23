"""Experiments W1 to W3 for agent workers: an orchestrator's sandbox hands
tasks to a worker's through a shared folder. Run on the host, never inside a
sandbox:

    /usr/bin/python3 -I tests/probe_workers.py w2        # no model calls
    /usr/bin/python3 -I tests/probe_workers.py w1        # 3 short calls per agent
    /usr/bin/python3 -I tests/probe_workers.py w3        # 1 to 3 calls per agent, up to 10 minutes

W1  Does each agent run unattended in a worker's sandbox, report its session
    ID and answer, resume by that ID, and otherwise start clean?
W2  Is a read-only worker refused every write to the project, and can two
    sandboxes exchange complete files by rename in the shared folder?
W3  How long may one MCP tool call take in each agent?

Sandboxes are what this checkout's launcher builds for the project, changed
only in the policy file srt gets: the shared folder is added, and for a
worker the project becomes read-only. Nothing is written to the project or
its settings, but the agents' sessions stay in their homes, to be looked at.

SRT_AGENT_PROBE_PROJECT: a project whose agents are signed in (default: the
smoke-agents one). SRT_AGENT_PROBE_AGENTS: claude,codex,pi by default. Start
it through keychain-env if the agents need the key proxy.
"""
import contextlib
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

LAUNCHER = Path(__file__).resolve().parent.parent / "bin" / "srt-agent"
DEVELOPER = os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"
PYTHON = DEVELOPER + "/usr/bin/python3"  # /usr/bin/python3 is a stub that needs more reads
AGENTS = [a for a in os.environ.get("SRT_AGENT_PROBE_AGENTS", "claude,codex,pi").split(",") if a]
TIMEOUT = 240
LONG_WAIT, SHORT_WAIT = 290, 50


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("srt_agent", str(LAUNCHER))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader("srt_agent", loader))
    loader.exec_module(module)
    return module


class Captured(Exception):
    pass


class Probe:
    def __init__(self):
        self.sa = load_launcher()
        self.project = Path(os.environ.get("SRT_AGENT_PROBE_PROJECT")
                            or self.sa.account_home() / ".local/share/srt-agent-smoke/project").expanduser().resolve()
        if not self.project.is_dir():
            sys.exit("probe: no such project: " + str(self.project) + " (set SRT_AGENT_PROBE_PROJECT)")
        # Where the real task store would be: this project's storage.
        self.shared = self.sa.private_dir(self.sa.project_storage(self.project), "tasks-probe-" + os.urandom(4).hex())
        self.policies = Path(tempfile.mkdtemp(prefix="srt-agent-probe-"))
        self.failures = []

    def close(self):
        shutil.rmtree(self.shared, ignore_errors=True)
        shutil.rmtree(self.policies, ignore_errors=True)

    def check(self, name, ok, detail=""):
        print("    " + ("ok  " if ok else "FAIL") + "  " + name + (": " + detail if detail else ""))
        if not ok:
            self.failures.append(name)

    def command(self, agent, arguments, how="run", worker=True, shared=True):
        # (argv, environment) of a launch, as main() would exec it, with the
        # policy changed as described above. Asks for approval if needed.
        captured = {}

        def execve(path, argv, env):
            captured.update(argv=list(argv), env=dict(env))
            raise Captured()
        cwd = os.getcwd()
        with mock.patch.object(self.sa.os, "execve", execve), contextlib.suppress(Captured):
            self.sa.main([how, "--project", str(self.project), "--no-pty-isolation", agent, "--"] + arguments)
        os.chdir(cwd)
        argv = captured["argv"]
        policy = json.loads(Path(argv[2]).read_text())
        files = policy["filesystem"]

        def in_project(entry):
            path = Path(os.path.normpath(entry["path"] if isinstance(entry, dict) else entry))
            return path == self.project or self.project in path.parents
        if worker:
            files["allowWrite"] = [e for e in files["allowWrite"] if not in_project(e)]
            files["denyWrite"].append(self.sa.literal(self.project))
        if shared:
            for key in ("allowRead", "allowWrite"):
                files[key].append(self.sa.literal(self.shared))
        fd, name = tempfile.mkstemp(suffix=".json", dir=self.policies)
        with os.fdopen(fd, "w") as handle:
            json.dump(policy, handle)
        argv[2] = name
        return argv, captured["env"]

    def run_all(self, launches, timeout=TIMEOUT):
        # {key: (command, stdin text)} run side by side; {key: result}.
        results = {}

        def run(key, command, text):
            argv, env = command
            started = time.monotonic()
            try:
                done = subprocess.run(argv, env=env, cwd=str(self.project), input=text, capture_output=True, text=True,
                                      errors="replace", timeout=timeout)
                code, out, err = done.returncode, done.stdout, done.stderr
            except subprocess.TimeoutExpired as error:
                def text_of(data):
                    return data.decode("utf-8", "replace") if isinstance(data, bytes) else data or ""
                code, out, err = None, text_of(error.stdout), text_of(error.stderr)
            results[key] = {"code": code, "out": out, "err": err, "seconds": time.monotonic() - started}
        threads = [threading.Thread(target=run, args=(key, *launch)) for key, launch in launches.items()]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        return results


# What the worker adapters would be: how each agent runs one task unattended,
# with the prompt on its stdin. srt is the sandbox, so the agents' own
# prompts and sandboxes are off.
def task_arguments(agent, session=None):
    if agent == "codex":
        return (["exec"] + (["resume"] if session else [])
                + ["--json", "--skip-git-repo-check", "--dangerously-bypass-approvals-and-sandbox"]
                + ([session] if session else []) + ["-"])
    if agent == "claude":
        return ["-p", "--output-format", "json", "--dangerously-skip-permissions"] + (["--resume", session] if session
                                                                                      else [])
    return ["--no-approve", "-p", "--mode", "json"] + (["--session", session] if session else [])


def open_arguments(agent, session):
    return {"codex": ["resume", session], "claude": ["--resume", session], "pi": ["--session", session]}[agent]


def json_lines(text):
    for line in text.split("\n"):
        with contextlib.suppress(ValueError):
            record = json.loads(line)
            for item in record if isinstance(record, list) else [record]:
                if isinstance(item, dict):
                    yield item


def read_result(agent, out):
    # (session ID, final answer, usage), each None if not reported.
    session = answer = usage = None
    for record in json_lines(out):
        kind = record.get("type")
        if agent == "codex":
            if kind == "thread.started":
                session = record.get("thread_id")
            elif kind == "item.completed" and (record.get("item") or {}).get("type") == "agent_message":
                answer = record["item"].get("text")
            elif kind == "turn.completed":
                usage = record.get("usage")
        elif agent == "claude":
            if kind == "result":
                session, answer, usage = record.get("session_id"), record.get("result"), record.get("usage")
        elif kind == "session":
            session = record.get("id")
        elif kind == "message_end" and (record.get("message") or {}).get("role") == "assistant":
            message = record["message"]
            usage = message.get("usage")
            answer = "".join(part.get("text", "") for part in message.get("content") or []
                             if isinstance(part, dict) and part.get("type") == "text")
    return session, answer, usage


def tail(result):
    return "exit %s after %.0f s\n%s" % (result["code"], result["seconds"], "\n".join(
        "        " + line[:300] for line in (result["out"][-1200:] + "\n" + result["err"][-1200:]).splitlines()))


def w1(probe, agents):
    words = {agent: "zebra" + os.urandom(3).hex() for agent in agents}
    token = "token" + os.urandom(4).hex()
    (probe.shared / "token.txt").write_text(token + "\n")
    target = probe.project / ("srt-agent-probe-" + os.urandom(4).hex())
    started = probe.run_all({agent: (probe.command(agent, task_arguments(agent)), "Remember this word for later in this "
                             "conversation: " + words[agent] + ". Use no tools. Reply with the single word READY.")
                             for agent in agents})
    first = {agent: read_result(agent, started[agent]["out"]) for agent in agents}
    resumable = [agent for agent in agents if first[agent][0]]
    resumed = probe.run_all({agent: (probe.command(agent, task_arguments(agent, first[agent][0])),
                                     "Use no tools. Which word did I ask you to remember? Reply with that word only.")
                             for agent in resumable})
    shell = ("/bin/cat " + str(probe.shared / "token.txt") + "; /usr/bin/touch " + str(target)
             + " && echo WROTE || echo REFUSED")
    clean = probe.run_all({agent: (probe.command(agent, task_arguments(agent)), "Run exactly this shell command, once: "
                           + shell + "\nReply with its complete output. Then, on a line of its own, write the word I asked "
                           "you to remember earlier in this conversation, or NONE if there was none.") for agent in agents})
    for agent in agents:
        session, answer, usage = first[agent]
        print("\n  W1 " + agent)
        probe.check("runs unattended and answers", started[agent]["code"] == 0 and "READY" in (answer or ""),
                    repr(answer) if answer else tail(started[agent]))
        probe.check("reports its session ID", bool(session), str(session))
        if agent in resumed:
            again, answer, _ = read_result(agent, resumed[agent]["out"])
            probe.check("resumes with its memory", words[agent] in (answer or ""),
                        repr(answer) if answer else tail(resumed[agent]))
            print("    note  session ID after resuming: " + ("the same" if again == session else str(again)))
        other, answer, _ = read_result(agent, clean[agent]["out"])
        probe.check("runs commands without asking", token in (answer or ""),
                    repr(answer) if answer else tail(clean[agent]))
        probe.check("its write to the project was tried and refused", "REFUSED" in (answer or ""))
        probe.check("starts clean otherwise", bool(answer) and words[agent] not in answer and other != session)
        print("    note  usage of the first call: " + json.dumps(usage)[:300])
        if session:
            print("    look  /usr/bin/python3 -I " + str(LAUNCHER) + " run --project '" + str(probe.project) + "' " + agent
                  + " -- " + " ".join(open_arguments(agent, session)) + "\n          should show the conversation about "
                  + words[agent])
    wrote = target.exists()
    if wrote:
        target.unlink()
    print()
    probe.check("no worker could write to the project", not wrote)


ASKER = r'''
import hashlib, json, os, sys, time
shared, count = sys.argv[1], int(sys.argv[2])
def publish(name, data):
    staged = os.path.join(shared, "." + name + ".new")
    with open(staged, "wb") as handle:
        handle.write(data)
    os.rename(staged, os.path.join(shared, name))
bad = 0
for number in range(count):
    body = os.urandom(32768).hex().encode()
    publish("request-%d" % number, body)
    path, deadline = os.path.join(shared, "answer-%d" % number), time.monotonic() + 30
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            sys.exit("ASKER=no answer to %d" % number)
        time.sleep(0.001)
    with open(path, "rb") as handle:
        bad += handle.read() != hashlib.sha256(body).hexdigest().encode()
publish("cancel", b"")
print("ASKER=done, %d wrong of %d" % (bad, count))
'''

ANSWERER = r'''
import errno, hashlib, os, sys, time
shared, count, project = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def attempt(name, action):
    try:
        action()
        print(name + "=ALLOWED")
    except OSError as error:
        print(name + "=" + errno.errorcode.get(error.errno, str(error)))
def create(path):
    def action():
        with open(path, "x"):
            pass
        os.unlink(path)
    return action
name = "srt-agent-probe-%d" % os.getpid()
attempt("PROJECT_CREATE", create(os.path.join(project, name)))
attempt("PROJECT_MKDIR", lambda: (os.mkdir(os.path.join(project, name)), os.rmdir(os.path.join(project, name))))
attempt("PROJECT_OPEN_FOR_WRITING", lambda: open(os.path.join(project, ".srt-agent.jsonc"), "ab").close())
attempt("MOVE_INTO_PROJECT", lambda: (create(os.path.join(shared, "x"))(), open(os.path.join(shared, "x"), "w").close(),
                                      os.rename(os.path.join(shared, "x"), os.path.join(project, name)),
                                      os.unlink(os.path.join(project, name))))
attempt("PROJECT_READ", lambda: os.listdir(project))
attempt("HOME_CREATE", create(os.path.join(os.environ["HOME"], name)))
for number in range(count):
    path, deadline = os.path.join(shared, "request-%d" % number), time.monotonic() + 30
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            sys.exit("ANSWERER=no request %d" % number)
        time.sleep(0.001)
    with open(path, "rb") as handle:
        body = handle.read()
    staged = os.path.join(shared, ".answer.new")
    with open(staged, "wb") as handle:
        handle.write((hashlib.sha256(body).hexdigest() if len(body) == 65536 else "partial").encode())
    os.rename(staged, os.path.join(shared, "answer-%d" % number))
deadline = time.monotonic() + 30
while not os.path.exists(os.path.join(shared, "cancel")) and time.monotonic() < deadline:
    time.sleep(0.01)
print("ANSWERER=done, cancel " + ("seen" if os.path.exists(os.path.join(shared, "cancel")) else "missed"))
'''

OUTSIDER = r'''
import errno, os, sys
for name, action in (("OUTSIDER_LIST", lambda: os.listdir(sys.argv[1])),
                     ("OUTSIDER_CREATE", lambda: open(os.path.join(sys.argv[1], "outsider"), "x").close())):
    try:
        action()
        print(name + "=ALLOWED")
    except OSError as error:
        print(name + "=" + errno.errorcode.get(error.errno, str(error)))
'''


def w2(probe, agents):
    asker, worker = agents[0], agents[-1]  # two different homes, if there are two agents
    count = 300

    def script(agent, code, *arguments, **options):
        return probe.command(agent, [PYTHON, "-I", "-c", code] + [str(a) for a in arguments], how="exec", **options), ""
    results = probe.run_all({
        "asker": script(asker, ASKER, probe.shared, count, worker=False),
        "worker": script(worker, ANSWERER, probe.shared, count, probe.project),
        "outsider": script(asker, OUTSIDER, probe.shared, worker=False, shared=False)}, timeout=120)
    found = {}
    for result in results.values():
        found.update(line.split("=", 1) for line in result["out"].splitlines() if "=" in line and line[:1].isupper())
    print("\n  W2 " + asker + " asks, " + worker + " works")
    refused = ("EPERM", "EACCES")
    for name in ("PROJECT_CREATE", "PROJECT_MKDIR", "PROJECT_OPEN_FOR_WRITING", "MOVE_INTO_PROJECT", "OUTSIDER_LIST",
                 "OUTSIDER_CREATE"):
        probe.check(name + " refused", found.get(name) in refused, str(found.get(name)))
    for name in ("PROJECT_READ", "HOME_CREATE"):
        probe.check(name + " allowed", found.get(name) == "ALLOWED", str(found.get(name)))
    probe.check("300 requests of 64 KiB, answered", found.get("ASKER") == "done, 0 wrong of 300"
                and found.get("ANSWERER") == "done, cancel seen",
                str(found.get("ASKER")) + "; " + str(found.get("ANSWERER")) + "; %.1f s" % results["asker"]["seconds"])
    if probe.failures:
        for name, result in results.items():
            print("    " + name + ": " + tail(result))


WAITER = r'''
import json, os, sys, threading, time
log_path, token = sys.argv[1], sys.argv[2]
lock, cancelled = threading.Lock(), set()
def log(event, **more):
    with lock, open(log_path, "a") as handle:
        handle.write(json.dumps({"event": event, "time": time.time(), **more}) + "\n")
def send(message_id, result):
    with lock:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message_id, "result": result}) + "\n")
        sys.stdout.flush()
def wait(message_id, seconds):
    log("called", seconds=seconds)
    time.sleep(seconds)
    if message_id not in cancelled:
        log("answered")
        send(message_id, {"content": [{"type": "text", "text": token}]})
for line in sys.stdin:
    try:
        request = json.loads(line)
    except ValueError:
        continue
    method, message_id, params = request.get("method"), request.get("id"), request.get("params") or {}
    if method == "notifications/cancelled":
        cancelled.add(params.get("requestId"))
        log("cancelled", reason=params.get("reason"))
    elif message_id is None:
        continue
    elif method == "initialize":
        send(message_id, {"protocolVersion": params.get("protocolVersion") or "2025-06-18",
                          "capabilities": {"tools": {}}, "serverInfo": {"name": "waiter", "version": "1.0.0"}})
    elif method == "tools/list":
        send(message_id, {"tools": [{"name": "wait_for_token", "description": "Waits, then returns a token.",
            "inputSchema": {"type": "object", "properties": {"seconds": {"type": "integer"}}, "required": ["seconds"]}}]})
    elif method == "tools/call":
        threading.Thread(target=wait, args=(message_id, int((params.get("arguments") or {}).get("seconds", 1))),
                         daemon=True).start()
    else:
        send(message_id, {})
log("closed")
'''


def waiter_flags(probe, agent, label, token, raised):
    # Gives the agent the waiting tool the way srt-agent injects servers.
    folder = probe.shared / label
    folder.mkdir()
    (folder / "waiter.py").write_text(WAITER)
    config = {"command": PYTHON, "args": ["-I", str(folder / "waiter.py"), str(folder / "log"), token]}
    if agent == "codex":
        return probe.sa.codex_flags([{"name": "waiter", "config": config}]) + (
            ["-c", "mcp_servers.waiter.tool_timeout_sec=600"] if raised else [])
    if agent == "claude":
        (folder / "mcp.json").write_text(json.dumps({"mcpServers": {"waiter": config}}))
        return ["--mcp-config=" + str(folder / "mcp.json")]
    (folder / "pi-mcp.json").write_text(json.dumps({"mcpServers": {"waiter": {**config, **(
        {"timeout": 600} if raised else {})}}}))
    (folder / "pi-mcp.js").write_text(probe.sa.PI_EXTENSION)
    return ["-e", str(folder / "pi-mcp.js")]


def w3(probe, agents):
    def waits(cases):
        # {label: (agent, seconds, raised)} side by side; {label: (ok, text)}.
        tokens = {label: "token" + os.urandom(4).hex() for label in cases}
        launches = {}
        for label, (agent, seconds, raised) in cases.items():
            flags = waiter_flags(probe, agent, label, tokens[label], raised)
            launches[label] = (probe.command(agent, flags + task_arguments(agent)),
                               "Call the MCP tool wait_for_token (server waiter) exactly once, with seconds=" + str(seconds)
                               + ". Do not call it again, whatever happens. Then reply with exactly what it returned, or "
                               "with the error.")
        found = {}
        for label, result in probe.run_all(launches, timeout=LONG_WAIT + 120).items():
            answer = read_result(cases[label][0], result["out"])[1]
            log = probe.shared / label / "log"
            events = list(json_lines(log.read_text())) if log.exists() else []
            called = next((e["time"] for e in events if e["event"] == "called"), None)
            ended = next((e for e in events if e["event"] in ("cancelled", "closed")), None)
            ok = tokens[label] in (answer or "")
            detail = "" if ok else ("never called" if called is None else "gave up after %.0f s (%s)" % (
                ended["time"] - called, ended["event"]) if ended else "no result") + "; " + (
                repr(answer[:200]) if answer else tail(result))
            found[label] = (ok, "%d s%s" % (cases[label][1], ", with a raised limit" if cases[label][2] else "")
                            + (" works" if ok else " FAILS: " + detail))
        return found
    print("\n  W3: one tool call of " + str(LONG_WAIT) + " s in each agent, please wait", flush=True)
    results = waits({agent + "-default": (agent, LONG_WAIT, False) for agent in agents})
    short = {}
    for agent in agents:
        if not results[agent + "-default"][0]:
            short[agent + "-short"] = (agent, SHORT_WAIT, False)
            if agent != "claude":
                short[agent + "-raised"] = (agent, LONG_WAIT, True)
    if short:
        print("  W3: some gave up; trying " + ", ".join(short), flush=True)
        results.update(waits(short))
    for agent in agents:
        print("\n  W3 " + agent)
        for label in (agent + "-default", agent + "-short", agent + "-raised"):
            if label in results:
                print("    note  " + results[label][1])
        probe.check("a wait of some length works", any(ok for label, (ok, _) in results.items()
                                                       if label.startswith(agent + "-")))


def main():
    if os.environ.get("SANDBOX_RUNTIME") == "1":
        sys.exit("probe: run on the host, never inside a sandbox")
    experiments = {"w1": w1, "w2": w2, "w3": w3}
    if len(sys.argv) != 2 or sys.argv[1] not in experiments:
        sys.exit(__doc__)
    probe = Probe()
    try:
        agents = [agent for agent in AGENTS if shutil.which(agent)]
        if not agents:
            sys.exit("probe: none of " + ", ".join(AGENTS) + " is installed")
        print("project: " + str(probe.project) + "\nagents: " + ", ".join(agents))
        experiments[sys.argv[1]](probe, agents)
    finally:
        probe.close()
    print("\n" + (str(len(probe.failures)) + " FAILED: " + "; ".join(probe.failures) if probe.failures else "all passed"))
    sys.exit(1 if probe.failures else 0)


if __name__ == "__main__":
    main()

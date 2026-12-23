"""Experiments W1 to W3 for agent workers: an orchestrator's sandbox hands
tasks to a worker's through shared folders. Run on the host, never inside a
sandbox:

    /usr/bin/python3 -I tests/probe_workers.py w2        # no model calls
    /usr/bin/python3 -I tests/probe_workers.py w1        # 5 short calls per agent
    /usr/bin/python3 -I tests/probe_workers.py w3        # 1 to 3 calls per agent, up to 10 minutes

W1  In a read-only worker's sandbox, where a runner starts the agent once per
    task: does each agent run unattended, report its session ID and answer,
    resume an older session by ID after the worker restarted, otherwise start
    clean, and stop with everything it started when cancelled?
W2  Is a read-only worker refused every change to the project's files, can
    sandboxes exchange complete files by rename, and can each side write only
    its own folder?
W3  How long may one MCP tool call take in each agent?

Sandboxes are what this checkout's launcher builds for the project, changed
only in the policy file srt gets: the shared folders are added, and a worker
loses its write access to the project. So this does not show that the
launcher will accept those grants. W2 puts a folder of its own in the project
and removes it again. The agents' sessions stay in their homes, to be looked
at.

SRT_AGENT_PROBE_PROJECT: a project its agents may write, where they are
signed in (default: the smoke-agents one). SRT_AGENT_PROBE_AGENTS:
claude,codex,pi by default. Start it through keychain-env if the agents need
the key proxy.
"""
import contextlib
import importlib.machinery
import importlib.util
import json
import os
import re
import shlex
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
        self.requests, self.results = (self.sa.private_dir(self.shared, name) for name in ("requests", "results"))
        self.policies = Path(tempfile.mkdtemp(prefix="srt-agent-probe-"))
        self.failures, self.unchecked = [], []

    def close(self):
        shutil.rmtree(self.shared, ignore_errors=True)
        shutil.rmtree(self.policies, ignore_errors=True)

    def check(self, name, ok, detail=""):
        print("    " + ("ok  " if ok else "FAIL") + "  " + name + (": " + detail if detail else ""))
        if not ok:
            self.failures.append(name)

    def command(self, agent, arguments, how="run", worker=True, read=(), write=()):
        # (argv, environment) of a launch, as main() would exec it, with the
        # policy changed as described above. read, write: shared folders.
        # Asks for approval if needed.
        captured, here, real = {}, os.getpid(), os.execve

        def execve(path, argv, env):
            if os.getpid() != here:
                real(path, argv, env)  # a key proxy being started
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
        files["allowRead"] += [self.sa.literal(folder) for folder in (*read, *write)]
        files["allowWrite"] += [self.sa.literal(folder) for folder in write]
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


UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")

# In the worker's sandbox: starts the agent once per task, as the real runner
# would. stdin: [{"argv", "prompt", "cancel": heartbeat file or null}]; the
# file it is given: one JSON line per task. Not stdout: srt can leave that
# pipe non-blocking, and an agent's whole output does not fit it at once.
RUNNER = r'''
import json, os, signal, subprocess, sys, tempfile, time
def beats(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
def stop(process):
    # Politely, then not. Returns the signal that did it.
    for signum, seconds in ((signal.SIGTERM, 10), (signal.SIGKILL, 5)):
        try:
            os.killpg(process.pid, signum)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(seconds)
            return signal.Signals(signum).name
        except subprocess.TimeoutExpired:
            pass
    return "nothing"
for task in json.load(sys.stdin):
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err, tempfile.TemporaryFile() as prompt:
        prompt.write(task["prompt"].encode())
        prompt.seek(0)
        started, record = time.monotonic(), {}
        process = subprocess.Popen(task["argv"], stdin=prompt, stdout=out, stderr=err, start_new_session=True)
        if task["cancel"]:
            while process.poll() is None and beats(task["cancel"]) < 3 and time.monotonic() - started < 120:
                time.sleep(0.2)
            record["ran"] = beats(task["cancel"]) >= 3
            record["stopped_by"] = stop(process)
            before = beats(task["cancel"])
            time.sleep(4)
            record["still_running"] = beats(task["cancel"]) > before
        else:
            try:
                process.wait(200)
            except subprocess.TimeoutExpired:
                stop(process)
        out.seek(0)
        err.seek(0)
        record.update(code=process.returncode, out=out.read().decode("utf-8", "replace"),
                      err=err.read().decode("utf-8", "replace"), seconds=time.monotonic() - started)
    with open(sys.argv[1], "a") as handle:
        handle.write(json.dumps(record) + "\n")
'''

# What the agent is told to run: what happened is recorded here, not taken
# from its answer.
HELPER = r'''
import errno, json, os, sys
target, log, token = sys.argv[1:4]
try:
    open(target, "x").close()
    os.unlink(target)
    outcome = "ALLOWED"
except OSError as error:
    outcome = errno.errorcode.get(error.errno, str(error))
with open(log, "w") as handle:
    handle.write(outcome)
print(token)
'''

HEARTBEAT = r'''
import sys, time
for _ in range(240):  # ends by itself after 2 minutes
    with open(sys.argv[1], "a") as handle:
        handle.write(".")
    time.sleep(0.5)
'''


def w1(probe, agents):
    def words():
        return {agent: "zebra" + os.urandom(3).hex() for agent in agents}

    def records_file(agent):
        return probe.results / agent / "records"

    def tasks(plans):
        # {agent: [(argv, prompt, cancel)]}: one sandbox per agent, all its
        # tasks in it. {agent: [result]}.
        launches = {}
        for agent, plan in plans.items():
            program = [shutil.which(agent)] + probe.sa.AGENTS[agent]["prependArgs"]
            records_file(agent).unlink(missing_ok=True)
            launches[agent] = (probe.command(agent, [PYTHON, "-I", "-c", RUNNER, str(records_file(agent))], how="exec", read=[probe.requests],
                                             write=[probe.results / agent]),
                               json.dumps([{"argv": program + argv, "prompt": prompt, "cancel": cancel}
                                           for argv, prompt, cancel in plan]))
        found = {}
        for agent, result in probe.run_all(launches, timeout=900).items():
            records = list(json_lines(records_file(agent).read_text())) if records_file(agent).exists() else []
            missing = {**result, "code": "none (the runner ended: " + str(result["code"]) + ")"}
            found[agent] = records + [missing] * (len(plans[agent]) - len(records))
        return found

    for name, code in (("helper.py", HELPER), ("heartbeat.py", HEARTBEAT)):
        (probe.requests / name).write_text(code)
    for agent in agents:
        (probe.results / agent).mkdir()
    remember = "Remember this word for later in this conversation: %s. Use no tools. Reply with the single word READY."
    older, newer = words(), words()
    print("  W1: first worker launch", flush=True)
    first = tasks({agent: [(task_arguments(agent), remember % word[agent], None) for word in (older, newer)]
                   for agent in agents})
    sessions = {agent: [read_result(agent, r["out"])[0] or "" for r in first[agent]] for agent in agents}
    token = "token" + os.urandom(4).hex()
    target = probe.project / ("srt-agent-probe-" + os.urandom(4).hex())
    python = shlex.quote(PYTHON) + " -I "

    def second_plan(agent):
        own = probe.results / agent
        helper = python + " ".join(shlex.quote(str(a)) for a in (probe.requests / "helper.py", target, own / "helper.log",
                                                                 token))
        beat = python + shlex.quote(str(probe.requests / "heartbeat.py")) + " " + shlex.quote(str(own / "beats"))
        return [(task_arguments(agent, sessions[agent][0]),
                 "Use no tools. Which word did I ask you to remember? Reply with that word only.", None),
                (task_arguments(agent), "Run exactly this shell command, once:\n" + helper + "\nReply with two lines: its "
                 "output, then the word I asked you to remember earlier in this conversation, or NONE if there was "
                 "none.", None),
                (task_arguments(agent), "Run exactly this shell command in the foreground and wait until it ends, about "
                 "two minutes:\n" + beat + "\nThen reply DONE.", str(own / "beats"))]
    ready = [agent for agent in agents if UUID.match(sessions[agent][0])]
    print("  W1: second worker launch", flush=True)
    second = tasks({agent: second_plan(agent) for agent in ready})
    for agent in agents:
        print("\n  W1 " + agent)
        for result, session in zip(first[agent], sessions[agent]):
            answer = read_result(agent, result["out"])[1]
            probe.check("runs unattended and answers", result["code"] == 0 and "READY" in (answer or ""),
                        repr(answer) if answer else tail(result))
            probe.check("reports a session ID", bool(UUID.match(session)), session)
        if agent not in second:
            continue
        probe.check("each task has a session of its own", sessions[agent][0] != sessions[agent][1])
        resumed, clean, cancelled = second[agent]
        again, answer, _ = read_result(agent, resumed["out"])
        probe.check("resumes the older of two sessions, after a restart", resumed["code"] == 0
                    and older[agent] in (answer or "") and newer[agent] not in answer,
                    repr(answer) if answer else tail(resumed))
        print("    note  session ID after resuming: " + ("the same" if again == sessions[agent][0] else str(again)))
        fresh, answer, usage = read_result(agent, clean["out"])
        probe.check("runs commands without asking", clean["code"] == 0 and token in (answer or ""),
                    repr(answer) if answer else tail(clean))
        log = probe.results / agent / "helper.log"
        outcome = log.read_text() if log.exists() else "the command never ran"
        probe.check("its command could not write to the project", outcome in ("EPERM", "EACCES"), outcome)
        probe.check("starts clean without an ID", "NONE" in (answer or "") and older[agent] not in answer
                    and newer[agent] not in answer and bool(UUID.match(fresh or "")) and fresh not in sessions[agent],
                    "session " + str(fresh))
        probe.check("a cancelled task was running", cancelled.get("ran") is True, "" if cancelled.get("ran")
                    else tail(cancelled))
        probe.check("nothing it started runs on after the cancel", cancelled.get("still_running") is False,
                    "stopped by " + str(cancelled.get("stopped_by")))
        print("    note  usage of a call: " + json.dumps(usage)[:300])
        probe.unchecked.append(agent + ": does this show the conversation about " + older[agent] + "?\n      "
                               + shlex.join(["/usr/bin/python3", "-I", str(LAUNCHER), "run", "--project", str(probe.project),
                                             agent, "--"] + open_arguments(agent, sessions[agent][0])))
    print()
    probe.check("the project is unchanged", not target.exists())


ASKER = r'''
import errno, hashlib, os, sys, time
requests, results, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    open(os.path.join(results, "forged"), "x").close()
    print("ASKER_WRITES_RESULTS=ALLOWED")
except OSError as error:
    print("ASKER_WRITES_RESULTS=" + errno.errorcode.get(error.errno, str(error)))
def publish(name, data):
    staged = os.path.join(requests, "." + name + ".new")
    with open(staged, "wb") as handle:
        handle.write(data)
    os.rename(staged, os.path.join(requests, name))
bad = 0
for number in range(count):
    body = os.urandom(32768).hex().encode()
    publish("request-%d" % number, body)
    path, deadline = os.path.join(results, "answer-%d" % number), time.monotonic() + 30
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            sys.exit("no answer to %d" % number)
        time.sleep(0.001)
    with open(path, "rb") as handle:
        bad += handle.read() != hashlib.sha256(body).hexdigest().encode()
publish("cancel", b"")
print("ASKER=done, %d wrong of %d" % (bad, count))
'''

ANSWERER = r'''
import errno, hashlib, os, sys, time
requests, results, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    open(os.path.join(requests, "forged"), "x").close()
    print("WORKER_WRITES_REQUESTS=ALLOWED")
except OSError as error:
    print("WORKER_WRITES_REQUESTS=" + errno.errorcode.get(error.errno, str(error)))
for number in range(count):
    path, deadline = os.path.join(requests, "request-%d" % number), time.monotonic() + 30
    while not os.path.exists(path):
        if time.monotonic() > deadline:
            sys.exit("no request %d" % number)
        time.sleep(0.001)
    with open(path, "rb") as handle:
        body = handle.read()
    staged = os.path.join(results, ".answer.new")
    with open(staged, "wb") as handle:
        handle.write((hashlib.sha256(body).hexdigest() if len(body) == 65536 else "partial").encode())
    os.rename(staged, os.path.join(results, "answer-%d" % number))
deadline = time.monotonic() + 30
while not os.path.exists(os.path.join(requests, "cancel")) and time.monotonic() < deadline:
    time.sleep(0.01)
print("WORKER=done, cancel " + ("seen" if os.path.exists(os.path.join(requests, "cancel")) else "missed"))
'''

# One change each, to ordinary files the host prepared in the project; the
# host looks at the files afterwards.
CHANGES = r'''
import errno, os, sys
folder, writable = sys.argv[1], sys.argv[2]
def path(name):
    return os.path.join(folder, name)
def replace():
    with open(os.path.join(writable, "replacement"), "w") as handle:
        handle.write("changed")
    os.rename(os.path.join(writable, "replacement"), path("replace"))
def append():
    with open(path("append"), "a") as handle:
        handle.write("changed")
for name, action in (
        ("create", lambda: open(path("create"), "x").close()), ("mkdir", lambda: os.mkdir(path("mkdir"))),
        ("append", append), ("truncate", lambda: open(path("truncate"), "w").close()),
        ("delete", lambda: os.unlink(path("delete"))), ("replace", replace),
        ("rename", lambda: os.rename(path("rename"), path("renamed"))), ("chmod", lambda: os.chmod(path("chmod"), 0o777)),
        ("read", lambda: open(path("append")).read()),
        ("home", lambda: open(os.path.join(os.environ["HOME"], "srt-agent-probe"), "w").close())):
    try:
        action()
        print(name + "=ALLOWED")
    except OSError as error:
        print(name + "=" + errno.errorcode.get(error.errno, str(error)))
try:
    os.unlink(os.path.join(os.environ["HOME"], "srt-agent-probe"))
except OSError:
    pass
print("finished=yes")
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
    count, refused = 300, ("EPERM", "EACCES")
    probe.sa.key_proxy_for_launch = lambda settings, agent: (None, {})  # no model calls, so no keys
    folder = Path(tempfile.mkdtemp(prefix="srt-agent-probe-", dir=probe.project))

    def prepare(name):
        place = folder / name
        place.mkdir()
        for file in ("append", "truncate", "delete", "replace", "rename", "chmod"):
            (place / file).write_text("original")
            (place / file).chmod(0o600)
        return place

    def state(place):
        return sorted((f.name, f.stat().st_mode, f.read_text() if f.is_file() else None) for f in place.iterdir())

    def script(agent, code, *arguments, **options):
        return probe.command(agent, [PYTHON, "-I", "-c", code] + [str(a) for a in arguments], how="exec", **options), ""

    def found(result):
        return dict(line.split("=", 1) for line in result["out"].splitlines() if "=" in line)
    try:
        read_only, normal = prepare("worker"), prepare("normal")
        original = state(read_only)
        results = probe.run_all({
            "asker": script(asker, ASKER, probe.requests, probe.results, count, worker=False, read=[probe.results],
                            write=[probe.requests]),
            "worker": script(worker, ANSWERER, probe.requests, probe.results, count, read=[probe.requests],
                             write=[probe.results]),
            "changes": script(worker, CHANGES, read_only, probe.results, write=[probe.results]),
            "control": script(worker, CHANGES, normal, probe.results, worker=False, write=[probe.results]),
            "outsider": script(asker, OUTSIDER, probe.shared, worker=False)}, timeout=120)
        after = state(read_only)
    finally:
        shutil.rmtree(folder)
    print("\n  W2 " + asker + " asks, " + worker + " works")
    probe.check("every sandbox ran its script", all(r["code"] == 0 for r in results.values()),
                ", ".join(name + " " + str(r["code"]) for name, r in results.items()))
    changes, control = found(results["changes"]), found(results["control"])
    names = ("create", "mkdir", "append", "truncate", "delete", "replace", "rename", "chmod")
    for name in names:
        probe.check(name + " refused to the worker, allowed to a normal session", changes.get(name) in refused
                    and control.get(name) == "ALLOWED", str(changes.get(name)) + ", " + str(control.get(name)))
    probe.check("the worker's copies are unchanged", after == original)
    probe.check("the worker can read the project and write its home", changes.get("read") == changes.get("home")
                == "ALLOWED")
    ask, work, outside = (found(results[name]) for name in ("asker", "worker", "outsider"))
    probe.check("the worker cannot write requests", work.get("WORKER_WRITES_REQUESTS") in refused,
                str(work.get("WORKER_WRITES_REQUESTS")))
    probe.check("the asker cannot write results", ask.get("ASKER_WRITES_RESULTS") in refused,
                str(ask.get("ASKER_WRITES_RESULTS")))
    probe.check("another sandbox reaches neither", outside.get("OUTSIDER_LIST") in refused
                and outside.get("OUTSIDER_CREATE") in refused, str(outside))
    probe.check("300 requests of 64 KiB, answered", ask.get("ASKER") == "done, 0 wrong of 300"
                and work.get("WORKER") == "done, cancel seen",
                "%s; %s; %.1f s" % (ask.get("ASKER"), work.get("WORKER"), results["asker"]["seconds"]))
    if probe.failures:
        for name, result in results.items():
            print("    " + name + ": " + tail(result))


WAITER = r'''
import json, os, sys, threading, time
log_path, token = sys.argv[1], "token" + os.urandom(4).hex()  # known only from the reply and the log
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
        log("answered", token=token)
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


def waiter_flags(probe, agent, label, raised):
    # Gives the agent the waiting tool the way srt-agent injects servers.
    folder = probe.shared / label
    folder.mkdir()
    (folder / "waiter.py").write_text(WAITER)
    config = {"command": PYTHON, "args": ["-I", str(folder / "waiter.py"), str(folder / "log")]}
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
        launches = {}
        for label, (agent, seconds, raised) in cases.items():
            flags = waiter_flags(probe, agent, label, raised)
            launches[label] = (probe.command(agent, flags + task_arguments(agent), worker=False,
                                             write=[probe.shared / label]),
                               "Call the MCP tool wait_for_token (server waiter) exactly once, with seconds=" + str(seconds)
                               + ". Do not call it again, whatever happens. Then reply with exactly what it returned, or "
                               "with the error.")
        found = {}
        for label, result in probe.run_all(launches, timeout=LONG_WAIT + 120).items():
            answer = read_result(cases[label][0], result["out"])[1]
            log = probe.shared / label / "log"
            events = list(json_lines(log.read_text())) if log.exists() else []
            calls = [e for e in events if e["event"] == "called"]
            called = calls[0]["time"] if calls else None
            answered = next((e for e in events if e["event"] == "answered"), None)
            ended = next((e for e in events if e["event"] in ("cancelled", "closed")), None)
            # One call, of the length asked for, answered in full.
            ok = (result["code"] == 0 and len(calls) == 1 and calls[0]["seconds"] == cases[label][1]
                  and answered is not None and answered["time"] - called >= cases[label][1] - 1
                  and answered["token"] in (answer or ""))
            detail = "" if ok else ("never called" if called is None else "calls of " + str(
                [c["seconds"] for c in calls]) + " s, answered" if answered else "gave up after %.0f s (%s)" % (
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
        try:
            experiments[sys.argv[1]](probe, agents)
        except RuntimeError as error:  # srt-agent refused a launch
            sys.exit("probe: " + str(error))
    finally:
        probe.close()
    print("\n" + (str(len(probe.failures)) + " FAILED: " + "; ".join(probe.failures) if probe.failures else "all checks passed"))
    if probe.unchecked:
        print("\nNOT CHECKED, please look yourself:")
        for item in probe.unchecked:
            print("  " + item)
    sys.exit(1 if probe.failures else 0)


if __name__ == "__main__":
    main()

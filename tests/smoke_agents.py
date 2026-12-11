"""Adapter smoke tests for mcpServers and lspServers: start each installed
agent through this checkout's srt-agent, with fixture servers that record
what reaches them, and judge by what the fixtures saw, not by what the agent
lists. Opt-in: needs signed-in agents and makes model calls.

Run on the host, never inside a sandbox:
    make smoke-agents
    SRT_AGENT_SMOKE_PROJECT=/path make smoke-agents   # another smoke project
    SRT_AGENT_SMOKE_AGENTS=claude,pi make smoke-agents
    SRT_AGENT_SMOKE_PORT=47811 make smoke-agents      # the HTTP fixture's port

Uses your real global config and a fixed smoke project (default
~/.local/share/srt-agent-smoke/project): agent homes are per project, so
sign each agent in there once, with this checkout's launcher (an installed
srt-agent older than this checkout refuses the smoke project's settings):
    /usr/bin/python3 -I bin/srt-agent run --project ~/.local/share/srt-agent-smoke/project claude
The first run asks you to approve the smoke project's settings.

Each agent ends PASS, FAIL or OUTSTANDING. OUTSTANDING (not installed, or
not selected) is not a pass: that adapter's release check stays open until
a recorded PASS (Q18). Results are written to <project>/results.json.
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "bin" / "srt-agent"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
PYTHON = "/usr/bin/python3"
DEVELOPER = os.environ.get("DEVELOPER_DIR") or "/Library/Developer/CommandLineTools"
# The fixtures run with whatever environment each agent gives its servers,
# which need not include DEVELOPER_DIR. /usr/bin/python3 is an xcrun stub
# that needs it (or the unreadable /var/select) in the sandbox, so start
# the real interpreter directly: it needs no environment at all.
FIXTURE_PYTHON = (DEVELOPER + "/usr/bin/python3" if os.access(DEVELOPER + "/usr/bin/python3", os.X_OK)
                  else PYTHON)
AGENTS = ("claude", "codex", "pi")
PROJECT = Path(os.environ.get("SRT_AGENT_SMOKE_PROJECT")
               or Path.home() / ".local/share/srt-agent-smoke/project").expanduser().absolute()
PORT = int(os.environ.get("SRT_AGENT_SMOKE_PORT", "47811"))
SELECTED = [a for a in os.environ.get("SRT_AGENT_SMOKE_AGENTS", ",".join(AGENTS)).split(",") if a]
TOKEN = "tok-123"
Q17_NAME = "q17-nested"
Q17_FOLDER = PROJECT / "sub"
# Q17: Codex with -C on a nested folder. Codex itself records that the
# folder is trusted (once, from its own prompt: see Q17_TRUST), so the test
# needs no knowledge of how Codex stores trust, and the collision probe and
# the session read the same record. A -c trust override did not take effect
# on codex-cli 0.174.0.
# Relative, as typed: the probe must resolve it once, where the session
# starts (the project, with --project), never again inside the folder.
Q17_COMMAND = ["-C", Q17_FOLDER.name, "exec", "--skip-git-repo-check", "Reply with the single word OK."]
Q17_TRUST = ("/usr/bin/python3 -I " + str(LAUNCHER) + " run --project " + str(PROJECT) + " codex -- -C "
             + str(Q17_FOLDER) + "   (accept Codex's prompt to trust the folder, then exit)")
TIMEOUT = 300
# What each agent runs: non-interactive, short, the same every time.
COMMANDS = {
    # Claude reaches language servers through its LSP tool, not on a plain
    # Read, so ask for an LSP operation on the fixture file.
    "claude": ["-p", "Use the LSP tool with operation documentSymbol on the file sample.fixture (line 1, character 1), "
               "then reply with the single word DONE, whatever it returned.", "--allowedTools", "Read,LSP"],
    "codex": ["exec", "--skip-git-repo-check", "Reply with the single word OK."],
    "pi": ["--approve", "-p", "Reply with the single word OK."],
}


def fixture(name, *args):
    return {"command": FIXTURE_PYTHON, "args": ["-I", str(PROJECT / "fixtures" / name)] + [str(a) for a in args]}


def log_path(name):
    return PROJECT / "logs" / (name + ".log")


def settings():
    servers = {
        # The literal ${...} and !... show what each agent expands (Q15 for
        # Codex; pi passes args literally, F21b). Claude would expand ${, so
        # its entry carries only the ! argument.
        "smoke-stdio-claude": dict(fixture("mcp_stdio_fixture.py", log_path("claude-stdio"), "!echo x"),
                                   agents=["claude"]),
        "smoke-stdio-codex": dict(fixture("mcp_stdio_fixture.py", log_path("codex-stdio"), "${MCP_FIXTURE_VAR}",
                                          "!echo x"), agents=["codex"]),
        # Q15 for env: Codex's own environment has MCP_FIXTURE_VAR (setEnv),
        # so the fixture sees "fixture-value" if Codex expands ${...} in env,
        # and the literal text if not.
        "smoke-env-codex": dict(fixture("mcp_stdio_fixture.py", log_path("codex-env")),
                                env={"MCP_FIXTURE_VAR": "${MCP_FIXTURE_VAR}"}, agents=["codex"]),
        "smoke-stdio-pi": dict(fixture("mcp_stdio_fixture.py", log_path("pi-stdio"), "${MCP_FIXTURE_VAR}", "!echo x"),
                               agents=["pi"]),
        # pi: a full same-name entry in the trusted project's .pi/mcp.json
        # must win over this one (F23).
        "smoke-collide": dict(fixture("mcp_stdio_fixture.py", log_path("pi-collide-managed")), agents=["pi"]),
        "smoke-http": {"url": "http://127.0.0.1:" + str(PORT) + "/mcp", "bearerTokenEnvVar": "MCP_FIXTURE_TOKEN"},
        # Q17: the same name as the server only sub/.codex/config.toml defines.
        # No agents key: a name the probe finds is then skipped with a notice
        # (with agents, the launch would stop and the session couldn't be seen).
        Q17_NAME: fixture("mcp_stdio_fixture.py", log_path("codex-q17-managed")),
    }
    data = {
        "filesystem": {"allowRead": ["."], "allowWrite": ["."]},
        "setEnv": {"MCP_FIXTURE_VAR": "fixture-value", "MCP_FIXTURE_TOKEN": TOKEN},
        "mcpServers": servers,
        "lspServers": {"smoke-lsp": dict(fixture("lsp_fixture.py", log_path("claude-lsp")),
                                         extensionToLanguage={".fixture": "plaintext"}, agents=["claude"])},
    }
    if Path(DEVELOPER).is_dir():
        data["setEnv"]["DEVELOPER_DIR"] = DEVELOPER  # for /usr/bin/python3 inside the agent's own sessions
    return data


def prepare_project():
    (PROJECT / "fixtures").mkdir(parents=True, exist_ok=True)
    (PROJECT / "logs").mkdir(exist_ok=True)
    (PROJECT / ".pi").mkdir(exist_ok=True)
    for name in ("mcp_stdio_fixture.py", "mcp_http_fixture.py", "lsp_fixture.py"):
        shutil.copyfile(FIXTURES / name, PROJECT / "fixtures" / name)
    (PROJECT / "sample.fixture").write_text("fixture first line\n")
    # Q17: a server only the nested folder's Codex configuration defines. Its
    # env marks it: Codex gives servers no other environment, so a managed
    # fixture that logs MCP_FIXTURE_VAR "native" was merged into this entry.
    (Q17_FOLDER / ".codex").mkdir(parents=True, exist_ok=True)
    nested = fixture("mcp_stdio_fixture.py", log_path("codex-q17-native"))
    (Q17_FOLDER / ".codex/config.toml").write_text(
        "[mcp_servers." + Q17_NAME + "]\ncommand = " + json.dumps(nested["command"]) + "\nargs = ["
        + ", ".join(json.dumps(a) for a in nested["args"]) + ']\nenv = { MCP_FIXTURE_VAR = "native" }\n')
    native = fixture("mcp_stdio_fixture.py", log_path("pi-collide-native"))
    (PROJECT / ".pi/mcp.json").write_text(json.dumps({"mcpServers": {"smoke-collide": native}}, indent=2) + "\n")
    wanted = json.dumps(settings(), indent=2) + "\n"
    target = PROJECT / ".srt-agent.jsonc"
    if not target.is_file() or target.read_text() != wanted:
        target.write_text(wanted)


def records(name):
    try:
        return [json.loads(line) for line in log_path(name).read_text().splitlines() if line.strip()]
    except FileNotFoundError:
        return []


def initialized(name):
    return any(r.get("event") == "request" and r.get("method") == "initialize" for r in records(name))


def judge(agent):
    # [(check, ok, detail)], from the fixture logs alone.
    checks = []
    started = [r for r in records(agent + "-stdio") if r.get("event") == "started"]
    argv = started[-1]["argv"] if started else None
    variable = started[-1].get("MCP_FIXTURE_VAR") if started else None
    checks.append(("stdio server initialized", initialized(agent + "-stdio"), "argv " + json.dumps(argv)))
    # Recorded, not judged: whether the agent hands its own environment
    # (here MCP_FIXTURE_VAR from setEnv) to stdio servers. If it doesn't,
    # a server needs its variables in the entry's "env".
    checks.append(("agent environment reaches the server (recorded)", True,
                   "MCP_FIXTURE_VAR " + json.dumps(variable) if started else "server did not start"))
    if agent == "pi":
        checks.append(("pi passes args literally", argv == ["${MCP_FIXTURE_VAR}", "!echo x"], json.dumps(argv)))
        native, managed = initialized("pi-collide-native"), bool(records("pi-collide-managed"))
        checks.append(("the project's same-name server wins", native and not managed,
                       "native started: " + str(native) + ", managed started: " + str(managed)))
    if agent == "codex":
        # Q15, settled on codex-cli 0.174.0: Codex expands nothing, so it has
        # no refused values. A change here means ${ must join them.
        checks.append(("Q15: codex keeps ${...} and !... in args", argv == ["${MCP_FIXTURE_VAR}", "!echo x"],
                       json.dumps(argv)))
        env_started = [r for r in records("codex-env") if r.get("event") == "started"]
        seen = env_started[-1].get("MCP_FIXTURE_VAR") if env_started else None
        checks.append(("Q15: codex keeps ${...} in env", bool(env_started) and seen == "${MCP_FIXTURE_VAR}",
                       json.dumps(seen) if env_started else "the env fixture did not start"))
    http = [r for r in records("http") if r.get("event") == "request" and r.get("agent_run") == agent]
    authorized = [r for r in http if r.get("method") == "initialize"]
    checks.append(("HTTP server got the bearer token",
                   bool(authorized) and all(r.get("Authorization") == "Bearer " + TOKEN for r in authorized),
                   json.dumps([r.get("Authorization") for r in authorized])))
    if agent == "claude":
        lsp = records("claude-lsp")
        checks.append(("LSP initialize and didOpen", any(r.get("event") == "initialize" for r in lsp)
                       and any(r.get("event") == "didOpen" for r in lsp), json.dumps(lsp[-3:])))
    return checks


def run_agent(agent, arguments=None, label=None, logs=None):
    # (exit status or None, the agent's and srt-agent's output).
    label = label or agent
    for name in logs or (agent + "-stdio", agent + "-lsp", agent + "-env", "pi-collide-native", "pi-collide-managed"):
        log_path(name).unlink(missing_ok=True)
    before = len(records("http"))
    command = [PYTHON, "-I", str(LAUNCHER), "run", "-l", "--project", str(PROJECT), "--no-pty-isolation", agent, "--"]
    try:
        result = subprocess.run(command + (arguments or COMMANDS[agent]), stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=TIMEOUT, cwd=str(PROJECT))
        output = result.stdout + result.stderr
        code = result.returncode
    except subprocess.TimeoutExpired as error:
        output, code = "timed out after " + str(TIMEOUT) + " s: " + str(error.stderr or "")[-1000:], None
    # Tag the HTTP requests this run caused, so each agent is judged on its own.
    lines = log_path("http").read_text().splitlines() if log_path("http").exists() else []
    tagged = [json.loads(l) for l in lines]
    for record in tagged[before:]:
        record.setdefault("agent_run", label)
    log_path("http").write_text("".join(json.dumps(r) + "\n" for r in tagged))
    return code, output


def judge_q17(output):
    # Q17: the collision probe and the session must see the same servers
    # with -C on a trusted nested folder. Otherwise a managed server whose
    # name only the session sees is merged into that entry field by field
    # (F12).
    probe_failed = "mcpServers not passed to codex" in output
    started = any(r.get("event") == "started" for r in records("codex-stdio"))
    if probe_failed or not started:
        return ("Q17: probe and session agree on the nested folder's server", False,
                "not comparable: " + ("the collision probe failed" if probe_failed
                                      else "the session started no MCP servers") + " (see the output)")
    probe_saw = ("mcpServers " + json.dumps(Q17_NAME) + " skipped for codex") in output
    native = [r for r in records("codex-q17-native") if r.get("event") == "started"]
    managed = [r for r in records("codex-q17-managed") if r.get("event") == "started"]
    merged = any(r.get("MCP_FIXTURE_VAR") == "native" for r in managed)
    session_saw = bool(native) or merged
    detail = ("probe " + ("saw" if probe_saw else "did not see") + " it, session " + ("loaded" if session_saw
              else "did not load") + " it (native started: " + str(bool(native)) + ", managed started: "
              + str(bool(managed)) + (", merged into the native entry" if merged else "") + ")")
    name = "Q17: probe and session agree on the nested folder's server"
    if not probe_saw and not session_saw:
        # Nothing shown either way: outstanding, not a pass.
        return name, None, detail + "; the nested configuration was not loaded, so this is untested: trust the " \
            "folder once with " + Q17_TRUST
    # The strong case: the probe saw it, so the managed copy was skipped,
    # and only the folder's own server started, unmerged.
    return name, probe_saw and session_saw and bool(native) and not managed, detail


def version(agent):
    try:
        out = subprocess.run([agent, "--version"], capture_output=True, text=True, timeout=30)
        return (out.stdout or out.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "unknown"


def main():
    if os.environ.get("SANDBOX_RUNTIME") == "1":
        sys.exit("smoke-agents: run on the host, never inside a sandbox")
    prepare_project()
    approve = subprocess.run([PYTHON, "-I", str(LAUNCHER), "project", "approve", "--project", str(PROJECT)])
    if approve.returncode != 0:
        sys.exit("smoke-agents: the smoke project is not approved")
    log_path("http").unlink(missing_ok=True)
    server = subprocess.Popen([PYTHON, "-I", str(FIXTURES / "mcp_http_fixture.py"), str(log_path("http")), str(PORT)])
    results = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "project": str(PROJECT), "agents": {}}
    try:
        time.sleep(1)
        if server.poll() is not None:
            # Another process (a fixture left running by hand) may hold the
            # port and write the same log: the HTTP checks would then judge
            # requests this run's fixture never saw.
            sys.exit("smoke-agents: the HTTP fixture did not start (is port " + str(PORT) + " in use? "
                     "lsof -nP -iTCP:" + str(PORT) + " -sTCP:LISTEN), or set SRT_AGENT_SMOKE_PORT")
        for agent in AGENTS:
            if agent not in SELECTED or shutil.which(agent) is None:
                why = "not selected" if agent not in SELECTED else "not installed"
                results["agents"][agent] = {"status": "OUTSTANDING", "reason": why}
                continue
            code, output = run_agent(agent)
            checks = judge(agent)
            if agent == "codex":
                q17_code, q17_output = run_agent("codex", Q17_COMMAND, label="codex-q17",
                                                 logs=("codex-q17-native", "codex-q17-managed", "codex-stdio"))
                checks.append(judge_q17(q17_output))
                if not checks[-1][1]:
                    output += "\n--- Q17 run (exit " + str(q17_code) + ") ---\n" + q17_output
            # A check is True (passed), False (failed) or None (could not be
            # shown here: outstanding, not a pass).
            failed = any(passed is False for _, passed, _ in checks)
            ok = not failed and all(passed for _, passed, _ in checks)
            status = "FAIL" if failed else ("PASS" if ok else "OUTSTANDING")
            results["agents"][agent] = {"status": status, "version": version(agent), "exit": code,
                                        "checks": [{"check": c, "ok": p, "detail": d} for c, p, d in checks],
                                        "output_tail": None if ok else output[-2000:]}
    finally:
        server.terminate()
        server.wait()
    (PROJECT / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print()
    for agent, result in results["agents"].items():
        if "reason" in result:  # not run
            print(agent.ljust(7) + result["status"] + "  (" + result["reason"] + ": release check still outstanding)")
        else:
            print(agent.ljust(7) + result["status"] + "  " + result["version"]
                  + ("  (a check below could not be shown: release check still outstanding)"
                     if result["status"] == "OUTSTANDING" else ""))
        for check in result.get("checks", []):
            print("    " + {True: "ok  ", False: "FAIL", None: "----"}[check["ok"]] + "  " + check["check"] + ": "
                  + check["detail"])
        if result["status"] == "FAIL":
            print("    (an agent that isn't signed in here makes no model call, so file-dependent checks such as "
                  "LSP can't pass: sign it in with /usr/bin/python3 -I " + str(LAUNCHER) + " run --project " + str(PROJECT)
                  + " " + agent + ")")
        if result.get("output_tail"):
            print("    agent output (tail):\n" + "\n".join("      " + l for l in result["output_tail"].splitlines()))
    print("\nRecorded in " + str(PROJECT / "results.json"))
    outstanding = [a for a, r in results["agents"].items() if r["status"] == "OUTSTANDING"]
    if outstanding:
        print("OUTSTANDING (not a pass): " + ", ".join(outstanding))
    sys.exit(1 if any(r["status"] == "FAIL" for r in results["agents"].values()) else 0)


if __name__ == "__main__":
    main()

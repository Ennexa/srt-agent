"""Tests for mcpServers and lspServers: validation, merging, approval, the
per-launch dir and the Claude, Codex and pi adapters, against a scratch
account home with fake binaries. Nothing is launched: os.execve is caught.

Run: make test   (or: /usr/bin/python3 -I tests/test_srt_agent_servers.py)
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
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


class Launched(Exception):
    pass


class ServersTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = self.base / "home"
        self.config = self.home / ".config/srt-agent"
        (self.config / "groups/tool").mkdir(parents=True)
        self.global_config = {"network": {"allowedDomains": ["example.com"]}}
        self.write_global()
        self.bindir = self.base / "bin"
        self.bindir.mkdir()
        for name in ("srt", "claude", "codex", "pi", "dsh", "agy"):
            (self.bindir / name).write_text("#!/bin/sh\n")
            (self.bindir / name).chmod(0o755)
        self.project = self.base / "proj"
        (self.project / ".git").mkdir(parents=True)
        self.write_project({})
        self.sa = load_launcher()
        self.sa.account_home = lambda: self.home
        self.sa.find_binary = lambda binary, agent, project: str(self.bindir / binary)
        self.sa.temp_base = lambda: self.base / "sa-tmp"
        real_short_tmp = self.sa.short_tmp
        self.sa.short_tmp = lambda root, kind, name, target, create=True: real_short_tmp(
            root, kind, name, target, create=False)
        # Approval prompts are covered by the approval tests below.
        self.sa.require_approval = lambda *args, **kwargs: "none"
        cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, cwd)

    # helpers

    def write_global(self, **extra):
        (self.config / "config.jsonc").write_text(json.dumps({**self.global_config, **extra}))

    def write_group(self, name, data):
        path = self.config / "groups" / (name + ".jsonc")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))

    def write_project(self, extra):
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({"filesystem": {}, **extra}))

    def state(self):
        settings = self.config / "config.jsonc"
        _, grants, data, raw = self.sa.project_permissions(self.project, settings)
        return grants, data, raw, self.sa.load_base_policy(self.project, settings, removals=grants["remove"])

    def merged(self, kind="mcpServers"):
        grants, _, _, policy = self.state()
        return self.sa.merge_servers(policy, grants)[0][kind]

    def show(self, agent="claude", forwarded=()):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", agent] + (["--"] + list(forwarded) if forwarded else []))
        return json.loads(out.getvalue())

    def run_agent(self, agent, forwarded=(), probe=None):
        # (argv after the agent binary, stderr), stopping at os.execve.
        captured = {}

        def execve(path, command, env):
            captured["command"], captured["env"] = command, env
            raise Launched()
        err = io.StringIO()
        patches = [mock.patch.object(self.sa.os, "execve", execve)]
        if probe is not None:
            patches.append(mock.patch.object(self.sa, "run_codex_probe", probe))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            stack.enter_context(contextlib.redirect_stderr(err))
            with self.assertRaises(Launched):
                self.sa.main(["run", agent] + (["--"] + list(forwarded) if forwarded else []))
        self.launch_env = captured["env"]
        command = captured["command"]
        executable = str(self.bindir / agent)
        return command[command.index(executable) + 1:], err.getvalue()

    def home_of(self, agent):
        return self.sa.project_storage_path(self.project) / "agents" / agent / "home"

    def agent_root(self, agent):
        return self.sa.project_storage_path(self.project) / "agents" / agent

    def launch_root(self, agent):
        base, relative = self.sa.launch_root(self.project, agent)
        return base / relative

    def launch_dirs(self, agent):
        root = self.launch_root(agent)
        return sorted(root.iterdir()) if root.is_dir() else []


class ValidationTest(ServersTest):
    def refused(self, servers, message, kind="mcpServers"):
        self.write_project({kind: servers})
        with self.assertRaisesRegex(RuntimeError, message):
            self.merged(kind)

    def test_the_validation_table(self):
        cases = [
            ({"bad name": {"command": "x"}}, "may use only letters"),
            ({"a-b": {"command": "x"}, "a_b": {"command": "y"}}, "are the same name"),
            ({"x": {"command": "x", "shell": True}}, "does not support shell"),
            ({"x": {}}, "exactly one of command"),
            ({"x": {"command": "a", "url": "https://h.example/"}}, "exactly one of command"),
            ({"x": {"command": ""}}, "command must be a nonempty string"),
            ({"x": {"command": "a", "args": "b"}}, "args must be an array"),
            ({"x": {"command": "a", "args": [1]}}, r"args\[0\] must be"),
            ({"x": {"command": "a", "env": {"1BAD": "v"}}}, "variable names"),
            ({"x": {"command": "a", "env": {"OK": 1}}}, "env.OK must be"),
            ({"x": {"command": "a\u0000b"}}, "without NUL"),
            ({"x": {"command": "${SRT_AGENT_PROJECT_CACHE_PATH}/../escape"}}, "inside the cache folder"),
            ({"x": {"command": "a", "args": ["${SRT_AGENT_PROJECT_CACHE_PATH}/../outside"], "agents": ["codex"]}}, "inside the cache folder"),
            ({"x": {"command": "a", "env": {"A": "${SRT_AGENT_PROJECT_CACHE_PATH}/../o"}}}, "inside the cache folder"),
            ({"x": {"command": "a", "cwd": "${SRT_AGENT_PROJECT_CACHE_PATH}/.."}}, "inside the cache folder"),
            ({"x": {"url": "ftp://h.example/"}}, "http:// or https://"),
            ({"x": {"url": "https://h.example/", "args": []}}, "args is for command servers"),
            ({"x": {"command": "a", "bearerTokenEnvVar": "TOKEN"}}, "for url servers"),
            ({"x": {"url": "https://h.example/", "bearerTokenEnvVar": "SRT_TOKEN"}}, "launcher can pass"),
            ({"x": {"url": "https://h.example/", "bearerTokenEnvVar": "DYLD_X"}}, "launcher can pass"),
            ({"x": {"command": "a", "agents": []}}, "nonempty array of agent names"),
            ({"x": {"command": "a", "agents": ["Claude"]}}, "nonempty array of agent names"),
            ({"x": {"command": "a", "agents": ["dsh", "deepseek"]}}, "names an agent twice"),
            ({"x": {"command": "a", "agents": ["nosuch"]}}, "unknown agent \"nosuch\""),
        ]
        for servers, message in cases:
            with self.subTest(servers=servers):
                self.refused(servers, message)

    def test_lsp_entries(self):
        self.refused({"ra": {"command": "rust-analyzer"}}, "extensionToLanguage is required", "lspServers")
        self.refused({"ra": {"command": "x", "extensionToLanguage": {"rs": "rust"}}}, "file extensions", "lspServers")
        self.refused({"ra": {"command": "x", "extensionToLanguage": {".rs": "rust"}, "cwd": "/"}},
                     "does not support cwd", "lspServers")

    def test_a_valid_entry_and_the_expansions(self):
        self.write_project({"mcpServers": {"tool": {"command": "~/bin/tool", "args": ["~/x", "${SRT_AGENT_PROJECT_CACHE_PATH}/db", "$HOME"],
                                                    "env": {"A": "~/a"}, "cwd": "${SRT_AGENT_PROJECT_CACHE_PATH}"}}})
        grants, _, _, policy = self.state()
        plan = self.sa.server_plan(self.project, policy, grants, "codex")
        config = plan["load"]["mcpServers"][0]["config"]
        cache = str(self.sa.project_cache_dir(self.project))
        self.assertEqual(config["command"], str(self.home / "bin/tool"))
        self.assertEqual(config["args"], [str(self.home / "x"), cache + "/db", "$HOME"])  # nothing else expands
        self.assertEqual((config["env"], config["cwd"]), ({"A": str(self.home / "a")}, cache))

    def test_unknown_top_level_keys_stay_refused(self):
        self.write_project({"mcpServer": {}})
        with self.assertRaisesRegex(RuntimeError, "does not support mcpServer"):
            self.state()

    def test_agent_groups_cannot_hold_servers_yet(self):
        self.write_group("agent/claude", {"mcpServers": {"x": {"command": "x"}}})
        with self.assertRaisesRegex(RuntimeError, "agent groups support only"):
            self.show()

    def test_custom_agents_can_name_a_style(self):
        self.write_global(agents={"mine": {"binary": "dsh", "mcp": {"style": "codex"}}})
        self.write_project({"mcpServers": {"x": {"command": "x", "agents": ["mine"]}}})
        grants, _, _, policy = self.state()
        self.assertEqual(self.sa.server_plan(self.project, policy, grants, "mine")["load"]["mcpServers"][0]["name"], "x")
        self.write_global(agents={"mine": {"binary": "dsh", "mcp": {"style": "nope"}}})
        with self.assertRaisesRegex(RuntimeError, "agents.mine.mcp must be"):
            self.state()
        self.write_global(agents={"claude": {"mcp": {"style": "codex"}}})
        with self.assertRaisesRegex(RuntimeError, "supports only"):
            self.state()
        self.write_global(agents={"dsh": {"homeEnv": {"OTHER_HOME": ".other"}}})
        with self.assertRaisesRegex(RuntimeError, "supports only"):
            self.state()

    def test_custom_agent_predating_a_builtin_stays_valid(self):
        # agents.agy and agents.antigravity were valid custom agents before
        # agy became a built-in; they must not block every launch.
        agents = {"agy": {"binary": "agy", "homeEnv": {"AGY_HOME": ".agy"}, "mcp": {"style": "claude"}},
                  "antigravity": {"binary": "agy"}}
        self.write_global(agents=agents)
        self.write_project({"mcpServers": {"x": {"command": "x"}}})
        grants, _, _, policy = self.state()
        self.assertEqual(self.sa.server_plan(self.project, policy, grants, "agy")["load"]["mcpServers"][0]["name"], "x")
        profile = self.sa.agent_profile("agy", self.sa.validate_agents(agents))
        self.assertEqual(profile["homeEnv"], {"AGY_HOME": ".agy"})
        self.assertIn("cloudcode-pa.googleapis.com", profile["allowedDomains"])
        self.assertEqual(self.sa.canonical_agent("antigravity"), "antigravity")


class RefusedValuesTest(ServersTest):
    def plan(self, agent):
        grants, _, _, policy = self.state()
        return self.sa.server_plan(self.project, policy, grants, agent)

    def test_each_adapter_refuses_what_its_agent_would_reinterpret(self):
        servers = {
            "args-dollar": {"command": "s", "args": ["${MCP_FIXTURE_VAR}", "!echo x"]},
            "env-dollar": {"command": "s", "env": {"V": "${HOME}"}},
            "env-bang": {"command": "s", "env": {"V": "!echo x"}},
            "with-cwd": {"command": "s", "cwd": "/tmp"},
        }
        self.write_project({"mcpServers": servers})
        loaded = {agent: [i["name"] for i in self.plan(agent)["load"]["mcpServers"]] for agent in ("claude", "codex", "pi")}
        self.assertEqual(loaded["claude"], ["env-bang"])  # ${ anywhere, and cwd, refused
        self.assertEqual(loaded["codex"], list(servers))  # nothing known
        self.assertEqual(loaded["pi"], ["args-dollar", "with-cwd"])  # args are literal (F21b)
        notices = self.plan("claude")["notices"]
        self.assertIn('mcpServers "with-cwd" skipped for claude: claude does not support cwd for MCP servers', notices)
        self.assertIn('mcpServers "args-dollar" skipped for claude: claude would expand ${ in args[0]', notices)
        self.assertIn('mcpServers "env-bang" skipped for pi: pi would run env.V as a command (it starts with !)',
                      self.plan("pi")["notices"])

    def test_naming_an_agent_that_cannot_load_it_is_an_error_at_approval_and_launch(self):
        self.write_project({"mcpServers": {"x": {"command": "s", "cwd": "/tmp", "agents": ["claude"]}}})
        grants, data, raw, policy = self.state()
        with self.assertRaisesRegex(RuntimeError, 'mcpServers "x" .*names claude in agents, but claude does not support cwd'):
            self.sa.check_server_targets(self.project, policy, grants)
        launcher = load_launcher()  # the real require_approval, which checks before any prompt
        launcher.account_home = lambda: self.home
        with self.assertRaisesRegex(RuntimeError, "does not support cwd"), \
                mock.patch.dict(os.environ, {"SANDBOX_RUNTIME": "0"}):
            launcher.require_approval(self.project, self.project / ".srt-agent.jsonc", raw, data, grants, policy)
        with self.assertRaisesRegex(RuntimeError, "does not support cwd"):
            self.show("codex")  # every launch, whichever agent

    def test_lsp_for_agents_without_lsp(self):
        self.write_project({"lspServers": {"ra": {"command": "ra", "extensionToLanguage": {".rs": "rust"}}}})
        self.assertEqual(self.plan("codex")["notices"],
                         ['lspServers "ra" skipped for codex: codex has no LSP support in srt-agent'])
        self.assertEqual(self.plan("dsh")["notices"], ['lspServers "ra" skipped for dsh: dsh has no LSP support in srt-agent'])
        self.write_project({"lspServers": {"ra": {"command": "ra", "extensionToLanguage": {".rs": "rust"},
                                                  "agents": ["pi"]}}})
        with self.assertRaisesRegex(RuntimeError, "pi has no LSP support"):
            self.show("claude")  # checked for every agent at every launch, not just the one starting

    def test_dsh_has_no_adapter(self):
        self.write_project({"mcpServers": {"x": {"command": "s"}}})
        self.assertEqual(self.plan("dsh")["notices"], ['mcpServers "x" skipped for dsh: dsh has no MCP support in srt-agent'])
        self.assertEqual(self.plan("agy")["notices"], ['mcpServers "x" skipped for agy: agy has no MCP support in srt-agent'])


class MergeTest(ServersTest):
    def test_layers_apply_in_order_and_replace_whole_entries(self):
        self.write_global(mcpServers={"shared": {"command": "global", "env": {"A": "1"}}, "only-global": {"command": "g"}})
        self.write_group("tool/one", {"mcpServers": {"shared": {"command": "one"}, "from_one": {"command": "1"}}})
        self.write_group("tool/two", {"mcpServers": {"from-one": {"command": "two"}}})
        self.write_project({"extends": ["tool/one", "tool/two"], "mcpServers": {"own": {"command": "p"}}})
        merged = self.merged()
        self.assertEqual(merged["shared"], {"name": "shared", "source": "via group tool/one", "config": {"command": "one"}})
        # Canonical names: tool/two's from-one replaces tool/one's from_one, whole.
        self.assertEqual((merged["from_one"]["name"], merged["from_one"]["config"]), ("from-one", {"command": "two"}))
        self.assertEqual(merged["only_global"]["source"], "global config")
        self.assertEqual(merged["own"]["source"], None)

    def test_remove_drops_inherited_names(self):
        self.write_global(mcpServers={"github": {"command": "gh"}})
        self.write_group("tool/one", {"mcpServers": {"solid": {"command": "s"}}})
        self.write_project({"extends": ["tool/one"], "remove": {"mcpServers": ["github", "solid"]},
                            "mcpServers": {"solid": {"command": "mine"}}})
        merged = self.merged()
        self.assertEqual(list(merged), ["solid"])  # removed, then the project's own applies
        self.assertEqual(merged["solid"]["config"], {"command": "mine"})

    def test_removing_an_undefined_name_is_an_error(self):
        self.write_project({"remove": {"mcpServers": ["nothing"]}})
        with self.assertRaisesRegex(RuntimeError, 'remove.mcpServers names "nothing", which no earlier layer'):
            self.merged()
        self.write_project({"remove": {"lspServers": ["bad name"]}})
        with self.assertRaisesRegex(RuntimeError, "server names"):
            self.state()

    def test_a_group_can_remove_what_an_earlier_layer_defined(self):
        self.write_global(mcpServers={"github": {"command": "gh"}})
        self.write_group("restricted", {"remove": {"mcpServers": ["github"]}})
        self.write_project({"extends": ["restricted"]})
        self.assertEqual(self.merged(), {})

    def test_list_removals_are_unchanged(self):
        self.write_global(mcpServers={"github": {"command": "gh"}})
        self.write_project({"remove": {"mcpServers": ["github"], "network": {"allowedDomains": ["example.com"]}}})
        grants, _, _, policy = self.state()
        self.assertEqual(grants["remove"], {"network": {"allowedDomains": ["example.com"]}})
        self.assertNotIn("example.com", policy["effective_configuration"]["network"]["allowedDomains"])


class ApprovalTest(ServersTest):
    def changes(self, before, after, global_before=None, global_after=None):
        if global_before is not None:
            self.write_global(**global_before)
        self.write_project(before)
        grants, data, _, policy = self.state()
        previous = {"configuration": data, "base_configuration": policy["configuration"],
                    "summary": self.sa.approval_summary(policy, grants)}
        if global_after is not None:
            self.write_global(**global_after)
        self.write_project(after)
        grants, data, _, policy = self.state()
        return self.sa.approval_changes(self.project, previous, data, grants, policy)

    def test_prompt_lines_rank_and_credit_servers(self):
        self.write_group("tool/solidcraft-app", {"mcpServers": {"solidcraft-app": {
            "command": "sh", "args": ["-c", "exec solidcraft-cli mcp --connect 127.0.0.1:7878"]}}})
        changes = self.changes({}, {"extends": ["tool/solidcraft-app"]})
        line = [c for c in changes if "mcpServer" in c["text"]]
        self.assertEqual(len(line), 1)
        self.assertEqual((line[0]["level"], line[0]["sign"], line[0]["source"]), ("medium", "+", "via group tool/solidcraft-app"))
        self.assertEqual(line[0]["text"],
                         'mcpServer "solidcraft-app": sh -c "exec solidcraft-cli mcp --connect 127.0.0.1:7878"')
        rendered = self.sa.render_change(line[0], False)
        self.assertIn("MEDIUM  + mcpServer", rendered)
        self.assertIn("(via group tool/solidcraft-app)", rendered)

    def test_changed_is_medium_removed_is_low(self):
        changed = self.changes({"mcpServers": {"x": {"command": "a"}}}, {"mcpServers": {"x": {"command": "b"}}})
        self.assertEqual([(c["level"], c["sign"], c["text"]) for c in changed if "mcpServer" in c["text"]],
                         [("medium", "~", 'mcpServer "x": a → b')])
        removed = self.changes({"lspServers": {"ra": {"command": "ra", "extensionToLanguage": {".rs": "rust"}}}}, {})
        self.assertEqual([(c["level"], c["sign"]) for c in removed if "lspServer" in c["text"]], [("low", "-")])
        dropped = self.changes({}, {"remove": {"mcpServers": ["gh"]}}, {"mcpServers": {"gh": {"command": "gh"}}},
                               {"mcpServers": {"gh": {"command": "gh"}}})
        line = [c for c in dropped if "mcpServer" in c["text"]][0]
        self.assertEqual((line["level"], line["source"]), ("low", "project remove"))
        self.assertFalse([c for c in dropped if "mcpServers" in c["text"]])  # no generic remove.* line

    def test_different_definitions_never_look_the_same(self):
        changed = self.changes({"mcpServers": {"x": {"command": "node", "args": ["cwd", "/tmp"]}}},
                               {"mcpServers": {"x": {"command": "node", "cwd": "/tmp"}}})
        line = [c["text"] for c in changed if "mcpServer" in c["text"]]
        self.assertEqual(line, ['mcpServer "x": node cwd /tmp → node cwd="/tmp"'])
        tricky = self.changes({}, {"mcpServers": {"y": {"command": "node", "args": ['cwd="/tmp"']}}})
        self.assertIn('node "cwd=\\"/tmp\\""', [c["text"] for c in tricky if "mcpServer" in c["text"]][0])
        renamed = self.changes({"mcpServers": {"my-server": {"command": "a"}}},
                               {"mcpServers": {"my_server": {"command": "a"}}})
        self.assertEqual([c["text"] for c in renamed if "mcpServer" in c["text"]],
                         ['mcpServer "my-server" → "my_server": a → a'])

    def test_values_are_json_escaped(self):
        changes = self.changes({}, {"mcpServers": {"x": {"command": "\x1b[2Jfake", "env": {"A": "\x1b"}}}})
        text = self.sa.render_approval(self.project, "settings changed", changes, False)
        self.assertNotIn("\x1b", text)
        self.assertIn("\\u001b", text)

    def test_the_identity_binds_meaning_not_comments(self):
        settings = self.config / "config.jsonc"
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        grants, data, raw, policy = self.state()
        first = self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", raw, grants, policy)
        commented = b"// a comment\n" + raw
        (self.project / ".srt-agent.jsonc").write_bytes(commented)
        grants, _, raw, policy = self.state()
        self.assertEqual(self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", raw, grants, policy),
                         first)
        self.write_project({"mcpServers": {"x": {"command": "b"}}})
        grants, _, raw, policy = self.state()
        self.assertNotEqual(self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", raw, grants,
                                                     policy), first)
        # A group file change is bound through its digest, like other group content.
        self.write_group("tool/x", {"mcpServers": {"g": {"command": "a"}}})
        self.write_project({"extends": ["tool/x"]})
        grants, _, raw, policy = self.state()
        before = self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", raw, grants, policy)
        self.write_group("tool/x", {"mcpServers": {"g": {"command": "b"}}})
        grants, _, raw, policy = self.state()
        self.assertNotEqual(self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", raw, grants,
                                                     policy), before)
        self.assertTrue(settings.is_file())

    def test_no_servers_leave_records_unchanged(self):
        grants, _, _, policy = self.state()
        self.assertNotIn("servers", grants)
        summary = self.sa.approval_summary(policy, grants)
        self.assertFalse(set(summary) & {"mcpServers", "lspServers"})


class ShowTest(ServersTest):
    def test_empty_fields_without_servers(self):
        result = self.show()
        self.assertEqual((result["mcp_servers"], result["lsp_servers"]), ([], []))
        self.assertNotIn("server_notices", result)
        flat = json.dumps(result["policy"])
        self.assertNotIn(".srt-agent\"", flat.replace(".srt-agent.jsonc", ""))

    def test_show_lists_targets_translation_and_skips(self):
        self.write_project({"mcpServers": {"web": {"url": "https://mcp.example.com/", "bearerTokenEnvVar": "WEB_TOKEN"},
                                           "local": {"command": "s", "cwd": "/tmp"}}})
        result = self.show("claude")
        web, local = result["mcp_servers"]
        self.assertEqual(web["agents"], {"agy": "skipped: agy has no MCP support in srt-agent",
                                         "claude": "passed", "codex": "passed", "dsh": "skipped: dsh has no MCP support "
                                         "in srt-agent", "pi": "passed"})
        self.assertEqual(web["translation"], {"type": "http", "url": "https://mcp.example.com/",
                                              "headers": {"Authorization": "Bearer ${WEB_TOKEN}"}})
        self.assertEqual(web["collisions"], "checked at launch")
        self.assertEqual(local["agents"]["claude"], "skipped: claude does not support cwd for MCP servers")
        self.assertNotIn("translation", local)
        self.assertIn("--mcp-config=<launch dir created at launch>/mcp.json", result["command"])
        codex = self.show("codex")
        self.assertEqual(codex["mcp_servers"][0]["translation"],
                         ["-c", 'mcp_servers.web.url="https://mcp.example.com/"',
                          "-c", 'mcp_servers.web.bearer_token_env_var="WEB_TOKEN"'])
        self.assertEqual(codex["mcp_collision_probe"]["timeout_seconds"], 10)
        self.assertEqual(codex["mcp_collision_probe"]["command"][-3:], ["mcp", "list", "--json"])

    def test_show_writes_no_launch_dir(self):
        self.write_project({"mcpServers": {"x": {"command": "s"}}})
        self.show("claude")
        self.assertEqual(self.launch_dirs("claude"), [])


class CodexTest(ServersTest):
    def test_toml_encoding_of_tricky_values(self):
        values = ['say "hi"', "two words", "$HOME and ${X}", "back\\slash", "tab\tnew\nline", "naïve ✓", "\x7f\x01", "🙂"]
        flags = self.sa.codex_flags([{"name": "t", "config": {"command": "c", "args": values, "env": {"K": "v\"1"}}}])
        self.assertEqual(flags[:2], ["-c", 'mcp_servers.t.command="c"'])
        args = flags[3].split("=", 1)[1]
        self.assertTrue(all(32 <= ord(c) < 127 for c in args))  # ASCII only
        self.assertIn('"\\U0001F642"', args)
        # TOML basic-string escapes are JSON's, apart from \U for astral characters.
        decoded = json.loads(args.replace('"\\U0001F642"', '"\\ud83d\\ude42"'))
        self.assertEqual(decoded, values)
        self.assertEqual(flags[5], 'mcp_servers.t.env={K = "v\\"1"}')

    def test_config_arguments_are_forwarded_in_order(self):
        args = ["-p", "prof", "--model", "o3", "-c", "a=1", "--enable", "x", "exec", "-C", "sub", "--config=b=2",
                "-cc=3", "--disable=y", "--cd=d", "--", "-c", "after"]
        self.assertEqual(self.sa.codex_config_args(args),
                         ["-p", "prof", "-c", "a=1", "--enable", "x", "-C", "sub", "--config=b=2", "-cc=3",
                          "--disable=y", "--cd=d"])

    def test_the_probe_runs_in_the_folder_the_session_works_in(self):
        # Q17: codex mcp list missed a trusted nested folder's servers with
        # -C alone, so the probe also runs in the -C folder, and gets -C as
        # an absolute path resolved where the session starts: a relative
        # -C sub must never become sub/sub.
        (self.project / "sub/sub").mkdir(parents=True)
        (self.project / "sub/deeper").mkdir()
        arguments = self.sa.codex_probe_arguments
        sub = str(self.project / "sub")
        self.assertEqual(arguments([], self.project), ([], self.project))
        self.assertEqual(arguments(["-C", "sub"], self.project), (["-C", sub], self.project / "sub"))
        self.assertEqual(arguments(["-p", "x", "-Csub", "--cd=sub/deeper"], self.project),
                         (["-p", "x", "-C" + sub, "--cd=" + sub + "/deeper"], self.project / "sub/deeper"))  # last wins
        self.assertEqual(arguments(["-C", sub], self.base), (["-C", sub], self.project / "sub"))
        self.assertEqual(arguments(["-C", "missing"], self.project),
                         (["-C", str(self.project / "missing")], self.project))  # Codex reports it
        self.write_project({"mcpServers": {"m": {"command": "node"}}})
        seen = {}

        def probe(command, env, cwd, timeout=10):
            seen["cwd"], seen["command"] = cwd, command
            return [], None, 0.1
        self.run_agent("codex", ["-C", "sub", "exec", "hi"], probe=probe)
        self.assertEqual(seen["cwd"], sub)
        self.assertEqual(seen["command"][-5:], ["-C", sub, "mcp", "list", "--json"])
        self.assertNotIn(sub + "/sub", " ".join(seen["command"]))

    def test_probe_output_parsing(self):
        parse = self.sa.parse_codex_list
        self.assertEqual(parse('[{"name": "a", "enabled": false}, {"name": "b"}]'), ["a", "b"])
        self.assertEqual(parse('{"servers": [{"name": "a"}]}'), ["a"])
        self.assertEqual(parse("[]"), [])
        for garbled in ("not json", '[{"id": 1}]', '"x"', "{\"servers\": 3}", "[" * 100000 + "]" * 100000):
            self.assertIsNone(parse(garbled), garbled)

    def test_failing_slow_and_garbled_probes(self):
        run = self.sa.run_codex_probe
        names, problem, _ = run(["/bin/sh", "-c", "echo boom >&2; exit 3"], dict(os.environ), str(self.project))
        self.assertEqual((names, problem), (None, 'it exited with status 3: "boom"'))
        names, problem, seconds = run(["/bin/sleep", "5"], dict(os.environ), str(self.project), timeout=0.5)
        self.assertEqual((names, problem), (None, "it did not finish within 0.5 s"))
        self.assertLess(seconds, 4)
        names, problem, _ = run(["/bin/echo", "hello"], dict(os.environ), str(self.project))
        self.assertEqual((names, problem), (None, "its output was not the server list it should print"))
        names, problem, _ = run(["/bin/echo", '[{"name": "x"}]'], dict(os.environ), str(self.project))
        self.assertEqual((names, problem), (["x"], None))

    def probe(self, names=(), problem=None):
        return lambda command, env, cwd, timeout=10: (None if problem else list(names), problem, 0.1)

    def test_stdio_inherits_managed_and_runtime_names_after_probe(self):
        self.write_project({"setEnv": {"CUSTOM_RUNTIME": "private-value"},
                            "mcpServers": {"app": {"command": "java"},
                                           "browser": {"command": "node", "env": {"npm_config_cache": "/cache"}},
                                           "web": {"url": "https://example.com/"},
                                           "taken": {"command": "skip"}}})
        with mock.patch.dict(os.environ, {"HOST_TOKEN": "secret"}):
            self.write_global(passEnv=["HOST_TOKEN"])
            args, _ = self.run_agent("codex", ["exec", "hi"], probe=self.probe(["taken"]))
        # Keep the mocked exec in this process even when unittest runs in a terminal.
        env = self.launch_env.copy()
        env.pop("SRT_AGENT_PTY", None)
        self.assertIn("HOST_TOKEN", json.loads(env["SRT_AGENT_CHILD_ENV"]))
        env["NEW_RUNTIME_PROXY"] = "proxy-secret"
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
                sys, "argv", ["-c", "codex"] + args), mock.patch.object(os, "execvpe", side_effect=Launched) as run:
            with self.assertRaises(Launched):
                exec(self.sa.EXEC_CODE, {})
            _, argv, child = run.call_args[0]
            self.assertNotIn("SRT_AGENT_CODEX_MCP", child)
            self.assertEqual(child["NEW_RUNTIME_PROXY"], "proxy-secret")
        self.assertEqual(argv[5:], args)
        self.assertEqual(argv[1:5:2], ["-c", "-c"])
        forwarded = dict(arg.split("=", 1) for arg in argv[2:5:2])
        for server in ("app", "browser"):
            names = json.loads(forwarded["mcp_servers." + server + ".env_vars"])
            self.assertIn("CUSTOM_RUNTIME", names)
            self.assertIn("NEW_RUNTIME_PROXY", names)
            self.assertNotIn("HOST_TOKEN", names)
            self.assertEqual("NPM_CONFIG_CACHE" in names, server == "app")
        for value in ("private-value", "proxy-secret"):
            self.assertNotIn(value, str(argv))

    def test_codex_gets_c_overrides_before_the_forwarded_arguments(self):
        self.write_project({"mcpServers": {"m": {"command": "node", "args": ["s.js"]}}})
        argv, err = self.run_agent("codex", ["exec", "hi"], probe=self.probe())
        self.assertEqual(argv, ["-c", 'mcp_servers.m.command="node"', "-c", 'mcp_servers.m.args=["s.js"]',
                                "--no-daemon", "exec", "hi"])
        self.assertEqual(err, "")
        self.assertEqual(self.launch_dirs("codex"), [])  # nothing written for Codex

    def test_a_native_disabled_server_with_the_same_name_is_kept(self):
        self.write_project({"mcpServers": {"github": {"command": "gh"}, "other": {"command": "o"}}})
        # codex mcp list --json reports disabled servers too: the name is taken.
        argv, err = self.run_agent("codex", [], probe=self.probe(["github"]))
        self.assertNotIn('mcp_servers.github.command="gh"', argv)
        self.assertIn('mcp_servers.other.command="o"', argv)
        self.assertIn('srt-agent: mcpServers "github" skipped for codex: codex already has a server with that name '
                      "(codex mcp list)", err)
        self.write_project({"mcpServers": {"git-hub": {"command": "gh", "agents": ["codex"]}}})
        with self.assertRaisesRegex(RuntimeError, "names codex in agents, but codex already has"):
            self.run_agent("codex", [], probe=self.probe(["git_hub"]))  # canonical names collide

    def test_a_failed_probe_passes_no_managed_servers(self):
        self.write_project({"mcpServers": {"m": {"command": "node"}}})
        argv, err = self.run_agent("codex", ["--help"], probe=self.probe(problem="it did not finish within 10 s"))
        self.assertEqual(argv, ["--no-daemon", "--help"])
        self.assertIn("mcpServers not passed to codex: cannot confirm their names are free: codex mcp list failed: "
                      "it did not finish within 10 s", err)

    def test_the_probe_runs_in_the_sandbox_with_the_forwarded_configuration(self):
        self.write_project({"mcpServers": {"m": {"command": "node"}}})
        seen = {}

        def probe(command, env, cwd, timeout=10):
            seen["command"], seen["env"] = command, env
            return [], None, 0.25
        self.run_agent("codex", ["-p", "prof", "-c", "x=1", "mcp", "add", "u", "--", "echo"], probe=probe)
        command = seen["command"]
        self.assertEqual(command[:3], [str(self.bindir / "srt"), "--settings", command[2]])
        self.assertTrue(command[2].endswith(".json"))  # the launch's own policy file
        self.assertEqual(command[command.index(str(self.bindir / "codex")):],
                         [str(self.bindir / "codex"), "--no-daemon", "-p", "prof", "-c", "x=1", "mcp", "list", "--json"])
        # The probe itself never gets a terminal.
        names, _, _ = self.sa.run_codex_probe(
            ["/bin/sh", "-c", 'printf \'[{"name": "pty-%s"}]\' "$SRT_AGENT_PTY"'],
            {"PATH": "/usr/bin:/bin", "SRT_AGENT_PTY": "1"}, str(self.project))
        self.assertEqual(names, ["pty-"])
        self.assertEqual(self.show("codex")["mcp_collision_probe"]["last_measured_seconds"], 0.25)

    def test_management_commands_get_the_overrides_too(self):
        # -c is never saved (F13), so injecting before mcp add is harmless.
        self.write_project({"mcpServers": {"m": {"command": "node"}}})
        argv, _ = self.run_agent("codex", ["mcp", "add", "usr", "--", "echo", "hi"], probe=self.probe())
        self.assertEqual(argv[:2], ["-c", 'mcp_servers.m.command="node"'])
        self.assertEqual(argv[-6:], ["mcp", "add", "usr", "--", "echo", "hi"])


class ClaudeTest(ServersTest):
    def setUp(self):
        super().setUp()
        self.write_project({"mcpServers": {"solid": {"command": "sh", "args": ["-c", "x"]},
                                           "web": {"url": "https://mcp.example.com/", "bearerTokenEnvVar": "WEB_TOKEN"}},
                            "lspServers": {"rust-analyzer": {"command": "rust-analyzer",
                                                             "extensionToLanguage": {".rs": "rust"}}}})

    def test_flags_go_before_a_prompt_and_before_mcp_list(self):
        argv, err = self.run_agent("claude", ["fix the bug"])
        launch = self.launch_dirs("claude")[-1]
        self.assertEqual(argv, ["--mcp-config=" + str(launch / "mcp.json"), "--plugin-dir", str(launch / "lsp-plugin"),
                                "fix the bug"])
        self.assertIn("WEB_TOKEN is not set in the sandbox", err)
        argv, _ = self.run_agent("claude", ["mcp", "list"])
        self.assertEqual(argv[3:], ["mcp", "list"])
        self.assertTrue(argv[0].startswith("--mcp-config="))  # one value: mcp stays a subcommand (F10)
        argv, _ = self.run_agent("claude", ["--help"])
        self.assertEqual(argv[1:], ["--plugin-dir", argv[2], "--help"])

    def test_the_generated_files(self):
        self.run_agent("claude", [])
        launch = self.launch_dirs("claude")[0]
        self.assertEqual(json.loads((launch / "mcp.json").read_text()), {"mcpServers": {
            "solid": {"command": "sh", "args": ["-c", "x"]},
            "web": {"type": "http", "url": "https://mcp.example.com/",
                    "headers": {"Authorization": "Bearer ${WEB_TOKEN}"}}}})
        plugin = json.loads((launch / "lsp-plugin/.claude-plugin/plugin.json").read_text())
        self.assertEqual(plugin["lspServers"], {"rust-analyzer": {"command": "rust-analyzer",
                                                                  "extensionToLanguage": {".rs": "rust"}}})
        self.assertEqual(oct((launch / "mcp.json").stat().st_mode & 0o777), "0o400")
        owner = json.loads((launch / "owner").read_text())
        self.assertEqual(owner["pid"], os.getpid())

    def test_the_launch_dir_is_readable_and_outside_every_writable_folder(self):
        with contextlib.redirect_stderr(io.StringIO()):
            values = self.sa.prepare("claude", self.project, self.config / "config.jsonc",
                                     require_project_approval=False, launch_files=True)
        policy = json.loads(Path(values[2]).read_text())
        launch = values[7]["launch_dir"]
        self.assertEqual(launch.parent, self.launch_root("claude"))  # srt-agent's state folder, not the home
        state = str(self.home / ".local/state/srt-agent")
        self.assertIn(state, policy["filesystem"]["denyWrite"])  # every policy write-denies it
        self.assertIn(str(launch), policy["filesystem"]["allowRead"])
        writable = [e["path"] if isinstance(e, dict) else e for e in policy["filesystem"]["allowWrite"]]
        self.assertFalse([w for w in writable if launch.is_relative_to(w) or launch.resolve().is_relative_to(w)])
        others = [p for p in policy["filesystem"]["allowRead"] if "/launch/" in str(p) and str(p) != str(launch)]
        self.assertEqual(others, [])  # only its own launch dir

    def test_a_whole_home_write_grant_cannot_reach_launch_dirs(self):
        # --allow-home with a home project's allowWrite ".": the grant is the
        # real home, but the state folder holding launch dirs stays
        # write-denied (denyWrite beats allowWrite in srt).
        (self.home / ".srt-agent.jsonc").write_text(json.dumps({
            "filesystem": {"allowRead": ["."], "allowWrite": ["."]}, "mcpServers": {"x": {"command": "a"}}}))
        with contextlib.redirect_stderr(io.StringIO()):
            values = self.sa.prepare("claude", self.home, self.config / "config.jsonc", require_project_approval=False,
                                     allow_home=True, launch_files=True)
        policy = json.loads(Path(values[2]).read_text())
        launch = values[7]["launch_dir"]
        writable = [e["path"] if isinstance(e, dict) else e for e in policy["filesystem"]["allowWrite"]]
        self.assertIn(str(self.home), writable)  # the whole-home grant is there
        denied = [Path(e["path"] if isinstance(e, dict) else e) for e in policy["filesystem"]["denyWrite"]]
        self.assertTrue([d for d in denied if launch.is_relative_to(d)], "launch dir must be under a denied folder")

    def test_exec_and_check_get_no_launch_dir(self):
        with contextlib.redirect_stderr(io.StringIO()):
            values = self.sa.prepare("claude", self.project, self.config / "config.jsonc", require_project_approval=False)
        self.assertIsNone(values[7]["launch_dir"])
        self.assertEqual(self.launch_dirs("claude"), [])

    def test_names_claude_already_has_are_skipped(self):
        config = self.home_of("claude") / ".claude"
        config.mkdir(parents=True)
        (config / ".claude.json").write_text(json.dumps({"mcpServers": {"solid": {}},
                                                         "projects": {str(self.project): {"mcpServers": {"web": {}}}}}))
        argv, err = self.run_agent("claude", [])
        self.assertNotIn("--mcp-config=", " ".join(argv))
        self.assertIn('mcpServers "solid" skipped for claude: claude already has a server with that name', err)
        self.assertIn('mcpServers "web" skipped for claude', err)
        (config / ".claude.json").write_text("{}")
        (self.project / ".mcp.json").write_text(json.dumps({"mcpServers": {"solid": {"command": "x"}}}))
        argv, err = self.run_agent("claude", [])
        self.assertIn('"solid" skipped for claude: claude already has a server with that name (' + str(self.project), err)
        launch = Path(argv[0].split("=", 1)[1]).parent
        self.assertEqual(list(json.loads((launch / "mcp.json").read_text())["mcpServers"]), ["web"])

    def test_an_unparsable_config_passes_no_managed_servers(self):
        config = self.home_of("claude") / ".claude"
        config.mkdir(parents=True)
        (config / ".claude.json").write_text("{broken")
        argv, err = self.run_agent("claude", ["hi"])
        self.assertNotIn("--mcp-config", " ".join(argv))
        self.assertIn("--plugin-dir", argv)  # LSP servers are not MCP names
        self.assertIn("mcpServers not passed to claude: cannot confirm their names are free", err)
        (config / ".claude.json").unlink()
        (config / ".claude.json").symlink_to(self.base / "elsewhere.json")
        argv, err = self.run_agent("claude", [])
        self.assertIn("cannot confirm their names are free", err)
        self.write_project({"mcpServers": {"solid": {"command": "sh", "agents": ["claude"]}}})
        with self.assertRaisesRegex(RuntimeError, "cannot confirm the name is free"):
            self.run_agent("claude", [])


class PiTest(ServersTest):
    def setUp(self):
        super().setUp()
        self.write_project({"mcpServers": {"probe": {"command": "node", "args": ["${MCP_FIXTURE_VAR}", "!echo x"],
                                                     "env": {"MCP_FIXTURE_VAR": "fixture"}},
                                           "web": {"url": "https://mcp.example.com/", "bearerTokenEnvVar": "WEB_TOKEN"}}})

    def test_the_extension_and_its_data(self):
        argv, _ = self.run_agent("pi", ["-p", "hello"])
        launch = self.launch_dirs("pi")[0]
        self.assertEqual(argv, ["-e", str(launch / "pi-mcp.js"), "-p", "hello"])
        self.assertEqual((launch / "pi-mcp.js").read_text(), self.sa.PI_EXTENSION)
        self.assertEqual(json.loads((launch / "pi-mcp.json").read_text()), {"mcpServers": {
            "probe": {"command": "node", "args": ["${MCP_FIXTURE_VAR}", "!echo x"], "env": {"MCP_FIXTURE_VAR": "fixture"}},
            "web": {"url": "https://mcp.example.com/", "headers": {"Authorization": "Bearer ${WEB_TOKEN}"}}}})
        self.assertIn("registerMcpServer", self.sa.PI_EXTENSION)
        self.assertNotIn("project_trust", self.sa.PI_EXTENSION)

    def test_no_servers_no_files_no_flag(self):
        self.write_project({})
        argv, _ = self.run_agent("pi", ["-p", "hello"])
        self.assertEqual(argv, ["-p", "hello"])
        self.assertEqual(self.launch_dirs("pi"), [])

    def test_no_mcp_and_no_extensions(self):
        for option in ("--no-mcp", "--no-extensions", "-ne"):
            with self.subTest(option=option):
                argv, err = self.run_agent("pi", [option, "-p", "hi"])
                self.assertEqual(argv, [option, "-p", "hi"])
                self.assertEqual(err.count("srt-agent:"), 1)
                self.assertIn("mcpServers not passed to pi: " + option, err)

    def test_the_same_text_after_double_dash_is_a_prompt(self):
        argv, err = self.run_agent("pi", ["-p", "--", "--no-mcp"])
        self.assertEqual(argv[0], "-e")
        self.assertEqual(argv[2:], ["-p", "--", "--no-mcp"])
        self.assertNotIn("not passed", err)

    def test_management_commands_get_no_extension(self):
        # pi recognises its commands only as the first argument.
        for forwarded in (["mcp", "list"], ["install", "npm:x"], ["fix the bug"], ["--agent-dir", "/x", "mcp", "list"]):
            with self.subTest(forwarded=forwarded):
                argv, err = self.run_agent("pi", forwarded)
                self.assertEqual(argv, forwarded)
                self.assertIn("may be a pi command", err)
        argv, _ = self.run_agent("pi", ["--help"])
        self.assertEqual(argv[0], "-e")
        argv, _ = self.run_agent("pi", ["--agent-dir", "/x", "-p", "hi"])
        self.assertEqual(argv[0], "-e")

    def test_collision_reads_follow_no_links(self):
        elsewhere = self.base / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": {"command": "x"}}}))
        (self.project / ".pi").symlink_to(elsewhere)
        _, err = self.run_agent("pi", ["-p", "x"])
        self.assertNotIn("pi uses its own server", err)
        (self.project / ".pi").unlink()
        (self.project / ".mcp.json").symlink_to(elsewhere / "mcp.json")
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        argv, err = self.run_agent("claude", [])
        self.assertIn("mcpServers not passed to claude: cannot confirm their names are free", err)
        self.assertNotIn("--mcp-config", " ".join(argv))

    def test_deeply_nested_config_files_take_the_fallback(self):
        nested = "[" * 100000 + "]" * 100000  # RecursionError in json, not ValueError
        (self.project / ".pi").mkdir()
        (self.project / ".pi/mcp.json").write_text(nested)
        argv, _ = self.run_agent("pi", ["-p", "x"])  # best-effort read: no crash
        self.assertEqual(argv[0], "-e")
        (self.project / ".mcp.json").write_text(nested)
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        argv, err = self.run_agent("claude", [])
        self.assertIn("mcpServers not passed to claude: cannot confirm their names are free", err)
        self.assertIn("nested too deeply", err)
        self.assertNotIn("--mcp-config", " ".join(argv))

    def test_a_folder_where_a_config_file_should_be_skips_instead_of_failing(self):
        (self.project / ".pi").mkdir()
        (self.project / ".pi/mcp.json").mkdir()  # a folder, not a file
        argv, _ = self.run_agent("pi", ["-p", "x"])  # best-effort: no crash, servers still passed
        self.assertEqual(argv[0], "-e")
        (self.project / ".mcp.json").mkdir()
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        argv, err = self.run_agent("claude", [])
        self.assertIn("mcpServers not passed to claude: cannot confirm their names are free", err)
        self.assertIn("is not a regular file", err)

    def test_its_own_server_of_the_same_name_is_reported_not_skipped(self):
        agent_dir = self.home_of("pi") / ".pi/agent"
        agent_dir.mkdir(parents=True)
        (agent_dir / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": {"command": "mine"},
                                                                        "web": {"enabled": False}}}))
        argv, err = self.run_agent("pi", ["-p", "x"])
        self.assertIn('mcpServers "probe": pi uses its own server of that name from ' + str(agent_dir / "mcp.json"), err)
        self.assertNotIn('"web": pi uses', err)  # enabled-only: not a definition
        self.assertEqual(argv[0], "-e")


class LaunchDirTest(ServersTest):
    def test_overlapping_launches_keep_their_own_files(self):
        self.write_project({"mcpServers": {"first": {"command": "a"}}})
        first_argv, _ = self.run_agent("claude", [])
        first = Path(first_argv[0].split("=", 1)[1])
        before = first.read_bytes()
        self.write_project({"mcpServers": {"second": {"command": "b"}}})
        second_argv, _ = self.run_agent("claude", [])
        second = Path(second_argv[0].split("=", 1)[1])
        self.assertNotEqual(first.parent, second.parent)
        self.assertEqual(first.read_bytes(), before)  # owned by this live process: kept, untouched
        self.assertIn('"second"', second.read_text())

    def owner(self, directory, pid, start):
        os.chmod(directory, 0o700)
        (directory / "owner").chmod(0o600)
        (directory / "owner").write_text(json.dumps({"pid": pid, "start": start}))

    def test_clean_up_keeps_live_owners_and_removes_gone_or_reused_ones(self):
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        for _ in range(4):
            self.run_agent("claude", [])
        live, dead, reused, unchecked = self.launch_dirs("claude")
        child = subprocess.Popen(["/usr/bin/true"])
        child.wait()
        self.owner(dead, child.pid, "Thu Jan  1 00:00:00 1970")
        self.owner(reused, os.getpid(), "Thu Jan  1 00:00:00 1970")  # same ID, another start time
        (unchecked / "owner").chmod(0o600)
        (unchecked / "owner").write_text("not json")
        planted = self.launch_root("claude") / "notes"
        planted.mkdir()
        # ps may be unavailable (it is inside srt-agent's own sandbox): pin
        # this process's start time, as recorded in the live dir's owner.
        start = json.loads((live / "owner").read_text())["start"]
        if start == "unknown":
            start = "Mon Dec  7 10:00:00 2026"
            self.owner(live, os.getpid(), start)
        real = self.sa.process_start
        with mock.patch.object(self.sa, "process_start",
                               lambda pid: start if pid == os.getpid() else real(pid)):
            self.sa.cleanup_launch_dirs(*self.sa.launch_root(self.project, "claude"))
        remaining = self.launch_dirs("claude")
        self.assertIn(live, remaining)
        self.assertIn(unchecked, remaining)
        self.assertIn(planted, remaining)  # not a launch dir name: left alone
        self.assertNotIn(dead, remaining)
        self.assertNotIn(reused, remaining)

    def test_clean_up_never_follows_links(self):
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        self.run_agent("claude", [])
        launch = self.launch_dirs("claude")[0]
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "keep").write_text("keep")
        os.chmod(launch, 0o700)
        (launch / "link").symlink_to(outside)
        self.owner(launch, 2 ** 22 + 12345, "x")  # no such process
        self.sa.cleanup_launch_dirs(*self.sa.launch_root(self.project, "claude"))
        self.assertFalse(launch.exists())
        self.assertEqual((outside / "keep").read_text(), "keep")

    def test_a_planted_link_stops_the_launch_dir(self):
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        self.run_agent("claude", [])
        parent = self.launch_root("claude")
        shutil.rmtree(parent)
        parent.symlink_to(self.base)
        with self.assertRaisesRegex(RuntimeError, "Refusing a symlink"):
            self.run_agent("claude", [])

    def test_nothing_is_written_to_the_agent_home(self):
        self.write_project({"mcpServers": {"x": {"command": "a"}}})
        self.run_agent("claude", [])
        self.assertFalse((self.home_of("claude") / ".srt-agent").exists())
        denied = self.show()["policy"]["filesystem"]["denyWrite"]
        self.assertFalse([d for d in denied if ".srt-agent" in str(d) and not str(d).endswith(".srt-agent.jsonc")])

if __name__ == "__main__":
    unittest.main()

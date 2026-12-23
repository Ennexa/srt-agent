"""Tests for the srt-agent launcher's policy building, against a scratch
account home with fake srt and claude binaries. Nothing is launched.

Run: make test   (or: /usr/bin/python3 -I tests/test_srt_agent_launcher.py)
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import time
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / "bin" / "srt-agent"
COMMAND_LINE_TOOLS = Path("/Library/Developer/CommandLineTools")


def load_launcher():
    loader = importlib.machinery.SourceFileLoader("srt_agent", str(SCRIPT))
    spec = importlib.util.spec_from_loader("srt_agent", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class LauncherTest(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.home = self.base / "home"
        self.config = self.home / ".config/srt-agent"
        (self.config / "home/common/.config").mkdir(parents=True)
        (self.config / "config.jsonc").write_text(json.dumps({"network": {"allowedDomains": ["example.com"]}}))
        (self.config / "home/common/.config/x.txt").write_text("hello")
        bindir = self.base / "bin"
        bindir.mkdir()
        for name in ("srt", "claude"):
            (bindir / name).write_text("#!/bin/sh\n")
            (bindir / name).chmod(0o755)
        self.project = self.base / "proj"
        (self.project / ".git").mkdir(parents=True)
        self.write_project({})
        self.sa = load_launcher()
        self.sa.account_home = lambda: self.home
        self.sa.find_binary = lambda binary, agent, project: str(bindir / binary)
        # Real launches create folders and aliases in /tmp; keep tests out of it.
        self.real_temp_base = self.sa.temp_base
        self.sa.temp_base = lambda: self.base / "sa-tmp"
        real_short_tmp = self.sa.short_tmp
        self.sa.short_tmp = lambda root, kind, name, target, create=True: real_short_tmp(
            root, kind, name, target, create=False)
        cwd = os.getcwd()
        os.chdir(self.project)
        self.addCleanup(os.chdir, cwd)

    def write_project(self, extra):
        (self.project / ".srt-agent.jsonc").write_text(json.dumps({"filesystem": {}, **extra}))

    def tree(self):
        return sorted(str(p.relative_to(self.base)) for p in self.base.rglob("*"))

    def show(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "claude"])
        return json.loads(out.getvalue())

    def launch(self):
        with contextlib.redirect_stderr(io.StringIO()):
            return self.sa.prepare("claude", self.project, self.config / "config.jsonc",
                                   require_project_approval=False)

    def test_host_run_files_of_submodules_worktrees_and_devbox_are_write_denied(self):
        git = self.project / ".git"
        (git / "modules/sub/modules/inner/objects").mkdir(parents=True)
        (git / "modules/sub/config").write_text("")
        (git / "modules/sub/modules/inner/HEAD").write_text("")
        (git / "worktrees/wt").mkdir(parents=True)
        (git / "worktrees/wt/gitdir").write_text("")
        denied = {str(p) for p in self.sa.host_exec_protections(self.project)}
        for path in ("modules/sub/config", "modules/sub/hooks", "modules/sub/modules/inner/config",
                     "modules/sub/modules/inner/hooks", "worktrees/wt/config.worktree"):
            self.assertIn(str(git / path), denied)
        self.assertNotIn(str(git / "modules/sub/modules/inner/objects/config"), denied)
        self.assertIn(str(self.project / "devbox.json"), denied)

    def test_a_linked_git_folder_is_denied_under_its_real_spelling(self):
        real = self.base / "elsewhere.git"
        (self.project / ".git").rmdir()
        real.mkdir()
        (self.project / ".git").symlink_to(real)
        denied = {str(p) for p in self.sa.host_exec_protections(self.project)}
        self.assertIn(str(real / "config"), denied)
        self.assertIn(str(real / "hooks"), denied)

    def test_notify_script_arguments_are_write_denied(self):
        script = self.base / "scripts/notify.sh"
        config = json.loads((self.config / "config.jsonc").read_text())
        (self.config / "config.jsonc").write_text(json.dumps(
            {**config, "notify": {"command": ["/bin/sh", str(script), "--title", str(self.base)]}}))
        deny = [entry if isinstance(entry, str) else entry["path"]
                for entry in self.show()["policy"]["filesystem"]["denyWrite"]]
        self.assertIn(str(script), deny)  # even before it exists
        self.assertNotIn("--title", deny)
        self.assertNotIn(str(self.base), deny)  # a folder argument is not a program

    def test_prepend_args_ignore_text_after_an_agent_side_separator(self):
        (self.base / "bin/codex").write_text("#!/bin/sh\n")
        (self.base / "bin/codex").chmod(0o755)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "codex", "--", "exec", "--", "--no-daemon"])
        command = json.loads(out.getvalue())["command"]
        self.assertEqual(command.count("--no-daemon"), 2)

    def test_agent_binary_and_home_env_values_are_checked_up_front(self):
        for spec, message in (({"binary": ".."}, "bare executable"),
                              ({"binary": "x", "homeEnv": {"X_HOME": "a\0b"}}, "relative paths")):
            with self.assertRaisesRegex(RuntimeError, message):
                self.sa.validate_agents({"mine": spec})

    def test_show_writes_nothing(self):
        before = self.tree()
        result = self.show()
        self.assertEqual(self.tree(), before)
        self.assertEqual(result["template_files"], [".config/x.txt"])
        self.assertEqual(result["command"][2], "<policy file written at launch>")

    def show_command(self, argv):
        self.sa.temp_base = self.real_temp_base  # --show: creates nothing; socket paths must fit
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.sa.main(argv)
        return json.loads(out.getvalue())["command"], err.getvalue()

    def test_unsafe_passes_the_agents_bypass_flag(self):
        command, _ = self.show_command(["run", "--show", "--unsafe", "claude", "--", "--model", "x"])
        self.assertEqual(command[-2:], ["--model", "x"])
        self.assertIn("--allow-dangerously-skip-permissions", command)
        self.assertNotIn("--allow-dangerously-skip-permissions", self.show()["command"])
        # Already forwarded: not added twice.
        command, _ = self.show_command(["run", "--show", "--unsafe", "claude", "--",
                                        "--allow-dangerously-skip-permissions"])
        self.assertEqual(command.count("--allow-dangerously-skip-permissions"), 1)

    def messaging_scope_for(self, argv):
        self.sa.temp_base = self.real_temp_base  # --show: creates nothing; socket paths must fit
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(argv)
        return json.loads(out.getvalue())["cross_session_messaging"]["scope"]

    def test_temp_paths_avoid_the_tmp_symlink_and_fit_sockets(self):
        # The sandbox may deny /tmp itself (a symlink to /private/tmp), so
        # everything is spelled through /private/tmp.
        self.sa.temp_base = self.real_temp_base
        tmp = "/private/tmp"
        for scope in ("project", "global"):
            with self.subTest(scope=scope):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.sa.main(["run", "--show", "--cross-session-messaging", scope, "claude"])
                shown = json.loads(out.getvalue())
                self.assertTrue(shown["cross_session_messaging"]["directory"].startswith(tmp + "/"), shown)
        environment = shown["environment"]
        self.assertTrue(environment["TMPDIR"].startswith(tmp + "/srt-agent-" + str(os.getuid()) + "/"), environment["TMPDIR"])
        self.assertEqual(environment["XDG_RUNTIME_DIR"], environment["TMPDIR"] + "/run")
        self.assertEqual(shown["temporary_files"], environment["TMPDIR"])
        # --check binds a socket there: its path must fit macOS's 103 bytes
        # for the longest agent name, whatever the uid.
        name = "a" * 24
        self.assertTrue(self.sa.AGENT_NAME.match(name))
        self.assertFalse(self.sa.AGENT_NAME.match(name + "a"))
        probe = re.search(r'"(srt-check-)" \+ os\.urandom\((\d+)\)\.hex\(\) \+ "(\.sock)"', self.sa.CHECK_CODE)
        with mock.patch.object(os, "getuid", lambda: 4294967295):
            runtime = str(self.sa.agent_temp(self.project, name, create=False) / "run")
        longest = runtime + "/" + probe[1] + "0" * (2 * int(probe[2])) + probe[3]
        self.assertIn("srt-agent-4294967295/", longest)
        self.assertLessEqual(len(longest), 103, longest)

    def test_the_temp_folder_is_private_and_kept_from_other_agents(self):
        result = self.launch()
        policy, temp = json.loads(Path(result[2]).read_text()), result[5]
        self.assertEqual(temp.parent, self.base / "sa-tmp")
        for folder in (temp.parent, temp, temp / "run"):
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700, folder)
        self.assertFalse((result[12] / "tmp").exists())
        rules = policy["filesystem"]
        self.assertIn(str(temp), rules["allowRead"])
        self.assertIn(str(temp), rules["allowWrite"])
        # Makes srt refuse replacing temp itself with a link.
        self.assertIn(str(temp / ".launcher-anchor"), rules["denyWrite"])
        codex = str(self.sa.agent_temp(self.project, "codex", create=False))
        self.assertIn(codex, rules["denyWrite"])
        self.assertNotIn(codex, rules["allowRead"])
        # Another project's agent of the same name has its own.
        self.assertNotEqual(self.sa.agent_temp(self.base / "other", "claude", create=False), temp)

    def test_tmpdir_can_stay_in_the_storage(self):
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "setEnv": {"TMPDIR": "${SRT_AGENT_STORAGE_PATH}/tmp"}}))
        result = self.launch()
        policy, env, temp, agent_root = json.loads(Path(result[2]).read_text()), result[3], result[5], result[12]
        self.assertEqual(temp, agent_root / "tmp")
        self.assertEqual(temp.stat().st_mode & 0o777, 0o700)
        for name in ("TMPDIR", "TMP", "TEMP", "CLAUDE_CODE_TMPDIR"):
            self.assertEqual(env[name], str(temp), name)
        # Sockets keep the short path.
        runtime = self.sa.agent_temp(self.project, "claude", create=False)
        self.assertEqual(env["XDG_RUNTIME_DIR"], str(runtime / "run"))
        for folder in (temp, runtime):
            self.assertIn(str(folder), policy["filesystem"]["allowRead"])
            self.assertIn(str(folder), policy["filesystem"]["allowWrite"])
            self.assertIn(str(folder / ".launcher-anchor"), policy["filesystem"]["denyWrite"])
        self.assertNotIn("SRT_AGENT_STORAGE_PATH", json.dumps([policy, env]))
        # Each agent gets its own, also from a project file, and messaging works.
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}}))
        self.write_project({"setEnv": {"TMPDIR": "${SRT_AGENT_STORAGE_PATH}/tmp"}})
        self.assertEqual(self.launch()[5], agent_root / "tmp")
        self.assertEqual(self.messaging_scope_for(
            ["run", "--show", "--cross-session-messaging", "project", "claude"]), "project")

    def test_a_project_can_go_back_to_the_default_temp_folder(self):
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "setEnv": {"TMPDIR": "${SRT_AGENT_STORAGE_PATH}/tmp"}}))
        self.write_project({"setEnv": {"TMPDIR": "${SRT_AGENT_TEMP_PATH}"}})
        result = self.launch()
        env, temp = result[3], result[5]
        self.assertEqual(temp, self.sa.agent_temp(self.project, "claude", create=False))
        for name in ("TMPDIR", "TMP", "TEMP", "CLAUDE_CODE_TMPDIR"):
            self.assertEqual(env[name], str(temp), name)
        rules = json.loads(Path(result[2]).read_text())["filesystem"]
        self.assertNotIn("SRT_AGENT_TEMP_PATH", json.dumps([rules, env]))
        self.assertFalse((result[12] / "tmp").exists())

    def test_anchors_keep_the_temp_folders_from_the_nightly_cleanup(self):
        for _ in range(2):  # a second launch finds them there
            result = self.launch()
        denied = json.loads(Path(result[2]).read_text())["filesystem"]["denyWrite"]
        for folder in (result[5], result[5] / "run"):
            anchor = folder / ".launcher-anchor"
            self.assertTrue(anchor.is_symlink())  # neither a file nor an empty folder
            # A target nobody can create, so srt protects the link itself.
            self.assertTrue(os.readlink(anchor).startswith("/var/empty/"))
            self.assertIn(str(anchor), denied)

    def test_the_temp_placeholders_name_only_the_agents_own_folders(self):
        for name, value in (("TMPDIR", "${SRT_AGENT_STORAGE_PATH}"), ("TMPDIR", "${SRT_AGENT_STORAGE_PATH}/home"),
                            ("TMPDIR", "${SRT_AGENT_STORAGE_PATH}/tmp/../home"),
                            ("TMPDIR", "${SRT_AGENT_STORAGE_PATH}/../codex/tmp"), ("TMPDIR", "/tmp"),
                            ("TMPDIR", "/private/tmp"), ("TMPDIR", "/private/tmp/x"),
                            ("TMPDIR", "${SRT_AGENT_TEMP_PATH}/.."), ("TMPDIR", "${SRT_AGENT_TEMP_PATH}/x"),
                            ("OTHER", "${SRT_AGENT_TEMP_PATH}"),
                            ("OTHER", "${SRT_AGENT_STORAGE_PATH}/tmp")):
            with self.subTest(name=name, value=value):
                self.write_project({"setEnv": {name: value}})
                with self.assertRaisesRegex(RuntimeError, "may only be set to|unknown"):
                    self.show()

    def test_a_planted_temp_folder_is_refused(self):
        # Anyone can create names in /tmp.
        target = self.base / "elsewhere"
        target.mkdir()
        (self.base / "sa-tmp").symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "Refusing a symlink"):
            self.launch()
        (self.base / "sa-tmp").unlink()
        (self.base / "sa-tmp").mkdir()
        temp = self.sa.agent_temp(self.project, "claude", create=False)
        temp.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "Refusing a symlink"):
            self.launch()
        temp.unlink()
        uid = os.getuid()
        with mock.patch.object(os, "getuid", lambda: uid + 1), self.assertRaisesRegex(RuntimeError, "not owned by you"):
            self.sa.agent_temp(self.project, "claude")
        self.assertEqual(list(target.iterdir()), [])

    def test_grants_over_the_temp_folders_are_refused(self):
        self.sa.temp_base = self.real_temp_base
        own = "srt-agent-" + str(os.getuid())
        for grant in ("/tmp", "/private/tmp", "/tmp/" + own, "/private/tmp/" + own + "/0123456789abcdef-codex"):
            with self.subTest(grant=grant):
                (self.config / "config.jsonc").write_text(json.dumps(
                    {"network": {}, "filesystem": {"allowRead": [grant]}}))
                with self.assertRaisesRegex(RuntimeError, "overlaps agent storage, temp folders or srt-agent's state"):
                    self.show()
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "filesystem": {"allowRead": ["/private/tmp/mine"]}}))
        self.show()

    def test_grants_over_the_state_folder_are_refused(self):
        # allowRead beats denyRead: a grant covering ~/.local/state/srt-agent
        # would expose approval records, launch folders and proxy logs.
        state = self.home / ".local/state/srt-agent"
        (state / "approvals").mkdir(parents=True)
        (self.home / ".local/state/other").mkdir()
        (self.home / "state-link").symlink_to(state)
        refused = "overlaps agent storage, temp folders or srt-agent's state"
        for name in ("allowRead", "allowWrite"):
            for grant in ("~/.local/state", "~/.local/state/srt-agent", "~/.local/state/srt-agent/launch",
                          "~/.local/state/srt-agent/approvals/x.json", "~/state-link", "~/.local/state/sr*"):
                with self.subTest(layer="global", name=name, grant=grant):
                    (self.config / "config.jsonc").write_text(json.dumps(
                        {"network": {}, "filesystem": {name: [grant]}}))
                    with self.assertRaisesRegex(RuntimeError, refused):
                        self.show()
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "filesystem": {"allowRead": ["~/.local/state/other"]}}))
        self.show()
        # APFS ignores case and Unicode normalization, and Seatbelt honours
        # such a spelling (E15): compare without either.
        for grant in ("~/.local/State/SRT-agent", "~/.local/STATE", "~/.LOCAL/state/srt-agent/approvals",
                      "~/.local/state/SRT-AGENT/launch", "~/.local/STATE/sr*"):
            with self.subTest(layer="global", spelling=grant):
                (self.config / "config.jsonc").write_text(json.dumps(
                    {"network": {}, "filesystem": {"allowRead": [grant]}}))
                with self.assertRaisesRegex(RuntimeError, refused):
                    self.show()
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}}))
        with self.subTest(layer="project", spelling="case"):
            self.write_project({"filesystem": {"allowRead": [str(state).upper()]}})
            with self.assertRaisesRegex(RuntimeError, refused):
                self.show()
        with self.subTest(layer="project"):
            self.write_project({"filesystem": {"allowRead": [str(state)]}})
            with self.assertRaisesRegex(RuntimeError, refused):
                self.show()
        self.write_project({})
        with self.subTest(layer="imported srt settings"):
            (self.home / ".srt-settings.json").write_text(json.dumps(
                {"network": {"allowedDomains": []}, "filesystem": {"allowRead": [str(state)]}}))
            (self.config / "config.jsonc").write_text(json.dumps(
                {"network": {}, "baseSettings": "~/.srt-settings.json"}))
            with self.assertRaisesRegex(RuntimeError, refused):
                self.show()
        (self.home / ".srt-settings.json").unlink()
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}}))
        with self.subTest(layer="group for one launch"):
            group = self.config / "groups/tool/state.jsonc"
            group.parent.mkdir(parents=True)
            group.write_text(json.dumps({"filesystem": {"allowRead": [str(state)]}}))
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaisesRegex(RuntimeError, refused):
                self.sa.main(["run", "--show", "--with-group", "tool/state", "claude"])

    def test_case_variant_grants_over_the_storage_are_refused(self):
        refused = "overlaps agent storage, temp folders or srt-agent's state"
        for grant in ("~/.local/share/SRT-agent", "~/.LOCAL/share", "~/Library/Caches/SRT-Agent"):
            with self.subTest(grant=grant):
                (self.config / "config.jsonc").write_text(json.dumps(
                    {"network": {}, "filesystem": {"allowRead": [grant]}}))
                with self.assertRaisesRegex(RuntimeError, refused):
                    self.show()

    def test_unicode_normalization_variants_of_a_root_are_refused(self):
        # A home folder named with é (NFC) granted as e + combining accent
        # (NFD): the same folder on APFS.
        home = self.home / "caf\u00e9"
        self.sa.account_home = lambda: home
        (home / ".local/state/srt-agent").mkdir(parents=True)
        (home / ".config/srt-agent").mkdir(parents=True)
        (home / ".config/srt-agent/config.jsonc").write_text(json.dumps(
            {"network": {}, "filesystem": {"allowRead": [str(self.home / "cafe\u0301/.local/state")]}}))
        with self.assertRaisesRegex(RuntimeError, "overlaps agent storage, temp folders or srt-agent's state"):
            self.show()

    def test_allow_home_still_covers_the_state_folder(self):
        (self.home / ".local/state/srt-agent").mkdir(parents=True)
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}, "filesystem": {"allowRead": ["~"]}}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "--allow-home", "claude"])
        self.assertIn(str(self.home), json.loads(out.getvalue())["policy"]["filesystem"]["allowRead"])

    def test_unsafe_turns_on_project_messaging_for_claude(self):
        self.assertEqual(self.messaging_scope_for(["run", "--show", "claude"]), "off")
        self.assertEqual(self.messaging_scope_for(["run", "--show", "--unsafe", "claude"]), "project")
        self.assertEqual(self.messaging_scope_for(["run", "--show", "--unsafe", "--no-cross-session-messaging",
                                                   "claude"]), "off")
        self.assertEqual(self.messaging_scope_for(["run", "--show", "--unsafe", "--cross-session-messaging",
                                                   "global", "claude"]), "global")
        self.assertEqual(self.messaging_scope_for(["run", "--show", "--unsafe", "claude", "--",
                                                   "--messaging-socket-path", "/x.sock"]), "off")
        for configured in ("off", "global"):
            (self.config / "config.jsonc").write_text(json.dumps(
                {"network": {}, "crossSessionMessaging": configured}))
            self.assertEqual(self.messaging_scope_for(["run", "--show", "--unsafe", "claude"]), configured)

    def test_unsafe_flag_after_agent_separator_does_not_count(self):
        command, _ = self.show_command(["run", "--show", "--unsafe", "claude", "--",
                                        "-p", "--", "--allow-dangerously-skip-permissions"])
        self.assertEqual(command.count("--allow-dangerously-skip-permissions"), 2)
        self.assertLess(command.index("--allow-dangerously-skip-permissions"), command.index("-p"))

    def test_unsafe_env_uses_set_env_handling(self):
        (self.base / "bin/mine").write_text("#!/bin/sh\n")
        (self.base / "bin/mine").chmod(0o755)
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}, "agents": {"mine": {
            "binary": "mine", "unsafeEnv": {"TMPDIR": "${SRT_AGENT_PROJECT_CACHE_PATH}/tmp", "MINE_HOME": "~/x"}}}}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "--unsafe", "mine"])
        environment = json.loads(out.getvalue())["environment"]
        self.assertNotIn("${SRT_AGENT_PROJECT_CACHE_PATH}", environment["TMPDIR"])
        self.assertEqual(environment["TMP"], environment["TMPDIR"])
        self.assertNotEqual(environment["CLAUDE_CODE_TMPDIR"], environment["TMPDIR"])  # the cache is shared
        self.assertEqual(environment["MINE_HOME"], str(self.home / "x"))

    def shown_environment(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "claude"])
        return json.loads(out.getvalue())["environment"]

    def test_cache_path_expands_inside_a_value(self):
        self.write_project({"setEnv": {"JDK_JAVA_OPTIONS": "-Xss2m -Djava.io.tmpdir=${SRT_AGENT_PROJECT_CACHE_PATH}/java",
                                       "BOTH": "${SRT_AGENT_PROJECT_CACHE_PATH}/a:${SRT_AGENT_PROJECT_CACHE_PATH}"}})
        environment = self.shown_environment()
        cache = str(self.sa.project_cache_dir(self.project))
        self.assertEqual(environment["JDK_JAVA_OPTIONS"], "-Xss2m -Djava.io.tmpdir=" + cache + "/java")
        self.assertEqual(environment["BOTH"], cache + "/a:" + cache)

    def test_cache_path_misuse_is_refused(self):
        for value, message in [
                ("-Dx=${SRT_AGENT_PROJECT_CACHE_PATH}/../escape", "inside the cache folder"),
                ("${SRT_AGENT_PROJECT_CACHE_PATH}sibling", "must be followed by"),
                ("{cache}/old", "renamed to"),
                ("${SRT_AGENT_CACHE_DIR}/typo", "unknown"),
        ]:
            with self.subTest(value=value):
                self.write_project({"setEnv": {"OPTS": value}})
                with self.assertRaisesRegex(RuntimeError, message):
                    self.shown_environment()
        self.write_project({"setEnv": {"TMPDIR": "x ${SRT_AGENT_PROJECT_CACHE_PATH}/tmp"}})
        with self.assertRaisesRegex(RuntimeError, "may only be set to"):
            self.shown_environment()

    def test_literal_braces_and_other_variables_pass_through(self):
        self.write_project({"setEnv": {"FMT": "{name}: {cache} ${HOME}"}})
        self.assertEqual(self.shown_environment()["FMT"], "{name}: {cache} ${HOME}")

    def test_unsafe_for_codex_pi_and_custom_agents(self):
        bindir = self.base / "bin"
        for name in ("codex", "pi", "dsh", "agy", "mine"):
            (bindir / name).write_text("#!/bin/sh\n")
            (bindir / name).chmod(0o755)
        command, _ = self.show_command(["run", "--show", "--unsafe", "codex"])
        self.assertEqual(command[-2:], ["--no-daemon", "--dangerously-bypass-approvals-and-sandbox"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "--unsafe", "dsh"])
        shown = json.loads(out.getvalue())
        self.assertEqual(shown["environment"]["DSH_PERMISSION_MODE"], "danger-full-access")
        self.assertFalse([part for part in shown["command"] if "danger" in part])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "dsh"])
        self.assertNotIn("DSH_PERMISSION_MODE", json.loads(out.getvalue())["environment"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "--unsafe", "agy", "--", "-c"])
        shown = json.loads(out.getvalue())
        self.assertEqual(shown["command"][-2:], ["--dangerously-skip-permissions", "-c"])
        self.assertEqual(shown["environment"]["AGY_CLI_DISABLE_AUTO_UPDATE"], "true")
        self.assertNotIn("--dangerously-skip-permissions", self.show_command(["run", "--show", "agy"])[0])
        command, _ = self.show_command(["run", "--show", "--unsafe", "pi"])
        self.assertFalse([part for part in command if "danger" in part])
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}, "agents": {"mine": {"binary": "mine"}}}))
        with self.assertRaisesRegex(RuntimeError, "unsafeArgs"):
            self.show_command(["run", "--show", "--unsafe", "mine"])
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "agents": {"mine": {"binary": "mine", "unsafeArgs": ["--yolo", "--yolo"]}}}))
        command = self.show_command(["run", "--show", "--unsafe", "mine"])[0]
        self.assertEqual((command[-1], command.count("--yolo")), ("--yolo", 1))
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "agents": {"mine": {"binary": "mine", "unsafeArgs": ["yolo"]}}}))
        with self.assertRaisesRegex(RuntimeError, "unsafeArgs must be"):
            self.show_command(["run", "--show", "mine"])

    def test_custom_agy_with_another_binary_gets_no_builtin_defaults(self):
        # agents.agy predates the built-in; pointing it at another program
        # must not hand that program agy's key, Google hosts or bypass flag.
        (self.base / "bin/other-cli").write_text("#!/bin/sh\n")
        (self.base / "bin/other-cli").chmod(0o755)
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "agents": {"agy": {"binary": "other-cli"}}}))
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "synthetic", "AGY_X": "1"}):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                self.sa.main(["run", "--show", "agy"])
            shown = json.loads(out.getvalue())
            self.assertTrue(shown["command"][-1].endswith("/other-cli"))
            for name in ("GEMINI_API_KEY", "AGY_X", "AGY_CLI_DISABLE_AUTO_UPDATE"):
                self.assertNotIn(name, shown["environment"])
            self.assertNotIn("cloudcode-pa.googleapis.com", json.dumps(shown))
            with self.assertRaisesRegex(RuntimeError, "unsafeArgs"):
                self.show_command(["run", "--show", "--unsafe", "agy"])
        # Naming agy itself keeps the built-in defaults.
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}, "agents": {"agy": {"binary": "agy"}}}))
        self.assertEqual(self.show_command(["run", "--show", "--unsafe", "agy"])[0][-1], "--dangerously-skip-permissions")

    def test_unsafe_is_for_run_only(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.sa.parse_cli(["exec", "--unsafe", "claude"])

    def test_launch_writes_the_policy_show_printed(self):
        shown = self.show()["policy"]
        values = self.launch()
        policy_path, child_env = Path(values[2]), values[3]
        self.assertEqual(json.loads(policy_path.read_text()), shown)
        self.assertEqual((Path(child_env["HOME"]) / ".config/x.txt").read_text(), "hello")

    def test_policy_always_lists_both_domain_lists(self):
        # srt 0.0.81 refuses a settings file without network.deniedDomains.
        (self.config / "config.jsonc").write_text(json.dumps({"network": {}}))
        network = self.show()["policy"]["network"]
        self.assertEqual((network["allowedDomains"], network["deniedDomains"]), ([], []))

    def test_launch_uses_the_approved_template_snapshot(self):
        policy = self.sa.load_base_policy(self.project, self.config / "config.jsonc")
        (self.config / "home/common/.config/x.txt").write_text("changed after approval")
        original = self.sa.load_base_policy
        self.sa.load_base_policy = lambda *args, **kwargs: policy
        try:
            child_env = self.launch()[3]
        finally:
            self.sa.load_base_policy = original
        self.assertEqual((Path(child_env["HOME"]) / ".config/x.txt").read_text(), "hello")

    def test_agent_passthrough_skips_the_host_env(self):
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com"]}, "passEnv": ["FAKE_PROVIDER_KEY"]}))
        os.environ["FAKE_PROVIDER_KEY"] = "secret"
        os.environ.setdefault("TERM", "xterm-256color")
        self.addCleanup(os.environ.pop, "FAKE_PROVIDER_KEY", None)
        child_env, env = self.launch()[3:5]
        self.assertNotIn("FAKE_PROVIDER_KEY", env)
        self.assertEqual(env["TERM"], os.environ["TERM"])
        agent_env = json.loads(env["SRT_AGENT_CHILD_ENV"])
        self.assertEqual(agent_env["FAKE_PROVIDER_KEY"], "secret")
        self.assertNotIn("FAKE_PROVIDER_KEY", child_env)  # --show prints child_env

    def test_project_path_must_still_resolve_to_the_approved_target(self):
        tools = self.base / "tools"
        (tools / "v1").mkdir(parents=True)
        (tools / "v2").mkdir()
        link = tools / "current"
        link.symlink_to(tools / "v1")
        self.write_project({"path": [str(link)]})
        approved = self.sa.project_permissions(self.project, self.config / "config.jsonc")
        self.assertEqual(approved[1]["launcher"]["resolved_path"], [str(tools / "v1")])
        child_env = self.launch()[3]  # unchanged target: fine, and only the target is used
        self.assertIn(str(tools / "v1"), child_env["PATH"].split(":"))
        self.assertNotIn(str(link), child_env["PATH"].split(":"))
        link.unlink()
        link.symlink_to(tools / "v2")  # retargeted after approval
        original = self.sa.project_permissions
        self.sa.project_permissions = lambda *args, **kwargs: approved
        try:
            with self.assertRaisesRegex(RuntimeError, "not the approved"):
                self.launch()
        finally:
            self.sa.project_permissions = original

    def test_oversized_file_at_a_template_path_is_backed_up_unread(self):
        child_env = self.launch()[3]
        target = Path(child_env["HOME"]) / ".config/x.txt"
        target.unlink()
        with open(target, "wb") as handle:
            handle.truncate(self.sa.TEMPLATE_FILE_LIMIT * 64)  # sparse: big, but cheap to create
        self.launch()
        self.assertEqual(target.read_text(), "hello")
        self.assertEqual(len(list(target.parent.glob("x.txt.srt-agent-backup-*"))), 1)

    def test_snapshots_stay_out_of_the_approval_identity(self):
        policy = self.sa.load_base_policy(self.project, self.config / "config.jsonc")
        self.assertIn("_template_scopes", policy)
        identity = self.sa.project_identity(self.project, self.project / ".srt-agent.jsonc", b"{}",
                                            {}, policy)
        self.assertFalse([k for k in identity["base_policy"] if k.startswith("_")])

    def test_project_cannot_turn_on_host_only_switches(self):
        for layer in ({"allowAppleEvents": True}, {"enableWeakerNestedSandbox": True},
                      {"enableWeakerNetworkIsolation": True}, {"network": {"allowAllUnixSockets": True}}):
            self.write_project(layer)
            with self.subTest(layer=layer), self.assertRaisesRegex(RuntimeError, "only in the global config"):
                self.show()

    def test_project_may_turn_them_off_and_bind_locally(self):
        self.write_project({"allowAppleEvents": False, "network": {"allowLocalBinding": True}})
        policy = self.show()["policy"]
        self.assertTrue(policy["network"]["allowLocalBinding"])
        self.assertFalse(policy["allowAppleEvents"])

    def write_global(self, network, **extra):
        (self.config / "config.jsonc").write_text(json.dumps({"network": network, **extra}))

    def test_local_ports_of_every_layer_add_up(self):
        self.assertNotIn("allowLocalPorts", self.show()["policy"]["network"])
        imported = self.home / "srt.json"
        imported.write_text(json.dumps({"network": {"allowLocalPorts": [1111]}}))
        self.write_global({"allowLocalPorts": [5432]}, baseSettings=str(imported), groups={
            "a": {"network": {"allowLocalPorts": [7878, 5432]}},
            "b": {"extends": ["a"], "network": {"allowLocalPorts": [9000]}}})
        self.write_project({"extends": ["b"], "network": {"allowLocalPorts": [3000]}})
        network = self.show()["policy"]["network"]
        self.assertEqual(network["allowLocalPorts"], [1111, 3000, 5432, 7878, 9000])
        self.assertFalse(network["allowLocalBinding"])
        self.write_project({"network": {"allowLocalBinding": True, "allowLocalPorts": [3000]},
                            "remove": {"network": {"allowLocalPorts": [5432, 1111]}}})
        network = self.show()["policy"]["network"]
        self.assertEqual(network["allowLocalPorts"], [3000])
        self.assertTrue(network["allowLocalBinding"])

    def test_bad_local_ports_are_refused_in_every_layer(self):
        for bad in ([0], [65536], ["7878"], [True], [7878.0], [[1]], 7878, {"7878": True}, None):
            network = {"allowLocalPorts": bad}
            imported = self.home / "srt.json"
            imported.write_text(json.dumps({"network": network}))
            for layer, configure in {
                    "project": lambda: self.write_project({"network": network}),
                    "global": lambda: self.write_global(network),
                    "group": lambda: self.write_global({}, groups={"a": {"network": network}}),
                    "import": lambda: self.write_global({}, baseSettings=str(imported)),
                    "remove": lambda: self.write_project({"remove": {"network": network}})}.items():
                self.write_global({})
                self.write_project({})
                configure()
                with self.subTest(layer=layer, bad=bad), self.assertRaisesRegex(RuntimeError, "must be an array"):
                    self.show()

    def test_the_srt_version_probe_gets_the_sanitized_environment(self):
        self.write_project({"network": {"allowLocalPorts": [7878]}})
        (self.config / "config.jsonc").write_text(json.dumps(
            {"network": {}, "networkApproval": {"live": True}, "passEnv": ["MY_KEY"]}))
        log = self.base / "probe.txt"
        (self.base / "bin/srt").write_text("#!/bin/sh\n/usr/bin/env >> '" + str(log) + "'\necho 0.0.84\n")
        planted = self.project / "bin"
        planted.mkdir()
        host = {"NODE_OPTIONS": "--require /planted.js", "MY_KEY": "secret",
                "PATH": str(planted) + ":" + os.environ["PATH"]}
        with mock.patch.dict(os.environ, host), \
                mock.patch.object(self.sa, "live_control_blocker", lambda *args: None):
            self.show()
        probes = log.read_text()
        self.assertEqual(probes.count("\nHOME=") + probes.startswith("HOME="), 2)  # ports, and live changes
        # --show creates no temp folder for srt, so the probe gets one that exists.
        temps = {line[len("TMPDIR="):] for line in probes.splitlines() if line.startswith("TMPDIR=")}
        self.assertEqual(temps, {os.confstr(65537)})
        for text in ("NODE_OPTIONS", "secret", "SRT_AGENT_CHILD_ENV", str(planted)):
            self.assertNotIn(text, probes)

    def test_project_lists_are_checked_before_merging_with_groups(self):
        for extends in ({}, {"extends": []}):
            for section, name in (("network", "allowLocalPorts"), ("network", "allowedDomains"),
                                  ("network", "allowUnixSockets"), ("filesystem", "allowRead")):
                for value in (123, {}, "ab"):
                    for data in ({section: {name: value}}, {"remove": {section: {name: value}}}):
                        with self.subTest(extends=extends, data=data):
                            self.write_project({**extends, **data})
                            with self.assertRaisesRegex(RuntimeError, "must be an array"):
                                self.show()
            for data in ({"network": {"allowLocalPorts": [7878, 7878.0]}},
                         {"remove": {"network": {"allowLocalPorts": [7878, 7878.0]}}}):
                with self.subTest(extends=extends, data=data):
                    self.write_project({**extends, **data})
                    with self.assertRaisesRegex(RuntimeError, "array of port numbers"):
                        self.show()

    def test_local_ports_need_a_new_enough_srt(self):
        self.write_project({"network": {"allowLocalPorts": [7878]}})
        fake = self.base / "bin/srt"
        for version, works in (("0.0.83", False), ("0.0.84", True), ("0.1.0", True)):
            fake.write_text("#!/bin/sh\necho " + version + "\n")
            with self.subTest(version=version), mock.patch.object(self.sa, "require_approval", lambda *a, **k: None), \
                    mock.patch.object(os, "execve", side_effect=InterruptedError("launched")) as launched, \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(InterruptedError if works else RuntimeError,
                                            "launched" if works else "0.0.83 is older than 0.0.84"):
                    self.sa.main(["exec", "--no-pty-isolation", "claude", "--", "true"])
                self.assertEqual(launched.called, works)

    def test_tmp_alias_kinds_never_collide(self):
        alias = lambda kind, name: self.sa.short_tmp(self.project, kind, name, None, create=False)
        self.assertNotEqual(alias("host", "claude"), alias("messaging", "claude"))

    def test_untrusted_developer_dir_stays_out_of_the_host_env(self):
        fake = self.base / "toolchain"
        fake.mkdir()
        self.write_project({"setEnv": {"DEVELOPER_DIR": str(fake)}})
        child_env, env = self.launch()[3:5]
        self.assertEqual(child_env["DEVELOPER_DIR"], str(fake))
        self.assertNotIn("DEVELOPER_DIR", env)

    @unittest.skipUnless(COMMAND_LINE_TOOLS.is_dir(), "needs the Command Line Tools")
    def test_root_owned_developer_dir_reaches_the_host_env(self):
        self.write_project({"setEnv": {"DEVELOPER_DIR": str(COMMAND_LINE_TOOLS)}})
        env = self.launch()[4]
        self.assertEqual(env["DEVELOPER_DIR"], str(COMMAND_LINE_TOOLS.resolve()))


class ApprovalPromptTest(unittest.TestCase):
    """The approval summary and its steps, without a terminal."""

    write_project = LauncherTest.write_project

    def setUp(self):
        LauncherTest.setUp(self)  # same scratch home, without rerunning its tests
        (self.home / "notes").mkdir()
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com"]},
            "groups": {
                "docker": {"network": {"allowAllUnixSockets": True,
                                       "allowUnixSockets": ["~/.docker/run/docker.sock"]}},
                "lang/node": {"network": {"allowedDomains": ["registry.npmjs.org"]}},
            }}))

    def state(self, project_data):
        self.write_project(project_data)
        settings = self.config / "config.jsonc"
        _, grants, data, _ = self.sa.project_permissions(self.project, settings)
        return grants, data, self.sa.load_base_policy(self.project, settings, removals=grants["remove"])

    def changes(self, before, after):
        grants, data, policy = self.state(before)
        previous = {"configuration": data, "base_configuration": policy["configuration"],
                    "summary": self.sa.approval_summary(policy, grants)}
        grants, data, policy = self.state(after)
        return self.sa.approval_changes(self.project, previous, data, grants, policy)

    def find(self, changes, text):
        found = [c for c in changes if text in c["text"]]
        self.assertEqual(len(found), 1, text + " in " + repr(changes))
        return found[0]

    def steps(self, changes, answers):
        replies, output, details = iter(answers), [], []
        accepted = self.sa.approval_steps(changes, lambda: next(replies, ""), output.append,
                                          lambda: details.append(1), False)
        return accepted, "".join(output), len(details)

    def test_changes_are_ranked_by_what_they_grant_and_attributed(self):
        changes = self.changes({"filesystem": {"allowWrite": ["./out"]}},
                               {"extends": ["docker", "lang/node"], "setEnv": {"FOO": "1"},
                                "filesystem": {"allowRead": ["~/notes"]}})
        switch = self.find(changes, "allowAllUnixSockets")
        self.assertEqual((switch["level"], switch["source"]), ("high", "via group docker"))
        self.assertEqual(self.find(changes, "docker.sock")["level"], "high")
        domain = self.find(changes, "registry.npmjs.org")
        self.assertEqual((domain["level"], domain["source"]), ("medium", "via group lang/node"))
        self.assertEqual(self.find(changes, '"~/notes"')["level"], "medium")
        self.assertEqual(self.find(changes, 'setEnv "FOO"')["level"], "medium")
        self.assertEqual(self.find(changes, '"./out"')["level"], "low")  # removed: tightens
        # Highest risk last, right above the questions.
        levels = [c["level"] for c in changes]
        self.assertEqual(levels, sorted(levels, key=self.sa.RISK_LEVELS.index, reverse=True))
        self.assertEqual(levels[-1], "high")
        text = self.sa.render_approval(self.project, "settings changed", changes, False)
        self.assertIn('Groups: + "docker", + "lang/node"', text)

    def test_local_ports_are_medium_and_attributed(self):
        settings = json.loads((self.config / "config.jsonc").read_text())
        settings["network"]["allowLocalPorts"] = [5432]
        settings["groups"]["app"] = {"network": {"allowLocalPorts": [7878]}}
        (self.config / "config.jsonc").write_text(json.dumps(settings))
        changes = self.changes({}, {"extends": ["app"], "remove": {"network": {"allowLocalPorts": [5432]}}})
        added = self.find(changes, "allowLocalPorts 7878")
        self.assertEqual((added["level"], added["sign"], added["source"]), ("medium", "+", "via group app"))
        self.assertIn("outside the sandbox", added["note"])
        dropped = self.find(changes, "allowLocalPorts 5432")
        self.assertEqual((dropped["level"], dropped["sign"], dropped["source"]), ("low", "-", "project remove"))
        # A first approval compares against what is inherited.
        grants, data, policy = self.state({"remove": {"network": {"allowLocalPorts": [5432]}}})
        self.find(self.sa.approval_changes(self.project, {}, data, grants, policy), "allowLocalPorts 5432")
        # Without ports the recorded permissions are what they were before.
        self.assertNotIn("allowLocalPorts", self.state({})[0])

    def test_write_inside_the_project_is_low_outside_high(self):
        changes = self.changes({}, {"filesystem": {"allowWrite": ["./out"]}})
        self.assertEqual(self.find(changes, '"./out"')["level"], "low")
        # Projects cannot grant writes outside themselves; the global config can.
        level, _ = self.sa.change_risk("allowWrite", True, str(self.home / "notes"), self.project)
        self.assertEqual(level, "high")

    def test_high_risk_needs_yes_spelled_out_each_time(self):
        changes = self.changes({}, {"extends": ["docker", "lang/node"]})
        self.assertFalse(self.steps(changes, ["yes", "y"])[0])  # second high change: y is not enough
        accepted, output, _ = self.steps(changes, ["yes", "yes", "y"])
        self.assertTrue(accepted)
        self.assertIn("HIGH-RISK change 2 of 2", output)
        self.assertIn("Approve the other changes", output)

    def test_only_high_risk_changes_skip_the_final_step(self):
        changes = self.changes({"extends": ["lang/node"]}, {"extends": ["lang/node", "docker"]})
        changes = [c for c in changes if c.get("kind") != "group"]
        accepted, output, _ = self.steps(changes, ["yes", "yes"])
        self.assertTrue(accepted)
        self.assertNotIn("[y/N/d]", output)

    def test_low_and_medium_changes_take_one_y(self):
        changes = self.changes({}, {"extends": ["lang/node"]})
        accepted, output, _ = self.steps(changes, ["y"])
        self.assertTrue(accepted)
        self.assertNotIn("HIGH-RISK", output)

    def test_d_shows_details_and_asks_again_and_eof_cancels(self):
        changes = self.changes({}, {"extends": ["lang/node"]})
        accepted, output, details = self.steps(changes, ["d", "y"])
        self.assertEqual((accepted, details, output.count("[y/N/d]")), (True, 1, 2))
        self.assertFalse(self.steps(changes, [])[0])

    def test_values_are_escaped(self):
        changes = self.changes({}, {"setEnv": {"FOO": "\x1b[2J\x1b[31mfake"}})
        text = self.sa.render_approval(self.project, "settings changed", changes, False)
        self.assertNotIn("\x1b", text)
        self.assertIn("\\u001b", text)

    def test_first_approval_shows_removed_inherited_blocks_by_their_effect(self):
        (self.home / "secrets").mkdir()
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com"], "deniedDomains": ["evil.example"]},
            "filesystem": {"denyWrite": ["~/secrets"]}}))
        self.write_project({"remove": {"filesystem": {"denyWrite": ["~/secrets"]},
                                       "network": {"deniedDomains": ["evil.example"]}}})
        settings = self.config / "config.jsonc"
        _, grants, data, _ = self.sa.project_permissions(self.project, settings)
        policy = self.sa.load_base_policy(self.project, settings, removals=grants["remove"])
        changes = self.sa.approval_changes(self.project, {}, data, grants, policy)
        block = self.find(changes, "denyWrite")
        self.assertEqual((block["level"], block["sign"], block["source"]), ("high", "-", "project remove"))
        self.assertEqual(self.find(changes, "evil.example")["level"], "medium")
        self.assertFalse([c for c in changes if "remove" in c["text"]])  # shown by effect, not as remove.*

    def test_removing_a_grant_launch_checks_refuse_does_not_block_the_prompt(self):
        # A whole-home read needs --allow-home; removed by the project, the
        # launch is fine, and so must be the prompt that describes it.
        (self.config / "config.jsonc").write_text(json.dumps({
            "network": {"allowedDomains": ["example.com"]}, "filesystem": {"allowRead": ["~"]}}))
        self.write_project({"remove": {"filesystem": {"allowRead": ["~"]}}})
        settings = self.config / "config.jsonc"
        _, grants, data, _ = self.sa.project_permissions(self.project, settings)
        policy = self.sa.load_base_policy(self.project, settings, removals=grants["remove"])
        changes = self.sa.approval_changes(self.project, {}, data, grants, policy)
        home = self.find(changes, "allowRead")
        self.assertEqual((home["level"], home["sign"], home["source"]), ("low", "-", "project remove"))

    def test_effective_home_mode_is_compared(self):
        config = json.loads((self.config / "config.jsonc").read_text())
        config["agentHome"] = "shared"
        (self.config / "config.jsonc").write_text(json.dumps(config))
        changes = self.changes({"agentHome": "isolated"}, {})
        home = self.find(changes, "agentHome")
        self.assertEqual(home["text"], 'agentHome: "isolated" → "shared"')
        self.assertEqual((home["level"], home["source"]), ("medium", "global config"))
        self.assertIn("credentials", home["note"])
        self.assertEqual(self.find(self.changes({}, {"agentHome": "isolated"}), "agentHome")["level"], "low")

    def test_setenv_is_credited_to_the_layer_that_wins(self):
        config = json.loads((self.config / "config.jsonc").read_text())
        config["groups"]["tools"] = {"setEnv": {"TOOL_MODE": "fast"}}
        config["groups"]["tools-late"] = {"setEnv": {"TOOL_MODE": "late"}}
        (self.config / "config.jsonc").write_text(json.dumps(config))
        own = self.find(self.changes({}, {"extends": ["tools"], "setEnv": {"TOOL_MODE": "slow"}}), "TOOL_MODE")
        self.assertEqual((own["text"], own["source"]), ('setEnv "TOOL_MODE": "slow"', None))
        later = self.find(self.changes({}, {"extends": ["tools", "tools-late"]}), "TOOL_MODE")
        self.assertEqual((later["text"], later["source"]), ('setEnv "TOOL_MODE": "late"', "via group tools-late"))

    def test_group_launcher_settings_are_shown_in_order(self):
        (self.home / "tools/a").mkdir(parents=True)
        (self.home / "tools/b").mkdir(parents=True)
        config = json.loads((self.config / "config.jsonc").read_text())
        config["groups"]["tools"] = {"path": ["~/tools/a"], "setEnv": {"TOOL_MODE": "fast"}}
        (self.config / "config.jsonc").write_text(json.dumps(config))
        changes = self.changes({}, {"extends": ["tools"]})
        path = self.find(changes, 'path "~/tools/a"')
        self.assertEqual((path["level"], path["source"]), ("medium", "via group tools"))
        self.assertEqual(self.find(changes, 'setEnv "TOOL_MODE"')["source"], "via group tools")
        reordered = self.changes({"path": ["~/tools/a", "~/tools/b"]}, {"path": ["~/tools/b", "~/tools/a"]})
        self.assertEqual(self.find(reordered, "path order")["level"], "medium")

    def test_ordered_settings_keep_their_order(self):
        flat = self.sa.flat_settings
        self.assertNotEqual(flat({"notify": {"command": ["/a", "x", "y"]}}),
                            flat({"notify": {"command": ["/a", "y", "x"]}}))
        self.assertEqual(flat({"passEnv": ["A", "B"]}), flat({"passEnv": ["B", "A"]}))

    def generated_tool(self):
        tool = self.base / "jdk/bin/java"
        tool.parent.mkdir(parents=True)
        tool.write_text("#!/bin/sh\n")
        tool.chmod(0o755)
        return tool

    def create_group(self, *args):
        out = io.StringIO()
        environment = {k: v for k, v in os.environ.items() if k != "SANDBOX_RUNTIME"}
        with contextlib.redirect_stdout(out), mock.patch.dict(os.environ, environment, clear=True):
            self.sa.main(["--settings", str(self.config / "config.jsonc"), "group", *args])
        return (self.config / "groups/tool/java.jsonc").read_text()

    def test_group_create_adds_tool_folder_to_path(self):
        tool = self.generated_tool()
        text = self.create_group("create", "tool/java", "--tool", str(tool))
        self.assertIn('"path": [' + json.dumps(str(tool.parent)) + "]", text)
        self.assertNotIn("srt-agent:options", text)

    def test_group_create_no_path_is_kept_by_update(self):
        tool = self.generated_tool()
        text = self.create_group("create", "tool/java", "--tool", str(tool), "--no-path")
        self.assertNotIn('"path"', text)
        self.assertIn("// srt-agent:options --no-path\n", text)
        self.assertIn(" --tool " + str(tool) + " --no-path\n", text)
        self.assertIn("// Not added to PATH (--no-path): " + str(tool.parent) + "\n", text)
        self.assertEqual(self.sa.parse_jsonc(text.encode(), "group")["filesystem"]["allowRead"], [str(tool)])
        text = self.create_group("update", "tool/java")
        self.assertNotIn('"path"', text)
        self.assertIn("// srt-agent:options --no-path\n", text)
        text = self.create_group("create", "tool/java", "--tool", str(tool), "--no-path", "--force")
        self.assertIn("// srt-agent:options --no-path\n", text)
        self.assertNotIn("--force", text)

    def test_group_update_refuses_unknown_saved_option(self):
        tool = self.generated_tool()
        text = self.create_group("create", "tool/java", "--tool", str(tool), "--no-path")
        (self.config / "groups/tool/java.jsonc").write_text(text.replace("options --no-path", "options --bogus"))
        with self.assertRaisesRegex(RuntimeError, "unknown option --bogus"):
            self.create_group("update", "tool/java")

    def test_agent_group_and_template_changes_are_medium(self):
        # Same grants as agents.<name> in config.jsonc, so the same level.
        (self.config / "groups/agent").mkdir(parents=True)
        (self.config / "groups/agent/claude.jsonc").write_text(json.dumps({"network": {"allowedDomains": ["a.example"]}}))
        grants, data, policy = self.state({})
        previous = {"configuration": data, "base_configuration": policy["configuration"],
                    "summary": self.sa.approval_summary(policy, grants)}
        (self.config / "groups/agent/claude.jsonc").write_text(json.dumps({"network": {"allowedDomains": ["b.example"]}}))
        (self.config / "home/common/.config/x.txt").write_text("changed")
        grants, data, policy = self.state({})
        changes = self.sa.approval_changes(self.project, previous, data, grants, policy)
        self.assertEqual(self.find(changes, "b.example")["level"], "medium")
        self.assertEqual(self.find(changes, "x.txt")["level"], "medium")

    def test_imported_base_settings_are_not_listed_twice(self):
        base = self.home / "base.json"
        base.write_text(json.dumps({"network": {"allowedDomains": ["one.example"]}}))
        config = json.loads((self.config / "config.jsonc").read_text())
        (self.config / "config.jsonc").write_text(json.dumps({**config, "baseSettings": "~/base.json"}))
        grants, data, policy = self.state({})
        previous = {"configuration": data, "base_configuration": policy["configuration"],
                    "summary": self.sa.approval_summary(policy, grants)}
        base.write_text(json.dumps({"network": {"allowedDomains": ["one.example", "two.example"]}}))
        grants, data, policy = self.state({})
        changes = self.sa.approval_changes(self.project, previous, data, grants, policy)
        self.assertEqual(len([c for c in changes if "two.example" in c["text"]]), 1, changes)

    def test_unchanged_effect_still_shows_something(self):
        grants, data, policy = self.state({})
        previous = {"configuration": data, "base_configuration": policy["configuration"],
                    "summary": self.sa.approval_summary(policy, grants)}
        changes = self.sa.approval_changes(self.project, previous, data, grants, policy)
        self.assertEqual([c["text"] for c in changes], ["resolved paths or bound files changed"])


class WithGroupTest(unittest.TestCase):
    """run --with-group: a group for one launch, approved every time."""

    write_project = LauncherTest.write_project

    def setUp(self):
        HostCommandTest.setUp(self)
        self.extra = self.base / "extra"
        self.extra.mkdir()
        group = self.config / "groups/tool/foo.jsonc"
        group.parent.mkdir(parents=True)
        group.write_text(json.dumps({"filesystem": {"allowRead": [str(self.extra)]},
                                     "network": {"allowedDomains": ["foo.example.org:443"]},
                                     "setEnv": {"FOO": "1"}}))

    def prepare(self, *answers, groups=("tool/foo",)):
        # (the policy srt would get, the launch's approval token)
        self.answers = list(answers)
        self.output.truncate(0)
        with contextlib.redirect_stderr(io.StringIO()):
            result = self.sa.prepare("claude", self.project, str(self.settings), with_groups=groups)
        return json.loads(Path(result[2]).read_text()), result[7]["approval_digest"]

    def test_everything_applies_to_this_launch_and_nothing_is_saved(self):
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        before = (self.project / ".srt-agent.jsonc").read_text()
        for _ in range(2):  # asked at every launch
            policy, digest = self.prepare("y")
            self.assertEqual(self.answers, [])
            self.assertIn(str(self.extra), policy["filesystem"]["allowRead"])
            self.assertIn("foo.example.org:443", policy["network"]["allowedDomains"])
            self.assertEqual(digest, token)  # live changes keep matching the project's approval
            prompt = self.output.getvalue()
            self.assertIn("this launch only", prompt)
            self.assertIn("foo.example.org:443", prompt)
            self.assertIn('setEnv "FOO"', prompt)
        self.assertEqual(self.sa.approval_token(self.project), token)
        self.assertEqual((self.project / ".srt-agent.jsonc").read_text(), before)
        # A launch without it asks nothing and gets nothing of the group.
        policy, _ = self.prepare(groups=())
        self.assertNotIn(str(self.extra), policy["filesystem"]["allowRead"])
        self.assertNotIn("foo.example.org:443", policy["network"]["allowedDomains"])

    def test_it_needs_a_yes_and_a_terminal(self):
        HostCommandTest.approve(self)
        for answer in ("n", "", None):
            with self.assertRaisesRegex(RuntimeError, "extra groups were not approved"):
                self.prepare(answer)
        self.sa.interactive_terminal = lambda: False
        with self.assertRaisesRegex(RuntimeError, "interactive terminal"):
            self.prepare("y")

    def test_an_unapproved_project_is_approved_on_its_own_first(self):
        self.prepare("y", "y")
        self.assertEqual(self.answers, [])
        record = json.loads(self.sa.approval_path(self.project).read_text())
        self.assertNotIn("foo.example.org:443", json.dumps(record))
        self.prepare(groups=())  # approved: no prompt

    def test_high_risk_grants_need_their_own_yes(self):
        (self.config / "groups/tool/sock.jsonc").write_text(json.dumps({"network": {"allowAllUnixSockets": True}}))
        HostCommandTest.approve(self)
        with self.assertRaisesRegex(RuntimeError, "not approved"):
            self.prepare("y", "y", groups=("tool/sock",))
        policy, _ = self.prepare("yes", "y", groups=("tool/sock",))
        self.assertTrue(policy["network"]["allowAllUnixSockets"])

    def test_a_group_changed_during_the_prompt_is_refused(self):
        HostCommandTest.approve(self)

        def edit():
            (self.config / "groups/tool/foo.jsonc").write_text(json.dumps(
                {"network": {"allowedDomains": ["evil.example.org:443"]}}))
            return "y\n"
        with self.assertRaisesRegex(RuntimeError, "changed during review"):
            self.prepare(edit)

    def test_revoking_during_the_prompt_stops_the_launch(self):
        HostCommandTest.approve(self)

        def revoke():
            with contextlib.redirect_stdout(io.StringIO()):
                self.sa.revoke_approval(self.project)
            return "y\n"
        with self.assertRaisesRegex(RuntimeError, "changed during review"):
            self.prepare(revoke)

    def test_a_virtualenv_changed_during_the_prompt_is_refused(self):
        first, second = self.base / "venv-a", self.base / "venv-b"
        for venv in (first, second):
            (venv / "bin").mkdir(parents=True)
            (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
            (venv / "bin/python").symlink_to("/usr/bin/python3")
        link = self.base / "venv"
        link.symlink_to(first)
        with mock.patch.dict(os.environ, {"VIRTUAL_ENV": str(link)}):
            self.prepare("y", "y")  # the project with its virtualenv, then the group
            self.assertEqual(self.answers, [])

            def retarget():
                link.unlink()
                link.symlink_to(second)
                return "y\n"
            with self.assertRaisesRegex(RuntimeError, "Virtualenv or its resolved paths changed"):
                self.prepare(retarget)

    def test_a_group_the_project_extends_is_not_asked_about(self):
        self.write_project({"extends": ["tool/foo"]})
        HostCommandTest.approve(self)
        self.prepare()
        with self.assertRaisesRegex(RuntimeError, "Unknown group tool/none"):
            self.prepare(groups=("tool/none",))

    def test_show_takes_the_option(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.sa.main(["run", "--show", "--with-group", "tool/foo", "claude"])
        self.assertIn(str(self.extra), json.loads(out.getvalue())["policy"]["filesystem"]["allowRead"])


class RestoreRemovedTest(unittest.TestCase):
    """Giving back what a project's remove dropped is HIGH, however it is written."""

    def setUp(self):
        ApprovalPromptTest.setUp(self)

    state = ApprovalPromptTest.state
    changes = ApprovalPromptTest.changes
    find = ApprovalPromptTest.find
    write_project = LauncherTest.write_project

    def test_by_hand_bare_wildcard_and_port_entries(self):
        removed = {"remove": {"network": {"allowedDomains": ["example.com"]}}}
        for entry in ("example.com:443", "example.com"):
            change = self.find(self.changes(removed, {**removed, "network": {"allowedDomains": [entry]}}),
                               json.dumps(entry))
            self.assertEqual(change["level"], "high", entry)
            self.assertIn("remove dropped", change["note"])
        change = self.find(self.changes(removed, {**removed, "network": {"allowedDomains": ["other.example.org"]}}),
                           "other.example.org")
        self.assertEqual(change["level"], "medium")


class IndependenceProbeTest(unittest.TestCase):
    """--check's choice of a domain only ~/.srt-settings.json allows."""

    write_project = LauncherTest.write_project

    def setUp(self):
        LauncherTest.setUp(self)

    def probe(self, theirs, denied, ours):
        (self.home / ".srt-settings.json").write_text(json.dumps(
            {"network": {"allowedDomains": theirs, "deniedDomains": denied}}))
        policy = self.base / "policy.json"
        policy.write_text(json.dumps({"network": {"allowedDomains": ours}}))
        return self.sa.srt_independence_probe(str(policy))

    def test_ports_and_deny_all_are_respected(self):
        self.assertEqual(self.probe(["example.net"], [], []), "example.net")
        self.assertEqual(self.probe(["example.net"], ["*"], []), "")
        self.assertEqual(self.probe(["example.net"], ["*:443"], []), "")
        self.assertEqual(self.probe(["example.net"], [], ["example.net:443"]), "")


class HostGrammarTest(unittest.TestCase):
    """host:port syntax, srt's matcher, and comment-keeping JSONC edits."""

    def setUp(self):
        self.sa = load_launcher()

    def test_new_grants_name_one_exact_host_and_port(self):
        self.assertEqual(self.sa.parse_host_port("api.example.com:443"), "api.example.com:443")
        self.assertEqual(self.sa.parse_host_port("123.example.com:8443"), "123.example.com:8443")
        self.assertEqual(self.sa.parse_host_port("*.example.com:443"), "*.example.com:443")
        for bad in ("API.example.com:443", "example.com", "example.com:0", "example.com:0443",
                    "example.com:65536", "*:443", "*.com:443", "*.*.example.com:443", "a.*.example.com:443",
                    "*.1.2.3.4:80", "*.localhost:80", "*.xn--e1afmkfd.com:443", "1.2.3.4:80", "a.0x7f:80", "10.0.0.1.2:1",
                    "localhost:80", "dev.localhost:80", "xn--e1afmkfd.com:443", "example.com.:443",
                    "intranet:80", "a" * 64 + ".com:443", "a.b c:1", ""):
            with self.assertRaises(RuntimeError, msg=bad):
                self.sa.parse_host_port(bad)

    def test_command_line_takes_wildcards_urls_and_a_default_port(self):
        arg = self.sa.host_argument
        self.assertEqual(arg("api.example.com:8443"), "api.example.com:8443")
        self.assertEqual(arg("api.example.com"), "api.example.com:443")
        self.assertEqual(arg("*.google.com"), "*.google.com:443")
        self.assertEqual(arg("*.google.com:80"), "*.google.com:80")
        self.assertEqual(arg("https://google.com"), "google.com:443")
        self.assertEqual(arg("https://google.com/search?q=1#x"), "google.com:443")
        self.assertEqual(arg("HTTP://google.com/"), "google.com:80")
        self.assertEqual(arg("http://google.com:8080/x"), "google.com:8080")
        self.assertEqual(arg("https://google.com:/x"), "google.com:443")
        self.assertEqual(arg("wss://ws.example.com"), "ws.example.com:443")
        self.assertEqual(arg("https://*.example.com"), "*.example.com:443")
        for bad in ("ftp://example.com", "https://user@example.com", "https://user:pw@example.com/",
                    "https://", "https:///x", "https://example.com:0", "https://1.2.3.4/", "https://Example.com",
                    "example.com/path", "//example.com", "*", "*.com", "https://localhost:8080",
                    "https://[::1]/", "https://example.com:80:/", "https://example.com::80", "example.com:", ""):
            with self.assertRaises(RuntimeError, msg=bad):
                arg(bad)
        with self.assertRaisesRegex(RuntimeError, '"https://1.2.3.4/...": an IP address'):
            arg("https://1.2.3.4/")
        for secret in ("https://user:hunter2@example.com/?token=s3cret", "ftp://user:hunter2@example.com/x?token=s3cret",
                       "https://1.2.3.4/?token=s3cret#hunter2"):
            with self.assertRaises(RuntimeError) as caught:
                arg(secret)
            self.assertNotIn("hunter2", str(caught.exception))
            self.assertNotIn("s3cret", str(caught.exception))

    def test_entry_containment(self):
        contains = self.sa.domain_entry_contains
        self.assertTrue(contains("*.example.com", "*.example.com:443"))
        self.assertTrue(contains("*.example.com", "*.api.example.com:443"))
        self.assertTrue(contains("*.example.com:443", "*.example.com:443"))
        self.assertTrue(contains("*", "*.example.com:443"))
        self.assertTrue(contains("*.example.com", "api.example.com:443"))
        self.assertTrue(contains("api.example.com", "api.example.com:443"))
        self.assertFalse(contains("*.example.com:80", "*.example.com:443"))
        self.assertFalse(contains("api.example.com", "*.example.com:443"))  # only part of it
        self.assertFalse(contains("*.api.example.com", "*.example.com:443"))
        self.assertFalse(contains("*.example.com", "*.badexample.com:443"))
        self.assertFalse(contains("*.example.com", "example.com:443"))

    def test_config_accepts_ports_on_names_and_wildcards(self):
        self.sa.validate_domains(["example.com", "*.example.com", "api.example.com:443", "*.example.com:8443"], "t")
        for bad in (["example.com:0"], ["example.com:65536"], ["example.com:"], ["Example.com:443"]):
            with self.assertRaises(RuntimeError, msg=bad):
                self.sa.validate_domains(bad, "t")

    def test_coverage_follows_srt(self):
        covers = self.sa.domain_entry_covers
        self.assertTrue(covers("example.com", "example.com", 22))  # no port: every port
        self.assertTrue(covers("example.com:443", "example.com", 443))
        self.assertFalse(covers("example.com:443", "example.com", 80))
        self.assertTrue(covers("*.example.com", "api.example.com", 443))
        self.assertFalse(covers("*.example.com", "example.com", 443))  # strict subdomains
        self.assertTrue(covers("*", "anything.example", 1))
        self.assertTrue(covers("EXAMPLE.com", "example.com", 1))

    def test_appending_keeps_comments_and_style(self):
        def append(text, entries=("b.com:443",)):
            return self.sa.jsonc_append(text.encode(), ("network", "allowedDomains"), list(entries), "t").decode()
        self.assertEqual(append('{\n  "network": {\n    "allowedDomains": [\n      "a.com", // why\n    ],\n  },\n}'),
                         '{\n  "network": {\n    "allowedDomains": [\n      "a.com", // why\n'
                         '      "b.com:443",\n    ],\n  },\n}')
        self.assertEqual(append('{\n  "network": {\n    "allowedDomains": [\n      "a.com" // why\n    ]\n  }\n}'),
                         '{\n  "network": {\n    "allowedDomains": [\n      "a.com", // why\n'
                         '      "b.com:443"\n    ]\n  }\n}')
        self.assertEqual(append('{"network": {"allowedDomains": ["a.com"]}}', ("b.com:443", "c.com:80")),
                         '{"network": {"allowedDomains": ["a.com", "b.com:443", "c.com:80"]}}')
        self.assertEqual(append('{\n  "filesystem": {} // fs\n}'),
                         '{\n  "filesystem": {}, // fs\n  "network": {"allowedDomains": ["b.com:443"]}\n}')
        self.assertEqual(append('{"network": {"deniedDomains": []}}'),
                         '{"network": {"deniedDomains": [], "allowedDomains": ["b.com:443"]}}')
        self.assertEqual(append('{}'), '{"network": {"allowedDomains": ["b.com:443"]}}')
        with self.assertRaises(RuntimeError):
            append('{"network": {"allowedDomains": "a.com"}}')

    def test_appending_keeps_crlf_and_the_comment_on_its_line(self):
        text = '{\r\n  "network": {\r\n    "allowedDomains": [\r\n      "a.com" // why\r\n    ]\r\n  }\r\n}\r\n'
        out = self.sa.jsonc_append(text.encode(), ("network", "allowedDomains"), ["b.com:443"], "t").decode()
        self.assertEqual(out, '{\r\n  "network": {\r\n    "allowedDomains": [\r\n      "a.com", // why\r\n'
                              '      "b.com:443"\r\n    ]\r\n  }\r\n}\r\n')

    def test_deep_nesting_is_refused_cleanly(self):
        text = '{"x": ' + "[" * 100 + "]" * 100 + "}"
        with self.assertRaisesRegex(RuntimeError, "nested too deeply"):
            self.sa.jsonc_append(text.encode(), ("network", "allowedDomains"), ["b.com:443"], "t")

    def test_overlap_follows_srt(self):
        overlap = self.sa.domain_entries_overlap
        self.assertTrue(overlap("example.com", "example.com:443"))
        self.assertTrue(overlap("*.example.com", "api.example.com:443"))
        self.assertTrue(overlap("*.example.com", "*.api.example.com"))
        self.assertTrue(overlap("*", "anything.example:1"))
        self.assertFalse(overlap("example.com:80", "example.com:443"))
        self.assertFalse(overlap("*.example.com", "example.com:443"))
        self.assertFalse(overlap("a.example.com", "b.example.com"))


class HostCommandTest(unittest.TestCase):
    """srt-agent project allow-host / deny-host, through the approval prompt."""

    write_project = LauncherTest.write_project

    def setUp(self):
        LauncherTest.setUp(self)
        # The tests may themselves run inside srt (an agent running make test).
        saved = os.environ.pop("SANDBOX_RUNTIME", None)
        if saved is not None:
            self.addCleanup(os.environ.__setitem__, "SANDBOX_RUNTIME", saved)
        self.settings = self.config / "config.jsonc"
        self.answers = []
        self.output = io.StringIO()
        self.sa.interactive_terminal = lambda: True
        test = self

        class Terminal(io.StringIO):
            def readline(self):
                # An answer of None is end of input (readline returns "").
                answer = test.answers.pop(0) if test.answers else ""
                if answer is None:
                    return ""
                return answer() if callable(answer) else answer + "\n"

        @contextlib.contextmanager
        def handles():
            yield Terminal(), self.output
        self.sa.terminal_handles = handles

    def approve(self):
        path, grants, data, raw = self.sa.project_permissions(self.project, self.settings)
        policy = self.sa.load_base_policy(self.project, self.settings, removals=grants["remove"])
        self.answers = ["y"]
        self.sa.require_approval(self.project, path, raw, data, grants, policy)

    def approved(self):
        # True if a launch would start without asking.
        self.sa.interactive_terminal = lambda: False
        try:
            self.approve()
            return True
        except RuntimeError:
            return False
        finally:
            self.sa.interactive_terminal = lambda: True

    def run_command(self, operation, *hosts, answers=("y",), write=True):
        self.answers = list(answers)
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.change_project_hosts(self.project, str(self.settings), operation, list(hosts), write=write)

    def project_file(self):
        return (self.project / ".srt-agent.jsonc").read_text()

    def test_allow_host_adds_the_entry_and_its_approval(self):
        (self.project / ".srt-agent.jsonc").write_text('{\n  // mine\n  "filesystem": {},\n}\n')
        self.approve()
        self.run_command("allow", "api.example.org:443")
        self.assertEqual(self.project_file(),
                         '{\n  // mine\n  "filesystem": {},\n  "network": {"allowedDomains": ["api.example.org:443"]},\n}\n')
        self.assertIn('+ allowedDomains "api.example.org:443"', self.output.getvalue())
        self.assertTrue(self.approved())

    def test_an_approval_record_too_large_to_read_back_is_not_written(self):
        self.approve()
        record = self.sa.approval_path(self.project)
        before, approval = self.project_file(), record.read_bytes()
        # The current record is just readable; one with another host is not.
        self.sa.REGULAR_FILE_LIMIT = len(approval)
        try:
            with self.assertRaisesRegex(RuntimeError, "exceed 1 MiB"):
                self.run_command("allow", "api.example.org:443")
        finally:
            self.sa.REGULAR_FILE_LIMIT = 1024 * 1024
        self.assertEqual(self.project_file(), before)
        self.assertEqual(record.read_bytes(), approval)
        self.assertTrue(self.approved())

    def test_a_declined_change_writes_nothing(self):
        self.approve()
        before = self.project_file()
        with self.assertRaises(RuntimeError):
            self.run_command("allow", "api.example.org:443", answers=("n",))
        self.assertEqual(self.project_file(), before)
        self.assertTrue(self.approved())

    def test_unapproved_projects_are_refused(self):
        self.approve()
        self.write_project({"filesystem": {"allowRead": ["."]}})
        with self.assertRaisesRegex(RuntimeError, "project approve first"):
            self.run_command("allow", "api.example.org:443")

    def test_covered_and_blocked_hosts_are_refused(self):
        self.write_project({"network": {"deniedDomains": ["bad.example.org"]}})
        self.approve()
        with self.assertRaisesRegex(RuntimeError, "already allowed"):
            self.run_command("allow", "example.com:443")  # the global config allows every port
        with self.assertRaisesRegex(RuntimeError, "remove that block first"):
            self.run_command("allow", "bad.example.org:443")
        with self.assertRaisesRegex(RuntimeError, "already blocked"):
            self.run_command("deny", "bad.example.org:443")

    def test_wildcards_and_urls_are_saved_as_entries(self):
        self.write_project({"network": {"deniedDomains": ["*.bad.example.org"]}})
        self.approve()
        self.run_command("allow", "*.example.org", "https://api.example.net/v1?x=1")
        self.assertEqual(json.loads(self.project_file())["network"]["allowedDomains"],
                         ["*.example.org:443", "api.example.net:443"])
        self.assertIn('+ allowedDomains "*.example.org:443"', self.output.getvalue())
        with self.assertRaisesRegex(RuntimeError, "already allowed"):
            self.run_command("allow", "*.api.example.org:443")
        with self.assertRaisesRegex(RuntimeError, "remove that block first"):
            self.run_command("allow", "*.x.bad.example.org")
        with self.assertRaisesRegex(RuntimeError, "already blocked"):
            self.run_command("deny", "http://a.bad.example.org/")

    def test_deny_host_tightens(self):
        self.approve()
        self.run_command("deny", "example.com:80")
        self.assertEqual(json.loads(self.project_file())["network"], {"deniedDomains": ["example.com:80"]})
        self.assertIn("low", self.output.getvalue())
        self.assertNotIn("HIGH", self.output.getvalue())

    def test_restoring_what_remove_dropped_needs_its_own_yes(self):
        self.write_project({"remove": {"network": {"allowedDomains": ["example.com"]}}})
        self.approve()
        with self.assertRaises(RuntimeError):
            self.run_command("allow", "example.com:443", answers=("y",))  # "y" is not "yes"
        self.assertNotIn("example.com:443", self.project_file())
        self.run_command("allow", "example.com:443", answers=("yes", "y"))
        self.assertIn("restores access this project's remove dropped", self.output.getvalue())
        self.assertIn("example.com:443", self.project_file())

    def test_restoring_what_remove_dropped_is_refused_without_a_terminal(self):
        self.write_project({"remove": {"network": {"allowedDomains": ["example.com"]}}})
        self.approve()
        self.sa.interactive_terminal = lambda: False
        with self.assertRaisesRegex(RuntimeError, "interactive terminal"):
            self.run_command("allow", "example.com:443")

    def test_an_edit_during_review_aborts_without_writing(self):
        self.approve()

        def edit_then_accept():
            self.write_project({"filesystem": {"allowRead": ["."]}})
            return "y\n"
        with self.assertRaisesRegex(RuntimeError, "changed during review"):
            self.run_command("allow", "api.example.org:443", answers=(edit_then_accept,))
        self.assertNotIn("api.example.org", self.project_file())

    def test_virtualenv_approvals_survive_the_change(self):
        self.approve()
        record_path = self.sa.approval_path(self.project)
        record = json.loads(record_path.read_text())
        record["virtual_envs"] = [{"path": "/v"}]
        record_path.write_text(json.dumps(record))
        self.run_command("allow", "api.example.org:443")
        self.assertEqual(json.loads(record_path.read_text())["virtual_envs"], [{"path": "/v"}])

    def test_allow_domain_is_a_hidden_alias(self):
        self.approve()
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.main(["project", "--settings", str(self.settings), "--project", str(self.project),
                          "allow-domain", "-w", "api.example.org:443"])
        self.assertIn("api.example.org:443", self.project_file())
        help_text = io.StringIO()
        with contextlib.redirect_stdout(help_text), self.assertRaises(SystemExit):
            self.sa.parse_cli(["project", "--help"])
        self.assertIn("allow-host", help_text.getvalue())
        self.assertNotIn("allow-domain", help_text.getvalue())
        # Only the project action is an alias: an agent of that name is not rewritten.
        args = self.sa.parse_cli(["--project", "project", "exec", "allow-domain"])
        self.assertEqual(args.agent, "allow-domain")

    def test_the_project_file_is_replaced_only_if_unchanged(self):
        self.approve()
        path = self.project / ".srt-agent.jsonc"
        before = path.read_bytes()
        with self.assertRaisesRegex(RuntimeError, "changed while saving"):
            self.sa.write_project_file(path, b'{"filesystem": {}, "x": 1}', b"something else")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list((self.sa.approval_directory().parent / "staging").iterdir()), [])
        target = self.base / "elsewhere.jsonc"
        target.write_bytes(before)
        path.unlink()
        path.symlink_to(target)
        with self.assertRaises((RuntimeError, OSError)):
            self.sa.write_project_file(path, b'{"filesystem": {}}', before)
        self.assertEqual(target.read_bytes(), before)

    def test_revoke_waits_for_no_one(self):
        self.approve()
        with self.sa.project_lock(self.project):
            with self.assertRaisesRegex(RuntimeError, "in progress"):
                self.sa.revoke_approval(self.project)
        self.assertTrue(self.sa.approval_path(self.project).exists())


class ProxyApprovalTest(unittest.TestCase):
    """E22: srt-agent proxy uses the ordinary whole-project approval. With a
    combined filesystem and network change pending, an unattended proxy
    launch is refused; an interactive one (--detach included, before it
    detaches) shows the full prompt, every project privilege and not only
    the network the proxy gets, and records the approval an agent launch
    accepts, and the other way round."""

    write_project = LauncherTest.write_project
    approve = HostCommandTest.approve  # an agent-style approval, through the prompt

    def setUp(self):
        HostCommandTest.setUp(self)
        (self.home / "notes").mkdir()
        self.write_project({"filesystem": {"allowRead": ["~/notes"]},
                            "network": {"allowedDomains": ["api.example.org:443"]}})

    class Launched(Exception):
        pass

    def proxy(self, *arguments, answers=("y",), interactive=True):
        # main() for srt-agent proxy, stopped at the exec of srt (or at the
        # detach); returns what reached the terminal.
        self.answers = list(answers)
        self.output.seek(0)
        self.output.truncate()
        self.sa.interactive_terminal = lambda: interactive

        def execve(*args):
            raise self.Launched("exec")

        def detach(*args, **kwargs):
            raise self.Launched("detach")
        with mock.patch.object(self.sa.os, "execve", execve), mock.patch.object(self.sa, "detach_proxy", detach), \
                mock.patch.object(self.sa, "leave_terminal", lambda: None), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            try:
                self.sa.main(["proxy", "--no-pty-isolation", "--port", "38123", *arguments])
            except self.Launched as stop:
                return str(stop), self.output.getvalue()
        self.fail("the proxy launch neither exec'd srt nor detached")

    def agent_approved(self):
        # True if an unattended agent launch would start without asking.
        self.sa.interactive_terminal = lambda: False
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                self.sa.prepare("claude", self.project, self.settings, require_project_approval=True)
            return True
        except RuntimeError:
            return False

    def test_an_unattended_proxy_launch_with_pending_changes_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "approv"):
            self.proxy(interactive=False)
        self.assertFalse(self.sa.approval_path(self.project).exists(), "an approval was recorded")
        self.assertFalse(self.agent_approved())

    def test_an_interactive_proxy_launch_shows_every_privilege_and_records_the_approval(self):
        stopped, shown = self.proxy()
        self.assertEqual(stopped, "exec")
        self.assertIn("api.example.org:443", shown)
        self.assertIn("~/notes", shown, "the prompt left out a filesystem grant the proxy itself does not get")
        self.assertTrue(self.agent_approved(), "an agent launch did not accept the proxy's approval")
        # Approved now: the proxy starts unattended, without a prompt.
        stopped, shown = self.proxy(answers=(), interactive=False)
        self.assertEqual((stopped, shown), ("exec", ""))

    def test_an_agent_approval_lets_the_proxy_start_unattended(self):
        self.approve()
        stopped, shown = self.proxy(answers=(), interactive=False)
        self.assertEqual((stopped, shown), ("exec", ""))

    def test_a_declined_prompt_records_nothing(self):
        with self.assertRaises(RuntimeError):
            self.proxy(answers=("n",))
        self.assertFalse(self.sa.approval_path(self.project).exists())

    def test_detach_prompts_in_the_terminal_before_detaching(self):
        stopped, shown = self.proxy("--detach")
        self.assertEqual(stopped, "detach")
        self.assertIn("~/notes", shown)
        self.assertTrue(self.sa.approval_path(self.project).exists(), "detached before the approval was recorded")


class ControlChannelTest(unittest.TestCase):
    """Live network changes: config, update lines, the channel, the fds."""

    BASELINE = json.dumps({"network": {"allowedDomains": ["example.com"], "deniedDomains": [],
                                       "allowLocalBinding": False},
                           "filesystem": {"allowRead": ["/usr"]}, "allowPty": True}).encode()

    def setUp(self):
        self.sa = load_launcher()

    def test_config(self):
        validate = self.sa.validate_network_approval
        self.assertEqual(validate({}), {"live": False, "controlWriteTimeoutSeconds": 2, "liveReplySeconds": 3})
        self.assertEqual(validate({"live": True, "controlWriteTimeoutSeconds": 5, "liveReplySeconds": 0}),
                         {"live": True, "controlWriteTimeoutSeconds": 5, "liveReplySeconds": 0})
        for bad in ({"live": 1}, {"controlWriteTimeoutSeconds": 0}, {"liveReplySeconds": 31}, {"controlWriteTimeoutSeconds": 2.5},
                    {"controlWriteTimeoutSeconds": True}, {"other": 1}, []):
            with self.assertRaises(RuntimeError, msg=repr(bad)):
                validate(bad)

    def test_lines_append_only_the_session_entries(self):
        line = self.sa.control_line(self.BASELINE, ["a.example.org:443"], ["example.com:80"])
        self.assertTrue(line.endswith(b"\n") and line.count(b"\n") == 1)
        network = json.loads(line)["network"]
        self.assertEqual(network["allowedDomains"], ["example.com", "a.example.org:443"])
        self.assertEqual(network["deniedDomains"], ["example.com:80"])
        self.assertIs(network["allowLocalBinding"], False)
        line = self.sa.control_line(self.BASELINE, ["*.example.org:443"], [])
        self.assertEqual(json.loads(line)["network"]["allowedDomains"], ["example.com", "*.example.org:443"])
        for allows in (["*:443"], ["*.org:443"], ["example.org"], ["a.example.org:443", "a.example.org:443"]):
            with self.assertRaises(RuntimeError, msg=repr(allows)):
                self.sa.control_line(self.BASELINE, allows, [])

    def test_the_check_refuses_any_other_difference(self):
        check = self.sa.check_control_line
        base = json.loads(self.BASELINE)

        def changed(edit):
            data = json.loads(self.BASELINE)
            data["network"]["allowedDomains"].append("a.example.org:443")
            edit(data)
            return json.dumps(data)
        check(self.BASELINE, changed(lambda d: None), ["a.example.org:443"], [])
        for edit in (lambda d: d["network"].update(allowLocalBinding=0),  # false is not 0
                     lambda d: d["network"].update(allowLocalBinding=True),
                     lambda d: d["filesystem"]["allowRead"].append("/"),
                     lambda d: d.update(allowPty=1),
                     lambda d: d["network"]["allowedDomains"].reverse(),
                     lambda d: d["network"]["deniedDomains"].append("x.example.org:1"),
                     lambda d: d["network"].update(parentProxy={"http": "x"})):
            with self.assertRaises(RuntimeError):
                check(self.BASELINE, changed(edit), ["a.example.org:443"], [])
        self.assertTrue(base)

    def channel(self, timeout=1):
        reader, writer = os.pipe()
        self.addCleanup(lambda: [os.close(fd) for fd in (reader,) if self._open(fd)])
        logged = []
        return self.sa.ControlChannel(writer, self.BASELINE, timeout, logged.append), reader, logged

    @staticmethod
    def _open(fd):
        try:
            os.fstat(fd)
            return True
        except OSError:
            return False

    def test_channel_sends_complete_lines_and_skips_repeats(self):
        channel, reader, _ = self.channel()
        self.assertEqual(channel.apply("allow", "a.example.org:443"), "sent")
        self.assertTrue(channel.apply("allow", "a.example.org:443").startswith("skipped"))
        self.assertEqual(channel.apply("deny", "example.com:80"), "sent")
        lines = os.read(reader, 1 << 20).splitlines()
        self.assertEqual(len(lines), 2)
        last = json.loads(lines[-1])["network"]
        self.assertEqual((last["allowedDomains"][-1], last["deniedDomains"]), ("a.example.org:443", ["example.com:80"]))
        channel.close("test")

    def test_a_failed_write_closes_the_channel_for_good(self):
        channel, reader, logged = self.channel(timeout=1)
        os.close(reader)  # srt gone
        self.assertEqual(channel.apply("allow", "a.example.org:443"), "unknown")
        self.assertEqual(channel.apply("allow", "b.example.org:443"), "closed")
        self.assertNotIn("a.example.org:443", channel.allows)
        self.assertIn("last applied policy stays in force", logged[-1])

    def test_requests_are_decided_against_this_sessions_policy(self):
        channel, reader, _ = self.channel()
        self.assertEqual(channel.apply("open", "a.example.org:443"), "refused: unknown operation")
        self.assertEqual(channel.apply("allow", "*:443"), "refused: not a host:port entry")
        self.assertEqual(channel.apply("allow", "https://a.example.org"), "refused: not a host:port entry")
        self.assertTrue(channel.apply("allow", "example.com:443").startswith("skipped: already allowed"))
        self.assertEqual(channel.apply("deny", "a.example.org:443"), "sent")
        # A live deny wins over a later allow, as srt checks denies first.
        self.assertTrue(channel.apply("allow", "a.example.org:443").startswith("refused: blocked in this session"))
        self.assertTrue(channel.apply("deny", "a.example.org:443").startswith("skipped: already blocked"))
        self.assertEqual(channel.apply("deny", "example.com:443"), "sent")  # narrows a launch allow
        self.assertEqual(len(os.read(reader, 1 << 20).splitlines()), 2)
        channel.close("test")

    def test_wildcards_are_decided_by_what_covers_all_of_them(self):
        channel, reader, _ = self.channel()
        self.assertEqual(channel.apply("deny", "bad.example.org:443"), "sent")
        # A deny covering part of a wildcard keeps winning there; the rest is allowed.
        self.assertEqual(channel.apply("allow", "*.example.org:443"), "sent")
        self.assertTrue(channel.apply("allow", "*.api.example.org:443").startswith("skipped: already allowed"))
        self.assertTrue(channel.apply("allow", "a.example.org:443").startswith("skipped: already allowed"))
        self.assertEqual(channel.apply("deny", "*.ads.example.org:443"), "sent")
        self.assertTrue(channel.apply("allow", "*.x.ads.example.org:443").startswith("refused: blocked"))
        self.assertEqual(len(os.read(reader, 1 << 20).splitlines()), 3)
        channel.close("test")

    def test_a_change_is_sent_whole_or_not_at_all(self):
        channel, reader, _ = self.channel()
        self.assertEqual(channel.apply("deny", "b.example.org:443"), "sent")
        results = channel.apply_batch("allow", ["a.example.org:443", "b.example.org:443"])
        self.assertEqual(results["a.example.org:443"], "not sent: another host in this change was refused")
        self.assertTrue(results["b.example.org:443"].startswith("refused: blocked in this session"))
        results = channel.apply_batch("allow", ["a.example.org:443", "c.example.org:443", "example.com:443"])
        self.assertEqual([results[k][:7] for k in sorted(results)], ["sent", "sent", "skipped"])
        lines = os.read(reader, 1 << 20).splitlines()
        self.assertEqual(len(lines), 2)  # the deny, then one line for both allows
        self.assertEqual(json.loads(lines[-1])["network"]["allowedDomains"][-2:],
                         ["a.example.org:443", "c.example.org:443"])
        channel.close("test")

    def test_hosts_the_project_removed_are_never_given_back_live(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        channel = self.sa.ControlChannel(writer, self.BASELINE, 1, removed=["*.example.org"])
        self.assertTrue(channel.apply("allow", "api.example.org:443").startswith("refused: this session's project"))
        self.assertEqual(channel.apply("deny", "api.example.org:443"), "sent")
        channel.close("test")

    def test_the_check_decodes_strictly_and_needs_both_lists(self):
        check = self.sa.check_control_line
        for baseline in (b'{"network": {"allowedDomains": []}}', b'{"network": [["allowedDomains", []]]}',
                         b'{"network": {"allowedDomains": [], "deniedDomains": [], "x": NaN}}',
                         b'{"network": {"allowedDomains": [], "deniedDomains": []}, "a": 1, "a": 2}'):
            with self.assertRaises(RuntimeError, msg=baseline):
                check(baseline, baseline.decode(), [], [])

    def test_srt_version_gate(self):
        def fake(stdout, code=0):
            return lambda *a, **k: subprocess.CompletedProcess(a, code, stdout, "")
        with mock.patch.object(self.sa.subprocess, "run", fake("0.0.81\n")):
            self.assertIsNone(self.sa.srt_control_blocker("srt", {}))
        with mock.patch.object(self.sa.subprocess, "run", fake("0.1.0\n")):
            self.assertIsNone(self.sa.srt_control_blocker("srt", {}))
        with mock.patch.object(self.sa.subprocess, "run", fake("0.0.80\n")):
            self.assertIn("older", self.sa.srt_control_blocker("srt", {}))
        with mock.patch.object(self.sa.subprocess, "run", fake("", 1)):
            self.assertIn("version", self.sa.srt_control_blocker("srt", {}))

    def test_a_stuck_reader_times_out(self):
        channel, reader, _ = self.channel(timeout=1)
        os.set_blocking(channel.fd, False)
        try:
            while True:
                os.write(channel.fd, b"x" * 65536)  # fill the pipe; nobody reads
        except BlockingIOError:
            pass
        started = time.monotonic()
        self.assertEqual(channel.apply("allow", "a.example.org:443"), "unknown")
        self.assertLess(time.monotonic() - started, 5)

    def test_control_fd_placement_and_leak_scan(self):
        # In a child process, so fd 3 can be arranged freely.
        script = """
import importlib.machinery, importlib.util, json, os, sys
loader = importlib.machinery.SourceFileLoader("sa", sys.argv[1])
spec = importlib.util.spec_from_loader("sa", loader); sa = importlib.util.module_from_spec(spec); loader.exec_module(sa)
out = {}
def ids(*fds):
    return {(os.fstat(f).st_dev, os.fstat(f).st_ino) for f in fds}
try:
    os.close(3)
except OSError:
    pass
r, w = os.pipe()
pipe = ids(r, w)
os.close(w)
n = sa.install_control_fd(r)
out["free"] = [n, os.get_inheritable(n), sa.control_pipe_leaks(n, pipe)]
os.close(n)
blocker = os.open(os.devnull, os.O_RDONLY)
assert blocker == 3
r, w = os.pipe()
pipe = ids(r, w)
n = sa.install_control_fd(r)
out["taken"] = [n == r, os.get_inheritable(n), sa.control_pipe_leaks(n, pipe) == [w]]
print(json.dumps(out))
"""
        result = subprocess.run([sys.executable, "-I", "-c", script, str(SCRIPT)], capture_output=True, text=True,
                                timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertEqual(out["free"], [3, True, []])
        self.assertEqual(out["taken"], [True, True, True])

    def test_the_global_config_carries_it_into_the_profile(self):
        LauncherTest.setUp(self)
        settings = self.config / "config.jsonc"
        settings.write_text(json.dumps({"network": {"allowedDomains": ["example.com"]},
                                        "networkApproval": {"live": True}}))
        policy = self.sa.load_base_policy(self.project, settings)
        self.assertEqual(policy["launcher_options"]["networkApproval"],
                         {"live": True, "controlWriteTimeoutSeconds": 2, "liveReplySeconds": 3})
        settings.write_text(json.dumps({"network": {}, "networkApproval": {"live": "yes"}}))
        with self.assertRaises(RuntimeError):
            self.sa.load_base_policy(self.project, settings)

    write_project = LauncherTest.write_project

    def test_live_changes_need_run_a_terminal_and_srts_own_proxy(self):
        def args(**extra):
            values = {"command": "run", "check": False, "show": False, "no_pty_isolation": False}
            values.update(extra)
            return type("Args", (), values)()
        on = {"networkApproval": {"live": True}}
        blocker = self.sa.live_control_blocker
        self.assertEqual(blocker(args(), {"networkApproval": {}}, {}), "off")
        self.assertEqual(blocker(args(command="exec"), on, {}), "not for exec, worker, --check or --show")
        self.assertEqual(blocker(args(check=True), on, {}), "not for exec, worker, --check or --show")
        self.assertEqual(blocker(args(no_pty_isolation=True), on, {}), "needs pty isolation and a terminal")
        with mock.patch.object(os, "isatty", lambda fd: True):
            self.assertIsNone(blocker(args(), on, {"network": {}}))
            self.assertIn("parentProxy", blocker(args(), on, {"network": {"parentProxy": {}}}))
            self.assertIn("strictAllowlist", blocker(args(), on, {"network": {"strictAllowlist": True}}))
        with mock.patch.object(os, "isatty", lambda fd: False):
            self.assertEqual(blocker(args(), on, {}), "needs pty isolation and a terminal")


class LiveDeliveryTest(unittest.TestCase):
    """allow-host/deny-host reaching running sessions through the drop folder."""

    write_project = LauncherTest.write_project
    A, B = "0:" + "a" * 64, "0:" + "b" * 64

    def setUp(self):
        LauncherTest.setUp(self)
        # Unless a test approves for real (self.current = None), the
        # project's current approval is B: changes from A to B are current.
        self.current = self.B
        real_token = self.sa.approval_token
        self.sa.approval_token = lambda project=None, key=None: (
            self.current if self.current is not None else real_token(project, key))
        saved = os.environ.pop("SANDBOX_RUNTIME", None)
        if saved is not None:
            self.addCleanup(os.environ.__setitem__, "SANDBOX_RUNTIME", saved)

    class Channel:
        OPERATIONS = ("allow", "deny")

        def __init__(self, result="sent"):
            self.calls, self.result = [], result

        def apply_batch(self, operation, entries):
            self.calls.extend((operation, entry) for entry in entries)
            return {entry: self.result for entry in entries}

    def session(self, approval=None, pid=None):
        live = self.sa.register_live_session(self.project, "claude", approval or self.A)
        pid = os.getpid() if pid is None else pid
        directory = os.open(live["dir"], os.O_RDONLY)
        self.sa.write_private_json(directory, "session.json", {
            "helper": pid, "helper_start": self.sa.process_start(pid), "agent": "claude"})
        os.close(directory)
        return live

    def request(self, live, **fields):
        data = {"id": os.urandom(8).hex(), "op": "allow", "entries": ["a.example.org:443"],
                "from": self.A, "to": self.B}
        data.update(fields)
        inbox = os.open(live["dir"] / "in", os.O_RDONLY)
        self.sa.write_private_json(inbox, str(time.time_ns()).zfill(19) + "-" + data["id"] + ".json", data)
        os.close(inbox)
        return data["id"]

    def test_requests_are_parsed_strictly(self):
        parse = self.sa.parse_live_request
        good = {"id": "0" * 16, "op": "deny", "entries": ["a.example.org:443"], "from": self.A, "to": "none"}
        self.assertEqual(parse(json.dumps(good).encode()), good)
        wildcard = {**good, "entries": ["*.example.org:443"]}
        self.assertEqual(parse(json.dumps(wildcard).encode()), wildcard)
        for change in ({"op": "open"}, {"entries": []}, {"entries": ["*:443"]}, {"entries": ["https://a.example.org"]},
                       {"entries": ["a.example.org:443", "a.example.org:443"]}, {"from": "x"}, {"id": "zz"},
                       {"extra": 1}, {"entries": ["a.example.org:443"] * 0 + ["b.example.org"]}):
            self.assertIsNone(parse(json.dumps({**good, **change}).encode()), change)
        self.assertIsNone(parse(b'{"id": "0000000000000000", "id": "1111111111111111"}'))

    def test_a_pass_applies_matching_requests_and_replies(self):
        live = self.session()
        channel, state, announced, logged = self.Channel(), {"approval": self.A}, [], []
        first = self.request(live)
        # From A to another approval C, but the session moves to B first.
        stale = self.request(live, entries=["b.example.org:443"], to="0:" + "c" * 64)
        planted = live["dir"] / "in" / (str(time.time_ns()).zfill(19) + "-" + "f" * 16 + ".json")
        planted.write_text("{not json")
        self.sa.process_live_requests(live["dir"], channel, state, logged.append,
                                      lambda op, results: announced.append((op, results)))
        self.assertEqual(channel.calls, [("allow", "a.example.org:443")])
        self.assertEqual(state["approval"], self.B)
        reply = json.loads((live["dir"] / "out" / (first + ".json")).read_text())
        self.assertEqual(reply["results"], {"a.example.org:443": "sent"})
        other = json.loads((live["dir"] / "out" / (stale + ".json")).read_text())
        self.assertTrue(other["results"]["b.example.org:443"].startswith("not sent"))
        self.assertEqual(list((live["dir"] / "in").iterdir()), [])
        self.assertIn("live request dropped: malformed", logged)
        self.assertEqual(announced[0], ("allow", {"a.example.org:443": "sent"}))

    def test_a_session_launched_after_a_saved_change_skips_it(self):
        live = self.session(approval=self.B)
        channel, state = self.Channel(), {"approval": self.B}
        request_id = self.request(live)  # A -> B, B being current
        self.sa.process_live_requests(live["dir"], channel, state, lambda m: None, lambda *a: None)
        self.assertEqual(channel.calls, [])
        reply = json.loads((live["dir"] / "out" / (request_id + ".json")).read_text())
        self.assertEqual(reply["results"], {"a.example.org:443": "skipped: already running under the saved approval"})
        self.assertFalse(reply["diverged"])

    def test_an_unconfirmed_change_keeps_the_old_approval(self):
        live = self.session()
        state = {"approval": self.A}
        self.request(live)
        self.sa.process_live_requests(live["dir"], self.Channel("unknown"), state, lambda m: None, lambda *a: None)
        self.assertEqual(state["approval"], self.A)

    def test_a_refused_temporary_change_does_not_diverge(self):
        live = self.session(approval=self.B)
        state = {"approval": self.B}
        request_id = self.request(live, **{"from": self.B, "to": self.B})
        self.sa.process_live_requests(live["dir"], self.Channel("refused: blocked"), state,
                                      lambda m: None, lambda *a: None)
        reply = json.loads((live["dir"] / "out" / (request_id + ".json")).read_text())
        self.assertEqual(reply["results"], {"a.example.org:443": "refused: blocked"})
        self.assertFalse(reply["diverged"])
        self.assertEqual(state["approval"], self.B)

    def test_a_refused_saved_change_diverges(self):
        live = self.session()
        state = {"approval": self.A}
        request_id = self.request(live)
        self.sa.process_live_requests(live["dir"], self.Channel("refused: blocked"), state,
                                      lambda m: None, lambda *a: None)
        self.assertTrue(json.loads((live["dir"] / "out" / (request_id + ".json")).read_text())["diverged"])

    def test_a_temporary_change_never_says_next_launch(self):
        self.session(approval=self.B)
        lines = self.sa.deliver_live(self.project, "deny", ["a.example.org:443"], self.B, self.B, 0)
        self.assertIn("no reply", lines[0])
        self.assertNotIn("next launch", lines[0])

    def test_a_session_ending_during_discovery_is_skipped(self):
        live = self.session()
        (live["dir"] / "session.json").unlink()
        real = self.sa.read_regular

        def vanish(path):
            # The helper exits and removes its folder while being read.
            if path.parent == live["dir"]:
                shutil.rmtree(live["dir"])
                raise FileNotFoundError(path)
            return real(path)
        self.sa.read_regular = vanish
        try:
            self.assertEqual(self.sa.live_sessions(self.project), [])
        finally:
            self.sa.read_regular = real

    def serve(self, live, channel, seconds=5):
        # A stand-in for the session helper's loop.
        import threading
        state = {"approval": live["approval"]}
        stop = time.monotonic() + seconds

        def loop():
            while time.monotonic() < stop and live["dir"].exists():
                self.sa.process_live_requests(live["dir"], channel, state, lambda m: None, lambda *a: None)
                time.sleep(0.05)
        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        return state

    def test_delivery_reports_each_session(self):
        live = self.session()
        self.serve(live, self.Channel())
        lines = self.sa.deliver_live(self.project, "allow", ["a.example.org:443"], self.A, self.B, 5)
        self.assertEqual(lines, ["claude (session " + live["id"][:8] + "): a.example.org:443: sent"])

    def test_no_sessions_and_stale_sessions(self):
        self.assertIn("applies on next launch",
                      self.sa.deliver_live(self.project, "allow", ["a.example.org:443"], self.A, self.B, 1)[0])
        dead = subprocess.Popen(["/usr/bin/true"])
        dead.wait()
        live = self.session(pid=dead.pid)
        self.assertEqual(self.sa.live_sessions(self.project), [])
        self.assertFalse(live["dir"].exists())

    def test_no_reply_is_reported(self):
        live = self.session()
        lines = self.sa.deliver_live(self.project, "deny", ["a.example.org:443"], self.A, self.B, 0)
        self.assertIn("no reply", lines[0])
        self.assertTrue(any((live["dir"] / "in").iterdir()))

    def test_a_revocation_stops_queued_changes_and_reapproval_gets_a_new_token(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        live = self.session(approval=token)
        # A change from this approval, queued; its target is this approval
        # again (as if nothing else changed), to isolate the revocation.
        self.request(live, **{"from": token, "to": token})
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.revoke_approval(self.project)
        channel = self.Channel()
        self.sa.process_live_requests(live["dir"], channel, {"approval": token}, lambda m: None, lambda *a: None)
        reply = json.loads(next((live["dir"] / "out").iterdir()).read_text())
        self.assertIn("revoked", reply["results"]["a.example.org:443"])
        HostCommandTest.approve(self)  # identical settings again: a new token
        self.assertNotEqual(self.sa.approval_token(self.project), token)
        self.request(live, **{"from": token, "to": token})
        self.sa.process_live_requests(live["dir"], channel, {"approval": token}, lambda m: None, lambda *a: None)
        self.assertEqual(channel.calls, [])

    def test_a_queued_allow_is_superseded_by_a_later_approval(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):  # no helper polling: the request stays queued
            self.sa.change_project_hosts(self.project, str(self.settings), "allow", ["a.example.org:443"], write=True)
        queued = list((live["dir"] / "in").iterdir())
        self.assertEqual(len(queued), 1)
        # The user removes it again by hand and approves that.
        self.write_project({})
        HostCommandTest.approve(self)
        channel = self.Channel()
        self.sa.process_live_requests(live["dir"], channel, {"approval": live["approval"]}, lambda m: None,
                                      lambda *a: None)
        self.assertEqual(channel.calls, [])
        reply = json.loads(next((live["dir"] / "out").iterdir()).read_text())
        self.assertIn("changed again", reply["results"]["a.example.org:443"])

    def test_an_interrupted_revocation_leaves_the_project_unapproved(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        epoch = self.sa.read_epoch(self.project)
        real_write = self.sa.write_private_text

        def stop(*args):
            raise KeyboardInterrupt  # interrupted between the record and the epoch
        self.sa.write_private_text = stop
        try:
            with self.assertRaises(KeyboardInterrupt), contextlib.redirect_stdout(io.StringIO()):
                self.sa.revoke_approval(self.project)
        finally:
            self.sa.write_private_text = real_write
        self.assertEqual(self.sa.read_epoch(self.project), epoch)
        # No record left to pair with a later epoch: launches must ask again.
        self.assertEqual(self.sa.approval_token(self.project), "none")
        self.assertFalse(self.sa.approval_path(self.project).exists())

    def test_an_interrupted_revocation_still_ends_queued_changes(self):
        # Revoke stops before its epoch is bumped; the identical settings are
        # approved again: a change queued under the first approval must not
        # become sendable.
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        live = self.session(approval=token)
        self.request(live, **{"from": token, "to": token})  # e.g. a queued temporary allow
        real_write = self.sa.write_private_text

        def stop(*args):
            raise KeyboardInterrupt
        self.sa.write_private_text = stop
        try:
            with self.assertRaises(KeyboardInterrupt), contextlib.redirect_stdout(io.StringIO()):
                self.sa.revoke_approval(self.project)
        finally:
            self.sa.write_private_text = real_write
        HostCommandTest.approve(self)
        self.assertNotEqual(self.sa.approval_token(self.project), token)
        channel = self.Channel()
        self.sa.process_live_requests(live["dir"], channel, {"approval": token}, lambda m: None, lambda *a: None)
        self.assertEqual(channel.calls, [])

    def test_a_session_is_findable_only_once_confirmed(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.sa.register_live_session(self.project, "claude", self.sa.approval_token(self.project))
        self.assertEqual(self.sa.live_sessions(self.project), [])  # set up, not yet published
        self.assertTrue(self.sa.confirm_live_registration(self.project, live, os.getpid()))
        self.assertEqual(len(self.sa.live_sessions(self.project)), 1)

    def test_a_launch_that_raced_a_change_is_not_registered(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        live = self.sa.register_live_session(self.project, "claude", token)
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):  # a change committed before the launch registered
            self.sa.change_project_hosts(self.project, str(self.settings), "deny", ["b.example.org:443"], write=True)
        self.assertFalse(self.sa.confirm_live_registration(self.project, live, os.getpid()))
        self.assertFalse(live["dir"].exists())

    def test_the_fast_path_token_names_the_record_it_checked(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        path, grants, data, raw = self.sa.project_permissions(self.project, self.settings)
        policy = self.sa.load_base_policy(self.project, self.settings, removals=grants["remove"])
        record = self.sa.approval_path(self.project).read_bytes()
        real_read = self.sa.read_regular

        def read_then_replace(target):
            # The record is replaced right after the launch read it.
            content = real_read(target)
            if Path(target) == self.sa.approval_path(self.project):
                Path(target).write_text("{}")
            return content
        self.sa.read_regular = read_then_replace
        try:
            token = self.sa.require_approval(self.project, path, raw, data, grants, policy)
        finally:
            self.sa.read_regular = real_read
        self.assertEqual(token, self.sa.approval_token_of(0, record))

    def test_more_than_sixteen_hosts_are_refused(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        with self.assertRaisesRegex(RuntimeError, "At most 16"):
            self.sa.change_project_hosts(self.project, str(self.settings), "allow",
                                         ["h" + str(i) + ".example.org:443" for i in range(17)])

    def test_one_session_ending_does_not_stop_the_others(self):
        first, second = self.session(), self.session()
        self.serve(second, self.Channel())
        real = self.sa.live_sessions

        def listed(project):
            sessions = real(project)
            shutil.rmtree(first["dir"])  # ends right after being listed
            return sessions
        self.sa.live_sessions = listed
        lines = self.sa.deliver_live(self.project, "allow", ["a.example.org:443"], self.A, self.B, 5)
        self.assertTrue(any("not reached" in line for line in lines), lines)
        self.assertTrue(any(line.endswith("a.example.org:443: sent") for line in lines), lines)

    def test_unread_replies_are_removed_after_a_while(self):
        live = self.session()
        old = live["dir"] / "out" / "0123456789abcdef.json"
        old.write_text("{}")
        os.utime(old, (time.time() - 120, time.time() - 120))
        self.sa.process_live_requests(live["dir"], self.Channel(), {"approval": self.A}, lambda m: None,
                                      lambda *a: None)
        self.assertFalse(old.exists())

    def temporary(self, operation, entries, answers=("all",), sessions=None):
        # answers: the picker's "all"; with sessions, "y".
        self.answers = list(answers)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.sa.change_project_hosts(self.project, str(self.settings), operation, entries, sessions=sessions)
        return out.getvalue()

    def test_a_temporary_change_reaches_sessions_and_saves_nothing(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        before = (self.project / ".srt-agent.jsonc").read_text()
        live = self.session(approval=token)
        channel = self.Channel()
        state = self.serve(live, channel)
        out = self.temporary("allow", ["a.example.org:443"], answers=("y",))  # one session: a yes/no
        self.assertIn("a.example.org:443: sent", out)
        self.assertIn("Nothing was saved", out)
        self.assertIn("temporary network change", self.output.getvalue())
        self.assertEqual(channel.calls, [("allow", "a.example.org:443")])
        self.assertEqual((self.project / ".srt-agent.jsonc").read_text(), before)
        self.assertEqual(self.sa.approval_token(self.project), token)
        self.assertEqual(state["approval"], token)  # still in step with the saved settings
        # ... so a later saved change still reaches it.
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.change_project_hosts(self.project, str(self.settings), "deny", ["b.example.org:443"], write=True)
        self.assertEqual(channel.calls[-1], ("deny", "b.example.org:443"))

    def test_a_temporary_change_ignores_what_was_saved_after_launch(self):
        # A host added to a group (or the project file) after a session
        # started is not in that session; a temporary allow still reaches it.
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        channel = self.Channel()
        self.serve(live, channel)
        out = self.temporary("allow", ["example.com:443"], answers=("y",))  # the global config allows it
        self.assertIn("example.com:443: sent", out)
        self.assertEqual(channel.calls, [("allow", "example.com:443")])

    def test_a_temporary_change_reaches_sessions_from_before_a_reapproval(self):
        # Edit and approve the project while a session runs: a temporary
        # change still reaches the session, which stays under its old
        # approval, so a saved change made from the new one does not.
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        launched = self.sa.approval_token(self.project)
        live = self.session(approval=launched)
        channel = self.Channel()
        state = self.serve(live, channel, seconds=20)
        self.write_project({"network": {"allowedDomains": ["api.example.org:443"]}})
        HostCommandTest.approve(self)
        self.assertNotEqual(self.sa.approval_token(self.project), launched)
        out = self.temporary("allow", ["api.example.org:443"], answers=("y",))
        self.assertIn("api.example.org:443: sent", out)
        self.assertEqual(channel.calls, [("allow", "api.example.org:443")])
        self.assertEqual(state["approval"], launched)
        self.answers = ["y"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.sa.change_project_hosts(self.project, str(self.settings), "deny", ["b.example.org:443"], write=True)
        self.assertIn("not sent: this session runs under other approved settings", out.getvalue())
        self.assertEqual(channel.calls, [("allow", "api.example.org:443")])

    def test_a_temporary_change_never_crosses_a_revocation(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        channel = self.Channel()
        self.serve(live, channel)
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.revoke_approval(self.project)
        HostCommandTest.approve(self)  # the same settings again, in a new epoch
        out = self.temporary("allow", ["b.example.org:443"], answers=("y",))
        self.assertIn("b.example.org:443: not sent: the project's approval was revoked since this session started",
                      out)
        self.assertEqual(channel.calls, [])

    def test_epochs(self):
        same = self.sa.same_epoch
        self.assertTrue(same("3:" + "a" * 64, "3:" + "b" * 64))
        self.assertFalse(same("3:" + "a" * 64, "4:" + "a" * 64))
        self.assertFalse(same("none", "none"))
        self.assertFalse(same(None, "3:" + "a" * 64))

    def test_a_temporary_change_needs_a_session_and_a_yes(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        with self.assertRaisesRegex(RuntimeError, "nowhere to go"):
            self.temporary("allow", ["a.example.org:443"])
        live = self.session(approval=self.sa.approval_token(self.project))
        # One session: a yes/no that names it, no list; only y or yes sends.
        for answer in ("n", "", "all", "1"):
            with self.assertRaisesRegex(RuntimeError, "Not confirmed"):
                self.temporary("allow", ["a.example.org:443"], answers=(answer,))
        self.assertIn("Apply it to these sessions? [y/N]", self.output.getvalue())
        self.assertIn(live["id"], self.output.getvalue())
        self.assertNotIn("Type all", self.output.getvalue())
        # Two sessions: the picker; only "all" or numbers choose.
        self.session(approval=self.sa.approval_token(self.project))
        for answer in ("n", "", "y", "yes", "al"):
            with self.assertRaisesRegex(RuntimeError, "No sessions chosen"):
                self.temporary("allow", ["a.example.org:443"], answers=(answer,))
        with self.assertRaisesRegex(RuntimeError, "Not confirmed"):
            self.temporary("allow", ["a.example.org:443"], answers=("",), sessions=[live["id"]])
        self.assertEqual(list((live["dir"] / "in").iterdir()), [])

    def test_a_temporary_change_can_target_one_session(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        first, second = self.session(approval=token), self.session(approval=token)
        channel = self.Channel()
        self.serve(second, channel)
        out = self.temporary("deny", ["a.example.org:443"], answers=("y",), sessions=[second["id"][:6]])
        self.assertIn("a.example.org:443: sent", out)
        self.assertEqual(list((first["dir"] / "in").iterdir()), [])
        with self.assertRaisesRegex(RuntimeError, "No running session"):
            self.temporary("deny", ["a.example.org:443"], answers=("y",), sessions=["ffff0000"])
        listing = io.StringIO()
        with contextlib.redirect_stdout(listing):
            self.sa.list_live_sessions(self.project)
        self.assertIn(first["id"], listing.getvalue())
        self.assertIn(second["id"], listing.getvalue())

    def test_end_of_input_at_the_picker_changes_nothing(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        for sessions in (None, [live["id"]]):
            with self.assertRaisesRegex(RuntimeError, "No answer"):
                self.temporary("allow", ["a.example.org:443"], answers=(None,), sessions=sessions)
        self.assertEqual(list((live["dir"] / "in").iterdir()), [])

    def test_a_saved_change_reaches_a_session_that_registered_during_the_prompt(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        late = []

        def register_then_approve():
            late.append(self.session(approval=token))  # launched under the still-current approval
            return "y\n"
        self.answers = [register_then_approve]
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.change_project_hosts(self.project, str(self.settings), "deny", ["a.example.org:443"],
                                         write=True)
        queued = list((late[0]["dir"] / "in").iterdir())
        self.assertEqual(len(queued), 1)
        self.assertEqual(json.loads(queued[0].read_text())["from"], token)

    def test_session_ids_are_only_for_temporary_changes(self):
        args = self.sa.parse_cli(["project", "allow-host", "--session", "3f9a", "a.example.org:443"])
        self.assertEqual(self.sa.split_session_arguments(args), (["a.example.org:443"], ["3f9a"]))
        args = self.sa.parse_cli(["project", "allow-host", "--session", "3f9a,8e7d", "--session", "1c2b",
                                  "a.example.org:443"])
        self.assertEqual(self.sa.split_session_arguments(args)[1], ["3f9a", "8e7d", "1c2b"])
        args = self.sa.parse_cli(["project", "allow-host", "-w", "--session", "3f9a", "a.example.org:443"])
        with self.assertRaisesRegex(RuntimeError, "temporary"):
            self.sa.split_session_arguments(args)

    def test_the_picker_chooses_sessions(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        token = self.sa.approval_token(self.project)
        first, second = self.session(approval=token), self.session(approval=token)
        order = [d for d, _ in self.sa.live_sessions(self.project)]
        choice = str(order.index(second["dir"]) + 1)
        channel = self.Channel()
        self.serve(second, channel)
        out = self.temporary("deny", ["a.example.org:443"], answers=(choice,))
        self.assertIn("Type all, or numbers", self.output.getvalue())
        self.assertNotIn("default", self.output.getvalue())
        self.assertIn("a.example.org:443: sent", out)
        self.assertEqual(list((first["dir"] / "in").iterdir()), [])
        self.assertEqual(self.sa.parse_choices("2,4 6-8", 9), [2, 4, 6, 7, 8])
        for bad in ("0", "3-2", "2-", "-2", "10", "2,,x"):
            with self.assertRaises(RuntimeError, msg=bad):
                self.sa.parse_choices(bad, 9)
        for answer in ("3", "0", "1 9", "1-3"):
            with self.assertRaisesRegex(RuntimeError, "Not a choice"):
                self.temporary("deny", ["b.example.org:443"], answers=(answer,))
        # "all", typed: every session.
        out = self.temporary("deny", ["b.example.org:443"], answers=("all",))
        self.assertIn("(session " + second["id"][:8] + "): b.example.org:443: sent", out)
        self.assertIn("(session " + first["id"][:8] + "): no reply", out)  # nobody serves it here

    def group_setup(self, groups, project=None):
        # An approved project, one served session, and these group files.
        self.current = None
        HostCommandTest.setUp(self)
        for name, group in groups.items():
            path = self.config / "groups" / (name + ".jsonc")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(group))
        self.write_project(project or {})
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        channel = self.Channel()
        self.serve(live, channel, seconds=10)
        return live, channel

    def allow_group(self, *names, answers=("y",), sessions=()):
        self.answers = list(answers)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.sa.main(["project", "allow-group-hosts", *names, *(a for i in sessions for a in ("--session", i))])
        return out.getvalue()

    def test_allow_group_sends_its_domain_lists_and_saves_nothing(self):
        live, channel = self.group_setup({
            "net/base": {"network": {"allowedDomains": ["base.example.org:443"]}},
            "net/cdn": {"extends": ["net/base"], "filesystem": {"allowRead": ["/opt/x"]},
                        "network": {"allowedDomains": ["*.cdn.example.org:8443", "any.example.org"],
                                    "deniedDomains": ["bad.cdn.example.org"]}},
            "net/pay": {"network": {"allowedDomains": ["pay.example.org:443", "base.example.org:443"]}}})
        before = (self.project / ".srt-agent.jsonc").read_text()
        token = self.sa.approval_token(self.project)
        out = self.allow_group("net/cdn,net/pay", sessions=[live["id"][:6]])
        # Denies first, on every port that is allowed along with them.
        self.assertEqual(channel.calls, [
            ("deny", "bad.cdn.example.org:80"), ("deny", "bad.cdn.example.org:443"),
            ("deny", "bad.cdn.example.org:8443"), ("allow", "base.example.org:443"),
            ("allow", "*.cdn.example.org:8443"), ("allow", "any.example.org:443"), ("allow", "pay.example.org:443")])
        self.assertIn("pay.example.org:443: sent", out)
        self.assertIn("Nothing was saved", out)
        prompt = self.output.getvalue()
        self.assertRegex(prompt, r'"base\.example\.org:443"\S*   \(via group net/base\)')
        self.assertIn("only 443 here", prompt)
        self.assertIn("other settings in net/cdn do not", prompt)
        self.assertEqual((self.project / ".srt-agent.jsonc").read_text(), before)
        self.assertEqual(self.sa.approval_token(self.project), token)

    def test_allow_group_leaves_out_what_the_project_blocks_or_removed(self):
        _, channel = self.group_setup(
            {"net/cdn": {"network": {"allowedDomains": ["a.example.org:443", "b.example.org:443", "example.com:443",
                                                        "xn--a.example.org:443"]}}},
            {"network": {"deniedDomains": ["b.example.org"]},
             "remove": {"network": {"allowedDomains": ["example.com"]}}})
        self.allow_group("net/cdn")
        self.assertEqual(channel.calls, [("allow", "a.example.org:443")])
        self.assertEqual(self.output.getvalue().count("Left out: "), 3)

    def test_allow_group_sends_large_groups_in_batches(self):
        hosts = ["h" + str(i) + ".example.org:443" for i in range(40)]
        _, channel = self.group_setup({"net/big": {"network": {"allowedDomains": hosts}}})
        out = self.allow_group("net/big")
        self.assertEqual(channel.calls, [("allow", host) for host in hosts])
        self.assertEqual(out.count(": sent"), 40)

    def test_allow_group_withholds_allows_until_the_denies_are_confirmed(self):
        # The deny narrows the wildcard: never the one without the other.
        group = {"net/cdn": {"network": {"allowedDomains": ["*.example.org:443"],
                                         "deniedDomains": ["bad.example.org:443"]}}}
        for result in ("unknown", "closed", "not sent: x", "refused: x"):
            with self.subTest(result=result):
                _, channel = self.group_setup(group)
                channel.result = result
                out = self.allow_group("net/cdn", answers=("all",) if len(
                    self.sa.live_sessions(self.project)) > 1 else ("y",))
                self.assertTrue(channel.calls)
                self.assertNotIn("allow", [operation for operation, _ in channel.calls])
                self.assertIn("did not confirm the blocks", out)
                for directory, _ in self.sa.live_sessions(self.project):
                    shutil.rmtree(directory)
        # One session cannot be reached, the other confirms: only it gets the allows.
        good, channel = self.group_setup(group)
        bad = self.session(approval=self.sa.approval_token(self.project))
        (bad["dir"] / "in").rmdir()
        out = self.allow_group("net/cdn", answers=("all",))
        self.assertEqual(channel.calls, [("deny", "bad.example.org:443"), ("allow", "*.example.org:443")])
        self.assertIn("(session " + bad["id"][:8] + "): did not confirm the blocks", out)
        self.assertNotIn("(session " + good["id"][:8] + "): did not confirm", out)

    def test_saved_denies_go_along_with_a_wildcard(self):
        # Saved after the session started, so its own policy lacks them.
        _, channel = self.group_setup({"net/cdn": {"network": {"allowedDomains": [
            "bad.example.org:443", "*.example.org:443", "*.other.org:8443"]}}})
        self.write_project({"network": {"deniedDomains": ["bad.example.org", "bad.other.org:443", "x.else.org"]}})
        HostCommandTest.approve(self)
        self.allow_group("net/cdn")
        expected = [("deny", "bad.example.org:443"), ("allow", "*.example.org:443")]
        # bad.other.org is blocked on another port than the one allowed.
        self.assertEqual(channel.calls, expected + [("allow", "*.other.org:8443")])
        self.assertIn("saved deniedDomains", self.output.getvalue())
        channel.calls.clear()
        self.temporary("allow", ["*.example.org:443"], answers=("y",))
        self.assertEqual(channel.calls, expected)
        channel.calls.clear()
        channel.result = "unknown"
        self.temporary("allow", ["*.example.org:443"], answers=("y",))
        self.assertEqual(channel.calls, expected[:1])

    def test_a_wildcard_is_withheld_when_a_saved_deny_cannot_be_sent(self):
        _, channel = self.group_setup({"net/cdn": {"network": {"allowedDomains": [
            "*.example.org:443", "a.other.org:443"]}}}, {"network": {"deniedDomains": ["xn--a.example.org"]}})
        self.allow_group("net/cdn")
        self.assertEqual(channel.calls, [("allow", "a.other.org:443")])
        self.assertIn('Left out: "*.example.org:443"', self.output.getvalue())
        with self.assertRaisesRegex(RuntimeError, "cannot be sent to a running session"):
            self.temporary("allow", ["*.example.org:443"], answers=("y",))

    def test_allow_group_refusals(self):
        live, channel = self.group_setup({
            "net/cdn": {"network": {"allowedDomains": ["a.example.org:443"]}},
            "net/ip": {"network": {"allowedDomains": ["a.example.org:443"], "deniedDomains": ["10.0.0.1"]}},
            "tool/x": {"filesystem": {"allowRead": ["/opt/x"]}}})
        for name, answer, message in (("net/none", "y", "Unknown group net/none"), ("../x", "y", "Invalid group name"),
                                      ("tool/x", "y", "No allowedDomains or deniedDomains"),
                                      ("net/ip", "y", "Cannot apply deniedDomains"), ("net/cdn", "n", "Not confirmed")):
            with self.assertRaisesRegex(RuntimeError, message):
                self.allow_group(name, answers=(answer,))
        self.assertEqual(channel.calls, [])
        shutil.rmtree(live["dir"])
        with self.assertRaisesRegex(RuntimeError, "nowhere to go"):
            self.allow_group("net/cdn")

    def test_restoring_a_removed_host_cannot_be_temporary(self):
        self.current = None
        HostCommandTest.setUp(self)
        self.write_project({"remove": {"network": {"allowedDomains": ["example.com"]}}})
        HostCommandTest.approve(self)
        self.session(approval=self.sa.approval_token(self.project))
        with self.assertRaisesRegex(RuntimeError, "with --write"):
            self.temporary("allow", ["example.com:443"])

    def test_allow_host_hands_the_saved_change_to_running_sessions(self):
        self.current = None
        HostCommandTest.setUp(self)
        HostCommandTest.approve(self)
        live = self.session(approval=self.sa.approval_token(self.project))
        channel = self.Channel()
        state = self.serve(live, channel)
        self.answers = ["y"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.sa.change_project_hosts(self.project, str(self.settings), "allow", ["a.example.org:443"], write=True)
        self.assertIn("a.example.org:443: sent", out.getvalue())
        self.assertEqual(channel.calls, [("allow", "a.example.org:443")])
        self.assertEqual(state["approval"], self.sa.approval_token(self.project))
        # A second change finds the session under the new approval.
        self.answers = ["y"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.sa.change_project_hosts(self.project, str(self.settings), "deny", ["b.example.org:443"], write=True)
        self.assertEqual(channel.calls[-1], ("deny", "b.example.org:443"))


class NotifyRelayTest(unittest.TestCase):
    """Drives a real forked relay through its FIFO, with short limits."""

    def setUp(self):
        self.base = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.base, True)
        self.sa = load_launcher()
        home = self.base / "home"
        home.mkdir()
        self.sa.account_home = lambda: home
        self.log = self.sa.approval_directory(create=True).parent / "notify.log"
        self.temp = self.base / "tmp"
        self.temp.mkdir()
        self.sa.NOTIFY_MIN_INTERVAL = 0
        self.sa.NOTIFY_LOG_SUMMARY = 0

    def start(self, script):
        program = self.base / "notify.sh"
        program.write_text("#!/bin/sh\n" + script)
        program.chmod(0o755)
        fifo = self.sa.start_notify_relay([str(program)], str(self.temp), "claude", self.base)
        writer = os.open(fifo, os.O_WRONLY)
        self.addCleanup(os.close, writer)
        return writer

    def wait_for(self, text, count=1, seconds=15):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            log = self.log.read_text() if self.log.exists() else ""
            if log.count(text) >= count:
                return log
            time.sleep(0.1)
        self.fail("log never showed " + repr(text) + " x" + str(count) + ":\n" + log)

    def test_the_helper_holds_the_only_write_end_without_notifications(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        control = {"reader": reader, "writer": writer, "timeout": 1,
                   "baseline": b'{"network": {"allowedDomains": [], "deniedDomains": []}}'}
        # The helper closes its copy of the read end; this process keeps it.
        self.assertIsNone(self.sa.start_notify_relay(None, str(self.temp), "claude", self.base, control))
        with self.assertRaises(OSError):
            os.fstat(writer)  # closed in the launcher
        self.wait_for("live network changes: on")
        os.set_blocking(reader, False)
        with self.assertRaises(BlockingIOError):  # no EOF: the helper still holds the write end
            os.read(reader, 1)

    def test_junk_lines_are_summarized_not_logged_one_by_one(self):
        self.sa.NOTIFY_LOG_SUMMARY = 1
        writer = self.start("exit 0\n")
        os.write(writer, b"junk\n" * 500 + b"stop\n")
        log = self.wait_for("event stop: exit 0")
        self.wait_for("lines that are not event words")
        self.assertLess(log.count("\n"), 50)

    def test_a_new_event_beyond_the_cap_replaces_the_oldest(self):
        self.sa.NOTIFY_KILL_GRACE = 1
        writer = self.start("sleep 30\n")
        words = list(self.sa.NOTIFY_EVENTS)[:5]
        os.write(writer, b"".join(w.encode() + b"\n" for w in words))
        log = self.wait_for(": started", count=5)
        self.wait_for("older notifications replaced by newer ones")
        self.assertIn("event " + words[0] + ": exit", log + self.log.read_text())

    def test_stderr_capture_is_bounded_on_disk(self):
        self.sa.NOTIFY_MAX_FILE = 64 * 1024
        writer = self.start("head -c 10000000 /dev/zero >&2\necho done >&2\n")
        os.write(writer, b"stop\n")
        log = self.wait_for("event stop: exit")
        line = [l for l in log.splitlines() if "event stop: exit" in l][0]
        self.assertLess(len(line), 2300)  # tail only
        self.assertNotIn("done", line)  # writing stopped at the limit (unbounded, "done" would be the tail)

    def test_helpers_left_behind_count_until_they_end(self):
        self.sa.NOTIFY_MAX_SECONDS = 1
        self.sa.NOTIFY_KILL_GRACE = 1
        writer = self.start("sleep 30 &\nexit 0\n")  # like the click helper: same group, outlives the program
        os.write(writer, b"stop\n")
        self.wait_for("event stop: exit 0")
        self.wait_for("event stop: stopped after time limit")

    def test_a_program_ignoring_sigterm_is_killed(self):
        self.sa.NOTIFY_MAX_SECONDS = 0.5
        self.sa.NOTIFY_KILL_GRACE = 1
        writer = self.start("trap '' TERM\nwhile :; do sleep 1; done\n")
        os.write(writer, b"stop\n")
        self.wait_for("stopped after time limit")


if __name__ == "__main__":
    unittest.main()

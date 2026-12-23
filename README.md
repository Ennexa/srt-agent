# srt-agent

`srt-agent` runs AI coding agents — Claude Code, Codex, pi, dsh, Antigravity CLI (`agy`), or any agent you define — inside Anthropic's [sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) (`srt`) on macOS. Each launch builds one complete sandbox policy from your configuration, asks you to approve anything new or looser, and starts the agent with its own private home, temp folder and environment.

It is a single Python file, run by Apple's `/usr/bin/python3` in isolated mode (`-I`), using only the standard library.

- [Why](#why)
- [Requirements and installation](#requirements-and-installation)
- [Quick start](#quick-start)
- [How a launch is put together](#how-a-launch-is-put-together)
- [Files and folders](#files-and-folders)
- [The global config](#the-global-config)
- [Project files](#project-files)
- [Groups](#groups)
- [Agent groups](#agent-groups)
- [Generating groups for tools](#generating-groups-for-tools)
- [The template home](#the-template-home)
- [Network and filesystem rules](#network-and-filesystem-rules)
- [Switches](#switches)
- [Approvals](#approvals)
- [Importing ~/.srt-settings.json](#importing-srt-settingsjson)
- [Environment variables](#environment-variables)
- [Python](#python)
- [Agents, homes and storage](#agents-homes-and-storage)
- [Commands](#commands)
- [Focus-aware notifications (srt-agent-notify)](#focus-aware-notifications-srt-agent-notify)
- [Claude cross-session messaging](#claude-cross-session-messaging)
- [Checking a setup](#checking-a-setup)
- [macOS notes](#macos-notes)
- [Troubleshooting](#troubleshooting)
- [Security model and limits](#security-model-and-limits)

## Why

Coding agents run shell commands. Running them unsandboxed gives every command your full account: your SSH keys, cloud credentials, browser data, every project. `srt` confines a process with macOS Seatbelt and a filtering network proxy. `srt-agent` makes that practical day to day:

- **Deny by default.** Nothing in your home folder is readable unless granted. Network access is limited to listed domains. Host environment variables are not passed unless listed.
- **Per project, per agent.** Each project gets its own storage outside the project folder; each agent gets its own home there, so Codex never sees Claude's credentials and one project's agent never sees another project's.
- **Reviewed changes.** Every change to what an agent may do — a new domain, a new read path, a group file edit — needs your approval before the next launch, and loosening changes get their own explicit questions.
- **Reusable pieces.** Groups (`lang/rust`, `tool/rg`, …) bundle grants per language or tool, generated from Homebrew's own records.

## Requirements and installation

- macOS (Apple Silicon or Intel).
- `srt` on your `PATH` (or `SRT_AGENT_SRT=/path/to/srt`).
- The agents you want to run (`claude`, `codex`, `pi`, `dsh`, `agy`, …).
- Apple's Command Line Tools (for `/usr/bin/python3` and `otool`).

This repository holds only programs:

| Source | Installed to |
|---|---|
| `bin/srt-agent`, `bin/srt-monitor`, `bin/srt-agent-update-tools` | `/usr/local/bin/` |
| `libexec/srt-agent-notify` | `/usr/local/libexec/` |
| `share/tmux/srt-agent-notify.tmux` | not installed: paste it into your tmux config |
| `examples/` | samples for `~/.config/srt-agent/` |

Your configuration (`~/.config/srt-agent/`, `~/.srt-settings.json`) lives elsewhere, for example in your dotfiles.

Install from the host, never from inside a sandbox:

```sh
make diff      # review what would change
make install   # runs the tests and the sandbox probes, then copies the programs root-owned into /usr/local
```

Before copying anything, `make install` runs the unit tests and the integration probes, filesystem first, then network. The probes launch this checkout's `bin/srt-agent` through your installed `srt` against a scratch home and project, and check that Seatbelt actually enforces the policy. Workspace, agent home and temp must be writable. Your home, the approval store, policy files, `srt`'s temp folder, other agents' homes and host-run project files (`.git/config` and hooks, `.envrc`, `devbox.json`, `.vscode`, `.srt-agent.jsonc`) must be out of reach. An extended group must grant exactly its paths. The network probes check that direct connections are refused and that only allowed domains get through the proxy. They need internet access, since they reach example.com, example.org, example.net and 1.1.1.1. If only they fail, `make install` says so and shows how to install without them: `make install SKIP_NETWORK_CHECK=1`. `make integration` runs every probe without installing. `SRT_AGENT_SRT_VERSION=x.y.z` fails the probes on any other `srt` version. If `srt` itself is broken and you need to install anyway, `make install SKIP_INTEGRATION=1` skips all probes.

The installed programs are root-owned copies, not links, so no agent can change them, however it was started. Changes in this checkout take effect only when you run `make install` again, which makes that your review step. Check that `/usr/local` and `/usr/local/bin` are owned by root (`stat -f '%Su %Sp' /usr/local/bin`); an old Intel Homebrew install may have made them yours.

Then give it short aliases:

```sh
# ~/.zshrc — use the literal path, not $HOME
alias claude='/usr/local/bin/srt-agent run claude'
alias codex='/usr/local/bin/srt-agent run codex'
alias pi='/usr/local/bin/srt-agent run pi'
alias dsh='/usr/local/bin/srt-agent run dsh'
alias agy='/usr/local/bin/srt-agent run agy'
```

`SRT_AGENT_<AGENT>` (upper case, `-` as `_`) overrides where an agent's executable is found, e.g. `SRT_AGENT_CLAUDE=/path/to/claude`.

## Quick start

1. Create the global config, `~/.config/srt-agent/config.jsonc`. It is the baseline for every agent and project; review it line by line. A minimal start:

   ```jsonc
   {
     "network": {
       "allowedDomains": ["github.com", "*.github.com", "*.githubusercontent.com"],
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
                     "/opt/homebrew/opt", "/opt/homebrew/Frameworks"],
     },
     "setEnv": {"DEVELOPER_DIR": "/Library/Developer/CommandLineTools"},
     "agents": {
       "claude": {"network": {"allowedDomains": ["api.anthropic.com", "claude.ai", "*.claude.ai",
                                                 "claude.com", "*.claude.com"]}},
     },
   }
   ```

2. In a project, create its project file and launch:

   ```sh
   cd ~/Projects/myapp
   srt-agent project init --extends lang/rust     # writes .srt-agent.jsonc
   claude                                         # asks for approval the first time
   ```

3. Preview without launching or approving: `srt-agent run --show claude`.

## How a launch is put together

Each launch merges these layers, in this order (later layers add to lists and win on single values):

| # | Layer | Where | Approval |
|---|---|---|---|
| 1 | Imported srt file (optional) | `~/.srt-settings.json` via `baseSettings` | global |
| 2 | Global config | `~/.config/srt-agent/config.jsonc` | global |
| 3 | Agent entry | `agents.<name>` in the global config | global |
| 4 | Agent group (automatic) | `groups/agent/<agent>.jsonc` and what it extends | global |
| 5 | Template home | `~/.config/srt-agent/home/` | global |
| 6 | Project groups | groups listed in the project's `extends` | per project |
| 7 | Project file | `<project>/.srt-agent.jsonc` | per project |
| 8 | Launcher protections | built in | — |

The launcher then adds its own blocks — reads of `/` and your home, writes to its own state, other agents' storage, `PATH` folders, Git hooks and similar — writes the result to a fresh policy file, and runs `srt --settings <policy> -- <agent>`. `srt` never reads your configuration directly.

## Files and folders

```
~/.config/srt-agent/
  config.jsonc                 global config
  groups/                      group files, one per group
    lang/rust.jsonc            "lang/rust"
    tool/rg.jsonc              "tool/rg"
    lib/node.jsonc             "lib/node"
    agent/pi.jsonc             applied automatically for pi
  home/                        template home

<project>/.srt-agent.jsonc     project file

~/.local/share/srt-agent/projects/<name>-<id>/     project storage
  project.json                 identity record
  agents/<agent>/home/         that agent's HOME
  agents/<agent>/tmp/          only with TMPDIR set to ${SRT_AGENT_STORAGE_PATH}/tmp
  shared/home/                 used instead with agentHome "shared"
  srt-tmp/<agent>/             srt's own temp (agents: no access)

/private/tmp/srt-agent-<uid>/<id>-<agent>/         that agent's TMPDIR, cleared by macOS
~/Library/Caches/srt-agent/<name>-<id>/            project cache (${SRT_AGENT_PROJECT_CACHE_PATH})
~/.local/state/srt-agent/approvals/                approval records
~/.local/state/srt-agent/locks/                    one lock per project while approving or changing its file
~/.local/state/srt-agent/staging/                  allow-host/deny-host write the new project file here first
~/.local/state/srt-agent/live/<project>/<session>/ running sessions with live network changes: requests and replies
~/.local/state/srt-agent/policies/<project>/       generated policies
```

All config files are JSONC: `//` and `/* */` comments and trailing commas are allowed; duplicate keys, `NaN`/`Infinity` and stray commas are errors. Approvals bind the parsed content, so editing a comment never asks again. Any key the launcher does not know, at any level, is refused rather than ignored.

## The global config

`~/.config/srt-agent/config.jsonc` (or `SRT_AGENT_SETTINGS`, or `--settings`). Every file is *flat*: srt's two lists sit next to the launcher's own keys.

| Key | Meaning |
|---|---|
| `network` | `allowedDomains`, `deniedDomains`, `allowUnixSockets`, `allowMachLookup`, [`allowLocalPorts`](#localhost-ports), and the switches `allowLocalBinding`, `allowAllUnixSockets` |
| `filesystem` | `allowRead`, `denyRead`, `allowWrite`, `denyWrite` |
| `allowAppleEvents`, `enableWeakerNestedSandbox`, `enableWeakerNetworkIsolation` | [switches](#switches); `allowPty` may appear only as `true` |
| `agents` | per-agent additions, and custom agents ([below](#agents-homes-and-storage)) |
| `groups` | inline groups (group files are usually easier) |
| `passEnv` | host variables to pass into the sandbox (`*` suffix = prefix) |
| `setEnv` | variables to set (`~/` = your real home, `${SRT_AGENT_PROJECT_CACHE_PATH}` = project cache) |
| `path` | extra folders appended to the agent `PATH` (readable, write-protected) |
| `toolsVenv` | a shared read-only Python venv for every project |
| `autoVenv` | use a project's `.venv` automatically |
| `agentHome` | `"isolated"` (default) or `"shared"` |
| `crossSessionMessaging` | Claude only: `"off"` (default), `"project"`, `"global"` |
| `baseSettings` | import `~/.srt-settings.json` ([below](#importing-srt-settingsjson)) |
| `notify` | host program to run on agent events ([Commands](#commands)) |
| `networkApproval` | live network changes for running sessions ([below](#live-network-changes)) |

`~/` in global paths means your **real** home, expanded before the agent's `HOME` is changed. Never write a bare `~` into `denyRead`: inside the sandbox `HOME` is the agent's home.

## Project files

A project is only accessible if it has a `.srt-agent.jsonc` in its root; there is no automatic current-directory access. The root is the nearest folder, from the current directory up to the enclosing Git root, that contains `.srt-agent.jsonc`. Without one, it is the Git root (the nearest ancestor containing `.git`, found without running Git), otherwise the current directory. An override above the Git root, such as one in your home, is never picked up.

A subfolder with its own override is therefore its own project, for example a package in `~/.dotfiles` or a member of a monorepo. Its Git directory is then outside the project and unreadable, so Git commands fail inside the sandbox. To allow read-only Git commands (`status`, `diff`, `log`) for that project, grant the repository explicitly in its override:

```jsonc
{"filesystem": {"allowRead": [".", "../.git"]}}
```

This lets the agent read the history of every file in the repository, not just the subfolder. Writes stay confined to the project, so commits still have to happen in your own shell. `project init` from a subfolder without an override creates the file at the Git root; use `--project` to start a subfolder project.

```jsonc
{
  "extends": ["lang/rust", "tool/build"],
  "filesystem": {"allowRead": ["."], "allowWrite": ["."]},
  "network": {"allowedDomains": ["api.example.com"]},
  "setEnv": {"CARGO_HOME": "${SRT_AGENT_PROJECT_CACHE_PATH}/cargo"},
  "remove": {"network": {"allowedDomains": ["github.com"]}},
}
```

| Key | Meaning |
|---|---|
| `extends` | groups to merge in, in order |
| `network`, `filesystem`, switches | as in the global config; relative paths are relative to the project root |
| `remove` | drop exact inherited entries (any of the four filesystem lists and four network lists), and inherited `mcpServers`/`lspServers` by name |
| `path`, `setEnv`, `agentHome` | as in the global config, for this project only |

`srt-agent project init [--extends a,b]` creates the file; existing files are never replaced. Write grants stay confined to the project. Reading your whole home, or starting from your home folder, needs `--allow-home` on every launch plus approval.

Removals match original inherited entries exactly. Removing an allow is not a deny, and removing a deny is not an allow; mandatory protections cannot be removed.

## Groups

Groups are reusable bundles a project pulls in with `extends`. Lists add up; for `setEnv`, later wins; the project's own entries come last.

**Group files** (recommended): `~/.config/srt-agent/groups/<name>.jsonc`, one group per file, the file name is the group name. Names may have one namespace folder: `groups/lang/php.jsonc` is `lang/php`. A suggested layout:

| Folder | For | Examples |
|---|---|---|
| `lang/` | languages and toolchains a project is written in | `lang/rust`, `lang/node`, `lang/php`, `lang/php82`, `lang/c` |
| `tool/` | programs a project calls | `tool/rg`, `tool/composer`, `tool/build` |
| `lib/` | building blocks other groups extend | `lib/node`, `lib/php-common` |
| `agent/` | applied automatically per agent | `agent/pi` |

A group file holds `network`, `filesystem`, `remove`, `path`, `setEnv`, `mcpServers`, `lspServers` ([MCP and LSP servers](#mcp-and-lsp-servers)), switches and `extends`:

```jsonc
// groups/lang/php.jsonc
{
  "extends": ["lib/php-common", "tool/composer"],
  "filesystem": {"allowRead": ["/opt/homebrew/Cellar/php"]},
}
```

- **Extends:** a group's own `extends` come first, in order; a group reached through several paths is applied once, where it first appears. Cycles and unknown names stop every launch, with the chain shown (`a -> b -> a`).
- **Rules:** hidden files and names not ending in `.jsonc` are skipped (editor backups are safe); an invalid name, a broken link, or a group defined both inline and as a file stops every launch. Links are followed, so groups can live in your dotfiles.
- **Protection:** the `groups/` folder, its namespace folders and every group file's real target are write-protected inside the sandbox.
- **Approval:** a project's approval covers the group files it reaches. Editing `lib/php-common.jsonc` re-asks only projects that use it; adding a new group asks nothing until a project extends it. Inline groups in `config.jsonc` are part of the global config and re-ask every project.

### A group for one launch

```sh
srt-agent run --with-group tool/foo claude                        # repeatable, or comma-separated
srt-agent run --with-group tool/foo claude --resume SESSION_ID    # pick up a session that needs it
```

`run --with-group` launches as if the project's `extends` also listed the group, after its own groups: everything in it applies, including `filesystem`, `path`, `setEnv`, servers, switches and `remove`. The project's own settings need their usual approval first; a second prompt then shows only what the group adds, with the same risk levels, and asks **at every launch**. Neither `.srt-agent.jsonc` nor the saved approval changes, so launches without the option are not affected and do not ask again. A group the project already extends adds nothing and is not asked about.

File access cannot be widened in a session that is already running: quit the agent and relaunch it this way. For domains alone, [`project allow-group-hosts`](#network-and-filesystem-rules) needs no relaunch. `--show` and `--check` take the option too.

## Agent groups

`groups/agent/<agent>.jsonc` is applied automatically whenever that agent runs, in every project — for agents that need more than their own executable, such as pi, which is a script that starts a node program from Homebrew:

```jsonc
// groups/agent/pi.jsonc
{
  "extends": ["lib/node"],
  "filesystem": {"allowRead": ["/opt/homebrew/Cellar/pi-coding-agent"]},
  "network": {"allowedDomains": ["api.anthropic.com"]},
  "setEnv": {"NODE_USE_ENV_PROXY": "1", "SSL_CERT_FILE": "/etc/ssl/cert.pem"},
}
```

Agent groups may hold `network.allowedDomains`, `filesystem.allowRead`, `path`, `setEnv` and `extends`; the groups they reach are held to the same keys (no writes, no switches). The agent's entry in `config.jsonc` wins on `setEnv`. Like that entry, agent groups count as global settings: changing one asks every project again. `--show` lists the `agent_groups` that applied.

Single-file agents (Claude Code's native build, Codex's Rust binary) need no agent group: the launcher always grants the agent's own executable.

## MCP and LSP servers

A group can bring its MCP and LSP servers with it. Write them once, in an agent-neutral form, and srt-agent translates them for whichever agent a project launches. A project that `extends` the group gets the servers with no `claude mcp add`, `codex mcp add` or `pi mcp add`; dropping the `extends` drops them at the next launch.

```jsonc
// groups/tool/solidcraft-app.jsonc
{
  "extends": ["tool/solidcraft"],
  "filesystem": {"allowRead": ["/Users/joyce/Library/Application Support/SolidCraft/control/7878.token"]},
  "network": {"allowLocalPorts": [7878]},  // the app's control port
  "mcpServers": {
    "solidcraft-app": {
      "command": "sh",
      "args": ["-c", "exec solidcraft-cli mcp --connect 127.0.0.1:7878 --token \"$(cat '/Users/joyce/Library/Application Support/SolidCraft/control/7878.token')\""],
    },
  },
}

// groups/lang/rust.jsonc
{
  "lspServers": {
    "rust-analyzer": {"command": "rust-analyzer", "extensionToLanguage": {".rs": "rust"}},
  },
}
```

`mcpServers` and `lspServers` go in group files, inline groups, the global config and the project file (not in agent groups yet). Each entry:

| Key | For | |
|---|---|---|
| `command`, `args`, `env` | both | one executable (not a shell string), its arguments, extra variables. Codex doesn't give stdio servers the agent's own environment (Claude and pi do), so put what a server needs in `env` |
| `cwd` | MCP | the server's folder; Claude can't set one, so such an entry is skipped for Claude |
| `url` | MCP | a streamable-HTTP server, instead of `command`; its host must also be in `allowedDomains` |
| `bearerTokenEnvVar` | MCP, with `url` | the variable holding the token, sent as `Authorization: Bearer …`. Pass it into the sandbox with `passEnv` or `setEnv`; srt-agent warns at launch when it isn't set |
| `extensionToLanguage` | LSP, required | `{".rs": "rust"}` |
| `agents` | both | only these agents; default: every agent that can load the entry |

- **The servers run inside the sandbox**, as children of the agent. This grants nothing: the group must still grant the files, domains and sockets they need (above, the token file).
- **Values are literal.** Only a leading `~/` (your real home) and `${SRT_AGENT_PROJECT_CACHE_PATH}` (anywhere in the value) are expanded, as in `setEnv`. A value the agent itself would reinterpret is refused for that agent rather than escaped: `${` for Claude, and for pi an `env` value containing `${` or starting with `!`.
- **Names** use letters, digits, `-` and `_`; `my-server` and `my_server` count as the same name.
- **Merging:** the global config, then the groups in `extends` order, then the project. A later entry with the same name replaces the earlier one whole, never field by field.
- **Dropping one in a project:** `"remove": {"mcpServers": ["solidcraft-app"]}` (or `lspServers`) drops an inherited server before the project's own entries apply. Naming a server nothing defines is an error. A group's `remove` drops what earlier layers defined.
- **Approval:** a new or changed server is a MEDIUM line in the approval prompt, credited to its group (`MEDIUM  + mcpServer "solidcraft-app": sh -c "…"   (via group tool/solidcraft-app)`); a removal is low. Editing a comment asks nothing.

**Per agent.** Flags are added for every `srt-agent run`, before your own arguments; `exec` gets none.

| Agent | MCP servers | LSP servers |
|---|---|---|
| claude | `--mcp-config=<file>` | a plugin, passed with `--plugin-dir <folder>`; Claude starts the server when its LSP tool is used on a matching file |
| codex | `-c mcp_servers.<name>.<key>=…` per field | not supported: skipped with a notice |
| pi | a session-only extension, passed with `-e <file>`, that registers them | not supported: skipped with a notice |
| dsh, agy, custom agents | not supported unless a custom agent names a style: `"agents": {"mine": {"binary": "mine", "mcp": {"style": "claude"}, "lsp": {"style": "claude-plugin"}}}` (`claude`, `codex` or `pi-extension`) | |

An entry an agent can't load is skipped for that agent with one line at launch, so one group can serve every agent. When `agents` names the agent, it's a configuration error instead, at approval and at every launch. `run --show` lists `mcp_servers` and `lsp_servers`: each entry, which agents get it, and how this agent would receive it.

For managed Codex stdio servers, the sandbox bootstrap adds `env_vars` for launcher-managed settings (including `setEnv`) and variables added by srt, such as proxy settings. It passes names only. Explicit server `env` keys take precedence, including case variants such as `npm_config_cache`. Host variables supplied only through `passEnv` are excluded from this extra forwarding. Codex still applies its own default inheritance. These flags are generated after the collision check inside the sandbox, so `--show` omits them.

**Your own servers win, as far as srt-agent can see them.** srt-agent never writes an agent's configuration. Generated files go in a fresh folder per launch in srt-agent's state folder, `~/.local/state/srt-agent/launch/<project>/<agent>/<random>/`, which every sandbox write-protects (even with `--allow-home` and a whole-home write grant): each session can only read its own. They're written once, before the session starts; folders of sessions that have ended are deleted at a later launch. Before passing anything, srt-agent checks the names the agent already has:

- **claude:** user and project servers in `.claude.json` (in Claude's config folder in the agent home) and the project's `.mcp.json`. A managed server with a taken name is skipped with a notice. If either file can't be read, or a folder on the way is a link, no managed MCP servers are passed. Servers that come from Claude plugins or managed settings are **not** checked: for those, Claude's own precedence decides.
- **codex:** `codex mcp list --json`, run in the sandbox with your `-c`, `-p`, `--enable`, `--disable` and `-C` arguments, in the folder `-C` names (so it sees a trusted nested folder's `.codex/config.toml`, as the session does), at most 10 seconds (`--show` prints its last measured time). A taken name is skipped; if the list fails, no managed servers are passed.
- **pi:** pi itself lets a fully defined server of the same name in its `mcp.json`, or in a trusted project's `.pi/mcp.json`, win over a registered one; srt-agent only prints a notice. An entry there with only `"enabled": false` does **not** turn a managed server off: use `remove.mcpServers`. With `--no-mcp`, `--no-extensions` or `-ne` among your pi options, no servers are passed (one notice). pi recognises its commands (`pi mcp list`, `pi install`, …) only as the first argument (after any `--agent-dir <dir>`), so when that argument is a bare word srt-agent passes no `-e`: start with an option, such as `-p "prompt"`, to get the servers with a prompt.

This is a check at launch, not a guarantee for the whole session: a server another session adds afterwards (`claude mcp add`) isn't seen. Then Claude's own precedence decides, Codex merges the two for that session only (`-c` is never saved), and pi's own entry wins. The next launch skips the managed one.

### A browser for agents (`tool/browser`)

A visible browser can't run inside srt: Chromium needs a Unix socket in a random temp folder for its profile lock, and its window needs Mach services (window server, pasteboard, per-process names) that the sandbox doesn't allow. [`examples/groups/tool/browser.jsonc`](examples/groups/tool/browser.jsonc) therefore splits the work:

- **[`srt-edge`](examples/groups/tool/srt-edge) `[--foreground] [PROJECT_DIR]`**, run by you in the project, starts [`srt-agent proxy --detach`](#a-proxy-for-programs-outside-the-sandbox-srt-agent-proxy) (asking for approval first if needed) and then Microsoft Edge, outside the sandbox: one profile per project (`~/Library/Application Support/srt-agent-edge/<project>-<id>`), DevTools on `127.0.0.1:20000+n`, and the proxy on `127.0.0.1:30000+n` for all its traffic, where n comes from the project id. It returns your prompt and stops the proxy when Edge quits. With `--foreground` it stays until then, and Ctrl-C stops the proxy (leaving Edge without network). If the project's proxy is already running, it only opens Edge.
- **Playwright MCP runs inside the sandbox** and connects to Edge's DevTools port.
- Logins and the cart stay in the Edge profile, so you can check out yourself later with `srt-edge` alone.

Setup: `srt-agent group create tool/node --tool node --tool npx`, copy `browser.jsonc` to `~/.config/srt-agent/groups/tool/`, [`net/cdn.jsonc`](examples/groups/net/cdn.jsonc) (common public CDNs such as `code.jquery.com`, which `tool/browser` extends) to `~/.config/srt-agent/groups/net/`, and `srt-edge` anywhere on your PATH, add `"tool/browser"` to the project's `extends`, and allow the shop's hosts (`srt-agent project allow-host -w HOST:443`). Then `srt-edge`, and the agent in another terminal. The group turns on `allowLocalBinding`, which also lets agents run and reach other servers on this Mac. Through `net/cdn`, the project's agents can also reach those CDNs, and unpkg and jsDelivr serve any published npm package or GitHub file.

Live `allow-host` and `allow-group-hosts` changes reach the running proxy. Hosts it refused are in its log, `~/.local/state/srt-agent/proxy/<project>-<id>.log`.

This is a guard rail, not a boundary: through DevTools an agent controls a browser that isn't sandboxed, so a deliberate one could open a context without the proxy, open `file://` pages or save downloads. Start Edge only while an agent should use it.

## Generating groups for tools

```sh
srt-agent group create --tool rg                    # -> groups/tool/rg.jsonc
srt-agent group create dev --tool rg --tool fd      # one group, several tools
srt-agent group create agent/pi --tool pi
srt-agent group create lang/php86 --tool /opt/homebrew/opt/php@8.6/bin/php
srt-agent group update tool/rg                      # after brew install/upgrade
```

The generator inspects, and never runs, the program:

- **Homebrew:** its formula and every runtime dependency, read from Homebrew's `INSTALL_RECEIPT.json` records. Whole formula folders (`Cellar/<formula>`) are granted, so upgrades keep working.
- **Linked libraries:** `otool -L`, following `@rpath`, `@loader_path` and `@executable_path`. System libraries are skipped (already readable).
- **Scripts:** the interpreter from the `#!` line, recursively (`composer` → PHP, `http` → Python).
- **Package folders:** a global npm package's folder under `lib/node_modules` (never all of `lib/`); a Composer `vendor` folder (not its parent, which holds `auth.json`); a Python virtualenv (`uv tool`, `pipx`) as a whole; a self-contained Python (uv, python.org) with its standard library.
- **`path`:** a tool found outside the standard `PATH` folders gets a `path` entry so it is found by name — note that everything in that folder becomes readable. `--no-path` leaves it out, for a tool reached another way, such as a server started by its full path, or a JDK reached through the `/usr/bin/java` stub, which runs the JDK `JAVA_HOME` names. Set `JAVA_HOME` in a group of your own that extends the generated one: `group update` rewrites the generated file and would drop it.

  ```sh
  srt-agent group create tool/openjdk25 --tool /opt/homebrew/opt/openjdk@25/bin/java --no-path
  ```

  ```jsonc
  // groups/lang/openjdk25.jsonc: yours, never regenerated
  {
    "extends": ["tool/openjdk25"],
    "setEnv": {"JAVA_HOME": "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home"},
  }
  ```

The file's header records the command, each tool's location and anything unresolved; `group update` reads its `srt-agent:tools` and `srt-agent:options` lines, so it regenerates the group with the same tools and options (`--no-path`). Existing files are never replaced without `update` or `--force`, and either one discards hand edits: put additions in a group that extends the generated one. What static inspection cannot see: files a tool opens only while running (config files, plugins); the sandbox log names them on first use.

## The template home

`~/.config/srt-agent/home/` mirrors an agent home and is applied at every launch, in every project: `common/` for every agent, then `<agent>/` (`claude/`, `codex/`, `pi/`, …), which wins where both have the same file. A file at `home/<scope>/<path>` lands at `<agent home>/<path>`; inside the sandbox `~` is the agent's home.

| In the template | In the agent home |
|---|---|
| regular file | copied at every launch and write-protected, so an agent cannot rewrite its own instructions |
| `<agent>/.seed/<path>` | copied only if missing, then the agent's to change (e.g. `codex/.seed/.codex/config.toml`). The same path both managed and under `.seed/` in one folder is an error; across `common/` and `<agent>/`, the agent's entry wins |
| link to a file outside the template | recreated as a link; the target is readable, not writable, and edits are live |

A link to a file inside the template is followed and copied, so one file can serve several names.

- **Allowed entries:** regular files, folders and links to files. Links to folders, broken links, links into srt-agent's storage, files over 1 MiB and special files stop the launch. `.local/bin` and `.claude/sessions` belong to the launcher.
- **Existing files:** a file the launcher did not write is kept as `<name>.srt-agent-backup-<time>` before being replaced. Files dropped from the template are removed if unchanged.
- **Shared homes:** with `"agentHome": "shared"`, two agents' folders may not both contain the same path.
- **Safety:** writes into the agent home go through descriptors that never follow links, so a link planted by an agent stops the launch. The template folder is write-protected inside the sandbox.
- **Approval:** the template is part of the global settings; changing it asks every project again. For a link only the link is approved; its target's content is live.
- **Checking:** `srt-agent run --show claude | jq '.template_files'`. An agent's home in a project appears the first time it runs there. `--show` lists the files a launch would write but changes nothing on disk: no folders, links, template files or policy file.

Example — one real instructions file for all agents, plus notes only sandboxed agents see:

```
home/
  common/.srt-agent/global.md      -> link to ~/.agents/AGENTS.md
  common/.srt-agent/sandbox.md        sandbox notes
  claude/.claude/CLAUDE.md            @~/.srt-agent/global.md
                                      @~/.srt-agent/sandbox.md
  codex/.codex/AGENTS.md              "Before anything else, read ~/.srt-agent/global.md
                                       and ~/.srt-agent/sandbox.md and follow both."
  pi/.pi/agent/AGENTS.md           -> link to ~/.agents/AGENTS.md
  pi/.pi/agent/APPEND_SYSTEM.md    -> ../../../common/.srt-agent/sandbox.md
```

[`examples/home/common/.srt-agent/sandbox.md`](examples/home/common/.srt-agent/sandbox.md) is a starting point for the sandbox notes: it tells agents that `~` is their own home, not yours, what a blocked file or host looks like and to report it rather than work around it, and that `toolpy` runs the [shared tools venv](#python) (no pip; missing libraries are yours to add with `srt-agent-update-tools`). Copy it into your template.

Claude imports both files; Codex has no import syntax, so it is told to read them; pi loads `AGENTS.md` from its agent folder and appends `APPEND_SYSTEM.md` to its system prompt, so nothing depends on the model finding the files (told to read `~/...`, a model may guess your real home from the project path instead of the agent's). A trusted project's `.pi/APPEND_SYSTEM.md` replaces the agent folder's, so add the sandbox notes there too. To confirm: `/memory` in Claude, pi's startup header, or ask any agent a question only those files answer.

## Network and filesystem rules

srt's precedence decides what the lists mean:

- **`allowRead` beats `denyRead`.** A read block inside a read grant does nothing. The launcher refuses such ineffective `denyRead` entries rather than letting them look protective. It checks literal paths and globs against literal grants fully (as written and with links resolved) and glob grants against each block's literal part; two partly overlapping globs cannot be decided, so a block that passes is not proven effective.
- **`denyWrite` beats `allowWrite`.** The launcher uses this for its protections, and refuses to launch if any write block would cover the agent's own home or temp folder.
- **Links in a grant are resolved** when the policy is built (`/var` becomes `/private/var`). Links *inside* a granted folder are not: following one needs the target to be granted too. That is why the Homebrew link folders (`bin`, `opt`, …) grant nothing by themselves.
- **Grants overlapping srt-agent's own storage or cache roots are refused**, except whole-home access with `--allow-home`.
- **Always blocked:** reading `/` and your home (except what is granted), `/root`, the launcher itself; writing the project's (and an enclosing repository's) `.git/config`, `.git/hooks`, a `.git` gitlink file, the config and hooks of submodules and linked worktrees present at launch, `.envrc`, `devbox.json`, `.env` and `.vscode` (host tools would run what is planted there), every folder on the host or agent `PATH`, srt-agent's config, groups, template, approvals and policies.

Domains: wildcard entries like `*.github.com` cover subdomains (not `github.com` itself). An entry may name one port, `api.example.com:443` or `*.example.com:8443`; without a port it covers every port. `deniedDomains` wins over `allowedDomains`, so `deny-host` can block one port of a host a wildcard allows. Domains go through srt's proxy; everything else on the network is blocked (`EPERM`).

To allow or block a host from the terminal, without editing the file:

```sh
srt-agent project sessions                            # running sessions that take live changes
srt-agent project allow-host api.example.com:443      # those sessions, until they end
srt-agent project allow-host -w api.example.com:443   # also saved to network.allowedDomains
srt-agent project deny-host api.example.com:443       # block, the same way (-w: network.deniedDomains)
srt-agent project allow-host --session 3f9a api.example.com:443   # that session, no picker
srt-agent project allow-group-hosts net/cdn           # a group's domains, until those sessions end
```

Each takes one or more hosts (at most 16): `api.example.com:443`, `*.example.com:443` (its subdomains, not `example.com` itself), or an `http`, `https`, `ws` or `wss` URL such as `https://api.example.com/v1` (its host and port; the path is dropped). Without a port, 443; a URL without one gets its scheme's port. Names are lower case with at least one dot (a wildcard needs at least `*.example.com`); no bare `*`, IP addresses, `localhost` or `xn--` names. The prompt shows the entry as it will be applied, e.g. `*.example.com:443`.

**By default a change is temporary.** It goes only to running sessions of the project that have [live network changes](#live-network-changes) on, and lasts until they end. Nothing is saved. With one session running, the confirmation names it and asks `[y/N]`. With several, you choose when confirming: the prompt numbers them, and you type `all`, or numbers such as `1,3` or ranges such as `1-3`. Anything else, including Enter, `y` and end of input, cancels: a reflex never applies a change everywhere. `--session ID[,ID...]` (ids, or their first few characters, from `srt-agent project sessions`; comma-separated or repeated) names them instead and asks a plain yes/no. Without such a session there is nothing to apply it to, and the command says to use `--write`. Restoring a host the project's `remove` dropped cannot be temporary.

**With `-w`/`--write` it is also saved.** The entry is added to `.srt-agent.jsonc` with its comments kept, but only after you approve it in the usual prompt, which shows just this change; declining writes nothing. A project with other unapproved changes is refused until you run `srt-agent project approve`, so this approval never covers anything else. With `--write`, a host that is already allowed (or already blocked, for `deny-host`) is refused; a wildcard counts as allowed or blocked only if one entry covers all of it. Allowing one that a `deniedDomains` entry blocks is always refused. A temporary change is not checked against the saved settings: a running session keeps the policy it launched with, so a host added to a group or the project file since then can still be given to it, before or after that edit is approved, and each session skips what its own policy already has. Saved blocks still count: allowing a wildcard such as `*.example.com:443` first sends the saved `deniedDomains` inside it, such as `bad.example.com`, because a session started before they were saved lacks them; one that does not confirm them does not get the wildcard. Giving back access that the project's `remove` dropped is a HIGH change that needs its own `yes`, whether it comes from `allow-host` or from editing the file by hand. The new file is written in srt-agent's own staging folder and moved into the project in one step, after checking that the project file still holds what you reviewed; this needs the state folder and the project on the same filesystem. "Already allowed" refers to the global, group and project lists, not to per-agent `agents.<name>.network` lists. Saved changes apply from the next launch, and, with [live network changes](#live-network-changes) on, also to every session already running (`--session` cannot be combined with `--write`: a session left out would differ from the saved settings). Without it, a running session (or a launch that has already passed its approval check) keeps the policy it started with, also after `deny-host` or `project revoke`. Tools that ignore proxy variables (plain Node) cannot connect; see [Troubleshooting](#troubleshooting).

**`allow-group-hosts GROUP...` applies whole groups temporarily**, for example the CDNs or payment gateways a page in the agent's browser needs for one task. The `allowedDomains` and `deniedDomains` of the named [groups](#groups), and of the groups they extend, go to running sessions with the same confirmation and `--session` as a temporary `allow-host`. The project does not need to extend the group, nothing is saved (there is no `--write`: add the group to `extends` to keep it), and nothing else in the group applies, such as its paths or servers (srt fixes those when a session starts; see [`run --with-group`](#a-group-for-one-launch)). The prompt lists every host and the group it comes from.

- A wildcard takes the saved `deniedDomains` inside it along, as for a temporary `allow-host`.
- Allows that the saved `deniedDomains` block or the project's `remove` dropped are left out, and the prompt says so.
- Live entries always name a port. A group's allow without one opens 443 only; a deny without one blocks 80, 443 and every port the same command allows.
- Hosts are sent in batches of 16, denies first. A session that does not confirm the denies does not get the allows. Each batch is [all or nothing per session](#live-network-changes): a host blocked by an earlier live `deny-host` makes that session refuse its whole batch.

### Live network changes

```jsonc
"networkApproval": {"live": true},
```

With `live` on (default off), each `srt-agent run` session gets a host-side helper that can change the session's network lists while it runs, through srt's `--control-fd`: it holds the only write end of a pipe whose read end only srt gets (inside the sandbox that descriptor is `/dev/null`). Each update is the launch policy with exact `host:port` entries appended to `allowedDomains` or `deniedDomains`, and is checked to change nothing else before it is written. The helper also decides each request against that session's own policy: a host already allowed or already blocked is skipped, and an allow that a deny in that session covers is refused (denies win, as in srt).

What it does and does not promise:

- **Sent, not confirmed.** srt never acknowledges an update, so a written update is reported as *sent*. srt applies it from the next connection it checks; it may exit before reading it.
- **New connections only.** A live deny stops new connections through srt's proxy. Connections already open stay open, and anything that does not go through the proxy is not covered: a host service reachable through an allowed Unix socket (especially with `allowAllUnixSockets`) or a local listener (with `allowLocalBinding` or `allowLocalPorts`) can still reach the network for the agent.
- **Network lists only.** Filesystem rules cannot change while a session runs.
- **Failures close the channel.** A write that fails or takes longer than `controlWriteTimeoutSeconds` (1–30) closes the channel for the rest of the session, and the result is reported as unknown: srt keeps the last policy it applied, which may or may not include that update.

Live changes are off for `exec`, `--check`, `--show`, `--no-pty-isolation`, launches without a terminal (except `srt-agent proxy`, which never gets one it could type into), srt older than 0.0.81 (the version the probes were run against), and policies with `parentProxy`, `mitmProxy`, `httpProxyPort`, `socksProxyPort` or `strictAllowlist`. A launch says why when `live` is on but cannot be used, and `--show` reports it as `live_network_changes`.

**What sends updates:** `srt-agent project allow-host`, `deny-host` and `allow-group-hosts` (always temporary). Once the change is confirmed (a temporary one), or saved and approved (`--write`), they hand it to the project's running sessions that have live changes on (the chosen ones, for a temporary change; all, for a saved one), wait up to `liveReplySeconds` (0–30, default 3; at least 3 for denies sent ahead of allows that depend on them) and print one line per session: `sent`, `skipped: …`, `refused: …`, `unknown`, or `no reply` (it may still apply it; it applies on the next launch in any case). A session only takes a saved change made from the approved settings it runs under; one started under other settings answers `not sent` and gets it at its next launch. A temporary change also reaches a session started under older approved settings, but never one started before a `project revoke` (it answers `not sent`), and it does not count that session as running under the current settings, so later saved changes still skip it. A temporary change leaves the saved settings as they are, so a session that was in step with them stays so and later changes still reach it.

- **A change is all or nothing per session** (at most 16 hosts per command; `allow-group-hosts` sends batches of 16): if a session refuses one host, for example one blocked there by a live deny, or one the project's `remove` dropped (restoring that applies only at the next launch), it gets none of them. A session that did not take a change then differs from the saved settings and takes no further live changes until it is relaunched; the command says so.
- **Only the latest approval counts.** A change still waiting in a session's inbox is dropped if another approval comes first (a hand edit and `project approve`, another `allow-host`, a revocation): the session then reports it as not sent, and what is saved applies at the next launch.
- **`project revoke` ends live changes** for every running session of the project: a change not yet sent is refused, even if the project is approved again with the same settings. What a session already received stays in force until it ends.
- **A launch racing a change:** if the approval changes while a session is starting, that session runs without live changes (the launch says so) rather than miss one. The hand-over goes through `~/.local/state/srt-agent/live/<project>/<session>/`, which agents can neither read nor write; nothing comes from the sandbox.

With `notify` configured, the session helper also runs it once per change it sent (`network-allowed`, `network-denied`) or could not confirm (`network-failed`), with the `host:port` entries in `srt_agent.entries`. The agent cannot send these events.

```jsonc
"networkApproval": {"live": true, "controlWriteTimeoutSeconds": 2, "liveReplySeconds": 3},
```

### A proxy for programs outside the sandbox (`srt-agent proxy`)

`srt-agent proxy`, run in a project, serves an HTTP proxy on `127.0.0.1` that applies that project's network policy to programs outside the sandbox, such as a browser an agent drives (see [`tool/browser`](#a-browser-for-agents-toolbrowser)). Point a program at it and srt's allowlist decides each of its connections, exactly as for the project's agents.

- **Where it runs:** inside srt, in a sandbox of its own named `proxy` that holds only the project's effective `allowedDomains` and `deniedDomains` (imported file, global config, groups and project file). It can read nothing but its own Python and `/dev/urandom`: not the project, your home or the global config. It can write nothing, and gets no Unix sockets, Mach services, `allowLocalPorts`, agent groups, `passEnv` or `setEnv`, whatever the project grants its agents. Local binding is on for it, since it listens; that also lets it connect to other services on localhost. It has no storage of its own (an `agents/proxy` folder is left over from an older version). `proxy` is reserved: no agent may take the name.
- **Approval:** the same as for an agent launch. If the project has changes waiting, the full prompt comes first, covering everything the project asks for and not only its domains; without a terminal to ask in, the launch is refused.
- **How it forwards:** each request goes on to srt's own proxy with srt's credentials added. HTTPS (and `wss://`) tunnels are spliced once srt accepts them; a refused host gets srt's own 403. Plain `http://` requests are sent one per connection.
- **Port:** `30000 + (first 8 hex digits of the project id) mod 10000` unless `--port` says otherwise, so each project keeps its own. A second proxy for the same project says the port is taken.
- **Live changes:** it registers like an agent session (`project sessions` lists it as `proxy`), so `allow-host` and `deny-host` reach it while it runs. That needs `networkApproval.live`.
- **Bounds:** at most 64 connections at once (a further one gets `503`), 2 seconds to send a complete request head of at most 64 KiB, and a tunnel is closed after 10 minutes without traffic in either direction.
- **Refused hosts** are logged (`srt-agent proxy: refused cdn.example.com:443 (403 Forbidden)`), so you can see what a page still needs. Plain `http://` refusals are not logged.
- **`--detach`:** the approval prompt, if any, comes first, in your terminal. The proxy then runs in a session of its own with no terminal (stdin `/dev/null`), logging to `~/.local/state/srt-agent/proxy/<project>-<id>.log`, which agents can neither read nor write and which each start replaces. The command returns once the proxy listens and prints its pid, which is also its process group: stop it with `kill -TERM -<pid>`. If the proxy stops or doesn't listen within 30 seconds, it fails with the log's last lines.
- **In the foreground** it prints to your terminal and Ctrl-C stops it, but it can neither read the terminal nor type into it: its stdin is `/dev/null`, and it holds the terminal write-only.
- **Limits:** any program on this Mac can use the proxy while it runs; it reaches only what the project allows. It decides only for programs that use it: a program outside the sandbox can always connect directly instead.

### Keeping API keys out of the sandbox (`srt-agent key-proxy`)

An agent that holds an API key in its environment shows it to every command it runs, and to every model it talks to. `srt-agent key-proxy` keeps the keys in a separate process, in a sandbox of its own, instead. Agents send their requests to it with a placeholder where the key goes and their session's token; it puts the real key in and sends the request on. No key ever enters a sandbox, and only running srt-agent sessions can use it, each for the providers its own network policy allows.

Configure it in the global config (`~/.config/srt-agent/config.jsonc`):

```jsonc
"keyProxy": {
  "port": 40000,             // optional; 40000 by default
  "agents": ["pi"],          // optional; every agent by default
  "keys": {
    "anthropic": {"upstream": "https://api.anthropic.com", "env": "ANTHROPIC_API_KEY"},
    "openai":    {"upstream": "https://api.openai.com/v1", "env": "OPENAI_API_KEY"},
    "google":    {"upstream": "https://generativelanguage.googleapis.com/v1beta", "env": "GEMINI_API_KEY"}
  }
},
"agents": {"pi": {"network": {"allowedDomains": ["api.anthropic.com", "api.openai.com"]}}}
```

A session may use a key only if its own policy allows that key's upstream host, as srt would decide a direct connection: an `allowedDomains` entry covers it and no `deniedDomains` entry does. So list the hosts for the agent as above, and a project can still take a provider away with `remove` or `deniedDomains`. Here pi gets `anthropic` and `openai`, not `google`. `--show` lists a launch's names under `key_proxy`.

Launch the agent with the keys in the launcher's environment, for example through keychain-env:

```sh
alias pi='KEYCHAIN_ENV=pi keychain-env run srt-agent run pi'
```

The launch takes every variable named under `keyProxy.keys` out of its own environment before anything else reads it, so they never reach the sandbox, whatever `passEnv` says. If no key proxy is running, it starts one in the background with those keys, and that one stops by itself once the last session using it has ended. Later launches find it running and only hand it their session. If none is running and none can be started (no keys, a failed start, or another program on its port), the launch is refused: the agent's provider URL points at that port, so it would send its requests to whatever listens there. This applies only to agents whose network policy allows a `keyProxy` upstream.

Then point the agent's provider at `http://localhost.localdomain:40000`, with `srt-agent-key-proxy:<name>` as the API key and the session token, which srt-agent puts in the sandbox as `SRT_AGENT_KEY_PROXY_TOKEN`, in an `X-SRT-Agent-Key-Proxy` header. For pi, in `~/.config/srt-agent/home/pi/.pi/agent/models.json` (a [template home](#the-template-home) file; pi expands `$NAME` in header values):

```json
{"providers": {
  "openai":    {"baseUrl": "http://localhost.localdomain:40000", "apiKey": "srt-agent-key-proxy:openai",
                "headers": {"X-SRT-Agent-Key-Proxy": "$SRT_AGENT_KEY_PROXY_TOKEN"},
                "compat": {"supportsDeveloperRole": true, "supportsStore": true}},
  "anthropic": {"baseUrl": "http://localhost.localdomain:40000", "apiKey": "srt-agent-key-proxy:anthropic",
                "headers": {"X-SRT-Agent-Key-Proxy": "$SRT_AGENT_KEY_PROXY_TOKEN"},
                "compat": {"supportsMessageThreads": true}}
}}
```

The `compat` flags matter: pi turns some features on only for the providers' own URLs. Remove any key pi saved for these providers (`/logout`): a saved key wins over `models.json`, and the key proxy refuses a request without the placeholder.

- **What it replaces:** only a value that is exactly `srt-agent-key-proxy:<name>`, in `Authorization` (also as `Bearer …`), `x-api-key`, `x-goog-api-key` or `api-key`; never one in the URL, where a redirect or an error could hand the key back. A response header that repeats the key gets the placeholder back in its place. Response bodies are passed on as they are: an upstream that wrote the key into a reply would hand it to the agent, so `upstream` must be a provider you trust not to (the usual APIs do not). The real key goes where the placeholder was. Any other value, a real key included, is left alone.
- **Who may use it:** a request needs the token of a running session, and a key name that session's policy allows. Without a valid token it is refused (401), with a name the session may not use too (403). Each launch gets a new token; the key proxy keeps only its SHA-256, and never forwards the header. A token stops working within seconds of its session ending. Live `deny-host` on a running session does not reach the key proxy: the names are fixed at launch.
- **Where it sends:** to the `upstream` of that name, which only the global config sets. A request without a placeholder, with an unknown name, or with two different names is refused (401 or 400) and goes nowhere. The upstream's base path is put before the request's path, so `"upstream": "https://api.openai.com/v1"` turns `/chat/completions` into `https://api.openai.com/v1/chat/completions`.
- **How agents reach it:** through srt's proxy, by the name `localhost.localdomain`. `localhost` and `127.0.0.1` would not work: they are in `NO_PROXY`, so programs would connect directly, which only `--allow-local-binding` allows (and that opens every local port). srt refuses a name that resolves to a local address unless that address is allowed too, so each agent `keyProxy` serves gets exactly two entries: `localhost.localdomain:PORT` and `127.0.0.1:PORT`. No other local port opens, and live network changes keep working. `localhost.localdomain` must resolve to `127.0.0.1`: macOS does not list it by default, so add `127.0.0.1 localhost.localdomain` to `/etc/hosts`. The key proxy warns at startup if it is missing.
- **Keys:** taken from the variables named by `env` and handed to the key proxy on a pipe, never in its environment: macOS lets every process of yours, including programs inside other sandboxes, read the environment another was started with (`ps -E`), and removing a variable does not erase it there. So a launch of an agent the key proxy serves, `--detach` and `--reload`, started with the keys in their environment, first restart themselves without them, the keys on a pipe; started in the terminal, `srt-agent key-proxy` restarts itself the same way. The keys are then readable only for the moment before that restart. A name whose variable is unset is refused with a warning; with none set, it does not start. It never logs a key.
- **Streaming:** responses are passed on as they arrive, so streamed (server-sent event) replies are not held back.
- **Browsers:** a request with `Origin` or `Sec-Fetch-Site`, which only browsers send, is refused, as is any `Host` other than `localhost.localdomain:PORT` or `127.0.0.1:PORT`. A web page cannot use it through your browser.
- **Its own sandbox:** a small supervisor on the host opens the port, keeps track of the running sessions, and starts the key server under srt, handing it the keys on a pipe. The key server can read only its Python, `srt-agent` itself, the list of sessions and its own freshness file; it can write and listen on nothing else, and reaches only the providers under `keyProxy.keys` it has a key for, with certificates checked against the macOS system roots. So a bug in the part that handles requests cannot reach your files or other hosts. It still holds the keys: a key server that was taken over could misuse them with those providers for as long as it runs. If the supervisor dies, the key server closes its port and ends.
- **While it is down, its port is free.** Between the old and new one during `--reload`, after `--stop` or a crash, another program of yours, or an agent allowed `allowLocalBinding`, could listen on that port and receive the session tokens and requests of agents still running (never the API keys). `allowLocalPorts` does not allow that. srt-agent refuses to start the key proxy, or a launch that needs it, while something else holds the port.
- **By hand:** `srt-agent key-proxy --detach` (with the keys in its environment) starts one in the background that runs until `--stop`; `srt-agent key-proxy` alone runs in the terminal until Ctrl-C. `srt-agent key-proxy --stop` stops whichever is running.
- **Stopping:** `--stop`, Ctrl-C and `--reload` all let requests already passed on finish, for up to an hour, and a new key proxy can start meanwhile. A second Ctrl-C (or `kill -TERM <pid>`) ends them at once.
- **Bounds:** at most 64 connections at once, one request each; a request has 2 minutes to arrive, and its body may be 64 MiB (256 MiB for all requests held at once). Its session is checked again once the body is in. A body whose length or chunks don't add up is refused, never passed on in part.
- **`--reload`**, run with the keys in its environment like a start (`KEYCHAIN_ENV=pi keychain-env run srt-agent key-proxy --reload`), replaces the running key proxy with one holding the current keys and config, in the same mode (stopping with its sessions, or running until `--stop`). The old one stops listening at once and finishes the requests it has already passed on (for up to an hour), so a streaming reply is not cut off. A request still arriving gets `503`, and nothing of it reaches the provider. Use it after changing a key or `keyProxy`. Only one key proxy runs: while one is running, starting another (by hand, or by a launch after `port` changed) fails with an error; `--stop` it first. Running sessions keep their names only while each name's `upstream` stays the same: one that a reload points elsewhere is refused (403) until the agent is started again, so its policy is checked against the new host. With none running, it starts one.
- **Its state:** the running key proxy and the sessions using it are recorded in `~/.local/state/srt-agent/proxy/` (`key-proxy.json`, `key-proxy-leases.json`, `key-proxy-fresh-<id>`), and it logs to `key-proxy.log` there. Agents can neither read nor write that folder. A session counts as using it from its launch until its process ends, so sleep does not stop it. The key proxy looks which sessions still run every 5 seconds and serves nobody once its last look is more than 15 seconds old, so a request right after waking the Mac may get one `503`. A second `--reload` during a start or reload is refused.
- **Where it runs:** on the host, not in srt: it must be able to reach the providers and is refused inside a sandbox. It is one process for your account, not per project.
- **Limits:** a session can spend your quota on any endpoint of the providers it may use, not only inference. Its token is in its own environment, so any program running as you could read it there and use the key proxy until that session ends: one outside the sandbox (`ps -E`), and also one inside another sandbox, since srt does not stop a sandbox reading other processes' environments. The same holds for the credentials of srt's own proxy. None can read the keys. Use keys with spending limits all the same.

### Workers for an orchestrator (`srt-agent worker`)

One agent session, the orchestrator, can hand tasks to other agents, the workers, and read their answers. You start every worker yourself; no agent can start another. Name them in the project file:

```jsonc
"agentTasks": {"orchestrators": ["claude", "codex"], "workers": ["codex", "pi"]}
```

```bash
srt-agent worker codex --name reviewer     # in one terminal; --name is optional
srt-agent run claude                       # in another: "ask reviewer to check this diff"
srt-agent worker                           # list this project's running workers, idle or busy
```

Orchestrators can be Claude, Codex or Pi, workers Codex or Pi. The orchestrator gets three tools (`list_workers`, `ask_worker`, `wait_task`) through an MCP server named `srt-agent-tasks`; it may ask you to allow them.

- **Clean or continued:** each task starts a new session of the worker's agent. An answer comes with a conversation ID; a follow-up that names it resumes that session, also after the worker was restarted.
- **One task at a time:** a busy worker refuses. For parallel work, start more workers. A task ends after 15 minutes.
- **Read-only:** a worker cannot write to the project, whatever write access your settings grant. It can write only its agent's home and temp folder, the project cache if used, and its own results. The orchestrator makes the changes. It does keep the Unix sockets, Mach services and localhost ports you allow: a service behind one, such as Docker, could change files for it.
- **Watching:** the worker's terminal shows each task, what the agent is doing, how it ended, and the command that opens its session afterwards (`srt-agent run codex -- resume <id>`). Codex leaves such sessions out of its `/resume` list; `srt-agent run codex -- resume --include-non-interactive` lists them. Wait until a task has ended before opening its session. Ctrl-C stops the worker and its task. A task is never run again by itself: not after a crash, and not by the next worker of that name.
- **Agent options** after `--` apply to every task, e.g. `srt-agent worker codex -- -m <model>`. The project's `mcpServers` are not passed to workers.
- **What you approve:** each pair is a HIGH line, because the orchestrator can use everything the worker's agent has without asking you: its sign-in, its past sessions in this project and its network access. The worker's answers can in turn influence the orchestrator. A read-only worker can still change its agent's home, which later sessions of that agent use. The named agents trust each other: one orchestrator could forge another's request. Other agents and projects cannot reach the tasks, except launches with `--allow-home`.
- **Not with** `--allow-home`, `allowAllUnixSockets` or a shared `agentHome`; workers also not with `allowAppleEvents`.

Tasks and answers stay in the project's storage, in `tasks/`. Nothing removes them yet; you can delete that folder while no worker or orchestrator runs.

## Switches

srt's on/off settings may be set in any layer; later layers win (project last). Turning one on is asked about at approval. A project file lives in the repository the agent can write, so it may turn on only `allowLocalBinding`. The other switches let code act outside the sandbox: a project file may turn them off, but only the global config, a group or the imported srt file may turn them on.

| Switch | Where | Effect when on |
|---|---|---|
| `allowLocalBinding` | `network` | agents may run servers listening on this Mac, and reach localhost |
| `allowAllUnixSockets` | `network` | every Unix socket, including Docker's (root) and agents holding your keys |
| `allowAppleEvents` | top level | agents may script other apps outside the sandbox |
| `enableWeakerNestedSandbox` | top level | weaker sandbox, for running inside Docker |
| `enableWeakerNetworkIsolation` | top level | weaker network isolation |

`--allow-local-binding` turns local binding on for one launch (for logins or a web UI). `allowPty` may appear only as `true` — agents run on their own pseudo-terminal. srt's proxy ports are never accepted.

## Localhost ports

`allowLocalPorts` in `network` lets agents connect to the localhost ports it names, and no others:

```jsonc
"network": {"allowLocalPorts": [7878]}
```

- **Prefer it to `allowLocalBinding`** when an agent only needs to reach a service that is already running, such as a desktop app's control port or a database. `allowLocalBinding` opens every localhost port and lets agents run listeners. With both, `allowLocalBinding` decides.
- **Lists merge:** the ports of the imported srt file, the global config, the groups and the project add up. `"remove": {"network": {"allowLocalPorts": [7878]}}` in a project drops one the global config or the imported file allows.
- **What listens there runs outside the sandbox**, so the agent can do whatever that service lets it do, and a local proxy on such a port carries traffic past the domain rules. Each new port is a MEDIUM line at approval.
- **Needs srt 0.0.84 or later.** Older releases ignore the setting, so srt-agent refuses to launch with them.

## Approvals

A launch with new or changed global or project settings stops for approval at the terminal. The prompt lists what changes for the agents since the last approval, one line per value, ranked by risk:

```
srt-agent: approval needed for "~/Projects/taskle" (settings changed)
  Groups: + "docker", + "lang/node"

  low     - allowRead "~/old-tools"
            tightens
  MEDIUM  + setEnv "FOO": "1"
  MEDIUM  + allowedDomains "registry.npmjs.org"   (via group lang/node)
  HIGH    ~ allowAllUnixSockets: off → on   (via group docker)
            EVERY Unix socket, including Docker's (root) and agents holding your keys
```

- The highest risk comes last, right above the questions, so it's still on screen when you answer.
- The lines come from the effective policy and launcher settings, compared before and after with groups merged in: `path` in order, `setEnv` credited to the layer whose value wins, and `agentHome` as the mode the launch will use. A switch to `shared` is MEDIUM and says that agents can then read each other's credentials. So a change can't hide in formatting or inside an extended group. Each line says where it came from: a group, the global config, `project remove` (an inherited entry the project drops), or (no note) the project file. An added group shows up once, on the `Groups` line; what it grants is listed with `via group`. A first approval compares against the global settings *before* the project's `remove`, so dropping an inherited block shows as the block it drops, at its own risk level.
- **HIGH:** switches that let code act outside the sandbox (`allowAllUnixSockets`, `allowAppleEvents`, the weaker-isolation switches), Unix sockets and Mach services, write access outside the project, and removed write blocks outside it. **MEDIUM:** domains, read access outside the project, removed read or domain blocks, `allowLocalBinding`, `allowLocalPorts`, new or changed MCP and LSP servers, and changes to settings such as `setEnv`, `path`, `passEnv`, `agents` or `notify`. **low:** tightenings, access inside the project, and everything else.
- Then come the questions, set apart from the summary. Each HIGH change gets its own step, and you must type `yes` in full. Everything else is approved together with one `y`, a step that's skipped when only HIGH changes remain. `d` at any question prints the full diff and resolved permissions, then asks again. Any other answer launches nothing and records nothing.

The first approval of a project compares against your global settings, which are the baseline, so only what the project and its groups add is listed. Colors follow `NO_COLOR`, and every value from a config file is shown JSON-escaped, so a file can't spoof the prompt.

Approval records live in `~/.local/state/srt-agent/approvals` (write-protected); `epochs/` counts each project's revocations. `srt-agent project approve` reviews without launching; `srt-agent project revoke` forgets the approval. `--show` previews without approving, and unattended launches fail if not approved. Files are re-checked after you answer, so a change during review aborts the launch. Only one approval or `allow-host`/`deny-host` change runs per project at a time; a second one stops with a message instead of waiting.

## Importing ~/.srt-settings.json

By default `srt-agent` never reads `~/.srt-settings.json`; it stays srt's own file for running `srt` directly. To use it as inherited defaults for every agent:

```jsonc
"baseSettings": "~/.srt-settings.json",
```

The file must be strict JSON (no comments) with srt's lists and switches only; anything else is refused. Its lists come first and its switches are the first layer. Changes to it need approval and appear in the diff; agents cannot write it. These are defaults, not a floor: a project's approved `remove` can drop any imported entry, deny rules included.

## Environment variables

The environment is deny-by-default. Only terminal and locale variables, each agent's own documented settings (Claude: `ANTHROPIC_*`, `CLAUDE_CODE_*`; Codex: `OPENAI_*`; dsh: `DEEPSEEK_API_KEY`, `DSH_*`; pi: `PI_*`; agy: `AGY_*`, `GEMINI_API_KEY`, `GOOGLE_GEMINI_BASE_URL`) and names listed in `passEnv` reach the sandbox. Cloud, GitHub and SSH-agent credentials are not inherited unless listed. `srt` runs outside the sandbox, and of your variables it gets only the terminal and locale ones as real environment variables. Agent settings and `passEnv` values travel inside a single variable, `SRT_AGENT_CHILD_ENV`, and only the launcher's wrapper inside the sandbox turns them back into variables. So host-side tools never run with them (a passed `NODE_OPTIONS`, for example, doesn't affect `srt`'s own Node). They do still pass through `srt` and its host-side children as that one variable, so you're trusting the installed `srt` with your provider keys, as you would with any launcher.

`setEnv` sets variables; precedence is global, then project, then the agent's. Launcher-managed names (`PATH`, `HOME`, `XDG_*`, proxies, `DYLD_*`, `LD_*`, …) cannot be set, except `TMPDIR`, which may point into `${SRT_AGENT_PROJECT_CACHE_PATH}` or be exactly `${SRT_AGENT_STORAGE_PATH}/tmp` or `${SRT_AGENT_TEMP_PATH}` (see [Temp folders](#agents-homes-and-storage)).

`${SRT_AGENT_PROJECT_CACHE_PATH}` names the project's own cache folder, `~/Library/Caches/srt-agent/<project>-<id>`, writable only for this project. It is outside the project, where srt's built-in blocks on `.vscode`, `.idea` and Git hooks do not apply, so crates and packages that ship such files unpack:

```jsonc
"setEnv": {"CARGO_HOME": "${SRT_AGENT_PROJECT_CACHE_PATH}/cargo", "TMPDIR": "${SRT_AGENT_PROJECT_CACHE_PATH}/tmp"}
```

srt-agent replaces it itself, before the agent starts, wherever it appears in a value, so it also works inside options (`"JDK_JAVA_OPTIONS": "-Djava.io.tmpdir=${SRT_AGENT_PROJECT_CACHE_PATH}"`). Each one must start a path that stays inside the folder: it is followed by `/`, a separator (space, `:`, `;`, `,`, `=`, a quote) or the end of the value, and `..` is refused. Nothing else is expanded: `$HOME` or `${HOME}` stay as written. `${SRT_AGENT_` is reserved, so a misspelt name is an error rather than passed on. It was called `{cache}` before; a value still starting with `{cache}` is refused with the new name. `TMPDIR` takes it only at the start, or one of the two values above.

## Python

- **Virtualenvs:** an activated venv (`VIRTUAL_ENV`) is carried into the sandbox: its `bin` comes first on `PATH`, and the venv and its base interpreter become readable. `--auto-venv` (or `"autoVenv": true`) uses the project's `.venv` when none is active; `--no-auto-venv` and `--no-venv` turn that off. Each venv's grants are approved once. A venv's `bin` and `pyvenv.cfg` are write-protected, so install packages that add commands on the host. Conda is not detected.
- **Shared tools venv:** `"toolsVenv": "~/.local/share/srt-agent/tools"` names one host-maintained, read-only venv for every project (spreadsheets, PDFs, …). Its `bin` comes after a project venv but before system Pythons, and a `toolpy` wrapper always runs it. Maintain it with `srt-agent-update-tools` (uv-managed Python, hash-pinned requirements). It always works in `~/.local/share/srt-agent`: list packages in `requirements.in` there (`examples/requirements.in` is a sample), and it writes `requirements.txt` and the `tools/` venv next to it.

## Agents, homes and storage

**Built-in agents:**

| Agent | Binary | Private config | Extra domains |
|---|---|---|---|
| `claude` | `claude` | `CLAUDE_CONFIG_DIR=<agent home>/.claude` | — |
| `codex` | `codex` | `CODEX_HOME=<agent home>/.codex` | OpenAI domains |
| `pi` | `pi` | `PI_CODING_AGENT_DIR=<agent home>/.pi/agent` | — (provider-specific) |
| `dsh` (alias `deepseek`) | `dsh` | `DSH_HOME=<agent home>/.dsh` | `api.deepseek.com` |
| `agy` | `agy` | `<agent home>/.gemini` (fixed; no variable moves it) | Google sign-in, Code Assist (`cloudcode-pa`), Gemini API |

**Extending or adding agents**, in the global config:

```jsonc
"agents": {
  "codex": {"filesystem": {"allowRead": ["/opt/homebrew/Caskroom/codex"]}},
  "agy":   {"filesystem": {"allowRead": ["/opt/homebrew/Caskroom/antigravity-cli"]}},
  "my-agent": {"binary": "my-agent", "homeEnv": {"MY_AGENT_HOME": ".my-agent"},
               "network": {"allowedDomains": ["api.example.com"]},
               "passEnv": ["EXAMPLE_API_KEY"], "setEnv": {"MY_AGENT_TELEMETRY": "0"}},
}
```

A custom agent requires `binary`; `homeEnv` paths are relative to its private home.

**agy notes.** Homebrew's `agy` is a wrapper that runs the real binary from `Caskroom/antigravity-cli`, so grant that folder as above. srt-agent sets `AGY_CLI_DISABLE_AUTO_UPDATE=true` (the install is read-only to the agent). agy keeps its sign-in token in the macOS Keychain, which `HOME` does not isolate, so a sign-in can be shared with agy outside the sandbox. Gemini Enterprise and pay-as-you-go accounts also need their hosts (`businessaicode.googleapis.com`, `aiplatform.googleapis.com` and the regional `*.rep.googleapis.com` ones) under `agents.agy.network.allowedDomains`. To use a Gemini API key instead of a Google sign-in, exporting `GEMINI_API_KEY` is not enough: agy also needs `"modelProvider": "gemini"`, and it reads that from the *agent home's* `.gemini/antigravity-cli/settings.json`, not yours. Set it once inside agy (`/settings`), seed it from the template (`home/agy/.seed/.gemini/antigravity-cli/settings.json`), or pass it per launch: `srt-agent run agy -- --settings '{"modelProvider": "gemini"}'`. An existing custom `agents.agy` entry keeps working. If its `binary` is another program, it stays exactly that custom agent and gets none of the built-in's defaults (variables, Google hosts, `--unsafe` flag). If it names `agy`, the built-in defaults are added, and its own `homeEnv`, `mcp` and `lsp` still apply, because the built-in defines none of them. agy reads MCP servers only from its own `mcp_config.json` files, so managed `mcpServers` are skipped for it.

**Homes.** Each agent runs with `HOME` set to its own folder in the project's storage, so its logins, settings, history and caches stay apart from yours, from other agents and from other projects. Agents therefore sign in once per project. `"agentHome": "shared"` gives a project's agents one shared home — mutual trust: each can read the other's credentials and change its configuration. Temp folders stay per agent either way, and switching modes never merges state.

**Temp folders.** Each agent's `TMPDIR` is `/private/tmp/srt-agent-<uid>/<id>-<agent>`, a folder only you can open, shared by that agent's sessions in the project. macOS clears it: everything at a restart, and every night files that nothing has read or changed for 3 days, **also while a session runs**. The folder itself and its `run/` stay: a link named `.launcher-anchor`, which agents cannot delete, keeps the cleanup from removing them as empty. A read or write grant that covers these folders, such as all of `/tmp`, is refused, because it would open other agents' and projects' temp files.

To keep temp files until you delete them, as earlier versions did, set `TMPDIR` in the global config, a group, the project file or an agent's entry:

```jsonc
"setEnv": {"TMPDIR": "${SRT_AGENT_STORAGE_PATH}/tmp"}
```

`${SRT_AGENT_STORAGE_PATH}` is the running agent's own folder, `agents/<agent>/` in the project's storage, so one line gives every agent a private folder. It works only in this exact value. `TMP`, `TEMP`, `CLAUDE_CODE_TMPDIR` (Claude's scratchpad and background task output) and srt-agent's own pipes move there too. `XDG_RUNTIME_DIR` and Claude's messaging sockets stay in `/private/tmp`: macOS allows 103 bytes for a socket path, and the storage path alone often takes most of that. For the same reason, a program that puts a socket directly in `TMPDIR` may fail with this setting ("path too long").

To use that for most projects but let macOS clear the ones that fill up the disk, set it in the global config and the default again in those projects' `.srt-agent.jsonc`:

```jsonc
"setEnv": {"TMPDIR": "${SRT_AGENT_TEMP_PATH}"}
```

`${SRT_AGENT_TEMP_PATH}` is the running agent's own folder in `/private/tmp`, described above. It too works only in this exact value. An agent's entry (`agents.<name>.setEnv`) wins over the project file, so set the storage path globally, not per agent.

`TMPDIR` may also point into the project cache (`${SRT_AGENT_PROJECT_CACHE_PATH}/tmp`), which all agents of the project share; Claude's own files then stay in `/private/tmp`. Any other location is refused.

Temp files left in the storage by earlier versions are not moved or deleted. A project that does not set `TMPDIR` to `${SRT_AGENT_STORAGE_PATH}/tmp` no longer uses them, also after you switch it back to the default. Delete them per project, once none of its sessions is running:

```sh
du -sh ~/.local/share/srt-agent/projects/*/agents/*/tmp | sort -h     # what is there
rm -rf ~/.local/share/srt-agent/projects/<name>-<id>/agents/*/tmp     # one project
```

Do not delete them for all projects at once if any uses the storage setting: these are then the live temp folders of its running sessions.

**Storage** lives under `~/.local/share/srt-agent/projects/<name>-<id>/`, where `<id>` is derived from the project's resolved path: renaming or moving a project starts fresh. An agent may write only its own `home` and `tmp`. Delete a retired project's storage and cache folders yourself.

`srt` itself runs with your real `HOME` and a sanitised `PATH`; the agent's home, `PATH` and variables apply only inside the sandbox, so nothing an agent writes is executed by `srt`. Host-side writes into agent-writable folders go through descriptors that never follow links, so a link planted by an agent stops the launch instead of redirecting a write.

## Commands

```
srt-agent run [options] AGENT [-- agent arguments]
srt-agent exec [options] AGENT [-- COMMAND...]     # a command, or $SHELL, in AGENT's sandbox
srt-agent project init [-e|--extends a,b] | approve | revoke
srt-agent project allow-host | deny-host [--session ID[,ID...]] HOST:PORT... # temporary; also *.HOST:PORT or a URL
srt-agent project allow-host | deny-host -w|--write HOST:PORT...           # saved
srt-agent project allow-group-hosts [--session ID[,ID...]] GROUP...        # a group's domain lists, temporary
srt-agent project sessions
srt-agent worker [--name NAME] AGENT [-- OPTIONS]    # a read-only agent that answers an orchestrator's tasks
srt-agent worker                                     # list this project's running workers (also: srt-agent workers)
srt-agent proxy [--port PORT] [--detach] [--show]    # the project's network policy as an HTTP proxy
srt-agent key-proxy [--detach | --stop | --reload]   # holds inference API keys outside every sandbox
srt-agent group create [NAME] --tool PROGRAM [--tool ...] [--no-path] [--force]
srt-agent group update NAME
```

| Option | Meaning |
|---|---|
| `--show` | print the effective policy, environment, groups and template files; launch and write nothing |
| `--check` | test the protections inside srt without starting an agent |
| `--with-group GROUP` | `run` only: also extend a group, [for this launch](#a-group-for-one-launch) |
| `-l`, `--allow-local-binding` | allow listeners and localhost for this launch |
| `--allow-home` | permit home launches and approved home-wide reads for this launch |
| `--project PATH` | use this project root |
| `--settings PATH` | use another global config |
| `--auto-venv`, `--no-auto-venv`, `--no-venv` | virtualenv handling for this launch |
| `--no-pty-isolation` | attach the agent directly to this terminal |
| `--unsafe` | `run` only: pass the agent's own permission-bypass flag — Claude `--allow-dangerously-skip-permissions` (bypass mode becomes available, not on at start) and project cross-session messaging, unless a messaging option or a configured `crossSessionMessaging` (even `"off"`) says otherwise, Codex `--dangerously-bypass-approvals-and-sandbox`, dsh `DSH_PERMISSION_MODE=danger-full-access` (only new dsh sessions: a resumed one keeps its preset; use `/permission` there), agy `--dangerously-skip-permissions`; pi has no prompts, so nothing is added. Other agents need `agents.<name>.unsafeArgs` (flags) or `unsafeEnv` (variables) in the global config. srt's sandbox still applies |
| `--resume [ID]` | Claude only, before `--` |
| `--cross-session-messaging off\|project\|global` | Claude only |

Launcher options go before the first `--`; everything after it is passed to the agent unchanged.

Interactive launches run the agent on a fresh pseudo-terminal in a new session, so it cannot type into your shell after it exits (`TIOCSTI`).

**Bell requests.** Agent hooks run without a terminal, so `printf '\a' > /dev/tty` fails with "Device not configured". Instead, the launcher's terminal relay sets `SRT_AGENT_BELL` to a private named pipe in the agent's temp folder; writing anything to it rings one bell on your real terminal. Only a bell character is ever written, so a hook cannot send other escape sequences to your terminal this way. For Claude, in the template's `settings.json`:

```jsonc
"preferredNotifChannel": "notifications_disabled",
"hooks": {
  "Stop":         [{"hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_BELL\" ] && printf . > \"$SRT_AGENT_BELL\" || true"}]}],
  "Notification": [{"hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_BELL\" ] && printf . > \"$SRT_AGENT_BELL\" || true"}]}]
}
```

With tmux, `set -g monitor-bell on` and `set -g bell-action other` turn the bell into an alert for windows you are not looking at. Not available with `--no-pty-isolation`.

**Notifications.** To run a program on your Mac when an agent finishes or needs you, name it in the global config. That can be the bundled [`srt-agent-notify`](#focus-aware-notifications-srt-agent-notify), a hook-based tool such as squawk, or your own script:

```jsonc
"notify": {"command": ["/usr/local/libexec/srt-agent-notify"]},
```

The agent gets `SRT_AGENT_NOTIFY`, a named pipe in its temp folder, and may write only the words `stop`, `notification`, `permission`, `idle` or `failure`, one per line; anything else is ignored, and each word is limited to one per 3 seconds. At most 4 notifications are live at once, each counted with whatever it leaves running in its process group (such as the bundled notifier's click helper). A new event stops the oldest to make room, so the newest notification always gets through. Dropped lines are counted and logged as one summary a minute, so a flood can't crowd real events out of the log. A relay outside the sandbox then runs your program with JSON on stdin, shaped like a Claude Code hook input so hook-based tools can read it:

```json
{"hook_event_name": "Stop", "session_id": "…", "cwd": "/Users/you/Projects/taskle",
 "message": "claude finished in taskle",
 "srt_agent": {"event": "stop", "agent": "claude", "project": "/Users/you/Projects/taskle", "tmux_pane": "%7"}}
```

Every value comes from the launcher, recorded before the sandbox started; no agent text is passed on, and nothing flows back — no replies and no permission decisions, so approvals always happen in the session itself. The program's environment holds only `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_*`, `TERM`, `TMUX`, `TMUX_PANE`, `WEZTERM_PANE`, `TMPDIR`, `__CFBundleIdentifier` and `TERM_PROGRAM` from your launch. Its `PATH` leaves out any folder inside the project, and it starts in `/`, so neither it nor the helpers it looks up are taken from the workspace. A process group still running after an hour gets `SIGTERM`, then `SIGKILL` 5 seconds later. The program and its helpers may write files of at most 4 MiB each, captured stderr included; a write past that gets `SIGXFSZ`. Only the last 2,000 bytes of stderr are read for the log. The program is write-denied in every session, both as named and with symlinks resolved; files it imports or runs are not. The relay ends with the session. Claude hooks for it:

```jsonc
"Stop": [{"hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_NOTIFY\" ] && printf 'stop\\n' > \"$SRT_AGENT_NOTIFY\" || true"}]}],
"StopFailure": [{"hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_NOTIFY\" ] && printf 'failure\\n' > \"$SRT_AGENT_NOTIFY\" || true"}]}],
"Notification": [
  {"matcher": "permission_prompt", "hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_NOTIFY\" ] && printf 'permission\\n' > \"$SRT_AGENT_NOTIFY\" || true"}]},
  {"matcher": "idle_prompt", "hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_NOTIFY\" ] && printf 'idle\\n' > \"$SRT_AGENT_NOTIFY\" || true"}]},
  {"matcher": "elicitation_dialog|elicitation_url_dialog", "hooks": [{"type": "command", "command": "[ -n \"$SRT_AGENT_NOTIFY\" ] && printf 'notification\\n' > \"$SRT_AGENT_NOTIFY\" || true"}]}
]
```

The matchers use Claude's `notification_type`, so the hook never reads Claude's message text, and auth or quota notifications don't notify.

## Focus-aware notifications (`srt-agent-notify`)

`libexec/srt-agent-notify` is a small notifier for `notify.command`. It uses only the standard library and runs as `/usr/bin/python3 -I`. For each event the relay sends, it does one of three things:

| Situation | Result |
|---|---|
| **tmux:** the agent's pane is active in the active window, and a tmux client of that session has terminal focus | nothing |
| **tmux:** same, but a different pane in that window is focused | `Finished`, `Needs input`, `Needs permission`, `Waiting for input` or `Failed` in the pane's top border (tmux option `@srt_notice`) |
| **WezTerm, no tmux:** WezTerm is frontmost and its focused pane is the agent's (`$WEZTERM_PANE`) | nothing |
| Anything else: other window or tab, detached session, terminal not frontmost, another terminal without tmux, unknown pane | macOS notification through `alerter`, grouped as `srt-agent-<tmux server PID>-<pane>` (or `srt-agent-<session>` without a tmux pane) so a new one replaces the old one. With a tmux pane it stays until you focus that pane; without one it times out after `TIMEOUT` seconds. |

In tmux, terminal focus is the client's `focused` flag (tmux 3.2 or later, with `focus-events on`). The terminal reports focus to tmux when you switch apps and when you switch its tabs, so tmux in a WezTerm or Ghostty tab needs nothing else. Under tmux, `$WEZTERM_PANE` belongs to whatever started the tmux server, so it is ignored. A client that hasn't received a focus event yet counts as unfocused, so you get a notification.

Outside tmux, the WezTerm check uses `lsappinfo` for the frontmost app and `wezterm cli --no-auto-start list-clients` for the focused pane. It relies on the relay passing `WEZTERM_PANE`; without it, it always notifies. `wezterm cli` finds the GUI through its socket in `~/.local/share/wezterm`, using the relay's `HOME`. The script runs `wezterm` from `/Applications/WezTerm.app` (see `PROGRAMS`), because the app's binary is usually not on PATH.

**Click to jump.** Clicking a notification shows the agent. A detached helper waits for alerter's result. On a click on the notification or its "Show" button, it does the following, then brings the terminal app to the front with `open -b $__CFBundleIdentifier`:
- **In tmux:** it selects the agent's pane in the session's most recently used client (`switch-client -c <tty>`, `select-window`, `select-pane`). In WezTerm it also switches to the tab and pane running that tmux client, found by matching the client's tty in `wezterm cli list` (`activate-tab`, `activate-pane`). Ghostty has no such command, so there you only get the app brought forward.
- **Outside tmux in WezTerm:** it activates the agent's tab and pane. A timeout, dismissal or focus-removal does nothing. Under tmux, `__CFBundleIdentifier` is the terminal that started the tmux server.

The notifier runs only `tmux` (on the `$TMUX` socket), `lsappinfo`, `wezterm` (`list-clients`, `list`, `activate-tab`, `activate-pane`), `alerter` and `open`, always with argument lists. It ignores any input it doesn't expect, and nothing goes back to the agent. Each decision is written as one line to stderr, which the relay records in `~/.local/state/srt-agent/notify.log` (for example `stderr: WezTerm pane 3 focused: silent`). The click helper stays in the notifier's process group, so the relay counts it and stops it at its time limit. It also stops waiting for `alerter` on its own after an hour (`HELPER_DEADLINE`), even for a persistent notification. You can change the icon, the timeouts and the program paths with the constants at the top of the script.

**Known limitation:** tmux tracks the active window and pane per session, not per client. If two clients show the same session, "focused" and "visible" can be wrong.

**Install and configure.** `make install` copies it root-owned to `/usr/local/libexec/srt-agent-notify`; then set `"notify": {"command": ["/usr/local/libexec/srt-agent-notify"]}` in the global config. srt-agent also write-denies the notify program in every session. What it runs is covered as follows:
- `/usr/bin/python3` and `lsappinfo` are protected by SIP.
- `tmux`, `alerter` and `/Applications/WezTerm.app` are write-denied by srt-agent, including the real files behind Homebrew's links. The libraries they load are not.

None of this protects against anything running outside the sandbox, which runs as you.

**tmux.** Add `share/tmux/srt-agent-notify.tmux` near the end of your tmux config, after any theme or plugin that sets the pane border, and reload it with `tmux source-file ~/.tmux.conf`. The snippet turns on `focus-events` and `pane-border-status top`, puts the notice in front of the border format, and adds a `pane-focus-in` hook. The hook clears the banner. If the notifier marked the pane with `@srt_alert`, it also runs `alerter --remove srt-agent-<tmux server PID>-<pane>`, so it removes that pane's notification and no other. A notification for a pane you never focus again, for example because you closed it, stays until you dismiss it.

**Tests:** `make test`. They use fake programs, so they don't need macOS.

## Claude cross-session messaging

`"crossSessionMessaging": "project"` (or `--cross-session-messaging project`) lets Claude sessions of the same project message each other through sockets in Claude's own temp folder; `"global"` lets sessions in different projects do so through `~/.local/state/srt-agent-messaging`, which weakens per-project isolation. Credentials stay in each agent home; other agents never get a channel to Claude sessions. Switching scopes refuses while sessions of the same project are running.

## Checking a setup

```sh
srt-agent run --check claude                    # protections, PATH, srt independence
srt-agent run --show claude | jq '.policy'      # the exact policy srt gets
srt-agent run --show claude | jq '.environment, .agent_groups, .template_files'
srt-agent exec claude -- /bin/sh -c 'ls ~; echo $TMPDIR'
```

`--check` ends with a `SUMMARY` and any `SUMMARY WARNING` lines. Its independence test needs a domain that only `~/.srt-settings.json` allows: PASS means srt used only the generated policy; INCONCLUSIVE means the proxy could not be queried or answered unexpectedly.

To see what the sandbox blocked:

```sh
log stream --style compact --predicate 'sender == "Sandbox"'
```

## macOS notes

- **Homebrew.** `/opt/homebrew/bin`, `sbin`, `opt` and `Frameworks` hold links only; grant them globally so programs and libraries can be reached by their usual paths, and grant the real `Cellar/<formula>` folders per group. Do not grant `/opt/homebrew/lib` (global npm and pip packages live there), `/opt/homebrew/var` (service data: databases, logs), `Caskroom` as a whole, or `Library`.
- **Developer tools.** `/usr/bin/python3`, `cc`, `ar` and friends are xcrun stubs. Set `DEVELOPER_DIR` globally (`/Library/Developer/CommandLineTools`) so they do not need `/var/select`; the launcher then also runs its in-sandbox wrapper with the real Python. `srt` itself runs outside the sandbox, so it receives `DEVELOPER_DIR` only when the folder and every folder above it are root-owned and write-protected (a user-owned `/Applications/Xcode.app` doesn't qualify: the launcher warns and leaves it out). The stubs still try to write a cache under `/var/folders` (`couldn't create cache file … xcrun_db`) — harmless noise. `lang/c` sets `CC`, `CXX`, `AR`, `RANLIB`, `NM`, `STRIP` and `SDKROOT` to the real tools and puts the toolchain folder on `PATH` (for `clangd`).
- **Do not grant `/var`.** It is `/private/var`, including every app's per-user temp and cache folders.
- **AddressSanitizer works; lldb does not.** The ASan runtime ships with the Command Line Tools: `"$CC" -print-file-name=libclang_rt.asan_osx_dynamic.dylib`. To load a sanitized extension into an uninstrumented host such as Homebrew's `php`, run it with `DYLD_INSERT_LIBRARIES=<that path>`. lldb cannot attach to processes inside the sandbox; run it on the host. Crash reports in `~/Library/Logs/DiagnosticReports` can be granted read-only per project when needed.
- **Language servers** are programs the agent starts inside the sandbox; generate groups for them (`srt-agent group create lsp/typescript --tool typescript-language-server --tool tsc`) and extend them from the matching `lang/` group.
- **Keychain** is not isolated by `HOME`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Operation not permitted` running a Homebrew tool | the formula's `Cellar` folder is not granted, or the link folders are not | add it to a group, or `srt-agent group create --tool NAME` |
| `dyld: Library not loaded: /opt/homebrew/opt/…` (blocked by sandbox) | `/opt/homebrew/opt` not granted, or the library's formula missing | grant the link folders globally; add the formula |
| `xcode-select: unable to read data link at '/var/select/developer_dir'` | `DEVELOPER_DIR` not set | set it in the global `setEnv` |
| `couldn't create cache file … xcrun_db` | xcrun stub cache under `/var/folders` | harmless; use `$CC` etc. from `lang/c` to avoid it |
| Node agent: `Connection error … EPERM` | Node connecting directly instead of through srt's proxy | `"NODE_USE_ENV_PROXY": "1"` in the agent's `setEnv` (recent Node); allow the provider's domain |
| `/tmp/…: Operation not permitted` | only the agent's own folder in `/tmp` is writable | use `$TMPDIR` |
| Temp files disappear | macOS clears `/tmp`: at a restart, and files unused for 3 days | keep them in the project, or set `TMPDIR` to `${SRT_AGENT_STORAGE_PATH}/tmp` |
| `AF_UNIX path too long` in `TMPDIR` | `TMPDIR` is set to the storage or cache, whose paths are long | unset it, or put the socket in `$XDG_RUNTIME_DIR` |
| `grant overlaps agent storage, temp folders or srt-agent's state` | a grant covers srt-agent's storage, caches, temp folders or state (`~/.local/state/srt-agent`: approval records, launch folders, proxy logs), e.g. all of `/tmp` or `~/.local/state` | grant the subfolder you need |
| `Unknown group X` | the group file is missing or misnamed | create `groups/X.jsonc`; names may have one namespace folder |
| `denyRead … has no effect: allowRead … covers it` | the block sits inside a grant | remove it, or narrow the grant |
| `denyWrite … covers the agent's own folder` | a write block covers the agent home or temp | narrow the block |
| An agent does not see a file in its home | the template applies only at launch, and only to agents that have run | launch once; `--show` lists `template_files` |

## Security model and limits

What the sandbox gives you: an agent can read only what is granted, write only its project, its own home and temp (and `${SRT_AGENT_PROJECT_CACHE_PATH}` if used), reach only listed domains through srt's proxy, and see only the environment variables listed. It cannot change its own policy, approvals, groups, template or global instructions, nor plant commands on any `PATH` or in Git hooks.

What it does not:

- Agents of one project share the project's files and its `${SRT_AGENT_PROJECT_CACHE_PATH}`: separate homes keep credentials apart, not their work.
- The macOS Keychain is not isolated by `HOME`.
- `--allow-local-binding` and `allowedDomains: ["localhost"]` let an agent reach every service listening on your Mac, including root-owned ones. `allowLocalPorts` narrows that to the ports you name, but not what the service behind a port can do.
- `srt-agent key-proxy` keeps keys out of the sandbox, not their use: a session can spend your quota with the providers its policy allows, and a program running as you can read a session's token from its environment. Live `deny-host` does not reach it.
- Agents named together in `agentTasks` are one trust domain: an orchestrator can use a worker's agent, and a worker's answers reach the orchestrator, without asking you.
- `srt-agent proxy` limits only the programs that choose to use it. A program outside the sandbox that an agent controls (a browser through DevTools) can be steered around it.
- Any Unix socket you grant is a door to a process outside the sandbox (Docker's socket means root). The approval prompt warns about the common ones.
- An agent can run `sudo`; it still needs your password. Never approve a password or Touch ID prompt you did not start yourself.
- The ineffective-`denyRead` check is the launcher's reading of srt's glob syntax, not srt's own matcher.
- Approval is the real control for everything a project file asks for. The prompts are designed to make loosening obvious; read them.

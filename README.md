# pithos

*Pithos* (πίθος) is the jar from the Pandora myth: what is inside stays inside.

Project page: <https://n03l.github.io/pithos/>

`pithos` runs an AI coding agent (Claude Code, opencode, or any command) in a
[bubblewrap](https://github.com/containers/bubblewrap) sandbox. The limits apply to the agent
**and to everything it starts**: shell commands, scripts it writes, test runners, package installs.

- **Files**: the sandbox starts empty. It sees only the paths its profile lists, read-only or
  writable. Everything else, including `~/.ssh`, other repos and the host's sockets, does not exist.
- **Network**: the sandbox has no network at all, only loopback. Its one way out is a proxy on
  the host that allows the hosts you list. Code that ignores `HTTPS_PROXY` just fails.
- **Resources**: total memory, processes (threads included), CPU, and the size of the in-memory
  directories are capped. A fork bomb, a memory leak or a script filling `/tmp` hits the limit,
  not your machine, and the agent is told which one.

```text
pithos ─┬─► bwrap ─► bridge.py ─► claude / opencode / anything
        │              │    ▲                 │
        │              │    └─────────────────┘ 127.0.0.1:3128
        │              │ UNIX socket
        └─► proxy.py ◄─┘   (host side: allowlist, log)
               └─► allowed hosts only
```

HTTPS is never decrypted. Clients send `CONNECT host:443`, the proxy checks the name, then relays
the encrypted bytes, so certificates validate normally.

**Contents:** [Install](#install) · [Usage](#usage) ·
[Web UI and servers](#web-ui-and-servers-in-the-sandbox) · [When a host is blocked](#when-a-host-is-blocked) ·
[When a file is refused](#when-a-file-is-refused) · [Resource limits](#resource-limits) ·
[Profiles](#profiles) · [SSH](#ssh) · [Security model](#security-model) ·
[Reviewing a session](#reviewing-a-session) · [Upgrading](#upgrading) · [Tests](#tests)

## Install

```sh
sudo apt install bubblewrap
sudo apt install strace          # optional: the file notice
./install.sh            # links ~/.local/bin/pithos, copies profiles to ~/.config/pithos
```

For opencode, an optional plugin adds a lock and a green or red ● to the footer and warns when
the session isn't sandboxed; see
[opencode-plugin/pithos-lock/README.md](opencode-plugin/pithos-lock/README.md).

`strace` is optional: without it, the agent isn't told which file accesses the sandbox refused
(see [When a file is refused](#when-a-file-is-refused)). [Resource limits](#resource-limits) need
a systemd user session: without one `pithos` refuses to start, unless you disable them.
bubblewrap 0.6 or newer is needed for the sized tmpfs mounts; older versions are refused at
start-up.

Aliases for the common cases:

```sh
alias cs='pithos -p claude -- claude'
alias ocs='pithos -p opencode -- opencode --standalone'
alias occ='pithos -p opencode-claude -- opencode --standalone'   # opencode with claude-agent models
```

`--standalone` keeps opencode's server inside the sandbox, one per project. Don't connect a
sandboxed project to a server running on the host: that server's tools run outside the sandbox.

## Usage

```sh
cd ~/src/myproject
pithos claude                 # profile guessed from the command name
pithos -p opencode -- opencode run "fix the tests"
pithos -p base                # a shell, to look around
pithos --dry-run claude       # print the bwrap command line
pithos --no-file-notice ...   # skip the file notice, faster builds
pithos --no-limits ...        # run without a cgroup: no total memory or CPU limit
```

The project directory (default: the current one, or `-C PROJECT`) is writable. It can't be your
home directory or a directory that contains your config.

Inside `tmux`, `pithos` names the window after the agent (e.g. `claude`). That needs the
`tmux` setting `setw -g allow-rename on`.

The sandbox's own copy of its configuration is `/run/pithos/config.md`: the profile, the
project, the limits, every mounted path as `rw` or `ro`, and the allowed hosts. Ask the agent to
read it when you want to know what a session can see.

## Web UI and servers in the sandbox

The sandbox has its own network, so a server started in it can't be reached from the host.
`--publish` opens one port on the host and relays it to the same port inside:

```sh
cd ~/src/myproject
pithos -p opencode --publish 4096 -- opencode serve --hostname 127.0.0.1 --port 4096
# open http://localhost:4096 and log in with the "server password" opencode prints
```

- `--publish PORT` listens on `127.0.0.1:PORT`. `--publish IP:PORT` (or `[IPv6]:PORT`)
  listens on that address instead, for example your LAN address; `0.0.0.0:PORT` listens on
  every address. `pithos` warns: anyone who can reach the machine can use the server, so keep
  its password on. Host names, multicast addresses and `3128` (the sandbox's proxy port) are
  refused, and so is `3129` (the MCP port).
- The server inside must listen on `127.0.0.1` and on the same port.
- Run one sandbox per project, each with its own port. Each project then stays in its own
  sandbox, and the browser keeps them apart because each port is its own origin.
- Over SSH, forward the port: `ssh -L 4096:localhost:4096 host`. Another local port works too
  (`-L 8080:localhost:4096`).
- `--publish` is a command-line option only: neither a profile nor `.pithos.toml` can open a
  port.

Only requests a browser would send for a page loaded from that port get through. The first request
on each connection must name this machine in `Host` (`localhost`, `127.0.0.1`, `::1`, this
machine's host name such as `pico` or `pico.local`, the address you gave, or any IP when you gave
`0.0.0.0`). It must not come from another origin (`Origin`) or another site (`Sec-Fetch-Site`).
This keeps out DNS rebinding and other web pages that try to drive the agent through your
browser. Refused requests get `403` and appear in `pithos log`. A program, unlike a browser, can
send any header: that is what the server's own password is for.

Don't point a sandboxed project at an opencode server running on the host: that server's tools
run outside the sandbox. Publishing works the other way round, with the server and its tools
inside.

## When a host is blocked

Sooner or later a tool will need a host that isn't on the list. Most tools hide the proxy's
explanation and report a generic network error, so `pithos` also tells the agent directly.
Inside the sandbox, `/run/pithos/blocked-hosts` (also in `$PITHOS_BLOCKED_HOSTS`) is a
read-only list of the hosts refused in this session, one `host:port<TAB>reason` per line.

The `claude`, `opencode` and `opencode-claude` profiles instruct the agent to read that file when
the network fails, then tell you which host was blocked and that you can run `pithos allow`.
Claude Code gets the instruction through a read-only view of `~/.claude/CLAUDE.md`
(`agent.notice_into`; your file isn't changed), and opencode through `OPENCODE_CONFIG`.

### Allowing a host while a session runs

Run these in a second terminal, outside the sandbox, from the project directory or with
`-C PROJECT`:

```sh
pithos allow                       # asks about each host denied so far: [y]es / [s]ave / [N]o
pithos allow example.com           # allow directly (port 443 unless you give one)
pithos allow --save example.com    # also keep it for future sessions of this project
pithos allow --remove example.com  # revoke; connections already open stay open
pithos allow --list                # what's approved, per session and saved
```

The session keeps running, and its next connection uses the new rules. A request that was already
refused stays refused, so the agent has to retry it.

An approval applies to every running session of that project and lasts until the session ends,
unless you save it. Saved hosts are kept per project path in `~/.local/state/pithos/allowed.json`,
and a session lists them when it starts. They stay separate from your profiles, so `--remove` can't
touch hosts listed in a profile or `.pithos.toml`.

The prompt offers only exact host names with their port. Read each name before you approve it: the
sandbox picks which names get denied, and it can ask you for a host it wants to send data to.

Approvals are stricter than profiles. `pithos allow` refuses private, loopback and link-local IP
addresses and very broad wildcards like `*.com`. Put an entry in a profile if you really mean it.

To allow a host permanently for every project using a profile, run `pithos log --denied`, which
prints the refused hosts ready to paste, and add the line to the profile.

## When a file is refused

A file the profile doesn't mount simply doesn't exist in the sandbox, so a tool fails with "No
such file or directory" and the agent can't tell a missing file from a sandbox rule. `pithos`
watches failed file operations with `strace` from outside the sandbox and lists the ones the
sandbox caused in `/run/pithos/blocked-files` (also in `$PITHOS_BLOCKED_FILES`), one
`path<TAB>reason` per line:

| Reason | Meaning |
|---|---|
| `not mounted` | The path is outside every mount, for example in your home directory or `/opt` |
| `read-only` | A write to a read-only mount, such as `/usr` or `.git/hooks` |
| `hidden on purpose` | A path in `fs.deny`, or credentials such as `~/.ssh` or `.env` |

The file is read-only in the sandbox and the agent profiles tell the agent to read it, the same
way as for blocked hosts. Paths are classified from the profile alone: `pithos` never checks
whether a path the sandbox asked for exists on your machine, since that would tell the sandbox.
So the list also holds normal lookups of optional files, such as `~/.curlrc` or
`~/.config/git/config`: Claude Code alone makes about 500 at start-up. Lookups along `PATH` and
upward searches from the project (`node_modules`) are left out. A `not mounted` path is listed
at its first level with nothing mounted at or below it: a miss on `~/.npm/_npx/a/b` is listed as
`~/.npm`, once. Below that level the home directory is a writable tmpfs, so the rest are mostly
files a tool hasn't created yet. Each top-level directory (`~/.npm`, `/etc`) gets at most 100
lines, then one `dir/*` line, so a noisy tool can't push out the path that matters; the agent
is told to search the list for a path rather than read it whole. The session log is capped the
same way.

To mount a path, add it to `fs.ro` or `fs.rw` and restart the session.

**Cost.** `strace` stops only on file syscalls (`--seccomp-bpf`), so the agent itself barely slows
down, but work that is mostly `stat` and `open` runs about twice as slow: builds, test suites,
`git status` on large trees. Turn it off for a session with `--no-file-notice`, or for a profile
with:

```toml
[agent]
file_notice = false
```

It is also off when `strace` is missing, or when `kernel.yama.ptrace_scope` is 2 or more. It
misses file accesses made through `io_uring`.

## Resource limits

A fork bomb, a memory leak in a test suite or a script filling `/tmp` shouldn't take your machine
down. The sandbox runs in its own systemd scope (a cgroup v2), so the kernel enforces the limits
exactly and immediately:

| Limit | Default | Enforced by |
|---|---|---|
| `total` | 75% of RAM | `MemoryMax` for the scope, swap excluded. Files in tmpfs count |
| `processes` | 15% of `ulimit -u`, at least 512 | `TasksMax`. Threads count too, and a refused start is refused, not killed |
| `cpu` | `100%` (all the CPUs, so no quota) | `CPUQuota`, in percent of one CPU, like systemd: `"200%"` is two CPUs |
| `memory` | 50% of RAM, per process, only with `--no-limits` | `RLIMIT_DATA`, inside the sandbox. In a scope `total` does this job, see below |
| `tmpfs` | 25% of RAM, for each of `~`, `/tmp`, `/var/tmp`, `/dev/shm` | Sized tmpfs mounts (they are RAM). `/` and `/dev` are read-only |

`systemd-run --user --scope` creates the scope, so `pithos` needs a systemd user session:
run it from a login shell or `tmux`. Without one it **refuses to start**, and says so; pass
`--no-limits` (command line only, never a profile or `.pithos.toml`) to run anyway, with only
the per-process memory limit, the process limit and the tmpfs sizes.

Core dumps are always off: they would hold the agent's memory, keys included. The sandbox can
lower these limits but never raise them.

"RAM" is the machine's memory, or your cgroup's memory limit if lower (in a container), so the
defaults fit wherever `pithos` runs. Set your own in a profile:

```toml
[limits]
processes = 4096      # a count, "N%" of ulimit -u, or "none"
memory = "16G"        # "N%" of RAM, an amount (K, M, G, T), or "none"
total = "none"        # the same, for the whole sandbox
tmpfs = "10%"
cpu = "200%"          # percent of one CPU, "2" for two CPUs, or "none"
```

Values above what the machine has are lowered, with a warning. `pithos -v` prints the values in
use, and `pithos --dry-run` shows the `systemd-run` line.

`memory` only applies with `--no-limits`. `RLIMIT_DATA` counts address space a process reserves,
not memory it uses, and runtimes such as Node reserve gigabytes at startup that they never touch:
a Vite build that uses 600 MB failed under a 3.75 GB `RLIMIT_DATA` with "Fatal process out of
memory: Failed to reserve virtual memory". In a scope, `total` limits memory actually used, and
the kernel kills the process that grew too far.

### When a limit is hit

The agent is told the limits, and that "Resource temporarily unavailable", "Cannot allocate
memory", "No space left on device" or "Killed" (exit code 137) can come from them. It's also
told about `/run/pithos/limit-events` (also in `$PITHOS_LIMIT_EVENTS`), a read-only file it can
read after such a failure: one `time<TAB>limit<TAB>what happened` line each time a limit stopped
something, written by `pithos` from the scope's own event counters. Every byte in it is text
and numbers from `pithos`: the sandbox can only make a line appear.

An out-of-memory kill takes the one process that grew too far (the scope's `OOMPolicy` is
`continue`), not the whole sandbox. The kernel doesn't say which process it killed, only that
it did, so the agent matches the time against the command that died. `pithos report` shows the
limits a session ran under, and how often the memory and process limits were hit; CPU and tmpfs
throttling have no such counter. Disk use in the project directory is not limited.

## Profiles

A profile is a file at `~/.config/pithos/<name>.toml`. These are installed by default:

| Profile | For | Notes |
|---|---|---|
| `base` | A shell or any other command | The agent profiles build on it |
| `claude` | Claude Code | Mounts its login and this project's transcripts only |
| `opencode` | opencode with API-key providers | Data, state and cache are per project |
| `opencode-claude` | opencode with `claude-agent` models | `opencode` plus the Claude Code binary and login |

A profile can `extends` another, and lists are appended. All the settings:

```toml
extends = "base"

[fs]
ro   = ["~/.opencode"]                 # read-only; absolute, "~/..." or "{project}/..."
rw   = ["~/.cache/mytool"]             # writable
rw_mkdir = ["~/.claude/projects/{project_slug}"]  # writable, created if missing
copy = ["~/.claude.json"]              # writable private copy, discarded on exit
deny = ["~/.aws", "{project}/**/*.pem"]  # hidden even inside allowed paths (globs ok)
ro_in_project = [".git/hooks"]         # read-only inside the writable project (skipped if it isn't writable)

[net]
allow = ["api.example.com", "*.example.org", "github.com:22"]   # port defaults to 443

[env]
pass = [
  "GOOGLE_GENERATIVE_AI_API_KEY",       # copied from your environment; nothing else is
]

[env.set]                               # set inside the sandbox
PATH = "~/.opencode/bin:/usr/bin:/bin"

[ssh]                                   # optional, see SSH below
key = "~/.ssh/id_deploy"
```

`{project_slug}` is the project path with every character except ASCII letters and digits
replaced by `-`, the name Claude Code uses under `~/.claude/projects`.

To give an agent another directory, add it to `ro` or `rw`.

### Per-project rules

Put the same sections in `<project>/.pithos.toml`, except `extends`, `[limits]` and
`[agent]`, which only a profile may set. The agent and the authors of repos you clone can both
write that file, so it only applies once you approve it:

```sh
pithos trust      # shows the file and what it adds, records its hash
```

If the file changes, the launcher refuses to start until you trust it again. Inside the
sandbox the file is read-only.

`pithos mount` edits that file for you and trusts the result:

```sh
pithos mount ~/datasets        # add to fs.ro: read-only in the sandbox
pithos mount --rw ~/scratch    # add to fs.rw: writable
pithos mount --remove ~/scratch
pithos mount --list            # what this project's file adds
```

Paths under your home are written as `~/…` and paths inside the project as `{project}/…`. The
edit keeps the rest of the file, comments included, and is refused if the file changed since you
trusted it. A new mount applies from the next session: mounts are fixed when the sandbox starts.

Lists are added to the profile's, not replaced, so a project can add paths and hosts, or hide
more with `deny`. It can also take a mount away: listing `{project}` under `fs.ro` makes it
read-only even though `base` mounts it writable, since `ro` wins over `rw` on the same path.
A path written with `{project}` must resolve inside the project: a symlink committed in the
repo can't point the entry somewhere you didn't review.

```toml
[fs]
ro = ["{project}"]
```

### Agent-specific behavior

**Claude Code** (`claude`, `opencode-claude`):

- Prompt history, `/rewind` checkpoints and todos last only as long as the sandbox. Transcripts
  persist, so `claude --resume` works.
- With `.claude/settings.local.json` read-only, Claude Code can't save "don't ask again" choices
  made inside the sandbox.

**opencode** (`opencode`, `opencode-claude`):

- opencode's data, state and cache live per project under `~/.local/share/pithos-opencode/`,
  including any plugin data there, such as a memory plugin's notes
  (`<slug>/data/opencode-memory/`).
- A login made with `opencode auth` outside the sandbox is not visible inside: pass an API key
  instead.

**`opencode-claude`** is for `claude-agent` models, with the same per-project limits as the
`claude` profile. Use plain `opencode` for other providers. opencode's connection list is per
project, so this profile adds the `claude-agent` connection the first time opencode starts in a
project (`agent.connect_claude_agent`; no secret is stored).

### opencode plugin: sandbox lock

`opencode-plugin/pithos-lock` adds a lock and a green or red ● to opencode's footer, and can
alert you when opencode starts outside the sandbox. See
[opencode-plugin/pithos-lock/README.md](opencode-plugin/pithos-lock/README.md) to install and
configure it.

## SSH

Keys are never visible in the sandbox. By default, let the agent commit and push yourself.
For pushing from inside, use a dedicated deploy key:

```toml
[net]
allow = ["github.com:22"]
[ssh]
key = "~/.ssh/id_agent_deploy"        # loaded into a private ssh-agent for this session only
known_hosts = "~/.ssh/known_hosts"    # copied in; host keys are checked strictly
```

Git then uses `ssh` through the proxy. The agent can use the key but never read it, and only
on allowlisted hosts.

## MCP servers with credentials

An MCP server started by the agent runs inside the sandbox, so the agent can read anything that
server holds: its tokens, its environment, its memory. For a server that needs a credential (say,
one that edits your calendar), run it on the host instead and let pithos expose it:

```toml
# in your profile, not .pithos.toml
[mcp]
socket = "~/.local/state/mcp/mcp.sock"
```

- On the host, run one process that serves your MCP servers over MCP's Streamable HTTP
  transport, one path each (`/calendar/mcp`), listening on that UNIX socket. Only your user can
  connect to a UNIX socket, and no browser can.
- In the sandbox, `http://127.0.0.1:3129/` reaches that socket. Register each server once, for
  example `claude mcp add --transport http calendar http://127.0.0.1:3129/calendar/mcp` (in
  opencode, a `remote` MCP entry). The agent sees an ordinary MCP server. Outside pithos the
  entry just fails to connect.
- The launcher relays each connection anew, so you can restart the host process during a
  session. The socket itself is never mounted, and it may not be anywhere the sandbox can write.
- `mcp.socket` is profile-only: `.pithos.toml` can't set it.

### MCP call rules

Only the tool calls that `mcp.allow` lists get through; with no list, none do. Entries go in
the profile, in `.pithos.toml` (applied once you `pithos trust` it), or both, and are joined:

```toml
[mcp]
allow = [
  "calendar/list_*",                                                   # read any calendar
  "calendar/create_event calendar_id=club@group.calendar.google.com",  # write only this one
  "calendar/update_event calendar_id=club@group.calendar.google.com",
]
```

- An entry is `SERVER/TOOL`, then any number of `KEY=VALUE` terms (quote values with spaces).
  `SERVER` is the first part of the URL path (`/calendar/mcp`), and `TOOL` may use `*`.
- A call passes when one entry matches: the tool matches, and each `KEY` is a top-level text
  argument exactly equal to `VALUE`. A missing argument doesn't match. Write your tools so the
  value a rule checks is a required argument, never a default the server fills in.
- Setup and listing calls (`initialize`, `tools/list`, notifications) pass. Resources, prompts
  and anything else are refused. The agent still sees every tool in `tools/list`.
- The launcher checks each request before any byte of it reaches your server, and refuses
  anything it can't read one way only: chunked bodies, odd `Content-Length` headers, batches,
  duplicate JSON keys. A refused call returns a JSON-RPC error that starts with `pithos:`,
  and `pithos log` records it (tool names only, never arguments).
- The rules are listed in `/run/pithos/config.md`, so the agent knows them up front.

The host process runs unsandboxed as you, and the agent can call every tool the rules allow:
keep them narrow, and use narrow scopes for the server's credentials. Keep its token
files out of the profile's binds (or add them to `deny`). Secrets in `mcpServers` `env` entries
of `~/.claude.json` are visible inside the sandbox, since the profile copies that file in.

## Security model

### What is protected, and how

| Threat | Protection |
|---|---|
| Reading keys, tokens, other repos | Only listed paths are mounted. `deny` hides paths inside them, and the launcher refuses to mount anything inside a denied path. |
| Reading other sessions | The `claude` profile mounts only `.credentials.json` and this project's `~/.claude/projects/<slug>`. History, other projects' transcripts and memory, `file-history` and `paste-cache` stay on the host; the rest of `~/.claude` is a fresh tmpfs. |
| Rewriting its own sandbox | The config dir, the trust store and the runtime sockets are never mounted. Binding `~`, the config or state dir, `/`, `/run` or `/tmp` is refused, writable or not. |
| Code that runs later, outside the sandbox | `.git/hooks`, `.git/config` (also for submodules under `.git/modules`), `.claude/settings*.json`, `.mcp.json`, `opencode.json`, `.envrc`, `.vscode/{settings,tasks,launch}.json` and `~/.claude/settings.json`, plugins and skills are read-only, and their parent directories can't be renamed away. Ones missing at start-up are moved aside after the session if the sandbox created them. |
| Symlink tricks in the project | Links resolve inside the sandbox, so they can't reach unmounted paths. A path written with `{project}` that resolves outside the project is refused, so a symlink committed in a repo can't point a reviewed entry at `~`. |
| Exfiltration to arbitrary hosts | Only the allowlist is reachable: no DNS, no raw sockets, no UDP. |
| Approving its own hosts | Approvals live in the state dir, which is never mounted. The sandbox can only get a name denied; you decide from outside. Private and loopback IPs can't be approved this way. |
| DNS rebinding, cloud metadata | A host name that resolves to a private, loopback or link-local address is refused. |
| Domain fronting | On port 443 the TLS SNI must equal the host in `CONNECT`. |
| Web pages driving a published server | `--publish` checks `Host`, `Origin` and `Sec-Fetch-Site` on the host, before anything reaches the sandbox. Only the command line can publish a port. |
| MCP server credentials | `[mcp]` servers run on the host. The sandbox gets one relayed socket, never the host socket or the server's files, and only the calls `mcp.allow` lists get through. |
| Host sockets (D-Bus, ssh-agent, docker, X11) | `/run`, `/tmp` and `$XDG_RUNTIME_DIR` are fresh in the sandbox. |
| Fork bombs, runaway memory, filling `/tmp` | The sandbox runs in a systemd scope with `TasksMax`, `MemoryMax` and `CPUQuota`, plus tmpfs limits; see [Resource limits](#resource-limits). |
| Escaping via namespaces or the terminal | `--disable-userns`, its own PID namespace, `--new-session` unless the kernel already blocks TIOCSTI. |

### Limits to keep in mind

- **An allowed host can receive data.** `github.com` lets the agent push to any repo your
  credentials reach, or post a gist. Keep the list short and the credentials narrow.
- **The agent can read its own credentials**: `~/.claude/.credentials.json` and any API keys
  you `pass`.
- **The project is agent-written code.** Review the diff before you run `make`, `npm test` and
  so on outside the sandbox.
- **Protected files that don't exist yet can be created.** `ro_in_project` paths that are missing
  at start-up (say, the project has no `.git` yet) can be created during the session. When it
  ends, the launcher moves them aside to `<path>.pithos-quarantine-<session>` and warns. If the
  sandbox reached the path through a link of its own, the link is moved aside instead. Until
  then, don't run `git` or the agent on the host in that project.
- **Saved approvals follow the project path, not its contents.** A different repo later placed at
  the same path gets them too. Check with `pithos allow --list`.
- **`deny` globs are expanded at start-up.** Files created later are not hidden.
- **`~/.claude.json` is readable.** The `claude` and `opencode-claude` profiles give the sandbox a
  private copy. The agent can read your other project paths and their settings there, but its
  changes are discarded on exit.

## Reviewing a session

Each session leaves a proxy log, `<session>.jsonl`, in `~/.local/state/pithos/logs/`. It is
written from outside the sandbox, which can't reach that directory. A sandbox making endless
requests can't fill your disk with it, or hide what it did last:

- An event already in the log, such as the same host refused again, is only counted. Every
  minute, and when the session ends, one line records how many times it happened.
- Past 50 MB, the log keeps its start and moves on to `<session>.jsonl.tail`, which keeps the
  last 5 to 10 MB of the session. `pithos report` says when a log was cut and how many log
  lines were dropped from the middle.
- When the logs total more than 500 MB, the oldest sessions' logs are deleted as a new session
  starts. Logs of sessions still running are kept.

```sh
pithos report                         # the latest session
pithos report --session 20260101-120000-abc123   # one session; the ID is the log's file name
pithos report --all                   # every session combined
```

`pithos report` is offline and rule-based. What the file notice saw appears here: hidden paths
the agent tried, and refused paths you might want to mount. For the raw data, `pithos log` prints
the events of the last session and `pithos log --denied` the refused hosts.

### Reviewing for security

Read the `SECURITY REVIEW` part of the report, most serious sections first:

| Section | What it means | What to do |
|---|---|---|
| Network, policy violations | A TLS SNI that didn't match the requested host, a name resolving to a private address, or an invalid host | Rarely accidental: find out what made the request |
| Quarantined paths | The sandbox created a protected file, which was moved aside | Inspect it before using it |
| Hosts tried and refused | Names not in `net.allow` | Look for hosts unrelated to the task, such as paste sites |
| Hidden paths the agent tried | Credentials or `fs.deny` paths the file notice saw | Check why the agent looked there |
| Hosts contacted | Allowed connections, with counts | Check the volume looks right for the work |

An empty report doesn't prove a session was clean. The proxy never decrypts TLS, so the log shows
hosts and not what was sent to them: data could still leave through an allowed host. See
[When a file is refused](#when-a-file-is-refused) for what the notice misses.

### Debugging and tuning a profile

When a tool fails with a network error or can't find a file, read `PROFILE TUNING`:

- **Hosts to consider allowing** are ready to paste into `[net] allow`. Add only the ones you
  expect, or approve one for a running session with `pithos allow`.
- **Refused file accesses the agent was told about** are the same idea from the file notice.
- **Allowed but unused** is evidence from the sessions covered, not a reason on its own to remove
  a rule. Use `--all` over several sessions of the same profile and project before pruning.

These checks use the rules recorded when the session started. Logs from older versions fall back
to the profile as it is now. The checks are skipped when the rules can't be read or `--all` mixes
different rules or projects.

## Upgrading

`install.sh` never overwrites your profiles, so new settings don't reach an existing install on
their own. Re-run it to pick up new profiles. If your profiles predate these features, add them
by hand:

| Feature | File | Add |
|---|---|---|
| Blocked-host notice | `claude.toml`, `opencode-claude.toml` | `notice_into = "~/.claude/CLAUDE.md"` under `[agent]` |
| Blocked-host notice | `opencode.toml` | `OPENCODE_CONFIG = "/run/pithos/opencode.json"` in `env.set` |
| `claude-agent` connection | `opencode-claude.toml` | `connect_claude_agent = true` under `[agent]` |

The file notice and resource limits need no profile change: the notice is on unless a profile
sets `file_notice = false`, and the limits use their defaults unless a profile sets `[limits]`.

## Tests

```sh
~/.venv/bin/python -m pytest tests              # unit: config, mounts, proxy, hostile input
tests/run_escape_suite.sh                        # runs real escape attempts inside a sandbox
~/.venv/bin/python tests/stress_limits.py        # bounded stress test of the resource limits
```

The stress test lowers the limits in a throwaway profile and stays bounded (a few hundred short
lived processes, about 2 GB allocated), so it is safe to run on a working machine.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

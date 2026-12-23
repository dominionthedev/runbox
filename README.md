# Runbox

macOS-only dev-box isolation. Not a container, not a VM. Local dev use only.

Each project gets a dedicated macOS user account, a compiled Seatbelt
sandbox profile, and a user-scoped PF firewall anchor. Code run inside a
box cannot read host credentials, cannot reach the network except where
explicitly allowed, and cannot write outside the project directory.

## Building

```sh
cargo build --workspace
```

Requires Xcode Command Line Tools. Run `scripts/check_env.py` to verify.

`exec`/`shell`/`start` additionally require `runbox-helper` installed
setuid-root — separate from `make install` deliberately, since this is
the one privileged, security-relevant step `cargo build` alone can't do:

```sh
make install-helper
```

## Commands

| Command                                             | Does                                                                                                                                                      |
| --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `runbox init [--name] [--headless --run-cmd <cmd>]` | Create an initial `box.toml` in the current directory.                                                                                                    |
| `runbox spec show/edit/path/validate`               | View, edit, locate, or validate the current project's `box.toml`.                                                                                         |
| `runbox config show/edit/path`                      | View, edit, or locate Runbox's own config (`~/.config/runbox/config.toml`).                                                                               |
| `runbox build`                                      | Provision the box account, compile the Seatbelt profile, load the PF anchor, write box.lock. `exec`/`shell`/headless start all require box.lock to exist. |
| `runbox exec [cmd...]`                              | Run a command in the box. No args falls back to `[run].cmd`. Interactive boxes only — headless boxes reject this, see below.                              |
| `runbox shell`                                      | Enter an interactive shell (`[box].shell`) in the box. Interactive boxes only.                                                                            |
| `runbox setup`                                      | Provision files into the box's home and run `[setup]` commands/script as the box account — global defaults first, then the project's. See "Setup" below. |
| `runbox destroy`                                    | Tear down what `build` made: stop the headless service, kill the box's processes, revoke ACLs, hand box-created files back to you, unload the PF anchor, delete the account. |
| `runbox start`                                      | Headless boxes only — register and load a launchd service running `[run].cmd`.                                                                            |
| `runbox stop`                                       | Stop a running headless box's launchd service.                                                                                                            |
| `runbox status`                                     | Show whether a headless box's service is currently running.                                                                                               |
| `runbox logs [--follow] [--lines N]`                | Show a headless box's stdout log.                                                                                                                         |
| `runbox doctor`                                     | Detect orphaned box accounts from interrupted builds.                                                                                                     |
| `runbox snapshot` / `restore`                       | Not yet implemented.                                                                                                                                      |
| `runbox ps`                                         | Not yet implemented.                                                                                                                                      |

### Command quoting — this matters

`runbox exec` and `[run].cmd` both follow a shell-form / exec-form
convention:

- **One argument** → shell-form. Wrapped as `$SHELL -c '<arg>'` and run
  inside the box, so env expansion happens there.
- **More than one argument** → exec-form. Run directly via `execv`, no
  shell involved.

This means quoting choice changes behavior, not just readability:

```sh
runbox exec 'echo $HOME'     # ONE arg (single-quoted) — shell-form.
                              # Host shell never touches $HOME; it expands
                              # inside the box, against the box's own HOME.

runbox exec "echo $HOME"     # Host shell expands $HOME BEFORE runbox ever
                              # sees it — the box receives an already-
                              # resolved HOST path baked into a literal
                              # string. Usually not what you want.

runbox exec npm install      # TWO args, unquoted — exec-form. No shell,
                              # no expansion concern either way.
```

Prefer single quotes for anything with `$VARS`, pipes, or `&&` that
should evaluate inside the box.

## Configuration

Two separate files, not one:

- **`box.toml`** — per-project box spec. Lives in the project, committed.
- **`~/.config/runbox/config.toml`** — Runbox's own config: personal
  defaults applied to every box, doctor scheduling. Not project-specific.

### `box.toml`

```toml
schema_version = 1   # versions the format, not the tool — see box.lock's runbox_version

[box]
name = "myproject"
lifecycle = "persistent"   # persistent | stateless | ephemeral
interactive = true          # false = headless — see below
shell = "/bin/zsh"          # what `runbox shell` execs

[execution]
mode = "normal"              # normal | strict — see "Execution tightness" below

[network]
mode = "deny"                # deny | allow — each accepts only its own list
allowlist = ["registry.npmjs.org:443"]
denylist = []                 # valid only when mode = "allow"
dns = "localhost-only"
timeout = "30s"

[env]
set = { NODE_ENV = "development" }
pass_through = []             # host env vars carried in by name — a real
                               # hole by design, not masked or filtered
path_extra = []                # prepended to PATH, never replaces it — see
                                # "Toolchain access" below

[permissions]
read = []                     # extra host paths, absolute, beyond the project dir
write = []

[run]
cmd = "npm run dev"           # or ["npm", "run", "dev"] — see quoting rules above
dir = "src"                   # optional cwd, relative to project root

[hooks]
on_enter = "echo entering box"
on_exit = "echo leaving box"

[setup]
provision = [{ src = "npmrc.template", dest = ".npmrc" }]   # src: .runbox/setup/, dest: box home
commands = ["npm ci"]         # mutually exclusive with `script`

[audit]
record = true
retention = "30d"
```

### `~/.config/runbox/config.toml`

```toml
[defaults.setup]              # applied to every box, before the project's
provision = []                 # own [setup]. NOT part of box.lock —
commands = []                  # personal preference, not a project requirement

[doctor]
after_destroy = true
scheduled = false              # opt-in periodic sweep via launchd, not a daemon
interval = "24h"

[hooks]                        # wraps every box's own [hooks] — see below
on_enter = ""
on_exit = ""
```

## Setup

`runbox setup` (after `runbox build`) applies `[defaults.setup]` from
`~/.config/runbox/config.toml` first, then the project's own `[setup]`,
stopping at the first failure. Everything runs **as the box account**,
through `runbox-helper`, under the same Seatbelt profile, PF rules and
`[env]` as `runbox exec` — nothing in setup runs as root.

- **`provision`** copies `src` to `dest`. `src` is relative to
  `.runbox/setup/` (project) or `~/.config/runbox/setup/` (global);
  `dest` is relative to the box's home. Files and directories both work;
  re-running replaces `dest`. Your side streams a `tar` of `src` into a
  `tar -x` running inside the box, so the box writes its own home and a
  symlink planted there can't redirect anything. Sources may not be
  absolute, contain `..`, or contain symlinks anywhere on their path —
  `box.toml` comes with the repo, and a cloned project must not be able to
  copy your `~/.ssh` into its box.
- **`commands`** run one by one as `[box].shell -c '<cmd>'`, from the
  project root.
- **`script`** (instead of `commands`) is fed to `[box].shell` on stdin,
  from the project root. Its `#!` line is not used, and it shouldn't read
  stdin itself.

Setup state lives in the box's home and persists until `runbox destroy`.

## Headless boxes

`[box] interactive = false` requires `[run].cmd` — box.toml fails to
parse otherwise. Without it there's nothing for `runbox start` to run and
no way to reach the box afterward.

```sh
runbox build
runbox start     # writes ~/Library/LaunchAgents/dev.dominionthe.runbox.<name>.plist,
                  # loads it via launchctl — launchd supervises it, Runbox
                  # doesn't run a daemon of its own
runbox status
runbox logs --follow
runbox stop
```

`runbox exec` and `runbox shell` are rejected outright on a headless box —
no foreground interaction, by definition. stdout/stderr go to
`.runbox/logs/`, read via `runbox logs`. There's no way to attach a
terminal to a headless box; that's what makes it headless.

**Unverified on real hardware** — the plist shape and `launchctl`
invocation follow documented conventions, not yet run, unlike the rest of
this project's security-relevant paths.

## Execution tightness

`[execution] mode` controls file-category Seatbelt strictness only —
`mach-lookup`'s deny list, the narrow `sysctl-write`/`user-preference-read`
grants, and `(deny default)` as the global fallback for every other
operation category are identical in both modes.

- **`normal`** (default) — `file-read*`/`file-write*`/`file-ioctl`
  allowed everywhere **except** `/Users` and `/Volumes`, where only the
  project dir and `[permissions]` paths are re-allowed (plus metadata on
  their ancestors, for traversal). `process-exec` unrestricted. Every
  real bug found during real-hardware testing was file-category
  (directory listing, `/dev/fd`, TTY ioctls, tmux's socket dir), which is
  why this mode is otherwise broad. DAC (the dedicated account) keeps a
  box out of files the host user doesn't share — `~/.ssh` is `0700` — but
  macOS creates home directories `0755`, so DAC alone does *not* cover
  world-readable files like `~/.npmrc`, `~/.gitconfig`,
  `~/.cargo/credentials.toml`. The `/Users` deny covers those; `/Volumes`
  covers external drives mounted with "ignore ownership", where DAC
  doesn't apply at all.
- **`strict`** — narrow, enumerated grants per path (project dir, home
  dir, `[permissions]` paths, system essentials). `process-exec` is
  *also* restricted to those same paths here, deliberately excluding
  `TMPDIR`/`/tmp` — download-to-temp-then-execute is a real pattern
  worth blocking, not an oversight.

## Toolchain access

rustup, nvm, pyenv all install per-user by convention, into the host
account's home. A box account has no access to that by default — no ACL
grant, no Seatbelt allow, and `runbox-helper` hardcodes a minimal `PATH`.
A fresh box has no `cargo`, no `node`, nothing, until one of:

**Recommended: install the toolchain inside the box, via `[setup]`.**
Runs as the box account, lands in the box's own home — fully
self-contained, no bridge into host territory. Slower first build, disk
duplicated per box, nothing shared across boxes — but it's also exactly
the kind of state `.box` archives are meant to capture, so the cost is
paid once per box, not once per run.

**Escape hatch: bridge to the host's existing install.** Pair a
`[permissions].read` grant with `[env].path_extra` on the same directory:

```toml
[permissions]
read = ["/Users/dominion/.cargo", "/Users/dominion/.rustup"]

[env]
path_extra = ["/Users/dominion/.cargo/bin"]
```

`path_extra` is prepended to the box's baseline `PATH`, never replacing
it — `[env].set` rejects `PATH` outright,
specifically so a config can't silently shadow trusted binaries.

**This alone isn't enough for tools with their own home-directory
convention.** Confirmed on real hardware: `rustup`/`cargo` discover their
home via `$HOME`-relative defaults (or `$RUSTUP_HOME`/`$CARGO_HOME` if
set) — not "whatever's reachable on a granted path." File access to the
host's `~/.rustup` doesn't make `rustup` look there; it still defaults to
a fresh, empty `~/.rustup` under the box's own home. Redirect the tool's
own home var explicitly:

```toml
[env]
path_extra = ["/Users/dominion/.cargo/bin"]
set = { RUSTUP_HOME = "/Users/dominion/.rustup", CARGO_HOME = "/Users/dominion/.cargo" }
```

Same class of gap applies to anything with this convention — `nvm`
(`$NVM_DIR`), `pyenv` (`$PYENV_ROOT`), and others.

## Hooks

`on_enter`/`on_exit` run as separate `runbox-helper` invocations
before/after the main command — not sourced into the same shell session,
so a `cd` or export in a hook does not carry into the command that
follows it. Global config's hooks wrap the box's own: `on_enter` runs
global-then-box, `on_exit` runs box-then-global.

## Architecture

- **Identity** — dedicated macOS user per box (`_runbox_<hash>`). File
  ownership is the DAC boundary — this holds regardless of `[execution]`
  mode.
- **Seatbelt** — compiled per box, built on Apple's own `bsd.sb`/
  `system.sb` baseline. `mach-lookup` deny list, `sysctl-write`/
  `user-preference-read` grants, and `(deny default)` as the fallback for
  every non-file operation category are identical in both `[execution]`
  modes — only file-category tightness (`normal` vs `strict`) differs,
  see "Execution tightness" above. `dslocal` stays unreachable by
  omission. `TMPDIR` is resolved and canonicalized by `runbox-helper`
  AFTER the privilege drop — verified per-account and symlink-sensitive
  on real hardware, not assumed.
- **PF** — independent kernel backstop, scoped to the box's uid via PF's
  `user` keyword.
- **Project bridge** — the project directory stays on host; the box
  account gets an ACL grant on it (`GrantMode::ReadOnly`/`ReadWrite`), not
  a copy. Applied file-by-file without following symlinks, so a link in
  the project never extends the grant to its target. Files the box
  creates are owned by the box account until `destroy` hands them back.
- **One box name, one project** — the account name is derived from the
  box name, and the project it was built for is recorded on the account.
  `build`, `exec`/`shell` and `destroy` refuse a same-named box built for
  a different project.
- **`runbox-helper`** — the only privileged component. Validates the
  target account, drops privilege irreversibly, resolves `TMPDIR`,
  applies the Seatbelt profile, sets `--env` pairs, execs. `libc`
  dependency only — see `CONTRIBUTING.md` for why that's enforced in CI.

## Guarantees and limits

Guaranteed: DAC boundary, static Seatbelt enforcement, PF backstop,
uid-based process attribution regardless of fork depth.

Not guaranteed: no real-time behavioral enforcement (Seatbelt is fixed at
spawn), no audit trail for permitted actions (only denials are logged;
best-effort pre/post-exec diff mitigates this partially), not
adversarial-grade isolation, no payload-level network inspection.

## Layout

```
crates/
  runbox/         CLI
  runbox-core/    config, global_config, identity, seatbelt, pf, env, acl,
                  lock, setup, diff, archive, launchd
  runbox-helper/  setuid privilege-drop binary — libc dependency only
```

## License

MIT.

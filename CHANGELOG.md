# Changelog

## Unreleased

### Security
- Root-owned files (Seatbelt profiles, PF rules, `pf.conf`, box rc files)
  are now staged in a private temp file and moved into place with
  `sudo install`. Previously their content was spliced into a
  `sudo sh -c` heredoc, so a `box.toml` value containing the terminator
  line ran arbitrary commands as root on `runbox build`.
- `[network]` allow/deny entries must be `host[:port]` (hostname or IPv4,
  optional `/prefix`); a newline in an entry could add arbitrary PF rules.
- Paths placed in a Seatbelt profile may not contain `"`, `\` or control
  characters; a quote could inject rules such as `(allow default)`.
- `[box] name` is validated (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`); it is used
  in root-owned paths and was open to `../` traversal. `[box] shell` must
  be absolute.
- `runbox-helper`: `--seatbelt-profile` is now mandatory (it was possible
  to get an unsandboxed shell as any box account by omitting it). The path
  is canonicalized and must sit directly in the profiles directory, and the
  file must be root-owned and not group/world-writable. The profile is
  read before the privilege drop.
- `normal` execution mode now denies `/Users` and `/Volumes` except for the
  project dir and `[permissions]` paths. macOS home directories are `0755`,
  so DAC alone left world-readable files such as `~/.npmrc` readable.

- ACL grant/revoke no longer follow symlinks. `chmod -R` walks without
  following links but applies the ACL through `acl_set_file`, which does,
  so every symlink in a granted tree granted the box on its target — via
  the sudo fallback, root-owned targets included. The walk is now
  `find -H … ( -type f -o -type d ) -exec chmod -h …`.
- `destroy` kills every process running as the box account before
  touching anything, and hands files the box created back to the invoking
  user before deleting the account. They used to be left owned by a bare
  uid that a later box could be assigned.
- Each box account records the project it was built for. `build`,
  `exec`/`shell`/`start` and `destroy` refuse a same-named box built for a
  different project. `destroy` from another project used to delete it.

### Changed
- Unknown keys in `box.toml` and `~/.config/runbox/config.toml` are now
  errors; a typo in a security setting used to be silently ignored.
- Settings that weren't implemented are refused by name instead of
  silently ignored: `lifecycle = "stateless"`/`"ephemeral"`, `[audit]`,
  `[network] timeout`, non-`localhost-only` `dns`, and `[doctor]
  scheduled`/`interval`.
- `runbox snapshot` and `runbox restore` are removed from the CLI until
  they exist (they panicked).
- Headless boxes (`start`/`stop`/`status`/`logs`) are marked experimental.

### Fixed
- Hooks run via `$SHELL -c`; they were exec'd as a single raw argv element.
- Exec-form commands (`runbox exec npm install`, `[run].cmd = [...]`) are
  resolved against the box's `PATH` (`execvp` instead of `execv`).
- `on_exit` hooks now run when the main command fails; the exit status
  (or 128+signal) is propagated afterwards.
- `runbox destroy` tears down what `box.lock` recorded at build time
  (box name, account, granted paths) instead of the current `box.toml`.
- ACL grant checks inspect the path itself (`ls -led`), not its contents.
- `box.lock`'s `config_hash` is stable across runs (`[env].set` is now
  ordered).
- `runbox init` escapes the values it writes and validates the result.
- `destroy` failing partway with "Entry not found when attempting delete".
  Links and their targets both tried to remove the same entry, and the
  sudo fallback pass re-hit every file the unprivileged pass had already
  cleaned. Revoke now treats "nothing to remove" as success, always walks
  the whole tree, and the retry loop is gone. Re-running `destroy` only
  looked like it converged before, because the top-level directory was
  already clean.
- Ctrl-Z in an interactive box hung the terminal. Stops are now relayed to
  the invoking shell; `fg` and `bg` work.

### Added
- `runbox verify`: reports drift between `box.lock` and the current
  `box.toml` / `.runbox/setup/` (exit 1 on drift). Reformatting and
  comments don't count.
- `runbox ps`: lists processes running as the box's account.
- `destroy` runs the orphan-account check afterwards (`[doctor]
  after_destroy`, on by default).
- `runbox setup`: provisions files into the box's home and runs
  `[setup]` commands or a script, global `[defaults.setup]` first. Runs
  entirely as the box account — provisioning streams a host-side `tar`
  into the box rather than writing its home as root. Sources are confined
  to `.runbox/setup/` / `~/.config/runbox/setup/`, with no `..`, absolute
  paths or symlinks.
- End-to-end macOS integration test (`tests/integration/macos.sh`, run by
  the "Integration (macOS)" workflow on every push): 50 checks covering
  build, exec/hooks, Seatbelt and PF isolation, helper hardening,
  same-name ownership refusal, destroy cleanup and strict mode.

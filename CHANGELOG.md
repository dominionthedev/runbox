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

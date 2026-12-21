//! Seatbelt profile compiler. Primary enforcement boundary alongside DAC.
//!
//! Imports Apple's own bsd.sb/system.sb baseline rather than hand-listing
//! system essentials — that baseline already covers dyld, sysctl-read,
//! symlink resolution, and core mach-lookup plumbing, verified against
//! /System/Library/Sandbox/Profiles/{bsd,system}.sb directly. Apple marks
//! these files as private interface subject to change without notice;
//! importing tracks whatever's actually on the machine at run time instead
//! of embedding a snapshot that can drift from it.
//!
//! [execution] mode controls file-category tightness only. Every real
//! bug found during real-hardware testing was file-category (/usr/bin
//! listing, /dev/fd, tmux's socket dir, TTY ioctls) — none were
//! mach-lookup, sysctl, or preference-category. That's not a coincidence:
//! DAC (the dedicated account) keeps a box out of anything the host user
//! doesn't share (~/.ssh is 0700). It does NOT cover world-readable files
//! in a 0755 macOS home (~/.npmrc, ~/.gitconfig), so normal mode still
//! denies the host data roots (/Users, /Volumes) and re-allows only what
//! was granted — see HOST_DATA_ROOTS. So the file axis is the one worth
//! making adjustable; the
//! mach-lookup deny list, the narrow sysctl-write/user-preference-read
//! grants, and (deny default) as the GLOBAL fallback for every other
//! operation category stay identical in both modes — those have been
//! doing real protective work and this setting doesn't touch them.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionMode {
    /// File operations (file-read*, file-write*, file-ioctl) allowed
    /// everywhere except HOST_DATA_ROOTS, where only granted paths are
    /// re-allowed. process-exec stays unconditional. Default.
    Normal,
    /// Today's original behavior: narrow, enumerated file grants per
    /// path. process-exec is ALSO restricted here to the same granted
    /// subpaths — closing the "any world-executable binary can run"
    /// finding from earlier, deliberately EXCLUDING TMPDIR/tmp from the
    /// exec-allowed set (download-to-tmp-then-execute is a real hardening
    /// target, not an oversight).
    Strict,
}

impl ExecutionMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "normal" => Ok(Self::Normal),
            "strict" => Ok(Self::Strict),
            other => Err(format!(
                "[execution] mode must be \"normal\" or \"strict\", got {other:?}"
            )),
        }
    }
}

pub const MACH_LOOKUP_DENY: &[&str] = &[
    "com.apple.securityd",
    "com.apple.SecurityAgent",
    "com.apple.locationd",
    "com.apple.bluetoothd",
    "com.apple.distnoted",
    "com.apple.pboard",
    "com.apple.windowserver",
    // com.apple.cfprefsd deliberately excluded: system.sb grants
    // com.apple.cfprefsd.agent/.daemon as baseline plumbing. Scoping
    // access to other apps' preference domains is a job for
    // user-preference-read/write with a preference-domain filter, not
    // mach-lookup denial of the service itself.
];

pub struct ProfileInputs<'a> {
    pub project_dir: &'a str,
    /// The box account's own home — must be granted explicitly in strict
    /// mode. Not automatic; missing this blocks .zshrc, shell history,
    /// any dotfile. Found on real hardware: .zsh_history locking failed
    /// with EPERM because nothing granted this at all, not a
    /// locking-specific issue.
    pub home_dir: &'a str,
    pub extra_read: &'a [String],
    pub extra_write: &'a [String],
    pub network_allowed: bool,
    pub mode: ExecutionMode,
}

/// Strict mode's exec-allowed paths — deliberately NOT including
/// TMPDIR/tmp. Everything here also gets file-read* for the same reason
/// both are needed together: Seatbelt allowing exec doesn't help if the
/// file itself can't be opened to be exec'd.
fn strict_exec_and_read_paths<'a>(inputs: &ProfileInputs<'a>) -> Vec<&'a str> {
    let mut paths = vec![
        inputs.project_dir,
        inputs.home_dir,
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/sbin",
    ];
    paths.extend(inputs.extra_read.iter().map(String::as_str));
    paths.extend(inputs.extra_write.iter().map(String::as_str));
    paths
}

/// SBPL string literals are double-quoted with backslash escapes. Rather
/// than escape, refuse anything that could end or bend the literal: a
/// `"` in a `[permissions]` path previously closed the string and let the
/// rest of the path inject arbitrary rules — `(allow default)` included —
/// into the compiled profile. Control characters are refused for the
/// same reason (newlines in a path are never legitimate here).
fn check_sbpl_path(kind: &str, p: &str) -> anyhow::Result<()> {
    if !p.starts_with('/') {
        anyhow::bail!("{kind} path {p:?} must be absolute");
    }
    if let Some(c) = p
        .chars()
        .find(|c| *c == '"' || *c == '\\' || c.is_control())
    {
        anyhow::bail!(
            "{kind} path {p:?} contains {c:?}, which Runbox refuses to place in a Seatbelt profile"
        );
    }
    Ok(())
}

fn check_inputs(inputs: &ProfileInputs) -> anyhow::Result<()> {
    check_sbpl_path("project", inputs.project_dir)?;
    check_sbpl_path("box home", inputs.home_dir)?;
    for p in inputs.extra_read {
        check_sbpl_path("[permissions].read", p)?;
    }
    for p in inputs.extra_write {
        check_sbpl_path("[permissions].write", p)?;
    }
    Ok(())
}

/// Roots holding other people's (in practice: the host user's) data.
/// macOS creates home directories 0755, so DAC alone does NOT keep a box
/// out of world-readable files there — ~/.npmrc, ~/.gitconfig,
/// ~/.cargo/credentials.toml, ~/.pypirc are commonly 0644. /Volumes
/// covers external drives mounted with "ignore ownership", where DAC
/// doesn't apply at all. The /System/Volumes/Data form is the firmlink
/// target of /Users, listed so the deny can't be sidestepped through it.
const HOST_DATA_ROOTS: &[&str] = &["/Users", "/Volumes", "/System/Volumes/Data/Users"];

/// A granted path plus its firmlink alias, if it has one — a re-allow has
/// to cover every spelling the deny above covers.
fn with_firmlink_alias(p: &str) -> Vec<String> {
    let mut v = vec![p.to_string()];
    if p == "/Users" || p.starts_with("/Users/") {
        v.push(format!("/System/Volumes/Data{p}"));
    }
    v
}

pub fn compile(inputs: &ProfileInputs) -> anyhow::Result<String> {
    check_inputs(inputs)?;
    let mut b = String::new();
    b.push_str("(version 1)\n(deny default)\n(debug deny)\n(import \"/System/Library/Sandbox/Profiles/bsd.sb\")\n\n");

    b.push_str("(allow process-fork)\n(allow signal)\n");
    match inputs.mode {
        ExecutionMode::Normal => b.push_str("(allow process-exec)\n"),
        ExecutionMode::Strict => {
            for p in strict_exec_and_read_paths(inputs) {
                b.push_str(&format!("(allow process-exec (subpath \"{p}\"))\n"));
            }
        }
    }
    b.push('\n');

    // Shared in both modes — mach-lookup, sysctl, preference-read have
    // never been the source of a real gap; this setting doesn't touch
    // them.
    b.push_str("(allow mach-lookup)\n");
    for svc in MACH_LOOKUP_DENY {
        b.push_str(&format!("(deny mach-lookup (global-name \"{svc}\"))\n"));
    }
    b.push('\n');

    b.push_str(
        "(allow user-preference-read (preference-domain \"kCFPreferencesAnyApplication\"))\n\n",
    );

    // bsd.sb/system.sb's baseline grants sysctl-read unconditionally and
    // sysctl-write narrowly for exactly one name (kern.grade_cputype) —
    // same pattern followed here, not a blanket sysctl-write allow.
    // Confirmed on real hardware: Python/psutil's CPU-count probing
    // writes hw.logicalcpu, and denying it silently desynced bpytop's
    // internal per-core tracking, causing an IndexError crash downstream.
    b.push_str("(allow sysctl-write (sysctl-name \"hw.logicalcpu\"))\n\n");

    // network-bind is a SEPARATE operation category from network-outbound
    // — confirmed missing on real hardware via Astro's dev server failing
    // "listen EPERM" on ::1:4321. Every network fix up to this point was
    // about connecting OUT; nothing had ever addressed binding a LOCAL
    // listening port, which basically every dev server needs. Granted
    // unconditionally in both modes — like sysctl-write/user-preference-
    // read above, this isn't a file-tightness question, and PF only ever
    // governs outbound traffic regardless, so this doesn't touch that
    // axis either. Unqualified (no address filter) deliberately: the
    // exact SBPL filter syntax for network-bind isn't something I've
    // verified against real hardware the way the file-based rules were,
    // and a filter typo would fail the WHOLE profile's compilation, which
    // is worse than the current gap. Flagged as best-attempt, not
    // confirmed — the address-scoping refinement (favoring loopback over
    // 0.0.0.0) is a real follow-up once this baseline is confirmed
    // working at all.
    b.push_str("(allow network-bind)\n\n");

    // Best-attempt, NOT confirmed via (debug deny) log evidence like the
    // rest of this file — tmux failing to create its socket FILE (inside
    // an already-successfully-created directory) suggests something
    // beyond plain file-write*, possibly the socket() syscall itself for
    // AF_UNIX domain sockets, a separate operation from the filesystem
    // entry the bind() call also creates. Narrow (AF_UNIX only, not all
    // socket domains) in case this guess is wrong and needs revisiting.
    b.push_str("(allow system-socket (socket-domain AF_UNIX))\n\n");

    if inputs.network_allowed {
        b.push_str("(allow network-outbound)\n");
    } else {
        b.push_str("(deny network-outbound)\n");
    }
    b.push('\n');

    match inputs.mode {
        ExecutionMode::Normal => {
            // Every real bug found this session was file-category — DAC
            // is the actual boundary for the thing that matters
            // (secrets), so enumerating every path here has been pure
            // friction. mach-lookup/sysctl/preference above are
            // unaffected by this.
            b.push_str("(allow file-read* file-write* file-ioctl)\n\n");

            // ...except host data roots, then re-allow exactly what the
            // box was granted. Later SBPL rules take precedence over
            // earlier ones, so the order here is load-bearing.
            for root in HOST_DATA_ROOTS {
                b.push_str(&format!(
                    "(deny file-read* file-write* (subpath \"{root}\"))\n"
                ));
            }
            let granted_rw = std::iter::once(inputs.project_dir)
                .chain(inputs.extra_write.iter().map(String::as_str));
            let granted_ro = inputs.extra_read.iter().map(String::as_str);
            for p in granted_rw.clone().chain(granted_ro.clone()) {
                // Traversal/realpath/getcwd need metadata on every
                // ancestor of a granted path.
                for alias in with_firmlink_alias(p) {
                    b.push_str(&format!(
                        "(allow file-read-metadata (path-ancestors \"{alias}\"))\n"
                    ));
                }
            }
            for p in granted_ro {
                for alias in with_firmlink_alias(p) {
                    b.push_str(&format!("(allow file-read* (subpath \"{alias}\"))\n"));
                }
            }
            for p in granted_rw {
                for alias in with_firmlink_alias(p) {
                    b.push_str(&format!(
                        "(allow file-read* file-write* file-ioctl (subpath \"{alias}\"))\n"
                    ));
                }
            }
        }
        ExecutionMode::Strict => {
            for p in strict_exec_and_read_paths(inputs) {
                b.push_str(&format!("(allow file-read* (subpath \"{p}\"))\n"));
            }
            // home_dir and project_dir additionally need write, not just
            // read — extra_write already covered above for read, add
            // write here too.
            b.push_str(&format!(
                "(allow file-write* (subpath \"{}\"))\n",
                inputs.home_dir
            ));
            b.push_str(&format!(
                "(allow file-write* (subpath \"{}\"))\n",
                inputs.project_dir
            ));
            b.push_str(&format!(
                "(allow file-read-metadata (path-ancestors \"{}\"))\n",
                inputs.project_dir
            ));
            for p in inputs.extra_write {
                b.push_str(&format!("(allow file-write* (subpath \"{p}\"))\n"));
            }
            b.push('\n');

            // /private/etc: needs broader access (resolv.conf, hosts)
            // than bsd.sb/system.sb's minimal daemon-oriented literals.
            b.push_str("(allow file-read* (subpath \"/private/etc\"))\n\n");

            // /private/tmp: system-wide /tmp (real path), distinct from
            // TMPDIR below — tmux's socket dir convention. Deliberately
            // shared/world-writable, same as every other process on the
            // host already has, sticky-bit protected at the OS level.
            b.push_str("(allow file-read* file-write* (subpath \"/private/tmp\"))\n");
            b.push_str("(allow file-read* (subpath \"/dev/fd\"))\n");
            b.push_str("(allow file-read* (literal \"/private/var/run/utmpx\"))\n\n");

            b.push_str("(allow file-read* file-write* (subpath (param \"TMPDIR\")))\n\n");

            for p in [
                "/dev/null",
                "/dev/zero",
                "/dev/random",
                "/dev/urandom",
                "/dev/tty",
            ] {
                b.push_str(&format!(
                    "(allow file-read* file-write* (literal \"{p}\"))\n"
                ));
            }
            b.push_str("(allow file-read-data (literal \"/dev\"))\n");
            b.push_str("(allow file-ioctl (literal \"/dev/tty\"))\n\n");

            b.push_str(
                "(allow file-ioctl file-read* file-write* (literal (param \"TTY_DEVICE\")))\n",
            );
        }
    }

    Ok(b)
}

pub const PROFILES_DIR: &str = "/private/var/db/runbox/profiles";

/// Deterministic profile path for a box — the same rule runbox-helper
/// validates a passed-in --seatbelt-profile path against, so both sides
/// agree on where profiles live without duplicating the join logic.
pub fn profile_path_for(box_name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(PROFILES_DIR).join(format!("{box_name}.sb"))
}

/// Compiles and persists the profile. Applied later, at exec time, via
/// sandbox_init_with_parameters() with TMPDIR bound to the box account's
/// real (symlink-resolved) per-account temp directory — resolved by
/// runbox-helper after the privilege drop, not before; TMPDIR is
/// per-account, confirmed on real hardware, not assumed.
pub fn write_profile(box_name: &str, inputs: &ProfileInputs) -> anyhow::Result<std::path::PathBuf> {
    let profile = compile(inputs)?;
    let path = profile_path_for(box_name);
    crate::privileged::run_sudo(&["mkdir", "-p", PROFILES_DIR])?;
    crate::privileged::write_file(&path, &profile, &crate::privileged::ROOT_0644)?;

    Ok(path)
}

/// Removes the compiled profile — root-owned, so this needs sudo, same
/// as write_profile. Missing entry is not an error; there's nothing to
/// clean up if it was never written.
pub fn remove_profile(box_name: &str) -> anyhow::Result<()> {
    let path = profile_path_for(box_name);
    if !path.exists() {
        return Ok(());
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 profile path"))?;

    crate::privileged::run_sudo(&["rm", "-f", path_str])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs<'a>(
        mode: ExecutionMode,
        read: &'a [String],
        write: &'a [String],
    ) -> ProfileInputs<'a> {
        ProfileInputs {
            project_dir: "/Users/me/proj",
            home_dir: "/private/var/db/runbox/homes/_runbox_0123abcd",
            extra_read: read,
            extra_write: write,
            network_allowed: false,
            mode,
        }
    }

    #[test]
    fn quote_in_path_is_refused() {
        let read = vec!["/opt/x\")) (allow default) ((\"".to_string()];
        for mode in [ExecutionMode::Normal, ExecutionMode::Strict] {
            assert!(compile(&inputs(mode, &read, &[])).is_err());
        }
        let nl = vec!["/opt/x\n(allow default)".to_string()];
        assert!(compile(&inputs(ExecutionMode::Normal, &nl, &[])).is_err());
    }

    #[test]
    fn normal_mode_denies_host_data_then_reallows_grants_after() {
        let read = vec!["/Users/me/.cargo".to_string()];
        let p = compile(&inputs(ExecutionMode::Normal, &read, &[])).unwrap();
        let deny = p
            .find("(deny file-read* file-write* (subpath \"/Users\"))")
            .unwrap();
        let proj = p
            .find("(allow file-read* file-write* file-ioctl (subpath \"/Users/me/proj\"))")
            .unwrap();
        let cargo = p
            .find("(allow file-read* (subpath \"/Users/me/.cargo\"))")
            .unwrap();
        // Later rules win in SBPL — re-allows must come after the deny.
        assert!(deny < proj && deny < cargo);
        assert!(p.contains("(subpath \"/System/Volumes/Data/Users/me/proj\")"));
        assert!(p.contains("(deny file-read* file-write* (subpath \"/Volumes\"))"));
        // Read-only grants must not become writable.
        assert!(!p.contains("file-write* file-ioctl (subpath \"/Users/me/.cargo\")"));
        assert!(!p.contains("(allow default)"));
    }
}

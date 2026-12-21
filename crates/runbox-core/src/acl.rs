//! ACL grant/revoke on real host paths — the project directory and any
//! [permissions] extra paths. Chosen over a POSIX group for per-box
//! precision without shared-group proliferation. Inheritance must be on,
//! or the box's writes lock the host account out of its own output.
//!
//! Recursive (-R), not just top-level. Confirmed on real hardware: an
//! existing project (this repo) already had a `target/` directory full
//! of files created by `cargo build` on the host, long before `runbox
//! build` ever ran. file_inherit/directory_inherit only cover files
//! created AFTER the grant — anything that already existed keeps
//! whatever ACL it had, which was none, and the box gets EACCES on it
//! regardless of Seatbelt mode. -R applies the ACE to everything that
//! already exists at grant time; the inherit flags still handle
//! anything created afterward.
//!
//! Uses `chmod +a`/`-a` rather than native `acl_set_file` — no unsafe
//! FFI, and the ACE string is symmetric between grant and revoke so
//! `chmod -a` reliably matches what `chmod +a` added — as long as the
//! same GrantMode is used for both. Revoking with the wrong mode won't
//! match the ACE and silently no-ops; callers must track which mode a
//! path was granted with.
//!
//! Tries unprivileged chmod first — the common case (project dir,
//! host-owned). Falls back to sudo, narrowly scoped to that one chmod
//! call, only on failure — for paths like MacPorts' root-owned
//! /opt/local. Not a broad re-exec of the whole CLI as root: everything
//! else in this project (identity.rs, pf.rs) already escalates per
//! system-command, not per-process, and this matches that.

use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantMode {
    ReadOnly,
    ReadWrite,
}

/// macOS ACLs (via `chmod +a`) have distinct directory-only rights
/// (`add_file`, `add_subdirectory`, `delete_child`, `search`, `list`)
/// that generic `read`/`write`/`execute` do NOT imply — unlike plain
/// POSIX write-on-a-directory, which does cover creating anything inside
/// it. Confirmed on real hardware: file creation worked, directory
/// creation (npm's node_modules, tmux's socket dir) failed with EACCES,
/// because `add_subdirectory` specifically was never granted. Both file-
/// and directory-rights are listed explicitly now rather than relying on
/// the generic keywords to cover a mixed file+directory tree correctly.
fn ace_string(account_name: &str, mode: GrantMode) -> String {
    match mode {
        GrantMode::ReadOnly => {
            format!(
                "{account_name} allow list,search,read,readattr,readextattr,readsecurity,\
                 execute,file_inherit,directory_inherit"
            )
        }
        GrantMode::ReadWrite => {
            format!(
                "{account_name} allow list,search,add_file,add_subdirectory,delete,\
                 delete_child,read,write,append,readattr,writeattr,readextattr,writeextattr,\
                 readsecurity,execute,file_inherit,directory_inherit"
            )
        }
    }
}

/// Runs `chmod -R <flag> <ace> <path>` unprivileged first; on failure,
/// retries the exact same operation via sudo. Narrow, per-call escalation
/// — never a broad "run everything as root" fallback. -R is a safe no-op
/// on a plain file, so this doesn't need to branch on file vs directory.
///
/// First attempt is captured, not inherited — its stderr is only shown
/// if BOTH attempts fail. Otherwise "Operation not permitted" prints
/// right before a "granted" success line, which reads as an unhandled
/// error even though the fallback recovered it cleanly.
/// Retries a single failing entry within a recursive -R walk, up to 3
/// times, before giving up. Observed on real hardware: -a needs an exact
/// permission-string match to know which ACE to remove, and macOS may
/// re-serialize the stored permission order differently than what we
/// specified — one mismatched file within a large recursive walk fails
/// with "Entry not found" while the rest of the tree succeeds, and the
/// whole command reports failure even though it mostly worked. Retrying
/// converges in practice (confirmed manually: a second or third `runbox
/// destroy` succeeds where the first didn't) — this automates that
/// instead of leaving it as a manual workaround. Not a root-cause fix;
/// the actual mismatch mechanism hasn't been confirmed, only observed.
const MAX_CHMOD_ATTEMPTS: u32 = 3;

fn chmod_with_fallback(flag: &str, ace: &str, path_str: &str) -> anyhow::Result<()> {
    let mut last_err = String::new();

    for attempt in 1..=MAX_CHMOD_ATTEMPTS {
        let first = Command::new("chmod")
            .args(["-R", flag, ace, path_str])
            .output()?;
        if first.status.success() {
            return Ok(());
        }

        let sudo_attempt = Command::new("sudo")
            .args(["chmod", "-R", flag, ace, path_str])
            .output()?;
        if sudo_attempt.status.success() {
            return Ok(());
        }

        last_err = String::from_utf8_lossy(&sudo_attempt.stderr).into_owned();
        if attempt < MAX_CHMOD_ATTEMPTS {
            eprintln!(
                "chmod -R {flag} attempt {attempt}/{MAX_CHMOD_ATTEMPTS} hit a partial mismatch, retrying: {}",
                last_err.trim()
            );
        }
    }

    anyhow::bail!(
        "chmod -R {flag} failed for {path_str} after {MAX_CHMOD_ATTEMPTS} attempts: {}",
        last_err.trim()
    )
}

pub fn grant(path: &Path, account_name: &str, mode: GrantMode) -> anyhow::Result<()> {
    if is_granted(path, account_name, mode)? {
        return Ok(()); // idempotent — chmod +a would otherwise duplicate the ACE
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path"))?;
    chmod_with_fallback("+a", &ace_string(account_name, mode), path_str)
}

pub fn revoke(path: &Path, account_name: &str, mode: GrantMode) -> anyhow::Result<()> {
    if !is_granted(path, account_name, mode)? {
        return Ok(());
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path"))?;
    chmod_with_fallback("-a", &ace_string(account_name, mode), path_str)
}

/// RW is a strict textual superset of RO's rights (RO has nothing RW
/// lacks), so a positive RO substring match alone can't distinguish
/// "this path has RO" from "this path has RW" — `add_subdirectory` only
/// ever appears in the RW ace, giving an unambiguous signal either way.
///
/// `ls -led`, not `ls -le`: without -d, a directory argument lists its
/// CONTENTS' ACLs, never its own — an empty directory always read as
/// "not granted" (so grant re-added a duplicate ACE), and a directory
/// whose children carried inherited entries read as granted regardless
/// of its own state.
pub fn is_granted(path: &Path, account_name: &str, mode: GrantMode) -> anyhow::Result<bool> {
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path"))?;
    let output = Command::new("ls").args(["-led", path_str]).output()?;
    if !output.status.success() {
        anyhow::bail!("ls -led failed for {path_str} — does it exist?");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().any(|line| {
        if !line.contains(account_name) || !line.contains("allow") {
            return false;
        }
        let is_rw = line.contains("add_subdirectory");
        match mode {
            GrantMode::ReadWrite => is_rw,
            GrantMode::ReadOnly => !is_rw && line.contains("readsecurity"),
        }
    }))
}

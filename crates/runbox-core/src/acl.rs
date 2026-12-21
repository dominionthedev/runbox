//! ACL grant/revoke on real host paths — the project directory and any
//! [permissions] extra paths. Chosen over a POSIX group for per-box
//! precision without shared-group proliferation. Inheritance must be on,
//! or the box's writes lock the host account out of its own output.
//!
//! Recursive: file_inherit/directory_inherit only cover files created
//! AFTER the grant, so everything that already exists (e.g. a `target/`
//! from host-side `cargo build`) gets the ACE explicitly too.
//!
//! The walk is `find -H <path> ( -type f -o -type d ) -exec chmod -h ...`,
//! NOT `chmod -R`. Apple's chmod (file_cmds chmod.c / chmod_acl.c) walks
//! -R trees with FTS_PHYSICAL, but then applies the ACL change through
//! acl_get_file/acl_set_file, which FOLLOW symlinks. Two consequences,
//! both real:
//!
//! - grant: every symlink in the tree granted the box account on the
//!   link's TARGET, wherever it pointed. Through the sudo fallback that
//!   reached root-owned targets — a symlink to /etc in a cloned repo
//!   gave the box add_file/delete_child on /etc itself.
//! - revoke: a link and its target both try to remove the same entry;
//!   whichever comes second fails "Entry not found", and so does a link
//!   to anything outside the tree. That's the partial-failure
//!   `runbox destroy` kept hitting.
//!
//! `chmod -h` acts on the path itself (O_SYMLINK + acl_*_fd_np) and the
//! `-type f -o -type d` filter skips symlinks, fifos and sockets entirely.
//! `-H` follows a symlink only when it IS the top-level path given — a
//! [permissions] entry like /usr/local/bin/ is the user's explicit intent.
//!
//! Escalation stays per-command: unprivileged first (the common case:
//! host-owned project), sudo only if that pass hits real failures — e.g.
//! files the box account itself created, or root-owned [permissions]
//! paths like /opt/local.
//!
//! Revoke treats "nothing to remove here" as success. chmod -a deletes
//! any entry for the account whatever its flags (inherited included), so
//! "Entry not found" / "No ACL present" only ever mean the file had no
//! entry for this account — moved in from elsewhere, already cleaned by
//! the unprivileged pass, or never granted. The old retry loop could not
//! get past that: the sudo pass always re-hit every file the first pass
//! had already cleaned. Re-running `destroy` only appeared to converge
//! because revoke short-circuited once the top-level directory was clean
//! — leaving whatever the walk hadn't reached.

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

/// chmod(1) warnings that mean "this file had no entry for the account".
/// Exact strings from file_cmds chmod_acl.c.
const NOTHING_TO_REMOVE: &[&str] = &["Entry not found when attempting delete", "No ACL present"];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Remove,
}

/// find(1) argv for the walk — no shell; every element is passed as-is.
fn walk_args<'a>(path: &'a str, op: Op, ace: &'a str) -> Vec<&'a str> {
    vec![
        "-H",
        path,
        "(",
        "-type",
        "f",
        "-o",
        "-type",
        "d",
        ")",
        "-exec",
        "chmod",
        "-h",
        match op {
            Op::Add => "+a",
            Op::Remove => "-a",
        },
        ace,
        "{}",
        "+",
    ]
}

/// Stderr lines that are real failures. For Remove, "nothing to remove"
/// lines are dropped; everything else (EPERM, set failures, find errors)
/// is kept.
fn real_failures(stderr: &str, op: Op) -> Vec<String> {
    stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter(|l| op == Op::Add || !NOTHING_TO_REMOVE.iter().any(|b| l.contains(b)))
        .map(str::to_string)
        .collect()
}

/// One pass of the walk, optionally via sudo. Ok(()) when every failure
/// was benign for `op`; Err(lines) otherwise.
fn walk_once(path: &str, op: Op, ace: &str, sudo: bool) -> anyhow::Result<Result<(), Vec<String>>> {
    let args = walk_args(path, op, ace);
    let output = if sudo {
        Command::new("sudo").arg("find").args(&args).output()?
    } else {
        Command::new("find").args(&args).output()?
    };
    if output.status.success() {
        return Ok(Ok(()));
    }
    let failures = real_failures(&String::from_utf8_lossy(&output.stderr), op);
    if failures.is_empty() {
        Ok(Ok(()))
    } else {
        Ok(Err(failures))
    }
}

fn walk(path: &Path, account_name: &str, mode: GrantMode, op: Op) -> anyhow::Result<()> {
    let path_str = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path"))?;
    if !path.exists() {
        anyhow::bail!("{path_str} does not exist");
    }
    let ace = ace_string(account_name, mode);

    // Unprivileged pass's failures are only reported if sudo also fails —
    // otherwise "Operation not permitted" lines print right before a
    // success line and read as an unhandled error.
    if walk_once(path_str, op, &ace, false)?.is_ok() {
        return Ok(());
    }
    match walk_once(path_str, op, &ace, true)? {
        Ok(()) => Ok(()),
        Err(failures) => {
            const SHOW: usize = 10;
            let mut msg = failures
                .iter()
                .take(SHOW)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n  ");
            if failures.len() > SHOW {
                msg.push_str(&format!("\n  ... and {} more", failures.len() - SHOW));
            }
            let verb = match op {
                Op::Add => "granting",
                Op::Remove => "revoking",
            };
            anyhow::bail!("{verb} ACL on {path_str} failed even with sudo:\n  {msg}")
        }
    }
}

/// Always walks, even if the top-level path already carries the ACE —
/// `chmod +a` merges into an exact match rather than duplicating it, so
/// this is idempotent per file, and a top-level-only check would skip
/// anything created inside since.
pub fn grant(path: &Path, account_name: &str, mode: GrantMode) -> anyhow::Result<()> {
    walk(path, account_name, mode, Op::Add)
}

/// Always walks, even if the top-level path is already clean — a
/// previously interrupted revoke can leave entries deeper in the tree.
pub fn revoke(path: &Path, account_name: &str, mode: GrantMode) -> anyhow::Result<()> {
    walk(path, account_name, mode, Op::Remove)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_never_follows_symlinks_below_the_top() {
        let a = walk_args("/p", Op::Add, "ACE");
        assert_eq!(
            a,
            [
                "-H", "/p", "(", "-type", "f", "-o", "-type", "d", ")", "-exec", "chmod", "-h",
                "+a", "ACE", "{}", "+"
            ]
        );
        assert!(!a.contains(&"-R"));
        assert!(!a.contains(&"-L"));
    }

    #[test]
    fn remove_ignores_only_nothing_to_remove() {
        let stderr = "chmod: Entry not found when attempting delete '/p/a'\n\
                      chmod: No ACL present '/p/b'\n\
                      chmod: Failed to set ACL on file '/p/c': Operation not permitted\n";
        assert_eq!(
            real_failures(stderr, Op::Remove),
            ["chmod: Failed to set ACL on file '/p/c': Operation not permitted"]
        );
        assert!(real_failures("chmod: No ACL present '/p/b'\n", Op::Remove).is_empty());
    }

    #[test]
    fn add_treats_every_warning_as_failure() {
        let stderr = "chmod: No ACL present '/p/b'\n";
        assert_eq!(real_failures(stderr, Op::Add).len(), 1);
    }
}

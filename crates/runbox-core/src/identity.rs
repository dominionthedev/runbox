//! Dedicated macOS user provisioning. Naming scheme must match
//! runbox-helper's `is_valid_account_name`: `_runbox_<8 lowercase hex>`.
//!
//! Uses `dscl` directly, not `sysadminctl` — need a hidden, no-login
//! service account, not an interactive one under /Users.

use crate::privileged::run_sudo;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::Command;

pub const HOMES_ROOT: &str = "/private/var/db/runbox/homes";

/// Root-owned, 0600. One account name per line. Cross-checked by
/// runbox-helper's `is_runbox_managed_account`. Path is duplicated (not
/// shared via a crate dependency) to keep runbox-helper's dependency tree
/// minimal — update both copies together if this changes.
pub const REGISTRY_PATH: &str = "/private/var/db/runbox/managed_accounts";

/// Where runbox-helper must be installed: root-owned, setuid bit set.
/// `cargo build` alone never produces this state — see `make
/// install-helper`. Not yet automated end-to-end; flagged, not hidden.
pub const HELPER_INSTALL_PATH: &str = "/usr/local/libexec/runbox-helper";

const UID_RANGE: std::ops::Range<u32> = 620..700;
const GID_RANGE: std::ops::Range<u32> = 620..700;

pub fn account_name_for_box(box_name: &str) -> String {
    let hash = Sha256::digest(box_name.as_bytes());
    format!(
        "_runbox_{:08x}",
        u32::from_be_bytes(hash[0..4].try_into().unwrap())
    )
}

pub struct ProvisionedAccount {
    pub account_name: String,
    pub group_name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// `project_dir` is recorded on the account (dscl `Comment`) — the account
/// name is derived from the box name alone, so two projects that share a
/// name map to the same account. See `recorded_project`.
pub fn provision(
    box_name: &str,
    shell: &str,
    project_dir: &std::path::Path,
) -> anyhow::Result<ProvisionedAccount> {
    let account_name = account_name_for_box(box_name);
    let group_name = account_name.clone();

    if account_exists(&account_name)? {
        match recorded_project(&account_name)? {
            Some(owner) if !same_dir(&owner, project_dir) => anyhow::bail!(
                "box name {box_name:?} is already built for another project ({}) as {account_name} — \
                 rename this box in box.toml, or run `runbox destroy` in that project",
                owner.display()
            ),
            _ => anyhow::bail!(
                "account {account_name} already exists — run `runbox destroy` first, or `runbox doctor`"
            ),
        }
    }
    let project_dir = std::fs::canonicalize(project_dir)?;
    let project_str = project_dir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 project path"))?;

    let uid = find_available_uid()?;
    let gid = find_available_gid()?;
    let home = PathBuf::from(HOMES_ROOT).join(&account_name);

    create_group(&group_name, gid)?;
    create_user(&account_name, &group_name, uid, gid, &home, box_name)?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &format!("/Users/{account_name}"),
        "Comment",
        project_str,
    ])?;
    create_home_dir(&home, uid, gid)?;
    write_default_rc(&home, uid, gid, box_name, shell)?;
    register_managed_account(&account_name)?;

    Ok(ProvisionedAccount {
        account_name,
        group_name,
        uid,
        gid,
        home,
    })
}

pub fn deprovision(account_name: &str) -> anyhow::Result<()> {
    if !account_exists(account_name)? {
        anyhow::bail!("account {account_name} does not exist");
    }

    let home = PathBuf::from(HOMES_ROOT).join(account_name);

    run_sudo(&["dscl", ".", "-delete", &format!("/Users/{account_name}")])?;
    run_sudo(&["dscl", ".", "-delete", &format!("/Groups/{account_name}")])?;
    if home.exists() {
        run_sudo(&["rm", "-rf", home.to_str().unwrap()])?;
    }
    unregister_managed_account(account_name)?;

    Ok(())
}

fn same_dir(a: &std::path::Path, b: &std::path::Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// The project directory recorded at provision time, or None for
/// accounts provisioned before this was recorded.
pub fn recorded_project(account_name: &str) -> anyhow::Result<Option<PathBuf>> {
    let output = Command::new("dscl")
        .args([".", "-read", &format!("/Users/{account_name}"), "Comment"])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(parse_dscl_value(&String::from_utf8_lossy(&output.stdout), "Comment").map(PathBuf::from))
}

/// dscl prints `Key: value`, or `Key:\n value` when the value contains a
/// space.
fn parse_dscl_value(out: &str, key: &str) -> Option<String> {
    let rest = out.trim_start().strip_prefix(key)?.strip_prefix(':')?;
    let v = rest.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// Whose box is this? `Ours` when the account was provisioned for
/// `project_dir` (or predates ownership recording); `Other` names the
/// project it was provisioned for.
pub enum Ownership {
    Ours,
    Other(PathBuf),
}

pub fn ownership(account_name: &str, project_dir: &std::path::Path) -> anyhow::Result<Ownership> {
    Ok(match recorded_project(account_name)? {
        Some(owner) if !same_dir(&owner, project_dir) => Ownership::Other(owner),
        _ => Ownership::Ours,
    })
}

/// (uid, gid) of an existing account.
pub fn ids_of(account_name: &str) -> anyhow::Result<(u32, u32)> {
    let c = std::ffi::CString::new(account_name)?;
    // SAFETY: getpwnam returns NULL or a pointer to static storage; both
    // fields are copied out immediately.
    unsafe {
        let pw = libc::getpwnam(c.as_ptr());
        if pw.is_null() {
            anyhow::bail!("no such account: {account_name}");
        }
        Ok(((*pw).pw_uid, (*pw).pw_gid))
    }
}

/// SIGKILLs every process running as the box account, repeating until
/// none are left (a process can fork between pkill's scan and its kill).
/// Needed before teardown: an open `runbox shell` would otherwise keep
/// running as a uid that no longer has an account — one a future box can
/// be assigned — and could race the ACL/ownership walks below.
pub fn kill_all_processes(account_name: &str) -> anyhow::Result<()> {
    let (uid, _) = ids_of(account_name)?;
    let uid = uid.to_string();
    for _ in 0..20 {
        // pkill: 0 = matched and signalled, 1 = nothing matched.
        let status = Command::new("sudo")
            .args(["pkill", "-KILL", "-U", &uid])
            .status()?;
        match status.code() {
            Some(1) => return Ok(()),
            Some(0) => std::thread::sleep(std::time::Duration::from_millis(100)),
            _ => anyhow::bail!("sudo pkill -KILL -U {uid} failed ({status})"),
        }
    }
    anyhow::bail!("processes for {account_name} kept reappearing after 20 kill rounds")
}

/// Hands every file the box account owns under `dir` back to
/// `to_uid:to_gid`. Without this, box-created files (node_modules,
/// target/, caches in granted write paths) outlive the account owned by a
/// bare uid — which a later box can be assigned, inheriting them.
///
/// Only safe once no box process is left (kill_all_processes): `chown -h`
/// never follows a final symlink, but a live box process could swap an
/// intermediate directory for one mid-walk. Nothing else can write here
/// with the box's rights, and the host user is trusted.
pub fn reclaim_files(
    account_name: &str,
    dir: &std::path::Path,
    to_uid: u32,
    to_gid: u32,
) -> anyhow::Result<()> {
    let (uid, _) = ids_of(account_name)?;
    let dir_str = dir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path"))?;
    let owner = format!("{to_uid}:{to_gid}");
    let uid = uid.to_string();
    run_sudo(&[
        "find", "-H", dir_str, "-user", &uid, "-exec", "chown", "-h", &owner, "{}", "+",
    ])
}

/// Detects accounts registered but missing from the directory service
/// (interrupted build). Does not detect the reverse case (account exists,
/// unregistered) — needs a full /Users scan, not yet implemented.
pub fn find_orphans() -> anyhow::Result<Vec<String>> {
    let registered = read_registry()?;
    let mut orphans = Vec::new();
    for name in &registered {
        if !account_exists(name)? {
            orphans.push(name.clone());
        }
    }
    Ok(orphans)
}

pub fn account_exists(account_name: &str) -> anyhow::Result<bool> {
    let status = Command::new("dscl")
        .args([".", "-read", &format!("/Users/{account_name}")])
        .output()?;
    Ok(status.status.success())
}

fn find_available_uid() -> anyhow::Result<u32> {
    let output = Command::new("dscl")
        .args([".", "-list", "/Users", "UniqueID"])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let used: std::collections::HashSet<u32> = text
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|id| id.parse::<u32>().ok())
        .collect();
    UID_RANGE
        .into_iter()
        .find(|uid| !used.contains(uid))
        .ok_or_else(|| anyhow::anyhow!("no free UID in {UID_RANGE:?}"))
}

fn find_available_gid() -> anyhow::Result<u32> {
    let output = Command::new("dscl")
        .args([".", "-list", "/Groups", "PrimaryGroupID"])
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let used: std::collections::HashSet<u32> = text
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .filter_map(|id| id.parse::<u32>().ok())
        .collect();
    GID_RANGE
        .into_iter()
        .find(|gid| !used.contains(gid))
        .ok_or_else(|| anyhow::anyhow!("no free GID in {GID_RANGE:?}"))
}

fn create_group(group_name: &str, gid: u32) -> anyhow::Result<()> {
    let path = format!("/Groups/{group_name}");
    run_sudo(&["dscl", ".", "-create", &path])?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &path,
        "PrimaryGroupID",
        &gid.to_string(),
    ])?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &path,
        "RealName",
        &format!("Runbox group: {group_name}"),
    ])?;
    Ok(())
}

fn create_user(
    account_name: &str,
    group_name: &str,
    uid: u32,
    gid: u32,
    home: &std::path::Path,
    box_name: &str,
) -> anyhow::Result<()> {
    let path = format!("/Users/{account_name}");
    let home_str = home
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 home path"))?;

    run_sudo(&["dscl", ".", "-create", &path])?;
    run_sudo(&["dscl", ".", "-create", &path, "UserShell", "/usr/bin/false"])?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &path,
        "RealName",
        &format!("Runbox: {box_name}"),
    ])?;
    run_sudo(&["dscl", ".", "-create", &path, "UniqueID", &uid.to_string()])?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &path,
        "PrimaryGroupID",
        &gid.to_string(),
    ])?;
    run_sudo(&["dscl", ".", "-create", &path, "NFSHomeDirectory", home_str])?;
    run_sudo(&["dscl", ".", "-create", &path, "IsHidden", "1"])?;
    run_sudo(&[
        "dscl",
        ".",
        "-create",
        &path,
        "AuthenticationAuthority",
        ";DisabledUser;",
    ])?;
    run_sudo(&[
        "dscl",
        ".",
        "-append",
        &format!("/Groups/{group_name}"),
        "GroupMembership",
        account_name,
    ])?;
    Ok(())
}

fn create_home_dir(home: &std::path::Path, uid: u32, gid: u32) -> anyhow::Result<()> {
    let home_str = home
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 home path"))?;
    run_sudo(&["mkdir", "-p", home_str])?;
    run_sudo(&["chown", &format!("{uid}:{gid}"), home_str])?;
    run_sudo(&["chmod", "700", home_str])?;
    Ok(())
}

/// Idempotent prompt injection ported from the pre-rebuild implementation
/// — strip-then-prepend, so it survives repeated sourcing rather than
/// accumulating duplicate prefixes. The box's own rc file; edit it
/// freely, it's not regenerated after provisioning.
///
/// [box].shell was previously ignored entirely here — this always wrote
/// .zshrc regardless of what shell was actually configured, so setting
/// shell = "/bin/bash" got a working shell with zero customization
/// (bash reads .bashrc, never touches .zshrc). Dispatches on the shell's
/// basename now. Unrecognized shells get no rc file at all, on purpose —
/// writing syntax for a shell we haven't actually verified is worse than
/// silently doing nothing; a plain, uncustomized shell is at least
/// correct.
fn write_default_rc(
    home: &std::path::Path,
    uid: u32,
    gid: u32,
    box_name: &str,
    shell: &str,
) -> anyhow::Result<()> {
    let shell_name = std::path::Path::new(shell)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    let (rc_filename, content) = match shell_name {
        "zsh" => (
            ".zshrc",
            format!(
                r#"# Written by runbox at provision time. Yours to customize —
# not regenerated after this.
export RUNBOX_BOX_NAME="{box_name}"
__RUNBOX_PREFIX='[runbox:{box_name}] '

__runbox_prompt() {{
    PS1="${{PS1#"$__RUNBOX_PREFIX"}}"
    PS1="${{__RUNBOX_PREFIX}}${{PS1}}"
}}
if (( ! ${{precmd_functions[(Ie)__runbox_prompt]:-0}} )); then
    precmd_functions+=(__runbox_prompt)
fi
"#
            ),
        ),
        "bash" => (
            // Interactive non-login shell (which is what `runbox shell`
            // execs) reads .bashrc, not .bash_profile/.profile.
            // macOS ships bash 3.2 (GPLv3, never upgraded) — this stays
            // 3.2-compatible on purpose: PROMPT_COMMAND as a plain
            // string, `case` instead of anything newer.
            ".bashrc",
            format!(
                r#"# Written by runbox at provision time. Yours to customize —
# not regenerated after this.
export RUNBOX_BOX_NAME="{box_name}"
__RUNBOX_PREFIX='[runbox:{box_name}] '

__runbox_prompt() {{
    case "$PS1" in
        "$__RUNBOX_PREFIX"*) ;;
        *) PS1="${{__RUNBOX_PREFIX}}${{PS1}}" ;;
    esac
}}

case "$PROMPT_COMMAND" in
    *__runbox_prompt*) ;;
    "") PROMPT_COMMAND="__runbox_prompt" ;;
    *) PROMPT_COMMAND="__runbox_prompt; $PROMPT_COMMAND" ;;
esac
"#
            ),
        ),
        other => {
            println!(
                "note: no rc/prompt customization for shell {other:?} yet (only zsh, bash) — \
                 shell will work, just without the [runbox:{box_name}] prompt prefix"
            );
            return Ok(());
        }
    };

    let path = home.join(rc_filename);
    let (uid, gid) = (uid.to_string(), gid.to_string());
    crate::privileged::write_file(
        &path,
        &content,
        &crate::privileged::Owner {
            user: &uid,
            group: &gid,
            mode: "0644",
        },
    )?;
    Ok(())
}

fn register_managed_account(account_name: &str) -> anyhow::Result<()> {
    run_sudo(&["mkdir", "-p", "/private/var/db/runbox"])?;
    run_sudo(&["touch", REGISTRY_PATH])?;
    run_sudo(&["chmod", "600", REGISTRY_PATH])?;
    run_sudo(&[
        "sh",
        "-c",
        &format!("echo {account_name} >> {REGISTRY_PATH}"),
    ])?;
    Ok(())
}

fn unregister_managed_account(account_name: &str) -> anyhow::Result<()> {
    if !std::path::Path::new(REGISTRY_PATH).exists() {
        return Ok(());
    }
    // Not `&&` — grep -v exits 1 when it finds zero non-matching lines,
    // which is the normal/expected case when the registry has exactly
    // one account and it's the one being removed. `&&` would then skip
    // `mv` entirely and report the whole thing as failed even though
    // nothing went wrong. `;` runs mv regardless of grep's match count —
    // the redirect still produces a valid (possibly empty) tmp file.
    let cmd = format!(
        "grep -v '^{account_name}$' {REGISTRY_PATH} > {REGISTRY_PATH}.tmp; mv {REGISTRY_PATH}.tmp {REGISTRY_PATH}"
    );
    run_sudo(&["sh", "-c", &cmd])?;
    Ok(())
}

/// Root-owned 0600 by design. Tries unprivileged read first; on
/// permission denial, retries narrowly via `sudo cat` rather than
/// requiring the whole `runbox doctor` invocation to run as root.
fn read_registry() -> anyhow::Result<Vec<String>> {
    if !std::path::Path::new(REGISTRY_PATH).exists() {
        return Ok(Vec::new());
    }
    let contents = match std::fs::read_to_string(REGISTRY_PATH) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let output = Command::new("sudo").args(["cat", REGISTRY_PATH]).output()?;
            if !output.status.success() {
                anyhow::bail!(
                    "permission denied reading {REGISTRY_PATH}, and sudo cat also failed"
                );
            }
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        Err(e) => anyhow::bail!("reading {REGISTRY_PATH}: {e}"),
    };
    Ok(contents
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::parse_dscl_value;

    #[test]
    fn dscl_values() {
        assert_eq!(
            parse_dscl_value("Comment: /Users/me/proj\n", "Comment").as_deref(),
            Some("/Users/me/proj")
        );
        assert_eq!(
            parse_dscl_value("Comment:\n /Users/me/My Proj\n", "Comment").as_deref(),
            Some("/Users/me/My Proj")
        );
        assert_eq!(parse_dscl_value("No such key: Comment\n", "Comment"), None);
    }
}

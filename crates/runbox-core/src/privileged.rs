//! The only way runbox-core escalates: one `sudo` call per system
//! command, never a shell.
//!
//! Every root-owned file Runbox writes (Seatbelt profiles, PF rule files,
//! a box's rc file) goes through `write_file`: content is written to a
//! private temp file as the invoking user, then moved into place with
//! `sudo install`. Content never passes through `sh -c` — previously it
//! was spliced into a quoted heredoc, so any config-derived line equal to
//! the heredoc terminator (a `[permissions]` path, a box name) ended the
//! heredoc early and everything after it ran as a root shell command.
//! box.toml is committed with the project, so that was reachable from a
//! cloned repo via a plain `runbox build`.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `sudo <args...>`, no shell involved. Each arg is passed to execve as-is.
pub fn run_sudo(args: &[&str]) -> anyhow::Result<()> {
    let status = Command::new("sudo").args(args).status()?;
    if !status.success() {
        anyhow::bail!("command failed: sudo {}", args.join(" "));
    }
    Ok(())
}

/// Ownership and mode for a file installed by `write_file`.
pub struct Owner<'a> {
    pub user: &'a str,
    pub group: &'a str,
    pub mode: &'a str,
}

/// root:wheel 0644 — Seatbelt profiles and PF rules. World-readable on
/// purpose: runbox-helper reads the profile, and nothing in either file
/// is secret (it's all derived from the committed box.toml).
pub const ROOT_0644: Owner<'static> = Owner {
    user: "root",
    group: "wheel",
    mode: "0644",
};

/// Writes `content` to `dest` as root, with the given owner and mode.
/// Atomic from the reader's point of view: `install` writes a new file
/// rather than truncating in place.
pub fn write_file(dest: &Path, content: &str, owner: &Owner) -> anyhow::Result<()> {
    let dest_str = dest
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 path: {}", dest.display()))?;
    let tmp = StagingFile::create(content)?;
    let tmp_str = tmp
        .path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 temp path"))?;
    run_sudo(&[
        "install",
        "-o",
        owner.user,
        "-g",
        owner.group,
        "-m",
        owner.mode,
        tmp_str,
        dest_str,
    ])
}

/// A 0600 temp file owned by the invoking user, removed on drop.
struct StagingFile {
    path: PathBuf,
}

impl StagingFile {
    fn create(content: &str) -> anyhow::Result<Self> {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        // create_new + a per-attempt name: never follows or reuses a
        // pre-existing file at that path.
        for attempt in 0..100u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let path = dir.join(format!("runbox-{pid}-{nanos:x}-{attempt}.tmp"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(mut f) => {
                    let staged = Self { path };
                    f.write_all(content.as_bytes())?;
                    f.sync_all()?;
                    return Ok(staged);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        anyhow::bail!("could not create a staging file in {}", dir.display())
    }
}

impl Drop for StagingFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_file_holds_content_verbatim_and_is_removed_on_drop() {
        let hostile = "line one\nSBEOF\n$(touch /tmp/pwned)\n'\"\n";
        let path;
        {
            let f = StagingFile::create(hostile).unwrap();
            path = f.path.clone();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), hostile);
            let mode = std::fs::metadata(&path).unwrap().permissions();
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
        assert!(!path.exists());
    }
}

//! `[setup]` execution: provision files into the box's home, then run
//! commands or a script — all as the box account, never as root.
//!
//! Everything goes through runbox-helper, exactly like `runbox exec`
//! (same Seatbelt profile, PF anchor, [env]). Provisioning streams a tar
//! of the source from the host side into a `tar -x` running INSIDE the
//! box, which writes into its own home. Root never writes into the
//! box-owned home, so a symlink the box planted there (say, `~/.npmrc ->
//! /etc/sudoers`) can't redirect a privileged write.
//!
//! Sources are the other direction's risk: provisioning reads host files
//! and hands their contents to the box. box.toml is committed with the
//! project, so a cloned repo must not be able to name `../../.ssh/id_rsa`
//! as a source. Sources are confined to their base directory, may not
//! contain `..` or be absolute, and may not contain symlinks anywhere
//! (including in the project-side path down to `.runbox/setup`) — copy,
//! never link back at host files.

use crate::config::{BoxToml, SetupSection};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// One `[setup]` to apply, with where its relative paths resolve from.
pub struct Source<'a> {
    /// "global" or "project" — for messages only.
    pub label: &'a str,
    pub setup: &'a SetupSection,
    /// Directory every path in the base must stay inside.
    pub root: PathBuf,
    /// Path from `root` to the directory `src`/`script` are relative to.
    /// Checked component by component for symlinks, same as the source
    /// itself: `.runbox` being a symlink to `~/.ssh` would otherwise
    /// smuggle host files in through a perfectly innocent `src`.
    pub base: PathBuf,
}

/// Runs each source in order (callers pass global defaults first). Stops
/// at the first failing step.
pub fn run(
    config: &BoxToml,
    account_name: &str,
    project_dir: &Path,
    sources: &[Source],
) -> anyhow::Result<()> {
    for source in sources {
        let label = source.label;
        let setup = source.setup;

        for entry in &setup.provision {
            let src = resolve_source(source, &entry.src)?;
            let dest = relative_str("dest", &entry.dest)?;
            println!(
                "setup[{label}]: provision {} -> ~/{dest}",
                entry.src.display()
            );
            provision(config, account_name, project_dir, &src, dest)
                .map_err(|e| anyhow::anyhow!("setup[{label}]: provisioning {dest}: {e}"))?;
        }

        if let Some(script) = &setup.script {
            let path = resolve_source(source, script)?;
            if !path.is_file() {
                anyhow::bail!("setup[{label}]: script {} is not a file", path.display());
            }
            println!("setup[{label}]: script {}", script.display());
            let status = run_script(config, account_name, project_dir, &path)?;
            if !status.success() {
                anyhow::bail!(
                    "setup[{label}]: script {} failed ({status})",
                    script.display()
                );
            }
        } else {
            for cmd in &setup.commands {
                println!("setup[{label}]: $ {cmd}");
                let argv =
                    crate::config::CommandSpec::Shell(cmd.clone()).resolve(&config.box_.shell);
                let status = crate::helper::command(config, account_name, &argv)?
                    .current_dir(project_dir)
                    .status()
                    .map_err(crate::helper::spawn_error)?;
                if !status.success() {
                    anyhow::bail!("setup[{label}]: `{cmd}` failed ({status})");
                }
            }
        }
    }
    Ok(())
}

/// A relative path made only of normal components — no `/`-rooted path,
/// no `..`, no `.`-only path. Returned as &str for passing on as an arg.
fn relative_str<'a>(kind: &str, p: &'a Path) -> anyhow::Result<&'a str> {
    let s = p
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{kind} {} is not UTF-8", p.display()))?;
    let normal = p.components().all(|c| matches!(c, Component::Normal(_)));
    if s.is_empty() || !normal || p.components().next().is_none() {
        anyhow::bail!("{kind} {s:?} must be a relative path without `..`");
    }
    Ok(s)
}

/// Resolves `rel` against the source's base, refusing anything that
/// escapes it or passes through / contains a symlink.
fn resolve_source(source: &Source, rel: &Path) -> anyhow::Result<PathBuf> {
    relative_str("setup source", rel)?;
    let mut path = source.root.clone();
    for comp in source.base.components().chain(rel.components()) {
        let Component::Normal(c) = comp else {
            anyhow::bail!("setup base {} must be relative", source.base.display());
        };
        path.push(c);
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            anyhow::bail!(
                "{} is a symlink — setup sources are copied, never linked, and may not \
                 point outside {}",
                path.display(),
                source.root.display()
            );
        }
    }
    reject_symlinks_below(&path)?;
    Ok(path)
}

fn reject_symlinks_below(path: &Path) -> anyhow::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "{} is a symlink — setup sources may not contain symlinks",
            path.display()
        );
    }
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            reject_symlinks_below(&entry?.path())?;
        }
    }
    Ok(())
}

/// Box-side half of provisioning, run by /bin/sh as the box account.
/// `$1` = dest relative to $HOME, `$2` = the archive's top-level name.
/// Unpacks into a fresh temp dir first, then replaces dest in one move, so
/// a failed or partial stream never leaves a half-written dest behind.
const UNPACK: &str = r#"set -eu
dest="$HOME/$1"
work="$(mktemp -d)"
tar -xf - -C "$work"
mkdir -p "$(dirname "$dest")"
rm -rf "$dest"
mv "$work/$2" "$dest"
rmdir "$work"
"#;

fn unpack_argv(dest: &str, name: &str) -> Vec<String> {
    ["/bin/sh", "-c", UNPACK, "runbox-provision", dest, name]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn provision(
    config: &BoxToml,
    account_name: &str,
    project_dir: &Path,
    src: &Path,
    dest: &str,
) -> anyhow::Result<()> {
    let parent = src
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent", src.display()))?;
    let name = src
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("{} has no UTF-8 file name", src.display()))?;

    // Host side reads as the invoking user. No ACLs/xattrs/AppleDouble
    // files: the project's own ACL entries (including the box's) have no
    // business being replayed onto the copy.
    let mut tar = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .args([
            "--no-acls",
            "--no-xattrs",
            "--no-mac-metadata",
            "-cf",
            "-",
            "-C",
        ])
        .arg(parent)
        .arg(name)
        .stdout(Stdio::piped())
        .spawn()?;
    let tar_out = tar
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("tar stdout not captured"))?;

    let unpack = crate::helper::command(config, account_name, &unpack_argv(dest, name))?
        .current_dir(project_dir)
        .stdin(Stdio::from(tar_out))
        .status()
        .map_err(crate::helper::spawn_error);
    let tar_status = tar.wait()?;
    let unpack = unpack?;
    if !tar_status.success() {
        anyhow::bail!("reading {} failed ({tar_status})", src.display());
    }
    if !unpack.success() {
        anyhow::bail!("unpacking in the box failed ({unpack})");
    }
    Ok(())
}

/// Scripts run with [box].shell, from the project root. The content is
/// fed on stdin (`$SHELL -s`) rather than by path: a global script lives
/// under the host's ~/.config, which the box can't read — and one rule
/// for both is simpler than two. A script's own #! line is therefore not
/// used; that's documented.
fn run_script(
    config: &BoxToml,
    account_name: &str,
    project_dir: &Path,
    script: &Path,
) -> anyhow::Result<std::process::ExitStatus> {
    let content = std::fs::read(script)?;
    let argv = vec![config.box_.shell.clone(), "-s".to_string()];
    let mut child = crate::helper::command(config, account_name, &argv)?
        .current_dir(project_dir)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(crate::helper::spawn_error)?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("script stdin not captured"))?;
        // A script that exits early closes the pipe; that's its exit
        // status's business, not a write error worth reporting.
        if let Err(e) = stdin.write_all(&content) {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                return Err(e.into());
            }
        }
    }
    Ok(child.wait()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("runbox-setup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(".runbox/setup")).unwrap();
        d
    }

    fn source<'a>(root: &Path, setup: &'a SetupSection) -> Source<'a> {
        Source {
            label: "project",
            setup,
            root: root.to_path_buf(),
            base: PathBuf::from(".runbox/setup"),
        }
    }

    fn empty() -> SetupSection {
        SetupSection {
            provision: vec![],
            commands: vec![],
            script: None,
        }
    }

    #[test]
    fn relative_paths_only() {
        for ok in ["a", "a/b", ".npmrc", "dir/.config"] {
            assert!(relative_str("x", Path::new(ok)).is_ok(), "{ok}");
        }
        for bad in ["", "/etc/hosts", "../x", "a/../../b", ".", "./a"] {
            assert!(relative_str("x", Path::new(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn resolves_plain_files_and_dirs() {
        let root = tmp("plain");
        std::fs::write(root.join(".runbox/setup/npmrc.template"), "x").unwrap();
        std::fs::create_dir_all(root.join(".runbox/setup/conf/sub")).unwrap();
        std::fs::write(root.join(".runbox/setup/conf/sub/f"), "y").unwrap();
        let s = empty();
        let src = source(&root, &s);
        assert_eq!(
            resolve_source(&src, Path::new("npmrc.template")).unwrap(),
            root.join(".runbox/setup/npmrc.template")
        );
        assert!(resolve_source(&src, Path::new("conf")).is_ok());
        assert!(resolve_source(&src, Path::new("missing")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_escapes_and_symlinks() {
        let root = tmp("links");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("id_rsa"), "secret").unwrap();
        let base = root.join(".runbox/setup");
        std::os::unix::fs::symlink(outside.join("id_rsa"), base.join("key")).unwrap();
        std::fs::create_dir_all(base.join("dir")).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("dir/inner")).unwrap();

        let s = empty();
        let src = source(&root, &s);
        assert!(resolve_source(&src, Path::new("../../outside/id_rsa")).is_err());
        assert!(
            resolve_source(&src, Path::new("key")).is_err(),
            "symlinked file"
        );
        assert!(
            resolve_source(&src, Path::new("dir")).is_err(),
            "symlink inside a dir"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn refuses_a_symlinked_base() {
        let root = tmp("base");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("id_rsa"), "secret").unwrap();
        std::fs::remove_dir_all(root.join(".runbox")).unwrap();
        std::fs::create_dir_all(root.join(".runbox")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".runbox/setup")).unwrap();
        let s = empty();
        assert!(resolve_source(&source(&root, &s), Path::new("id_rsa")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unpack_passes_paths_as_positional_args() {
        let argv = unpack_argv("a b/'c\"", "x;rm -rf ~");
        assert_eq!(argv[0], "/bin/sh");
        assert_eq!(argv[2], UNPACK);
        assert_eq!(&argv[4..], ["a b/'c\"", "x;rm -rf ~"]);
        assert!(!UNPACK.contains("a b"));
    }
}

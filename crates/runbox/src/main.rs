use clap::{Parser, Subcommand};
use runbox_core::config::{BoxToml, CommandSpec};
use runbox_core::seatbelt::ProfileInputs;
use std::env;
use std::os::unix::process::CommandExt;

/// Runbox — macOS-only dev-box isolation.
#[derive(Parser)]
#[command(name = "runbox", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create an initial box.toml in the current directory.
    Init {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        headless: bool,
        /// Required with --headless — [run].cmd, shell-form (one string).
        #[arg(long)]
        run_cmd: Option<String>,
    },
    /// View or edit the current project's box.toml.
    Spec {
        #[command(subcommand)]
        action: SpecAction,
    },
    /// View or edit Runbox's own config (~/.config/runbox/config.toml).
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Provision the box account, compile the Seatbelt profile, load the PF anchor.
    Build,
    /// Run a command in the box. No args falls back to [run].cmd. A single
    /// quoted argument is shell-form (runs via $SHELL -c inside the box);
    /// multiple arguments are exec-form (no shell). See config::resolve_argv.
    Exec {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Enter an interactive shell in the box.
    Shell,
    /// Run [setup] against the box account.
    Setup,
    /// Revoke ACL, delete the box account, unload the PF anchor.
    Destroy,
    /// Start a headless box as a launchd-supervised background service (experimental).
    Start,
    /// Stop a running headless box.
    Stop,
    /// Show whether a headless box's service is currently running.
    Status,
    /// Show a headless box's stdout log.
    Logs {
        #[arg(long, default_value_t = 50)]
        lines: usize,
        #[arg(long)]
        follow: bool,
    },
    /// Internal — invoked by the launchd plist, not meant to be run
    /// directly. Runs [run].cmd with no foreground/interactive semantics.
    /// Distinct from Exec, which is deliberately blocked on headless
    /// boxes: this is launchd starting the box's own declared service,
    /// not a human attaching to one.
    #[command(hide = true)]
    RunHeadless,
    /// List processes running under this box's account.
    Ps,
    /// Check whether box.lock still matches the current box.toml and
    /// .runbox/setup/ contents — drift detection, not enforcement.
    Verify,
    /// Clean up orphaned box accounts from interrupted builds.
    Doctor,
}

#[derive(Subcommand)]
enum SpecAction {
    /// Print the raw box.toml content.
    Show,
    /// Open box.toml in $EDITOR.
    Edit,
    /// Print the path to box.toml.
    Path,
    /// Parse and validate box.toml without provisioning anything.
    Validate,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Print the raw config content, or note that none exists (defaults apply).
    Show,
    /// Open the config in $EDITOR — creates an empty file first if missing.
    Edit,
    /// Print the path to the config file.
    Path,
}

fn load_config() -> anyhow::Result<BoxToml> {
    let cwd = env::current_dir()?;
    let config = runbox_core::config::load(&cwd)?;
    for warning in config.env.warnings() {
        eprintln!("warning: {warning}");
    }
    Ok(config)
}

fn open_in_editor(path: &std::path::Path) -> anyhow::Result<()> {
    let editor = env::var("EDITOR").unwrap_or_else(|_| "vi".to_string());
    let status = std::process::Command::new(&editor).arg(path).status()?;
    if !status.success() {
        anyhow::bail!("{editor} exited with a non-zero status");
    }
    Ok(())
}

fn require_built(
    box_name: &str,
    account_name: &str,
    project_dir: &std::path::Path,
) -> anyhow::Result<()> {
    if !runbox_core::identity::account_exists(account_name)? {
        anyhow::bail!("box {box_name} is not built — run `runbox build` first");
    }
    // box.lock's own security-relevant checks (drift verification via
    // `runbox verify`) aren't real yet — that's blocked on lock content
    // canonicalization being settled. This is presence-only: the account
    // existing isn't enough, the lock generated alongside it must exist
    // too, since exec/shell are meant to depend on the box actually
    // having completed a real `build`, not just having an account.
    if runbox_core::lock::BoxLock::load(project_dir)?.is_none() {
        anyhow::bail!("box.lock missing for {box_name} — run `runbox build` first");
    }
    // The account is derived from the box name alone; a same-named box
    // built for another project must not be entered from this one — it
    // has ACL grants on THAT project, and none on this.
    if let runbox_core::identity::Ownership::Other(owner) =
        runbox_core::identity::ownership(account_name, project_dir)?
    {
        anyhow::bail!(
            "box {box_name} ({account_name}) was built for {}, not this project — \
             rename this box in box.toml, or destroy the other one first",
            owner.display()
        );
    }
    Ok(())
}

/// Who to hand box-created files back to on destroy: the invoking user,
/// or SUDO_UID/SUDO_GID if runbox itself was run under sudo.
fn host_ids() -> Option<(u32, u32)> {
    let uid = unsafe { libc::getuid() };
    if uid != 0 {
        return Some((uid, unsafe { libc::getgid() }));
    }
    let su = env::var("SUDO_UID").ok()?.parse().ok()?;
    let sg = env::var("SUDO_GID").ok()?.parse().ok()?;
    (su != 0).then_some((su, sg))
}

/// Resolves the CLI's own trailing args or falls back to [run].cmd,
/// applying the same shell-form/exec-form convention either way — see
/// config::resolve_argv and config::CommandSpec.
fn resolve_final_command(
    explicit: &[String],
    run: &Option<runbox_core::config::RunSection>,
    shell: &str,
) -> anyhow::Result<Vec<String>> {
    if !explicit.is_empty() {
        return Ok(runbox_core::config::resolve_argv(explicit, shell));
    }
    match run {
        Some(r) => Ok(r.cmd.resolve(shell)),
        None => anyhow::bail!("no command given and no [run].cmd configured in box.toml"),
    }
}

/// Invokes runbox-helper directly — no `sudo` prefix. The setuid bit on
/// the installed binary is what grants elevated privilege for the
/// duration of the call. Requires `make install-helper` to have actually
/// installed it with that bit set — see identity::HELPER_INSTALL_PATH.
///
/// stdio is inherited (`Command::status`, not `.output()`), not piped —
/// required for readline, job control, and interactive shell behavior.
///
/// Returns the child's exit status rather than exiting on failure — the
/// caller (run_with_hooks) still has on_exit hooks to run.
fn run_in_box(
    config: &BoxToml,
    account_name: &str,
    command: &[String],
    dir: Option<&str>,
) -> anyhow::Result<std::process::ExitStatus> {
    let mut cmd = runbox_core::helper::command(config, account_name, command)?;
    if let Some(d) = dir {
        cmd.current_dir(d);
    }

    // The child ONLY sets its own new process group here — it must NOT
    // call tcsetpgrp itself. Doing so was the bug in the previous fix:
    // once the child leaves the foreground group via setpgid, it is by
    // definition a background process relative to the terminal, and
    // tcsetpgrp() from a background process sends SIGTTOU to the CALLER
    // — default action STOP. The child would freeze silently before ever
    // reaching exec, which is exactly the observed hang (no output, no
    // error, just Ctrl-C required). The terminal handoff has to be done
    // by the PARENT (below), which — at the moment it calls tcsetpgrp —
    // is still the actual foreground group and so isn't stopped by it.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(runbox_core::helper::spawn_error)?;
    let child_pid = child.id() as libc::pid_t;
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) != 0 };

    if is_tty {
        unsafe {
            // Ignore SIGTTOU on this (parent) process for the rest of its
            // lifetime — runbox exits right after this call regardless,
            // so there's nothing to restore. Without this, the reclaim
            // tcsetpgrp call below (after the child group may no longer
            // be the actual foreground group) could stop US instead of
            // just succeeding, which is not what a non-interactive
            // wrapper process wants.
            libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            // Redundant with the child's own pre_exec setpgid — closes
            // the fork/exec race. Whichever runs first wins; the other
            // is a harmless no-op (or a benign EPERM if the child has
            // already exec'd by the time this runs).
            libc::setpgid(child_pid, child_pid);
            // We are still the terminal's foreground group at this exact
            // point — nothing has changed it yet — so this succeeds and
            // hands control to the child's new group without SIGTTOU.
            libc::tcsetpgrp(libc::STDIN_FILENO, child_pid);
        }
    }

    let status = if is_tty {
        wait_with_job_control(child_pid)?
    } else {
        child
            .wait()
            .map_err(|e| anyhow::anyhow!("waiting on runbox-helper: {e}"))?
    };

    if is_tty {
        // Reclaim foreground control before exiting, so the shell that
        // launched `runbox` gets clean control back rather than being
        // left pointed at a now-exited process group.
        unsafe {
            libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp());
        }
    }

    Ok(status)
}

/// Waits for the box's process group leader while relaying job control.
///
/// The box runs in its own process group (so it, not runbox, owns the
/// terminal), which means the invoking shell never sees it: Ctrl-Z
/// stopped the box, `child.wait()` kept blocking (it doesn't report
/// stops), and the terminal hung with nothing in the foreground. Now a
/// stop is mirrored: runbox takes the terminal back and stops ITSELF, so
/// the shell sees a stopped job. On `fg` the shell continues runbox,
/// which hands the terminal back and continues the box. On `bg` runbox
/// isn't the foreground group, so it continues the box without the
/// terminal — reads from it stop the box again, same as any background
/// job.
fn wait_with_job_control(child_pid: libc::pid_t) -> anyhow::Result<std::process::ExitStatus> {
    use std::os::unix::process::ExitStatusExt;
    loop {
        let mut raw: libc::c_int = 0;
        let r = unsafe { libc::waitpid(child_pid, &mut raw, libc::WUNTRACED) };
        if r == -1 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            anyhow::bail!("waiting on runbox-helper: {err}");
        }
        if !libc::WIFSTOPPED(raw) {
            return Ok(std::process::ExitStatus::from_raw(raw));
        }
        unsafe {
            // SIGTTOU is ignored (see run_in_box), so this can't stop us.
            libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp());
            // SIGSTOP, not SIGTSTP: can't be caught or ignored, so this
            // always actually suspends us until the shell's SIGCONT.
            libc::kill(libc::getpid(), libc::SIGSTOP);
            // Resumed. Foreground (`fg`) only if the terminal is ours.
            if libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() {
                libc::tcsetpgrp(libc::STDIN_FILENO, child_pid);
            }
            libc::kill(-child_pid, libc::SIGCONT);
        }
    }
}

/// Shell convention: the exit code if there is one, 128+signal if the
/// child was killed by a signal.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|sig| 128 + sig))
        .unwrap_or(1)
}

/// Wraps the main command with on_enter/on_exit hooks — global config's
/// hooks first (outer), then the box's own (inner) on entry; reversed on
/// exit. Each hook is a separate runbox-helper invocation, not sourced
/// into the same shell session — see config::HooksSection docs. on_exit
/// hooks run best-effort even if the main command failed; their own
/// failure never masks the main command's result.
fn run_with_hooks(
    config: &BoxToml,
    account_name: &str,
    command: &[String],
    dir: Option<&str>,
) -> anyhow::Result<()> {
    let global = runbox_core::global_config::load().unwrap_or_default();
    let shell = config.box_.shell.as_str();

    // Hooks are always shell-form. They were previously handed to
    // runbox-helper as a single raw argv element, so `on_enter = "echo
    // hi"` tried to exec a binary literally named "echo hi".
    let hook_argv = |hook: &String| CommandSpec::Shell(hook.clone()).resolve(shell);

    // A failing on_enter aborts before the main command — same as the
    // old behavior, but now exits with the hook's own status.
    for hook in [&global.hooks.on_enter, &config.hooks.on_enter]
        .into_iter()
        .flatten()
    {
        let status = run_in_box(config, account_name, &hook_argv(hook), dir)?;
        if !status.success() {
            eprintln!("runbox: on_enter hook failed ({status}) — not running the command");
            std::process::exit(exit_code(status));
        }
    }

    let result = run_in_box(config, account_name, command, dir);

    // Best-effort, and now actually reached when the main command fails:
    // run_in_box used to call process::exit on any non-zero status,
    // which skipped these entirely.
    for hook in [&config.hooks.on_exit, &global.hooks.on_exit]
        .into_iter()
        .flatten()
    {
        match run_in_box(config, account_name, &hook_argv(hook), dir) {
            Ok(status) if !status.success() => {
                eprintln!("runbox: on_exit hook failed ({status})")
            }
            Err(e) => eprintln!("runbox: on_exit hook failed: {e}"),
            Ok(_) => {}
        }
    }

    let status = result?;
    if !status.success() {
        std::process::exit(exit_code(status));
    }
    Ok(())
}

/// A granted path deleted since build has no ACL left to revoke — skip
/// it with a note rather than failing the whole teardown halfway.
fn revoke_if_present(
    path: &str,
    account_name: &str,
    mode: runbox_core::acl::GrantMode,
) -> anyhow::Result<()> {
    let p = std::path::Path::new(path);
    if !p.exists() {
        eprintln!("note: {path} no longer exists — nothing to revoke");
        return Ok(());
    }
    runbox_core::acl::revoke(p, account_name, mode)
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            name,
            headless,
            run_cmd,
        } => {
            let cwd = env::current_dir()?;
            let toml_path = cwd.join("box.toml");
            if toml_path.exists() {
                anyhow::bail!(
                    "box.toml already exists at {} — not overwriting",
                    toml_path.display()
                );
            }
            if headless && run_cmd.is_none() {
                anyhow::bail!("--headless requires --run-cmd — a headless box needs [run].cmd or it can't be started");
            }
            if headless {
                eprintln!(
                    "note: headless boxes are experimental in this version — not yet verified on real hardware"
                );
            }

            let box_name = name.unwrap_or_else(|| {
                cwd.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "box".to_string())
            });
            runbox_core::config::validate_box_name(&box_name)
                .map_err(|e| anyhow::anyhow!("{e} — pass a valid one with --name"))?;

            let mut content = format!(
                "schema_version = {}\n\n[box]\nname = {}\nlifecycle = \"persistent\"\ninteractive = {}\nshell = \"/bin/zsh\"\n\n[network]\nmode = \"deny\"\nallowlist = []\n",
                runbox_core::config::CURRENT_BOX_SPEC_VERSION,
                runbox_core::config::toml_string(&box_name),
                !headless
            );
            if let Some(cmd) = run_cmd {
                content.push_str(&format!(
                    "\n[run]\ncmd = {}\n",
                    runbox_core::config::toml_string(&cmd)
                ));
            }
            // Never write a file `runbox` itself would then refuse.
            runbox_core::config::parse(&content)?;

            std::fs::write(&toml_path, content)?;
            println!("wrote {}", toml_path.display());
            Ok(())
        }

        Commands::Spec { action } => {
            let cwd = env::current_dir()?;
            let toml_path = cwd.join("box.toml");
            match action {
                SpecAction::Show => {
                    let content = std::fs::read_to_string(&toml_path)
                        .map_err(|e| anyhow::anyhow!("reading {}: {e}", toml_path.display()))?;
                    print!("{content}");
                    Ok(())
                }
                SpecAction::Edit => {
                    if !toml_path.exists() {
                        anyhow::bail!("no box.toml here — run `runbox init` first");
                    }
                    open_in_editor(&toml_path)
                }
                SpecAction::Path => {
                    println!("{}", toml_path.display());
                    Ok(())
                }
                SpecAction::Validate => match load_config() {
                    Ok(config) => {
                        println!(
                            "OK — {} ({})",
                            config.box_.name,
                            if config.box_.interactive {
                                "interactive"
                            } else {
                                "headless"
                            }
                        );
                        Ok(())
                    }
                    Err(e) => {
                        println!("INVALID: {e}");
                        std::process::exit(1);
                    }
                },
            }
        }

        Commands::Config { action } => {
            let path = runbox_core::global_config::config_path()?;
            match action {
                ConfigAction::Show => {
                    if path.exists() {
                        print!("{}", std::fs::read_to_string(&path)?);
                    } else {
                        println!("no config file at {} — using defaults", path.display());
                    }
                    Ok(())
                }
                ConfigAction::Edit => {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if !path.exists() {
                        std::fs::write(&path, "")?;
                    }
                    open_in_editor(&path)
                }
                ConfigAction::Path => {
                    println!("{}", path.display());
                    Ok(())
                }
            }
        }

        Commands::Build => {
            let config = load_config()?;
            let box_name = &config.box_.name;

            let account = runbox_core::identity::provision(
                box_name,
                &config.box_.shell,
                &env::current_dir()?,
            )?;
            println!(
                "provisioned {} (uid {}, gid {}, home {})",
                account.account_name,
                account.uid,
                account.gid,
                account.home.display()
            );

            let project_dir = env::current_dir()?;
            let inputs = ProfileInputs {
                project_dir: project_dir
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 project path"))?,
                home_dir: account
                    .home
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 home path"))?,
                extra_read: &config.permissions.read,
                extra_write: &config.permissions.write,
                network_allowed: config.network.mode == "allow"
                    || !config.network.allowlist.is_empty(),
                mode: runbox_core::seatbelt::ExecutionMode::parse(&config.execution.mode)
                    .map_err(|e| anyhow::anyhow!(e))?,
            };
            let profile_path = runbox_core::seatbelt::write_profile(box_name, &inputs)?;
            println!(
                "compiled seatbelt profile ({}): {}",
                config.execution.mode,
                profile_path.display()
            );

            runbox_core::pf::load_anchor(box_name, &account.account_name, &config.network)?;
            println!("loaded pf anchor: runbox/{box_name}");

            runbox_core::acl::grant(
                &project_dir,
                &account.account_name,
                runbox_core::acl::GrantMode::ReadWrite,
            )?;
            println!(
                "granted acl: {} -> {}",
                project_dir.display(),
                account.account_name
            );

            for path in &config.permissions.read {
                runbox_core::acl::grant(
                    std::path::Path::new(path),
                    &account.account_name,
                    runbox_core::acl::GrantMode::ReadOnly,
                )?;
                println!(
                    "granted acl (read-only): {path} -> {}",
                    account.account_name
                );
            }
            for path in &config.permissions.write {
                runbox_core::acl::grant(
                    std::path::Path::new(path),
                    &account.account_name,
                    runbox_core::acl::GrantMode::ReadWrite,
                )?;
                println!(
                    "granted acl (read-write): {path} -> {}",
                    account.account_name
                );
            }

            let lock = runbox_core::lock::generate(&config, &account.account_name, &project_dir)?;
            let lock_path = lock.write(&project_dir)?;
            println!("wrote {}", lock_path.display());

            let global_setup = runbox_core::global_config::load()
                .map(|g| g.defaults.setup.is_some())
                .unwrap_or(false);
            if config.setup.is_some() || global_setup {
                println!("next: `runbox setup` to provision the box");
            }
            if !config.box_.interactive {
                println!(
                    "headless box built — use `runbox start` to run it as a service (experimental)"
                );
            }
            println!("build complete for {box_name}");
            Ok(())
        }

        Commands::Exec { command } => {
            let config = load_config()?;
            let box_name = &config.box_.name;
            if !config.box_.interactive {
                anyhow::bail!(
                    "{box_name} is headless — no foreground interaction. Use `runbox start`/`stop`/`status`/`logs`."
                );
            }
            let account_name = runbox_core::identity::account_name_for_box(box_name);
            require_built(box_name, &account_name, &env::current_dir()?)?;

            let final_command = resolve_final_command(&command, &config.run, &config.box_.shell)?;
            let dir = config.run.as_ref().and_then(|r| r.dir.as_deref());
            run_with_hooks(&config, &account_name, &final_command, dir)
        }

        Commands::Shell => {
            let config = load_config()?;
            let box_name = &config.box_.name;
            if !config.box_.interactive {
                anyhow::bail!(
                    "{box_name} is headless — no foreground interaction. Use `runbox start`/`stop`/`status`/`logs`."
                );
            }
            let account_name = runbox_core::identity::account_name_for_box(box_name);
            require_built(box_name, &account_name, &env::current_dir()?)?;

            let shell = config.box_.shell.clone();
            let dir = config.run.as_ref().and_then(|r| r.dir.as_deref());
            run_with_hooks(&config, &account_name, &[shell], dir)
        }

        Commands::Setup => {
            let config = load_config()?;
            let project_dir = env::current_dir()?;
            let account_name = runbox_core::identity::account_name_for_box(&config.box_.name);
            require_built(&config.box_.name, &account_name, &project_dir)?;

            // Global defaults first, then the project's own — see
            // global_config::DefaultsSection.
            let global = runbox_core::global_config::load()?;
            let global_dir = runbox_core::global_config::config_path()?
                .parent()
                .map(std::path::Path::to_path_buf)
                .ok_or_else(|| anyhow::anyhow!("global config path has no parent"))?;
            let mut sources = Vec::new();
            if let Some(setup) = &global.defaults.setup {
                sources.push(runbox_core::setup::Source {
                    label: "global",
                    setup,
                    root: global_dir,
                    base: std::path::PathBuf::from("setup"),
                });
            }
            if let Some(setup) = &config.setup {
                sources.push(runbox_core::setup::Source {
                    label: "project",
                    setup,
                    root: project_dir.clone(),
                    base: std::path::PathBuf::from(".runbox/setup"),
                });
            }
            if sources.is_empty() {
                println!("nothing to do — no [setup] in box.toml and no [defaults.setup] in global config");
                return Ok(());
            }

            runbox_core::setup::run(&config, &account_name, &project_dir, &sources)?;
            println!("setup complete for {}", config.box_.name);
            Ok(())
        }

        Commands::Destroy => {
            let config = load_config()?;
            let project_dir = env::current_dir()?;

            // Tear down what was BUILT, per box.lock — not what box.toml
            // says now. Renaming the box or editing [permissions] after a
            // build previously aimed destroy at the wrong account/anchor
            // or left the old ACL entries on host paths.
            let lock = runbox_core::lock::BoxLock::load(&project_dir)?;
            let (box_name, account_name, interactive) = match &lock {
                Some(l) => (l.box_name.clone(), l.account_name.clone(), l.interactive),
                None => (
                    config.box_.name.clone(),
                    runbox_core::identity::account_name_for_box(&config.box_.name),
                    config.box_.interactive,
                ),
            };
            let granted = match lock.as_ref().and_then(|l| l.granted.clone()) {
                Some(g) => g,
                None => {
                    if lock.is_some() {
                        eprintln!(
                            "note: box.lock predates grant tracking — revoking [permissions] \
                             paths from the current box.toml"
                        );
                    }
                    runbox_core::lock::Grants {
                        read: config.permissions.read.clone(),
                        write: config.permissions.write.clone(),
                    }
                }
            };
            if box_name != config.box_.name {
                eprintln!(
                    "note: destroying {box_name} as recorded in box.lock (box.toml now says {})",
                    config.box_.name
                );
            }
            runbox_core::config::validate_box_name(&box_name)
                .map_err(|e| anyhow::anyhow!("box.lock {e}"))?;

            let account_exists = runbox_core::identity::account_exists(&account_name)?;
            if account_exists {
                if let runbox_core::identity::Ownership::Other(owner) =
                    runbox_core::identity::ownership(&account_name, &project_dir)?
                {
                    // A moved project is the one case to let through: the
                    // recorded directory no longer holds this box at all.
                    if owner.join("box.toml").exists() {
                        anyhow::bail!(
                            "{account_name} belongs to the box built for {} — refusing to \
                             destroy it from here. Run `runbox destroy` in that project.",
                            owner.display()
                        );
                    }
                    eprintln!(
                        "note: {account_name} was built for {}, which no longer has a \
                         box.toml — treating this as a moved project",
                        owner.display()
                    );
                }
            }

            if !interactive {
                let _ = runbox_core::launchd::bootout(&box_name);
                let plist = runbox_core::launchd::plist_path(&box_name)?;
                if plist.exists() {
                    std::fs::remove_file(&plist)?;
                }
                println!("stopped and removed launchd service");
            }

            if account_exists {
                // Before anything else touches the tree: nothing running
                // as the box can race the walks below, and nothing keeps
                // running under a uid about to lose its account.
                runbox_core::identity::kill_all_processes(&account_name)?;
                println!("stopped all processes running as {account_name}");

                // ACL revoke must happen before deprovisioning the account —
                // chmod -a resolves the account name to its UUID.
                runbox_core::acl::revoke(
                    &project_dir,
                    &account_name,
                    runbox_core::acl::GrantMode::ReadWrite,
                )?;
                for path in &granted.read {
                    revoke_if_present(path, &account_name, runbox_core::acl::GrantMode::ReadOnly)?;
                }
                for path in &granted.write {
                    revoke_if_present(path, &account_name, runbox_core::acl::GrantMode::ReadWrite)?;
                }
                println!("revoked acl grants");

                // Box-created files would otherwise outlive the account,
                // owned by a bare uid a future box can be assigned. Read-
                // only grants can't contain any, so only the writable
                // paths are walked.
                match host_ids() {
                    Some((uid, gid)) => {
                        let writable = std::iter::once(project_dir.clone()).chain(
                            granted
                                .write
                                .iter()
                                .map(std::path::PathBuf::from)
                                .filter(|p| p.exists()),
                        );
                        for dir in writable {
                            runbox_core::identity::reclaim_files(&account_name, &dir, uid, gid)?;
                        }
                        println!("returned box-created files to uid {uid}");
                    }
                    None => eprintln!(
                        "warning: running as root without SUDO_UID — leaving files created by \
                         {account_name} as they are"
                    ),
                }
            } else {
                eprintln!(
                    "note: {account_name} no longer exists — skipping process, ACL and file \
                     ownership cleanup"
                );
            }

            runbox_core::pf::unload_anchor(&box_name)?;
            println!("unloaded pf anchor: runbox/{box_name}");

            runbox_core::seatbelt::remove_profile(&box_name)?;
            println!("removed seatbelt profile");

            if account_exists {
                runbox_core::identity::deprovision(&account_name)?;
                println!("deprovisioned {account_name}");
            }

            // [doctor] after_destroy (default on): a cheap orphan check,
            // so an interrupted build elsewhere doesn't go unnoticed.
            let after_destroy = runbox_core::global_config::load()
                .map(|g| g.doctor.after_destroy)
                .unwrap_or(true);
            if after_destroy {
                match runbox_core::identity::find_orphans() {
                    Ok(orphans) if !orphans.is_empty() => {
                        eprintln!(
                            "warning: orphaned accounts from interrupted builds: {} — see `runbox doctor`",
                            orphans.join(", ")
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("warning: orphan check failed: {e}"),
                }
            }

            Ok(())
        }

        Commands::Start => {
            let config = load_config()?;
            if config.box_.interactive {
                anyhow::bail!(
                    "`runbox start` is for headless boxes only ([box] interactive = false)"
                );
            }
            eprintln!(
                "note: headless boxes are experimental in this version — not yet verified on real hardware"
            );
            let box_name = &config.box_.name;
            let account_name = runbox_core::identity::account_name_for_box(box_name);
            require_built(box_name, &account_name, &env::current_dir()?)?;

            let runbox_binary = env::current_exe()?;
            let project_dir = env::current_dir()?;
            let log_dir = project_dir.join(".runbox").join("logs");

            // WorkingDirectory must stay at project_dir, not [run].dir —
            // this is the cwd of the `runbox exec` process launchd spawns,
            // and config::load only looks for box.toml in its own cwd, no
            // parent search. [run].dir is applied one layer down, by
            // run_in_box's current_dir() on the runbox-helper invocation
            // that `runbox exec` makes after loading config correctly.
            let plist = runbox_core::launchd::write_plist(
                box_name,
                runbox_binary
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 runbox path"))?,
                project_dir
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("non-UTF8 project path"))?,
                &log_dir,
            )?;
            println!("wrote {}", plist.display());

            runbox_core::launchd::bootstrap(box_name)?;
            println!(
                "started {box_name} (label {})",
                runbox_core::launchd::label_for(box_name)
            );
            Ok(())
        }

        Commands::Stop => {
            let config = load_config()?;
            runbox_core::launchd::bootout(&config.box_.name)?;
            println!("stopped {}", config.box_.name);
            Ok(())
        }

        Commands::Status => {
            let config = load_config()?;
            let running = runbox_core::launchd::is_running(&config.box_.name)?;
            println!(
                "{}: {}",
                config.box_.name,
                if running { "running" } else { "not running" }
            );
            Ok(())
        }

        Commands::Logs { lines, follow } => {
            let config = load_config()?;
            let log_path = env::current_dir()?
                .join(".runbox")
                .join("logs")
                .join(format!("{}.stdout.log", config.box_.name));

            let mut cmd = std::process::Command::new("tail");
            if follow {
                cmd.arg("-f");
            } else {
                cmd.arg("-n").arg(lines.to_string());
            }
            cmd.arg(&log_path);
            cmd.status()?;
            Ok(())
        }

        Commands::RunHeadless => {
            let config = load_config()?;
            let box_name = &config.box_.name;
            let account_name = runbox_core::identity::account_name_for_box(box_name);
            require_built(box_name, &account_name, &env::current_dir()?)?;

            let Some(run) = &config.run else {
                anyhow::bail!(
                    "{box_name}: no [run].cmd — should have been caught at config parse time"
                );
            };
            let command = run.cmd.resolve(&config.box_.shell);
            let dir = run.dir.as_deref();
            run_with_hooks(&config, &account_name, &command, dir)
        }

        Commands::Ps => {
            let config = load_config()?;
            let box_name = &config.box_.name;
            let account_name = runbox_core::identity::account_name_for_box(box_name);
            require_built(box_name, &account_name, &env::current_dir()?)?;
            let (uid, _) = runbox_core::identity::ids_of(&account_name)?;

            // -U matches the real uid: everything runbox-helper started,
            // at any fork depth, since the drop is irreversible.
            let output = std::process::Command::new("ps")
                .args(["-U", &uid.to_string(), "-o", "pid,ppid,etime,command"])
                .output()?;
            let text = String::from_utf8_lossy(&output.stdout);
            // ps exits 1 with only a header when nothing matches.
            if text.lines().count() <= 1 {
                println!("no processes running in {box_name} ({account_name})");
            } else {
                print!("{text}");
            }
            Ok(())
        }

        Commands::Verify => {
            let config = load_config()?;
            let project_dir = env::current_dir()?;
            let Some(lock) = runbox_core::lock::BoxLock::load(&project_dir)? else {
                anyhow::bail!("no box.lock — run `runbox build` first");
            };
            let drift = runbox_core::lock::drift(&lock, &config, &project_dir)?;
            if lock.runbox_version != env!("CARGO_PKG_VERSION") {
                println!(
                    "note: box.lock was written by runbox {}, this is {}",
                    lock.runbox_version,
                    env!("CARGO_PKG_VERSION")
                );
            }
            if drift.is_empty() {
                println!("box.lock matches box.toml and .runbox/setup/");
                return Ok(());
            }
            println!("drift:");
            for d in &drift {
                println!("  - {d}");
            }
            // build refuses an existing account, so a rebuild is
            // destroy-then-build; setup state in the box home goes with it.
            println!("rebuild with `runbox destroy && runbox build` (and `runbox setup`) to apply");
            std::process::exit(1);
        }

        Commands::Doctor => {
            let orphans = runbox_core::identity::find_orphans()?;
            if orphans.is_empty() {
                println!("no orphaned accounts found");
            } else {
                println!("orphaned accounts:");
                for name in orphans {
                    println!("  {name}");
                }
            }
            Ok(())
        }
    }
}

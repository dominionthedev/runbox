//! Building a runbox-helper invocation — shared by `exec`/`shell`/hooks
//! (CLI) and `setup` (setup.rs), so every way into a box goes through the
//! same profile, [env] and SHELL handling.

use crate::config::BoxToml;
use std::process::Command;

/// `runbox-helper <account> --seatbelt-profile <p> [env args] --env
/// SHELL=<shell> -- <argv...>`. Invoked directly, no `sudo`: the setuid
/// bit on the installed helper is what grants privilege for the drop.
/// The caller sets cwd and stdio.
pub fn command(config: &BoxToml, account_name: &str, argv: &[String]) -> anyhow::Result<Command> {
    let profile_path = crate::seatbelt::profile_path_for(&config.box_.name);
    let profile_path_str = profile_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 profile path"))?;

    let mut cmd = Command::new(crate::identity::HELPER_INSTALL_PATH);
    cmd.arg(account_name);
    cmd.arg("--seatbelt-profile").arg(profile_path_str);
    cmd.args(crate::env::build_helper_args(&config.env)?);
    // SHELL reflects [box].shell — what the box declares as its shell,
    // not whatever the host happens to use. Set here (not inside
    // runbox-helper like TERM/LANG) because box.toml's parsed config is
    // only available on this side; SHELL is a protected key, same as
    // HOME/USER/PATH — [env].set cannot override it.
    cmd.arg("--env").arg(format!("SHELL={}", config.box_.shell));
    cmd.arg("--");
    cmd.args(argv);
    Ok(cmd)
}

pub fn spawn_error(e: std::io::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "failed to invoke {}: {e} — is runbox-helper installed? (make install-helper)",
        crate::identity::HELPER_INSTALL_PATH
    )
}

//! PF anchor generation and load/unload. User-scoped via PF's `user`
//! keyword against the box account's uid.
//!
//! Rule files passed to `pfctl -a <name> -f <file>` must contain raw rule
//! lines only, no `anchor { }` wrapper — the wrapper is for pf.conf, `-a`
//! already sets the anchor context.

use crate::config::NetworkSection;
use crate::privileged::run_sudo;
use std::path::PathBuf;
use std::process::Command;

const PF_CONF: &str = "/etc/pf.conf";
const ANCHOR_STUB: &str = "anchor \"runbox/*\"";
const RULES_DIR: &str = "/private/var/db/runbox/pf";

/// PF wants host and port as separate tokens (`to host port 443`), not
/// glued together (`to host:443`, which pfctl tries to resolve as a
/// single literal hostname and fails with "no IP address found"). Only
/// treats a trailing ':NNN' as a port if it's all digits — an IPv6
/// address without brackets would also contain colons, so this isn't a
/// fully general parser, just enough for the host[:port] form this
/// project's own config documents.
fn split_host_port(entry: &str) -> (&str, Option<&str>) {
    if let Some((host, port)) = entry.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return (host, Some(port));
        }
    }
    (entry, None)
}

fn rule_line(action: &str, entry: &str, account_name: &str) -> String {
    let (host, port) = split_host_port(entry);
    match port {
        Some(p) => format!("{action} out proto tcp to {host} port {p} user {account_name}\n"),
        None => format!("{action} out proto tcp to {host} user {account_name}\n"),
    }
}

pub fn generate_rules(account_name: &str, net: &NetworkSection) -> anyhow::Result<String> {
    net.validate().map_err(|e| anyhow::anyhow!(e))?;

    let mut b = String::new();
    match net.mode.as_str() {
        "deny" => {
            b.push_str(&format!(
                "block out proto {{tcp udp}} user {account_name}\n"
            ));
            for entry in &net.allowlist {
                b.push_str(&rule_line("pass", entry, account_name));
            }
            if net.dns == "localhost-only" {
                b.push_str(&format!(
                    "pass out proto udp to 127.0.0.1 port 53 user {account_name}\n"
                ));
            }
        }
        "allow" => {
            b.push_str(&format!("pass out proto {{tcp udp}} user {account_name}\n"));
            for entry in &net.denylist {
                b.push_str(&rule_line("block", entry, account_name));
            }
        }
        other => anyhow::bail!("unreachable: validated network mode was {other:?}"),
    }
    Ok(b)
}

/// Idempotent — safe to call on every build.
pub fn ensure_pf_conf_stub_installed() -> anyhow::Result<()> {
    let current = std::fs::read_to_string(PF_CONF).unwrap_or_default();
    if current.lines().any(|l| l.trim() == ANCHOR_STUB) {
        return Ok(());
    }
    run_sudo(&["cp", PF_CONF, &format!("{PF_CONF}.runbox-backup")])?;
    let mut updated = current;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(ANCHOR_STUB);
    updated.push('\n');
    crate::privileged::write_file(
        std::path::Path::new(PF_CONF),
        &updated,
        &crate::privileged::ROOT_0644,
    )?;
    run_sudo(&["pfctl", "-f", PF_CONF])?;
    Ok(())
}

pub fn load_anchor(box_name: &str, account_name: &str, net: &NetworkSection) -> anyhow::Result<()> {
    ensure_pf_conf_stub_installed()?;

    let rules = generate_rules(account_name, net)?;
    let rules_path = rules_path_for(box_name);
    let rules_path_str = rules_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 rules path"))?;

    run_sudo(&["mkdir", "-p", RULES_DIR])?;
    crate::privileged::write_file(&rules_path, &rules, &crate::privileged::ROOT_0644)?;

    let enable = Command::new("sudo").args(["pfctl", "-e"]).output()?;
    let stderr = String::from_utf8_lossy(&enable.stderr);
    if !enable.status.success() && !stderr.contains("already enabled") {
        anyhow::bail!("pfctl -e failed: {stderr}");
    }

    run_sudo(&[
        "pfctl",
        "-a",
        &format!("runbox/{box_name}"),
        "-f",
        rules_path_str,
    ])?;
    Ok(())
}

pub fn unload_anchor(box_name: &str) -> anyhow::Result<()> {
    run_sudo(&["pfctl", "-a", &format!("runbox/{box_name}"), "-F", "all"])?;
    let rules_path = rules_path_for(box_name);
    if rules_path.exists() {
        run_sudo(&["rm", "-f", rules_path.to_str().unwrap()])?;
    }
    Ok(())
}

fn rules_path_for(box_name: &str) -> PathBuf {
    PathBuf::from(RULES_DIR).join(format!("{box_name}.rules"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_mode_rules() {
        let net = NetworkSection {
            allowlist: vec!["crates.io:443".into(), "10.0.0.0/8".into()],
            ..Default::default()
        };
        let rules = generate_rules("_runbox_0123abcd", &net).unwrap();
        assert_eq!(
            rules,
            "block out proto {tcp udp} user _runbox_0123abcd\n\
             pass out proto tcp to crates.io port 443 user _runbox_0123abcd\n\
             pass out proto tcp to 10.0.0.0/8 user _runbox_0123abcd\n\
             pass out proto udp to 127.0.0.1 port 53 user _runbox_0123abcd\n"
        );
    }

    #[test]
    fn injected_entry_never_reaches_rules() {
        let net = NetworkSection {
            allowlist: vec!["x.com\npass out all".into()],
            ..Default::default()
        };
        assert!(generate_rules("_runbox_0123abcd", &net).is_err());
    }
}

//! box.toml schema.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

/// Versions the FORMAT, not the tool — runbox_version (in box.lock)
/// records which binary produced a file; this records whether a given
/// binary can even parse it. The two diverge independently. No migration
/// machinery yet — premature until there's a second version to migrate
/// from. Required, no default: absence should be a clear error, not
/// silently assumed current.
pub const CURRENT_BOX_SPEC_VERSION: u32 = 1;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoxToml {
    pub schema_version: u32,
    #[serde(rename = "box")]
    pub box_: BoxSection,
    #[serde(default)]
    pub execution: ExecutionSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub env: EnvSection,
    #[serde(default)]
    pub permissions: PermissionsSection,
    #[serde(default)]
    pub run: Option<RunSection>,
    #[serde(default)]
    pub hooks: HooksSection,
    #[serde(default)]
    pub setup: Option<SetupSection>,
    /// Not implemented in v0.1 — accepted only so `parse` can reject it
    /// with a clear message instead of a generic unknown-field error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<toml::Value>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BoxSection {
    pub name: String,
    #[serde(default)]
    pub lifecycle: Lifecycle,
    #[serde(default = "default_true")]
    pub interactive: bool,
    /// The account's own UserShell is deliberately /usr/bin/false — never
    /// consulted for interactivity, on purpose. `runbox shell` execs this
    /// path directly instead.
    #[serde(default = "default_shell")]
    pub shell: String,
}

fn default_shell() -> String {
    "/bin/zsh".to_string()
}

/// Controls file-category Seatbelt tightness only — mach-lookup deny
/// list, sysctl-write/user-preference-read grants, and (deny default) as
/// the global fallback for every other operation category are identical
/// regardless of this setting. See seatbelt.rs module docs for why the
/// file axis specifically is the one made adjustable.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSection {
    #[serde(default = "default_execution_mode")]
    pub mode: String,
}

impl Default for ExecutionSection {
    fn default() -> Self {
        Self {
            mode: default_execution_mode(),
        }
    }
}

impl ExecutionSection {
    pub fn validate(&self) -> Result<(), String> {
        crate::seatbelt::ExecutionMode::parse(&self.mode).map(|_| ())
    }
}

fn default_execution_mode() -> String {
    "normal".to_string()
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lifecycle {
    #[default]
    Persistent,
    Stateless,
    Ephemeral,
}

fn default_deny() -> String {
    "deny".to_string()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    #[serde(default = "default_deny")]
    pub mode: String,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub denylist: Vec<String>,
    #[serde(default = "default_dns")]
    pub dns: String,
    /// Not implemented in v0.1 — see BoxToml::audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<toml::Value>,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            mode: default_deny(),
            allowlist: Vec::new(),
            denylist: Vec::new(),
            dns: default_dns(),
            timeout: None,
        }
    }
}

fn default_dns() -> String {
    "localhost-only".to_string()
}

impl NetworkSection {
    /// mode=deny+denylist and mode=allow+allowlist are both rejected —
    /// each mode only accepts the list that has an effect. Every entry
    /// must also be a plain `host[:port]` — see `validate_network_entry`.
    pub fn validate(&self) -> Result<(), String> {
        for entry in self.allowlist.iter().chain(self.denylist.iter()) {
            validate_network_entry(entry)?;
        }
        match self.mode.as_str() {
            "deny" if !self.denylist.is_empty() => {
                Err("`denylist` is only valid when network mode = \"allow\"".into())
            }
            "allow" if !self.allowlist.is_empty() => {
                Err("`allowlist` is only valid when network mode = \"deny\"".into())
            }
            "deny" | "allow" => Ok(()),
            other => Err(format!(
                "network mode must be \"deny\" or \"allow\", got {other:?}"
            )),
        }
    }
}

/// Entries are spliced into a PF rules file loaded by root, so they must
/// be a single token: a newline in an entry previously added an arbitrary
/// PF rule — for any user, not just the box's. Accepted: a hostname or
/// IPv4 address (optionally `/prefix`), optionally followed by `:port`.
/// IPv6 literals aren't supported by pf.rs's host/port split anyway.
pub fn validate_network_entry(entry: &str) -> Result<(), String> {
    let bad = || {
        Err(format!(
            "network entry {entry:?} must be host[:port] — a hostname or IPv4 address \
             (optionally /prefix) and an optional port 1-65535"
        ))
    };
    let (host, port) = match entry.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (entry, None),
    };
    if let Some(p) = port {
        match p.parse::<u16>() {
            Ok(n) if n > 0 && p.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => return bad(),
        }
    }
    let (addr, prefix) = match host.split_once('/') {
        Some((a, pfx)) => (a, Some(pfx)),
        None => (host, None),
    };
    if let Some(pfx) = prefix {
        match pfx.parse::<u8>() {
            Ok(n) if n <= 32 && pfx.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => return bad(),
        }
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    if addr.is_empty() || addr.len() > 253 || !addr.split('.').all(label_ok) {
        return bad();
    }
    Ok(())
}

/// Box names end up in root-owned paths (profiles/<name>.sb,
/// pf/<name>.rules), PF anchor names and launchd labels. Previously
/// unchecked, so `name = "../../x"` sent sudo writes outside Runbox's own
/// directories. Kept deliberately narrow.
pub fn validate_box_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "[box] name {name:?} must be 1-64 characters of letters, digits, '-', '_' or '.', \
             starting with a letter or digit"
        ))
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSection {
    /// BTreeMap, not HashMap: box.lock's config_hash is computed over the
    /// re-serialized config, and HashMap's iteration order is randomized
    /// per process — the same box.toml hashed differently run to run.
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    #[serde(default)]
    pub pass_through: Vec<String>,
    /// Appended to runbox-helper's baseline PATH, never replacing it —
    /// the escape hatch for bridging to a host-installed toolchain
    /// (rustup, nvm) via a matching [permissions].read grant on the same
    /// directory. Kept separate from `set` specifically because `set`
    /// hard-rejects PATH — see PROTECTED_KEYS.
    #[serde(default)]
    pub path_extra: Vec<String>,
}

/// Env vars runbox-helper sets deliberately for correctness — HOME/USER
/// must match the account's real identity for getpwuid-consistency, PATH
/// is set to a known-safe minimal value. [env].set is applied AFTER these
/// in runbox-helper, so an unvalidated override would silently defeat the
/// exact invariant a real macOS account exists to provide.
const PROTECTED_KEYS: &[&str] = &["HOME", "USER", "PATH", "SHELL"];

/// Substring match, case-insensitive, against [env].pass_through names —
/// a soft signal, not a block. pass_through is a deliberate hole by
/// design (see module docs); this exists so using it with a
/// credential-shaped name is a visible, printed choice, not a silent one.
const SECRET_LIKE_PATTERNS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "KEY",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
    "APIKEY",
    "PRIVATE",
];

impl EnvSection {
    /// Hard failure — HOME/USER/PATH/SHELL cannot be overridden via
    /// [env].set: HOME/USER/PATH are set deliberately by runbox-helper
    /// for account-identity correctness, SHELL is set by the CLI from
    /// [box].shell. Overriding any of them here would defeat that.
    pub fn validate(&self) -> Result<(), String> {
        for protected in PROTECTED_KEYS {
            if self.set.contains_key(*protected) {
                return Err(format!(
                    "[env] set cannot override {protected:?} — it is set deliberately elsewhere, \
                     see EnvSection::validate docs"
                ));
            }
        }
        Ok(())
    }

    /// Soft warnings — printed by the caller, never blocking.
    pub fn warnings(&self) -> Vec<String> {
        self.pass_through
            .iter()
            .filter(|name| {
                let upper = name.to_uppercase();
                SECRET_LIKE_PATTERNS.iter().any(|p| upper.contains(p))
            })
            .map(|name| {
                format!(
                    "[env] pass_through includes {name:?}, which looks credential-shaped — \
                     confirm this is intentional; pass_through carries host values straight \
                     into the box with no filtering"
                )
            })
            .collect()
    }
}

/// Extra host paths beyond the project directory. Each entry needs both a
/// Seatbelt allow (this section) and an ACL grant (acl::grant, same as the
/// project directory) — Seatbelt allowing a path doesn't override DAC; the
/// box account still needs real OS permission to open something it
/// doesn't own. The ACL side isn't wired yet — see acl.rs.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsSection {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
}

impl PermissionsSection {
    pub fn validate(&self) -> Result<(), String> {
        for path in self.read.iter().chain(self.write.iter()) {
            if !path.starts_with('/') {
                return Err(format!(
                    "[permissions] path {path:?} must be absolute — relative paths are ambiguous against a Seatbelt subpath rule"
                ));
            }
        }
        Ok(())
    }
}

/// A command declared either as a single shell-form string (interpreted
/// via the box's own $SHELL -c — env expansion, pipes, && all happen
/// INSIDE the box) or an explicit argv list (exec form — no shell
/// involved, run directly). Same convention `runbox exec`'s own trailing
/// arguments follow — see `resolve_argv`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum CommandSpec {
    Shell(String),
    Exec(Vec<String>),
}

impl CommandSpec {
    pub fn resolve(&self, shell: &str) -> Vec<String> {
        match self {
            CommandSpec::Shell(s) => vec![shell.to_string(), "-c".to_string(), s.clone()],
            CommandSpec::Exec(argv) => argv.clone(),
        }
    }
}

/// Same shell-form/exec-form convention as CommandSpec, applied to
/// already-tokenized CLI arguments: a single token is treated as a shell
/// command line (wrapped in `$SHELL -c`), more than one token is treated
/// as a literal argv with no shell involved.
///
/// This is why quoting matters on the command line: `runbox exec 'echo
/// $HOME'` (single-quoted) is ONE token — the host shell never expands
/// `$HOME`, so it resolves as shell-form and `$HOME` expands inside the
/// box. `runbox exec "echo $HOME"` (double-quoted) is expanded by the
/// HOST shell before runbox ever sees it — the box receives an
/// already-resolved host path baked into a literal string, which usually
/// isn't what's intended. `runbox exec npm install` (unquoted, two
/// tokens) is exec-form — no shell, no expansion concern either way.
pub fn resolve_argv(tokens: &[String], shell: &str) -> Vec<String> {
    if tokens.len() == 1 {
        vec![shell.to_string(), "-c".to_string(), tokens[0].clone()]
    } else {
        tokens.to_vec()
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunSection {
    pub cmd: CommandSpec,
    /// cwd for `runbox exec` (no args) and `runbox shell`'s starting
    /// directory — relative to the project root.
    #[serde(default)]
    pub dir: Option<String>,
}

/// Deliberately just two string fields, always shell-form — a hook is
/// inherently one command line, no exec-form ambiguity worth adding.
/// Hooks run as SEPARATE runbox-helper invocations before/after the main
/// command, not sourced into the same shell session — a hook's `cd` or
/// exported vars do not carry over to the command that follows it. Real
/// limitation, stated here rather than left to be discovered.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HooksSection {
    pub on_enter: Option<String>,
    pub on_exit: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetupSection {
    #[serde(default)]
    pub provision: Vec<ProvisionEntry>,
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default)]
    pub script: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionEntry {
    pub src: PathBuf,
    pub dest: PathBuf,
}

/// Settings that parse but have no effect yet are refused rather than
/// silently ignored — a box.toml that says `lifecycle = "ephemeral"` and
/// quietly gets a persistent box is worse than an error.
fn reject_unimplemented(parsed: &BoxToml) -> anyhow::Result<()> {
    let not_yet = |what: &str| {
        anyhow::anyhow!("box.toml: {what} is not implemented in this version of runbox — remove it")
    };
    if !matches!(parsed.box_.lifecycle, Lifecycle::Persistent) {
        return Err(not_yet(&format!(
            "[box] lifecycle = {:?} (only \"persistent\")",
            format!("{:?}", parsed.box_.lifecycle).to_lowercase()
        )));
    }
    if parsed.audit.is_some() {
        return Err(not_yet("[audit]"));
    }
    if parsed.network.timeout.is_some() {
        return Err(not_yet("[network] timeout"));
    }
    if parsed.network.dns != "localhost-only" {
        return Err(not_yet(&format!(
            "[network] dns = {:?} (only \"localhost-only\")",
            parsed.network.dns
        )));
    }
    Ok(())
}

/// A TOML basic string with proper escaping — for `runbox init`, which
/// used to splice values between bare quotes, so a `"` in --run-cmd
/// produced an unparseable box.toml.
pub fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

pub fn parse(raw: &str) -> anyhow::Result<BoxToml> {
    let parsed: BoxToml = toml::from_str(raw)?;
    if parsed.schema_version != CURRENT_BOX_SPEC_VERSION {
        anyhow::bail!(
            "box.toml schema_version {} is not supported — this Runbox expects {}",
            parsed.schema_version,
            CURRENT_BOX_SPEC_VERSION
        );
    }
    validate_box_name(&parsed.box_.name).map_err(|e| anyhow::anyhow!("box.toml {e}"))?;
    reject_unimplemented(&parsed)?;
    if !parsed.box_.shell.starts_with('/') {
        anyhow::bail!(
            "box.toml [box] shell {:?} must be an absolute path",
            parsed.box_.shell
        );
    }
    parsed
        .execution
        .validate()
        .map_err(|e| anyhow::anyhow!("box.toml [execution]: {e}"))?;
    parsed
        .network
        .validate()
        .map_err(|e| anyhow::anyhow!("box.toml [network]: {e}"))?;
    parsed
        .permissions
        .validate()
        .map_err(|e| anyhow::anyhow!("box.toml [permissions]: {e}"))?;
    parsed
        .env
        .validate()
        .map_err(|e| anyhow::anyhow!("box.toml {e}"))?;
    if !parsed.box_.interactive && parsed.run.is_none() {
        anyhow::bail!(
            "box.toml: [box] interactive = false (headless) requires a [run] section with `cmd` — \
             otherwise there is nothing for `runbox start` to run and no way to reach it afterward"
        );
    }
    if let Some(setup) = &parsed.setup {
        if !setup.commands.is_empty() && setup.script.is_some() {
            anyhow::bail!("box.toml [setup]: `commands` and `script` are mutually exclusive");
        }
    }
    Ok(parsed)
}

/// Looks for box.toml in `dir` only — no parent-directory search.
pub fn load(dir: &std::path::Path) -> anyhow::Result<BoxToml> {
    let path = dir.join("box.toml");
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    parse(&raw)
}

pub type ExecutionRules = HashMap<String, String>;

#[cfg(test)]
mod tests {
    use super::*;

    fn with(extra: &str) -> String {
        format!("schema_version = 1\n[box]\nname = \"demo\"\n{extra}")
    }

    #[test]
    fn shipped_examples_parse() {
        parse(include_str!("../../../box.toml.example")).unwrap();
        parse(include_str!("../../../box.toml")).unwrap();
    }

    #[test]
    fn unknown_keys_are_rejected() {
        // A typo in a security setting must not be silently ignored.
        let e = parse(&with("[network]\nallowlst = [\"x.com:443\"]\n")).unwrap_err();
        assert!(e.to_string().contains("allowlst"), "{e}");
        assert!(parse("schema_version = 1\nbogus = 1\n[box]\nname = \"demo\"\n").is_err());
        assert!(parse(&with(
            "[setup]\nprovision = [{ src = \"a\", dst = \"b\" }]\n"
        ))
        .is_err());
    }

    #[test]
    fn unimplemented_settings_are_refused() {
        for extra in [
            "lifecycle = \"ephemeral\"\n",
            "lifecycle = \"stateless\"\n",
            "[audit]\nrecord = true\n",
            "[network]\ntimeout = \"30s\"\n",
            "[network]\ndns = \"system\"\n",
        ] {
            let e = parse(&with(extra)).unwrap_err();
            assert!(e.to_string().contains("not implemented"), "{extra:?}: {e}");
        }
        assert!(parse(&with("lifecycle = \"persistent\"\n")).is_ok());
    }

    #[test]
    fn network_entries() {
        for ok in [
            "crates.io:443",
            "registry.npmjs.org",
            "10.0.0.0/8",
            "127.0.0.1:5432",
        ] {
            assert!(validate_network_entry(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "host:0",
            "host:65536",
            "host:+1",
            "evil.com\npass out all",
            "a b",
            "x;y",
            "{any}",
            "10.0.0.0/33",
            "-bad.com",
            "host:",
        ] {
            assert!(validate_network_entry(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hostile_allowlist_rejected_at_parse() {
        let t = with("[network]\nallowlist = [\"x.com:443\\npass out all\"]\n");
        assert!(parse(&t).is_err());
    }

    #[test]
    fn box_names() {
        for ok in ["runbox", "my-app", "api_v2", "a.b", "9lives"] {
            assert!(validate_box_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "../../x",
            "a/b",
            ".hidden",
            "-x",
            "a b",
            "x\"y",
            &"a".repeat(65),
        ] {
            assert!(validate_box_name(bad).is_err(), "{bad:?}");
        }
        assert!(parse("schema_version = 1\n[box]\nname = \"../etc\"\n").is_err());
    }

    #[test]
    fn shell_must_be_absolute() {
        assert!(parse(&with("shell = \"zsh\"\n")).is_err());
        assert!(parse(&with("shell = \"/bin/bash\"\n")).is_ok());
    }

    #[test]
    fn toml_string_round_trips_hostile_values() {
        for v in [r#"echo "hi""#, "a\\b", "line\nbreak", "''' \"\"\""] {
            let doc = format!("v = {}", toml_string(v));
            let parsed: toml::Value = toml::from_str(&doc).unwrap();
            assert_eq!(parsed["v"].as_str(), Some(v));
        }
    }

    #[test]
    fn resolve_argv_forms() {
        let one = vec!["echo $HOME".to_string()];
        assert_eq!(
            resolve_argv(&one, "/bin/zsh"),
            ["/bin/zsh", "-c", "echo $HOME"]
        );
        let two = vec!["npm".to_string(), "install".to_string()];
        assert_eq!(resolve_argv(&two, "/bin/zsh"), two);
    }
}

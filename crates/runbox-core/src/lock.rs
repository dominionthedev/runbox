//! box.lock: a fingerprint for verification, not a replay script. Runbox
//! never installs anything, so there is nothing to replay.
//!
//! One config_hash over the whole spec, not split by category — [run]
//! vs [hooks] vs [network] as "policy" or "behavior" only gets more
//! arbitrary as sections accumulate. setup_assets_hash stays separate
//! because it catches something config_hash structurally can't: box.toml
//! byte-identical while a referenced .runbox/setup/ template's CONTENTS
//! silently changed.
//!
//! config_hash is computed over a re-serialized canonical form (the
//! parsed struct via toml::to_string), not raw file bytes — hashing raw
//! text would flag a reformat or an added comment as drift, which is
//! noise, not signal.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Matches config::CURRENT_BOX_SPEC_VERSION in spirit, tracked separately
/// — the lock format and the spec format can version independently.
pub const CURRENT_LOCK_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
pub struct BoxLock {
    pub schema_version: u32,
    pub box_name: String,
    pub account_name: String,
    /// Which Runbox version produced this lock — a restore mismatch is
    /// only attributable to "the config changed" if this also matches;
    /// otherwise Runbox's own compilation logic may be what moved.
    pub runbox_version: String,
    pub created_at: String,
    /// This lock's own generation time — distinct from created_at, which
    /// stays fixed at first build even across re-locks.
    pub locked_at: String,
    pub lifecycle: String,
    pub interactive: bool,
    pub config_hash: String,
    pub setup_assets_hash: String,
    pub archive_hash: Option<String>,
    /// What `build` actually granted, recorded so `destroy` undoes exactly
    /// that rather than whatever box.toml says now — editing
    /// [permissions] (or renaming the box) between build and destroy
    /// previously left the old ACL entries behind on host paths.
    /// `None` only for locks written before this field existed — destroy
    /// falls back to box.toml for those.
    #[serde(default)]
    pub granted: Option<Grants>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Grants {
    #[serde(default)]
    pub read: Vec<String>,
    #[serde(default)]
    pub write: Vec<String>,
}

impl BoxLock {
    pub fn verify_against(&self, _restored_path: &Path) -> anyhow::Result<bool> {
        anyhow::bail!("lock::verify_against not yet implemented — depends on archive::restore")
    }

    pub fn write(&self, project_dir: &Path) -> anyhow::Result<std::path::PathBuf> {
        let path = project_dir.join("box.lock");
        let toml_str = toml::to_string_pretty(self)?;
        std::fs::write(&path, toml_str)?;
        Ok(path)
    }

    pub fn load(project_dir: &Path) -> anyhow::Result<Option<BoxLock>> {
        let path = project_dir.join("box.lock");
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let lock: BoxLock =
            toml::from_str(&raw).map_err(|e| anyhow::anyhow!("parsing {}: {e}", path.display()))?;
        Ok(Some(lock))
    }
}

fn unix_timestamp() -> String {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn hash_str(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

/// Hashes .runbox/setup/ contents (sorted by relative path, so ordering
/// doesn't affect the result). No directory, or an empty one, hashes to
/// a fixed sentinel rather than erroring — nothing to hash isn't a
/// failure.
fn hash_setup_assets(setup_dir: &Path) -> anyhow::Result<String> {
    if !setup_dir.exists() {
        return Ok(hash_str(""));
    }
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    let mut stack = vec![setup_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else {
                paths.push(path);
            }
        }
    }
    paths.sort();

    let mut hasher = Sha256::new();
    for path in paths {
        let rel = path.strip_prefix(setup_dir).unwrap_or(&path);
        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update(std::fs::read(&path)?);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// (config_hash, setup_assets_hash) for the config and setup assets as
/// they are right now.
pub fn current_hashes(
    config: &crate::config::BoxToml,
    project_dir: &Path,
) -> anyhow::Result<(String, String)> {
    let setup_dir = project_dir.join(".runbox").join("setup");
    Ok((
        hash_str(&toml::to_string(config)?),
        hash_setup_assets(&setup_dir)?,
    ))
}

/// What has changed since `lock` was written — empty means no drift.
/// Detection only: nothing here is enforced; `runbox verify` reports it.
pub fn drift(
    lock: &BoxLock,
    config: &crate::config::BoxToml,
    project_dir: &Path,
) -> anyhow::Result<Vec<String>> {
    let (config_hash, setup_assets_hash) = current_hashes(config, project_dir)?;
    let mut out = Vec::new();
    if lock.box_name != config.box_.name {
        out.push(format!(
            "box name changed: built as {:?}, box.toml now says {:?}",
            lock.box_name, config.box_.name
        ));
    }
    if lock.config_hash != config_hash {
        out.push("box.toml changed since the last build".to_string());
    }
    if lock.setup_assets_hash != setup_assets_hash {
        out.push(".runbox/setup/ contents changed since the last build".to_string());
    }
    Ok(out)
}

/// Generates a fresh lock, preserving `created_at` from an existing one
/// at the same path if present — first-build time stays fixed across
/// re-locks, only `locked_at` moves.
pub fn generate(
    config: &crate::config::BoxToml,
    account_name: &str,
    project_dir: &Path,
) -> anyhow::Result<BoxLock> {
    let (config_hash, setup_assets_hash) = current_hashes(config, project_dir)?;

    let created_at = BoxLock::load(project_dir)?
        .map(|existing| existing.created_at)
        .unwrap_or_else(unix_timestamp);

    Ok(BoxLock {
        schema_version: CURRENT_LOCK_SCHEMA_VERSION,
        box_name: config.box_.name.clone(),
        account_name: account_name.to_string(),
        runbox_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at,
        locked_at: unix_timestamp(),
        lifecycle: format!("{:?}", config.box_.lifecycle),
        interactive: config.box_.interactive,
        config_hash,
        setup_assets_hash,
        archive_hash: None,
        // The project dir itself isn't recorded — box.lock is committed,
        // and destroy always runs from (and revokes on) the project dir.
        granted: Some(Grants {
            read: config.permissions.read.clone(),
            write: config.permissions.write.clone(),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOML: &str = r#"
schema_version = 1
[box]
name = "demo"
[env]
set = { A = "1", B = "2", C = "3", D = "4", E = "5", F = "6" }
[permissions]
read = ["/opt/x"]
"#;

    #[test]
    fn config_hash_is_stable_across_parses() {
        let a = crate::config::parse(TOML).unwrap();
        let b = crate::config::parse(TOML).unwrap();
        assert_eq!(
            hash_str(&toml::to_string(&a).unwrap()),
            hash_str(&toml::to_string(&b).unwrap())
        );
    }

    #[test]
    fn records_grants_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("runbox-lock-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = crate::config::parse(TOML).unwrap();
        let lock = generate(&config, "_runbox_0123abcd", &dir).unwrap();
        assert_eq!(
            lock.granted.as_ref().unwrap().read,
            vec!["/opt/x".to_string()]
        );
        lock.write(&dir).unwrap();
        let loaded = BoxLock::load(&dir).unwrap().unwrap();
        assert_eq!(loaded.granted, lock.granted);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn drift_detects_config_and_setup_changes() {
        let dir = std::env::temp_dir().join(format!("runbox-drift-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".runbox/setup")).unwrap();
        let config = crate::config::parse(TOML).unwrap();
        let lock = generate(&config, "_runbox_0123abcd", &dir).unwrap();
        assert!(drift(&lock, &config, &dir).unwrap().is_empty());

        // Reformatting/comments are not drift — only the parsed config.
        let reformatted = format!("# comment\n{TOML}\n");
        let same = crate::config::parse(&reformatted).unwrap();
        assert!(drift(&lock, &same, &dir).unwrap().is_empty());

        let changed = crate::config::parse(&TOML.replace("/opt/x", "/opt/y")).unwrap();
        assert_eq!(drift(&lock, &changed, &dir).unwrap().len(), 1);

        std::fs::write(dir.join(".runbox/setup/new"), "x").unwrap();
        let d = drift(&lock, &config, &dir).unwrap();
        assert!(d.iter().any(|m| m.contains(".runbox/setup")), "{d:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_lock_without_grants_still_parses() {
        let old = r#"
schema_version = 1
box_name = "demo"
account_name = "_runbox_0123abcd"
runbox_version = "0.1.0"
created_at = "1"
locked_at = "1"
lifecycle = "Persistent"
interactive = true
config_hash = "x"
setup_assets_hash = "y"
"#;
        let lock: BoxLock = toml::from_str(old).unwrap();
        assert!(lock.granted.is_none());
    }
}

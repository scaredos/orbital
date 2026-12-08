//! Remote self-update. The orchestrator only relays a release: the agent checks the release signature
//! against a key compiled into it, so a compromised orchestrator cannot push its own code to hosts.

use anyhow::{bail, Context, Result};
use orbital_proto::{mux, sha256_hex, verify_release, version_lt, write_msg, Control, MAX_AGENT_SIZE, VERSION};
use std::{path::Path, time::Duration};
use tokio::io::AsyncReadExt;

/// Hex ed25519 release public key, set by the release build. Without one the agent accepts no updates.
const RELEASE_KEY: Option<&str> = option_env!("ORBITAL_RELEASE_PUBKEY");
/// Written before the re-exec; removed once the new binary has a tunnel up.
const MARKER: &str = "update-pending";
/// A new binary that cannot reach an orchestrator within this long is rolled back.
const ROLLBACK_SECS: u64 = 120;

/// Signature, downgrade and size checks, before anything is downloaded.
pub fn check(key: Option<&str>, version: &str, sha256: &str, size: u64, signature: &str) -> Result<()> {
    let key = key.filter(|k| !k.is_empty()).context("this agent was built without a release key and accepts no remote updates")?;
    let key: [u8; 32] = hex::decode(key)?.try_into().map_err(|_| anyhow::anyhow!("bad release key"))?;
    verify_release(&ed25519_dalek::VerifyingKey::from_bytes(&key)?, version, std::env::consts::ARCH, sha256, signature)?;
    if version_lt(version, VERSION) {
        bail!("refusing downgrade from {VERSION} to {version}");
    }
    if size > MAX_AGENT_SIZE {
        bail!("release is {size} bytes, over the {MAX_AGENT_SIZE} byte limit");
    }
    Ok(())
}

/// Fetches, verifies, swaps the binary in and re-execs. Only returns on failure.
pub async fn apply(m: &mux::Mux, state_dir: &Path, version: &str, sha256: &str, size: u64, signature: &str) -> Result<()> {
    check(RELEASE_KEY, version, sha256, size, signature)?;
    let mut s = m.open().await?;
    write_msg(&mut s, &Control::Fetch { sha256: sha256.into() }).await?;
    let mut bin = Vec::with_capacity(size as usize);
    tokio::time::timeout(Duration::from_secs(120), (&mut s).take(size).read_to_end(&mut bin)).await.context("download timed out")??;
    if bin.len() as u64 != size || sha256_hex(&bin) != sha256 {
        bail!("downloaded binary does not match the signed hash");
    }
    let exe = std::env::current_exe()?;
    let new = exe.with_extension("new");
    std::fs::write(&new, &bin)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
    }
    let out = std::process::Command::new(&new).arg("--version").output().context("running the new binary")?;
    if !out.status.success() || !String::from_utf8_lossy(&out.stdout).contains(version) {
        let _ = std::fs::remove_file(&new);
        bail!("new binary failed its --version check");
    }
    std::fs::rename(&exe, exe.with_extension("prev"))?;
    std::fs::rename(&new, &exe)?;
    std::fs::write(state_dir.join(MARKER), VERSION)?;
    eprintln!("updating {VERSION} -> {version}, restarting");
    exec(&exe)
}

/// Called at startup: if the last update has not been confirmed in time, put the previous binary back.
pub fn arm_rollback(state_dir: &Path) {
    let marker = state_dir.join(MARKER);
    let Ok(prev) = std::fs::read_to_string(&marker) else { return };
    eprintln!("running a fresh update from {prev}; rolling back unless a tunnel comes up in {ROLLBACK_SECS}s");
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(ROLLBACK_SECS)).await;
        if !marker.exists() {
            return;
        }
        let res = (|| -> Result<()> {
            let exe = std::env::current_exe()?;
            std::fs::rename(exe.with_extension("prev"), &exe)?;
            std::fs::remove_file(&marker)?;
            eprintln!("update never connected: rolled back to {prev}");
            exec(&exe)
        })();
        eprintln!("rollback failed: {res:?}");
    });
}

/// A tunnel is up on this binary: the update (if any) worked.
pub fn confirm(state_dir: &Path) {
    if std::fs::remove_file(state_dir.join(MARKER)).is_ok() {
        eprintln!("update to {VERSION} confirmed");
    }
}

#[cfg(unix)]
fn exec(exe: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    // same arguments; std opens every fd close-on-exec, so sockets do not leak into the new image
    Err(std::process::Command::new(exe).args(std::env::args_os().skip(1)).exec().into())
}

#[cfg(not(unix))]
fn exec(_: &Path) -> Result<()> {
    bail!("self-update is only supported on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn release_checks() {
        let k = SigningKey::from_bytes(&[3; 32]);
        let pk = hex::encode(k.verifying_key().as_bytes());
        let sign = |v: &str| hex::encode(k.sign(&orbital_proto::release_message(v, std::env::consts::ARCH, "ab")).to_bytes());
        check(Some(&pk), VERSION, "ab", 1, &sign(VERSION)).unwrap();
        assert!(check(None, VERSION, "ab", 1, &sign(VERSION)).is_err(), "no compiled-in key");
        assert!(check(Some(&pk), VERSION, "cd", 1, &sign(VERSION)).is_err(), "hash not signed");
        assert!(check(Some(&pk), "0.0.1", "ab", 1, &sign("0.0.1")).is_err(), "downgrade");
        assert!(check(Some(&pk), VERSION, "ab", MAX_AGENT_SIZE + 1, &sign(VERSION)).is_err(), "too big");
        let other = SigningKey::from_bytes(&[4; 32]);
        let forged = hex::encode(other.sign(&orbital_proto::release_message(VERSION, std::env::consts::ARCH, "ab")).to_bytes());
        assert!(check(Some(&pk), VERSION, "ab", 1, &forged).is_err(), "wrong key");
    }
}

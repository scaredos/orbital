//! Build-time release signing for agent binaries (used by the Dockerfile).
//!   orbital-release pubkey <keyfile>                      -> hex public key
//!   orbital-release sign <keyfile> <binary> <version> <arch> -> {"version","signature"} JSON
//! <keyfile> holds a hex 32-byte ed25519 seed.

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signer, SigningKey};

fn key(path: &str) -> Result<SigningKey> {
    let seed: [u8; 32] = hex::decode(std::fs::read_to_string(path)?.trim())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("key must be 32 bytes of hex"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["pubkey", k] => println!("{}", hex::encode(key(k)?.verifying_key().as_bytes())),
        ["sign", k, bin, version, arch] => {
            let sha = orbital_proto::sha256_hex(&std::fs::read(bin).with_context(|| bin.to_string())?);
            let sig = key(k)?.sign(&orbital_proto::release_message(version, arch, &sha));
            println!("{}", serde_json::json!({"version": version, "signature": hex::encode(sig.to_bytes())}));
        }
        _ => bail!("usage: orbital-release pubkey <keyfile> | sign <keyfile> <binary> <version> <arch>"),
    }
    Ok(())
}

//! orbital-agent: `install` (reads its own trailer, enrolls, sets up systemd + sshd), `run` (daemon), `uninstall`.

mod install;
mod update;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::Signer;
use orbital_proto::{in_networks, mux, now, read_msg, verify_grant, write_msg, Control, GrantClaims, Hello, HelloReply, StreamOpen, StreamReply, Target};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, net::TcpStream};
use tokio_rustls::TlsConnector;

#[derive(Parser)]
#[command(name = "orbital-agent", version, about = "Orbital node agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Enroll this host and install the agent (run once, as root)
    Install(install::InstallArgs),
    /// Run the agent daemon
    Run {
        #[arg(long, default_value = "/etc/orbital")]
        config_dir: PathBuf,
    },
    /// Remove the agent, its service, config and sshd integration
    Uninstall {
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AgentConfig {
    pub node_id: String,
    pub name: String,
    pub orch_urls: Vec<String>,
    pub services: BTreeMap<String, u16>,
    /// hex ed25519 key that signs per-stream grant tokens
    pub grant_key: String,
    pub cert_not_after: u64,
    pub state_dir: PathBuf,
    /// "ml-dsa-65" or "ecdsa-p256" (empty, from configs written before ML-DSA support)
    #[serde(default)]
    pub key_alg: String,
    /// CIDRs network targets may point into. The orchestrator pushes the targets; the agent dials only
    /// addresses inside these networks, so a compromised orchestrator cannot turn it into an open proxy.
    /// Empty = network targets off.
    #[serde(default)]
    pub allow_networks: Vec<String>,
}

impl AgentConfig {
    pub fn load(dir: &Path) -> Result<Self> {
        let p = dir.join("config.toml");
        Ok(toml::from_str(&std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?)?)
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        write_atomic(&dir.join("config.toml"), toml::to_string(self)?.as_bytes())
    }
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn server_name(url: &str) -> Result<ServerName<'static>> {
    let host = url.rsplit_once(':').map(|(h, _)| h).unwrap_or(url).trim_start_matches('[').trim_end_matches(']');
    Ok(ServerName::try_from(host.to_string())?)
}

pub async fn tls_connect(url: &str, cfg: rustls::ClientConfig) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(url)).await.context("connect timeout")??;
    tcp.set_nodelay(true)?;
    Ok(TlsConnector::from(Arc::new(cfg)).connect(server_name(url)?, tcp).await?)
}

fn client_tls(dir: &Path) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut std::fs::read(dir.join("ca.crt"))?.as_slice()) {
        roots.add(c?)?;
    }
    let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut std::fs::read(dir.join("agent.crt"))?.as_slice()).collect::<Result<_, _>>()?;
    let key: PrivateKeyDer = rustls_pemfile::private_key(&mut std::fs::read(dir.join("agent.key"))?.as_slice())?.context("agent.key")?;
    Ok(rustls::ClientConfig::builder().with_root_certificates(roots).with_client_auth_cert(certs, key)?)
}

/// New agent key + CSR. The key algorithm follows the orchestrator's agent CA (from the trailer).
pub fn new_csr(key_alg: &str) -> Result<(String, String)> {
    let alg = match key_alg {
        "ml-dsa-65" => &rcgen::PKCS_ML_DSA_65,
        "ecdsa-p256" | "" => &rcgen::PKCS_ECDSA_P256_SHA256,
        other => bail!("unsupported key algorithm {other:?}"),
    };
    let key = rcgen::KeyPair::generate_for(alg)?;
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())?.serialize_request(&key)?;
    Ok((key.serialize_pem(), csr.pem()?))
}

/// Certs live 30 days; ask for a new one in the last 10.
fn renewal_due(cert_not_after: u64, now: u64) -> bool {
    cert_not_after < now + 10 * 86400
}

// ---------------------------------------------------------------- daemon

struct Agent {
    dir: PathBuf,
    cfg: Mutex<AgentConfig>,
    grant_key: ed25519_dalek::VerifyingKey,
    dialing: Mutex<HashSet<String>>,
    /// as last pushed by an orchestrator (kept in memory: every tunnel pushes them on connect)
    targets: Mutex<BTreeMap<String, Target>>,
    /// node SSH key for SSH network targets
    ssh_key: Mutex<ed25519_dalek::SigningKey>,
}

const SSH_KEY_FILE: &str = "ssh_target_key";

/// The node SSH key (32-byte seed, hex), created on first start.
fn load_ssh_key(dir: &Path, rotate: bool) -> Result<ed25519_dalek::SigningKey> {
    let p = dir.join(SSH_KEY_FILE);
    if !rotate {
        if let Ok(h) = std::fs::read_to_string(&p) {
            let seed: [u8; 32] = hex::decode(h.trim())?.try_into().map_err(|_| anyhow::anyhow!("{}: bad key", p.display()))?;
            return Ok(ed25519_dalek::SigningKey::from_bytes(&seed));
        }
    }
    let mut seed = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(&mut seed).map_err(|_| anyhow::anyhow!("no randomness"))?;
    write_atomic(&p, hex::encode(seed).as_bytes())?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b);
}

/// SSH wire encoding of the public key (`string "ssh-ed25519", string key`).
fn ssh_key_blob(k: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let mut b = vec![];
    ssh_string(&mut b, b"ssh-ed25519");
    ssh_string(&mut b, k.verifying_key().as_bytes());
    b
}

fn ssh_public_key(k: &ed25519_dalek::SigningKey, name: &str) -> String {
    format!("ssh-ed25519 {} orbital-node-{name}", B64.encode(ssh_key_blob(k)))
}

/// The signing request must be an SSH publickey userauth request (RFC 4252 7) for our own key, so the
/// key cannot be made to sign anything else.
fn is_userauth_request(data: &[u8], blob: &[u8]) -> bool {
    fn take<'a>(d: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(d.get(..4)?.try_into().ok()?) as usize;
        let v = d.get(4..4 + n)?;
        *d = &d[4 + n..];
        Some(v)
    }
    fn byte(d: &mut &[u8]) -> Option<u8> {
        let (b, rest) = d.split_first()?;
        *d = rest;
        Some(*b)
    }
    let mut d = data;
    (|| {
        take(&mut d)?; // session id
        let ok = byte(&mut d)? == 50 // SSH_MSG_USERAUTH_REQUEST
            && take(&mut d).is_some() // user
            && take(&mut d)? == b"ssh-connection"
            && take(&mut d)? == b"publickey"
            && byte(&mut d)? == 1
            && take(&mut d)? == b"ssh-ed25519"
            && take(&mut d)? == blob
            && d.is_empty();
        Some(ok)
    })()
    .unwrap_or(false)
}

fn main() -> Result<()> {
    rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match cli.cmd {
        Cmd::Install(a) => rt.block_on(install::install(a)),
        Cmd::Uninstall { yes } => install::uninstall(yes),
        Cmd::Run { config_dir } => rt.block_on(run(config_dir)),
    }
}

async fn run(dir: PathBuf) -> Result<()> {
    let cfg = AgentConfig::load(&dir)?;
    let gk: [u8; 32] = hex::decode(&cfg.grant_key)?.try_into().map_err(|_| anyhow::anyhow!("bad grant_key"))?;
    std::fs::create_dir_all(&cfg.state_dir).ok();
    for n in &cfg.allow_networks {
        orbital_proto::parse_cidr(n).with_context(|| format!("allow_networks: bad entry {n:?}"))?;
    }
    let agent = Arc::new(Agent {
        grant_key: ed25519_dalek::VerifyingKey::from_bytes(&gk)?,
        ssh_key: Mutex::new(load_ssh_key(&dir, false)?),
        dir,
        dialing: Mutex::default(),
        cfg: Mutex::new(cfg.clone()),
        targets: Mutex::default(),
    });
    eprintln!("orbital-agent {} node {} ({}) starting", orbital_proto::VERSION, cfg.name, cfg.node_id);
    update::arm_rollback(&cfg.state_dir);
    for url in cfg.orch_urls {
        spawn_dialer(&agent, url);
    }
    tokio::signal::ctrl_c().await?;
    Ok(())
}

/// One tunnel per replica: orchestrators route through whichever replica holds a tunnel to us.
fn spawn_dialer(agent: &Arc<Agent>, url: String) {
    if !agent.dialing.lock().unwrap().insert(url.clone()) {
        return;
    }
    let agent = agent.clone();
    tokio::spawn(async move {
        loop {
            match tunnel(&agent, &url).await {
                Ok(()) => eprintln!("[{url}] tunnel closed"),
                Err(e) => eprintln!("[{url}] tunnel error: {e:#}"),
            }
            // a replica the orchestrators no longer list is gone for good: stop redialing it
            if !agent.cfg.lock().unwrap().orch_urls.contains(&url) {
                agent.dialing.lock().unwrap().remove(&url);
                eprintln!("[{url}] replica retired, no longer dialing");
                return;
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

async fn tunnel(agent: &Arc<Agent>, url: &str) -> Result<()> {
    let mut tls = tls_connect(url, client_tls(&agent.dir)?).await?;
    let (services, allow_networks, name) = {
        let c = agent.cfg.lock().unwrap();
        (c.services.clone(), c.allow_networks.clone(), c.name.clone())
    };
    let ssh_key = ssh_public_key(&agent.ssh_key.lock().unwrap(), &name);
    let hello = Hello::Connect {
        version: orbital_proto::VERSION.into(),
        arch: std::env::consts::ARCH.into(),
        services,
        allow_networks: Some(allow_networks),
        ssh_key: Some(ssh_key),
    };
    write_msg(&mut tls, &hello).await?;
    match read_msg::<_, HelloReply>(&mut tls).await? {
        HelloReply::Ok => {}
        HelloReply::Error { msg } => bail!("orchestrator rejected us: {msg}"),
        other => bail!("unexpected reply {other:?}"),
    }
    eprintln!("[{url}] tunnel up");
    let state_dir = agent.cfg.lock().unwrap().state_dir.clone();
    update::confirm(&state_dir);
    let (mx, mut inbound) = mux::spawn(tls, mux::Mode::Client);
    let ctrl = mx.open().await?;
    let (mut r, mut w) = tokio::io::split(ctrl);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Control>>(8);
    tokio::spawn(async move {
        loop {
            let msg = read_msg::<_, Control>(&mut r).await;
            let stop = msg.is_err();
            if tx.send(msg).await.is_err() || stop {
                break;
            }
        }
    });
    write_msg(&mut w, &Control::Heartbeat).await?;

    // Rotate well before the 30d expiry; the new key only replaces the old one once the cert arrives.
    let mut pending_key = None;
    let mut hb = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            _ = hb.tick() => {
                write_msg(&mut w, &Control::Heartbeat).await?;
                // checked on every tick, not only at connect: a tunnel can stay up longer than the cert lives
                let (expiry, key_alg) = {
                    let c = agent.cfg.lock().unwrap();
                    (c.cert_not_after, c.key_alg.clone())
                };
                if pending_key.is_none() && renewal_due(expiry, now()) {
                    let (key, csr) = new_csr(&key_alg)?;
                    pending_key = Some(key);
                    write_msg(&mut w, &Control::Renew { csr_pem: csr }).await?;
                }
            }
            s = inbound.recv() => {
                let s = s.context("connection closed")?;
                let agent = agent.clone();
                tokio::spawn(async move {
                    let (allow, log) = {
                        let c = agent.cfg.lock().unwrap();
                        let allow = Allow {
                            node_id: c.node_id.clone(),
                            services: c.services.clone(),
                            targets: agent.targets.lock().unwrap().clone(),
                            networks: c.allow_networks.clone(),
                        };
                        (allow, c.state_dir.join("access.log"))
                    };
                    let key = agent.ssh_key.lock().unwrap().clone();
                    if let Err(e) = handle_stream(s, &agent.grant_key, &allow, &key, &log).await {
                        eprintln!("stream: {e:#}");
                    }
                });
            }
            m = rx.recv() => match m.context("control stream closed")?? {
                // The list is authoritative: replicas missing from it stop being dialed (see spawn_dialer).
                Control::Replicas { urls } if !urls.is_empty() => {
                    for u in &urls {
                        spawn_dialer(agent, u.clone());
                    }
                    let mut c = agent.cfg.lock().unwrap();
                    if c.orch_urls != urls {
                        c.orch_urls = urls;
                        c.save(&agent.dir).ok();
                    }
                }
                Control::Renewed { cert_pem, not_after } => {
                    let Some(key) = pending_key.take() else { continue };
                    write_atomic(&agent.dir.join("agent.key"), key.as_bytes())?;
                    write_atomic(&agent.dir.join("agent.crt"), cert_pem.as_bytes())?;
                    let mut c = agent.cfg.lock().unwrap();
                    c.cert_not_after = not_after;
                    c.save(&agent.dir)?;
                    eprintln!("certificate rotated, valid until {not_after}");
                }
                // inline on purpose: one update at a time, and a successful one never returns
                Control::Update { version, sha256, size, signature } => {
                    let e = update::apply(&mx, &state_dir, &version, &sha256, size, &signature).await.unwrap_err();
                    eprintln!("update to {version} failed: {e:#}");
                    write_msg(&mut w, &Control::UpdateFailed { error: format!("{e:#}") }).await?;
                }
                Control::Targets { targets } => {
                    let mut t = agent.targets.lock().unwrap();
                    if *t != targets {
                        eprintln!("network targets: {}", targets.iter().map(|(n, t)| format!("{n}={}:{}", t.host, t.port)).collect::<Vec<_>>().join(", "));
                        *t = targets;
                    }
                }
                Control::RotateSshKey => {
                    let key = load_ssh_key(&agent.dir, true)?;
                    let public_key = ssh_public_key(&key, &agent.cfg.lock().unwrap().name);
                    *agent.ssh_key.lock().unwrap() = key;
                    eprintln!("node SSH key rotated: {public_key}");
                    write_msg(&mut w, &Control::SshKey { public_key }).await?;
                }
                _ => {}
            },
        }
    }
}

/// What a stream may reach: the local services from config.toml, and the pushed network targets, dialed
/// only inside the config's allow_networks.
struct Allow {
    node_id: String,
    services: BTreeMap<String, u16>,
    targets: BTreeMap<String, Target>,
    networks: Vec<String>,
}

#[derive(Debug, PartialEq)]
enum Dest {
    Local(u16),
    Remote(Target),
}

/// Verifies the orchestrator-signed grant token and the local allowlist. A local service wins over a
/// pushed target of the same name.
fn authorize(key: &ed25519_dalek::VerifyingKey, allow: &Allow, token: &str) -> Result<(GrantClaims, Dest)> {
    let c = verify_grant(key, token, now())?;
    if c.node_id != allow.node_id {
        bail!("grant is for node {}", c.node_id);
    }
    if let Some(port) = allow.services.get(&c.service) {
        return Ok((c, Dest::Local(*port)));
    }
    match allow.targets.get(&c.service) {
        Some(_) if allow.networks.is_empty() => bail!("network targets are off on this node (allow_networks is empty)"),
        Some(t) => {
            let t = t.clone();
            Ok((c, Dest::Remote(t)))
        }
        None => bail!("service {:?} is not exposed on this node", c.service),
    }
}

/// Resolves the target and dials the first address inside allow_networks. The address checked is the
/// one dialed, so DNS cannot move a target outside the allowlist.
async fn dial(t: &Target, networks: &[String]) -> Result<TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((t.host.as_str(), t.port)).await?.collect();
    let allowed: Vec<_> = addrs.iter().filter(|a| in_networks(a.ip(), networks)).collect();
    if allowed.is_empty() {
        let ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
        bail!("{} ({}) is outside this node's allow_networks", t.host, ips.join(", "));
    }
    let mut last = anyhow::anyhow!("no address");
    for a in allowed {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = anyhow::anyhow!("{a}: {e}"),
            Err(_) => last = anyhow::anyhow!("{a}: timed out"),
        }
    }
    Err(last)
}

fn access_log(path: &Path, entry: serde_json::Value) {
    eprintln!("access {entry}");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = writeln!(f, "{entry}");
    }
}

fn refusal(e: String) -> StreamReply {
    StreamReply { ok: false, error: Some(e), signature: None }
}

async fn handle_stream<S>(mut s: S, key: &ed25519_dalek::VerifyingKey, allow: &Allow, ssh_key: &ed25519_dalek::SigningKey, log: &Path) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let open: StreamOpen = tokio::time::timeout(Duration::from_secs(10), read_msg(&mut s)).await??;
    let (claims, dest) = match authorize(key, allow, &open.token) {
        Ok(v) => v,
        Err(e) => {
            access_log(log, serde_json::json!({"at": now(), "ok": false, "error": format!("{e:#}")}));
            write_msg(&mut s, &refusal(format!("{e:#}"))).await?;
            return Ok(());
        }
    };
    // a signature for an SSH-target login: only for SSH targets, only over a userauth request for our key
    if let Some(data) = open.sign {
        let data = B64.decode(data).unwrap_or_default();
        let ok = matches!(&dest, Dest::Remote(t) if t.kind == "ssh") && is_userauth_request(&data, &ssh_key_blob(ssh_key));
        access_log(log, serde_json::json!({"at": now(), "ok": ok, "grant": claims.grant_id, "user": claims.user, "service": claims.service, "op": "ssh-sign"}));
        let reply = if ok {
            StreamReply { ok: true, error: None, signature: Some(B64.encode(ssh_key.sign(&data).to_bytes())) }
        } else {
            refusal(format!("refusing to sign for {:?}: not an SSH login to an SSH target", claims.service))
        };
        write_msg(&mut s, &reply).await?;
        return Ok(());
    }
    let (conn, to) = match &dest {
        Dest::Local(port) => (TcpStream::connect(("127.0.0.1", *port)).await.map_err(anyhow::Error::from), format!("127.0.0.1:{port}")),
        Dest::Remote(t) => (dial(t, &allow.networks).await, format!("{}:{}", t.host, t.port)),
    };
    let mut upstream = match conn {
        Ok(t) => t,
        Err(e) => {
            access_log(log, serde_json::json!({"at": now(), "ok": false, "grant": claims.grant_id, "to": to, "error": format!("{e:#}")}));
            write_msg(&mut s, &refusal(format!("connect {to}: {e:#}"))).await?;
            return Ok(());
        }
    };
    access_log(log, serde_json::json!({"at": now(), "ok": true, "grant": claims.grant_id, "user": claims.user, "service": claims.service, "to": to}));
    write_msg(&mut s, &StreamReply { ok: true, error: None, signature: None }).await?;
    let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
    let _ = s.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use orbital_proto::sign_grant;

    fn claims(node: &str, svc: &str) -> GrantClaims {
        GrantClaims { grant_id: "g1".into(), node_id: node.into(), service: svc.into(), user: "alice".into(), exp: now() + 60 }
    }

    #[test]
    fn csr_per_key_algorithm() {
        for alg in ["ml-dsa-65", "ecdsa-p256", ""] {
            let (key, csr) = new_csr(alg).unwrap();
            assert!(key.contains("PRIVATE KEY") && csr.contains("CERTIFICATE REQUEST"), "{alg}");
        }
        assert!(new_csr("rsa-1024").is_err());
    }

    #[test]
    fn renewal_window() {
        assert!(!renewal_due(30 * 86400, 0), "fresh 30d cert");
        assert!(renewal_due(30 * 86400, 21 * 86400), "9 days left");
        assert!(renewal_due(0, 86400), "already expired");
    }

    fn allow() -> Allow {
        Allow {
            node_id: "n1".into(),
            services: [("ssh".to_string(), 22)].into(),
            targets: [("switch".to_string(), Target { kind: "ssh".into(), host: "127.0.0.1".into(), port: 1 }),
                      ("ssh".to_string(), Target { kind: "ssh".into(), host: "10.9.9.9".into(), port: 22 })].into(),
            networks: vec!["127.0.0.0/8".into()],
        }
    }

    #[test]
    fn local_allowlist_and_node_binding() {
        let k = SigningKey::from_bytes(&[1; 32]);
        let vk = k.verifying_key();
        let a = allow();
        assert_eq!(authorize(&vk, &a, &sign_grant(&k, &claims("n1", "ssh"))).unwrap().1, Dest::Local(22), "local service wins over a pushed target");
        assert!(matches!(authorize(&vk, &a, &sign_grant(&k, &claims("n1", "switch"))).unwrap().1, Dest::Remote(_)));
        assert!(authorize(&vk, &a, &sign_grant(&k, &claims("n1", "postgres"))).is_err());
        assert!(authorize(&vk, &a, &sign_grant(&k, &claims("n2", "ssh"))).is_err());
        let off = Allow { networks: vec![], ..allow() };
        assert!(authorize(&vk, &off, &sign_grant(&k, &claims("n1", "switch"))).is_err(), "targets need allow_networks");
    }

    #[tokio::test]
    async fn targets_outside_allow_networks_are_never_dialed() {
        let t = Target { kind: "http".into(), host: "127.0.0.1".into(), port: 9 };
        let e = dial(&t, &["10.0.0.0/8".into()]).await.unwrap_err().to_string();
        assert!(e.contains("outside this node's allow_networks"), "{e}");
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let t = Target { port: l.local_addr().unwrap().port(), ..t };
        dial(&t, &["127.0.0.1/32".into()]).await.unwrap();
    }

    #[test]
    fn signs_only_userauth_requests_for_its_key() {
        let k = SigningKey::from_bytes(&[3; 32]);
        let blob = ssh_key_blob(&k);
        let req = |user: &[u8], key: &[u8], tail: &[u8]| {
            let mut d = vec![];
            ssh_string(&mut d, &[7; 32]);
            d.push(50);
            ssh_string(&mut d, user);
            ssh_string(&mut d, b"ssh-connection");
            ssh_string(&mut d, b"publickey");
            d.push(1);
            ssh_string(&mut d, b"ssh-ed25519");
            ssh_string(&mut d, key);
            d.extend(tail);
            d
        };
        assert!(is_userauth_request(&req(b"admin", &blob, b""), &blob));
        assert!(!is_userauth_request(&req(b"admin", &ssh_key_blob(&SigningKey::from_bytes(&[4; 32])), b""), &blob), "other key");
        assert!(!is_userauth_request(&req(b"admin", &blob, b"x"), &blob), "trailing data");
        assert!(!is_userauth_request(b"git commit payload", &blob));
        assert!(ssh_public_key(&k, "n1").starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    }

    async fn exchange(open: StreamOpen, log: &Path) -> StreamReply {
        let k = SigningKey::from_bytes(&[1; 32]);
        let (mut orch, agent_side) = tokio::io::duplex(4096);
        let vk = k.verifying_key();
        let log = log.to_path_buf();
        let task = tokio::spawn(async move { handle_stream(agent_side, &vk, &allow(), &SigningKey::from_bytes(&[3; 32]), &log).await });
        write_msg(&mut orch, &open).await.unwrap();
        let reply = read_msg(&mut orch).await.unwrap();
        task.await.unwrap().unwrap();
        reply
    }

    #[tokio::test]
    async fn forged_stream_is_refused_and_logged() {
        let forger = SigningKey::from_bytes(&[2; 32]);
        let log = std::env::temp_dir().join(format!("orbital-access-{}.log", std::process::id()));
        let reply = exchange(StreamOpen { token: sign_grant(&forger, &claims("n1", "ssh")), sign: None }, &log).await;
        assert!(!reply.ok);
        assert!(reply.error.unwrap().contains("signature"));
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(logged.contains("\"ok\":false") && logged.contains("signature"));
        // the node key signs nothing but SSH-target logins
        let k = SigningKey::from_bytes(&[1; 32]);
        let junk = Some(B64.encode(b"anything"));
        let reply = exchange(StreamOpen { token: sign_grant(&k, &claims("n1", "switch")), sign: junk.clone() }, &log).await;
        assert!(!reply.ok && reply.signature.is_none());
        let reply = exchange(StreamOpen { token: sign_grant(&k, &claims("n1", "ssh")), sign: junk }, &log).await;
        assert!(!reply.ok && reply.signature.is_none(), "local ssh never uses the node key");
        let _ = std::fs::remove_file(log);
    }
}

//! Agent-facing mTLS listener: enrollment, handshake deny list, yamux tunnel registry, control stream.

use crate::{replica_urls, App, AppRef};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use orbital_proto::{mux, read_msg, sha256_hex, sign_grant, write_msg, Control, GrantClaims, Hello, HelloReply, StreamOpen, StreamReply, Target};
use serde_json::json;
use std::{collections::BTreeMap, sync::atomic::{AtomicU64, Ordering}, time::Duration};
use tokio::{net::TcpListener, time::timeout};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct Tunnel {
    pub mux: mux::Mux,
    pub conn_id: u64,
    pub cancel: CancellationToken,
    /// messages to write on the node's control stream
    pub ctrl: tokio::sync::mpsc::Sender<Control>,
    pub arch: String,
    /// the agent understands `Control::Targets` (agents that predate network targets would drop the tunnel)
    pub targets: bool,
}

static CONN_ID: AtomicU64 = AtomicU64::new(1);

pub async fn serve(app: AppRef) {
    if let Err(e) = serve_inner(app).await {
        tracing::error!("agent listener died: {e:#}");
        std::process::exit(1);
    }
}

async fn serve_inner(app: AppRef) -> Result<()> {
    let acceptor = TlsAcceptor::from(crate::keys::agent_tls(&app.keys, &app.cfg.tls_sans)?);
    let listener = TcpListener::bind(&app.cfg.agent_listen).await?;
    tracing::info!("agent tunnel listening on {}", app.cfg.agent_listen);
    loop {
        let (sock, peer) = listener.accept().await?;
        let (app, acceptor) = (app.clone(), acceptor.clone());
        tokio::spawn(async move {
            if let Err(e) = handle(app, acceptor, sock).await {
                tracing::info!("agent connection from {peer}: {e:#}");
            }
        });
    }
}

/// (node id from CN, hex serial)
fn cert_identity(der: &[u8]) -> Result<(Uuid, String)> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).map_err(|e| anyhow!("bad client cert: {e}"))?;
    let cn = cert.subject().iter_common_name().next().context("no CN")?.as_str().map_err(|e| anyhow!("{e}"))?;
    Ok((cn.parse()?, hex::encode(cert.raw_serial())))
}

async fn handle(app: AppRef, acceptor: TlsAcceptor, sock: tokio::net::TcpStream) -> Result<()> {
    let mut tls = timeout(Duration::from_secs(10), acceptor.accept(sock)).await??;
    let peer = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| c.to_vec());
    let hello: Hello = timeout(Duration::from_secs(10), read_msg(&mut tls)).await??;
    match hello {
        Hello::Enroll { join_token, csr_pem, name, labels, services } => {
            let reply = match enroll(&app, &join_token, &csr_pem, &name, &labels, &services).await {
                Ok(r) => r,
                Err(e) => {
                    app.audit("node.enroll_failed", "warn", None, json!({"name": name, "error": format!("{e:#}")})).await;
                    HelloReply::Error { msg: format!("{e:#}") }
                }
            };
            write_msg(&mut tls, &reply).await
        }
        Hello::Connect { version, arch, services, allow_networks, ssh_key } => {
            let der = peer.context("client certificate required")?;
            let (node_id, serial) = cert_identity(&der)?;
            let revoked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM revoked_certs WHERE serial = $1)")
                .bind(&serial)
                .fetch_one(&app.db)
                .await?;
            let known: Option<String> = sqlx::query_scalar(
                "UPDATE nodes SET last_seen = now(), version = $3, services = $4, arch = NULLIF($5, ''), allow_networks = $6, ssh_key = $7
                 WHERE id = $1 AND (cert_serial = $2 OR prev_serial = $2) RETURNING name",
            )
            .bind(node_id)
            .bind(&serial)
            .bind(&version)
            .bind(sqlx::types::Json(&services))
            .bind(&arch)
            .bind(allow_networks.as_ref().map(sqlx::types::Json))
            .bind(&ssh_key)
            .fetch_optional(&app.db)
            .await?;
            let name = match (revoked, known) {
                (false, Some(n)) => n,
                _ => {
                    app.audit("node.handshake_rejected", "warn", None, json!({"node_id": node_id, "serial": serial, "revoked": revoked})).await;
                    write_msg(&mut tls, &HelloReply::Error { msg: "certificate revoked or node removed".into() }).await?;
                    bail!("rejected node {node_id} (serial {serial})");
                }
            };
            write_msg(&mut tls, &HelloReply::Ok).await?;
            crate::update::on_connect(&app, node_id, &version).await;
            run_tunnel(app, tls, node_id, name, arch, allow_networks.is_some()).await
        }
    }
}

async fn enroll(
    app: &App,
    token: &str,
    csr: &str,
    name: &str,
    labels: &BTreeMap<String, String>,
    services: &BTreeMap<String, u16>,
) -> Result<HelloReply> {
    // "join" would be shadowed by /v1/nodes/join in the API
    if name.is_empty() || name.len() > 63 || name == "join" || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        bail!("invalid node name {name:?}");
    }
    let mut tx = app.db.begin().await?;
    let forced: Option<sqlx::types::Json<BTreeMap<String, String>>> = sqlx::query_scalar(
        "UPDATE join_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING labels",
    )
    .bind(sha256_hex(token.as_bytes()))
    .fetch_optional(&mut *tx)
    .await?;
    // labels pinned on the token (e.g. a team admin's team) win over what the installer reports
    let mut labels = labels.clone();
    labels.extend(forced.context("join token invalid, expired or already used")?.0);
    let labels = &labels;
    let node_id = Uuid::new_v4();
    let (cert_pem, serial, not_after) = app.keys.sign_agent_csr(csr, &node_id.to_string())?;
    sqlx::query(
        "INSERT INTO nodes (id, name, labels, services, cert_serial, cert_expires_at) VALUES ($1,$2,$3,$4,$5, to_timestamp($6))",
    )
    .bind(node_id)
    .bind(name)
    .bind(sqlx::types::Json(labels))
    .bind(sqlx::types::Json(services))
    .bind(&serial)
    .bind(not_after as f64)
    .execute(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => anyhow!("a node named {name:?} already exists"),
        e => e.into(),
    })?;
    tx.commit().await?;
    app.audit("node.enrolled", "info", None, json!({"node": name, "node_id": node_id, "labels": labels, "services": services})).await;
    Ok(HelloReply::Enrolled {
        node_id: node_id.to_string(),
        cert_pem,
        ca_pem: app.keys.ca_pem.clone(),
        grant_key: hex::encode(app.keys.grant_key.verifying_key().as_bytes()),
        ssh_ca: app.keys.ssh_node_ca.public_key().to_openssh()?,
        not_after,
    })
}

async fn run_tunnel<T>(app: AppRef, io: T, node_id: Uuid, name: String, arch: String, targets: bool) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (m, mut inbound) = mux::spawn(io, mux::Mode::Server);
    let conn_id = CONN_ID.fetch_add(1, Ordering::Relaxed);
    let cancel = CancellationToken::new();
    let (ctrl, mut ctrl_rx) = tokio::sync::mpsc::channel(4);
    let t = Tunnel { mux: m.clone(), conn_id, cancel: cancel.clone(), ctrl, arch: arch.clone(), targets };
    if let Some(old) = app.tunnels.lock().await.insert(node_id, t) {
        old.cancel.cancel();
    }
    tracing::info!("node {name} ({node_id}) connected");
    let res = control(&app, &mut inbound, &mut ctrl_rx, node_id, &arch, targets, &cancel).await;
    {
        let mut t = app.tunnels.lock().await;
        if t.get(&node_id).map(|t| t.conn_id) == Some(conn_id) {
            t.remove(&node_id);
        }
    }
    tracing::info!("node {name} disconnected: {res:?}");
    res
}

async fn control(
    app: &AppRef,
    inbound: &mut tokio::sync::mpsc::UnboundedReceiver<mux::Stream>,
    outbox: &mut tokio::sync::mpsc::Receiver<Control>,
    node_id: Uuid,
    arch: &str,
    targets: bool,
    cancel: &CancellationToken,
) -> Result<()> {
    let ctrl = timeout(Duration::from_secs(10), inbound.recv()).await?.context("no control stream")?;
    let (mut r, mut w) = tokio::io::split(ctrl);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Control>>(8);
    tokio::spawn(async move {
        loop {
            let m = read_msg::<_, Control>(&mut r).await;
            let stop = m.is_err();
            if tx.send(m).await.is_err() || stop {
                break;
            }
        }
    });
    write_msg(&mut w, &Control::Replicas { urls: replica_urls(app).await }).await?;
    if targets {
        let t: sqlx::types::Json<BTreeMap<String, Target>> = sqlx::query_scalar("SELECT targets FROM nodes WHERE id = $1").bind(node_id).fetch_one(&app.db).await?;
        write_msg(&mut w, &Control::Targets { targets: t.0 }).await?;
    }
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => bail!("tunnel cancelled"),
            _ = tick.tick() => write_msg(&mut w, &Control::Replicas { urls: replica_urls(app).await }).await?,
            Some(c) = outbox.recv() => write_msg(&mut w, &c).await?,
            // besides the control stream the agent only opens update downloads
            s = inbound.recv() => {
                let s = s.context("connection closed")?;
                let (app, arch) = (app.clone(), arch.to_string());
                tokio::spawn(async move {
                    if let Err(e) = crate::update::serve_fetch(app, s, arch).await {
                        tracing::warn!("agent stream: {e:#}");
                    }
                });
            }
            m = rx.recv() => match m.context("control closed")?? {
                Control::Heartbeat => {
                    sqlx::query("UPDATE nodes SET last_seen = now() WHERE id = $1").bind(node_id).execute(&app.db).await?;
                }
                Control::Renew { csr_pem } => {
                    let (cert_pem, serial, not_after) = app.keys.sign_agent_csr(&csr_pem, &node_id.to_string())?;
                    sqlx::query("UPDATE nodes SET prev_serial = cert_serial, cert_serial = $2, cert_expires_at = to_timestamp($3) WHERE id = $1")
                        .bind(node_id).bind(&serial).bind(not_after as f64).execute(&app.db).await?;
                    app.audit("node.cert_rotated", "info", None, json!({"node_id": node_id, "serial": serial})).await;
                    write_msg(&mut w, &Control::Renewed { cert_pem, not_after }).await?;
                }
                Control::UpdateFailed { error } => crate::update::on_failed(app, node_id, &error).await,
                Control::SshKey { public_key } => {
                    let name: Option<String> = sqlx::query_scalar("UPDATE nodes SET ssh_key = $2 WHERE id = $1 RETURNING name")
                        .bind(node_id).bind(&public_key).fetch_optional(&app.db).await?;
                    app.audit("node.ssh_key_rotated", "warn", None, json!({"node": name, "node_id": node_id, "ssh_key": public_key})).await;
                }
                other => tracing::debug!("ignoring control message {other:?}"),
            },
        }
    }
}

/// Re-sends every local tunnel's node its targets (after a change on any replica, and periodically).
pub async fn push_targets(app: &App) -> Result<()> {
    let tunnels: Vec<(Uuid, tokio::sync::mpsc::Sender<Control>)> =
        app.tunnels.lock().await.iter().filter(|(_, t)| t.targets).map(|(id, t)| (*id, t.ctrl.clone())).collect();
    if tunnels.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = tunnels.iter().map(|t| t.0).collect();
    let rows: Vec<(Uuid, sqlx::types::Json<BTreeMap<String, Target>>)> =
        sqlx::query_as("SELECT id, targets FROM nodes WHERE id = ANY($1)").bind(&ids).fetch_all(&app.db).await?;
    for (id, targets) in rows {
        if let Some((_, ctrl)) = tunnels.iter().find(|t| t.0 == id) {
            let _ = ctrl.try_send(Control::Targets { targets: targets.0 }); // full outbox: the next push catches up
        }
    }
    Ok(())
}

async fn open(app: &App, node_id: Uuid, claims: &GrantClaims, sign: Option<String>) -> Result<(mux::Stream, StreamReply)> {
    let m = app
        .tunnels
        .lock()
        .await
        .get(&node_id)
        .map(|t| t.mux.clone())
        .context("node is not connected to this replica")?;
    let mut s = m.open().await?;
    write_msg(&mut s, &StreamOpen { token: sign_grant(&app.keys.grant_key, claims), sign }).await?;
    let r: StreamReply = timeout(Duration::from_secs(10), read_msg(&mut s)).await??;
    if !r.ok {
        bail!("agent refused stream: {}", r.error.clone().unwrap_or_default());
    }
    Ok((s, r))
}

/// Opens a data stream to `service` on a node, authorized by a freshly signed grant token.
pub async fn open_stream(app: &App, node_id: Uuid, claims: GrantClaims) -> Result<mux::Stream> {
    Ok(open(app, node_id, &claims, None).await?.0)
}

/// Has the node sign an SSH userauth request with its node SSH key (for an SSH network target login).
/// Returns the raw Ed25519 signature.
pub async fn ssh_sign(app: &App, node_id: Uuid, claims: &GrantClaims, data: &[u8]) -> Result<Vec<u8>> {
    let (_, r) = open(app, node_id, claims, Some(B64.encode(data))).await?;
    B64.decode(r.signature.context("agent sent no signature")?).context("bad signature encoding")
}

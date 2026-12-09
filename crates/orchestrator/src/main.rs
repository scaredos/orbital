mod accounts;
mod api;
mod apps;
mod auth;
mod keys;
mod policy;
mod rbac;
mod sftp;
mod ssh;
mod tunnel;
mod update;
mod web;

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Parser, Clone, Debug)]
#[command(name = "orbital-orchestrator", version)]
pub struct Config {
    #[arg(long, env = "ORBITAL_DATABASE_URL")]
    pub database_url: String,
    /// Public base URL (redirects, download links), e.g. https://orbital.example.com
    #[arg(long, env = "ORBITAL_PUBLIC_URL")]
    pub public_url: String,
    #[arg(long, env = "ORBITAL_LISTEN", default_value = "0.0.0.0:8443")]
    pub listen: String,
    #[arg(long, env = "ORBITAL_AGENT_LISTEN", default_value = "0.0.0.0:8444")]
    pub agent_listen: String,
    /// host:port agents use to reach THIS replica (advertised in the replica list)
    #[arg(long, env = "ORBITAL_AGENT_URL")]
    pub agent_url: String,
    #[arg(long, env = "ORBITAL_REPLICA_ID", default_value = "orchestrator")]
    pub replica_id: String,
    /// DNS names / IPs for the self-issued certs (comma separated)
    #[arg(long, env = "ORBITAL_TLS_SANS", value_delimiter = ',', default_value = "localhost")]
    pub tls_sans: Vec<String>,
    #[arg(long, env = "ORBITAL_TLS_CERT")]
    pub tls_cert: Option<String>,
    #[arg(long, env = "ORBITAL_TLS_KEY")]
    pub tls_key: Option<String>,
    /// Base domain for HTTPS apps: <service>.<apps_domain> reaches that service (needs a wildcard DNS record); unset = off
    #[arg(long, env = "ORBITAL_APPS_DOMAIN")]
    pub apps_domain: Option<String>,
    /// App services whose upstream speaks HTTPS (comma separated, e.g. `proxmox`); others get plain HTTP.
    /// The upstream certificate is not verified (see apps.rs).
    #[arg(long, env = "ORBITAL_APPS_TLS_UPSTREAMS", value_delimiter = ',')]
    pub apps_tls_upstreams: Vec<String>,
    #[arg(long, env = "ORBITAL_KEK_FILE")]
    pub kek_file: Option<String>,
    #[arg(long, env = "ORBITAL_KEK", hide_env_values = true)]
    pub kek: Option<String>,
    /// X.509 algorithm for the agent CA, used when it is first created (existing CAs keep theirs)
    #[arg(long, env = "ORBITAL_CA_ALGORITHM", value_enum, default_value = "ml-dsa-65")]
    pub ca_algorithm: keys::CaAlgorithm,
    #[arg(long, env = "ORBITAL_OIDC_ISSUER")]
    pub oidc_issuer: Option<String>,
    #[arg(long, env = "ORBITAL_OIDC_CLIENT_ID", default_value = "orbital")]
    pub oidc_client_id: String,
    #[arg(long, env = "ORBITAL_OIDC_CLIENT_SECRET", hide_env_values = true)]
    pub oidc_client_secret: Option<String>,
    #[arg(long, env = "ORBITAL_OIDC_GROUPS_CLAIM", default_value = "groups")]
    pub oidc_groups_claim: String,
    /// Scopes requested besides `openid`. `offline_access` is what makes most IdPs (Okta, Entra) issue the
    /// refresh token live revocation depends on; drop it for an IdP that rejects it (Google, Keycloak
    /// users without the offline_access role).
    #[arg(long, env = "ORBITAL_OIDC_SCOPES", value_delimiter = ',', default_value = "email,profile,offline_access")]
    pub oidc_scopes: Vec<String>,
    /// Header carrying the real client address when the portal sits behind a reverse proxy, e.g.
    /// x-forwarded-for (its last entry is used). Only set it if clients cannot reach the orchestrator directly.
    #[arg(long, env = "ORBITAL_CLIENT_IP_HEADER")]
    pub client_ip_header: Option<String>,
    /// Delete ended sessions, their recordings, old grants and audit events after this many days; 0 = keep forever
    #[arg(long, env = "ORBITAL_RETENTION_DAYS", default_value = "0")]
    pub retention_days: i64,
    /// OIDC group bound to the built-in admin role at startup
    #[arg(long, env = "ORBITAL_ADMIN_GROUP", default_value = "orbital-admins")]
    pub admin_group: String,
    /// Break-glass local admin password (user "admin"); unset = disabled
    #[arg(long, env = "ORBITAL_ADMIN_PASSWORD", hide_env_values = true)]
    pub admin_password: Option<String>,
    #[arg(long, env = "ORBITAL_WEBHOOK_URL")]
    pub webhook_url: Option<String>,
    #[arg(long, env = "ORBITAL_WEBHOOK_SECRET", hide_env_values = true, default_value = "")]
    pub webhook_secret: String,
    #[arg(long, env = "ORBITAL_DATA_DIR", default_value = "/var/lib/orbital")]
    pub data_dir: String,
    /// Directory holding stock agent binaries named orbital-agent-<arch>
    #[arg(long, env = "ORBITAL_AGENT_DIR", default_value = "/usr/share/orbital/agents")]
    pub agent_dir: String,
    #[arg(long, env = "ORBITAL_RECHECK_SECS", default_value = "60")]
    pub recheck_secs: u64,
    #[arg(long, env = "ORBITAL_STALE_DAYS", default_value = "7")]
    pub stale_days: i64,
    /// Opt-in auto-update: nodes carrying all of these labels (k=v,k=v) get the bundled agent release
    #[arg(long, env = "ORBITAL_AUTO_UPDATE_LABELS")]
    pub auto_update_labels: Option<String>,
    /// UTC hours during which auto-update may start rollouts, e.g. 2-4 (02:00-03:59) or 22-2
    #[arg(long, env = "ORBITAL_AUTO_UPDATE_HOURS", default_value = "2-4")]
    pub auto_update_hours: String,
}

pub struct App {
    pub cfg: Config,
    pub db: PgPool,
    pub keys: keys::Keys,
    pub oidc: Option<auth::Oidc>,
    pub http: reqwest::Client,
    pub tunnels: Mutex<HashMap<Uuid, tunnel::Tunnel>>,
    pub live: Mutex<HashMap<Uuid, ssh::Live>>,
}

pub type AppRef = Arc<App>;

impl App {
    /// One audit pipeline: Postgres row + JSON line on stdout + HMAC-signed webhook.
    /// Returns false when the Postgres row could not be written (the other two sinks are still tried).
    pub async fn audit(&self, kind: &str, severity: &str, actor: Option<&str>, data: Value) -> bool {
        let at = chrono::Utc::now();
        let stored = sqlx::query("INSERT INTO audit_events (at, kind, severity, actor, data) VALUES ($1,$2,$3,$4,$5)")
            .bind(at)
            .bind(kind)
            .bind(severity)
            .bind(actor)
            .bind(&data)
            .execute(&self.db)
            .await
            .inspect_err(|e| tracing::error!("audit insert failed: {e}"))
            .is_ok();
        let event = json!({"at": at, "kind": kind, "severity": severity, "actor": actor, "data": data, "replica": self.cfg.replica_id});
        println!("{}", json!({"audit": event}));
        if let Some(url) = &self.cfg.webhook_url {
            let body = event.to_string();
            let sig = webhook_sig(&self.cfg.webhook_secret, body.as_bytes());
            let req = self
                .http
                .post(url)
                .header("content-type", "application/json")
                .header("x-orbital-signature", format!("sha256={sig}"))
                .header("x-orbital-event", kind)
                .body(body);
            tokio::spawn(async move {
                if let Err(e) = req.send().await.and_then(|r| r.error_for_status()) {
                    tracing::warn!("webhook delivery failed: {e}");
                }
            });
        }
        stored
    }

    /// Tell every replica something changed (policy, users, grants, nodes) so live sessions get re-checked.
    pub async fn notify_change(&self) {
        let _ = sqlx::query("SELECT pg_notify('orbital_changes', '')").execute(&self.db).await;
    }
}

pub fn webhook_sig(secret: &str, body: &[u8]) -> String {
    use hmac::Mac;
    let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    m.update(body);
    hex::encode(m.finalize().into_bytes())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,russh=warn".into()))
        .with_writer(std::io::stderr)
        .init();
    rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    let mut cfg = Config::parse();
    // compose passes unset vars as "": treat empty as absent (an empty break-glass password must never work)
    for v in [&mut cfg.admin_password, &mut cfg.webhook_url, &mut cfg.oidc_issuer, &mut cfg.oidc_client_secret, &mut cfg.tls_cert, &mut cfg.tls_key, &mut cfg.apps_domain, &mut cfg.kek_file, &mut cfg.kek, &mut cfg.client_ip_header, &mut cfg.auto_update_labels] {
        if v.as_deref() == Some("") {
            *v = None;
        }
    }
    cfg.apps_tls_upstreams.retain(|s| !s.trim().is_empty());

    if let Some(d) = &cfg.apps_domain {
        let portal_host = cfg.public_url.split("://").nth(1).unwrap_or("").split(['/', ':']).next().unwrap_or("");
        anyhow::ensure!(!portal_host.ends_with(&format!(".{d}")), "ORBITAL_PUBLIC_URL must not be under ORBITAL_APPS_DOMAIN ({d})");
    }
    if cfg.webhook_url.is_some() && cfg.webhook_secret.is_empty() {
        anyhow::bail!("ORBITAL_WEBHOOK_URL is set but ORBITAL_WEBHOOK_SECRET is empty: events would be signed with an empty key");
    }

    let db = connect_db(&cfg.database_url).await?;
    sqlx::migrate!("./migrations").run(&db).await.context("migrations")?;
    sqlx::query("INSERT INTO role_bindings (grp, role) VALUES ($1, 'admin'), ('orbital-local-admin', 'admin') ON CONFLICT DO NOTHING")
        .bind(&cfg.admin_group)
        .execute(&db)
        .await?;

    let kek = keys::Kek::load(cfg.kek_file.as_deref(), cfg.kek.as_deref())?;
    let keys = keys::Keys::load(&db, kek, cfg.ca_algorithm).await?;
    std::fs::create_dir_all(format!("{}/recordings", cfg.data_dir))?;
    // public half only: lets admins hand ca.pem to CLIs when the portal cert is self-issued
    std::fs::write(format!("{}/ca.pem", cfg.data_dir), keys.public_ca_pem())?;

    let oidc = match &cfg.oidc_issuer {
        Some(iss) => Some(auth::Oidc::discover(iss, &cfg).await?),
        None => {
            tracing::warn!("ORBITAL_OIDC_ISSUER not set: only break-glass admin login is available");
            None
        }
    };

    let app = Arc::new(App {
        http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build()?,
        cfg: cfg.clone(),
        db,
        keys,
        oidc,
        tunnels: Mutex::default(),
        live: Mutex::default(),
    });

    tokio::spawn(tunnel::serve(app.clone()));
    tokio::spawn(heartbeat_replica(app.clone()));
    tokio::spawn(ssh::recheck_loop(app.clone()));
    close_orphaned_sessions(&app).await;
    tokio::spawn(prune_loop(app.clone()));
    tokio::spawn(update::driver_loop(app.clone()));
    tokio::select! {
        r = api::serve(app.clone()) => r,
        _ = shutdown_signal() => {
            drain(&app).await;
            Ok(())
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn recording_path(app: &App, session: Uuid) -> String {
    format!("{}/recordings/{session}.cast", app.cfg.data_dir)
}

/// On SIGTERM: end every live session with a visible reason and wait (up to 10s) for each to write its
/// "ended" row and recording hash, so a restart never leaves sessions looking live.
async fn drain(app: &AppRef) {
    tracing::info!("shutting down: ending live sessions");
    let ids: Vec<Uuid> = app.live.lock().await.keys().copied().collect();
    for id in ids {
        ssh::kill(app, id, "orchestrator shutting down").await;
    }
    for _ in 0..50 {
        let open: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE replica = $1 AND ended_at IS NULL")
            .bind(&app.cfg.replica_id)
            .fetch_one(&app.db)
            .await
            .unwrap_or(0);
        if open == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Sessions this replica was relaying when it last died (crash, SIGKILL): close them and keep whatever
/// was recorded.
async fn close_orphaned_sessions(app: &App) {
    let ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM sessions WHERE replica = $1 AND ended_at IS NULL")
        .bind(&app.cfg.replica_id)
        .fetch_all(&app.db)
        .await
        .unwrap_or_default();
    for id in ids {
        let path = recording_path(app, id);
        let rec = std::fs::read(&path).ok().map(|b| (path, orbital_proto::sha256_hex(&b)));
        let _ = sqlx::query("UPDATE sessions SET ended_at = now(), end_reason = 'orchestrator restarted', recording_path = $2, recording_sha256 = $3 WHERE id = $1")
            .bind(id)
            .bind(rec.as_ref().map(|r| &r.0))
            .bind(rec.as_ref().map(|r| &r.1))
            .execute(&app.db)
            .await;
        app.audit("session.ended", "warn", None, json!({"session": id, "reason": "orchestrator restarted"})).await;
    }
}

async fn prune_loop(app: AppRef) {
    loop {
        if let Err(e) = prune(&app).await {
            tracing::warn!("prune failed: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

/// Hourly housekeeping. Spent login state always goes; audit history only when ORBITAL_RETENTION_DAYS is set.
async fn prune(app: &App) -> Result<()> {
    for q in [
        "DELETE FROM login_codes WHERE expires_at < now()",
        "DELETE FROM login_requests WHERE created_at < now() - interval '15 minutes'",
        "DELETE FROM api_tokens WHERE expires_at < now()",
        "DELETE FROM join_tokens WHERE expires_at < now() - interval '1 day'",
        // agent certs live 30 days, so a serial revoked longer ago can no longer authenticate anyway
        "DELETE FROM revoked_certs WHERE revoked_at < now() - interval '31 days'",
    ] {
        sqlx::query(q).execute(&app.db).await?;
    }
    let days = app.cfg.retention_days;
    if days <= 0 {
        return Ok(());
    }
    // recordings live on the replica that relayed the session, so each replica prunes its own
    let sessions: Vec<Uuid> = sqlx::query_scalar(
        "DELETE FROM sessions WHERE replica = $1 AND ended_at < now() - make_interval(days => $2) RETURNING id",
    )
    .bind(&app.cfg.replica_id)
    .bind(days as i32)
    .fetch_all(&app.db)
    .await?;
    for id in &sessions {
        let _ = std::fs::remove_file(recording_path(app, *id));
    }
    let grants = sqlx::query("DELETE FROM grants WHERE created_at < now() - make_interval(days => $1)").bind(days as i32).execute(&app.db).await?.rows_affected();
    let events = sqlx::query("DELETE FROM audit_events WHERE at < now() - make_interval(days => $1)").bind(days as i32).execute(&app.db).await?.rows_affected();
    if !sessions.is_empty() || grants > 0 || events > 0 {
        app.audit("retention.pruned", "info", None, json!({"days": days, "sessions": sessions.len(), "grants": grants, "audit_events": events})).await;
    }
    Ok(())
}

async fn connect_db(url: &str) -> Result<PgPool> {
    let mut last = None;
    for _ in 0..30 {
        match sqlx::postgres::PgPoolOptions::new().max_connections(20).connect(url).await {
            Ok(p) => return Ok(p),
            Err(e) => {
                tracing::info!("waiting for postgres: {e}");
                last = Some(e);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
    Err(last.unwrap().into())
}

async fn heartbeat_replica(app: AppRef) {
    loop {
        let _ = sqlx::query(
            "INSERT INTO replicas (id, agent_url, last_seen) VALUES ($1, $2, now())
             ON CONFLICT (id) DO UPDATE SET agent_url = $2, last_seen = now()",
        )
        .bind(&app.cfg.replica_id)
        .bind(&app.cfg.agent_url)
        .execute(&app.db)
        .await;
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
}

pub async fn replica_urls(app: &App) -> Vec<String> {
    let mut urls: Vec<String> =
        sqlx::query_scalar("SELECT agent_url FROM replicas WHERE last_seen > now() - interval '2 minutes' ORDER BY id")
            .fetch_all(&app.db)
            .await
            .unwrap_or_default();
    if !urls.contains(&app.cfg.agent_url) {
        urls.push(app.cfg.agent_url.clone());
    }
    urls
}

#[cfg(test)]
mod tests {
    #[test]
    fn webhook_signature_is_hmac_sha256() {
        // RFC 4231 test case 2
        assert_eq!(
            super::webhook_sig("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}

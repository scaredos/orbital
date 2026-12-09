//! HTTPS app access: `<service>.<apps_domain>` (or `<service>--<node>.<apps_domain>`) reverse-proxied
//! over the agent tunnel, HTTP/1.1 upstream, WebSocket upgrades and streaming bodies passed through.
//!
//! First visit: the app host sends the browser to the portal (`#app/<label>`), which asks for a reason,
//! creates a normal grant (policy, approval, break-glass as for SSH) and mints a single-use 60 s handoff
//! code. The app host trades the code for its own host-only cookie, so the portal cookie never reaches
//! an app. Every request re-checks the grant and policy and is audited; the app gets identity headers.

use crate::{
    auth::{self, cookie, err, random_token, ApiResult, User},
    policy, ssh::GRANT_SELECT, ssh::GrantRow, tunnel, App, AppRef,
};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chrono::Utc;
use ed25519_dalek::Signer;
use futures::StreamExt;
use hyper_util::rt::TokioIo;
use orbital_proto::{now, sha256_hex, GrantClaims};
use serde::Deserialize;
use serde_json::{json, Value};
use rustls::pki_types::{CertificateDer, ServerName};
use std::{collections::BTreeMap, sync::Arc, time::Instant};
use uuid::Uuid;

const APP_COOKIE: &str = "orbital_app";
const RETURN_COOKIE: &str = "orbital_app_return";
const HANDOFF_PATH: &str = "/.orbital/handoff";

/// The app label of `host` when it sits directly under the apps domain ("web" for web.apps.example.com:8443).
fn app_label(host: &str, domain: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host,
    };
    let label = host.strip_suffix(&domain.to_ascii_lowercase())?.strip_suffix('.')?;
    (!label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))).then(|| label.to_string())
}

fn request_host(req: &Request) -> Option<String> {
    req.headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.to_string())) // HTTP/2 :authority
}

/// Router layer: requests for an app host never reach the portal routes.
pub async fn route(State(app): State<AppRef>, req: Request, next: Next) -> Response {
    let label = app.cfg.apps_domain.as_deref().and_then(|d| app_label(&request_host(&req)?, d));
    match label {
        Some(label) => serve(&app, label, req).await.unwrap_or_else(IntoResponse::into_response),
        None => next.run(req).await,
    }
}

/// "https://<label>.<apps domain>[:port of the public URL]"
fn app_origin(app: &App, label: &str) -> String {
    let authority = app.cfg.public_url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let port = authority.rsplit_once(':').map(|(_, p)| format!(":{p}")).unwrap_or_default();
    format!("https://{label}.{}{port}", app.cfg.apps_domain.as_deref().unwrap_or(""))
}

fn set_cookie(name: &str, value: &str, path: &str, max_age: i64) -> (header::HeaderName, String) {
    (header::SET_COOKIE, format!("{name}={value}; HttpOnly; Secure; SameSite=Lax; Path={path}; Max-Age={max_age}"))
}

/// (node id, node name, labels, service) for an app label.
async fn resolve(app: &App, label: &str) -> ApiResult<(Uuid, String, BTreeMap<String, String>, String)> {
    let (service, node) = match label.split_once("--") {
        Some((s, n)) => (s, Some(n)),
        None => (label, None),
    };
    let rows: Vec<(Uuid, String, sqlx::types::Json<BTreeMap<String, String>>)> =
        // SSH targets are reached over SSH, never as a web app
        sqlx::query_as(
            "SELECT id, name, labels FROM nodes WHERE (services ? $1 OR (targets ? $1 AND targets->$1->>'kind' <> 'ssh'))
               AND ($2::text IS NULL OR lower(name) = $2) ORDER BY name", // host labels arrive lowercased
        )
            .bind(service)
            .bind(node)
            .fetch_all(&app.db)
            .await?;
    match rows.as_slice() {
        [(id, name, labels)] => Ok((*id, name.clone(), labels.0.clone(), service.to_string())),
        [] => Err(err(StatusCode::NOT_FOUND, format!("no node publishes a service named {service:?}"))),
        _ => Err(err(StatusCode::CONFLICT, format!("several nodes publish {service:?}; use {service}--<node> as the host name"))),
    }
}

fn check_policy(rules: &[policy::Rule], username: &str, groups: &[String], labels: &BTreeMap<String, String>, g: (&str, &str, bool)) -> Result<(), String> {
    let (service, login, emergency) = g;
    let req = policy::Request { username, groups, node_labels: labels, service, login, emergency, ssh: false };
    match policy::evaluate(rules, &req) {
        policy::Decision::Deny(why) => Err(why),
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------- portal side

#[derive(Deserialize)]
pub struct OpenReq {
    app: String,
}

/// Portal: `{url}` (handoff link to the app) when the user holds a usable grant for it,
/// else `{need_grant, node, service}` so the portal asks for a reason.
pub async fn open(State(app): State<AppRef>, user: User, Json(b): Json<OpenReq>) -> ApiResult<Json<Value>> {
    let domain = app.cfg.apps_domain.as_deref().ok_or_else(|| err(StatusCode::NOT_FOUND, "HTTPS apps are not configured"))?;
    let label = b.app.to_ascii_lowercase();
    let host = format!("{label}.{domain}");
    if app_label(&host, domain).as_deref() != Some(label.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, "bad app name"));
    }
    let (node_id, node, labels, service) = resolve(&app, &label).await?;
    let rules = crate::api::load_rules(&app).await?;
    let grant: Option<GrantRow> = sqlx::query_as(&format!(
        "{GRANT_SELECT} WHERE g.user_id = $1 AND g.node_id = $2 AND g.service = $3 AND g.status = 'approved' AND g.expires_at > now()
         ORDER BY g.created_at DESC LIMIT 1"
    ))
    .bind(user.id)
    .bind(node_id)
    .bind(&service)
    .fetch_optional(&app.db)
    .await?;
    let Some(g) = grant else {
        // a request nobody could approve is refused up front, like `orbital ssh`
        check_policy(&rules, &user.username, &user.groups, &labels, (&service, &user.username, true)).map_err(|w| err(StatusCode::FORBIDDEN, w))?;
        return Ok(Json(json!({"need_grant": true, "node": node, "service": service})));
    };
    check_policy(&rules, &user.username, &user.groups, &labels, (&g.service, &g.login, g.emergency)).map_err(|w| err(StatusCode::FORBIDDEN, w))?;
    let code = random_token("");
    sqlx::query("DELETE FROM app_tokens WHERE expires_at < now()").execute(&app.db).await?;
    sqlx::query("INSERT INTO app_tokens (token_hash, kind, grant_id, host, expires_at) VALUES ($1, 'handoff', $2, $3, now() + interval '60 seconds')")
        .bind(sha256_hex(code.as_bytes()))
        .bind(g.id)
        .bind(&host)
        .execute(&app.db)
        .await?;
    Ok(Json(json!({"url": format!("{}{HANDOFF_PATH}?code={code}", app_origin(&app, &label))})))
}

/// JWKS for verifying X-Orbital-JWT.
pub async fn jwks(State(app): State<AppRef>) -> Response {
    let pk = app.keys.app_jwt_key.verifying_key();
    let body = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "x": B64.encode(pk.as_bytes()), "kid": kid(&app), "alg": "EdDSA", "use": "sig"}]});
    ([(header::CACHE_CONTROL, "public, max-age=300")], Json(body)).into_response()
}

fn kid(app: &App) -> String {
    sha256_hex(app.keys.app_jwt_key.verifying_key().as_bytes())[..16].to_string()
}

// ---------------------------------------------------------------- app side

#[derive(sqlx::FromRow)]
struct Ctx {
    session_id: Uuid,
    grant_id: Uuid,
    status: String,
    service: String,
    login: String,
    emergency: bool,
    node_id: Uuid,
    node_name: String,
    labels: sqlx::types::Json<BTreeMap<String, String>>,
    user_id: Uuid,
    username: String,
    sub: Option<String>,
    email: Option<String>,
    groups: Vec<String>,
    disabled: bool,
    kill_requested: Option<String>,
    /// the network target's kind and address, when the service is one
    target: Option<sqlx::types::Json<orbital_proto::Target>>,
}

async fn lookup(app: &App, token: &str, host: &str) -> ApiResult<Option<Ctx>> {
    Ok(sqlx::query_as(
        "SELECT t.session_id, g.id AS grant_id, g.status, g.service, g.login, g.emergency, n.id AS node_id, n.name AS node_name,
                n.labels, u.id AS user_id, u.username, u.sub, u.email, u.groups, u.disabled, s.kill_requested,
                CASE WHEN n.services ? g.service THEN NULL ELSE n.targets->g.service END AS target
         FROM app_tokens t JOIN sessions s ON s.id = t.session_id JOIN grants g ON g.id = t.grant_id
         JOIN users u ON u.id = g.user_id JOIN nodes n ON n.id = g.node_id
         WHERE t.token_hash = $1 AND t.kind = 'cookie' AND t.host = $2 AND t.expires_at > now() AND s.ended_at IS NULL",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(host)
    .fetch_optional(&app.db)
    .await?)
}

async fn serve(app: &AppRef, label: String, req: Request) -> ApiResult<Response> {
    let host = format!("{label}.{}", app.cfg.apps_domain.as_deref().unwrap_or(""));
    if req.uri().path() == HANDOFF_PATH {
        return redeem(app, &label, &host, &req.into_parts().0).await;
    }
    let Some(token) = cookie(req.headers(), APP_COOKIE) else { return Ok(to_portal(app, &label, req.method(), req.uri())) };
    let Some(mut ctx) = lookup(app, &token, &host).await? else { return Ok(to_portal(app, &label, req.method(), req.uri())) };
    // groups come from the IdP: re-read them at most once per recheck period (one replica/request wins the claim)
    let claimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE users SET updated_at = now() WHERE id = $1 AND refresh_token IS NOT NULL AND updated_at < now() - make_interval(secs => $2) RETURNING id",
    )
    .bind(ctx.user_id)
    .bind(app.cfg.recheck_secs as f64)
    .fetch_optional(&app.db)
    .await?;
    if claimed.is_some() {
        match auth::refresh_user(app, ctx.user_id).await {
            Ok(_) => ctx = lookup(app, &token, &host).await?.ok_or_else(|| err(StatusCode::UNAUTHORIZED, "session ended"))?,
            Err(e) => tracing::warn!("IdP refresh for {} failed (keeping the session): {e:#}", ctx.username),
        }
    }
    let rules = crate::api::load_rules(app).await?;
    let why = match (&ctx.kill_requested, ctx.status.as_str(), ctx.disabled) {
        (Some(by), _, _) => Some(format!("killed by {by}")),
        (_, s, _) if s != "approved" => Some(format!("grant {s}")),
        (_, _, true) => Some("user disabled".into()),
        _ => check_policy(&rules, &ctx.username, &ctx.groups, &ctx.labels, (&ctx.service, &ctx.login, ctx.emergency))
            .err()
            .map(|w| format!("access revoked: {w}")),
    };
    let log = RequestLog::new(app, &ctx, &host, &req);
    if let Some(why) = why {
        end_session(app, ctx.session_id, &why).await?;
        log.finish(403, 0);
        return Err(err(StatusCode::FORBIDDEN, why));
    }
    proxy(app, ctx, host, req, log).await
}

/// No app session yet: remember where the user was going and send them to the portal.
fn portal_url(app: &App, label: &str) -> String {
    format!("{}/#app/{label}", app.cfg.public_url.trim_end_matches('/'))
}

fn to_portal(app: &App, label: &str, method: &axum::http::Method, uri: &axum::http::Uri) -> Response {
    let portal = portal_url(app, label);
    if method != axum::http::Method::GET {
        return err(StatusCode::UNAUTHORIZED, format!("no app session; open {portal} first")).into_response();
    }
    let back = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    (StatusCode::FOUND, [set_cookie(RETURN_COOKIE, &B64.encode(back), HANDOFF_PATH, 600), (header::LOCATION, portal)]).into_response()
}

async fn redeem(app: &AppRef, label: &str, host: &str, req: &axum::http::request::Parts) -> ApiResult<Response> {
    let code = req.uri.query().unwrap_or("").split('&').find_map(|kv| kv.strip_prefix("code=")).unwrap_or("");
    let grant: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM app_tokens WHERE token_hash = $1 AND kind = 'handoff' AND host = $2 AND expires_at > now() RETURNING grant_id",
    )
    .bind(sha256_hex(code.as_bytes()))
    .bind(host)
    .fetch_optional(&app.db)
    .await?;
    let g: GrantRow = match grant {
        Some(id) => sqlx::query_as(&format!("{GRANT_SELECT} WHERE g.id = $1")).bind(id).fetch_one(&app.db).await?,
        None => return Ok((StatusCode::FOUND, [(header::LOCATION, portal_url(app, label))]).into_response()), // stale or replayed link: start over
    };
    let Some(expires) = g.expires_at.filter(|e| g.status == "approved" && *e > Utc::now()) else {
        return Err(err(StatusCode::FORBIDDEN, format!("grant is {}", g.status)));
    };
    let sid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sessions (id, grant_id, user_id, node_id, node_name, username, login, protocol, replica, emergency)
         VALUES ($1,$2,$3,$4,$5,$6,$7,'https',$8,$9)",
    )
    .bind(sid)
    .bind(g.id)
    .bind(g.user_id)
    .bind(g.node_id)
    .bind(&g.node_name)
    .bind(&g.username)
    .bind(&g.login)
    .bind(&app.cfg.replica_id)
    .bind(g.emergency)
    .execute(&app.db)
    .await?;
    let token = random_token("orba_");
    sqlx::query("INSERT INTO app_tokens (token_hash, kind, grant_id, host, session_id, expires_at) VALUES ($1, 'cookie', $2, $3, $4, $5)")
        .bind(sha256_hex(token.as_bytes()))
        .bind(g.id)
        .bind(host)
        .bind(sid)
        .bind(expires)
        .execute(&app.db)
        .await?;
    app.audit("session.started", if g.emergency { "high" } else { "info" }, Some(&g.username),
        json!({"session": sid, "grant": g.id, "node": g.node_name, "app": host, "service": g.service, "reason": g.reason, "emergency": g.emergency, "protocol": "https"}))
        .await;
    // only same-host paths come back from the return cookie
    let back = cookie(&req.headers, RETURN_COOKIE)
        .and_then(|c| String::from_utf8(B64.decode(c).ok()?).ok())
        .filter(|p| p.starts_with('/') && !p.starts_with("//") && !p.contains('\\'))
        .unwrap_or_else(|| "/".into());
    let ttl = (expires - Utc::now()).num_seconds().max(1);
    let mut resp = (StatusCode::FOUND, [(header::LOCATION, back)]).into_response();
    for (k, v) in [set_cookie(APP_COOKIE, &token, "/", ttl), set_cookie(RETURN_COOKIE, "", HANDOFF_PATH, 0)] {
        resp.headers_mut().append(k, HeaderValue::from_str(&v).map_err(anyhow::Error::from)?);
    }
    Ok(resp)
}

async fn end_session(app: &App, sid: Uuid, why: &str) -> ApiResult<()> {
    sqlx::query("DELETE FROM app_tokens WHERE session_id = $1").bind(sid).execute(&app.db).await?;
    let n = sqlx::query("UPDATE sessions SET ended_at = now(), end_reason = $2 WHERE id = $1 AND ended_at IS NULL")
        .bind(sid)
        .bind(why)
        .execute(&app.db)
        .await?
        .rows_affected();
    if n > 0 {
        app.audit("session.killed", "high", None, json!({"session": sid, "reason": why, "protocol": "https"})).await;
    }
    Ok(())
}

/// Ed25519-signed JWT: who the request is from, valid for 60 s, audience = the app host.
fn identity_jwt(app: &App, ctx: &Ctx, aud: &str) -> String {
    let t = now();
    let header = json!({"alg": "EdDSA", "typ": "JWT", "kid": kid(app)});
    let claims = json!({
        "iss": app.cfg.public_url.trim_end_matches('/'), "aud": aud,
        "sub": ctx.sub.as_deref().unwrap_or(&ctx.username), "preferred_username": ctx.username,
        "email": ctx.email, "groups": ctx.groups, "iat": t, "exp": t + 60,
    });
    let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(claims.to_string()));
    let sig = app.keys.app_jwt_key.sign(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

const HOP_BY_HOP: &[&str] = &["connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"];

fn strip_hop_by_hop(h: &mut HeaderMap, upgrade: bool) {
    for name in HOP_BY_HOP {
        if !(upgrade && (*name == "connection" || *name == "upgrade")) {
            h.remove(*name);
        }
    }
}

/// Inbound identity headers and Orbital's own cookies never reach the app.
fn sanitize_request(h: &mut HeaderMap, upgrade: bool) {
    strip_hop_by_hop(h, upgrade);
    let ours: Vec<_> = h.keys().filter(|k| k.as_str().starts_with("x-orbital-")).cloned().collect();
    for k in ours {
        h.remove(k);
    }
    // HTTP/2 may split cookies over several headers; HTTP/1 upstream wants one
    let kept: Vec<String> = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|kv| !kv.is_empty() && !kv.starts_with("orbital_"))
        .map(str::to_string)
        .collect();
    h.remove(header::COOKIE);
    if let Ok(v) = HeaderValue::from_str(&kept.join("; ")) {
        if !kept.is_empty() {
            h.insert(header::COOKIE, v);
        }
    }
}

async fn send_upstream<T>(io: T, req: Request) -> anyhow::Result<Response<hyper::body::Incoming>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut send, conn) = hyper::client::conn::http1::Builder::new().handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(send.send_request(req).await?)
}

/// TLS to an HTTPS upstream (e.g. Proxmox on :8006, a BMC on a network target). The hop runs inside the
/// agent's mTLS tunnel to the node's localhost or a device on its network, which almost always carry a
/// self-signed certificate, so the certificate is not verified; signatures still are, so the session keys
/// are the upstream's.
// ponytail: no verification of the upstream cert; add a per-service CA/fingerprint pin if the node's
// network can't be trusted.
fn upstream_tls() -> Arc<rustls::ClientConfig> {
    static CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    CFG.get_or_init(|| {
        let provider = rustls::crypto::CryptoProvider::get_default().cloned().expect("crypto provider installed in main");
        let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider)))
            .with_no_client_auth();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(c)
    })
    .clone()
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn proxy(app: &AppRef, ctx: Ctx, host: String, mut req: Request, log: RequestLog) -> ApiResult<Response> {
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let down_version = req.version(); // answer in the client's HTTP version, whatever the app spoke
    let down_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    sanitize_request(&mut parts.headers, upgrade);
    let h = &mut parts.headers;
    let full_host = request_host_parts(&parts.uri, h).unwrap_or_else(|| host.clone());
    h.insert(header::HOST, HeaderValue::from_str(&full_host).map_err(anyhow::Error::from)?);
    for (k, v) in [
        ("x-orbital-jwt", identity_jwt(app, &ctx, &host)),
        ("x-orbital-user", ctx.username.clone()),
        ("x-orbital-email", ctx.email.clone().unwrap_or_default()),
        ("x-forwarded-proto", "https".into()),
        ("x-forwarded-host", full_host.clone()),
    ] {
        h.insert(k, HeaderValue::from_str(&v).map_err(anyhow::Error::from)?);
    }
    // upstream speaks origin-form HTTP/1.1
    parts.uri = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").parse().map_err(anyhow::Error::from)?;
    parts.version = axum::http::Version::HTTP_11;

    let claims = GrantClaims {
        grant_id: ctx.grant_id.to_string(),
        node_id: ctx.node_id.to_string(),
        service: ctx.service.clone(),
        user: ctx.username.clone(),
        exp: now() + 60,
    };
    // ponytail: one tunnel stream per request, no upstream connection pooling
    let upstream = async {
        let stream = tunnel::open_stream(app, ctx.node_id, claims).await?;
        let req = Request::from_parts(parts, body);
        let target = ctx.target.as_ref().map(|t| &t.0);
        if target.is_some_and(|t| t.kind == "https") || app.cfg.apps_tls_upstreams.iter().any(|s| s.eq_ignore_ascii_case(&ctx.service)) {
            let name = ServerName::try_from(target.map_or("localhost", |t| t.host.as_str()).to_string())?;
            let tls = tokio_rustls::TlsConnector::from(upstream_tls()).connect(name, stream).await?;
            send_upstream(tls, req).await
        } else {
            let r = send_upstream(stream, req).await?;
            // an HTTPS-only app (Proxmox) answers plain HTTP with a redirect to https://<this host>: say so, don't loop
            let to_https_here = r.headers().get(header::LOCATION).and_then(|l| l.to_str().ok()).and_then(|l| l.strip_prefix("https://"))
                .and_then(|l| l.split(['/', ':']).next())
                .is_some_and(|h| h.eq_ignore_ascii_case(&host));
            if r.status().is_redirection() && to_https_here {
                anyhow::bail!("the app only speaks HTTPS; add {:?} to ORBITAL_APPS_TLS_UPSTREAMS", ctx.service);
            }
            Ok(r)
        }
    };
    let mut resp = match upstream.await {
        Ok(r) => r,
        Err(e) => {
            log.finish(502, 0);
            return Err(err(StatusCode::BAD_GATEWAY, format!("{}: {e:#}", ctx.node_name)));
        }
    };
    let status = resp.status();
    if status == StatusCode::SWITCHING_PROTOCOLS {
        let up_upgrade = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            let (Some(Ok(down)), Ok(up)) = (match down_upgrade { Some(d) => Some(d.await), None => None }, up_upgrade.await) else {
                return log.finish(101, 0);
            };
            let n = tokio::io::copy_bidirectional(&mut TokioIo::new(down), &mut TokioIo::new(up)).await.map(|(a, b)| a + b).unwrap_or(0);
            log.finish(101, n);
        });
        let (mut parts, _) = resp.into_parts();
        parts.version = down_version;
        return Ok(Response::from_parts(parts, Body::empty()));
    }
    let (mut parts, body) = resp.into_parts();
    parts.version = down_version;
    strip_hop_by_hop(&mut parts.headers, false);
    let mut log = log;
    log.status = status.as_u16();
    let body = Body::new(body).into_data_stream().map(move |chunk| {
        let log = &mut log; // capture the whole log (not just log.bytes) so it lives as long as the body
        if let Ok(c) = &chunk {
            log.bytes += c.len() as u64;
        }
        chunk
    });
    // the stream (and with it the log entry) is dropped when the body ends or the client goes away
    Ok(Response::from_parts(parts, Body::from_stream(body)))
}

fn request_host_parts(uri: &axum::http::Uri, h: &HeaderMap) -> Option<String> {
    h.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string).or_else(|| uri.authority().map(|a| a.to_string()))
}

/// One `http.request` audit event (no bodies, no query strings), written when it is dropped:
/// after the response body ended (or the client went away), or right away via finish().
struct RequestLog {
    app: AppRef,
    user: String,
    data: Value,
    start: Instant,
    status: u16,
    bytes: u64,
}

impl RequestLog {
    fn new(app: &AppRef, ctx: &Ctx, host: &str, req: &Request) -> Self {
        RequestLog {
            app: app.clone(),
            user: ctx.username.clone(),
            data: json!({"session": ctx.session_id, "grant": ctx.grant_id, "node": ctx.node_name, "app": host,
                         "method": req.method().as_str(), "path": req.uri().path()}),
            start: Instant::now(),
            status: 0,
            bytes: 0,
        }
    }
    fn finish(mut self, status: u16, bytes: u64) {
        (self.status, self.bytes) = (status, bytes);
    }
}

impl Drop for RequestLog {
    fn drop(&mut self) {
        let mut data = std::mem::take(&mut self.data);
        data["status"] = json!(self.status);
        data["bytes"] = json!(self.bytes);
        data["duration_ms"] = json!(self.start.elapsed().as_millis() as u64);
        let (app, user) = (self.app.clone(), std::mem::take(&mut self.user));
        tokio::spawn(async move { app.audit("http.request", "info", Some(&user), data).await });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_hosts_and_request_sanitizing() {
        let d = "apps.example.com";
        assert_eq!(app_label("Web.Apps.Example.com:8443", d).as_deref(), Some("web"));
        assert_eq!(app_label("grafana--db1.apps.example.com", d).as_deref(), Some("grafana--db1"));
        for not_app in ["apps.example.com", "a.b.apps.example.com", "evilapps.example.com", "orbital.example.com", "x.apps.example.com.evil"] {
            assert_eq!(app_label(not_app, d), None, "{not_app}");
        }

        let mut h = HeaderMap::new();
        for (k, v) in [("x-orbital-user", "mallory"), ("X-Orbital-JWT", "forged"), ("connection", "close"), ("transfer-encoding", "chunked"),
                       ("cookie", "orbital_app=secret; theme=dark"), ("cookie", "orbital_session=s2; sid=1"), ("accept", "*/*")] {
            h.append(header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        sanitize_request(&mut h, false);
        assert!(h.keys().all(|k| !k.as_str().starts_with("x-orbital-")));
        assert!(!h.contains_key("connection") && !h.contains_key("transfer-encoding"));
        assert_eq!(h.get_all(header::COOKIE).iter().collect::<Vec<_>>(), ["theme=dark; sid=1"]);
        assert_eq!(h["accept"], "*/*");

        let mut ws = HeaderMap::new();
        ws.insert(header::CONNECTION, "Upgrade".parse().unwrap());
        ws.insert(header::UPGRADE, "websocket".parse().unwrap());
        sanitize_request(&mut ws, true);
        assert!(ws.contains_key(header::UPGRADE) && ws.contains_key(header::CONNECTION), "upgrades keep their handshake headers");
    }
}

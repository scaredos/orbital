//! Users and service accounts. A service account is a user without an SSO identity whose groups are set by
//! an admin; it signs in with a bearer token, so automation can drive the whole API.

use crate::{
    auth::{err, random_token, ApiResult, User},
    AppRef,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use orbital_proto::sha256_hex;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

pub const PREFIX: &str = "svc-";

fn admin(user: &User) -> ApiResult<()> {
    user.require("rbac:write")?;
    user.require_fresh()
}

pub async fn list_users(State(app): State<AppRef>, user: User) -> ApiResult<Json<Value>> {
    user.require("rbac:write")?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('username', u.username, 'email', u.email, 'groups', u.groups, 'disabled', u.disabled,
                'service', u.service, 'sso', u.sub IS NOT NULL, 'created_at', u.created_at, 'updated_at', u.updated_at,
                'devices', (SELECT count(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL))
         FROM users u ORDER BY u.username",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct TokenOpts {
    #[serde(default = "ninety")]
    ttl_days: i64,
    /// may pass step-up checks (policy, RBAC, approvals, rollouts)
    #[serde(default)]
    sensitive: bool,
}
fn ninety() -> i64 {
    90
}

#[derive(Deserialize)]
pub struct CreateReq {
    name: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(flatten)]
    token: TokenOpts,
}

/// Replaces every token of the account with one new one.
async fn new_token(db: &mut sqlx::PgConnection, user_id: Uuid, o: &TokenOpts) -> ApiResult<(String, chrono::DateTime<chrono::Utc>)> {
    if !(1..=365).contains(&o.ttl_days) {
        return Err(err(StatusCode::BAD_REQUEST, "ttl_days must be 1-365"));
    }
    sqlx::query("DELETE FROM api_tokens WHERE user_id = $1").bind(user_id).execute(&mut *db).await?;
    let token = random_token("orbs_");
    let expires = sqlx::query_scalar(
        "INSERT INTO api_tokens (token_hash, user_id, expires_at, sensitive) VALUES ($1, $2, now() + make_interval(days => $3), $4) RETURNING expires_at",
    )
    .bind(sha256_hex(token.as_bytes()))
    .bind(user_id)
    .bind(o.ttl_days as i32)
    .bind(o.sensitive)
    .fetch_one(&mut *db)
    .await?;
    Ok((token, expires))
}

pub async fn create(State(app): State<AppRef>, user: User, Json(b): Json<CreateReq>) -> ApiResult<Json<Value>> {
    admin(&user)?;
    if b.name.is_empty() || b.name.len() > 48 || !b.name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(err(StatusCode::BAD_REQUEST, "name: 1-48 chars of [A-Za-z0-9-_.]"));
    }
    if b.groups.iter().any(|g| g.is_empty() || g.len() > 128) {
        return Err(err(StatusCode::BAD_REQUEST, "group names must be 1-128 chars"));
    }
    let username = format!("{PREFIX}{}", b.name);
    let mut tx = app.db.begin().await?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO users (id, username, groups, service, created_by) VALUES ($1, $2, $3, true, $4)")
        .bind(id)
        .bind(&username)
        .bind(&b.groups)
        .bind(&user.username)
        .execute(&mut *tx)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(d) if d.is_unique_violation() => err(StatusCode::CONFLICT, format!("user {username} already exists")),
            e => e.into(),
        })?;
    let (token, expires_at) = new_token(&mut tx, id, &b.token).await?;
    tx.commit().await?;
    app.audit(
        "service_account.created",
        "warn",
        Some(&user.username),
        json!({"account": username, "groups": b.groups, "sensitive": b.token.sensitive, "expires_at": expires_at}),
    )
    .await;
    Ok(Json(json!({"username": username, "token": token, "expires_at": expires_at, "sensitive": b.token.sensitive})))
}

pub async fn list(State(app): State<AppRef>, user: User) -> ApiResult<Json<Value>> {
    user.require("rbac:write")?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('username', u.username, 'groups', u.groups, 'disabled', u.disabled, 'created_by', u.created_by,
                'created_at', u.created_at,
                'tokens', (SELECT coalesce(jsonb_agg(jsonb_build_object('expires_at', t.expires_at, 'last_used', t.last_used,
                                                                        'sensitive', t.sensitive)), '[]')
                           FROM api_tokens t WHERE t.user_id = u.id AND t.expires_at > now()))
         FROM users u WHERE u.service ORDER BY u.username",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(Json(json!(rows)))
}

async fn account_id(app: &crate::App, username: &str) -> ApiResult<Uuid> {
    sqlx::query_scalar("SELECT id FROM users WHERE username = $1 AND service")
        .bind(username)
        .fetch_optional(&app.db)
        .await?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such service account"))
}

/// New token (the old ones stop working) and re-enable the account.
pub async fn rotate(State(app): State<AppRef>, user: User, Path(username): Path<String>, Json(o): Json<TokenOpts>) -> ApiResult<Json<Value>> {
    admin(&user)?;
    let id = account_id(&app, &username).await?;
    let mut tx = app.db.begin().await?;
    let (token, expires_at) = new_token(&mut tx, id, &o).await?;
    sqlx::query("UPDATE users SET disabled = false, updated_at = now() WHERE id = $1").bind(id).execute(&mut *tx).await?;
    tx.commit().await?;
    app.audit("service_account.token_rotated", "warn", Some(&user.username), json!({"account": username, "sensitive": o.sensitive, "expires_at": expires_at})).await;
    Ok(Json(json!({"username": username, "token": token, "expires_at": expires_at, "sensitive": o.sensitive})))
}

pub async fn delete(State(app): State<AppRef>, user: User, Path(username): Path<String>) -> ApiResult<Json<Value>> {
    admin(&user)?;
    let id = account_id(&app, &username).await?;
    sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(&app.db).await?;
    app.audit("service_account.deleted", "warn", Some(&user.username), json!({"account": username})).await;
    app.notify_change().await;
    Ok(Json(json!({"deleted": username})))
}

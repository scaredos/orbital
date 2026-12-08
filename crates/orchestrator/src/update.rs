//! Remote agent updates: the signed agent release bundled with this orchestrator, staged rollouts
//! (one canary node, then 10%, then the rest, halting on the first failure) and opt-in auto-update.
//!
//! The orchestrator only relays releases. Agents check the signature against a release key compiled
//! into them, so nothing here can push code the release key did not sign.

use crate::{
    auth::{err, ApiResult, User},
    App, AppRef,
};
use anyhow::Result;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Timelike, Utc};
use orbital_proto::{mux, read_msg, sha256_hex, version_lt, Control};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

/// A sent update that has not reconnected on the new version by then has failed (the agent rolls itself
/// back after 120s).
const HEALTH_SECS: i32 = 180;
type Labels = BTreeMap<String, String>;

pub struct Release {
    pub version: String,
    pub signature: String,
    pub path: String,
}

/// `{agent_dir}/orbital-agent-<arch>` plus the `.sig` the release build wrote next to it.
pub fn release(app: &App, arch: &str) -> Option<Release> {
    // arch comes from the agent: only these two ever name a file
    if !matches!(arch, "x86_64" | "aarch64") {
        return None;
    }
    #[derive(Deserialize)]
    struct Sig {
        version: String,
        signature: String,
    }
    let path = format!("{}/orbital-agent-{arch}", app.cfg.agent_dir);
    let sig: Sig = serde_json::from_slice(&std::fs::read(format!("{path}.sig")).ok()?).ok()?;
    Some(Release { version: sig.version, signature: sig.signature, path })
}

/// Is `version` older than the bundled release for `arch`?
pub fn outdated(app: &App, arch: Option<&str>, version: Option<&str>) -> bool {
    match (arch.and_then(|a| release(app, a)), version) {
        (Some(r), Some(v)) => version_lt(v, &r.version),
        _ => false,
    }
}

/// `k=v,k=v`, as in ORBITAL_AUTO_UPDATE_LABELS.
pub fn parse_labels(s: &str) -> Option<Labels> {
    s.split(',').filter(|p| !p.trim().is_empty()).map(|p| p.split_once('=').map(|(k, v)| (k.trim().into(), v.trim().into()))).collect()
}

/// "2-4" = from 02:00 to 03:59 UTC; "22-2" wraps past midnight.
pub fn in_window(window: &str, hour: u32) -> bool {
    let Some((a, b)) = window.split_once('-').and_then(|(a, b)| Some((a.trim().parse::<u32>().ok()?, b.trim().parse::<u32>().ok()?))) else {
        return false;
    };
    if a <= b {
        (a..b).contains(&hour)
    } else {
        hour >= a || hour < b
    }
}

/// 0 = canary, 1 = the next 10% (at least one), 2 = the rest.
fn wave(i: usize, n: usize) -> i32 {
    match i {
        0 => 0,
        i if i <= n.div_ceil(10) => 1,
        _ => 2,
    }
}

struct Candidate {
    id: Uuid,
    name: String,
    labels: Labels,
    version: Option<String>,
    arch: Option<String>,
    online: bool,
}

/// Nodes not already part of an open update.
async fn candidates(app: &App) -> Result<Vec<Candidate>> {
    let rows: Vec<(Uuid, String, sqlx::types::Json<Labels>, Option<String>, Option<String>, bool)> = sqlx::query_as(
        "SELECT n.id, n.name, n.labels, n.version, n.arch, coalesce(n.last_seen > now() - interval '90 seconds', false)
         FROM nodes n WHERE NOT EXISTS (
           SELECT 1 FROM node_updates u JOIN rollouts r ON r.id = u.rollout_id
           WHERE u.node_id = n.id AND r.status = 'running' AND u.status IN ('queued', 'sent'))
         ORDER BY n.name",
    )
    .fetch_all(&app.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, labels, version, arch, online)| Candidate { id, name, labels: labels.0, version, arch, online })
        .collect())
}

/// Why a node cannot be updated now, or the version it would move to.
fn target(app: &App, c: &Candidate, force: bool) -> Result<String, &'static str> {
    let r = c.arch.as_deref().and_then(|a| release(app, a)).ok_or("no bundled release for its architecture")?;
    if !c.online {
        return Err("offline");
    }
    match c.version.as_deref() {
        Some(v) if version_lt(&r.version, v) => Err("runs a newer version than the bundled release"),
        Some(v) if v == r.version && !force => Err("already up to date"),
        _ => Ok(r.version),
    }
}

async fn insert_rollout(
    db: &mut sqlx::PgConnection,
    selector: &Value,
    nodes: &[(&Candidate, String)],
    auto: bool,
    by: &str,
) -> Result<Uuid> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO rollouts (id, selector, auto, created_by) VALUES ($1,$2,$3,$4)")
        .bind(id)
        .bind(selector)
        .bind(auto)
        .bind(by)
        .execute(&mut *db)
        .await?;
    for (i, (c, to)) in nodes.iter().enumerate() {
        sqlx::query("INSERT INTO node_updates (rollout_id, node_id, node_name, wave, from_version, to_version) VALUES ($1,$2,$3,$4,$5,$6)")
            .bind(id)
            .bind(c.id)
            .bind(&c.name)
            .bind(wave(i, nodes.len()))
            .bind(&c.version)
            .bind(to)
            .execute(&mut *db)
            .await?;
    }
    Ok(id)
}

// ---------------------------------------------------------------- tunnel hooks

/// A node connected: if it was waiting on an update to this version, that update worked.
// ponytail: matched on version only, so a forced same-version update also "succeeds" if an unrelated tunnel
// reconnects before the agent restarts; send a boot id in Hello if that ever matters.
pub async fn on_connect(app: &App, node_id: Uuid, version: &str) {
    let done: Vec<(String, Option<String>)> = sqlx::query_as(
        "UPDATE node_updates SET status = 'succeeded', finished_at = now()
         WHERE node_id = $1 AND status = 'sent' AND to_version = $2 RETURNING node_name, from_version",
    )
    .bind(node_id)
    .bind(version)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    for (node, from) in done {
        app.audit("node.updated", "info", None, json!({"node": node, "from": from, "to": version})).await;
    }
}

pub async fn on_failed(app: &App, node_id: Uuid, error: &str) {
    let rows: Vec<String> = sqlx::query_scalar(
        "UPDATE node_updates SET status = 'failed', finished_at = now(), error = $2 WHERE node_id = $1 AND status = 'sent' RETURNING node_name",
    )
    .bind(node_id)
    .bind(error)
    .fetch_all(&app.db)
    .await
    .unwrap_or_default();
    for node in rows {
        app.audit("node.update_failed", "warn", None, json!({"node": node, "error": error})).await;
    }
}

/// An agent-opened stream: `Fetch { sha256 }`, answered with the raw binary if it is the bundled release.
pub async fn serve_fetch(app: AppRef, mut s: mux::Stream, arch: String) -> Result<()> {
    let Control::Fetch { sha256 } = tokio::time::timeout(Duration::from_secs(10), read_msg(&mut s)).await?? else {
        anyhow::bail!("unexpected first message on an agent stream");
    };
    let r = release(&app, &arch).ok_or_else(|| anyhow::anyhow!("no release for {arch}"))?;
    let bin = tokio::fs::read(&r.path).await?;
    if sha256_hex(&bin) != sha256 {
        anyhow::bail!("agent asked for a binary this orchestrator does not have");
    }
    s.write_all(&bin).await?;
    s.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------- driver

pub async fn driver_loop(app: AppRef) {
    loop {
        if let Err(e) = drive(&app).await {
            tracing::warn!("update driver: {e:#}");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn drive(app: &App) -> Result<()> {
    sweep(app).await?;
    send_due(app).await?;
    auto_update(app).await
}

/// Idempotent, so every replica runs it: time out, fail, halt and finish.
async fn sweep(app: &App) -> Result<()> {
    // a wave may start once every row of the waves before it is done
    const STARTABLE: &str = "NOT EXISTS (SELECT 1 FROM node_updates p WHERE p.rollout_id = u.rollout_id AND p.wave < u.wave AND p.status IN ('queued', 'sent'))";
    sqlx::query("UPDATE node_updates SET status = 'skipped', finished_at = now(), error = 'node removed' WHERE node_id IS NULL AND status IN ('queued', 'sent')")
        .execute(&app.db)
        .await?;
    sqlx::query(&format!(
        "UPDATE node_updates u SET status = 'failed', finished_at = now(), error = 'node offline'
         FROM rollouts r WHERE r.id = u.rollout_id AND r.status = 'running' AND u.status = 'queued' AND {STARTABLE}
         AND NOT EXISTS (SELECT 1 FROM nodes n WHERE n.id = u.node_id AND n.last_seen > now() - interval '90 seconds')"
    ))
    .execute(&app.db)
    .await?;
    sqlx::query(
        "UPDATE node_updates SET status = 'failed', finished_at = now(),
                error = 'did not reconnect on the new version within ' || $1 || 's'
         WHERE status = 'sent' AND sent_at < now() - make_interval(secs => $1)",
    )
    .bind(HEALTH_SECS)
    .execute(&app.db)
    .await?;
    let halted: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE rollouts r SET status = 'failed', finished_at = now() WHERE status = 'running'
         AND EXISTS (SELECT 1 FROM node_updates u WHERE u.rollout_id = r.id AND u.status = 'failed') RETURNING id",
    )
    .fetch_all(&app.db)
    .await?;
    for id in halted {
        sqlx::query("UPDATE node_updates SET status = 'skipped', finished_at = now(), error = 'rollout halted' WHERE rollout_id = $1 AND status = 'queued'")
            .bind(id)
            .execute(&app.db)
            .await?;
        app.audit("rollout.failed", "warn", None, json!({"rollout": id})).await;
    }
    let done: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE rollouts r SET status = 'succeeded', finished_at = now() WHERE status = 'running'
         AND NOT EXISTS (SELECT 1 FROM node_updates u WHERE u.rollout_id = r.id AND u.status IN ('queued', 'sent', 'failed')) RETURNING id",
    )
    .fetch_all(&app.db)
    .await?;
    for id in done {
        app.audit("rollout.succeeded", "info", None, json!({"rollout": id})).await;
    }
    Ok(())
}

/// Sends the updates whose wave has started to the nodes this replica holds a tunnel to. Every replica
/// holds one to every node; the claim makes sure only one of them sends.
async fn send_due(app: &App) -> Result<()> {
    let held: Vec<Uuid> = app.tunnels.lock().await.keys().copied().collect();
    if held.is_empty() {
        return Ok(());
    }
    let due: Vec<(Uuid, String, Uuid, String)> = sqlx::query_as(
        "SELECT u.rollout_id, u.node_name, u.node_id, u.to_version FROM node_updates u JOIN rollouts r ON r.id = u.rollout_id
         WHERE r.status = 'running' AND u.status = 'queued' AND u.node_id = ANY($1)
         AND NOT EXISTS (SELECT 1 FROM node_updates p WHERE p.rollout_id = u.rollout_id AND p.wave < u.wave AND p.status IN ('queued', 'sent'))",
    )
    .bind(&held)
    .fetch_all(&app.db)
    .await?;
    for (rollout, node, node_id, to) in due {
        let Some((ctrl, arch)) = app.tunnels.lock().await.get(&node_id).map(|t| (t.ctrl.clone(), t.arch.clone())) else { continue };
        let claimed = sqlx::query("UPDATE node_updates SET status = 'sent', sent_at = now() WHERE rollout_id = $1 AND node_name = $2 AND status = 'queued'")
            .bind(rollout)
            .bind(&node)
            .execute(&app.db)
            .await?
            .rows_affected();
        if claimed == 0 {
            continue;
        }
        let msg = match release(app, &arch).filter(|r| r.version == to) {
            Some(r) => tokio::fs::read(&r.path).await.ok().map(|bin| Control::Update {
                version: r.version,
                sha256: sha256_hex(&bin),
                size: bin.len() as u64,
                signature: r.signature,
            }),
            None => None,
        };
        let sent = match msg {
            Some(m) => ctrl.send(m).await.is_ok(),
            None => false,
        };
        match sent {
            true => {
                app.audit("node.update_sent", "info", None, json!({"node": node, "rollout": rollout, "to": to})).await;
            }
            false => on_failed(app, node_id, &format!("release {to} for {arch} is not available on this orchestrator")).await,
        }
    }
    Ok(())
}

/// Opt-in: nodes carrying ORBITAL_AUTO_UPDATE_LABELS are moved to the bundled release inside
/// ORBITAL_AUTO_UPDATE_HOURS (UTC), through the same staged rollout as a manual one.
async fn auto_update(app: &App) -> Result<()> {
    let Some(want) = app.cfg.auto_update_labels.as_deref().and_then(parse_labels) else { return Ok(()) };
    if want.is_empty() || !in_window(&app.cfg.auto_update_hours, Utc::now().hour()) {
        return Ok(());
    }
    let mut tx = app.db.begin().await?;
    // one replica at a time decides, so two never start the same rollout
    if !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock(7450001)").fetch_one(&mut *tx).await? {
        return Ok(());
    }
    let running: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM rollouts WHERE auto AND status = 'running')").fetch_one(&mut *tx).await?;
    if running {
        return Ok(());
    }
    // a node that failed an update to this release in the last day waits for a human
    let failed: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT node_id, to_version FROM node_updates WHERE status = 'failed' AND node_id IS NOT NULL AND finished_at > now() - interval '1 day'",
    )
    .fetch_all(&mut *tx)
    .await?;
    let all = candidates(app).await?;
    let picked: Vec<(&Candidate, String)> = all
        .iter()
        .filter(|c| want.iter().all(|(k, v)| c.labels.get(k) == Some(v)))
        .filter_map(|c| target(app, c, false).ok().map(|t| (c, t)))
        .filter(|(c, t)| !failed.iter().any(|(id, v)| *id == c.id && v == t))
        .collect();
    if picked.is_empty() {
        return Ok(());
    }
    let id = insert_rollout(&mut tx, &json!({"labels": want}), &picked, true, "auto-update").await?;
    tx.commit().await?;
    app.audit("rollout.started", "info", Some("auto-update"), json!({"rollout": id, "labels": want, "nodes": picked.len()})).await;
    Ok(())
}

// ---------------------------------------------------------------- API

#[derive(Deserialize)]
pub struct RolloutReq {
    /// one node by name; otherwise every node matching `labels` (all nodes if both are empty)
    node: Option<String>,
    #[serde(default)]
    labels: Labels,
    /// also reinstall nodes already on the bundled version
    #[serde(default)]
    force: bool,
}

pub async fn create(State(app): State<AppRef>, user: User, Json(b): Json<RolloutReq>) -> ApiResult<Json<Value>> {
    user.scope("nodes:update")?;
    let all = candidates(&app).await?;
    let matched: Vec<&Candidate> = all
        .iter()
        .filter(|c| match &b.node {
            Some(n) => &c.name == n,
            None => b.labels.iter().all(|(k, v)| c.labels.get(k) == Some(v)),
        })
        .collect();
    if let Some(n) = &b.node {
        if matched.is_empty() {
            return Err(err(StatusCode::NOT_FOUND, format!("no node {n:?}, or it already has an update in progress")));
        }
    }
    for c in &matched {
        user.require_for("nodes:update", &c.labels)?;
    }
    // new code on hosts: same step-up as policy changes
    user.require_fresh()?;
    let (mut picked, mut left_out) = (vec![], vec![]);
    for c in matched {
        match target(&app, c, b.force) {
            Ok(t) => picked.push((c, t)),
            Err(why) => left_out.push(json!({"node": c.name, "reason": why})),
        }
    }
    if picked.is_empty() {
        return Err(err(StatusCode::CONFLICT, format!("nothing to update: {}", json!(left_out))));
    }
    let selector = match &b.node {
        Some(n) => json!({"node": n}),
        None => json!({"labels": b.labels}),
    };
    let mut tx = app.db.begin().await?;
    let id = insert_rollout(&mut tx, &selector, &picked, false, &user.username).await?;
    tx.commit().await?;
    app.audit(
        "rollout.started",
        "warn",
        Some(&user.username),
        json!({"rollout": id, "selector": selector, "force": b.force, "nodes": picked.iter().map(|(c, t)| json!({"node": c.name, "to": t})).collect::<Vec<_>>()}),
    )
    .await;
    Ok(Json(json!({"id": id, "nodes": picked.len(), "left_out": left_out})))
}

pub async fn list(State(app): State<AppRef>, user: User) -> ApiResult<Json<Value>> {
    let (global, teams) = user.scope("nodes:read")?;
    let releases: BTreeMap<&str, String> = ["x86_64", "aarch64"].into_iter().filter_map(|a| Some((a, release(&app, a)?.version))).collect();
    let rollouts: Vec<(Uuid, Value, String, bool, String, DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT id, selector, status, auto, created_by, created_at, finished_at FROM rollouts ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(&app.db)
    .await?;
    let ids: Vec<Uuid> = rollouts.iter().map(|r| r.0).collect();
    type Row = (Uuid, String, i32, Option<String>, String, String, Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<String>, Option<sqlx::types::Json<Labels>>);
    let nodes: Vec<Row> = sqlx::query_as(
        "SELECT u.rollout_id, u.node_name, u.wave, u.from_version, u.to_version, u.status, u.sent_at, u.finished_at, u.error, n.labels
         FROM node_updates u LEFT JOIN nodes n ON n.id = u.node_id WHERE u.rollout_id = ANY($1) ORDER BY u.wave, u.node_name",
    )
    .bind(&ids)
    .fetch_all(&app.db)
    .await?;
    let visible = |l: &Option<sqlx::types::Json<Labels>>| global || l.as_ref().and_then(|l| l.get("team")).is_some_and(|t| teams.contains(t));
    let out: Vec<Value> = rollouts
        .into_iter()
        .filter_map(|(id, selector, status, auto, by, at, fin)| {
            let mine: Vec<Value> = nodes
                .iter()
                .filter(|n| n.0 == id && visible(&n.9))
                .map(|n| json!({"node": n.1, "wave": n.2, "from_version": n.3, "to_version": n.4, "status": n.5, "sent_at": n.6, "finished_at": n.7, "error": n.8}))
                .collect();
            (!mine.is_empty()).then(|| json!({"id": id, "selector": selector, "status": status, "auto": auto, "created_by": by, "created_at": at, "finished_at": fin, "nodes": mine}))
        })
        .collect();
    let auto = app.cfg.auto_update_labels.as_deref().and_then(parse_labels).filter(|l| !l.is_empty());
    Ok(Json(json!({
        "releases": releases,
        "auto_update": auto.map(|l| json!({"labels": l, "hours_utc": app.cfg.auto_update_hours})),
        "rollouts": out,
    })))
}

pub async fn cancel(State(app): State<AppRef>, user: User, Path(id): Path<Uuid>) -> ApiResult<Json<Value>> {
    let labels: Vec<Option<sqlx::types::Json<Labels>>> =
        sqlx::query_scalar("SELECT n.labels FROM node_updates u LEFT JOIN nodes n ON n.id = u.node_id WHERE u.rollout_id = $1")
            .bind(id)
            .fetch_all(&app.db)
            .await?;
    if labels.is_empty() {
        return Err(err(StatusCode::NOT_FOUND, "no such rollout"));
    }
    for l in &labels {
        user.require_for("nodes:update", &l.as_ref().map(|l| l.0.clone()).unwrap_or_default())?;
    }
    let mut tx = app.db.begin().await?;
    let n = sqlx::query("UPDATE rollouts SET status = 'cancelled', finished_at = now() WHERE id = $1 AND status = 'running'")
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if n == 0 {
        return Err(err(StatusCode::CONFLICT, "rollout is not running"));
    }
    // updates already sent run to completion; the rest never start
    sqlx::query("UPDATE node_updates SET status = 'skipped', finished_at = now(), error = 'cancelled' WHERE rollout_id = $1 AND status = 'queued'")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    app.audit("rollout.cancelled", "warn", Some(&user.username), json!({"rollout": id})).await;
    Ok(Json(json!({"cancelled": id})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waves_windows_labels() {
        let w: Vec<i32> = (0..25).map(|i| wave(i, 25)).collect();
        assert_eq!((w[0], w.iter().filter(|&&x| x == 1).count(), w[24]), (0, 3, 2), "canary, 10% rounded up, rest");
        assert_eq!([wave(0, 2), wave(1, 2)], [0, 1]);
        assert!(in_window("2-4", 2) && in_window("2-4", 3) && !in_window("2-4", 4));
        assert!(in_window("22-2", 23) && in_window("22-2", 1) && !in_window("22-2", 12));
        assert!(!in_window("nonsense", 3));
        assert_eq!(parse_labels("auto_update=true, env=prod").unwrap().len(), 2);
        assert!(parse_labels("broken").is_none());
    }
}

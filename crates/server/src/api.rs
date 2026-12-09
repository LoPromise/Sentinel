//! HTTPS API + built-in web UI (M1).
//!
//! Endpoints:
//!   POST /api/v1/enroll              — exchange enrollment key for client cert
//!   GET  /api/v1/agents              — fleet list
//!   GET  /api/v1/agents/{id}/events  — recent events (limit query param)
//!   GET  /api/v1/agents/{id}/inventory — latest inventory snapshot
//!   GET  /api/v1/alerts              — recent alerts (limit, agent filters)
//!   GET  /api/v1/sca                 — fleet SCA scores (per agent+policy)
//!   GET  /api/v1/sca/{id}            — one agent's latest SCA check results
//!   GET  /api/v1/search              — FTS search over event payloads
//!   GET  /api/v1/rules               — loaded decoders + rules
//!   GET  /api/v1/ws                  — live alert/agent stream (WebSocket)
//!   GET  /api/v1/stats               — counters
//!   GET  /api/v1/health              — liveness
//!   GET  /                           — dashboard (alerts + agents, live WS)
use std::sync::{Arc, Mutex};

use axum::extract::{Path, Query, State, WebSocketUpgrade};
use axum::extract::ws::Message;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::Connection;
use serde::Deserialize;
use sentinel_common::{EnrollRequest, EnrollResponse};
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

use crate::advisory;
use crate::certs::Pki;
use crate::db;
use crate::debsecan;
use crate::rules;

#[derive(Clone)]
pub struct ApiState {
    pub db: Arc<Mutex<Connection>>,
    pub pki: Arc<Pki>,
    /// Configured agent listen address ("host:port"); used to tell agents
    /// where to connect for telemetry.
    pub agent_listen: String,
    pub rules: Arc<rules::RuleSet>,
    pub ws_tx: broadcast::Sender<String>,
    /// agent_id -> (inventory ts_ms, CVE hit count). Invalidated whenever the
    /// agent's latest inventory event changes, so /cves/fleet stays cheap.
    pub cve_cache: Arc<Mutex<std::collections::HashMap<String, (i64, usize)>>>,
    /// M4 (§4.8): the agent port's command side — used to push
    /// active-response commands to live sessions.
    pub agent_port: crate::agent_port::AgentPort,
    /// M5 (§4.9): auth config — when any password hash is set, every
    /// /api/v1 route except health/auth/enroll/static requires a session.
    pub auth: crate::config::AuthConfig,
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/v1/health", get(health))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/agents", get(agents))
        .route("/api/v1/agents/{id}/events", get(agent_events))
        .route("/api/v1/agents/{id}/inventory", get(agent_inventory))
        .route("/api/v1/agents/{id}/cves", get(agent_cves))
        .route("/api/v1/cves/fleet", get(cves_fleet))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/sca", get(sca_fleet))
        .route("/api/v1/sca/{id}", get(sca_agent))
        .route("/api/v1/active_response", post(active_response))
        .route("/api/v1/active_response/log", get(active_response_log))
        .route("/api/v1/malware/scans", get(malware_scans))
        .route("/api/v1/search", get(search))
        .route("/api/v1/rules", get(get_rules))
        .route("/api/v1/ws", get(ws))
        .route("/api/v1/stats", get(stats))
        // M5 auth (§4.9)
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/auth/logout", post(auth_logout))
        .route("/api/v1/auth/me", get(auth_me))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// M5 auth (§4.9): session-cookie middleware + login/logout/me endpoints.
// ---------------------------------------------------------------------------

/// Gate in front of every route. With no password hashes configured the API
/// stays open (first-run / localhost mode) and this is a pass-through.
async fn require_auth(
    State(st): State<ApiState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if !st.auth.enabled() || crate::auth::is_public_path(req.uri().path()) {
        return next.run(req).await;
    }
    let token = crate::auth::cookie_value(req.headers(), crate::auth::SESSION_COOKIE);
    let session = token.and_then(|t| {
        let conn = st.db.lock().ok()?;
        db::session_lookup(&conn, &crate::auth::token_hash(&t), db::now_ms())
            .ok()
            .flatten()
    });
    let (username, _created) = match session {
        Some(s) => s,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "not authenticated" })),
            )
                .into_response()
        }
    };
    let role = crate::auth::role_for(&username, &st.auth);
    // Viewer is read-only: GET/HEAD only.
    if role == "viewer" {
        let m = req.method();
        if m != axum::http::Method::GET && m != axum::http::Method::HEAD {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "read-only role" })),
            )
                .into_response();
        }
    }
    let mut req = req;
    req.extensions_mut().insert(crate::auth::Session {
        username,
        role,
    });
    next.run(req).await
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

/// POST /api/v1/auth/login — verify credentials, mint a session cookie.
/// Uniform 401 on bad username/password (no user enumeration).
async fn auth_login(State(st): State<ApiState>, Json(req): Json<LoginReq>) -> axum::response::Response {
    let phc = match req.username.trim() {
        "admin" => st.auth.admin_password_hash.as_deref(),
        "viewer" => st.auth.viewer_password_hash.as_deref(),
        _ => None,
    };
    let ok = match phc {
        Some(h) => crate::auth::verify_password(&req.password, h),
        None => false,
    };
    if !ok {
        warn!("failed login attempt for user '{}'", req.username.trim());
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid credentials" })),
        )
            .into_response();
    }
    let token = crate::auth::new_token();
    let ttl = st.auth.session_hours.saturating_mul(3600);
    let res = {
        let mut conn = match st.db.lock() {
            Ok(c) => c,
            Err(e) => {
                warn!("db lock poisoned: {e}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "internal error" })),
                )
                    .into_response();
            }
        };
        db::create_session(&mut conn, &crate::auth::token_hash(&token), req.username.trim(), db::now_ms(), ttl)
    };
    if let Err(e) = res {
        warn!("session create failed: {e:#}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal error" })),
        )
            .into_response();
    }
    info!("login ok: {}", req.username.trim());
    (
        StatusCode::OK,
        [(
            axum::http::header::SET_COOKIE,
            crate::auth::session_cookie(&token, ttl as i64),
        )],
        Json(serde_json::json!({
            "username": req.username.trim(),
            "role": crate::auth::role_for(req.username.trim(), &st.auth),
        })),
    )
        .into_response()
}

/// POST /api/v1/auth/logout — revoke the presented session.
async fn auth_logout(State(st): State<ApiState>, headers: axum::http::HeaderMap) -> axum::response::Response {
    if let Some(t) = crate::auth::cookie_value(&headers, crate::auth::SESSION_COOKIE) {
        if let Ok(mut conn) = st.db.lock() {
            if let Err(e) = db::revoke_session(&mut conn, &crate::auth::token_hash(&t)) {
                warn!("session revoke failed: {e:#}");
            }
        }
    }
    (
        StatusCode::NO_CONTENT,
        [(axum::http::header::SET_COOKIE, crate::auth::expired_cookie())],
    )
        .into_response()
}

/// GET /api/v1/auth/me — public bootstrap for the SPA: tells it whether a
/// valid session exists and whether auth is configured at all.
async fn auth_me(State(st): State<ApiState>, headers: axum::http::HeaderMap) -> axum::response::Response {
    let mut body = serde_json::json!({
        "authenticated": false,
        "auth_enabled": st.auth.enabled(),
    });
    if let Some(t) = crate::auth::cookie_value(&headers, crate::auth::SESSION_COOKIE) {
        if let Ok(conn) = st.db.lock() {
            if let Ok(Some((username, _))) =
                db::session_lookup(&conn, &crate::auth::token_hash(&t), db::now_ms())
            {
                body = serde_json::json!({
                    "authenticated": true,
                    "auth_enabled": st.auth.enabled(),
                    "username": username,
                    "role": crate::auth::role_for(&username, &st.auth),
                });
            }
        }
    }
    Json(body).into_response()
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "service": "sentinel-server" }))
}

async fn enroll(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> (StatusCode, Json<EnrollResponse>) {
    let host_header = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let agent_addr = agent_addr_for(&st.agent_listen, host_header.as_deref());
    let key = req.enrollment_key.trim();
    if key.is_empty() {
        return error("empty enrollment key");
    }
    let agent_id = req
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    // Issue the client cert first (no db state change on failure).
    let issued = match st.pki.issue_agent_cert(&agent_id) {
        Ok(v) => v,
        Err(e) => {
            warn!("cert issuance failed for {agent_id}: {e:#}");
            return error("cert issuance failed");
        }
    };

    // Atomically consume the key + register the agent.
    let res = {
        let mut conn = match st.db.lock() {
            Ok(c) => c,
            Err(e) => {
                warn!("db lock poisoned: {e}");
                return error("internal error");
            }
        };
        db::consume_key_and_insert_agent(&mut conn, key, &agent_id, &req.hostname)
    };
    match res {
        Ok(true) => {
            info!("enrolled agent {agent_id} (hostname {})", req.hostname);
            (
                StatusCode::OK,
                Json(EnrollResponse {
                    ok: true,
                    agent_id: Some(agent_id),
                    cert_pem: Some(issued.0),
                    key_pem: Some(issued.1),
                    agent_addr,
                    error: None,
                }),
            )
        }
        Ok(false) => error("invalid or exhausted enrollment key"),
        Err(e) => {
            warn!("enroll db error: {e:#}");
            error("internal error")
        }
    }
}

fn error(msg: &str) -> (StatusCode, Json<EnrollResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(EnrollResponse {
            ok: false,
            agent_id: None,
            cert_pem: None,
            key_pem: None,
            agent_addr: None,
            error: Some(msg.to_string()),
        }),
    )
}

/// Resolve the agent telemetry address for the response: keep the configured
/// host, but rewrite wildcard binds (0.0.0.0 / [::] / empty) to the host the
/// agent actually dialed (from the request's Host header).
fn agent_addr_for(listen: &str, host_header: Option<&str>) -> Option<String> {
    let (host, port) = listen.rsplit_once(':')?;
    let port = port.trim();
    let wildcard = host.is_empty() || host == "0.0.0.0" || host == "[::]" || host == "::";
    let host = if wildcard {
        let h = host_header?.split(':').next()?.trim();
        if h.is_empty() {
            return None;
        }
        h
    } else {
        host
    };
    Some(format!("{host}:{port}"))
}

async fn agents(State(st): State<ApiState>) -> impl IntoResponse {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response(),
    };
    match db::list_agents(&conn) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("list_agents: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub limit: Option<i64>,
}

async fn agent_events(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::recent_events(&conn, &id, limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("recent_events: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

async fn agent_inventory(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::latest_inventory(&conn, &id) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"no inventory yet"}))).into_response(),
        Err(e) => {
            warn!("latest_inventory: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CvesQuery {
    /// Restrict matching to these suites; default: every suite in the feed store.
    pub suite: Option<Vec<String>>,
}

/// CVE findings for one agent: matches its latest package inventory against
/// the stored debsecan feed (server-side matching, agents stay thin).
async fn agent_cves(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Query(q): Query<CvesQuery>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };

    let suites: Vec<String> = match q.suite {
        Some(s) if !s.is_empty() => s,
        _ => debsecan::stored_suites(&conn).unwrap_or_default(),
    };
    if suites.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"error":"no feeds loaded; run `sentinel-server refresh-feeds`"})),
        )
            .into_response();
    }

    let payload = match db::latest_inventory(&conn, &id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"no inventory yet"}))).into_response()
        }
        Err(e) => {
            warn!("latest_inventory: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response();
        }
    };

    let packages = payload_packages(&payload);

    let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();
    match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
        Ok(report) => {
            let feed_ms: Option<i64> =
                advisory::get_feed_meta(&conn, "debsecan_refreshed_ms").and_then(|v| v.parse().ok());
            Json(serde_json::json!({
                "agent_id": id,
                "suites": suite_refs,
                "feed_refreshed_ms": feed_ms,
                "packages_checked": report.packages_checked,
                "malformed_versions": report.malformed_versions,
                "packages_without_source": report.packages_without_source,
                "hit_count": report.hits.len(),
                "hits": report.hits,
            }))
            .into_response()
        }
        Err(e) => {
            warn!("match_debsecan: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"match"}))).into_response()
        }
    }
}

/// Extract installed packages from an inventory payload. The agent sends
/// {"packages": {"manager": ..., "count": ..., "packages": [{name, version,
/// source?, source_version?}]}}; a bare array under "packages" is accepted
/// too (older/test payloads). Missing `source`/`source_version` fall back to
/// the binary name/version, exactly like debsecan's own rate_system.
fn payload_packages(payload: &serde_json::Value) -> Vec<debsecan::InstalledPkg> {
    let arr = payload
        .get("packages")
        .and_then(|p| p.get("packages"))
        .or_else(|| payload.get("packages"))
        .and_then(|p| p.as_array());
    match arr {
        Some(arr) => arr
            .iter()
            .filter_map(|e| {
                let name = e.get("name")?.as_str()?.to_string();
                let version = e.get("version")?.as_str()?.to_string();
                let source = e.get("source").and_then(|s| s.as_str()).map(str::to_string);
                let source_version = e
                    .get("source_version")
                    .and_then(|s| s.as_str())
                    .map(str::to_string);
                let has_source_field = source.is_some();
                Some(debsecan::InstalledPkg {
                    name: name.clone(),
                    version: version.clone(),
                    source: source.unwrap_or(name),
                    source_version: source_version.unwrap_or(version),
                    has_source_field,
                })
            })
            .collect(),
        None => Vec::new(),
    }
}

/// Fleet-wide CVE summary: one hit count per agent, computed from the latest
/// inventory and cached per (agent, inventory ts_ms). Returns 200 even when
/// no feeds are loaded (counts are null) so the dashboard can render a hint
/// instead of an error.
async fn cves_fleet(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    let suites = debsecan::stored_suites(&conn).unwrap_or_default();
    let mut cache = match st.cve_cache.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"cache"}))).into_response()
        }
    };

    let mut agents_out = Vec::new();
    for a in db::list_agents(&conn).unwrap_or_default() {
        let inv = match db::latest_inventory_with_ts(&conn, &a.agent_id) {
            Ok(Some(v)) => v,
            _ => {
                // no inventory yet (or db hiccup): count unknown
                agents_out.push(serde_json::json!({"agent_id": a.agent_id, "cve_hits": null}));
                continue;
            }
        };
        let (ts, payload) = inv;
        if suites.is_empty() {
            // feeds not loaded: cannot compute a meaningful count
            agents_out.push(serde_json::json!({"agent_id": a.agent_id, "cve_hits": null}));
            continue;
        }
        let cached: Option<usize> = if let Some(&(cts, ch)) = cache.get(&a.agent_id) {
            if cts == ts {
                Some(ch) // inventory unchanged since last match: reuse
            } else {
                None // changed: recompute below
            }
        } else {
            None
        };
        let hits = match cached {
            Some(h) => h,
            None => {
                let packages = payload_packages(&payload);
                let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();
                match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
                    Ok(report) => {
                        cache.insert(a.agent_id.clone(), (ts, report.hits.len()));
                        report.hits.len()
                    }
                    Err(e) => {
                        warn!("cves_fleet match_debsecan({}): {e}", a.agent_id);
                        agents_out.push(serde_json::json!({"agent_id": a.agent_id, "cve_hits": null}));
                        continue;
                    }
                }
            }
        };
        agents_out.push(serde_json::json!({"agent_id": a.agent_id, "cve_hits": hits}));
    }

    Json(serde_json::json!({
        "feeds_loaded": !suites.is_empty(),
        "suites": suites,
        "agents": agents_out,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct AlertsQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

async fn alerts(
    State(st): State<ApiState>,
    Query(q): Query<AlertsQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::list_alerts(&conn, limit) {
        Ok(mut rows) => {
            if let Some(a) = q.agent.as_deref() {
                rows.retain(|r| r.agent_id == a);
            }
            Json(rows).into_response()
        }
        Err(e) => {
            warn!("list_alerts: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// Fleet-wide SCA scores (M4): one row per (agent, policy) with pass/total.
async fn sca_fleet(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::sca_summary(&conn) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("sca_summary: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// One agent's latest SCA results per check (M4).
async fn sca_agent(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::sca_details(&conn, &id) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("sca_details: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// M4 (§4.8): request an active response on one agent. The server only ever
/// references an agent-local allowlist entry by NAME — the agent's own gates
/// (allowlist, cooldown, hourly cap, argv validation) decide what runs.
/// The request is audited server-side even when the agent is unreachable.
#[derive(Debug, Deserialize)]
pub struct ActiveResponseRequest {
    pub agent_id: String,
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub alert_id: Option<i64>,
}

async fn active_response(
    State(st): State<ApiState>,
    Json(req): Json<ActiveResponseRequest>,
) -> axum::response::Response {
    let request_id = Uuid::new_v4().to_string();
    let ts_ms = sentinel_common::now_ms().max(0) as i64;
    let args_json = serde_json::to_string(&req.args).unwrap_or_else(|_| "[]".into());

    // 1. Audit the request FIRST (§4.8: every request is stored server-side,
    //    even when delivery fails).
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    if let Err(e) = conn.execute(
        "INSERT INTO active_response_log(request_id, agent_id, script, args, alert_id, status, ts_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, 'requested', ?6)",
        rusqlite::params![request_id, req.agent_id, req.script, args_json, req.alert_id, ts_ms],
    ) {
        warn!("active_response_log insert failed: {e}");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response();
    }
    drop(conn);

    // 2. Deliver to the live session (never queued — §4.8).
    let delivered = st.agent_port.send_command(
        &req.agent_id,
        sentinel_common::ServerMsg::Command {
            name: "ar".into(),
            args: serde_json::to_value(sentinel_common::ArCommand {
                request_id: request_id.clone(),
                script: req.script.clone(),
                args: req.args.clone(),
                alert_id: req.alert_id,
            })
            .unwrap_or(serde_json::Value::Null),
        },
    );

    // 3. Record undeliverable requests as 'no_agent' (terminal status).
    if !delivered {
        if let Ok(c) = st.db.lock() {
            let _ = c.execute(
                "UPDATE active_response_log SET status = 'no_agent' WHERE request_id = ?1",
                rusqlite::params![request_id],
            );
        }
        warn!(agent = %req.agent_id, script = %req.script, "active response not delivered (agent offline?)");
    }

    let status = if delivered { "requested" } else { "no_agent" };
    (
        if delivered { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE },
        Json(serde_json::json!({"request_id": request_id, "status": status, "delivered": delivered})),
    )
        .into_response()
}

/// M4 (§4.8): the active-response audit trail, newest first.
#[derive(Debug, Deserialize)]
pub struct ActiveResponseLogQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

async fn active_response_log(
    State(st): State<ApiState>,
    Query(q): Query<ActiveResponseLogQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::ar_log(&conn, q.agent.as_deref(), limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("ar_log: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// Recent malware scans (M3): newest first, optionally filtered by agent.
#[derive(Debug, Deserialize)]
pub struct MalwareScansQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

async fn malware_scans(
    State(st): State<ApiState>,
    Query(q): Query<MalwareScansQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::list_malware_scans(&conn, limit) {
        Ok(mut rows) => {
            if let Some(a) = q.agent.as_deref() {
                rows.retain(|r| r.agent_id == a);
            }
            Json(rows).into_response()
        }
        Err(e) => {
            warn!("list_malware_scans: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub agent: Option<String>,
    pub limit: Option<i64>,
}

async fn search(
    State(st): State<ApiState>,
    Query(q): Query<SearchQuery>,
) -> axum::response::Response {
    let query = q.q.unwrap_or_default();
    if query.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":"empty query"}))).into_response();
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    };
    match db::search_events(&conn, &query, q.agent.as_deref(), limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("search_events: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// Dump the loaded rule set (decoders + rules) for inspection/debugging.
async fn get_rules(State(st): State<ApiState>) -> axum::response::Response {
    let decoders: Vec<serde_json::Value> = st
        .rules
        .decoders
        .iter()
        .map(|d| serde_json::json!({ "name": d.name, "regex": d.regex.as_str() }))
        .collect();
    let rules: Vec<serde_json::Value> = st
        .rules
        .rules
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "level": r.level,
                "group": r.group,
                "description": r.description,
                "decoder": r.decoder,
                "dedup_secs": r.dedup_secs,
                "mitre": r.mitre,
                "conditions": r.conditions.iter().map(|c| serde_json::json!({
                    "field": c.field,
                    "kind": format!("{:?}", c.kind).to_lowercase(),
                    "value": c.value,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Json(serde_json::json!({ "decoders": decoders, "rules": rules })).into_response()
}

/// Live stream endpoint: broadcasts {"type":"alert"|"agent", ...} messages.
/// One-way (server → browser): client disconnects are detected when a send
/// fails; client messages are ignored.
async fn ws(
    State(st): State<ApiState>,
    ws: WebSocketUpgrade,
) -> axum::response::Response {
    ws.on_upgrade(move |mut socket| async move {
        let mut rx = st.ws_tx.subscribe();
        loop {
            match rx.recv().await {
                Ok(text) => {
                    if socket.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                // Another subscriber is too slow / lagged: skip, don't die.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    })
}

async fn stats(State(st): State<ApiState>) -> impl IntoResponse {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response(),
    };
    match db::stats(&conn) {
        Ok(s) => Json(s).into_response(),
        Err(e) => {
            warn!("stats: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error":"db"}))).into_response()
        }
    }
}

/// Minimal dark dashboard: stats + live alerts + fleet table + search.
/// Replaced by the Svelte SPA in milestone M3; this keeps M1 usable with
/// zero frontend tooling.
async fn index() -> Html<&'static str> {
    Html(DASHBOARD)
}

const DASHBOARD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sentinel</title>
<style>
  :root { color-scheme: dark; }
  body { background:#0d1117; color:#c9d1d9; font:14px/1.5 system-ui,-apple-system,sans-serif; margin:0; padding:2rem; }
  h1 { font-size:1.2rem; letter-spacing:.02em; } h1 span { color:#58a6ff; }
  .cards { display:flex; gap:1rem; margin:1rem 0 2rem; flex-wrap:wrap; }
  .card { background:#161b22; border:1px solid #30363d; border-radius:8px; padding:.8rem 1.2rem; min-width:110px; }
  .card b { display:block; font-size:1.6rem; color:#58a6ff; }
  .card.alerts b { color:#f85149; }
  h2 { font-size:.9rem; text-transform:uppercase; letter-spacing:.06em; color:#8b949e; margin:2rem 0 .6rem; }
  table { border-collapse:collapse; width:100%; max-width:72rem; }
  th,td { text-align:left; padding:.4rem .8rem; border-bottom:1px solid #21262d; vertical-align:top; }
  th { color:#8b949e; font-weight:600; font-size:.75rem; text-transform:uppercase; letter-spacing:.05em; }
  tr:hover td { background:#161b22; }
  .ok { color:#3fb950; } .stale { color:#d29922; } .muted { color:#8b949e; }
  .lvl { display:inline-block; min-width:1.6em; text-align:center; border-radius:4px; font-weight:700; font-size:.8rem; }
  .lvl-low { background:#1f6feb33; color:#58a6ff; } .lvl-mid { background:#d2992233; color:#d29922; }
  .lvl-high { background:#f8514933; color:#f85149; }
  .sev { display:inline-block; min-width:1.6em; text-align:center; border-radius:4px; font-weight:700; font-size:.8rem; }
  .sev-critical { background:#f8514933; color:#f85149; } .sev-high { background:#d2992233; color:#d29922; }
  .sev-medium { background:#1f6feb33; color:#58a6ff; } .sev-low, .sev-unimportant { background:#3fb95033; color:#3fb950; }
  .sev-none { color:#3fb950; font-weight:600; }
  .mitre { color:#bc8cff; font-family:ui-monospace,monospace; font-size:.8rem; }
  .count { color:#3fb950; font-weight:600; }
  input[type=search] { background:#0d1117; border:1px solid #30363d; color:#c9d1d9; border-radius:6px;
    padding:.4rem .7rem; width:22rem; font:inherit; }
  button { background:#238636; border:0; color:#fff; border-radius:6px; padding:.4rem .9rem; font:inherit; cursor:pointer; }
  button:hover { background:#2ea043; }
  #live { display:inline-block; width:.55em; height:.55em; border-radius:50%; background:#f85149; margin-left:.4rem; vertical-align:middle; }
  #live.off { background:#30363d; }
  details { max-width:72rem; } details summary { cursor:pointer; color:#8b949e; font-size:.8rem; }
  pre { background:#161b22; border:1px solid #21262d; border-radius:6px; padding:.5rem; font-size:.75rem;
        overflow-x:auto; max-height:14rem; }
</style>
</head>
<body>
<h1><span>sentinel</span> · dashboard <span id="live" class="off" title="websocket"></span></h1>
<div class="cards">
  <div class="card"><b id="s-agents">–</b>agents</div>
  <div class="card"><b id="s-events">–</b>events</div>
  <div class="card alerts"><b id="s-alerts">–</b>alerts</div>
  <div class="card"><b id="s-keys">–</b>open enroll keys</div>
</div>

<h2>Live alerts</h2>
<table>
  <thead><tr><th>Level</th><th>Rule</th><th>Agent</th><th>Description</th><th>MITRE</th><th>×N</th><th>Last seen</th></tr></thead>
  <tbody id="alerts"><tr><td colspan="7" class="muted">loading…</td></tr></tbody>
</table>

<h2>Fleet</h2>
<table>
  <thead><tr><th>Agent ID</th><th>Hostname</th><th>Last seen</th><th>RSS</th><th>CVEs</th></tr></thead>
  <tbody id="agents"><tr><td colspan="5" class="muted">loading…</td></tr></tbody>
</table>
<div class="muted" id="cveHint" style="margin:.4rem 0 0;font-size:.8rem"></div>

<h2>Search events (full-text)</h2>
<p><input type="search" id="q" placeholder="search event payloads…"><button onclick="doSearch()">Search</button></p>
<table>
  <thead><tr><th>Agent</th><th>Kind</th><th>Time</th><th>Payload</th></tr></thead>
  <tbody id="results"><tr><td colspan="4" class="muted">no search yet</td></tr></tbody>
</table>

<script>
const ago = ms => { if (!ms) return '—'; const s = (Date.now() - ms) / 1000;
  if (s < 90) return Math.round(s) + 's ago';
  if (s < 5400) return Math.round(s/60) + 'm ago';
  return Math.round(s/3600) + 'h ago'; };
const esc = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const lvl = n => n >= 10 ? 'high' : n >= 6 ? 'mid' : 'low';
const lvlCell = n => `<td><span class="lvl lvl-${lvl(n)}">${n}</span></td>`;

function alertRow(a) {
  const mitre = (a.mitre || []).map(m => `<span class="mitre">${esc(m)}</span>`).join(' ');
  const cnt = a.count > 1 ? `<span class="count">×${a.count}</span>` : '';
  return `<tr>${lvlCell(a.level)}<td class="muted">${a.rule_id}</td><td class="muted">${esc(a.agent_id)}</td>` +
    `<td>${esc(a.description)}${a.payload && a.payload.decoder_fields ? `<br><details><summary>fields</summary><pre>${esc(JSON.stringify(a.payload.decoder_fields, null, 1))}</pre></details>` : ''}</td>` +
    `<td>${mitre}</td><td>${cnt}</td><td class="muted">${ago(a.last_seen_ms)}</td></tr>`;
}

async function refreshStats() {
  try {
    const s = await fetch('/api/v1/stats').then(r => r.json());
    document.getElementById('s-agents').textContent = s.agents;
    document.getElementById('s-events').textContent = s.events;
    document.getElementById('s-alerts').textContent = s.alerts;
    document.getElementById('s-keys').textContent = s.enrollment_keys;
  } catch (e) { /* transient */ }
}

async function refreshAlerts() {
  try {
    const rows = await fetch('/api/v1/alerts?limit=50').then(r => r.json());
    document.getElementById('alerts').innerHTML = rows.length
      ? rows.map(alertRow).join('')
      : '<tr><td colspan="7" class="muted">no alerts</td></tr>';
  } catch (e) { /* transient */ }
}

let agentsCache = [];
let cveCounts = {};
function cveCell(id) {
  const n = cveCounts[id];
  if (n === undefined) return '<td class="muted">…</td>';
  if (n === null) return '<td class="muted" title="no inventory or feeds not loaded">–</td>';
  return n > 0 ? `<td><span class="sev sev-critical">${n}</span></td>`
               : '<td><span class="sev-none">0</span></td>';
}
function renderAgents() {
  const now = Date.now();
  document.getElementById('agents').innerHTML = agentsCache.length ? agentsCache.map(a => {
    const fresh = a.last_seen_ms && (now - a.last_seen_ms) < 120000;
    return `<tr style="cursor:pointer" onclick="toggleCves('${a.agent_id}')"><td class="muted">${esc(a.agent_id)}</td><td>${esc(a.hostname)}</td>` +
      `<td class="${fresh ? 'ok' : 'stale'}">${ago(a.last_seen_ms)}</td>` +
      `<td class="muted">${a.last_rss_kb ? a.last_rss_kb + ' KB' : '—'}</td>${cveCell(a.agent_id)}</tr>`;
  }).join('') : '<tr><td colspan="5" class="muted">no agents enrolled yet</td></tr>';
}
async function refreshAgents() {
  try {
    agentsCache = await fetch('/api/v1/agents').then(r => r.json());
    renderAgents();
  } catch (e) { /* transient */ }
}
async function refreshCves() {
  try {
    const f = await fetch('/api/v1/cves/fleet').then(r => r.json());
    cveCounts = {};
    for (const e of f.agents) cveCounts[e.agent_id] = e.cve_hits;
    document.getElementById('cveHint').textContent = f.feeds_loaded
      ? 'CVE data: ' + f.suites.join(', ') + ' — click an agent row for details.'
      : 'No advisory feeds loaded — run: sentinel-server refresh-feeds';
    renderAgents();
  } catch (e) { /* endpoint unavailable */ }
}
async function toggleCves(id) {
  const tb = document.getElementById('agents');
  const old = document.getElementById('cvedetail-' + id);
  if (old) { old.remove(); return; }
  const row = document.createElement('tr');
  row.id = 'cvedetail-' + id;
  row.innerHTML = '<td colspan="5" class="muted">loading CVE details…</td>';
  tb.appendChild(row);
  try {
    const r = await fetch('/api/v1/agents/' + encodeURIComponent(id) + '/cves');
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const d = await r.json();
    let html = `<div class="muted" style="margin:.3rem 0">${d.hit_count} CVE hit(s) across ${d.packages_checked} packages (suites: ${d.suites.join(', ')})` +
      (d.malformed_versions ? ` — ${d.malformed_versions} malformed version(s) skipped` : '') + '</div>';
    html += d.hits.length
      ? '<table><thead><tr><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed in</th><th>Urgency</th><th>CVSS</th><th>Status</th></tr></thead><tbody>' +
        d.hits.map(h => `<tr><td class="muted">${esc(h.cve)}</td><td>${esc(h.binary_pkg)}</td><td class="muted">${esc(h.installed)}</td>` +
          `<td class="muted">${esc(h.fixed_version || '—')}</td><td><span class="sev sev-${esc(h.urgency || 'none')}">${esc(h.urgency || '—')}</span></td>` +
          `<td class="muted">${h.nvd_score != null ? h.nvd_score.toFixed(1) + (h.nvd_severity ? ' ' + esc(h.nvd_severity) : '') : '—'}</td>` +
          `<td class="muted">${esc(h.status)}</td></tr>`).join('') +
        '</tbody></table>'
      : '<div class="ok">No known CVEs for this agent\'s packages in the loaded suites.</div>';
    row.innerHTML = `<td colspan="5">${html}</td>`;
  } catch (e) {
    row.innerHTML = `<td colspan="5" class="stale">failed to load CVE details: ${esc(String(e))}</td>`;
  }
}

async function doSearch() {
  const q = document.getElementById('q').value.trim();
  if (!q) return;
  try {
    const hits = await fetch('/api/v1/search?q=' + encodeURIComponent(q) + '&limit=50').then(r => r.json());
    if (hits.error) { document.getElementById('results').innerHTML = `<tr><td colspan="4" class="stale">${esc(hits.error)}</td></tr>`; return; }
    document.getElementById('results').innerHTML = hits.length ? hits.map(h =>
      `<tr><td class="muted">${esc(h.agent_id)}</td><td class="muted">${esc(h.kind)}</td>` +
      `<td class="muted">${ago(h.ts_ms)}</td><td><details><summary>payload</summary><pre>${esc(JSON.stringify(h.payload, null, 1))}</pre></details></td></tr>`
    ).join('') : '<tr><td colspan="4" class="muted">no results</td></tr>';
  } catch (e) { /* transient */ }
}
document.getElementById('q').addEventListener('keydown', e => { if (e.key === 'Enter') doSearch(); });

function connectWS() {
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${proto}//${location.host}/api/v1/ws`);
  ws.onopen = () => document.getElementById('live').classList.remove('off');
  ws.onclose = () => { document.getElementById('live').classList.add('off'); setTimeout(connectWS, 3000); };
  ws.onmessage = ev => {
    let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
    if (m.type === 'alert') {
      const tb = document.getElementById('alerts');
      if (tb.querySelector('.muted')) tb.innerHTML = '';
      tb.insertAdjacentHTML('afterbegin', alertRow(m));
      while (tb.rows.length > 100) tb.deleteRow(-1);
    }
    refreshStats();
  };
}

refreshStats(); refreshAlerts(); refreshAgents(); refreshCves(); connectWS();
setInterval(refreshStats, 10000);
setInterval(refreshAgents, 15000);
setInterval(refreshCves, 60000);
setInterval(refreshAlerts, 60000); // fallback in case WS dropped events
</script>
</body>
</html>"#;

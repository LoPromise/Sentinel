//! HTTPS API + built-in web UI (M1).
//!
//! Endpoints:
//!   POST /api/v1/enroll — exchange enrollment key for client cert
//!   GET  /api/v1/agents — fleet list
//!   GET  /api/v1/agents/{id}/events  — recent events (limit query param)
//!   DELETE /api/v1/agents/{id}       — delete an agent + all its stored data (admin)
//!   GET  /api/v1/agents/{id}/inventory — latest inventory snapshot
//!   GET  /api/v1/alerts — recent alerts (filters + ack/suppress state)
//!   POST /api/v1/alerts/{id}/ack — acknowledge an alert (admin)
//!   POST /api/v1/alerts/{id}/suppress — suppress an alert (admin)
//!   POST /api/v1/alerts/{id}/clear-state — clear ack/suppress (admin)
//!   GET  /api/v1/sca — fleet SCA scores (per agent+policy)
//!   GET  /api/v1/sca/{id} — one agent's latest SCA check results
//!   GET  /api/v1/search — FTS search over event payloads
//!   GET  /api/v1/rules — loaded decoders + rules
//!   GET  /api/v1/events — newest events fleet-wide (dashboard ticker)
//!   GET  /api/v1/cves/fleet_hits — fleet CVE hits grouped per CVE (admin)
//!   POST /api/v1/cves/refresh — on-demand feed refresh (admin)
//!   GET  /api/v1/enrollment_keys — list keys (admin); POST creates one
//!   DELETE /api/v1/enrollment_keys/{key} — revoke a key (admin)
//!   GET  /api/v1/ws — live alert/agent stream (WebSocket)
//!   GET  /api/v1/stats — counters
//!   GET  /api/v1/health — liveness
//!   GET  / — embedded web UI (rust-embed static SPA)
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use utoipa::OpenApi as _;

use axum::extract::ws::Message;
use axum::extract::{Extension, Path, Query, State, WebSocketUpgrade};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use axum::extract::ConnectInfo;
use rusqlite::Connection;
use rust_embed::RustEmbed;
use sentinel_common::{EnrollRequest, EnrollResponse, SecretString};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

use crate::advisory;
use crate::certs::Pki;
use crate::config::{NotificationsConfig, NotifyChannel, WatchConfig};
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
    /// agent_id -> (inventory ts_ms, CVE hits). Invalidated whenever the
    /// agent's latest inventory event changes, so /cves/fleet stays cheap.
    /// The full hit list is cached (not just the count) so the M5-2
    /// /cves/fleet_hits view can group hits per CVE without re-matching.
    pub cve_cache: Arc<Mutex<std::collections::HashMap<String, (i64, Vec<advisory::CveHit>)>>>,
    /// M4 (§4.8): the agent port's command side — used to push
    /// active-response commands to live sessions.
    pub agent_port: crate::agent_port::AgentPort,
    /// M5 (§4.9): auth config — when any password hash is set, every
    /// /api/v1 route except health/auth/enroll/static requires a session.
    pub auth: crate::config::AuthConfig,
    /// server.toml path (None = defaults) — the on-demand refresh endpoint
    /// reuses the `refresh-feeds` code path with it.
    pub config_path: Option<PathBuf>,
    /// Data directory (sentinel.db lives inside) — same purpose.
    pub data_dir: PathBuf,
    /// True while a feed refresh (timer or manual) is in flight.
    pub refreshing: Arc<AtomicBool>,
    /// M13: effective notification config (settings table when the GUI
    /// wrote it, else the config file) — GET /settings/notify fallback.
    pub notify_cfg: crate::config::NotificationsConfig,
    /// M13: effective agent-watch config — GET /settings/watch fallback.
    pub watch_cfg: crate::config::WatchConfig,
    /// M14: login/enroll failure throttling (in-memory counters).
    pub throttle: Arc<crate::throttle::Throttle>,
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/v1/health", get(health))
        .route("/api/v1/enroll", post(enroll))
        .route("/api/v1/agent/bin", get(agent_bin))
        .route("/api/v1/agent/ca", get(agent_ca))
        .route("/api/v1/agents", get(agents))
        .route("/api/v1/agents/{id}/events", get(agent_events))
        .route("/api/v1/agents/{id}/inventory", get(agent_inventory))
        .route("/api/v1/agents/{id}/cves", get(agent_cves))
        .route("/api/v1/agents/{id}", delete(agent_delete))
        .route("/api/v1/cves/fleet", get(cves_fleet))
        .route("/api/v1/cves/fleet_hits", get(cves_fleet_hits))
        .route("/api/v1/cves/refresh", post(cves_refresh))
        .route("/api/v1/alerts", get(alerts))
        .route("/api/v1/alerts/{id}/ack", post(alert_ack))
        .route("/api/v1/alerts/{id}/suppress", post(alert_suppress))
        .route("/api/v1/alerts/{id}/clear-state", post(alert_clear_state))
        .route("/api/v1/sca", get(sca_fleet))
        .route("/api/v1/sca/{id}", get(sca_agent))
        .route("/api/v1/active_response", post(active_response))
        .route("/api/v1/active_response/log", get(active_response_log))
        .route("/api/v1/malware/scans", get(malware_scans))
        .route("/api/v1/search", get(search))
        .route("/api/v1/rules", get(get_rules))
        .route("/api/v1/events", get(events_fleet))
        .route(
            "/api/v1/enrollment_keys",
            get(enrollment_keys_list).post(enrollment_key_create),
        )
        .route(
            "/api/v1/enrollment_keys/{key}",
            delete(enrollment_key_revoke),
        )
        .route("/api/v1/ws", get(ws))
        .route("/api/v1/stats", get(stats))
        // Post-M10: auto-patch (scheduled apt upgrade) + vuln stats chart
        .route(
            "/api/v1/patch/config",
            get(patch_config_get).put(patch_config_put),
        )
        .route("/api/v1/patch/runs", get(patch_runs))
        .route("/api/v1/patch/run", post(patch_run))
        .route("/api/v1/patch/hosts", get(patch_hosts))
        .route("/api/v1/patch/hosts/{agent_id}", put(patch_host_put))
        .route("/api/v1/stats/vulns", get(stats_vulns))
        .route(
            "/api/v1/ui/settings",
            get(ui_settings_get).put(ui_settings_put),
        )
        // M13: GUI-editable notification + agent-watch config
        .route(
            "/api/v1/settings/notify",
            get(settings_notify_get).put(settings_notify_put),
        )
        .route(
            "/api/v1/settings/watch",
            get(settings_watch_get).put(settings_watch_put),
        )
        // M5 auth (§4.9)
        .route("/api/v1/auth/login", post(auth_login))
        .route("/api/v1/auth/logout", post(auth_logout))
        .route("/api/v1/auth/me", get(auth_me))
        // M8: user management (admin-only; own password change for all roles)
        .route("/api/v1/users", get(users_list).post(users_create))
        .route("/api/v1/users/{username}", delete(users_delete))
        .route(
            "/api/v1/users/{username}/password",
            post(users_set_password),
        )
        .route("/api/v1/auth/password", post(auth_password))
        // M5-2: embedded web UI assets (public paths, see auth::is_public_path)
        .route("/app.js", get(asset_js))
        .route("/style.css", get(asset_css))
        .route("/favicon.svg", get(asset_favicon))
        // OpenAPI (§4.9): generated spec + swagger-ui page
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/api/v1/docs", get(docs_html))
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
        let s = db::session_lookup(&conn, &crate::auth::token_hash(&t), db::now_ms()).ok()??;
        // Role: the users table when known, the [auth] config otherwise
        // (config-only users keep working after a DB wipe).
        let role = db::user_role(&conn, &s.0)
            .ok()
            .flatten()
            .map(|r| crate::auth::role_str(&r))
            .unwrap_or_else(|| crate::auth::role_for(&s.0, &st.auth));
        Some((s.0, role))
    });
    let (username, role) = match session {
        Some(s) => s,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "not authenticated" })),
            )
                .into_response()
        }
    };
    // Viewer is read-only: GET/HEAD only — except the two user-scoped POSTs
    // every role needs (logout, own password change).
    if role == "viewer" {
        let m = req.method();
        let p = req.uri().path();
        let user_scoped = p == "/api/v1/auth/logout" || p == "/api/v1/auth/password";
        if m != axum::http::Method::GET && m != axum::http::Method::HEAD && !user_scoped {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "read-only role" })),
            )
                .into_response();
        }
    }
    let mut req = req;
    req.extensions_mut()
        .insert(crate::auth::Session { username, role });
    next.run(req).await
}

#[derive(Deserialize, utoipa::ToSchema)]
struct LoginReq {
    username: String,
    password: String,
}

/// POST /api/v1/auth/login — verify credentials, mint a session cookie.
/// Uniform 401 on bad username/password (no user enumeration).
#[utoipa::path(
 post,
 path = "/api/v1/auth/login",
 tag = "auth",
 request_body(content = LoginReq, description = "credentials"),
 responses((status = 200, description = "session cookie on success, uniform 401 on failure")),
)]
async fn auth_login(
    State(st): State<ApiState>,
    ConnectInfo(ip): ConnectInfo<std::net::SocketAddr>,
    Json(req): Json<LoginReq>,
) -> axum::response::Response {
    let username = req.username.trim();
    // M9: the plaintext password is secret material — wrap it (hardened
    // builds zeroize + mlock) instead of leaving it on the request heap.
    let password = SecretString::from_string(req.password);
    // The users table is canonical; the [auth] config hashes are the
    // bootstrap fallback (a wiped DB never locks anyone out).
    //
    // M14: the db guard is scoped to this block — the throttle sleep below
    // must not run under the lock (it would stall the alert writer for the
    // whole delay), and a `MutexGuard` isn't `Send` across an await anyway.
    let throttle_delay = {
        let conn = match st.db.lock() {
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
        let phc: Option<String> = db::user_lookup(&conn, username)
            .ok()
            .flatten()
            .map(|(h, _)| h)
            .or_else(|| match username {
                "admin" => st.auth.admin_password_hash.clone(),
                "viewer" => st.auth.viewer_password_hash.clone(),
                _ => None,
            });
        let ok = phc
            .as_deref()
            .map(|h| crate::auth::verify_password(password.as_str(), h))
            .unwrap_or(false);
        if ok {
            None
        } else {
            // Record the failure under username + IP; this request pays the
            // ramped delay (3 s, 6 s, 12 s, …).
            let delay = st.throttle.login_failure(username, ip.ip(), db::now_ms());
            warn!(
                "failed login attempt for user '{username}' from {} (throttled {}s)",
                ip.ip(),
                delay.as_secs()
            );
            Some(delay)
        }
    };
    if let Some(delay) = throttle_delay {
        tokio::time::sleep(delay).await;
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid credentials" })),
        )
            .into_response();
    }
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
    let role = db::user_role(&conn, username)
        .ok()
        .flatten()
        .map(|r| crate::auth::role_str(&r))
        .unwrap_or_else(|| crate::auth::role_for(username, &st.auth));
    let token = crate::auth::new_token();
    let ttl = st.auth.session_hours.saturating_mul(3600);
    if let Err(e) = db::create_session(
        &mut conn,
        &crate::auth::token_hash(&token),
        username,
        db::now_ms(),
        ttl,
    ) {
        warn!("session create failed: {e:#}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "internal error" })),
        )
            .into_response();
    }
    info!("login ok: {}", username);
    st.throttle.login_success(username, ip.ip());
    (
        StatusCode::OK,
        [(
            axum::http::header::SET_COOKIE,
            crate::auth::session_cookie(&token, ttl as i64),
        )],
        Json(serde_json::json!({
            "username": username,
            "role": role,
        })),
    )
        .into_response()
}

/// POST /api/v1/auth/logout — revoke the presented session.
#[utoipa::path(
 post,
 path = "/api/v1/auth/logout",
 tag = "auth",
 responses((status = 200, description = "session cleared")),
)]
async fn auth_logout(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    if let Some(t) = crate::auth::cookie_value(&headers, crate::auth::SESSION_COOKIE) {
        if let Ok(mut conn) = st.db.lock() {
            if let Err(e) = db::revoke_session(&mut conn, &crate::auth::token_hash(&t)) {
                warn!("session revoke failed: {e:#}");
            }
        }
    }
    (
        StatusCode::NO_CONTENT,
        [(
            axum::http::header::SET_COOKIE,
            crate::auth::expired_cookie(),
        )],
    )
        .into_response()
}

/// GET /api/v1/auth/me — public bootstrap for the SPA: tells it whether a
/// valid session exists and whether auth is configured at all.
#[utoipa::path(
 get,
 path = "/api/v1/auth/me",
 tag = "auth",
 responses((status = 200, description = "current session identity")),
)]
async fn auth_me(
    State(st): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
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
                    "role": db::user_role(&conn, &username)
                        .ok()
                        .flatten()
                        .map(|r| crate::auth::role_str(&r))
                        .unwrap_or_else(|| crate::auth::role_for(&username, &st.auth)),
                });
            }
        }
    }
    Json(body).into_response()
}

// ---------------------------------------------------------------------------
// M8: user management. The users table is canonical (seeded from [auth] on
// first start); everything here is admin-only except the own-password
// change, which every authenticated role may use.
// ---------------------------------------------------------------------------

/// Admin gate for the user-management endpoints. The auth middleware inserts
/// a Session on every gated request; a missing Session means auth is
/// disabled entirely (open API), which counts as admin. Returns the calling
/// user's name when a session is present, so handlers can do self-checks.
fn admin_gate(
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
) -> Result<Option<String>, axum::response::Response> {
    match sess {
        None => Ok(None),
        Some(s) if s.0.role == "admin" => Ok(Some(s.0.username)),
        Some(_) => Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "admin role required" })),
        )
            .into_response()),
    }
}

fn db_err() -> axum::response::Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": "db" })),
    )
        .into_response()
}

/// 400 with a JSON error message (M13: settings validation etc.).
fn bad(msg: &str) -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

/// Username shape: 2..=32 chars of [A-Za-z0-9._-].
fn valid_username(u: &str) -> bool {
    (2..=32).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn min_password_ok(p: &str) -> bool {
    p.chars().count() >= 8
}

fn password_too_short() -> axum::response::Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": "password must be at least 8 characters" })),
    )
        .into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
struct UserCreateReq {
    username: String,
    password: String,
    /// "admin" or "viewer" (default "viewer").
    #[serde(default)]
    role: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
struct UserPasswordReq {
    password: String,
}

#[derive(Deserialize, utoipa::ToSchema)]
struct OwnPasswordReq {
    current_password: String,
    new_password: String,
}

#[utoipa::path(
 get,
 path = "/api/v1/users",
 tag = "users",
 responses((status = 200, description = "all users")),
)]
async fn users_list(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    match db::list_users(&conn) {
        Ok(rows) => Json(serde_json::json!({
            "users": rows.iter().map(|u| serde_json::json!({
                "username": u.username,
                "role": u.role,
                "created_ms": u.created_ms,
            })).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(e) => {
            warn!("list_users: {e}");
            db_err()
        }
    }
}

#[utoipa::path(
 post,
 path = "/api/v1/users",
 tag = "users",
 request_body(content = UserCreateReq, description = "new user"),
 responses((status = 201, description = "created"), (status = 409, description = "username taken")),
)]
async fn users_create(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(body): Json<UserCreateReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let username = body.username.trim().to_string();
    if !valid_username(&username) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "username must be 2..=32 chars of [A-Za-z0-9._-]" })),
        )
            .into_response();
    }
    let role = match body.role.trim() {
        "" | "viewer" => "viewer",
        "admin" => "admin",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "role must be admin or viewer" })),
            )
                .into_response()
        }
    };
    // M9: wrap the plaintext password (hardened builds zeroize + mlock).
    let password = SecretString::from_string(body.password);
    if !min_password_ok(&password) {
        return password_too_short();
    }
    let hash = match crate::auth::hash_password(&password) {
        Ok(h) => h,
        Err(e) => {
            warn!("hash_password: {e}");
            return db_err();
        }
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    if db::user_lookup(&conn, &username).ok().flatten().is_some() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "user already exists" })),
        )
            .into_response();
    }
    match db::insert_user(&conn, &username, &hash, role, db::now_ms()) {
        Ok(()) => {
            info!("user created: {} ({})", username, role);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "username": username, "role": role })),
            )
                .into_response()
        }
        Err(e) => {
            warn!("insert_user: {e}");
            db_err()
        }
    }
}

#[utoipa::path(
 delete,
 path = "/api/v1/users/{username}",
 tag = "users",
 params(("username" = String, Path, description = "user to delete")),
 responses((status = 200, description = "deleted"), (status = 409, description = "self or last admin")),
)]
async fn users_delete(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Path(username): Path<String>,
) -> axum::response::Response {
    let me = match admin_gate(sess) {
        Ok(m) => m,
        Err(r) => return r,
    };
    if me.as_deref() == Some(username.as_str()) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "cannot delete your own account" })),
        )
            .into_response();
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let target = match db::user_lookup(&conn, &username) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "no such user" })),
            )
                .into_response()
        }
        Err(e) => {
            warn!("user_lookup: {e}");
            return db_err();
        }
    };
    if target.1 == "admin" && db::admin_count(&conn).unwrap_or(1) <= 1 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "last admin — promote another user first" })),
        )
            .into_response();
    }
    match db::delete_user(&conn, &username) {
        Ok(true) => {
            info!("user deleted: {}", username);
            Json(serde_json::json!({ "username": username, "deleted": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no such user" })),
        )
            .into_response(),
        Err(e) => {
            warn!("delete_user: {e}");
            db_err()
        }
    }
}

#[utoipa::path(
 post,
 path = "/api/v1/users/{username}/password",
 tag = "users",
 params(("username" = String, Path, description = "user")),
 request_body(content = UserPasswordReq, description = "new password"),
 responses((status = 200, description = "password set")),
)]
async fn users_set_password(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Path(username): Path<String>,
    Json(body): Json<UserPasswordReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    // M9: wrap the plaintext password (hardened builds zeroize + mlock).
    let password = SecretString::from_string(body.password);
    if !min_password_ok(&password) {
        return password_too_short();
    }
    let hash = match crate::auth::hash_password(&password) {
        Ok(h) => h,
        Err(e) => {
            warn!("hash_password: {e}");
            return db_err();
        }
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    match db::set_user_password(&conn, &username, &hash) {
        Ok(true) => {
            info!("password set for {}", username);
            Json(serde_json::json!({ "username": username, "password_set": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no such user" })),
        )
            .into_response(),
        Err(e) => {
            warn!("set_user_password: {e}");
            db_err()
        }
    }
}

/// POST /api/v1/auth/password — change your own password. Every
/// authenticated role may use this (the middleware exempts it from the
/// viewer read-only gate).
#[utoipa::path(
 post,
 path = "/api/v1/auth/password",
 tag = "auth",
 request_body(content = OwnPasswordReq, description = "current + new password"),
 responses((status = 200, description = "password changed")),
)]
async fn auth_password(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(body): Json<OwnPasswordReq>,
) -> axum::response::Response {
    let username = match sess {
        Some(s) => s.0.username,
        // No session ⇒ auth is disabled (open API): nothing to change.
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "no active session" })),
            )
                .into_response()
        }
    };
    // M9: both plaintext passwords are secret material — wrap them.
    let new_password = SecretString::from_string(body.new_password);
    let current_password = SecretString::from_string(body.current_password);
    if !min_password_ok(&new_password) {
        return password_too_short();
    }
    let new_hash = match crate::auth::hash_password(&new_password) {
        Ok(h) => h,
        Err(e) => {
            warn!("hash_password: {e}");
            return db_err();
        }
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    // Current hash: the users table, else the [auth] config fallback (a
    // config-only user whose DB row is gone, e.g. after a DB wipe).
    let existing = db::user_lookup(&conn, &username).ok().flatten();
    let current = existing
        .as_ref()
        .map(|(h, _)| h.clone())
        .or_else(|| match username.as_str() {
            "admin" => st.auth.admin_password_hash.clone(),
            "viewer" => st.auth.viewer_password_hash.clone(),
            _ => None,
        });
    let ok = current
        .as_deref()
        .map(|h| crate::auth::verify_password(current_password.as_str(), h))
        .unwrap_or(false);
    if !ok {
        warn!("password change: wrong current password for '{}'", username);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "wrong current password" })),
        )
            .into_response();
    }
    let res = match existing {
        Some(_) => db::set_user_password(&conn, &username, &new_hash).map(|_| ()), // Result<bool> -> Result<()> for the match
        // Config-only user: promote into the table with the new hash.
        None => db::insert_user(
            &conn,
            &username,
            &new_hash,
            crate::auth::role_for(&username, &st.auth),
            db::now_ms(),
        ),
    };
    match res {
        Ok(()) => {
            info!("password changed by {}", username);
            Json(serde_json::json!({ "username": username, "password_changed": true }))
                .into_response()
        }
        Err(e) => {
            warn!("password change write: {e}");
            db_err()
        }
    }
}

#[utoipa::path(
 get,
 path = "/api/v1/health",
 tag = "system",
 responses((status = 200, description = "liveness probe")),
)]
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "service": "sentinel-server",
        "version": crate::agent_port::SERVER_VERSION,
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/enroll",
    tag = "enrollment",
    request_body(content = sentinel_common::EnrollRequest, description = "enrollment key + hostname"),
    responses(
        (status = 200, description = "issued identity material"),
        (status = 429, description = "too many enroll attempts from this IP in the window"),
    ),
)]
async fn enroll(
    State(st): State<ApiState>,
    ConnectInfo(ip): ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<EnrollRequest>,
) -> (StatusCode, Json<EnrollResponse>) {
    // M14: cheap per-IP fixed-window cap — the enrollment key is 256-bit,
    // this only stops key-stuffing spam. Every attempt counts, successes
    // included.
    if !st.throttle.enroll_attempt(ip.ip(), db::now_ms()) {
        warn!("enroll rate limit hit for {}", ip.ip());
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(EnrollResponse {
                ok: false,
                agent_id: None,
                cert_pem: None,
                key_pem: None,
                agent_addr: None,
                error: Some("too many enroll attempts from this address".to_string()),
            }),
        );
    }
    let host_header = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let agent_addr = agent_addr_for(&st.agent_listen, host_header.as_deref());
    // M9: enrollment key = 64 hex chars of enrollment authority — secret
    // until consumed; wrap it (hardened builds zeroize + mlock).
    let key = SecretString::from_str(req.enrollment_key.trim());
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
        db::consume_key_and_insert_agent(&mut conn, key.as_str(), &agent_id, &req.hostname)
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
                    // transient copy: EnrollResponse is wire JSON (serde-owned);
                    // the SecretString copy is zeroized when the handler ends.
                    key_pem: Some(issued.1.as_str().to_string()),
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

#[utoipa::path(
 get,
 path = "/api/v1/agents",
 tag = "agents",
 responses((status = 200, description = "registered agents with last-seen state")),
)]
async fn agents(State(st): State<ApiState>) -> impl IntoResponse {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::list_agents(&conn) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("list_agents: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EventsQuery {
    pub limit: Option<i64>,
    /// Optional ?agent= narrows fleet events to one agent.
    pub agent: Option<String>,
}

#[utoipa::path(
 get,
 path = "/api/v1/agents/{id}/events",
 tag = "agents",
 params(
 ("id" = String, Path, description = "agent id"),
 EventsQuery,
 ),
 responses((status = 200, description = "event stream window for one agent")),
)]
async fn agent_events(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::recent_events(&conn, &id, limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("recent_events: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[utoipa::path(
 get,
 path = "/api/v1/agents/{id}/inventory",
 tag = "agents",
 params(
 ("id" = String, Path, description = "agent id"),
 ),
 responses((status = 200, description = "latest package inventory of one agent")),
)]
async fn agent_inventory(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::latest_inventory(&conn, &id) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"no inventory yet"})),
        )
            .into_response(),
        Err(e) => {
            warn!("latest_inventory: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct CvesQuery {
    /// Restrict matching to these suites; default: every suite in the feed store.
    pub suite: Option<Vec<String>>,
}

/// Query for /cves/fleet_hits: `active=1` narrows the rollup to hits that
/// carry no fix version in the feed yet (open/undetermined).
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct FleetHitsQuery {
    /// Show only active hits (no fix version in the feed yet)
    pub active: Option<String>,
}

/// GET /api/v1/agent/bin — serve the agent binary sitting next to the server
/// binary, so a new host can pull and enroll with nothing but curl. Public:
/// the enrollment key is the secret, the binary is not.
#[utoipa::path(
 get,
 path = "/api/v1/agent/bin",
 tag = "agents",
 responses(
 (status = 200, description = "agent binary (application/octet-stream)"),
 (status = 404, description = "no sentinel-agent next to the server binary"),
 ),
)]
async fn agent_bin() -> axum::response::Response {
    let path = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.join("sentinel-agent")))
        .filter(|p| p.is_file());
    let Some(path) = path else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "no sentinel-agent binary next to the server binary"
            })),
        )
            .into_response();
    };
    match std::fs::read(&path) {
        Ok(bytes) => (
            [
                (axum::http::header::CONTENT_TYPE, "application/octet-stream"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"sentinel-agent\"",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => {
            warn!("agent_bin read {}: {e}", path.display());
            db_err()
        }
    }
}

/// GET /api/v1/agent/ca — the CA certificate PEM a new agent needs to trust
/// the server. Public: certificates carry no secret.
#[utoipa::path(
 get,
 path = "/api/v1/agent/ca",
 tag = "agents",
 responses((status = 200, description = "CA certificate PEM")),
)]
async fn agent_ca(State(st): State<ApiState>) -> axum::response::Response {
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-pem-file")],
        st.pki.ca_cert_pem.clone(),
    )
        .into_response()
}

/// Delete an agent and everything stored for it: events (the FTS5 shadow
/// rows follow via the AFTER DELETE trigger on `events`), alerts, SCA
/// results, malware scans, anomaly state, the AR log, patch runs and vuln
/// stats. Admin only. Orphan data left by an out-of-band delete is swept
/// too; 404 only when the id matched nothing at all.
#[utoipa::path(
 delete,
 path = "/api/v1/agents/{id}",
 tag = "agents",
 params(("id" = String, Path, description = "agent id (live row or orphan data)")),
 responses(
 (status = 200, description = "deleted; body carries per-table counts"),
 (status = 401, description = "not authenticated"),
 (status = 403, description = "admin role required"),
 (status = 404, description = "no such agent and no stored data"),
 ),
)]
async fn agent_delete(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    match db::delete_agent(&conn, &id) {
        Ok(counts) if counts.agent_row || counts.total() > 0 => {
            info!("agent {id} deleted: {} data rows", counts.total());
            Json(serde_json::json!({
                "agent_id": id,
                "deleted": true,
                "counts": counts,
            }))
            .into_response()
        }
        Ok(_) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "no such agent" })),
        )
            .into_response(),
        Err(e) => {
            warn!("delete_agent: {e}");
            db_err()
        }
    }
}

/// CVE findings for one agent: matches its latest package inventory against
/// the stored debsecan feed (server-side matching, agents stay thin).
#[utoipa::path(
 get,
 path = "/api/v1/agents/{id}/cves",
 tag = "cves",
 params(
 ("id" = String, Path, description = "agent id"),
 CvesQuery,
 ),
 responses((status = 200, description = "CVE findings incl. feed_error when the advisory feed is stale")),
)]
async fn agent_cves(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Query(q): Query<CvesQuery>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };

    let suites: Vec<String> = match q.suite {
        Some(s) if !s.is_empty() => s,
        _ => debsecan::stored_suites(&conn).unwrap_or_default(),
    };
    if suites.is_empty() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(
                serde_json::json!({"error":"no feeds loaded; run `sentinel-server refresh-feeds`"}),
            ),
        )
            .into_response();
    }

    let payload = match db::latest_inventory(&conn, &id) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error":"no inventory yet"})),
            )
                .into_response()
        }
        Err(e) => {
            warn!("latest_inventory: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response();
        }
    };

    let packages = payload_packages(&payload);

    let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();
    match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
        Ok(report) => {
            let feed_ms: Option<i64> = advisory::get_feed_meta(&conn, "debsecan_refreshed_ms")
                .and_then(|v| v.parse().ok());
            // Last feed failure (debsecan or nvd), cleared by a clean refresh.
            let feed_err = advisory::get_feed_meta(&conn, "feed_error").filter(|s| !s.is_empty());
            Json(serde_json::json!({
            "agent_id": id,
            "suites": suite_refs,
            "feed_refreshed_ms": feed_ms,
            "feed_error": feed_err,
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
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"match"})),
            )
                .into_response()
        }
    }
}

/// Extract installed packages from an inventory payload. The agent sends
/// {"packages": {"manager": ..., "count": ..., "packages": [{name, version,
/// source?, source_version?}]}}; a bare array under "packages" is accepted
/// too (older/test payloads). Missing `source`/`source_version` fall back to
/// the binary name/version, exactly like debsecan's own rate_system.
pub(crate) fn payload_packages(payload: &serde_json::Value) -> Vec<debsecan::InstalledPkg> {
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
#[utoipa::path(
 get,
 path = "/api/v1/cves/fleet",
 tag = "cves",
 responses((status = 200, description = "fleet-wide CVE view")),
)]
async fn cves_fleet(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    let suites = debsecan::stored_suites(&conn).unwrap_or_default();
    let mut cache = match st.cve_cache.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"cache"})),
            )
                .into_response()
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
        let cached_hits: Option<Vec<advisory::CveHit>> = cache
            .get(&a.agent_id)
            .filter(|(cts, _)| *cts == ts)
            .map(|(_, hits)| hits.clone());
        let hits = match cached_hits {
            Some(h) => h.len(),
            None => {
                let packages = payload_packages(&payload);
                let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();
                match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
                    Ok(report) => {
                        cache.insert(a.agent_id.clone(), (ts, report.hits.clone()));
                        report.hits.len()
                    }
                    Err(e) => {
                        warn!("cves_fleet match_debsecan({}): {e}", a.agent_id);
                        agents_out
                            .push(serde_json::json!({"agent_id": a.agent_id, "cve_hits": null}));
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

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct AlertsQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
    pub rule_id: Option<i64>,
    pub level_min: Option<i64>,
    pub level_max: Option<i64>,
    pub since_ms: Option<i64>,
    /// "1"/"true" → acknowledged only; "0"/"false" → unacknowledged only.
    pub acked: Option<String>,
    /// Same convention for suppressed.
    pub suppressed: Option<String>,
    /// Substring match on description or agent_id.
    pub q: Option<String>,
}

fn parse_bool_flag(s: &str) -> Option<bool> {
    match s.trim() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

#[utoipa::path(
 get,
 path = "/api/v1/alerts",
 tag = "alerts",
 params(
 AlertsQuery,
 ),
 responses((status = 200, description = "alert list with filters")),
)]
async fn alerts(
    State(st): State<ApiState>,
    Query(q): Query<AlertsQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let filter = db::AlertFilter {
        agent: q.agent.filter(|s| !s.trim().is_empty()),
        rule_id: q.rule_id,
        level_min: q.level_min,
        level_max: q.level_max,
        since_ms: q.since_ms,
        acked: q.acked.as_deref().and_then(parse_bool_flag),
        suppressed: q.suppressed.as_deref().and_then(parse_bool_flag),
        q: q.q.filter(|s| !s.trim().is_empty()),
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::list_alerts_filtered(&conn, &filter, limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("list_alerts_filtered: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// Username of the acting session (for ack audit). Falls back to "system"
/// when auth is disabled (open first-run mode).
fn acting_user(session: Option<&crate::auth::Session>) -> String {
    session
        .map(|s| s.username.clone())
        .unwrap_or_else(|| "system".to_string())
}

#[utoipa::path(
 post,
 path = "/api/v1/alerts/{id}/ack",
 tag = "alerts",
 params(
 ("id" = i64, Path, description = "alert id"),
 ),
 responses((status = 200, description = "acknowledged")),
)]
async fn alert_ack(
    State(st): State<ApiState>,
    session: Option<Extension<crate::auth::Session>>,
    Path(id): Path<i64>,
) -> axum::response::Response {
    let user = acting_user(session.as_ref().map(|e| &e.0));
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::ack_alert(&conn, id, &user, db::now_ms() as i64) {
        Ok(true) => Json(serde_json::json!({"id": id, "acked": true})).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"no such alert"})),
        )
            .into_response(),
        Err(e) => {
            warn!("ack_alert({id}): {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SuppressReq {
    #[serde(default)]
    pub reason: String,
}

#[utoipa::path(
 post,
 path = "/api/v1/alerts/{id}/suppress",
 tag = "alerts",
 params(
 ("id" = i64, Path, description = "alert id"),
 ),
 request_body(content = SuppressReq, description = "suppress reason"),
 responses((status = 200, description = "suppressed (rule stays loaded, future alerts silenced)")),
)]
async fn alert_suppress(
    State(st): State<ApiState>,
    Path(id): Path<i64>,
    Json(body): Json<SuppressReq>,
) -> axum::response::Response {
    let reason = body.reason.trim().to_string();
    if reason.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"reason is required"})),
        )
            .into_response();
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::suppress_alert(&conn, id, &reason, db::now_ms() as i64) {
        Ok(true) => Json(serde_json::json!({"id": id, "suppressed": true})).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"no such alert"})),
        )
            .into_response(),
        Err(e) => {
            warn!("suppress_alert({id}): {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[utoipa::path(
 post,
 path = "/api/v1/alerts/{id}/clear-state",
 tag = "alerts",
 params(
 ("id" = i64, Path, description = "alert id"),
 ),
 responses((status = 200, description = "cooldown/novelty state cleared")),
)]
async fn alert_clear_state(
    State(st): State<ApiState>,
    Path(id): Path<i64>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::clear_alert_state(&conn, id) {
        Ok(true) => Json(serde_json::json!({"id": id, "cleared": true})).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error":"no such alert"})),
        )
            .into_response(),
        Err(e) => {
            warn!("clear_alert_state({id}): {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// Fleet-wide SCA scores (M4): one row per (agent, policy) with pass/total.
#[utoipa::path(
 get,
 path = "/api/v1/sca",
 tag = "sca",
 responses((status = 200, description = "fleet SCA results")),
)]
async fn sca_fleet(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::sca_summary(&conn) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("sca_summary: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// One agent's latest SCA results per check (M4).
#[utoipa::path(
 get,
 path = "/api/v1/sca/{id}",
 tag = "sca",
 params(
 ("id" = String, Path, description = "agent id"),
 ),
 responses((status = 200, description = "one agent's SCA results")),
)]
async fn sca_agent(State(st): State<ApiState>, Path(id): Path<String>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::sca_details(&conn, &id) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("sca_details: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// M4 (§4.8): request an active response on one agent. The server only ever
/// references an agent-local allowlist entry by NAME — the agent's own gates
/// (allowlist, cooldown, hourly cap, argv validation) decide what runs.
/// The request is audited server-side even when the agent is unreachable.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ActiveResponseRequest {
    pub agent_id: String,
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub alert_id: Option<i64>,
}

#[utoipa::path(
 post,
 path = "/api/v1/active_response",
 tag = "active_response",
 request_body(content = ActiveResponseRequest, description = "script + args to run"),
 responses((status = 200, description = "command pushed to a live agent session")),
)]
async fn active_response(
    State(st): State<ApiState>,
    Json(req): Json<ActiveResponseRequest>,
) -> axum::response::Response {
    let request_id = Uuid::new_v4().to_string();
    let ts_ms = sentinel_common::now_ms().max(0) as i64;
    let args_json = serde_json::to_string(&req.args).unwrap_or_else(|_| "[]".into());

    // 1. Audit the request FIRST (§4.8: every request is stored server-side,
    // even when delivery fails).
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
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
        if delivered {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(
            serde_json::json!({"request_id": request_id, "status": status, "delivered": delivered}),
        ),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Post-M10: auto-patch (scheduled apt upgrade) + vulnerability stats
// ---------------------------------------------------------------------------

/// Auto-patch schedule state, persisted as JSON in the `settings` table
/// (key `auto_patch`). UI-settable; the server timer drives the schedule
/// and pushes the first-party `apt_upgrade` command to every agent.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PatchConfig {
    /// Server-side schedule on/off (agents carry their own kill switch
    /// via `[auto_patch] auto_patch` in agent.toml).
    pub enabled: bool,
    /// Run interval in hours (clamped 1..=720). Default 24.
    pub interval_hours: u32,
    /// Epoch ms of the last dispatched round (0 = never).
    pub last_run_ms: i64,
    /// Status of the most recent report ("", "ok", "update_failed",
    /// "upgrade_failed", "no_agent").
    pub last_status: String,
    /// Epoch ms of the most recent report (0 = none).
    pub last_done_ms: i64,
}

const PATCH_CFG_KEY: &str = "auto_patch";

/// Read the auto-patch config (defaults when unset or corrupt).
pub fn read_patch_config(conn: &rusqlite::Connection) -> PatchConfig {
    let j: serde_json::Value = db::get_setting(conn, PATCH_CFG_KEY)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    PatchConfig {
        enabled: j.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
        interval_hours: j
            .get("interval_hours")
            .and_then(|v| v.as_u64())
            .map(|h| h.clamp(1, 720) as u32)
            .unwrap_or(24),
        last_run_ms: j.get("last_run_ms").and_then(|v| v.as_i64()).unwrap_or(0),
        last_status: j
            .get("last_status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        last_done_ms: j.get("last_done_ms").and_then(|v| v.as_i64()).unwrap_or(0),
    }
}

/// Persist the auto-patch config.
pub fn write_patch_config(conn: &rusqlite::Connection, cfg: &PatchConfig) -> anyhow::Result<()> {
    db::set_setting(conn, PATCH_CFG_KEY, &serde_json::to_string(cfg)?)
}

/// GET /api/v1/patch/config — auto-patch schedule state.
#[utoipa::path(
    get,
    path = "/api/v1/patch/config",
    tag = "patch",
    responses((status = 200, description = "auto-patch schedule config")),
)]
async fn patch_config_get(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let cfg = read_patch_config(&conn);
    drop(conn);
    Json(cfg).into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PatchConfigReq {
    pub enabled: Option<bool>,
    pub interval_hours: Option<u32>,
}

/// PUT /api/v1/patch/config — admin: update enabled / interval.
#[utoipa::path(
    put,
    path = "/api/v1/patch/config",
    tag = "patch",
    request_body = PatchConfigReq,
    responses((status = 200, description = "updated config"), (status = 403, description = "admin role required")),
)]
async fn patch_config_put(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(req): Json<PatchConfigReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let mut cfg = read_patch_config(&conn);
    if let Some(e) = req.enabled {
        cfg.enabled = e;
    }
    if let Some(h) = req.interval_hours {
        cfg.interval_hours = h.clamp(1, 720);
    }
    if let Err(e) = write_patch_config(&conn, &cfg) {
        warn!("patch config write failed: {e}");
        return db_err();
    }
    let out = cfg.clone();
    drop(conn);
    Json(out).into_response()
}

// --- UI settings (display preferences; currently: page descriptions) ---

/// GET /api/v1/ui/settings — public: UI preferences (page descriptions on/off).
#[utoipa::path(
    get,
    path = "/api/v1/ui/settings",
    tag = "ui",
    responses((status = 200, description = "UI settings")),
)]
async fn ui_settings_get(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let descriptions = db::get_setting(&conn, "ui_desc").map_or(true, |v| v != "0");
    drop(conn);
    Json(serde_json::json!({ "descriptions": descriptions })).into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UiSettingsReq {
    pub descriptions: Option<bool>,
}

/// PUT /api/v1/ui/settings — admin: switch the per-page descriptions on/off.
#[utoipa::path(
    put,
    path = "/api/v1/ui/settings",
    tag = "ui",
    request_body = UiSettingsReq,
    responses((status = 200, description = "updated UI settings"), (status = 403, description = "admin role required")),
)]
async fn ui_settings_put(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(req): Json<UiSettingsReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let current = db::get_setting(&conn, "ui_desc").map_or(true, |v| v != "0");
    let descriptions = req.descriptions.unwrap_or(current);
    if let Err(e) = db::set_setting(&conn, "ui_desc", if descriptions { "1" } else { "0" }) {
        warn!("ui settings write failed: {e}");
        return db_err();
    }
    drop(conn);
    Json(serde_json::json!({ "descriptions": descriptions })).into_response()
}

// --- M13: notification + agent-watch settings (GUI-editable) ---

/// GET /api/v1/settings/notify — admin: the effective notification config.
/// The settings table when the GUI wrote it, else the config-file values.
#[utoipa::path(
    get,
    path = "/api/v1/settings/notify",
    tag = "settings",
    responses((status = 200, description = "notification config"), (status = 403, description = "admin role required")),
)]
async fn settings_notify_get(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let cfg = db::get_setting(&conn, "notify")
        .and_then(|j| serde_json::from_str::<NotificationsConfig>(&j).ok())
        .unwrap_or_else(|| st.notify_cfg.clone());
    drop(conn);
    Json(cfg).into_response()
}

/// PUT /api/v1/settings/notify — admin: validate and store. The notifier
/// drain thread re-reads the key within one tick (~5 s); no restart needed.
#[utoipa::path(
    put,
    path = "/api/v1/settings/notify",
    tag = "settings",
    request_body = NotificationsConfig,
    responses((status = 200, description = "stored"), (status = 400, description = "invalid channel"), (status = 403, description = "admin role required")),
)]
async fn settings_notify_put(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(cfg): Json<NotificationsConfig>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    if cfg.min_level > 15 {
        return bad("min_level must be 0..=15");
    }
    for ch in &cfg.channels {
        match ch {
            NotifyChannel::Webhook { url, .. } => {
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return bad("webhook url must be http:// or https://");
                }
            }
            NotifyChannel::Ntfy { url, topic, .. } => {
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return bad("ntfy url must be http:// or https://");
                }
                if topic.trim().is_empty() {
                    return bad("ntfy channel needs a topic");
                }
            }
            NotifyChannel::Mqtt { url, topic, .. } => {
                if !url.starts_with("mqtt://") {
                    return bad("mqtt url must be mqtt://host[:port]");
                }
                if topic.trim().is_empty() {
                    return bad("mqtt channel needs a topic");
                }
            }
        }
    }
    let json = match serde_json::to_string(&cfg) {
        Ok(j) => j,
        Err(e) => return bad(&format!("serialize failed: {e}")),
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    if let Err(e) = db::set_setting(&conn, "notify", &json) {
        warn!("notify settings write failed: {e}");
        return db_err();
    }
    drop(conn);
    info!(
        channels = cfg.channels.len(),
        min_level = cfg.min_level,
        "notification config stored (GUI)"
    );
    Json(cfg).into_response()
}

/// GET /api/v1/settings/watch — admin: the effective agent-watch config.
#[utoipa::path(
    get,
    path = "/api/v1/settings/watch",
    tag = "settings",
    responses((status = 200, description = "agent-watch config"), (status = 403, description = "admin role required")),
)]
async fn settings_watch_get(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let cfg = db::get_setting(&conn, "watch")
        .and_then(|j| serde_json::from_str::<WatchConfig>(&j).ok())
        .unwrap_or_else(|| st.watch_cfg.clone());
    drop(conn);
    Json(cfg).into_response()
}

/// PUT /api/v1/settings/watch — admin: validate and store. The sweep re-reads
/// the key every tick (sweep_interval_secs itself needs a restart).
#[utoipa::path(
    put,
    path = "/api/v1/settings/watch",
    tag = "settings",
    request_body = WatchConfig,
    responses((status = 200, description = "stored"), (status = 400, description = "invalid value"), (status = 403, description = "admin role required")),
)]
async fn settings_watch_put(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(cfg): Json<WatchConfig>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    if !(5..=3600).contains(&cfg.heartbeat_secs) {
        return bad("heartbeat_secs must be 5..=3600 (match the agents' [agent] heartbeat_secs)");
    }
    if !(1..=1000).contains(&cfg.offline_after_factor) {
        return bad("offline_after_factor must be 1..=1000");
    }
    if !(5..=3600).contains(&cfg.sweep_interval_secs) {
        return bad("sweep_interval_secs must be 5..=3600");
    }
    let json = match serde_json::to_string(&cfg) {
        Ok(j) => j,
        Err(e) => return bad(&format!("serialize failed: {e}")),
    };
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    if let Err(e) = db::set_setting(&conn, "watch", &json) {
        warn!("watch settings write failed: {e}");
        return db_err();
    }
    drop(conn);
    info!(
        enabled = cfg.enabled,
        offline_after_secs = cfg.offline_after_factor * cfg.heartbeat_secs,
        "agent-watch config stored (GUI)"
    );
    Json(cfg).into_response()
}

#[derive(Serialize)]
struct PatchRunRow {
    request_id: String,
    agent_id: String,
    hostname: String,
    status: String,
    requested_ms: i64,
    finished_ms: i64,
    exit_code: Option<i64>,
    upgraded: Option<i64>,
    newly_installed: Option<i64>,
    removed: Option<i64>,
    not_upgraded: Option<i64>,
    reboot_required: bool,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct PatchRunsQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

/// GET /api/v1/patch/runs — auto-patch execution history, newest first.
#[utoipa::path(
    get,
    path = "/api/v1/patch/runs",
    tag = "patch",
    params(PatchRunsQuery),
    responses((status = 200, description = "patch run history")),
)]
async fn patch_runs(
    State(st): State<ApiState>,
    Query(q): Query<PatchRunsQuery>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let mut sql = String::from(
        "SELECT p.request_id, p.agent_id, COALESCE(a.hostname, p.agent_id), p.status,
                p.requested_ms, p.finished_ms, p.exit_code, p.upgraded, p.newly_installed,
                p.removed, p.not_upgraded, p.reboot_required
         FROM patch_runs p LEFT JOIN agents a ON a.agent_id = p.agent_id",
    );
    if q.agent.is_some() {
        sql.push_str(" WHERE p.agent_id = ?1");
    }
    sql.push_str(&format!(" ORDER BY p.requested_ms DESC LIMIT {limit}"));
    let row_map = |r: &rusqlite::Row| -> rusqlite::Result<PatchRunRow> {
        Ok(PatchRunRow {
            request_id: r.get(0)?,
            agent_id: r.get(1)?,
            hostname: r.get(2)?,
            status: r.get(3)?,
            requested_ms: r.get(4)?,
            finished_ms: r.get(5)?,
            exit_code: r.get(6)?,
            upgraded: r.get(7)?,
            newly_installed: r.get(8)?,
            removed: r.get(9)?,
            not_upgraded: r.get(10)?,
            reboot_required: r.get::<_, i64>(11)? != 0,
        })
    };
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(e) => {
            warn!("patch_runs query failed: {e}");
            return db_err();
        }
    };
    let rows: Vec<PatchRunRow> = if let Some(agent) = &q.agent {
        stmt.query_map(rusqlite::params![agent], row_map)
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    } else {
        stmt.query_map([], row_map)
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    };
    drop(stmt);
    drop(conn);
    Json(rows).into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PatchRunReq {
    pub agent_id: String,
}

/// POST /api/v1/patch/run — admin: on-demand apt upgrade on one agent.
/// Mirrors the active-response dispatch: audit row first, then deliver to
/// the live session ('no_agent' when the agent is offline).
#[utoipa::path(
    post,
    path = "/api/v1/patch/run",
    tag = "patch",
    request_body = PatchRunReq,
    responses((status = 200, description = "dispatched"), (status = 503, description = "agent offline")),
)]
async fn patch_run(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    Json(req): Json<PatchRunReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    if req.agent_id.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "agent_id required"})),
        )
            .into_response();
    }
    let request_id = Uuid::new_v4().to_string();
    let now = sentinel_common::now_ms().max(0) as i64;
    {
        let conn = match st.db.lock() {
            Ok(c) => c,
            Err(_) => return db_err(),
        };
        if let Err(e) = conn.execute(
            "INSERT INTO patch_runs(request_id, agent_id, status, requested_ms)
             VALUES (?1, ?2, 'requested', ?3)",
            rusqlite::params![request_id, req.agent_id, now],
        ) {
            warn!("patch_runs insert failed: {e}");
            return db_err();
        }
    }
    let delivered = st.agent_port.send_command(
        &req.agent_id,
        sentinel_common::ServerMsg::Command {
            name: "apt_upgrade".into(),
            args: serde_json::json!({"request_id": request_id}),
        },
    );
    if !delivered {
        if let Ok(c) = st.db.lock() {
            let _ = c.execute(
                "UPDATE patch_runs SET status = 'no_agent', finished_ms = ?2 WHERE request_id = ?1",
                rusqlite::params![request_id, now],
            );
        }
        warn!(agent = %req.agent_id, "auto-patch not delivered (agent offline?)");
    }
    let status = if delivered { "requested" } else { "no_agent" };
    (
        if delivered {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({
            "request_id": request_id, "status": status, "delivered": delivered
        })),
    )
        .into_response()
}

/// Per-host auto-patch view: OS identifiers + package manager + schedule
/// override (NULL = inherit the global value) + latest patch run.
#[derive(Serialize)]
struct PatchHostOut {
    #[serde(flatten)]
    host: db::PatchHostRow,
    manager: Option<&'static str>,
    eff_enabled: bool,
    eff_interval_hours: u32,
}

/// GET /api/v1/patch/hosts — the auto-patch host list: every agent with
/// its OS, package manager, schedule and latest run.
#[utoipa::path(
    get,
    path = "/api/v1/patch/hosts",
    tag = "patch",
    responses((status = 200, description = "per-host auto-patch list")),
)]
async fn patch_hosts(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let cfg = read_patch_config(&conn);
    let out: Vec<PatchHostOut> = match db::list_patch_hosts(&conn) {
        Ok(hosts) => hosts
            .into_iter()
            .map(|h| {
                let mut ids = vec![h.os_id.clone()];
                if !h.os_like.is_empty() {
                    ids.extend(h.os_like.split_whitespace().map(str::to_string));
                }
                PatchHostOut {
                    manager: sentinel_common::package_manager(&ids),
                    eff_enabled: h.sched_enabled.unwrap_or(cfg.enabled),
                    eff_interval_hours: h.sched_interval_hours.unwrap_or(cfg.interval_hours),
                    host: h,
                }
            })
            .collect(),
        Err(_) => return db_err(),
    };
    drop(conn);
    Json(out).into_response()
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct PatchHostReq {
    /// Per-host schedule override; absent/None = inherit the global value.
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub interval_hours: Option<u32>,
}

/// PUT /api/v1/patch/hosts/{agent_id} — admin: per-host schedule override.
/// Fields left out (or sent as null) inherit the global schedule again.
#[utoipa::path(
    put,
    path = "/api/v1/patch/hosts/{agent_id}",
    tag = "patch",
    request_body = PatchHostReq,
    responses(
        (status = 200, description = "saved"),
        (status = 400, description = "bad interval"),
        (status = 404, description = "unknown agent"),
    ),
)]
async fn patch_host_put(
    State(st): State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
    axum::extract::Path(agent_id): axum::extract::Path<String>,
    Json(req): Json<PatchHostReq>,
) -> axum::response::Response {
    if let Err(r) = admin_gate(sess) {
        return r;
    }
    if let Some(h) = req.interval_hours {
        if h == 0 || h > 720 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "interval_hours must be 1..=720"})),
            )
                .into_response();
        }
    }
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    if !db::agent_exists(&conn, &agent_id) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "unknown agent"})),
        )
            .into_response();
    }
    if let Err(e) = db::set_agent_patch_schedule(&conn, &agent_id, req.enabled, req.interval_hours)
    {
        drop(conn);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response();
    }
    drop(conn);
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Serialize)]
struct VulnStatRow {
    day_ms: i64,
    agent_id: String,
    hostname: String,
    hits: i64,
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
    kev: i64,
    /// Active-only series (hits with no fix version in the feed yet).
    /// NULL on rows written before the columns existed.
    active_hits: Option<i64>,
    active_critical: Option<i64>,
    active_high: Option<i64>,
    active_medium: Option<i64>,
    active_low: Option<i64>,
}

#[derive(Serialize)]
struct VulnStatsResp {
    days: i64,
    rows: Vec<VulnStatRow>,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct VulnStatsQuery {
    pub days: Option<i64>,
}

/// GET /api/v1/stats/vulns — daily per-agent vulnerability snapshot series
/// for the dashboard chart (debsecan match counts + KEV flags, written by
/// the daily timer and by every completed patch run).
#[utoipa::path(
    get,
    path = "/api/v1/stats/vulns",
    tag = "system",
    params(VulnStatsQuery),
    responses((status = 200, description = "vuln stats series")),
)]
async fn stats_vulns(
    State(st): State<ApiState>,
    Query(q): Query<VulnStatsQuery>,
) -> axum::response::Response {
    let days = q.days.unwrap_or(30).clamp(1, 365);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => return db_err(),
    };
    let cutoff = sentinel_common::now_ms().max(0) as i64 - days * 86_400_000;
    let rows: Vec<VulnStatRow> = conn
        .prepare(
            "SELECT v.day_ms, v.agent_id, COALESCE(a.hostname, v.agent_id),
                    v.hits, v.critical, v.high, v.medium, v.low, v.kev,
                    v.active_hits, v.active_critical, v.active_high,
                    v.active_medium, v.active_low
             FROM vuln_stats v LEFT JOIN agents a ON a.agent_id = v.agent_id
             WHERE v.day_ms >= ?1 ORDER BY v.day_ms ASC",
        )
        .and_then(|mut s| {
            s.query_map(rusqlite::params![cutoff], |r| {
                Ok(VulnStatRow {
                    day_ms: r.get(0)?,
                    agent_id: r.get(1)?,
                    hostname: r.get(2)?,
                    hits: r.get(3)?,
                    critical: r.get(4)?,
                    high: r.get(5)?,
                    medium: r.get(6)?,
                    low: r.get(7)?,
                    kev: r.get(8)?,
                    active_hits: r.get(9)?,
                    active_critical: r.get(10)?,
                    active_high: r.get(11)?,
                    active_medium: r.get(12)?,
                    active_low: r.get(13)?,
                })
            })
            .map(|rows| rows.filter_map(Result::ok).collect())
        })
        .unwrap_or_default();
    drop(conn);
    Json(VulnStatsResp { days, rows }).into_response()
}

/// M4 (§4.8): the active-response audit trail, newest first.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ActiveResponseLogQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

#[utoipa::path(
 get,
 path = "/api/v1/active_response/log",
 tag = "active_response",
 params(
 ActiveResponseLogQuery,
 ),
 responses((status = 200, description = "AR execution log")),
)]
async fn active_response_log(
    State(st): State<ApiState>,
    Query(q): Query<ActiveResponseLogQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::ar_log(&conn, q.agent.as_deref(), limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("ar_log: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// Recent malware scans (M3): newest first, optionally filtered by agent.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct MalwareScansQuery {
    pub limit: Option<i64>,
    pub agent: Option<String>,
}

#[utoipa::path(
 get,
 path = "/api/v1/malware/scans",
 tag = "malware",
 params(
 MalwareScansQuery,
 ),
 responses((status = 200, description = "YARA/ClamAV scan results")),
)]
async fn malware_scans(
    State(st): State<ApiState>,
    Query(q): Query<MalwareScansQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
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
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct SearchQuery {
    pub q: Option<String>,
    pub agent: Option<String>,
    pub limit: Option<i64>,
}

#[utoipa::path(
 get,
 path = "/api/v1/search",
 tag = "system",
 params(
 SearchQuery,
 ),
 responses((status = 200, description = "full-text event search")),
)]
async fn search(
    State(st): State<ApiState>,
    Query(q): Query<SearchQuery>,
) -> axum::response::Response {
    let query = q.q.unwrap_or_default();
    if query.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error":"empty query"})),
        )
            .into_response();
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::search_events(&conn, &query, q.agent.as_deref(), limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("search_events: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

/// Dump the loaded rule set (decoders + rules) for inspection/debugging.
#[utoipa::path(
 get,
 path = "/api/v1/rules",
 tag = "rules",
 responses((status = 200, description = "loaded decoders and rules")),
)]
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
#[utoipa::path(
 get,
 path = "/api/v1/ws",
 tag = "system",
 responses((status = 200, description = "websocket event stream (upgrade)")),
)]
async fn ws(State(st): State<ApiState>, ws: WebSocketUpgrade) -> axum::response::Response {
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

#[utoipa::path(
 get,
 path = "/api/v1/stats",
 tag = "system",
 responses((status = 200, description = "fleet statistics")),
)]
async fn stats(State(st): State<ApiState>) -> impl IntoResponse {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    };
    match db::stats(&conn) {
        Ok(s) => Json(s).into_response(),
        Err(e) => {
            warn!("stats: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error":"db"})),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// M5-2: embedded web UI (§4.9). One binary, no build step: the SPA is
// vanilla JS + CSS with hash routing, embedded from crates/server/static/
// via rust-embed. Auth gating is unchanged — / and the three asset paths
// are public (auth::is_public_path); every /api/v1 route keeps its rules.
// ---------------------------------------------------------------------------

#[derive(RustEmbed)]
#[folder = "static/"]
struct Assets;

fn asset_response(path: &str, content_type: &'static str) -> axum::response::Response {
    match Assets::get(path) {
        Some(f) => (
            [(axum::http::header::CONTENT_TYPE, content_type)],
            f.data.into_owned(),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "asset not embedded"})),
        )
            .into_response(),
    }
}

async fn index() -> axum::response::Response {
    asset_response("index.html", "text/html; charset=utf-8")
}

async fn asset_js() -> axum::response::Response {
    asset_response("app.js", "text/javascript; charset=utf-8")
}

async fn asset_css() -> axum::response::Response {
    asset_response("style.css", "text/css; charset=utf-8")
}

async fn asset_favicon() -> axum::response::Response {
    asset_response("favicon.svg", "image/svg+xml")
}

/// Newest events across the fleet (dashboard ticker). Optional ?agent=
/// narrows to one agent (then rows carry kind/ts_ms/payload only).

#[utoipa::path(
    get,
    path = "/api/v1/events",
    tag = "system",
    params(EventsQuery),
    responses((status = 200, description = "fleet event stream window")),
)]
async fn events_fleet(
    State(st): State<ApiState>,
    Query(q): Query<EventsQuery>,
) -> axum::response::Response {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    };
    if let Some(agent) = q.agent.filter(|s| !s.trim().is_empty()) {
        return match db::recent_events(&conn, &agent, limit) {
            Ok(rows) => Json(rows).into_response(),
            Err(e) => {
                warn!("recent_events({agent}): {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({"error": "db"})),
                )
                    .into_response()
            }
        };
    }
    match db::recent_events_fleet(&conn, limit) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("recent_events_fleet: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    }
}

/// POST /api/v1/cves/refresh — on-demand feed refresh (admin). Runs the
/// same debsecan+NVD refresh as the `refresh-feeds` CLI subcommand (feed
/// errors keep the last-good rows). A refresh already in flight (timer or
/// another click) short-circuits with 409. The response comes back when the
/// refresh finishes — NVD can make it take a few minutes.
#[utoipa::path(
 post,
 path = "/api/v1/cves/refresh",
 tag = "cves",
 responses(
     (status = 200, description = "refresh finished (ok=false: feed error(s), last-good kept)"),
     (status = 403, description = "admin role required"),
     (status = 409, description = "a refresh is already running"),
 ),
)]
async fn cves_refresh(
    st: State<ApiState>,
    sess: Option<axum::extract::Extension<crate::auth::Session>>,
) -> axum::response::Response {
    if let Err(resp) = admin_gate(sess) {
        return resp;
    }
    if st.refreshing.swap(true, Ordering::SeqCst) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({"error": "a feed refresh is already running"})),
        )
            .into_response();
    }
    let started = std::time::Instant::now();
    let (cfg_path, dir) = (st.config_path.clone(), st.data_dir.clone());
    let outcome = tokio::task::spawn_blocking(move || {
        crate::refresh_feeds(cfg_path, Some(dir), crate::FeedOpts::default())
    })
    .await;
    st.refreshing.store(false, Ordering::SeqCst);
    // Feeds changed (or were attempted): drop the per-agent match cache so
    // the next fleet view re-matches with fresh scores/KEV flags.
    st.cve_cache.lock().unwrap().clear();
    match outcome {
        Ok(Ok(true)) => Json(serde_json::json!({
            "ok": true,
            "took_ms": started.elapsed().as_millis(),
        }))
        .into_response(),
        Ok(Ok(false)) => Json(serde_json::json!({
            "ok": false,
            "took_ms": started.elapsed().as_millis(),
            "note": "feed error(s) — last-good data kept (see feed_meta)",
        }))
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("{e:#}")})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("refresh task: {e}")})),
        )
            .into_response(),
    }
}

/// Fleet-wide CVE view grouped per CVE: which agents/packages are affected
/// and whether a fixed version exists ("fix available?" per §4.9 page 4).
/// Reuses the same per-agent match cache as /cves/fleet, so repeated calls
/// are cheap; only inventory changes force a re-match. `active=1` narrows
/// the rollup to hits the feed carries no fix version for yet (open /
/// undetermined) — the "active CVEs" view of §4.4.
#[utoipa::path(
 get,
 path = "/api/v1/cves/fleet_hits",
 tag = "cves",
 params(FleetHitsQuery),
 responses((status = 200, description = "per-agent CVE hit rollup")),
)]
async fn cves_fleet_hits(
    State(st): State<ApiState>,
    Query(q): Query<FleetHitsQuery>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    };
    let suites = debsecan::stored_suites(&conn).unwrap_or_default();
    if suites.is_empty() {
        return (
 StatusCode::SERVICE_UNAVAILABLE,
 Json(serde_json::json!({"error": "no feeds loaded; run `sentinel-server refresh-feeds`"})),
 )
 .into_response();
    }
    let mut cache = match st.cve_cache.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "cache"})),
            )
                .into_response()
        }
    };
    let active_only = q.active.as_deref().and_then(parse_bool_flag).unwrap_or(false);
    let suite_refs: Vec<&str> = suites.iter().map(|s| s.as_str()).collect();

    // cve -> {agents, packages, fixed_versions, urgency, max nvd score}
    let mut groups: std::collections::BTreeMap<String, serde_json::Value> =
        std::collections::BTreeMap::new();
    let mut agents_no_inventory = Vec::new();
    for a in db::list_agents(&conn).unwrap_or_default() {
        let inv = match db::latest_inventory_with_ts(&conn, &a.agent_id) {
            Ok(Some(v)) => v,
            _ => {
                agents_no_inventory.push(a.agent_id.clone());
                continue;
            }
        };
        let (ts, payload) = inv;
        let hits: Vec<advisory::CveHit> = match cache
            .get(&a.agent_id)
            .filter(|(cts, _)| *cts == ts)
            .map(|(_, h)| h.clone())
        {
            Some(h) => h,
            None => {
                let packages = payload_packages(&payload);
                match debsecan::match_debsecan(&conn, &packages, &suite_refs) {
                    Ok(report) => {
                        cache.insert(a.agent_id.clone(), (ts, report.hits.clone()));
                        report.hits
                    }
                    Err(e) => {
                        warn!("cves_fleet_hits match_debsecan({}): {e}", a.agent_id);
                        continue;
                    }
                }
            }
        };
        for h in hits {
            if active_only && !advisory::is_active_hit(&h) {
                continue;
            }
            let g = groups.entry(h.cve.clone()).or_insert_with(|| {
                serde_json::json!({
                "cve": h.cve,
                "urgency": h.urgency,
                "fixed_version": null,
                "nvd_score": null,
                "nvd_severity": null,
                "kev": false,
                "agents": [],
                "packages": [],
                "hits": [],
                })
            });
            // Exploited-in-the-wild flag (CISA KEV catalog join).
            if h.kev {
                g["kev"] = serde_json::json!(true);
            }
            // Keep the highest CVSS score seen for this CVE.
            if let Some(score) = h.nvd_score {
                let cur = g["nvd_score"].as_f64().unwrap_or(f64::MIN);
                if score > cur {
                    g["nvd_score"] = serde_json::json!(score);
                    g["nvd_severity"] = h
                        .nvd_severity
                        .clone()
                        .map(serde_json::Value::from)
                        .unwrap_or(serde_json::Value::Null);
                }
            }
            if g["fixed_version"].is_null() && !h.fixed_version.is_empty() {
                g["fixed_version"] = serde_json::Value::String(h.fixed_version.clone());
            }
            let agents = g["agents"].as_array_mut().unwrap();
            if !agents
                .iter()
                .any(|x| x.as_str() == Some(a.agent_id.as_str()))
            {
                agents.push(serde_json::Value::String(a.agent_id.clone()));
            }
            let pkgs = g["packages"].as_array_mut().unwrap();
            let entry = serde_json::json!({
            "package": h.binary_pkg,
            "installed": h.installed,
            "status": h.status,
            });
            if !pkgs.contains(&entry) {
                pkgs.push(entry);
            }
            // Per-hit detail rows: host + package + status, properly paired
            // (the old detail view zipped agents × packages — a cross
            // product that paired every agent with every package).
            let hit_arr = g["hits"].as_array_mut().unwrap();
            let hit = serde_json::json!({
            "agent_id": a.agent_id,
            "hostname": a.hostname,
            "package": h.binary_pkg,
            "installed": h.installed,
            "status": h.status,
            });
            if !hit_arr.contains(&hit) {
                hit_arr.push(hit);
            }
        }
    }

    let mut cves: Vec<serde_json::Value> = groups.into_values().collect();
    // Most severe first: nvd score, then debsecan urgency (critical>high>...), then id.
    let urgency_rank = |s: &str| -> i64 {
        match s {
            "critical" => 5,
            "high" => 4,
            "medium" => 3,
            "low" => 2,
            _ => 1,
        }
    };
    cves.sort_by(|a, b| {
        // Known-exploited first, then nvd score, then debsecan urgency
        // (critical>high>...), then id.
        let ka = a["kev"].as_bool().unwrap_or(false);
        let kb = b["kev"].as_bool().unwrap_or(false);
        kb.cmp(&ka)
            .then_with(|| {
                let sa = a["nvd_score"].as_f64().unwrap_or(-1.0);
                let sb = b["nvd_score"].as_f64().unwrap_or(-1.0);
                sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                urgency_rank(b["urgency"].as_str().unwrap_or(""))
                    .cmp(&urgency_rank(a["urgency"].as_str().unwrap_or("")))
            })
            .then_with(|| {
                a["cve"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["cve"].as_str().unwrap_or(""))
            })
    });

    Json(serde_json::json!({
        "cves": cves,
        "agents_no_inventory": agents_no_inventory,
        "suites": suites,
        "active": active_only,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// M5-2: enrollment key management (the CLI `new-key` path, over the API).
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct NewKeyReq {
    #[serde(default = "default_key_uses")]
    pub uses: i64,
}

fn default_key_uses() -> i64 {
    1
}

#[utoipa::path(
 get,
 path = "/api/v1/enrollment_keys",
 tag = "enrollment",
 responses((status = 200, description = "enrollment keys")),
)]
async fn enrollment_keys_list(State(st): State<ApiState>) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    };
    match db::list_enrollment_keys(&conn) {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => {
            warn!("list_enrollment_keys: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    }
}

#[utoipa::path(
 post,
 path = "/api/v1/enrollment_keys",
 tag = "enrollment",
 request_body(content = NewKeyReq, description = "uses (1..=1000)"),
 responses((status = 200, description = "created key")),
)]
async fn enrollment_key_create(
    State(st): State<ApiState>,
    Json(body): Json<NewKeyReq>,
) -> axum::response::Response {
    if body.uses < 1 || body.uses > 1000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "uses must be 1..=1000"})),
        )
            .into_response();
    }
    // M9: 64 hex chars of enrollment authority — secret until used.
    let key = SecretString::from_string(format!(
        "{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    ));
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    };
    match db::insert_enrollment_key(&conn, key.as_str(), body.uses) {
        Ok(()) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"key": key.as_str(), "uses": body.uses})),
        )
            .into_response(),
        Err(e) => {
            warn!("insert_enrollment_key: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    }
}

#[utoipa::path(
 delete,
 path = "/api/v1/enrollment_keys/{key}",
 tag = "enrollment",
 params(
 ("key" = String, Path, description = "enrollment key"),
 ),
 responses((status = 200, description = "revoked")),
)]
async fn enrollment_key_revoke(
    State(st): State<ApiState>,
    Path(key): Path<String>,
) -> axum::response::Response {
    let conn = match st.db.lock() {
        Ok(c) => c,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    };
    match db::revoke_enrollment_key(&conn, &key) {
        Ok(true) => Json(serde_json::json!({"key": key, "revoked": true})).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "no such key"})),
        )
            .into_response(),
        Err(e) => {
            warn!("revoke_enrollment_key: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "db"})),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// OpenAPI (PLAN §4.9: "clean JSON REST, documented via utoipa").
// ---------------------------------------------------------------------------

const DOCS_HTML: &str = r##"<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Sentinel API</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css">
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
 window.onload = () => window.ui = SwaggerUIBundle({
 url: "/api/v1/openapi.json",
 dom_id: "#swagger-ui"
 });
  </script>
</body>
</html>
"##;

/// GET /api/v1/openapi.json — the generated OpenAPI 3 document.
#[utoipa::path(
 get,
 path = "/api/v1/openapi.json",
 tag = "docs",
 responses((status = 200, description = "this document")),
)]
async fn openapi_json() -> axum::response::Response {
    axum::response::Json(ApiDoc::openapi()).into_response()
}

/// GET /api/v1/docs — swagger-ui rendering of the spec (CDN assets).
#[utoipa::path(
 get,
 path = "/api/v1/docs",
 tag = "docs",
 responses((status = 200, description = "swagger-ui rendering of the spec")),
)]
async fn docs_html() -> axum::response::Response {
    axum::response::Response::builder()
        .header(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(axum::body::Body::from(DOCS_HTML))
        .unwrap()
}

/// The whole REST surface as an OpenAPI 3 document. Every /api/v1 route
/// except the embedded UI assets is documented; the spec itself and the
/// swagger-ui page are public paths (scripts fetch them without a session).
#[derive(utoipa::OpenApi)]
#[openapi(
 info(
 title = "Sentinel API",
 version = "0.1.0",
 description = "REST surface of sentinel-server: events, alerts, CVEs, SCA, malware scans, active response, enrollment, auth. Session-cookie auth: POST /api/v1/auth/login first; health, enroll, auth/*, openapi.json and docs are public."
 ),
 tags(
 (name = "system", description = "health, stats, search, websocket stream"),
 (name = "agents", description = "agent list, events, inventory"),
 (name = "cves", description = "debsecan/NVD advisory feeds and fleet CVE view"),
 (name = "alerts", description = "alert list, ack, suppress, clear-state"),
 (name = "sca", description = "security configuration assessment fleet view"),
 (name = "malware", description = "YARA/ClamAV scan results"),
 (name = "active_response", description = "push scripts to live agents + execution log"),
 (name = "patch", description = "scheduled apt auto-patch: config, run history, on-demand trigger"),
 (name = "ui", description = "server UI preferences"),
 (name = "settings", description = "GUI-editable notification + agent-watch config"),
 (name = "enrollment", description = "agent enrollment and enrollment keys"),
 (name = "auth", description = "session login/logout/me"),
 (name = "rules", description = "loaded decoder/rule sets"),
 (name = "docs", description = "this spec and its renderer")
 ),
 paths(
 health, stats, events_fleet, search, ws,
 agents, agent_events, agent_inventory,
 agent_cves, agent_delete, agent_bin, agent_ca,
 cves_fleet, cves_fleet_hits,
 alerts, alert_ack, alert_suppress, alert_clear_state,
 sca_fleet, sca_agent,
 malware_scans,
 active_response, active_response_log,
 get_rules,
 enroll, enrollment_keys_list, enrollment_key_create, enrollment_key_revoke,
 auth_login, auth_logout, auth_me, auth_password,
 users_list, users_create, users_delete, users_set_password,
 patch_config_get, patch_config_put, patch_runs, patch_run, patch_hosts, patch_host_put, stats_vulns,
 ui_settings_get, ui_settings_put,
 settings_notify_get, settings_notify_put, settings_watch_get, settings_watch_put,
 openapi_json, docs_html
 ),
 components(schemas(
 sentinel_common::EnrollRequest,
 sentinel_common::EnrollResponse,
 LoginReq,
 SuppressReq,
 ActiveResponseRequest,
 NewKeyReq,
 UserCreateReq,
 UserPasswordReq,
 OwnPasswordReq,
 PatchConfig,
 PatchConfigReq,
 PatchRunReq,
 PatchHostReq,
 UiSettingsReq,
 crate::config::NotificationsConfig,
 crate::config::NotifyChannel,
 crate::config::WatchConfig
 ))
)]
pub struct ApiDoc;

#[cfg(test)]
mod openapi_tests {
    use utoipa::OpenApi as _;

    #[test]
    fn spec_covers_the_full_surface() {
        let json = serde_json::to_string(&super::ApiDoc::openapi()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let paths = v["paths"].as_object().unwrap();
        for p in [
            "/api/v1/health",
            "/api/v1/enroll",
            "/api/v1/agents/{id}",
            "/api/v1/agents/{id}/cves",
            "/api/v1/agent/bin",
            "/api/v1/agent/ca",
            "/api/v1/cves/fleet_hits",
            "/api/v1/alerts/{id}/suppress",
            "/api/v1/sca/{id}",
            "/api/v1/active_response/log",
            "/api/v1/malware/scans",
            "/api/v1/enrollment_keys/{key}",
            "/api/v1/auth/login",
            "/api/v1/auth/password",
            "/api/v1/users",
            "/api/v1/users/{username}",
            "/api/v1/users/{username}/password",
            "/api/v1/stats",
            "/api/v1/patch/config",
            "/api/v1/patch/runs",
            "/api/v1/patch/run",
            "/api/v1/patch/hosts",
            "/api/v1/patch/hosts/{agent_id}",
            "/api/v1/stats/vulns",
            "/api/v1/openapi.json",
            "/api/v1/docs",
        ] {
            assert!(paths.contains_key(p), "missing path {p}");
        }
        assert!(paths.len() >= 38, "only {} paths documented", paths.len());
    }
}

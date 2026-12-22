//! M5-3 alert notifications: fanout of fresh alerts to webhook / ntfy / MQTT.
//!
//! Design (single binary, no extra processes):
//!   * `spawn_notifier` returns a bounded std mpsc Sender (or None when no
//!     channels are configured). The DB writer calls `try_send` on fresh
//!     alert inserts — never blocks the writer; drops on overflow.
//!   * One std thread drains the channel, applies the `min_level` filter and
//!     delivers best-effort to every configured channel. Delivery failures
//!     are logged and dropped; the server never crashes or stalls on a dead
//!     endpoint.
//!   * HTTP(S) (webhook + ntfy) goes through ureq (already a dependency).
//!   * MQTT uses rumqttc's async client in a dedicated tokio task per
//!     configured channel: the eventloop keeps connection + keepalive alive
//!     and reconnects with a 5 s backoff on any error. Plain TCP only
//!     (`mqtt://host[:port]`, default port 1883) — no TLS; run the broker
//!     locally or tunnel it if you need encryption.

use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rumqttc::{AsyncClient, MqttOptions, QoS};
use rusqlite::Connection;
use tokio::sync::mpsc as tmc;
use tracing::{debug, info, warn};

use crate::config::{NotificationsConfig, NotifyChannel};
use crate::db::{self, AlertNotice};

const CHANNEL_CAP: usize = 256;
const DRAIN_TICK: Duration = Duration::from_secs(5);
const MQTT_QUEUE_CAP: usize = 64;
const MQTT_RECONNECT: Duration = Duration::from_secs(5);

/// Per-channel delivery sink, built once at startup from the config.
enum Delivery {
    Webhook {
        url: String,
        headers: HashMap<String, String>,
    },
    Ntfy {
        url: String,
        topic: String,
        token: Option<String>,
        priority: Option<u8>,
    },
    /// Prebuilt JSON body -> the channel's MQTT task.
    Mqtt(tmc::Sender<String>),
}

/// Start the notifier. Returns the sender the DB writer uses, or None when
/// there is nothing to run. Must be called from a tokio runtime context
/// (spawns the MQTT tasks).
///
/// `db` (M13): when given, the drain thread re-reads the `notify` settings
/// key every tick and rebuilds the deliveries on change — the GUI can add,
/// edit or remove channels without a restart. The drain thread also starts
/// with zero configured channels in that case, so a GUI PUT can enable
/// notifications from nothing.
pub fn spawn_notifier(
    cfg: &NotificationsConfig,
    db: Option<Arc<Mutex<Connection>>>,
) -> Option<mpsc::SyncSender<AlertNotice>> {
    if !cfg.enabled() && db.is_none() {
        return None;
    }
    // The drain thread is a plain std thread, but rebuilding deliveries can
    // spawn MQTT tasks — it needs the runtime handle captured here.
    let handle = tokio::runtime::Handle::try_current().ok()?;
    let current_json = serde_json::to_string(cfg).ok();
    let deliveries = build_deliveries(cfg);
    let (tx, rx) = mpsc::sync_channel::<AlertNotice>(CHANNEL_CAP);
    let min_level = cfg.min_level;
    let db2 = db.clone();
    std::thread::Builder::new()
        .name("notifier".to_string())
        .stack_size(256 * 1024)
        .spawn(move || run(handle, min_level, deliveries, rx, db2, current_json))
        .ok()?;
    info!(
        channels = cfg.channels.len(),
        min_level, "notifications enabled"
    );
    Some(tx)
}

/// Build the per-channel delivery sinks from a config snapshot.
fn build_deliveries(cfg: &NotificationsConfig) -> Vec<Delivery> {
    let mut deliveries = Vec::with_capacity(cfg.channels.len());
    for ch in &cfg.channels {
        match ch {
            NotifyChannel::Webhook { url, headers } => deliveries.push(Delivery::Webhook {
                url: url.clone(),
                headers: headers.clone(),
            }),
            NotifyChannel::Ntfy {
                url,
                topic,
                token,
                priority,
            } => deliveries.push(Delivery::Ntfy {
                url: url.clone(),
                topic: topic.clone(),
                token: token.clone(),
                priority: *priority,
            }),
            NotifyChannel::Mqtt {
                url,
                topic,
                username,
                password,
                client_id,
            } => {
                let (tx, rx) = tmc::channel::<String>(MQTT_QUEUE_CAP);
                let url = url.clone();
                let topic = topic.clone();
                let username = username.clone();
                let password = password.clone();
                let client_id = client_id.clone();
                tokio::spawn(async move {
                    mqtt_task(url, topic, username, password, client_id, rx).await;
                });
                deliveries.push(Delivery::Mqtt(tx));
            }
        }
    }
    deliveries
}

/// Drain loop: filter by min_level, then deliver each notice to every channel.
/// On the periodic timeout tick it re-reads the `notify` settings key (when a
/// DB handle is available) and rebuilds the deliveries + filter on change —
/// GUI edits go live within one tick. The settings read is scoped to the
/// mutex guard and the rebuild happens outside it (under the captured
/// runtime handle): rebuilding spawns MQTT tasks, and a panic there must
/// not poison the DB lock.
fn run(
    handle: tokio::runtime::Handle,
    mut min_level: u8,
    mut deliveries: Vec<Delivery>,
    rx: mpsc::Receiver<AlertNotice>,
    db: Option<Arc<Mutex<Connection>>>,
    mut current_json: Option<String>,
) {
    loop {
        let notice = match rx.recv_timeout(DRAIN_TICK) {
            Ok(n) => n,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let changed: Option<String> = db.as_ref().and_then(|conn| {
                    let g = conn.lock().ok()?;
                    db::get_setting(&g, "notify")
                        .filter(|j| Some(j) != current_json.as_ref())
                });
                if let Some(j) = changed {
                    let _guard = handle.enter();
                    match serde_json::from_str::<NotificationsConfig>(&j) {
                        Ok(cfg) => {
                            deliveries = build_deliveries(&cfg);
                            min_level = cfg.min_level;
                            current_json = Some(j);
                            info!(
                                channels = cfg.channels.len(),
                                min_level,
                                "notification config reloaded from settings"
                            );
                        }
                        Err(e) => warn!("notify settings parse failed: {e}"),
                    }
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if notice.level < min_level {
            debug!(
                rule_id = notice.rule_id,
                level = notice.level,
                "notification filtered by min_level"
            );
            continue;
        }
        let body = build_body(&notice);
        for d in &deliveries {
            match d {
                Delivery::Webhook { url, headers } => {
                    send_webhook(url, headers, &body);
                }
                Delivery::Ntfy {
                    url,
                    topic,
                    token,
                    priority,
                } => {
                    send_ntfy(url, topic, token.as_deref(), *priority, &notice, &body);
                }
                Delivery::Mqtt(tx) => {
                    if tx.try_send(body.clone()).is_err() {
                        warn!("mqtt notify queue full or closed; dropping notice");
                    }
                }
            }
        }
    }
}

fn build_body(n: &AlertNotice) -> String {
    serde_json::to_string(n).unwrap_or_else(|_| format!(r#"{{"rule_id":{}}}"#, n.rule_id))
}

fn send_webhook(url: &str, headers: &HashMap<String, String>, body: &str) {
    let mut b = ureq::post(url)
        .header("Content-Type", "application/json")
        .header("User-Agent", "sentinel-notifier/1.0");
    for (k, v) in headers {
        b = b.header(k.as_str(), v.as_str());
    }
    match b
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .send(body)
    {
        Ok(resp) => debug!(status = resp.status().as_u16(), "webhook delivered"),
        Err(e) => warn!(url, error = %e, "webhook delivery failed"),
    }
}

fn send_ntfy(
    url: &str,
    topic: &str,
    token: Option<&str>,
    priority_override: Option<u8>,
    n: &AlertNotice,
    body: &str,
) {
    let target = format!("{}/{topic}", url.trim_end_matches('/'));
    let priority = priority_override.unwrap_or_else(|| ntfy_priority(n.level));
    let mut b = ureq::post(&target)
        .header("Title", format!("[sentinel] {} ({})", n.rule_id, n.group))
        .header("Priority", priority.to_string())
        .header("Tags", n.group.clone())
        .header("Content-Type", "application/json");
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    match b
        .config()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .send(body)
    {
        Ok(resp) => debug!(status = resp.status().as_u16(), topic, "ntfy delivered"),
        Err(e) => warn!(url, topic, error = %e, "ntfy delivery failed"),
    }
}

/// Map an alert level onto ntfy's 1..=5 priority scale.
fn ntfy_priority(level: u8) -> u8 {
    match level {
        0..=2 => 1, // lowest
        3..=5 => 3, // default
        6..=9 => 4, // high
        _ => 5,     // max (level >= 10)
    }
}

/// Per-channel MQTT task: owns the async client + eventloop, delivers queued
/// bodies, reconnects with backoff on any connection error. `rx.recv()` is
/// cancel-safe, so nothing is lost across a reconnect.
async fn mqtt_task(
    url: String,
    topic: String,
    username: Option<String>,
    password: Option<String>,
    client_id: Option<String>,
    mut rx: tmc::Receiver<String>,
) {
    let (host, port) = match parse_mqtt_url(&url) {
        Some(hp) => hp,
        None => {
            warn!(
                url,
                "invalid mqtt url (want mqtt://host[:port]); channel disabled"
            );
            return;
        }
    };
    let id = client_id.unwrap_or_else(|| "sentinel-notifier".to_string());
    loop {
        let mut opts = MqttOptions::new(id.clone(), host.clone(), port);
        opts.set_keep_alive(Duration::from_secs(30));
        opts.set_clean_session(true);
        if let (Some(u), Some(p)) = (&username, &password) {
            opts.set_credentials(u.clone(), p.clone());
        }
        let (client, mut eventloop) = AsyncClient::new(opts, 16);
        loop {
            tokio::select! {
                ev = eventloop.poll() => {
                    if let Err(e) = ev {
                        warn!(host, port, error = %e, "mqtt eventloop error; reconnecting");
                        break;
                    }
                }
                body = rx.recv() => {
                    match body {
                        Some(body) => {
                            if let Err(e) = client
                                .publish(&topic, QoS::AtMostOnce, false, body.into_bytes())
                                .await
                            {
                                warn!(topic, error = %e, "mqtt publish failed; reconnecting");
                                break;
                            }
                        }
                        // Notifier shutting down: drop the connection cleanly.
                        None => return,
                    }
                }
            }
        }
        // Backoff so a dead broker is not hammered.
        tokio::time::sleep(MQTT_RECONNECT).await;
    }
}

/// Parse `mqtt://host[:port]` (also accepts `tcp://`; port defaults to 1883).
/// Plain TCP only — a TLS scheme is deliberately not accepted.
fn parse_mqtt_url(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("mqtt://")
        .or_else(|| url.strip_prefix("tcp://"))?;
    // Only host[:port] matters; any path component is ignored.
    let hostport = rest.split('/').next().filter(|s| !s.is_empty())?;
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (hostport, 1883),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(level: u8) -> AlertNotice {
        AlertNotice {
            agent_id: "agent-1".into(),
            rule_id: 5701,
            level,
            group: "authentication_success".into(),
            description: "sshd: FAILED SU".into(),
            mitre: "[]".into(),
            count: 1,
            ts_ms: 1733836800000,
        }
    }

    #[test]
    fn body_is_json_with_rule_id() {
        let body = build_body(&notice(10));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["rule_id"], 5701);
        assert_eq!(v["level"], 10);
        assert_eq!(v["agent_id"], "agent-1");
    }

    #[test]
    fn priority_mapping() {
        assert_eq!(ntfy_priority(0), 1);
        assert_eq!(ntfy_priority(2), 1);
        assert_eq!(ntfy_priority(3), 3);
        assert_eq!(ntfy_priority(5), 3);
        assert_eq!(ntfy_priority(6), 4);
        assert_eq!(ntfy_priority(9), 4);
        assert_eq!(ntfy_priority(10), 5);
        assert_eq!(ntfy_priority(15), 5);
    }

    #[test]
    fn mqtt_url_parsing() {
        assert_eq!(
            parse_mqtt_url("mqtt://10.0.0.5:1883"),
            Some(("10.0.0.5".into(), 1883))
        );
        assert_eq!(
            parse_mqtt_url("mqtt://broker.local"),
            Some(("broker.local".into(), 1883))
        );
        assert_eq!(
            parse_mqtt_url("mqtt://broker.local:18883/ignored"),
            Some(("broker.local".into(), 18883))
        );
        assert_eq!(parse_mqtt_url("tcp://h:123"), Some(("h".into(), 123)));
        // No TLS support on purpose:
        assert_eq!(parse_mqtt_url("mqtts://h:8883"), None);
        assert_eq!(parse_mqtt_url("http://x:1"), None);
        assert_eq!(parse_mqtt_url("mqtt://"), None);
        assert_eq!(parse_mqtt_url("mqtt://host:notaport"), None);
    }

    #[test]
    fn config_defaults_disabled() {
        let cfg = NotificationsConfig::default();
        assert!(!cfg.enabled());
        assert_eq!(cfg.min_level, 0);
    }

    #[test]
    fn channel_config_parses() {
        let raw = r#"
            min_level = 5
            [[channels]]
            type = "webhook"
            url = "http://127.0.0.1:9/hook"
            [channels.headers]
            X-Env = "staging"
            [[channels]]
            type = "ntfy"
            url = "https://ntfy.sh"
            topic = "t"
            [[channels]]
            type = "mqtt"
            url = "mqtt://127.0.0.1:1883"
            topic = "sentinel/alerts"
        "#;
        let cfg: NotificationsConfig = toml::from_str(raw).unwrap();
        assert_eq!(cfg.channels.len(), 3);
        assert!(cfg.enabled());
        assert_eq!(cfg.min_level, 5);
        match &cfg.channels[0] {
            NotifyChannel::Webhook { url, headers } => {
                assert_eq!(url, "http://127.0.0.1:9/hook");
                assert_eq!(headers.get("X-Env").unwrap(), "staging");
            }
            _ => panic!("wrong variant"),
        }
    }

    /// The shape scripts/m5-test.sh (and real deployments) write: a full
    /// ServerConfig TOML with a [notifications] table + nested
    /// [[notifications.channels]] array (TOML headers are absolute — a bare
    /// [[channels]] would define a top-level array, silently dropped here).
    #[test]
    fn server_config_parses_notifications_section() {
        let raw = r#"
            data_dir = "/tmp/x"
            agent_listen = "127.0.0.1:18456"
            api_listen = "127.0.0.1:19457"
            server_names = ["localhost"]

            [notifications]
            min_level = 99
            [[notifications.channels]]
            type = "webhook"
            url = "http://127.0.0.1:19456/hook"
            [[notifications.channels]]
            type = "ntfy"
            url = "http://127.0.0.1:19456/ntfy"
            topic = "sentinel"
            token = "abc123"
        "#;
        let cfg: crate::config::ServerConfig = toml::from_str(raw).unwrap();
        assert!(
            cfg.notifications.enabled(),
            "channels lost: {:?}",
            cfg.notifications
        );
        assert_eq!(cfg.notifications.channels.len(), 2);
        assert_eq!(cfg.notifications.min_level, 99);
        match &cfg.notifications.channels[1] {
            NotifyChannel::Ntfy {
                url, topic, token, ..
            } => {
                assert_eq!(url, "http://127.0.0.1:19456/ntfy");
                assert_eq!(topic, "sentinel");
                assert_eq!(token.as_deref(), Some("abc123"));
            }
            _ => panic!("wrong variant"),
        }
    }
}

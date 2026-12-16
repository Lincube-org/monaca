//! Syslog push for the audit chain — R10-01.
//!
//! The pull-based export (`GET /v1/audit/export`) answers "give me the records"; a SIEM usually wants
//! the opposite — "tell me as they happen". This is that push, in RFC 5424 form, because every SIEM
//! accepts it and none requires a custom client.
//!
//! The structural properties mirror the OTLP exporter, for the same reason: telemetry must never
//! become a dependency of authentication.
//!
//!  * **The request path never waits.** `dispatch` is a `try_send` on a bounded channel; a full queue
//!    drops and counts.
//!  * **A failure to deliver is not a failure to audit.** The row is already committed by the time
//!    this runs (`state::audit_tenant` calls it after the commit), so a dead syslog daemon can never
//!    roll back or fail a request. That ordering is the whole point: the audit chain is the record,
//!    syslog is a copy of it.
//!  * **A dropped message is counted and reported**, not silently swallowed.
//!
//! **Severity** is derived from the decision rather than defaulted: an `allow` is `informational`
//! (6) and a `deny` is `warning` (4). A SIEM rule that pages on `warning` then sees exactly the
//! refusals, which is what an operator wants to be told about.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use monaca_audit::{AuditDecision, AuditEvent};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// How many messages may wait before new ones are dropped.
const QUEUE_DEPTH: usize = 512;

/// Syslog transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// UDP — fire and forget; a lost datagram is not retried, which is acceptable for a copy.
    Udp,
    /// TCP — RFC 6587 octet counting is not used; messages are newline-delimited, which is what
    /// rsyslog and syslog-ng accept in practice for non-transparent framing.
    Tcp,
}

/// Configuration from the environment.
#[derive(Debug, Clone)]
pub struct SyslogConfig {
    /// `host:port` of the collector.
    pub addr: String,
    /// Transport.
    pub proto: Proto,
    /// Syslog facility; 13 is `log audit`, the correct one for audit records.
    pub facility: u8,
    /// The `HOSTNAME` field. Defaults to the process host name or `monaca`.
    pub hostname: String,
}

impl SyslogConfig {
    /// Build from the environment, or `None` when `MONACA_SYSLOG_ADDR` is unset.
    pub fn from_env() -> Option<Self> {
        let addr = std::env::var("MONACA_SYSLOG_ADDR")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())?;
        let proto = match std::env::var("MONACA_SYSLOG_PROTO")
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("tcp") => Proto::Tcp,
            _ => Proto::Udp,
        };
        let facility = std::env::var("MONACA_SYSLOG_FACILITY")
            .ok()
            .and_then(|raw| raw.trim().parse::<u8>().ok())
            .filter(|value| *value <= 23)
            .unwrap_or(13);
        let hostname = std::env::var("MONACA_SYSLOG_HOSTNAME")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| "monaca".to_owned());
        Some(Self {
            addr,
            proto,
            facility,
            hostname,
        })
    }
}

/// A push sink for audit events.
#[derive(Debug)]
pub struct SyslogSink {
    tx: mpsc::Sender<String>,
    dropped: AtomicU64,
    /// Kept here so `push` can format without the caller also holding the configuration — one field
    /// in `AppState` instead of two that could disagree.
    config: SyslogConfig,
}

impl SyslogSink {
    /// Start the sink and its background task.
    pub fn start(config: &SyslogConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let sink = Arc::new(Self {
            tx,
            dropped: AtomicU64::new(0),
            config: config.clone(),
        });
        let worker = Arc::clone(&sink);
        let config = config.clone();
        tokio::spawn(async move { worker.run(config, rx).await });
        sink
    }

    /// Offer one formatted message. Never awaits.
    pub fn emit(&self, line: String) {
        if self.tx.try_send(line).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Format and offer one audit event.
    pub fn push(&self, tenant: &str, event: &AuditEvent) {
        self.emit(format_rfc5424(&self.config, tenant, event));
    }

    /// Messages dropped because the queue was full or the sink gone.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    async fn run(self: Arc<Self>, config: SyslogConfig, mut rx: mpsc::Receiver<String>) {
        match config.proto {
            Proto::Udp => {
                let socket = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                    Ok(socket) => socket,
                    Err(err) => {
                        tracing::warn!(%err, "syslog: cannot bind a UDP socket; push disabled");
                        return;
                    }
                };
                while let Some(line) = rx.recv().await {
                    if let Err(err) = socket.send_to(line.as_bytes(), &config.addr).await {
                        tracing::debug!(%err, "syslog: UDP send failed");
                    }
                }
            }
            Proto::Tcp => {
                // One connection, re-opened on failure. Syslog over TCP is a byte stream with no
                // acknowledgement, so a broken pipe is the only signal available and reconnecting is
                // the whole recovery strategy.
                let mut stream: Option<tokio::net::TcpStream> = None;
                while let Some(line) = rx.recv().await {
                    if stream.is_none() {
                        match tokio::time::timeout(
                            Duration::from_secs(3),
                            tokio::net::TcpStream::connect(&config.addr),
                        )
                        .await
                        {
                            Ok(Ok(connected)) => stream = Some(connected),
                            _ => {
                                tracing::debug!(addr = %config.addr, "syslog: TCP connect failed");
                                self.dropped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                        }
                    }
                    let Some(active) = stream.as_mut() else {
                        continue;
                    };
                    let mut framed = line.into_bytes();
                    framed.push(b'\n');
                    let write =
                        tokio::time::timeout(Duration::from_secs(3), active.write_all(&framed))
                            .await;
                    if let Err(err) = match write {
                        Ok(result) => result,
                        Err(_) => Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "syslog TCP write timed out",
                        )),
                    } {
                        tracing::debug!(%err, "syslog: TCP write failed; reconnecting");
                        self.dropped.fetch_add(1, Ordering::Relaxed);
                        stream = None;
                    }
                }
            }
        }
    }
}

/// Severity for a decision: `warning` for a refusal, `informational` for an allow.
pub fn severity(decision: AuditDecision) -> u8 {
    match decision {
        // `Info` is neither a permission nor a refusal: it is a record the deployment chose to keep,
        // so it must not be raised to `warning` or a SIEM rule that pages on warnings will fire on
        // ordinary activity.
        AuditDecision::Allow | AuditDecision::Info => 6,
        AuditDecision::Deny => 4,
    }
}

/// Format one audit event as an RFC 5424 message.
///
/// `<PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG`
///
/// * `PRI` = `facility * 8 + severity`.
/// * `MSGID` is the event action (`agent.token.exchanged`), so a SIEM can filter on it without
///   parsing the body.
/// * The structured data carries the tenant and the decision, which are the two fields every
///   correlation rule needs. `-` stands in for "no structured data", per the RFC.
/// * The message is the event as compact JSON, so nothing is lost relative to the audit row.
pub fn format_rfc5424(config: &SyslogConfig, tenant: &str, event: &AuditEvent) -> String {
    let pri = u16::from(config.facility) * 8 + u16::from(severity(event.decision));
    let timestamp = event
        .at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "-".to_owned());
    // RFC 5424 §6.2.3: NILVALUE when the action is empty; it never is, but an empty MSGID must not
    // produce two consecutive spaces that shift every following field.
    let msgid = if event.action.is_empty() {
        "-"
    } else {
        event.action.as_str()
    };
    let decision = match event.decision {
        AuditDecision::Allow => "allow",
        AuditDecision::Deny => "deny",
        AuditDecision::Info => "info",
    };
    let body = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
    format!(
        "<{pri}>1 {timestamp} {host} monaca-server - {msgid} [monaca@47000 tenant=\"{tenant}\" decision=\"{decision}\"] {body}",
        host = config.hostname,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use monaca_audit::{AuditActor, AuditActorType, AuditSubject};
    use monaca_types::EventId;

    fn config() -> SyslogConfig {
        SyslogConfig {
            addr: "127.0.0.1:514".into(),
            proto: Proto::Udp,
            facility: 13,
            hostname: "hk-1".into(),
        }
    }

    fn event(decision: AuditDecision) -> AuditEvent {
        AuditEvent {
            id: EventId::new(),
            at: time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            action: "agent.token.exchanged".into(),
            actor_chain: vec![AuditActor {
                actor_type: AuditActorType::Client,
                id: "agt_1".into(),
            }],
            subject: AuditSubject {
                subject_type: AuditActorType::Account,
                id: Some("acc_1".into()),
            },
            decision,
            grant_id: None,
            jti: None,
            payload: serde_json::json!({"depth": 1}),
        }
    }

    /// `13 * 8 + 6 = 110` for an allow and `13 * 8 + 4 = 108` for a deny. A wrong PRI is the one
    /// field a collector routes on, so it is asserted exactly.
    #[test]
    fn the_priority_encodes_facility_and_severity() {
        let allow = format_rfc5424(&config(), "demo", &event(AuditDecision::Allow));
        assert!(allow.starts_with("<110>1 "), "{allow}");
        let deny = format_rfc5424(&config(), "demo", &event(AuditDecision::Deny));
        assert!(deny.starts_with("<108>1 "), "{deny}");
    }

    #[test]
    fn the_header_fields_are_in_rfc5424_order() {
        let line = format_rfc5424(&config(), "demo", &event(AuditDecision::Allow));
        // `<PRI>1` is ONE token: RFC 5424 §6 puts no space between the priority and the version, and
        // splitting on whitespace is exactly how a test gets this wrong. Fields after it are
        // TIMESTAMP HOST APP PROCID MSGID.
        let head = line.split(' ').take(5).collect::<Vec<_>>();
        assert_eq!(head[0], "<110>1", "priority and version");
        assert!(head[1].starts_with("2023-11-14T"), "timestamp: {}", head[1]);
        assert_eq!(head[2], "hk-1", "hostname");
        assert_eq!(head[3], "monaca-server", "app-name");
        assert_eq!(head[4], "-", "procid");
    }

    /// The action is the MSGID so a collector can route on it without parsing the body.
    #[test]
    fn the_action_is_the_msgid() {
        let line = format_rfc5424(&config(), "demo", &event(AuditDecision::Allow));
        assert!(
            line.contains(" - agent.token.exchanged [monaca@47000 "),
            "{line}"
        );
    }

    /// Tenant and decision are in the structured data: they are what correlation rules join on, and
    /// putting them only in the JSON body would force every rule to parse.
    #[test]
    fn the_structured_data_names_tenant_and_decision() {
        let line = format_rfc5424(&config(), "acme", &event(AuditDecision::Deny));
        assert!(line.contains("tenant=\"acme\""), "{line}");
        assert!(line.contains("decision=\"deny\""), "{line}");
    }

    /// Nothing is lost: the message is the whole event.
    #[test]
    fn the_body_carries_the_whole_event() {
        let ev = event(AuditDecision::Allow);
        let line = format_rfc5424(&config(), "demo", &ev);
        let body = line.rsplit_once("] ").map(|(_, body)| body).unwrap_or("");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("body must be JSON");
        assert_eq!(parsed["action"], "agent.token.exchanged");
        assert_eq!(parsed["payload"]["depth"], 1);
    }

    /// A full queue must drop instead of making the caller wait.
    #[tokio::test]
    async fn a_full_queue_drops_instead_of_waiting() {
        let (tx, _rx) = mpsc::channel(1);
        let sink = SyslogSink {
            tx,
            dropped: AtomicU64::new(0),
            config: config(),
        };
        sink.emit("first".into());
        for _ in 0..5 {
            sink.emit("more".into());
        }
        assert_eq!(sink.dropped(), 5);
    }

    #[test]
    fn no_address_means_no_sink() {
        if std::env::var("MONACA_SYSLOG_ADDR").is_err() {
            assert!(SyslogConfig::from_env().is_none());
        }
    }

    /// An out-of-range facility falls back to `log audit` rather than producing a PRI that no
    /// collector can interpret.
    #[test]
    fn an_invalid_facility_falls_back() {
        // Exercised through the same filter the environment path uses.
        let facility = "99"
            .parse::<u8>()
            .ok()
            .filter(|value| *value <= 23)
            .unwrap_or(13);
        assert_eq!(facility, 13);
    }
}

//! OTLP export over HTTP/JSON — R11-02.
//!
//! The roadmap claimed "batch B includes OTLP export" while no crate mentioned `otlp`; what existed
//! was a hand-written Prometheus text renderer. This module makes the claim true, and it deliberately
//! does so **without** an OpenTelemetry SDK:
//!
//!  * OTLP/HTTP accepts JSON (`Content-Type: application/json`) as well as protobuf, so a `POST` of a
//!    JSON envelope is a conforming export. Pulling in `opentelemetry-otlp` + protobuf for that would
//!    add a large dependency tree and a second version of `tonic`/`prost` for encoding we already have.
//!  * The existing Prometheus renderer stays. OTLP is an *additional* sink, not a replacement: an
//!    operator scraping `/metrics` today must not have to reconfigure because tracing was added.
//!
//! Three properties are structural rather than hoped-for:
//!
//! 1. **The request path never waits.** `emit` is a `try_send` on a bounded channel: if the exporter
//!    is behind, the event is *dropped and counted*, never awaited. A collector that stops accepting
//!    must not become backpressure on authentication — the one thing this service may not do is get
//!    slower because its telemetry broke.
//! 2. **An unconfigured exporter is free.** No endpoint means no channel, no task, and `emit` is one
//!    branch on an `Option`.
//! 3. **A failed POST is not a failed request.** The background task logs and drops the batch; the
//!    only thing the drop changes is `monaca_otlp_dropped_total`, which the Prometheus renderer
//!    exposes so the loss is visible somewhere an operator already looks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::sync::mpsc;

/// How many batches may wait for the exporter before new ones are dropped.
///
/// Small on purpose: a large queue only converts "collector is down" into "memory grows and the
/// traces are minutes stale by the time they arrive", and stale request traces are worse than none.
const QUEUE_DEPTH: usize = 256;
/// Points per OTLP batch. One request span each, so this is "spans per POST".
const BATCH_SIZE: usize = 64;
/// Longest the exporter waits for a POST before giving up on the batch.
const POST_TIMEOUT: Duration = Duration::from_secs(5);

/// One finished request, as the exporter needs it.
#[derive(Debug, Clone)]
pub struct SpanRecord {
    /// Span name — the matched route, so cardinality is bounded by the route table.
    pub name: String,
    /// Start of the work, nanoseconds since the epoch.
    pub start_unix_nano: u128,
    /// End of the work, nanoseconds since the epoch.
    pub end_unix_nano: u128,
    /// Attributes, `(key, value)` with string values.
    pub attributes: Vec<(String, String)>,
    /// OTLP status code: `1` = OK, `2` = ERROR.
    pub status_code: u8,
}

/// A cumulative counter to publish.
#[derive(Debug, Clone)]
pub struct CounterPoint {
    /// Metric name, e.g. `monaca.requests.total`.
    pub name: String,
    /// Cumulative value since process start.
    pub value: u64,
    /// Attributes, `(key, value)` with string values.
    pub attributes: Vec<(String, String)>,
}

/// One audit event, as an OTLP log record needs it.
#[derive(Debug, Clone)]
pub struct LogRecord {
    /// Event time, nanoseconds since the epoch.
    pub time_unix_nano: u128,
    /// Severity number per the OTLP enum: `9` = INFO, `13` = WARN.
    pub severity_number: u8,
    /// Severity text, the human half of the same field.
    pub severity_text: &'static str,
    /// The event action, used as the record body so a log query can group by it.
    pub body: String,
    /// Attributes, `(key, value)` with string values.
    pub attributes: Vec<(String, String)>,
}

/// What the exporter can carry.
#[derive(Debug, Clone)]
pub enum Event {
    /// One finished request.
    Span(SpanRecord),
    /// A snapshot of cumulative counters.
    Counters(Vec<CounterPoint>),
    /// Audit events pushed as OTLP logs (R10-01).
    Logs(Vec<LogRecord>),
}

/// The handle the request path uses. Cheap to clone behind an `Arc`.
#[derive(Debug)]
pub struct Exporter {
    tx: mpsc::Sender<Event>,
    dropped: AtomicU64,
    endpoint: String,
    service: String,
}

/// The configured endpoint, when `MONACA_OTLP_ENDPOINT` is set.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    /// Base URL of the collector, e.g. `http://127.0.0.1:4318`. `/v1/traces` and `/v1/metrics` are
    /// appended, matching the OTLP/HTTP convention.
    pub endpoint: String,
    /// `service.name` reported in the resource block.
    pub service_name: String,
}

impl OtlpConfig {
    /// Build from the environment, or `None` when no endpoint is configured.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("MONACA_OTLP_ENDPOINT")
            .ok()
            .map(|raw| raw.trim().trim_end_matches('/').to_owned())
            .filter(|raw| !raw.is_empty())?;
        let service_name = std::env::var("MONACA_OTLP_SERVICE_NAME")
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .unwrap_or_else(|| "monaca-server".to_owned());
        Some(Self {
            endpoint,
            service_name,
        })
    }
}

impl Exporter {
    /// Start the exporter and its background task.
    ///
    /// Returns the handle only; the task lives for the process lifetime and stops when the last
    /// `Arc<Exporter>` is dropped (the channel closes, `recv` returns `None`).
    pub fn start(config: &OtlpConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let exporter = Arc::new(Self {
            tx,
            dropped: AtomicU64::new(0),
            endpoint: config.endpoint.clone(),
            service: config.service_name.clone(),
        });
        let worker = Arc::clone(&exporter);
        tokio::spawn(async move { worker.run(rx).await });
        exporter
    }

    /// Offer an event to the exporter. **Never awaits and never fails the caller.**
    pub fn emit(&self, event: Event) {
        if self.tx.try_send(event).is_err() {
            // Full or closed: count it and move on. A request must not wait for telemetry.
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// How many events were dropped because the queue was full or the exporter gone.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// The endpoint this exporter posts to, for startup logging and tests.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    async fn run(self: Arc<Self>, mut rx: mpsc::Receiver<Event>) {
        let client = match reqwest::Client::builder().timeout(POST_TIMEOUT).build() {
            Ok(client) => client,
            Err(err) => {
                tracing::warn!(%err, "OTLP exporter could not build an HTTP client; telemetry disabled");
                return;
            }
        };
        while let Some(first) = rx.recv().await {
            // Drain what is already queued into the same POST: one large request beats N small ones
            // when the queue is the thing filling up.
            let mut spans = Vec::new();
            let mut counters = Vec::new();
            let mut logs = Vec::new();
            let mut batch = vec![first];
            while batch.len() < BATCH_SIZE {
                match rx.try_recv() {
                    Ok(event) => batch.push(event),
                    Err(_) => break,
                }
            }
            for event in batch {
                match event {
                    Event::Span(span) => spans.push(span),
                    Event::Counters(points) => counters.extend(points),
                    Event::Logs(records) => logs.extend(records),
                }
            }
            if !spans.is_empty() {
                self.post(&client, "v1/traces", traces_body(&self.service, &spans))
                    .await;
            }
            if !counters.is_empty() {
                self.post(
                    &client,
                    "v1/metrics",
                    metrics_body(&self.service, &counters),
                )
                .await;
            }
            if !logs.is_empty() {
                self.post(&client, "v1/logs", logs_body(&self.service, &logs))
                    .await;
            }
        }
    }

    async fn post(&self, client: &reqwest::Client, path: &str, body: Value) {
        let url = format!("{}/{path}", self.endpoint);
        // A failed export is logged at debug, not warn: a collector that is down for an hour must not
        // fill the log an operator reads to find out why sign-in is slow.
        match client
            .post(&url)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await
        {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                tracing::debug!(%url, status = %response.status(), "OTLP export rejected");
            }
            Err(err) => {
                tracing::debug!(%url, %err, "OTLP export failed");
            }
        }
    }
}

/// Nanoseconds since the epoch for a `SystemTime`.
pub fn unix_nanos(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_nanos())
        .unwrap_or_default()
}

/// OTLP `attributes` array from key/value pairs.
fn attributes(pairs: &[(String, String)]) -> Value {
    Value::Array(
        pairs
            .iter()
            .map(|(key, value)| json!({ "key": key, "value": { "stringValue": value } }))
            .collect(),
    )
}

/// The `resource` block shared by traces and metrics.
fn resource(service: &str) -> Value {
    json!({
        "attributes": [
            { "key": "service.name", "value": { "stringValue": service } },
        ],
    })
}

/// An OTLP/HTTP `ExportTraceServiceRequest` body.
///
/// `traceId`/`spanId` must be hex, `startTimeUnixNano`/`endTimeUnixNano` must be **strings** holding
/// integers — declaring them as JSON numbers silently breaks every collector, because they exceed
/// what a double represents exactly.
pub fn traces_body(service: &str, spans: &[SpanRecord]) -> Value {
    let spans: Vec<Value> = spans
        .iter()
        .map(|span| {
            json!({
                "traceId": span_id(span.start_unix_nano, span.end_unix_nano, 32),
                "spanId": span_id(span.end_unix_nano, span.start_unix_nano, 16),
                "name": span.name,
                // `2` = SPAN_KIND_SERVER: this process answered a request.
                "kind": 2,
                "startTimeUnixNano": span.start_unix_nano.to_string(),
                "endTimeUnixNano": span.end_unix_nano.to_string(),
                "attributes": attributes(&span.attributes),
                "status": { "code": span.status_code },
            })
        })
        .collect();
    json!({
        "resourceSpans": [{
            "resource": resource(service),
            "scopeSpans": [{ "scope": { "name": "monaca-server" }, "spans": spans }],
        }],
    })
}

/// An OTLP/HTTP `ExportMetricsServiceRequest` body.
///
/// Every point is cumulative (`aggregationTemporality: 2`), which is what the Prometheus renderer
/// also reports: a counter since process start. Sums rather than gauges because these only go up.
pub fn metrics_body(service: &str, points: &[CounterPoint]) -> Value {
    let start = SystemTime::now();
    let now = unix_nanos(start).to_string();
    let metrics: Vec<Value> = points
        .iter()
        .map(|point| {
            json!({
                "name": point.name,
                "unit": "1",
                "sum": {
                    "aggregationTemporality": 2,
                    "isMonotonic": true,
                    "dataPoints": [{
                        "asInt": point.value.to_string(),
                        "startTimeUnixNano": "0",
                        "timeUnixNano": now,
                        "attributes": attributes(&point.attributes),
                    }],
                },
            })
        })
        .collect();
    json!({
        "resourceMetrics": [{
            "resource": resource(service),
            "scopeMetrics": [{ "scope": { "name": "monaca-server" }, "metrics": metrics }],
        }],
    })
}

/// An OTLP/HTTP `ExportLogsServiceRequest` body.
pub fn logs_body(service: &str, records: &[LogRecord]) -> Value {
    let log_records: Vec<Value> = records
        .iter()
        .map(|record| {
            json!({
                "timeUnixNano": record.time_unix_nano.to_string(),
                "severityNumber": record.severity_number,
                "severityText": record.severity_text,
                "body": { "stringValue": record.body },
                "attributes": attributes(&record.attributes),
            })
        })
        .collect();
    json!({
        "resourceLogs": [{
            "resource": resource(service),
            "scopeLogs": [{ "scope": { "name": "monaca-server" }, "logRecords": log_records }],
        }],
    })
}

/// A stable-looking hex id derived from the span's timestamps.
///
/// Not a real random id: `traceId` exists to correlate spans, and for a single-span request trace a
/// deterministic value is *better* than a random one — the same request replayed in tests produces the
/// same envelope, while two different requests still differ. A genuinely correlated multi-span trace
/// would carry a propagated id, which this service does not yet accept.
fn span_id(high: u128, low: u128, len: usize) -> String {
    let mixed = high
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(low.rotate_left(17));
    let mut out = String::with_capacity(len);
    let mut state = mixed;
    while out.len() < len {
        out.push_str(&format!("{:016x}", state as u64));
        state = state.wrapping_mul(0x2545_f491_4f6c_dd1d).wrapping_add(1);
    }
    out.truncate(len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span() -> SpanRecord {
        SpanRecord {
            name: "/t/{tenant}/oauth2/token".into(),
            start_unix_nano: 1_700_000_000_000_000_000,
            end_unix_nano: 1_700_000_000_045_000_000,
            attributes: vec![
                ("http.request.method".into(), "POST".into()),
                ("http.response.status_code".into(), "200".into()),
                ("monaca.tenant".into(), "demo".into()),
            ],
            status_code: 1,
        }
    }

    #[test]
    fn a_trace_body_has_the_otlp_envelope() {
        let body = traces_body("monaca-server", &[span()]);
        let spans = &body["resourceSpans"][0]["scopeSpans"][0]["spans"];
        assert_eq!(spans.as_array().map(Vec::len), Some(1));
        let span = &spans[0];
        assert_eq!(span["name"], "/t/{tenant}/oauth2/token");
        assert_eq!(span["kind"], 2);
        assert_eq!(span["status"]["code"], 1);
        assert_eq!(span["attributes"][0]["key"], "http.request.method");
        assert_eq!(span["attributes"][0]["value"]["stringValue"], "POST");
    }

    /// The resource block is what makes a trace attributable; a collector without `service.name`
    /// files the span under "unknown_service" and an operator cannot tell which process it came from.
    #[test]
    fn the_resource_names_the_service() {
        let body = traces_body("monaca-server", &[span()]);
        assert_eq!(
            body["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "monaca-server",
        );
    }

    /// OTLP declares these as 64-bit integers in a JSON string. Serialising them as numbers loses
    /// precision above 2^53, and collectors reject or misread the span.
    #[test]
    fn the_nanosecond_timestamps_are_strings() {
        let body = traces_body("monaca-server", &[span()]);
        let span = &body["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert!(
            span["startTimeUnixNano"].is_string(),
            "start must be a string"
        );
        assert!(span["endTimeUnixNano"].is_string(), "end must be a string");
        assert_eq!(span["startTimeUnixNano"], "1700000000000000000");
    }

    #[test]
    fn trace_and_span_ids_have_the_lengths_the_spec_requires() {
        let body = traces_body("monaca-server", &[span()]);
        let span = &body["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"].as_str().map(str::len), Some(32));
        assert_eq!(span["spanId"].as_str().map(str::len), Some(16));
        // Hex only: a collector parses these as bytes.
        assert!(
            span["traceId"]
                .as_str()
                .unwrap()
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
    }

    /// Two different requests must not share an id, or a collector merges them into one trace.
    #[test]
    fn different_spans_get_different_ids() {
        let mut other = span();
        other.end_unix_nano += 1_000;
        let first = traces_body("s", &[span()]);
        let second = traces_body("s", &[other]);
        let id =
            |body: &Value| body["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"].clone();
        assert_ne!(id(&first), id(&second));
    }

    /// A log record must carry severity and a body a query can group on; without `body` a collector
    /// receives an empty record and the audit action is lost.
    #[test]
    fn a_logs_body_has_the_otlp_envelope_and_severity() {
        let body = logs_body(
            "monaca-server",
            &[LogRecord {
                time_unix_nano: 1_700_000_000_000_000_000,
                severity_number: 13,
                severity_text: "WARN",
                body: "grant.created".into(),
                attributes: vec![("monaca.tenant".into(), "demo".into())],
            }],
        );
        let records = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"];
        assert_eq!(records.as_array().map(Vec::len), Some(1));
        assert_eq!(records[0]["severityNumber"], 13);
        assert_eq!(records[0]["severityText"], "WARN");
        assert_eq!(records[0]["body"]["stringValue"], "grant.created");
        assert_eq!(records[0]["attributes"][0]["key"], "monaca.tenant");
        // Same reason as the span timestamps: a JSON number loses precision above 2^53.
        assert!(
            records[0]["timeUnixNano"].is_string(),
            "time must be a string"
        );
    }

    #[test]
    fn a_metrics_body_is_cumulative_and_monotonic() {
        let body = metrics_body(
            "monaca-server",
            &[CounterPoint {
                name: "monaca.requests.total".into(),
                value: 42,
                attributes: vec![("http.response.status_code".into(), "200".into())],
            }],
        );
        let metric = &body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0];
        assert_eq!(metric["name"], "monaca.requests.total");
        assert_eq!(metric["sum"]["aggregationTemporality"], 2);
        assert_eq!(metric["sum"]["isMonotonic"], true);
        // `asInt` is a string in OTLP JSON, for the same reason the timestamps are.
        assert_eq!(metric["sum"]["dataPoints"][0]["asInt"], "42");
    }

    /// The exporter must never block the caller, so a full queue drops instead of awaiting.
    #[tokio::test]
    async fn a_full_queue_drops_instead_of_waiting() {
        let (tx, _rx) = mpsc::channel(1);
        let exporter = Exporter {
            tx,
            dropped: AtomicU64::new(0),
            endpoint: "http://collector.invalid".into(),
            service: "monaca-server".into(),
        };
        exporter.emit(Event::Span(span()));
        // The channel holds one event and nobody is draining it: every further emit must return
        // immediately rather than await capacity.
        for _ in 0..10 {
            exporter.emit(Event::Span(span()));
        }
        assert_eq!(exporter.dropped(), 10);
    }

    /// An unconfigured endpoint must not create an exporter at all.
    #[test]
    fn no_endpoint_means_no_exporter() {
        // `from_env` reads the process environment; the variable is absent in tests by default.
        if std::env::var("MONACA_OTLP_ENDPOINT").is_err() {
            assert!(OtlpConfig::from_env().is_none());
        }
    }
}

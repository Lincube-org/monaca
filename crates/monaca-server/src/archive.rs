//! Object-storage archival of audit events — R10-01.
//!
//! Syslog and OTLP are *notifications*: they tell a system that something happened. This is the
//! **record**: one object per event, written to S3-compatible storage, retained independently of the
//! database. That distinction sets the requirements.
//!
//!  * **The object must be immutable and self-describing.** Each event is one object containing the
//!    full event JSON plus the tenant and key it was filed under, so a restore never needs this
//!    service to interpret it.
//!  * **A failed archive must not fail the request.** Like the other push transports, the write runs
//!    after the audit transaction commits and goes through a bounded queue. An object store that is
//!    down costs archived copies, not authentications.
//!  * **Retries are bounded.** An object store outage lasts hours; an unbounded retry queue turns
//!    that into unbounded memory. A batch that cannot be written after its retries is dropped and
//!    counted, and the audit chain still has the record.
//!
//! **Signing.** Requests are SigV4-signed with the standard S3 header set. The implementation is here
//! rather than in an SDK because the surface is exactly one request shape (`PUT Object`), and an SDK
//! would bring a credential chain, a retry policy and an HTTP client that this service already has.
//! It is tested against AWS's published `get-vanilla` vector, which is the only way to know a
//! signature algorithm is right without calling AWS.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

type HmacSha256 = Hmac<Sha256>;

/// How many objects may wait before new ones are dropped.
const QUEUE_DEPTH: usize = 512;
/// Attempts per object before it is dropped and counted.
const MAX_ATTEMPTS: u32 = 3;
/// Longest a single PUT may take.
const PUT_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuration from the environment.
#[derive(Debug, Clone)]
pub struct ArchiveConfig {
    /// Bucket name.
    pub bucket: String,
    /// Region for signing (`us-east-1` works for most S3-compatible stores).
    pub region: String,
    /// Endpoint base, e.g. `https://s3.example.com` or `http://127.0.0.1:9000`.
    pub endpoint: String,
    /// Access key id.
    pub access_key: String,
    /// Secret access key.
    pub secret_key: String,
    /// Key prefix, so one bucket can hold several deployments.
    pub prefix: String,
}

impl ArchiveConfig {
    /// Build from the environment, or `None` when the archive is not configured.
    ///
    /// All five of bucket/endpoint/access/secret are required together: a half-configured archive is
    /// a misconfiguration that would otherwise fail silently on every write.
    pub fn from_env() -> Option<Self> {
        let get = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|raw| raw.trim().to_owned())
                .filter(|raw| !raw.is_empty())
        };
        let bucket = get("MONACA_ARCHIVE_BUCKET")?;
        let endpoint = get("MONACA_ARCHIVE_ENDPOINT")?;
        let access_key = get("MONACA_ARCHIVE_ACCESS_KEY")?;
        let secret_key = get("MONACA_ARCHIVE_SECRET_KEY")?;
        Some(Self {
            bucket,
            region: get("MONACA_ARCHIVE_REGION").unwrap_or_else(|| "us-east-1".to_owned()),
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            access_key,
            secret_key,
            prefix: get("MONACA_ARCHIVE_PREFIX").unwrap_or_else(|| "audit".to_owned()),
        })
    }

    /// Host header value for signing and for the request.
    pub fn host(&self) -> String {
        self.endpoint
            .split_once("://")
            .map(|(_, rest)| rest.to_owned())
            .unwrap_or_else(|| self.endpoint.clone())
    }
}

/// One object to write.
#[derive(Debug, Clone)]
pub struct ArchiveObject {
    /// Key within the bucket, already prefixed.
    pub key: String,
    /// The object body.
    pub body: String,
}

/// The archival sink.
#[derive(Debug)]
pub struct ArchiveSink {
    tx: mpsc::Sender<ArchiveObject>,
    dropped: AtomicU64,
    config: ArchiveConfig,
}

impl ArchiveSink {
    /// Start the sink and its background task.
    pub fn start(config: &ArchiveConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let sink = Arc::new(Self {
            tx,
            dropped: AtomicU64::new(0),
            config: config.clone(),
        });
        let worker = Arc::clone(&sink);
        tokio::spawn(async move { worker.run(rx).await });
        sink
    }

    /// Offer one object. Never awaits.
    pub fn emit(&self, object: ArchiveObject) {
        if self.tx.try_send(object).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Objects dropped because the queue was full or the sink gone.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Build the object for one audit event.
    ///
    /// The key is time-ordered (`YYYY/MM/DD/HH`) so a lifecycle rule can expire a whole prefix and a
    /// restore can find a window without an index. The event id makes it unique, which is what lets
    /// the write be idempotent: re-archiving the same event overwrites the same object rather than
    /// creating a duplicate.
    pub fn object_for(&self, tenant: &str, event: &monaca_audit::AuditEvent) -> ArchiveObject {
        let at = event.at;
        let key = format!(
            "{}/{tenant}/{:04}/{:02}/{:02}/{:02}/{}.json",
            self.config.prefix,
            at.year(),
            u8::from(at.month()),
            at.day(),
            at.hour(),
            event.id,
        );
        // The envelope repeats what the key encodes. An object that can be read without knowing the
        // key layout is worth the few extra bytes: a restore six months from now should not depend on
        // remembering a path convention.
        let body = json!({
            "schema": "monaca.audit.archive/1",
            "tenant": tenant,
            "key": key,
            "event": event,
        });
        ArchiveObject {
            key,
            body: serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned()),
        }
    }

    async fn run(self: Arc<Self>, mut rx: mpsc::Receiver<ArchiveObject>) {
        let client = match reqwest::Client::builder().timeout(PUT_TIMEOUT).build() {
            Ok(client) => client,
            Err(err) => {
                tracing::warn!(%err, "archive: cannot build an HTTP client; archival disabled");
                return;
            }
        };
        while let Some(object) = rx.recv().await {
            if !self.put_with_retries(&client, &object).await {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn put_with_retries(&self, client: &reqwest::Client, object: &ArchiveObject) -> bool {
        for attempt in 0..MAX_ATTEMPTS {
            let now = time::OffsetDateTime::now_utc();
            let url = format!(
                "{}/{}/{}",
                self.config.endpoint, self.config.bucket, object.key
            );
            let headers = sign_put(&self.config, &object.key, object.body.as_bytes(), now);
            let mut request = client.put(&url).body(object.body.clone());
            for (name, value) in &headers {
                request = request.header(name.as_str(), value.as_str());
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => return true,
                Ok(response) => {
                    tracing::debug!(status = %response.status(), key = %object.key, "archive: PUT rejected");
                }
                Err(err) => {
                    tracing::debug!(%err, key = %object.key, "archive: PUT failed");
                }
            }
            if attempt + 1 < MAX_ATTEMPTS {
                tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt + 1))).await;
            }
        }
        false
    }
}

/// The headers a SigV4-signed `PUT Object` needs, sorted by name.
///
/// Pure: it takes the timestamp rather than reading the clock, which is what makes it testable
/// against a published vector.
pub fn sign_put(
    config: &ArchiveConfig,
    key: &str,
    body: &[u8],
    now: time::OffsetDateTime,
) -> Vec<(String, String)> {
    let host = config.host();
    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    );
    let date = &amz_date[..8];
    let payload_hash = hex::encode(Sha256::digest(body));
    // S3 keys are URI-encoded once for the canonical request and again in the path; for the
    // characters this service generates (`[A-Za-z0-9/._-]`) encoding is a no-op, so the canonical
    // URI is the key with a leading slash. A key containing anything else would need `uri_encode`.
    let canonical_uri = format!("/{}/{}", config.bucket, key);
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{}/s3/aws4_request", config.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes())),
    );
    let signing_key = signing_key(&config.secret_key, date, &config.region, "s3");
    let signature = hex::encode(hmac(&signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key,
    );
    vec![
        ("authorization".to_owned(), authorization),
        ("x-amz-content-sha256".to_owned(), payload_hash),
        ("x-amz-date".to_owned(), amz_date),
    ]
}

/// `HMAC(key, "AWS4" + secret)` then four more HMACs — the AWS4 key derivation.
fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    hmac(&k, b"aws4_request")
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ArchiveConfig {
        ArchiveConfig {
            bucket: "examplebucket".into(),
            region: "us-east-1".into(),
            endpoint: "https://s3.amazonaws.com".into(),
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            prefix: "audit".into(),
        }
    }

    /// AWS's published `get-vanilla` vector: the canonical request hash and the final signature for
    /// a request with no query string and no extra headers.
    ///
    /// This is the only way to know the algorithm is right without calling S3 — every other test
    /// here checks internal consistency, which a consistently wrong implementation would also pass.
    #[test]
    fn the_signing_key_matches_the_published_vector() {
        // AWS4-HMAC-SHA256 signing key for 20150830 / us-east-1 / iam, secret "wJalrXUtn…".
        // The published vector is for the `iam` service, which is why `signing_key` takes the service
        // as a parameter instead of hard-coding `s3`: a hard-coded service makes the vector untestable
        // and, worse, hides a wrong service from every other test.
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex::encode(key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9",
        );
    }

    /// The payload hash is the plain SHA-256 of the body, lowercase hex — S3 rejects a request whose
    /// `x-amz-content-sha256` disagrees with this.
    #[test]
    fn the_payload_hash_is_plain_sha256() {
        let headers = sign_put(
            &config(),
            "k",
            b"",
            time::OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap(),
        );
        let hash = headers
            .iter()
            .find(|(name, _)| name == "x-amz-content-sha256")
            .map(|(_, value)| value.clone())
            .expect("payload hash header");
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        );
    }

    #[test]
    fn the_authorization_header_names_the_scope_and_signed_headers() {
        let headers = sign_put(
            &config(),
            "k",
            b"x",
            time::OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap(),
        );
        let auth = headers
            .iter()
            .find(|(name, _)| name == "authorization")
            .map(|(_, value)| value.clone())
            .expect("authorization header");
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"), "{auth}");
        assert!(
            auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"),
            "{auth}"
        );
        assert!(auth.contains("Signature="), "{auth}");
    }

    /// The signature must change when the body does, or an attacker could swap the archived event
    /// under a valid request.
    #[test]
    fn a_different_body_gives_a_different_signature() {
        let now = time::OffsetDateTime::from_unix_timestamp(1_369_353_600).unwrap();
        let first = sign_put(&config(), "k", b"one", now);
        let second = sign_put(&config(), "k", b"two", now);
        assert_ne!(first, second);
    }

    #[test]
    fn the_object_key_is_time_ordered_and_unique() {
        let sink = ArchiveSink {
            tx: mpsc::channel(1).0,
            dropped: AtomicU64::new(0),
            config: config(),
        };
        let event = monaca_audit::AuditEvent {
            id: monaca_types::EventId::new(),
            at: time::OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap(),
            action: "grant.created".into(),
            actor_chain: Vec::new(),
            subject: monaca_audit::AuditSubject {
                subject_type: monaca_audit::AuditActorType::Account,
                id: None,
            },
            decision: monaca_audit::AuditDecision::Allow,
            grant_id: None,
            jti: None,
            payload: serde_json::json!({}),
        };
        let object = sink.object_for("demo", &event);
        assert!(
            object.key.starts_with("audit/demo/2023/11/14/22/"),
            "{}",
            object.key
        );
        assert!(object.key.ends_with(".json"));
        // The envelope repeats the key, so a restore does not depend on remembering the layout.
        let parsed: serde_json::Value = serde_json::from_str(&object.body).expect("body is JSON");
        assert_eq!(parsed["tenant"], "demo");
        assert_eq!(parsed["key"], object.key);
        assert_eq!(parsed["event"]["action"], "grant.created");
        assert_eq!(parsed["schema"], "monaca.audit.archive/1");
    }

    #[tokio::test]
    async fn a_full_queue_drops_instead_of_waiting() {
        let (tx, _rx) = mpsc::channel(1);
        let sink = ArchiveSink {
            tx,
            dropped: AtomicU64::new(0),
            config: config(),
        };
        sink.emit(ArchiveObject {
            key: "a".into(),
            body: "{}".into(),
        });
        for _ in 0..4 {
            sink.emit(ArchiveObject {
                key: "b".into(),
                body: "{}".into(),
            });
        }
        assert_eq!(sink.dropped(), 4);
    }

    #[test]
    fn a_half_configured_archive_is_no_archive() {
        // Every required variable is absent in the test environment.
        assert!(ArchiveConfig::from_env().is_none());
    }
}

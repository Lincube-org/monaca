//! The China-ecosystem delivery providers — Batch P (R9-01).
//!
//! These four providers replace the generic JSON-POST transport with the signed request shapes
//! the Chinese clouds actually require:
//!
//! * **Aliyun** (`aliyun_sms`, `aliyun_dm`) — `ACS3-HMAC-SHA256`: an `Authorization` header that
//!   names the credential, the signed-header list and the signature over a canonical request.
//! * **Tencent** (`tencent_sms`, `tencent_ses`) — `TC3-HMAC-SHA256`: the same idea with a
//!   date-scoped derived signing key.
//!
//! Both are computed here rather than through an SDK so the workspace keeps one HTTP client and
//! one retry path. The credential never leaves this module: it is unsealed by the caller, used
//! to sign, and dropped.
//!
//! Endpoints are pinned to the documented hosts in production, exactly like `twilio`; dev and CI
//! may point them at a local capture.

use hmac::{Hmac, Mac};
use monaca_store::{DeliveryConnectorRow, OutboxMailRow, TenantRow};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::outbound;
use crate::state::AppState;

type HmacSha256 = Hmac<Sha256>;

/// The documented production host for each provider.
fn documented_host(provider: &str) -> Option<&'static str> {
    match provider {
        "aliyun_sms" => Some("dysmsapi.aliyuncs.com"),
        "aliyun_dm" => Some("dm.aliyuncs.com"),
        "tencent_sms" => Some("sms.tencentcloudapi.com"),
        "tencent_ses" => Some("ses.tencentcloudapi.com"),
        _ => None,
    }
}

/// The providers this module owns.
pub(crate) fn owns(provider: &str) -> bool {
    documented_host(provider).is_some()
}

/// Whether `provider` belongs to `channel` (`email` or `sms`). A provider configured on the wrong
/// channel would otherwise sign a request the vendor would refuse.
pub(crate) fn matches_channel(channel: &str, provider: &str) -> bool {
    match provider {
        "aliyun_dm" | "tencent_ses" => channel == "email",
        "aliyun_sms" | "tencent_sms" => channel == "sms",
        _ => true,
    }
}

/// The API version each Tencent service expects in `X-TC-Version`.
fn tencent_version(provider: &str) -> &'static str {
    match provider {
        "tencent_ses" => "2020-10-02",
        _ => "2021-01-11",
    }
}

/// The TC3 credential scope service name.
fn tencent_service(provider: &str) -> &'static str {
    if provider == "tencent_ses" {
        "ses"
    } else {
        "sms"
    }
}

/// Validate an endpoint. Production pins the documented host; dev/CI may use any http(s) URL so
/// acceptance can run a local capture.
pub fn validate_endpoint(provider: &str, endpoint: &str, production: bool) -> Result<(), String> {
    let Some(expected) = documented_host(provider) else {
        return Err(format!("`{provider}` is not a China messaging provider"));
    };
    let url = reqwest::Url::parse(endpoint)
        .map_err(|_| "the endpoint must be an absolute URL".to_owned())?;
    let host = host_header(&url)?;
    if production {
        if url.scheme() != "https" {
            return Err(format!(
                "the {provider} endpoint must be https in production"
            ));
        }
        if host != expected {
            return Err(format!(
                "the {provider} endpoint must be https://{expected} in production"
            ));
        }
    } else if !matches!(url.scheme(), "http" | "https") {
        return Err("the endpoint must be http(s)".to_owned());
    }
    Ok(())
}

/// The credential shape each provider expects, checked before the secret is sealed.
///
/// * Aliyun: `access_key_id:access_key_secret` (an optional third part is the SMS template code).
/// * Tencent SMS: `secret_id:secret_key:app_id:template_id`.
/// * Tencent SES: `secret_id:secret_key` (an optional third part is the region).
pub fn validate_secret_shape(provider: &str, secret: &str) -> Result<(), String> {
    let parts: Vec<&str> = secret.split(':').collect();
    match provider {
        "aliyun_sms" | "aliyun_dm" => {
            if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err(format!(
                    "the {provider} secret must be `access_key_id:access_key_secret`"
                ));
            }
        }
        "tencent_sms" => {
            if parts.len() < 4 || parts.iter().take(4).any(|part| part.is_empty()) {
                return Err(
                    "the tencent_sms secret must be `secret_id:secret_key:app_id:template_id`"
                        .to_owned(),
                );
            }
        }
        "tencent_ses" => {
            if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err("the tencent_ses secret must be `secret_id:secret_key`".to_owned());
            }
        }
        other => return Err(format!("`{other}` is not a China messaging provider")),
    }
    Ok(())
}

/// Deliver one row through the provider it names.
pub async fn deliver(
    state: &AppState,
    tenant: &TenantRow,
    connector: &DeliveryConnectorRow,
    secret: &str,
    row: &OutboxMailRow,
) -> Result<String, String> {
    let _ = tenant;
    match connector.provider.as_str() {
        "aliyun_sms" => aliyun_sms(state, connector, secret, row).await,
        "aliyun_dm" => aliyun_dm(state, connector, secret, row).await,
        "tencent_sms" => tencent_sms(state, connector, secret, row).await,
        "tencent_ses" => tencent_ses(state, connector, secret, row).await,
        other => Err(format!("unsupported China provider `{other}`")),
    }
}

/// The recipient, as the outbox rendered it.
fn recipient(row: &OutboxMailRow) -> Result<&str, String> {
    row.payload
        .get("to")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "the payload has no `to`".to_owned())
}

/// The rendered body.
fn body_of(row: &OutboxMailRow) -> Result<&str, String> {
    row.payload
        .get("body")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "the payload has no `body`".to_owned())
}

/// The one-time code, when the message carries one.
fn code_of(row: &OutboxMailRow) -> Option<&str> {
    row.payload.get("code").and_then(Value::as_str)
}

fn subject_of(row: &OutboxMailRow) -> String {
    row.payload
        .get("subject")
        .and_then(Value::as_str)
        .unwrap_or("Monaca")
        .to_owned()
}

// ---------------------------------------------------------------------------------------------
// Signing primitives
// ---------------------------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// The value the `Host` header carries for a URL: the host alone on the scheme's default port,
/// `host:port` otherwise. Signing must use this exact string, because the vendor rebuilds the
/// canonical request from the header it received.
fn host_header(url: &reqwest::Url) -> Result<String, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "the endpoint has no host".to_owned())?;
    match url.port() {
        Some(port) if !is_default_port(url.scheme(), port) => Ok(format!("{host}:{port}")),
        _ => Ok(host.to_owned()),
    }
}

fn is_default_port(scheme: &str, port: u16) -> bool {
    matches!((scheme, port), ("http", 80) | ("https", 443))
}

/// RFC 3986 percent-encoding: everything except `A-Z a-z 0-9 - _ . ~`.
fn rfc3986(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Build an `application/x-www-form-urlencoded` body from already-sorted pairs.
fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", rfc3986(key), rfc3986(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Sign an Aliyun ACS3 request and return the `Authorization` value.
///
/// The canonical request is the method, the path, the sorted query, the canonical headers, the
/// signed-header list and the body hash, exactly as the ACS3 specification defines it.
fn aliyun_authorization(
    method: &str,
    url: &reqwest::Url,
    headers: &[(&str, String)],
    body: &str,
    access_key_id: &str,
    access_key_secret: &str,
) -> String {
    let mut signed: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    signed.sort_unstable();
    let signed_headers = signed.join(";");

    let canonical_headers: String = signed
        .iter()
        .map(|name| {
            let value = headers
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.trim())
                .unwrap_or_default();
            format!("{name}:{value}\n")
        })
        .collect();

    let mut query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    query.sort();
    let canonical_query = query
        .iter()
        .map(|(key, value)| format!("{}={}", rfc3986(key), rfc3986(value)))
        .collect::<Vec<_>>()
        .join("&");

    let body_hash = sha256_hex(body.as_bytes());
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        url.path(),
        canonical_query,
        canonical_headers,
        signed_headers,
        body_hash
    );
    let string_to_sign = format!(
        "ACS3-HMAC-SHA256\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = hex::encode(hmac_sha256(
        access_key_secret.as_bytes(),
        string_to_sign.as_bytes(),
    ));
    format!(
        "ACS3-HMAC-SHA256 Credential={access_key_id},SignedHeaders={signed_headers},Signature={signature}"
    )
}

/// Sign a Tencent TC3 request and return the `Authorization` value.
///
/// TC3 derives a date-scoped key before signing, so a leaked signature cannot be replayed on
/// another day or against another service.
fn tencent_authorization(
    method: &str,
    url: &reqwest::Url,
    headers: &[(&str, String)],
    body: &str,
    secret_id: &str,
    secret_key: &str,
    service: &str,
    timestamp: i64,
) -> String {
    let mut signed: Vec<&str> = headers.iter().map(|(name, _)| *name).collect();
    signed.sort_unstable();
    let signed_headers = signed.join(";");

    // TC3 canonicalises header values in lowercase, unlike ACS3.
    let canonical_headers: String = signed
        .iter()
        .map(|name| {
            let value = headers
                .iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.trim().to_lowercase())
                .unwrap_or_default();
            format!("{name}:{value}\n")
        })
        .collect();

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_uppercase(),
        url.path(),
        url.query().unwrap_or_default(),
        canonical_headers,
        signed_headers,
        sha256_hex(body.as_bytes())
    );

    let date = OffsetDateTime::from_unix_timestamp(timestamp)
        .unwrap_or_else(|_| OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .map(|value| value[..10].to_owned())
        .unwrap_or_else(|_| "1970-01-01".to_owned());
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let secret_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let secret_service = hmac_sha256(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes()));
    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope},SignedHeaders={signed_headers},Signature={signature}"
    )
}

// ---------------------------------------------------------------------------------------------
// Aliyun
// ---------------------------------------------------------------------------------------------

async fn aliyun_sms(
    state: &AppState,
    connector: &DeliveryConnectorRow,
    secret: &str,
    row: &OutboxMailRow,
) -> Result<String, String> {
    let parts: Vec<&str> = secret.split(':').collect();
    let (access_key_id, access_key_secret) = (
        parts.first().copied().unwrap_or_default(),
        parts.get(1).copied().unwrap_or_default(),
    );
    let template_code = parts.get(2).copied().unwrap_or("SMS_000000000");
    let to = recipient(row)?;
    let code = code_of(row).ok_or_else(|| "the SMS payload carries no code".to_owned())?;
    let template_param = json!({ "code": code }).to_string();

    let pairs = [
        ("Action", "SendSms"),
        ("PhoneNumbers", to),
        ("SignName", connector.from_address.as_str()),
        ("TemplateCode", template_code),
        ("TemplateParam", template_param.as_str()),
        ("Version", "2017-05-25"),
        ("Format", "JSON"),
    ];
    let body = form_body(&pairs);
    let url = reqwest::Url::parse(&connector.endpoint)
        .map_err(|_| "the Aliyun endpoint is malformed".to_owned())?;
    let host = host_header(&url)?;
    let now = OffsetDateTime::now_utc();
    let date = now
        .format(&Rfc3339)
        .map_err(|_| "could not format the request date".to_owned())?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();

    let headers = vec![
        ("host", host.to_owned()),
        ("x-acs-action", "SendSms".to_owned()),
        ("x-acs-content-sha256", sha256_hex(body.as_bytes())),
        ("x-acs-date", date),
        ("x-acs-signature-nonce", nonce),
        ("x-acs-version", "2017-05-25".to_owned()),
    ];
    let authorization = aliyun_authorization(
        "POST",
        &url,
        &headers,
        &body,
        access_key_id,
        access_key_secret,
    );

    let client = guarded_client(state, url.as_str()).await?;
    let mut request = client
        .post(url.as_str())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::AUTHORIZATION, authorization)
        .body(body);
    for (name, value) in &headers {
        if *name != "host" {
            request = request.header(*name, value);
        }
    }
    send_aliyun(request, connector, "SendSms").await
}

async fn aliyun_dm(
    state: &AppState,
    connector: &DeliveryConnectorRow,
    secret: &str,
    row: &OutboxMailRow,
) -> Result<String, String> {
    let parts: Vec<&str> = secret.split(':').collect();
    let (access_key_id, access_key_secret) = (
        parts.first().copied().unwrap_or_default(),
        parts.get(1).copied().unwrap_or_default(),
    );
    let to = recipient(row)?;
    let body_text = body_of(row)?;
    let subject = subject_of(row);

    let pairs = [
        ("Action", "SingleSendMail"),
        ("AccountName", connector.from_address.as_str()),
        ("AddressType", "1"),
        ("ReplyToAddress", "false"),
        ("ToAddress", to),
        ("Subject", subject.as_str()),
        ("TextBody", body_text),
        ("Version", "2015-11-23"),
        ("Format", "JSON"),
    ];
    let body = form_body(&pairs);
    let url = reqwest::Url::parse(&connector.endpoint)
        .map_err(|_| "the Aliyun endpoint is malformed".to_owned())?;
    let host = host_header(&url)?;
    let date = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| "could not format the request date".to_owned())?;
    let nonce = uuid::Uuid::new_v4().simple().to_string();

    let headers = vec![
        ("host", host.to_owned()),
        ("x-acs-action", "SingleSendMail".to_owned()),
        ("x-acs-content-sha256", sha256_hex(body.as_bytes())),
        ("x-acs-date", date),
        ("x-acs-signature-nonce", nonce),
        ("x-acs-version", "2015-11-23".to_owned()),
    ];
    let authorization = aliyun_authorization(
        "POST",
        &url,
        &headers,
        &body,
        access_key_id,
        access_key_secret,
    );

    let client = guarded_client(state, url.as_str()).await?;
    let mut request = client
        .post(url.as_str())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .header(reqwest::header::AUTHORIZATION, authorization)
        .body(body);
    for (name, value) in &headers {
        if *name != "host" {
            request = request.header(*name, value);
        }
    }
    send_aliyun(request, connector, "SingleSendMail").await
}

/// Resolve and pin a China provider endpoint with redirects disabled.
async fn guarded_client(state: &AppState, url: &str) -> Result<reqwest::Client, String> {
    let guarded = outbound::guard(
        url,
        443,
        state.config.allow_private_outbound,
        state.config.production,
    )
        .await
        .map_err(|refusal| format!("outbound endpoint refused: {}", refusal.detail()))?;
    outbound::client(&guarded, std::time::Duration::from_secs(10))
        .map_err(|_| "could not configure guarded outbound client".to_owned())
}

async fn send_aliyun(
    request: reqwest::RequestBuilder,
    connector: &DeliveryConnectorRow,
    action: &str,
) -> Result<String, String> {
    let response = request
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| format!("{action} request failed"))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("{action} answered {status}"));
    }
    // Aliyun answers 200 with a `Code` that is not `OK` for some rejections.
    if let Ok(document) = serde_json::from_str::<Value>(&text)
        && let Some(code) = document.get("Code").and_then(Value::as_str)
        && code != "OK"
    {
        return Err(format!("{action} refused the message: {code}"));
    }
    Ok(format!("aliyun {action} {status}"))
}

// ---------------------------------------------------------------------------------------------
// Tencent
// ---------------------------------------------------------------------------------------------

async fn tencent_sms(
    state: &AppState,
    connector: &DeliveryConnectorRow,
    secret: &str,
    row: &OutboxMailRow,
) -> Result<String, String> {
    let parts: Vec<&str> = secret.split(':').collect();
    let secret_id = parts.first().copied().unwrap_or_default();
    let secret_key = parts.get(1).copied().unwrap_or_default();
    let app_id = parts.get(2).copied().unwrap_or_default();
    let template_id = parts.get(3).copied().unwrap_or_default();
    let to = recipient(row)?;
    let code = code_of(row).ok_or_else(|| "the SMS payload carries no code".to_owned())?;

    let payload = json!({
        "PhoneNumberSet": [to],
        "SmsSdkAppId": app_id,
        "SignName": connector.from_address,
        "TemplateId": template_id,
        "TemplateParamSet": [code],
    });
    send_tencent(state, connector, secret_id, secret_key, "SendSms", &payload).await
}

async fn tencent_ses(
    state: &AppState,
    connector: &DeliveryConnectorRow,
    secret: &str,
    row: &OutboxMailRow,
) -> Result<String, String> {
    let parts: Vec<&str> = secret.split(':').collect();
    let secret_id = parts.first().copied().unwrap_or_default();
    let secret_key = parts.get(1).copied().unwrap_or_default();
    let to = recipient(row)?;
    let body_text = body_of(row)?;
    let subject = subject_of(row);

    let payload = json!({
        "FromEmailAddress": connector.from_address,
        "Destination": [to],
        "Subject": subject,
        "Simple": {
            "Text": data_encoding::BASE64.encode(body_text.as_bytes()),
        },
    });
    send_tencent(
        state,
        connector,
        secret_id,
        secret_key,
        "SendEmail",
        &payload,
    )
    .await
}

async fn send_tencent(
    state: &AppState,
    connector: &DeliveryConnectorRow,
    secret_id: &str,
    secret_key: &str,
    action: &str,
    payload: &Value,
) -> Result<String, String> {
    let url = reqwest::Url::parse(&connector.endpoint)
        .map_err(|_| "the Tencent endpoint is malformed".to_owned())?;
    let host = host_header(&url)?;
    let body = serde_json::to_string(payload)
        .map_err(|err| format!("could not serialise the {action} payload: {err}"))?;
    let timestamp = OffsetDateTime::now_utc().unix_timestamp();
    let version = tencent_version(&connector.provider);
    let service = tencent_service(&connector.provider);

    let headers = vec![
        ("content-type", "application/json; charset=utf-8".to_owned()),
        ("host", host.to_owned()),
        ("x-tc-action", action.to_owned()),
        ("x-tc-timestamp", timestamp.to_string()),
        ("x-tc-version", version.to_owned()),
    ];
    let authorization = tencent_authorization(
        "POST", &url, &headers, &body, secret_id, secret_key, service, timestamp,
    );

    // No `mut`: `timeout` consumes the builder, so nothing is reassigned. The two sibling senders
    // above do need it — they fold extra headers back into the builder in a loop.
    let client = guarded_client(state, url.as_str()).await?;
    let request = client
        .post(url.as_str())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header("x-tc-action", action)
        .header("x-tc-timestamp", timestamp.to_string())
        .header("x-tc-version", version)
        .body(body);
    let response = request
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| format!("{action} request failed"))?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("{action} answered {status}"));
    }
    if let Ok(document) = serde_json::from_str::<Value>(&text)
        && let Some(error) = document
            .get("Response")
            .and_then(|response| response.get("Error"))
        && let Some(code) = error.get("Code").and_then(Value::as_str)
    {
        return Err(format!("{action} refused the message: {code}"));
    }
    Ok(format!("tencent {action} {status}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_form_encoder_matches_rfc3986() {
        assert_eq!(rfc3986("a b"), "a%20b");
        assert_eq!(rfc3986("a+b"), "a%2Bb");
        assert_eq!(rfc3986("-_.~"), "-_.~");
        assert_eq!(rfc3986("中"), "%E4%B8%AD");
    }

    #[test]
    fn the_form_body_encodes_keys_and_values() {
        let body = form_body(&[("Action", "SendSms"), ("PhoneNumbers", "+8613800138000")]);
        assert_eq!(body, "Action=SendSms&PhoneNumbers=%2B8613800138000");
    }

    #[test]
    fn a_production_endpoint_is_pinned_to_the_documented_host() {
        assert!(validate_endpoint("aliyun_sms", "https://dysmsapi.aliyuncs.com", true).is_ok());
        assert!(validate_endpoint("aliyun_sms", "https://127.0.0.1:3939", true).is_err());
        assert!(validate_endpoint("aliyun_sms", "http://dysmsapi.aliyuncs.com", true).is_err());
        assert!(validate_endpoint("aliyun_sms", "http://127.0.0.1:3939", false).is_ok());
        assert!(validate_endpoint("tencent_ses", "https://ses.tencentcloudapi.com", true).is_ok());
        assert!(validate_endpoint("tencent_sms", "https://ses.tencentcloudapi.com", true).is_err());
    }

    #[test]
    fn a_secret_is_checked_for_its_provider_shape() {
        assert!(validate_secret_shape("aliyun_sms", "id:secret").is_ok());
        assert!(validate_secret_shape("aliyun_sms", "id").is_err());
        assert!(validate_secret_shape("tencent_sms", "id:key:app:template").is_ok());
        assert!(validate_secret_shape("tencent_sms", "id:key").is_err());
        assert!(validate_secret_shape("tencent_ses", "id:key").is_ok());
    }

    #[test]
    fn the_signed_host_carries_a_non_default_port() {
        // The vendor rebuilds the canonical request from the `Host` header it received, so the
        // signature must be computed over the same string reqwest sends.
        let default =
            reqwest::Url::parse("https://dysmsapi.aliyuncs.com/path").expect("literal URL");
        assert_eq!(host_header(&default).unwrap(), "dysmsapi.aliyuncs.com");
        let explicit_https =
            reqwest::Url::parse("https://dysmsapi.aliyuncs.com:443/path").expect("literal URL");
        assert_eq!(
            host_header(&explicit_https).unwrap(),
            "dysmsapi.aliyuncs.com"
        );
        let local = reqwest::Url::parse("http://127.0.0.1:38520").expect("literal URL");
        assert_eq!(host_header(&local).unwrap(), "127.0.0.1:38520");
        let plain_http = reqwest::Url::parse("http://127.0.0.1").expect("literal URL");
        assert_eq!(host_header(&plain_http).unwrap(), "127.0.0.1");
    }

    #[test]
    fn the_acs3_signature_is_stable_for_a_known_request() {
        let url = reqwest::Url::parse("https://dysmsapi.aliyuncs.com").expect("literal URL");
        let headers = vec![
            ("host", "dysmsapi.aliyuncs.com".to_owned()),
            ("x-acs-action", "SendSms".to_owned()),
            ("x-acs-content-sha256", sha256_hex(b"Action=SendSms")),
            ("x-acs-date", "2024-01-01T00:00:00Z".to_owned()),
            ("x-acs-signature-nonce", "fixed".to_owned()),
            ("x-acs-version", "2017-05-25".to_owned()),
        ];
        let first = aliyun_authorization("POST", &url, &headers, "Action=SendSms", "id", "secret");
        let second = aliyun_authorization("POST", &url, &headers, "Action=SendSms", "id", "secret");
        assert_eq!(first, second);
        assert!(first.starts_with("ACS3-HMAC-SHA256 Credential=id,SignedHeaders="));
        assert!(first.contains("Signature="));
        // A different body must change the signature.
        let other = aliyun_authorization("POST", &url, &headers, "Action=Other", "id", "secret");
        assert_ne!(first, other);
    }

    #[test]
    fn the_tc3_signature_binds_the_date_and_the_service() {
        let url = reqwest::Url::parse("https://sms.tencentcloudapi.com").expect("literal URL");
        let headers = vec![
            ("content-type", "application/json; charset=utf-8".to_owned()),
            ("host", "sms.tencentcloudapi.com".to_owned()),
            ("x-tc-action", "SendSms".to_owned()),
            ("x-tc-timestamp", "1704067200".to_owned()),
            ("x-tc-version", "2021-01-11".to_owned()),
        ];
        let sms = tencent_authorization(
            "POST",
            &url,
            &headers,
            "{}",
            "id",
            "key",
            "sms",
            1_704_067_200,
        );
        assert!(sms.starts_with("TC3-HMAC-SHA256 Credential=id/2024-01-01/sms/tc3_request,"));
        // The same request signed for another service must not match.
        let ses = tencent_authorization(
            "POST",
            &url,
            &headers,
            "{}",
            "id",
            "key",
            "ses",
            1_704_067_200,
        );
        assert_ne!(sms, ses);
    }
}

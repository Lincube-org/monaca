//! Client ID Metadata Documents — R1-10, `docs/contracts/client-id-metadata.md`.
//!
//! A client identifier may be an https URL instead of a registered `client_id`. This module holds
//! the part that must not be gotten wrong: which URLs are eligible, what makes a fetched document
//! acceptable, and which addresses must never be contacted. The IO is kept apart from the rules so
//! the rules can be tested without a network.

// The resolver does not call `fetch` yet; the tests below exercise the rules until it does.
#![allow(dead_code)]

use std::net::IpAddr;

use serde::Deserialize;

/// The document a client publishes about itself.
#[derive(Debug, Clone, Deserialize)]
pub struct ClientMetadata {
    /// Must equal the URL it was fetched from.
    pub client_id: String,
    /// Every entry must live on the document's host.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Display name; optional.
    #[serde(default)]
    pub client_name: Option<String>,
    /// The scopes the client may request, as RFC 7591 spells it: one space-separated string.
    ///
    /// Without this the materialized row kept an empty scope set, so every authorize from a
    /// metadata client was refused with `invalid_scope` — the positive path could never work.
    #[serde(default)]
    pub scope: Option<String>,
}

/// Why a candidate was refused. The caller maps every variant to the same `invalid_client`; the
/// distinction exists for the operator's log, not for the response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Not an https URL.
    NotHttps,
    /// A host or address that must not be contacted.
    NonPublicAddress,
    /// The document names a different `client_id`.
    IdMismatch,
    /// A redirect URI on another host.
    ForeignRedirectUri,
    /// A public client-metadata document requested a management administrator scope.
    PrivilegedScope,
    /// Unparseable document.
    Malformed,
}

impl Refusal {
    /// The sentence written to the tenant's log.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotHttps => "the client id must be an https URL",
            Self::NonPublicAddress => "the client id resolves to a non-public address",
            Self::IdMismatch => "the document's client_id does not match the URL it came from",
            Self::ForeignRedirectUri => "a redirect URI is on another host than the document",
            Self::PrivilegedScope => {
                "a public client-metadata document requested a privileged scope"
            }
            Self::Malformed => "the document is not valid client metadata",
        }
    }
}

/// Whether `client_id` is shaped like a URL at all. A registered id is opaque and short; a URL has
/// a scheme and a host, and only the latter is eligible for fetching.
pub fn is_url_shaped(client_id: &str) -> bool {
    client_id.trim().starts_with("https://")
}

/// The host of a URL, lowercased, without the port.
pub fn host_of(url: &str) -> Option<String> {
    let rest = url.trim().strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Whether an address may be contacted at all.
///
/// The rule lives in crate::outbound now, so the client-metadata fetch, the webhooks and every
/// other tenant-controlled URL share one answer to "is this address somewhere we may reach".
pub fn is_public_address(address: IpAddr) -> bool {
    crate::outbound::is_public_address(address)
}

/// Check a fetched document against the rules that do not need a network.
pub fn accept(url: &str, body: &str) -> Result<ClientMetadata, Refusal> {
    if !is_url_shaped(url) {
        return Err(Refusal::NotHttps);
    }
    let host = host_of(url).ok_or(Refusal::NotHttps)?;
    let document: ClientMetadata = serde_json::from_str(body).map_err(|_| Refusal::Malformed)?;
    if document.client_id.trim() != url.trim() {
        return Err(Refusal::IdMismatch);
    }
    if document
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .any(crate::clients::is_privileged_management_scope)
    {
        return Err(Refusal::PrivilegedScope);
    }
    for redirect in &document.redirect_uris {
        let redirect_host = host_of(redirect).ok_or(Refusal::ForeignRedirectUri)?;
        if redirect_host != host {
            return Err(Refusal::ForeignRedirectUri);
        }
    }
    Ok(document)
}

/// The largest document that will be read. A client-metadata document is a few hundred bytes; a
/// megabyte of JSON is either a mistake or a memory attack.
const MAX_BODY: usize = 64 * 1024;

/// Fetch a document and apply the rules.
///
/// The address screen happens **before** the request, and the request itself refuses redirects, so
/// a URL that resolves somewhere internal never produces a connection. The screen is not airtight:
/// the name is resolved twice — once here, once by the client — and a hostile resolver could answer
/// differently. Closing that would need a pinned connector; it is listed as a known limit rather
/// than quietly assumed away.
pub async fn fetch(url: &str) -> Result<ClientMetadata, Refusal> {
    if !is_url_shaped(url) {
        return Err(Refusal::NotHttps);
    }
    // The shared outbound policy resolves the name once and pins the client to what it checked, so a
    // resolver that answers publicly here and privately at connect time gets nowhere.
    let guarded =
        crate::outbound::guard(url, 443, false, true)
            .await
            .map_err(|refusal| match refusal {
                crate::outbound::OutboundRefusal::NonPublic => Refusal::NonPublicAddress,
                _ => Refusal::Malformed,
            })?;
    let client = crate::outbound::client(&guarded, std::time::Duration::from_secs(5))
        .map_err(|_| Refusal::Malformed)?;
    let response = client
        .get(guarded.url.clone())
        .send()
        .await
        .map_err(|_| Refusal::Malformed)?;
    if !response.status().is_success() {
        return Err(Refusal::Malformed);
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY as u64)
    {
        return Err(Refusal::Malformed);
    }
    let body = response.text().await.map_err(|_| Refusal::Malformed)?;
    if body.len() > MAX_BODY {
        return Err(Refusal::Malformed);
    }
    accept(url, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://client.example.com/metadata.json";

    fn document(id: &str, redirects: &str) -> String {
        format!(r#"{{"client_id":"{id}","redirect_uris":[{redirects}]}}"#)
    }

    #[test]
    fn a_matching_document_is_accepted() {
        let body = document(URL, r#""https://client.example.com/cb""#);
        let metadata = accept(URL, &body).expect("a matching document");
        assert_eq!(metadata.redirect_uris.len(), 1);
    }

    #[test]
    fn a_document_naming_another_id_is_refused() {
        let body = document(
            "https://other.example.com/metadata.json",
            r#""https://client.example.com/cb""#,
        );
        assert!(matches!(accept(URL, &body), Err(Refusal::IdMismatch)));
    }

    #[test]
    fn a_public_document_cannot_request_management_scopes() {
        for scope in ["monaca:admin", "monaca:admin:clients"] {
            let body = format!(
                r#"{{"client_id":"{URL}","redirect_uris":["https://client.example.com/cb"],"scope":"openid {scope}"}}"#
            );
            assert!(matches!(accept(URL, &body), Err(Refusal::PrivilegedScope)));
        }
    }

    #[test]
    fn a_redirect_uri_on_another_host_is_refused() {
        let body = document(URL, r#""https://evil.example.net/cb""#);
        assert!(matches!(
            accept(URL, &body),
            Err(Refusal::ForeignRedirectUri)
        ));
    }

    #[test]
    fn an_http_client_id_is_refused_before_any_request() {
        let body = document("http://client.example.com/metadata.json", "");
        assert!(matches!(
            accept("http://client.example.com/metadata.json", &body),
            Err(Refusal::NotHttps)
        ));
    }

    #[test]
    fn private_and_loopback_addresses_are_not_public() {
        for address in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = address.parse().expect("an address");
            assert!(!is_public_address(ip), "{address} must not be public");
        }
        for address in [
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "2606:2800:220:1::1",
        ] {
            let ip: IpAddr = address.parse().expect("an address");
            assert!(is_public_address(ip), "{address} must be public");
        }
    }

    #[test]
    fn hosts_ignore_the_port() {
        assert_eq!(
            host_of("https://a.example.com:8443/x").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            host_of("https://A.Example.COM/x").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(host_of("http://a.example.com/x"), None);
    }
}

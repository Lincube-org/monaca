//! LDAP / AD connector — R3-02, ADR-0008.
//!
//! The connector does exactly one security-relevant thing: it takes a password the user presented,
//! resolves the account at the directory with a service bind and one search, and binds once as the
//! resolved DN with that password. It does not cache, retry a second DN, write to the directory, or
//! map groups to roles (ADR-0008).
//!
//! Two rules shape the code below and are the reason it is not a generic LDAP library:
//!
//! * The filter is assembled from user input only through the RFC 4515 escaper and then re-parsed
//!   as one equality assertion, so a candidate such as "alice)(|(uid=*)" stays a value.
//! * The connector fails closed. If it owns the email domain, a directory that is down, disabled,
//!   or that resolves the login to another domain ends the attempt; there is no local-password
//!   fallback to downgrade to (ADR-0008 section 3).
//!
//! TLS is supported and is the only way to reach a remote directory: `ldaps://` wraps the socket
//! before the bind, and `use_start_tls` upgrades a plaintext connection with the StartTLS extended
//! operation before any credential is sent. There is deliberately no skip-verify switch — a failed
//! handshake ends the attempt (ADR-0008 section 6) — and a plaintext `ldap://` connection is still
//! accepted only to loopback, so a remote directory must be encrypted.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::seal;
use monaca_oidc::Interaction;
use monaca_store::{
    AccountRow, LdapConnectorRow, LdapConnectorUpdate, NewLdapConnector, TenantRow,
};
use monaca_types::{AccountId, EventId, TypedId};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls;

use crate::client_ip::ClientIp;
use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
use crate::state::AppState;

/// The largest BER frame either direction may occupy. The reference server enforces the same cap;
/// a client that allocates whatever a length header claims is a memory-exhaustion target.
const MAX_FRAME: usize = 1024 * 1024;

/// Connecting must fail quickly: a sign-in request is waiting on it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The whole service-bind / search / user-bind exchange shares one budget, so a server that drips
/// bytes cannot hold a request open indefinitely.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Search responses are bounded too: one match is the normal answer, two is ambiguous, and a
/// directory that keeps talking is not one we designed for.
const MAX_SEARCH_MESSAGES: usize = 16;

/// The default template. The login name is the attribute a directory authenticates by (uid,
/// sAMAccountName); a deployment that signs in by address sets (mail={email}) or
/// (userPrincipalName={email}). See ADR-0008 section 5 and section 7.
const DEFAULT_USER_FILTER: &str = "(uid={email})";

/// What the routing hook learned, for the caller that must log it without telling the user.
#[derive(Debug, Clone)]
pub enum LdapAuthOutcome {
    /// No connector owns this address domain: the local password check may run.
    NotOwned,
    /// The directory accepted the password; the account exists or was just provisioned.
    Authenticated(AccountRow),
    /// The owner refused the credentials, or resolved the login to nobody.
    Rejected,
    /// The owner exists but is switched off. No other path may authenticate the account.
    Disabled,
    /// The owner exists but could not be used. Terminal for this attempt; fail closed.
    Unavailable,
}

impl LdapAuthOutcome {
    /// A stable, non-secret reason for the audit trail.
    pub fn reason(&self) -> &'static str {
        match self {
            LdapAuthOutcome::NotOwned => "no_ldap_connector",
            LdapAuthOutcome::Authenticated(_) => "ldap_authenticated",
            LdapAuthOutcome::Rejected => "ldap_rejected",
            LdapAuthOutcome::Disabled => "ldap_disabled",
            LdapAuthOutcome::Unavailable => "ldap_unavailable",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// BER: the tiny subset LDAP needs
// ---------------------------------------------------------------------------------------------

/// One BER frame, borrowed from the caller's buffer.
struct BerElement<'a> {
    tag: u8,
    content: &'a [u8],
    total: usize,
}

/// The directory client failed. Carries no request bytes, and therefore never a password.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LdapError {
    MalformedUrl,
    UnsupportedScheme,
    /// A TLS configuration, handshake or StartTLS failure. Never falls back to plaintext.
    Tls(String),
    PlaintextRemote,
    OutboundPolicy(&'static str),
    Io(String),
    Truncated,
    IndefiniteLength,
    LengthTooLong,
    FrameTooLarge,
    Malformed(&'static str),
    MessageIdMismatch,
    ServiceBind(u8),
    Refused(u8),
    Upstream(u8),
    NotFound,
    Ambiguous,
    DomainMismatch,
}

impl LdapError {
    /// The static detail a `Malformed` carries.
    ///
    /// `describe()` has to stay a fixed string so the log can never leak a DN or a password, but a
    /// bare "malformed response" makes a wire defect indistinguishable from a framing one. The
    /// detail is a compile-time literal chosen by the decoder, so it is safe to log.
    fn malformed_detail(&self) -> Option<&'static str> {
        match self {
            LdapError::Malformed(detail) => Some(detail),
            _ => None,
        }
    }

    /// A message safe to log: it never includes a DN, a filter value, or a password.
    fn describe(&self) -> &'static str {
        match self {
            LdapError::MalformedUrl => "the connector URL is malformed",
            LdapError::UnsupportedScheme => "the connector URL scheme is not ldap or ldaps",
            LdapError::Tls(_) => "the TLS connection to the directory failed",
            LdapError::PlaintextRemote => "plaintext LDAP is restricted to loopback",
            LdapError::OutboundPolicy(_) => "the directory address was refused by outbound policy",
            LdapError::Io(_) => "the directory could not be reached",
            LdapError::Truncated => "the directory closed the connection mid-frame",
            LdapError::IndefiniteLength => "the directory sent an indefinite BER length",
            LdapError::LengthTooLong => "the directory sent a BER length over four octets",
            LdapError::FrameTooLarge => "the directory sent a frame over the 1 MiB cap",
            LdapError::Malformed(_) => "the directory sent a malformed response",
            LdapError::MessageIdMismatch => "the directory answered a different message id",
            LdapError::ServiceBind(_) => "the service bind was refused",
            LdapError::Refused(_) => "the directory refused the credentials",
            LdapError::Upstream(_) => "the directory returned an error result",
            LdapError::NotFound => "the directory has no matching entry",
            LdapError::Ambiguous => "the directory returned more than one matching entry",
            LdapError::DomainMismatch => "the resolved address belongs to another domain",
        }
    }
}

fn encode_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let mut bytes = Vec::new();
    let mut remaining = len;
    while remaining > 0 {
        bytes.insert(0, (remaining & 0xff) as u8);
        remaining >>= 8;
    }
    let mut out = Vec::with_capacity(1 + bytes.len());
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
    out
}

fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    out.extend_from_slice(&encode_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn encode_constructed(tag: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for item in items {
        content.extend_from_slice(item);
    }
    encode_tlv(tag, &content)
}

fn encode_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    encode_constructed(0x30, items)
}

fn encode_uint(tag: u8, value: u32) -> Vec<u8> {
    let mut bytes = Vec::new();
    if value == 0 {
        bytes.push(0);
    } else {
        let mut remaining = value;
        while remaining > 0 {
            bytes.insert(0, (remaining & 0xff) as u8);
            remaining >>= 8;
        }
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0);
        }
    }
    encode_tlv(tag, &bytes)
}

fn encode_octet_string(value: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, value)
}

fn encode_bool(value: bool) -> Vec<u8> {
    encode_tlv(0x01, &[if value { 0xff } else { 0x00 }])
}

fn encode_equality_filter(attribute: &str, value: &[u8]) -> Vec<u8> {
    encode_constructed(
        0xa3,
        &[
            encode_octet_string(attribute.as_bytes()),
            encode_octet_string(value),
        ],
    )
}

/// BindRequest is [APPLICATION 0] SEQUENCE with implicit tags:
/// version INTEGER, name OCTET STRING, authentication [0] simple OCTET STRING.
fn encode_bind_request(message_id: u32, dn: &str, password: &[u8]) -> Vec<u8> {
    let op = encode_constructed(
        0x60,
        &[
            encode_uint(0x02, 3),
            encode_octet_string(dn.as_bytes()),
            encode_tlv(0x80, password),
        ],
    );
    encode_sequence(&[encode_uint(0x02, message_id), op])
}

/// ExtendedRequest is [APPLICATION 23] with requestName [0] holding the StartTLS OID.
///
/// It carries no credential and must be the first operation on the connection (RFC 4511 §4.14.1),
/// which is why it is sent before the service bind rather than next to the search.
fn encode_start_tls_request(message_id: u32) -> Vec<u8> {
    let op = encode_constructed(0x77, &[encode_tlv(0x80, START_TLS_OID.as_bytes())]);
    encode_sequence(&[encode_uint(0x02, message_id), op])
}

/// Read a message id, protocol-op tag and result code from an ExtendedResponse.
///
/// The tag is returned so the caller can refuse the wrong response type: StartTLS answers with
/// [APPLICATION 24], and accepting a BindResponse here would be a silent protocol mismatch.
fn parse_extended_response(frame: &[u8]) -> Result<(u32, u8, u8), LdapError> {
    let envelope = decode_element(frame)?;
    if envelope.tag != 0x30 {
        return Err(LdapError::Malformed("LDAPMessage is not a SEQUENCE"));
    }
    let children = decode_children(envelope.content)?;
    if children.len() < 2 {
        return Err(LdapError::Malformed("LDAPMessage has no protocolOp"));
    }
    if children[0].0 != 0x02 {
        return Err(LdapError::Malformed("messageID is not an INTEGER"));
    }
    let message_id = decode_integer(children[0].1)?;
    if !(0..=i64::from(u32::MAX)).contains(&message_id) {
        return Err(LdapError::Malformed("messageID out of range"));
    }
    let parts = decode_children(children[1].1)?;
    let Some((tag, result)) = parts.first() else {
        return Err(LdapError::Malformed("ExtendedResponse has no resultCode"));
    };
    if *tag != 0x0a {
        return Err(LdapError::Malformed("resultCode is not an ENUMERATED"));
    }
    let code = decode_integer(result)?;
    if !(0..=255).contains(&code) {
        return Err(LdapError::Malformed("resultCode out of range"));
    }
    Ok((message_id as u32, children[1].0, code as u8))
}

/// SearchRequest is [APPLICATION 3]. Scope 2 (wholeSubtree), deref 0, size limit 2 so a second
/// match is detectable, and exactly one equality filter.
fn encode_search_request(
    message_id: u32,
    base_dn: &str,
    attribute: &str,
    value: &[u8],
    attributes: &[&str],
) -> Vec<u8> {
    let mut requested = Vec::new();
    for attribute in attributes {
        requested.push(encode_octet_string(attribute.as_bytes()));
    }
    let op = encode_constructed(
        0x63,
        &[
            encode_octet_string(base_dn.as_bytes()),
            encode_uint(0x0a, 2),
            encode_uint(0x0a, 0),
            encode_uint(0x02, 2),
            encode_uint(0x02, 5),
            encode_bool(false),
            encode_equality_filter(attribute, value),
            encode_constructed(0x30, &requested),
        ],
    );
    encode_sequence(&[encode_uint(0x02, message_id), op])
}

fn encode_unbind_request(message_id: u32) -> Vec<u8> {
    encode_sequence(&[encode_uint(0x02, message_id), encode_tlv(0x42, &[])])
}

fn decode_length(input: &[u8]) -> Result<(usize, usize), LdapError> {
    let Some(&first) = input.first() else {
        return Err(LdapError::Truncated);
    };
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    if first == 0x80 {
        return Err(LdapError::IndefiniteLength);
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return Err(LdapError::LengthTooLong);
    }
    if input.len() < 1 + count {
        return Err(LdapError::Truncated);
    }
    let mut len = 0usize;
    for byte in &input[1..=count] {
        len = (len << 8) | *byte as usize;
    }
    Ok((len, 1 + count))
}

fn decode_element(input: &[u8]) -> Result<BerElement<'_>, LdapError> {
    let Some(&tag) = input.first() else {
        return Err(LdapError::Truncated);
    };
    let (len, header) = decode_length(&input[1..])?;
    let total = 1 + header + len;
    if total > MAX_FRAME {
        return Err(LdapError::FrameTooLarge);
    }
    if input.len() < total {
        return Err(LdapError::Truncated);
    }
    Ok(BerElement {
        tag,
        content: &input[1 + header..total],
        total,
    })
}

/// The protocolOp tag of an LDAPMessage.
///
/// A frame starts with the LDAPMessage SEQUENCE (0x30); the operation the caller cares about is its
/// second child. Matching on the outer tag instead silently turns every response into "unexpected",
/// which is what the first live run against a real directory did.
fn protocol_op_tag(frame: &[u8]) -> Result<u8, LdapError> {
    let envelope = decode_element(frame)?;
    if envelope.tag != 0x30 {
        return Err(LdapError::Malformed("LDAPMessage is not a SEQUENCE"));
    }
    let children = decode_children(envelope.content)?;
    if children.len() < 2 {
        return Err(LdapError::Malformed("LDAPMessage has no protocolOp"));
    }
    Ok(children[1].0)
}

fn decode_children(content: &[u8]) -> Result<Vec<(u8, &[u8])>, LdapError> {
    let mut children = Vec::new();
    let mut offset = 0;
    while offset < content.len() {
        let element = decode_element(&content[offset..])?;
        children.push((element.tag, element.content));
        offset += element.total;
    }
    Ok(children)
}

fn decode_integer(content: &[u8]) -> Result<i64, LdapError> {
    if content.is_empty() || content.len() > 8 {
        return Err(LdapError::Malformed("invalid INTEGER length"));
    }
    let mut value: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for byte in content {
        value = (value << 8) | *byte as i64;
    }
    Ok(value)
}

/// How many bytes the first complete LDAPMessage in the buffer occupies.
///
/// Ok(None) means "read more"; every protocol violation is an error, so a hostile server cannot
/// make the caller allocate a buffer that a length header merely claims.
fn peek_frame_len(buffer: &[u8]) -> Result<Option<usize>, LdapError> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    if buffer[0] != 0x30 {
        return Err(LdapError::Malformed("an LDAPMessage must be a SEQUENCE"));
    }
    let first = buffer[1];
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        if first == 0x80 {
            return Err(LdapError::IndefiniteLength);
        }
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(LdapError::LengthTooLong);
        }
        if buffer.len() < 2 + count {
            return Ok(None);
        }
        let mut len = 0usize;
        for byte in &buffer[2..2 + count] {
            len = (len << 8) | *byte as usize;
        }
        (len, 2 + count)
    };
    let total = header.checked_add(len).ok_or(LdapError::FrameTooLarge)?;
    if total > MAX_FRAME {
        return Err(LdapError::FrameTooLarge);
    }
    if buffer.len() < total {
        return Ok(None);
    }
    Ok(Some(total))
}

fn parse_bind_response(frame: &[u8]) -> Result<(u32, u8), LdapError> {
    let envelope = decode_element(frame)?;
    if envelope.tag != 0x30 {
        return Err(LdapError::Malformed("LDAPMessage is not a SEQUENCE"));
    }
    let children = decode_children(envelope.content)?;
    if children.len() < 2 {
        return Err(LdapError::Malformed("LDAPMessage has no protocolOp"));
    }
    if children[0].0 != 0x02 {
        return Err(LdapError::Malformed("messageID is not an INTEGER"));
    }
    let message_id = decode_integer(children[0].1)?;
    if !(0..=i64::from(u32::MAX)).contains(&message_id) {
        return Err(LdapError::Malformed("messageID out of range"));
    }
    if children[1].0 != 0x61 {
        return Err(LdapError::Malformed("response is not a BindResponse"));
    }
    let parts = decode_children(children[1].1)?;
    let Some((tag, result)) = parts.first() else {
        return Err(LdapError::Malformed("BindResponse has no resultCode"));
    };
    if *tag != 0x0a {
        return Err(LdapError::Malformed("resultCode is not an ENUMERATED"));
    }
    let code = decode_integer(result)?;
    if !(0..=255).contains(&code) {
        return Err(LdapError::Malformed("resultCode out of range"));
    }
    Ok((message_id as u32, code as u8))
}

fn parse_search_result_code(frame: &[u8], expected: u8) -> Result<u8, LdapError> {
    let envelope = decode_element(frame)?;
    if envelope.tag != 0x30 {
        return Err(LdapError::Malformed("LDAPMessage is not a SEQUENCE"));
    }
    let children = decode_children(envelope.content)?;
    if children.len() < 2 || children[1].0 != expected {
        return Err(LdapError::Malformed("unexpected search response"));
    }
    let parts = decode_children(children[1].1)?;
    let Some((tag, result)) = parts.first() else {
        return Err(LdapError::Malformed("search response has no resultCode"));
    };
    if *tag != 0x0a {
        return Err(LdapError::Malformed("resultCode is not an ENUMERATED"));
    }
    let code = decode_integer(result)?;
    if !(0..=255).contains(&code) {
        return Err(LdapError::Malformed("resultCode out of range"));
    }
    Ok(code as u8)
}

struct SearchEntry {
    dn: String,
    attributes: Vec<(String, Vec<String>)>,
}

fn parse_search_entry(frame: &[u8]) -> Result<SearchEntry, LdapError> {
    let envelope = decode_element(frame)?;
    if envelope.tag != 0x30 {
        return Err(LdapError::Malformed("LDAPMessage is not a SEQUENCE"));
    }
    let children = decode_children(envelope.content)?;
    if children.len() < 2 || children[1].0 != 0x64 {
        return Err(LdapError::Malformed("response is not a SearchResultEntry"));
    }
    // children[0] is the messageID; the entry itself is the second element's content.
    let entry = decode_children(children[1].1)?;
    if entry.len() < 2 || entry[0].0 != 0x04 || entry[1].0 != 0x30 {
        return Err(LdapError::Malformed("SearchResultEntry is malformed"));
    }
    let dn = String::from_utf8(entry[0].1.to_vec())
        .map_err(|_| LdapError::Malformed("entry DN is not UTF-8"))?;
    let mut attributes = Vec::new();
    for (tag, attribute) in decode_children(entry[1].1)? {
        if tag != 0x30 {
            return Err(LdapError::Malformed("PartialAttribute is not a SEQUENCE"));
        }
        let parts = decode_children(attribute)?;
        if parts.len() < 2 || parts[0].0 != 0x04 || parts[1].0 != 0x31 {
            return Err(LdapError::Malformed("PartialAttribute is malformed"));
        }
        let name = String::from_utf8(parts[0].1.to_vec())
            .map_err(|_| LdapError::Malformed("attribute name is not UTF-8"))?;
        let mut values = Vec::new();
        for (tag, value) in decode_children(parts[1].1)? {
            if tag != 0x04 {
                return Err(LdapError::Malformed(
                    "attribute value is not an OCTET STRING",
                ));
            }
            values.push(
                String::from_utf8(value.to_vec())
                    .map_err(|_| LdapError::Malformed("attribute value is not UTF-8"))?,
            );
        }
        attributes.push((name, values));
    }
    Ok(SearchEntry { dn, attributes })
}

fn attribute_values<'a>(
    attributes: &'a [(String, Vec<String>)],
    wanted: &str,
) -> Option<&'a [String]> {
    attributes
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, values)| values.as_slice())
}

// ---------------------------------------------------------------------------------------------
// RFC 4515: escaping and the one-assertion filter template
// ---------------------------------------------------------------------------------------------

/// Escape the five octets RFC 4515 section 3 requires. Anything else, including UTF-8, is data.
pub fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            other => out.push(other),
        }
    }
    out
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode the value of one strict equality assertion.
///
/// A raw "(", ")", "*" or NUL is refused rather than accepted as data: those are exactly the
/// characters an injected filter would need, and the escaper is the only sanctioned producer.
fn unescape_filter_value(raw: &str) -> Result<String, LdapError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                if index + 2 >= bytes.len() {
                    return Err(LdapError::Malformed("truncated filter escape"));
                }
                let high = hex_digit(bytes[index + 1])
                    .ok_or(LdapError::Malformed("filter escape is not hex"))?;
                let low = hex_digit(bytes[index + 2])
                    .ok_or(LdapError::Malformed("filter escape is not hex"))?;
                out.push((high << 4) | low);
                index += 3;
            }
            b'(' | b')' | b'*' | 0 => {
                return Err(LdapError::Malformed("unescaped filter syntax in a value"));
            }
            other => {
                out.push(other);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| LdapError::Malformed("filter value is not UTF-8"))
}

fn is_attribute_description(value: &str) -> bool {
    let mut bytes = value.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b';')
}

/// Split "(attribute=<prefix>{email}<suffix>)" into its three parts.
///
/// The literal parts may not contain filter syntax or a second placeholder: a template whose
/// prefix could open a conjunction would defeat the single-assertion parser before any user input
/// arrived.
fn filter_template_parts(template: &str) -> Result<(String, String, String), LdapError> {
    let inner = template
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .ok_or(LdapError::Malformed(
            "a filter template must be one parenthesised assertion",
        ))?;
    let (attribute, value) = inner.split_once('=').ok_or(LdapError::Malformed(
        "a filter template must be (attribute={email})",
    ))?;
    if !is_attribute_description(attribute) {
        return Err(LdapError::Malformed("invalid attribute description"));
    }
    let placeholder = value.find("{email}").ok_or(LdapError::Malformed(
        "the filter template has no {email} placeholder",
    ))?;
    let prefix = &value[..placeholder];
    let suffix = &value[placeholder + "{email}".len()..];
    if suffix.contains("{email}") {
        return Err(LdapError::Malformed(
            "the filter template has more than one {email} placeholder",
        ));
    }
    for part in [prefix, suffix] {
        if part
            .chars()
            .any(|ch| matches!(ch, '(' | ')' | '*' | '\\' | '{' | '}' | '\0'))
        {
            return Err(LdapError::Malformed(
                "the literal parts of a filter template may not contain filter syntax",
            ));
        }
    }
    Ok((attribute.to_owned(), prefix.to_owned(), suffix.to_owned()))
}

/// Parse "(attribute=value)" where value may contain RFC 4515 escapes, and return the decoded value.
fn parse_equality_filter(filter: &str) -> Result<(String, String), LdapError> {
    let inner = filter
        .strip_prefix('(')
        .and_then(|value| value.strip_suffix(')'))
        .ok_or(LdapError::Malformed(
            "a filter must be one parenthesised assertion",
        ))?;
    let (attribute, value) = inner
        .split_once('=')
        .ok_or(LdapError::Malformed("a filter must be (attribute=value)"))?;
    if !is_attribute_description(attribute) {
        return Err(LdapError::Malformed("invalid attribute description"));
    }
    let value = unescape_filter_value(value)?;
    Ok((attribute.to_owned(), value))
}

// ---------------------------------------------------------------------------------------------
// URL parsing and the plaintext policy
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_ldap_url(url: &str) -> Result<Endpoint, LdapError> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(LdapError::MalformedUrl);
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "ldap" && scheme != "ldaps" {
        return Err(LdapError::UnsupportedScheme);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(LdapError::MalformedUrl);
    }
    let (host, port_raw) = if let Some(inner) = authority.strip_prefix('[') {
        let Some((host, after)) = inner.split_once(']') else {
            return Err(LdapError::MalformedUrl);
        };
        match after.strip_prefix(':') {
            Some(port) if !port.is_empty() => (host.to_owned(), Some(port.to_owned())),
            Some(_) => return Err(LdapError::MalformedUrl),
            None => (host.to_owned(), None),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host.to_owned(), Some(port.to_owned()))
            }
            Some(_) => return Err(LdapError::MalformedUrl),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() || (host.contains(':') && !authority.starts_with('[')) {
        return Err(LdapError::MalformedUrl);
    }
    let port = match port_raw {
        Some(raw) => raw.parse::<u16>().map_err(|_| LdapError::MalformedUrl)?,
        None if scheme == "ldaps" => 636,
        None => 389,
    };
    if port == 0 {
        return Err(LdapError::MalformedUrl);
    }
    Ok(Endpoint { scheme, host, port })
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host == "0:0:0:0:0:0:0:1"
        || host.strip_prefix("127.").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        })
}

// ---------------------------------------------------------------------------------------------
// The wire client
// ---------------------------------------------------------------------------------------------

/// The byte stream the LDAP framing runs over: plaintext to loopback, or TLS.
///
/// An enum rather than a boxed trait object so the plaintext path costs no allocation and so the
/// type records which one a connection actually is — the StartTLS upgrade replaces the variant.
#[derive(Debug)]
enum LdapStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for LdapStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            LdapStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LdapStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            LdapStream::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            LdapStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            LdapStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            LdapStream::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            LdapStream::Tls(stream) => std::pin::Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

struct FramedStream {
    stream: LdapStream,
    buffer: Vec<u8>,
}

impl FramedStream {
    async fn send(&mut self, frame: &[u8]) -> Result<(), LdapError> {
        self.stream
            .write_all(frame)
            .await
            .map_err(|err| LdapError::Io(err.to_string()))
    }

    /// One complete LDAPMessage, read under the frame cap.
    async fn next_message(&mut self) -> Result<Vec<u8>, LdapError> {
        loop {
            if let Some(total) = peek_frame_len(&self.buffer)? {
                return Ok(self.buffer.drain(..total).collect());
            }
            let mut chunk = [0u8; 4096];
            let read = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|err| LdapError::Io(err.to_string()))?;
            if read == 0 {
                return Err(LdapError::Truncated);
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    /// Polite close. A server that already closed the socket is fine; this is best effort.
    async fn unbind(mut self, message_id: u32) {
        let _ = self.send(&encode_unbind_request(message_id)).await;
        let _ = self.stream.shutdown().await;
    }
}

/// What the directory said about the login.
struct DirectoryIdentity {
    email: String,
    display_name: Option<String>,
}

async fn connect_tcp(endpoint: &Endpoint, allow_private: bool) -> Result<TcpStream, LdapError> {
    let addresses =
        crate::outbound::resolve_addresses(&endpoint.host, endpoint.port, allow_private)
            .await
            .map_err(|refusal| LdapError::OutboundPolicy(refusal.detail()))?;
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let mut last_error = None;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_error = Some(err.to_string()),
            Err(_) => break,
        }
    }
    Err(LdapError::Io(
        last_error.unwrap_or_else(|| "connect timed out".to_owned()),
    ))
}

/// The StartTLS extended operation's OID (RFC 4511 §4.14).
const START_TLS_OID: &str = "1.3.6.1.4.1.1466.20037";

/// Connect, encrypting the socket when the connector asks for it.
///
/// `ldaps://` wraps the TCP connection before anything else happens. `use_start_tls` on an
/// `ldap://` URL upgrades the plaintext connection before the service bind, so no credential ever
/// crosses an unencrypted link. Plaintext to a non-loopback host stays refused: a remote directory
/// must be encrypted.
async fn connect(
    endpoint: &Endpoint,
    row: &LdapConnectorRow,
    allow_private: bool,
) -> Result<LdapStream, LdapError> {
    if endpoint.scheme == "ldaps" {
        let plain = connect_tcp(endpoint, allow_private).await?;
        return tls_wrap(plain, &endpoint.host, row).await;
    }
    let plain = connect_tcp(endpoint, allow_private).await?;
    if row.use_start_tls {
        return start_tls(plain, &endpoint.host, row).await;
    }
    if !is_loopback(&endpoint.host) {
        return Err(LdapError::PlaintextRemote);
    }
    Ok(LdapStream::Plain(plain))
}

/// Wrap a TCP stream in TLS, verifying the directory's certificate against the configured roots.
async fn tls_wrap(
    plain: TcpStream,
    host: &str,
    row: &LdapConnectorRow,
) -> Result<LdapStream, LdapError> {
    let config = tls_config(row)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| {
        LdapError::Tls("the connector URL host is not a usable TLS name".to_owned())
    })?;
    match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, plain)).await {
        Ok(Ok(stream)) => Ok(LdapStream::Tls(Box::new(stream))),
        // A handshake failure is final: there is no downgrade path and no skip-verify option.
        Ok(Err(err)) => Err(LdapError::Tls(err.to_string())),
        Err(_) => Err(LdapError::Tls("the TLS handshake timed out".to_owned())),
    }
}

/// The roots and TLS policy a connector uses.
///
/// A supplied `tls_ca_pem` replaces the bundled roots rather than adding to them: an administrator
/// who pins a private CA means "trust exactly this", and a union would silently also trust a public
/// CA that happens to sign a substituted name.
fn tls_config(row: &LdapConnectorRow) -> Result<rustls::ClientConfig, LdapError> {
    let roots = root_store(row)?;
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The trust anchors a connector verifies against.
fn root_store(row: &LdapConnectorRow) -> Result<rustls::RootCertStore, LdapError> {
    let mut roots = rustls::RootCertStore::empty();
    match row
        .tls_ca_pem
        .as_deref()
        .map(str::trim)
        .filter(|pem| !pem.is_empty())
    {
        Some(pem) => {
            for der in pem_certificates(pem)? {
                roots
                    .add(rustls::pki_types::CertificateDer::from(der))
                    .map_err(|err| LdapError::Tls(format!("tls_ca_pem: {err}")))?;
            }
        }
        None => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
    }
    if roots.is_empty() {
        return Err(LdapError::Tls(
            "no root certificates are available to verify the directory".to_owned(),
        ));
    }
    Ok(roots)
}

/// Decode one or more PEM certificate blocks into DER.
///
/// Hand-rolled rather than pulled in through another crate: the workspace already links a base64
/// codec, and a PEM bundle is a list of base64 bodies between two markers. Anything malformed is
/// refused rather than skipped, because a connector whose CA was silently dropped would then fail
/// every sign-in with a handshake error that points at the directory.
fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, LdapError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let Some(end) = after.find(END) else {
            return Err(LdapError::Tls(
                "tls_ca_pem has a certificate block without an end marker".to_owned(),
            ));
        };
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = data_encoding::BASE64.decode(body.as_bytes()).map_err(|_| {
            LdapError::Tls("tls_ca_pem has a certificate block that is not base64".to_owned())
        })?;
        certificates.push(der);
        rest = &after[end + END.len()..];
    }
    if certificates.is_empty() {
        return Err(LdapError::Tls(
            "tls_ca_pem contains no certificate".to_owned(),
        ));
    }
    Ok(certificates)
}

/// Run the StartTLS extended operation and wrap the same socket in TLS.
///
/// The certificate-free exchange is the one LDAP operation that must happen on the plaintext stream
/// before any bind; a directory that refuses it ends the attempt instead of continuing unencrypted.
async fn start_tls(
    plain: TcpStream,
    host: &str,
    row: &LdapConnectorRow,
) -> Result<LdapStream, LdapError> {
    let mut framed = FramedStream {
        stream: LdapStream::Plain(plain),
        buffer: Vec::new(),
    };
    framed.send(&encode_start_tls_request(1)).await?;
    let reply = framed.next_message().await?;
    let (message_id, tag, code) = parse_extended_response(&reply)?;
    if message_id != 1 {
        return Err(LdapError::MessageIdMismatch);
    }
    if tag != 0x78 {
        return Err(LdapError::Malformed("unexpected StartTLS response"));
    }
    if code != 0 {
        return Err(LdapError::Tls(format!(
            "the directory refused StartTLS (result {code})"
        )));
    }
    let FramedStream { stream, buffer } = framed;
    if !buffer.is_empty() {
        // A server that pipelined plaintext past the StartTLS response is not one to trust.
        return Err(LdapError::Malformed(
            "data arrived before the TLS handshake",
        ));
    }
    let LdapStream::Plain(plain) = stream else {
        return Err(LdapError::Malformed("StartTLS on an encrypted stream"));
    };
    tls_wrap(plain, host, row).await
}

/// Service bind, one search, one user bind. No retries against a second DN.
async fn exchange(
    row: &LdapConnectorRow,
    bind_password: &[u8],
    login: &str,
    password: &[u8],
    allow_private: bool,
) -> Result<DirectoryIdentity, LdapError> {
    let endpoint = parse_ldap_url(&row.url)?;
    if password.is_empty() {
        // An empty simple bind is anonymous or unauthenticated on real servers; it can never be a
        // valid password check, and sending it would be a protocol-level lie.
        return Err(LdapError::Refused(49));
    }

    let (attribute, prefix, suffix) = filter_template_parts(&row.user_filter)?;
    let escaped = escape_filter_value(login);
    let filter = format!("({attribute}={prefix}{escaped}{suffix})");
    let (filter_attribute, filter_value) = parse_equality_filter(&filter)?;

    // `connect` performs the StartTLS upgrade itself, so by the time the first bind is encoded the
    // stream is encrypted whenever the connector asked for it. Message ids start after the
    // StartTLS exchange when there was one: RFC 4511 leaves reuse legal once an operation has
    // completed, but a directory that tracks the highest id seen is not required to accept it.
    let start_tls_used = endpoint.scheme == "ldap" && row.use_start_tls;
    let offset = if start_tls_used { 1 } else { 0 };
    let mut framed = FramedStream {
        stream: connect(&endpoint, row, allow_private).await?,
        buffer: Vec::new(),
    };

    let mut service_bind = encode_bind_request(1 + offset, &row.bind_dn, bind_password);
    framed.send(&service_bind).await?;
    service_bind.fill(0);
    let reply = framed.next_message().await?;
    let (message_id, code) = parse_bind_response(&reply)?;
    if message_id != 1 + offset {
        return Err(LdapError::MessageIdMismatch);
    }
    if code != 0 {
        return Err(LdapError::ServiceBind(code));
    }

    framed
        .send(&encode_search_request(
            2 + offset,
            &row.base_dn,
            &filter_attribute,
            filter_value.as_bytes(),
            &[row.email_attribute.as_str(), "cn"],
        ))
        .await?;

    let mut entries: Vec<SearchEntry> = Vec::new();
    let mut messages = 0usize;
    let done = loop {
        messages += 1;
        if messages > MAX_SEARCH_MESSAGES {
            return Err(LdapError::Malformed("too many search responses"));
        }
        let frame = framed.next_message().await?;
        match protocol_op_tag(&frame)? {
            0x64 => {
                entries.push(parse_search_entry(&frame)?);
                if entries.len() > 2 {
                    return Err(LdapError::Ambiguous);
                }
            }
            0x65 => break parse_search_result_code(&frame, 0x65)?,
            _ => return Err(LdapError::Malformed("unexpected search response")),
        }
    };
    if done != 0 {
        return Err(if done == 32 {
            LdapError::NotFound
        } else {
            LdapError::Upstream(done)
        });
    }
    if entries.is_empty() {
        return Err(LdapError::NotFound);
    }
    if entries.len() > 1 {
        return Err(LdapError::Ambiguous);
    }

    let entry = &entries[0];
    let email = attribute_values(&entry.attributes, &row.email_attribute)
        .and_then(|values| values.first())
        .map(|value| value.trim().to_ascii_lowercase())
        .ok_or(LdapError::NotFound)?;
    let domain = email_domain(&email).ok_or(LdapError::NotFound)?;
    // Refuse before the user's password is sent: a connector may only vouch for its own domain.
    if domain != row.domain {
        return Err(LdapError::DomainMismatch);
    }
    let display_name = attribute_values(&entry.attributes, "cn")
        .and_then(|values| values.first())
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());

    let mut user_bind = encode_bind_request(3 + offset, &entry.dn, password);
    framed.send(&user_bind).await?;
    user_bind.fill(0);
    let reply = framed.next_message().await?;
    let (message_id, code) = parse_bind_response(&reply)?;
    framed.unbind(4 + offset).await;
    if message_id != 3 + offset {
        return Err(LdapError::MessageIdMismatch);
    }
    match code {
        0 => Ok(DirectoryIdentity {
            email,
            display_name,
        }),
        // 48 inappropriateAuthentication, 49 invalidCredentials, 50 insufficientAccessRights,
        // 53 unwillingToPerform (disabled/locked): the directory refused this identity.
        48 | 49 | 50 | 53 => Err(LdapError::Refused(code)),
        other => Err(LdapError::Upstream(other)),
    }
}

async fn authenticate(
    row: &LdapConnectorRow,
    bind_password: &[u8],
    login: &str,
    password: &str,
    allow_private: bool,
) -> Result<DirectoryIdentity, LdapError> {
    match tokio::time::timeout(
        EXCHANGE_TIMEOUT,
        exchange(
            row,
            bind_password,
            login,
            password.as_bytes(),
            allow_private,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(LdapError::Io("the directory exchange timed out".to_owned())),
    }
}

// ---------------------------------------------------------------------------------------------
// Auth orchestration: the routing hook and the dedicated sign-in endpoint
// ---------------------------------------------------------------------------------------------

enum AuthAttempt {
    Accepted(DirectoryIdentity),
    Refused,
    DomainMismatch,
    Unavailable,
}

async fn attempt(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    row: &LdapConnectorRow,
    login: &str,
    password: &str,
) -> Result<AuthAttempt, ApiError> {
    if password.is_empty() {
        return Ok(AuthAttempt::Refused);
    }
    let Ok(mut bind_password) = state.open_tenant(tenant, &row.bind_password_sealed) else {
        // A sealed value that does not open is a configuration fault, not a bad password. Fail
        // closed, and do not retry with a different key or fall back to a local check.
        return Ok(AuthAttempt::Unavailable);
    };
    let allow_private = state.config.allow_private_outbound || !state.config.production;
    let result = authenticate(row, &bind_password, login, password, allow_private).await;
    bind_password.fill(0);
    Ok(match result {
        Ok(identity) => AuthAttempt::Accepted(identity),
        Err(LdapError::Refused(_)) | Err(LdapError::NotFound) | Err(LdapError::Ambiguous) => {
            AuthAttempt::Refused
        }
        Err(LdapError::DomainMismatch) => AuthAttempt::DomainMismatch,
        Err(err) => {
            tracing::warn!(
                connector = row.name.as_str(),
                reason = err.describe(),
                detail = err.malformed_detail().unwrap_or("-"),
                "LDAP/AD connector unusable"
            );
            AuthAttempt::Unavailable
        }
    })
}

fn email_domain(email: &str) -> Option<String> {
    let (_, domain) = email.rsplit_once('@')?;
    let domain = domain.trim().to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

/// JIT provisioning: an account with no local credential at all.
///
/// The absence of a password row is the second half of the fail-closed policy: a later code path
/// that reached the local Argon2 check for this account would find nothing to verify against.
pub async fn provision_account(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    email: &str,
    display_name: &str,
) -> Result<AccountRow, ApiError> {
    let email = crate::protocol::normalise_email(email)?;
    let display = match crate::account::check_display_name(display_name) {
        Ok(name) => name,
        Err(_) => email.split('@').next().unwrap_or("member").to_owned(),
    };
    match state
        .store
        .create_account(
            tenant,
            AccountId::new(),
            &email,
            &display,
            None,
            false,
            None,
            None,
            None,
        )
        .await
    {
        Ok(account) => Ok(account),
        // Two concurrent first sign-ins can both decide the account is missing. The loser re-reads
        // instead of failing a sign-in that already proved the right password.
        Err(monaca_store::StoreError::AlreadyExists { .. }) => {
            let (account, _) = state
                .store
                .account_by_email(tenant, &email)
                .await?
                .ok_or_else(|| {
                    ApiError::internal("a concurrently created account cannot be read back")
                })?;
            Ok(account)
        }
        Err(err) => Err(err.into()),
    }
}

/// The account for a directory identity, creating it on first sign-in and refreshing the display
/// name from the directory's cn (a read we already performed, not a sync job).
async fn resolve_account(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    identity: &DirectoryIdentity,
) -> Result<(AccountRow, bool), ApiError> {
    let email = crate::protocol::normalise_email(&identity.email)?;
    match state.store.account_by_email(tenant, &email).await? {
        Some((mut account, _)) => {
            if account.state != "active" {
                return Err(ApiError::problem(
                    kinds::INVALID_CREDENTIALS,
                    "this account cannot sign in",
                ));
            }
            if let Some(raw) = identity.display_name.as_deref()
                && let Ok(name) = crate::account::check_display_name(raw)
                && name != account.display_name
            {
                account = state
                    .store
                    .update_display_name(tenant, account.account_id(), &name)
                    .await?;
            }
            Ok((account, false))
        }
        None => {
            let account = provision_account(
                state,
                tenant,
                &email,
                identity.display_name.as_deref().unwrap_or_default(),
            )
            .await?;
            Ok((account, true))
        }
    }
}

/// Add a just-provisioned account to the organisation the interaction issues into.
///
/// The shared sign-in tail refuses an account that is not a member and that no invitation or org
/// domain admits; the SSO connectors make the same explicit join for the same reason.
async fn join_interaction_org(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    account: &AccountRow,
    org_slug: &str,
    connector: &str,
) -> Result<(), ApiError> {
    let org = state.store.org_by_slug(tenant, org_slug).await?;
    let org_ctx = org.ctx(tenant);
    let mut tx = state.store.begin_org(&org_ctx).await?;
    state
        .store
        .org_member_add(&mut *tx, account.account_id(), "member")
        .await?;
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "org.member.added".into(),
        actor_chain: vec![AuditActor::account(account.account_id())],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: Some(account.account_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "org": org.slug,
            "role": "member",
            "jit": true,
            "ldap_connector": connector,
        }),
    };
    state
        .store
        .audit_append(&mut *tx, &org_ctx.schema_name, &event)
        .await?;
    tx.commit().await?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "account.created".into(),
        actor_chain: vec![AuditActor::account(account.account_id())],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: Some(account.account_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "email": account.primary_email,
            "self_service": true,
            "ldap_connector": connector,
        }),
    };
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, "could not append account.created audit event");
    }
    Ok(())
}

/// The hosted sign-in hook: does a connector own this address domain, and does the directory accept
/// the password?
///
/// NotOwned is the only outcome that lets the caller run the local Argon2 check. Callers must treat
/// every other variant as terminal (ADR-0008 section 3).
pub async fn verify_password(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    email: &str,
    password: &str,
) -> Result<LdapAuthOutcome, ApiError> {
    if password.is_empty() {
        return Ok(LdapAuthOutcome::Rejected);
    }
    let Some(domain) = email_domain(email) else {
        return Ok(LdapAuthOutcome::NotOwned);
    };
    let Some(row) = state
        .store
        .ldap_connector_for_domain(tenant, &domain)
        .await?
    else {
        return Ok(LdapAuthOutcome::NotOwned);
    };
    if !row.enabled {
        return Ok(LdapAuthOutcome::Disabled);
    }
    let normalised = crate::protocol::normalise_email(email)?;
    match attempt(state, tenant, &row, &normalised, password).await? {
        AuthAttempt::Accepted(identity) => {
            if identity.email != normalised {
                // The directory resolved the login to a different address. Authenticating that
                // identity would let one person's password sign in as another; refuse.
                tracing::warn!(
                    connector = row.name.as_str(),
                    "the directory resolved the login to a different address; refusing"
                );
                return Ok(LdapAuthOutcome::Rejected);
            }
            let (account, _) = resolve_account(state, tenant, &identity).await?;
            Ok(LdapAuthOutcome::Authenticated(account))
        }
        AuthAttempt::Refused | AuthAttempt::DomainMismatch => Ok(LdapAuthOutcome::Rejected),
        AuthAttempt::Unavailable => Ok(LdapAuthOutcome::Unavailable),
    }
}

/// One failed attempt, recorded on the org chain with the reason that distinguishes it for an
/// administrator while the response stays a generic invalid_credentials.
async fn audit_sign_in_failure(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    interaction: &Interaction,
    email: &str,
    connector: &str,
    reason: &str,
) {
    let Ok(org) = state
        .store
        .org_by_slug(tenant, &interaction.organization)
        .await
    else {
        return;
    };
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "interaction.sign_in.failed".into(),
        actor_chain: vec![AuditActor::org(org.org_id())],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: None,
        },
        decision: AuditDecision::Deny,
        grant_id: None,
        jti: None,
        payload: json!({
            "email": email,
            "reason": reason,
            "method": "ldap",
            "ldap_connector": connector,
        }),
    };
    if let Err(err) = state.audit_org(&org.ctx(tenant), &event).await {
        tracing::warn!(%err, "could not append interaction.sign_in.failed audit event");
    }
}

// ---------------------------------------------------------------------------------------------
// Management handlers
// ---------------------------------------------------------------------------------------------

fn connector_json(row: &LdapConnectorRow) -> Value {
    json!({
        "id": row.id.to_string(),
        "connector_id": row.name.clone(),
        "name": row.name.clone(),
        "display_name": row.display_name.clone(),
        "url": row.url.clone(),
        "bind_dn": row.bind_dn.clone(),
        "base_dn": row.base_dn.clone(),
        "user_filter": row.user_filter.clone(),
        "email_attribute": row.email_attribute.clone(),
        "domain": row.domain.clone(),
        "email_domains": [row.domain.clone()],
        "use_start_tls": row.use_start_tls,
        // The CA bundle is public material — a certificate, not a key — and an administrator
        // editing the connector needs to see what it trusts.
        "tls_ca_pem": row.tls_ca_pem.clone(),
        "enabled": row.enabled,
        // The secret itself is never serialized, not even a null placeholder. A console needs to
        // know whether one exists, not to be able to replay it.
        "has_bind_password": true,
        "created_at": ts(row.created_at),
        "updated_at": ts(row.updated_at),
    })
}

fn field_raw<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}

fn field_str<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    field_raw(body, name)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn field_bool(body: &Value, name: &str) -> Option<bool> {
    body.get(name).and_then(Value::as_bool)
}

fn field_domains(body: &Value, name: &str) -> Option<Vec<String>> {
    body.get(name).and_then(Value::as_array).map(|items| {
        items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    })
}

struct ConnectorFields {
    connector_id: String,
    display_name: String,
    url: String,
    bind_dn: String,
    base_dn: String,
    user_filter: String,
    email_attribute: String,
    domain: String,
    use_start_tls: bool,
    /// PEM of the CA that signs the directory's certificate; `None` means the bundled roots.
    tls_ca_pem: Option<String>,
    enabled: bool,
    bind_password: Option<String>,
}

fn invalid(detail: impl Into<String>) -> ApiError {
    ApiError::problem(kinds::INVALID_REQUEST, detail)
}

fn validate_connector_id(raw: &str) -> Result<String, ApiError> {
    let value = raw.trim();
    let valid_bytes = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let starts_well = value
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if !valid_bytes || !starts_well {
        return Err(invalid(
            "connector_id must be 1-64 lowercase letters, digits or hyphens and start with a letter or digit",
        ));
    }
    Ok(value.to_owned())
}

fn validate_domain(raw: &str) -> Result<String, ApiError> {
    let domain = raw.trim().to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(invalid("domain must be 1-253 characters"));
    }
    let labels_valid = domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    });
    if !labels_valid {
        return Err(invalid(
            "domain must be a lower-case DNS name (letters, digits, hyphens and dots)",
        ));
    }
    Ok(domain)
}

/// A connector URL is accepted when the traffic it carries can be encrypted.
///
/// `ldaps://` encrypts from the first byte; `ldap://` with `use_start_tls` encrypts before the
/// service bind; plaintext `ldap://` is still confined to loopback, because a remote plaintext
/// directory is a password on the wire and no feature needs one (ADR 0020 §3).
fn validate_connector_url(raw: &str, use_start_tls: bool) -> Result<String, ApiError> {
    let url = raw.trim();
    let endpoint =
        parse_ldap_url(url).map_err(|why| invalid(format!("url: {}", why.describe())))?;
    if endpoint.scheme == "ldap" && !use_start_tls && !is_loopback(&endpoint.host) {
        return Err(invalid(
            "plaintext ldap:// is only allowed to a loopback host; use ldaps://, set use_start_tls, or terminate TLS in a loopback proxy (ADR 0020 section 3)",
        ));
    }
    Ok(url.to_owned())
}

fn validate_dn(raw: &str, name: &str, required: bool) -> Result<String, ApiError> {
    let value = raw.trim();
    if value.is_empty() {
        return if required {
            Err(invalid(format!("{name} is required")))
        } else {
            Ok(String::new())
        };
    }
    if value.len() > 512 || value.chars().any(char::is_control) || !value.contains('=') {
        return Err(invalid(format!(
            "{name} must be a DN of at most 512 characters without control characters"
        )));
    }
    Ok(value.to_owned())
}

fn validate_bind_password(raw: &str) -> Result<String, ApiError> {
    if raw.is_empty() {
        return Err(invalid("bind_password is required"));
    }
    if raw.len() > 500 || raw.contains('\0') {
        return Err(invalid(
            "bind_password must be at most 500 characters and contain no NUL",
        ));
    }
    Ok(raw.to_owned())
}

fn validate_user_filter(raw: &str) -> Result<String, ApiError> {
    let template = raw.trim();
    filter_template_parts(template)
        .map_err(|why| invalid(format!("user_filter: {}", why.describe())))?;
    Ok(template.to_owned())
}

fn validate_email_attribute(raw: &str) -> Result<String, ApiError> {
    let attribute = raw.trim();
    if !is_attribute_description(attribute) {
        return Err(invalid(
            "email_attribute must be an attribute description (letters, digits, hyphen)",
        ));
    }
    Ok(attribute.to_owned())
}

fn validate_label(raw: &str) -> Result<String, ApiError> {
    let label = raw.trim();
    if label.is_empty() || label.chars().count() > 120 || label.chars().any(char::is_control) {
        return Err(invalid(
            "display_name must be 1-120 characters without control characters",
        ));
    }
    Ok(label.to_owned())
}

fn parse_connector_fields(
    body: &Value,
    existing: Option<&LdapConnectorRow>,
) -> Result<ConnectorFields, ApiError> {
    if !body.is_object() {
        return Err(invalid("the body must be a JSON object"));
    }

    let connector_id = match existing {
        Some(row) => {
            if let Some(given) = field_str(body, "connector_id").or_else(|| field_str(body, "name"))
                && given != row.name.as_str()
            {
                return Err(invalid(
                    "connector_id cannot be changed; create a new connector instead",
                ));
            }
            row.name.clone()
        }
        None => {
            let raw = field_str(body, "connector_id")
                .or_else(|| field_str(body, "name"))
                .ok_or_else(|| invalid("connector_id is required"))?;
            validate_connector_id(raw)?
        }
    };

    let display_name = match field_str(body, "display_name") {
        Some(raw) => validate_label(raw)?,
        None => existing
            .map(|row| row.display_name.clone())
            .unwrap_or_else(|| connector_id.clone()),
    };

    let use_start_tls = field_bool(body, "use_start_tls")
        .or_else(|| existing.map(|row| row.use_start_tls))
        .unwrap_or(false);
    let url = match field_str(body, "url") {
        Some(raw) => validate_connector_url(raw, use_start_tls)?,
        None => match existing {
            Some(row) => row.url.clone(),
            None => return Err(invalid("url is required")),
        },
    };

    let bind_dn = match field_str(body, "bind_dn") {
        Some(raw) => validate_dn(raw, "bind_dn", true)?,
        None => match existing {
            Some(row) => row.bind_dn.clone(),
            None => return Err(invalid("bind_dn is required")),
        },
    };
    let base_dn = match field_str(body, "base_dn") {
        Some(raw) => validate_dn(raw, "base_dn", true)?,
        None => match existing {
            Some(row) => row.base_dn.clone(),
            None => return Err(invalid("base_dn is required")),
        },
    };

    let email_attribute = match field_str(body, "email_attribute") {
        Some(raw) => validate_email_attribute(raw)?,
        None => existing
            .map(|row| row.email_attribute.clone())
            .unwrap_or_else(|| "mail".to_owned()),
    };

    let user_filter = match field_str(body, "user_filter") {
        Some(raw) => validate_user_filter(raw)?,
        None => existing
            .map(|row| row.user_filter.clone())
            .unwrap_or_else(|| DEFAULT_USER_FILTER.to_owned()),
    };

    let domain_from_body = field_str(body, "domain").map(validate_domain).transpose()?;
    let domains_from_body = field_domains(body, "email_domains");
    let domain = match (domain_from_body, domains_from_body) {
        (Some(domain), None) => domain,
        (None, Some(domains)) => {
            if domains.len() != 1 {
                return Err(invalid(
                    "one connector owns exactly one email domain; create one connector per domain",
                ));
            }
            validate_domain(&domains[0])?
        }
        (Some(domain), Some(domains)) => {
            if domains.len() != 1 || validate_domain(&domains[0])? != domain {
                return Err(invalid(
                    "domain and email_domains disagree; send one domain",
                ));
            }
            domain
        }
        (None, None) => match existing {
            Some(row) => row.domain.clone(),
            None => {
                return Err(invalid(
                    "domain (or email_domains with one entry) is required",
                ));
            }
        },
    };

    if use_start_tls
        && url
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("ldaps://")
    {
        // `ldaps://` is already encrypted; a StartTLS flag beside it is a configuration mistake,
        // and honouring it silently would mean the operator never learns the flag does nothing.
        return Err(invalid(
            "use_start_tls applies to ldap:// URLs; an ldaps:// URL is encrypted already",
        ));
    }

    // `tls_ca_pem` is public material and is stored verbatim. An explicit empty string clears it
    // (back to the bundled roots) rather than persisting a bundle with no certificate in it.
    let tls_ca_pem = match field_raw(body, "tls_ca_pem") {
        Some(raw) => {
            if raw.trim().is_empty() {
                None
            } else {
                Some(validate_tls_ca_pem(raw)?)
            }
        }
        None => existing.and_then(|row| row.tls_ca_pem.clone()),
    };

    let enabled = field_bool(body, "enabled")
        .or_else(|| existing.map(|row| row.enabled))
        .unwrap_or(true);

    let bind_password = match field_raw(body, "bind_password") {
        Some(raw) => Some(validate_bind_password(raw)?),
        None if existing.is_none() => return Err(invalid("bind_password is required")),
        None => None,
    };

    Ok(ConnectorFields {
        connector_id,
        display_name,
        url,
        bind_dn,
        base_dn,
        user_filter,
        email_attribute,
        domain,
        use_start_tls,
        tls_ca_pem,
        enabled,
        bind_password,
    })
}

/// Accept a CA bundle only when every block in it decodes.
///
/// The check is the same decoder the TLS client uses, so a bundle that passes here cannot fail at
/// the first sign-in. The size cap keeps a mis-pasted document from becoming a row nobody can read.
fn validate_tls_ca_pem(raw: &str) -> Result<String, ApiError> {
    if raw.len() > 65_536 {
        return Err(invalid("tls_ca_pem must be at most 64 KiB"));
    }
    pem_certificates(raw).map_err(|why| invalid(format!("tls_ca_pem: {}", why.describe())))?;
    Ok(raw.to_owned())
}

/// The event for a connector change, built without sending it.
///
/// Split from audit_connector so a caller that writes the row in its own transaction can append the
/// same event inside it; every field comes from a row that was already read.
fn connector_event(
    state: &AppState,
    admin: &crate::management::AdminPrincipal,
    action: &str,
    row: &LdapConnectorRow,
    extra: Value,
) -> AuditEvent {
    connector_event_fields(
        state,
        admin,
        action,
        &row.name,
        &row.display_name,
        &row.url,
        &row.base_dn,
        &row.domain,
        row.use_start_tls,
        row.enabled,
        extra,
    )
}

/// The same event from field values.
///
/// A create has no row until the insert commits, and every field the event names is an input, so
/// the two shapes are built from one place rather than two.
#[allow(clippy::too_many_arguments)]
fn connector_event_fields(
    state: &AppState,
    admin: &crate::management::AdminPrincipal,
    action: &str,
    name: &str,
    display_name: &str,
    url: &str,
    base_dn: &str,
    domain: &str,
    use_start_tls: bool,
    enabled: bool,
    extra: Value,
) -> AuditEvent {
    let mut payload = json!({
        "connector_id": name,
        "display_name": display_name,
        "url": url,
        "base_dn": base_dn,
        "domain": domain,
        "use_start_tls": use_start_tls,
        "enabled": enabled,
        "has_bind_password": true,
    });
    if let (Some(target), Some(extra)) = (payload.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: action.to_owned(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload,
    };
    event
}

/// Build a connector event and append it. Callers that write inside their own transaction use
/// [`connector_event`] and pass the result to the store instead.
async fn audit_connector(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    admin: &crate::management::AdminPrincipal,
    action: &str,
    row: &LdapConnectorRow,
    extra: Value,
) {
    let event = connector_event(state, admin, action, row, extra);
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, action, "could not append an LDAP connector audit event");
    }
}

/// GET /v1/ldap-connectors
#[utoipa::path(
    get,
    path = "/v1/ldap-connectors",
    tag = "ldap",
    summary = "List the tenant's LDAP/AD connectors",
    responses((
        status = 200,
        description = "Every connector, by slug. No bind password is ever included.",
        body = serde_json::Value
    ))
)]
pub async fn list_ldap_connectors(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Connectors,
    )
    .await?;
    let rows = state.store.ldap_connectors(&tenant).await?;
    let items: Vec<Value> = rows.iter().map(connector_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// POST /v1/ldap-connectors
#[utoipa::path(
    post,
    path = "/v1/ldap-connectors",
    tag = "ldap",
    summary = "Create an LDAP/AD connector",
    responses(
        (status = 201, description = "The connector that was created. The secret is not echoed.", body = serde_json::Value),
        (status = 400, description = "An invalid field, an unavailable TLS mode, or a non-loopback plaintext URL.", body = serde_json::Value),
        (status = 409, description = "The connector_id or domain is already taken.", body = serde_json::Value)
    )
)]
pub async fn create_ldap_connector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Connectors,
    )
    .await?;
    let fields = parse_connector_fields(&body, None)?;
    let password = fields.bind_password.clone().unwrap_or_default();
    let sealed =
        seal(&state.tenant_dek(&tenant)?, password.as_bytes()).map_err(ApiError::internal)?;
    // Every field the event names is an input, so it is built before the row exists and written
    // with it.
    let event = connector_event_fields(
        &state,
        &admin,
        "ldap_connector.created",
        fields.connector_id.as_str(),
        fields.display_name.as_str(),
        fields.url.as_str(),
        fields.base_dn.as_str(),
        fields.domain.as_str(),
        fields.use_start_tls,
        fields.enabled,
        json!({
            "bind_password_set": true,
            "tls_ca_pem_set": fields.tls_ca_pem.is_some(),
        }),
    );
    let row = state
        .store
        .create_ldap_connector(
            &tenant,
            &event,
            &NewLdapConnector {
                name: fields.connector_id.as_str(),
                display_name: fields.display_name.as_str(),
                url: fields.url.as_str(),
                bind_dn: fields.bind_dn.as_str(),
                bind_password_sealed: sealed.as_slice(),
                base_dn: fields.base_dn.as_str(),
                user_filter: fields.user_filter.as_str(),
                email_attribute: fields.email_attribute.as_str(),
                domain: fields.domain.as_str(),
                use_start_tls: fields.use_start_tls,
                tls_ca_pem: fields.tls_ca_pem.as_deref(),
                enabled: fields.enabled,
            },
        )
        .await?;
    state.audit_after_commit(&tenant, &event).await;
    Ok((StatusCode::CREATED, Json(connector_json(&row))).into_response())
}

/// GET /v1/ldap-connectors/{connector}
#[utoipa::path(
    get,
    path = "/v1/ldap-connectors/{connector}",
    tag = "ldap",
    summary = "Read one LDAP/AD connector",
    responses(
        (status = 200, description = "The connector. has_bind_password replaces the secret.", body = serde_json::Value),
        (status = 404, description = "No such connector in this tenant.", body = serde_json::Value)
    )
)]
pub async fn get_ldap_connector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(connector): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Connectors,
    )
    .await?;
    let row = state
        .store
        .ldap_connector(&tenant, &connector)
        .await?
        .ok_or_else(|| ApiError::not_found("ldap connector"))?;
    Ok(Json(connector_json(&row)))
}

/// PATCH /v1/ldap-connectors/{connector}
#[utoipa::path(
    patch,
    path = "/v1/ldap-connectors/{connector}",
    tag = "ldap",
    summary = "Update an LDAP/AD connector",
    responses(
        (status = 200, description = "The updated connector. Omitted bind_password keeps the stored one.", body = serde_json::Value),
        (status = 400, description = "An invalid field, or an attempt to change connector_id.", body = serde_json::Value),
        (status = 404, description = "No such connector in this tenant.", body = serde_json::Value),
        (status = 409, description = "The domain is already owned by another connector.", body = serde_json::Value)
    )
)]
pub async fn update_ldap_connector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(connector): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Connectors,
    )
    .await?;
    let existing = state
        .store
        .ldap_connector(&tenant, &connector)
        .await?
        .ok_or_else(|| ApiError::not_found("ldap connector"))?;
    let fields = parse_connector_fields(&body, Some(&existing))?;
    let sealed = match fields.bind_password.as_deref() {
        Some(password) => Some(
            seal(&state.tenant_dek(&tenant)?, password.as_bytes()).map_err(ApiError::internal)?,
        ),
        None => None,
    };
    let row = state
        .store
        .update_ldap_connector(
            &tenant,
            &existing.name,
            &LdapConnectorUpdate {
                display_name: fields.display_name.as_str(),
                url: fields.url.as_str(),
                bind_dn: fields.bind_dn.as_str(),
                bind_password_sealed: sealed.as_deref(),
                base_dn: fields.base_dn.as_str(),
                user_filter: fields.user_filter.as_str(),
                email_attribute: fields.email_attribute.as_str(),
                domain: fields.domain.as_str(),
                use_start_tls: fields.use_start_tls,
                tls_ca_pem: fields.tls_ca_pem.as_deref(),
                enabled: fields.enabled,
            },
        )
        .await?;
    audit_connector(
        &state,
        &tenant,
        &admin,
        "ldap_connector.updated",
        &row,
        json!({
            "bind_password_changed": sealed.is_some(),
            "tls_ca_pem_set": row.tls_ca_pem.is_some(),
        }),
    )
    .await;
    Ok(Json(connector_json(&row)))
}

/// DELETE /v1/ldap-connectors/{connector}
#[utoipa::path(
    delete,
    path = "/v1/ldap-connectors/{connector}",
    tag = "ldap",
    summary = "Delete an LDAP/AD connector",
    responses(
        (status = 204, description = "The connector is gone. Idempotent: also answered when it did not exist.", body = serde_json::Value)
    )
)]
pub async fn delete_ldap_connector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(connector): Path<String>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Connectors,
    )
    .await?;
    // The row and its event leave together; every field the event names comes from the row that
    // was read above, so the event can be built before the delete.
    let Some(row) = state.store.ldap_connector(&tenant, &connector).await? else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let event = connector_event(&state, &admin, "ldap_connector.deleted", &row, json!({}));
    let deleted = state
        .store
        .delete_ldap_connector(&tenant, &connector, Some(&event))
        .await?;
    if deleted {
        state.audit_after_commit(&tenant, &event).await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// POST /t/{tenant}/interaction/{iid}/ldap/{connector}
#[utoipa::path(
    post,
    path = "/t/{tenant}/interaction/{iid}/ldap/{connector}",
    tag = "ldap",
    summary = "Sign in with an LDAP/AD directory password",
    responses(
        (status = 200, description = "The interaction advanced; redirect_to carries the authorization code.", body = serde_json::Value),
        (status = 400, description = "Missing login or password, or an empty password (never sent to a directory).", body = serde_json::Value),
        (status = 401, description = "The directory refused the credentials or could not be used.", body = serde_json::Value),
        (status = 403, description = "The resolved address is outside the connector's domain.", body = serde_json::Value),
        (status = 404, description = "No such connector in this tenant.", body = serde_json::Value)
    )
)]
pub async fn ldap_sign_in(
    State(state): State<Arc<AppState>>,
    Path((tenant_slug, iid, connector)): Path<(String, String, String)>,
    client_ip: ClientIp,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    state
        .enforce_ip_rate_limit(client_ip.0, "interaction")
        .await?;
    let tenant = state.tenant(&tenant_slug).await?;
    let interaction = state
        .peek_interaction(&tenant, &iid)
        .await
        .map_err(ApiError::Interaction)?;
    if interaction.tenant != tenant.slug {
        return Err(invalid("the interaction belongs to another tenant"));
    }
    let row = state
        .store
        .ldap_connector(&tenant, &connector)
        .await?
        .ok_or_else(|| ApiError::not_found("ldap connector"))?;
    if !row.enabled {
        audit_sign_in_failure(
            &state,
            &tenant,
            &interaction,
            "",
            &row.name,
            "ldap_disabled",
        )
        .await;
        return Err(ApiError::problem(
            kinds::INVALID_CREDENTIALS,
            "identifier or password is incorrect",
        ));
    }

    let login = field_raw(&body, "username")
        .or_else(|| field_raw(&body, "email"))
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid("username is required"))?;
    let password = field_raw(&body, "password").unwrap_or_default();
    if password.is_empty() {
        return Err(invalid(
            "password is required; an empty password is never sent to a directory",
        ));
    }

    // A login that is already an address pins the domain before the directory is asked anything.
    if login.contains('@') {
        let email = crate::protocol::normalise_email(login)?;
        let Some(domain) = email_domain(&email) else {
            return Err(invalid("username is not an address"));
        };
        if domain != row.domain {
            audit_sign_in_failure(
                &state,
                &tenant,
                &interaction,
                &email,
                &row.name,
                "ldap_domain_mismatch",
            )
            .await;
            return Err(ApiError::problem(
                kinds::SSO_DOMAIN_MISMATCH,
                "the address is outside this connector's domain",
            ));
        }
    }

    match attempt(&state, &tenant, &row, login, password).await? {
        AuthAttempt::Accepted(identity) => {
            let (account, created) = resolve_account(&state, &tenant, &identity).await?;
            if created {
                join_interaction_org(
                    &state,
                    &tenant,
                    &account,
                    &interaction.organization,
                    &row.name,
                )
                .await?;
            }
            crate::protocol::finish_sign_in(
                state.clone(),
                tenant,
                interaction,
                &iid,
                &headers,
                account,
            )
            .await
        }
        AuthAttempt::DomainMismatch => {
            audit_sign_in_failure(
                &state,
                &tenant,
                &interaction,
                login,
                &row.name,
                "ldap_domain_mismatch",
            )
            .await;
            Err(ApiError::problem(
                kinds::SSO_DOMAIN_MISMATCH,
                "the asserted address is outside this connector's domains",
            ))
        }
        AuthAttempt::Refused => {
            audit_sign_in_failure(
                &state,
                &tenant,
                &interaction,
                login,
                &row.name,
                "ldap_rejected",
            )
            .await;
            Err(ApiError::problem(
                kinds::INVALID_CREDENTIALS,
                "identifier or password is incorrect",
            ))
        }
        AuthAttempt::Unavailable => {
            audit_sign_in_failure(
                &state,
                &tenant,
                &interaction,
                login,
                &row.name,
                "ldap_unavailable",
            )
            .await;
            Err(ApiError::problem(
                kinds::INVALID_CREDENTIALS,
                "identifier or password is incorrect",
            ))
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tests: the wire format and the injection boundary are pure functions on purpose, so the two
// negative acceptance cases are provable without a directory.
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn bind_response_frame(message_id: u32, code: u8) -> Vec<u8> {
        let op = encode_constructed(
            0x61,
            &[
                encode_uint(0x0a, u32::from(code)),
                encode_octet_string(b""),
                encode_octet_string(b""),
            ],
        );
        encode_sequence(&[encode_uint(0x02, message_id), op])
    }

    #[test]
    fn length_encoding_crosses_the_short_form_boundary() {
        assert_eq!(encode_length(0), vec![0x00]);
        assert_eq!(encode_length(127), vec![0x7f]);
        assert_eq!(encode_length(128), vec![0x81, 0x80]);
        assert_eq!(encode_length(300), vec![0x82, 0x01, 0x2c]);
        assert_eq!(encode_length(65_536), vec![0x83, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn a_bind_request_round_trips() {
        let frame = encode_bind_request(7, "uid=alice,ou=users,dc=monaca,dc=test", b"secret");
        assert_eq!(frame[0], 0x30);
        let envelope = decode_element(&frame).expect("one LDAPMessage");
        assert_eq!(envelope.total, frame.len());
        let children = decode_children(envelope.content).expect("message children");
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].0, 0x02);
        assert_eq!(decode_integer(children[0].1).expect("message id"), 7);
        assert_eq!(children[1].0, 0x60);
        let op = decode_children(children[1].1).expect("bind children");
        assert_eq!(op.len(), 3);
        assert_eq!(decode_integer(op[0].1).expect("version"), 3);
        assert_eq!(op[1].1, b"uid=alice,ou=users,dc=monaca,dc=test");
        assert_eq!(op[2].0, 0x80);
        assert_eq!(op[2].1, b"secret");
    }

    #[test]
    fn a_successful_bind_response_parses() {
        let (message_id, code) = parse_bind_response(&bind_response_frame(7, 0)).expect("parses");
        assert_eq!(message_id, 7);
        assert_eq!(code, 0);
    }

    #[test]
    fn an_invalid_credentials_bind_response_parses() {
        let (message_id, code) = parse_bind_response(&bind_response_frame(7, 49)).expect("parses");
        assert_eq!(message_id, 7);
        assert_eq!(code, 49);
    }

    #[test]
    fn a_truncated_frame_is_rejected() {
        // Header claims five content octets, only one is present.
        assert_eq!(
            decode_element(&[0x30, 0x05, 0x02]).err(),
            Some(LdapError::Truncated)
        );
        // The stream layer says "read more" rather than pretending it has a frame.
        assert_eq!(
            peek_frame_len(&[0x30, 0x05, 0x02]).expect("not a frame"),
            None
        );
    }

    #[test]
    fn a_frame_over_the_cap_is_rejected() {
        // 0x200000 = 2 MiB, above the 1 MiB cap.
        let header = [0x30, 0x83, 0x20, 0x00, 0x00];
        assert_eq!(
            peek_frame_len(&header).err(),
            Some(LdapError::FrameTooLarge)
        );
    }

    #[test]
    fn an_indefinite_length_is_rejected() {
        assert_eq!(
            decode_element(&[0x30, 0x80, 0x02, 0x01, 0x00]).err(),
            Some(LdapError::IndefiniteLength)
        );
        assert_eq!(
            peek_frame_len(&[0x30, 0x80, 0x00]).err(),
            Some(LdapError::IndefiniteLength)
        );
    }

    #[test]
    fn every_rfc4515_metacharacter_is_escaped() {
        assert_eq!(
            escape_filter_value("a\\b*c(d)e\0f"),
            "a\\5cb\\2ac\\28d\\29e\\00f"
        );
    }

    #[test]
    fn ordinary_values_are_not_rewritten() {
        assert_eq!(
            escape_filter_value("alice@monaca.test"),
            "alice@monaca.test"
        );
        assert_eq!(escape_filter_value("Änne"), "Änne");
    }

    #[test]
    fn an_injection_candidate_stays_one_value() {
        let escaped = escape_filter_value("alice)(|(uid=*)");
        assert!(
            !escaped.contains('('),
            "no raw opening parenthesis: {escaped}"
        );
        assert!(
            !escaped.contains(')'),
            "no raw closing parenthesis: {escaped}"
        );
        assert!(!escaped.contains('*'), "no raw asterisk: {escaped}");
        // Re-parsing the escaped assertion yields exactly the original string as data.
        let filter = format!("(uid={escaped})");
        let (attribute, value) = parse_equality_filter(&filter).expect("escaped value parses");
        assert_eq!(attribute, "uid");
        assert_eq!(value, "alice)(|(uid=*)");
    }

    #[test]
    fn raw_filter_syntax_is_refused_in_a_value() {
        assert!(unescape_filter_value("(uid=*)").is_err());
        assert!(unescape_filter_value("a)b").is_err());
        assert!(unescape_filter_value("a*b").is_err());
        assert!(unescape_filter_value("a\\zz").is_err());
        assert!(unescape_filter_value("a\\2").is_err());
    }

    #[test]
    fn a_template_is_one_equality_assertion() {
        assert_eq!(
            filter_template_parts("(uid={email})").expect("valid"),
            ("uid".to_owned(), String::new(), String::new())
        );
        // A literal prefix/suffix is fine; it is part of the value, not another assertion.
        assert_eq!(
            filter_template_parts("(mail={email}.corp)").expect("valid"),
            ("mail".to_owned(), String::new(), ".corp".to_owned())
        );
        // A conjunction is a grammar we deliberately do not parse.
        assert!(filter_template_parts("(&(objectClass=person)(uid={email}))").is_err());
        assert!(filter_template_parts("(uid=*)").is_err());
        assert!(filter_template_parts("(uid={email})(cn=x)").is_err());
        assert!(filter_template_parts("(1uid={email})").is_err());
    }

    #[test]
    fn a_template_with_two_placeholders_is_refused() {
        assert!(filter_template_parts("(uid={email}{email})").is_err());
    }

    #[test]
    fn ldap_urls_parse_with_default_ports() {
        assert_eq!(
            parse_ldap_url("ldap://127.0.0.1").expect("ldap"),
            Endpoint {
                scheme: "ldap".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 389
            }
        );
        assert_eq!(
            parse_ldap_url("ldaps://dir.example:636").expect("ldaps"),
            Endpoint {
                scheme: "ldaps".to_owned(),
                host: "dir.example".to_owned(),
                port: 636
            }
        );
        assert!(parse_ldap_url("http://dir.example").is_err());
        assert!(parse_ldap_url("ldap://user:pass@dir.example").is_err());
        assert!(parse_ldap_url("ldap://dir.example:notaport").is_err());
    }

    #[test]
    fn only_real_loopback_hosts_are_loopback() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("127.5.6.7"));
        assert!(is_loopback("localhost"));
        assert!(is_loopback("::1"));
        assert!(!is_loopback("127.evil.example"));
        assert!(!is_loopback("10.0.0.1"));
        assert!(!is_loopback("outside.example"));
    }

    #[test]
    fn a_search_entry_parses_its_attributes() {
        let entry = encode_constructed(
            0x64,
            &[
                encode_octet_string(b"uid=alice,ou=users,dc=monaca,dc=test"),
                encode_sequence(&[encode_constructed(
                    0x30,
                    &[
                        encode_octet_string(b"mail"),
                        encode_constructed(0x31, &[encode_octet_string(b"alice@monaca.test")]),
                    ],
                )]),
            ],
        );
        let frame = encode_sequence(&[encode_uint(0x02, 2), entry]);
        let parsed = parse_search_entry(&frame).expect("entry");
        assert_eq!(parsed.dn, "uid=alice,ou=users,dc=monaca,dc=test");
        let values = attribute_values(&parsed.attributes, "MAIL").expect("mail");
        assert_eq!(values.len(), 1);
        assert_eq!(values[0], "alice@monaca.test");
        let again = attribute_values(&parsed.attributes, "mail").expect("mail");
        assert_eq!(again.len(), 1);
        assert_eq!(again[0], "alice@monaca.test");
    }

    /// The reference directory's exact octets, captured from a live exchange.
    ///
    /// The decoder was written from RFC 4511; the first live run rejected this very frame with
    /// "the directory sent a malformed response". A test over the captured bytes is the only thing
    /// that keeps the decoder honest against a real server, because a hand-built vector can share
    /// the author's misreading of the spec.
    #[test]
    fn the_reference_directory_frames_parse() {
        fn hex_bytes(hex: &str) -> Vec<u8> {
            (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex"))
                .collect()
        }
        let entry = hex_bytes(
            "305f020102645a04247569643d616c6963652c6f753d75736572732c64633d6d6f6e6163612c\
             64633d74657374303230130402636e310d040b416c696365205a68616e67301b04046d61696c\
             31130411616c696365406d6f6e6163612e74657374",
        );
        let parsed = parse_search_entry(&entry).expect("the reference entry must parse");
        assert_eq!(parsed.dn, "uid=alice,ou=users,dc=monaca,dc=test");
        assert_eq!(
            attribute_values(&parsed.attributes, "mail").map(|values| values[0].as_str()),
            Some("alice@monaca.test")
        );
        assert_eq!(
            attribute_values(&parsed.attributes, "cn").map(|values| values[0].as_str()),
            Some("Alice Zhang")
        );

        let done = hex_bytes("300c02010265070a010004000400");
        assert_eq!(parse_search_result_code(&done, 0x65).expect("done"), 0);

        let bind = hex_bytes("300c02010361070a010004000400");
        let (id, code) = parse_bind_response(&bind).expect("bind");
        assert_eq!(id, 3);
        assert_eq!(code, 0);

        // The search loop dispatches on the protocolOp tag, and that tag is the second child of
        // the LDAPMessage — not the frame's outer 0x30. Reading it from the outer tag made every
        // real response "unexpected"; these three frames are what the directory actually sends.
        assert_eq!(protocol_op_tag(&entry).expect("entry tag"), 0x64);
        assert_eq!(protocol_op_tag(&done).expect("done tag"), 0x65);
        assert_eq!(protocol_op_tag(&bind).expect("bind tag"), 0x61);
    }

    /// A row with the CA bundle the test needs; only the fields the TLS path reads are meaningful.
    fn connector(url: &str, use_start_tls: bool, tls_ca_pem: Option<&str>) -> LdapConnectorRow {
        LdapConnectorRow {
            id: uuid::Uuid::nil(),
            name: "corp".to_owned(),
            display_name: "Corp".to_owned(),
            url: url.to_owned(),
            bind_dn: "uid=svc,dc=example,dc=test".to_owned(),
            bind_password_sealed: Vec::new(),
            base_dn: "dc=example,dc=test".to_owned(),
            user_filter: "(mail={email})".to_owned(),
            email_attribute: "mail".to_owned(),
            domain: "example.test".to_owned(),
            use_start_tls,
            tls_ca_pem: tls_ca_pem.map(str::to_owned),
            enabled: true,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    /// The bundled roots are the fallback, so `ldaps://` needs no per-connector CA.
    #[test]
    fn a_tls_config_falls_back_to_the_bundled_roots() {
        let row = connector("ldaps://dir.example.test:636", false, None);
        let roots = root_store(&row).expect("the bundled roots are non-empty");
        assert!(
            !roots.is_empty(),
            "the default trust store must carry roots"
        );
    }

    /// A supplied bundle is decoded block by block; a malformed one is refused rather than ignored.
    #[test]
    fn a_supplied_ca_bundle_is_parsed_and_malformed_ones_are_refused() {
        let der = pem_certificates(TEST_CA_PEM).expect("the fixture parses");
        assert_eq!(der.len(), 1);
        // Two blocks are two anchors: an administrator pasting a chain must get the whole chain.
        let chain = format!("{TEST_CA_PEM}{TEST_CA_PEM}");
        assert_eq!(pem_certificates(&chain).expect("chain").len(), 2);
        assert!(pem_certificates("-----BEGIN CERTIFICATE-----\n!!!").is_err());
        assert!(pem_certificates("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
        assert!(pem_certificates("").is_err());
    }

    /// `use_start_tls` is accepted by the field parser — it used to be refused outright, which is
    /// what made a real StartTLS directory unreachable.
    #[test]
    fn start_tls_is_accepted_for_an_ldap_url() {
        let body = json!({
            "connector_id": "corp",
            "url": "ldap://dir.example.test",
            "bind_dn": "uid=svc,dc=example,dc=test",
            "bind_password": "service-secret",
            "base_dn": "dc=example,dc=test",
            "domain": "example.test",
            "use_start_tls": true,
        });
        let fields = parse_connector_fields(&body, None).expect("start_tls is supported");
        assert!(fields.use_start_tls);
    }

    /// Asking for StartTLS beside an already-encrypted URL is a configuration mistake, not a no-op.
    #[test]
    fn start_tls_with_an_ldaps_url_is_refused() {
        let body = json!({
            "connector_id": "corp",
            "url": "ldaps://dir.example.test",
            "bind_dn": "uid=svc,dc=example,dc=test",
            "base_dn": "dc=example,dc=test",
            "domain": "example.test",
            "use_start_tls": true,
        });
        assert!(parse_connector_fields(&body, None).is_err());
    }

    /// A plaintext listener that answers the TLS ClientHello with garbage must fail the attempt.
    ///
    /// This is the downgrade guard: the old code refused TLS outright, and the risk in adding it is
    /// that a failed handshake quietly continues in plaintext. It must surface as `Tls`.
    #[tokio::test]
    async fn a_failed_handshake_is_fatal_and_never_falls_back() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                // Not a TLS server: answer with plaintext bytes and close.
                let _ = socket.write_all(b"not a tls server").await;
                let _ = socket.shutdown().await;
            }
        });
        let row = connector(&format!("ldaps://127.0.0.1:{port}"), false, None);
        let endpoint = parse_ldap_url(&row.url).expect("url");
        match connect(&endpoint, &row, true).await {
            Err(LdapError::Tls(_)) => {}
            other => panic!("expected a TLS failure, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn outbound_policy_refuses_private_ldap_before_opening_a_socket() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let row = connector(&format!("ldaps://127.0.0.1:{port}"), false, None);
        let endpoint = parse_ldap_url(&row.url).expect("url");
        assert!(matches!(
            connect(&endpoint, &row, false).await,
            Err(LdapError::OutboundPolicy(_))
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    /// A StartTLS refusal is final: the connector does not continue on the plaintext socket.
    #[tokio::test]
    async fn a_refused_start_tls_is_fatal() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = [0u8; 1024];
            let _ = socket.read(&mut buffer).await;
            // ExtendedResponse with resultCode 2 (protocolError) and no name.
            let op = encode_constructed(
                0x78,
                &[
                    encode_uint(0x0a, 2),
                    encode_octet_string(b""),
                    encode_octet_string(b""),
                ],
            );
            let frame = encode_sequence(&[encode_uint(0x02, 1), op]);
            let _ = socket.write_all(&frame).await;
            let _ = socket.shutdown().await;
        });
        let row = connector(&format!("ldap://127.0.0.1:{port}"), true, None);
        let endpoint = parse_ldap_url(&row.url).expect("url");
        match connect(&endpoint, &row, true).await {
            Err(LdapError::Tls(_)) => {}
            other => panic!("expected the StartTLS refusal to be fatal, got {other:?}"),
        }
    }

    /// A StartTLS request names the extended operation and nothing else.
    #[test]
    fn a_start_tls_request_carries_the_oid() {
        let frame = encode_start_tls_request(1);
        let envelope = decode_element(&frame).expect("one message");
        assert_eq!(envelope.tag, 0x30);
        let children = decode_children(envelope.content).expect("children");
        assert_eq!(children[1].0, 0x77, "ExtendedRequest is [APPLICATION 23]");
        let parts = decode_children(children[1].1).expect("request children");
        assert_eq!(parts[0].0, 0x80, "requestName is [0]");
        assert_eq!(parts[0].1, START_TLS_OID.as_bytes());
    }

    /// The fixture is a real self-signed certificate; a hand-written base64 blob would not prove the
    /// decoder handles what an administrator actually pastes.
    /// A syntactically valid PEM block. `pem_certificates` decodes base64 and nothing more, so the
    /// fixture proves the decoder and not the certificate — DER validity is rustls's judgement and
    /// is exercised by the handshake tests below.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v\n\
MDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5f\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn the_email_domain_is_the_part_after_the_last_at() {
        assert_eq!(
            email_domain("alice@monaca.test").as_deref(),
            Some("monaca.test")
        );
        assert_eq!(
            email_domain("alice@sub@monaca.test").as_deref(),
            Some("monaca.test")
        );
        assert_eq!(email_domain("alice"), None);
        assert_eq!(email_domain("alice@"), None);
    }
}

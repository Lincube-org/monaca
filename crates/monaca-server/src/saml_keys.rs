//! The SP's SAML signing key — R4-03, ADR 0012.
//!
//! The key is operator-supplied rather than generated here: a SAML SP key is a credential that must
//! be registered at the IdP before it means anything, so generating it inside the server would only
//! move one file out of the operator's hands and add a second way for the two sides to disagree
//! about which key is live.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::{Json, response::IntoResponse};
use monaca_crypto::seal;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family};
use crate::state::AppState;

/// The key pair an administrator registers for the SP.
#[derive(Debug, Deserialize)]
pub struct SamlSpKeyBody {
    /// PKCS#8 private key, PEM encoded.
    pub private_key_pem: String,
    /// Certificate for that key, PEM encoded — what the IdP is given.
    pub cert_pem: String,
}

/// `GET /v1/saml/sp-key` — what is registered right now.
///
/// The upload route existed without a read, so an operator could replace a key but never see which
/// one was live. That matters as soon as the SP key is load-bearing: it is the certificate an IdP
/// has to be pointed at, and the one encrypted assertions are decrypted with (ADR 0013).
#[utoipa::path(
    get,
    path = "/v1/saml/sp-key",
    tag = "management",
    summary = "Read the registered SP signing key",
    responses(
        (status = 200, description = "The live certificate and when it was registered."),
        (status = 404, description = "No key pair is registered.")
    )
)]
pub async fn get_sp_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Connectors,
    )
    .await?;
    let Some(row) = state.store.active_saml_sp_key(&tenant).await? else {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no SP key pair is registered for this tenant",
        ));
    };
    Ok(Json(json!({
        "id": row.id.to_string(),
        "cert_pem": row.cert_pem.clone(),
        // The private half is sealed and never leaves the server; the console only needs to know it
        // exists, which the row itself already answers.
        "has_private_key": true,
        "created_at": row
            .created_at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default(),
    })))
}

/// Whether `pem` carries a block with the given header and a non-trivial body.
///
/// Deliberately structural only: the real proof that the key and certificate belong together is the
/// IdP accepting a signature made with them, and a half-written DER parser here would be a second,
/// weaker opinion on the same question.
fn looks_like_pem(pem: &str, header: &str) -> bool {
    let begin = format!("-----BEGIN {header}-----");
    let end = format!("-----END {header}-----");
    let Some(start) = pem.find(&begin) else {
        return false;
    };
    let rest = &pem[start + begin.len()..];
    let Some(body_end) = rest.find(&end) else {
        return false;
    };
    rest[..body_end]
        .chars()
        .filter(|c| !c.is_whitespace())
        .count()
        >= 64
}

/// `PUT /v1/saml/sp-key` — register the key this SP signs AuthnRequests with.
pub async fn put_sp_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<SamlSpKeyBody>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Connectors,
    )
    .await?;
    if !looks_like_pem(&body.private_key_pem, "PRIVATE KEY") {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "private_key_pem must be a PEM encoded PKCS#8 private key",
        ));
    }
    if !looks_like_pem(&body.cert_pem, "CERTIFICATE") {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "cert_pem must be a PEM encoded certificate",
        ));
    }

    // One live key at a time: the unique index refuses a second, so the previous one is retired
    // first. An administrator who uploads a new key before registering it at the IdP can still
    // roll back by uploading the old pair again.
    let _ = state.store.retire_saml_sp_key(&tenant).await?;
    let sealed = seal(
        &state.tenant_dek(&tenant)?,
        body.private_key_pem.trim().as_bytes(),
    )
    .map_err(ApiError::internal)?;
    let id = Uuid::now_v7();
    state
        .store
        .insert_saml_sp_key(&tenant, id, &sealed, body.cert_pem.trim())
        .await?;

    Ok(Json(json!({
        "id": id.to_string(),
        "cert_pem": body.cert_pem.trim(),
    }))
    .into_response())
}

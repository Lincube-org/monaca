//! Signed audit chain checkpoints — R6-06, ADR 0014.
//!
//! A checkpoint is a statement about a range of one organization's audit chain: *as of
//! `through_seq`, the head hash was H*. It is signed as a compact JWS so that a third party —
//! who has the chain rows and nothing else — can confirm the chain was not rewritten, without being
//! handed the database.
//!
//! The signature reuses the JWS code rather than hand-rolling ES256 over a concatenated string: the
//! signing and verification paths are already exercised by every access token this server mints, and
//! a bespoke encoding would be a second thing to get wrong.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use monaca_crypto::{CryptoError, SigningKeyPair, open, seal, verify_jws};
use monaca_store::Store;
use monaca_types::KeyId;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family};
use crate::state::AppState;

/// The JWS `typ` that distinguishes a checkpoint from any other token this server signs.
pub const CHECKPOINT_TYP: &str = "monaca-audit-checkpoint+jws";

/// Lowercase hex, spelled out because the hash arrives as bytes and every verifier compares text.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The claims a checkpoint signs. Nothing here is derived from the signature: a verifier that
/// changes one field must produce a different statement, or the signature proves nothing.
pub fn claims(from_seq: i64, through_seq: i64, head_hash: &[u8], issued_at: &str) -> Value {
    json!({
        "from_seq": from_seq,
        "through_seq": through_seq,
        "head_hash": hex(head_hash),
        "issued_at": issued_at,
        // A checkpoint must still verify in a decade, so it cannot carry a near-term expiry. The
        // JWS layer requires one anyway (`verify_inner` sets `validate_exp` and requires `exp`),
        // and there is no flag to opt out — so this is the maximum representable instant rather
        // than a lifetime. What actually guarantees the statement is the signed range and hash;
        // `exp` here is a formality the verifier's code demands.
        "exp": EXPIRY_NEVER,
    })
}

/// 9999-12-31T23:59:59Z — the JWS layer requires an `exp`; a checkpoint must not really expire.
pub const EXPIRY_NEVER: i64 = 253_402_300_799;

/// Sign a checkpoint with the org's checkpoint key.
pub fn sign(key: &SigningKeyPair, claims: &Value) -> Result<String, CryptoError> {
    key.sign(CHECKPOINT_TYP, claims)
}

/// Verify a checkpoint against the published keys and the facts the verifier already has.
///
/// Returns `false` — rather than an error — when the signature is valid but the statement does not
/// match what the verifier computed: that is a disagreement about the chain, not a broken token.
pub fn verify(jws: &str, jwks: &[Value], expected: &Value) -> Result<bool, CryptoError> {
    let signed = verify_jws(jws, jwks, CHECKPOINT_TYP)?;
    Ok(signed == *expected)
}

/// The org's checkpoint key, generated on first use and sealed with the tenant DEK.
async fn checkpoint_key(
    state: &AppState,
    tenant: &monaca_store::TenantRow,
) -> Result<SigningKeyPair, ApiError> {
    if let Some(row) = state.store.active_checkpoint_key(tenant).await? {
        let der = open(&state.tenant_dek(tenant)?, &row.private_enc).map_err(ApiError::internal)?;
        return SigningKeyPair::from_pkcs8_der(KeyId::from_uuid(row.id), der)
            .map_err(ApiError::internal);
    }
    let key = SigningKeyPair::generate(KeyId::new()).map_err(ApiError::internal)?;
    let sealed = seal(&state.tenant_dek(tenant)?, key.pkcs8_der()).map_err(ApiError::internal)?;
    state
        .store
        .insert_checkpoint_key(tenant, key.kid().uuid(), &sealed, key.public_jwk())
        .await?;
    Ok(key)
}

/// `POST /v1/orgs/{org}/audit/checkpoints` — cut and sign a checkpoint at the chain head.
pub async fn create_org_checkpoint(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Audit,
    )
    .await?;
    let org = state.store.org_by_slug(&tenant, &org).await?;
    let ctx = org.ctx(&tenant);
    let mut tx = state.store.begin_org(&ctx).await?;
    let Some((seq, hash)) = Store::audit_chain_position(&mut *tx).await? else {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the organization has no audit events to check-point",
        ));
    };
    let issued_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(ApiError::internal)?;
    // From the start of the chain to its current head: a checkpoint is a statement about a prefix,
    // and a prefix with a hole in it would be a statement nobody can check.
    let statement = claims(1, seq, &hash, &issued_at);
    let key = checkpoint_key(&state, &tenant).await?;
    let signature = sign(&key, &statement).map_err(ApiError::internal)?;
    let id = Store::insert_audit_checkpoint(&mut *tx, 1, seq, &hash, &key.kid_string(), &signature)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({
        "id": id.to_string(),
        "from_seq": 1,
        "through_seq": seq,
        "checkpoint": signature,
        "public_jwk": key.public_jwk(),
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use monaca_types::KeyId;

    fn key() -> SigningKeyPair {
        SigningKeyPair::generate(KeyId::new()).expect("a key")
    }

    fn statement() -> Value {
        claims(1, 42, b"\x01\x02\x03", "2026-12-05T00:00:00Z")
    }

    #[test]
    fn a_checkpoint_outlives_the_service() {
        // If this ever becomes a near-term timestamp, an archived chain stops being verifiable.
        assert_eq!(statement()["exp"], json!(EXPIRY_NEVER));
    }

    #[test]
    fn a_checkpoint_verifies_against_its_key() {
        let key = key();
        let claims = statement();
        let jws = sign(&key, &claims).expect("a signature");
        let jwks = vec![key.public_jwk().clone()];
        assert!(verify(&jws, &jwks, &claims).expect("verification"));
    }

    #[test]
    fn a_changed_field_is_a_different_statement() {
        let key = key();
        let claims = statement();
        let jws = sign(&key, &claims).expect("a signature");
        let jwks = vec![key.public_jwk().clone()];
        let mut tampered = claims.clone();
        tampered["head_hash"] = json!("00");
        // The signature still verifies — it signs the *original* bytes — but the statement the
        // verifier computed no longer matches. Both halves matter: a verifier that only checked
        // "the JWS is valid" would accept any range it was handed.
        assert!(!verify(&jws, &jwks, &tampered).expect("verification"));
    }

    #[test]
    fn another_key_does_not_verify_it() {
        let signer = key();
        let claims = statement();
        let jws = sign(&signer, &claims).expect("a signature");
        let other = key();
        let jwks = vec![other.public_jwk().clone()];
        assert!(verify(&jws, &jwks, &claims).is_err());
    }

    #[test]
    fn the_head_hash_is_lowercase_hex() {
        assert_eq!(statement()["head_hash"], json!("010203"));
    }
}

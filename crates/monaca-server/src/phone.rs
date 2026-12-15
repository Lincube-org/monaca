//! Phone numbers as a sign-in identifier — ADR-0005, R2-02.
//!
//! This module owns three things and nothing else:
//!
//! 1. **Normalisation** — [`normalise`] turns whatever the user typed into E.164, or refuses it.
//! 2. **The sign-in flow** — request a code, redeem it, and either sign in to the account the
//!    number reaches or (when `phone` is a sign-up identifier) create a new one.
//! 3. **Binding** — attach a verified number to an account that is already signed in.
//!
//! The code itself is not this module's business: it reuses `tenant.verification_codes` through
//! the shared helpers in [`crate::protocol`], keyed by the `phone_verification` purpose. That
//! keeps one attempt budget, one expiry and one cooldown implementation for every channel.
//!
//! A phone identifier is never written unverified, so there is no "pending number" state: the
//! moment a row exists, the number is proved and the account can be reached by it.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use monaca_store::TenantRow;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::client_ip::ClientIp;
use crate::delivery::SMS;
use crate::error::{ApiError, kinds};
use crate::protocol::{finish_sign_in, request_verification_on, take_verification_code};
use crate::state::AppState;

/// The `verification_codes.purpose` a phone sign-in code is minted under. Separate from
/// `sms_verification`, which proves a number for a tenant without addressing an account.
pub const PURPOSE_PHONE_SIGN_IN: &str = "phone_sign_in";

/// The purpose `POST /t/{tenant}/verification/sms` mints under. Binding a number to a signed-in
/// account redeems a code from this purpose, because that endpoint already proves possession of a
/// number without addressing any account.
pub const PURPOSE_SMS_VERIFICATION: &str = "sms_verification";

/// The reserved domain a phone-first account's placeholder address lives in. RFC 2606 reserves
/// `.invalid`, so this can never be registered or delivered to (ADR-0005 §1).
const PLACEHOLDER_DOMAIN: &str = "phone.invalid";

/// `POST /t/{tenant}/interaction/{iid}/sign-in/phone`.
#[derive(Debug, Deserialize)]
pub struct PhoneBody {
    /// The number, in any form the normaliser accepts.
    pub phone: String,
    /// The recipient's language for this message.
    #[serde(default)]
    pub locale: Option<String>,
}

/// `POST /t/{tenant}/interaction/{iid}/sign-in/phone/verify`.
#[derive(Debug, Deserialize)]
pub struct PhoneVerifyBody {
    /// The same number the code was sent to.
    pub phone: String,
    /// The six-digit code.
    pub code: String,
    /// An optional real address for a phone-first account.
    ///
    /// The placeholder in `phone.invalid` is not routable, so an account created with only that
    /// address cannot be reached by an organization invitation or admitted by an email domain
    /// (ADR-0005 §7). A caller that supplies an address gets an ordinary account instead, and the
    /// phone identifier is still what proved the sign-in.
    #[serde(default)]
    pub email: Option<String>,
}

/// `POST /t/{tenant}/account/phone/verify` body.
#[derive(Debug, Deserialize)]
pub struct BindPhoneBody {
    /// The number the code was sent to.
    pub phone: String,
    /// The six-digit code.
    pub code: String,
}

/// Normalise a typed number to E.164 (ADR-0005 §2).
///
/// E.164 is a leading `+`, a country calling code and the national number, digits only. A number
/// without a country code is refused rather than guessed: guessing would silently route a user to
/// the wrong account, which is worse than making them type `+86`.
///
/// Formatting characters people actually type — spaces, hyphens, dots, parentheses, a leading
/// `00` international prefix — are stripped first, because refusing `+86 138 0013 8000` would be
/// pedantry rather than safety.
pub fn normalise(raw: &str) -> Result<String, ApiError> {
    let invalid = || {
        ApiError::problem(
            kinds::INVALID_REQUEST,
            "phone must be an E.164 number such as +8613800138000",
        )
    };

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid());
    }

    // A leading `00` is the ITU international access prefix, which is what E.164's `+` replaces.
    let without_prefix = trimmed
        .strip_prefix("00")
        .map(|rest| format!("+{rest}"))
        .unwrap_or_else(|| trimmed.to_owned());

    // Keep digits and a single leading `+`; everything else is formatting.
    let mut out = String::with_capacity(without_prefix.len());
    for (index, ch) in without_prefix.chars().enumerate() {
        match ch {
            '+' if index == 0 => out.push('+'),
            '0'..='9' => out.push(ch),
            ' ' | '-' | '.' | '(' | ')' => {}
            _ => return Err(invalid()),
        }
    }

    let Some(digits) = out.strip_prefix('+') else {
        return Err(invalid());
    };
    // E.164 allows at most 15 digits in total; a country code is at least one digit, so 7 is the
    // shortest number that can carry both a calling code and a plausible subscriber number.
    if !(7..=15).contains(&digits.len()) || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    if digits.starts_with('0') {
        // No country calling code starts with zero.
        return Err(invalid());
    }
    Ok(format!("+{digits}"))
}

/// The placeholder address a phone-first account is addressed by (ADR-0005 §1).
///
/// It is derived from the number so the mapping is stable and inspectable, and it lives in a
/// reserved domain so it can never collide with a real address.
pub fn placeholder_email(phone: &str) -> String {
    let local: String = phone
        .trim_start_matches('+')
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    format!("{local}@{PLACEHOLDER_DOMAIN}")
}

/// Whether an address is one of our placeholders rather than a routable mailbox.
pub fn is_placeholder(email: &str) -> bool {
    email
        .rsplit_once('@')
        .is_some_and(|(_, domain)| domain.eq_ignore_ascii_case(PLACEHOLDER_DOMAIN))
}

/// `POST /t/{tenant}/interaction/{iid}/sign-in/phone` — mail an SMS code for a sign-in.
///
/// The response is the same whether or not the number reaches an account, so this endpoint cannot
/// be used to enumerate which numbers are registered.
pub async fn request_sign_in_code(
    State(state): State<Arc<AppState>>,
    Path((tenant_slug, iid)): Path<(String, String)>,
    client_ip: ClientIp,
    headers: HeaderMap,
    Json(body): Json<PhoneBody>,
) -> Result<Json<Value>, ApiError> {
    crate::protocol::require_interaction_cookie(&state, &headers, &iid)?;
    state
        .enforce_ip_rate_limit(client_ip.0, "interaction")
        .await?;
    let (_interaction, tenant) =
        crate::protocol::interaction_and_tenant(&state, &tenant_slug, &iid).await?;
    require_phone_channel(&state, &tenant).await?;
    let phone = normalise(&body.phone)?;
    request_verification_on(
        &state,
        &tenant,
        PURPOSE_PHONE_SIGN_IN,
        &phone,
        body.locale.as_deref(),
        // The number is the identifier, so the code must be queued for the SMS connector.
        crate::delivery::SMS,
    )
    .await
}

/// `POST /t/{tenant}/interaction/{iid}/sign-in/phone/verify` — redeem the code.
///
/// The account the number reaches is signed in. When the number reaches no account and the tenant
/// lists `phone` among its sign-up identifiers, a new account is created with the placeholder
/// address. When it reaches no account and phone sign-up is off, the answer is indistinguishable
/// from a wrong code (ADR-0005 §4, §5).
pub async fn verify_sign_in_code(
    State(state): State<Arc<AppState>>,
    Path((tenant_slug, iid)): Path<(String, String)>,
    client_ip: ClientIp,
    headers: HeaderMap,
    Json(body): Json<PhoneVerifyBody>,
) -> Result<Response, ApiError> {
    crate::protocol::require_interaction_cookie(&state, &headers, &iid)?;
    state
        .enforce_ip_rate_limit(client_ip.0, "interaction")
        .await?;
    let (interaction, tenant) =
        crate::protocol::interaction_and_tenant(&state, &tenant_slug, &iid).await?;
    let experience = require_phone_channel(&state, &tenant).await?;
    let phone = normalise(&body.phone)?;
    take_verification_code(&state, &tenant, PURPOSE_PHONE_SIGN_IN, &phone, &body.code).await?;

    let account = match state.store.account_by_phone(&tenant, &phone).await? {
        Some((account, _)) => account,
        None => {
            // The number proved itself, but no account is reachable by it. Whether that creates
            // an account is the tenant's decision, not the caller's.
            if !experience.sign_up_enabled
                || !experience
                    .sign_up_identifiers
                    .iter()
                    .any(|kind| kind == "phone")
            {
                return Err(ApiError::problem(
                    kinds::INVALID_CREDENTIALS,
                    "phone or code is incorrect",
                ));
            }
            let org = state
                .store
                .org_by_slug(&tenant, &interaction.organization)
                .await?;
            if !org.is_default {
                return Err(ApiError::problem(
                    kinds::INSUFFICIENT_SCOPE,
                    format!(
                        "a phone-first account cannot register directly into `{}`",
                        org.slug
                    ),
                ));
            }
            let account =
                create_phone_account(&state, &tenant, &phone, body.email.as_deref()).await?;
            crate::protocol::join_default_org_for_signup(&state, &tenant, &org, &account).await?;
            account
        }
    };
    if account.state != "active" {
        return Err(ApiError::problem(
            kinds::INVALID_CREDENTIALS,
            "phone or code is incorrect",
        ));
    }
    finish_sign_in(state, tenant, interaction, &iid, &headers, account).await
}

/// `POST /t/{tenant}/account/phone/verify` — bind a verified number to the signed-in account.
///
/// This is the only path that adds a phone identifier to an account that already has one
/// (ADR-0005 §5). It requires a session: the caller must already be authenticated, because
/// otherwise proving a number would be enough to attach it to somebody else's account.
pub async fn bind_verified_phone(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    client_ip: ClientIp,
    headers: HeaderMap,
    Json(body): Json<BindPhoneBody>,
) -> Result<Json<Value>, ApiError> {
    state
        .enforce_ip_rate_limit(client_ip.0, "interaction")
        .await?;
    let tenant = state.tenant(&tenant_slug).await?;
    let (_tenant, account) = crate::account::signed_in_account(&state, &tenant_slug, &headers)
        .await
        .map_err(|_| {
            ApiError::problem(kinds::UNAUTHORIZED, "sign in before binding a phone number")
        })?;
    require_phone_channel(&state, &tenant).await?;
    let phone = normalise(&body.phone)?;

    // The number may already reach another account. Refuse before redeeming the code: the caller
    // has proved nothing yet, and a consumed code would leave them unable to retry even after
    // unbinding elsewhere. Checking first also makes the answer the same whatever code was sent,
    // so this endpoint cannot be used to probe a number's ownership by guessing codes.
    if let Some((owner, _)) = state.store.account_by_phone(&tenant, &phone).await?
        && owner.id != account.id
    {
        return Err(ApiError::problem(
            kinds::PHONE_TAKEN,
            "this phone number is already bound to another account",
        ));
    }

    // Binding redeems a code from the channel-verification endpoint, not the sign-in purpose:
    // `POST /verification/sms` proves possession of a number without addressing any account, which
    // is exactly what "attach this number to me" needs. A `phone_sign_in` code would be a code
    // minted for a different intent.
    take_verification_code(
        &state,
        &tenant,
        PURPOSE_SMS_VERIFICATION,
        &phone,
        &body.code,
    )
    .await?;

    state
        .store
        .bind_phone_identifier(&tenant, account.account_id(), &phone)
        .await?;
    Ok(Json(json!({ "phone": phone, "verified": true })))
}

/// A tenant can only offer phone sign-in when it can actually send an SMS.
///
/// This is the same fail-closed coupling the SMS verification endpoint already has: a code nobody
/// can receive is worse than a clear "not configured".
async fn require_phone_channel(
    state: &Arc<AppState>,
    tenant: &TenantRow,
) -> Result<monaca_store::SignInExperienceRow, ApiError> {
    let experience = state.store.sign_in_experience(tenant).await?;
    if !experience.phone_sign_in_enabled {
        return Err(ApiError::problem(
            kinds::PHONE_SIGN_IN_DISABLED,
            "phone sign-in is disabled for this tenant",
        ));
    }
    if state
        .store
        .delivery_connector(tenant, SMS)
        .await?
        .filter(|connector| connector.enabled)
        .is_none()
    {
        return Err(ApiError::problem(
            kinds::SMS_NOT_CONFIGURED,
            "this tenant has no enabled SMS connector",
        ));
    }
    Ok(experience)
}

/// Create a phone-first account (ADR-0005 §1).
///
/// The account is addressed by the reserved placeholder so the "one unique addressing key"
/// invariant holds. The phone identifier is written immediately after, in its own statement, so a
/// failure to bind leaves an account that cannot be reached by phone rather than a number bound to
/// no account — the recoverable direction.
async fn create_phone_account(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    phone: &str,
    email: Option<&str>,
) -> Result<monaca_store::AccountRow, ApiError> {
    // A caller-supplied address becomes the account's addressing key, so the account is reachable
    // by invitation and by an email-domain rule; otherwise the reserved placeholder keeps the
    // "one unique addressing key" invariant for a phone-only account (ADR-0005 §1, §7).
    let address = match email.map(str::trim).filter(|value| !value.is_empty()) {
        Some(raw) => crate::protocol::normalise_email(raw)?,
        None => placeholder_email(phone),
    };
    let email = address.as_str();
    // A display name is required by the schema and a phone sign-up form may not collect one, so
    // the masked number is the honest default.
    let display_name = masked_display_name(phone);
    let account = state
        .store
        .create_account_with_unverified_email(
            tenant,
            monaca_types::AccountId::new(),
            email,
            &display_name,
            None,
            false,
            None,
            None,
            None,
        )
        .await
        .map_err(|err| match err {
            monaca_store::StoreError::QuotaExceeded => ApiError::problem(
                kinds::QUOTA_EXCEEDED,
                "the tenant's account quota is exhausted",
            ),
            other => ApiError::from(other),
        })?;
    state
        .store
        .bind_phone_identifier(tenant, account.account_id(), phone)
        .await
        .map_err(|err| match err {
            monaca_store::StoreError::AlreadyExists { .. } => ApiError::problem(
                kinds::PHONE_TAKEN,
                "this phone number is already bound to another account",
            ),
            other => ApiError::from(other),
        })?;
    Ok(account)
}

/// A display name that identifies the account without printing the whole number.
fn masked_display_name(phone: &str) -> String {
    let digits: Vec<char> = phone.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 4 {
        return "Phone user".to_owned();
    }
    let tail: String = digits[digits.len() - 4..].iter().collect();
    format!("Phone user ···{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plus_number_is_kept_as_is() {
        assert_eq!(
            normalise("+8613800138000").expect("valid"),
            "+8613800138000"
        );
        assert_eq!(normalise("+15551234567").expect("valid"), "+15551234567");
    }

    #[test]
    fn formatting_is_stripped() {
        assert_eq!(
            normalise("+86 138 0013 8000").expect("spaces"),
            "+8613800138000"
        );
        assert_eq!(
            normalise("+86-138-0013-8000").expect("hyphens"),
            "+8613800138000"
        );
        assert_eq!(
            normalise("+86 (138) 0013.8000").expect("mixed"),
            "+8613800138000"
        );
        assert_eq!(
            normalise("  +8613800138000  ").expect("trim"),
            "+8613800138000"
        );
    }

    #[test]
    fn the_international_access_prefix_becomes_a_plus() {
        assert_eq!(
            normalise("008613800138000").expect("00 prefix"),
            "+8613800138000"
        );
    }

    #[test]
    fn a_number_without_a_country_code_is_refused() {
        // Guessing the country would route the user to the wrong account.
        assert!(normalise("13800138000").is_err());
        assert!(normalise("5551234567").is_err());
    }

    #[test]
    fn a_malformed_number_is_refused() {
        assert!(normalise("").is_err());
        assert!(normalise("+").is_err());
        assert!(normalise("+12345").is_err(), "too short for a calling code");
        assert!(
            normalise("+1234567890123456").is_err(),
            "16 digits exceeds E.164"
        );
        assert!(normalise("+86abc").is_err());
        assert!(normalise("+8613800138000x").is_err());
        assert!(
            normalise("+0 8613800138000").is_err(),
            "no calling code starts with 0"
        );
    }

    #[test]
    fn the_placeholder_lives_in_a_reserved_domain() {
        let email = placeholder_email("+8613800138000");
        assert_eq!(email, "8613800138000@phone.invalid");
        assert!(is_placeholder(&email));
        assert!(!is_placeholder("someone@example.com"));
        assert!(!is_placeholder("8613800138000@phone.invalid.example.com"));
    }

    #[test]
    fn the_display_name_masks_the_number() {
        assert_eq!(masked_display_name("+8613800138000"), "Phone user ···8000");
        assert_eq!(masked_display_name("+1"), "Phone user");
    }
}

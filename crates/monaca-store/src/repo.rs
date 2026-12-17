//! Row types and the queries the HTTP layer needs.
//!
//! Every tenant-level query is fully qualified (`tenant.accounts`) and every org-level query is
//! unqualified, because it runs inside [`crate::Store::begin_org`] with the org schema first on
//! the search_path (§5.1). The dynamic `{schema}` fragments below are built only from rows the
//! provisioner created and are validated before use.

use std::collections::HashMap;

use monaca_audit::{
    AuditActorType, AuditDecision, AuditEvent, AuditSubject, ChainFields, ChainHead, StoredEvent,
    VerifyReport, chain_hash,
};
use monaca_types::{AccountId, AgentId, GrantId, KeyId, OrgId, RoleId, TypedId, WebhookId};
use serde_json::Value;
use sqlx::{FromRow, PgConnection};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::provision::{OrgRow, TenantRow};
use crate::{Store, StoreError, q, quote_ident};

/// An account in `tenant.accounts`.
#[derive(Debug, Clone, FromRow)]
pub struct AccountRow {
    /// `accounts.id`.
    pub id: Uuid,
    /// Primary email, as entered.
    pub primary_email: String,
    /// Display name.
    pub display_name: String,
    /// An absolute http(s) avatar URL; absent keeps the built-in mark.
    pub avatar_url: Option<String>,
    /// `active` | `disabled`.
    pub state: String,
    /// Whether the account may be granted `monaca:admin`.
    pub is_tenant_admin: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl AccountRow {
    /// The account's typed id.
    pub fn account_id(&self) -> AccountId {
        AccountId::from_uuid(self.id)
    }
}

/// The one row a request-time liveness check needs for an account token (§6.2).
///
/// The account fields `userinfo` renders and the two revocation answers are read in a single
/// primary-key statement. `session_live` is true when the token carries no `sid` (client and
/// legacy tokens); `token_revoked` is false when the token carries no `jti`.
#[derive(Debug, Clone, FromRow)]
pub struct AccountLivenessRow {
    /// Primary email, for `userinfo`.
    pub primary_email: String,
    /// Display name, for `userinfo`.
    pub display_name: String,
    /// Avatar, for `userinfo`.
    pub avatar_url: Option<String>,
    /// `active` | `disabled`.
    pub state: String,
    /// Whether the account may call the management API.
    pub is_tenant_admin: bool,
    /// The management tier the account's current roles grant: 0 none, 1 read, 2 write, 3 full.
    /// Tenant administrators are 3 regardless of roles.
    pub management_level: i32,
    /// Whether the session named by the token is still usable.
    pub session_live: bool,
    /// Whether the token's `jti` is on the revocation list.
    pub token_revoked: bool,
}

/// The tenant's usage and quota, from one snapshot (§6.2).
///
/// `accounts_used` is the incremental counter, not a `count(*)`; `active_today` and `logins_today`
/// come from the per-UTC-day activity table, whose primary key bounds the read by today's active
/// accounts rather than the tenant's history.
#[derive(Debug, Clone, FromRow)]
pub struct UsageSummaryRow {
    /// Accounts currently existing in this tenant.
    pub accounts_used: i64,
    /// The account cap; `None` is unlimited.
    pub max_accounts: Option<i64>,
    /// The client cap; `None` is unlimited.
    pub max_clients: Option<i64>,
    /// Distinct accounts that signed in on the UTC day.
    pub active_today: i64,
    /// Sign-ins recorded on the UTC day.
    pub logins_today: i64,
    /// The UTC day the activity counters cover, as `YYYY-MM-DD`.
    pub today: String,
    /// When the quota last changed.
    pub updated_at: OffsetDateTime,
}

/// The tenant's dynamic-client-registration policy (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct DcrPolicyRow {
    /// Whether `POST /t/{tenant}/oauth2/register` requires an Initial Access Token.
    pub require_initial_access_token: bool,
}

/// One RFC 8628 device authorization.
#[derive(Debug, Clone, FromRow)]
pub struct DeviceAuthorizationRow {
    /// Row id.
    pub id: Uuid,
    /// SHA-256 of the device code; the plaintext is never stored.
    pub device_code_hash: String,
    /// The short code the user enters.
    pub user_code: String,
    /// The `tenant.clients.id` that started the flow.
    pub client_id: Uuid,
    /// Scopes requested by the device.
    pub scope: Vec<String>,
    /// `pending` | `approved` | `denied` | `consumed`.
    pub status: String,
    /// The approving account, once approved.
    pub account_id: Option<Uuid>,
    /// The organization carried by the eventual token.
    pub org_id: Option<Uuid>,
    /// The browser session that approved it, when one exists.
    pub session_id: Option<Uuid>,
    /// When the user approved it.
    pub auth_time: Option<OffsetDateTime>,
    /// Minimum seconds between polls.
    pub interval_secs: i32,
    /// Last poll, for RFC 8628 `slow_down`.
    pub last_polled_at: Option<OffsetDateTime>,
    /// Absolute expiry.
    pub expires_at: OffsetDateTime,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// The outcome of polling one device code.
#[derive(Debug)]
pub enum DevicePoll {
    /// No such code, or a different client tried to redeem it.
    NotFound,
    /// The user has not acted yet.
    Pending,
    /// The device is polling faster than the advertised interval.
    SlowDown,
    /// The user refused.
    Denied,
    /// The code expired.
    Expired,
    /// The code was already redeemed.
    Consumed,
    /// The approving account no longer exists or is disabled. The row is terminal and cannot be
    /// redeemed if that account is later reactivated.
    AccountDisabled,
    /// Approved; the row is now consumed and can mint tokens.
    Approved(DeviceAuthorizationRow),
}

/// A CIBA backchannel request row — R6-02, `tenant.ciba_requests`.
#[derive(Debug, Clone, FromRow)]
pub struct CibaRequestRow {
    /// Row id.
    pub id: Uuid,
    /// SHA-256 of the `auth_req_id`; the plaintext is never stored.
    pub auth_req_id_hash: String,
    /// The `tenant.clients.id` that asked.
    pub client_id: Uuid,
    /// The account whose approval is required — resolved at request time, which is what binds the
    /// request to one person rather than to whoever happens to see the id.
    pub account_id: Uuid,
    /// Scopes the agent asked for.
    pub scope: Vec<String>,
    /// The text the human reads to know what they are approving.
    pub binding_message: String,
    /// RFC 9396 authorization details carried through to the token.
    pub authorization_details: Value,
    /// `pending` | `approved` | `denied` | `consumed`.
    pub status: String,
    /// The organization carried by the eventual token.
    pub org_id: Option<Uuid>,
    /// The browser session that approved it.
    pub session_id: Option<Uuid>,
    /// When that session last authenticated itself.
    pub auth_time: Option<OffsetDateTime>,
    /// Minimum seconds between polls.
    pub interval_secs: i32,
    /// Last poll, for the interval check.
    pub last_polled_at: Option<OffsetDateTime>,
    /// Hard expiry.
    pub expires_at: OffsetDateTime,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// One entry of the revocation log a verifier subscribes to — R6-04.
#[derive(Debug, Clone, FromRow)]
pub struct RevocationRow {
    /// Monotonic cursor. A verifier resumes from the highest value it has processed.
    pub seq: i64,
    /// `grant` | `token` | `agent`.
    pub kind: String,
    /// The grant id or token `jti` that was revoked.
    pub target: Uuid,
    /// Past this instant the revocation no longer applies to anything.
    pub expires_at: OffsetDateTime,
    /// When it was revoked.
    pub revoked_at: OffsetDateTime,
}

/// The outcome of polling a CIBA `auth_req_id` — the same state machine as [`DevicePoll`].#[derive(Debug)]
pub enum CibaPoll {
    /// No such id, or a different client tried to redeem it.
    NotFound,
    /// The request is still pending.
    Pending,
    /// Polling faster than the advertised interval.
    SlowDown,
    /// The human refused.
    Denied,
    /// The request expired.
    Expired,
    /// Already redeemed.
    Consumed,
    /// Approved; the row is now consumed and can mint tokens.
    Approved(CibaRequestRow),
}

/// The tenant's hosted sign-in switches (§6.1 sign-in experience).
#[derive(Debug, Clone, FromRow)]
pub struct SignInExperienceRow {
    /// Whether self-service registration is offered.
    pub sign_up_enabled: bool,
    /// Whether the password form is offered.
    pub password_sign_in_enabled: bool,
    /// Whether emailed sign-in codes and links are offered.
    pub email_code_sign_in_enabled: bool,
    /// Whether an account with a verified phone identifier may sign in by redeeming an SMS code
    /// (ADR-0005 §4). This never creates an account; `sign_up_identifiers` decides that.
    pub phone_sign_in_enabled: bool,
    /// Whether passwordless passkey sign-in is offered.
    pub passkey_sign_in_enabled: bool,
    /// Whether enterprise SSO connectors are reachable from the hosted page.
    pub single_sign_on_enabled: bool,
    /// Whether second factors are used at sign-in at all.
    pub mfa_enabled: bool,
    /// `user_controlled` (an enrolled factor is challenged) | `mandatory` (everyone must enroll).
    pub mfa_policy: String,
    /// Whether a browser may be remembered past the second factor.
    pub mfa_trusted_devices_enabled: bool,
    /// Step up only on risk, instead of on every sign-in (R2-04).
    pub mfa_adaptive: bool,
    /// How long a remembered browser keeps its trust, in days (1–365).
    pub mfa_trusted_device_ttl_days: i32,
    /// The shortest password every entrance accepts, in characters.
    pub password_min_length: i32,
    /// How many character classes (lowercase, uppercase, digits, symbols) a password must use.
    pub password_min_character_types: i32,
    /// Days a password stays valid before the flow pauses on a change; `0` never expires (R2).
    pub password_expiry_days: i32,
    /// How many superseded password hashes are refused at change time; `0` keeps no history (R2).
    pub password_history_depth: i32,
    /// Whether a password that appears in the breached-password table is refused (R2-05).
    pub password_reject_breached: bool,
    /// Whether a password may not contain the account's own email local part or username.
    pub password_reject_user_info: bool,
    /// Whether a password may not repeat a character or follow a sequence for a run of four.
    pub password_reject_repetition_and_sequence: bool,
    /// Lowercased words a password may not contain.
    pub password_rejected_words: Vec<String>,
    /// How long a browser session stays signed in, in seconds.
    pub session_ttl_secs: i32,
    /// How long an inactive session stays usable before sliding idle expiry, in seconds.
    pub session_idle_timeout_secs: i32,
    /// How long a refresh token stays usable, in seconds.
    pub refresh_token_ttl_secs: i32,
    /// The identifiers a new account may claim at sign-up (`email`, `username`).
    pub sign_up_identifiers: Vec<String>,
    /// Whether an address must be proved with an emailed code before the account exists.
    pub sign_up_email_verification_required: bool,
    /// Whether usernames keep their case and are compared exactly.
    pub username_case_sensitive: bool,
    /// The shortest accepted username, in characters.
    pub username_min_length: i32,
    /// The longest accepted username, in characters.
    pub username_max_length: i32,
    /// The punctuation characters allowed beside ASCII letters and digits (`_`, `-`, `.`).
    pub username_allowed_punctuation: Vec<String>,
    /// Whether a username may equal its account's email local part.
    pub username_allow_email_local_part: bool,
    /// Whether the typed case is kept in `display_value` while `value` stays lowercased.
    pub username_preserve_case: bool,
    /// Lowercased whole usernames the tenant refuses, at most 100.
    pub username_reserved_words: Vec<String>,
    /// The profile fields the sign-up form collects (`name`, `avatar`).
    pub sign_up_profile_fields: Vec<String>,
    /// The default language tag the hosted page announces and negotiates against.
    pub language: String,
    /// Whether a CAPTCHA challenge gates the entrances named below.
    pub captcha_enabled: bool,
    /// `turnstile` | `recaptcha` | `hcaptcha` | `cap`.
    pub captcha_provider: String,
    /// The provider's public site key; `null` until one is saved.
    pub captcha_site_key: Option<String>,
    /// The Cap instance's public base URL; `null` unless the provider is `cap`.
    pub captcha_cap_base_url: Option<String>,
    /// The provider's secret, sealed with the tenant DEK — never returned by any endpoint.
    pub captcha_secret_enc: Option<Vec<u8>>,
    /// Whether password sign-in demands a token.
    pub captcha_on_sign_in: bool,
    /// Whether sign-up demands a token.
    pub captcha_on_sign_up: bool,
    /// Whether password-reset code requests demand a token.
    pub captcha_on_password_reset: bool,
    /// Consecutive wrong passwords before the identifier is refused; zero disables the check.
    pub login_lockout_threshold: i32,
    /// How long a locked identifier stays refused, in seconds.
    pub login_lockout_duration_secs: i32,
    /// When the switches last changed.
    pub updated_at: OffsetDateTime,
}

/// One tenant override of a hosted-page phrase (§6.1 sign-in experience).
#[derive(Debug, Clone, FromRow)]
pub struct SignInPhraseRow {
    /// The lowercased BCP 47 tag the override belongs to.
    pub language: String,
    /// The dotted key the hosted page renders, such as `signIn.title`.
    pub phrase_key: String,
    /// The replacement text.
    pub value: String,
}

/// One application access rule (R3).
///
/// `kind` decides which of the four ids is set; the storage CHECK constraint enforces the same
/// shape, so a malformed rule cannot be written by a future caller that skips validation.
#[derive(Debug, Clone, FromRow)]
pub struct ClientAccessRuleRow {
    /// `car_…`-addressed row id.
    pub id: Uuid,
    /// `account` | `role` | `org` | `org_role` | `group`.
    pub kind: String,
    /// The named account, for `account`.
    pub account_id: Option<Uuid>,
    /// The tenant role or org role, for `role` and `org_role`.
    pub role_id: Option<Uuid>,
    /// The organisation the rule is scoped to, for `org`, `org_role` and `group`.
    pub org_id: Option<Uuid>,
    /// The org group, for `group`.
    pub group_id: Option<Uuid>,
}

/// A rule as a write supplies it.
#[derive(Debug, Clone, Default)]
pub struct NewClientAccessRule {
    /// `account` | `role` | `org` | `org_role` | `group`.
    pub kind: String,
    /// The named account, for `account`.
    pub account_id: Option<Uuid>,
    /// The tenant role or org role, for `role` and `org_role`.
    pub role_id: Option<Uuid>,
    /// The organisation, for `org`, `org_role` and `group`.
    pub org_id: Option<Uuid>,
    /// The org group, for `group`.
    pub group_id: Option<Uuid>,
}

/// An account's password lifecycle, as the sign-in flow reads it (R2).
#[derive(Debug, Clone, Copy, FromRow)]
pub struct AccountPasswordStateRow {
    /// When the password last changed; `null` only for a row a migration could not backfill.
    pub changed_at: Option<OffsetDateTime>,
    /// Whether an administrator forced a change that has not happened yet.
    pub must_change: bool,
}

/// A password hash the account used before, newest first (R2).
#[derive(Debug, Clone, FromRow)]
pub struct PasswordHistoryRow {
    /// The superseded PHC string.
    pub secret_enc: Vec<u8>,
}

/// The failure counter for one normalised sign-in identifier (§6.1 lockout).
#[derive(Debug, Clone, FromRow)]
pub struct LoginFailureRow {
    /// Wrong passwords recorded since the last success or expiry.
    pub failures: i32,
    /// When the identifier may try again; `null` while it is still counting.
    pub locked_until: Option<OffsetDateTime>,
}

/// The CAPTCHA and lockout switches a `PATCH /v1/sign-in-experience` may change.
///
/// The nullable columns are double options: `None` keeps the column, `Some(None)` clears it and
/// `Some(Some(value))` writes it. That is how a write-only secret can be removed without an
/// empty-string sentinel reaching the cipher.
#[derive(Debug, Clone, Default)]
pub struct SignInGuardrailsPatch {
    /// Whether CAPTCHA is enforced.
    pub captcha_enabled: Option<bool>,
    /// `turnstile` | `recaptcha` | `hcaptcha` | `cap`.
    pub captcha_provider: Option<String>,
    /// The public site key.
    pub captcha_site_key: Option<Option<String>>,
    /// The Cap instance's public base URL.
    pub captcha_cap_base_url: Option<Option<String>>,
    /// The sealed provider secret.
    pub captcha_secret_enc: Option<Option<Vec<u8>>>,
    /// Whether password sign-in demands a token.
    pub captcha_on_sign_in: Option<bool>,
    /// Whether sign-up demands a token.
    pub captcha_on_sign_up: Option<bool>,
    /// Whether password-reset code requests demand a token.
    pub captcha_on_password_reset: Option<bool>,
    /// Wrong passwords before a lock; zero disables the lockout.
    pub login_lockout_threshold: Option<i32>,
    /// How long a lock lasts, in seconds.
    pub login_lockout_duration_secs: Option<i32>,
}

impl SignInGuardrailsPatch {
    /// Whether the patch names any field.
    pub fn is_empty(&self) -> bool {
        self.captcha_enabled.is_none()
            && self.captcha_provider.is_none()
            && self.captcha_site_key.is_none()
            && self.captcha_cap_base_url.is_none()
            && self.captcha_secret_enc.is_none()
            && self.captcha_on_sign_in.is_none()
            && self.captcha_on_sign_up.is_none()
            && self.captcha_on_password_reset.is_none()
            && self.login_lockout_threshold.is_none()
            && self.login_lockout_duration_secs.is_none()
    }
}

/// A tenant's optional hosted-page branding (§6.1, §6.2).
#[derive(Debug, Clone, FromRow)]
pub struct BrandingRow {
    /// A name shown instead of the tenant slug.
    pub display_name: Option<String>,
    /// An absolute http(s) logo URL.
    pub logo_url: Option<String>,
    /// An absolute http(s) logo URL used when the page is in dark mode.
    pub dark_logo_url: Option<String>,
    /// An absolute http(s) favicon URL.
    pub favicon_url: Option<String>,
    /// A `#rrggbb` primary colour.
    pub primary_color: Option<String>,
    /// Terms-of-service link.
    pub terms_url: Option<String>,
    /// Privacy-policy link.
    pub privacy_url: Option<String>,
    /// An address visitors can write to for help.
    pub support_email: Option<String>,
    /// The tenant's own website, linked from the hosted page.
    pub website_url: Option<String>,
    /// Tenant CSS appended after the built-in stylesheet.
    pub custom_css: Option<String>,
    /// When a branding field last changed.
    pub updated_at: OffsetDateTime,
}

/// A social (OAuth2) connector in `tenant.social_connectors` (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SocialConnectorRow {
    /// Row id.
    pub id: Uuid,
    /// The slug the protocol and the page use, unique within the tenant.
    pub connector_id: String,
    /// `generic` | `github` | `google`; built-ins own the endpoints and field mapping.
    pub provider: String,
    /// Human-readable name shown on the sign-in page.
    pub display_name: String,
    /// Whether the connector is offered publicly and may complete a round-trip.
    pub enabled: bool,
    /// `auto_link_verified_email` | `confirm_link` | `create_new_only`.
    pub link_policy: String,
    /// The provider's authorization endpoint.
    pub authorize_url: String,
    /// The provider's token endpoint.
    pub token_url: String,
    /// The provider's userinfo endpoint.
    pub userinfo_url: String,
    /// The client id the tenant registered at the provider.
    pub client_id: String,
    /// The client secret, sealed by the caller (§5.6) — the store never sees plaintext.
    pub client_secret_enc: Vec<u8>,
    /// Scopes requested at the provider.
    pub scopes: Vec<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// One provider account linked to a Monaca account, joined with its connector's display name.
#[derive(Debug, Clone, FromRow)]
pub struct SocialIdentityRow {
    /// The connector slug.
    pub connector: String,
    /// The connector's display name.
    pub display_name: String,
    /// The provider's stable subject for this account.
    pub subject: String,
    /// The address the provider asserted when the link was created.
    pub email_at_link: Option<String>,
    /// When the identity was linked.
    pub linked_at: OffsetDateTime,
}

/// A pending social `state`, as the callback reads it (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SocialStateRow {
    /// The connector the state was minted for.
    pub connector: String,
    /// `sign_in` | `link`.
    pub purpose: String,
    /// The interaction a sign-in state completes.
    pub interaction_id: Option<String>,
    /// The account a link state attaches to.
    pub account_id: Option<Uuid>,
    /// The sealed PKCE verifier minted with the state.
    pub code_verifier_enc: Option<Vec<u8>>,
    /// The OIDC nonce minted with the state, when the provider uses one.
    pub nonce: Option<String>,
}

/// A pending "link this provider identity to the account that owns the email" confirmation.
#[derive(Debug, Clone, FromRow)]
pub struct SocialLinkRequestRow {
    /// The opaque token handed to the hosted page.
    pub id: Uuid,
    /// The connector the provider identity belongs to.
    pub connector: String,
    /// The provider's stable subject.
    pub subject: String,
    /// The verified address the provider asserted.
    pub email: String,
    /// The existing account that owns the address.
    pub account_id: Uuid,
    /// The interaction the confirmed sign-in completes.
    pub interaction_id: String,
    /// When the confirmation expires.
    pub expires_at: OffsetDateTime,
}

/// An enterprise SSO (OIDC) connector in `tenant.sso_connectors` (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SsoConnectorRow {
    /// Row id.
    pub id: Uuid,
    /// The slug the protocol and the page use, unique within the tenant.
    pub connector_id: String,
    /// Human-readable name shown on the sign-in page.
    pub display_name: String,
    /// The provider's issuer identifier, recorded for display and id_token validation.
    pub issuer: String,
    /// The provider's authorization endpoint.
    pub authorize_url: String,
    /// The provider's token endpoint.
    pub token_url: String,
    /// The provider's userinfo endpoint.
    pub userinfo_url: String,
    /// The client id the tenant registered at the provider.
    pub client_id: String,
    /// The client secret, sealed by the caller (§5.6) — the store never sees plaintext.
    pub client_secret_enc: Vec<u8>,
    /// Scopes requested at the provider.
    pub scopes: Vec<String>,
    /// The lowercased email domains whose sign-ins route here.
    pub email_domains: Vec<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// A pending enterprise SSO `state`, as the callback reads it (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SsoStateRow {
    /// The connector the state was minted for.
    pub connector: String,
    /// The interaction the provider is authenticating for.
    pub interaction_id: String,
    /// The sealed PKCE verifier that must accompany the code exchange.
    pub code_verifier_enc: Option<Vec<u8>>,
    /// The OIDC nonce the ID token must echo.
    pub nonce: Option<String>,
}

/// An enterprise SSO (SAML 2.0) connector in `tenant.saml_connectors` (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SamlConnectorRow {
    /// Row id.
    pub id: Uuid,
    /// The slug the protocol and the page use, unique within the tenant.
    pub connector_id: String,
    /// Human-readable name shown on the sign-in page.
    pub display_name: String,
    /// The IdP metadata XML exactly as the administrator supplied it; the trust anchor.
    pub metadata_xml: String,
    /// The metadata's entity id, extracted at write time.
    pub entity_id: String,
    /// The lowercased email domains whose sign-ins route here.
    pub email_domains: Vec<String>,
    /// The assertion attribute carrying the verified address.
    pub email_attribute: String,
    /// The assertion attribute whose values name tenant roles; absent means no mapping.
    pub role_attribute: Option<String>,
    /// Whether the connector may start a sign-in at all.
    pub enabled: bool,
    /// Whether an encrypted assertion is accepted from this provider (R4-04, ADR 0013).
    ///
    /// Off by default: decryption happens inside the SAML library, so the "re-scan the decrypted
    /// bytes" defence is unavailable, and that trade-off is made per provider rather than globally.
    pub accept_encrypted_assertions: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// One SP-initiated SAML AuthnRequest awaiting its response (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct SamlStateRow {
    /// The RelayState this SP sent and the response must echo.
    pub id: String,
    /// The connector the request was minted for.
    pub connector_id: String,
    /// The interaction the IdP is authenticating for.
    pub interaction_id: String,
    /// The AuthnRequest ID the response must echo as `InResponseTo`.
    pub request_id: String,
    /// The IdP entity id recorded when the request was issued.
    pub idp_entity_id: String,
    /// The ACS URL the request named; the response's recipient must equal it.
    pub acs_url: String,
    /// The outbound binding keyword (`redirect`).
    pub request_binding: String,
    /// The expected response binding keyword (`post`).
    pub response_binding: String,
    /// The AuthnRequest `IssueInstant`, when recorded.
    pub issued_at: Option<String>,
    /// When this correlation state stops being usable.
    pub expires_at: OffsetDateTime,
}

/// The IdP identity a local session signed in with (§6.1 SAML SLO).
#[derive(Debug, Clone, FromRow)]
pub struct SamlBindingRow {
    /// The session the verified assertion created.
    pub session_id: Uuid,
    /// The connector the assertion came from.
    pub connector_id: String,
    /// The asserted NameID value.
    pub name_id: String,
    /// The NameID Format URI, when the assertion carried one.
    pub name_id_format: Option<String>,
    /// Every `SessionIndex` the assertion carried; empty when the IdP supplied none.
    pub session_indexes: Vec<String>,
}

/// A tenant webhook subscription in `tenant.webhooks` (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct WebhookRow {
    /// Row id.
    pub id: Uuid,
    /// Absolute http(s) endpoint the deliveries are posted to.
    pub url: String,
    /// Audit action names this subscription receives.
    pub events: Vec<String>,
    /// The HMAC signing key, sealed by the caller (§5.6) — the store never sees plaintext.
    pub secret_enc: Vec<u8>,
    /// Whether deliveries are attempted at all.
    pub enabled: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// When the row last changed.
    pub updated_at: OffsetDateTime,
}

/// One delivery attempt summary in `tenant.webhook_deliveries` (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct WebhookDeliveryRow {
    /// Row id.
    pub id: Uuid,
    /// The subscription the event was sent to.
    pub webhook_id: Uuid,
    /// The audit action that fired the delivery.
    pub event: String,
    /// The last HTTP status the endpoint answered, if it answered.
    pub status_code: Option<i32>,
    /// Whether the endpoint accepted the event (any 2xx).
    pub success: bool,
    /// How many attempts the delivery took.
    pub attempts: i32,
    /// The last failure, when the endpoint refused or could not be reached.
    pub error: Option<String>,
    /// When the delivery finished.
    pub created_at: OffsetDateTime,
    /// The exact body the endpoint was sent, kept so a replay re-sends it rather than re-rendering.
    pub payload: Option<Value>,
    /// Stable across the first attempt, the internal retries and every replay, so a receiver can
    /// deduplicate on it.
    pub idempotency_key: String,
    /// When the delivery exhausted its attempts and became a dead letter, if it did.
    pub dead_lettered_at: Option<OffsetDateTime>,
    /// When it was replayed, if it was.
    pub replayed_at: Option<OffsetDateTime>,
    /// The dead letter this delivery was replayed from, if any.
    pub replay_of: Option<Uuid>,
}

/// An RBAC role in `tenant.roles` (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct RoleRow {
    /// Row id; its typed form is the `rol_…` id the API uses.
    pub id: Uuid,
    /// The unique, human-readable name.
    pub name: String,
    /// Free-form description.
    pub description: String,
    /// The permission scopes the role grants.
    pub permissions: Vec<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// When the name, description or permissions last changed.
    pub updated_at: OffsetDateTime,
}

/// One tenant role assignment joined to its account, used by directory list endpoints.
#[derive(Debug, Clone, FromRow)]
struct AccountRoleRow {
    /// `account_roles.account_id`.
    account_id: Uuid,
    /// Role fields.
    role_id: Uuid,
    name: String,
    description: String,
    permissions: Vec<String>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl AccountRoleRow {
    fn role(&self) -> RoleRow {
        RoleRow {
            id: self.role_id,
            name: self.name.clone(),
            description: self.description.clone(),
            permissions: self.permissions.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// An arbitrary role in an org schema's `roles` table (§5.7).
///
/// Distinct from [`RoleRow`]: tenant roles grant scopes tenant-wide, organization roles grant them
/// only while signing into that organization.
#[derive(Debug, Clone, FromRow)]
pub struct OrgRoleRow {
    /// Row id; its typed form is the `rol_…` id the API uses.
    pub id: Uuid,
    /// The unique, human-readable name.
    pub name: String,
    /// Free-form description.
    pub description: String,
    /// The scopes this role grants within the org.
    pub scopes: Vec<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl OrgRoleRow {
    /// The role's typed id.
    pub fn role_id(&self) -> RoleId {
        RoleId::from_uuid(self.id)
    }
}

/// A registered API resource in `tenant.api_resources` (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct ApiResourceRow {
    /// Row id; its typed form is the `res_…` id the API uses.
    pub id: Uuid,
    /// Human-readable name.
    pub name: String,
    /// The resource indicator (an absolute `http(s)` URL).
    pub identifier: String,
    /// The scopes this resource defines.
    pub scopes: Vec<String>,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl ApiResourceRow {
    /// The resource's typed id.
    pub fn resource_id(&self) -> monaca_types::ResourceId {
        monaca_types::ResourceId::from_uuid(self.id)
    }
}

/// A pending invitation to join an organization, in `tenant.organization_invitations` (§5.6).
#[derive(Debug, Clone, FromRow)]
pub struct OrgInvitationRow {
    /// Row id; its typed form is the `inv_…` id the API uses.
    pub id: Uuid,
    /// The invited address, lowercased.
    pub email: String,
    /// The role the account receives when the invitation is accepted.
    pub role: String,
    /// The administrator who issued it; `NULL` after that account is deleted.
    pub invited_by: Option<Uuid>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// The moment the invitation stops admitting its address.
    pub expires_at: OffsetDateTime,
}

impl OrgInvitationRow {
    /// The invitation's typed id.
    pub fn invitation_id(&self) -> monaca_types::OrgInvitationId {
        monaca_types::OrgInvitationId::from_uuid(self.id)
    }
}

impl RoleRow {
    /// The role's typed id.
    pub fn role_id(&self) -> monaca_types::RoleId {
        monaca_types::RoleId::from_uuid(self.id)
    }
}

/// A browser remembered past the second factor (§6.1).
#[derive(Debug, Clone, FromRow)]
pub struct TrustedDeviceRow {
    /// Row id; its typed form is the `mfd_…` id the account centre revokes.
    pub id: Uuid,
    /// The account the remembered browser signs in.
    pub account_id: Uuid,
    /// SHA-256 hex of the cookie value, never the value itself.
    pub token_hash: String,
    /// The browser's user agent, as the request carried it.
    pub user_agent: Option<String>,
    /// When the browser was remembered.
    pub created_at: OffsetDateTime,
    /// When it last skipped the second factor.
    pub last_used_at: Option<OffsetDateTime>,
    /// When the trust expires, whether or not it was revoked.
    pub expires_at: OffsetDateTime,
}

/// One recorded third-party approval in `tenant.consents`.
#[derive(Debug, Clone, FromRow)]
pub struct ConsentRow {
    /// The account that approved the application.
    pub account_id: Uuid,
    /// The client's row id.
    pub client_id: Uuid,
    /// The scopes the account approved.
    pub scopes: Vec<String>,
    /// `remember` or `one_shot`.
    pub kind: String,
    /// The `int_…` consent screen that recorded this row, when known.
    pub interaction_id: Option<String>,
    /// When the approval was first recorded.
    pub granted_at: OffsetDateTime,
    /// When the scopes were last refreshed.
    pub updated_at: OffsetDateTime,
}

/// A consent joined with the client it names, as the account centre lists it.
#[derive(Debug, Clone, FromRow)]
pub struct AuthorizedAppRow {
    /// The protocol `client_id` the application is known by.
    pub client_id: String,
    /// The application's display name.
    pub name: String,
    /// The scopes the account approved.
    pub scopes: Vec<String>,
    /// `remember` or `one_shot`.
    pub kind: String,
    /// When the approval was first recorded.
    pub granted_at: OffsetDateTime,
    /// When the approval was last refreshed.
    pub updated_at: OffsetDateTime,
}

/// One locale's copy for a purpose, either built in or a tenant override.
#[derive(Debug, Clone, FromRow)]
pub struct MessageTemplateRow {
    /// The message purpose the copy applies to.
    pub purpose: String,
    /// Lowercase BCP 47 tag.
    pub locale: String,
    /// `email` or `sms`.
    pub channel: String,
    /// The subject line, with `{{variable}}` placeholders already allowed by the server.
    pub subject: String,
    /// The plain-text body.
    pub body: String,
    /// When the copy was last written; `None` for a built-in row.
    pub updated_at: Option<OffsetDateTime>,
    /// Whether this row came from `message_templates` rather than an override.
    pub builtin: bool,
}

/// The tenant's outbound route for one channel in `tenant.delivery_connector` (§6.3).
#[derive(Debug, Clone, FromRow)]
pub struct DeliveryConnectorRow {
    /// `email` or `sms`.
    pub channel: String,
    /// The delivery mechanism: `http`, `smtp` (email) or `twilio` (sms).
    pub provider: String,
    /// The endpoint or relay URL each message is posted to.
    pub endpoint: String,
    /// The envelope sender for email, or the sender id for SMS.
    pub from_address: String,
    /// An optional display name for the sender.
    pub from_name: Option<String>,
    /// The credential blob, sealed by the caller — the store never sees plaintext.
    pub secret_enc: Option<Vec<u8>>,
    /// Whether delivery is attempted at all.
    pub enabled: bool,
    /// When the route last changed.
    pub updated_at: OffsetDateTime,
}

/// One API key in `tenant.api_keys` (R5-04).
///
/// The secret half is never in this row: only its SHA-256 is stored, so a listing can never leak a
/// usable credential.
#[derive(Debug, Clone, FromRow)]
pub struct ApiKeyRow {
    /// Row id.
    pub id: Uuid,
    /// The public half of the credential, `[a-z0-9]{16}`.
    pub key_id: String,
    /// A human label, so a listing is readable without the secret.
    pub name: String,
    /// The owning account, or None for a key minted by an automation client.
    pub account_id: Option<Uuid>,
    /// The scope ceiling.
    pub scopes: Vec<String>,
    /// The management tier ceiling: `read`, `write` or `full`.
    pub access: String,
    /// When the key stops working, if it ever does.
    pub expires_at: Option<OffsetDateTime>,
    /// When the key was last presented, for "is this key still in use".
    pub last_used_at: Option<OffsetDateTime>,
    /// When the key was revoked, if it was.
    pub revoked_at: Option<OffsetDateTime>,
    /// When the key was created.
    pub created_at: OffsetDateTime,
}

impl ApiKeyRow {
    /// Whether the key may authenticate a request at `now`.
    ///
    /// A revoked or expired key is refused; there is no grace period, because a key is revoked
    /// precisely when it must stop working.
    pub fn is_usable(&self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|expires| expires > now)
    }
}

/// An API key together with its stored secret digest.
///
/// Separate from [`ApiKeyRow`] so the digest never rides along on a listing: only the
/// authentication path reads this shape.
#[derive(Debug, Clone, FromRow)]
pub struct ApiKeySecretRow {
    /// Row id.
    pub id: Uuid,
    /// The public half of the credential.
    pub key_id: String,
    /// A human label.
    pub name: String,
    /// The owning account, or None for a key minted by an automation client.
    pub account_id: Option<Uuid>,
    /// The scope ceiling.
    pub scopes: Vec<String>,
    /// The management tier ceiling.
    pub access: String,
    /// When the key stops working, if it ever does.
    pub expires_at: Option<OffsetDateTime>,
    /// When the key was last presented.
    pub last_used_at: Option<OffsetDateTime>,
    /// When the key was revoked, if it was.
    pub revoked_at: Option<OffsetDateTime>,
    /// When the key was created.
    pub created_at: OffsetDateTime,
    /// The lowercase hex SHA-256 of the secret half.
    pub secret_hash: String,
}

impl ApiKeySecretRow {
    /// The public view, without the digest.
    pub fn key(&self) -> ApiKeyRow {
        ApiKeyRow {
            id: self.id,
            key_id: self.key_id.clone(),
            name: self.name.clone(),
            account_id: self.account_id,
            scopes: self.scopes.clone(),
            access: self.access.clone(),
            expires_at: self.expires_at,
            last_used_at: self.last_used_at,
            revoked_at: self.revoked_at,
            created_at: self.created_at,
        }
    }
}

/// One synchronous hook in `tenant.hooks` (R8-03).
#[derive(Debug, Clone, FromRow)]
pub struct HookRow {
    /// Row id.
    pub id: Uuid,
    /// The point in the flow: `pre-sign-in`, `post-sign-in`, `pre-sign-up`, `post-sign-up` or
    /// `pre-token`.
    pub hook_point: String,
    /// Where the hook is called.
    pub url: String,
    /// The sealed signing secret, or `None` for an unsigned hook.
    pub secret_enc: Option<Vec<u8>>,
    /// Whether the hook runs at all.
    pub enabled: bool,
    /// The budget the server waits, in milliseconds.
    pub timeout_ms: i32,
    /// `fail_closed` or `fail_open`: what a timeout or error means for the flow.
    pub fail_policy: String,
    /// When it was configured.
    pub created_at: OffsetDateTime,
    /// When it last changed.
    pub updated_at: OffsetDateTime,
}

/// One claimable outbox mail row (§6.3).
#[derive(Debug, Clone, FromRow)]
pub struct OutboxMailRow {
    /// `outbox.id`, also sent to the provider so a retry can be de-duplicated.
    pub id: Uuid,
    /// The rendered mail payload.
    pub payload: Value,
    /// How many delivery attempts this row has now seen, including this claim.
    pub attempts: i32,
    /// When the mail was enqueued, for the delivery-latency signal.
    pub created_at: OffsetDateTime,
}

/// A client in `tenant.clients`.
#[derive(Debug, Clone, FromRow)]
pub struct ClientRow {
    /// Row id (`cli_…`).
    pub id: Uuid,
    /// The protocol `client_id`.
    pub client_id: String,
    /// Human-readable name.
    pub name: String,
    /// `public` | `confidential`.
    pub kind: String,
    /// argon2 PHC string; `NULL` for public clients.
    pub secret_hash: Option<String>,
    /// One of the four token endpoint auth methods.
    pub token_auth_method: String,
    /// Registered public keys for `private_key_jwt`.
    pub jwks: Option<Value>,
    /// Pinned SHA-256 of the client's TLS certificate, when it authenticates with mTLS (R1-08).
    pub tls_client_cert_sha256: Option<String>,
    /// Application-specific CSS for the hosted page; falls back to the tenant's.
    pub custom_css: Option<String>,
    /// Browser origins allowed to read this application's protocol responses.
    pub cors_allowed_origins: Vec<String>,
    /// Scopes this client may ask for.
    pub scopes: Vec<String>,
    /// OAuth grant types registered for this client.
    pub grant_types: Vec<String>,
    /// A third-party application must show a consent screen.
    pub is_third_party: bool,
    /// When the application was registered.
    pub created_at: OffsetDateTime,
}

/// One signing key row.
#[derive(Debug, Clone, FromRow)]
pub struct SigningKeyRow {
    /// Row id; its typed form is the JWS `kid`.
    pub id: Uuid,
    /// Sealed PKCS#8 DER.
    pub private_enc: Vec<u8>,
    /// Public JWK, served verbatim.
    pub public_jwk: Value,
}

/// Why a merge was refused, before anything was written (R3-06, ADR 0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeRefusal {
    /// The absorbed account is a tenant administrator and the survivor is not: a merge must not
    /// hand over administrator rights as a side effect.
    WouldEscalate,
    /// An identifier on the absorbed account already exists on the survivor.
    IdentifierCollision(String),
    /// One of the two accounts does not exist.
    UnknownAccount,
}

/// The key that signs audit checkpoints (R6-06).
#[derive(Debug, Clone, FromRow)]
pub struct CheckpointKeyRow {
    /// Row id; its typed form is the JWS `kid`.
    pub id: Uuid,
    /// Sealed PKCS#8 DER.
    pub private_enc: Vec<u8>,
    /// The public half, published so a verifier can check a checkpoint.
    pub public_jwk: Value,
}

/// The SP's key for signing outgoing SAML AuthnRequests (R4-03, ADR 0012).
#[derive(Debug, Clone, FromRow)]
pub struct SamlSpKeyRow {
    /// Row id; its typed form is the KeyInfo `KeyName`.
    pub id: Uuid,
    /// Sealed PKCS#8 DER, RSA-2048.
    pub private_enc: Vec<u8>,
    /// The certificate the IdP must be given, PEM encoded.
    pub cert_pem: String,
    /// When the pair was registered; the console shows it so an operator can tell a key from
    /// last quarter from one uploaded a minute ago.
    pub created_at: OffsetDateTime,
}

/// Lightweight active signing-key metadata for multi-instance cache validation.
#[derive(Debug, Clone, FromRow)]
pub struct SigningKeyMetaRow {
    /// Row id; its typed form is the JWS `kid`.
    pub id: Uuid,
    /// When the key was created.
    pub created_at: OffsetDateTime,
}

/// Public signing-key metadata returned to management endpoints (never holds private key bytes).
#[derive(Debug, Clone, FromRow)]
pub struct SigningKeyDetailRow {
    /// Row id; its typed form is `key_…`.
    pub id: Uuid,
    /// JWS algorithm (`ES256`).
    pub alg: String,
    /// Public JWK.
    pub public_jwk: Value,
    /// Whether this key currently signs new tokens.
    pub is_active: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// When the key stopped being active for signing, if rotated.
    pub rotated_at: Option<OffsetDateTime>,
    /// End of the JWKS verification overlap window, if rotated.
    pub overlap_until: Option<OffsetDateTime>,
    /// Explicit retirement time, if retired.
    pub retired_at: Option<OffsetDateTime>,
}

/// An authorization code, as stored.
#[derive(Debug, Clone, FromRow)]
pub struct AuthCodeRow {
    /// SHA-256 hex of the code.
    pub code_hash: String,
    /// Client row id.
    pub client_id: Uuid,
    /// Account row id.
    pub account_id: Uuid,
    /// Organization row id.
    pub org_id: Uuid,
    /// The redirect URI the code is bound to.
    pub redirect_uri: String,
    /// Granted scopes.
    pub scope: Vec<String>,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    /// `nonce` to echo into the id_token.
    pub nonce: Option<String>,
    /// RFC 8707 resource.
    pub resource: Option<String>,
    /// The BFF session that signed in, when any.
    pub session_id: Option<Uuid>,
    /// DPoP key thumbprint the code is bound to, when the authorize request supplied `dpop_jkt`.
    pub dpop_jkt: Option<String>,
    /// When the user authenticated, echoed as the id_token's `auth_time`.
    pub auth_time: OffsetDateTime,
    /// The authentication context actually achieved ("1" or "2"), emitted as `acr` (R1-05).
    pub acr: Option<String>,
    /// The methods that got there (`{"pwd"}` or `{"pwd","mfa"}`), emitted as `amr`.
    pub amr: Option<Vec<String>>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// When it was redeemed.
    pub consumed_at: Option<OffsetDateTime>,
}

/// A refresh token, as stored.
#[derive(Debug, Clone, FromRow)]
pub struct RefreshRow {
    /// Row id.
    pub id: Uuid,
    /// SHA-256 hex of the token.
    pub token_hash: String,
    /// Client row id.
    pub client_id: Uuid,
    /// Account row id.
    pub account_id: Uuid,
    /// Organization row id.
    pub org_id: Uuid,
    /// Scope.
    pub scope: Vec<String>,
    /// RFC 8707 resource.
    pub resource: Option<String>,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
    /// The token this one replaced.
    pub rotated_from: Option<Uuid>,
    /// The rotation family; every descendant shares it.
    pub family_id: Option<Uuid>,
    /// DPoP key thumbprint this refresh token is bound to, if any.
    pub dpop_jkt: Option<String>,
    /// The SSO session that created the token; `None` for rows issued before tenant_51 or by a
    /// flow with no session.
    pub session_id: Option<Uuid>,
    /// The original authentication instant, for the refreshed id_token.
    pub auth_time: OffsetDateTime,
    /// Issuance time, reported by introspection as `iat`.
    pub created_at: OffsetDateTime,
}

/// A stored pushed authorization request (RFC 9126).
#[derive(Debug, Clone, FromRow)]
pub struct ParRow {
    /// The client row the request was pushed for.
    pub client_id: Uuid,
    /// The validated authorize parameters.
    pub params: Value,
    /// Expiry.
    pub expires_at: OffsetDateTime,
    /// When it was redeemed.
    pub consumed_at: Option<OffsetDateTime>,
}

/// A short-lived email verification code in `tenant.verification_codes`.
///
/// Only the SHA-256 hex of the code is stored; the row is single-use through `consumed_at`, and
/// `attempts` is the brute-force guard.
#[derive(Debug, Clone, FromRow)]
pub struct VerificationRow {
    /// Row id.
    pub id: Uuid,
    /// `sign_up` | `sign_in` | `password_reset`.
    pub purpose: String,
    /// The normalised (trimmed, lowercase) email address.
    pub identifier: String,
    /// SHA-256 hex of the code.
    pub code_hash: String,
    /// Failed verification attempts so far.
    pub attempts: i32,
    /// When the code stops being accepted.
    pub expires_at: OffsetDateTime,
    /// When it was successfully redeemed.
    pub consumed_at: Option<OffsetDateTime>,
    /// When it was issued.
    pub created_at: OffsetDateTime,
}

/// A sign-in session in `tenant.sessions`.
///
/// `issued_at` is the authentication instant (`auth_time`); `last_seen_at` is the last time an
/// authorize request reused the session, which is what `prompt`/`max_age` mean. The `ip` column
/// exists in the schema but is not read here: sqlx needs the `ipnetwork` feature to decode `inet`.
#[derive(Debug, Clone, FromRow)]
pub struct SessionRow {
    /// Row id, carried as `ses_…` on the API and inside the SSO cookie.
    pub id: Uuid,
    /// The account that signed in.
    pub account_id: Uuid,
    /// The client that established the session, when known.
    pub client_id: Option<Uuid>,
    /// The authentication instant.
    pub issued_at: OffsetDateTime,
    /// When the session stops being usable.
    pub expires_at: OffsetDateTime,
    /// Revocation instant (`logout`, an admin revoke, or an account disable).
    pub revoked_at: Option<OffsetDateTime>,
    /// Last authorize or account request that reused it.
    pub last_seen_at: OffsetDateTime,
    /// Sliding inactivity deadline, always `<= expires_at`.
    pub idle_expires_at: OffsetDateTime,
    /// The browser's `User-Agent`, for the sessions list.
    pub user_agent: Option<String>,
}

impl SessionRow {
    /// The session's typed id.
    pub fn session_id(&self) -> monaca_types::SessionId {
        monaca_types::SessionId::from_uuid(self.id)
    }

    /// Whether the row is still usable at `now` given `idle_timeout_secs`.
    pub fn is_active(&self, now: OffsetDateTime, idle_timeout_secs: i32) -> bool {
        let idle_deadline =
            self.last_seen_at + time::Duration::seconds(i64::from(idle_timeout_secs.max(1)));
        self.revoked_at.is_none()
            && self.expires_at > now
            && self.idle_expires_at > now
            && idle_deadline > now
    }

    /// Whether an unrevoked, non-absolutely-expired session has passed its idle deadline.
    pub fn is_idle_expired(&self, now: OffsetDateTime, idle_timeout_secs: i32) -> bool {
        self.revoked_at.is_none()
            && self.expires_at > now
            && !self.is_active(now, idle_timeout_secs)
    }
}

/// A WebAuthn credential in `tenant.credentials` with `kind = 'passkey'`.
///
/// `secret_enc` is the COSE public key sealed by the caller, like every other credential blob;
/// `credential_id` is the raw (not base64url) id the authenticator chose.
#[derive(Debug, Clone, FromRow)]
pub struct PasskeyRow {
    /// Row id, exposed as `pky_…`.
    pub id: Uuid,
    /// The account the passkey belongs to.
    pub account_id: Uuid,
    /// Raw credential id reported as `rawId` by the browser.
    pub credential_id: Vec<u8>,
    /// Sealed COSE public key.
    pub secret_enc: Vec<u8>,
    /// The last accepted signature counter; `0` means the authenticator does not count.
    pub sign_count: i64,
    /// Transport hints (`usb`, `nfc`, `ble`, `internal`, `hybrid`).
    pub transports: Vec<String>,
    /// User-chosen label.
    pub name: Option<String>,
    /// The authenticator's model id, when it reported one.
    pub aaguid: Option<Uuid>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last successful assertion.
    pub last_used_at: Option<OffsetDateTime>,
}

impl PasskeyRow {
    /// The passkey's typed id.
    pub fn passkey_id(&self) -> monaca_types::PasskeyId {
        monaca_types::PasskeyId::from_uuid(self.id)
    }
}

/// An agent row.
#[derive(Debug, Clone, FromRow)]
pub struct AgentRow {
    /// `agents.id`.
    pub id: Uuid,
    /// Unique within the org.
    pub name: String,
    /// Free-form description.
    pub description: String,
    /// The account the agent acts for.
    pub owner_account_id: Uuid,
    /// `active` | `disabled`.
    pub state: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl AgentRow {
    /// The agent's typed id.
    pub fn agent_id(&self) -> AgentId {
        AgentId::from_uuid(self.id)
    }
}

/// An agent key row.
#[derive(Debug, Clone, FromRow)]
pub struct AgentKeyRow {
    /// `agent_keys.id`.
    pub id: Uuid,
    /// Owning agent.
    pub agent_id: Uuid,
    /// The registered public JWK.
    pub public_jwk: Value,
    /// Client-chosen key id.
    pub kid: String,
    /// SHA-256 hex of the canonical JWK (RFC 7638).
    pub fingerprint: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
}

/// A grant row.
#[derive(Debug, Clone, FromRow)]
pub struct GrantRow {
    /// `grants.id`.
    pub id: Uuid,
    /// The agent the grant is for.
    pub agent_id: Uuid,
    /// The delegating account.
    pub account_id: Uuid,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// The only `aud` this grant authorizes.
    pub resource: String,
    /// Extra constraints (unused in M0).
    pub constraints: Value,
    /// Expiry, if any.
    pub expires_at: Option<OffsetDateTime>,
    /// Revocation time.
    pub revoked_at: Option<OffsetDateTime>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Who created it (`acc_…` or `cli_…`).
    pub created_by: Uuid,
}

impl GrantRow {
    /// The grant's typed id.
    pub fn grant_id(&self) -> GrantId {
        GrantId::from_uuid(self.id)
    }
}

/// The filters `GET /v1/audit` and `GET /v1/orgs/{org}/audit` accept (§6.2).
///
/// Every field is independent; the query ANDs the ones that are present. `action` is exact,
/// `action_prefix` is an anchored prefix, `actor` matches any actor in the chain and `subject`
/// matches either `subject.id` (`subject_ref`) or `subject.type` (`subject_type`).
#[derive(Debug, Clone, Default)]
pub struct AuditFilter<'a> {
    /// Return rows with `seq < before`.
    pub before: Option<i64>,
    /// Exact action.
    pub action: Option<&'a str>,
    /// Anchored action prefix, such as `account.`.
    pub action_prefix: Option<&'a str>,
    /// Any actor in the chain with this typed id.
    pub actor: Option<&'a str>,
    /// The exact `subject.id` or `subject.type` string.
    pub subject: Option<&'a str>,
    /// Inclusive lower time bound.
    pub from: Option<OffsetDateTime>,
    /// Exclusive upper time bound.
    pub to: Option<OffsetDateTime>,
    /// Grant the action was authorized by.
    pub grant_id: Option<Uuid>,
    /// Token `jti`.
    pub jti: Option<Uuid>,
}

/// A stored audit row, chain fields included.
#[derive(Debug, Clone, FromRow)]
pub struct AuditRow {
    /// Identity sequence, 1-based per chain.
    pub seq: i64,
    /// `evt_…`.
    pub id: Uuid,
    /// Event time.
    pub at: OffsetDateTime,
    /// Dotted verb.
    pub action: String,
    /// Actor chain JSON.
    pub actor_chain: Value,
    /// Subject type.
    pub subject_type: String,
    /// Subject id, when it is a UUID.
    pub subject_id: Option<Uuid>,
    /// The exact `subject.id` string as hashed.
    pub subject_ref: Option<String>,
    /// `allow` | `deny` | `info`.
    pub decision: String,
    /// Grant the action was authorized by.
    pub grant_id: Option<Uuid>,
    /// Token `jti`.
    pub jti: Option<Uuid>,
    /// Event payload.
    pub payload: Value,
    /// Previous digest.
    pub prev_hash: Vec<u8>,
    /// This row's digest.
    pub hash: Vec<u8>,
}

impl AuditRow {
    /// Rebuild the [`AuditEvent`] the row was hashed from — §8.2.
    ///
    /// This is the **only** place a row becomes an event. Verification and export both call it, so
    /// the bytes an export publishes and the bytes the verifier recomputes cannot drift apart; two
    /// hand-written copies would, and the failure would look like a broken chain rather than like a
    /// bug in the export.
    ///
    /// `subject_ref` is the authority for `subject.id`, not the `subject_id` uuid column: the ref is
    /// the exact string that was hashed, and the uuid exists for indexing. `actor_chain` is stored
    /// as JSON, so a row whose JSON no longer parses degrades to an empty chain — which
    /// [`AuditEvent::validate`] and the hash comparison both reject, rather than silently hashing
    /// something else.
    pub fn stored_event(&self) -> StoredEvent {
        let event = AuditEvent {
            id: monaca_types::EventId::from_uuid(self.id),
            at: self.at,
            action: self.action.clone(),
            actor_chain: serde_json::from_value(self.actor_chain.clone()).unwrap_or_default(),
            subject: AuditSubject {
                subject_type: subject_type_from_str(&self.subject_type),
                id: self.subject_ref.clone(),
            },
            decision: decision_from_str(&self.decision),
            grant_id: self.grant_id.map(GrantId::from_uuid),
            jti: self.jti,
            payload: self.payload.clone(),
        };
        let chain = ChainFields {
            seq: self.seq,
            prev_hash: to_array(&self.prev_hash),
            hash: to_array(&self.hash),
        };
        StoredEvent::new(event, chain)
    }
}

fn subject_uuid(id: Option<&str>) -> Option<Uuid> {
    let raw = id?;
    let (_, suffix) = raw.split_once('_')?;
    monaca_types::decode_suffix(suffix).ok()
}

/// Map PostgreSQL `unique_violation` (23505) to the "already taken" answer (§6.1).
///
/// The unique indexes are the authority on uniqueness, so the constraint — not a prior SELECT — is
/// what decides; this keeps two concurrent claims from both succeeding. `entity` names the value
/// the caller tried to claim, e.g. `username` or `email`.
pub(crate) fn unique_conflict(err: sqlx::Error, entity: &'static str) -> StoreError {
    if let sqlx::Error::Database(ref db) = err
        && db.code().as_deref() == Some("23505")
    {
        return StoreError::AlreadyExists { entity };
    }
    StoreError::Database(err.to_string())
}

/// Read the usage counters inside the caller's transaction, so the quota fields, today's activity
/// and the timestamp are one snapshot.
async fn usage_snapshot(conn: &mut PgConnection) -> Result<UsageSummaryRow, StoreError> {
    Ok(sqlx::query_as::<_, UsageSummaryRow>(
        "SELECT u.accounts_used, u.max_accounts, u.max_clients, u.updated_at,
                to_char((now() AT TIME ZONE 'UTC')::date, 'YYYY-MM-DD') AS today,
                (SELECT count(*) FROM tenant.usage_daily d
                 WHERE d.day = (now() AT TIME ZONE 'UTC')::date) AS active_today,
                (SELECT coalesce(sum(d.logins), 0)::bigint FROM tenant.usage_daily d
                 WHERE d.day = (now() AT TIME ZONE 'UTC')::date) AS logins_today
         FROM tenant.usage_counters u
         WHERE u.singleton",
    )
    .fetch_one(&mut *conn)
    .await?)
}

/// Serialize changes that can reduce the active tenant administrator count.
///
/// PostgreSQL advisory locks are scoped to one database, which matches the tenant pool's unit of
/// isolation. The shared key serializes account suspension and deletion decisions.
async fn lock_tenant_admin_changes(conn: &mut PgConnection) -> Result<(), StoreError> {
    sqlx::query("SELECT pg_advisory_xact_lock(1400132181, 84262)")
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn active_tenant_admin_count(conn: &mut PgConnection) -> Result<i64, StoreError> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM tenant.accounts
         WHERE is_tenant_admin AND state = 'active'",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(count)
}

/// One configured rate-limit layer (§6.2).
#[derive(Debug, Clone, FromRow)]
pub struct RateLimitRow {
    /// Row id.
    pub id: Uuid,
    /// `authorize` | `token` | `userinfo` | `management` | `sms`.
    pub endpoint: String,
    /// The protocol client id for a per-client layer; `None` for the tenant-wide layer.
    pub client_id: Option<String>,
    /// Requests allowed per window.
    pub limit_count: i32,
    /// Window length in seconds.
    pub window_secs: i32,
}

const AUDIT_PAGE_PREDICATE: &str = "($1::bigint IS NULL OR seq < $1)
               AND ($2::text IS NULL OR action = $2)
               AND ($3::text IS NULL OR action LIKE $3 || '%' ESCAPE '!')
               AND ($4::text IS NULL OR actor_chain @> jsonb_build_array(jsonb_build_object('id', $4)))
               AND ($5::text IS NULL OR subject_ref = $5 OR subject_type = $5)
               AND ($6::timestamptz IS NULL OR at >= $6)
               AND ($7::timestamptz IS NULL OR at < $7)
               AND ($8::uuid IS NULL OR grant_id = $8)
               AND ($9::uuid IS NULL OR jti = $9)";
const AUDIT_VERIFY_PAGE_SIZE: i64 = 128;

impl Store {
    // ---------------------------------------------------------------- accounts

    /// Create an account with its identifiers and an optional password, atomically.
    ///
    /// The email row is always written; `username` is a second sign-in identifier and is stored
    /// lowercased, matching the case-insensitive unique index from schema version 7.
    pub async fn create_account(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        email: &str,
        display_name: &str,
        password_phc: Option<&str>,
        is_tenant_admin: bool,
        username: Option<&str>,
        username_display: Option<&str>,
        locale: Option<&str>,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .create_account_tx(
                &mut tx,
                tenant,
                account_id,
                email,
                display_name,
                password_phc,
                is_tenant_admin,
                username,
                username_display,
                locale,
                true,
            )
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Create an account whose email address still needs independent verification.
    ///
    /// Phone-first registration proves the phone number only. The optional email supplied in that
    /// flow must not become an invitation or domain-membership credential until an email code is
    /// redeemed.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_account_with_unverified_email(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        email: &str,
        display_name: &str,
        password_phc: Option<&str>,
        is_tenant_admin: bool,
        username: Option<&str>,
        username_display: Option<&str>,
        locale: Option<&str>,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .create_account_tx(
                &mut tx,
                tenant,
                account_id,
                email,
                display_name,
                password_phc,
                is_tenant_admin,
                username,
                username_display,
                locale,
                false,
            )
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// The same inserts on a caller's transaction.
    ///
    /// Split out so a caller can commit the account together with its audit event: a row whose
    /// creation nobody can account for is the state P1-8 describes, and a warning in a log is not
    /// a record. The caller owns the transaction, so this never commits or rolls back.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_account_tx(
        &self,
        tx: &mut PgConnection,
        tenant: &TenantRow,
        account_id: AccountId,
        email: &str,
        display_name: &str,
        password_phc: Option<&str>,
        is_tenant_admin: bool,
        username: Option<&str>,
        username_display: Option<&str>,
        locale: Option<&str>,
        email_verified: bool,
    ) -> Result<AccountRow, StoreError> {
        // The tenant is part of the signature so callers read the same way whether they hold a
        // transaction or not; the row, quota and identifiers all live in that tenant's schema.
        let _ = tenant;
        // The quota check and the increment are one row-level update, so concurrent creations on
        // different instances serialize on the counter instead of each counting a stale snapshot.
        let allowed: Option<(i64,)> = sqlx::query_as(
            "UPDATE tenant.usage_counters
             SET accounts_used = accounts_used + 1, updated_at = now()
             WHERE singleton AND (max_accounts IS NULL OR accounts_used < max_accounts)
             RETURNING accounts_used",
        )
        .fetch_optional(&mut *tx)
        .await?;
        if allowed.is_none() {
            // No rollback here: the caller owns the transaction and dropping it rolls back.
            return Err(StoreError::QuotaExceeded);
        }

        let row = sqlx::query_as::<_, AccountRow>(
            "INSERT INTO tenant.accounts
               (id, primary_email, display_name, state, is_tenant_admin, locale,
                password_changed_at)
             VALUES ($1,$2,$3,'active',$4,$5, now())
             RETURNING id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at",
        )
        .bind(account_id.uuid())
        .bind(email)
        .bind(display_name)
        .bind(is_tenant_admin)
        .bind(locale)
        .fetch_one(&mut *tx)
        .await
        // A duplicate email is a normal outcome for a sync (the IdP re-sends a user), not a server
        // fault. Without this it surfaced as `Database` and every caller answered 500 — the SCIM
        // probe caught it as a duplicate `userName` returning 500 instead of 409.
        .map_err(|err| unique_conflict(err, "account"))?;

        let verified_at = email_verified.then_some(OffsetDateTime::now_utc());
        sqlx::query(
            "INSERT INTO tenant.account_identifiers (id, account_id, kind, value, verified_at)
             VALUES ($1,$2,'email',$3,$4)",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(email)
        .bind(verified_at)
        .execute(&mut *tx)
        .await?;

        if let Some(username) = username {
            sqlx::query(
                "INSERT INTO tenant.account_identifiers (id, account_id, kind, value, display_value)
                 VALUES ($1,$2,'username',$3,$4)",
            )
            .bind(Uuid::now_v7())
            .bind(account_id.uuid())
            .bind(username)
            .bind(username_display)
            .execute(&mut *tx)
            .await
            .map_err(|err| unique_conflict(err, "username"))?;
        }

        if let Some(phc) = password_phc {
            sqlx::query(
                "INSERT INTO tenant.credentials (id, account_id, kind, secret_enc)
                 VALUES ($1,$2,'password',$3)",
            )
            .bind(Uuid::now_v7())
            .bind(account_id.uuid())
            .bind(phc.as_bytes())
            .execute(&mut *tx)
            .await?;
        }

        Ok(row)
    }

    /// Create an account and append its audit event in one transaction.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_account_audited(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        email: &str,
        display_name: &str,
        password_phc: Option<&str>,
        is_tenant_admin: bool,
        username: Option<&str>,
        username_display: Option<&str>,
        locale: Option<&str>,
        event: &monaca_audit::AuditEvent,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .create_account_tx(
                &mut tx,
                tenant,
                account_id,
                email,
                display_name,
                password_phc,
                is_tenant_admin,
                username,
                username_display,
                locale,
                true,
            )
            .await?;
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// The usage counters and quota for one snapshot.
    pub async fn usage_summary(&self, tenant: &TenantRow) -> Result<UsageSummaryRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = usage_snapshot(&mut *tx).await?;
        tx.rollback().await?;
        Ok(row)
    }

    /// Replace the account quota (`None` clears it) and return the new snapshot.
    pub async fn set_account_quota(
        &self,
        tenant: &TenantRow,
        max_accounts: Option<i64>,
    ) -> Result<UsageSummaryRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "UPDATE tenant.usage_counters
             SET max_accounts = $1, updated_at = now()
             WHERE singleton",
        )
        .bind(max_accounts)
        .execute(&mut *tx)
        .await?;
        let row = usage_snapshot(&mut *tx).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Replace the client quota (`None` clears it) and return the new snapshot.
    pub async fn set_client_quota(
        &self,
        tenant: &TenantRow,
        max_clients: Option<i64>,
    ) -> Result<UsageSummaryRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "UPDATE tenant.usage_counters
             SET max_clients = $1, updated_at = now()
             WHERE singleton",
        )
        .bind(max_clients)
        .execute(&mut *tx)
        .await?;
        let row = usage_snapshot(&mut *tx).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// The tenant's dynamic-client-registration policy.
    pub async fn dcr_policy(&self, tenant: &TenantRow) -> Result<DcrPolicyRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DcrPolicyRow>(
            "SELECT require_initial_access_token
             FROM tenant.dcr_policy WHERE singleton",
        )
        .fetch_one(&pool)
        .await?)
    }

    /// Change the DCR Initial Access Token requirement; `None` leaves it alone.
    pub async fn update_dcr_policy(
        &self,
        tenant: &TenantRow,
        require_initial_access_token: Option<bool>,
    ) -> Result<DcrPolicyRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DcrPolicyRow>(
            "UPDATE tenant.dcr_policy
             SET require_initial_access_token =
                   COALESCE($1, require_initial_access_token),
                 updated_at = now()
             WHERE singleton
             RETURNING require_initial_access_token",
        )
        .bind(require_initial_access_token)
        .fetch_one(&pool)
        .await?)
    }

    /// An account by id.
    pub async fn account_by_id(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<AccountRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountRow>(
            "SELECT id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at
             FROM tenant.accounts WHERE id = $1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?)
    }

    /// The liveness of an account token in one primary-key read.
    ///
    /// The two revocation questions are `EXISTS` subqueries on their own primary keys, so the
    /// statement stays a narrow one-row read; it replaces the separate account and session
    /// lookups a request used to make.
    pub async fn account_liveness(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        session_id: Option<Uuid>,
        jti: Option<Uuid>,
    ) -> Result<Option<AccountLivenessRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountLivenessRow>(
            "SELECT a.primary_email, a.display_name, a.avatar_url, a.state, a.is_tenant_admin,
                    CASE WHEN a.is_tenant_admin THEN 3 ELSE COALESCE((
                        SELECT max(CASE
                            WHEN 'monaca:admin' = ANY(r.permissions) THEN 3
                            WHEN 'management:write' = ANY(r.permissions) THEN 2
                            WHEN 'management:read' = ANY(r.permissions) THEN 1
                            ELSE 0 END)
                        FROM tenant.account_roles ar
                        JOIN tenant.roles r ON r.id = ar.role_id
                        WHERE ar.account_id = a.id
                    ), 0) END AS management_level,
                    ($2::uuid IS NULL OR EXISTS (
                        SELECT 1 FROM tenant.sessions s
                        CROSS JOIN tenant.sign_in_experience sie
                        WHERE sie.singleton
                          AND s.id = $2
                          AND s.revoked_at IS NULL
                          AND s.expires_at > now()
                          AND s.idle_expires_at > now()
                          AND s.last_seen_at + (sie.session_idle_timeout_secs::bigint * interval '1 second') > now()
                    )) AS session_live,
                    ($3::uuid IS NOT NULL AND EXISTS (
                        SELECT 1 FROM tenant.revoked_access_tokens r WHERE r.jti = $3
                    )) AS token_revoked
             FROM tenant.accounts a WHERE a.id = $1",
        )
        .bind(account_id.uuid())
        .bind(session_id)
        .bind(jti)
        .fetch_optional(&pool)
        .await?)
    }

    /// An account's stored language, if it set one.
    pub async fn account_locale(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT locale FROM tenant.accounts WHERE id = $1")
                .bind(account_id.uuid())
                .fetch_optional(&pool)
                .await?;
        Ok(row.and_then(|(locale,)| locale))
    }

    /// Replace an account's stored language. `None` clears it and returns to the tenant default.
    pub async fn set_account_locale(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        locale: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("UPDATE tenant.accounts SET locale = $2 WHERE id = $1")
            .bind(account_id.uuid())
            .bind(locale)
            .execute(&pool)
            .await?;
        Ok(())
    }

    /// Accounts newest first, optionally filtered by a case-insensitive substring of the email or
    /// display name. `limit` is bounded by the caller.
    pub async fn accounts(
        &self,
        tenant: &TenantRow,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<AccountRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        // A literal `%` or `_` in the search box must not turn into a wildcard.
        let pattern = query.map(|value| {
            format!(
                "%{}%",
                value
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            )
        });
        Ok(sqlx::query_as::<_, AccountRow>(
            "SELECT id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at
             FROM tenant.accounts
             WHERE $1::text IS NULL OR primary_email ILIKE $1 OR display_name ILIKE $1
             ORDER BY created_at DESC, id DESC
             LIMIT $2",
        )
        .bind(pattern.as_deref())
        .bind(limit)
        .fetch_all(&pool)
        .await?)
    }

    /// Change an account's state; false when the row does not exist.
    pub async fn set_account_state(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        state: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result =
            sqlx::query("UPDATE tenant.accounts SET state = $2, updated_at = now() WHERE id = $1")
                .bind(account_id.uuid())
                .bind(state)
                .execute(&pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Apply a profile change and append its event in one transaction.
    ///
    /// Written for the rule in docs/security-review-2026-12-08.md: one request, one event. The
    /// caller decides which fields changed by comparing against the row it read; this method only
    /// applies them, so an unchanged field stays unchanged and one request cannot become two events.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_account_profile_patch(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        display_name: Option<&str>,
        username: Option<(&str, Option<&str>)>,
        avatar_url: Option<Option<&str>>,
        event: &monaca_audit::AuditEvent,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let mut touched = false;
        if let Some(name) = display_name {
            let changed = sqlx::query(
                "UPDATE tenant.accounts SET display_name = $2, updated_at = now() WHERE id = $1",
            )
            .bind(account_id.uuid())
            .bind(name)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
            touched |= changed;
        }
        if let Some((value, display)) = username {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM tenant.account_identifiers
                 WHERE account_id = $1 AND kind = 'username' LIMIT 1",
            )
            .bind(account_id.uuid())
            .fetch_optional(&mut *tx)
            .await?;
            match existing {
                Some((id,)) => {
                    sqlx::query(
                        "UPDATE tenant.account_identifiers
                         SET value = $2, display_value = $3 WHERE id = $1",
                    )
                    .bind(id)
                    .bind(value)
                    .bind(display)
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| unique_conflict(err, "username"))?;
                }
                None => {
                    sqlx::query(
                        "INSERT INTO tenant.account_identifiers
                           (id, account_id, kind, value, display_value)
                         VALUES ($1,$2,'username',$3,$4)",
                    )
                    .bind(Uuid::now_v7())
                    .bind(account_id.uuid())
                    .bind(value)
                    .bind(display)
                    .execute(&mut *tx)
                    .await
                    .map_err(|err| unique_conflict(err, "username"))?;
                }
            }
            touched = true;
        }
        if let Some(url) = avatar_url {
            let changed = sqlx::query(
                "UPDATE tenant.accounts SET avatar_url = $2, updated_at = now() WHERE id = $1",
            )
            .bind(account_id.uuid())
            .bind(url)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
            touched |= changed;
        }

        if !touched {
            // Nothing changed, so nothing is recorded: a trail of "changed X to X" is not a record.
            tx.rollback().await?;
            return Ok(false);
        }
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Change an account's state, cut its live access, and record it — one transaction.
    ///
    /// Suspending an account is the moment a person loses access, so the state change, the session
    /// and refresh-token revocations and the event travel together: a suspended account with live
    /// sessions, or a suspension nobody recorded, are both states this refuses to produce.
    pub async fn set_account_state_audited(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        state: &str,
        revoke_access: bool,
        event: &monaca_audit::AuditEvent,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        if state == "disabled" {
            lock_tenant_admin_changes(&mut *tx).await?;
        }
        let account: Option<(bool, String)> = sqlx::query_as(
            "SELECT is_tenant_admin, state FROM tenant.accounts WHERE id = $1 FOR UPDATE",
        )
        .bind(account_id.uuid())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((is_tenant_admin, current_state)) = account else {
            tx.rollback().await?;
            return Ok(false);
        };
        if is_tenant_admin
            && current_state == "active"
            && state == "disabled"
            && active_tenant_admin_count(&mut *tx).await? <= 1
        {
            tx.rollback().await?;
            return Err(StoreError::LastTenantAdmin);
        }
        sqlx::query("UPDATE tenant.accounts SET state = $2, updated_at = now() WHERE id = $1")
            .bind(account_id.uuid())
            .bind(state)
            .execute(&mut *tx)
            .await?;
        if revoke_access {
            sqlx::query(
                "UPDATE tenant.sessions SET revoked_at = now()
                 WHERE account_id = $1 AND revoked_at IS NULL",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE tenant.refresh_tokens SET revoked_at = now()
                 WHERE account_id = $1 AND revoked_at IS NULL",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            // Authorization codes are one-shot, but an unconsumed code would otherwise remain
            // redeemable after the account is reactivated. Delete it as part of the same state
            // transition rather than relying on the grant path to notice the old state.
            sqlx::query(
                "DELETE FROM tenant.auth_codes
                 WHERE account_id = $1 AND consumed_at IS NULL",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            // An approved device authorization is also a bearer credential. Mark both pending
            // and approved decisions terminal so reactivation cannot resurrect an old approval.
            sqlx::query(
                "UPDATE tenant.device_authorizations
                 SET status = 'denied'
                 WHERE account_id = $1 AND status IN ('pending', 'approved')",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
        }
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Set or clear the owner override on one account. The management API never calls this: the
    /// only route that clears `is_tenant_admin` is the `tenant demote-admin` CLI.
    pub async fn set_tenant_admin(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        is_admin: bool,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.accounts SET is_tenant_admin = $2, updated_at = now() WHERE id = $1",
        )
        .bind(account_id.uuid())
        .bind(is_admin)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The tenant's hosted sign-in switches. The migration seeds the row, so this never creates
    /// one; a missing row is a provisioning bug and surfaces as a database error.
    pub async fn sign_in_experience(
        &self,
        tenant: &TenantRow,
    ) -> Result<SignInExperienceRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SignInExperienceRow>(
            "SELECT sign_up_enabled, password_sign_in_enabled, email_code_sign_in_enabled,
                    phone_sign_in_enabled, passkey_sign_in_enabled, single_sign_on_enabled, mfa_enabled, mfa_policy,
                    mfa_trusted_devices_enabled, mfa_trusted_device_ttl_days, mfa_adaptive,
                    password_min_length, password_min_character_types, password_reject_user_info,
                    password_reject_repetition_and_sequence, password_rejected_words,
                    password_expiry_days, password_history_depth,
                    session_ttl_secs, session_idle_timeout_secs, refresh_token_ttl_secs,
                    sign_up_identifiers, sign_up_email_verification_required, username_case_sensitive,
                    username_min_length, username_max_length, username_allowed_punctuation,
                    username_allow_email_local_part, username_preserve_case,
                    username_reserved_words, sign_up_profile_fields, language,
                    captcha_enabled, captcha_provider, captcha_site_key, captcha_cap_base_url,
                    captcha_secret_enc, captcha_on_sign_in, captcha_on_sign_up,
                    captcha_on_password_reset,
                    login_lockout_threshold, login_lockout_duration_secs, password_reject_breached, updated_at
             FROM tenant.sign_in_experience WHERE singleton",
        )
        .fetch_one(&pool)
        .await?)
    }

    /// Change only the switches the caller named; the others keep their value.
    #[allow(clippy::too_many_arguments)]
    /// Whether this account has ever signed in from `ip` — the risk signal behind R2-04.
    ///
    /// Deliberately a question about a *previous session*, not a score: it is cheap, it is
    /// explainable to the user who was just prompted, and a wrong answer costs one extra prompt
    /// rather than a lockout.
    pub async fn account_seen_from_ip(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        ip: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let (seen,): (bool,) = sqlx::query_as(
            "SELECT EXISTS (
                 SELECT 1 FROM tenant.sessions WHERE account_id = $1 AND ip = $2::inet
             )",
        )
        .bind(account_id.uuid())
        .bind(ip)
        .fetch_one(&pool)
        .await?;
        Ok(seen)
    }

    pub async fn update_sign_in_experience(
        &self,
        tenant: &TenantRow,
        sign_up_enabled: Option<bool>,
        password_sign_in_enabled: Option<bool>,
        email_code_sign_in_enabled: Option<bool>,
        passkey_sign_in_enabled: Option<bool>,
        mfa_enabled: Option<bool>,
        mfa_policy: Option<&str>,
        password_min_length: Option<i32>,
        password_min_character_types: Option<i32>,
        password_reject_user_info: Option<bool>,
        password_reject_repetition_and_sequence: Option<bool>,
        password_reject_breached: Option<bool>,
        password_rejected_words: Option<Vec<String>>,
        session_ttl_secs: Option<i32>,
        session_idle_timeout_secs: Option<i32>,
        refresh_token_ttl_secs: Option<i32>,
        mfa_trusted_devices_enabled: Option<bool>,
        mfa_trusted_device_ttl_days: Option<i32>,
        single_sign_on_enabled: Option<bool>,
        sign_up_identifiers: Option<Vec<String>>,
        sign_up_email_verification_required: Option<bool>,
        username_case_sensitive: Option<bool>,
        username_min_length: Option<i32>,
        username_max_length: Option<i32>,
        username_allowed_punctuation: Option<Vec<String>>,
        username_allow_email_local_part: Option<bool>,
        username_preserve_case: Option<bool>,
        username_reserved_words: Option<Vec<String>>,
        sign_up_profile_fields: Option<Vec<String>>,
        phone_sign_in_enabled: Option<bool>,
        mfa_adaptive: Option<bool>,
        password_expiry_days: Option<i32>,
        password_history_depth: Option<i32>,
    ) -> Result<SignInExperienceRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SignInExperienceRow>(
            "UPDATE tenant.sign_in_experience
             SET sign_up_enabled = COALESCE($1, sign_up_enabled),
                 password_sign_in_enabled = COALESCE($2, password_sign_in_enabled),
                 email_code_sign_in_enabled = COALESCE($3, email_code_sign_in_enabled),
                 passkey_sign_in_enabled = COALESCE($4, passkey_sign_in_enabled),
                 mfa_enabled = COALESCE($5, mfa_enabled),
                 mfa_policy = COALESCE($6, mfa_policy),
                 password_min_length = COALESCE($7, password_min_length),
                 password_min_character_types = COALESCE($8, password_min_character_types),
                 password_reject_user_info = COALESCE($9, password_reject_user_info),
                 password_reject_repetition_and_sequence =
                   COALESCE($10, password_reject_repetition_and_sequence),
                 password_rejected_words = COALESCE($11, password_rejected_words),
                 session_ttl_secs = COALESCE($12, session_ttl_secs),
                 session_idle_timeout_secs = COALESCE($27, session_idle_timeout_secs),
                 refresh_token_ttl_secs = COALESCE($13, refresh_token_ttl_secs),
                 mfa_trusted_devices_enabled = COALESCE($14, mfa_trusted_devices_enabled),
                 mfa_trusted_device_ttl_days = COALESCE($15, mfa_trusted_device_ttl_days),
                 single_sign_on_enabled = COALESCE($16, single_sign_on_enabled),
                 sign_up_identifiers = COALESCE($17, sign_up_identifiers),
                 sign_up_email_verification_required =
                   COALESCE($18, sign_up_email_verification_required),
                 username_case_sensitive = COALESCE($19, username_case_sensitive),
                 username_min_length = COALESCE($20, username_min_length),
                 username_max_length = COALESCE($21, username_max_length),
                 username_allowed_punctuation =
                   COALESCE($23, username_allowed_punctuation),
                 username_allow_email_local_part =
                   COALESCE($24, username_allow_email_local_part),
                 username_preserve_case = COALESCE($25, username_preserve_case),
                 username_reserved_words = COALESCE($26, username_reserved_words),
                 sign_up_profile_fields = COALESCE($22, sign_up_profile_fields),
                 phone_sign_in_enabled = COALESCE($28, phone_sign_in_enabled),
                 password_reject_breached = COALESCE($29, password_reject_breached),
                 mfa_adaptive = COALESCE($30, mfa_adaptive),
                 password_expiry_days = COALESCE($31, password_expiry_days),
                 password_history_depth = COALESCE($32, password_history_depth),
                 updated_at = now()
             WHERE singleton
             RETURNING sign_up_enabled, password_sign_in_enabled, email_code_sign_in_enabled,
                       phone_sign_in_enabled, passkey_sign_in_enabled, single_sign_on_enabled, mfa_enabled, mfa_policy,
                       mfa_trusted_devices_enabled, mfa_trusted_device_ttl_days, mfa_adaptive,
                       password_min_length, password_min_character_types,
                       password_expiry_days, password_history_depth,
                       password_reject_user_info, password_reject_repetition_and_sequence,
                       password_rejected_words, session_ttl_secs, session_idle_timeout_secs,
                       refresh_token_ttl_secs,
                       sign_up_identifiers, sign_up_email_verification_required,
                       username_case_sensitive, username_min_length, username_max_length,
                       username_allowed_punctuation, username_allow_email_local_part,
                       username_preserve_case, username_reserved_words, sign_up_profile_fields,
                       language, captcha_enabled, captcha_provider, captcha_site_key,
                       captcha_cap_base_url, captcha_secret_enc, captcha_on_sign_in,
                       captcha_on_sign_up,
                       captcha_on_password_reset, login_lockout_threshold,
                       login_lockout_duration_secs, password_reject_breached, updated_at",
        )
        .bind(sign_up_enabled)
        .bind(password_sign_in_enabled)
        .bind(email_code_sign_in_enabled)
        .bind(passkey_sign_in_enabled)
        .bind(mfa_enabled)
        .bind(mfa_policy)
        .bind(password_min_length)
        .bind(password_min_character_types)
        .bind(password_reject_user_info)
        .bind(password_reject_repetition_and_sequence)
        .bind(password_rejected_words)
        .bind(session_ttl_secs)
        .bind(refresh_token_ttl_secs)
        .bind(mfa_trusted_devices_enabled)
        .bind(mfa_trusted_device_ttl_days)
        .bind(single_sign_on_enabled)
        .bind(sign_up_identifiers)
        .bind(sign_up_email_verification_required)
        .bind(username_case_sensitive)
        .bind(username_min_length)
        .bind(username_max_length)
        .bind(sign_up_profile_fields)
        .bind(username_allowed_punctuation)
        .bind(username_allow_email_local_part)
        .bind(username_preserve_case)
        .bind(username_reserved_words)
        .bind(session_idle_timeout_secs)
        .bind(phone_sign_in_enabled)
        .bind(password_reject_breached)
        .bind(mfa_adaptive)
        .bind(password_expiry_days)
        .bind(password_history_depth)
        .fetch_one(&pool)
        .await?)
    }

    /// Change only the CAPTCHA and lockout settings the caller named; the others keep their value.
    pub async fn update_sign_in_guardrails(
        &self,
        tenant: &TenantRow,
        patch: &SignInGuardrailsPatch,
    ) -> Result<SignInExperienceRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SignInExperienceRow>(
            "UPDATE tenant.sign_in_experience
             SET captcha_enabled = COALESCE($1, captcha_enabled),
                 captcha_provider = COALESCE($2, captcha_provider),
                 captcha_site_key = CASE WHEN $3 THEN $4 ELSE captcha_site_key END,
                 captcha_cap_base_url = CASE WHEN $5 THEN $6 ELSE captcha_cap_base_url END,
                 captcha_secret_enc = CASE WHEN $7 THEN $8 ELSE captcha_secret_enc END,
                 captcha_on_sign_in = COALESCE($9, captcha_on_sign_in),
                 captcha_on_sign_up = COALESCE($10, captcha_on_sign_up),
                 captcha_on_password_reset = COALESCE($11, captcha_on_password_reset),
                 login_lockout_threshold = COALESCE($12, login_lockout_threshold),
                 login_lockout_duration_secs = COALESCE($13, login_lockout_duration_secs),
                 updated_at = now()
             WHERE singleton
             RETURNING sign_up_enabled, password_sign_in_enabled, email_code_sign_in_enabled,
                       phone_sign_in_enabled, passkey_sign_in_enabled, single_sign_on_enabled, mfa_enabled, mfa_policy,
                       mfa_trusted_devices_enabled, mfa_trusted_device_ttl_days, mfa_adaptive,
                       password_min_length, password_min_character_types,
                       password_expiry_days, password_history_depth,
                       password_reject_user_info, password_reject_repetition_and_sequence,
                       password_rejected_words, session_ttl_secs, session_idle_timeout_secs,
                       refresh_token_ttl_secs,
                       sign_up_identifiers, sign_up_email_verification_required,
                       username_case_sensitive, username_min_length, username_max_length,
                       username_allowed_punctuation, username_allow_email_local_part,
                       username_preserve_case, username_reserved_words, sign_up_profile_fields,
                       language, captcha_enabled, captcha_provider, captcha_site_key,
                       captcha_cap_base_url, captcha_secret_enc, captcha_on_sign_in,
                       captcha_on_sign_up,
                       captcha_on_password_reset, login_lockout_threshold,
                       login_lockout_duration_secs, password_reject_breached, updated_at",
        )
        .bind(patch.captcha_enabled)
        .bind(patch.captcha_provider.as_deref())
        .bind(patch.captcha_site_key.is_some())
        .bind(patch.captcha_site_key.clone().flatten())
        .bind(patch.captcha_cap_base_url.is_some())
        .bind(patch.captcha_cap_base_url.clone().flatten())
        .bind(patch.captcha_secret_enc.is_some())
        .bind(patch.captcha_secret_enc.clone().flatten())
        .bind(patch.captcha_on_sign_in)
        .bind(patch.captcha_on_sign_up)
        .bind(patch.captcha_on_password_reset)
        .bind(patch.login_lockout_threshold)
        .bind(patch.login_lockout_duration_secs)
        .fetch_one(&pool)
        .await?)
    }

    /// Every phrase override the tenant stored, across languages, in a stable order.
    pub async fn sign_in_phrases(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SignInPhraseRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SignInPhraseRow>(
            "SELECT language, phrase_key, value FROM tenant.sign_in_phrases
             ORDER BY language, phrase_key",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Replace one language's overrides and, when named, the tenant's default language — together.
    ///
    /// One transaction because the two writes are one administrative intent: a default language
    /// pointing at a half-written phrase set is worse than either write alone. An empty `entries`
    /// removes the language.
    pub async fn update_sign_in_copy(
        &self,
        tenant: &TenantRow,
        default_language: Option<&str>,
        phrases: Option<(&str, &[(String, String)])>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        if let Some(language) = default_language {
            sqlx::query(
                "UPDATE tenant.sign_in_experience
                 SET language = $1, updated_at = now()
                 WHERE singleton",
            )
            .bind(language)
            .execute(&mut *tx)
            .await?;
        }
        if let Some((language, entries)) = phrases {
            sqlx::query("DELETE FROM tenant.sign_in_phrases WHERE language = $1")
                .bind(language)
                .execute(&mut *tx)
                .await?;
            for (key, value) in entries {
                sqlx::query(
                    "INSERT INTO tenant.sign_in_phrases (language, phrase_key, value, updated_at)
                     VALUES ($1, $2, $3, now())",
                )
                .bind(language)
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    /// The failure counter for one normalised sign-in identifier, when one exists.
    pub async fn login_failure(
        &self,
        tenant: &TenantRow,
        identifier_key: &str,
    ) -> Result<Option<LoginFailureRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, LoginFailureRow>(
            "SELECT failures, locked_until FROM tenant.login_failures
             WHERE identifier_key = $1",
        )
        .bind(identifier_key)
        .fetch_optional(&pool)
        .await?)
    }

    /// Count one wrong password and lock the identifier when it reaches the threshold.
    pub async fn record_login_failure(
        &self,
        tenant: &TenantRow,
        identifier_key: &str,
        threshold: i32,
        duration_secs: i32,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.login_failures (identifier_key, failures, locked_until)
             VALUES ($1, 1,
                     CASE WHEN $2 <= 1
                          THEN now() + make_interval(secs => $3::double precision) END)
             ON CONFLICT (identifier_key) DO UPDATE
             SET failures = tenant.login_failures.failures + 1,
                 locked_until =
                   CASE WHEN tenant.login_failures.failures + 1 >= $2
                        THEN now() + make_interval(secs => $3::double precision)
                        ELSE tenant.login_failures.locked_until END,
                 updated_at = now()",
        )
        .bind(identifier_key)
        .bind(threshold)
        .bind(duration_secs)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Forget an identifier's failures — after a success, or once a lock has expired.
    pub async fn clear_login_failures(
        &self,
        tenant: &TenantRow,
        identifier_key: &str,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("DELETE FROM tenant.login_failures WHERE identifier_key = $1")
            .bind(identifier_key)
            .execute(&pool)
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------- branding

    /// The tenant's optional hosted-page branding. The migration seeds the row.
    pub async fn branding(&self, tenant: &TenantRow) -> Result<BrandingRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, BrandingRow>(
            "SELECT display_name, logo_url, dark_logo_url, favicon_url, primary_color, terms_url,
                    privacy_url, support_email, website_url, custom_css, updated_at
             FROM tenant.branding WHERE singleton",
        )
        .fetch_one(&pool)
        .await?)
    }

    /// Change only the fields the caller named; `None` keeps the current value and `Some("")`
    /// clears it, so an administrator can remove a logo or a legal link without a second endpoint.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_branding(
        &self,
        tenant: &TenantRow,
        display_name: Option<&str>,
        logo_url: Option<&str>,
        dark_logo_url: Option<&str>,
        favicon_url: Option<&str>,
        primary_color: Option<&str>,
        terms_url: Option<&str>,
        privacy_url: Option<&str>,
        support_email: Option<&str>,
        website_url: Option<&str>,
        custom_css: Option<&str>,
    ) -> Result<BrandingRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, BrandingRow>(
            "UPDATE tenant.branding
             SET display_name = CASE WHEN $1 IS NULL THEN display_name
                                     WHEN $1 = '' THEN NULL ELSE $1 END,
                 logo_url = CASE WHEN $2 IS NULL THEN logo_url
                                 WHEN $2 = '' THEN NULL ELSE $2 END,
                 dark_logo_url = CASE WHEN $3 IS NULL THEN dark_logo_url
                                      WHEN $3 = '' THEN NULL ELSE $3 END,
                 favicon_url = CASE WHEN $4 IS NULL THEN favicon_url
                                    WHEN $4 = '' THEN NULL ELSE $4 END,
                 primary_color = CASE WHEN $5 IS NULL THEN primary_color
                                      WHEN $5 = '' THEN NULL ELSE $5 END,
                 terms_url = CASE WHEN $6 IS NULL THEN terms_url
                                  WHEN $6 = '' THEN NULL ELSE $6 END,
                 privacy_url = CASE WHEN $7 IS NULL THEN privacy_url
                                    WHEN $7 = '' THEN NULL ELSE $7 END,
                 support_email = CASE WHEN $8 IS NULL THEN support_email
                                      WHEN $8 = '' THEN NULL ELSE $8 END,
                 website_url = CASE WHEN $9 IS NULL THEN website_url
                                    WHEN $9 = '' THEN NULL ELSE $9 END,
                 custom_css = CASE WHEN $10 IS NULL THEN custom_css
                                   WHEN $10 = '' THEN NULL ELSE $10 END,
                 updated_at = now()
             WHERE singleton
             RETURNING display_name, logo_url, dark_logo_url, favicon_url, primary_color,
                       terms_url, privacy_url, support_email, website_url, custom_css, updated_at",
        )
        .bind(display_name)
        .bind(logo_url)
        .bind(dark_logo_url)
        .bind(favicon_url)
        .bind(primary_color)
        .bind(terms_url)
        .bind(privacy_url)
        .bind(support_email)
        .bind(website_url)
        .bind(custom_css)
        .fetch_one(&pool)
        .await?)
    }

    // ---------------------------------------------------------- message templates

    /// Every built-in row for this tenant, ordered for the console.
    pub async fn builtin_message_templates(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<MessageTemplateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, MessageTemplateRow>(
            "SELECT purpose, locale, channel, subject, body,
                    NULL::timestamptz AS updated_at, true AS builtin
             FROM tenant.message_templates ORDER BY purpose, locale",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Every tenant override for this tenant, ordered for the console.
    pub async fn message_template_overrides(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<MessageTemplateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, MessageTemplateRow>(
            "SELECT purpose, locale, channel, subject, body, updated_at, false AS builtin
             FROM tenant.message_template_overrides ORDER BY purpose, locale",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One locale's built-in copy.
    pub async fn builtin_message_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
    ) -> Result<Option<MessageTemplateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, MessageTemplateRow>(
            "SELECT purpose, locale, channel, subject, body,
                    NULL::timestamptz AS updated_at, true AS builtin
             FROM tenant.message_templates WHERE purpose = $1 AND locale = $2",
        )
        .bind(purpose)
        .bind(locale)
        .fetch_optional(&pool)
        .await?)
    }

    /// One locale's tenant override.
    pub async fn message_template_override(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
    ) -> Result<Option<MessageTemplateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, MessageTemplateRow>(
            "SELECT purpose, locale, channel, subject, body, updated_at, false AS builtin
             FROM tenant.message_template_overrides WHERE purpose = $1 AND locale = $2",
        )
        .bind(purpose)
        .bind(locale)
        .fetch_optional(&pool)
        .await?)
    }

    /// Replace one locale's copy.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_message_template_override(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
        channel: &str,
        subject: &str,
        body: &str,
    ) -> Result<MessageTemplateRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, MessageTemplateRow>(
            "INSERT INTO tenant.message_template_overrides
               (purpose, locale, channel, subject, body)
             VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (purpose, locale) DO UPDATE
             SET channel = EXCLUDED.channel,
                 subject = EXCLUDED.subject,
                 body = EXCLUDED.body,
                 updated_at = now()
             RETURNING purpose, locale, channel, subject, body, updated_at, false AS builtin",
        )
        .bind(purpose)
        .bind(locale)
        .bind(channel)
        .bind(subject)
        .bind(body)
        .fetch_one(&pool)
        .await?)
    }

    /// Drop the tenant override so the built-in copy applies again; `false` when none existed.
    pub async fn delete_message_template_override(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.message_template_overrides WHERE purpose = $1 AND locale = $2",
        )
        .bind(purpose)
        .bind(locale)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove a built-in row. This is the explicit "no copy for this locale" state: a send that
    /// falls through to it fails rather than carrying a placeholder.
    pub async fn delete_builtin_message_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result =
            sqlx::query("DELETE FROM tenant.message_templates WHERE purpose = $1 AND locale = $2")
                .bind(purpose)
                .bind(locale)
                .execute(&pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Re-seed one built-in row from the JSON resources; `false` when the resources have no such
    /// purpose/locale.
    pub async fn restore_builtin_message_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        locale: &str,
    ) -> Result<bool, StoreError> {
        let Some(row) = crate::templates::builtins()
            .into_iter()
            .find(|row| row.purpose == purpose && row.locale == locale)
        else {
            return Ok(false);
        };
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.message_templates (purpose, locale, channel, subject, body)
             VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (purpose, locale) DO UPDATE
             SET channel = EXCLUDED.channel, subject = EXCLUDED.subject, body = EXCLUDED.body",
        )
        .bind(row.purpose)
        .bind(row.locale)
        .bind(row.channel)
        .bind(row.subject)
        .bind(row.body)
        .execute(&pool)
        .await?;
        Ok(true)
    }

    /// The English override for a purpose, for the legacy `/v1/email-templates` view.
    pub async fn email_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
    ) -> Result<Option<MessageTemplateRow>, StoreError> {
        self.message_template_override(tenant, purpose, "en").await
    }

    /// Replace the English override for a purpose.
    pub async fn upsert_email_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        subject: &str,
        body: &str,
    ) -> Result<MessageTemplateRow, StoreError> {
        self.upsert_message_template_override(tenant, purpose, "en", "email", subject, body)
            .await
    }

    /// Drop the English override so the built-in copy applies again; `false` when none existed.
    pub async fn delete_email_template(
        &self,
        tenant: &TenantRow,
        purpose: &str,
    ) -> Result<bool, StoreError> {
        self.delete_message_template_override(tenant, purpose, "en")
            .await
    }

    // ------------------------------------------------------------ delivery connectors

    /// Every configured route for this tenant, one row per channel.
    pub async fn delivery_connectors(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<DeliveryConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeliveryConnectorRow>(
            "SELECT channel, provider, endpoint, from_address, from_name, secret_enc,
                    enabled, updated_at
             FROM tenant.delivery_connector ORDER BY channel",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// The tenant's route for one channel, or `None` while nothing is configured.
    pub async fn delivery_connector(
        &self,
        tenant: &TenantRow,
        channel: &str,
    ) -> Result<Option<DeliveryConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeliveryConnectorRow>(
            "SELECT channel, provider, endpoint, from_address, from_name, secret_enc,
                    enabled, updated_at
             FROM tenant.delivery_connector WHERE channel = $1",
        )
        .bind(channel)
        .fetch_optional(&pool)
        .await?)
    }

    /// Create or replace one channel's route. When `set_secret` is false the stored secret is
    /// preserved, so an endpoint change cannot silently drop authentication; `enabled=None` also
    /// preserves it.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_delivery_connector(
        &self,
        tenant: &TenantRow,
        channel: &str,
        provider: &str,
        endpoint: &str,
        from_address: &str,
        from_name: Option<&str>,
        secret_enc: Option<&[u8]>,
        set_secret: bool,
        enabled: Option<bool>,
    ) -> Result<DeliveryConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeliveryConnectorRow>(
            "INSERT INTO tenant.delivery_connector
               (channel, provider, endpoint, from_address, from_name, secret_enc, enabled)
             VALUES ($1,$2,$3,$4,$5,$6,COALESCE($7,true))
             ON CONFLICT (channel) DO UPDATE
             SET provider = EXCLUDED.provider,
                 endpoint = EXCLUDED.endpoint,
                 from_address = EXCLUDED.from_address,
                 from_name = EXCLUDED.from_name,
                 secret_enc = CASE WHEN $8 THEN EXCLUDED.secret_enc
                                   ELSE tenant.delivery_connector.secret_enc END,
                 enabled = COALESCE($7, tenant.delivery_connector.enabled),
                 updated_at = now()
             RETURNING channel, provider, endpoint, from_address, from_name, secret_enc,
                       enabled, updated_at",
        )
        .bind(channel)
        .bind(provider)
        .bind(endpoint)
        .bind(from_address)
        .bind(from_name)
        .bind(secret_enc.map(<[u8]>::to_vec))
        .bind(enabled)
        .bind(set_secret)
        .fetch_one(&pool)
        .await?)
    }

    /// Remove one channel's route; `false` when there was none. Queued messages stay in the outbox.
    pub async fn delete_delivery_connector(
        &self,
        tenant: &TenantRow,
        channel: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.delivery_connector WHERE channel = $1")
            .bind(channel)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    // ------------------------------------------------------------------ webhooks

    /// Every webhook the tenant configured, oldest first.
    pub async fn webhooks(&self, tenant: &TenantRow) -> Result<Vec<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookRow>(
            "SELECT id, url, events, secret_enc, enabled, created_at, updated_at
             FROM tenant.webhooks ORDER BY created_at, id",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One webhook by its typed id.
    pub async fn webhook(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
    ) -> Result<Option<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookRow>(
            "SELECT id, url, events, secret_enc, enabled, created_at, updated_at
             FROM tenant.webhooks WHERE id = $1",
        )
        .bind(id.uuid())
        .fetch_optional(&pool)
        .await?)
    }

    /// The enabled subscriptions that name `action`.
    ///
    /// Takes the database name rather than a [`TenantRow`] because delivery is triggered from the
    /// audit helpers, including org-chain ones where only the tenant context is in scope.
    pub async fn webhooks_for_event(
        &self,
        db_name: &str,
        action: &str,
    ) -> Result<Vec<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(db_name).await?;
        Ok(sqlx::query_as::<_, WebhookRow>(
            "SELECT id, url, events, secret_enc, enabled, created_at, updated_at
             FROM tenant.webhooks
             WHERE enabled AND $1 = ANY(events)
             ORDER BY created_at, id",
        )
        .bind(action)
        .fetch_all(&pool)
        .await?)
    }

    /// Register a webhook. The caller seals the signing key.
    pub async fn create_webhook(
        &self,
        tenant: &TenantRow,
        url: &str,
        events: &[String],
        secret_enc: &[u8],
    ) -> Result<WebhookRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .create_webhook_tx(&mut tx, WebhookId::new(), url, events, secret_enc)
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// The insert on a caller's transaction, with the id chosen by the caller.
    ///
    /// The id is a parameter because the audit event names it: an event written before the row
    /// exists has to know what it will be called.
    pub async fn create_webhook_tx(
        &self,
        tx: &mut PgConnection,
        id: WebhookId,
        url: &str,
        events: &[String],
        secret_enc: &[u8],
    ) -> Result<WebhookRow, StoreError> {
        Ok(sqlx::query_as::<_, WebhookRow>(
            "INSERT INTO tenant.webhooks (id, url, events, secret_enc)
             VALUES ($1,$2,$3,$4)
             RETURNING id, url, events, secret_enc, enabled, created_at, updated_at",
        )
        .bind(id.uuid())
        .bind(url)
        .bind(events)
        .bind(secret_enc)
        .fetch_one(&mut *tx)
        .await?)
    }

    /// Subscribe an endpoint and append its audit event in one transaction.
    pub async fn create_webhook_audited(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
        url: &str,
        events: &[String],
        secret_enc: &[u8],
        event: &monaca_audit::AuditEvent,
    ) -> Result<WebhookRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .create_webhook_tx(&mut tx, id, url, events, secret_enc)
            .await?;
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Change only the fields the caller named; `None` leaves each value alone.
    pub async fn update_webhook(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
        url: Option<&str>,
        events: Option<&[String]>,
        enabled: Option<bool>,
    ) -> Result<Option<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookRow>(
            "UPDATE tenant.webhooks
             SET url = COALESCE($2, url),
                 events = COALESCE($3, events),
                 enabled = COALESCE($4, enabled),
                 updated_at = now()
             WHERE id = $1
             RETURNING id, url, events, secret_enc, enabled, created_at, updated_at",
        )
        .bind(id.uuid())
        .bind(url)
        .bind(events)
        .bind(enabled)
        .fetch_optional(&pool)
        .await?)
    }

    /// Replace a webhook's sealed signing key; `None` when the row does not exist.
    pub async fn set_webhook_secret(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
        secret_enc: &[u8],
    ) -> Result<Option<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self.set_webhook_secret_tx(&mut tx, id, secret_enc).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Rotate a webhook's secret on a caller's transaction.
    pub async fn set_webhook_secret_tx(
        &self,
        tx: &mut PgConnection,
        id: WebhookId,
        secret_enc: &[u8],
    ) -> Result<Option<WebhookRow>, StoreError> {
        Ok(sqlx::query_as::<_, WebhookRow>(
            "UPDATE tenant.webhooks SET secret_enc = $2, updated_at = now()
             WHERE id = $1
             RETURNING id, url, events, secret_enc, enabled, created_at, updated_at",
        )
        .bind(id.uuid())
        .bind(secret_enc)
        .fetch_optional(&mut *tx)
        .await?)
    }

    /// Rotate a webhook's secret and append the rotation event in one transaction.
    ///
    /// A rotated secret that nobody recorded is indistinguishable from a leak: the operator cannot
    /// say when the old one stopped being valid.
    pub async fn rotate_webhook_secret_audited(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
        secret_enc: &[u8],
        event: &monaca_audit::AuditEvent,
    ) -> Result<Option<WebhookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self.set_webhook_secret_tx(&mut tx, id, secret_enc).await?;
        if row.is_some() {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Delete a webhook and its delivery history; false when it did not exist.
    pub async fn delete_webhook(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let deleted = self.delete_webhook_tx(&mut tx, id).await?;
        tx.commit().await?;
        Ok(deleted)
    }

    /// Delete a webhook on a caller's transaction; false when it did not exist.
    pub async fn delete_webhook_tx(
        &self,
        tx: &mut PgConnection,
        id: WebhookId,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM tenant.webhooks WHERE id = $1")
            .bind(id.uuid())
            .execute(&mut *tx)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete a webhook and append the deletion event in one transaction.
    ///
    /// A subscription that disappears without a record is worse than one that stays: the operator
    /// cannot tell whether it was removed on purpose or never existed.
    pub async fn delete_webhook_audited(
        &self,
        tenant: &TenantRow,
        id: WebhookId,
        event: &monaca_audit::AuditEvent,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let deleted = self.delete_webhook_tx(&mut tx, id).await?;
        if deleted {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(deleted)
    }

    /// Record the outcome of one delivery, after its last attempt.
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub async fn record_webhook_delivery(
        &self,
        db_name: &str,
        delivery_id: Uuid,
        webhook_id: Uuid,
        event: &str,
        status_code: Option<i32>,
        success: bool,
        attempts: i32,
        error: Option<&str>,
        payload: Option<&Value>,
        idempotency_key: &str,
        dead_lettered: bool,
        replay_of: Option<Uuid>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.webhook_deliveries
                (id, webhook_id, event, status_code, success, attempts, error, payload,
                 idempotency_key, dead_lettered_at, replay_of)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,
                     CASE WHEN $10::boolean THEN now() ELSE NULL END,
                     $11)
             ON CONFLICT (webhook_id, idempotency_key) DO UPDATE
               SET status_code = EXCLUDED.status_code,
                   success = EXCLUDED.success,
                   attempts = tenant.webhook_deliveries.attempts + EXCLUDED.attempts,
                   error = EXCLUDED.error,
                   dead_lettered_at = EXCLUDED.dead_lettered_at",
        )
        .bind(delivery_id)
        .bind(webhook_id)
        .bind(event)
        .bind(status_code)
        .bind(success)
        .bind(attempts)
        .bind(error)
        .bind(payload)
        .bind(idempotency_key)
        .bind(dead_lettered)
        .bind(replay_of)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// The most recent deliveries of one webhook, newest first.
    pub async fn webhook_deliveries(
        &self,
        tenant: &TenantRow,
        webhook_id: WebhookId,
        limit: i64,
    ) -> Result<Vec<WebhookDeliveryRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookDeliveryRow>(
            "SELECT id, webhook_id, event, status_code, success, attempts, error, created_at,
                    payload, idempotency_key, dead_lettered_at, replayed_at, replay_of
             FROM tenant.webhook_deliveries
             WHERE webhook_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT $2",
        )
        .bind(webhook_id.uuid())
        .bind(limit)
        .fetch_all(&pool)
        .await?)
    }

    /// The dead letters of one webhook: failed, attempts exhausted, not yet replayed.
    pub async fn webhook_dead_letters(
        &self,
        tenant: &TenantRow,
        webhook_id: WebhookId,
        limit: i64,
    ) -> Result<Vec<WebhookDeliveryRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookDeliveryRow>(
            "SELECT id, webhook_id, event, status_code, success, attempts, error, created_at,
                    payload, idempotency_key, dead_lettered_at, replayed_at, replay_of
             FROM tenant.webhook_deliveries
             WHERE webhook_id = $1
               AND dead_lettered_at IS NOT NULL
               AND replayed_at IS NULL
             ORDER BY created_at DESC, id DESC
             LIMIT $2",
        )
        .bind(webhook_id.uuid())
        .bind(limit)
        .fetch_all(&pool)
        .await?)
    }

    /// One delivery by id, scoped to its webhook so a caller cannot read across subscriptions.
    pub async fn webhook_delivery(
        &self,
        tenant: &TenantRow,
        webhook_id: WebhookId,
        delivery_id: Uuid,
    ) -> Result<Option<WebhookDeliveryRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WebhookDeliveryRow>(
            "SELECT id, webhook_id, event, status_code, success, attempts, error, created_at,
                    payload, idempotency_key, dead_lettered_at, replayed_at, replay_of
             FROM tenant.webhook_deliveries
             WHERE webhook_id = $1 AND id = $2",
        )
        .bind(webhook_id.uuid())
        .bind(delivery_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Mark a delivery as replayed, returning whether it was still unclaimed.
    ///
    /// The `replayed_at IS NULL` predicate is the claim: two concurrent replays of the same
    /// delivery cannot both win, so a double click does not send the event twice.
    pub async fn claim_webhook_replay(
        &self,
        tenant: &TenantRow,
        webhook_id: WebhookId,
        delivery_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let affected = sqlx::query(
            "UPDATE tenant.webhook_deliveries SET replayed_at = $3
             WHERE webhook_id = $1 AND id = $2
               AND replayed_at IS NULL",
        )
        .bind(webhook_id.uuid())
        .bind(delivery_id)
        .bind(now)
        .execute(&pool)
        .await?
        .rows_affected();
        Ok(affected > 0)
    }

    /// An account and its password PHC string, by email (case-insensitive).
    pub async fn account_by_email(
        &self,
        tenant: &TenantRow,
        email: &str,
    ) -> Result<Option<(AccountRow, Option<String>)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let account = sqlx::query_as::<_, AccountRow>(
            "SELECT id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at
             FROM tenant.accounts WHERE lower(primary_email) = lower($1)",
        )
        .bind(email)
        .fetch_optional(&pool)
        .await?;

        let Some(account) = account else {
            return Ok(None);
        };

        let secret: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT secret_enc FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'password' LIMIT 1",
        )
        .bind(account.id)
        .fetch_optional(&pool)
        .await?;

        let phc = secret.and_then(|(bytes,)| String::from_utf8(bytes).ok());
        Ok(Some((account, phc)))
    }

    /// An account and its password PHC string, by sign-in identifier (§6.1).
    ///
    /// The identifier is either an email address or a username. Emails are compared
    /// case-insensitively; a username follows the tenant's policy, which `case_sensitive` carries.
    /// An email always wins: a username may not contain `@` (§6.1), so the two namespaces can only
    /// overlap through data written outside this API, and the email is the safer interpretation.
    pub async fn account_by_identifier(
        &self,
        tenant: &TenantRow,
        identifier: &str,
        case_sensitive: bool,
    ) -> Result<Option<(AccountRow, Option<String>)>, StoreError> {
        if let Some(account) = self.account_by_email(tenant, identifier).await? {
            return Ok(Some(account));
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let account = sqlx::query_as::<_, AccountRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.avatar_url, a.state,
                    a.is_tenant_admin, a.created_at
             FROM tenant.accounts a
             JOIN tenant.account_identifiers i ON i.account_id = a.id
             WHERE i.kind = 'username'
               AND (($2 AND i.value = $1) OR (NOT $2 AND lower(i.value) = lower($1)))
             LIMIT 1",
        )
        .bind(identifier)
        .bind(case_sensitive)
        .fetch_optional(&pool)
        .await?;

        let Some(account) = account else {
            return Ok(None);
        };

        let secret: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT secret_enc FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'password' LIMIT 1",
        )
        .bind(account.id)
        .fetch_optional(&pool)
        .await?;

        let phc = secret.and_then(|(bytes,)| String::from_utf8(bytes).ok());
        Ok(Some((account, phc)))
    }

    /// An account and its password PHC string, by verified phone identifier (§6.1, ADR-0005).
    ///
    /// A phone identifier only exists after an SMS code was redeemed for that exact number, so
    /// there is no unverified state to filter out here.
    pub async fn account_by_phone(
        &self,
        tenant: &TenantRow,
        phone: &str,
    ) -> Result<Option<(AccountRow, Option<String>)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let account = sqlx::query_as::<_, AccountRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.avatar_url, a.state,
                    a.is_tenant_admin, a.created_at
             FROM tenant.accounts a
             JOIN tenant.account_identifiers i ON i.account_id = a.id
             WHERE i.kind = 'phone' AND i.value = $1
             LIMIT 1",
        )
        .bind(phone)
        .fetch_optional(&pool)
        .await?;

        let Some(account) = account else {
            return Ok(None);
        };

        let secret: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT secret_enc FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'password' LIMIT 1",
        )
        .bind(account.id)
        .fetch_optional(&pool)
        .await?;

        let phc = secret.and_then(|(bytes,)| String::from_utf8(bytes).ok());
        Ok(Some((account, phc)))
    }

    /// The account's verified phone number in E.164, if it has one (ADR-0005).
    pub async fn account_phone(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, (String,)>(
            "SELECT value FROM tenant.account_identifiers
             WHERE account_id = $1 AND kind = 'phone' LIMIT 1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?
        .map(|(value,)| value))
    }

    /// Attach a verified phone identifier to an existing account (ADR-0005 §5).
    ///
    /// The caller has already redeemed an SMS code for this exact number, so `verified_at` is
    /// stamped now. The unique `(kind, value)` constraint is what stops two accounts from claiming
    /// one number; a violation surfaces as [`StoreError::AlreadyExists`] so the handler can answer
    /// a problem document instead of a 500.
    pub async fn bind_phone_identifier(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        phone: &str,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM tenant.account_identifiers
             WHERE account_id = $1 AND kind = 'phone' LIMIT 1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?;

        let outcome = match existing {
            Some((id,)) => {
                sqlx::query(
                    "UPDATE tenant.account_identifiers
                     SET value = $2, verified_at = now() WHERE id = $1",
                )
                .bind(id)
                .bind(phone)
                .execute(&pool)
                .await
            }
            None => {
                sqlx::query(
                    "INSERT INTO tenant.account_identifiers
                       (id, account_id, kind, value, verified_at)
                     VALUES ($1,$2,'phone',$3,now())",
                )
                .bind(Uuid::now_v7())
                .bind(account_id.uuid())
                .bind(phone)
                .execute(&pool)
                .await
            }
        };
        match outcome {
            Ok(_) => Ok(()),
            Err(err) => Err(unique_conflict(err, "phone")),
        }
    }

    /// The account's username, if one was set: the preserved display form when the tenant keeps
    /// case, otherwise the normalised identifier.
    pub async fn account_username(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, (String,)>(
            "SELECT COALESCE(display_value, value) FROM tenant.account_identifiers
             WHERE account_id = $1 AND kind = 'username' LIMIT 1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?
        .map(|(value,)| value))
    }

    /// Set or replace the account's username, rejecting one another account already holds.
    ///
    /// Callers pass an already-normalised (lowercased, syntactically valid) username; the unique
    /// index is the authority, so a race between two accounts yields `AlreadyExists` rather than a
    /// duplicate row. `display` keeps the typed case for presentation and is `None` when the
    /// tenant folds the name.
    pub async fn set_username(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        username: &str,
        display: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let existing: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM tenant.account_identifiers
             WHERE account_id = $1 AND kind = 'username' LIMIT 1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&mut *tx)
        .await?;

        match existing {
            Some((id,)) => {
                sqlx::query(
                    "UPDATE tenant.account_identifiers
                     SET value = $2, display_value = $3 WHERE id = $1",
                )
                .bind(id)
                .bind(username)
                .bind(display)
                .execute(&mut *tx)
                .await
                .map_err(|err| unique_conflict(err, "username"))?;
            }
            None => {
                sqlx::query(
                    "INSERT INTO tenant.account_identifiers
                       (id, account_id, kind, value, display_value)
                     VALUES ($1,$2,'username',$3,$4)",
                )
                .bind(Uuid::now_v7())
                .bind(account_id.uuid())
                .bind(username)
                .bind(display)
                .execute(&mut *tx)
                .await
                .map_err(|err| unique_conflict(err, "username"))?;
            }
        }

        tx.commit().await?;
        Ok(())
    }

    /// Replace the account's primary email, in `accounts` and in its email identifier (§6.1).
    ///
    /// Both writes share one transaction so sign-in never sees the old address after the new one is
    /// recorded. The case-insensitive unique index is the authority: a race for an address that just
    /// became free yields `AlreadyExists { entity: "email" }`.
    pub async fn update_primary_email(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        email: &str,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let account = sqlx::query_as::<_, AccountRow>(
            "UPDATE tenant.accounts SET primary_email = $2, updated_at = now()
             WHERE id = $1
             RETURNING id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at",
        )
        .bind(account_id.uuid())
        .bind(email)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "email"))?;

        sqlx::query(
            "UPDATE tenant.account_identifiers SET value = $2, verified_at = now()
             WHERE account_id = $1 AND kind = 'email'",
        )
        .bind(account_id.uuid())
        .bind(email)
        .execute(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "email"))?;

        tx.commit().await?;
        Ok(account)
    }

    /// Every social connector the tenant configured.
    pub async fn social_connectors(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SocialConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialConnectorRow>(
            "SELECT id, connector_id, provider, display_name, enabled, link_policy,
                    authorize_url, token_url, userinfo_url, client_id, client_secret_enc, scopes,
                    created_at
             FROM tenant.social_connectors ORDER BY connector_id",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One connector by its slug.
    pub async fn social_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
    ) -> Result<Option<SocialConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialConnectorRow>(
            "SELECT id, connector_id, provider, display_name, enabled, link_policy,
                    authorize_url, token_url, userinfo_url, client_id, client_secret_enc, scopes,
                    created_at
             FROM tenant.social_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Register a connector; a slug another row holds is `AlreadyExists { entity: "connector" }`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_social_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        provider: &str,
        display_name: &str,
        enabled: bool,
        link_policy: &str,
        authorize_url: &str,
        token_url: &str,
        userinfo_url: &str,
        client_id: &str,
        client_secret_enc: &[u8],
        scopes: &[String],
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<SocialConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, SocialConnectorRow>(
            "INSERT INTO tenant.social_connectors
                (id, connector_id, provider, display_name, enabled, link_policy, authorize_url,
                 token_url, userinfo_url, client_id, client_secret_enc, scopes)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
             RETURNING id, connector_id, provider, display_name, enabled, link_policy,
                       authorize_url, token_url, userinfo_url, client_id, client_secret_enc, scopes,
                       created_at",
        )
        .bind(Uuid::now_v7())
        .bind(connector_id)
        .bind(provider)
        .bind(display_name)
        .bind(enabled)
        .bind(link_policy)
        .bind(authorize_url)
        .bind(token_url)
        .bind(userinfo_url)
        .bind(client_id)
        .bind(client_secret_enc)
        .bind(scopes)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "connector"))?;
        if let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Change the writable half of a connector; absent fields keep their value.
    pub async fn update_social_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        display_name: Option<&str>,
        client_id: Option<&str>,
        client_secret_enc: Option<&[u8]>,
        scopes: Option<&[String]>,
        enabled: Option<bool>,
        link_policy: Option<&str>,
    ) -> Result<Option<SocialConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialConnectorRow>(
            "UPDATE tenant.social_connectors
             SET display_name = COALESCE($2, display_name),
                 client_id = COALESCE($3, client_id),
                 client_secret_enc = COALESCE($4, client_secret_enc),
                 scopes = COALESCE($5, scopes),
                 enabled = COALESCE($6, enabled),
                 link_policy = COALESCE($7, link_policy)
             WHERE connector_id = $1
             RETURNING id, connector_id, provider, display_name, enabled, link_policy,
                       authorize_url, token_url, userinfo_url, client_id, client_secret_enc, scopes,
                       created_at",
        )
        .bind(connector_id)
        .bind(display_name)
        .bind(client_id)
        .bind(client_secret_enc)
        .bind(scopes)
        .bind(enabled)
        .bind(link_policy)
        .fetch_optional(&pool)
        .await?)
    }

    /// Delete a connector, and with it every identity that used it; false when it did not exist.
    /// Delete a connector and record it in one transaction.
    pub async fn delete_social_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = sqlx::query("DELETE FROM tenant.social_connectors WHERE connector_id = $1")
            .bind(connector_id)
            .execute(&mut *tx)
            .await?;
        let deleted = result.rows_affected() > 0;
        if deleted && let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(deleted)
    }

    /// The account a provider subject is linked to.
    pub async fn social_identity_account(
        &self,
        tenant: &TenantRow,
        connector: &str,
        subject: &str,
    ) -> Result<Option<AccountRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.avatar_url, a.state,
                    a.is_tenant_admin, a.created_at
             FROM tenant.accounts a
             JOIN tenant.account_social_identities i ON i.account_id = a.id
             WHERE i.connector = $1 AND i.subject = $2
             LIMIT 1",
        )
        .bind(connector)
        .bind(subject)
        .fetch_optional(&pool)
        .await?)
    }

    /// Link a provider subject to an account.
    ///
    /// The unique constraints are the authority: a subject another account already claimed, or a
    /// second provider for the same account, is `AlreadyExists { entity: "social identity" }`.
    pub async fn link_social_identity(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        connector: &str,
        subject: &str,
        email_at_link: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.account_social_identities
                (id, account_id, connector, subject, email_at_link)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(connector)
        .bind(subject)
        .bind(email_at_link)
        .execute(&pool)
        .await
        .map_err(|err| unique_conflict(err, "social identity"))?;
        Ok(())
    }

    /// Remove one link; false when the account was not connected to that connector.
    pub async fn unlink_social_identity(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        connector: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.account_social_identities
             WHERE account_id = $1 AND connector = $2",
        )
        .bind(account_id.uuid())
        .bind(connector)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The account's linked providers, with the display names the account page shows.
    pub async fn social_identities(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<SocialIdentityRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialIdentityRow>(
            "SELECT i.connector, c.display_name, i.subject, i.email_at_link, i.created_at AS linked_at
             FROM tenant.account_social_identities i
             JOIN tenant.social_connectors c ON c.connector_id = i.connector
             WHERE i.account_id = $1
             ORDER BY i.connector",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Mint a single-use `state` the provider will echo back; returns the uuid to send.
    pub async fn insert_social_state(
        &self,
        tenant: &TenantRow,
        connector: &str,
        purpose: &str,
        interaction_id: Option<&str>,
        account_id: Option<Uuid>,
        code_verifier_enc: Option<&[u8]>,
        nonce: Option<&str>,
        expires_at: OffsetDateTime,
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenant.social_states
                (id, connector, purpose, interaction_id, account_id, code_verifier_enc, nonce,
                 expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(id)
        .bind(connector)
        .bind(purpose)
        .bind(interaction_id)
        .bind(account_id)
        .bind(code_verifier_enc)
        .bind(nonce)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(id)
    }

    /// Redeem a `state`: only an unconsumed, unexpired row is returned, and it is consumed in the
    /// same statement so two callbacks cannot both proceed.
    pub async fn take_social_state(
        &self,
        tenant: &TenantRow,
        state_id: Uuid,
    ) -> Result<Option<SocialStateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialStateRow>(
            "UPDATE tenant.social_states SET consumed_at = now()
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()
             RETURNING connector, purpose, interaction_id, account_id, code_verifier_enc, nonce",
        )
        .bind(state_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Mint a pending link confirmation; returns the opaque token the page presents.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_social_link_request(
        &self,
        tenant: &TenantRow,
        connector: &str,
        subject: &str,
        email: &str,
        account_id: Uuid,
        interaction_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenant.social_link_requests
                (id, connector, subject, email, account_id, interaction_id, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(id)
        .bind(connector)
        .bind(subject)
        .bind(email)
        .bind(account_id)
        .bind(interaction_id)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(id)
    }

    /// Read a link confirmation without consuming it, for the page's prompt.
    pub async fn social_link_request(
        &self,
        tenant: &TenantRow,
        token: Uuid,
    ) -> Result<Option<SocialLinkRequestRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialLinkRequestRow>(
            "SELECT id, connector, subject, email, account_id, interaction_id, expires_at
             FROM tenant.social_link_requests
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(token)
        .fetch_optional(&pool)
        .await?)
    }

    /// Redeem a link confirmation once.
    pub async fn take_social_link_request(
        &self,
        tenant: &TenantRow,
        token: Uuid,
    ) -> Result<Option<SocialLinkRequestRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SocialLinkRequestRow>(
            "UPDATE tenant.social_link_requests SET consumed_at = now()
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()
             RETURNING id, connector, subject, email, account_id, interaction_id, expires_at",
        )
        .bind(token)
        .fetch_optional(&pool)
        .await?)
    }

    // ------------------------------------------------------------- enterprise SSO

    /// Every SSO connector the tenant configured, ordered by slug.
    pub async fn sso_connectors(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SsoConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SsoConnectorRow>(
            "SELECT id, connector_id, display_name, issuer, authorize_url, token_url, userinfo_url,
                    client_id, client_secret_enc, scopes, email_domains, created_at
             FROM tenant.sso_connectors ORDER BY connector_id",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One SSO connector by its slug.
    pub async fn sso_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
    ) -> Result<Option<SsoConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SsoConnectorRow>(
            "SELECT id, connector_id, display_name, issuer, authorize_url, token_url, userinfo_url,
                    client_id, client_secret_enc, scopes, email_domains, created_at
             FROM tenant.sso_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// The connector that owns `domain` — the routing lookup of §6.1.
    pub async fn sso_connector_for_domain(
        &self,
        tenant: &TenantRow,
        domain: &str,
    ) -> Result<Option<SsoConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SsoConnectorRow>(
            "SELECT id, connector_id, display_name, issuer, authorize_url, token_url, userinfo_url,
                    client_id, client_secret_enc, scopes, email_domains, created_at
             FROM tenant.sso_connectors WHERE $1 = ANY(email_domains) LIMIT 1",
        )
        .bind(domain)
        .fetch_optional(&pool)
        .await?)
    }

    /// Register an SSO connector; a slug another row holds is `AlreadyExists { entity: "sso
    /// connector" }`, and a domain another connector owns is `AlreadyExists { entity: "sso email
    /// domain" }`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_sso_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        display_name: &str,
        issuer: &str,
        authorize_url: &str,
        token_url: &str,
        userinfo_url: &str,
        client_id: &str,
        client_secret_enc: &[u8],
        scopes: &[String],
        email_domains: &[String],
    ) -> Result<SsoConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        // The slug is checked before the domains so re-posting an existing connector reports the
        // connector, even when its body also repeats the domains that connector already owns.
        let existing: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.sso_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&mut *tx)
        .await?;
        if existing.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso connector",
            });
        }
        let taken: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.sso_connectors
             WHERE email_domains && $1 LIMIT 1",
        )
        .bind(email_domains)
        .fetch_optional(&mut *tx)
        .await?;
        if taken.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso email domain",
            });
        }
        // SAML and OIDC connectors share the routing namespace: a slug or a domain may belong to
        // only one of them, or the hosted page could not tell which protocol to start.
        let saml_slug: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.saml_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&mut *tx)
        .await?;
        if saml_slug.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso connector",
            });
        }
        let saml_domain: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.saml_connectors
             WHERE email_domains && $1 LIMIT 1",
        )
        .bind(email_domains)
        .fetch_optional(&mut *tx)
        .await?;
        if saml_domain.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso email domain",
            });
        }
        let row = sqlx::query_as::<_, SsoConnectorRow>(
            "INSERT INTO tenant.sso_connectors
                (id, connector_id, display_name, issuer, authorize_url, token_url, userinfo_url,
                 client_id, client_secret_enc, scopes, email_domains)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
             RETURNING id, connector_id, display_name, issuer, authorize_url, token_url,
                       userinfo_url, client_id, client_secret_enc, scopes, email_domains, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(connector_id)
        .bind(display_name)
        .bind(issuer)
        .bind(authorize_url)
        .bind(token_url)
        .bind(userinfo_url)
        .bind(client_id)
        .bind(client_secret_enc)
        .bind(scopes)
        .bind(email_domains)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "sso connector"))?;
        tx.commit().await?;
        Ok(row)
    }

    /// Delete an SSO connector and its pending states; false when it did not exist.
    pub async fn delete_sso_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.sso_connectors WHERE connector_id = $1")
            .bind(connector_id)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    // ------------------------------------------------------------- SAML 2.0 SSO

    /// Every SAML connector the tenant configured, ordered by slug.
    pub async fn saml_connectors(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SamlConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlConnectorRow>(
            "SELECT id, connector_id, display_name, metadata_xml, entity_id, email_domains,
                    email_attribute, role_attribute, enabled, accept_encrypted_assertions,
                    created_at
             FROM tenant.saml_connectors ORDER BY connector_id",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One SAML connector by its slug.
    pub async fn saml_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
    ) -> Result<Option<SamlConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlConnectorRow>(
            "SELECT id, connector_id, display_name, metadata_xml, entity_id, email_domains,
                    email_attribute, role_attribute, enabled, accept_encrypted_assertions,
                    created_at
             FROM tenant.saml_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// The SAML connector that owns `domain` — the routing lookup shared with OIDC.
    pub async fn saml_connector_for_domain(
        &self,
        tenant: &TenantRow,
        domain: &str,
    ) -> Result<Option<SamlConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlConnectorRow>(
            "SELECT id, connector_id, display_name, metadata_xml, entity_id, email_domains,
                    email_attribute, role_attribute, enabled, accept_encrypted_assertions,
                    created_at
             FROM tenant.saml_connectors WHERE $1 = ANY(email_domains) LIMIT 1",
        )
        .bind(domain)
        .fetch_optional(&pool)
        .await?)
    }

    /// Register a SAML connector; a slug or domain another connector holds — of either protocol —
    /// is `AlreadyExists`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_saml_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        display_name: &str,
        metadata_xml: &str,
        entity_id: &str,
        email_domains: &[String],
        email_attribute: &str,
        role_attribute: Option<&str>,
        accept_encrypted: bool,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<SamlConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let saml_slug: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.saml_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&mut *tx)
        .await?;
        let oidc_slug: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.sso_connectors WHERE connector_id = $1",
        )
        .bind(connector_id)
        .fetch_optional(&mut *tx)
        .await?;
        if saml_slug.is_some() || oidc_slug.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso connector",
            });
        }
        let saml_domain: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.saml_connectors
             WHERE email_domains && $1 LIMIT 1",
        )
        .bind(email_domains)
        .fetch_optional(&mut *tx)
        .await?;
        let oidc_domain: Option<(String,)> = sqlx::query_as(
            "SELECT connector_id FROM tenant.sso_connectors
             WHERE email_domains && $1 LIMIT 1",
        )
        .bind(email_domains)
        .fetch_optional(&mut *tx)
        .await?;
        if saml_domain.is_some() || oidc_domain.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "sso email domain",
            });
        }
        let row = sqlx::query_as::<_, SamlConnectorRow>(
            "INSERT INTO tenant.saml_connectors
                (id, connector_id, display_name, metadata_xml, entity_id, email_domains,
                 email_attribute, role_attribute, accept_encrypted_assertions)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             RETURNING id, connector_id, display_name, metadata_xml, entity_id, email_domains,
                       email_attribute, role_attribute, enabled, accept_encrypted_assertions,
                       created_at",
        )
        .bind(Uuid::now_v7())
        .bind(connector_id)
        .bind(display_name)
        .bind(metadata_xml)
        .bind(entity_id)
        .bind(email_domains)
        .bind(email_attribute)
        .bind(role_attribute)
        .bind(accept_encrypted)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "sso connector"))?;
        if let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Delete a SAML connector and record it in one transaction.
    pub async fn delete_saml_connector(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = sqlx::query("DELETE FROM tenant.saml_connectors WHERE connector_id = $1")
            .bind(connector_id)
            .execute(&mut *tx)
            .await?;
        let deleted = result.rows_affected() > 0;
        if deleted && let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(deleted)
    }

    /// Mint a single-use SAML correlation state; the returned string is also the RelayState.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_saml_state(
        &self,
        tenant: &TenantRow,
        state_id: &str,
        connector_id: &str,
        interaction_id: &str,
        request_id: &str,
        idp_entity_id: &str,
        acs_url: &str,
        request_binding: &str,
        response_binding: &str,
        issued_at: Option<&str>,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.saml_states
                (id, connector_id, interaction_id, request_id, idp_entity_id, acs_url,
                 request_binding, response_binding, issued_at, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(state_id)
        .bind(connector_id)
        .bind(interaction_id)
        .bind(request_id)
        .bind(idp_entity_id)
        .bind(acs_url)
        .bind(request_binding)
        .bind(response_binding)
        .bind(issued_at)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Redeem a SAML correlation state: only an unconsumed, unexpired row for this connector is
    /// returned, and it is consumed in the same conditional UPDATE so two responses cannot both
    /// proceed. This is the one place `InResponseTo` acquires its authority.
    pub async fn take_saml_state(
        &self,
        tenant: &TenantRow,
        state_id: &str,
        connector_id: &str,
    ) -> Result<Option<SamlStateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlStateRow>(
            "UPDATE tenant.saml_states SET consumed_at = now()
             WHERE id = $1 AND connector_id = $2 AND consumed_at IS NULL AND expires_at > now()
             RETURNING id, connector_id, interaction_id, request_id, idp_entity_id, acs_url,
                       request_binding, response_binding, issued_at, expires_at",
        )
        .bind(state_id)
        .bind(connector_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Claim an assertion ID exactly once for a connector.
    ///
    /// The row is inserted on first sight, then claimed with a conditional UPDATE — the same
    /// `consumed_at IS NULL AND expires_at > now()` semantics the flow state uses. A replay (or
    /// an assertion already expired by the clock the row was written with) finds no claimable
    /// row and is refused. Two concurrent submissions race on the UPDATE, so exactly one wins.
    pub async fn consume_saml_assertion_once(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        assertion_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO tenant.saml_assertions (assertion_id, connector_id, expires_at)
             VALUES ($1,$2,$3) ON CONFLICT (assertion_id) DO NOTHING",
        )
        .bind(assertion_id)
        .bind(connector_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        let claimed = sqlx::query(
            "UPDATE tenant.saml_assertions SET consumed_at = now()
             WHERE assertion_id = $1 AND connector_id = $2
               AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(assertion_id)
        .bind(connector_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(claimed.rows_affected() == 1)
    }

    /// Bind a local session to the IdP identity a verified assertion carried (§6.1 SAML SLO).
    ///
    /// One row per (session, connector): a second SAML sign-in into the same browser session
    /// replaces the earlier identity, so an old LogoutRequest can never target the new session.
    /// A connector deleted while the flow was paused is a no-op (the insert selects nothing)
    /// rather than an error: the sign-in itself did not fail, and no SLO target remains.
    pub async fn bind_saml_session(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
        connector_id: &str,
        name_id: &str,
        name_id_format: Option<&str>,
        session_indexes: &[String],
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "INSERT INTO tenant.saml_session_bindings
               (session_id, connector_id, name_id, name_id_format, session_indexes)
             SELECT $1,$2,$3,$4,$5
             WHERE EXISTS (
               SELECT 1 FROM tenant.saml_connectors WHERE connector_id = $2
             )
             ON CONFLICT (session_id, connector_id) DO UPDATE
               SET name_id = EXCLUDED.name_id,
                   name_id_format = EXCLUDED.name_id_format,
                   session_indexes = EXCLUDED.session_indexes,
                   created_at = now()",
        )
        .bind(session_id)
        .bind(connector_id)
        .bind(name_id)
        .bind(name_id_format)
        .bind(session_indexes)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// The IdP identity bound to one session, for one connector.
    pub async fn saml_session_binding(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
        connector_id: &str,
    ) -> Result<Option<SamlBindingRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlBindingRow>(
            "SELECT session_id, connector_id, name_id, name_id_format, session_indexes
             FROM tenant.saml_session_bindings
             WHERE session_id = $1 AND connector_id = $2",
        )
        .bind(session_id)
        .bind(connector_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// The live sessions an IdP LogoutRequest identifies.
    ///
    /// The caller must pass at least one identifier. `None` for both would match every live
    /// session bound to the connector, which is exactly the "kill everything" behaviour the SLO
    /// contract refuses; the query still expresses it faithfully so the guard lives at one place
    /// in the caller. An empty result is a normal answer: the request matched no session.
    pub async fn live_saml_bound_sessions(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        name_id: Option<&str>,
        session_index: Option<&str>,
    ) -> Result<Vec<Uuid>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT b.session_id
             FROM tenant.saml_session_bindings b
             JOIN tenant.sessions s ON s.id = b.session_id
             WHERE b.connector_id = $1
               AND ($2::text IS NULL OR b.name_id = $2)
               AND ($3::text IS NULL OR $3::text = ANY(b.session_indexes))
               AND s.revoked_at IS NULL AND s.expires_at > now()",
        )
        .bind(connector_id)
        .bind(name_id)
        .bind(session_index)
        .fetch_all(&pool)
        .await?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    }

    /// Claim a LogoutRequest ID exactly once for a connector.
    ///
    /// The same `consumed_at IS NULL AND expires_at > now()` conditional `UPDATE` the assertion
    /// replay uses; two concurrent deliveries race on it, so exactly one proceeds.
    pub async fn consume_saml_logout_once(
        &self,
        tenant: &TenantRow,
        connector_id: &str,
        request_id: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO tenant.saml_logout_requests (request_id, connector_id, expires_at)
             VALUES ($1,$2,$3) ON CONFLICT (request_id) DO NOTHING",
        )
        .bind(request_id)
        .bind(connector_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        let claimed = sqlx::query(
            "UPDATE tenant.saml_logout_requests SET consumed_at = now()
             WHERE request_id = $1 AND connector_id = $2
               AND consumed_at IS NULL AND expires_at > now()",
        )
        .bind(request_id)
        .bind(connector_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(claimed.rows_affected() == 1)
    }

    /// Mint a single-use SSO `state` bound to an interaction; returns the uuid to send.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_sso_state(
        &self,
        tenant: &TenantRow,
        connector: &str,
        interaction_id: &str,
        code_verifier_enc: Option<&[u8]>,
        nonce: Option<&str>,
        expires_at: OffsetDateTime,
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenant.sso_states
                (id, connector, interaction_id, code_verifier_enc, nonce, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(connector)
        .bind(interaction_id)
        .bind(code_verifier_enc)
        .bind(nonce)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(id)
    }

    /// Redeem an SSO `state`: only an unconsumed, unexpired row is returned, and it is consumed in
    /// the same statement so two callbacks cannot both proceed.
    pub async fn take_sso_state(
        &self,
        tenant: &TenantRow,
        state_id: Uuid,
    ) -> Result<Option<SsoStateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SsoStateRow>(
            "UPDATE tenant.sso_states SET consumed_at = now()
             WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()
             RETURNING connector, interaction_id, code_verifier_enc, nonce",
        )
        .bind(state_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Record a browser this account chose to trust past the second factor.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_trusted_device(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        token_hash: &str,
        user_agent: Option<&str>,
        expires_at: OffsetDateTime,
    ) -> Result<TrustedDeviceRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, TrustedDeviceRow>(
            "INSERT INTO tenant.mfa_trusted_devices
                (id, account_id, token_hash, user_agent, expires_at)
             VALUES ($1,$2,$3,$4,$5)
             RETURNING id, account_id, token_hash, user_agent, created_at, last_used_at, expires_at",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(token_hash)
        .bind(user_agent)
        .bind(expires_at)
        .fetch_one(&pool)
        .await?)
    }

    /// The live trust a cookie value names, if any.
    pub async fn trusted_device(
        &self,
        tenant: &TenantRow,
        token_hash: &str,
    ) -> Result<Option<TrustedDeviceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, TrustedDeviceRow>(
            "SELECT id, account_id, token_hash, user_agent, created_at, last_used_at, expires_at
             FROM tenant.mfa_trusted_devices
             WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now()
             LIMIT 1",
        )
        .bind(token_hash)
        .fetch_optional(&pool)
        .await?)
    }

    /// Record that a trusted browser just used its trust.
    pub async fn touch_trusted_device(
        &self,
        tenant: &TenantRow,
        device_id: Uuid,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("UPDATE tenant.mfa_trusted_devices SET last_used_at = $2 WHERE id = $1")
            .bind(device_id)
            .bind(at)
            .execute(&pool)
            .await?;
        Ok(())
    }

    /// The account's live trusted browsers, newest first.
    pub async fn trusted_devices(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<TrustedDeviceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, TrustedDeviceRow>(
            "SELECT id, account_id, token_hash, user_agent, created_at, last_used_at, expires_at
             FROM tenant.mfa_trusted_devices
             WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > now()
             ORDER BY created_at DESC",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Revoke one trusted browser; false when it is not the account's own live trust.
    pub async fn revoke_trusted_device(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        device_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.mfa_trusted_devices SET revoked_at = now()
             WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
        )
        .bind(device_id)
        .bind(account_id.uuid())
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete an account and everything that depends on it (§6.1).
    ///
    /// Order matters: the account is disabled and its tokens revoked first, so a failure partway
    /// through leaves it unable to sign in rather than half-deleted but still usable. Each org then
    /// drops the grants the account delegated, the agents it owned (their keys, grants and
    /// delegations cascade) and its membership; the last step deletes the tenant row, which cascades
    /// the identifiers, credentials, backup codes, social identities, trusted devices and tokens.
    /// Audit rows are never removed: the chains are history, not account data.
    /// Disable an account, purge it from the organisations, then delete the row.
    ///
    /// The event is appended on the **final** transaction — the one that deletes the row — so a
    /// deletion cannot be recorded as having happened when the account is still there, and cannot
    /// happen without being recorded. The earlier steps run on other schemas and cannot join it.
    pub async fn delete_account(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        {
            let mut tx = pool.begin().await?;
            lock_tenant_admin_changes(&mut *tx).await?;
            let account: Option<(bool, String)> = sqlx::query_as(
                "SELECT is_tenant_admin, state FROM tenant.accounts WHERE id = $1 FOR UPDATE",
            )
            .bind(account_id.uuid())
            .fetch_optional(&mut *tx)
            .await?;
            let Some((is_tenant_admin, account_state)) = account else {
                tx.rollback().await?;
                return Ok(false);
            };
            if is_tenant_admin
                && account_state == "active"
                && active_tenant_admin_count(&mut *tx).await? <= 1
            {
                tx.rollback().await?;
                return Err(StoreError::LastTenantAdmin);
            }
            sqlx::query(
                "UPDATE tenant.accounts SET state = 'disabled', updated_at = now() WHERE id = $1",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE tenant.sessions SET revoked_at = now()
                 WHERE account_id = $1 AND revoked_at IS NULL",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE tenant.refresh_tokens SET revoked_at = now()
                 WHERE account_id = $1 AND revoked_at IS NULL",
            )
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }

        for org in self.orgs(tenant).await? {
            let org_ctx = org.ctx(tenant);
            let mut tx = self.begin_org(&org_ctx).await?;
            sqlx::query("DELETE FROM grants WHERE account_id = $1")
                .bind(account_id.uuid())
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM agents WHERE owner_account_id = $1")
                .bind(account_id.uuid())
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM members WHERE account_id = $1")
                .bind(account_id.uuid())
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }

        let mut tx = pool.begin().await?;
        let deleted = sqlx::query("DELETE FROM tenant.accounts WHERE id = $1")
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() > 0 {
            sqlx::query(
                "UPDATE tenant.usage_counters
                 SET accounts_used = GREATEST(accounts_used - 1, 0), updated_at = now()
                 WHERE singleton",
            )
            .execute(&mut *tx)
            .await?;
            if let Some(event) = event {
                self.audit_append(&mut *tx, "tenant", event).await?;
            }
        }
        tx.commit().await?;
        Ok(deleted.rows_affected() > 0)
    }

    /// Every role the tenant defined, by name.
    pub async fn roles(&self, tenant: &TenantRow) -> Result<Vec<RoleRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RoleRow>(
            "SELECT id, name, description, permissions, created_at, updated_at
             FROM tenant.roles ORDER BY name",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One role by its typed uuid.
    pub async fn role_by_id(
        &self,
        tenant: &TenantRow,
        role_id: Uuid,
    ) -> Result<Option<RoleRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RoleRow>(
            "SELECT id, name, description, permissions, created_at, updated_at
             FROM tenant.roles WHERE id = $1",
        )
        .bind(role_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Create a role; a name another row holds is `AlreadyExists { entity: "role" }`.
    /// Create a role and append its event in one transaction.
    ///
    /// The event is optional so a caller without one keeps the old behaviour; the management API
    /// passes one, because a role that grants permissions and left no record is the worst version
    /// of the state P1-8 describes.
    pub async fn create_role(
        &self,
        tenant: &TenantRow,
        name: &str,
        description: &str,
        permissions: &[String],
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<RoleRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, RoleRow>(
            "INSERT INTO tenant.roles (id, name, description, permissions)
             VALUES ($1,$2,$3,$4)
             RETURNING id, name, description, permissions, created_at, updated_at",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(description)
        .bind(permissions)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "role"))?;
        if let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Change the fields the caller supplied and stamp `updated_at`; `None` leaves a field alone.
    /// A name another row holds is `AlreadyExists { entity: "role" }`.
    pub async fn update_role(
        &self,
        tenant: &TenantRow,
        role_id: Uuid,
        name: Option<&str>,
        description: Option<&str>,
        permissions: Option<&[String]>,
    ) -> Result<Option<RoleRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, RoleRow>(
            "UPDATE tenant.roles
             SET name = COALESCE($2, name),
                 description = COALESCE($3, description),
                 permissions = CASE WHEN $4::text[] IS NULL THEN permissions ELSE $4 END,
                 updated_at = now()
             WHERE id = $1
             RETURNING id, name, description, permissions, created_at, updated_at",
        )
        .bind(role_id)
        .bind(name)
        .bind(description)
        .bind(permissions.map(<[String]>::to_vec))
        .fetch_optional(&pool)
        .await
        .map_err(|err| unique_conflict(err, "role"))
    }

    /// Delete a role, and with it every assignment; false when it did not exist.
    /// Delete a role and record it in one transaction.
    ///
    /// The event is appended only when the row went away: a second delete changes nothing and must
    /// not leave a record claiming it did.
    pub async fn delete_role(
        &self,
        tenant: &TenantRow,
        role_id: Uuid,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = sqlx::query("DELETE FROM tenant.roles WHERE id = $1")
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
        let deleted = result.rows_affected() > 0;
        if deleted && let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(deleted)
    }

    /// Grant a role and record the grant in one transaction.
    ///
    /// The event is appended only when the assignment is new: re-granting a role an account already
    /// holds changes nothing, and a record of "granted X to X" is not a record.
    pub async fn assign_role(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        role_id: Uuid,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = sqlx::query(
            "INSERT INTO tenant.account_roles (account_id, role_id) VALUES ($1,$2)
             ON CONFLICT DO NOTHING",
        )
        .bind(account_id.uuid())
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
        let granted = result.rows_affected() > 0;
        if granted && let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(granted)
    }

    /// Remove one assignment; false when the account did not hold the role.
    /// Revoke a role and record the revocation in one transaction.
    ///
    /// The event is appended only when an assignment actually went away: taking a role from an
    /// account that never held it changes nothing, and recording it would invent an act.
    pub async fn unassign_role(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        role_id: Uuid,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result =
            sqlx::query("DELETE FROM tenant.account_roles WHERE account_id = $1 AND role_id = $2")
                .bind(account_id.uuid())
                .bind(role_id)
                .execute(&mut *tx)
                .await?;
        let revoked = result.rows_affected() > 0;
        if revoked && let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(revoked)
    }

    /// The roles an account holds, by name.
    pub async fn account_roles(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<RoleRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RoleRow>(
            "SELECT r.id, r.name, r.description, r.permissions, r.created_at, r.updated_at
             FROM tenant.roles r
             JOIN tenant.account_roles a ON a.role_id = r.id
             WHERE a.account_id = $1
             ORDER BY r.name",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Roles for a directory page in one bounded query, grouped by account id.
    pub async fn account_roles_for_accounts(
        &self,
        tenant: &TenantRow,
        account_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<RoleRow>>, StoreError> {
        if account_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows = sqlx::query_as::<_, AccountRoleRow>(
            "SELECT ar.account_id, r.id AS role_id, r.name, r.description, r.permissions,
                    r.created_at, r.updated_at
             FROM tenant.account_roles ar
             JOIN tenant.roles r ON r.id = ar.role_id
             WHERE ar.account_id = ANY($1::uuid[])
             ORDER BY ar.account_id, r.name",
        )
        .bind(account_ids)
        .fetch_all(&pool)
        .await?;
        let mut grouped: HashMap<Uuid, Vec<RoleRow>> = HashMap::new();
        for row in rows {
            grouped.entry(row.account_id).or_default().push(row.role());
        }
        Ok(grouped)
    }

    /// The account's password lifecycle: when it last changed and whether a change is forced.
    pub async fn account_password_state(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<AccountPasswordStateRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountPasswordStateRow>(
            "SELECT password_changed_at AS changed_at, password_must_change AS must_change
             FROM tenant.accounts WHERE id = $1",
        )
        .bind(account_id.uuid())
        .fetch_one(&pool)
        .await?)
    }

    /// The last `limit` password hashes this account used, newest first, as PHC strings.
    ///
    /// These are hashes, not credentials: they are returned only so a caller can verify a candidate
    /// password against them, and they never leave the server.
    pub async fn password_history_phcs(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        limit: i32,
    ) -> Result<Vec<String>, StoreError> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows = sqlx::query_as::<_, PasswordHistoryRow>(
            "SELECT secret_enc FROM tenant.password_history
             WHERE account_id = $1
             ORDER BY created_at DESC
             LIMIT $2",
        )
        .bind(account_id.uuid())
        .bind(limit)
        .fetch_all(&pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|row| String::from_utf8(row.secret_enc).ok())
            .collect())
    }

    /// Replace the account's password, archiving the superseded hash (R2).
    ///
    /// One transaction: the old hash is moved to the history, the credential row is replaced, the
    /// account's lifecycle columns are stamped and the history is trimmed to `history_depth`. A
    /// crash between any two of those would either lose the record of a password that was just
    /// valid or leave two live credential rows, and the sign-in path assumes exactly one.
    pub async fn rotate_password(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        new_phc: &str,
        history_depth: i32,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let previous: Option<(Vec<u8>,)> = sqlx::query_as(
            "DELETE FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'password'
             RETURNING secret_enc",
        )
        .bind(account_id.uuid())
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((previous,)) = previous {
            sqlx::query(
                "INSERT INTO tenant.password_history (id, account_id, secret_enc)
                 VALUES ($1,$2,$3)",
            )
            .bind(Uuid::now_v7())
            .bind(account_id.uuid())
            .bind(previous)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO tenant.credentials (id, account_id, kind, secret_enc)
             VALUES ($1,$2,'password',$3)",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(new_phc.as_bytes())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE tenant.accounts
             SET password_changed_at = now(), password_must_change = false
             WHERE id = $1",
        )
        .bind(account_id.uuid())
        .execute(&mut *tx)
        .await?;

        // `history_depth` is clamped by the caller; zero deletes every row, which is what a tenant
        // that switched history off asked for.
        sqlx::query(
            "DELETE FROM tenant.password_history
             WHERE account_id = $1
               AND id NOT IN (
                 SELECT id FROM tenant.password_history
                 WHERE account_id = $1
                 ORDER BY created_at DESC
                 LIMIT $2
               )",
        )
        .bind(account_id.uuid())
        .bind(history_depth.max(0))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Set a password an administrator chose and require the account to replace it at next sign-in.
    pub async fn force_password_reset(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        new_phc: &str,
    ) -> Result<(), StoreError> {
        self.rotate_password(tenant, account_id, new_phc, 0).await?;
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("UPDATE tenant.accounts SET password_must_change = true WHERE id = $1")
            .bind(account_id.uuid())
            .execute(&pool)
            .await?;
        Ok(())
    }

    /// Every access rule an application carries, oldest first (R3).
    pub async fn client_access_rules(
        &self,
        tenant: &TenantRow,
        client_id: Uuid,
    ) -> Result<Vec<ClientAccessRuleRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ClientAccessRuleRow>(
            "SELECT id, kind, account_id, role_id, org_id, group_id
             FROM tenant.client_access_rules WHERE client_id = $1 ORDER BY created_at",
        )
        .bind(client_id)
        .fetch_all(&pool)
        .await?)
    }

    /// Replace an application's whole rule set atomically. `false` when the client is unknown.
    ///
    /// Replacement rather than per-rule editing: the set is what decides whether the application is
    /// restricted at all, so an add-then-remove sequence must never be observable as an empty set
    /// that briefly lets everybody in.
    pub async fn replace_client_access_rules(
        &self,
        tenant: &TenantRow,
        client_id: Uuid,
        rules: &[NewClientAccessRule],
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let (exists,): (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM tenant.clients WHERE id = $1)")
                .bind(client_id)
                .fetch_one(&mut *tx)
                .await?;
        if !exists {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query("DELETE FROM tenant.client_access_rules WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *tx)
            .await?;

        for rule in rules {
            sqlx::query(
                "INSERT INTO tenant.client_access_rules
                   (id, client_id, kind, account_id, role_id, org_id, group_id)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)",
            )
            .bind(Uuid::now_v7())
            .bind(client_id)
            .bind(&rule.kind)
            .bind(rule.account_id)
            .bind(rule.role_id)
            .bind(rule.org_id)
            .bind(rule.group_id)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(true)
    }

    /// Whether an application admits this account in this organisation (R3).
    ///
    /// No rules means no restriction: the tenant's applications stay usable by everyone, which is
    /// the behaviour every existing deployment has. A rule that names a deleted role, org or group
    /// simply matches nothing.
    pub async fn client_allows_account(
        &self,
        tenant: &TenantRow,
        client_id: Uuid,
        account_id: AccountId,
        org_id: Uuid,
    ) -> Result<bool, StoreError> {
        let rules = self.client_access_rules(tenant, client_id).await?;
        if rules.is_empty() {
            return Ok(true);
        }
        if rules
            .iter()
            .any(|rule| rule.kind == "account" && rule.account_id == Some(account_id.uuid()))
        {
            return Ok(true);
        }
        if rules
            .iter()
            .any(|rule| rule.kind == "org" && rule.org_id == Some(org_id))
        {
            return Ok(true);
        }

        // The two role kinds are different grants: `role` names a tenant role, `org_role` a role
        // inside the org the sign-in is for.
        let tenant_roles: Vec<Uuid> = if rules.iter().any(|rule| rule.kind == "role") {
            self.account_roles(tenant, account_id)
                .await?
                .into_iter()
                .map(|role| role.id)
                .collect()
        } else {
            Vec::new()
        };
        if rules.iter().any(|rule| {
            rule.kind == "role" && rule.role_id.is_some_and(|id| tenant_roles.contains(&id))
        }) {
            return Ok(true);
        }

        let needs_org = rules
            .iter()
            .any(|rule| rule.kind == "org_role" || rule.kind == "group");
        if !needs_org {
            return Ok(false);
        }
        let org = OrgId::from_uuid(org_id);
        let org_row = match self.org_by_id(tenant, org).await {
            Ok(row) => row,
            // A deleted org cannot match a rule; refusing is the conservative answer.
            Err(StoreError::NotFound { .. }) => return Ok(false),
            Err(err) => return Err(err),
        };
        let mut tx = self.begin_org(&org_row.ctx(tenant)).await?;
        let org_roles: Vec<Uuid> = if rules.iter().any(|rule| rule.kind == "org_role") {
            self.org_member_roles(&mut *tx, account_id)
                .await?
                .into_iter()
                .map(|role| role.id)
                .collect()
        } else {
            Vec::new()
        };
        let groups: Vec<Uuid> = if rules.iter().any(|rule| rule.kind == "group") {
            sqlx::query_as::<_, (Uuid,)>("SELECT group_id FROM group_members WHERE account_id = $1")
                .bind(account_id.uuid())
                .fetch_all(&mut *tx)
                .await?
                .into_iter()
                .map(|(id,)| id)
                .collect()
        } else {
            Vec::new()
        };
        // Read-only: the transaction exists only to set the org search_path.
        tx.rollback().await?;

        Ok(rules.iter().any(|rule| match rule.kind.as_str() {
            "org_role" => {
                rule.org_id == Some(org_id)
                    && rule.role_id.is_some_and(|id| org_roles.contains(&id))
            }
            "group" => {
                rule.org_id == Some(org_id) && rule.group_id.is_some_and(|id| groups.contains(&id))
            }
            _ => false,
        }))
    }

    /// Replace an account's display name, returning the row as it now stands.
    pub async fn update_display_name(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        display_name: &str,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountRow>(
            "UPDATE tenant.accounts SET display_name = $2, updated_at = now()
             WHERE id = $1
             RETURNING id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at",
        )
        .bind(account_id.uuid())
        .bind(display_name)
        .fetch_one(&pool)
        .await?)
    }

    /// Replace an account's avatar URL; `None` clears it, returning the row as it now stands.
    pub async fn update_avatar_url(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        avatar_url: Option<&str>,
    ) -> Result<AccountRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountRow>(
            "UPDATE tenant.accounts SET avatar_url = $2, updated_at = now()
             WHERE id = $1
             RETURNING id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at",
        )
        .bind(account_id.uuid())
        .bind(avatar_url)
        .fetch_one(&pool)
        .await?)
    }

    /// The account's envelope-encrypted TOTP secret, or `None` when MFA is not enrolled.
    ///
    /// The blob is sealed by the caller: the store has no key provider and must never see plaintext
    /// authenticator secrets (§5.6 `credentials.secret_enc`).
    pub async fn totp_secret(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, (Vec<u8>,)>(
            "SELECT secret_enc FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'totp' LIMIT 1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?
        .map(|(bytes,)| bytes))
    }

    /// Replace the account's TOTP credential with a freshly sealed secret.
    ///
    /// One TOTP row per account, for the same reason as [`Store::rotate_password`]: the sign-in path
    /// reads it without having to pick a winner, and a re-enrollment must not leave the old
    /// authenticator working.
    pub async fn set_totp_secret(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        sealed: &[u8],
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        sqlx::query(
            "DELETE FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'totp'
             RETURNING id",
        )
        .bind(account_id.uuid())
        .fetch_optional(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO tenant.credentials (id, account_id, kind, secret_enc, last_totp_step)
             VALUES ($1,$2,'totp',$3,$4)",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(sealed)
        .bind(Option::<i64>::None)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Remove the account's TOTP credential. `true` when one existed.
    pub async fn delete_totp_secret(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result =
            sqlx::query("DELETE FROM tenant.credentials WHERE account_id = $1 AND kind = 'totp'")
                .bind(account_id.uuid())
                .execute(&pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    // ------------------------------------------------------------ MFA backup codes

    /// Replace every backup code of an account with sealed canonical codes, in one transaction.
    ///
    /// Regenerating is a full replacement of the previous set rather than an append: the account
    /// asked for a fresh sheet and the old one must stop working.
    pub async fn replace_backup_codes(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        code_encodings: &[Vec<u8>],
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        sqlx::query("DELETE FROM tenant.backup_codes WHERE account_id = $1")
            .bind(account_id.uuid())
            .execute(&mut *tx)
            .await?;

        for code_enc in code_encodings {
            sqlx::query(
                "INSERT INTO tenant.backup_codes (id, account_id, code_hash, code_enc)
                 VALUES ($1,$2,NULL,$3)",
            )
            .bind(Uuid::now_v7())
            .bind(account_id.uuid())
            .bind(code_enc)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// How many backup codes of an account are still unused.
    pub async fn backup_code_count(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<i64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tenant.backup_codes
             WHERE account_id = $1 AND used_at IS NULL",
        )
        .bind(account_id.uuid())
        .fetch_one(&pool)
        .await?;
        Ok(count)
    }

    /// The unused legacy digests and sealed recovery codes for one account.
    pub async fn backup_code_records(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<(Uuid, Option<String>, Option<Vec<u8>>)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as(
            "SELECT id, code_hash, code_enc FROM tenant.backup_codes
             WHERE account_id = $1 AND used_at IS NULL
             ORDER BY id",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Burn one backup code. `true` when it existed and had not been used yet.
    ///
    /// The update *is* the check: two racing requests can only succeed when they update different
    /// rows, because the second one no longer finds `used_at IS NULL`.
    pub async fn consume_backup_code(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        code_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.backup_codes SET used_at = now()
             WHERE account_id = $1 AND id = $2 AND used_at IS NULL",
        )
        .bind(account_id.uuid())
        .bind(code_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove every backup code of an account. `true` when at least one was deleted.
    pub async fn delete_backup_codes(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.backup_codes WHERE account_id = $1")
            .bind(account_id.uuid())
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Record a successful TOTP use, so an operator can see the factor is live.
    pub async fn touch_totp(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.credentials SET last_used_at = $2
             WHERE account_id = $1 AND kind = 'totp'",
        )
        .bind(account_id.uuid())
        .bind(at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Atomically consume a TOTP time step for an account.
    ///
    /// The conditional update is the replay check. Concurrent requests for the same code race on
    /// one row, so only the request that advances the watermark succeeds. A request carrying an
    /// older code after a newer one has been accepted is refused as well.
    pub async fn consume_totp_step(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        step: i64,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE tenant.credentials
             SET last_totp_step = $2, last_used_at = $3
             WHERE account_id = $1 AND kind = 'totp'
               AND (last_totp_step IS NULL OR last_totp_step < $2)
             RETURNING id",
        )
        .bind(account_id.uuid())
        .bind(step)
        .bind(at)
        .fetch_optional(&pool)
        .await?;
        Ok(row.is_some())
    }

    // ------------------------------------------------------------ WebAuthn passkeys

    /// Every passkey of an account, oldest first.
    pub async fn passkeys(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<PasskeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, PasskeyRow>(
            "SELECT id, account_id, credential_id, secret_enc, sign_count, transports, name,
                    aaguid, created_at, last_used_at
             FROM tenant.credentials
             WHERE account_id = $1 AND kind = 'passkey'
             ORDER BY created_at",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// The passkey that owns a credential id, for the assertion ceremonies.
    ///
    /// The lookup is tenant-wide because the browser sends only the id: the account is discovered
    /// from the row, never from a value the client chose.
    pub async fn passkey_by_credential_id(
        &self,
        tenant: &TenantRow,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, PasskeyRow>(
            "SELECT id, account_id, credential_id, secret_enc, sign_count, transports, name,
                    aaguid, created_at, last_used_at
             FROM tenant.credentials
             WHERE kind = 'passkey' AND credential_id = $1",
        )
        .bind(credential_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Store a new passkey. The caller seals the COSE public key before calling.
    ///
    /// A duplicate credential id is rejected by the unique index, which is what keeps one
    /// authenticator from being enrolled for two accounts.
    #[expect(
        clippy::too_many_arguments,
        reason = "a passkey insert carries exactly the WebAuthn fields; a struct would only move them"
    )]
    pub async fn insert_passkey(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        credential_id: &[u8],
        sealed: &[u8],
        sign_count: i64,
        transports: &[String],
        name: Option<&str>,
        aaguid: Option<Uuid>,
    ) -> Result<PasskeyRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, PasskeyRow>(
            "INSERT INTO tenant.credentials
                (id, account_id, kind, secret_enc, credential_id, sign_count, transports, name, aaguid)
             VALUES ($1,$2,'passkey',$3,$4,$5,$6,$7,$8)
             RETURNING id, account_id, credential_id, secret_enc, sign_count, transports, name,
                       aaguid, created_at, last_used_at",
        )
        .bind(Uuid::now_v7())
        .bind(account_id.uuid())
        .bind(sealed)
        .bind(credential_id)
        .bind(sign_count)
        .bind(transports.to_vec())
        .bind(name)
        .bind(aaguid)
        .fetch_one(&pool)
        .await?)
    }

    /// Rename a passkey, scoped to its owner. `None` when the id is not this account's.
    pub async fn rename_passkey(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        passkey_id: Uuid,
        name: &str,
    ) -> Result<Option<PasskeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, PasskeyRow>(
            "UPDATE tenant.credentials SET name = $3
             WHERE id = $1 AND account_id = $2 AND kind = 'passkey'
             RETURNING id, account_id, credential_id, secret_enc, sign_count, transports, name,
                       aaguid, created_at, last_used_at",
        )
        .bind(passkey_id)
        .bind(account_id.uuid())
        .bind(name)
        .fetch_optional(&pool)
        .await?)
    }

    /// Delete a passkey, scoped to its owner. `true` when one was removed.
    pub async fn delete_passkey(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        passkey_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.credentials
             WHERE id = $1 AND account_id = $2 AND kind = 'passkey'",
        )
        .bind(passkey_id)
        .bind(account_id.uuid())
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Record a successful assertion: the new counter and the use time.
    pub async fn record_passkey_use(
        &self,
        tenant: &TenantRow,
        passkey_id: Uuid,
        sign_count: i64,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.credentials SET sign_count = $2, last_used_at = $3
             WHERE id = $1 AND kind = 'passkey'",
        )
        .bind(passkey_id)
        .bind(sign_count)
        .bind(at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// The account's role in an org, or `None` when it is not a member.
    pub async fn org_member_role(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
    ) -> Result<Option<String>, StoreError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT role FROM members WHERE account_id = $1")
                .bind(account_id.uuid())
                .fetch_optional(&mut *conn)
                .await?;
        Ok(row.map(|(role,)| role))
    }

    /// Add (or re-role) a member.
    pub async fn org_member_add(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
        role: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO members (account_id, role) VALUES ($1,$2)
             ON CONFLICT (account_id) DO UPDATE SET role = EXCLUDED.role",
        )
        .bind(account_id.uuid())
        .bind(role)
        .execute(&mut *conn)
        .await?;
        Ok(())
    }

    /// Change a member's role; `false` when the account is not a member.
    pub async fn org_member_set_role(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
        role: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE members SET role = $2 WHERE account_id = $1")
            .bind(account_id.uuid())
            .bind(role)
            .execute(&mut *conn)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove a member; `false` when the account is not a member.
    pub async fn org_member_remove(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM members WHERE account_id = $1")
            .bind(account_id.uuid())
            .execute(&mut *conn)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Members with their email, ordered by creation.
    pub async fn org_members(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Vec<(Uuid, String)>, StoreError> {
        Ok(
            sqlx::query_as("SELECT account_id, role FROM members ORDER BY created_at")
                .fetch_all(&mut *conn)
                .await?,
        )
    }

    /// Read the contact addresses for an already-authorized set of organization members.
    ///
    /// Organization roles may inspect membership in their own schema, but they do not receive
    /// direct access to the tenant-wide account table. Resolve addresses through the tenant pool
    /// after the organization transaction has returned the member ids.
    pub async fn account_emails(
        &self,
        tenant: &TenantRow,
        account_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, StoreError> {
        if account_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, primary_email FROM tenant.accounts WHERE id = ANY($1)")
                .bind(account_ids)
                .fetch_all(&pool)
                .await?;
        Ok(rows.into_iter().collect())
    }

    // ------------------------------------------------------------ organizations

    /// Apply the org migration set to every organization of a tenant — `monaca-server migrate`.
    ///
    /// A fresh org runs the whole set inside its provisioning transaction; this replays it on the
    /// orgs that already exist, which is how a later org migration (the role tables, say) reaches
    /// schemas provisioned before it. The per-org ledger decides which files actually run.
    pub async fn migrate_orgs(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<(String, crate::MigrationReport)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut reports = Vec::new();
        for org in self.all_orgs(tenant).await? {
            let mut tx = pool.begin().await?;
            let report =
                crate::migrate::apply_org(&mut *tx, &org.schema_name, &tenant.short, "").await?;
            tx.commit().await?;
            reports.push((org.slug, report));
        }
        Ok(reports)
    }

    /// The organization with `slug` in `tenant`, active only.
    pub async fn org_by_slug(&self, tenant: &TenantRow, slug: &str) -> Result<OrgRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, OrgRow>(
            "SELECT id, slug, schema_name, role_name, state, is_default, created_at
             FROM tenant.organizations WHERE slug = $1 AND state = 'active'",
        )
        .bind(slug)
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| StoreError::UnknownOrg(slug.to_owned()))
    }

    /// The organization with `slug` in any state — the management API's view (§6.2).
    ///
    /// The operational lookups keep using [`Store::org_by_slug`]; this one exists so an archived
    /// org stays addressable for the `GET`/`PATCH` that reports and reverses the archive.
    pub async fn org_by_slug_any(
        &self,
        tenant: &TenantRow,
        slug: &str,
    ) -> Result<OrgRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, OrgRow>(
            "SELECT id, slug, schema_name, role_name, state, is_default, created_at
             FROM tenant.organizations WHERE slug = $1",
        )
        .bind(slug)
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| StoreError::UnknownOrg(slug.to_owned()))
    }

    /// The organization with `id`, whatever its state.
    pub async fn org_by_id(&self, tenant: &TenantRow, id: OrgId) -> Result<OrgRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, OrgRow>(
            "SELECT id, slug, schema_name, role_name, state, is_default, created_at
             FROM tenant.organizations WHERE id = $1",
        )
        .bind(id.uuid())
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| StoreError::NotFound {
            entity: "org",
            id: id.to_typed_string(),
        })
    }

    /// Every active org in the tenant, oldest first.
    pub async fn orgs(&self, tenant: &TenantRow) -> Result<Vec<OrgRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, OrgRow>(
            "SELECT id, slug, schema_name, role_name, state, is_default, created_at
             FROM tenant.organizations WHERE state = 'active' ORDER BY created_at",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Every org this account belongs to, with its role in each (R3: `/v1/me`).
    ///
    /// Membership lives in each org's own schema, so this reads them one at a time — the same
    /// per-org pattern `grant_row` uses. Errors opening one org are skipped rather than failing the
    /// call: a listing that answers with the orgs it could read is more useful than a 500 for a
    /// console that only wants the switcher.
    pub async fn account_orgs(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<(OrgRow, String)>, StoreError> {
        let mut joined = Vec::new();
        for org in self.orgs(tenant).await? {
            let mut tx = self.begin_org(&org.ctx(tenant)).await?;
            let role = match self.org_member_role(&mut tx, account_id).await {
                Ok(role) => role,
                Err(err) => {
                    tx.rollback().await?;
                    return Err(err);
                }
            };
            tx.rollback().await?;
            if let Some(role) = role {
                joined.push((org, role));
            }
        }
        Ok(joined)
    }

    /// Every org in the tenant, archived included, oldest first — the management listing.
    pub async fn all_orgs(&self, tenant: &TenantRow) -> Result<Vec<OrgRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, OrgRow>(
            "SELECT id, slug, schema_name, role_name, state, is_default, created_at
             FROM tenant.organizations ORDER BY created_at",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Move an org to `state`; `false` when no row matched.
    ///
    /// The `organizations` CHECK constraint rejects anything but `active` / `archived`; the
    /// server validates the same set first so a bad value is a 400 rather than a 500.
    pub async fn set_org_state(
        &self,
        tenant: &TenantRow,
        id: OrgId,
        state: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("UPDATE tenant.organizations SET state = $2 WHERE id = $1")
            .bind(id.uuid())
            .bind(state)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Every email domain registered to an org, oldest first.
    pub async fn org_email_domains(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
    ) -> Result<Vec<(String, OffsetDateTime)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as(
            "SELECT domain, created_at FROM tenant.organization_email_domains
             WHERE org_id = $1 ORDER BY created_at",
        )
        .bind(org_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Register `domain` for an org; a domain another org holds is
    /// `AlreadyExists { entity: "email domain" }`.
    pub async fn add_org_email_domain(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        domain: &str,
    ) -> Result<OffsetDateTime, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_scalar(
            "INSERT INTO tenant.organization_email_domains (org_id, domain)
             VALUES ($1,$2) RETURNING created_at",
        )
        .bind(org_id.uuid())
        .bind(domain)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "email domain"))
    }

    /// Remove a domain from an org; `false` when it was not registered there.
    pub async fn remove_org_email_domain(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        domain: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.organization_email_domains WHERE org_id = $1 AND domain = $2",
        )
        .bind(org_id.uuid())
        .bind(domain)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Whether `domain` is registered to `org_id` — the just-in-time predicate (§6.2).
    pub async fn has_org_email_domain(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        domain: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM tenant.organization_email_domains
             WHERE org_id = $1 AND domain = $2)",
        )
        .bind(org_id.uuid())
        .bind(domain)
        .fetch_one(&pool)
        .await?)
    }

    // ------------------------------------------------------- organization invitations

    /// The invitations that still admit their address, oldest first.
    ///
    /// Accepted and expired rows stay for the record but are not listed: the management view is
    /// the set of invitations an administrator can still revoke (§6.2).
    pub async fn org_invitations(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
    ) -> Result<Vec<OrgInvitationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, OrgInvitationRow>(
            "SELECT id, email, role, invited_by, created_at, expires_at
             FROM tenant.organization_invitations
             WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > now()
             ORDER BY created_at",
        )
        .bind(org_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Invite `email` to join an org with `role`; a live invitation for the same address is
    /// `AlreadyExists { entity: "invitation" }`.
    ///
    /// An expired row for the same pair is removed first, so re-inviting after the expiry date is
    /// the natural retry rather than a conflict the administrator has to clean up by hand.
    pub async fn create_org_invitation(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        id: Uuid,
        email: &str,
        role: &str,
        invited_by: Option<Uuid>,
        expires_at: OffsetDateTime,
    ) -> Result<OrgInvitationRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "DELETE FROM tenant.organization_invitations
             WHERE org_id = $1 AND email = $2 AND accepted_at IS NULL AND expires_at <= now()",
        )
        .bind(org_id.uuid())
        .bind(email)
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query_as::<_, OrgInvitationRow>(
            "INSERT INTO tenant.organization_invitations
                (id, org_id, email, role, invited_by, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6)
             RETURNING id, email, role, invited_by, created_at, expires_at",
        )
        .bind(id)
        .bind(org_id.uuid())
        .bind(email)
        .bind(role)
        .bind(invited_by)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "invitation"))?;
        tx.commit().await?;
        Ok(row)
    }

    /// Revoke a pending invitation, returning its address; `None` when it is already accepted,
    /// expired past the cleanup window or simply not there.
    pub async fn revoke_org_invitation(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        id: Uuid,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let removed: Option<(String,)> = sqlx::query_as(
            "DELETE FROM tenant.organization_invitations
             WHERE id = $1 AND org_id = $2 AND accepted_at IS NULL
             RETURNING email",
        )
        .bind(id)
        .bind(org_id.uuid())
        .fetch_optional(&pool)
        .await?;
        Ok(removed.map(|(email,)| email))
    }

    /// The live invitation for `email` in an org — the acceptance predicate of sign-in (§6.2).
    pub async fn pending_org_invitation(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        email: &str,
    ) -> Result<Option<(Uuid, String)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as(
            "SELECT id, role FROM tenant.organization_invitations
             WHERE org_id = $1 AND email = $2 AND accepted_at IS NULL AND expires_at > now()
             ORDER BY created_at LIMIT 1",
        )
        .bind(org_id.uuid())
        .bind(email)
        .fetch_optional(&pool)
        .await?)
    }

    /// Attach a one-time acceptance token hash to a live invitation (R3-07).
    pub async fn set_org_invitation_token(
        &self,
        tenant: &TenantRow,
        org: OrgId,
        id: Uuid,
        token_hash: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.organization_invitations SET acceptance_token_hash = $3
             WHERE id = $1 AND org_id = $2 AND accepted_at IS NULL AND expires_at > now()",
        )
        .bind(id)
        .bind(org.uuid())
        .bind(token_hash)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// A live invitation by its acceptance token hash: id, org, invited email, role, expiry.
    pub async fn invitation_by_token(
        &self,
        tenant: &TenantRow,
        token_hash: &str,
    ) -> Result<Option<(Uuid, Uuid, String, String, OffsetDateTime)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as(
            "SELECT id, org_id, email, role, expires_at
               FROM tenant.organization_invitations
              WHERE acceptance_token_hash = $1 AND accepted_at IS NULL AND expires_at > now()",
        )
        .bind(token_hash)
        .fetch_optional(&pool)
        .await?)
    }

    /// Mark an invitation accepted; `false` when another sign-in consumed it first.
    ///
    /// Deliberately a tenant-level write: the org role that owns a sign-in transaction has no
    /// privileges on `tenant.organization_invitations`, so acceptance runs after the membership
    /// transaction commits. A missed acceptance leaves a pending row pointing at a member, which
    /// the list hides only when the row expires — the membership itself is already correct.
    pub async fn accept_org_invitation(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.organization_invitations SET accepted_at = now()
             WHERE id = $1 AND accepted_at IS NULL",
        )
        .bind(id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    // --------------------------------------------------------- organization roles

    /// Every role defined in the org, oldest first.
    pub async fn org_roles(&self, conn: &mut PgConnection) -> Result<Vec<OrgRoleRow>, StoreError> {
        Ok(sqlx::query_as::<_, OrgRoleRow>(
            "SELECT id, name, description, scopes, created_at FROM roles ORDER BY created_at",
        )
        .fetch_all(&mut *conn)
        .await?)
    }

    /// One org role by its row id.
    pub async fn org_role_by_id(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
    ) -> Result<Option<OrgRoleRow>, StoreError> {
        Ok(sqlx::query_as::<_, OrgRoleRow>(
            "SELECT id, name, description, scopes, created_at FROM roles WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Define an org role; a name another role holds is `AlreadyExists { entity: "org role" }`.
    pub async fn create_org_role(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        name: &str,
        description: &str,
        scopes: &[String],
    ) -> Result<OrgRoleRow, StoreError> {
        sqlx::query_as::<_, OrgRoleRow>(
            "INSERT INTO roles (id, name, description, scopes) VALUES ($1,$2,$3,$4)
             RETURNING id, name, description, scopes, created_at",
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .bind(scopes)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| unique_conflict(err, "org role"))
    }

    /// Replace the supplied fields of an org role; `None` keeps the current value.
    pub async fn update_org_role(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        name: Option<&str>,
        description: Option<&str>,
        scopes: Option<&[String]>,
    ) -> Result<Option<OrgRoleRow>, StoreError> {
        sqlx::query_as::<_, OrgRoleRow>(
            "UPDATE roles SET name = COALESCE($2, name),
                    description = COALESCE($3, description),
                    scopes = COALESCE($4, scopes)
             WHERE id = $1
             RETURNING id, name, description, scopes, created_at",
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .bind(scopes)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|err| unique_conflict(err, "org role"))
    }

    /// Delete an org role and every assignment of it; `false` when it does not exist.
    pub async fn delete_org_role(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(id)
            .execute(&mut *conn)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The org roles assigned to a member, oldest assignment first.
    pub async fn org_member_roles(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
    ) -> Result<Vec<OrgRoleRow>, StoreError> {
        Ok(sqlx::query_as::<_, OrgRoleRow>(
            "SELECT r.id, r.name, r.description, r.scopes, r.created_at
             FROM member_roles m JOIN roles r ON r.id = m.role_id
             WHERE m.account_id = $1 ORDER BY m.created_at",
        )
        .bind(account_id.uuid())
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Assign an org role; `false` when the member already held it.
    pub async fn assign_org_role(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
        role_id: Uuid,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "INSERT INTO member_roles (account_id, role_id) VALUES ($1,$2)
             ON CONFLICT (account_id, role_id) DO NOTHING",
        )
        .bind(account_id.uuid())
        .bind(role_id)
        .execute(&mut *conn)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove an assignment; `false` when the member did not hold it.
    pub async fn unassign_org_role(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
        role_id: Uuid,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM member_roles WHERE account_id = $1 AND role_id = $2")
            .bind(account_id.uuid())
            .bind(role_id)
            .execute(&mut *conn)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The org role names a member holds — the `org_roles` claim of their id_token (§7.3).
    pub async fn org_role_names(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        account_id: AccountId,
    ) -> Result<Vec<String>, StoreError> {
        let org = self.org_by_id(tenant, org_id).await?;
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let roles = self.org_member_roles(&mut *tx, account_id).await?;
        tx.rollback().await?;
        Ok(roles.into_iter().map(|role| role.name).collect())
    }

    /// Every scope granted by the org roles a member holds in that org (§6.2).
    pub async fn org_role_scopes(
        &self,
        tenant: &TenantRow,
        org_id: OrgId,
        account_id: AccountId,
    ) -> Result<Vec<String>, StoreError> {
        let org = self.org_by_id(tenant, org_id).await?;
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let roles = self.org_member_roles(&mut *tx, account_id).await?;
        tx.rollback().await?;
        let mut scopes: Vec<String> = Vec::new();
        for scope in roles.iter().flat_map(|role| role.scopes.iter()) {
            if !scopes.iter().any(|existing| existing == scope) {
                scopes.push(scope.clone());
            }
        }
        Ok(scopes)
    }

    /// The account's default org: `is_default` if it is a member, else its oldest membership.
    pub async fn org_for_account(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<OrgRow>, StoreError> {
        for org in self.orgs(tenant).await? {
            let mut tx = self.begin_org(&org.ctx(tenant)).await?;
            let role = self.org_member_role(&mut *tx, account_id).await?;
            tx.rollback().await?;
            if role.is_some() {
                return Ok(Some(org));
            }
        }
        Ok(None)
    }

    /// The org an agent lives in, from the tenant-wide directory.
    pub async fn org_of_agent(
        &self,
        tenant: &TenantRow,
        agent_id: AgentId,
    ) -> Result<Option<OrgRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, OrgRow>(
            "SELECT o.id, o.slug, o.schema_name, o.role_name, o.state, o.is_default, o.created_at
             FROM tenant.agent_directory d
             JOIN tenant.organizations o ON o.id = d.org_id
             WHERE d.agent_id = $1",
        )
        .bind(agent_id.uuid())
        .fetch_optional(&pool)
        .await?)
    }

    // ------------------------------------------------------------------ resources

    /// Every registered API resource, by identifier.
    pub async fn api_resources(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<ApiResourceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiResourceRow>(
            "SELECT id, name, identifier, scopes, created_at
             FROM tenant.api_resources ORDER BY identifier",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One API resource by its row id.
    pub async fn api_resource_by_id(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<Option<ApiResourceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiResourceRow>(
            "SELECT id, name, identifier, scopes, created_at
             FROM tenant.api_resources WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await?)
    }

    /// One API resource by its indicator.
    pub async fn api_resource_by_identifier(
        &self,
        tenant: &TenantRow,
        identifier: &str,
    ) -> Result<Option<ApiResourceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiResourceRow>(
            "SELECT id, name, identifier, scopes, created_at
             FROM tenant.api_resources WHERE identifier = $1",
        )
        .bind(identifier)
        .fetch_optional(&pool)
        .await?)
    }

    /// Register a resource; an identifier another row holds is
    /// `AlreadyExists { entity: "api resource" }`.
    pub async fn create_api_resource(
        &self,
        tenant: &TenantRow,
        name: &str,
        identifier: &str,
        scopes: &[String],
    ) -> Result<ApiResourceRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, ApiResourceRow>(
            "INSERT INTO tenant.api_resources (id, name, identifier, scopes)
             VALUES ($1,$2,$3,$4)
             RETURNING id, name, identifier, scopes, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(identifier)
        .bind(scopes)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "api resource"))
    }

    /// Replace the editable fields of a resource; `None` leaves the current value.
    pub async fn update_api_resource(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        name: Option<&str>,
        scopes: Option<&[String]>,
    ) -> Result<Option<ApiResourceRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiResourceRow>(
            "UPDATE tenant.api_resources
             SET name = COALESCE($2, name), scopes = COALESCE($3, scopes)
             WHERE id = $1
             RETURNING id, name, identifier, scopes, created_at",
        )
        .bind(id)
        .bind(name)
        .bind(scopes)
        .fetch_optional(&pool)
        .await?)
    }

    /// Delete a resource; false when it did not exist.
    pub async fn delete_api_resource(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.api_resources WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    // ------------------------------------------------------------------ clients

    /// A client by its protocol `client_id`.
    pub async fn client_by_client_id(
        &self,
        tenant: &TenantRow,
        client_id: &str,
    ) -> Result<Option<ClientRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ClientRow>(
            "SELECT id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,
                    tls_client_cert_sha256,
                    cors_allowed_origins, scopes, grant_types, is_third_party, created_at
             FROM tenant.clients WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Pin (or clear) the TLS certificate fingerprint a client authenticates with (R1-08).
    ///
    /// The pin and the auth method move together in one statement: a client with a fingerprint but
    /// the method still `client_secret_basic` would ignore its certificate, and a client with
    /// `tls_client_auth` but no fingerprint could not authenticate at all. Clearing the pin returns
    /// the client to a secret, which it still has.
    pub async fn set_client_tls_cert(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        fingerprint: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let method = if fingerprint.is_some() {
            "tls_client_auth"
        } else {
            "client_secret_basic"
        };
        sqlx::query(
            "UPDATE tenant.clients
                SET tls_client_cert_sha256 = $2, token_auth_method = $3
              WHERE id = $1",
        )
        .bind(id)
        .bind(fingerprint)
        .bind(method)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// A client by row id.
    pub async fn client_by_id(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<Option<ClientRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ClientRow>(
            "SELECT id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,
                    tls_client_cert_sha256,
                    cors_allowed_origins, scopes, grant_types, is_third_party, created_at
             FROM tenant.clients WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Load the protocol clients for an approval page in one bounded query.
    pub async fn clients_by_ids(
        &self,
        tenant: &TenantRow,
        ids: &[Uuid],
    ) -> Result<HashMap<Uuid, ClientRow>, StoreError> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows = sqlx::query_as::<_, ClientRow>(
            "SELECT id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,
                    tls_client_cert_sha256,
                    cors_allowed_origins, scopes, grant_types, is_third_party, created_at
             FROM tenant.clients WHERE id = ANY($1::uuid[])",
        )
        .bind(ids)
        .fetch_all(&pool)
        .await?;
        Ok(rows.into_iter().map(|row| (row.id, row)).collect())
    }

    /// The redirect URIs registered for a client row.
    pub async fn client_redirect_uris(
        &self,
        tenant: &TenantRow,
        client_row_id: Uuid,
    ) -> Result<Vec<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows: Vec<(String,)> =
            sqlx::query_as("SELECT redirect_uri FROM tenant.redirect_uris WHERE client_id = $1")
                .bind(client_row_id)
                .fetch_all(&pool)
                .await?;
        Ok(rows.into_iter().map(|(uri,)| uri).collect())
    }

    /// The RP-initiated-logout targets registered for a client row.
    pub async fn client_post_logout_uris(
        &self,
        tenant: &TenantRow,
        client_row_id: Uuid,
    ) -> Result<Vec<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(Vec<String>,)> =
            sqlx::query_as("SELECT post_logout_redirect_uris FROM tenant.clients WHERE id = $1")
                .bind(client_row_id)
                .fetch_optional(&pool)
                .await?;
        Ok(row.map(|(uris,)| uris).unwrap_or_default())
    }

    /// All redirect metadata for a client page, loaded in one bounded query.
    pub async fn client_redirect_metadata(
        &self,
        tenant: &TenantRow,
        client_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, (Vec<String>, Vec<String>, Option<String>)>, StoreError> {
        if client_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows = sqlx::query_as::<_, (Uuid, Vec<String>, Vec<String>, Option<String>)>(
            "SELECT c.id, COALESCE(array_agg(DISTINCT r.redirect_uri ORDER BY r.redirect_uri) FILTER (WHERE r.redirect_uri IS NOT NULL), '{}'::text[]),
                    c.post_logout_redirect_uris, b.uri
             FROM tenant.clients c
             LEFT JOIN tenant.redirect_uris r ON r.client_id = c.id
             LEFT JOIN tenant.client_backchannel_logout b ON b.client_id = c.id
             WHERE c.id = ANY($1::uuid[])
             GROUP BY c.id, c.post_logout_redirect_uris, b.uri",
        )
        .bind(client_ids)
        .fetch_all(&pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, redirect, post_logout, backchannel)| {
                (id, (redirect, post_logout, backchannel))
            })
            .collect())
    }

    /// Create a client and its redirect URIs, atomically.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_client(
        &self,
        tenant: &TenantRow,
        client_id: &str,
        name: &str,
        kind: &str,
        secret_phc: Option<&str>,
        token_auth_method: &str,
        jwks: Option<&Value>,
        scopes: &[String],
        grant_types: &[String],
        redirect_uris: &[String],
        post_logout_redirect_uris: &[String],
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let (id,): (Uuid,) = sqlx::query_as(
            "INSERT INTO tenant.clients
               (id, client_id, name, kind, secret_hash, token_auth_method, jwks, scopes,
                grant_types, post_logout_redirect_uris)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT (client_id) DO UPDATE SET name = EXCLUDED.name,
               grant_types = EXCLUDED.grant_types,
               post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris
             RETURNING id",
        )
        .bind(Uuid::now_v7())
        .bind(client_id)
        .bind(name)
        .bind(kind)
        .bind(secret_phc)
        .bind(token_auth_method)
        .bind(jwks)
        .bind(scopes)
        .bind(grant_types)
        .bind(post_logout_redirect_uris)
        .fetch_one(&mut *tx)
        .await?;

        for uri in redirect_uris {
            sqlx::query(
                "INSERT INTO tenant.redirect_uris (client_id, redirect_uri) VALUES ($1,$2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(uri)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(id)
    }

    /// One bounded page of clients, ordered by their stable row id.
    pub async fn clients_after(
        &self,
        tenant: &TenantRow,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<ClientRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let query = match after {
            Some(after) => sqlx::query_as::<_, ClientRow>(
                "SELECT id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,
                        tls_client_cert_sha256,
                        cors_allowed_origins, scopes, grant_types, is_third_party, created_at
                 FROM tenant.clients
                 WHERE id > $1
                 ORDER BY id
                 LIMIT $2",
            )
            .bind(after)
            .bind(limit),
            None => sqlx::query_as::<_, ClientRow>(
                "SELECT id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,
                        tls_client_cert_sha256,
                        cors_allowed_origins, scopes, grant_types, is_third_party, created_at
                 FROM tenant.clients
                 ORDER BY id
                 LIMIT $1",
            )
            .bind(limit),
        };
        Ok(query.fetch_all(&pool).await?)
    }

    /// Insert a client and its redirect URIs, atomically; a `client_id` another row holds is
    /// `AlreadyExists { entity: "client" }`.
    ///
    /// Unlike [`Store::create_client`] — which upserts so seeding is idempotent — this refuses a
    /// duplicate, because an administrator naming an application must get an honest conflict.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_client(
        &self,
        tenant: &TenantRow,
        client_id: &str,
        name: &str,
        kind: &str,
        secret_phc: Option<&str>,
        token_auth_method: &str,
        scopes: &[String],
        grant_types: &[String],
        redirect_uris: &[String],
        post_logout_redirect_uris: &[String],
        cors_allowed_origins: &[String],
        is_third_party: bool,
        custom_css: Option<&str>,
    ) -> Result<ClientRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .insert_client_tx(
                &mut tx,
                client_id,
                name,
                kind,
                secret_phc,
                token_auth_method,
                scopes,
                grant_types,
                redirect_uris,
                post_logout_redirect_uris,
                cors_allowed_origins,
                is_third_party,
                custom_css,
            )
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// The insert on a caller's transaction; the caller owns the commit.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_client_tx(
        &self,
        tx: &mut PgConnection,
        client_id: &str,
        name: &str,
        kind: &str,
        secret_phc: Option<&str>,
        token_auth_method: &str,
        scopes: &[String],
        grant_types: &[String],
        redirect_uris: &[String],
        post_logout_redirect_uris: &[String],
        cors_allowed_origins: &[String],
        is_third_party: bool,
        custom_css: Option<&str>,
    ) -> Result<ClientRow, StoreError> {
        let quota: (Option<i64>,) = sqlx::query_as(
            "SELECT max_clients FROM tenant.usage_counters WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;
        if let Some(max_clients) = quota.0 {
            let (used,): (i64,) = sqlx::query_as("SELECT count(*) FROM tenant.clients")
                .fetch_one(&mut *tx)
                .await?;
            if used >= max_clients {
                // The caller owns the transaction; dropping it rolls back.
                return Err(StoreError::QuotaExceeded);
            }
        }
        let row = sqlx::query_as::<_, ClientRow>(
            "INSERT INTO tenant.clients
               (id, client_id, name, kind, secret_hash, token_auth_method, jwks, scopes,
                post_logout_redirect_uris, cors_allowed_origins, grant_types, is_third_party, custom_css)
             VALUES ($1,$2,$3,$4,$5,$6,NULL,$7,$8,$9,$10,$11,$12)
             RETURNING id, client_id, name, kind, secret_hash, token_auth_method, jwks, custom_css,\n                       tls_client_cert_sha256,
                       cors_allowed_origins, scopes, grant_types, is_third_party, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(client_id)
        .bind(name)
        .bind(kind)
        .bind(secret_phc)
        .bind(token_auth_method)
        .bind(scopes)
        .bind(post_logout_redirect_uris)
        .bind(cors_allowed_origins)
        .bind(grant_types)
        .bind(is_third_party)
        .bind(custom_css)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "client"))?;

        for uri in redirect_uris {
            sqlx::query(
                "INSERT INTO tenant.redirect_uris (client_id, redirect_uri) VALUES ($1,$2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(row.id)
            .bind(uri)
            .execute(&mut *tx)
            .await?;
        }

        Ok(row)
    }

    /// Register a client and append its audit event in one transaction.
    ///
    /// The certificate pin and the back-channel URI are written by their own setters after this
    /// returns: both are idempotent updates keyed by the row id, and folding them in would mean
    /// teaching this function two more column shapes for one caller.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_client_audited(
        &self,
        tenant: &TenantRow,
        client_id: &str,
        name: &str,
        kind: &str,
        secret_phc: Option<&str>,
        token_auth_method: &str,
        scopes: &[String],
        grant_types: &[String],
        redirect_uris: &[String],
        post_logout_redirect_uris: &[String],
        cors_allowed_origins: &[String],
        is_third_party: bool,
        custom_css: Option<&str>,
        event: &monaca_audit::AuditEvent,
    ) -> Result<ClientRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = self
            .insert_client_tx(
                &mut tx,
                client_id,
                name,
                kind,
                secret_phc,
                token_auth_method,
                scopes,
                grant_types,
                redirect_uris,
                post_logout_redirect_uris,
                cors_allowed_origins,
                is_third_party,
                custom_css,
            )
            .await?;
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Insert one RFC 8628 device authorization.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_device_authorization(
        &self,
        tenant: &TenantRow,
        device_code_hash: &str,
        user_code: &str,
        client_id: Uuid,
        scope: &[String],
        interval_secs: i32,
        expires_at: OffsetDateTime,
    ) -> Result<DeviceAuthorizationRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeviceAuthorizationRow>(
            "INSERT INTO tenant.device_authorizations
               (id, device_code_hash, user_code, client_id, scope, interval_secs, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             RETURNING id, device_code_hash, user_code, client_id, scope, status, account_id,
                       org_id, session_id, auth_time, interval_secs, last_polled_at, expires_at,
                       created_at",
        )
        .bind(Uuid::now_v7())
        .bind(device_code_hash)
        .bind(user_code)
        .bind(client_id)
        .bind(scope)
        .bind(interval_secs)
        .bind(expires_at)
        .fetch_one(&pool)
        .await?)
    }

    /// The pending authorization for a user-entered code.
    pub async fn device_authorization_by_user_code(
        &self,
        tenant: &TenantRow,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorizationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeviceAuthorizationRow>(
            "SELECT id, device_code_hash, user_code, client_id, scope, status, account_id,
                    org_id, session_id, auth_time, interval_secs, last_polled_at, expires_at,
                    created_at
             FROM tenant.device_authorizations WHERE user_code = $1",
        )
        .bind(user_code)
        .fetch_optional(&pool)
        .await?)
    }

    /// Approve a pending user code for `account_id`/`org_id`.
    #[allow(clippy::too_many_arguments)]
    pub async fn approve_device_authorization(
        &self,
        tenant: &TenantRow,
        user_code: &str,
        account_id: Uuid,
        org_id: Uuid,
        session_id: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<Option<DeviceAuthorizationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeviceAuthorizationRow>(
            "UPDATE tenant.device_authorizations
             SET status = 'approved', account_id = $2, org_id = $3, session_id = $4,
                 auth_time = $5
             WHERE user_code = $1 AND status = 'pending' AND expires_at > $5
             RETURNING id, device_code_hash, user_code, client_id, scope, status, account_id,
                       org_id, session_id, auth_time, interval_secs, last_polled_at, expires_at,
                       created_at",
        )
        .bind(user_code)
        .bind(account_id)
        .bind(org_id)
        .bind(session_id)
        .bind(now)
        .fetch_optional(&pool)
        .await?)
    }

    /// Refuse a pending user code.
    pub async fn deny_device_authorization(
        &self,
        tenant: &TenantRow,
        user_code: &str,
        now: OffsetDateTime,
    ) -> Result<Option<DeviceAuthorizationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, DeviceAuthorizationRow>(
            "UPDATE tenant.device_authorizations
             SET status = 'denied'
             WHERE user_code = $1 AND status = 'pending' AND expires_at > $2
             RETURNING id, device_code_hash, user_code, client_id, scope, status, account_id,
                       org_id, session_id, auth_time, interval_secs, last_polled_at, expires_at,
                       created_at",
        )
        .bind(user_code)
        .bind(now)
        .fetch_optional(&pool)
        .await?)
    }

    /// Poll a device code, enforcing RFC 8628's interval and single-use rules in one transaction.
    pub async fn poll_device_authorization(
        &self,
        tenant: &TenantRow,
        device_code_hash: &str,
        client_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<DevicePoll, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, DeviceAuthorizationRow>(
            "SELECT id, device_code_hash, user_code, client_id, scope, status, account_id,
                    org_id, session_id, auth_time, interval_secs, last_polled_at, expires_at,
                    created_at
             FROM tenant.device_authorizations WHERE device_code_hash = $1 FOR UPDATE",
        )
        .bind(device_code_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(DevicePoll::NotFound);
        };
        if row.client_id != client_id {
            tx.rollback().await?;
            return Ok(DevicePoll::NotFound);
        }
        if row.expires_at <= now {
            tx.rollback().await?;
            return Ok(DevicePoll::Expired);
        }
        match row.status.as_str() {
            "approved" => {
                let account_state: Option<(String,)> =
                    sqlx::query_as("SELECT state FROM tenant.accounts WHERE id = $1 FOR SHARE")
                        .bind(row.account_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                if !account_state
                    .as_ref()
                    .is_some_and(|(state,)| state == "active")
                {
                    sqlx::query(
                        "UPDATE tenant.device_authorizations SET status = 'denied' WHERE id = $1",
                    )
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    return Ok(DevicePoll::AccountDisabled);
                }
                sqlx::query(
                    "UPDATE tenant.device_authorizations SET status = 'consumed' WHERE id = $1",
                )
                .bind(row.id)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(DevicePoll::Approved(row))
            }
            "denied" => {
                tx.rollback().await?;
                Ok(DevicePoll::Denied)
            }
            "consumed" => {
                tx.rollback().await?;
                Ok(DevicePoll::Consumed)
            }
            "pending" => {
                let too_soon = row
                    .last_polled_at
                    .is_some_and(|last| last + Duration::seconds(row.interval_secs as i64) > now);
                if too_soon {
                    tx.rollback().await?;
                    return Ok(DevicePoll::SlowDown);
                }
                sqlx::query(
                    "UPDATE tenant.device_authorizations SET last_polled_at = $2 WHERE id = $1",
                )
                .bind(row.id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(DevicePoll::Pending)
            }
            _ => {
                tx.rollback().await?;
                Ok(DevicePoll::NotFound)
            }
        }
    }

    /// Record a CIBA backchannel request — R6-02.
    ///
    /// `account_id` is bound here, at request time, from the agent's `login_hint`. That is the whole
    /// security model: the approval handler compares the signed-in account against this column, so an
    /// `auth_req_id` leaking to a third party does not let that party approve — they would be
    /// approving for an account that is not theirs, and the answer is `404`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_ciba_request(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        auth_req_id_hash: &str,
        client_id: Uuid,
        account_id: Uuid,
        scope: &[String],
        binding_message: &str,
        authorization_details: &Value,
        interval_secs: i32,
        expires_at: OffsetDateTime,
    ) -> Result<CibaRequestRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, CibaRequestRow>(
            "INSERT INTO tenant.ciba_requests
               (id, auth_req_id_hash, client_id, account_id, scope, binding_message,
                authorization_details, interval_secs, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             RETURNING id, auth_req_id_hash, client_id, account_id, scope, binding_message,
                       authorization_details, status, org_id, session_id, auth_time,
                       interval_secs, last_polled_at, expires_at, created_at",
        )
        .bind(id)
        .bind(auth_req_id_hash)
        .bind(client_id)
        .bind(account_id)
        .bind(scope)
        .bind(binding_message)
        .bind(authorization_details)
        .bind(interval_secs)
        .bind(expires_at)
        .fetch_one(&pool)
        .await?)
    }

    /// Create a pending CIBA decoy for an unmatched login hint.
    ///
    /// The row is deliberately separate from `ciba_requests`: it follows the poll timing and expiry
    /// behavior but can never appear in an account's approval list or mint a token.
    pub async fn create_ciba_decoy_request(
        &self,
        tenant: &TenantRow,
        auth_req_id_hash: &str,
        client_id: Uuid,
        interval_secs: i32,
        expires_at: OffsetDateTime,
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenant.ciba_decoy_requests
               (id, auth_req_id_hash, client_id, interval_secs, expires_at)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(id)
        .bind(auth_req_id_hash)
        .bind(client_id)
        .bind(interval_secs)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(id)
    }

    /// What is waiting for this account's decision, newest first.
    ///
    /// Only `pending` rows: an approval the account already acted on is not a decision it can make
    /// again, and showing it would invite a second, meaningless click.
    pub async fn pending_ciba_requests(
        &self,
        tenant: &TenantRow,
        account_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<Vec<CibaRequestRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, CibaRequestRow>(
            "SELECT id, auth_req_id_hash, client_id, account_id, scope, binding_message,
                    authorization_details, status, org_id, session_id, auth_time,
                    interval_secs, last_polled_at, expires_at, created_at
             FROM tenant.ciba_requests
             WHERE account_id = $1 AND status = 'pending' AND expires_at > $2
             ORDER BY created_at DESC",
        )
        .bind(account_id)
        .bind(now)
        .fetch_all(&pool)
        .await?)
    }

    /// The account's decision on a CIBA request.
    ///
    /// The `account_id` predicate is the access control: a request belonging to somebody else matches
    /// no row, so the caller cannot tell "not yours" from "does not exist". Returns `Ok(None)` when no
    /// pending request of this account has that id.
    pub async fn decide_ciba_request(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        account_id: Uuid,
        allow: bool,
        org_id: Option<Uuid>,
        session_id: Option<Uuid>,
        now: OffsetDateTime,
    ) -> Result<Option<CibaRequestRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let status = if allow { "approved" } else { "denied" };
        Ok(sqlx::query_as::<_, CibaRequestRow>(
            "UPDATE tenant.ciba_requests
             SET status = $3, org_id = COALESCE($4, org_id), session_id = $5, auth_time = $6
             WHERE id = $1 AND account_id = $2 AND status = 'pending' AND expires_at > $6
             RETURNING id, auth_req_id_hash, client_id, account_id, scope, binding_message,
                       authorization_details, status, org_id, session_id, auth_time,
                       interval_secs, last_polled_at, expires_at, created_at",
        )
        .bind(id)
        .bind(account_id)
        .bind(status)
        .bind(org_id)
        .bind(session_id)
        .bind(now)
        .fetch_optional(&pool)
        .await?)
    }

    /// Poll a CIBA `auth_req_id`, enforcing the interval and single use in one transaction.
    ///
    /// Same state machine as [`Self::poll_device_authorization`], for the same reasons: a poll that
    /// learns nothing must not be free (or the endpoint is a busy-loop), and an approval must be
    /// redeemable exactly once (or one human decision mints unlimited tokens).
    pub async fn poll_ciba_request(
        &self,
        tenant: &TenantRow,
        auth_req_id_hash: &str,
        client_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<CibaPoll, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, CibaRequestRow>(
            "SELECT id, auth_req_id_hash, client_id, account_id, scope, binding_message,
                    authorization_details, status, org_id, session_id, auth_time,
                    interval_secs, last_polled_at, expires_at, created_at
             FROM tenant.ciba_requests WHERE auth_req_id_hash = $1 FOR UPDATE",
        )
        .bind(auth_req_id_hash)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            let decoy: Option<(Uuid, Uuid, i32, Option<OffsetDateTime>, OffsetDateTime)> =
                sqlx::query_as(
                    "SELECT id, client_id, interval_secs, last_polled_at, expires_at
                     FROM tenant.ciba_decoy_requests WHERE auth_req_id_hash = $1 FOR UPDATE",
                )
                .bind(auth_req_id_hash)
                .fetch_optional(&mut *tx)
                .await?;
            let Some((id, decoy_client_id, interval_secs, last_polled_at, expires_at)) = decoy
            else {
                tx.rollback().await?;
                return Ok(CibaPoll::NotFound);
            };
            if decoy_client_id != client_id {
                tx.rollback().await?;
                return Ok(CibaPoll::NotFound);
            }
            if expires_at <= now {
                tx.rollback().await?;
                return Ok(CibaPoll::Expired);
            }
            if last_polled_at
                .is_some_and(|last| last + Duration::seconds(interval_secs as i64) > now)
            {
                tx.rollback().await?;
                return Ok(CibaPoll::SlowDown);
            }
            sqlx::query("UPDATE tenant.ciba_decoy_requests SET last_polled_at = $2 WHERE id = $1")
                .bind(id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(CibaPoll::Pending);
        };
        if row.client_id != client_id {
            tx.rollback().await?;
            return Ok(CibaPoll::NotFound);
        }
        if row.expires_at <= now {
            tx.rollback().await?;
            return Ok(CibaPoll::Expired);
        }
        match row.status.as_str() {
            "approved" => {
                sqlx::query("UPDATE tenant.ciba_requests SET status = 'consumed' WHERE id = $1")
                    .bind(row.id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(CibaPoll::Approved(row))
            }
            "denied" => {
                tx.rollback().await?;
                Ok(CibaPoll::Denied)
            }
            "consumed" => {
                tx.rollback().await?;
                Ok(CibaPoll::Consumed)
            }
            "pending" => {
                let too_soon = row
                    .last_polled_at
                    .is_some_and(|last| last + Duration::seconds(row.interval_secs as i64) > now);
                if too_soon {
                    tx.rollback().await?;
                    return Ok(CibaPoll::SlowDown);
                }
                sqlx::query("UPDATE tenant.ciba_requests SET last_polled_at = $2 WHERE id = $1")
                    .bind(row.id)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(CibaPoll::Pending)
            }
            _ => {
                tx.rollback().await?;
                Ok(CibaPoll::NotFound)
            }
        }
    }

    /// Store (or clear) a client's key set and switch it to `private_key_jwt` — R1-07.
    ///
    /// Clearing leaves the auth method alone: a client that goes back to a secret keeps a working
    /// path instead of being left with an auth method and no key.
    pub async fn set_client_jwks(
        &self,
        tenant: &TenantRow,
        client_row_id: Uuid,
        jwks: Option<&Value>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.clients SET jwks = $2,
                    token_auth_method = CASE WHEN $2 IS NULL THEN token_auth_method
                                            ELSE 'private_key_jwt' END
              WHERE id = $1",
        )
        .bind(client_row_id)
        .bind(jwks)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Replace the editable fields of a client; false when the row does not exist.
    ///
    /// The protocol id, the kind and the secret are immutable here. A `None` list is left alone;
    /// a `Some` list replaces the stored set wholesale (including an empty one).
    /// Update the fields named, and append the event that describes it, in one transaction.
    ///
    /// The event is optional so a caller without one keeps the old behaviour; every caller today
    /// passes one, because a client that changed without a record is what P1-8 is about.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_client(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        name: Option<&str>,
        scopes: Option<&[String]>,
        grant_types: Option<&[String]>,
        redirect_uris: Option<&[String]>,
        post_logout_redirect_uris: Option<&[String]>,
        cors_allowed_origins: Option<&[String]>,
        custom_css: Option<&str>,
        tls_client_cert_sha256: Option<Option<&str>>,
        jwks: Option<Option<&Value>>,
        backchannel_logout_uri: Option<Option<&str>>,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = sqlx::query(
            "UPDATE tenant.clients
             SET name = COALESCE($2, name),
                 scopes = COALESCE($3, scopes),
                 grant_types = COALESCE($4, grant_types),
                 post_logout_redirect_uris = COALESCE($5, post_logout_redirect_uris),
                 cors_allowed_origins = COALESCE($6, cors_allowed_origins),
                 custom_css = CASE WHEN $7 IS NULL THEN custom_css
                                   WHEN $7 = '' THEN NULL ELSE $7 END
             WHERE id = $1",
        )
        .bind(id)
        .bind(name)
        .bind(scopes)
        .bind(grant_types)
        .bind(post_logout_redirect_uris)
        .bind(cors_allowed_origins)
        .bind(custom_css)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }

        // The pin and the key set move the authentication method with them, which is why they are
        // spelled out here rather than delegated: the two setters below still exist for callers
        // that are not this one, and they disagree with each other about the default method.
        if let Some(pin) = tls_client_cert_sha256 {
            let method = if pin.is_some() {
                "tls_client_auth"
            } else {
                "client_secret_basic"
            };
            sqlx::query(
                "UPDATE tenant.clients
                 SET tls_client_cert_sha256 = $2, token_auth_method = $3, updated_at = now()
                 WHERE id = $1",
            )
            .bind(id)
            .bind(pin)
            .bind(method)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(keys) = jwks {
            sqlx::query(
                "UPDATE tenant.clients SET jwks = $2,
                 token_auth_method = CASE WHEN $2 IS NULL THEN token_auth_method
                 ELSE 'private_key_jwt' END
                 WHERE id = $1",
            )
            .bind(id)
            .bind(keys)
            .execute(&mut *tx)
            .await?;
        }

        // The registered back-channel endpoint lives in its own table, and clearing it is a DELETE
        // rather than a NULL: "no endpoint" and "an endpoint that was erased" have to be one fact.
        if let Some(uri) = backchannel_logout_uri {
            match uri {
                Some(uri) => {
                    sqlx::query(
                        "INSERT INTO tenant.client_backchannel_logout (client_id, uri, updated_at)
                         VALUES ($1,$2,now())
                         ON CONFLICT (client_id) DO UPDATE SET uri = EXCLUDED.uri, updated_at = now()",
                    )
                    .bind(id)
                    .bind(uri)
                    .execute(&mut *tx)
                    .await?;
                }
                None => {
                    sqlx::query(
                        "DELETE FROM tenant.client_backchannel_logout WHERE client_id = $1",
                    )
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                }
            }
        }

        if let Some(uris) = redirect_uris {
            sqlx::query("DELETE FROM tenant.redirect_uris WHERE client_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            for uri in uris {
                sqlx::query(
                    "INSERT INTO tenant.redirect_uris (client_id, redirect_uri) VALUES ($1,$2)
                     ON CONFLICT DO NOTHING",
                )
                .bind(id)
                .bind(uri)
                .execute(&mut *tx)
                .await?;
            }
        }

        if let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Replace a client's secret hash; false when the row does not exist.
    pub async fn set_client_secret(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        secret_phc: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("UPDATE tenant.clients SET secret_hash = $2 WHERE id = $1")
            .bind(id)
            .bind(secret_phc)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete a client; its codes, refresh tokens and redirect URIs cascade.
    pub async fn delete_client(&self, tenant: &TenantRow, id: Uuid) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.clients WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Every origin any application of the tenant registered for CORS, de-duplicated.
    ///
    /// A preflight request carries no `client_id`, so the browser's gate has to be decided from
    /// the tenant's whole application set; the union is that set.
    pub async fn tenant_cors_origins(&self, tenant: &TenantRow) -> Result<Vec<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT DISTINCT origin
             FROM tenant.clients
             CROSS JOIN LATERAL unnest(cors_allowed_origins) AS o(origin)
             ORDER BY origin",
        )
        .fetch_all(&pool)
        .await?;
        Ok(rows.into_iter().map(|(origin,)| origin).collect())
    }

    // ---------------------------------------------------------------- consent grants

    /// The account's *remembered* approval for a client, if any.
    ///
    /// A one-shot row is deliberately invisible here: it is listed and revocable, but it never
    /// covers a later authorize request.
    pub async fn consent(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        client_row_id: Uuid,
    ) -> Result<Option<ConsentRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ConsentRow>(
            "SELECT account_id, client_id, scopes, kind, interaction_id, granted_at, updated_at
             FROM tenant.consents
             WHERE account_id = $1 AND client_id = $2 AND kind = 'remember'",
        )
        .bind(account_id.uuid())
        .bind(client_row_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Every approval (remembered and one-shot) the account holds for one client.
    pub async fn consents_for_client(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        client_row_id: Uuid,
    ) -> Result<Vec<ConsentRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ConsentRow>(
            "SELECT account_id, client_id, scopes, kind, interaction_id, granted_at, updated_at
             FROM tenant.consents WHERE account_id = $1 AND client_id = $2
             ORDER BY granted_at",
        )
        .bind(account_id.uuid())
        .bind(client_row_id)
        .fetch_all(&pool)
        .await?)
    }

    /// Record or refresh an approval; approving again keeps the original `granted_at`.
    ///
    /// Remembering supersedes a pending one-shot row for the same client, because the remembered
    /// scopes now cover everything that row listed.
    pub async fn upsert_consent(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        client_row_id: Uuid,
        scopes: &[String],
        kind: &str,
        interaction_id: Option<&str>,
    ) -> Result<ConsentRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, ConsentRow>(
            "INSERT INTO tenant.consents (account_id, client_id, scopes, kind, interaction_id)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (account_id, client_id, kind)
             DO UPDATE SET scopes = EXCLUDED.scopes,
                           interaction_id = EXCLUDED.interaction_id,
                           updated_at = now()
             RETURNING account_id, client_id, scopes, kind, interaction_id, granted_at, updated_at",
        )
        .bind(account_id.uuid())
        .bind(client_row_id)
        .bind(scopes)
        .bind(kind)
        .bind(interaction_id)
        .fetch_one(&mut *tx)
        .await?;
        if kind == "remember" {
            sqlx::query(
                "DELETE FROM tenant.consents
                 WHERE account_id = $1 AND client_id = $2 AND kind = 'one_shot'",
            )
            .bind(account_id.uuid())
            .bind(client_row_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Third-party applications this account approved, most recently used first.
    pub async fn authorized_apps(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<AuthorizedAppRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AuthorizedAppRow>(
            "SELECT c.client_id, c.name, g.scopes, g.kind, g.granted_at, g.updated_at
             FROM tenant.consents g
             JOIN tenant.clients c ON c.id = g.client_id
             WHERE g.account_id = $1
             ORDER BY g.updated_at DESC, c.name, g.kind",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Remove every approval for one client; false when the account held none.
    pub async fn revoke_consent(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        client_row_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result =
            sqlx::query("DELETE FROM tenant.consents WHERE account_id = $1 AND client_id = $2")
                .bind(account_id.uuid())
                .bind(client_row_id)
                .execute(&pool)
                .await?;
        Ok(result.rows_affected() > 0)
    }

    // ---------------------------------------------------------------- sessions

    /// Insert a sign-in session. The row id is the cookie value's source of truth.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_session(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
        account_id: Uuid,
        client_row_id: Option<Uuid>,
        at: OffsetDateTime,
        expires_at: OffsetDateTime,
        idle_timeout_secs: i32,
        user_agent: Option<&str>,
        ip: Option<&str>,
    ) -> Result<(), StoreError> {
        let idle_expires_at =
            expires_at.min(at + time::Duration::seconds(i64::from(idle_timeout_secs.max(1))));
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query(
            "INSERT INTO tenant.sessions
               (id, account_id, client_id, expires_at, last_seen_at, idle_expires_at, user_agent, ip)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8::inet)",
        )
        .bind(session_id)
        .bind(account_id)
        .bind(client_row_id)
        .bind(expires_at)
        .bind(at)
        .bind(idle_expires_at)
        .bind(user_agent)
        .bind(ip)
        .execute(&mut *tx)
        .await?;
        // The per-day activity row is the incremental source for "daily active accounts" and
        // "logins": one upsert per sign-in, and the day's read is bounded by today's rows.
        sqlx::query(
            "INSERT INTO tenant.usage_daily (day, account_id, logins)
             VALUES ((now() AT TIME ZONE 'UTC')::date, $1, 1)
             ON CONFLICT (day, account_id) DO UPDATE
               SET logins = tenant.usage_daily.logins + 1",
        )
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// A session by id, revoked or not. The caller decides whether it is still usable.
    pub async fn session_by_id(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
    ) -> Result<Option<SessionRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SessionRow>(
            "SELECT id, account_id, client_id, issued_at, expires_at, revoked_at,
                    last_seen_at, idle_expires_at, user_agent
             FROM tenant.sessions WHERE id = $1",
        )
        .bind(session_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Record active use of a session, sliding `last_seen_at` and `idle_expires_at` (capped by
    /// `expires_at`). Returns `false` if the session is revoked, expired, or idle-expired.
    pub async fn touch_session(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
        at: OffsetDateTime,
        idle_timeout_secs: i32,
    ) -> Result<bool, StoreError> {
        let timeout_secs = i64::from(idle_timeout_secs.max(1));
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.sessions
             SET last_seen_at = $2,
                 idle_expires_at = LEAST(expires_at, $2 + ($3::bigint * interval '1 second'))
             WHERE id = $1
               AND revoked_at IS NULL
               AND expires_at > $2
               AND idle_expires_at > $2
               AND last_seen_at + ($3::bigint * interval '1 second') > $2",
        )
        .bind(session_id)
        .bind(at)
        .bind(timeout_secs)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    /// Freeze `idle_expires_at` on an idle-expired session so raising `session_idle_timeout_secs`
    /// later cannot resurrect it.
    pub async fn mark_session_idle_expired(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.sessions
             SET idle_expires_at = LEAST(idle_expires_at, $2)
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Every session of an account that is not revoked and not expired (including idle timeout).
    pub async fn list_sessions(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Vec<SessionRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SessionRow>(
            "SELECT s.id, s.account_id, s.client_id, s.issued_at, s.expires_at, s.revoked_at,
                    s.last_seen_at, s.idle_expires_at, s.user_agent
             FROM tenant.sessions s
             CROSS JOIN tenant.sign_in_experience sie
             WHERE sie.singleton
               AND s.account_id = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND s.idle_expires_at > now()
               AND s.last_seen_at + (sie.session_idle_timeout_secs::bigint * interval '1 second') > now()
             ORDER BY s.last_seen_at DESC",
        )
        .bind(account_id.uuid())
        .fetch_all(&pool)
        .await?)
    }

    /// Whether a session is still live. An access token or refresh token carrying this session's
    /// `sid` is only accepted while the answer is true. If the session is past its idle deadline,
    /// its `idle_expires_at` is frozen so a later config raise cannot resurrect it.
    pub async fn session_is_active(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(bool,)> = sqlx::query_as(
            "SELECT (s.idle_expires_at > now()
                     AND s.last_seen_at + (sie.session_idle_timeout_secs::bigint * interval '1 second') > now())
             FROM tenant.sessions s
             CROSS JOIN tenant.sign_in_experience sie
             WHERE sie.singleton
               AND s.id = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > now()",
        )
        .bind(session_id)
        .fetch_optional(&pool)
        .await?;
        match row {
            Some((true,)) => Ok(true),
            Some((false,)) => {
                sqlx::query(
                    "UPDATE tenant.sessions
                     SET idle_expires_at = LEAST(idle_expires_at, now())
                     WHERE id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .execute(&pool)
                .await?;
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Revoke every refresh token issued by one session. A session kick must end renewal, not just
    /// the SSO cookie.
    pub async fn revoke_session_refresh_tokens(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.refresh_tokens SET revoked_at = now()
             WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Live sessions and active refresh tokens for the delete dry-run.
    pub async fn account_token_counts(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<(i64, i64), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let sessions: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tenant.sessions s
             CROSS JOIN tenant.sign_in_experience sie
             WHERE sie.singleton
               AND s.account_id = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND s.idle_expires_at > now()
               AND s.last_seen_at + (sie.session_idle_timeout_secs::bigint * interval '1 second') > now()",
        )
        .bind(account_id.uuid())
        .fetch_one(&pool)
        .await?;
        let refresh: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tenant.refresh_tokens
             WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > now()",
        )
        .bind(account_id.uuid())
        .fetch_one(&pool)
        .await?;
        Ok((sessions.0, refresh.0))
    }

    /// How many active tenant administrators exist, so an operator cannot delete the last one.
    pub async fn count_tenant_admins(&self, tenant: &TenantRow) -> Result<i64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tenant.accounts
             WHERE is_tenant_admin AND state = 'active'",
        )
        .fetch_one(&pool)
        .await?;
        Ok(row.0)
    }

    /// Revoke one session. Returns whether a live session was actually revoked.
    pub async fn revoke_session(
        &self,
        tenant: &TenantRow,
        session_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.sessions SET revoked_at = now()
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Revoke every live session of an account. Returns how many were revoked.
    pub async fn revoke_account_sessions(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.sessions SET revoked_at = now()
             WHERE account_id = $1 AND revoked_at IS NULL",
        )
        .bind(account_id.uuid())
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Revoke every live session of an account except `keep` — the browser making the change.
    pub async fn revoke_other_sessions(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        keep: Uuid,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.sessions SET revoked_at = now()
             WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL",
        )
        .bind(account_id.uuid())
        .bind(keep)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    // ------------------------------------------------------- verification codes

    /// Issue a verification code, retiring every earlier live code for the same purpose and
    /// address in one transaction — an old code stops working the moment a new one is sent.
    pub async fn insert_verification_code(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        identifier: &str,
        code_hash: &str,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        sqlx::query(
            "UPDATE tenant.verification_codes SET consumed_at = now()
             WHERE purpose = $1 AND identifier = $2 AND consumed_at IS NULL",
        )
        .bind(purpose)
        .bind(identifier)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO tenant.verification_codes (id, purpose, identifier, code_hash, expires_at)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(Uuid::now_v7())
        .bind(purpose)
        .bind(identifier)
        .bind(code_hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// The newest unconsumed code for a purpose and address, expired or not.
    pub async fn verification_code_latest(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        identifier: &str,
    ) -> Result<Option<VerificationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, VerificationRow>(
            "SELECT id, purpose, identifier, code_hash, attempts, expires_at, consumed_at, created_at
             FROM tenant.verification_codes
             WHERE purpose = $1 AND identifier = $2 AND consumed_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(purpose)
        .bind(identifier)
        .fetch_optional(&pool)
        .await?)
    }

    /// A live code or link token looked up by its hash alone (§6.1 sign-in links).
    ///
    /// A link carries only the token, not the address, so the row found here supplies the
    /// identifier the link signs in. `code_hash` is a 256-bit secret for a link, which is why no
    /// attempt counter is consulted on this path.
    pub async fn verification_code_by_hash(
        &self,
        tenant: &TenantRow,
        purpose: &str,
        code_hash: &str,
    ) -> Result<Option<VerificationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, VerificationRow>(
            "SELECT id, purpose, identifier, code_hash, attempts, expires_at, consumed_at, created_at
             FROM tenant.verification_codes
             WHERE purpose = $1 AND code_hash = $2 AND consumed_at IS NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(purpose)
        .bind(code_hash)
        .fetch_optional(&pool)
        .await?)
    }

    /// Count one failed attempt against a live code and return the new total.
    ///
    /// Returns `None` when the code was already consumed, which makes the caller's answer the
    /// same as an unknown code.
    pub async fn verification_code_attempt(
        &self,
        tenant: &TenantRow,
        code_id: Uuid,
    ) -> Result<Option<i32>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(i32,)> = sqlx::query_as(
            "UPDATE tenant.verification_codes SET attempts = attempts + 1
             WHERE id = $1 AND consumed_at IS NULL
             RETURNING attempts",
        )
        .bind(code_id)
        .fetch_optional(&pool)
        .await?;
        Ok(row.map(|(attempts,)| attempts))
    }

    /// Redeem a code. Returns whether this call was the one that consumed it.
    pub async fn consume_verification_code(
        &self,
        tenant: &TenantRow,
        code_id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.verification_codes SET consumed_at = now()
             WHERE id = $1 AND consumed_at IS NULL",
        )
        .bind(code_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    // ------------------------------------------------------------- signing keys

    /// Materialize a client whose identity is a URL (R1-10).
    ///
    /// The fetched document is the source of truth; this writes it into the ordinary tables so every
    /// existing check — redirect matching, PKCE, grant types — keeps working unchanged. A repeated
    /// call replaces the name and the redirect URIs, which is what a TTL refresh means.
    pub async fn materialize_metadata_client(
        &self,
        tenant: &TenantRow,
        client_id: &str,
        name: &str,
        redirect_uris: &[String],
        scopes: &[String],
    ) -> Result<ClientRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row: ClientRow = sqlx::query_as(
            "INSERT INTO tenant.clients
                 (id, client_id, name, kind, token_auth_method, metadata_url, scopes, grant_types, is_third_party)
             VALUES ($1, $2, $3, 'public', 'none', $2, $4, ARRAY['authorization_code','refresh_token'], true)
             ON CONFLICT (client_id) DO UPDATE
                 SET name = EXCLUDED.name, metadata_url = EXCLUDED.metadata_url,
                      scopes = EXCLUDED.scopes, grant_types = ARRAY['authorization_code','refresh_token'], is_third_party = true
             RETURNING id, client_id, name, kind, secret_hash, token_auth_method, jwks,
                       tls_client_cert_sha256, custom_css, cors_allowed_origins, scopes, grant_types, is_third_party, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(client_id)
        .bind(name)
        .bind(scopes)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM tenant.redirect_uris WHERE client_id = $1")
            .bind(row.id)
            .execute(&mut *tx)
            .await?;
        for uri in redirect_uris {
            sqlx::query(
                "INSERT INTO tenant.redirect_uris (client_id, redirect_uri) VALUES ($1,$2)",
            )
            .bind(row.id)
            .bind(uri)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Merge `absorbed` into `survivor` on the tenant side (R3-06).
    ///
    /// Refusals are checked **before** any write, and the writes are one transaction: a half-merged
    /// account could sign in as one person and act as another.
    ///
    /// Sessions of the absorbed account are **deleted**, not moved — re-pointing them would turn
    /// "merge two accounts" into "take over an active session" (ADR 0016).
    pub async fn merge_accounts(
        &self,
        tenant: &TenantRow,
        survivor: Uuid,
        absorbed: Uuid,
    ) -> Result<Result<(), MergeRefusal>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let result = self
            .merge_accounts_in_transaction(&mut tx, survivor, absorbed)
            .await?;
        if result.is_ok() {
            tx.commit().await?;
        } else {
            tx.rollback().await?;
        }
        Ok(result)
    }

    /// Check merge refusals and lock both tenant accounts before any organization rows move.
    pub async fn check_merge_accounts(
        &self,
        conn: &mut PgConnection,
        survivor: Uuid,
        absorbed: Uuid,
    ) -> Result<Result<(), MergeRefusal>, StoreError> {
        let emails: Vec<(Uuid, bool)> = sqlx::query_as(
            "SELECT id, is_tenant_admin FROM tenant.accounts
             WHERE id = ANY($1) ORDER BY id FOR UPDATE",
        )
        .bind(&[survivor, absorbed][..])
        .fetch_all(&mut *conn)
        .await?;
        let Some((_, survivor_admin)) = emails.iter().find(|(id, _)| *id == survivor) else {
            return Ok(Err(MergeRefusal::UnknownAccount));
        };
        let Some((_, absorbed_admin)) = emails.iter().find(|(id, _)| *id == absorbed) else {
            return Ok(Err(MergeRefusal::UnknownAccount));
        };
        if *absorbed_admin && !*survivor_admin {
            return Ok(Err(MergeRefusal::WouldEscalate));
        }

        let collision: Option<(String, String)> = sqlx::query_as(
            "SELECT l.kind, l.value FROM tenant.account_identifiers l
              WHERE l.account_id = $1
                AND EXISTS (SELECT 1 FROM tenant.account_identifiers s
                             WHERE s.account_id = $2
                               AND s.kind = l.kind AND lower(s.value) = lower(l.value))
              LIMIT 1",
        )
        .bind(absorbed)
        .bind(survivor)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((kind, value)) = collision {
            return Ok(Err(MergeRefusal::IdentifierCollision(format!(
                "{kind}:{value}"
            ))));
        }
        Ok(Ok(()))
    }

    /// Merge tenant-side rows into the survivor inside an existing tenant transaction.
    ///
    /// Call [`Self::check_merge_accounts`] before applying organization changes. This method
    /// checks again after those changes and performs every tenant-side write without committing.
    pub async fn merge_accounts_in_transaction(
        &self,
        conn: &mut PgConnection,
        survivor: Uuid,
        absorbed: Uuid,
    ) -> Result<Result<(), MergeRefusal>, StoreError> {
        if let Err(refusal) = self.check_merge_accounts(conn, survivor, absorbed).await? {
            return Ok(Err(refusal));
        }
        let (absorbed_email,): (String,) =
            sqlx::query_as("SELECT primary_email FROM tenant.accounts WHERE id = $1")
                .bind(absorbed)
                .fetch_one(&mut *conn)
                .await?;
        // A person has **one** password. Moving the absorbed account's password credential would
        // leave the survivor with two, and a sign-in that picks the other one rejects the password
        // the person actually uses. Other credential kinds (passkeys, social identities) move: they
        // are additional doors into the same person, not a second password.
        sqlx::query("DELETE FROM tenant.credentials WHERE account_id = $1 AND kind = 'password'")
            .bind(absorbed)
            .execute(&mut *conn)
            .await?;
        for statement in [
            "UPDATE tenant.account_identifiers SET account_id = $1 WHERE account_id = $2",
            "UPDATE tenant.credentials SET account_id = $1 WHERE account_id = $2",
            "UPDATE tenant.auth_codes SET account_id = $1 WHERE account_id = $2",
            "UPDATE tenant.refresh_tokens SET account_id = $1 WHERE account_id = $2",
        ] {
            sqlx::query(statement)
                .bind(survivor)
                .bind(absorbed)
                .execute(&mut *conn)
                .await?;
        }
        // Now that the absorbed row has moved, make sure the absorbed address survives as an
        // identifier even if that account never had one of its own.
        sqlx::query(
            "INSERT INTO tenant.account_identifiers (id, account_id, kind, value)
             SELECT $1, $2, 'email', $3
              WHERE NOT EXISTS (SELECT 1 FROM tenant.account_identifiers
                                 WHERE account_id = $2 AND kind = 'email'
                                   AND lower(value) = lower($3))",
        )
        .bind(Uuid::now_v7())
        .bind(survivor)
        .bind(absorbed_email)
        .execute(&mut *conn)
        .await?;
        // Not moved: a merge must not extend the authority of whoever was signed in as the
        // duplicate.
        sqlx::query("DELETE FROM tenant.sessions WHERE account_id = $1")
            .bind(absorbed)
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM tenant.accounts WHERE id = $1")
            .bind(absorbed)
            .execute(&mut *conn)
            .await?;
        Ok(Ok(()))
    }

    /// The policy for one (resource type, action), or `None` when none is registered (R5-02).
    ///
    /// `None` is not "allow": the caller must treat the absence of a policy as a denial, and the
    /// type here is `Option` rather than a defaulted string so that it has to.
    pub async fn instance_policy(
        &self,
        tenant: &TenantRow,
        resource_type: &str,
        action: &str,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_scalar::<_, String>(
            "SELECT policy_text FROM tenant.instance_policies
             WHERE resource_type = $1 AND action = $2",
        )
        .bind(resource_type)
        .bind(action)
        .fetch_optional(&pool)
        .await?)
    }

    /// Register or replace the policy for one (resource type, action).
    pub async fn upsert_instance_policy(
        &self,
        tenant: &TenantRow,
        resource_type: &str,
        action: &str,
        policy_text: &str,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.instance_policies (id, resource_type, action, policy_text)
             VALUES ($1,$2,$3,$4)
             ON CONFLICT (resource_type, action) DO UPDATE
                 SET policy_text = EXCLUDED.policy_text, updated_at = now()",
        )
        .bind(Uuid::now_v7())
        .bind(resource_type)
        .bind(action)
        .bind(policy_text)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Remove the policy for one (resource type, action); `false` when there was none.
    ///
    /// Removing a policy must make the next decision a denial, not a default: that is what
    /// "fail-closed" means operationally, and it is why the read side returns `Option`.
    pub async fn delete_instance_policy(
        &self,
        tenant: &TenantRow,
        resource_type: &str,
        action: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.instance_policies WHERE resource_type = $1 AND action = $2",
        )
        .bind(resource_type)
        .bind(action)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The live checkpoint signing key, if one has been cut yet (R6-06).
    pub async fn active_checkpoint_key(
        &self,
        tenant: &TenantRow,
    ) -> Result<Option<CheckpointKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, CheckpointKeyRow>(
            "SELECT id, private_enc, public_jwk FROM tenant.audit_checkpoint_keys
             WHERE retired_at IS NULL LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?)
    }

    /// Store a freshly generated checkpoint key. The caller seals the private half first.
    pub async fn insert_checkpoint_key(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        private_enc: &[u8],
        public_jwk: &Value,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.audit_checkpoint_keys (id, private_enc, public_jwk)
             VALUES ($1,$2,$3)",
        )
        .bind(id)
        .bind(private_enc)
        .bind(public_jwk)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// The SP's live RSA key, if one has been generated (R4-03).
    pub async fn active_saml_sp_key(
        &self,
        tenant: &TenantRow,
    ) -> Result<Option<SamlSpKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SamlSpKeyRow>(
            "SELECT id, private_enc, cert_pem, created_at FROM tenant.saml_sp_keys
             WHERE retired_at IS NULL
             LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?)
    }

    /// Store a freshly generated SP key. The caller seals the private half first.
    pub async fn insert_saml_sp_key(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        private_enc: &[u8],
        cert_pem: &str,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.saml_sp_keys (id, private_enc, cert_pem) VALUES ($1,$2,$3)",
        )
        .bind(id)
        .bind(private_enc)
        .bind(cert_pem)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Retire the live SP key; `false` when there is none.
    pub async fn retire_saml_sp_key(&self, tenant: &TenantRow) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.saml_sp_keys SET retired_at = now() WHERE retired_at IS NULL",
        )
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// The tenant's active signing key (`is_active = true`), if provisioned.
    pub async fn active_signing_key(
        &self,
        tenant: &TenantRow,
    ) -> Result<Option<SigningKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SigningKeyRow>(
            "SELECT id, private_enc, public_jwk FROM tenant.signing_keys
             WHERE is_active AND alg = 'ES256'
             LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?)
    }

    /// Lightweight metadata of the tenant's active signing key for multi-instance cache validation.
    pub async fn active_signing_key_meta(
        &self,
        tenant: &TenantRow,
    ) -> Result<Option<SigningKeyMetaRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SigningKeyMetaRow>(
            "SELECT id, created_at FROM tenant.signing_keys
             WHERE is_active AND alg = 'ES256'
             LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?)
    }

    /// Every signing key published in JWKS (active plus retiring keys within their overlap window).
    pub async fn jwks_signing_keys(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SigningKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SigningKeyRow>(
            "SELECT id, private_enc, public_jwk FROM tenant.signing_keys
             WHERE is_active
                OR (retired_at IS NULL AND overlap_until IS NOT NULL AND overlap_until > now())
             ORDER BY is_active DESC, created_at DESC",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Alias for [`Self::jwks_signing_keys`].
    pub async fn signing_keys(&self, tenant: &TenantRow) -> Result<Vec<SigningKeyRow>, StoreError> {
        self.jwks_signing_keys(tenant).await
    }

    /// Every signing key row (public metadata only) for `GET /v1/signing-keys`.
    pub async fn list_signing_keys(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<SigningKeyDetailRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, SigningKeyDetailRow>(
            "SELECT id, alg, public_jwk, is_active, created_at, rotated_at, overlap_until, retired_at
             FROM tenant.signing_keys
             ORDER BY is_active DESC, created_at DESC",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Insert an initial active signing key (`ON CONFLICT DO NOTHING` guards concurrent boot races).
    pub async fn insert_signing_key(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        private_enc: &[u8],
        public_jwk: &Value,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.signing_keys (id, private_enc, public_jwk, is_active)
             VALUES ($1,$2,$3,true)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(private_enc)
        .bind(public_jwk)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Atomically demote the current active signing key and insert a new active key.
    ///
    /// When `overlap_secs == 0`, the demoted key is retired immediately using
    /// `GREATEST(now(), created_at + interval '1 microsecond')` to satisfy `retired_at > created_at`.
    pub async fn rotate_signing_key(
        &self,
        tenant: &TenantRow,
        new_id: Uuid,
        new_private_enc: &[u8],
        new_public_jwk: &Value,
        overlap_secs: i64,
    ) -> Result<(SigningKeyDetailRow, Option<Uuid>, Option<OffsetDateTime>), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let prev: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM tenant.signing_keys
             WHERE is_active AND alg = 'ES256'
             FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await?;

        let mut prev_id = None;
        let mut overlap_until = None;
        if let Some((id,)) = prev {
            prev_id = Some(id);
            if overlap_secs == 0 {
                let row: (OffsetDateTime,) = sqlx::query_as(
                    "UPDATE tenant.signing_keys
                     SET is_active = false,
                         rotated_at = now(),
                         overlap_until = now(),
                         retired_at = GREATEST(now(), created_at + interval '1 microsecond')
                     WHERE id = $1
                     RETURNING overlap_until",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                overlap_until = Some(row.0);
            } else {
                let row: (OffsetDateTime,) = sqlx::query_as(
                    "UPDATE tenant.signing_keys
                     SET is_active = false,
                         rotated_at = now(),
                         overlap_until = now() + ($2::bigint * interval '1 second')
                     WHERE id = $1
                     RETURNING overlap_until",
                )
                .bind(id)
                .bind(overlap_secs)
                .fetch_one(&mut *tx)
                .await?;
                overlap_until = Some(row.0);
            }
        }

        let created = sqlx::query_as::<_, SigningKeyDetailRow>(
            "INSERT INTO tenant.signing_keys (id, private_enc, public_jwk, is_active)
             VALUES ($1, $2, $3, true)
             RETURNING id, alg, public_jwk, is_active, created_at, rotated_at, overlap_until, retired_at",
        )
        .bind(new_id)
        .bind(new_private_enc)
        .bind(new_public_jwk)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((created, prev_id, overlap_until))
    }

    /// Retire a non-active signing key identified by `key_...`, raw UUID, or `public_jwk->>'kid'`.
    pub async fn retire_signing_key(
        &self,
        tenant: &TenantRow,
        key_or_kid: &str,
    ) -> Result<SigningKeyDetailRow, StoreError> {
        let parsed_uuid = KeyId::parse(key_or_kid)
            .map(|kid| kid.uuid())
            .ok()
            .or_else(|| Uuid::parse_str(key_or_kid).ok());

        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let existing = match parsed_uuid {
            Some(uuid) => {
                sqlx::query_as::<_, SigningKeyDetailRow>(
                    "SELECT id, alg, public_jwk, is_active, created_at, rotated_at, overlap_until, retired_at
                     FROM tenant.signing_keys
                     WHERE id = $1 OR public_jwk->>'kid' = $2
                     FOR UPDATE",
                )
                .bind(uuid)
                .bind(key_or_kid)
                .fetch_optional(&mut *tx)
                .await?
            }
            None => {
                sqlx::query_as::<_, SigningKeyDetailRow>(
                    "SELECT id, alg, public_jwk, is_active, created_at, rotated_at, overlap_until, retired_at
                     FROM tenant.signing_keys
                     WHERE public_jwk->>'kid' = $1
                     FOR UPDATE",
                )
                .bind(key_or_kid)
                .fetch_optional(&mut *tx)
                .await?
            }
        };

        let Some(row) = existing else {
            return Err(StoreError::NotFound {
                entity: "signing key",
                id: key_or_kid.to_owned(),
            });
        };

        if row.is_active {
            return Err(StoreError::Conflict {
                entity: "signing key",
                id: key_or_kid.to_owned(),
            });
        }

        let updated = sqlx::query_as::<_, SigningKeyDetailRow>(
            "UPDATE tenant.signing_keys
             SET retired_at = COALESCE(retired_at, GREATEST(now(), created_at + interval '1 microsecond')),
                 overlap_until = LEAST(COALESCE(overlap_until, now()), now())
             WHERE id = $1
             RETURNING id, alg, public_jwk, is_active, created_at, rotated_at, overlap_until, retired_at",
        )
        .bind(row.id)
        .fetch_one(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(updated)
    }

    // -------------------------------------------------------------- auth codes

    /// Store an authorization code (only its hash).
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_auth_code(
        &self,
        tenant: &TenantRow,
        code_hash: &str,
        client_row_id: Uuid,
        account_id: Uuid,
        org_id: Uuid,
        redirect_uri: &str,
        scope: &[String],
        code_challenge: &str,
        nonce: Option<&str>,
        resource: Option<&str>,
        session_id: Option<Uuid>,
        dpop_jkt: Option<&str>,
        auth_time: OffsetDateTime,
        acr: Option<&str>,
        amr: Option<&[String]>,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.auth_codes
               (id, code_hash, client_id, account_id, org_id, redirect_uri, scope,
                code_challenge, nonce, resource, session_id, dpop_jkt, auth_time, acr, amr,
                expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
        )
        .bind(Uuid::now_v7())
        .bind(code_hash)
        .bind(client_row_id)
        .bind(account_id)
        .bind(org_id)
        .bind(redirect_uri)
        .bind(scope)
        .bind(code_challenge)
        .bind(nonce)
        .bind(resource)
        .bind(session_id)
        .bind(dpop_jkt)
        .bind(auth_time)
        .bind(acr)
        .bind(amr)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Atomically consume an authorization code: `UPDATE … WHERE consumed_at IS NULL RETURNING`.
    pub async fn take_auth_code(
        &self,
        tenant: &TenantRow,
        code_hash: &str,
    ) -> Result<Option<AuthCodeRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AuthCodeRow>(
            "UPDATE tenant.auth_codes SET consumed_at = now()
             WHERE code_hash = $1 AND consumed_at IS NULL AND expires_at > now()
             RETURNING code_hash, client_id, account_id, org_id, redirect_uri, scope,
                       code_challenge, nonce, resource, session_id, dpop_jkt, auth_time,
                       acr, amr, expires_at, consumed_at",
        )
        .bind(code_hash)
        .fetch_optional(&pool)
        .await?)
    }

    // ---------------------------------------------------------- refresh tokens

    /// Store a refresh token (only its hash).
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_refresh_token(
        &self,
        tenant: &TenantRow,
        token_hash: &str,
        client_row_id: Uuid,
        account_id: Uuid,
        org_id: Uuid,
        scope: &[String],
        resource: Option<&str>,
        rotated_from: Option<Uuid>,
        family_id: Uuid,
        dpop_jkt: Option<&str>,
        session_id: Option<Uuid>,
        auth_time: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<Uuid, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO tenant.refresh_tokens
               (id, token_hash, client_id, account_id, org_id, scope, resource, rotated_from,
                family_id, dpop_jkt, session_id, auth_time, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(id)
        .bind(token_hash)
        .bind(client_row_id)
        .bind(account_id)
        .bind(org_id)
        .bind(scope)
        .bind(resource)
        .bind(rotated_from)
        .bind(family_id)
        .bind(dpop_jkt)
        .bind(session_id)
        .bind(auth_time)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(id)
    }

    /// Atomically consume a live refresh token and insert its replacement in the same family.
    /// A concurrent replay waits on the old row and then sees it as revoked, so family revocation
    /// can include the replacement that the winning transaction just committed.
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_refresh_token(
        &self,
        tenant: &TenantRow,
        current_id: Uuid,
        token_hash: &str,
        client_row_id: Uuid,
        account_id: Uuid,
        org_id: Uuid,
        scope: &[String],
        resource: Option<&str>,
        family_id: Uuid,
        dpop_jkt: Option<&str>,
        session_id: Option<Uuid>,
        auth_time: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let consumed: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE tenant.refresh_tokens SET revoked_at = now()
             WHERE id = $1 AND revoked_at IS NULL AND expires_at > now()
             RETURNING id",
        )
        .bind(current_id)
        .fetch_optional(&mut *tx)
        .await?;
        if consumed.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        sqlx::query(
            "INSERT INTO tenant.refresh_tokens
               (id, token_hash, client_id, account_id, org_id, scope, resource, rotated_from,
                family_id, dpop_jkt, session_id, auth_time, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(Uuid::now_v7())
        .bind(token_hash)
        .bind(client_row_id)
        .bind(account_id)
        .bind(org_id)
        .bind(scope)
        .bind(resource)
        .bind(current_id)
        .bind(family_id)
        .bind(dpop_jkt)
        .bind(session_id)
        .bind(auth_time)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// A refresh token by hash. Revoked rows are returned so reuse can be detected.
    pub async fn refresh_by_hash(
        &self,
        tenant: &TenantRow,
        token_hash: &str,
    ) -> Result<Option<RefreshRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RefreshRow>(
            "SELECT id, token_hash, client_id, account_id, org_id, scope, resource,
                    expires_at, revoked_at, rotated_from, family_id, dpop_jkt, session_id,
                    auth_time, created_at
             FROM tenant.refresh_tokens WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&pool)
        .await?)
    }

    /// Revoke one refresh token.
    pub async fn revoke_refresh_token(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("UPDATE tenant.refresh_tokens SET revoked_at = now() WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await?;
        Ok(())
    }

    /// Revoke every live refresh token of an account — suspension must end renewal, not just
    /// the next sign-in.
    pub async fn revoke_account_refresh_tokens(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.refresh_tokens SET revoked_at = now()
             WHERE account_id = $1 AND revoked_at IS NULL",
        )
        .bind(account_id.uuid())
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Revoke every live refresh token an account holds for one client, so withdrawing an
    /// application's approval also ends the renewal it was relying on.
    pub async fn revoke_account_client_refresh_tokens(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        client_row_id: Uuid,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "UPDATE tenant.refresh_tokens SET revoked_at = now()
             WHERE account_id = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(account_id.uuid())
        .bind(client_row_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Revoke every live refresh token in a rotation family (reuse detection, RFC 6749 §10.4).
    ///
    /// A family is created when the authorization code is exchanged and every rotated token
    /// carries the same `family_id`, so one statement kills the whole chain. Legacy rows with a
    /// `NULL` family fall back to their own id.
    pub async fn revoke_refresh_family(
        &self,
        tenant: &TenantRow,
        family_id: Uuid,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "WITH RECURSIVE family AS (
                SELECT id FROM tenant.refresh_tokens
                WHERE id = $1 OR family_id = $1
                UNION ALL
                SELECT t.id FROM tenant.refresh_tokens t JOIN family f ON t.rotated_from = f.id
             )
             UPDATE tenant.refresh_tokens SET revoked_at = now()
             WHERE id IN (SELECT id FROM family) AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&pool)
        .await?;
        Ok(())
    }

    // -------------------------------------------------- protocol support tables

    /// Remember a DPoP proof's `jti` until its freshness window ends.
    ///
    /// Returns `false` when the `jti` was already seen — a replay, which the caller must reject.
    pub async fn dpop_replay_add(
        &self,
        tenant: &TenantRow,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let inserted = sqlx::query(
            "INSERT INTO tenant.dpop_replays (jti, expires_at) VALUES ($1,$2)
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .bind(expires_at)
        .execute(&pool)
        .await?
        .rows_affected();
        sqlx::query("DELETE FROM tenant.dpop_replays WHERE expires_at < now()")
            .execute(&pool)
            .await?;
        Ok(inserted == 1)
    }

    /// Remember a `private_key_jwt` assertion `jti` for a client/agent until `expires_at`.
    ///
    /// Returns `false` when `(client_id, jti)` was already seen — a replay, which the caller must reject.
    pub async fn record_client_assertion_jti(
        &self,
        tenant: &TenantRow,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let inserted = sqlx::query(
            "INSERT INTO tenant.client_assertion_replays (client_id, jti, expires_at)
             VALUES ($1,$2,$3)
             ON CONFLICT (client_id, jti) DO NOTHING",
        )
        .bind(client_id)
        .bind(jti)
        .bind(expires_at)
        .execute(&pool)
        .await?
        .rows_affected();
        sqlx::query("DELETE FROM tenant.client_assertion_replays WHERE expires_at < now()")
            .execute(&pool)
            .await?;
        Ok(inserted == 1)
    }

    /// Record one external workload assertion jti until its expiry.
    ///
    /// The issuer is part of the key because independent trusted platforms may legitimately reuse
    /// a local jti value. The insert is the replay check and is atomic across server instances.
    pub async fn record_workload_assertion_jti(
        &self,
        tenant: &TenantRow,
        issuer: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let inserted = sqlx::query(
            "INSERT INTO tenant.workload_assertion_replays (issuer, jti, expires_at)
             VALUES ($1,$2,$3) ON CONFLICT (issuer, jti) DO NOTHING",
        )
        .bind(issuer)
        .bind(jti)
        .bind(expires_at)
        .execute(&pool)
        .await?
        .rows_affected();
        sqlx::query("DELETE FROM tenant.workload_assertion_replays WHERE expires_at < now()")
            .execute(&pool)
            .await?;
        Ok(inserted == 1)
    }

    /// Record a revoked access-token `jti` until the token would have expired.
    pub async fn revoke_access_token(
        &self,
        tenant: &TenantRow,
        jti: Uuid,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO tenant.revoked_access_tokens (jti, expires_at) VALUES ($1,$2)
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        // Published only for a *new* revocation, so a repeated RFC 7009 call does not make every
        // verifier re-process the same `jti`.
        if inserted.rows_affected() > 0 {
            // `expires_at` comes from the token itself here, which is exact: the verifier can drop
            // the entry the moment the token would have died anyway.
            sqlx::query(
                "INSERT INTO tenant.revocation_log (kind, target, expires_at)
                 VALUES ('token', $1, $2)",
            )
            .bind(jti)
            .bind(expires_at)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Whether `jti` was revoked and has not yet reached its expiry.
    pub async fn access_token_revoked(
        &self,
        tenant: &TenantRow,
        jti: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(i64,)> = sqlx::query_as(
            "SELECT 1::bigint FROM tenant.revoked_access_tokens
             WHERE jti = $1 AND expires_at > now()",
        )
        .bind(jti)
        .fetch_optional(&pool)
        .await?;
        Ok(row.is_some())
    }

    /// Store a pushed authorization request (RFC 9126), keyed by the hash of its `request_uri`.
    #[allow(clippy::too_many_arguments)]
    pub async fn par_insert(
        &self,
        tenant: &TenantRow,
        request_uri_hash: &str,
        client_row_id: Uuid,
        params: &Value,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.par_requests
               (id, request_uri_hash, client_id, params, expires_at)
             VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(Uuid::now_v7())
        .bind(request_uri_hash)
        .bind(client_row_id)
        .bind(params)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Atomically consume a pushed authorization request.
    pub async fn par_take(
        &self,
        tenant: &TenantRow,
        request_uri_hash: &str,
    ) -> Result<Option<ParRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ParRow>(
            "UPDATE tenant.par_requests SET consumed_at = now()
             WHERE request_uri_hash = $1 AND consumed_at IS NULL AND expires_at > now()
             RETURNING client_id, params, expires_at, consumed_at",
        )
        .bind(request_uri_hash)
        .fetch_optional(&pool)
        .await?)
    }

    // ------------------------------------------------------------------- agents

    /// Create an agent, its directory row and its first key — one transaction.
    pub async fn create_agent(
        &self,
        org: &monaca_types::OrgCtx,
        agent_id: AgentId,
        name: &str,
        description: &str,
        owner_account_id: AccountId,
    ) -> Result<AgentRow, StoreError> {
        let mut tx = self.begin_org(org).await?;
        let row = sqlx::query_as::<_, AgentRow>(
            "INSERT INTO agents (id, name, description, owner_account_id, state)
             VALUES ($1,$2,$3,$4,'active')
             RETURNING id, name, description, owner_account_id, state, created_at",
        )
        .bind(agent_id.uuid())
        .bind(name)
        .bind(description)
        .bind(owner_account_id.uuid())
        .fetch_one(&mut *tx)
        .await?;

        if self.config.org_role_enforcement {
            sqlx::query("SELECT tenant.register_org_agent($1)")
                .bind(agent_id.uuid())
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(
                "INSERT INTO tenant.agent_directory (agent_id, org_id) VALUES ($1,$2)
                 ON CONFLICT (agent_id) DO NOTHING",
            )
            .bind(agent_id.uuid())
            .bind(org.org_id.uuid())
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(row)
    }

    /// Agents in the org, oldest first.
    /// Move an agent between `active` and `disabled`.
    ///
    /// Disabling is the revocation path for a machine identity: every grant minted through it is
    /// checked against `state == "active"` before a token is issued, so this one column decides
    /// whether the agent can act at all. Nothing could write it, which made an agent permanent.
    pub async fn set_agent_state(
        &self,
        conn: &mut PgConnection,
        id: Uuid,
        state: &str,
    ) -> Result<bool, StoreError> {
        let affected = sqlx::query("UPDATE agents SET state = $2 WHERE id = $1")
            .bind(id)
            .bind(state)
            .execute(&mut *conn)
            .await?
            .rows_affected();
        if affected > 0 && state == "disabled" {
            // Delegated tokens have a fixed five-minute maximum TTL. Publish the agent identity
            // itself so resource servers can reject every actor-chain token immediately.
            if self.config.org_role_enforcement {
                sqlx::query("SELECT tenant.publish_org_revocation('agent', $1)")
                    .bind(id)
                    .execute(&mut *conn)
                    .await?;
            } else {
                sqlx::query(
                    "INSERT INTO tenant.revocation_log (kind, target, expires_at)
                     VALUES ('agent', $1, now() + interval '300 seconds')",
                )
                .bind(id)
                .execute(&mut *conn)
                .await?;
            }
        }
        Ok(affected > 0)
    }

    /// One bounded page of agents in an organisation, ordered by their stable row id.
    pub async fn agents_after(
        &self,
        conn: &mut PgConnection,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<AgentRow>, StoreError> {
        let query = match after {
            Some(after) => sqlx::query_as::<_, AgentRow>(
                "SELECT id, name, description, owner_account_id, state, created_at
                 FROM agents
                 WHERE id > $1
                 ORDER BY id
                 LIMIT $2",
            )
            .bind(after)
            .bind(limit),
            None => sqlx::query_as::<_, AgentRow>(
                "SELECT id, name, description, owner_account_id, state, created_at
                 FROM agents
                 ORDER BY id
                 LIMIT $1",
            )
            .bind(limit),
        };
        Ok(query.fetch_all(&mut *conn).await?)
    }

    /// One agent by id.
    pub async fn agent(
        &self,
        conn: &mut PgConnection,
        agent_id: AgentId,
    ) -> Result<Option<AgentRow>, StoreError> {
        Ok(sqlx::query_as::<_, AgentRow>(
            "SELECT id, name, description, owner_account_id, state, created_at
             FROM agents WHERE id = $1",
        )
        .bind(agent_id.uuid())
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Keys of one agent, newest first.
    pub async fn agent_keys(
        &self,
        conn: &mut PgConnection,
        agent_id: AgentId,
    ) -> Result<Vec<AgentKeyRow>, StoreError> {
        Ok(sqlx::query_as::<_, AgentKeyRow>(
            "SELECT id, agent_id, public_jwk, kid, fingerprint, created_at, revoked_at
             FROM agent_keys WHERE agent_id = $1 ORDER BY created_at DESC",
        )
        .bind(agent_id.uuid())
        .fetch_all(&mut *conn)
        .await?)
    }

    /// Keys for all agents in one organisation, grouped by agent id.
    pub async fn agent_keys_for_agents(
        &self,
        conn: &mut PgConnection,
        agent_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<AgentKeyRow>>, StoreError> {
        if agent_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let rows = sqlx::query_as::<_, AgentKeyRow>(
            "SELECT id, agent_id, public_jwk, kid, fingerprint, created_at, revoked_at
             FROM agent_keys WHERE agent_id = ANY($1::uuid[])
             ORDER BY agent_id, created_at DESC",
        )
        .bind(agent_ids)
        .fetch_all(&mut *conn)
        .await?;
        let mut grouped: HashMap<Uuid, Vec<AgentKeyRow>> = HashMap::new();
        for row in rows {
            grouped.entry(row.agent_id).or_default().push(row);
        }
        Ok(grouped)
    }

    /// Register a public key for an agent.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_agent_key(
        &self,
        conn: &mut PgConnection,
        key_id: Uuid,
        agent_id: AgentId,
        public_jwk: &Value,
        kid: &str,
        fingerprint: &str,
    ) -> Result<AgentKeyRow, StoreError> {
        Ok(sqlx::query_as::<_, AgentKeyRow>(
            "INSERT INTO agent_keys (id, agent_id, public_jwk, kid, fingerprint)
             VALUES ($1,$2,$3,$4,$5)
             RETURNING id, agent_id, public_jwk, kid, fingerprint, created_at, revoked_at",
        )
        .bind(key_id)
        .bind(agent_id.uuid())
        .bind(public_jwk)
        .bind(kid)
        .bind(fingerprint)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Revoke one agent key.
    pub async fn revoke_agent_key(
        &self,
        conn: &mut PgConnection,
        agent_id: AgentId,
        key_id: Uuid,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE agent_keys SET revoked_at = now()
             WHERE id = $1 AND agent_id = $2 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(agent_id.uuid())
        .execute(&mut *conn)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    // ------------------------------------------------------------------- grants

    /// Create a grant.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_grant(
        &self,
        conn: &mut PgConnection,
        grant_id: GrantId,
        agent_id: AgentId,
        account_id: AccountId,
        scopes: &[String],
        resource: &str,
        constraints: &Value,
        expires_at: Option<OffsetDateTime>,
        created_by: Uuid,
    ) -> Result<GrantRow, StoreError> {
        Ok(sqlx::query_as::<_, GrantRow>(
            "INSERT INTO grants
               (id, agent_id, account_id, scopes, resource, constraints, expires_at, created_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             RETURNING id, agent_id, account_id, scopes, resource, constraints,
                       expires_at, revoked_at, created_at, created_by",
        )
        .bind(grant_id.uuid())
        .bind(agent_id.uuid())
        .bind(account_id.uuid())
        .bind(scopes)
        .bind(resource)
        .bind(constraints)
        .bind(expires_at)
        .bind(created_by)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// Grants in the org, oldest first.
    pub async fn grants(&self, conn: &mut PgConnection) -> Result<Vec<GrantRow>, StoreError> {
        Ok(sqlx::query_as::<_, GrantRow>(
            "SELECT id, agent_id, account_id, scopes, resource, constraints,
                    expires_at, revoked_at, created_at, created_by
             FROM grants ORDER BY created_at",
        )
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The grants one account delegated in this org, newest first — R6-03.
    ///
    /// Revoked grants are included on purpose: the account page is also the audit trail of what it
    /// once approved, and a withdrawal that vanishes from the list is indistinguishable from one
    /// that never happened. `revoked_at` tells a caller which is which.
    ///
    /// `active_only` filters to grants that could still mint a token (not revoked, not expired), for
    /// the path that has to answer "what can this agent do right now".
    pub async fn account_grants(
        &self,
        conn: &mut PgConnection,
        account_id: AccountId,
        active_only: bool,
    ) -> Result<Vec<GrantRow>, StoreError> {
        Ok(sqlx::query_as::<_, GrantRow>(
            "SELECT id, agent_id, account_id, scopes, resource, constraints,
                    expires_at, revoked_at, created_at, created_by
             FROM grants
             WHERE account_id = $1
               AND (NOT $2 OR (revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())))
             ORDER BY created_at DESC",
        )
        .bind(account_id.uuid())
        .bind(active_only)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// One grant by id.
    pub async fn grant(
        &self,
        conn: &mut PgConnection,
        grant_id: GrantId,
    ) -> Result<Option<GrantRow>, StoreError> {
        Ok(sqlx::query_as::<_, GrantRow>(
            "SELECT id, agent_id, account_id, scopes, resource, constraints,
                    expires_at, revoked_at, created_at, created_by
             FROM grants WHERE id = $1",
        )
        .bind(grant_id.uuid())
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Revoke a grant.
    pub async fn revoke_grant(
        &self,
        conn: &mut PgConnection,
        grant_id: GrantId,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE grants SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(grant_id.uuid())
        .execute(&mut *conn)
        .await?;
        if result.rows_affected() == 0 {
            // Already revoked, or never existed. Either way there is nothing new to publish, and
            // appending a second log row would make a verifier re-process a revocation it already
            // knows.
            return Ok(false);
        }
        // The revocation log entry is written **here**, in the caller's transaction, rather than by
        // each caller. That is the whole point of putting it in this function: a grant cannot become
        // revoked without a verifier being told, because the update and the log row are one
        // statement batch in one transaction. Two call sites forgetting to publish would be
        // indistinguishable from working code until the day a revoked token kept working.
        //
        // `expires_at` is the point past which every token this grant could have minted has expired
        // on its own. 300 s is `monaca_agent::DELEGATED_TOKEN_TTL_SECS`; it is spelled out here
        // because `monaca-store` does not depend on `monaca-agent` (the dependency runs the other
        // way), and the value is fixed by contract §7.2 rather than configurable.
        // Explicitly qualified: this runs on an **org** connection whose `search_path` starts at the
        // org schema, and `grants` lives there. An unqualified `revocation_log` would fall through
        // to `tenant` only because `tenant` is also on the path, which is a coincidence of the org
        // connection setup rather than a guarantee.
        if self.config.org_role_enforcement {
            sqlx::query("SELECT tenant.publish_org_revocation('grant', $1)")
                .bind(grant_id.uuid())
                .execute(&mut *conn)
                .await?;
        } else {
            sqlx::query(
                "INSERT INTO tenant.revocation_log (kind, target, expires_at)
                 VALUES ('grant', $1, now() + interval '300 seconds')",
            )
            .bind(grant_id.uuid())
            .execute(&mut *conn)
            .await?;
        }
        Ok(true)
    }

    /// Move `absorbed`'s membership, grants and agent ownership to `survivor` in one org (R3-06).
    ///
    /// `members` is keyed by `account_id`, so a plain re-point would collide when both were
    /// members: in that case the absorbed row is dropped instead — one membership is the correct
    /// end state, not two.
    pub async fn merge_account_in_org(
        conn: &mut PgConnection,
        survivor: Uuid,
        absorbed: Uuid,
    ) -> Result<(), StoreError> {
        let survivor_is_member: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM members WHERE account_id = $1)")
                .bind(survivor)
                .fetch_one(&mut *conn)
                .await?;
        if survivor_is_member {
            sqlx::query("DELETE FROM members WHERE account_id = $1")
                .bind(absorbed)
                .execute(&mut *conn)
                .await?;
        } else {
            sqlx::query("UPDATE members SET account_id = $1 WHERE account_id = $2")
                .bind(survivor)
                .bind(absorbed)
                .execute(&mut *conn)
                .await?;
        }
        sqlx::query("UPDATE grants SET account_id = $1 WHERE account_id = $2")
            .bind(survivor)
            .bind(absorbed)
            .execute(&mut *conn)
            .await?;
        sqlx::query("UPDATE agents SET owner_account_id = $1 WHERE owner_account_id = $2")
            .bind(survivor)
            .bind(absorbed)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    // ---------------------------------------------------- delegation graph

    /// The agents of this org, as graph nodes (R6-06).
    pub async fn delegation_nodes(
        conn: &mut PgConnection,
    ) -> Result<Vec<(Uuid, String, String)>, StoreError> {
        Ok(sqlx::query_as::<_, (Uuid, String, String)>(
            "SELECT id, name, state FROM agents ORDER BY name",
        )
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The delegation edges: `parent` is null when the account delegated straight to the agent.
    ///
    /// Two sources, because the graph has two kinds of edge and only one of them is a row:
    ///
    /// * an **active grant** is a delegation from the account to the agent — that is what a grant
    ///   is, and it is written by every `POST /v1/orgs/{org}/grants`;
    /// * a row in `delegations` is a hop **between agents**, which nothing writes yet.
    ///
    /// Reading only `delegations` would draw an empty graph in a system full of live delegations.
    pub async fn delegation_edges(
        conn: &mut PgConnection,
    ) -> Result<Vec<(Option<Uuid>, Uuid, Uuid, Vec<String>)>, StoreError> {
        Ok(
            sqlx::query_as::<_, (Option<Uuid>, Uuid, Uuid, Vec<String>)>(
                "SELECT NULL::uuid AS parent_agent, g.agent_id AS child_agent, g.id AS grant_id,
                        g.scopes
                   FROM grants g
                  WHERE g.revoked_at IS NULL
                  UNION ALL
                 SELECT d.parent_agent, d.child_agent, d.grant_id, d.scopes
                   FROM delegations d",
            )
            .fetch_all(&mut *conn)
            .await?,
        )
    }

    // --------------------------------------------------------- audit checkpoints

    /// The position a checkpoint would be cut at: the newest committed event of this org's chain.
    ///
    /// Runs on an **org** connection: the chain lives in the org schema.
    pub async fn audit_chain_position(
        conn: &mut PgConnection,
    ) -> Result<Option<(i64, Vec<u8>)>, StoreError> {
        Ok(sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *conn)
        .await?)
    }

    /// Record a checkpoint. Nothing updates an existing one: a checkpoint is a statement about a
    /// range that was true when it was made, and rewriting it would defeat its purpose.
    pub async fn insert_audit_checkpoint(
        conn: &mut PgConnection,
        from_seq: i64,
        through_seq: i64,
        head_hash: &[u8],
        signer_kid: &str,
        signature: &str,
    ) -> Result<Uuid, StoreError> {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO audit_checkpoints
                 (id, from_seq, through_seq, head_hash, signer_kid, signature)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(id)
        .bind(from_seq)
        .bind(through_seq)
        .bind(head_hash)
        .bind(signer_kid)
        .bind(signature)
        .execute(&mut *conn)
        .await?;
        Ok(id)
    }

    // --------------------------------------------------------------- revocation log

    /// Revocations a verifier has not seen yet, oldest first — R6-04.
    ///
    /// `after_seq` is the verifier's cursor: the highest `seq` it has processed. `0` means "from the
    /// beginning of what is still relevant", which is what a fresh subscriber needs — a verifier that
    /// connects for the first time must learn about everything still unexpired, not only about
    /// revocations that happen after it connected.
    ///
    /// Expired entries are filtered out: past `expires_at` every token the target could have minted
    /// has expired on its own, so replaying it would only make the verifier do work for nothing.
    pub async fn revocations_since(
        &self,
        tenant: &TenantRow,
        after_seq: i64,
        limit: i64,
    ) -> Result<Vec<RevocationRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RevocationRow>(
            "SELECT seq, kind, target, expires_at, revoked_at
             FROM tenant.revocation_log
             WHERE seq > $1 AND expires_at > now()
             ORDER BY seq
             LIMIT $2",
        )
        .bind(after_seq)
        .bind(limit)
        .fetch_all(&pool)
        .await?)
    }

    /// Delete log rows that no subscriber can still need.
    ///
    /// Two conditions, and both matter:
    ///
    /// - **`expires_at < now()`** — the revocation no longer applies to anything, so replaying it
    ///   would only teach a verifier about a token that is already dead.
    /// - **older than a retention window** — a verifier that has been offline longer than that has
    ///   already lost the ability to resume, and its cursor is meaningless. The window exists so a
    ///   brief disconnect (deploy, network blip) still gets its replay.
    ///
    /// `now() - interval` rather than a caller-supplied cutoff so every path prunes by the same rule.
    pub async fn prune_revocations(&self, tenant: &TenantRow) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.revocation_log
             WHERE expires_at < now() - interval '1 hour'",
        )
        .execute(&pool)
        .await?;
        Ok(result.rows_affected())
    }

    // --------------------------------------------------------------- rate limits

    /// Every configured rate-limit row for the tenant.
    pub async fn rate_limits(&self, tenant: &TenantRow) -> Result<Vec<RateLimitRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, RateLimitRow>(
            "SELECT id, endpoint, client_id, limit_count, window_secs
             FROM tenant.rate_limits ORDER BY endpoint, client_id NULLS FIRST",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Read a fixed-window counter without creating or incrementing its row.
    ///
    /// SMS uses this before the per-address cooldown so an exhausted tenant budget rejects new
    /// numbers before their cooldown rows are created. `rate_limit_hit` remains the atomic
    /// enforcement point under concurrency.
    pub async fn rate_limit_count(
        &self,
        tenant: &TenantRow,
        bucket_key: &str,
        window_secs: u32,
        now: OffsetDateTime,
    ) -> Result<(i64, OffsetDateTime), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(i64, OffsetDateTime)> = sqlx::query_as(
            "SELECT count, window_start
             FROM tenant.rate_limit_counters WHERE bucket_key = $1",
        )
        .bind(bucket_key)
        .fetch_optional(&pool)
        .await?;
        let Some((count, window_start)) = row else {
            return Ok((0, now));
        };
        if window_start + time::Duration::seconds(i64::from(window_secs)) <= now {
            Ok((0, now))
        } else {
            Ok((count, window_start))
        }
    }

    /// Count one request in a shared fixed window, returning `(count, window_start)`.
    ///
    /// The upsert is one atomic statement, so every server instance increments the same row. A
    /// window that has elapsed is reset in place, which keeps the table bounded by the number of
    /// distinct bucket keys rather than by request volume.
    pub async fn rate_limit_hit(
        &self,
        tenant: &TenantRow,
        bucket_key: &str,
        window_secs: u32,
        now: OffsetDateTime,
    ) -> Result<(i64, OffsetDateTime), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: (i64, OffsetDateTime) = sqlx::query_as(
            "INSERT INTO tenant.rate_limit_counters (bucket_key, window_start, count)
             VALUES ($1,$2,1)
             ON CONFLICT (bucket_key) DO UPDATE SET
               count = CASE
                 WHEN rate_limit_counters.window_start + make_interval(secs => $3::double precision) <= $2
                 THEN 1 ELSE rate_limit_counters.count + 1 END,
               window_start = CASE
                 WHEN rate_limit_counters.window_start + make_interval(secs => $3::double precision) <= $2
                 THEN $2 ELSE rate_limit_counters.window_start END
             RETURNING count, window_start",
        )
        .bind(bucket_key)
        .bind(now)
        .bind(window_secs as i32)
        .fetch_one(&pool)
        .await?;
        Ok(row)
    }

    /// Count an authentication request in the control-plane IP bucket.
    ///
    /// `bucket_hash` is an HMAC digest computed by the server; this method deliberately accepts
    /// only the digest and never a raw address. The unique current-key index makes the upsert
    /// atomic across server instances, while the primary key retains the window start as part of
    /// the row identity. The upsert reuses the current row when a window rolls over, so the hot
    /// path does not need a competing cleanup delete.
    pub async fn auth_ip_rate_hit(
        &self,
        bucket_hash: &[u8],
        endpoint: &str,
        now: OffsetDateTime,
        limit: u32,
        window_secs: u32,
    ) -> Result<Option<u64>, StoreError> {
        let (count, expires_at): (i32, OffsetDateTime) = sqlx::query_as(
            "INSERT INTO auth_ip_rate_buckets
                 (bucket_hash, endpoint, window_start, count, expires_at)
             VALUES ($1, $2, $3, 1,
                     $3 + make_interval(secs => $4::double precision))
             ON CONFLICT (bucket_hash, endpoint) DO UPDATE SET
                 count = CASE
                     WHEN auth_ip_rate_buckets.expires_at <= EXCLUDED.window_start
                     THEN 1
                     ELSE auth_ip_rate_buckets.count + 1
                 END,
                 window_start = CASE
                     WHEN auth_ip_rate_buckets.expires_at <= EXCLUDED.window_start
                     THEN EXCLUDED.window_start
                     ELSE auth_ip_rate_buckets.window_start
                 END,
                 expires_at = CASE
                     WHEN auth_ip_rate_buckets.expires_at <= EXCLUDED.window_start
                     THEN EXCLUDED.expires_at
                     ELSE auth_ip_rate_buckets.expires_at
                 END
             RETURNING count, expires_at",
        )
        .bind(bucket_hash)
        .bind(endpoint)
        .bind(now)
        .bind(window_secs as i32)
        .fetch_one(self.app_control())
        .await?;

        if i64::from(count) <= i64::from(limit) {
            return Ok(None);
        }
        let remaining = expires_at - now;
        let seconds = remaining.whole_seconds();
        Ok(Some(seconds.max(1) as u64))
    }

    /// The tenant's live fixed-window counters, for the management status view.
    pub async fn rate_limit_counters(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<(String, i64, OffsetDateTime)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, (String, i64, OffsetDateTime)>(
            "SELECT bucket_key, count, window_start
             FROM tenant.rate_limit_counters ORDER BY bucket_key",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// Clear a tenant's shared counters. A configuration write starts every window fresh, so a
    /// lowered limit applies to the next request instead of inheriting an earlier count.
    pub async fn reset_rate_limit_counters(&self, tenant: &TenantRow) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("DELETE FROM tenant.rate_limit_counters")
            .execute(&pool)
            .await?;
        Ok(())
    }

    /// Replace the tenant's whole rate-limit configuration.
    ///
    /// The caller validates every entry first; the delete-and-insert is one transaction so a
    /// reader never sees a half-replaced set.
    pub async fn replace_rate_limits(
        &self,
        tenant: &TenantRow,
        rows: &[(String, Option<String>, i32, i32)],
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("DELETE FROM tenant.rate_limits")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM tenant.rate_limit_counters")
            .execute(&mut *tx)
            .await?;
        for (endpoint, client_id, limit_count, window_secs) in rows {
            sqlx::query(
                "INSERT INTO tenant.rate_limits
                   (id, endpoint, client_id, limit_count, window_secs)
                 VALUES ($1,$2,$3,$4,$5)",
            )
            .bind(Uuid::now_v7())
            .bind(endpoint)
            .bind(client_id)
            .bind(limit_count)
            .bind(window_secs)
            .execute(&mut *tx)
            .await?;
        }
        if let Some(event) = event {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    // -------------------------------------------------------------------- audit

    /// Append an event to `{schema}`'s chain — §8.3.
    ///
    /// Caller supplies the transaction so the audit row commits with the business write.
    pub async fn audit_append(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        event: &AuditEvent,
    ) -> Result<ChainFields, StoreError> {
        let schema = quote_ident(schema);
        event
            .validate()
            .map_err(|err| StoreError::Database(format!("invalid audit event: {err}")))?;

        // PostgreSQL's `timestamptz` keeps microseconds and the event is hashed before storage, so
        // a nanosecond-precision `at` would never round-trip. §8.1 asks for millisecond precision,
        // so the event is normalized *before* hashing and the stored row is that same value.
        let event = &{
            let mut normalized = event.clone();
            if let Ok(at) = normalized
                .at
                .replace_nanosecond(u32::from(normalized.at.millisecond()) * 1_000_000)
            {
                normalized.at = at;
            }
            normalized
        };

        let (head_seq, prev): (i64, Vec<u8>) = sqlx::query_as(q(format!(
            "SELECT seq, hash FROM {schema}.audit_chain_head WHERE singleton FOR UPDATE"
        )))
        .fetch_one(&mut *conn)
        .await?;

        let seq = head_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::Database("audit chain sequence exhausted".to_owned()))?;

        let prev_hash: [u8; 32] = prev.try_into().map_err(|bytes: Vec<u8>| {
            StoreError::Database(format!("chain head hash is {} bytes", bytes.len()))
        })?;

        let hash = chain_hash(&prev_hash, event)
            .map_err(|err| StoreError::Database(format!("audit hash: {err}")))?;

        let subject_id = subject_uuid(event.subject.id.as_deref());
        let actor_chain = serde_json::to_value(&event.actor_chain)
            .map_err(|err| StoreError::Database(format!("actor_chain: {err}")))?;

        let (stored_seq,): (i64,) = sqlx::query_as(q(format!(
            "INSERT INTO {schema}.audit_events
               (seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref, decision,
                grant_id, jti, payload, prev_hash, hash)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
             RETURNING seq"
        )))
        .bind(seq)
        .bind(event.id.uuid())
        .bind(event.at)
        .bind(&event.action)
        .bind(actor_chain)
        .bind(subject_type_str(event.subject.subject_type))
        .bind(subject_id)
        .bind(event.subject.id.as_deref())
        .bind(decision_str(event.decision))
        .bind(event.grant_id.map(|id| id.uuid()))
        .bind(event.jti)
        .bind(&event.payload)
        .bind(prev_hash.as_slice())
        .bind(hash.as_slice())
        .fetch_one(&mut *conn)
        .await?;

        sqlx::query(q(format!(
            "UPDATE {schema}.audit_chain_head
             SET seq = $1, hash = $2, updated_at = now() WHERE singleton"
        )))
        .bind(stored_seq)
        .bind(hash.as_slice())
        .execute(&mut *conn)
        .await?;

        Ok(ChainFields {
            seq: stored_seq,
            prev_hash,
            hash,
        })
    }

    /// The chain head.
    pub async fn audit_head(
        &self,
        conn: &mut PgConnection,
        schema: &str,
    ) -> Result<ChainHead, StoreError> {
        let schema = quote_ident(schema);
        let (seq, hash): (i64, Vec<u8>) = sqlx::query_as(q(format!(
            "SELECT seq, hash FROM {schema}.audit_chain_head WHERE singleton"
        )))
        .fetch_one(&mut *conn)
        .await?;
        let hash: [u8; 32] = hash.try_into().map_err(|bytes: Vec<u8>| {
            StoreError::Database(format!("chain head hash is {} bytes", bytes.len()))
        })?;
        Ok(ChainHead { seq, hash })
    }

    /// Newest events first, with the §6.2 filters and the filtered total.
    ///
    /// The page size is the caller's hard cap; this method never builds a query without `LIMIT`.
    pub async fn audit_page(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        limit: i64,
        filter: &AuditFilter<'_>,
    ) -> Result<(Vec<AuditRow>, i64), StoreError> {
        let schema = quote_ident(schema);
        // A prefix is data, not a pattern: escape LIKE's own wildcards so `sign_in_` means the
        // literal characters followed by anything, not `sign_in` plus one character.
        let action_prefix = filter.action_prefix.map(|prefix| {
            prefix
                .replace('!', "!!")
                .replace('%', "!%")
                .replace('_', "!_")
        });
        let predicate = AUDIT_PAGE_PREDICATE;
        let total: (i64,) = sqlx::query_as(q(format!(
            "SELECT count(*) FROM {schema}.audit_events WHERE {predicate}"
        )))
        // The cursor is pagination, not a filter: `total` stays the size of the filtered set on
        // every page, so a client can compute how many pages remain.
        .bind(None::<i64>)
        .bind(filter.action)
        .bind(action_prefix.as_deref())
        .bind(filter.actor)
        .bind(filter.subject)
        .bind(filter.from)
        .bind(filter.to)
        .bind(filter.grant_id)
        .bind(filter.jti)
        .fetch_one(&mut *conn)
        .await?;
        let rows = sqlx::query_as::<_, AuditRow>(q(format!(
            "SELECT seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref,
                    decision, grant_id, jti, payload, prev_hash, hash
             FROM {schema}.audit_events
             WHERE {predicate}
             ORDER BY seq DESC
             LIMIT $10"
        )))
        .bind(filter.before)
        .bind(filter.action)
        .bind(action_prefix.as_deref())
        .bind(filter.actor)
        .bind(filter.subject)
        .bind(filter.from)
        .bind(filter.to)
        .bind(filter.grant_id)
        .bind(filter.jti)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        Ok((rows, total.0))
    }

    /// Events in which one account is **either the actor or the subject** — R10-02.
    ///
    /// The existing [`AuditFilter`] ANDs `actor` and `subject`, so it cannot express "this account,
    /// in any capacity". A data-subject export is exactly that question, hence a dedicated query
    /// rather than two filtered reads glued together in the handler — two reads would also have to
    /// merge two independently ordered pages, and getting that wrong silently drops events.
    ///
    /// Ordered **newest first** so `limit` keeps the most recent events, which is what a bounded
    /// export must prefer; the caller reverses for a chronological document. `total` is the size of
    /// the whole set, so the caller can say whether the export was truncated instead of quietly
    /// returning a prefix as if it were everything.
    ///
    /// `account_ref` is the typed id string (`acc_…`) as it appears in `actor_chain[].id` and in
    /// `subject_ref` — the exact strings the chain hashed, not the uuid column.
    pub async fn audit_for_account(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        account_ref: &str,
        limit: i64,
    ) -> Result<(Vec<AuditRow>, i64), StoreError> {
        let schema = quote_ident(schema);
        let total: (i64,) = sqlx::query_as(q(format!(
            "SELECT count(*) FROM {schema}.audit_events
             WHERE actor_chain @> jsonb_build_array(jsonb_build_object('id', $1))
                OR subject_ref = $1"
        )))
        .bind(account_ref)
        .fetch_one(&mut *conn)
        .await?;
        let rows = sqlx::query_as::<_, AuditRow>(q(format!(
            "SELECT seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref,
                    decision, grant_id, jti, payload, prev_hash, hash
             FROM {schema}.audit_events
             WHERE actor_chain @> jsonb_build_array(jsonb_build_object('id', $1))
                OR subject_ref = $1
             ORDER BY seq DESC
             LIMIT $2"
        )))
        .bind(account_ref)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?;
        Ok((rows, total.0))
    }

    /// Newest events first, with the §6.2 filters.
    pub async fn audit_list(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        limit: i64,
        before: Option<i64>,
        grant_id: Option<Uuid>,
        jti: Option<Uuid>,
        action: Option<&str>,
    ) -> Result<Vec<AuditRow>, StoreError> {
        let schema = quote_ident(schema);
        Ok(sqlx::query_as::<_, AuditRow>(q(format!(
            "SELECT seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref,
                    decision, grant_id, jti, payload, prev_hash, hash
             FROM {schema}.audit_events
             WHERE ($1::bigint IS NULL OR seq < $1)
               AND ($2::uuid IS NULL OR grant_id = $2)
               AND ($3::uuid IS NULL OR jti = $3)
               AND ($4::text IS NULL OR action = $4)
             ORDER BY seq DESC
             LIMIT $5"
        )))
        .bind(before)
        .bind(grant_id)
        .bind(jti)
        .bind(action)
        .bind(limit)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The stored rows needed to verify `[from, to]`, ascending.
    pub async fn audit_rows(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        from: i64,
        to: i64,
    ) -> Result<Vec<AuditRow>, StoreError> {
        let schema = quote_ident(schema);
        Ok(sqlx::query_as::<_, AuditRow>(q(format!(
            "SELECT seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref,
                    decision, grant_id, jti, payload, prev_hash, hash
             FROM {schema}.audit_events
             WHERE seq >= $1 AND seq <= $2 ORDER BY seq"
        )))
        .bind(from)
        .bind(to)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// One bounded page of ascending audit rows for chain verification.
    async fn audit_rows_page(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        from: i64,
        to: i64,
    ) -> Result<Vec<AuditRow>, StoreError> {
        let schema = quote_ident(schema);
        Ok(sqlx::query_as::<_, AuditRow>(q(format!(
            "SELECT seq, id, at, action, actor_chain, subject_type, subject_id, subject_ref,
                    decision, grant_id, jti, payload, prev_hash, hash
             FROM {schema}.audit_events
             WHERE seq >= $1 AND seq <= $2
             ORDER BY seq
             LIMIT $3"
        )))
        .bind(from)
        .bind(to)
        .bind(AUDIT_VERIFY_PAGE_SIZE)
        .fetch_all(&mut *conn)
        .await?)
    }

    /// The stored digest immediately before an audit verification range, when it exists.
    async fn audit_previous_hash(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        from: i64,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        if from <= 1 {
            return Ok(None);
        }
        let schema = quote_ident(schema);
        let row: Option<(Vec<u8>,)> = sqlx::query_as(q(format!(
            "SELECT hash FROM {schema}.audit_events WHERE seq = $1"
        )))
        .bind(from - 1)
        .fetch_optional(&mut *conn)
        .await?;
        row.map(|(hash,)| {
            hash.try_into().map_err(|bytes: Vec<u8>| {
                StoreError::Database(format!("audit predecessor hash is {} bytes", bytes.len()))
            })
        })
        .transpose()
    }

    /// Verify a range — §8.4.
    /// Verify the tenant-level chain.
    ///
    /// The tenant chain is written by events that have no organization (accounts, clients, tenants
    /// themselves), and until now it could only be checked from the command line. A product that says
    /// "anyone can re-verify the chain" has to mean it in the console too, so the same verifier runs
    /// against the `tenant` schema.
    pub async fn audit_verify_tenant(
        &self,
        tenant: &TenantRow,
        from: i64,
        to: Option<i64>,
    ) -> Result<VerifyReport, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let report = self.audit_verify(&mut tx, "tenant", from, to).await?;
        tx.rollback().await?;
        Ok(report)
    }

    pub async fn audit_verify(
        &self,
        conn: &mut PgConnection,
        schema: &str,
        from: i64,
        to: Option<i64>,
    ) -> Result<VerifyReport, StoreError> {
        let head = self.audit_head(conn, schema).await?;
        let to = to.unwrap_or(head.seq);
        let previous = self.audit_previous_hash(conn, schema, from).await?;
        let mut verifier = monaca_audit::ChainVerifier::with_previous(head, from, previous);
        let mut cursor = from;
        while cursor <= to {
            let rows = self.audit_rows_page(conn, schema, cursor, to).await?;
            if rows.is_empty() {
                break;
            }
            let page_len = rows.len();
            for row in &rows {
                verifier.push(&row.stored_event());
                if verifier.is_broken() {
                    break;
                }
            }
            if verifier.is_broken()
                || i64::try_from(page_len).unwrap_or(i64::MAX) < AUDIT_VERIFY_PAGE_SIZE
            {
                break;
            }
            let Some(next_seq) = rows.last().and_then(|row| row.seq.checked_add(1)) else {
                break;
            };
            cursor = next_seq;
        }
        Ok(verifier.finish())
    }

    /// The newest dev mail row addressed to `to`, optionally filtered by `purpose`.
    ///
    /// This is the M0 stand-in for a real mail delivery: the server writes `mail.verification` to
    /// the outbox and `GET /internal/mail` reads it back, so the acceptance script can finish a
    /// verification flow without an SMTP transport. A production relay consumes the same rows.
    pub async fn outbox_mail_latest(
        &self,
        tenant: &TenantRow,
        to: &str,
        purpose: Option<&str>,
    ) -> Result<Option<Value>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(Value,)> = sqlx::query_as(
            "SELECT payload FROM tenant.outbox
             WHERE topic = 'mail.verification'
               AND lower(payload->>'to') = lower($1)
               AND ($2::text IS NULL OR payload->>'purpose' = $2)
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(to)
        .bind(purpose)
        .fetch_optional(&pool)
        .await?;
        Ok(row.map(|(payload,)| payload))
    }

    /// What the delivery queue looks like right now.
    ///
    /// The queue already refuses to retry a row forever, but "gave up" was only visible in the
    /// server log — so a broken mail connector could fail every message for three deployments and
    /// nobody in the console would notice. This returns the counts an operator can act on, plus the
    /// oldest stuck row, because "5 failed" without an age does not say whether it is new or has
    /// been broken since last week.
    pub async fn outbox_summary(
        &self,
        tenant: &TenantRow,
        max_attempts: i32,
        sample: i64,
    ) -> Result<Value, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        // Grouped by channel: a message on a channel with no connector is not retrying, it is
        // waiting for a route it will never get. Two SMS rows from a November e2e run were reported
        // as "retrying" for a month by a summary that did not make that distinction.
        let per_channel: Vec<(String, i64, i64, i64)> = sqlx::query_as(
            "SELECT split_part(topic, '.', 1),
                    count(*) FILTER (WHERE attempts = 0),
                    count(*) FILTER (WHERE attempts > 0 AND attempts < $1),
                    count(*) FILTER (WHERE attempts >= $1)
             FROM tenant.outbox WHERE published_at IS NULL
             GROUP BY 1 ORDER BY 1",
        )
        .bind(max_attempts)
        .fetch_all(&pool)
        .await?;
        let routed: Vec<String> = sqlx::query_as::<_, (String,)>(
            "SELECT channel FROM tenant.delivery_connector WHERE enabled",
        )
        .fetch_all(&pool)
        .await?
        .into_iter()
        .map(|(channel,)| channel)
        .collect();
        let (mut pending, mut retrying, mut failed, mut unrouted) = (0i64, 0i64, 0i64, 0i64);
        let mut unrouted_channels: Vec<String> = Vec::new();
        let mut by_channel: Vec<Value> = Vec::new();
        for (channel, p, r, f) in per_channel {
            let is_routed = routed.iter().any(|c| *c == channel);
            if is_routed {
                pending += p;
                retrying += r;
                failed += f;
            } else {
                unrouted += p + r + f;
                unrouted_channels.push(channel.clone());
            }
            by_channel.push(serde_json::json!({
                "channel": channel,
                "pending": p,
                "retrying": r,
                "failed": f,
                "routed": is_routed,
            }));
        }
        let rows: Vec<(String, i32, String, String)> = sqlx::query_as(
            "SELECT topic, attempts, coalesce(payload->>'to', payload->>'subject', ''), created_at::text
             FROM tenant.outbox
             WHERE published_at IS NULL AND attempts >= $1
             ORDER BY created_at ASC
             LIMIT $2",
        )
        .bind(max_attempts)
        .bind(sample)
        .fetch_all(&pool)
        .await?;
        let items: Vec<Value> = rows
            .into_iter()
            .map(|(topic, attempts, recipient, created_at)| {
                serde_json::json!({
                    "topic": topic,
                    "attempts": attempts,
                    "recipient": recipient,
                    "created_at": created_at,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "pending": pending,
            "retrying": retrying,
            "failed": failed,
            "max_attempts": max_attempts,
            "unrouted": unrouted,
            "unrouted_channels": unrouted_channels,
            "by_channel": by_channel,
            "stuck": items,
        }))
    }

    /// Insert an outbox row.
    pub async fn outbox_append(
        &self,
        conn: &mut PgConnection,
        topic: &str,
        payload: &Value,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO outbox (id, topic, payload) VALUES ($1,$2,$3)")
            .bind(Uuid::now_v7())
            .bind(topic)
            .bind(payload)
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    /// Claim up to `limit` unpublished rows of `topic`, counting this attempt and scheduling the
    /// next one.
    ///
    /// `SKIP LOCKED` keeps two server processes from sending the same row at once; a row that
    /// reaches `max_attempts` is excluded from later claims, which is how a permanently failing
    /// endpoint stops costing requests while the row stays visible to `/internal/mail`. The delay
    /// grows 5 s → 15 s → 45 s → 135 s (capped at 300 s) so a broken provider is not retried on
    /// every tick.
    pub async fn outbox_claim(
        &self,
        tenant: &TenantRow,
        topic: &str,
        limit: i64,
        max_attempts: i32,
    ) -> Result<Vec<OutboxMailRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, OutboxMailRow>(
            "WITH claimed AS (
               SELECT id, attempts FROM tenant.outbox
               WHERE topic = $3
                 AND published_at IS NULL
                 AND attempts < $2
                 AND (next_attempt_at IS NULL OR next_attempt_at <= now())
               ORDER BY created_at
               LIMIT $1
               FOR UPDATE SKIP LOCKED
             )
             UPDATE tenant.outbox AS o
             SET attempts = o.attempts + 1,
                 next_attempt_at = now() + make_interval(
                   secs => LEAST(300.0, 5.0 * power(3.0, claimed.attempts::double precision)))
             FROM claimed
             WHERE o.id = claimed.id
             RETURNING o.id, o.payload, o.attempts, o.created_at",
        )
        .bind(limit)
        .bind(max_attempts)
        .bind(topic)
        .fetch_all(&pool)
        .await?)
    }

    /// Mark a claimed row published once the provider answered 2xx.
    pub async fn outbox_mark_published(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.outbox SET published_at = now()
             WHERE id = $1 AND published_at IS NULL",
        )
        .bind(id)
        .execute(&pool)
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // API keys (R5-04)
    // ------------------------------------------------------------------------------------------

    /// Create a key. The caller hashes the secret; the store never sees plaintext.
    pub async fn insert_api_key(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        secret_hash: &str,
        name: &str,
        account_id: Option<AccountId>,
        scopes: &[String],
        access: &str,
        expires_at: Option<OffsetDateTime>,
        created_by: Uuid,
        // The organisation a SCIM key acts in (ADR-0007 option 1). Not part of `ApiKeyRow`: only the
        // SCIM path needs it, and widening the row would force every existing query to carry it.
        org_id: Option<Uuid>,
    ) -> Result<ApiKeyRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, ApiKeyRow>(
            "INSERT INTO tenant.api_keys
               (id, key_id, secret_hash, name, account_id, scopes, access, expires_at, created_by, org_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             RETURNING id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                       revoked_at, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(key_id)
        .bind(secret_hash)
        .bind(name)
        .bind(account_id.map(|id| id.uuid()))
        .bind(scopes)
        .bind(access)
        .bind(expires_at)
        .bind(created_by)
        .bind(org_id)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "api_key"))
    }

    /// Create a key and append its audit event in the same transaction.
    pub async fn insert_api_key_audited(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        secret_hash: &str,
        name: &str,
        account_id: Option<AccountId>,
        scopes: &[String],
        access: &str,
        expires_at: Option<OffsetDateTime>,
        created_by: Uuid,
        org_id: Option<Uuid>,
        event: &AuditEvent,
    ) -> Result<ApiKeyRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, ApiKeyRow>(
            "INSERT INTO tenant.api_keys
               (id, key_id, secret_hash, name, account_id, scopes, access, expires_at, created_by, org_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             RETURNING id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                       revoked_at, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(key_id)
        .bind(secret_hash)
        .bind(name)
        .bind(account_id.map(|id| id.uuid()))
        .bind(scopes)
        .bind(access)
        .bind(expires_at)
        .bind(created_by)
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "api_key"))?;
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Every key the tenant holds, newest first, revoked ones included so a listing is an audit.
    pub async fn api_keys(&self, tenant: &TenantRow) -> Result<Vec<ApiKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiKeyRow>(
            "SELECT id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                    revoked_at, created_at
             FROM tenant.api_keys
             ORDER BY created_at DESC",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// One key by its public id, without the digest.
    pub async fn api_key(
        &self,
        tenant: &TenantRow,
        key_id: &str,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiKeyRow>(
            "SELECT id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                    revoked_at, created_at
             FROM tenant.api_keys
             WHERE key_id = $1",
        )
        .bind(key_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// One key by its public id, with the stored hash for the caller to compare.
    ///
    /// Returns the hash alongside the row so the comparison stays in one place in the server, and
    /// so the store never needs to know how a secret is verified.
    pub async fn api_key_by_id(
        &self,
        tenant: &TenantRow,
        key_id: &str,
    ) -> Result<Option<ApiKeySecretRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row = sqlx::query_as::<_, ApiKeySecretRow>(
            "SELECT id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                    revoked_at, created_at, secret_hash
             FROM tenant.api_keys
             WHERE key_id = $1",
        )
        .bind(key_id)
        .fetch_optional(&pool)
        .await?;
        Ok(row)
    }

    /// Record that a key was presented, at most once a minute so the write does not follow every
    /// request on a hot key.
    pub async fn touch_api_key(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        now: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "UPDATE tenant.api_keys SET last_used_at = $2
             WHERE id = $1
               AND (last_used_at IS NULL OR last_used_at < $2 - interval '60 seconds')",
        )
        .bind(id)
        .bind(now)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Replace a live key's secret and append its audit event in the same transaction.
    pub async fn rotate_api_key_audited(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        secret_hash: &str,
        event: &AuditEvent,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let row = sqlx::query_as::<_, ApiKeyRow>(
            "UPDATE tenant.api_keys SET secret_hash = $2
             WHERE key_id = $1 AND revoked_at IS NULL
             RETURNING id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                       revoked_at, created_at",
        )
        .bind(key_id)
        .bind(secret_hash)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = row {
            self.audit_append(&mut *tx, "tenant", event).await?;
            tx.commit().await?;
            Ok(Some(row))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }

    /// Replace a live key's secret, keeping its id, name, scopes and audit history.
    ///
    /// Returns `None` when no live key has that id, so a revoked key cannot be rotated back to
    /// life: rotation renews a credential, it does not resurrect one.
    pub async fn rotate_api_key(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        secret_hash: &str,
    ) -> Result<Option<ApiKeyRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ApiKeyRow>(
            "UPDATE tenant.api_keys SET secret_hash = $2
             WHERE key_id = $1 AND revoked_at IS NULL
             RETURNING id, key_id, name, account_id, scopes, access, expires_at, last_used_at,
                       revoked_at, created_at",
        )
        .bind(key_id)
        .bind(secret_hash)
        .fetch_optional(&pool)
        .await?)
    }

    /// Revoke a key and append its audit event in the same transaction.
    pub async fn revoke_api_key_audited(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        event: &AuditEvent,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let affected = sqlx::query(
            "UPDATE tenant.api_keys SET revoked_at = now()
             WHERE key_id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if affected == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Revoke a key. Returns whether a live key was revoked, so a second call is a 404 rather than
    /// a silent success.
    pub async fn revoke_api_key(
        &self,
        tenant: &TenantRow,
        key_id: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let affected = sqlx::query(
            "UPDATE tenant.api_keys SET revoked_at = now()
             WHERE key_id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .execute(&pool)
        .await?
        .rows_affected();
        Ok(affected > 0)
    }

    /// Remove a revoked key and append its audit event in the same transaction.
    pub async fn purge_api_key_audited(
        &self,
        tenant: &TenantRow,
        key_id: &str,
        event: &AuditEvent,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let affected =
            sqlx::query("DELETE FROM tenant.api_keys WHERE key_id = $1 AND revoked_at IS NOT NULL")
                .bind(key_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if affected == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Whether the address this account publishes carries a verification timestamp.
    ///
    /// Kept out of `account_liveness` on purpose: that query is on the hot path for every token use,
    /// and a profile field that only `userinfo` reads should not be able to change its shape.
    pub async fn primary_email_verified(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let verified: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM tenant.account_identifiers i
                 JOIN tenant.accounts a ON a.id = i.account_id
                 WHERE i.account_id = $1
                   AND i.kind = 'email'
                   AND lower(i.value) = lower(a.primary_email)
                   AND i.verified_at IS NOT NULL
             )",
        )
        .bind(account_id.uuid())
        .fetch_one(&pool)
        .await?;
        Ok(verified.unwrap_or(false))
    }
    /// Remove a key that is already revoked.
    ///
    /// Revocation is the state that matters and it is final; this only forgets the row. A key that
    /// is still active is refused, so nothing can be made to disappear before it stops working.
    pub async fn purge_api_key(
        &self,
        tenant: &TenantRow,
        key_id: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let affected =
            sqlx::query("DELETE FROM tenant.api_keys WHERE key_id = $1 AND revoked_at IS NOT NULL")
                .bind(key_id)
                .execute(&pool)
                .await?
                .rows_affected();
        Ok(affected > 0)
    }

    // ------------------------------------------------------------------------------------------
    // Synchronous hooks (R8-03)
    // ------------------------------------------------------------------------------------------

    /// Every hook the tenant configured, newest first.
    pub async fn hooks(&self, tenant: &TenantRow) -> Result<Vec<HookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, HookRow>(
            "SELECT id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy,
                    created_at, updated_at
             FROM tenant.hooks
             ORDER BY hook_point, created_at",
        )
        .fetch_all(&pool)
        .await?)
    }

    /// The enabled hooks at one point, in the order they must run.
    ///
    /// Several may share a point: they all run and the first deny stops the flow, so the order is
    /// part of the semantics rather than an implementation detail.
    pub async fn enabled_hooks(
        &self,
        tenant: &TenantRow,
        hook_point: &str,
    ) -> Result<Vec<HookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, HookRow>(
            "SELECT id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy,
                    created_at, updated_at
             FROM tenant.hooks
             WHERE hook_point = $1 AND enabled
             ORDER BY created_at, id",
        )
        .bind(hook_point)
        .fetch_all(&pool)
        .await?)
    }

    /// One hook by id.
    pub async fn hook(&self, tenant: &TenantRow, id: Uuid) -> Result<Option<HookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, HookRow>(
            "SELECT id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy,
                    created_at, updated_at
             FROM tenant.hooks
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Create a hook. The caller seals the secret; the store never sees plaintext.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_hook(
        &self,
        tenant: &TenantRow,
        hook_point: &str,
        url: &str,
        secret_enc: Option<&[u8]>,
        enabled: bool,
        timeout_ms: i32,
        fail_policy: &str,
    ) -> Result<HookRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        // Enabling a hook at a point pauses whatever was enabled there.
        //
        // Not because two hooks cannot coexist — they can, and they run in creation order — but
        // because "enable this policy" is the intent an operator has, and leaving the previous one
        // active would silently run two policies when they meant to replace one. The previous rows
        // are kept, disabled, so nothing is lost and re-enabling is one PATCH.
        if enabled {
            sqlx::query(
                "UPDATE tenant.hooks SET enabled = false, updated_at = now()
                 WHERE hook_point = $1 AND enabled",
            )
            .bind(hook_point)
            .execute(&mut *tx)
            .await?;
        }
        let row = sqlx::query_as::<_, HookRow>(
            "INSERT INTO tenant.hooks
               (id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             RETURNING id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy,
                       created_at, updated_at",
        )
        .bind(Uuid::now_v7())
        .bind(hook_point)
        .bind(url)
        .bind(secret_enc)
        .bind(enabled)
        .bind(timeout_ms)
        .bind(fail_policy)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Update a hook. Every member is optional; `None` leaves the column alone.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_hook(
        &self,
        tenant: &TenantRow,
        id: Uuid,
        url: Option<&str>,
        enabled: Option<bool>,
        timeout_ms: Option<i32>,
        fail_policy: Option<&str>,
        secret_enc: Option<&[u8]>,
    ) -> Result<Option<HookRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, HookRow>(
            "UPDATE tenant.hooks
             SET url = COALESCE($2, url),
                 enabled = COALESCE($3, enabled),
                 timeout_ms = COALESCE($4, timeout_ms),
                 fail_policy = COALESCE($5, fail_policy),
                 secret_enc = COALESCE($6, secret_enc),
                 updated_at = now()
             WHERE id = $1
             RETURNING id, hook_point, url, secret_enc, enabled, timeout_ms, fail_policy,
                       created_at, updated_at",
        )
        .bind(id)
        .bind(url)
        .bind(enabled)
        .bind(timeout_ms)
        .bind(fail_policy)
        .bind(secret_enc)
        .fetch_optional(&pool)
        .await
        .map_err(|err| unique_conflict(err, "hook"))
    }

    /// Delete a hook, returning whether one existed.
    pub async fn delete_hook(&self, tenant: &TenantRow, id: Uuid) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let affected = sqlx::query("DELETE FROM tenant.hooks WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await?
            .rows_affected();
        Ok(affected > 0)
    }
}

fn to_array(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

fn subject_type_str(value: AuditActorType) -> &'static str {
    match value {
        AuditActorType::Account => "account",
        AuditActorType::Org => "org",
        AuditActorType::Agent => "agent",
        AuditActorType::AgentKey => "agent_key",
        AuditActorType::Grant => "grant",
        AuditActorType::Client => "client",
        AuditActorType::Tool => "tool",
        AuditActorType::Session => "session",
        AuditActorType::Tenant => "tenant",
        AuditActorType::Hook => "hook",
    }
}

fn subject_type_from_str(value: &str) -> AuditActorType {
    match value {
        "account" => AuditActorType::Account,
        "org" => AuditActorType::Org,
        "agent" => AuditActorType::Agent,
        "agent_key" => AuditActorType::AgentKey,
        "grant" => AuditActorType::Grant,
        "client" => AuditActorType::Client,
        "tool" => AuditActorType::Tool,
        "session" => AuditActorType::Session,
        "hook" => AuditActorType::Hook,
        _ => AuditActorType::Tenant,
    }
}

fn decision_str(value: AuditDecision) -> &'static str {
    value.as_str()
}

fn decision_from_str(value: &str) -> AuditDecision {
    match value {
        "deny" => AuditDecision::Deny,
        "info" => AuditDecision::Info,
        _ => AuditDecision::Allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_ids_only_become_uuids_when_they_carry_a_typed_suffix() {
        let id = AccountId::new();
        assert_eq!(subject_uuid(Some(&id.to_typed_string())), Some(id.uuid()));
        assert_eq!(subject_uuid(Some("list_notes")), None);
        assert_eq!(subject_uuid(None), None);
    }

    #[test]
    fn a_short_byte_array_is_zero_padded_not_panicking() {
        assert_eq!(to_array(&[1, 2]), {
            let mut out = [0u8; 32];
            out[0] = 1;
            out[1] = 2;
            out
        });
    }

    #[test]
    fn decision_strings_round_trip() {
        for decision in [
            AuditDecision::Allow,
            AuditDecision::Deny,
            AuditDecision::Info,
        ] {
            assert_eq!(decision_from_str(decision_str(decision)), decision);
        }
    }

    #[test]
    fn subject_types_round_trip() {
        for kind in [
            AuditActorType::Account,
            AuditActorType::Org,
            AuditActorType::Agent,
            AuditActorType::AgentKey,
            AuditActorType::Grant,
            AuditActorType::Client,
            AuditActorType::Tool,
            AuditActorType::Session,
            AuditActorType::Tenant,
        ] {
            assert_eq!(subject_type_from_str(subject_type_str(kind)), kind);
        }
    }

    #[test]
    fn audit_page_predicate_matches_both_subject_ref_and_subject_type() {
        assert!(AUDIT_PAGE_PREDICATE.contains("subject_ref = $5 OR subject_type = $5"));
    }
}

// ---------------------------------------------------------------- groups (R3-03, ADR-0006)

/// One organisation group.
#[derive(Debug, Clone, FromRow)]
pub struct GroupRow {
    /// Row id; its typed form is the `grp_…` id the API uses.
    pub id: Uuid,
    /// Unique within the organisation.
    pub name: String,
    /// Human-readable label; empty when not set.
    pub display_name: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl Store {
    /// Create a group in one organisation.
    ///
    /// A name another group already holds is `AlreadyExists { entity: "group" }`, matching how the
    /// role methods report the same case.
    pub async fn create_group(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        name: &str,
        display_name: &str,
    ) -> Result<GroupRow, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let row = sqlx::query_as::<_, GroupRow>(
            "INSERT INTO groups (id, name, display_name) VALUES ($1,$2,$3)
             RETURNING id, name, display_name, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "group"))?;
        tx.commit().await?;
        Ok(row)
    }

    /// Create a group and all of its memberships in one transaction.
    ///
    /// SCIM create carries both the group and its members in one request. Committing the group
    /// before validating every member leaves a half-created group behind when a member id is
    /// stale; the IdP then retries and gets a 409 for a group it cannot see as complete. One
    /// transaction makes the request atomic, and `ON CONFLICT DO NOTHING` keeps duplicate member
    /// entries idempotent rather than turning a harmless duplicate into a 500.
    pub async fn create_group_with_members(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        name: &str,
        display_name: &str,
        member_ids: &[Uuid],
    ) -> Result<GroupRow, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let row = sqlx::query_as::<_, GroupRow>(
            "INSERT INTO groups (id, name, display_name) VALUES ($1,$2,$3)
             RETURNING id, name, display_name, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(name)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "group"))?;
        for account_id in member_ids {
            sqlx::query(
                "INSERT INTO group_members (group_id, account_id) VALUES ($1,$2)
                 ON CONFLICT (group_id, account_id) DO NOTHING",
            )
            .bind(row.id)
            .bind(account_id)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(row)
    }

    /// Every group in one organisation, by name.
    pub async fn groups(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
    ) -> Result<Vec<GroupRow>, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT id, name, display_name, created_at FROM groups ORDER BY name",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(rows)
    }

    /// One bounded page of groups and the total count for SCIM pagination.
    pub async fn groups_page(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<GroupRow>, i64), StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let (total,): (i64,) = sqlx::query_as("SELECT count(*) FROM groups")
            .fetch_one(&mut *tx)
            .await?;
        let rows = sqlx::query_as::<_, GroupRow>(
            "SELECT id, name, display_name, created_at FROM groups
             ORDER BY name LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset.max(0))
        .fetch_all(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok((rows, total))
    }

    /// One group by id, for the SCIM read-by-id that provisioning clients make after a create.
    pub async fn group_by_id(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
    ) -> Result<Option<GroupRow>, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let row = sqlx::query_as::<_, GroupRow>(
            "SELECT id, name, display_name, created_at FROM groups WHERE id = $1",
        )
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(row)
    }

    /// Rename a group — the SCIM `PUT` replace path. `None` when the group is gone.
    ///
    /// A duplicate name is `StoreError::AlreadyExists`, which the SCIM surface answers as
    /// `uniqueness`; silently keeping the old name would leave the IdP believing its rename landed.
    pub async fn rename_group(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
        name: &str,
    ) -> Result<Option<GroupRow>, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let row = sqlx::query_as::<_, GroupRow>(
            "UPDATE groups SET name = $2 WHERE id = $1
             RETURNING id, name, display_name, created_at",
        )
        .bind(group_id)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "group"))?;
        tx.commit().await?;
        Ok(row)
    }

    /// Delete a group. Members and role bindings go with it (`ON DELETE CASCADE`).
    pub async fn delete_group(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let result = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Whether an account is a member of this organisation.
    ///
    /// SCIM members are account ids supplied by the IdP. Checking before the create transaction
    /// turns a stale id into a useful 400 instead of a foreign-key failure rendered as a 500.
    pub async fn account_is_org_member(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        account_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let (exists,): (bool,) =
            sqlx::query_as("SELECT EXISTS (SELECT 1 FROM members WHERE account_id = $1)")
                .bind(account_id)
                .fetch_one(&mut *tx)
                .await?;
        tx.rollback().await?;
        Ok(exists)
    }

    /// Add a member. Returns false when the account is already in the group.
    ///
    /// The `members` foreign key is what makes membership meaningful: an account that is not in the
    /// organisation cannot be added to one of its groups, and PostgreSQL rejects it rather than
    /// leaving a row that grants scopes to a non-member.
    pub async fn add_group_member(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
        account_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let result = sqlx::query(
            "INSERT INTO group_members (group_id, account_id) VALUES ($1,$2)
             ON CONFLICT (group_id, account_id) DO NOTHING",
        )
        .bind(group_id)
        .bind(account_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Remove a member. Returns false when the account was not in the group.
    pub async fn remove_group_member(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
        account_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let result =
            sqlx::query("DELETE FROM group_members WHERE group_id = $1 AND account_id = $2")
                .bind(group_id)
                .bind(account_id)
                .execute(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// The accounts in a group.
    pub async fn group_members(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
    ) -> Result<Vec<Uuid>, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT account_id FROM group_members WHERE group_id = $1 ORDER BY added_at",
        )
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(rows.into_iter().map(|(id,)| id).collect())
    }

    /// Bind a role to a group. False when the binding already existed.
    pub async fn bind_group_role(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
        role_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let result = sqlx::query(
            "INSERT INTO group_roles (group_id, role_id) VALUES ($1,$2)
             ON CONFLICT (group_id, role_id) DO NOTHING",
        )
        .bind(group_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Unbind a role from a group. False when the binding did not exist.
    pub async fn unbind_group_role(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        group_id: Uuid,
        role_id: Uuid,
    ) -> Result<bool, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let result = sqlx::query("DELETE FROM group_roles WHERE group_id = $1 AND role_id = $2")
            .bind(group_id)
            .bind(role_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    /// Every scope this account holds in this organisation through its groups (ADR-0006 §2).
    ///
    /// Group-derived scopes are a *union* with `member_roles`, never a replacement: a group adds
    /// permissions, it does not take away the ones granted directly. The caller unions this with
    /// `org_role_scopes`.
    pub async fn group_role_scopes(
        &self,
        tenant: &TenantRow,
        org: &OrgRow,
        account_id: Uuid,
    ) -> Result<Vec<String>, StoreError> {
        let mut tx = self.begin_org(&org.ctx(tenant)).await?;
        let rows: Vec<(Vec<String>,)> = sqlx::query_as(
            "SELECT r.scopes FROM group_members m
             JOIN group_roles gr ON gr.group_id = m.group_id
             JOIN roles r ON r.id = gr.role_id
             WHERE m.account_id = $1",
        )
        .bind(account_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(rows.into_iter().flat_map(|(scopes,)| scopes).collect())
    }
}

impl Store {
    /// The organisation a SCIM key is bound to, or `None` when it is a tenant-wide key.
    ///
    /// A separate read rather than a wider `ApiKeyRow`: only the SCIM path needs this column, and
    /// widening the row would force every existing query (list, get, rotate) to carry it.
    pub async fn api_key_org(
        &self,
        tenant: &TenantRow,
        key_id: &str,
    ) -> Result<Option<Uuid>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(Option<Uuid>,)> =
            sqlx::query_as("SELECT org_id FROM tenant.api_keys WHERE key_id = $1")
                .bind(key_id)
                .fetch_optional(&pool)
                .await?;
        Ok(row.and_then(|(org,)| org))
    }
}

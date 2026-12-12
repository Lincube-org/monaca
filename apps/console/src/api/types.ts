/**
 * Wire types for the management API, transcribed from docs/contracts/m0.md §6.2 and §8.1.
 *
 * Names are the wire names (`snake_case`) deliberately: this layer's job is to describe what
 * crosses the socket, not to be idiomatic TypeScript. A camelCase view model belongs in the page
 * that needs one, so a contract change lands here as one obvious edit instead of a silent
 * translation mismatch.
 *
 * The console never talks to `/v1` directly — the BFF rewrites `/bff/api/*` to `/v1/*` and attaches
 * the session's bearer token, so these calls carry a cookie, not a token.
 */

/** Every list endpoint returns this envelope (§6.2); pass `?cursor=<next>` for the next page. */
export interface Page<T> {
  items: T[];
  next: string | null;
}

export interface Account {
  id: string;
  email: string;
  display_name: string;
  /** An absolute http(s) avatar URL; applications read it as the `picture` claim. */
  avatar_url: string | null;
  state: "active" | "disabled";
  created_at: string;
}

/** A tenant-role reference carried by an account row; the role itself is `/v1/roles`. */
export interface AccountRole {
  id: string;
  name: string;
}

/**
 * A live sign-in session of an account (§6.2).
 *
 * `issued_at` is the authentication instant the id_token's `auth_time` mirrors, and `last_seen_at`
 * is when an authorize request last reused the session. Revoking one signs that browser out; the
 * listing endpoint only returns sessions that are neither revoked nor expired.
 */
export interface AccountSession {
  id: string;
  account_id: string;
  /** The client that established the session, when the server knows it. */
  client_id: string | null;
  issued_at: string;
  expires_at: string;
  last_seen_at: string;
  user_agent: string | null;
}

/** The answer to revoking every live session of an account. */
export interface RevokedSessions {
  revoked: number;
}

/** One enrolled passkey, as the account-security read reports it. */
export interface AccountPasskey {
  id: string;
  name: string | null;
  created_at: string;
  last_used_at: string | null;
}

/** The account's enrolled factors (§6.2). Secrets are never part of this object. */
export interface AccountSecurity {
  account_id: string;
  mfa: { totp: boolean; backup_codes: number };
  passkeys: AccountPasskey[];
  trusted_devices: number;
}

/**
 * A tenant role (§6.2) — a named permission set an account holds in every organization.
 *
 * Distinct from an organization role: this one is tenant-wide, its name is what the id_token's
 * `roles` claim carries, and it is immutable after creation (create, list and delete only).
 */
export interface TenantRole {
  id: string;
  name: string;
  description: string;
  permissions: string[];
  created_at: string;
  updated_at?: string;
}

/**
 * An account as `/v1/accounts` returns it: the identity plus the tenant roles it holds.
 *
 * Org membership and org roles are separate — this list is the tenant-wide directory, not one
 * organization's members.
 */
export interface AccountWithRoles extends Account {
  roles: AccountRole[];
}

/** The detail shape, which also names the sign-in username (the list omits it). */
export interface AccountDetail extends AccountWithRoles {
  username: string | null;
}

export interface Member {
  account_id: string;
  email: string;
  role: OrgRole;
}

/** An organization row (§6.2). Archived orgs stay listed; their slug stops resolving. */
export interface Organization {
  id: string;
  slug: string;
  state: "active" | "archived";
  is_default: boolean;
  created_at: string;
}

export type OrgRole = "owner" | "admin" | "member";

/**
 * One custom-domain binding (§6.2 /v1/tenant-domains).
 *
 * `state` moves pending -> verified -> active, and can drop to degraded or revoked. While it is
 * pending the tenant publishes the TXT record this row names.
 */
export type TenantDomainAction = "verify" | "recheck" | "renew" | "activate" | "revoke";

export interface TenantDomain {
  readonly host: string;
  readonly state: "pending" | "verified" | "active" | "degraded" | "revoked";
  readonly verification_record: string;
  readonly verification_value: string;
  readonly created_at: string;
  readonly verified_at: string | null;
  readonly last_checked_at: string | null;
  readonly check_failures: number;
}

/** The body of POST /v1/tenant-domains. */
export interface CreateTenantDomainRequest {
  readonly domain: string;
}

/**
 * An email domain registered to an organization (§6.2).
 *
 * An account whose primary email is at the domain joins the org automatically at sign-in. Domains
 * are stored lowercased and belong to at most one org in the tenant; removing one does not revoke
 * the memberships it already created.
 */
export interface OrganizationEmailDomain {
  domain: string;
  created_at: string;
}

/**
 * A pending invitation to join an organization (§6.2).
 *
 * There is no token to share: acceptance is the invited address's account signing in to the org,
 * and it joins with the role carried here. Accepted and expired invitations are not listed.
 */
export interface OrganizationInvitation {
  id: string;
  email: string;
  role: OrgRole;
  invited_by: string | null;
  created_at: string;
  expires_at: string;
}

/**
 * A tenant-level enterprise SSO connector (§6.2).
 *
 * The secret is never part of this object. A connector owns one or more email domains and routes
 * their sign-ins to its identity provider; deleting it also drops its pending sign-in states.
 */
export interface SsoConnector {
  connector_id: string;
  display_name: string;
  issuer: string;
  authorize_url: string;
  token_url: string;
  userinfo_url: string;
  client_id: string;
  scopes: string[];
  email_domains: string[];
  created_at: string;
}

/**
 * A named set of scopes defined inside one organization (§6.2).
 *
 * Distinct from the membership rank in `Member.role`: an org role grants scopes only while signing
 * into the org that defines it, and a member may hold any number of them. Deleting a role removes
 * every assignment of it.
 */
export interface OrgRoleDetail {
  id: string;
  name: string;
  description: string;
  scopes: string[];
  created_at: string;
}

/**
 * An application — the protocol `client_id`, its credentials policy and where it may redirect.
 *
 * The secret is never part of this object: the server stores an argon2 hash and reveals the
 * plaintext exactly once, in the response to a create or a rotate (§6.2).
 */
export interface Client {
  id: string;
  client_id: string;
  name: string;
  kind: ClientKind;
  token_auth_method: "none" | "client_secret_basic";
  scopes: string[];
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  /** Browser origins allowed to call the tenant's protocol endpoints for this application. */
  cors_allowed_origins: string[];
  /** Application CSS for the hosted page; `null` falls back to the tenant's. */
  custom_css: string | null;
  is_third_party: boolean;
  created_at: string;
}

export type ClientKind = "public" | "confidential";

/**
 * A group inside one organisation (ADR-0006).
 *
 * Groups are a union with the roles assigned to the account directly: a group's bound roles grant
 * their scopes to every member, never replace what the member already holds. Membership lives in
 * the org schema, so every call names the org slug.
 */
export interface Group {
  id: string;
  name: string;
  /** Label shown in the console; empty when unset. */
  display_name: string;
  created_at: string;
}

/**
 * An external MCP server the tenant lets its agents reach (R3).
 *
 * Secrets are write-only: `secret_set` and `client_secret_set` say whether one is configured, and
 * no field ever carries the value. `tool_scopes` maps a tool name to the scopes an access token
 * must carry to call it; a tool that is not listed cannot be called at all.
 */
export interface McpServer {
  name: string;
  display_name: string;
  url: string;
  transport: "streamable_http";
  enabled: boolean;
  upstream_auth: "none" | "static_header" | "oauth";
  identity_mode: "none" | "jwt";
  oauth_scopes: string[];
  tool_scopes: Record<string, string[]>;
  secret_set: boolean;
  client_secret_set: boolean;
  oauth_authorization_endpoint: string | null;
  oauth_token_endpoint: string | null;
  oauth_client_id: string | null;
  /** Tenant-relative path a browser visits to connect its own upstream account. */
  connect_path: string;
  created_at: string;
  updated_at: string;
}

export interface McpServerOAuth {
  authorization_endpoint?: string;
  token_endpoint?: string;
  client_id?: string;
  /** Write-only: an empty string clears it, an omitted field keeps the stored one. */
  client_secret?: string;
}

export interface McpServerRequest {
  display_name?: string;
  url?: string;
  transport?: "streamable_http";
  enabled?: boolean;
  upstream_auth?: "none" | "static_header" | "oauth";
  identity_mode?: "none" | "jwt";
  /** Write-only; `null` clears the set. */
  static_headers?: Record<string, string> | null;
  oauth?: McpServerOAuth;
  oauth_scopes?: string[];
  tool_scopes?: Record<string, string[]>;
}

export interface CreateMcpServerRequest extends McpServerRequest {
  name: string;
  url: string;
  upstream_auth: "none" | "static_header" | "oauth";
}

export interface CreateGroupRequest {
  /** Unique within the organisation; 1–80 characters. */
  name: string;
  display_name?: string;
}

/**
 * One entry of an application's allowlist (R3).
 *
 * `kind` decides which id is set: `account` names one account, `role` a tenant role, `org` an
 * organization, `org_role` an organization role inside `org_id`, and `group` a group of `org_id`.
 * No rules at all means no restriction — the application is available to every account.
 */
export type ClientAccessRuleKind = "account" | "role" | "org" | "org_role" | "group";

export interface ClientAccessRule {
  id: string;
  kind: ClientAccessRuleKind;
  account_id?: string;
  role_id?: string;
  org_id?: string;
  group_id?: string;
}

/** A rule as the page submits it: the server assigns the `car_…` id. */
export type ClientAccessRuleInput = Omit<ClientAccessRule, "id">;

export interface ClientAccessRuleList {
  items: ClientAccessRule[];
}

/**
 * An API resource — an absolute `http(s)` indicator plus the scope names it publishes (§6.2).
 *
 * `authorize` refuses any non-standard scope a registered resource does not define, so this row is
 * what makes a custom scope requestable at all.
 */
export interface ApiResource {
  id: string;
  name: string;
  identifier: string;
  scopes: string[];
  created_at: string;
}

/**
 * A social sign-in provider (§6.2).
 *
 * The client secret is sealed at rest and never part of this object; the endpoints and the client
 * id are what the sign-in flow needs, and the sign-in page shows only the id and the display name.
 */
/**
 * The providers this console can offer.
 *
 * Five of these — the two WeChat flows, Feishu, WeCom and DingTalk — were implemented on the server
 * long before they appeared here, so an administrator could not configure them at all. The server
 * owns their endpoints and scopes; the console only has to name them.
 */
export type SocialProvider =
  | "generic"
  | "github"
  | "google"
  | "microsoft"
  | "feishu"
  | "wecom"
  | "dingtalk"
  | "wechat_qr"
  | "wechat_mp";

/** How a verified provider email may attach to an existing Monaca account. */
export type SocialLinkPolicy =
  | "auto_link_verified_email"
  | "confirm_link"
  | "create_new_only";

export interface Connector {
  connector_id: string;
  provider: SocialProvider;
  display_name: string;
  enabled: boolean;
  link_policy: SocialLinkPolicy;
  authorize_url: string;
  token_url: string;
  userinfo_url: string;
  client_id: string;
  scopes: string[];
  created_at: string;
}

/** The optional hosted-page look; `null` means the built-in style (§6.2). */
export interface Branding {
  display_name: string | null;
  logo_url: string | null;
  /** The logo the hosted page uses in dark mode; `null` falls back to `logo_url`. */
  dark_logo_url: string | null;
  /** The favicon the hosted page writes into the document head. */
  favicon_url: string | null;
  primary_color: string | null;
  terms_url: string | null;
  privacy_url: string | null;
  /** An address visitors can write to for help. */
  support_email: string | null;
  /** The tenant's own website, linked from the hosted page. */
  website_url: string | null;
  /** CSS appended after the built-in stylesheet; `null` keeps the built-in look. */
  custom_css: string | null;
}

/**
 * The tenant's hosted sign-in switches (§6.2).
 *
 * The public page reads the same booleans from `/t/{tenant}/sign-in-experience`; `updated_at`
 * is only on the management read. The server refuses a state where both password sign-in and email
 * codes are off, because that would leave no way to sign in at all, and a mandatory MFA policy with
 * MFA disabled, because that would demand an enrollment no page offers.
 */
export interface SignInExperience {
  sign_up_enabled: boolean;
  password_sign_in_enabled: boolean;
  email_code_sign_in_enabled: boolean;
  /** Whether passwordless passkey sign-in is offered. */
  passkey_sign_in_enabled: boolean;
  /** Whether enterprise SSO connectors are reachable from the hosted page. */
  single_sign_on_enabled: boolean;
  mfa_enabled: boolean;
  mfa_policy: "user_controlled" | "mandatory";
  /** Whether a browser may be remembered past the second factor. */
  mfa_trusted_devices_enabled: boolean;
  /** How long a remembered browser keeps its trust, in days (1–365). */
  mfa_trusted_device_ttl_days: number;
  /** The shortest password every entrance accepts, 8–64 characters. */
  password_min_length: number;
  /** How many character classes a password must use, 1–4. */
  password_min_character_types: number;
  /** Whether a password may not contain the account's email local part or username. */
  password_reject_user_info: boolean;
  /** Whether a password may not repeat a character or follow a sequence four times. */
  password_reject_repetition_and_sequence: boolean;
  /** Lowercased words a password may not contain. */
  password_rejected_words: string[];
  /** How long a browser session stays signed in, in seconds (3600–7776000). */
  session_ttl_secs: number;
  /** How long a refresh token stays usable, in seconds (3600–31536000). */
  refresh_token_ttl_secs: number;
  /** The identifiers a new account may claim at sign-up; `email` is always required. */
  sign_up_identifiers: ("email" | "username")[];
  /** Whether an address must be proved with an emailed code before the account exists. */
  sign_up_email_verification_required: boolean;
  /** Whether usernames keep their case and are compared exactly. */
  username_case_sensitive: boolean;
  /** The shortest accepted username, 3–32 characters. */
  username_min_length: number;
  /** The longest accepted username, 3–32 characters. */
  username_max_length: number;
  /** Punctuation allowed beside ASCII letters and digits (`_`, `-`, `.`). */
  username_allowed_punctuation: string[];
  /** Whether a username may equal the account's email local part. */
  username_allow_email_local_part: boolean;
  /** Whether a case-insensitive tenant keeps the typed form for display. */
  username_preserve_case: boolean;
  /** Lowercased whole usernames the tenant refuses. */
  username_reserved_words: string[];
  /** The optional profile fields the sign-up form collects. */
  sign_up_profile_fields: ("name" | "avatar")[];
  /** The tenant's CAPTCHA provider and the entrances it gates. */
  captcha: CaptchaSettings;
  /** Consecutive wrong passwords before the identifier is refused; zero disables lockout. */
  login_lockout_threshold: number;
  /** How long a lock lasts, in seconds. */
  login_lockout_duration_secs: number;
  branding: Branding;
  updated_at: string;
}

/**
 * The tenant's CAPTCHA configuration (§6.2).
 *
 * The management read reports `secret_set` instead of the secret: the provider's secret is
 * write-only, sealed in the tenant database, and never leaves the server.
 */
export interface CaptchaSettings {
  enabled: boolean;
  provider: "turnstile" | "recaptcha" | "hcaptcha" | "cap";
  site_key: string | null;
  /** The Cap instance base URL; `null` for the other providers. */
  base_url: string | null;
  /** Whether a secret is stored; the value itself is never returned. */
  secret_set: boolean;
  /** Whether password sign-in demands a token. */
  on_sign_in: boolean;
  /** Whether sign-up demands a token. */
  on_sign_up: boolean;
  /** Whether password-reset code requests demand a token. */
  on_password_reset: boolean;
}

/**
 * One language's overrides of the hosted page's copy (§6.1 sign-in experience).
 *
 * The built-in dictionary is English; `phrases` replaces it key by key. A key the hosted page does
 * not know is stored but never rendered, so a typo is inert rather than copy the page cannot place.
 */
export interface SignInCopyLanguage {
  /** A lowercased BCP 47 tag. */
  language: string;
  /** Replacements keyed by the hosted page's dotted message keys, such as `signIn.title`. */
  phrases: Record<string, string>;
}

export interface SignInCopy {
  /** The language used when neither the browser nor `?lang=` names another. */
  default_language: string;
  /** The default language plus every language with overrides. */
  languages: SignInCopyLanguage[];
}

/**
 * The complete phrase set for `language` replaces what was stored; `null` or a blank string
 * deletes one key, and an empty set removes the language. `default_language` may change in the
 * same patch, so the two writes land together.
 */
export interface UpdateSignInCopyRequest {
  default_language?: string;
  language?: string;
  phrases?: Record<string, string | null>;
}

/**
 * One mail purpose's copy (§6.2 `email-templates`).
 *
 * `subject` and `body` are the effective values: the tenant's row when `customized`, otherwise the
 * server's built-in default. `variables` names the `{{…}}` placeholders the purpose can render, so
 * a typo is refused at save time rather than mailed literally.
 */
export interface EmailTemplate {
  purpose: string;
  subject: string;
  body: string;
  variables: string[];
  customized: boolean;
  /** When the copy was last written; `null` while the default applies. */
  updated_at: string | null;
}

export interface UpdateEmailTemplateRequest {
  subject: string;
  body: string;
}

/** A create response for a confidential client carries the new secret exactly once. */
export type CreatedClient = Client & { client_secret?: string };

/**
 * A tenant webhook subscription (§6.2).
 *
 * The signing key is deliberately absent: it is returned once on creation and once on rotation,
 * never by a list.
 */
export interface Webhook {
  /** `whk_…`. */
  id: string;
  url: string;
  events: string[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

/** A creation response carries the signing key the receiver must verify with. */
export type CreatedWebhook = Webhook & { secret: string };

/**
 * A synchronous hook (`/v1/hooks`): a decision point inside a sign-in flow.
 *
 * Five points exist. The hook is called *during* the flow and the flow waits for its answer, which
 * is what makes it different from a webhook that only observes. `blocking` is the property that
 * matters to the operator: a blocking hook that cannot answer decides the flow by its `fail_policy`.
 */
export interface Hook {
  id: string;
  /** `pre-sign-in`, `post-sign-in`, `pre-sign-up`, `post-sign-up` or `pre-token`. */
  hook_point: string;
  url: string;
  enabled: boolean;
  timeout_ms: number;
  /** `fail_closed` refuses the flow when the hook cannot answer; `fail_open` allows it. */
  fail_policy: "fail_closed" | "fail_open";
  blocking: boolean;
  created_at: string;
  updated_at: string;
}

/** A creation response carries the signing secret, once. */
export type CreatedHook = Hook & { secret: string };

/** The body of `POST /v1/hooks`. */
export interface CreateHookRequest {
  hook_point: string;
  url: string;
  enabled?: boolean;
  timeout_ms?: number;
  fail_policy?: "fail_closed" | "fail_open";
}

/**
 * A SAML 2.0 identity provider (`/v1/saml-connectors`).
 *
 * The trust anchor is the IdP metadata the administrator pastes in; the SP URLs are derived from it
 * and from this deployment's own host, and they are what the IdP has to be pointed at. The console
 * shows them because "which ACS did I register at the IdP" is the first question when a SAML sign-in
 * fails.
 */
export interface SamlConnector {
  connector_id: string;
  display_name: string;
  /** The IdP's entity id, parsed out of the metadata. */
  entity_id: string;
  email_domains: string[];
  email_attribute: string;
  role_attribute: string | null;
  enabled: boolean;
  /** Where the IdP posts the assertion. */
  acs_url: string;
  /** The SP metadata the IdP can import. */
  sp_metadata_url: string;
  slo_url: string;
  /** Whether assertions encrypted to the SP certificate are accepted (R4-04). */
  accept_encrypted_assertions?: boolean;
  created_at: string;
}

/**
 * The SP key pair this deployment signs AuthnRequests with, and that an IdP encrypts assertions to.
 *
 * The private half never leaves the server (`has_private_key` says it exists); the certificate is
 * what an operator hands to the IdP, so it is returned verbatim.
 */
/**
 * A tenant-defined attribute on accounts (`/v1/custom-fields`).
 *
 * Values live on each account and travel in the `monaca:attributes` claim, so a field is both a
 * form on the user page and data a downstream resource can read. `kind` is immutable: changing it
 * would reinterpret every stored value.
 */
export interface CustomFieldDefinition {
  key: string;
  kind: "text" | "number" | "boolean";
  description: string;
  /** Whether the account document must contain this key. */
  required: boolean;
  max_length: number | null;
  allowed_values: unknown[] | null;
  created_at: string;
  updated_at: string;
}

/** The body of `POST /v1/custom-fields`. */
export interface CreateCustomFieldRequest {
  key: string;
  kind: "text" | "number" | "boolean";
  description?: string;
  required?: boolean;
  max_length?: number;
  allowed_values?: unknown[];
}

/**
 * A workload identity trust relationship (ADR 0009).
 *
 * It says: a token whose `iss` is this issuer and whose `aud` is this audience may become this
 * agent, carrying this grant's permissions. Everything is pinned — the JWKS URI included — because a
 * token's own `jku` is never fetched; that would make the token endpoint an SSRF primitive with a
 * signed wrapper around it.
 */
export interface WorkloadTrust {
  id: string;
  issuer: string;
  jwks_uri: string;
  audience: string;
  agent_id: string;
  grant_id: string;
  enabled: boolean;
  created_at: string;
}

/** The body of `POST /v1/workload-trust`. */
export interface CreateWorkloadTrustRequest {
  issuer: string;
  jwks_uri: string;
  audience: string;
  agent_id: string;
  grant_id: string;
  /** Omitted means enabled; an operator stages a relationship disabled. */
  enabled?: boolean;
}

export interface SamlSpKey {
  id: string;
  cert_pem: string;
  has_private_key: boolean;
  created_at: string;
}

/** The body of `PUT /v1/saml/sp-key`. */
export interface PutSamlSpKeyRequest {
  /** PKCS#8, PEM encoded. */
  private_key_pem: string;
  cert_pem: string;
}

/** The body of `POST /v1/saml-connectors`. */
export interface CreateSamlConnectorRequest {
  connector_id: string;
  display_name: string;
  /** The IdP's metadata XML, exactly as downloaded from it. */
  metadata_xml: string;
  email_domains: string[];
  email_attribute?: string;
  role_attribute?: string;
  /** Off unless the operator asks: see ADR 0013. */
  accept_encrypted_assertions?: boolean;
}

/**
 * A token signing key (ES256), as `/v1/signing-keys` reports it.
 *
 * Rotation is a three-state dance, and the page shows all three because the states are the
 * operation: `active` signs new tokens, `retiring` still verifies but no longer signs (that window is
 * what lets a token issued seconds before the rotation keep working), and `retired` verifies nothing.
 *
 * The middle state is spelled `retiring` by the server; guessing `overlap` type-checks fine and then
 * renders nothing, which is why the union below is the one the API actually emits.
 */
export interface SigningKey {
  id: string;
  /** The `kid` that appears in every token header. */
  kid: string;
  alg: string;
  state: "active" | "retiring" | "retired";
  created_at: string;
  rotated_at: string | null;
  /** When the overlap window closes; null for the active key. */
  overlap_until: string | null;
  retired_at: string | null;
}

/**
 * A machine credential for the management API (`/v1/api-keys`).
 *
 * These are what a SCIM client or an automation script authenticates with. The secret is shown once
 * at creation and never again: the list carries `key_id` (the public half) and no secret, which is
 * why the console offers a one-time reveal instead of a column.
 */
export interface ApiKey {
  /** `akey_…` — the row, used for revoke and rotate. */
  id: string;
  /** The suffix that appears inside the secret. */
  key_id: string;
  name: string;
  account_id: string | null;
  scopes: string[];
  /** `read`, `write` or `full`. */
  access: "read" | "write" | "full";
  expires_at: string | number | null;
  last_used_at: string | number | null;
  revoked_at: string | number | null;
  created_at: string | number;
  active: boolean;
}

/** A creation response carries the secret, once. */
export type CreatedApiKey = ApiKey & { key: string };

/** The body of `POST /v1/api-keys`. */
export interface CreateApiKeyRequest {
  name: string;
  scopes: string[];
  /** Defaults to `read` — the least privilege that is still useful. */
  access?: "read" | "write" | "full";
  expires_in_days?: number;
}

/**
 * An LDAP / AD directory that this tenant signs users in against (ADR-0008).
 *
 * The connector does one thing: it binds as the user with the password they typed, at the DN a
 * search over `base_dn` found. `has_bind_password` is a boolean rather than the secret — the
 * service password is sealed server-side and is never readable again, which is why editing a
 * connector leaves it empty when the field is left alone.
 */
export interface LdapConnector {
  /** Row id. */
  id: string;
  /** The slug the sign-in route and the audit trail use. */
  connector_id: string;
  name: string;
  display_name: string;
  url: string;
  bind_dn: string;
  base_dn: string;
  /** An RFC 4515 template whose placeholder receives the whole address, e.g. `(mail={email})`. */
  user_filter: string;
  email_attribute: string;
  /** The email domain this connector owns; sign-ins there fail closed if the directory is down. */
  domain: string;
  email_domains: string[];
  use_start_tls: boolean;
  enabled: boolean;
  has_bind_password: boolean;
  created_at: string;
  updated_at: string;
}

/** The body of a create; `bind_password` is required there and optional on an edit. */
export interface CreateLdapConnectorRequest {
  connector_id: string;
  display_name: string;
  url: string;
  bind_dn: string;
  /** Omitted on an edit keeps the stored one. */
  bind_password?: string;
  base_dn: string;
  user_filter: string;
  email_attribute: string;
  domain: string;
  use_start_tls: boolean;
  enabled: boolean;
}

/** The answer to a rotation; the previous key stops verifying at once. */
export interface WebhookSecret {
  id: string;
  secret: string;
}

/** The outcome of one delivery, after the last attempt (§6.2). */
export interface WebhookDelivery {
  /** `dlv_…`. */
  id: string;
  event: string;
  status_code: number | null;
  success: boolean;
  attempts: number;
  error: string | null;
  created_at: string;
}

/** The answer to a rotation; the previous secret stops authenticating at once. */
export interface ClientSecret {
  client_id: string;
  client_secret: string;
}

export interface AgentKey {
  id: string;
  kid: string;
  /** Lowercase hex sha256 of the canonical public JWK (RFC 7638). */
  fingerprint: string;
  created_at: string;
  revoked_at: string | null;
}

export interface Agent {
  id: string;
  org: string;
  name: string;
  description: string;
  owner_account_id: string;
  state: "active" | "disabled";
  keys: AgentKey[];
  created_at: string;
}

export interface Grant {
  id: string;
  org: string;
  agent_id: string;
  account_id: string;
  scopes: string[];
  resource: string;
  constraints: Record<string, unknown>;
  expires_at: string | null;
  revoked_at: string | null;
  created_by: string;
  created_at: string;
}

/** Audit list items are §8.1 plus the three chain fields (§5.7). */
import type {
  AuditActor,
  AuditChainHead,
  AuditEvent,
  AuditIntegrity,
  AuditSubject,
  AuditSubjectType,
} from "@monaca/ui";

export type {
  AuditActor,
  AuditChainHead,
  AuditEvent,
  AuditIntegrity,
  AuditSubject,
  AuditSubjectType,
};

/** The management tier `/v1/me` reports; the console hides write controls below `write`. */
export type ManagementTier = "none" | "read" | "write" | "full";

export interface SessionRole {
  id: string;
  name: string;
  permissions: string[];
}

/** `GET /v1/delivery/queue` — the outbox as an operator needs to see it. */
export interface DeliveryQueue {
  pending: number;
  retrying: number;
  failed: number;
  max_attempts: number;
  /** Messages on a channel with no connector: not retrying, waiting for a route that may never come. */
  unrouted: number;
  unrouted_channels: string[];
  by_channel: { channel: string; pending: number; retrying: number; failed: number; routed: boolean }[];
  stuck: { topic: string; attempts: number; recipient: string; created_at: string }[];
}

export interface SessionInfo {
  authenticated: boolean;
  account_id: string;
  email: string;
  tenant: string;
  orgs: { slug: string; role: OrgRole }[];
  management: ManagementTier;
  roles: SessionRole[];
  is_tenant_admin: boolean;
  /** The hosted account centre on the sign-in origin, where the person manages their own security. */
  account_url: string;
}

// ---------------------------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------------------------

export interface CreateAgentRequest {
  name: string;
  description: string;
  owner_account_id: string;
}

export interface RegisterAgentKeyRequest {
  public_jwk: JsonWebKey;
  alg: "ES256";
  kid: string;
}

export interface CreateGrantRequest {
  agent_id: string;
  account_id: string;
  scopes: string[];
  resource: string;
  expires_at: string | null;
}

export interface AddMemberRequest {
  account_id: string;
  role: OrgRole;
}

/** A DNS name; the server lowercases it and rejects malformed values with a 400. */
export interface AddOrgEmailDomainRequest {
  domain: string;
}

/** `role` defaults to `member`; `expires_in_days` defaults to 7 and must be 1–90. */
export interface CreateOrgInvitationRequest {
  email: string;
  role?: OrgRole;
  expires_in_days?: number;
}

/** Empty `scopes` defaults to `openid profile email`; `email_domains` must name at least one. */
export interface CreateSsoConnectorRequest {
  connector_id: string;
  display_name: string;
  issuer: string;
  authorize_url: string;
  token_url: string;
  userinfo_url: string;
  client_id: string;
  client_secret: string;
  scopes?: string[];
  email_domains: string[];
}

/** `permissions` is the wire name for the role's scope set; duplicates are dropped. */
export interface CreateTenantRoleRequest {
  name: string;
  description: string;
  permissions: string[];
}

export interface CreateOrganizationRequest {
  slug: string;
}

export interface UpdateOrganizationRequest {
  state: "active" | "archived";
}

export interface CreateOrgRoleRequest {
  name: string;
  description: string;
  scopes: string[];
}

/** Absent fields keep their value; a supplied array replaces the stored set. */
export interface UpdateOrgRoleRequest {
  name?: string;
  description?: string;
  scopes?: string[];
}

export interface AssignOrgRoleRequest {
  role_id: string;
}

export interface CreateApiResourceRequest {
  name: string;
  identifier: string;
  scopes: string[];
}

/** The identifier is fixed at registration; only the name and scopes may change. */
export interface UpdateApiResourceRequest {
  name?: string;
  scopes?: string[];
}

/** A branding patch: absent fields keep their value, an empty string clears one. */
export interface BrandingPatch {
  display_name?: string;
  logo_url?: string;
  dark_logo_url?: string;
  favicon_url?: string;
  primary_color?: string;
  terms_url?: string;
  privacy_url?: string;
  support_email?: string;
  website_url?: string;
  custom_css?: string;
}

/**
 * Absent switches keep their value, so a page sends only what the user changed.
 *
 * The server rejects an empty patch, and any patch whose result turns both first-factor methods off.
 */
export interface UpdateSignInExperienceRequest {
  sign_up_enabled?: boolean;
  password_sign_in_enabled?: boolean;
  email_code_sign_in_enabled?: boolean;
  passkey_sign_in_enabled?: boolean;
  single_sign_on_enabled?: boolean;
  mfa_enabled?: boolean;
  mfa_policy?: "user_controlled" | "mandatory";
  mfa_trusted_devices_enabled?: boolean;
  mfa_trusted_device_ttl_days?: number;
  password_min_length?: number;
  password_min_character_types?: number;
  password_reject_user_info?: boolean;
  password_reject_repetition_and_sequence?: boolean;
  password_rejected_words?: string[];
  session_ttl_secs?: number;
  refresh_token_ttl_secs?: number;
  sign_up_identifiers?: ("email" | "username")[];
  sign_up_email_verification_required?: boolean;
  username_case_sensitive?: boolean;
  username_min_length?: number;
  username_max_length?: number;
  username_allowed_punctuation?: ("_" | "-" | ".")[];
  username_allow_email_local_part?: boolean;
  username_preserve_case?: boolean;
  username_reserved_words?: string[];
  sign_up_profile_fields?: ("name" | "avatar")[];
  /** The CAPTCHA provider and the entrances it gates. */
  captcha?: CaptchaPatch;
  /** Wrong passwords before a lock; zero disables it. */
  login_lockout_threshold?: number;
  /** How long a lock lasts, 30–86400 seconds. */
  login_lockout_duration_secs?: number;
  branding?: BrandingPatch;
}

/** The write-only half of the CAPTCHA settings: an empty key or secret clears it. */
export interface CaptchaPatch {
  enabled?: boolean;
  provider?: "turnstile" | "recaptcha" | "hcaptcha" | "cap";
  site_key?: string;
  /** The Cap instance base URL; an empty string clears it. */
  base_url?: string;
  secret?: string;
  on_sign_in?: boolean;
  on_sign_up?: boolean;
  on_password_reset?: boolean;
}

/** An absolute http(s) endpoint and a non-empty set of subscribable actions. */
export interface CreateWebhookRequest {
  url: string;
  events: string[];
}

export interface UpdateWebhookRequest {
  url?: string;
  events?: string[];
  enabled?: boolean;
}

export interface CreateConnectorRequest {
  connector_id: string;
  provider?: SocialProvider;
  display_name: string;
  link_policy?: SocialLinkPolicy;
  enabled?: boolean;
  authorize_url: string;
  token_url: string;
  userinfo_url: string;
  client_id: string;
  client_secret: string;
  scopes: string[];
}

/** The writable half of a connector; the endpoints stay as they were created. */
export interface UpdateConnectorRequest {
  display_name?: string;
  client_id?: string;
  client_secret?: string;
  scopes?: string[];
  enabled?: boolean;
  link_policy?: SocialLinkPolicy;
}

export interface ListAccountsQuery {
  /** Case-insensitive substring of the email or display name. */
  query?: string;
  limit?: number;
}

export interface CreateAccountRequest {
  email: string;
  display_name: string;
  password: string;
}

/** Any subset may be sent: `state` suspends/reactivates; profile fields edit the account. */
export interface UpdateAccountRequest {
  state?: "active" | "disabled";
  display_name?: string;
  username?: string;
  /** An absolute http(s) avatar URL; an empty string clears it. */
  avatar_url?: string;
}

export interface CreateClientRequest {
  client_id: string;
  name: string;
  kind: ClientKind;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  scopes: string[];
  cors_allowed_origins?: string[];
  is_third_party: boolean;
}

/** Absent fields are left alone; a supplied array replaces the stored set. */
export interface UpdateClientRequest {
  name?: string;
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  scopes?: string[];
  cors_allowed_origins?: string[];
  /** Application CSS; an empty string clears it. */
  custom_css?: string;
}

export interface AuditPage extends Page<AuditEvent> {
  limit: number;
  total: number;
  head: AuditChainHead;
}

export interface ListAuditQuery {
  limit?: number;
  before?: number;
  grant_id?: string;
  jti?: string;
  action?: string;
}

export interface ListTenantAuditQuery {
  limit?: number;
  before?: number;
  action?: string;
  action_prefix?: string;
  actor?: string;
  subject?: string;
  from?: string;
  to?: string;
}

export interface RateLimitDefault {
  endpoint: string;
  limit: number;
  window_secs: number;
}

/** One configured tenant-wide or per-client layer. `client_id: null` is the tenant layer. */
export interface RateLimitRow {
  endpoint: string;
  client_id: string | null;
  limit: number;
  window_secs: number;
}

export interface RateLimitItem {
  endpoint: string;
  client_id?: string | null;
  limit: number;
  window_secs: number;
}

export interface RateLimitIp {
  limit: number;
  window_secs: number;
  scope: string;
}

/** A live fixed-window counter: the console's "is this layer rejecting now?" signal. */
export interface RateLimitStatus {
  endpoint: string;
  client_id: string | null;
  count: number;
  limit: number;
  window_secs: number;
  window_started_at: string;
  retry_after: number;
  limited: boolean;
}

export interface RateLimits {
  defaults: RateLimitDefault[];
  items: RateLimitRow[];
  ip: RateLimitIp;
  status: RateLimitStatus[];
}

export interface UpdateRateLimitsRequest {
  items: RateLimitItem[];
}

/**
 * RFC 9457 problem+json, the shape of every non-token error (§6.1). `monaca_error_code` is the
 * stable machine code; `title` is the only part safe to show a user unmodified.
 */
export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  monaca_error_code?: string;
}

// ---------------------------------------------------------------------------------------------
// Tenant lifecycle, usage and console-facing delivery configuration (§6.2)
// ---------------------------------------------------------------------------------------------

export interface Tenant {
  id: string;
  slug: string;
  state: "active" | "suspended" | "archived";
  issuer: string;
}

/** Only archive/reactivate is offered through the API; suspension is a platform CLI action. */
export interface UpdateTenantRequest {
  state: "active" | "archived";
}

export interface UsageUsers {
  total: number;
  quota: number | null;
  remaining: number | null;
  enforcement: "reject";
}

export interface UsageDaily {
  date: string;
  active_accounts: number;
  logins: number;
  timezone: "UTC";
}

export interface Usage {
  users: UsageUsers;
  daily: UsageDaily;
  updated_at: string;
}

/** `max_accounts: null` clears the cap. */
export interface UpdateUsageRequest {
  max_accounts: number | null;
}

export interface DeliveryConnector {
  channel: "email" | "sms";
  configured: boolean;
  provider: string | null;
  endpoint: string | null;
  from_address: string | null;
  from_name: string | null;
  secret_set: boolean;
  enabled: boolean;
  updated_at: string | null;
}

export interface UpdateDeliveryConnectorRequest {
  provider: string;
  endpoint: string;
  from_address: string;
  from_name?: string | null;
  /** Omit to keep the stored secret; an empty string clears it. */
  secret?: string;
  enabled?: boolean;
}

export interface MessageTemplate {
  purpose: string;
  channel: "email" | "sms";
  locale: string;
  subject: string | null;
  body: string;
  variables: string[];
  customized: boolean;
  updated_at: string | null;
}

export interface UpdateMessageTemplateRequest {
  subject: string;
  body: string;
}

/** The dry-run and real DELETE both return the counts; `confirmation` is only on the dry run. */
export interface AccountDeletion {
  dry_run?: boolean;
  account_id: string;
  email: string;
  state?: string;
  sessions: number;
  refresh_tokens: number;
  confirmation?: string;
}

/** Absent fields are left alone; `permissions` replaces the stored set. */
export interface UpdateTenantRoleRequest {
  name?: string;
  description?: string;
  permissions?: string[];
}

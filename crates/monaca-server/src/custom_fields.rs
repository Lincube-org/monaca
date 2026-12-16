//! Tenant-defined account custom fields — R3-04.
//!
//! This module is where the requirement is actually met: the three validators below are the single
//! place a field definition and an account document are judged. The handlers only move data and
//! translate the answer, and the database CHECK constraints are a backstop for the same rules, not
//! a second opinion — a value that passes here and fails there would be a bug, not a disagreement.
//!
//! Three decisions a reader should not have to guess at:
//!
//! * A text length is counted in characters, not bytes. A 32-character Chinese value is 96 bytes;
//!   counting bytes would reject exactly the tenants this feature exists for. The tests pin both
//!   directions.
//! * Validation reports every problem, not the first one. The write is a replace-all of the
//!   account's whole document, so a caller that has to iterate one-error-per-round cannot fix it:
//!   the second attempt starts from the document it began with and loses the previous fixes.
//! * An unknown key is refused, never dropped. A silently ignored typo leaves the caller believing
//!   a value was stored.
//!
//! Field values ride in the id_token and access_token as the monaca:attributes object.
//! Attributes are profile data, so they follow the profile scope (OIDC Core 5.4). The claim is
//! assembled here rather than in the token struct so the token keeps its fixed OAuth shape.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::{CustomFieldDefinitionRow, TenantRow};
use monaca_types::{AccountId, EventId, Problem, ProblemKind, TypedId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
use crate::state::AppState;

/// The longest key, matching the CHECK on tenant.custom_field_definitions.key.
const MAX_KEY_LEN: usize = 64;

/// How many definitions one tenant may hold.
///
/// The cap is not about storage: every value rides in every token the account receives, so the
/// number of definitions is a term in the size of a signed document. A tenant that needs more than
/// a hundred custom fields is modelling something this feature is not.
const MAX_DEFINITIONS: i64 = 100;

/// The longest description, in characters.
const MAX_DESCRIPTION_LEN: usize = 200;

/// The largest allowed-value set. A closed set is a validation aid, not a taxonomy.
const MAX_ALLOWED_VALUES: usize = 256;

/// The upper bound a text field may name, matching the schema's CHECK.
const MAX_TEXT_LEN: i32 = 4096;

/// The kind names the schema accepts.
const KINDS: [&str; 3] = ["text", "number", "boolean"];

/// A custom field key is already defined in this tenant.
///
/// Declared next to the only feature that raises it: the answer is a name clash (a second, different
/// field cannot reuse a key), which is why it is not the generic state-conflict kind the schema uses
/// for transitions.
const CUSTOM_FIELD_EXISTS: ProblemKind = ProblemKind::new(
    "custom_field_exists",
    "MONACA_CUSTOM_FIELD_EXISTS",
    "Custom field exists",
    409,
);

/// One definition, as the API renders it and as the validators read it.
///
/// This is the shape both the management API and the validators use on purpose: a validator that
/// read the stored row instead would have to know that allowed_values is JSON.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DefinitionView {
    /// The key, which is also the member name in the monaca:attributes claim.
    pub key: String,
    /// text | number | boolean.
    pub kind: String,
    /// What the field means; never used for validation.
    pub description: String,
    /// Whether the account document must contain this key.
    pub required: bool,
    /// Character ceiling for a text field; null for the other kinds.
    pub max_length: Option<i32>,
    /// The closed set of accepted values; null accepts any value of the kind.
    pub allowed_values: Option<Vec<Value>>,
    /// RFC 3339 creation time.
    pub created_at: String,
    /// RFC 3339 last edit time.
    pub updated_at: String,
}

/// The list envelope every collection uses.
#[derive(Debug, Serialize, ToSchema)]
pub struct DefinitionList {
    /// The definitions, ordered by key.
    pub items: Vec<DefinitionView>,
    /// Always null: definitions are capped, not paginated.
    pub next: Option<String>,
}

/// One account value as the management API renders it.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountFieldView {
    /// The field this value answers.
    pub key: String,
    /// The value itself: a string, number or boolean.
    pub value: Value,
    /// RFC 3339 time the document containing it was last written.
    pub updated_at: String,
}

/// An account's whole document, keyed by account so the caller cannot misread whose it is.
#[derive(Debug, Serialize, ToSchema)]
pub struct AccountFieldList {
    /// The acc_ id these values belong to.
    pub account_id: String,
    /// The values, ordered by key.
    pub items: Vec<AccountFieldView>,
}

/// One definition merged with this account's value, for the account's own profile page.
///
/// The definitions are included because the page renders a form and has no management credential
/// to read them with. Definitions are schema metadata, not other accounts' data.
#[derive(Debug, Serialize, ToSchema)]
pub struct SelfFieldView {
    /// The field key.
    pub key: String,
    /// text | number | boolean.
    pub kind: String,
    /// What the field means.
    pub description: String,
    /// Whether a value is required before the document is accepted.
    pub required: bool,
    /// Character ceiling for a text field.
    pub max_length: Option<i32>,
    /// The closed set of accepted values.
    pub allowed_values: Option<Vec<Value>>,
    /// This account's value, or null when it has none.
    pub value: Option<Value>,
    /// RFC 3339 time this value was last written, or null when it has none.
    pub updated_at: Option<String>,
}

/// The signed-in account's own custom fields.
#[derive(Debug, Serialize, ToSchema)]
pub struct SelfFieldList {
    /// Every definition the tenant has, each with this account's value when set.
    pub items: Vec<SelfFieldView>,
}

/// The body of POST /v1/custom-fields.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateDefinitionBody {
    /// The key: lowercase ASCII, digits and underscore, starting with a letter.
    pub key: String,
    /// text | number | boolean. Immutable once created.
    pub kind: String,
    /// What the field means, shown next to the input.
    #[serde(default)]
    pub description: String,
    /// Whether the account document must contain this key.
    #[serde(default)]
    pub required: bool,
    /// Character ceiling for a text field; refused for the other kinds.
    pub max_length: Option<i32>,
    /// A closed set of accepted values; omitted accepts any value of the kind.
    pub allowed_values: Option<Vec<Value>>,
}

/// The body of PATCH /v1/custom-fields/{key}.
///
/// Every member is optional. For max_length and allowed_values the outer Option means the member was
/// absent (leave it alone) and the inner Option means it was explicitly null (clear it) — a single
/// Option cannot tell those apart, and clearing a length is a legitimate edit.
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateDefinitionBody {
    /// A new description; omitted leaves it unchanged.
    pub description: Option<String>,
    /// A new required flag; omitted leaves it unchanged.
    pub required: Option<bool>,
    /// A new character ceiling, null to clear it; omitted leaves it unchanged.
    #[serde(default, deserialize_with = "double_option")]
    pub max_length: Option<Option<i32>>,
    /// A new allowed-value set, null to clear it; omitted leaves it unchanged.
    #[serde(default, deserialize_with = "double_option")]
    pub allowed_values: Option<Option<Vec<Value>>>,
}

/// The body of PUT /v1/accounts/{id}/custom-fields.
///
/// The member is the complete document: a key that is absent is removed, which is what makes the
/// write replace-all rather than a merge. An absent values member is the same as an empty one, so
/// clearing every value is an explicit request rather than a trick of a dropped body.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SetValuesBody {
    /// The account document, as an object keyed by field key.
    #[serde(default)]
    pub values: Option<Value>,
}

/// One refused field, as the 400 response lists it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct FieldError {
    /// The field key the problem is about.
    pub field: String,
    /// A stable machine name: unknown_field, invalid_value or missing_required_field.
    pub code: &'static str,
    /// What is wrong, in a form the caller can act on.
    pub message: String,
}

/// Deserialize a member that distinguishes absent from null.
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    // Serde only calls this when the member is present, so Some(_) means it was explicitly sent.
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Read a { key: value } object as an account document.
///
/// Shared by the management PUT and by sign-up, so both entry points read the same shape and a
/// malformed document is refused with the same message.
pub fn document_from_json(raw: &Value) -> Result<BTreeMap<String, Value>, ApiError> {
    match raw {
        Value::Null => Ok(BTreeMap::new()),
        Value::Object(object) => Ok(object
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()),
        _ => Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "values must be an object keyed by custom field key",
        )),
    }
}

/// Check a field key against the character class the monaca:attributes claim requires.
///
/// The constraint is on the claim, not on aesthetics: the key becomes a JSON member name there, so
/// the class is restricted to what can never need escaping and can never collide with a reserved
/// claim name. The schema enforces the same rule, which is why this is a message and not a security
/// gate on its own.
pub fn validate_field_key(key: &str) -> Result<(), String> {
    let bytes = key.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= MAX_KEY_LEN
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "must start with a lowercase letter and use only lowercase letters, digits and underscore, at most {MAX_KEY_LEN} characters"
        ))
    }
}

/// Check a definition's properties against the kind and the schema's bounds.
///
/// Called on create and again on edit, against the current kind, because the kind is immutable:
/// stored values were validated against it, so changing it would leave rows the validator rejects.
pub fn validate_definition(
    kind: &str,
    description: &str,
    max_length: Option<i32>,
    allowed_values: Option<&[Value]>,
) -> Result<(), String> {
    if !KINDS.contains(&kind) {
        return Err(format!(
            "kind must be one of {}; got {kind}",
            KINDS.join(", ")
        ));
    }
    if description.chars().count() > MAX_DESCRIPTION_LEN {
        return Err(format!(
            "description must be at most {MAX_DESCRIPTION_LEN} characters"
        ));
    }
    if let Some(length) = max_length {
        if kind != "text" {
            return Err(format!(
                "max_length applies to text fields only; this field is {kind}"
            ));
        }
        if !(1..=MAX_TEXT_LEN).contains(&length) {
            return Err(format!("max_length must be between 1 and {MAX_TEXT_LEN}"));
        }
    }
    if let Some(allowed) = allowed_values {
        if allowed.is_empty() {
            // An empty set permits nothing. It is far more likely to be a mistake than an
            // intention, and a field no account can ever satisfy is not a useful definition.
            return Err(String::from(
                "allowed_values must not be empty; omit it to accept any value",
            ));
        }
        if allowed.len() > MAX_ALLOWED_VALUES {
            return Err(format!(
                "allowed_values must contain at most {MAX_ALLOWED_VALUES} values"
            ));
        }
        for candidate in allowed {
            if let Err(message) = check_kind(kind, candidate, max_length) {
                return Err(format!("allowed_values contains {message}"));
            }
        }
    }
    Ok(())
}

/// Check one value against a definition: kind, then length, then allowed-value membership.
pub fn validate_value(def: &DefinitionView, value: &Value) -> Result<(), String> {
    check_kind(&def.kind, value, def.max_length)?;
    if let Some(allowed) = &def.allowed_values
        && !allowed.iter().any(|candidate| candidate == value)
    {
        return Err(format!(
            "is not one of the allowed values for field {}",
            def.key
        ));
    }
    Ok(())
}

/// The kind and length half of validation, shared by a value and by an allowed-value candidate.
fn check_kind(kind: &str, value: &Value, max_length: Option<i32>) -> Result<(), String> {
    match kind {
        "text" => {
            let Some(text) = value.as_str() else {
                return Err(String::from("must be a string"));
            };
            // Characters, not bytes: a 32-character Chinese value is 96 bytes and is inside a
            // 32-character limit. Counting bytes would refuse the tenants this feature is for.
            let length = text.chars().count();
            let max = max_length.unwrap_or(MAX_TEXT_LEN);
            if length > max as usize {
                return Err(format!("must be at most {max} characters; it has {length}"));
            }
        }
        "number" => {
            if !value.is_number() {
                return Err(String::from("must be a number"));
            }
        }
        "boolean" => {
            if !value.is_boolean() {
                return Err(String::from("must be true or false"));
            }
        }
        other => {
            // A kind the schema does not allow cannot be validated, so it is refused rather than
            // waved through: silently accepting it would be a hole in every definition.
            return Err(format!("has an unsupported kind: {other}"));
        }
    }
    Ok(())
}

/// Validate a complete account document against the tenant's definitions.
///
/// Returns every problem, not the first: the write replaces the whole document, so a caller given
/// one error per round cannot make progress — its next attempt starts from the document it began
/// with and loses whatever the previous round fixed. Unknown keys and missing required keys are
/// reported alongside invalid values for the same reason.
pub fn validate_values(
    defs: &[DefinitionView],
    values: &BTreeMap<String, Value>,
) -> Result<(), Vec<FieldError>> {
    let mut errors: Vec<FieldError> = Vec::new();
    for (key, value) in values {
        match defs.iter().find(|def| def.key == *key) {
            Some(def) => {
                if let Err(message) = validate_value(def, value) {
                    errors.push(FieldError {
                        field: key.clone(),
                        code: "invalid_value",
                        message,
                    });
                }
            }
            None => errors.push(FieldError {
                field: key.clone(),
                code: "unknown_field",
                message: format!("{key} is not a field this tenant defines"),
            }),
        }
    }
    for def in defs {
        if def.required && !values.contains_key(&def.key) {
            errors.push(FieldError {
                field: def.key.clone(),
                code: "missing_required_field",
                message: format!("{} is required", def.key),
            });
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// A complete, human-readable summary of every field error, for the problem detail.
fn summarise(errors: &[FieldError]) -> String {
    let parts: Vec<String> = errors
        .iter()
        .map(|error| format!("{} {}", error.field, error.message))
        .collect();
    format!("the custom fields were refused: {}", parts.join("; "))
}

/// A 400 problem that also carries the complete field-error list.
///
/// The errors member is an RFC 9457 extension member: a client that ignores extensions still gets
/// the same summary in detail, and a client that understands it can point at every offending field
/// at once instead of parsing prose.
fn field_errors_response(errors: Vec<FieldError>) -> Response {
    let problem = Problem::new(kinds::INVALID_REQUEST, summarise(&errors));
    let mut body = match serde_json::to_value(&problem) {
        Ok(body) => body,
        Err(err) => return ApiError::internal(err).into_response(),
    };
    if let Some(object) = body.as_object_mut() {
        let errors = serde_json::to_value(&errors).unwrap_or(Value::Null);
        object.insert(String::from("errors"), errors);
    }
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

fn definition_view(row: &CustomFieldDefinitionRow) -> DefinitionView {
    DefinitionView {
        key: row.key.clone(),
        kind: row.kind.clone(),
        description: row.description.clone(),
        required: row.required,
        max_length: row.max_length,
        allowed_values: allowed_values(row.allowed_values.as_ref()),
        created_at: ts(row.created_at),
        updated_at: ts(row.updated_at),
    }
}

fn allowed_values(raw: Option<&Value>) -> Option<Vec<Value>> {
    raw.and_then(Value::as_array).cloned()
}

/// Emit one tenant-chain audit event for a definition change.
///
/// A failed append must not fail the request: the change already happened, and refusing it
/// afterwards would tell the caller a completed write failed.
async fn audit_definition(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    admin: &crate::management::AdminPrincipal,
    action: &str,
    subject: AuditSubject,
    payload: Value,
) {
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: action.to_owned(),
        actor_chain: vec![admin.actor()],
        subject,
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload,
    };
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, %action, "could not append a custom-field audit event");
    }
}

/// The subject a definition change is recorded against.
///
/// The contract's subject types have no custom_field member and adding one is a contract change, so
/// the tenant is the subject and the payload names the key: the chain answers who changed this
/// tenant's schema without a new type.
fn definition_subject(tenant: &TenantRow) -> AuditSubject {
    AuditSubject {
        subject_type: AuditActorType::Tenant,
        id: Some(tenant.tenant_id().to_typed_string()),
    }
}

/// GET /v1/custom-fields — list the tenant's definitions.
#[utoipa::path(
    get,
    path = "/v1/custom-fields",
    tag = "custom-fields",
    summary = "List the tenant's custom field definitions",
    responses(
        (status = 200, description = "Every definition, ordered by key.", body = DefinitionList),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 403, description = "The credential lacks a management tier.", body = serde_json::Value)
    )
)]
pub async fn list_definitions(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<DefinitionList>, ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Accounts,
    )
    .await?;
    let rows = state.store.custom_field_definitions(&tenant).await?;
    Ok(Json(DefinitionList {
        items: rows.iter().map(definition_view).collect(),
        next: None,
    }))
}

/// POST /v1/custom-fields — declare a field.
#[utoipa::path(
    post,
    path = "/v1/custom-fields",
    tag = "custom-fields",
    summary = "Define a custom account field",
    request_body = CreateDefinitionBody,
    responses(
        (status = 201, description = "The definition that was created.", body = DefinitionView),
        (status = 400, description = "The key, kind, length or allowed-value set is invalid.", body = serde_json::Value),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 409, description = "A definition with this key already exists.", body = serde_json::Value)
    )
)]
pub async fn create_definition(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateDefinitionBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Accounts,
    )
    .await?;
    let key = body.key.trim();
    validate_field_key(key)
        .map_err(|message| ApiError::problem(kinds::INVALID_REQUEST, format!("key {message}")))?;
    validate_definition(
        &body.kind,
        body.description.trim(),
        body.max_length,
        body.allowed_values.as_deref(),
    )
    .map_err(|message| ApiError::problem(kinds::INVALID_REQUEST, message))?;
    if state.store.custom_field_definition_count(&tenant).await? >= MAX_DEFINITIONS {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("a tenant may define at most {MAX_DEFINITIONS} custom fields"),
        ));
    }
    let row = match state
        .store
        .create_custom_field_definition(
            &tenant,
            key,
            &body.kind,
            body.description.trim(),
            body.required,
            body.max_length,
            body.allowed_values.map(Value::Array),
        )
        .await
    {
        Err(monaca_store::StoreError::AlreadyExists { .. }) => {
            return Err(ApiError::problem(
                CUSTOM_FIELD_EXISTS,
                format!("custom field {key} is already defined"),
            ));
        }
        other => other?,
    };
    audit_definition(
        &state,
        &tenant,
        &admin,
        "custom_field.created",
        definition_subject(&tenant),
        json!({ "key": row.key.clone(), "kind": row.kind.clone() }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(definition_view(&row))).into_response())
}

/// PATCH /v1/custom-fields/{key} — edit a definition.
///
/// The key and the kind are immutable. The key is a claim member, so renaming it would silently
/// rename a field every downstream token consumer already reads; the kind decides what the stored
/// values mean, so changing it would leave rows the validator rejects. Both are delete-and-recreate.
#[utoipa::path(
    patch,
    path = "/v1/custom-fields/{key}",
    tag = "custom-fields",
    summary = "Edit a custom field definition",
    params(("key" = String, Path, description = "The field key.")),
    request_body = UpdateDefinitionBody,
    responses(
        (status = 200, description = "The definition after the edit.", body = DefinitionView),
        (status = 400, description = "The resulting definition would be invalid.", body = serde_json::Value),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 404, description = "No such definition in this tenant.", body = serde_json::Value)
    )
)]
pub async fn update_definition(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(body): Json<UpdateDefinitionBody>,
) -> Result<Json<DefinitionView>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Accounts,
    )
    .await?;
    let current = state
        .store
        .custom_field_definition(&tenant, &key)
        .await?
        .ok_or_else(|| ApiError::not_found("custom field"))?;
    let description = match body.description {
        Some(description) => description.trim().to_owned(),
        None => current.description.clone(),
    };
    let required = body.required.unwrap_or(current.required);
    let max_length = match body.max_length {
        Some(value) => value,
        None => current.max_length,
    };
    let allowed = match body.allowed_values {
        Some(value) => value,
        None => allowed_values(current.allowed_values.as_ref()),
    };
    validate_definition(&current.kind, &description, max_length, allowed.as_deref())
        .map_err(|message| ApiError::problem(kinds::INVALID_REQUEST, message))?;
    let mut changed: Vec<&str> = Vec::new();
    if description != current.description {
        changed.push("description");
    }
    if required != current.required {
        changed.push("required");
    }
    if max_length != current.max_length {
        changed.push("max_length");
    }
    if allowed != allowed_values(current.allowed_values.as_ref()) {
        changed.push("allowed_values");
    }
    let row = state
        .store
        .update_custom_field_definition(
            &tenant,
            &key,
            &description,
            required,
            max_length,
            allowed.map(Value::Array),
        )
        .await?;
    if !changed.is_empty() {
        // The payload names the fields that changed, never their values: the chain is read by
        // people who do not need to know what a tenant's schema says to trust that it changed.
        audit_definition(
            &state,
            &tenant,
            &admin,
            "custom_field.updated",
            definition_subject(&tenant),
            json!({ "key": row.key.clone(), "changed": changed }),
        )
        .await;
    }
    Ok(Json(definition_view(&row)))
}

/// DELETE /v1/custom-fields/{key} — remove a definition and, by cascade, its values.
#[utoipa::path(
    delete,
    path = "/v1/custom-fields/{key}",
    tag = "custom-fields",
    summary = "Delete a custom field definition",
    params(("key" = String, Path, description = "The field key.")),
    responses(
        (status = 204, description = "The definition and every value that answered it are gone.", body = serde_json::Value),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 404, description = "No such definition in this tenant.", body = serde_json::Value)
    )
)]
pub async fn delete_definition(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Accounts,
    )
    .await?;
    let Some(deletion) = state
        .store
        .delete_custom_field_definition(&tenant, &key)
        .await?
    else {
        return Err(ApiError::not_found("custom field"));
    };
    // The destructive half of this request is the cascade, so the count is what the chain records:
    // afterwards nothing else witnesses that those values existed.
    audit_definition(
        &state,
        &tenant,
        &admin,
        "custom_field.deleted",
        definition_subject(&tenant),
        json!({ "key": deletion.key, "values_deleted": deletion.values_deleted }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Parse an acc_ id, or say 400 — an unparseable id cannot name an account either.
fn parse_account(raw: &str) -> Result<AccountId, ApiError> {
    AccountId::parse(raw)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an account id"))
}

/// GET /v1/accounts/{id}/custom-fields — one account's document.
#[utoipa::path(
    get,
    path = "/v1/accounts/{id}/custom-fields",
    tag = "custom-fields",
    summary = "Read an account's custom field values",
    params(("id" = String, Path, description = "The acc_ id.")),
    responses(
        (status = 200, description = "The account's values, ordered by key.", body = AccountFieldList),
        (status = 400, description = "The id is not an account id.", body = serde_json::Value),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 404, description = "No such account in this tenant.", body = serde_json::Value)
    )
)]
pub async fn get_account_values(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<AccountFieldList>, ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Accounts,
    )
    .await?;
    let account = parse_account(&id)?;
    if state.store.account_by_id(&tenant, account).await?.is_none() {
        return Err(ApiError::not_found("account"));
    }
    let rows = state
        .store
        .account_custom_fields(&tenant, account.uuid())
        .await?;
    Ok(Json(AccountFieldList {
        account_id: account.to_typed_string(),
        items: rows
            .into_iter()
            .map(|row| AccountFieldView {
                key: row.field_key,
                value: row.value,
                updated_at: ts(row.updated_at),
            })
            .collect(),
    }))
}

/// PUT /v1/accounts/{id}/custom-fields — replace one account's document.
///
/// Replace-all, because that is the only shape in which removing a key is expressible. The trade is
/// that a partial document drops what it omits, which is why the response returns the stored
/// document rather than an echo of the request.
#[utoipa::path(
    put,
    path = "/v1/accounts/{id}/custom-fields",
    tag = "custom-fields",
    summary = "Replace an account's custom field values",
    params(("id" = String, Path, description = "The acc_ id.")),
    request_body = SetValuesBody,
    responses(
        (status = 200, description = "The document that was stored.", body = AccountFieldList),
        (status = 400, description = "One or more fields were refused; errors lists each.", body = serde_json::Value),
        (status = 401, description = "Missing or invalid management credential.", body = serde_json::Value),
        (status = 404, description = "No such account in this tenant.", body = serde_json::Value)
    )
)]
pub async fn put_account_values(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<SetValuesBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Accounts,
    )
    .await?;
    let account = parse_account(&id)?;
    if state.store.account_by_id(&tenant, account).await?.is_none() {
        return Err(ApiError::not_found("account"));
    }
    let document = document_from_json(body.values.as_ref().unwrap_or(&Value::Null))?;
    let rows = state.store.custom_field_definitions(&tenant).await?;
    let definitions: Vec<DefinitionView> = rows.iter().map(definition_view).collect();
    if let Err(errors) = validate_values(&definitions, &document) {
        return Ok(field_errors_response(errors));
    }
    // Read the document as it stands so the audit event can name the keys this write removed; the
    // values themselves never enter the chain.
    let before: BTreeSet<String> = state
        .store
        .account_custom_fields(&tenant, account.uuid())
        .await?
        .into_iter()
        .map(|row| row.field_key)
        .collect();
    let pairs: Vec<(String, Value)> = document.into_iter().collect();
    let written = state
        .store
        .set_account_custom_fields(&tenant, account.uuid(), &pairs)
        .await?;
    let after: BTreeSet<String> = written.iter().map(|row| row.field_key.clone()).collect();
    let cleared: Vec<&String> = before.difference(&after).collect();
    let set: Vec<&String> = after.iter().collect();
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: String::from("account.custom_fields_updated"),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: Some(account.to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "account_id": account.to_typed_string(), "set": set, "cleared": cleared }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append account.custom_fields_updated");
    }
    Ok(Json(AccountFieldList {
        account_id: account.to_typed_string(),
        items: written
            .into_iter()
            .map(|row| AccountFieldView {
                key: row.field_key,
                value: row.value,
                updated_at: ts(row.updated_at),
            })
            .collect(),
    })
    .into_response())
}

/// GET /t/{tenant}/account/custom-fields — the signed-in account's own values.
///
/// Cookie-authenticated and parameterless on purpose: the account is taken from the session and
/// there is no account parameter, so reading somebody else's attributes has no shape this endpoint
/// can be given.
#[utoipa::path(
    get,
    path = "/t/{tenant}/account/custom-fields",
    tag = "account",
    summary = "Read the signed-in account's custom field values",
    params(("tenant" = String, Path, description = "The tenant slug.")),
    responses(
        (status = 200, description = "Every definition, with this account's value when set.", body = SelfFieldList),
        (status = 401, description = "No live session cookie.", body = serde_json::Value)
    )
)]
pub async fn get_self_values(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<SelfFieldList>, ApiError> {
    let (tenant, account) = crate::account::signed_in_account(&state, &slug, &headers).await?;
    let rows = state.store.custom_field_definitions(&tenant).await?;
    let values: BTreeMap<String, monaca_store::AccountCustomFieldRow> = state
        .store
        .account_custom_fields(&tenant, account.account_id().uuid())
        .await?
        .into_iter()
        .map(|row| (row.field_key.clone(), row))
        .collect();
    let items = rows
        .iter()
        .map(|row| {
            let value = values.get(&row.key);
            SelfFieldView {
                key: row.key.clone(),
                kind: row.kind.clone(),
                description: row.description.clone(),
                required: row.required,
                max_length: row.max_length,
                allowed_values: allowed_values(row.allowed_values.as_ref()),
                value: value.map(|row| row.value.clone()),
                updated_at: value.map(|row| ts(row.updated_at)),
            }
        })
        .collect();
    Ok(Json(SelfFieldList { items }))
}

/// Assemble the monaca:attributes object a token carries.
///
/// The profile scope gates it. Attributes are profile data (OIDC Core 5.4), so a token issued
/// without that scope must not carry them to a client the account never agreed to share its
/// profile with — the scope check is the difference between the tenant defined this field and this
/// client may read it.
///
/// A failed read returns no attributes rather than an error. The token's authority comes from scope
/// and roles; attributes only decorate it, so a broken read must not become a sign-in outage. The
/// warning is the visibility — the same trade the audit append makes.
pub async fn attribute_claims(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    account: Uuid,
    granted_scope: &[String],
) -> BTreeMap<String, Value> {
    if !granted_scope.iter().any(|scope| scope == "profile") {
        return BTreeMap::new();
    }
    match state.store.account_custom_fields(tenant, account).await {
        Ok(rows) => rows
            .into_iter()
            .map(|row| (row.field_key, row.value))
            .collect(),
        Err(err) => {
            tracing::warn!(%err, "could not read account custom fields for the token claim");
            BTreeMap::new()
        }
    }
}

/// Merge the attributes into a token body as monaca:attributes, or do nothing when there are none.
///
/// Written as a helper rather than left to each call site because the shape (a JSON object under a
/// namespaced member) is the contract, and an empty object would tell a resource server that the
/// tenant defines no attributes when it merely has none for this account.
pub fn merge_attributes(target: &mut Value, attributes: &BTreeMap<String, Value>) {
    if attributes.is_empty() {
        return;
    }
    let Some(object) = target.as_object_mut() else {
        return;
    };
    let claims: serde_json::Map<String, Value> = attributes
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    object.insert(String::from("monaca:attributes"), Value::Object(claims));
}

/// Sign-ready form of a token body, for the call sites that sign in one expression.
///
/// The refresh, device and CIBA grants sign inline, as `key.sign("at+jwt", &claims.to_json())`, so
/// merging into a local there would be a refactor of each of them for no gain. This keeps the
/// wiring to one call: `key.sign("at+jwt", &with_attributes(claims.to_json(), &attributes))`.
pub fn with_attributes(mut body: Value, attributes: &BTreeMap<String, Value>) -> Value {
    merge_attributes(&mut body, attributes);
    body
}

/// Validate a sign-up's custom fields and return the pairs to write, before the account exists.
///
/// It takes the raw JSON body member rather than a parsed document so a sign-up handler is one call:
/// registration is the one entry point that must refuse a bad document **before** creating the
/// account, because a refused sign-up that left an account behind would be a sign-up that
/// half-succeeded, and that account would then fail every later document validation.
pub async fn prepare_attributes(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    raw: &Value,
) -> Result<Vec<(String, Value)>, ApiError> {
    let values = document_from_json(raw)?;
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let rows = state.store.custom_field_definitions(tenant).await?;
    let definitions: Vec<DefinitionView> = rows.iter().map(definition_view).collect();
    match validate_values(&definitions, &values) {
        Ok(()) => Ok(values.into_iter().collect()),
        Err(errors) => Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            summarise(&errors),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition(
        key: &str,
        kind: &str,
        required: bool,
        max_length: Option<i32>,
        allowed_values: Option<Vec<Value>>,
    ) -> DefinitionView {
        DefinitionView {
            key: key.to_owned(),
            kind: kind.to_owned(),
            description: String::new(),
            required,
            max_length,
            allowed_values,
            created_at: String::from("2026-01-01T00:00:00Z"),
            updated_at: String::from("2026-01-01T00:00:00Z"),
        }
    }

    fn document(pairs: Vec<(&str, Value)>) -> BTreeMap<String, Value> {
        pairs
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect()
    }

    #[test]
    fn field_keys_match_the_class_the_claim_allows() {
        for key in ["department", "employee_id", "a", "x1_y2"] {
            assert!(validate_field_key(key).is_ok(), "{key} must be accepted");
        }
        for key in [
            "",
            "Department",
            "1department",
            "_department",
            "employee-id",
            "employee.id",
            "department name",
            "部门",
        ] {
            assert!(validate_field_key(key).is_err(), "{key} must be refused");
        }
        assert!(validate_field_key(&"a".repeat(MAX_KEY_LEN)).is_ok());
        assert!(validate_field_key(&"a".repeat(MAX_KEY_LEN + 1)).is_err());
    }

    /// The case a byte-counting implementation gets wrong.
    #[test]
    fn text_length_is_counted_in_characters_not_bytes() {
        let def = definition("nickname", "text", false, Some(32), None);
        let value = Value::String("汉".repeat(32));
        assert_eq!(
            value.as_str().unwrap_or_default().len(),
            96,
            "the fixture must exceed the limit in bytes or it proves nothing"
        );
        assert!(
            validate_value(&def, &value).is_ok(),
            "32 characters is inside a 32-character limit even at 96 bytes"
        );
        assert!(
            validate_value(&def, &Value::String("汉".repeat(33))).is_err(),
            "33 characters is outside it"
        );
        assert!(
            validate_value(&def, &Value::String("x".repeat(33))).is_err(),
            "the same rule holds for ASCII"
        );
    }

    #[test]
    fn text_values_use_the_default_token_safe_limit_when_none_is_declared() {
        let def = definition("bio", "text", false, None, None);
        assert!(
            validate_value(&def, &Value::String("x".repeat(MAX_TEXT_LEN as usize))).is_ok()
        );
        assert!(
            validate_value(&def, &Value::String("x".repeat(MAX_TEXT_LEN as usize + 1))).is_err()
        );
    }

    /// The kind is right and the value is not a member: an implementation that only checked the
    /// kind would pass this and store a value the tenant explicitly excluded.
    #[test]
    fn a_value_of_the_right_kind_but_outside_the_allowed_set_is_refused() {
        let def = definition(
            "department",
            "text",
            false,
            None,
            Some(vec![
                Value::String(String::from("engineering")),
                Value::String(String::from("sales")),
            ]),
        );
        assert!(validate_value(&def, &Value::String(String::from("engineering"))).is_ok());
        let refused = validate_value(&def, &Value::String(String::from("marketing")));
        assert!(refused.is_err(), "a non-member must be refused");
        assert!(
            refused.err().unwrap_or_default().contains("allowed values"),
            "the message must name the reason, not the kind"
        );
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_refused() {
        let text = definition("department", "text", false, None, None);
        let number = definition("cost_centre", "number", false, None, None);
        let boolean = definition("on_call", "boolean", false, None, None);
        assert!(validate_value(&text, &Value::from(7)).is_err());
        assert!(validate_value(&text, &Value::Bool(true)).is_err());
        assert!(validate_value(&number, &Value::String(String::from("7"))).is_err());
        assert!(validate_value(&number, &Value::from(7)).is_ok());
        assert!(validate_value(&boolean, &Value::String(String::from("true"))).is_err());
        assert!(validate_value(&boolean, &Value::Bool(false)).is_ok());
    }

    #[test]
    fn an_unknown_kind_is_refused_rather_than_waved_through() {
        let def = definition("department", "date", false, None, None);
        assert!(validate_value(&def, &Value::String(String::from("2026-01-01"))).is_err());
    }

    #[test]
    fn unknown_keys_are_refused_rather_than_silently_dropped() {
        let defs = vec![definition("department", "text", false, None, None)];
        let values = document(vec![(
            "departmnet",
            Value::String(String::from("engineering")),
        )]);
        let errors = validate_values(&defs, &values).err().unwrap_or_default();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].field, "departmnet");
        assert_eq!(errors[0].code, "unknown_field");
    }

    #[test]
    fn a_missing_required_field_is_refused_and_a_present_one_is_not() {
        let defs = vec![definition("employee_id", "text", true, None, None)];
        let missing = validate_values(&defs, &BTreeMap::new())
            .err()
            .unwrap_or_default();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].code, "missing_required_field");
        let present = document(vec![("employee_id", Value::String(String::from("E-1")))]);
        assert!(validate_values(&defs, &present).is_ok());
    }

    /// The whole document must be fixable in one round: a first-error-wins implementation would
    /// return one of these and the caller would discover the next only after another write.
    #[test]
    fn every_problem_is_reported_so_one_round_can_fix_the_document() {
        let defs = vec![
            definition("department", "text", false, None, None),
            definition("cost_centre", "number", false, None, None),
            definition("employee_id", "text", true, None, None),
        ];
        let values = document(vec![
            ("department", Value::from(7)),
            ("unknown_key", Value::Bool(true)),
            ("cost_centre", Value::from(42)),
        ]);
        let errors = validate_values(&defs, &values).err().unwrap_or_default();
        assert_eq!(
            errors.len(),
            3,
            "two bad values plus one missing required field"
        );
        assert!(errors.iter().any(|error| error.field == "department"));
        assert!(errors.iter().any(|error| error.field == "unknown_key"));
        assert!(errors.iter().any(|error| error.field == "employee_id"));
    }

    #[test]
    fn a_valid_document_is_accepted() {
        let defs = vec![
            definition("department", "text", true, Some(32), None),
            definition("cost_centre", "number", false, None, None),
            definition("on_call", "boolean", false, None, None),
        ];
        let values = document(vec![
            ("department", Value::String(String::from("engineering"))),
            ("cost_centre", Value::from(42)),
            ("on_call", Value::Bool(true)),
        ]);
        assert!(validate_values(&defs, &values).is_ok());
    }

    #[test]
    fn a_length_limit_is_refused_for_a_kind_that_has_no_length() {
        assert!(validate_definition("number", "", Some(8), None).is_err());
        assert!(validate_definition("boolean", "", Some(8), None).is_err());
        assert!(validate_definition("text", "", Some(8), None).is_ok());
        assert!(validate_definition("text", "", Some(0), None).is_err());
        assert!(validate_definition("text", "", Some(MAX_TEXT_LEN), None).is_ok());
        assert!(validate_definition("text", "", Some(MAX_TEXT_LEN + 1), None).is_err());
    }

    #[test]
    fn an_empty_allowed_value_set_is_refused() {
        assert!(validate_definition("text", "", None, Some(&[])).is_err());
    }

    #[test]
    fn allowed_values_must_match_the_kind_they_belong_to() {
        let strings = vec![Value::String(String::from("a"))];
        let numbers = vec![Value::from(1)];
        assert!(validate_definition("number", "", None, Some(&strings)).is_err());
        assert!(validate_definition("text", "", None, Some(&numbers)).is_err());
        assert!(validate_definition("number", "", None, Some(&numbers)).is_ok());
    }

    #[test]
    fn an_allowed_text_value_respects_the_declared_length() {
        let long = vec![Value::String(String::from("xxxxxxxxx"))];
        assert!(validate_definition("text", "", Some(8), Some(&long)).is_err());
        assert!(validate_definition("text", "", Some(9), Some(&long)).is_ok());
    }

    #[test]
    fn a_description_longer_than_the_limit_is_refused() {
        let ok = "x".repeat(MAX_DESCRIPTION_LEN);
        let too_long = "x".repeat(MAX_DESCRIPTION_LEN + 1);
        assert!(validate_definition("text", &ok, None, None).is_ok());
        assert!(validate_definition("text", &too_long, None, None).is_err());
    }

    #[test]
    fn omitted_text_length_uses_the_token_safe_ceiling() {
        let def = definition("bio", "text", false, None, None);
        assert!(validate_value(&def, &Value::String("x".repeat(MAX_TEXT_LEN as usize))).is_ok());
        assert!(
            validate_value(&def, &Value::String("x".repeat(MAX_TEXT_LEN as usize + 1))).is_err()
        );
    }

    #[test]
    fn a_document_that_is_not_an_object_is_refused() {
        assert!(document_from_json(&json!({ "department": "engineering" })).is_ok());
        assert!(document_from_json(&Value::Null).is_ok());
        assert!(document_from_json(&json!(["department"])).is_err());
        assert!(document_from_json(&json!("department")).is_err());
    }

    #[test]
    fn an_empty_attribute_map_adds_no_claim_and_a_full_one_is_namespaced() {
        let mut empty = json!({ "sub": "acc_1" });
        merge_attributes(&mut empty, &BTreeMap::new());
        assert!(
            empty.get("monaca:attributes").is_none(),
            "an empty object would claim the tenant defines nothing"
        );
        let mut full = json!({ "sub": "acc_1" });
        merge_attributes(
            &mut full,
            &document(vec![(
                "department",
                Value::String(String::from("engineering")),
            )]),
        );
        assert_eq!(full["monaca:attributes"]["department"], "engineering");
        assert_eq!(full["sub"], "acc_1");
    }
}

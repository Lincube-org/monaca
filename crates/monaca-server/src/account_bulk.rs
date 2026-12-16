//! Bulk account import and export — R3-05.
//!
//! The store side (`monaca_store::account_bulk`) owns the transaction, the quota guard and the
//! report. This module owns the document formats, the request identity, and the three handlers.
//!
//! ## Decisions a reader should not have to guess at
//!
//! * **The batch is all-or-nothing.** The import runs in one tenant transaction; a batch with any
//!   refused row writes nothing and the response names every refused row, not the first one.
//! * **A retry is safe.** `POST /v1/accounts/import` requires an `Idempotency-Key` when it
//!   applies. The key and a digest of the canonical request are stored with the report, so a replay
//!   answers from the record instead of applying a second batch. The same key with a different body
//!   is `409`: answering it with the stored report would claim a batch ran that did not.
//! * **The digest covers the parsed rows, not the raw bytes.** The request's identity is the effect
//!   it asks for. A client that retries a JSON import as CSV after a network failure must be
//!   answered with the stored report, not charged for a "different" request; conversely the same
//!   bytes with a changed field are a different request and must not be replayed.
//! * **A dry run never reserves the key.** The dry run writes nothing at all — not even a job row —
//!   so the natural "dry run, then apply with the same key" sequence works. Reserving the key on a
//!   plan would have made the operator's own workflow fail with `409`.
//! * **The CSV parser is strict.** Ragged rows, unterminated quotes, text after a closing quote and
//!   unknown columns are refused rather than guessed at. A bulk importer that silently accepts a
//!   malformed file is how a directory ends up with half a person in it.
//! * **The export is audited, and fails closed.** Exporting every account's PII is one document
//!   handing over the directory; if the `account.exported` event cannot be appended, nothing is
//!   returned. (An import is the opposite: its audit failure is logged, because the write already
//!   happened and refusing it afterwards would be a lie.)
//! * **The export speaks the importer's vocabulary.** It carries exactly the fields an import
//!   reads. A document this API cannot read back is a document an operator edits by hand.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::{
    ExportRow, ImportReport, ImportRow, ImportRowError, SignInExperienceRow, StoreError, TenantRow,
};
use monaca_types::{EventId, Problem, ProblemKind, TypedId, decode_suffix, encode_suffix};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::{Uuid, Version};

use crate::error::{ApiError, kinds};
use crate::management::AdminPrincipal;
use crate::state::AppState;

/// Upper bound on one batch. A batch is applied in a single transaction, so its size bounds the
/// lock it holds on the tenant's usage counter; 1000 rows keeps a bulk import interactive and is
/// still far more than a person edits in a spreadsheet without meaning to.
const MAX_IMPORT_ROWS: usize = 1000;

/// The `import_jobs.idempotency_key` CHECK is the authority; this is the same bound so the API
/// answers `400` instead of letting the insert fail.
const MAX_IDEMPOTENCY_KEY_LEN: usize = 200;

/// Must stay in step with `crate::account::MAX_DISPLAY_NAME_LEN` (80):
/// `crate::account::check_display_name` returns an `ApiError` whose detail a per-row report
/// cannot keep, so the row check restates the limit. A change there must change this constant too.
const MAX_DISPLAY_NAME_CHARS: usize = 80;

/// The document formats `GET /v1/accounts/export` serves.
const EXPORT_FORMATS: &[&str] = &["json", "csv", "ndjson"];

// ------------------------------------------------------------------ documents

/// A parsed CSV document: the header names and one field vector per record.
#[derive(Debug)]
pub(crate) struct CsvTable {
    /// Header names exactly as written (trimmed only when compared).
    pub(crate) header: Vec<String>,
    /// Data records, each with `header.len()` fields.
    pub(crate) records: Vec<Vec<String>>,
}

/// Why a CSV document was refused. There is no line number here on purpose: the reader reports a
/// problem with the *document* (ragged, unterminated, unknown column), and a document-level problem
/// cannot be attributed to one row's values.
#[derive(Debug)]
pub(crate) struct CsvError {
    pub(crate) detail: String,
}

impl CsvError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

/// Parse CSV strictly — RFC 4180 plus the two things real files contain.
///
/// Supported: quoted fields, embedded commas, doubled quotes, LF, CRLF and bare CR line endings, a
/// UTF-8 BOM, and a blank trailing line. Refused: an unterminated quote, text after a closing quote,
/// a quote inside an unquoted field, and a record whose field count differs from the header. Those
/// are refused because each of them means the file is not what it appears to be, and a bulk import
/// cannot recover from "which column did this row lose".
pub(crate) fn parse_csv(input: &str) -> Result<CsvTable, CsvError> {
    // Excel writes the BOM; without stripping it the first header name becomes
    // "\u{feff}email" and every import fails on a file that looks correct.
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);

    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut after_quote = false;
    let mut record_started = false;

    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            match ch {
                '"' => {
                    if chars.peek() == Some(&'"') {
                        let _ = chars.next();
                        field.push('"');
                    } else {
                        in_quotes = false;
                        after_quote = true;
                    }
                }
                other => field.push(other),
            }
            continue;
        }
        match ch {
            ',' => {
                record.push(std::mem::take(&mut field));
                after_quote = false;
                record_started = true;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                if record_started || !field.is_empty() {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                }
                after_quote = false;
                record_started = false;
            }
            '\n' => {
                if record_started || !field.is_empty() {
                    record.push(std::mem::take(&mut field));
                    records.push(std::mem::take(&mut record));
                }
                after_quote = false;
                record_started = false;
            }
            '"' => {
                if after_quote || !field.is_empty() {
                    return Err(CsvError::new(
                        "a quote may only open a field, and nothing may follow a closing quote",
                    ));
                }
                in_quotes = true;
                after_quote = false;
                record_started = true;
            }
            other => {
                if after_quote {
                    return Err(CsvError::new(
                        "unexpected text after a closing quote in a CSV field",
                    ));
                }
                field.push(other);
                record_started = true;
            }
        }
    }

    if in_quotes {
        return Err(CsvError::new(
            "unterminated quoted field in the CSV document",
        ));
    }
    if record_started || !field.is_empty() {
        record.push(field);
        records.push(record);
    }
    let mut records = records.into_iter();
    let header = records.next().ok_or_else(|| {
        CsvError::new("the CSV document has no header row; the first line must name the columns")
    })?;
    let records: Vec<Vec<String>> = records.collect();
    Ok(CsvTable { header, records })
}

/// Escape one field for the writer and neutralize spreadsheet formulas.
///
/// CSV is data, but common spreadsheet programs interpret fields beginning with `=`, `+`, `-` or
/// `@` as formulas even when the file is opened from an untrusted export. A leading apostrophe is
/// the spreadsheet text marker and remains part of the CSV value, so the original account data is
/// never executed as a formula.
fn csv_escape(field: &str) -> String {
    let safe = if field
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@'))
    {
        format!("'{field}")
    } else {
        field.to_owned()
    };
    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

/// One CSV record with CRLF, which RFC 4180 specifies and every spreadsheet accepts.
fn csv_record(fields: &[&str]) -> String {
    let mut out = String::new();
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(field));
    }
    out.push_str("\r\n");
    out
}

/// One account as a wire document — the JSON import row and the JSON export row, deliberately the
/// same shape.
///
/// `deny_unknown_fields` is what makes a misspelt member an error instead of a silently dropped
/// field: an import that ignores a typo in "email" creates an account with no address at all.
#[derive(Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireAccount {
    /// The address; required.
    pub(crate) email: String,
    /// Display name; empty means "not asserted".
    #[serde(default)]
    pub(crate) display_name: Option<String>,
    /// Sign-in identifier; validated against the tenant's policy.
    #[serde(default)]
    pub(crate) username: Option<String>,
    /// BCP 47 language tag.
    #[serde(default)]
    pub(crate) locale: Option<String>,
    /// Account state. Accepted so an export can be fed back, but only `active` may be imported.
    #[serde(default)]
    pub(crate) state: Option<String>,
}

/// The JSON import body: an "accounts" array. Unknown *top-level* members are ignored so an
/// exported envelope (accounts plus count and generated_at) can be re-imported unedited.
#[derive(Debug, Deserialize)]
pub(crate) struct JsonImportBody {
    pub(crate) accounts: Vec<WireAccount>,
}

/// The part of a row check that needs no tenant configuration.
#[derive(Debug)]
struct ShapeNormalised {
    email: String,
    display_name: String,
    username: Option<String>,
    locale: Option<String>,
}

/// The column names the CSV importer accepts. `email` is required; the rest are optional, and an
/// unknown column is refused rather than ignored.
const CSV_COLUMNS: &[&str] = &["email", "display_name", "username", "locale", "state"];

/// Turn a CSV table into wire rows, binding columns by name.
fn csv_accounts(table: &CsvTable) -> Result<Vec<WireAccount>, CsvError> {
    let mut columns: Vec<String> = Vec::with_capacity(table.header.len());
    for name in &table.header {
        let normalised = name.trim().to_ascii_lowercase();
        if normalised.is_empty() {
            return Err(CsvError::new("the CSV header has an empty column name"));
        }
        if !CSV_COLUMNS.contains(&normalised.as_str()) {
            return Err(CsvError::new(format!(
                "unknown CSV column '{}'; the import accepts {}",
                normalised,
                CSV_COLUMNS.join(", ")
            )));
        }
        if columns.contains(&normalised) {
            return Err(CsvError::new(format!(
                "the CSV header names '{}' twice",
                normalised
            )));
        }
        columns.push(normalised);
    }
    let email_column = columns
        .iter()
        .position(|name| name == "email")
        .ok_or_else(|| CsvError::new("the CSV header must contain an 'email' column"))?;

    let mut accounts = Vec::with_capacity(table.records.len());
    for (index, record) in table.records.iter().enumerate() {
        if record.len() != columns.len() {
            return Err(CsvError::new(format!(
                "record {} has {} fields but the header has {}; a ragged row means the columns no \
                 longer line up, so the whole document is refused",
                index + 1,
                record.len(),
                columns.len()
            )));
        }
        let field = |name: &str| -> Option<String> {
            columns
                .iter()
                .position(|column| column == name)
                .map(|position| record[position].trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        accounts.push(WireAccount {
            email: record[email_column].trim().to_owned(),
            display_name: field("display_name"),
            username: field("username"),
            locale: field("locale"),
            state: field("state"),
        });
    }
    Ok(accounts)
}

/// Parse a request body into wire rows, by content type.
fn parse_document(media: &str, body: &[u8]) -> Result<Vec<WireAccount>, String> {
    if body.is_empty() {
        return Err("the request body is empty".to_owned());
    }
    match media {
        "text/csv" => {
            // Bytes that are not UTF-8 are refused rather than lossily decoded: an address with a
            // replacement character in it is a different address.
            let text = std::str::from_utf8(body)
                .map_err(|_| "the CSV document is not valid UTF-8".to_owned())?;
            let table = parse_csv(text).map_err(|err| err.detail)?;
            csv_accounts(&table).map_err(|err| err.detail)
        }
        _ => serde_json::from_slice::<JsonImportBody>(body)
            .map(|body| body.accounts)
            .map_err(|err| format!("the JSON body is not an accounts document: {err}")),
    }
}

// ------------------------------------------------------------- request identity

/// The canonical form of an import request.
///
/// Two callers need this: the idempotency digest and any later comparison of "is this the same
/// request". It is a pure function of the parsed rows and the mode, with a fixed field order, so the
/// key order of the submitted JSON cannot change the identity of the request. That property is what
/// the unit test below pins.
fn canonical_request(rows: &[ImportRow], dry_run: bool) -> String {
    let accounts: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "email": row.email,
                "display_name": row.display_name,
                "username": row.username,
                "locale": row.locale,
            })
        })
        .collect();
    json!({"accounts": accounts, "dry_run": dry_run}).to_string()
}

/// SHA-256 hex of the canonical request — the value stored in `import_jobs.digest`.
fn request_digest(rows: &[ImportRow], dry_run: bool) -> String {
    hex::encode(Sha256::digest(canonical_request(rows, dry_run).as_bytes()))
}

/// The wire form of a job id: `imp_` plus the TypeID suffix.
///
/// The suffix codec is `monaca_types`' own, so the id is the §5.2 encoding; only the prefix is not
/// yet in that crate's known-prefix table (adding it is a contract edit, listed in the R3-05
/// report). Formatting it here rather than as a bare UUID keeps every id in this API readable and
/// parseable by the same rule.
fn job_wire_id(id: Uuid) -> String {
    format!("imp_{}", encode_suffix(id))
}

/// Parse an `imp_` id, or answer `404` — an unparseable id cannot name a job either.
fn parse_job_id(raw: &str) -> Result<Uuid, ApiError> {
    raw.strip_prefix("imp_")
        .and_then(|suffix| decode_suffix(suffix).ok())
        .filter(|uuid| uuid.get_version() == Some(Version::SortRand))
        .ok_or_else(|| ApiError::not_found("import job"))
}

// ------------------------------------------------------------------ validation

/// The shape checks. Deliberately only slightly stricter than `POST /v1/accounts`' own rule (an
/// address with one `` and no whitespace): an import that rejected an address the console
/// accepts would make the two paths disagree about what an account is.
fn shape_account(row: usize, account: &WireAccount) -> Result<ShapeNormalised, ImportRowError> {
    let email = account.email.trim().to_owned();
    if email.is_empty() {
        return Err(row_error(row, None, "invalid_email", "email is required"));
    }
    if email.len() > 254 {
        return Err(row_error(
            row,
            Some(&email),
            "invalid_email",
            "email must be at most 254 characters",
        ));
    }
    if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(row_error(
            row,
            Some(&email),
            "invalid_email",
            "email must not contain whitespace or control characters",
        ));
    }
    let mut parts = email.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() || parts.next().is_some() {
        return Err(row_error(
            row,
            Some(&email),
            "invalid_email",
            "email must be a single address with exactly one '@'",
        ));
    }

    let display_name = account
        .display_name
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_owned();
    if display_name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(row_error(
            row,
            Some(&email),
            "invalid_display_name",
            format!("display_name must be at most {MAX_DISPLAY_NAME_CHARS} characters"),
        ));
    }

    // `state` exists so an export can be re-imported. Only `active` is accepted: a row that says
    // `disabled` either means "suspend this person", which an import must not silently do, or it
    // means the file came from a system that spells the state differently — and creating the
    // account active in either case would be a security-relevant lie. The operator suspends through
    // PATCH /v1/accounts/{id}, which audits the change.
    if let Some(state) = account
        .state
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && state != "active"
    {
        return Err(row_error(
            row,
            Some(&email),
            "unsupported_state",
            format!("the row names state {state}, but a bulk import creates active accounts only"),
        ));
    }

    let locale = account
        .locale
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if let Some(locale) = &locale {
        let length = locale.chars().count();
        if !(2..=35).contains(&length) {
            return Err(row_error(
                row,
                Some(&email),
                "invalid_locale",
                "locale must be 2-35 characters, e.g. an ISO 639 tag such as en or zh-CN",
            ));
        }
        if locale.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(row_error(
                row,
                Some(&email),
                "invalid_locale",
                "locale must not contain whitespace or control characters",
            ));
        }
    }

    let username = account
        .username
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);

    Ok(ShapeNormalised {
        email,
        display_name,
        username,
        locale,
    })
}

/// Validate one row under the tenant's own username policy.
///
/// `crate::protocol::check_username` is reused rather than restated: it is the same rule a
/// sign-in identifier is created under, so an imported username cannot end up in a namespace the
/// sign-in page cannot route. Its `ApiError` detail is carried into the row error, which is why
/// the row error type keeps a free-form `detail`.
fn validate_account(
    row: usize,
    account: &WireAccount,
    experience: &SignInExperienceRow,
) -> Result<ImportRow, ImportRowError> {
    let shape = shape_account(row, account)?;
    let (username, username_display) = match shape.username.as_deref() {
        None => (None, None),
        Some(raw) => {
            let checked = crate::protocol::check_username(raw, experience, Some(&shape.email))
                .map_err(|err| match err {
                    ApiError::Problem(problem) => row_error(
                        row,
                        Some(&shape.email),
                        "invalid_username",
                        problem.detail.unwrap_or_else(|| {
                            "username does not satisfy this tenant's username policy".to_owned()
                        }),
                    ),
                    other => row_error(
                        row,
                        Some(&shape.email),
                        "invalid_username",
                        other.to_string(),
                    ),
                })?;
            (Some(checked.value), checked.display)
        }
    };
    Ok(ImportRow {
        email: shape.email,
        display_name: shape.display_name,
        username,
        username_display,
        locale: shape.locale,
    })
}

fn row_error(
    row: usize,
    email: Option<&str>,
    code: &str,
    detail: impl Into<String>,
) -> ImportRowError {
    ImportRowError {
        row,
        email: email.map(str::to_owned),
        code: code.to_owned(),
        detail: detail.into(),
    }
}

fn normalise_batch(
    accounts: Vec<WireAccount>,
    experience: &SignInExperienceRow,
) -> (Vec<ImportRow>, Vec<ImportRowError>) {
    let mut rows = Vec::with_capacity(accounts.len());
    let mut errors = Vec::new();
    for (index, account) in accounts.iter().enumerate() {
        match validate_account(index + 1, account, experience) {
            Ok(row) => rows.push(row),
            Err(error) => errors.push(error),
        }
    }
    (rows, errors)
}

// ------------------------------------------------------------------- responses

/// A problem document with the extension members RFC 9457 permits.
///
/// The quota disposition and the per-row error list are the reason this exists: a `detail` string
/// can say "used 9, add 3, limit 10" but a client cannot branch on prose.
fn problem_response(kind: ProblemKind, detail: &str, extra: Vec<(&str, Value)>) -> Response {
    let mut body = serde_json::to_value(Problem::new(kind, detail)).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut body {
        for (key, value) in extra {
            map.insert(key.to_owned(), value);
        }
    }
    let status = StatusCode::from_u16(kind.status()).unwrap_or(StatusCode::BAD_REQUEST);
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

/// The report as the API returns it: the stored plan plus the identity of the request.
fn report_document(report: &ImportReport, job: Option<&str>, replayed: bool) -> Value {
    let mut value = serde_json::to_value(report).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut value {
        map.insert("job".to_owned(), json!(job));
        map.insert("replayed".to_owned(), json!(replayed));
    }
    value
}

/// `403` for a batch refused because it does not fit the tenant's quota. The three numbers and
/// "nothing was written" are extension members so the negative case can be asserted mechanically.
fn refused_document(report: &ImportReport) -> Response {
    let Some(refusal) = &report.refusal else {
        return problem_response(kinds::QUOTA_EXCEEDED, "the batch was refused", Vec::new());
    };
    problem_response(
        kinds::QUOTA_EXCEEDED,
        &refusal.detail,
        vec![
            ("used", json!(refusal.used)),
            ("would_add", json!(refusal.would_add)),
            ("limit", json!(refusal.limit)),
            ("nothing_written", json!(true)),
        ],
    )
}

/// `400` for a batch whose rows were refused. The body carries every refused row so the operator
/// fixes the file in one pass instead of one round trip per mistake.
fn row_errors_document(report: &ImportReport) -> Response {
    problem_response(
        kinds::INVALID_REQUEST,
        &format!(
            "{} of {} rows were refused and nothing was written",
            report.errors.len(),
            report.total
        ),
        vec![
            ("total", json!(report.total)),
            (
                "errors",
                serde_json::to_value(&report.errors).unwrap_or(Value::Null),
            ),
            ("nothing_written", json!(true)),
        ],
    )
}

/// Append the import's audit event. A failure is logged, not surfaced: the accounts are already
/// committed, and answering the caller with an error would tell them a completed write failed.
async fn audit_import(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    admin: &AdminPrincipal,
    job: Option<&str>,
    report: &ImportReport,
) {
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "account.imported".to_owned(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: Some(tenant.tenant_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "job": job,
            "created": report.created,
            "unchanged": report.unchanged,
            "total": report.total,
        }),
    };
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, "could not append account.imported audit event");
    }
}

// -------------------------------------------------------------------- handlers

/// The query string of `POST /v1/accounts/import`.
#[derive(Debug, Deserialize)]
pub struct ImportQuery {
    /// Plan the batch and write nothing. Defaults to `false`.
    #[serde(default)]
    pub dry_run: bool,
}

/// `POST /v1/accounts/import` — apply or plan a batch of accounts.
///
/// The body is `text/csv` (see `CSV_COLUMNS`) or `application/json` with an `accounts` array.
/// `dry_run=true` runs the same transaction and rolls it back. An apply requires an
/// `Idempotency-Key` header; a replay with the same key answers from the stored report, and the
/// same key with a different body is `409`.
#[utoipa::path(
    post,
    path = "/v1/accounts/import",
    tag = "management",
    summary = "Import accounts from a CSV or JSON document",
    params(("dry_run" = Option<bool>, Query, description = "Plan the batch and write nothing.")),
    // The handler takes raw bytes because one endpoint accepts two media types, and neither is
    // `Json<T>`. utoipa cannot derive a schema from `Bytes`, so the shape is declared here once.
    request_body = serde_json::Value,
    responses(
        (status = 200, description = "The batch report: what was created, what was unchanged, and every refused row.", body = serde_json::Value),
        (status = 400, description = "A malformed document, or a batch whose rows were refused; nothing was written.", body = serde_json::Value),
        (status = 403, description = "The batch would exceed the tenant's account quota; nothing was written.", body = serde_json::Value),
        (status = 409, description = "The Idempotency-Key was used for a different request.", body = serde_json::Value),
    )
)]
pub async fn import_accounts(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ImportQuery>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let (tenant, admin) = crate::management::authorize_admin_family(
        &state,
        &headers,
        crate::management::ManagementAccess::Full,
        crate::management::ManagementFamily::Accounts,
    )
    .await?;
    let media = media_type(&headers)?;
    // Only an apply needs a key: a dry run has no effect to duplicate, and reserving a key on a
    // plan would make "dry run, then apply with the same key" fail.
    let idempotency_key = if query.dry_run {
        None
    } else {
        Some(idempotency_key(&headers)?)
    };

    let accounts = parse_document(media, &body).map_err(|detail| {
        ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("the import document is invalid: {detail}"),
        )
    })?;
    if accounts.is_empty() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the batch has no rows; a header-only document imports nothing and is refused rather \
             than reported as success",
        ));
    }
    if accounts.len() > MAX_IMPORT_ROWS {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("a batch may carry at most {MAX_IMPORT_ROWS} rows"),
        ));
    }

    let experience = state.store.sign_in_experience(&tenant).await?;
    let (rows, errors) = normalise_batch(accounts, &experience);

    // The digest is computed from the parsed rows, so a retry that encodes the same batch
    // differently is still the same request — see the module note.
    let digest = idempotency_key
        .as_ref()
        .map(|_| request_digest(&rows, query.dry_run));

    if let (Some(key), Some(digest)) = (idempotency_key.as_deref(), digest.as_deref())
        && let Some(job) = state.store.import_job_by_key(&tenant, key).await?
    {
        if job.digest != digest {
            return Err(ApiError::problem(
                kinds::STATE_CONFLICT,
                "this Idempotency-Key was used for a different request; nothing was written. \
                 Reusing a key with a changed body would otherwise be answered with a report of a \
                 batch that never ran",
            ));
        }
        // The replay answers exactly what the first delivery answered. It is not audited again:
        // the audit record belongs to the batch, not to each delivery of it.
        return Ok(Json(report_document(
            &job.import_report()?,
            Some(&job_wire_id(job.id)),
            true,
        ))
        .into_response());
    }

    // A row this API refused never reaches the store, so the whole batch stops here. The response
    // for an apply is an error because nothing was applied; for a dry run it is the report, because
    // "the document is wrong on rows 2 and 5" is exactly the answer the dry run exists to give.
    if !errors.is_empty() {
        let report = ImportReport {
            dry_run: query.dry_run,
            total: rows.len() + errors.len(),
            would_create: 0,
            unchanged: 0,
            created: 0,
            rows: Vec::new(),
            errors,
            refusal: None,
        };
        return if query.dry_run {
            Ok(Json(report_document(&report, None, false)).into_response())
        } else {
            Ok(row_errors_document(&report))
        };
    }

    let report = state
        .store
        .import_accounts(&tenant, &rows, query.dry_run)
        .await?;

    if report.refusal.is_some() {
        return Ok(refused_document(&report));
    }
    if !report.errors.is_empty() {
        return if query.dry_run {
            Ok(Json(report_document(&report, None, false)).into_response())
        } else {
            Ok(row_errors_document(&report))
        };
    }

    let mut job = None;
    if !query.dry_run {
        let key = idempotency_key.as_deref().unwrap_or_default();
        let digest = digest.as_deref().unwrap_or_default();
        match state
            .store
            .record_import_job(&tenant, key, digest, &report)
            .await
        {
            Ok(recorded) => job = Some(job_wire_id(recorded.id)),
            Err(StoreError::AlreadyExists { .. }) => {
                // A concurrent delivery of the same request won the UNIQUE race. Answer from the
                // record — but only if it is this request, never as a blanket "already there".
                let stored = state.store.import_job_by_key(&tenant, key).await?;
                return match stored {
                    Some(stored) if stored.digest == digest => Ok(Json(report_document(
                        &stored.import_report()?,
                        Some(&job_wire_id(stored.id)),
                        true,
                    ))
                    .into_response()),
                    _ => Err(ApiError::problem(
                        kinds::STATE_CONFLICT,
                        "another request used this Idempotency-Key",
                    )),
                };
            }
            Err(err) => return Err(err.into()),
        }
        audit_import(&state, &tenant, &admin, job.as_deref(), &report).await;
    }

    Ok(Json(report_document(&report, job.as_deref(), false)).into_response())
}

/// `GET /v1/accounts/imports/{job}` — read a stored batch report.
#[utoipa::path(
    get,
    path = "/v1/accounts/imports/{job}",
    tag = "management",
    summary = "Read a stored account import report",
    params(("job" = String, Path, description = "The imp_ id an import answered with.")),
    responses(
        (status = 200, description = "The report the batch was answered with.", body = serde_json::Value),
        (status = 404, description = "No such import in this tenant.", body = serde_json::Value),
    )
)]
pub async fn get_import_job(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _admin) = crate::management::authorize_admin_family(
        &state,
        &headers,
        crate::management::ManagementAccess::Full,
        crate::management::ManagementFamily::Accounts,
    )
    .await?;
    let id = parse_job_id(&job)?;
    let row = state
        .store
        .import_job(&tenant, id)
        .await?
        .ok_or_else(|| ApiError::not_found("import job"))?;
    Ok(Json(report_document(
        &row.import_report()?,
        Some(&job),
        false,
    )))
}

/// The query string of `GET /v1/accounts/export`.
#[derive(Debug, Deserialize)]
pub struct ExportQuery {
    /// `json` (default), `csv` or `ndjson`.
    pub format: Option<String>,
}

/// `GET /v1/accounts/export` — the tenant's accounts as one downloadable document.
#[utoipa::path(
    get,
    path = "/v1/accounts/export",
    tag = "management",
    summary = "Export every account in the tenant",
    params(("format" = Option<String>, Query, description = "json (default), csv or ndjson.")),
    responses(
        (status = 200, description = "The accounts as one document: JSON by default, or text/csv or application/x-ndjson. Answered with content-disposition attachment and cache-control no-store.", body = serde_json::Value),
        (status = 400, description = "The format is not one of json, csv or ndjson.", body = serde_json::Value),
    )
)]
pub async fn export_accounts(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = crate::management::authorize_admin_family(
        &state,
        &headers,
        crate::management::ManagementAccess::Full,
        crate::management::ManagementFamily::Accounts,
    )
    .await?;
    let format = query
        .format
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "json".to_owned());
    if !EXPORT_FORMATS.contains(&format.as_str()) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!(
                "format must be one of {}; '{}' would be a document nothing can read",
                EXPORT_FORMATS.join(", "),
                format
            ),
        ));
    }

    let rows = state.store.all_accounts_for_export(&tenant).await?;
    let generated_at = crate::management::ts(state.now());

    // Audit before the document leaves the process, and fail closed: this response is every
    // account's address in one file, and a disclosure that leaves no record is precisely the event
    // bulk export has to be able to prove.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "account.exported".to_owned(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: Some(tenant.tenant_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "format": format, "count": rows.len() }),
    };
    state.audit_tenant(&tenant, &event).await?;

    let (content_type, body) = match format.as_str() {
        "csv" => ("text/csv; charset=utf-8", export_csv(&rows)),
        "ndjson" => ("application/x-ndjson", export_ndjson(&rows)),
        _ => ("application/json", export_json(&rows, &generated_at)),
    };

    let mut out = HeaderMap::new();
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // The slug is constrained to [a-z0-9-] by the control-plane CHECK, so it cannot break the
    // header value; the extension is one of three literals.
    let filename = format!("accounts-{}.{format}", tenant.slug);
    out.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|_| ApiError::internal("export filename is not a header value"))?,
    );
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    // A browser that sniffs a CSV as HTML can execute it. The document is data, and says so.
    out.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );

    Ok((StatusCode::OK, out, body).into_response())
}

// --------------------------------------------------------------- export formats

/// One exported account in the import's own vocabulary.
fn export_account(row: &ExportRow) -> Value {
    json!({
        "email": row.primary_email,
        "display_name": row.display_name,
        "username": row.username,
        "locale": row.locale,
        "state": row.state,
    })
}

fn export_json(rows: &[ExportRow], generated_at: &str) -> String {
    let accounts: Vec<Value> = rows.iter().map(export_account).collect();
    json!({
        "accounts": accounts,
        "count": accounts.len(),
        "generated_at": generated_at,
    })
    .to_string()
}

fn export_ndjson(rows: &[ExportRow]) -> String {
    let mut out = String::new();
    for row in rows {
        out.push_str(&export_account(row).to_string());
        out.push('\n');
    }
    out
}

fn export_csv(rows: &[ExportRow]) -> String {
    let mut out = csv_record(CSV_COLUMNS);
    for row in rows {
        out.push_str(&csv_record(&[
            row.primary_email.as_str(),
            row.display_name.as_str(),
            row.username.as_deref().unwrap_or(""),
            row.locale.as_deref().unwrap_or(""),
            row.state.as_str(),
        ]));
    }
    out
}

// ------------------------------------------------------------------ header bits

/// The media type of the body, restricted to the two the importer reads.
fn media_type(headers: &HeaderMap) -> Result<&'static str, ApiError> {
    let raw = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/json");
    let media = raw
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match media.as_str() {
        "application/json" => Ok("application/json"),
        "text/csv" => Ok("text/csv"),
        other => Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("Content-Type must be application/json or text/csv, not '{other}'"),
        )),
    }
}

/// The `Idempotency-Key` header, required for an apply.
fn idempotency_key(headers: &HeaderMap) -> Result<String, ApiError> {
    let raw = headers
        .get("idempotency-key")
        .ok_or_else(|| {
            ApiError::problem(
                kinds::INVALID_REQUEST,
                "an import that applies requires an Idempotency-Key header; without one a retry \
                 cannot be told apart from a second batch",
            )
        })?
        .to_str()
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "Idempotency-Key must be ASCII"))?;
    let key = raw.trim();
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("Idempotency-Key must be 1-{MAX_IDEMPOTENCY_KEY_LEN} characters"),
        ));
    }
    if key.chars().any(|c| c.is_control()) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "Idempotency-Key must not contain control characters",
        ));
    }
    Ok(key.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use monaca_store::ImportAction;

    fn rows_from_json(body: &str) -> Vec<ImportRow> {
        let parsed: JsonImportBody = serde_json::from_str(body).expect("a valid JSON body");
        parsed
            .accounts
            .iter()
            .map(|account| {
                let shape = shape_account(1, account).expect("a valid row shape");
                ImportRow {
                    email: shape.email,
                    display_name: shape.display_name,
                    // The digest tests use already-normalised usernames, so the tenant's policy
                    // would not change the value.
                    username: shape.username,
                    username_display: None,
                    locale: shape.locale,
                }
            })
            .collect()
    }

    fn export_row(
        email: &str,
        display_name: &str,
        username: Option<&str>,
        locale: Option<&str>,
        state: &str,
    ) -> ExportRow {
        ExportRow {
            id: Uuid::now_v7(),
            primary_email: email.to_owned(),
            display_name: display_name.to_owned(),
            username: username.map(str::to_owned),
            locale: locale.map(str::to_owned),
            state: state.to_owned(),
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn csv_round_trips_through_the_writer_and_the_reader() {
        let rows = [
            export_row(
                "ada@example.com",
                "Ada, Countess",
                Some("ada"),
                Some("en"),
                "active",
            ),
            export_row(
                "grace@example.com",
                "Grace \"Amazing\" Hopper",
                None,
                None,
                "disabled",
            ),
        ];
        let text = export_csv(&rows);
        let table = parse_csv(&text).expect("the writer produces a parseable document");
        assert_eq!(
            table.header,
            vec!["email", "display_name", "username", "locale", "state"]
        );
        assert_eq!(table.records.len(), 2);
        assert_eq!(table.records[0][0], "ada@example.com");
        assert_eq!(table.records[0][1], "Ada, Countess");
        assert_eq!(table.records[1][1], "Grace \"Amazing\" Hopper");
        let accounts = csv_accounts(&table).expect("readable rows");
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[0].display_name.as_deref(), Some("Ada, Countess"));
        assert_eq!(accounts[1].state.as_deref(), Some("disabled"));
    }

    #[test]
    fn csv_export_neutralizes_spreadsheet_formula_prefixes() {
        let text = export_csv(&[
            export_row(
                "=cmd@example.com",
                "+447700900000",
                Some("@formula"),
                Some("-1"),
                "active",
            ),
        ]);
        assert!(text.contains("'=cmd@example.com"));
        assert!(text.contains("'+447700900000"));
        assert!(text.contains("'@formula"));
        assert!(text.contains("'-1"));
        assert!(!text.contains("\n=cmd@example.com"));
    }

    #[test]
    fn csv_reads_quoted_commas_quotes_and_crlf() {
        let table = parse_csv("email,display_name\r\n\"a@b.c\",\"Ada, \"\"Countess\"\"\"\r\n")
            .expect("parses");
        assert_eq!(table.header, vec!["email", "display_name"]);
        assert_eq!(table.records[0][1], "Ada, \"Countess\"");
    }

    #[test]
    fn csv_rejects_a_ragged_row() {
        let table = parse_csv("email,display_name\na@b.c\n").expect("the document parses as CSV");
        let err = csv_accounts(&table).expect_err("a record missing a field must be refused");
        assert!(err.detail.contains("ragged"), "{}", err.detail);
        assert!(err.detail.contains("record 1"), "{}", err.detail);
    }

    #[test]
    fn csv_rejects_an_unterminated_quote() {
        let err =
            parse_csv("email,display_name\n\"a@b.c,Ada\n").expect_err("the quote never closes");
        assert!(err.detail.contains("unterminated"), "{}", err.detail);
    }

    #[test]
    fn csv_rejects_text_after_a_closing_quote() {
        let err = parse_csv("email\n\"a@b.c\"x\n").expect_err("text after the quote");
        assert!(err.detail.contains("closing quote"), "{}", err.detail);
    }

    #[test]
    fn csv_rejects_an_unknown_column() {
        let table = parse_csv("emial,display_name\na@b.c,Ada\n").expect("parses as CSV");
        let err = csv_accounts(&table).expect_err("a misspelt column must be refused");
        assert!(err.detail.contains("unknown CSV column"), "{}", err.detail);
        assert!(err.detail.contains("emial"), "{}", err.detail);
    }

    #[test]
    fn csv_requires_the_email_column() {
        let table = parse_csv("display_name\nAda\n").expect("parses as CSV");
        let err = csv_accounts(&table).expect_err("email is required");
        assert!(err.detail.contains("'email'"), "{}", err.detail);
    }

    /// The digest is what the idempotency check compares, so it must not depend on how the caller
    /// happened to order the JSON keys.
    #[test]
    fn the_digest_does_not_depend_on_json_key_order() {
        let first = rows_from_json(
            "{\"accounts\":[{\"email\":\"ada@example.com\",\"display_name\":\"Ada\",\"username\":\"ada\",\"locale\":\"en\"}]}",
        );
        let second = rows_from_json(
            "{\"accounts\":[{\"locale\":\"en\",\"username\":\"ada\",\"display_name\":\"Ada\",\"email\":\"ada@example.com\"}]}",
        );
        assert_eq!(
            canonical_request(&first, false),
            canonical_request(&second, false)
        );
        assert_eq!(
            request_digest(&first, false),
            request_digest(&second, false)
        );
        assert_eq!(request_digest(&first, false).len(), 64);
    }

    #[test]
    fn a_changed_row_changes_the_digest() {
        let first = rows_from_json("{\"accounts\":[{\"email\":\"ada@example.com\"}]}");
        let second = rows_from_json("{\"accounts\":[{\"email\":\"grace@example.com\"}]}");
        assert_ne!(
            request_digest(&first, false),
            request_digest(&second, false)
        );
    }

    /// A dry run is a different request from the apply it precedes: if the two shared a digest, a
    /// dry run that had reserved a key would shadow the apply.
    #[test]
    fn a_dry_run_digest_differs_from_an_apply_digest() {
        let rows = rows_from_json("{\"accounts\":[{\"email\":\"ada@example.com\"}]}");
        assert_ne!(request_digest(&rows, true), request_digest(&rows, false));
    }

    #[test]
    fn an_unknown_json_field_is_refused() {
        let err = serde_json::from_str::<JsonImportBody>(
            "{\"accounts\":[{\"email\":\"a@b.c\",\"emial\":\"typo\"}]}",
        )
        .expect_err("a misspelt member must not be silently dropped");
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    /// The export is supposed to be readable by the import. This pins that property, which is what
    /// makes "export, edit, re-import" a workflow rather than a trap.
    #[test]
    fn an_export_document_can_be_read_back_as_an_import() {
        let rows = vec![
            export_row("ada@example.com", "Ada", Some("ada"), Some("en"), "active"),
            export_row("grace@example.com", "Grace", None, None, "active"),
        ];
        let document = export_json(&rows, "2026-01-01T00:00:00Z");
        let parsed: JsonImportBody =
            serde_json::from_str(&document).expect("the export is importable");
        assert_eq!(parsed.accounts.len(), 2);
        assert_eq!(parsed.accounts[1].email, "grace@example.com");

        // And the CSV form round-trips through the reader the importer uses.
        let table = parse_csv(&export_csv(&rows)).expect("the CSV export parses");
        let accounts = csv_accounts(&table).expect("the CSV export binds to columns");
        assert_eq!(accounts.len(), 2);
        assert_eq!(accounts[0].username.as_deref(), Some("ada"));
    }

    #[test]
    fn a_job_id_round_trips_through_its_wire_form() {
        let id = Uuid::now_v7();
        let wire = job_wire_id(id);
        assert!(wire.starts_with("imp_"), "{wire}");
        assert_eq!(parse_job_id(&wire).expect("parses"), id);
        assert!(parse_job_id("acc_00000000000000000000000000").is_err());
        assert!(parse_job_id("imp_not-a-suffix").is_err());
    }

    #[test]
    fn a_row_names_its_own_problem() {
        let account = WireAccount {
            email: "a@b.c".to_owned(),
            display_name: None,
            username: None,
            locale: Some("e".to_owned()),
            state: Some("disabled".to_owned()),
        };
        let error = shape_account(7, &account).expect_err("the state is refused");
        assert_eq!(error.row, 7);
        assert_eq!(error.code, "unsupported_state");
        assert_eq!(error.email.as_deref(), Some("a@b.c"));
    }

    #[test]
    fn an_import_action_is_reported_in_snake_case() {
        assert_eq!(
            serde_json::to_value(ImportAction::Create).expect("serializes"),
            json!("create")
        );
        assert_eq!(
            serde_json::to_value(ImportAction::Unchanged).expect("serializes"),
            json!("unchanged")
        );
    }
}

//! Bulk account import and export — R3-05.
//!
//! Five invariants decide everything here.
//!
//! 1. **All-or-nothing.** A partially applied import is the failure mode that makes bulk import
//!    dangerous: the operator re-runs it, gets duplicate-email errors on the rows that did land,
//!    and cannot tell which half they are looking at. So a batch is one transaction, and a batch
//!    that has any row error writes nothing at all. The report still names *every* failing row,
//!    because a report that names only the first error costs one round trip per mistake.
//! 2. **Idempotent.** A retry must not create a second batch. The idempotency key and the digest
//!    of the request it belonged to live in `tenant.import_jobs` (see `tenant_72.sql`), so a
//!    replayed request is answered from the stored report instead of being applied again. There
//!    is a second, data-level guarantee as well: a row that describes an account already present
//!    is reported as `unchanged` rather than failing, so even a retry whose job row was lost to a
//!    crash converges on the same state instead of half-succeeding.
//! 3. **Dry-run is the same code path.** `dry_run` runs exactly the statements an apply runs and
//!    then rolls the transaction back. A separate "validation pass" would be a second
//!    implementation of the same rules, and the two would eventually disagree — at which point the
//!    dry run is worse than useless, because an operator trusts it.
//! 4. **Quota disposition is explicit.** When the batch would exceed `usage.max_accounts` the
//!    whole batch is refused, nothing is written, and the report carries the three numbers — what
//!    the tenant has, what the batch would add, and the limit. This is why the refusal is a report
//!    value rather than `StoreError::QuotaExceeded`: the variant cannot carry the numbers, and a
//!    handler that guessed them afterwards would be stating a fact it did not observe.
//! 5. **Export is audited** — in `crates/monaca-server/src/account_bulk.rs`, because the audit
//!    chain is a server-level concern; this module only hands over the rows.
//!
//! ## The `create_account` duplication, stated rather than hidden
//!
//! `Store::create_account` in `repo.rs` opens its own transaction per account, so it cannot be
//! called from inside the batch transaction. The batch therefore repeats its statements in the
//! same order — quota increment, `accounts` row, email identifier, username identifier — and adds
//! no fifth step, because R3-05 deliberately imports no credentials. That is a real duplication
//! risk: a future change to how an account row is written must change both places. It is listed in
//! the R3-05 report for exactly that reason. The alternative (one transaction per row, released)
//! was rejected because it is precisely the partially-applied batch invariant 1 exists to forbid.

use std::collections::HashMap;

use monaca_types::{AccountId, TypedId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::provision::TenantRow;
use crate::repo::unique_conflict;
use crate::{Store, StoreError};

/// One row of an import batch, already normalised by the API layer.
///
/// The API layer is the only place that knows the tenant's username policy, so it passes the stored
/// identifier (`username`) and the form to display (`username_display`) separately, exactly as
/// `create_account` expects them. The store does not re-derive either: a second copy of the policy
/// is the drift this module is built to avoid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRow {
    /// Primary email, trimmed. Uniqueness is case-insensitive, matching
    /// `accounts_primary_email_idx`.
    pub email: String,
    /// Display name; empty means "not asserted by this batch" rather than "blank".
    pub display_name: String,
    /// The sign-in identifier as stored, or `None` when the row sets no username.
    pub username: Option<String>,
    /// The typed form to show while the tenant preserves case, else `None`.
    pub username_display: Option<String>,
    /// BCP 47 tag, or `None` for the tenant default.
    pub locale: Option<String>,
}

/// What one row of the batch would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportAction {
    /// The batch would create this account.
    Create,
    /// The account is already there and the row asserts nothing different.
    Unchanged,
}

/// One accepted row and its planned action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRowDecision {
    /// 1-based position in the batch — the number the operator sees in their spreadsheet.
    pub row: usize,
    /// The address as the batch wrote it (trimmed).
    pub email: String,
    /// What the batch would do with it.
    pub action: ImportAction,
}

/// One refused row. Every refused row appears in the report; none of them is applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRowError {
    /// 1-based position in the batch.
    pub row: usize,
    /// The address, when the row had a readable one.
    pub email: Option<String>,
    /// Stable machine code, e.g. `duplicate_email`.
    pub code: String,
    /// What the operator has to change.
    pub detail: String,
}

/// Why a whole batch was refused before any row was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRefusal {
    /// The stable error code the API answers with, e.g. `MONACA_QUOTA_EXCEEDED`.
    pub code: String,
    /// The disposition in words, including the three numbers.
    pub detail: String,
    /// How many accounts the tenant already has.
    pub used: i64,
    /// How many the batch would have added.
    pub would_add: i64,
    /// The cap; `None` is unlimited (and therefore cannot refuse).
    pub limit: Option<i64>,
}

/// What a batch did, or would do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Whether this was a dry run. Together with `created` it is the only field that differs
    /// between the two runs of the same input — see `from_plan`.
    pub dry_run: bool,
    /// Rows in the batch.
    pub total: usize,
    /// Rows the batch would create.
    pub would_create: usize,
    /// Rows that describe an account already present.
    pub unchanged: usize,
    /// Rows actually written. Zero for a dry run, a refused batch, or a batch with row errors.
    pub created: usize,
    /// One entry per accepted row, in batch order.
    pub rows: Vec<ImportRowDecision>,
    /// Every refused row. Non-empty means nothing was written.
    pub errors: Vec<ImportRowError>,
    /// Set when the whole batch was refused before any row was attempted.
    pub refusal: Option<ImportRefusal>,
}

impl ImportReport {
    /// Build a report from a plan.
    ///
    /// Both the dry run and the apply go through this one function, which is what makes "the dry
    /// run reports the same plan as the apply" a structural fact rather than a promise: the only
    /// inputs that differ are `dry_run` and whether the writes were kept.
    pub(crate) fn from_plan(
        plan: ImportPlan,
        dry_run: bool,
        applied: bool,
        refusal: Option<ImportRefusal>,
    ) -> Self {
        let total = plan.decisions.len() + plan.errors.len();
        let created = if applied && refusal.is_none() && plan.errors.is_empty() {
            plan.would_create
        } else {
            0
        };
        Self {
            dry_run,
            total,
            would_create: plan.would_create,
            unchanged: plan.unchanged,
            created,
            rows: plan.decisions,
            errors: plan.errors,
            refusal,
        }
    }
}

/// One row of a bulk export: the account fields this API is willing to hand over in one document.
///
/// Deliberately the same vocabulary the importer accepts (`email`, `display_name`,
/// `username`, `locale`, `state`) and nothing else. A document this API cannot read back is a
/// document an operator will hand-edit and get wrong, so the export does not grow fields the import
/// would silently ignore.
#[derive(Debug, Clone, FromRow)]
pub struct ExportRow {
    /// `accounts.id`.
    pub id: Uuid,
    /// Primary email as entered.
    pub primary_email: String,
    /// Display name.
    pub display_name: String,
    /// The account's username, if it has one.
    pub username: Option<String>,
    /// BCP 47 tag, if the account set one.
    pub locale: Option<String>,
    /// `active` | `disabled`.
    pub state: String,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// A stored import, keyed by the client's idempotency key.
#[derive(Debug, Clone, FromRow)]
pub struct ImportJobRow {
    /// `import_jobs.id`.
    pub id: Uuid,
    /// The `Idempotency-Key` header the batch was submitted with.
    pub idempotency_key: String,
    /// SHA-256 hex of the canonical request the key belonged to.
    pub digest: String,
    /// The report as it was returned, so a replay does not have to re-derive it.
    pub report: Value,
    /// When the batch was recorded.
    pub created_at: OffsetDateTime,
}

impl ImportJobRow {
    /// The stored report, or a storage error if the row cannot be read as one.
    ///
    /// A row written by a newer version that added a field would fail here rather than be replayed
    /// with a guess, which is the right way round: a replay must repeat what happened, not what the
    /// current code would have done.
    pub fn import_report(&self) -> Result<ImportReport, StoreError> {
        serde_json::from_value(self.report.clone()).map_err(|err| {
            StoreError::Database(format!("a stored import report could not be read: {err}"))
        })
    }
}

/// An account that already exists, reduced to the fields a batch row can assert about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExistingAccount {
    pub(crate) account_id: Uuid,
    pub(crate) email_lower: String,
    pub(crate) display_name: String,
    pub(crate) locale: Option<String>,
    pub(crate) username_lower: Option<String>,
}

/// The outcome of planning a batch, before anything is written.
#[derive(Debug, Clone)]
pub(crate) struct ImportPlan {
    pub(crate) decisions: Vec<ImportRowDecision>,
    pub(crate) errors: Vec<ImportRowError>,
    pub(crate) would_create: usize,
    pub(crate) unchanged: usize,
}

/// The plan for one batch against the accounts that are already there.
///
/// This is a pure function on purpose: the decision "create / unchanged / refuse" is the part worth
/// testing, and it must be the same decision for a dry run and an apply. A row that re-states an
/// existing account is `unchanged` rather than an error — that is what makes a retry after a lost
/// job row converge instead of failing on the rows that did land. A row that asserts something
/// *different* about an existing account is an error, because "import" must not quietly become
/// "update": an operator who meant to change a display name would otherwise get a silent edit.
pub(crate) fn plan_import(
    rows: &[ImportRow],
    existing: &[ExistingAccount],
    username_owners: &[(String, Uuid)],
) -> ImportPlan {
    let by_email: HashMap<&str, &ExistingAccount> = existing
        .iter()
        .map(|account| (account.email_lower.as_str(), account))
        .collect();
    let by_username: HashMap<&str, Uuid> = username_owners
        .iter()
        .map(|(username, owner)| (username.as_str(), *owner))
        .collect();

    let mut decisions = Vec::with_capacity(rows.len());
    let mut errors = Vec::new();
    let mut seen_emails: HashMap<String, usize> = HashMap::new();
    let mut seen_usernames: HashMap<String, usize> = HashMap::new();
    let mut would_create = 0usize;
    let mut unchanged = 0usize;

    for (index, row) in rows.iter().enumerate() {
        let row_number = index + 1;
        let email = row.email.trim();
        if email.is_empty() {
            errors.push(row_error(
                row_number,
                None,
                "invalid_email",
                "email is required",
            ));
            continue;
        }
        let email_lower = email.to_lowercase();
        if let Some(first) = seen_emails.get(&email_lower) {
            errors.push(row_error(
                row_number,
                Some(email),
                "duplicate_email",
                format!(
                    "this address is also on row {first}; a batch cannot name one account twice"
                ),
            ));
            continue;
        }
        seen_emails.insert(email_lower.clone(), row_number);

        let username = row
            .username
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let username_lower = username.map(str::to_lowercase);
        if let Some(lowered) = username_lower.as_deref() {
            if let Some(first) = seen_usernames.get(lowered) {
                errors.push(row_error(
                    row_number,
                    Some(email),
                    "duplicate_username",
                    format!("this username is also on row {first}"),
                ));
                continue;
            }
            seen_usernames.insert(lowered.to_owned(), row_number);
        }

        match by_email.get(email_lower.as_str()) {
            Some(current) => {
                // An empty field asserts nothing. The batch says "this person, with this address";
                // it does not say "and with a blank display name", so comparing an empty field
                // against a populated row would turn every export-edit-reimport into a conflict.
                let display_matches = row.display_name.trim().is_empty()
                    || row.display_name.trim() == current.display_name.trim();
                let locale_matches = match non_empty(row.locale.as_deref()) {
                    None => true,
                    Some(locale) => current.locale.as_deref() == Some(locale),
                };
                let username_matches = match username_lower.as_deref() {
                    None => true,
                    Some(lowered) => current.username_lower.as_deref() == Some(lowered),
                };
                if display_matches && locale_matches && username_matches {
                    unchanged += 1;
                    decisions.push(ImportRowDecision {
                        row: row_number,
                        email: email.to_owned(),
                        action: ImportAction::Unchanged,
                    });
                } else {
                    errors.push(row_error(
                        row_number,
                        Some(email),
                        "account_conflict",
                        "this address belongs to an account whose display name, locale or username \
                         differs from the row; a bulk import creates accounts and never edits one, so \
                         change that account through PATCH /v1/accounts/{id}",
                    ));
                }
            }
            None => {
                if let Some(lowered) = username_lower.as_deref()
                    && let Some(owner) = by_username.get(lowered)
                {
                    errors.push(row_error(
                        row_number,
                        Some(email),
                        "username_taken",
                        format!(
                            "this username is already held by account {}",
                            AccountId::from_uuid(*owner).to_typed_string()
                        ),
                    ));
                    continue;
                }
                would_create += 1;
                decisions.push(ImportRowDecision {
                    row: row_number,
                    email: email.to_owned(),
                    action: ImportAction::Create,
                });
            }
        }
    }

    ImportPlan {
        decisions,
        errors,
        would_create,
        unchanged,
    }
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

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

/// The disposition of a batch that would exceed the tenant's account quota.
///
/// The three numbers are the whole point of the message: "refused" alone leaves the operator
/// guessing whether they are one seat over or ten thousand, and "nothing was written" has to be
/// said because the safe assumption after a failed bulk import is the opposite.
pub(crate) fn quota_refusal_detail(used: i64, would_add: usize, limit: Option<i64>) -> String {
    match limit {
        Some(limit) => format!(
            "the tenant has {used} of {limit} accounts and this batch would add {would_add}; \
             nothing was written"
        ),
        None => format!(
            "the tenant has {used} accounts with no configured limit and this batch would add \
             {would_add}; nothing was written"
        ),
    }
}

fn quota_refusal(used: i64, would_add: usize, limit: Option<i64>) -> ImportRefusal {
    ImportRefusal {
        code: "MONACA_QUOTA_EXCEEDED".to_owned(),
        detail: quota_refusal_detail(used, would_add, limit),
        used,
        would_add: would_add as i64,
        limit,
    }
}

/// One existing account as the batch query returns it.
#[derive(Debug, FromRow)]
struct ExistingAccountRow {
    account_id: Uuid,
    email_lower: String,
    display_name: String,
    locale: Option<String>,
}

/// One username identifier that matters to the batch.
#[derive(Debug, FromRow)]
struct UsernameRow {
    account_id: Uuid,
    username_lower: String,
}

impl Store {
    /// Plan a batch against the tenant, and (unless `dry_run`) apply it in one transaction.
    ///
    /// The order of statements mirrors `Store::create_account` — see the module note on the
    /// duplication this costs. Everything that can refuse the batch is decided before the first
    /// insert, so "nothing was written" is a statement about the whole batch and not about the rows
    /// that had not been reached yet.
    pub async fn import_accounts(
        &self,
        tenant: &TenantRow,
        rows: &[ImportRow],
        dry_run: bool,
    ) -> Result<ImportReport, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        // Read the counter inside the same transaction that will increment it. Outside, the numbers
        // in a refusal could describe a state that has already moved on.
        let (used, max_accounts): (i64, Option<i64>) = sqlx::query_as(
            "SELECT accounts_used, max_accounts FROM tenant.usage_counters WHERE singleton",
        )
        .fetch_one(&mut *tx)
        .await?;

        let emails: Vec<String> = rows
            .iter()
            .map(|row| row.email.trim().to_lowercase())
            .filter(|email| !email.is_empty())
            .collect();
        let usernames: Vec<String> = rows
            .iter()
            .filter_map(|row| row.username.as_deref())
            .map(str::trim)
            .map(str::to_lowercase)
            .filter(|username| !username.is_empty())
            .collect();

        let existing_rows = if emails.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as::<_, ExistingAccountRow>(
                "SELECT a.id AS account_id, lower(a.primary_email) AS email_lower,
                        a.display_name, a.locale
                 FROM tenant.accounts a
                 WHERE lower(a.primary_email) = ANY($1::text[])",
            )
            .bind(emails.as_slice())
            .fetch_all(&mut *tx)
            .await?
        };

        let account_ids: Vec<Uuid> = existing_rows.iter().map(|row| row.account_id).collect();
        let username_rows = if account_ids.is_empty() && usernames.is_empty() {
            Vec::new()
        } else {
            // One query for both questions: which username each existing account already holds (so
            // an `unchanged` row can be recognised), and who holds each username the batch names
            // (so a name clash is reported per row instead of failing the insert).
            sqlx::query_as::<_, UsernameRow>(
                "SELECT account_id, lower(value) AS username_lower
                 FROM tenant.account_identifiers
                 WHERE kind = 'username'
                   AND (account_id = ANY($1::uuid[]) OR lower(value) = ANY($2::text[]))",
            )
            .bind(account_ids.as_slice())
            .bind(usernames.as_slice())
            .fetch_all(&mut *tx)
            .await?
        };

        let usernames_by_account: HashMap<Uuid, String> = username_rows
            .iter()
            .filter(|row| account_ids.contains(&row.account_id))
            .map(|row| (row.account_id, row.username_lower.clone()))
            .collect();
        let existing: Vec<ExistingAccount> = existing_rows
            .into_iter()
            .map(|row| ExistingAccount {
                username_lower: usernames_by_account.get(&row.account_id).cloned(),
                account_id: row.account_id,
                email_lower: row.email_lower,
                display_name: row.display_name,
                locale: row.locale,
            })
            .collect();
        let username_owners: Vec<(String, Uuid)> = username_rows
            .into_iter()
            .map(|row| (row.username_lower, row.account_id))
            .collect();

        let plan = plan_import(rows, &existing, &username_owners);

        // Row errors: every one of them is in the report, and none of them is written.
        if !plan.errors.is_empty() {
            tx.rollback().await?;
            return Ok(ImportReport::from_plan(plan, dry_run, false, None));
        }

        let refusal = match max_accounts {
            Some(limit) if used.saturating_add(plan.would_create as i64) > limit => {
                Some(quota_refusal(used, plan.would_create, max_accounts))
            }
            _ => None,
        };
        if refusal.is_some() {
            tx.rollback().await?;
            return Ok(ImportReport::from_plan(plan, dry_run, false, refusal));
        }

        for decision in plan
            .decisions
            .iter()
            .filter(|decision| decision.action == ImportAction::Create)
        {
            let row = &rows[decision.row - 1];
            let account_id = Uuid::now_v7();

            // The quota increment and its guard are one row-level update, exactly as in
            // `create_account`, so concurrent writers serialize on the counter rather than each
            // counting a stale snapshot. If the pre-check above passed but this returns no row, a
            // concurrent creation took the last slot; the batch is rolled back and the error names
            // the quota without numbers, because at that point the numbers are a race artefact.
            let allowed: Option<(i64,)> = sqlx::query_as(
                "UPDATE tenant.usage_counters
                 SET accounts_used = accounts_used + 1, updated_at = now()
                 WHERE singleton AND (max_accounts IS NULL OR accounts_used < max_accounts)
                 RETURNING accounts_used",
            )
            .fetch_optional(&mut *tx)
            .await?;
            if allowed.is_none() {
                tx.rollback().await?;
                return Err(StoreError::QuotaExceeded);
            }

            sqlx::query(
                "INSERT INTO tenant.accounts
                   (id, primary_email, display_name, state, is_tenant_admin, locale)
                 VALUES ($1,$2,$3,'active',false,$4)",
            )
            .bind(account_id)
            .bind(row.email.trim())
            .bind(row.display_name.trim())
            .bind(row.locale.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(|err| unique_conflict(err, "account"))?;

            // An imported account's address is recorded as verified for the same reason an
            // administrator-created one is: the operator vouched for the list. Marking it
            // unverified here would make the import's output differ from the console's, and the
            // two are the same act at different scales.
            sqlx::query(
                "INSERT INTO tenant.account_identifiers (id, account_id, kind, value, verified_at)
                 VALUES ($1,$2,'email',$3,now())",
            )
            .bind(Uuid::now_v7())
            .bind(account_id)
            .bind(row.email.trim())
            .execute(&mut *tx)
            .await?;

            if let Some(username) = non_empty(row.username.as_deref()) {
                // The server normalised this under the tenant's own policy (case-sensitive
                // tenants keep the typed form), so the store writes the value it was given. The
                // uniqueness index folds case regardless (tenant_7), which is why the plan above
                // compares lowercased values.
                sqlx::query(
                    "INSERT INTO tenant.account_identifiers
                       (id, account_id, kind, value, display_value)
                     VALUES ($1,$2,'username',$3,$4)",
                )
                .bind(Uuid::now_v7())
                .bind(account_id)
                .bind(username)
                .bind(row.username_display.as_deref())
                .execute(&mut *tx)
                .await
                .map_err(|err| unique_conflict(err, "username"))?;
            }
        }

        // The dry run keeps the code path and throws away the writes. This is what makes the two
        // reports comparable: the same statements ran, against the same rows, in the same order.
        if dry_run {
            tx.rollback().await?;
        } else {
            tx.commit().await?;
        }
        Ok(ImportReport::from_plan(plan, dry_run, !dry_run, None))
    }

    /// The stored import for an idempotency key, if one exists.
    pub async fn import_job_by_key(
        &self,
        tenant: &TenantRow,
        idempotency_key: &str,
    ) -> Result<Option<ImportJobRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ImportJobRow>(
            "SELECT id, idempotency_key, digest, report, created_at
             FROM tenant.import_jobs WHERE idempotency_key = $1",
        )
        .bind(idempotency_key)
        .fetch_optional(&pool)
        .await?)
    }

    /// One stored import by its id, scoped to the tenant that owns the database.
    pub async fn import_job(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<Option<ImportJobRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ImportJobRow>(
            "SELECT id, idempotency_key, digest, report, created_at
             FROM tenant.import_jobs WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Record what an applied batch did, under the key the client used.
    ///
    /// This runs *after* the batch transaction commits, which leaves one narrow gap: a crash between
    /// the two means a retry finds no job row and re-runs the batch. That retry is harmless by
    /// invariant 2's second half — every row it re-sends is now `unchanged`, so it reports the
    /// same outcome and writes nothing — which is why the gap is acceptable rather than widened
    /// into a second transaction per row. A concurrent duplicate (same key, both arriving before
    /// either recorded) loses the UNIQUE race and gets `AlreadyExists`; the handler turns that into
    /// the stored report rather than an error.
    pub async fn record_import_job(
        &self,
        tenant: &TenantRow,
        idempotency_key: &str,
        digest: &str,
        report: &ImportReport,
    ) -> Result<ImportJobRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let report = serde_json::to_value(report).map_err(|err| {
            StoreError::Database(format!("an import report could not be serialized: {err}"))
        })?;
        sqlx::query_as::<_, ImportJobRow>(
            "INSERT INTO tenant.import_jobs (id, idempotency_key, digest, report)
             VALUES ($1,$2,$3,$4)
             RETURNING id, idempotency_key, digest, report, created_at",
        )
        .bind(Uuid::now_v7())
        .bind(idempotency_key)
        .bind(digest)
        .bind(report)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "import job"))
    }

    /// Every account in the tenant, oldest first, with the username an export document needs.
    ///
    /// No limit and no paging on purpose: a bulk export that silently stopped at a page boundary
    /// would be a document an operator believes is the directory. The caller is the management API,
    /// which is authorised to list accounts anyway.
    pub async fn all_accounts_for_export(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<ExportRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, ExportRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.state, a.locale, a.created_at,
                    i.value AS username
             FROM tenant.accounts a
             LEFT JOIN LATERAL (
                 SELECT COALESCE(ident.display_value, ident.value) AS value
                 FROM tenant.account_identifiers ident
                 WHERE ident.account_id = a.id AND ident.kind = 'username'
                 LIMIT 1
             ) i ON true
             ORDER BY a.created_at ASC, a.id ASC",
        )
        .fetch_all(&pool)
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(
        email: &str,
        display_name: &str,
        username: Option<&str>,
        locale: Option<&str>,
    ) -> ImportRow {
        ImportRow {
            email: email.to_owned(),
            display_name: display_name.to_owned(),
            username: username.map(str::to_owned),
            username_display: None,
            locale: locale.map(str::to_owned),
        }
    }

    fn existing(
        email: &str,
        display_name: &str,
        username: Option<&str>,
        locale: Option<&str>,
    ) -> ExistingAccount {
        ExistingAccount {
            account_id: Uuid::now_v7(),
            email_lower: email.to_lowercase(),
            display_name: display_name.to_owned(),
            locale: locale.map(str::to_owned),
            username_lower: username.map(str::to_lowercase),
        }
    }

    #[test]
    fn a_new_batch_plans_one_creation_per_row() {
        let rows = vec![
            row("ada@example.com", "Ada", Some("ada"), Some("en")),
            row("grace@example.com", "Grace", None, None),
        ];
        let plan = plan_import(&rows, &[], &[]);
        assert_eq!(plan.would_create, 2);
        assert_eq!(plan.unchanged, 0);
        assert!(plan.errors.is_empty());
        assert_eq!(plan.decisions[1].action, ImportAction::Create);
    }

    #[test]
    fn a_row_that_describes_the_existing_account_is_unchanged_not_an_error() {
        let rows = vec![row("ada@example.com", "Ada", Some("ada"), Some("en"))];
        let plan = plan_import(
            &rows,
            &[existing("ada@example.com", "Ada", Some("ada"), Some("en"))],
            &[],
        );
        assert_eq!(plan.would_create, 0);
        assert_eq!(plan.unchanged, 1);
        assert!(plan.errors.is_empty());
        assert_eq!(plan.decisions[0].action, ImportAction::Unchanged);
    }

    #[test]
    fn an_empty_field_asserts_nothing_about_an_existing_account() {
        let rows = vec![row("ada@example.com", "", None, None)];
        let plan = plan_import(
            &rows,
            &[existing(
                "ada@example.com",
                "Ada Lovelace",
                Some("ada"),
                Some("en"),
            )],
            &[],
        );
        assert_eq!(plan.unchanged, 1);
        assert!(plan.errors.is_empty());
    }

    #[test]
    fn a_row_with_a_different_display_name_conflicts_with_the_existing_account() {
        let rows = vec![row("ada@example.com", "Ada L.", None, None)];
        let plan = plan_import(
            &rows,
            &[existing("ada@example.com", "Ada Lovelace", None, None)],
            &[],
        );
        assert_eq!(plan.would_create, 0);
        assert_eq!(plan.errors.len(), 1);
        assert_eq!(plan.errors[0].code, "account_conflict");
        assert_eq!(plan.errors[0].row, 1);
    }

    #[test]
    fn the_same_address_twice_in_one_batch_is_refused_on_the_second_row() {
        let rows = vec![
            row("ada@example.com", "Ada", None, None),
            row("ADA@example.com", "Ada", None, None),
        ];
        let plan = plan_import(&rows, &[], &[]);
        assert_eq!(plan.errors.len(), 1);
        assert_eq!(plan.errors[0].row, 2);
        assert_eq!(plan.errors[0].code, "duplicate_email");
        assert_eq!(plan.would_create, 1);
    }

    #[test]
    fn a_username_held_by_another_account_is_refused() {
        let owner = Uuid::now_v7();
        let rows = vec![row("new@example.com", "New", Some("ada"), None)];
        let plan = plan_import(&rows, &[], &[("ada".to_owned(), owner)]);
        assert_eq!(plan.errors.len(), 1);
        assert_eq!(plan.errors[0].code, "username_taken");
        assert!(plan.errors[0].detail.contains("account"));
    }

    /// The negative case the requirement names: the disposition of a batch that does not fit has to
    /// be explicit, and the three numbers are what makes it explicit.
    #[test]
    fn the_quota_refusal_names_used_would_add_and_limit() {
        let detail = quota_refusal_detail(9, 3, Some(10));
        assert!(
            detail.contains("9 of 10"),
            "the current count and the limit must be named: {detail}"
        );
        assert!(
            detail.contains("add 3"),
            "the batch size must be named: {detail}"
        );
        assert!(detail.contains("nothing was written"), "{detail}");

        let refusal = quota_refusal(9, 3, Some(10));
        assert_eq!(refusal.code, "MONACA_QUOTA_EXCEEDED");
        assert_eq!(refusal.used, 9);
        assert_eq!(refusal.would_add, 3);
        assert_eq!(refusal.limit, Some(10));
    }

    /// The dry-run promise, tested at the seam both paths share.
    #[test]
    fn a_dry_run_report_and_an_apply_report_describe_the_same_plan() {
        let rows = vec![
            row("ada@example.com", "Ada", None, None),
            row("grace@example.com", "Grace", None, None),
        ];
        let plan = plan_import(&rows, &[], &[]);
        let dry = ImportReport::from_plan(plan.clone(), true, false, None);
        let applied = ImportReport::from_plan(plan, false, true, None);

        assert_eq!(dry.created, 0);
        assert_eq!(applied.created, 2);

        let mut dry_value = serde_json::to_value(&dry).expect("serializes");
        let mut applied_value = serde_json::to_value(&applied).expect("serializes");
        // Only the two database facts may differ; everything that describes the plan must match.
        dry_value.as_object_mut().expect("object").remove("created");
        applied_value
            .as_object_mut()
            .expect("object")
            .remove("created");
        dry_value.as_object_mut().expect("object").remove("dry_run");
        applied_value
            .as_object_mut()
            .expect("object")
            .remove("dry_run");
        assert_eq!(dry_value, applied_value);
    }

    #[test]
    fn a_report_round_trips_through_json() {
        let rows = vec![row("ada@example.com", "Ada", None, None)];
        let report = ImportReport::from_plan(plan_import(&rows, &[], &[]), false, true, None);
        let stored = serde_json::to_value(&report).expect("serializes");
        let back: ImportReport = serde_json::from_value(stored).expect("deserializes");
        assert_eq!(back, report);
        assert_eq!(json!(back.created), json!(1));
    }
}

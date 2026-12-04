-- Tenant-defined account custom fields — R3-04.
--
-- Until now an account carried only the fixed columns every IdP has (display_name / avatar_url /
-- locale), so a tenant that needed "department", "employee number" or "cost centre" had nowhere to
-- put it. These two tables are that place: the definition is the tenant's schema, the value is the
-- account's data.
--
-- The data direction is deliberate and one-way. Definitions are written by tenant administrators
-- only; values are never readable or writable by whoever defined the field. A definition says which
-- keys exist and what a value must look like, and it is the only thing the API validates against —
-- an account's values are checked against it on every write, not trusted because they were stored
-- once.
--
-- Two schema decisions carry the rest of the design:
--
-- 1. The value column is JSONB, not one typed column per kind. A typed column set (text_value,
--    number_value, ...) would put the allowed kinds in three places — the CHECK constraints, the
--    insert statement and the Rust enum — so a new kind would be a migration touching all three.
--    JSONB keeps the value opaque to storage; the kind lives in exactly one place (the definition)
--    and is enforced in exactly one place (the validator). It also means a tenant can add a field
--    without a migration at all, which is the whole point of a tenant-defined field.
--
-- 2. Deleting a definition cascades its values. The alternative — refuse the delete while values
--    exist — was rejected: it leaves an administrator who mistyped a field name stuck with an
--    unfixable row, and "delete this field" would then silently mean "delete every value by hand
--    first". The cascade is recorded in the audit event, which counts the values it destroyed,
--    because the audit chain is the only remaining witness that those values existed.
--
-- The key is a security boundary, not cosmetics: it becomes a member of the monaca:attributes claim,
-- so the character class is restricted to what is safe as a JSON member name — lowercase ASCII
-- letters, digits and underscore, starting with a letter. A key that could collide with a reserved
-- claim, or that would need escaping when rendered, is refused by the schema rather than sanitised
-- later.
CREATE TABLE IF NOT EXISTS tenant.custom_field_definitions (
  key            text NOT NULL PRIMARY KEY
                   CHECK (key ~ '^[a-z][a-z0-9_]{0,63}$'),
  kind           text NOT NULL CHECK (kind IN ('text', 'number', 'boolean')),
  -- What the field means, shown next to the input. Never used for validation.
  description    text NOT NULL DEFAULT '',
  -- Required means "must be present in the account's document", not "must be non-empty": the
  -- replace-all PUT validates the whole document, so an omitted required field is a refusal rather
  -- than a silent deletion.
  required       boolean NOT NULL DEFAULT false,
  -- Only a text field has a length. The ceiling is 4096 because this value rides in every token the
  -- account receives; an unbounded field would make every token arbitrarily large.
  max_length     integer
                   CHECK (max_length IS NULL OR (kind = 'text' AND max_length BETWEEN 1 AND 4096)),
  -- An optional closed set. Enforced as jsonb_typeof = 'array' here and as membership in the
  -- validator: an empty array is refused by the API, because "allowed values: none" is a field no
  -- account could ever satisfy and is far more likely to be a mistake than an intention.
  allowed_values jsonb
                   CHECK (allowed_values IS NULL OR jsonb_typeof(allowed_values) = 'array'),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS tenant.account_custom_fields (
  account_id uuid NOT NULL REFERENCES tenant.accounts(id) ON DELETE CASCADE,
  field_key  text NOT NULL REFERENCES tenant.custom_field_definitions(key) ON DELETE CASCADE,
  -- Scalar only. All three kinds are scalar, and allowing an object or an array here would let a
  -- value that no definition permits reach a token claim through some future code path that forgot
  -- to validate. JSON null is excluded for a different reason: it is indistinguishable from "unset"
  -- once the claim is rendered, so the field would be invisible to the resource server instead of
  -- absent.
  value      jsonb NOT NULL
               CHECK (jsonb_typeof(value) IN ('string', 'number', 'boolean')),
  updated_at timestamptz NOT NULL DEFAULT now(),
  -- One value per account per field. The primary key is also the lookup path for "this account's
  -- document", so reads need no second index.
  PRIMARY KEY (account_id, field_key)
);

-- The reverse direction: "who has a value for this field". The delete path uses it to count the
-- values its cascade will destroy, for the audit event.
CREATE INDEX IF NOT EXISTS account_custom_fields_key_idx
  ON tenant.account_custom_fields (field_key);

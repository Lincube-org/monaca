-- Synchronous hooks — R8-03.
--
-- A hook is an extension point the server calls *during* a flow and waits on: pre-sign-in can
-- refuse a sign-in, pre-sign-up can refuse an account creation, pre-token can refuse a token. That
-- is the whole difference from a webhook, which is fire-and-forget and can never block anything.
--
-- Because a hook sits in the request path, three properties are part of the schema rather than the
-- documentation:
--
-- 1. `timeout_ms` is bounded, so a dead endpoint cannot hang a sign-in forever.
-- 2. `fail_policy` decides what a timeout or an error means. `fail_closed` refuses the flow (the
--    safe default: an unavailable policy check must not become an open door); `fail_open` lets it
--    through (the right choice for an enrichment that only decorates a token).
-- 3. `enabled` pauses a hook without deleting its configuration, so an operator can disable a
--    misbehaving endpoint during an incident without losing it.

CREATE TABLE IF NOT EXISTS hooks (
  id           uuid PRIMARY KEY,
  -- Which point in the flow this hook runs at.
  hook_point   text NOT NULL CHECK (hook_point IN (
                 'pre-sign-in', 'post-sign-in', 'pre-sign-up', 'post-sign-up', 'pre-token'
               )),
  url          text NOT NULL,
  -- Sealed like every other credential blob, so a database dump cannot forge a hook call.
  secret_enc   bytea,
  enabled      boolean NOT NULL DEFAULT true,
  -- Bounded: a hook is in the request path, so its budget is part of its contract. The ceiling is
  -- 10s because a longer wait is indistinguishable from an outage to the person signing in.
  timeout_ms   integer NOT NULL DEFAULT 2000 CHECK (timeout_ms BETWEEN 50 AND 10000),
  fail_policy  text NOT NULL DEFAULT 'fail_closed' CHECK (fail_policy IN ('fail_closed','fail_open')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

-- The dispatch path asks "which enabled hooks run at this point", so the index is exactly that.
CREATE INDEX IF NOT EXISTS hooks_point_idx ON hooks (hook_point) WHERE enabled;

-- At most one enabled hook per point. Two hooks at one point would make the decision order
-- ambiguous, and an ambiguous policy is worse than a single one an operator can reason about.
CREATE UNIQUE INDEX IF NOT EXISTS hooks_one_enabled_per_point_idx
  ON hooks (hook_point) WHERE enabled;

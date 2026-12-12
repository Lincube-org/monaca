-- R3: the Token Vault — one upstream OAuth token per (server, account, agent).
--
-- The proxy presents the caller's own upstream credential, never a shared one: an MCP server sees
-- the identity of whoever asked, which is what makes its own authorization meaningful. `agent_id`
-- is part of the key so an agent's delegated token does not collide with the human's.
CREATE TABLE IF NOT EXISTS mcp_upstream_tokens (
  id                uuid PRIMARY KEY,
  server_id         uuid NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
  account_id        uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  agent_id          uuid,
  access_token_enc  bytea NOT NULL,
  refresh_token_enc bytea,
  expires_at        timestamptz,
  scopes            text[] NOT NULL DEFAULT '{}',
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now()
);

-- One row per (server, account, agent); `COALESCE` is what lets a human's token (no agent) conflict
-- with itself instead of inserting a second row on every reconnect.
CREATE UNIQUE INDEX IF NOT EXISTS mcp_upstream_tokens_key_idx
  ON mcp_upstream_tokens
     (server_id, account_id, COALESCE(agent_id, '00000000-0000-0000-0000-000000000000'::uuid));

CREATE INDEX IF NOT EXISTS mcp_upstream_tokens_account_idx
  ON mcp_upstream_tokens (account_id);

-- One pending authorization-code exchange per browser. The verifier is sealed; the nonce is the
-- `state` parameter and is public. `consumed_at` makes a replayed callback a no-op.
CREATE TABLE IF NOT EXISTS mcp_oauth_states (
  id                uuid PRIMARY KEY,
  server_id         uuid NOT NULL REFERENCES mcp_servers(id) ON DELETE CASCADE,
  account_id        uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  nonce             text NOT NULL,
  code_verifier_enc bytea NOT NULL,
  expires_at        timestamptz NOT NULL,
  consumed_at       timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS mcp_oauth_states_nonce_idx
  ON mcp_oauth_states (nonce);

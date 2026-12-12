-- R3: an external MCP server the tenant lets its agents reach.
--
-- The registry is tenant-scoped and addressed by `name`, because the proxy path is
-- `/t/{tenant}/mcp/{server}` and a UUID in a hand-written agent configuration is unreadable.
--
-- Secrets: `static_headers_enc` and `oauth_client_secret_enc` are sealed with the tenant DEK by the
-- caller, exactly like every other stored credential. `tool_scopes` is tenant policy, not a secret:
-- it maps a tool name to the scopes an access token must carry to call it.
CREATE TABLE IF NOT EXISTS mcp_servers (
  id                          uuid PRIMARY KEY,
  name                        text NOT NULL UNIQUE,
  display_name                text NOT NULL,
  url                         text NOT NULL,
  transport                   text NOT NULL DEFAULT 'streamable_http',
  enabled                     boolean NOT NULL DEFAULT true,
  upstream_auth               text NOT NULL DEFAULT 'none'
                                CHECK (upstream_auth IN ('none','static_header','oauth')),
  static_headers_enc          bytea,
  oauth_authorization_endpoint text,
  oauth_token_endpoint         text,
  oauth_client_id              text,
  oauth_client_secret_enc      bytea,
  oauth_scopes                 text[] NOT NULL DEFAULT '{}',
  identity_mode                text NOT NULL DEFAULT 'jwt'
                                CHECK (identity_mode IN ('none','jwt')),
  tool_scopes                  jsonb NOT NULL DEFAULT '{}',
  created_at                   timestamptz NOT NULL DEFAULT now(),
  updated_at                   timestamptz NOT NULL DEFAULT now()
);

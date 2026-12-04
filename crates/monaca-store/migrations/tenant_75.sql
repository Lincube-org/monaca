-- OpenID Connect Back-Channel Logout 1.0 — R1-04.
--
-- The delivery endpoint lives in its own table rather than as a column on `clients`. Two reasons:
-- a client is read on every request of the request path, and a column only some flows need would
-- ride along on all of them; and "which applications can be called at logout" then becomes a
-- question the schema answers directly instead of a predicate over every client row.
--
-- `ON DELETE CASCADE` is the same rule the rest of the schema uses: removing an application removes
-- the endpoints that only it could ever be reached at.
CREATE TABLE IF NOT EXISTS tenant.client_backchannel_logout (
  client_id  uuid PRIMARY KEY REFERENCES tenant.clients(id) ON DELETE CASCADE,
  uri        text NOT NULL CHECK (uri ~ '^https?://'),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- mTLS client authentication: the pinned fingerprint of a client's certificate — R1-08.
--
-- A client that registers one authenticates with its TLS certificate instead of a secret. The
-- fingerprint is what the TLS terminator verified and forwards; the server never sees the
-- certificate itself. Access tokens minted this way carry `cnf.x5t#S256` so a resource server can
-- refuse a token presented over a different connection (RFC 8705).
ALTER TABLE tenant.clients ADD COLUMN IF NOT EXISTS tls_client_cert_sha256 text;

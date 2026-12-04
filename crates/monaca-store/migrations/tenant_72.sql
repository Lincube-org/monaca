-- LDAP / AD connector — R3-02, ADR-0008.
--
-- One row is one directory connection and one email domain. The domain is UNIQUE because ownership
-- must be unambiguous before a password is ever presented: exactly one connector may be asked to
-- vouch for alice@corp.example, and an address outside every connector's domain is not an LDAP
-- sign-in at all (the acceptance's wrong-domain negative).
--
-- The bind credential is SEALED, not hashed. The server has to replay it to the directory on every
-- search, so a one-way hash would be useless; AES-256-GCM under the tenant DEK (monaca_crypto::seal)
-- is what keeps a database dump from binding as the service account. It is never returned by the
-- API — a read exposes only that one is stored.
--
-- "user_filter" is deliberately not a general filter: it is a template containing exactly one
-- {email} placeholder that must reduce to a single equality assertion, e.g. (uid={email}) or
-- (userPrincipalName={email}). The implementation substitutes an RFC 4515-escaped value and
-- re-parses the result, so user input can never contribute filter syntax. A broader grammar is a
-- later, separately tested decision (ADR-0008 section 5).
--
-- "use_start_tls" defaults to TRUE on purpose. This build has no TLS client it can reach, so a row
-- written outside the API (where the default applies) fails closed at connect time rather than
-- silently sending a password in plaintext. The API always writes the value it validated.

CREATE TABLE IF NOT EXISTS tenant.ldap_connectors (
  id                   uuid PRIMARY KEY,
  -- The slug the management API addresses and the sign-in page names, e.g. corp-ldap.
  name                 text NOT NULL UNIQUE,
  -- Human-readable label shown in the console; the slug is what the path uses.
  display_name         text NOT NULL DEFAULT '',
  -- ldap://host[:port] or ldaps://host[:port]; plaintext is further restricted to loopback.
  url                  text NOT NULL,
  -- The service account used to search; its password is sealed, never plaintext.
  bind_dn              text NOT NULL,
  bind_password_sealed bytea NOT NULL,
  -- The subtree the search starts at.
  base_dn              text NOT NULL,
  -- Exactly one {email} placeholder, reducing to one equality assertion (ADR-0008 section 5).
  user_filter          text NOT NULL,
  -- The attribute whose value becomes the account's primary email; mail for AD and generic LDAP.
  email_attribute      text NOT NULL DEFAULT 'mail',
  -- The lower-case email domain this connector owns. UNIQUE: two connectors cannot claim it.
  domain               text NOT NULL UNIQUE,
  use_start_tls        boolean NOT NULL DEFAULT true,
  enabled              boolean NOT NULL DEFAULT true,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),

  -- Only the two schemes ADR-0008 discusses, and no embedded whitespace/control characters.
  CONSTRAINT ldap_connectors_url_scheme
    CHECK (url LIKE 'ldap://%' OR url LIKE 'ldaps://%'),
  CONSTRAINT ldap_connectors_url_clean
    CHECK (url !~ '[[:space:][:cntrl:]]'),
  -- Catch a template that forgot the substitution point before a sign-in ever uses it.
  CONSTRAINT ldap_connectors_filter_placeholder
    CHECK (user_filter LIKE '%{email}%'),
  -- Domains are compared lowercased by every lookup; storing an upper-case one would silently
  -- never match and the connector would look broken instead of misconfigured.
  CONSTRAINT ldap_connectors_domain_lower
    CHECK (domain = lower(domain) AND domain <> ''),
  CONSTRAINT ldap_connectors_name_clean
    CHECK (name <> '' AND name ~ '^[a-z0-9][a-z0-9-]*$')
);

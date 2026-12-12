-- R3-02: a connector may carry the CA that signs its directory's certificate.
--
-- The directory's certificate was previously trusted only when the whole connection was plaintext
-- and on loopback, so a real LDAPS or StartTLS directory could not be used at all. The CA is public
-- material — a certificate, not a key — so it is stored as PEM text and never sealed.
ALTER TABLE ldap_connectors
  ADD COLUMN IF NOT EXISTS tls_ca_pem text;

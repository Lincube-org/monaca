# ADR 0018 — Registering an mTLS client (R1-08)

Status: **accepted** (fixes a defect found while porting the probe)

## The defect

`POST /v1/clients` derives `token_auth_method` **entirely from `kind`** (`clients.rs:150`):

```rust
"public"       => ("none", None),
"confidential" => ("client_secret_basic", Some(secret)),
```

So `tls_client_auth` cannot be produced by any request. Measured, not inferred:

| request | result |
|---|---|
| `kind=confidential, token_auth_method=tls_client_auth` | 401 `client_secret is required` — the mTLS branch is never reached |
| `kind=public, token_auth_method=tls_client_auth` | 201, but the stored method is **`none`**; with `none`, a matching certificate, a different certificate and **no certificate at all** all return a token |

The schema compounds it: `CHECK (kind = 'public' OR secret_hash IS NOT NULL OR token_auth_method = 'private_key_jwt')`
has no exception for `tls_client_auth`, so a confidential client cannot exist without a secret.

## The decision

**`tls_client_auth` is a confidential client without a secret.** That is what RFC 8705 is: the
certificate *is* the credential. Three changes:

1. `POST /v1/clients` honours `token_auth_method` when it is `tls_client_auth`, and then
   **requires** `tls_client_cert_sha256` — a client with no pinned certificate could never
   authenticate, so accepting it would create a client that is permanently locked out;
2. no secret is generated for it: a client that also holds a secret has two credentials, and the
   weaker one becomes the way in;
3. the schema CHECK gains the exception, because the current one is what forces the secret.

`kind` stays `confidential`: an mTLS client authenticates, so it is not public in the OAuth sense.

## What this does not change

The token endpoint's check (`protocol.rs:4107`) — it already compares the forwarded
`x-client-cert-sha256` to the pinned value and refuses a client with no pin. That code was correct;
nothing could reach it.

## Verification

`scripts/probes/mtls-client-auth.sh`, four cases:

1. matching certificate → 200, and `cnf.x5t#S256` equals the pin;
2. a different certificate → `invalid_client`;
3. no certificate → `invalid_client`;
4. a client registered without a pin → refused at registration, not at authentication.

Case 4 is new and is the one that would have caught this sooner: it fails at the point where the
operator is still looking, instead of at the first sign-in attempt.

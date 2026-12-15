# ADR 0022 — Require TLS for production outbound integrations

Status: accepted.

## Context

Tenant-configured integrations can carry credentials, authorization codes, access tokens, user
attributes and verification codes. Refusing private IP ranges prevents SSRF to internal services,
but a public HTTP endpoint still exposes those values to network observers and intermediaries.

## Decision

Every tenant-controlled HTTP(S) URL reached by the server uses HTTPS in production. The shared
outbound guard enforces this at request time, before DNS resolution or sending a request. Management
APIs reject new or changed HTTP endpoints while production runs, so operators see the problem when
they configure the integration. Development and CI retain HTTP support for local provider mocks.

This covers webhook and synchronous-hook delivery, email and HTTP SMS providers, social and
workload JWKS, MCP upstreams and OAuth endpoints, CAPTCHA verification, and back-channel logout.
SMTP remains separate and uses implicit TLS or required STARTTLS for non-loopback hosts.

## Consequences

Existing production rows configured with public HTTP stop sending until changed to HTTPS. The
request-time guard also prevents those old rows from transmitting secrets while operators migrate
them. Development setups may continue to use HTTP for loopback test services.

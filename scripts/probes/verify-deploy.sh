#!/usr/bin/env bash
#
# Post-deploy verification: one command, one verdict.
#
# Deploying and then looking at a health check proves the process started. These three probes prove
# the product works — a real sign-in through the BFF, a newcomer's whole admission path, and a
# password reset whose code is read out of the mail the deployment actually sent.
#
# Copy the probes directory to the host and run this after every deploy:
#
#   bash scripts/probes/verify-deploy.sh
#
# Exit code is the count of probe suites that failed, so CI can call it directly.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
failed=0
total=0

run() {
  local name="$1" script="$2"
  echo
  echo "=== $name ==="
  if [ ! -f "$HERE/$script" ]; then
    echo "SKIP $script is not here"
    failed=$((failed + 1))
    return
  fi
  # The suite's own summary line is the count — parsed from its output rather than declared here,
  # because a number written next to the code drifts away from the code and nobody recounts it.
  output=$(bash "$HERE/$script" 2>&1)
  status=$?
  echo "$output" | tail -3
  checks=$(echo "$output" | sed -n 's/^PASS=\([0-9]*\).*/\1/p' | tail -1)
  total=$((total + ${checks:-0}))
  if [ "$status" -eq 0 ]; then
    echo "--- $name OK (${checks:-?} checks)"
  else
    echo "--- $name FAILED"
    failed=$((failed + 1))
  fi
}

# 1. Every endpoint the console renders answers for a signed-in operator.
run "console sweep" console-api-sweep.sh
# 2. A new account can be created, admitted, and is refused until a role is granted.
run "newcomer onboarding" newcomer-onboarding.sh
# 3. Forgot password delivers a code, and the code changes the password.
run "password reset" password-reset.sh
# 4. The core OAuth flow: a public client, PKCE, a code, a token, userinfo, and no replays.
run "oauth code flow" oauth-code-flow.sh
# 5. An invitation reaches the invited address, in the invitee's language.
run "invitation mail" invitation-mail.sh
# 6. What the public edge must not answer: the outbox reader, anonymous API reads, crash dumps.
run "exposure" exposure.sh
# 7. Discovery and CORS: the two things a relying party hits before it can start a flow.
run "discovery + CORS" discovery-cors.sh
# 8. The backups are armed and recent — the check nobody runs until they need one.
run "backups" backups.sh
# 9. A client id that is an https URL: fetched, materialized, and used to continue the flow.
run "client id metadata" client-id-metadata-live.sh
# 10. A webhook arrives, signs with its own secret, and is recorded as delivered.
run "webhook delivery" webhook-delivery.sh
# 11. A token's audience is the resource the client asked for, and only registered scopes.
run "resource scopes" resource-scopes.sh
# 12. A template override changes the mail, and removing it changes it back.
run "message template" message-template.sh
# 13. An API key works, refuses what it was not granted, and dies on rotation and revocation.
run "api key round trip" api-key-roundtrip.sh
# 14. Two accounts become one: destructive, so the refusal and the audit trail are part of the test.
run "account merge" account-merge.sh
# 15. A bulk import: a dry run that changes nothing, an idempotent apply, and a re-importable export.
run "bulk import" bulk-import.sh
# 16. An OIDC single-sign-on round trip against a stub provider.
run "sso oidc" sso-oidc.sh
# 17. An LDAP bind signs in, refuses a wrong password, and fails closed when the directory is down.
run "ldap sign-in" ldap-signin.sh
# 18. SCIM: discovery, a user's life, and the two refusals that keep provisioning honest.
run "scim" scim.sh
# 19. A custom hostname: the challenge, the real DNS lookup, and the states that refuse to skip it.
run "custom domain" custom-domain.sh
# 20. Synchronous hooks: a correct password can be refused, and an outage follows its fail policy.
run "sync hooks" hooks.sh
# 21. R4-04's positive case: an assertion encrypted to the SP certificate is decrypted and accepted.
run "saml encrypted assertion" saml-encrypted.sh
# 22. The sign-in toggles must bite: what an operator switches off has to be refused.
run "sign-in toggles" sign-in-toggles.sh
# 23. A mandatory MFA policy stops the sign-in at enrollment instead of issuing a code.
run "mfa policy" mfa-policy.sh
# 24. An admin credential narrowed to one resource family reaches only that family (ADR 0010).
run "admin families" admin-families.sh
# 25. A signed request object is verified before its claims are honoured (RFC 9101).
run "request object" request-object.sh
# 26. A client authenticates with its pinned TLS certificate, and the token is bound to it (R1-08).
run "mtls client" mtls-client.sh
# 27. A group round trip: create with a member, read it back, remove the member, delete (R3-01).
run "scim groups" scim-groups.sh
# 27. The internal surface is two gates: a shared secret, and the pinned certificate when configured.
run "internal gates" internal-mtls.sh
# 29. Nothing the suites above created is still there — the tenant is as it was found.
run "hygiene" hygiene.sh
# 30. Rate limiting, last because it throttles the token endpoint every other suite needs.
run "rate limit" rate-limit.sh

echo
if [ "$failed" -eq 0 ]; then
  echo "DEPLOY VERIFIED: $total checks across $(grep -c '^run "' "$0") suites"
else
  echo "DEPLOY FAILED: $failed suite(s) out of $(grep -c '^run "' "$0")"
fi
exit "$failed"

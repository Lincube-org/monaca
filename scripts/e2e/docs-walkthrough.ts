#!/usr/bin/env bun
/*
 * bun run docs:walkthrough --base-url http://127.0.0.1:8081 --tenant demo \
 *   --email admin@demo.localhost --password monaca-dev-password
 *
 * Executes exactly the steps in `docs/walkthrough-dcr.md` against a running server and asserts each
 * one. R8-07's acceptance is "a new developer can self-serve through the R1-01 flow following the
 * docs" — which is a claim about prose, and prose rots. Running the same steps as a check is what
 * turns the claim into something a red CI job can falsify: if an endpoint changes shape or a step
 * in the walkthrough is wrong, this fails before a reader discovers it.
 *
 * Self-contained on purpose (no `e2e-suite` import): the walkthrough is the *product* here, so the
 * script must be readable next to it and must not depend on test scaffolding the reader cannot see.
 *
 * Exit codes: 0 all steps passed, 1 a step failed, 2 bad usage / could not start.
 */

const STEPS: { id: string; ok: boolean; detail: string }[] = [];

interface Options {
  baseUrl: string;
  tenant: string;
  email: string;
  password: string;
}

function parseArgs(argv: string[]): Options {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === undefined || !arg.startsWith("--")) continue;
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) continue;
    flags.set(arg.slice(2), value);
    i += 1;
  }
  const baseUrl = flags.get("base-url") ?? process.env.MONACA_BASE_URL;
  const tenant = flags.get("tenant") ?? process.env.MONACA_TENANT ?? "demo";
  const email = flags.get("email") ?? process.env.MONACA_BOOTSTRAP_ADMIN_EMAIL;
  const password = flags.get("password") ?? process.env.MONACA_BOOTSTRAP_ADMIN_PASSWORD;
  if (!baseUrl || !email || !password) {
    console.error(
      "usage: bun run docs:walkthrough --base-url <url> [--tenant demo] --email <email> --password <pw>",
    );
    process.exit(2);
  }
  return { baseUrl: baseUrl.replace(/\/+$/, ""), tenant, email, password };
}

function record(id: string, ok: boolean, detail: string): void {
  STEPS.push({ id, ok, detail });
  console.log(`${ok ? "ok  " : "FAIL"} ${id}  ${detail}`);
  if (!ok) {
    console.error(`\nwalkthrough failed at ${id}: ${detail}`);
    console.error(`\nsteps so far:\n${STEPS.map((s) => `  ${s.ok ? "ok" : "FAIL"} ${s.id}`).join("\n")}`);
    process.exit(1);
  }
}

const b64url = (bytes: Uint8Array): string =>
  btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const issuer = `${opts.baseUrl}/t/${opts.tenant}`;
  const redirectUri = "http://127.0.0.1:8765/callback";

  // 1 — discovery. The walkthrough's first rule is "do not hard-code endpoints".
  const discoveryRes = await fetch(`${issuer}/.well-known/openid-configuration`);
  record(
    "1.discovery",
    discoveryRes.status === 200,
    `GET discovery → ${discoveryRes.status}`,
  );
  const discovery = (await discoveryRes.json()) as Record<string, unknown>;
  const discoveryOk =
    discovery.issuer === issuer &&
    typeof discovery.registration_endpoint === "string" &&
    Array.isArray(discovery.code_challenge_methods_supported) &&
    (discovery.code_challenge_methods_supported as unknown[]).includes("S256");
  record(
    "1.discovery-shape",
    discoveryOk,
    `issuer matches, registration_endpoint present, S256 advertised`,
  );

  // 2 — DCR. A public client: no secret, `token_endpoint_auth_method: none`.
  const clientName = `walkthrough-${Date.now().toString(36)}`;
  const registerRes = await fetch(`${issuer}/oauth2/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: clientName,
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: "openid profile email",
    }),
  });
  record(
    "2.register",
    registerRes.status === 201,
    `POST register → ${registerRes.status}`,
  );
  const registered = (await registerRes.json()) as { client_id?: unknown; client_secret?: unknown };
  const clientId = registered.client_id;
  record(
    "2.register-client-id",
    typeof clientId === "string" && (clientId as string).length > 0,
    `client_id=${String(clientId)}`,
  );
  // A public client must not receive a secret; a secret here would mean the request was read as
  // confidential and the token call in step 5 would then be sent wrong for every reader of the doc.
  record(
    "2.register-no-secret",
    registered.client_secret === undefined || registered.client_secret === null,
    "public registration returned no client_secret",
  );

  // 3 — PKCE. S256 only.
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const challenge = b64url(new Uint8Array(digest));
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));

  const authorizeUrl = new URL(`${issuer}/oauth2/authorize`);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("client_id", clientId as string);
  authorizeUrl.searchParams.set("redirect_uri", redirectUri);
  authorizeUrl.searchParams.set("scope", "openid profile email");
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");

  const authorizeRes = await fetch(authorizeUrl, { redirect: "manual" });
  const location = authorizeRes.headers.get("location");
  record(
    "3.authorize",
    authorizeRes.status === 302 && typeof location === "string",
    `GET authorize → ${authorizeRes.status}`,
  );
  const interactionPath = new URL(location as string, opts.baseUrl).pathname;
  // The interaction id rides as a `?interaction=int_…` query parameter on the redirect to the
  // hosted page, not as a path segment — the page reads it from the query.
  const iid =
    new URL(location as string, opts.baseUrl).searchParams.get("interaction") ?? "";
  record("3.interaction", iid.startsWith("int_"), `interaction=${iid} (from ${interactionPath})`);

  // 4 — the user signs in. The hosted page does this; the walkthrough calls the same endpoint.
  const signInRes = await fetch(`${issuer}/interaction/${iid}/sign-in`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: opts.email, password: opts.password }),
  });
  record("4.sign-in", signInRes.status === 200, `POST sign-in → ${signInRes.status}`);
  let step = (await signInRes.json()) as Record<string, unknown>;

  if (step.consent_required === true || typeof step.redirect_to !== "string") {
    const consentRes = await fetch(`${issuer}/interaction/${iid}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ decision: "allow" }),
    });
    record("4.consent", consentRes.status === 200, `POST consent → ${consentRes.status}`);
    step = (await consentRes.json()) as Record<string, unknown>;
  }

  const redirectTo = step.redirect_to;
  record(
    "4.redirect-to",
    typeof redirectTo === "string",
    `redirect_to present`,
  );
  const callback = new URL(redirectTo as string, opts.baseUrl);
  const code = callback.searchParams.get("code");
  record("4.code", typeof code === "string" && code.length > 0, "authorization code returned");
  record(
    "4.state-echo",
    callback.searchParams.get("state") === state,
    "state echoed unchanged",
  );

  // 5 — exchange.
  const tokenRes = await fetch(`${issuer}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code as string,
      redirect_uri: redirectUri,
      client_id: clientId as string,
      code_verifier: verifier,
    }).toString(),
  });
  record("5.token", tokenRes.status === 200, `POST token → ${tokenRes.status}`);
  const tokens = (await tokenRes.json()) as {
    access_token?: unknown;
    id_token?: unknown;
  };
  record(
    "5.access-token",
    typeof tokens.access_token === "string",
    "access_token present",
  );
  record("5.id-token", typeof tokens.id_token === "string", "id_token present");

  // 6 — verify, do not decode. `algorithms` pinned to ES256.
  const { createRemoteJWKSet, jwtVerify } = await import("jose");
  const jwks = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));
  const verified = await jwtVerify(tokens.id_token as string, jwks, {
    issuer,
    audience: clientId as string,
    algorithms: ["ES256"],
  });
  const sub = verified.payload.sub;
  record(
    "6.verify",
    typeof sub === "string" && (sub as string).startsWith("acc_"),
    `verified id_token, sub=${String(sub)}`,
  );

  // 7 — revoke, then prove it took: introspection must say inactive.
  const revokeRes = await fetch(`${issuer}/oauth2/revoke`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: tokens.access_token as string,
      client_id: clientId as string,
    }).toString(),
  });
  record("7.revoke", revokeRes.status === 200, `POST revoke → ${revokeRes.status}`);

  const introspectRes = await fetch(`${issuer}/oauth2/introspect`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: tokens.access_token as string,
      client_id: clientId as string,
    }).toString(),
  });
  const introspected = (await introspectRes.json()) as { active?: unknown };
  record(
    "7.revoked",
    introspectRes.status === 200 && introspected.active === false,
    `introspect active=${String(introspected.active)}`,
  );

  console.log(
    `\nwalkthrough passed: ${STEPS.length} checks (discovery → DCR → PKCE → sign-in → token → verify → revoke)`,
  );
}

await main();

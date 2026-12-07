import { createHash, createHmac, createPrivateKey, createSign, randomBytes, timingSafeEqual } from "node:crypto";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { exportJWK, generateKeyPair, SignJWT, type JWK } from "jose";

export function base64UrlEncode(input: Uint8Array | Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  return buf.toString("base64url");
}

export function base64UrlDecode(str: string): Buffer {
  return Buffer.from(str, "base64url");
}

export interface PkcePair {
  verifier: string;
  challenge: string;
  method: "S256";
}

export function generatePkce(): PkcePair {
  const verifier = base64UrlEncode(randomBytes(32));
  const digest = createHash("sha256").update(verifier, "ascii").digest();
  return {
    verifier,
    challenge: base64UrlEncode(digest),
    method: "S256",
  };
}

export function computeJwkThumbprint(jwk: Record<string, unknown>): string {
  const kty = jwk.kty;
  if (typeof kty !== "string") {
    throw new Error("JWK missing kty");
  }
  let members: string[];
  if (kty === "EC") {
    members = ["crv", "kty", "x", "y"];
  } else if (kty === "RSA") {
    members = ["e", "kty", "n"];
  } else if (kty === "OKP") {
    members = ["crv", "kty", "x"];
  } else {
    throw new Error(`Unsupported JWK kty: ${kty}`);
  }
  const canonical: Record<string, string> = {};
  for (const m of members) {
    const val = jwk[m];
    if (typeof val !== "string" || val.length === 0) {
      throw new Error(`JWK missing required member ${m}`);
    }
    canonical[m] = val;
  }
  const jsonBytes = Buffer.from(JSON.stringify(canonical), "utf8");
  return base64UrlEncode(createHash("sha256").update(jsonBytes).digest());
}

export interface Es256KeyMaterial {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  jwkWithKid: JWK;
  kid: string;
  jkt: string;
}

export async function generateEs256KeyPair(kid = `key-${crypto.randomUUID().slice(0, 8)}`): Promise<Es256KeyMaterial> {
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const exported = await exportJWK(publicKey);
  if (exported.kty !== "EC" || exported.crv !== "P-256" || !exported.x || !exported.y) {
    throw new Error("Unexpected ES256 JWK export shape");
  }
  const publicJwk = {
    kty: "EC" as const,
    crv: "P-256" as const,
    x: exported.x,
    y: exported.y,
  };
  const jkt = computeJwkThumbprint(publicJwk);
  const jwkWithKid: JWK = {
    ...publicJwk,
    kid,
    use: "sig",
    alg: "ES256",
  };
  return {
    privateKey,
    publicKey,
    publicJwk,
    jwkWithKid,
    kid,
    jkt,
  };
}

export interface ClientAssertionOptions {
  clientId: string;
  tokenEndpoint: string;
  privateKey: CryptoKey | JWK;
  kid?: string;
  jti?: string;
  iat?: number;
  expSeconds?: number;
}

export async function signClientAssertion(opts: ClientAssertionOptions): Promise<string> {
  const now = opts.iat ?? Math.floor(Date.now() / 1000);
  const exp = now + (opts.expSeconds ?? 60);
  const builder = new SignJWT({})
    .setProtectedHeader({
      alg: "ES256",
      typ: "JWT",
      ...(opts.kid ? { kid: opts.kid } : {}),
    })
    .setIssuer(opts.clientId)
    .setSubject(opts.clientId)
    .setAudience(opts.tokenEndpoint)
    .setIssuedAt(now)
    .setExpirationTime(exp)
    .setJti(opts.jti ?? crypto.randomUUID());

  return builder.sign(opts.privateKey);
}

export interface DpopProofOptions {
  method: string;
  url: string;
  privateKey: CryptoKey;
  publicJwk: { kty: "EC"; crv: "P-256"; x: string; y: string };
  jti?: string;
  iat?: number;
  accessToken?: string;
}

export function stripUrlQueryAndFragment(rawUrl: string): string {
  const qIdx = rawUrl.indexOf("?");
  const hIdx = rawUrl.indexOf("#");
  let cut = rawUrl.length;
  if (qIdx >= 0) cut = Math.min(cut, qIdx);
  if (hIdx >= 0) cut = Math.min(cut, hIdx);
  return rawUrl.slice(0, cut);
}

export async function buildDpopProof(opts: DpopProofOptions): Promise<string> {
  const now = opts.iat ?? Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    htm: opts.method,
    htu: stripUrlQueryAndFragment(opts.url),
    iat: now,
    jti: opts.jti ?? crypto.randomUUID(),
  };
  if (opts.accessToken !== undefined) {
    const hash = createHash("sha256").update(opts.accessToken, "utf8").digest();
    claims.ath = base64UrlEncode(hash);
  }
  return new SignJWT(claims)
    .setProtectedHeader({
      alg: "ES256",
      typ: "dpop+jwt",
      jwk: {
        kty: opts.publicJwk.kty,
        crv: opts.publicJwk.crv,
        x: opts.publicJwk.x,
        y: opts.publicJwk.y,
      },
    })
    .sign(opts.privateKey);
}

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i]!;
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) {
      throw new Error(`Invalid base32 character '${ch}'`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function totpCode(secretBase32: string, timestampMs = Date.now(), periodSecs = 30, digits = 6): string {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / periodSecs);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const hmac = createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  const mod = 10 ** digits;
  return String(binary % mod).padStart(digits, "0");
}

export function signWebhookSignature(secret: string, rawBody: string | Uint8Array): string {
  const hex = createHmac("sha256", secret).update(rawBody).digest("hex").toLowerCase();
  return `sha256=${hex}`;
}

export function verifyWebhookSignature(
  secret: string,
  rawBody: string | Uint8Array,
  signatureHeader: string,
): boolean {
  if (!signatureHeader.startsWith("sha256=")) return false;
  const expected = signWebhookSignature(secret, rawBody);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader.toLowerCase(), "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

// --- SAML 2.0 Helpers (aligned with crates/monaca-server/src/saml.rs) ---

export const TEST_IDP_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDB01oqy1a8cHmR
X3Z0m9RatRAmOfOjZ97Dav1dN9JTMhIxeJ6KaCoYzTZtLnmgDSUSsbpzh2GtoYja
6aw7RxmAcf5ldwRMI5NksDSSGfuzsFmc+36zU3pz3BAoBN6dEJ5xP6U7cPlQwU09
m5Q5wIeBOW8WyRpZXP5bVn4vOFQvoy3dw0Nfb5YGq/hVW0zHMSYm5hFKauVsJ+dJ
qLpR9uRzRSIY15ttrJr5YL6vwT5v0iOZgQ1jCAxugwH1ztvtcYzrvnYaXNbH09Pr
yi9vtRErdN5ppFhsBXqfSVGnAQ6jY9Lo66Fx9UZv/qmRw7dnPnLRBYVDfaSJWmOj
ysRIsKIbAgMBAAECggEAb+xv4M5SY7Y/POb3LBbf5RExJiHIws80H3wkmjOlzEzZ
nJ+eTSYhSPkXOKzhpr5wbf8bP6MpkG367Q6KWiCQZU9uK4EyhhT1A+uML+G5KuXm
mXPQkhTeXRDyc2l8cw4psBOkglKWZT96Lt0sFr1KgiB8OZgfEwNUDcJAU1wfoPGC
yAprCBu8JdaNL7GP5AJGWllNTX9XVc3AlSJsxd+DjWLcp9zERrZoNYkp2j6swGyJ
Gywj+++5PiBL2bla9B17Ofor4IplG6UqgvtvE5AX6dsXEUR2RfHbQlXJVAb6KDRr
QoxoD1L6jWbiTXDlNrGttjk7yipJOtGZEh1xK3f8gQKBgQD4Ah3+LOjBjJFxGIDU
FZ6U3dF0SuyXQGqu5zYrjr3OSQk3DnslvYrNcVuz02Pc64rBBL9nTjShwOEXumiK
RsoUT22CCjgKybwJjXfCLbyrcjECjkK/Yr4rvWFwui8aQn7+ajBoYVH7YMs6HrWM
J106IMcYk7m0IYAAm3a2dZd8EQKBgQDIEkS7Zg3nby5JnEUck3gIxXh2GJlpi9fp
KjoL9cQoSb2mSygS2NY8Y+MrXKwgt8Mqyd0eaOX/dczsrkEwrxEA6F45/aW/C3iz
BBiP2F3lq3/Cjg0mx3i1bsPWyv64uFs90EK9tRQdPzFhgxs/TXh5tef8erCRv2wR
/pH+4dZXawKBgGEYoxlyB6ZPHFoE19swo6dwuKIo+zu0MpBLYT/oYJM0sPDnMHt0
G7WXHennZv+FEAvFihIt4hk55GZfyrHoSRFuj1cMHSjMFlw/EJXrRiRxTpLLk4JO
bFm/iTiTDAHh6so8VLto7qnWGXqlrzox5yPs1UXgACJvwyd5th51J1uhAoGACR5k
CZKGMbUsi+hWcg36m5O8gM1wOJJKHfNxv9fMv/VUcn7cbbd6VDhNQ02u/rLBb3LR
5C/tw63v0B3FFN31zW/J06TO6B0yvB4ErJG0/eHKKejlio3u334T6PdJksu8RN34
HMNjDk4yBvq9xC3YvttennBNGed6mnta1h4e8c8CgYBC6XARTavQJMraSlsOQTao
HbIAwJ9GHRmCDguZ6whrqRrdl6p/FQREAxiBUFQtusNfvx6UG7Yvu77FF9UfTC8s
r47SylD28QklkagEgpf8wl0yNrcTr9dBasFGYV1xiC7tuCND0fR6LeuoMSreq6uB
yBmB6zxGbMUOJqnBXVciUg==
-----END PRIVATE KEY-----`;

export const TEST_IDP_CERT_B64 =
  "MIIC6TCCAdOgAwIBAgIBATALBgkqhkiG9w0BAQswODELMAkGA1UEBhMCQ04xDzANBgNVBAoMBk1vbmFjYTEYMBYGA1UEAwwPTW9uYWNhIFRlc3QgSWRQMCIYDzIwMjYxMTA2MDk1MTEwWhgPMjA0NjExMDEwOTUxMTBaMDgxCzAJBgNVBAYTAkNOMQ8wDQYDVQQKDAZNb25hY2ExGDAWBgNVBAMMD01vbmFjYSBUZXN0IElkUDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMHTWirLVrxweZFfdnSb1Fq1ECY586Nn3sNq/V030lMyEjF4nopoKhjNNm0ueaANJRKxunOHYa2hiNrprDtHGYBx/mV3BEwjk2SwNJIZ+7OwWZz7frNTenPcECgE3p0QnnE/pTtw+VDBTT2blDnAh4E5bxbJGllc/ltWfi84VC+jLd3DQ19vlgar+FVbTMcxJibmEUpq5Wwn50moulH25HNFIhjXm22smvlgvq/BPm/SI5mBDWMIDG6DAfXO2+1xjOu+dhpc1sfT0+vKL2+1ESt03mmkWGwFep9JUacBDqNj0ujroXH1Rm/+qZHDt2c+ctEFhUN9pIlaY6PKxEiwohsCAwEAATALBgkqhkiG9w0BAQsDggEBAGzL0pvJNEgAjIfg5XGlC4ZXDrpzWjkvKb5MylJ/FkfLg/mM3NBFjAYkslOxXnA3OjFxDYabtRgV1hguuHZZBmBlylnGTh2R/k0Jj5CJ/xqdH7Z1CECvOCNk8mYUe4Z/nRIdEi1In4pD2QgHMFDWBU8i65VbcWZPLfxS8WkaUohmiGHlLYnwJybwQuGB90bfWLT8OqHNLysEpmuv6Gp8wQ3AQEm4Ams3fx4ib5MihhDi9OXPU+jsxOkf96QIA9r8uVA38FNIRKIDAEYQyaNVCPp4IWKk5I8/TbRUoeTyvgHhntisXL4FZi2Dy6nUq1QqZExCUaIGdf1S7jep+C12NWU=";

export function deflateSamlRedirect(xml: string): string {
  return deflateRawSync(Buffer.from(xml, "utf8")).toString("base64");
}

export function inflateSamlRedirect(b64: string): string {
  return inflateRawSync(Buffer.from(b64, "base64")).toString("utf8");
}

export function encodeSamlPost(xml: string): string {
  return Buffer.from(xml, "utf8").toString("base64");
}

export function escapeXml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function buildSamlIdpMetadata(opts: {
  entityId: string;
  ssoUrl: string;
  sloUrl?: string;
  certB64?: string;
}): string {
  const cert = opts.certB64 ?? TEST_IDP_CERT_B64;
  const slo = opts.sloUrl
    ? `<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${escapeXml(opts.sloUrl)}"/><SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(opts.sloUrl)}"/>`
    : "";
  return `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(opts.entityId)}"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>${cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="${escapeXml(opts.ssoUrl)}"/>${slo}</IDPSSODescriptor></EntityDescriptor>`;
}

function buildRsaSha256SignatureBlock(
  canonicalUnsignedElement: string,
  referenceUri: string,
  certB64: string,
  privateKeyPem: string,
): string {
  const digestB64 = createHash("sha256").update(canonicalUnsignedElement, "utf8").digest("base64");
  const signedInfoCanonical =
    `<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    `<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:CanonicalizationMethod>` +
    `<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>` +
    `<ds:Reference URI="#${escapeXml(referenceUri)}">` +
    `<ds:Transforms>` +
    `<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"></ds:Transform>` +
    `<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"></ds:Transform>` +
    `</ds:Transforms>` +
    `<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>` +
    `<ds:DigestValue>${digestB64}</ds:DigestValue>` +
    `</ds:Reference>` +
    `</ds:SignedInfo>`;

  const keyObj = createPrivateKey(privateKeyPem);
  const signer = createSign("RSA-SHA256");
  signer.update(signedInfoCanonical, "utf8");
  const signatureB64 = signer.sign(keyObj, "base64");

  return (
    `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
    signedInfoCanonical +
    `<ds:SignatureValue>${signatureB64}</ds:SignatureValue>` +
    `<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${certB64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>` +
    `</ds:Signature>`
  );
}

export function buildSignedSamlResponse(opts: {
  issuer: string;
  inResponseTo: string;
  recipient: string;
  audience: string;
  nameId: string;
  email: string;
  emailVerified?: boolean;
  certB64?: string;
  privateKeyPem?: string;
  responseId?: string;
  assertionId?: string;
  now?: Date;
}): string {
  const now = opts.now ?? new Date();
  const issueInstant = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const notBefore = new Date(now.getTime() - 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const notOnOrAfter = new Date(now.getTime() + 300_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const responseId = opts.responseId ?? `_resp_${crypto.randomUUID().replace(/-/g, "")}`;
  const assertionId = opts.assertionId ?? `_assert_${crypto.randomUUID().replace(/-/g, "")}`;
  const certB64 = opts.certB64 ?? TEST_IDP_CERT_B64;
  const keyPem = opts.privateKeyPem ?? TEST_IDP_KEY_PEM;

  const assertionStart = `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(assertionId)}" IssueInstant="${issueInstant}" Version="2.0">`;
  const assertionIssuer = `<saml:Issuer>${escapeXml(opts.issuer)}</saml:Issuer>`;
  const assertionBody =
    `<saml:Subject>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeXml(opts.nameId)}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData InResponseTo="${escapeXml(opts.inResponseTo)}" NotOnOrAfter="${notOnOrAfter}" Recipient="${escapeXml(opts.recipient)}"></saml:SubjectConfirmationData>` +
    `</saml:SubjectConfirmation>` +
    `</saml:Subject>` +
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">` +
    `<saml:AudienceRestriction><saml:Audience>${escapeXml(opts.audience)}</saml:Audience></saml:AudienceRestriction>` +
    `</saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${issueInstant}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>` +
    `<saml:Attribute Name="email"><saml:AttributeValue>${escapeXml(opts.email)}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="email_verified"><saml:AttributeValue>${opts.emailVerified ?? true ? "true" : "false"}</saml:AttributeValue></saml:Attribute>` +
    `</saml:AttributeStatement>` +
    `</saml:Assertion>`;

  // Canonical assertion without Signature for enveloped-signature digest
  const unsignedAssertion = `${assertionStart}${assertionIssuer}${assertionBody}`;
  const sigBlock = buildRsaSha256SignatureBlock(unsignedAssertion, assertionId, certB64, keyPem);
  const signedAssertion = `${assertionStart}${assertionIssuer}${sigBlock}${assertionBody}`;

  return (
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${escapeXml(opts.recipient)}" ID="${escapeXml(responseId)}" InResponseTo="${escapeXml(opts.inResponseTo)}" IssueInstant="${issueInstant}" Version="2.0">` +
    `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${escapeXml(opts.issuer)}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    signedAssertion +
    `</samlp:Response>`
  );
}

export function buildSignedLogoutRequestPost(opts: {
  id?: string;
  issuer: string;
  destination: string;
  nameId: string;
  sessionIndex?: string;
  certB64?: string;
  privateKeyPem?: string;
  now?: Date;
}): string {
  const now = opts.now ?? new Date();
  const issueInstant = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const id = opts.id ?? `_slo_${crypto.randomUUID().replace(/-/g, "")}`;
  const certB64 = opts.certB64 ?? TEST_IDP_CERT_B64;
  const keyPem = opts.privateKeyPem ?? TEST_IDP_KEY_PEM;

  const head = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="${escapeXml(opts.destination)}" ID="${escapeXml(id)}" IssueInstant="${issueInstant}" Version="2.0">`;
  const issuerEl = `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${escapeXml(opts.issuer)}</saml:Issuer>`;
  const tail =
    `<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeXml(opts.nameId)}</saml:NameID>` +
    (opts.sessionIndex ? `<samlp:SessionIndex>${escapeXml(opts.sessionIndex)}</samlp:SessionIndex>` : "") +
    `</samlp:LogoutRequest>`;

  const unsigned = `${head}${issuerEl}${tail}`;
  const sigBlock = buildRsaSha256SignatureBlock(unsigned, id, certB64, keyPem);
  return `${head}${issuerEl}${sigBlock}${tail}`;
}

export function buildSignedLogoutRequestRedirectQuery(opts: {
  id?: string;
  issuer: string;
  destination: string;
  nameId: string;
  relayState?: string;
  sessionIndex?: string;
  privateKeyPem?: string;
  now?: Date;
}): string {
  const now = opts.now ?? new Date();
  const issueInstant = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const id = opts.id ?? `_slo_${crypto.randomUUID().replace(/-/g, "")}`;
  const keyPem = opts.privateKeyPem ?? TEST_IDP_KEY_PEM;

  const xml =
    `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(id)}" Version="2.0" IssueInstant="${issueInstant}" Destination="${escapeXml(opts.destination)}">` +
    `<saml:Issuer>${escapeXml(opts.issuer)}</saml:Issuer>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeXml(opts.nameId)}</saml:NameID>` +
    (opts.sessionIndex ? `<samlp:SessionIndex>${escapeXml(opts.sessionIndex)}</samlp:SessionIndex>` : "") +
    `</samlp:LogoutRequest>`;

  const samlRequestB64 = deflateSamlRedirect(xml);
  const sigAlg = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
  const parts = [`SAMLRequest=${encodeURIComponent(samlRequestB64)}`];
  if (opts.relayState !== undefined) {
    parts.push(`RelayState=${encodeURIComponent(opts.relayState)}`);
  }
  parts.push(`SigAlg=${encodeURIComponent(sigAlg)}`);
  const signedQuery = parts.join("&");

  const signer = createSign("RSA-SHA256");
  signer.update(signedQuery, "utf8");
  const sigB64 = signer.sign(createPrivateKey(keyPem), "base64");
  return `${signedQuery}&Signature=${encodeURIComponent(sigB64)}`;
}

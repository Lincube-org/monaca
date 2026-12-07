import type { VerifiedToken, Verifier, VerifierOptions, VerifyExpectations } from "@monaca/core";
import type { createMonacaClient } from "@monaca/sdk";
import type { HttpClient } from "./http.ts";

export interface SdkCapabilities {
  available: boolean;
  createMonacaClient?: typeof createMonacaClient;
  signClientAssertion?: (opts: Record<string, unknown>) => Promise<string>;
  exchangeAgentToken?: (opts: Record<string, unknown>) => Promise<Record<string, unknown>>;
  error?: string;
}

export interface CoreVerifierLike {
  setKeys(issuer: string, jwksJson: string): void;
  verifyAccessToken(token: string, expect: VerifyExpectations): VerifiedToken;
  setRevokedGrants?: (grantIds: string[]) => void;
}

export interface CoreAuthorizerLike {
  setPolicies?(policies: string): void;
  setEntities?(entitiesJson: string): void;
  isAuthorized?(requestJson: string): boolean | Record<string, unknown>;
}

export interface CoreCapabilities {
  available: boolean;
  version?: () => string;
  scopeSatisfies?: (granted: string[], required: string[]) => boolean;
  Verifier?: new (opts?: VerifierOptions | null) => CoreVerifierLike;
  Authorizer?: new (...args: unknown[]) => CoreAuthorizerLike;
  hasRevokedGrantsMethod: boolean;
  hasAuthorizer: boolean;
  error?: string;
}

export interface Capabilities {
  sdk: SdkCapabilities;
  core: CoreCapabilities;
}

export async function loadCapabilities(): Promise<Capabilities> {
  let sdk: SdkCapabilities = { available: false };
  try {
    const sdkMod = (await import("@monaca/sdk")) as Record<string, unknown>;
    sdk = {
      available: typeof sdkMod.createMonacaClient === "function",
      createMonacaClient: sdkMod.createMonacaClient as typeof createMonacaClient | undefined,
      signClientAssertion:
        typeof sdkMod.signClientAssertion === "function"
          ? (sdkMod.signClientAssertion as SdkCapabilities["signClientAssertion"])
          : undefined,
      exchangeAgentToken:
        typeof sdkMod.exchangeAgentToken === "function"
          ? (sdkMod.exchangeAgentToken as SdkCapabilities["exchangeAgentToken"])
          : undefined,
    };
  } catch (err) {
    sdk = {
      available: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  let core: CoreCapabilities = {
    available: false,
    hasRevokedGrantsMethod: false,
    hasAuthorizer: false,
  };
  try {
    const coreMod = (await import("@monaca/core")) as Record<string, unknown>;
    const VerifierCtor = coreMod.Verifier as (new (opts?: VerifierOptions | null) => Verifier) | undefined;
    const proto = VerifierCtor?.prototype as Record<string, unknown> | undefined;
    const AuthorizerCtor = coreMod.Authorizer as CoreCapabilities["Authorizer"] | undefined;
    core = {
      available: typeof VerifierCtor === "function" && typeof coreMod.scopeSatisfies === "function",
      version: typeof coreMod.version === "function" ? (coreMod.version as () => string) : undefined,
      scopeSatisfies:
        typeof coreMod.scopeSatisfies === "function"
          ? (coreMod.scopeSatisfies as (g: string[], r: string[]) => boolean)
          : undefined,
      Verifier: VerifierCtor as CoreCapabilities["Verifier"],
      Authorizer: typeof AuthorizerCtor === "function" ? AuthorizerCtor : undefined,
      hasRevokedGrantsMethod: typeof proto?.setRevokedGrants === "function",
      hasAuthorizer: typeof AuthorizerCtor === "function",
    };
  } catch (err) {
    core = {
      available: false,
      hasRevokedGrantsMethod: false,
      hasAuthorizer: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  return { sdk, core };
}

export interface ServerSurfaceProbe {
  hasGatewayBff: boolean;
  hasMcpDemo: boolean;
  hasReadyz: boolean;
  hasInternalMail: boolean;
}

export async function probeServerCapabilities(
  http: HttpClient,
  internalSecret?: string,
): Promise<ServerSurfaceProbe> {
  const [bffRes, mcpRes, readyRes, mailRes] = await Promise.all([
    http.get("/bff/session").catch(() => null),
    http.get("/.well-known/oauth-protected-resource/mcp/demo").catch(() => null),
    http.get("/readyz").catch(() => null),
    internalSecret
      ? http
          .get("/internal/mail?tenant=demo&to=probe@example.invalid&purpose=sign_up", {
            headers: { "x-monaca-internal-secret": internalSecret },
          })
          .catch(() => null)
      : Promise.resolve(null),
  ]);

  return {
    hasGatewayBff: bffRes !== null && bffRes.status !== 404,
    hasMcpDemo: mcpRes !== null && mcpRes.status === 200,
    hasReadyz: readyRes !== null && readyRes.status !== 404,
    hasInternalMail: mailRes !== null && mailRes.status !== 404,
  };
}

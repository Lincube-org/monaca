import {
  decodeModuleBase64,
  loadModuleVerificationKey,
  MODULE_CAPABILITY_VERSION,
  validateCapability,
  type ModuleCapability,
} from "@monaca/kernel";

export interface ModuleSigningKey {
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
}

/** Signing material stays in the trusted gateway process. Workers receive SPKI public keys. */
export async function loadModuleSigningKey(encoded: string, encodedPublic: string): Promise<ModuleSigningKey> {
  try {
    const bytes = decodeModuleBase64(encoded);
    const privateKey = await crypto.subtle.importKey("pkcs8", bytes, "Ed25519", false, ["sign"]);
    const publicKey = await loadModuleVerificationKey(encodedPublic);
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signature = await crypto.subtle.sign("Ed25519", privateKey, challenge);
    if (!await crypto.subtle.verify("Ed25519", publicKey, signature, challenge)) {
      throw new Error("Ed25519 public and private keys do not match");
    }
    return { privateKey, publicKey };
  } catch {
    throw new Error("module signing key pair must be matching base64url Ed25519 PKCS8 and SPKI keys");
  }
}

export async function signModuleCapability(payload: ModuleCapability, privateKey: CryptoKey): Promise<string> {
  validateCapability(payload);
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const message = `${MODULE_CAPABILITY_VERSION}.${body}`;
  const signature = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(message));
  return `${message}.${Buffer.from(signature).toString("base64url")}`;
}

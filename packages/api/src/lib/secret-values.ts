/**
 * A project secret's value at rest: AES-GCM with PROJECT_SECRETS_KEY. The project and name are
 * bound into it, so a stored value moved to another project's or another secret's row cannot be read.
 */
import type { Env } from "../types";

type KeyEnv = Pick<Env, "PROJECT_SECRETS_KEY">;

async function aesKey(env: KeyEnv): Promise<CryptoKey> {
  if (!env.PROJECT_SECRETS_KEY) throw new Error("PROJECT_SECRETS_KEY is not configured");
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.PROJECT_SECRETS_KEY));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

const b64 = (bytes: Uint8Array) => btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const boundTo = (projectId: string, name: string) => new TextEncoder().encode(`${projectId}:${name}`);

/** "v1:<iv>:<ciphertext>", base64. */
export async function encryptValue(env: KeyEnv, projectId: string, name: string, plain: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: boundTo(projectId, name) }, await aesKey(env), new TextEncoder().encode(plain));
  return `v1:${b64(iv)}:${b64(new Uint8Array(ct))}`;
}

export async function decryptValue(env: KeyEnv, projectId: string, name: string, stored: string): Promise<string> {
  const [v, iv, ct] = stored.split(":");
  if (v !== "v1" || !iv || !ct) throw new Error("Unknown secret format");
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv), additionalData: boundTo(projectId, name) }, await aesKey(env), unb64(ct));
  return new TextDecoder().decode(pt);
}

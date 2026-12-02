/**
 * The pure parts of personal keys for the `sa` command line tool (routes/cli-auth.ts holds the routes).
 *
 * Signing in follows OAuth 2.0 for native apps (RFC 8252) with PKCE (RFC 7636): the tool listens on
 * 127.0.0.1, opens the admin UI's approval page, and the person allows it there. The page asks the API
 * for a one-time CODE (60 seconds, bound to the tool's PKCE challenge) and sends it back to the tool's
 * loopback address. The tool trades code + verifier for a KEY. The code is a signed value, not a row:
 * nothing is stored until the key is made, and the key's `code_id` column makes a code work once.
 *
 * The key is `sak_` + 43 characters of base64url (256 bits). Only its SHA-256 is stored.
 */

const enc = new TextEncoder();

export const KEY_PREFIX = "sak_";
export const KEY_TTL_DAYS = 90;
export const CODE_TTL_S = 60;
const KEY_BODY = /^[A-Za-z0-9_-]{43}$/;
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9\-._~]{43,128}$/;
const STATE = /^[A-Za-z0-9_-]{16,128}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const toB64url = (bytes: Uint8Array): string => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const fromB64url = (text: string): Uint8Array<ArrayBuffer> | null => {
  try {
    const padded = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
};

const sha256 = async (text: string): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));

/** A fresh key and the first characters of it that a list may show. */
export function newKey(): { key: string; prefix: string } {
  const key = KEY_PREFIX + toB64url(crypto.getRandomValues(new Uint8Array(32)));
  return { key, prefix: key.slice(0, 12) };
}

export const looksLikeKey = (value: string): boolean => value.startsWith(KEY_PREFIX) && KEY_BODY.test(value.slice(KEY_PREFIX.length));

/** What is stored of a key: its SHA-256, in hex. */
export async function hashKey(key: string): Promise<string> {
  return [...(await sha256(key))].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The PKCE challenge for a verifier (S256). */
export async function challengeOf(verifier: string): Promise<string> {
  return toB64url(await sha256(verifier));
}

export const isChallenge = (v: unknown): v is string => typeof v === "string" && CHALLENGE.test(v);
export const isVerifier = (v: unknown): v is string => typeof v === "string" && VERIFIER.test(v);
export const isState = (v: unknown): v is string => typeof v === "string" && STATE.test(v);

/**
 * The address the tool listens on: exactly `http://127.0.0.1:<port>/callback`. Nothing else may receive a
 * code, or a page could send one to itself.
 */
export function isLoopbackRedirect(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 100) return false;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return false;
  }
  const port = Number(u.port);
  return (
    u.protocol === "http:" && u.hostname === "127.0.0.1" && Number.isInteger(port) && port >= 1024 && port <= 65535 &&
    u.pathname === "/callback" && u.search === "" && u.hash === "" && !u.username && !u.password && value === `http://127.0.0.1:${port}/callback`
  );
}

/** What a person may call a key: printable text, trimmed, at most 80 characters; "sa" when empty. */
export function keyName(value: unknown): string {
  const text = typeof value === "string" ? value.replace(/[^\x20-\x7E]/g, "").trim().slice(0, 80) : "";
  return text || "sa";
}

export interface CodeClaims {
  /** The person who allowed it. */
  u: string;
  /** The tool's PKCE challenge. */
  c: string;
  /** This code's id: the key's `code_id`, so it makes one key at most. */
  j: string;
  /** Expiry, in seconds since 1970. */
  x: number;
  /** What the key will be called. */
  n: string;
}

/** The signing key for codes: derived from the worker's secret, so it signs nothing else the secret signs. */
async function codeKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  const master = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const derived = await crypto.subtle.sign("HMAC", master, enc.encode("sa-cli-code/v1"));
  return crypto.subtle.importKey("raw", derived, { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

export async function signCode(secret: string, claims: CodeClaims): Promise<string> {
  const payload = toB64url(enc.encode(JSON.stringify(claims)));
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await codeKey(secret, "sign"), enc.encode(payload)));
  return `v1.${payload}.${toB64url(sig)}`;
}

/** The claims of a code that is ours and has not expired, or null. */
export async function openCode(secret: string, code: unknown, nowSeconds: number): Promise<CodeClaims | null> {
  if (typeof code !== "string" || code.length > 1000) return null;
  const [version, payload, sig, extra] = code.split(".");
  if (version !== "v1" || !payload || !sig || extra !== undefined) return null;
  const sigBytes = fromB64url(sig);
  if (!sigBytes) return null;
  if (!(await crypto.subtle.verify("HMAC", await codeKey(secret, "verify"), sigBytes, enc.encode(payload)))) return null;
  const raw = fromB64url(payload);
  if (!raw) return null;
  let claims: Partial<CodeClaims>;
  try {
    claims = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return null;
  }
  if (typeof claims.u !== "string" || !UUID.test(claims.u) || !isChallenge(claims.c) || typeof claims.j !== "string" || !UUID.test(claims.j) ||
    typeof claims.x !== "number" || typeof claims.n !== "string") return null;
  if (claims.x <= nowSeconds) return null;
  return claims as CodeClaims;
}

/** Whether two strings are equal, taking the same time whatever they hold. */
export function sameText(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** When a key made now expires. */
export const expiryFrom = (now: Date): Date => new Date(now.getTime() + KEY_TTL_DAYS * 86_400_000);

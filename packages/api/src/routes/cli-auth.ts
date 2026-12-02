/**
 * Personal keys for the `sa` command line tool.
 *
 *   POST /auth/cli/approve   a signed-in person allows the tool       → { redirect }  (the tool's loopback address, with a one-time code)
 *   POST /auth/cli/exchange  the tool trades the code for a key       → { key, ... }  (shown once)
 *   POST /auth/cli/token     the tool trades its key for an access token → { token, expiresIn }
 *   GET  /auth/cli/keys      my keys                                  → [{ id, name, prefix, ... }]
 *   DELETE /auth/cli/keys/:id  revoke one of mine
 *
 * A key acts as its owner and nothing more. The access token it buys is the same 15-minute kind a login makes, so
 * every route and the relay take it as they take a browser's; and since the API reads the person's role from the
 * database on every request (middleware/auth.ts), the key holds no more than its owner holds now. A deactivated
 * account's keys stop working at once. Tokens made here carry no `sid`, like the SDK's (routes/sdk-auth.ts): there is
 * no refresh family to end, and the key is what is revoked.
 *
 * Only a person who signed in themselves, in a browser, can make a key: `approve` refuses a token that came from a key
 * or from the SDK exchange, so a key cannot make more keys. A key survives a browser sign-out (that is the point of a
 * key); revoke it with `sa keys revoke`, or here.
 *
 * Design: AUTH for the CLI, docs in the engine repo (backend/docs/CLI-SA-DESIGN.md).
 */

import { Hono } from "hono";
import { and, desc, eq, isNull } from "drizzle-orm";
import { personKeys, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware } from "../middleware/auth";
import { mintAccessToken, ACCESS_TOKEN_TTL } from "../lib/access-token";
import { MissingOrgSecretError } from "../lib/org-secrets";
import {
  CODE_TTL_S, challengeOf, expiryFrom, hashKey, isChallenge, isLoopbackRedirect, isState, isVerifier, keyName, looksLikeKey,
  newKey, openCode, sameText, signCode,
} from "../lib/cli-keys";

const cliAuth = new Hono<{ Bindings: Env; Variables: AppVariables }>();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** The key's last-used time is rewritten at most this often. */
const TOUCH_EVERY_MS = 10 * 60_000;

const bearer = (header: string | undefined): string => (header?.startsWith("Bearer ") ? header.slice(7).trim() : "");

/** The one answer for every reason a key is not accepted, so nothing says which part was wrong. */
const refused = (c: any) => c.json({ error: "This key is not valid. Sign in again with `sa login`." }, 401);

cliAuth.post("/approve", authMiddleware, async (c) => {
  // A person who signed in themselves: not a key's token (no session), not the SDK's (always a member).
  if (!c.get("sessionId") || c.get("tokenSource") !== "app") {
    return c.json({ error: "Sign in with your own account in the browser to allow the tool." }, 403);
  }
  const body = await c.req.json<Record<string, unknown>>().catch(() => null);
  if (!isChallenge(body?.code_challenge)) return c.json({ error: "code_challenge is not valid" }, 400);
  if (!isLoopbackRedirect(body?.redirect_uri)) return c.json({ error: "redirect_uri must be http://127.0.0.1:<port>/callback" }, 400);
  if (!isState(body?.state)) return c.json({ error: "state is not valid" }, 400);

  const code = await signCode(c.env.JWT_SECRET, {
    u: c.get("userId"),
    c: body.code_challenge as string,
    j: crypto.randomUUID(),
    x: Math.floor(Date.now() / 1000) + CODE_TTL_S,
    n: keyName(body?.name),
  });
  const redirect = `${body.redirect_uri as string}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(body.state as string)}`;
  console.log(`[cli-auth] approved by user=${c.get("userId")}`);
  return c.json({ redirect });
});

cliAuth.post("/exchange", async (c) => {
  const body = await c.req.json<{ code?: unknown; code_verifier?: unknown }>().catch(() => null);
  const claims = await openCode(c.env.JWT_SECRET, body?.code, Math.floor(Date.now() / 1000));
  if (!claims || !isVerifier(body?.code_verifier)) return c.json({ error: "This sign-in is not valid or has expired. Run `sa login` again." }, 400);
  if (!sameText(await challengeOf(body.code_verifier as string), claims.c)) {
    return c.json({ error: "This sign-in is not valid or has expired. Run `sa login` again." }, 400);
  }

  const db = c.get("db");
  const [user] = await db
    .select({ id: users.id, email: users.email, name: users.name, orgId: users.orgId, role: users.role, isActive: users.isActive })
    .from(users)
    .where(eq(users.id, claims.u))
    .limit(1);
  if (!user || !user.isActive) return c.json({ error: "This account cannot make keys." }, 403);

  const { key, prefix } = newKey();
  const expiresAt = expiryFrom(new Date());
  let row: { id: string };
  try {
    [row] = await db
      .insert(personKeys)
      .values({ userId: user.id, orgId: user.orgId, name: claims.n, keyPrefix: prefix, keyHash: await hashKey(key), codeId: claims.j, expiresAt })
      .returning({ id: personKeys.id });
  } catch (err) {
    // A code makes one key at most: the second try finds its id taken. The driver wraps the database's error, so look in both places.
    const e = err as { code?: string; cause?: { code?: string } };
    if (e?.code === "23505" || e?.cause?.code === "23505") return c.json({ error: "This sign-in was already used. Run `sa login` again." }, 400);
    throw err;
  }
  console.log(`[cli-auth] key made user=${user.id} key=${row.id}`);
  return c.json({ key, id: row.id, expiresAt: expiresAt.toISOString(), user: { id: user.id, email: user.email, name: user.name, role: user.role, orgId: user.orgId } });
});

cliAuth.post("/token", async (c) => {
  const key = bearer(c.req.header("Authorization"));
  if (!looksLikeKey(key)) return refused(c);
  const db = c.get("db");
  const [found] = await db
    .select({
      id: personKeys.id, expiresAt: personKeys.expiresAt, revokedAt: personKeys.revokedAt, lastUsedAt: personKeys.lastUsedAt,
      userId: users.id, email: users.email, name: users.name, orgId: users.orgId, role: users.role, isActive: users.isActive,
    })
    .from(personKeys)
    .innerJoin(users, eq(users.id, personKeys.userId))
    .where(eq(personKeys.keyHash, await hashKey(key)))
    .limit(1);
  if (!found || found.revokedAt || found.expiresAt.getTime() <= Date.now() || !found.isActive) return refused(c);

  let token: string;
  try {
    token = await mintAccessToken({ id: found.userId, orgId: found.orgId, role: found.role }, c.env.JWT_SECRETS);
  } catch (err) {
    if (err instanceof MissingOrgSecretError) return c.json({ error: "Sign-in is unavailable for this organization." }, 503);
    throw err;
  }

  if (!found.lastUsedAt || Date.now() - found.lastUsedAt.getTime() > TOUCH_EVERY_MS) {
    const touch = db.update(personKeys).set({ lastUsedAt: new Date() }).where(eq(personKeys.id, found.id)).then(() => undefined, () => undefined);
    try { c.executionCtx.waitUntil(touch); } catch { await touch; }
  }
  return c.json({ token, expiresIn: ACCESS_TOKEN_TTL, user: { id: found.userId, email: found.email, name: found.name, role: found.role, orgId: found.orgId } });
});

cliAuth.get("/keys", authMiddleware, async (c) => {
  const rows = await c.get("db")
    .select({
      id: personKeys.id, name: personKeys.name, prefix: personKeys.keyPrefix, createdAt: personKeys.createdAt,
      expiresAt: personKeys.expiresAt, lastUsedAt: personKeys.lastUsedAt, revokedAt: personKeys.revokedAt,
    })
    .from(personKeys)
    .where(eq(personKeys.userId, c.get("userId")))
    .orderBy(desc(personKeys.createdAt));
  return c.json(rows);
});

cliAuth.delete("/keys/:id", authMiddleware, async (c) => {
  const id = c.req.param("id");
  if (!UUID.test(id)) return c.json({ error: "Not found" }, 404);
  const revoked = await c.get("db")
    .update(personKeys)
    .set({ revokedAt: new Date() })
    .where(and(eq(personKeys.id, id), eq(personKeys.userId, c.get("userId")), isNull(personKeys.revokedAt)))
    .returning({ id: personKeys.id });
  if (!revoked.length) return c.json({ error: "Not found" }, 404);
  console.log(`[cli-auth] key revoked user=${c.get("userId")} key=${id}`);
  return c.json({ revoked: true });
});

export default cliAuth;

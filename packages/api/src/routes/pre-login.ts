import { type Context, Hono } from "hono";
import { and, eq, sql } from "drizzle-orm";
import { organizations, ssoConfigs, users } from "../db/schema";
import type { Database } from "../db";
import type { Env, AppVariables } from "../types";
import { errorInfo, withDbRetry } from "../lib/db-retry";
import { lockScope, lockedFor } from "../lib/login-lock";
import { passwordLoginUsers, ssoRequiredFor, ssoRequiredOrgs } from "../lib/sso-required";

/**
 * What a sign-in page asks before anyone has signed in. Mounted at /auth, with no
 * login: anyone can call these, so they return only what is listed here.
 */
const preLogin = new Hono<{ Bindings: Env; Variables: AppVariables }>();

preLogin.onError((err, c) => {
  console.error(JSON.stringify({ ev: "pre_login_failed", path: c.req.path, error: errorInfo(err) }));
  return c.json({ error: "Sign-in is temporarily unavailable. Please try again." }, 503);
});

/** An org by slug (exact, as login matches it), and its SSO: on, and the email domains that must use it. */
async function orgBySlug(db: Database, slug: string) {
  const [org] = await withDbRetry("pre-login:org", () =>
    db
      .select({
        id: organizations.id,
        name: organizations.name,
        slug: organizations.slug,
        icon: organizations.icon,
        ssoId: ssoConfigs.id,
        ssoDomains: ssoConfigs.ssoRequiredDomains,
      })
      .from(organizations)
      .leftJoin(ssoConfigs, and(eq(ssoConfigs.orgId, organizations.id), eq(ssoConfigs.isActive, true)))
      .where(eq(organizations.slug, slug))
      .limit(1)
  );
  return org;
}

/** The email and org slug a page sent, or the response to send instead. Limited per IP, each route on its own. */
async function readEmail(c: Context<{ Bindings: Env; Variables: AppVariables }>, route: string) {
  const { success } = await c.env.CHECK_EMAIL_LIMITER.limit({ key: `${route}:${c.req.header("CF-Connecting-IP") ?? "unknown"}` });
  if (!success) return { ok: false as const, response: c.json({ error: "Too many attempts. Try again in a minute." }, 429) };

  const body = await c.req.json<{ email?: unknown; orgSlug?: unknown }>().catch(() => null);
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  const orgSlug = typeof body?.orgSlug === "string" ? body.orgSlug : "";
  if (!email) return { ok: false as const, response: c.json({ error: "email is required" }, 400) };
  if (email.length > 255 || !email.includes("@")) return { ok: false as const, response: c.json({ error: "Invalid email" }, 400) };
  return { ok: true as const, email, orgSlug };
}

/** GET /auth/org?slug=acme → { name, slug, icon, ssoEnabled } */
preLogin.get("/org", async (c) => {
  const slug = c.req.query("slug");
  if (!slug) return c.json({ error: "slug is required" }, 400);
  const org = await orgBySlug(c.get("db"), slug);
  if (!org) return c.json({ error: "Organization not found" }, 404);
  return c.json({ name: org.name, slug: org.slug, icon: org.icon, ssoEnabled: org.ssoId !== null });
});

/**
 * POST /auth/check-email { email, orgSlug } → { exists, methods: ("password" | "sso")[] }
 *
 * Whether the email is an active user of that org, and how they sign in. It does tell a
 * caller who is in an org, so it is limited per IP and never mentions other orgs. A POST
 * keeps the email out of URLs and request logs.
 *
 * `methods` is every way this email can sign in: both, when the org has SSO on without
 * requiring it for the email's domain and the user has a password. `exists: false` with
 * "sso": their first SSO sign-in creates the account.
 */
preLogin.post("/check-email", async (c) => {
  const read = await readEmail(c, "check-email");
  if (!read.ok) return read.response;
  const { email, orgSlug } = read;
  if (!orgSlug) return c.json({ error: "orgSlug is required" }, 400);

  const db = c.get("db");
  const org = await orgBySlug(db, orgSlug);
  if (!org) return c.json({ error: "Organization not found" }, 404);

  const [user] = await withDbRetry("pre-login:user", () =>
    db
      .select({ hasPassword: sql<boolean>`${users.passwordHash} is not null` })
      .from(users)
      .where(and(eq(users.orgId, org.id), sql`lower(${users.email}) = ${email}`, eq(users.isActive, true)))
      .limit(1)
  );

  const ssoOn = org.ssoId !== null;
  const methods: ("password" | "sso")[] = [];
  if (user?.hasPassword && !(ssoOn && ssoRequiredFor(org.ssoDomains, email))) methods.push("password");
  if (ssoOn) methods.push("sso");
  return c.json({ exists: !!user, methods });
});

/**
 * POST /auth/login-status { email, orgSlug? } → { locked, retryAfterSeconds: number | null }
 *
 * Whether too many wrong passwords have locked this email (lib/login-lock.ts): in that org,
 * or without orgSlug in every org it can use a password in, as POST /auth/login counts them.
 * It never says which orgs. For the page to show; login checks the lock itself.
 */
preLogin.post("/login-status", async (c) => {
  const read = await readEmail(c, "login-status");
  if (!read.ok) return read.response;
  const { email, orgSlug } = read;
  const db = c.get("db");

  let scopes: string[];
  if (orgSlug) {
    const org = await orgBySlug(db, orgSlug);
    if (!org) return c.json({ error: "Organization not found" }, 404);
    scopes = [lockScope(org.id)];
  } else {
    const matched = await withDbRetry("pre-login:orgs-of-email", () =>
      db.select({ orgId: users.orgId }).from(users).where(and(sql`lower(${users.email}) = ${email}`, eq(users.isActive, true)))
    );
    const ssoOnly = await ssoRequiredOrgs(db, matched.flatMap((u) => u.orgId ?? []), email);
    const { users: withPassword, ssoRequired } = passwordLoginUsers(matched, ssoOnly);
    if (ssoRequired) return c.json({ locked: false, retryAfterSeconds: null });
    scopes = withPassword.length ? withPassword.map((u) => lockScope(u.orgId)) : [lockScope(null)];
  }

  const retryAfterSeconds = await lockedFor(db, email, scopes);
  return c.json({ locked: retryAfterSeconds !== null, retryAfterSeconds });
});

export default preLogin;

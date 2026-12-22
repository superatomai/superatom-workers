import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableName, type SQL, type Table } from "drizzle-orm";
import { PgDialect } from "drizzle-orm/pg-core";
import preLoginRouter from "../../../src/routes/pre-login";

const ACME = { id: "org-1", name: "Acme", slug: "acme", icon: "https://x/icon.png", ssoId: null as string | null, ssoDomains: null as string[] | null };
const SSO = { ...ACME, ssoId: "sso-1" };

function setup(rows: Record<string, any[]>, allowed = true) {
  const wheres: Record<string, { sql: string; params: unknown[] }> = {};
  const keys: string[] = [];
  const db = {
    select: () => ({
      from: (table: Table) => {
        const name = getTableName(table);
        const query: any = { then: (ok: any, fail: any) => Promise.resolve(rows[name] ?? []).then(ok, fail) };
        query.leftJoin = query.limit = () => query;
        query.where = (cond: SQL) => { wheres[name] = new PgDialect().sqlToQuery(cond); return query; };
        return query;
      },
    }),
  };
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", db); await next(); });
  app.route("/auth", preLoginRouter);
  const env = { CHECK_EMAIL_LIMITER: { limit: async ({ key }: { key: string }) => { keys.push(key); return { success: allowed }; } } };
  return {
    wheres,
    keys,
    org: (query: string) => app.request(`/auth/org${query}`, {}, env),
    check: (body: unknown, route = "check-email") =>
      app.request(`/auth/${route}`, { method: "POST", headers: { "CF-Connecting-IP": "1.2.3.4" }, body: JSON.stringify(body) }, env),
  };
}

const ask = { email: "Jane@Acme.com", orgSlug: "acme" };

describe("org details before sign-in", () => {
  it("returns only the public fields", async () => {
    const res = await setup({ organizations: [ACME] }).org("?slug=acme");
    assert.deepEqual(await res.json(), { name: "Acme", slug: "acme", icon: ACME.icon, ssoEnabled: false });
    const sso = await setup({ organizations: [{ ...SSO, ssoDomains: ["acme.com"] }] }).org("?slug=acme");
    assert.deepEqual(await sso.json(), { name: "Acme", slug: "acme", icon: ACME.icon, ssoEnabled: true });
  });

  it("400 without a slug, 404 for an unknown one", async () => {
    assert.equal((await setup({}).org("")).status, 400);
    assert.equal((await setup({}).org("?slug=nope")).status, 404);
  });
});

describe("check email", () => {
  const answer = async (org: typeof ACME, users: any[]) => (await setup({ organizations: [org], users }).check(ask)).json();

  it("says whether they are in the org and how they sign in", async () => {
    assert.deepEqual(await answer(ACME, [{ hasPassword: true }]), { exists: true, methods: ["password"] });
    assert.deepEqual(await answer(ACME, [{ hasPassword: false }]), { exists: true, methods: [] });
    assert.deepEqual(await answer(ACME, []), { exists: false, methods: [] });
    assert.deepEqual(await answer(SSO, [{ hasPassword: true }]), { exists: true, methods: ["password", "sso"] });
    assert.deepEqual(await answer(SSO, [{ hasPassword: false }]), { exists: true, methods: ["sso"] });
    assert.deepEqual(await answer(SSO, []), { exists: false, methods: ["sso"] });
    assert.deepEqual(await answer({ ...SSO, ssoDomains: ["acme.com"] }, [{ hasPassword: true }]), { exists: true, methods: ["sso"] });
    assert.deepEqual(await answer({ ...SSO, ssoDomains: ["acme.com"] }, []), { exists: false, methods: ["sso"] });
  });

  it("looks only at active users of that org, whatever the email's case", async () => {
    const t = setup({ organizations: [ACME], users: [] });
    await t.check(ask);
    assert.match(t.wheres.users.sql, /"org_id" = .*lower\("users"\."email"\) = .*"is_active" = /);
    assert.deepEqual(t.wheres.users.params, ["org-1", "jane@acme.com", true]);
  });

  it("refuses a bad request and an unknown org", async () => {
    const t = setup({});
    for (const body of [null, {}, { email: "jane@acme.com" }, { orgSlug: "acme" }, { email: 5, orgSlug: "acme" }, { email: "jane", orgSlug: "acme" }]) {
      assert.equal((await t.check(body)).status, 400, JSON.stringify(body));
    }
    assert.equal((await t.check(ask)).status, 404);
  });

  it("is limited per IP, before any lookup", async () => {
    const t = setup({ organizations: [ACME] }, false);
    assert.equal((await t.check(ask)).status, 429);
    assert.deepEqual(t.keys, ["check-email:1.2.3.4"]);
    assert.deepEqual(t.wheres, {});
  });
});

describe("login status", () => {
  const status = async (rows: Record<string, any[]>, body: unknown) => (await setup(rows).check(body, "login-status")).json();
  const lock = { retryAfterSeconds: 700 };

  it("in one org", async () => {
    assert.deepEqual(await status({ organizations: [ACME], login_attempts: [lock] }, ask), { locked: true, retryAfterSeconds: 700 });
    assert.deepEqual(await status({ organizations: [ACME] }, ask), { locked: false, retryAfterSeconds: null });
    assert.equal((await setup({}).check(ask, "login-status")).status, 404);
  });

  it("without an org: locked only when every org of the email is", async () => {
    const email = { email: "jane@acme.com" };
    const both = [{ orgId: "org-1" }, { orgId: "org-2" }];
    assert.deepEqual(await status({ users: both, login_attempts: [lock] }, email), { locked: false, retryAfterSeconds: null });
    assert.deepEqual(await status({ users: both, login_attempts: [lock, { retryAfterSeconds: 60 }] }, email), { locked: true, retryAfterSeconds: 60 });
    // An org that takes no passwords from this email is not waited for.
    assert.deepEqual(await status({ users: both, sso_configs: [{ orgId: "org-2", domains: ["acme.com"] }], login_attempts: [lock] }, email), { locked: true, retryAfterSeconds: 700 });
    // An email nobody has answers like any other.
    assert.deepEqual(await status({ login_attempts: [lock] }, email), { locked: true, retryAfterSeconds: 700 });
  });
});

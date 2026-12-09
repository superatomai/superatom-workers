import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableName, type Table } from "drizzle-orm";
import router from "../../../src/routes/engine-email";

const MINE = "11111111-1111-4111-8111-111111111111";
const KEY = "sa_live_" + "a".repeat(32);
const mine = { Authorization: `Bearer ${KEY}`, "Content-Type": "application/json" };
const good = { recipients: ["a@client.com", "b@other.org"], subject: "Alert: stock", html: "<p>hi</p>" };

let inserted: any[] = [];
let resend: any[] = [];
const realFetch = globalThis.fetch;
beforeEach(() => {
  inserted = [];
  resend = [];
  (globalThis as any).fetch = async (url: string, init: any) => {
    resend.push({ url, body: JSON.parse(init.body) });
    return new Response(JSON.stringify({ id: "r1" }), { status: 200 });
  };
});
afterEach(() => { globalThis.fetch = realFetch; });

function ask(body: unknown, headers: Record<string, string>, rows: Record<string, any[]> = {}, env: any = {}) {
  const data: Record<string, any[]> = { api_keys: [{ orgId: null }], email_campaigns: [{ n: 0 }], ...rows };
  const db = {
    select: () => ({
      from: (table: Table) => {
        const q: any = { then: (done: any) => Promise.resolve(data[getTableName(table)] ?? []).then(done) };
        q.where = q.limit = () => q;
        return q;
      },
    }),
    insert: () => ({ values: async (v: any) => { inserted.push(v); } }),
  };
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", db); await next(); });
  app.route("/projects/:projectId/email", router);
  return app.request(`/projects/${MINE}/email`, { method: "POST", headers, body: JSON.stringify(body) },
    { SA_INTERNAL_SERVICE_TOKEN: "shared", RESEND_API_KEY: "re_test", EMAIL_FROM: "updates@superatom.ai", ...env });
}

describe("engine email", () => {
  it("sends from the platform and records who and how many, not the message", async () => {
    const res = await ask(good, mine);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { sent: 2 });
    assert.deepEqual(resend[0].body.to, ["a@client.com", "b@other.org"]);
    assert.equal(resend[0].body.subject, "Alert: stock");
    assert.equal(inserted[0].recipientCount, 2);
    assert.equal(inserted[0].bodyMarkdown, "");
    assert.ok(!JSON.stringify(inserted[0]).includes("Alert: stock") && !JSON.stringify(inserted[0]).includes("client.com"));
  });

  it("refuses the shared token, a key of another project, and no credential", async () => {
    assert.equal((await ask(good, { "X-SA-Service-Token": "shared", "Content-Type": "application/json" })).status, 403);
    assert.equal((await ask(good, mine, { api_keys: [] })).status, 403);
    assert.equal((await ask(good, { "Content-Type": "application/json" })).status, 401);
    assert.equal(resend.length, 0);
  });

  it("refuses bad input and sends nothing", async () => {
    for (const bad of [
      { ...good, recipients: [] },
      { ...good, recipients: ["not-an-address"] },
      { ...good, recipients: Array.from({ length: 51 }, (_, i) => `u${i}@x.com`) },
      { ...good, subject: "a\nBcc: x@y.com" },
      { ...good, html: "" },
    ]) assert.equal((await ask(bad, mine)).status, 400);
    assert.equal(resend.length, 0);
  });

  it("stops a project at its daily limit", async () => {
    const res = await ask(good, mine, { email_campaigns: [{ n: 499 }] });
    assert.equal(res.status, 429);
    assert.equal(resend.length, 0);
  });

  it("says so when the platform cannot send", async () => {
    assert.equal((await ask(good, mine, {}, { RESEND_API_KEY: undefined })).status, 503);
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableName, type Table } from "drizzle-orm";
import engineInfoRouter from "../../../src/routes/engine-info";

const MINE = "11111111-1111-4111-8111-111111111111";
const KEY = "sa_live_" + "a".repeat(32);

/** Answers each table with its rows; `api_keys` stands for "this key belongs to this project". */
function ask(rows: Record<string, any[]>, headers: Record<string, string>) {
  const db = {
    select: () => ({
      from: (table: Table) => {
        const query: any = { then: (done: any) => Promise.resolve(rows[getTableName(table)] ?? []).then(done) };
        query.where = query.limit = () => query;
        return query;
      },
    }),
  };
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", db); await next(); });
  app.route("/projects/:projectId/engine-info", engineInfoRouter);
  return app.request(`/projects/${MINE}/engine-info`, { headers }, { SA_INTERNAL_SERVICE_TOKEN: "shared" });
}

const known = { api_keys: [{ orgId: "org-of-key" }], projects: [{ orgId: "org-of-project" }], organizations: [{ slug: "acme" }] };
const mine = { Authorization: `Bearer ${KEY}` };

describe("engine info", () => {
  it("tells the project's engine its organization", async () => {
    const res = await ask(known, mine);
    assert.deepEqual(await res.json(), { orgId: "org-of-project", orgSlug: "acme" });
  });

  it("uses the key's organization for a client with no project row", async () => {
    const res = await ask({ ...known, projects: [] }, mine);
    assert.equal(((await res.json()) as any).orgId, "org-of-key");
  });

  it("refuses a key that is not this project's, the shared token, and no credential", async () => {
    assert.equal((await ask({ ...known, api_keys: [] }, mine)).status, 403);
    assert.equal((await ask(known, { "X-SA-Service-Token": "shared" })).status, 403);
    assert.equal((await ask(known, {})).status, 401);
  });
});

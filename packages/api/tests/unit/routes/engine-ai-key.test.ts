import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableName, type Table } from "drizzle-orm";
import router from "../../../src/routes/engine-ai-key";
import { encryptValue } from "../../../src/lib/secret-values";
import { aiKeyError } from "../../../src/lib/project-ai-key";

const MINE = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const KEY = "sa_live_" + "a".repeat(32);
const env = { PROJECT_SECRETS_KEY: "test-secrets-key", SA_INTERNAL_SERVICE_TOKEN: "shared" };
const mine = { Authorization: `Bearer ${KEY}` };
const AI = "sk-prox-install-test-abcdef0123456789";

async function ask(rows: Record<string, any[]>, headers: Record<string, string>, projectId = MINE) {
  const db = {
    select: () => ({
      from: (table: Table) => {
        const q: any = { then: (done: any) => Promise.resolve(rows[getTableName(table)] ?? []).then(done) };
        q.where = q.limit = () => q;
        return q;
      },
    }),
  };
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", db); await next(); });
  app.route("/projects/:projectId/ai-key", router);
  return app.request(`/projects/${projectId}/ai-key`, { headers }, env);
}

describe("engine AI key", () => {
  it("gives a project's engine its own saved key", async () => {
    const saved = { project_ai_keys: [{ keyEnc: await encryptValue(env as any, MINE, "ai-key", AI) }], api_keys: [{ orgId: null }] };
    const res = await ask(saved, mine);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { key: AI });
    assert.equal(res.headers.get("cache-control"), "no-store");
  });

  it("says so when none is saved, and refuses a value stored for another project", async () => {
    assert.equal((await ask({ api_keys: [{ orgId: null }] }, mine)).status, 404);
    const moved = { project_ai_keys: [{ keyEnc: await encryptValue(env as any, OTHER, "ai-key", AI) }], api_keys: [{ orgId: null }] };
    assert.equal((await ask(moved, mine)).status, 500);
  });

  it("refuses the shared token, a key of another project, and no credential", async () => {
    const saved = { project_ai_keys: [{ keyEnc: await encryptValue(env as any, MINE, "ai-key", AI) }], api_keys: [{ orgId: null }] };
    assert.equal((await ask(saved, { "X-SA-Service-Token": "shared" })).status, 403);
    assert.equal((await ask({ ...saved, api_keys: [] }, mine)).status, 403);
    assert.equal((await ask(saved, {})).status, 401);
  });

  it("checks a key before saving it", () => {
    assert.equal(aiKeyError(AI), null);
    for (const bad of ["", "short", "has a space in it 1234567", 5, undefined]) assert.ok(aiKeyError(bad));
  });
});

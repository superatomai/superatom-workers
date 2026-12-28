import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import { hashApiKey } from "../../../../websocket/src/api-keys/service";
import { BUILT_IN_PROJECT_ROLES } from "../../../src/lib/project-roles";
import modelsRouter from "../../../src/routes/models";

const MINE = "11111111-1111-4111-8111-111111111111";
const THEIRS = "12121212-1212-4121-8121-121212121212";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG = "99999999-9999-4999-8999-999999999999";
const JANE = "33333333-3333-4333-8333-333333333333";
const SAM = "44444444-4444-4444-8444-444444444444";
const MY_KEY = "sa_live_" + "a".repeat(32);
const THEIR_KEY = "sa_live_" + "b".repeat(32);
const REVOKED = "sa_live_" + "d".repeat(32);
const SIGNING = "ab".repeat(32);
const PASSWORD = "hunter2-agility";

type Rows = Record<string, any[]>;

/** The `column = value` pairs of a condition. */
function wanted(condition: any): Array<[string, unknown]> {
  const flat: any[] = [];
  const walk = (x: any) => (x?.queryChunks ? x.queryChunks.forEach(walk) : flat.push(x));
  walk(condition);
  const pairs: Array<[string, unknown]> = [];
  let column: any;
  for (const x of flat) {
    if (x?.table && x?.name) column = x;
    else if (column && x && "encoder" in x) { pairs.push([column.name, x.value]); column = undefined; }
  }
  return pairs;
}

/** Rows by table. Conditions are evaluated for keys and secrets, which these tests are about. */
function fakeDb(rows: Rows) {
  const of = (t: Table) => (rows[getTableName(t)] ??= []);
  const jsKey = (t: Table, column: string) => Object.entries(getTableColumns(t)).find(([, c]) => c.name === column)![0];
  const matching = (t: Table, condition: unknown) => {
    if (!["api_keys", "ai_models", "project_user_models", "users", "projects"].includes(getTableName(t))) return of(t);
    return of(t).filter((r) => wanted(condition).every(([c, v]) => r[jsKey(t, c)] === v));
  };
  return {
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const keys = Object.entries(getTableColumns(table));
        const pick = (row: any) =>
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        let found: any[] | undefined;
        const query: any = { then: (done: any, fail: any) => Promise.resolve((found ?? of(table)).map(pick)).then(done, fail) };
        for (const step of ["limit", "leftJoin", "innerJoin", "orderBy"]) query[step] = () => query;
        query.where = (condition: unknown) => { found = matching(table, condition); return query; };
        return query;
      },
    }),
    insert: (table: Table) => ({
      values: (row: any) => {
        const push = () => { of(table).push({ ...row }); };
        return {
          then: (done: any) => { push(); return Promise.resolve().then(done); },
          onConflictDoUpdate: async ({ set }: any) => {
            const there = of(table).find((r) => r.projectId === row.projectId && r.userId === row.userId);
            if (there) Object.assign(there, set); else push();
          },
        };
      },
    }),
    update: (table: Table) => ({ set: (patch: any) => ({ where: async (condition: unknown) => { for (const r of matching(table, condition)) Object.assign(r, patch); } }) }),
    delete: (table: Table) => ({ where: async (condition: unknown) => { const gone = new Set(matching(table, condition)); rows[getTableName(table)] = of(table).filter((r) => !gone.has(r)); } }),
  };
}

let KEYS: any[] = [];
before(async () => {
  const row = async (projectId: string, key: string, isActive = true) => ({ projectId, keyHash: await hashApiKey(key), isActive, orgId: ORG });
  KEYS = [await row(MINE, MY_KEY), await row(THEIRS, THEIR_KEY), await row(MINE, REVOKED, false)];
});
const warn = console.warn;
before(() => { console.warn = () => {}; });
after(() => { console.warn = warn; });


const jane = { id: JANE, name: "Jane", email: "jane@example.invalid", role: "org_admin", roleId: null, orgId: ORG, projectScope: "all", isActive: true, sessionActive: true };
const sam = { ...jane, id: SAM, name: "Sam", role: "member" };

function project(user: Partial<typeof jane> = {}): Rows {
  return {
    projects: [{ id: MINE, orgId: ORG, answerModel: "gpt-6-luna" }],
    users: [{ ...jane, ...user }, sam, { ...jane, id: "55555555-5555-4555-8555-555555555555", orgId: OTHER_ORG }],
    api_keys: [...KEYS],
    ai_models: [
      { id: "gpt-6-luna", label: "Luna", note: null, enabled: true },
      { id: "gpt-6-sol", label: "Sol", note: "about 20x Luna", enabled: true },
      { id: "retired", label: "Old", note: null, enabled: false },
    ],
    project_user_models: [],
  };
}

const ENV = { SA_INTERNAL_SERVICE_TOKEN: "shared", JWT_SECRETS: { get: async () => SIGNING } };
const signedIn = async (claims: Record<string, unknown> = {}) =>
  ({ Authorization: `Bearer ${await new SignJWT({ userId: JANE, orgId: ORG, ...claims }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SIGNING))}` });
const engine = (key: string) => ({ Authorization: `Bearer ${key}` });

async function ask(rows: Rows, method: string, path: string, headers: Record<string, string>, body?: unknown) {
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); await next(); });
  app.route("/projects/:projectId/models", modelsRouter as any);
  const res = await app.request(`/projects/${MINE}/models${path}`, { method, headers: { "content-type": "application/json", ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) }, ENV);
  const text = await res.text();
  return { status: res.status, body: JSON.parse(text) as any, cache: res.headers.get("cache-control") };
}
const choose = async (rows: Rows, userId: string, model: string | null) => ask(rows, "PUT", `/users/${userId}`, await signedIn(), { model });

describe("choosing a user's model", () => {
  it("saves one from the list, shows it, and logs it", async () => {
    const rows = project();
    assert.equal((await choose(rows, SAM, "gpt-6-sol")).status, 200);
    const list = await ask(rows, "GET", "", await signedIn());
    assert.deepEqual(list.body.models.map((m: any) => m.id), ["gpt-6-luna", "gpt-6-sol"]);
    assert.equal(list.body.projectModel, "gpt-6-luna");
    assert.deepEqual(list.body.users, { [SAM]: "gpt-6-sol" });
    assert.deepEqual(rows.access_log.map((e) => [e.action, e.subjectId, e.after]), [["model.user_set", SAM, { model: "gpt-6-sol", kind: "answer" }]]);
  });

  it("changes it, and null gives them the project's again", async () => {
    const rows = project();
    await choose(rows, SAM, "gpt-6-sol");
    await choose(rows, SAM, "gpt-6-luna");
    assert.equal(rows.project_user_models.length, 1);
    assert.equal(rows.project_user_models[0].model, "gpt-6-luna");
    assert.equal((await choose(rows, SAM, null)).status, 200);
    assert.equal(rows.project_user_models.length, 0);
    assert.equal(rows.access_log.at(-1).action, "model.user_cleared");
  });

  it("refuses a model that is off the list or not on it, and a user of another organization", async () => {
    const rows = project();
    assert.equal((await choose(rows, SAM, "retired")).status, 400);
    assert.equal((await choose(rows, SAM, "made-up")).status, 400);
    assert.equal((await choose(rows, "55555555-5555-4555-8555-555555555555", "gpt-6-sol")).status, 404);
    assert.equal((await choose(rows, "not-an-id", "gpt-6-sol")).status, 404);
    assert.equal(rows.project_user_models.length, 0);
  });
});

describe("the analytics model", () => {
  const chooseBoth = async (rows: Rows, body: Record<string, unknown>) => ask(rows, "PUT", `/users/${SAM}`, await signedIn(), body);

  it("is kept apart from the answer model, and each is told to the engine on its own", async () => {
    const rows = project();
    assert.equal((await chooseBoth(rows, { analyticsModel: "gpt-6-sol" })).status, 200);
    let res = await ask(rows, "GET", "/engine", engine(MY_KEY));
    assert.deepEqual(res.body.users, {});
    assert.deepEqual(res.body.analyticsUsers, { [SAM]: "gpt-6-sol" });
    // choosing the answer model leaves the analytics one alone
    await chooseBoth(rows, { model: "gpt-6-luna" });
    res = await ask(rows, "GET", "/engine", engine(MY_KEY));
    assert.deepEqual(res.body.users, { [SAM]: "gpt-6-luna" });
    assert.deepEqual(res.body.analyticsUsers, { [SAM]: "gpt-6-sol" });
    assert.deepEqual(rows.access_log.map((e) => [e.action, e.after.kind]), [["model.user_set", "analytics"], ["model.user_set", "answer"]]);
  });

  it("the row goes only when both are cleared; a model off the list is refused", async () => {
    const rows = project();
    await chooseBoth(rows, { model: "gpt-6-sol", analyticsModel: "gpt-6-sol" });
    await chooseBoth(rows, { model: null });
    assert.equal(rows.project_user_models.length, 1);
    await chooseBoth(rows, { analyticsModel: null });
    assert.equal(rows.project_user_models.length, 0);
    assert.equal((await chooseBoth(rows, { analyticsModel: "nope" })).status, 400);
    assert.equal((await chooseBoth(rows, {})).status, 400);
  });
});

describe("who may choose", () => {
  const attempts = async (rows: Rows, headers: Record<string, string>) => [
    (await ask(rows, "GET", "", headers)).status,
    (await ask(rows, "PUT", `/users/${SAM}`, headers, { model: "gpt-6-sol" })).status,
  ];

  it("not a member without the permission, another organization's admin, or an SDK session", async () => {
    assert.deepEqual(await attempts(project({ role: "member" }), await signedIn()), [403, 403]);
    assert.deepEqual(await attempts(project({ orgId: OTHER_ORG }), await signedIn({ orgId: OTHER_ORG })), [403, 403]);
    assert.deepEqual(await attempts(project(), await signedIn({ src: "sdk" })), [403, 403]);
  });

  it("not an engine, whatever it holds", async () => {
    assert.deepEqual(await attempts(project(), engine(MY_KEY)), [401, 401]);
    assert.deepEqual(await attempts(project(), { "X-SA-Service-Token": "shared" }), [401, 401]);
  });

  it("the project's Admin role has the permission and its Viewer role does not", () => {
    assert.ok(BUILT_IN_PROJECT_ROLES.project_admin.includes("project.models"));
    assert.ok(!BUILT_IN_PROJECT_ROLES.project_viewer.includes("project.models"));
  });
});

describe("what the engine reads", () => {
  it("the project's model and each user's, with the project's own key", async () => {
    const rows = project();
    await choose(rows, SAM, "gpt-6-sol");
    const res = await ask(rows, "GET", "/engine", engine(MY_KEY));
    assert.equal(res.status, 200);
    assert.deepEqual(res.body, { projectModel: "gpt-6-luna", users: { [SAM]: "gpt-6-sol" }, projectAnalyticsModel: null, analyticsUsers: {}, projectEffort: null, projectAnalyticsEffort: null });
    assert.equal(res.cache, "no-store");
  });

  it("leaves out a model that was taken off the list, so the engine falls back", async () => {
    const rows = project();
    rows.project_user_models = [{ projectId: MINE, userId: SAM, model: "retired" }];
    rows.projects[0].answerModel = "retired";
    assert.deepEqual((await ask(rows, "GET", "/engine", engine(MY_KEY))).body, { projectModel: null, users: {}, projectAnalyticsModel: null, analyticsUsers: {}, projectEffort: null, projectAnalyticsEffort: null });
  });

  it("how hard each agent thinks, as the project has it set; a value off the list reads as not set", async () => {
    const rows = project();
    rows.projects[0].answerEffort = "low";
    rows.projects[0].analyticsEffort = "high";
    const set = (await ask(rows, "GET", "/engine", engine(MY_KEY))).body;
    assert.equal(set.projectEffort, "low");
    assert.equal(set.projectAnalyticsEffort, "high");
    rows.projects[0].answerEffort = "turbo";
    assert.equal((await ask(rows, "GET", "/engine", engine(MY_KEY))).body.projectEffort, null);
  });

  it("refuses the shared token, another project's key, a revoked key and no credential", async () => {
    assert.equal((await ask(project(), "GET", "/engine", { "X-SA-Service-Token": "shared" })).status, 403);
    assert.equal((await ask(project(), "GET", "/engine", engine(THEIR_KEY))).status, 403);
    assert.equal((await ask(project(), "GET", "/engine", engine(REVOKED))).status, 403);
    assert.equal((await ask(project(), "GET", "/engine", {})).status, 401);
  });
});

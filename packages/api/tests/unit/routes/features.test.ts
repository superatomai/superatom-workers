import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import { hashApiKey } from "../../../../websocket/src/api-keys/service";
import featuresRouter from "../../../src/routes/features";
import orgProjects from "../../../src/superadmin/routes/projects";

const MINE = "11111111-1111-4111-8111-111111111111";
const THEIRS = "12121212-1212-4121-8121-121212121212";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG = "99999999-9999-4999-8999-999999999999";
const JANE = "33333333-3333-4333-8333-333333333333";
const MY_KEY = "sa_live_" + "a".repeat(32);
const THEIR_KEY = "sa_live_" + "b".repeat(32);
const SIGNING = "ab".repeat(32);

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

const FILTERED = ["api_keys", "users", "projects", "organizations", "project_features"];

function fakeDb(rows: Rows) {
  const of = (t: Table) => (rows[getTableName(t)] ??= []);
  const jsKey = (t: Table, column: string) => Object.entries(getTableColumns(t)).find(([, c]) => c.name === column)![0];
  const matching = (t: Table, condition: unknown) =>
    FILTERED.includes(getTableName(t)) ? of(t).filter((r) => wanted(condition).every(([c, v]) => r[jsKey(t, c)] === v)) : of(t);
  return {
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const keys = Object.entries(getTableColumns(table));
        const pick = (row: any) =>
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        let found: any[] | undefined;
        const query: any = { then: (done: any, fail: any) => Promise.resolve((found ?? of(table)).map(pick)).then(done, fail) };
        for (const step of ["limit", "leftJoin", "innerJoin", "orderBy", "groupBy"]) query[step] = () => query;
        query.where = (condition: unknown) => { found = matching(table, condition); return query; };
        return query;
      },
    }),
    insert: (table: Table) => ({
      values: (row: any) => {
        const push = () => { of(table).push({ ...row }); };
        return {
          then: (done: any) => { push(); return Promise.resolve().then(done); },
          onConflictDoUpdate: async ({ target, set }: any) => {
            const cols = (Array.isArray(target) ? target : [target]).map((c: any) => jsKey(table, c.name));
            const there = of(table).find((r) => cols.every((k: string) => r[k] === row[k]));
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
  KEYS = [
    { projectId: MINE, keyHash: await hashApiKey(MY_KEY), isActive: true, orgId: ORG },
    { projectId: THEIRS, keyHash: await hashApiKey(THEIR_KEY), isActive: true, orgId: ORG },
  ];
});
const warn = console.warn;
before(() => { console.warn = () => {}; });
after(() => { console.warn = warn; });

const jane = { id: JANE, name: "Jane", email: "jane@example.invalid", role: "org_admin", roleId: null, orgId: ORG, projectScope: "all", isActive: true, sessionActive: true };

function world(extra: Rows = {}): Rows {
  return {
    organizations: [{ id: ORG, slug: "acme" }],
    projects: [{ id: MINE, orgId: ORG }, { id: THEIRS, orgId: ORG }],
    users: [jane, { ...jane, id: "55555555-5555-4555-8555-555555555555", orgId: OTHER_ORG }],
    api_keys: [...KEYS],
    project_features: [],
    access_log: [],
    ...extra,
  };
}

const ENV = { SA_INTERNAL_SERVICE_TOKEN: "shared", JWT_SECRETS: { get: async () => SIGNING } };
const signedIn = async (claims: Record<string, unknown> = {}) =>
  ({ Authorization: `Bearer ${await new SignJWT({ userId: JANE, orgId: ORG, ...claims }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SIGNING))}` });

async function project(rows: Rows, path: string, headers: Record<string, string>) {
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); await next(); });
  app.route("/projects/:projectId/features", featuresRouter as any);
  const res = await app.request(`/projects/${MINE}/features${path}`, { headers }, ENV);
  return { status: res.status, body: JSON.parse(await res.text()) as any, cache: res.headers.get("cache-control") };
}

async function console_(rows: Rows, method: string, body?: unknown) {
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); c.set("admin", { id: "sa-1", email: "ops@superatom.invalid", name: "Ops" }); await next(); });
  app.route("/orgs/:orgId/projects", orgProjects as any);
  const res = await app.request(`/orgs/${ORG}/projects/${MINE}/features`, {
    method, headers: { "content-type": "application/json" }, ...(body ? { body: JSON.stringify(body) } : {}),
  }, ENV);
  return { status: res.status, body: JSON.parse(await res.text()) as any };
}

describe("features: the engine's read", () => {
  it("with its own key: only what was set, no cache; what its code has is kept", async () => {
    const rows = world({ project_features: [{ projectId: MINE, key: "intent_graph", value: true, setBy: "superadmin:x", setAt: new Date() }] });
    const r = await project(rows, "/engine", { Authorization: `Bearer ${MY_KEY}`, "x-sa-features": "intent_graph,intent_learner" });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { features: { intent_graph: true } });
    assert.equal(r.cache, "no-store");
    assert.deepEqual(rows.projects.find((x) => x.id === MINE).engineFeatures, ["intent_graph", "intent_learner"]);
  });

  it("refused: another project's key, the shared token, nobody", async () => {
    assert.equal((await project(world(), "/engine", { Authorization: `Bearer ${THEIR_KEY}` })).status, 403);
    assert.equal((await project(world(), "/engine", { "X-SA-Service-Token": "shared" })).status, 403);
    assert.equal((await project(world(), "/engine", {})).status, 401);
  });

  it("a feature no longer on the list is left out", async () => {
    const rows = world({ project_features: [{ projectId: MINE, key: "gone_feature", value: true, setBy: null, setAt: new Date() }] });
    assert.deepEqual((await project(rows, "/engine", { Authorization: `Bearer ${MY_KEY}` })).body, { features: {} });
  });
});

describe("features: a member's read", () => {
  it("every feature with its value, who set it, and whether the engine has it", async () => {
    const rows = world({
      project_features: [{ projectId: MINE, key: "intent_graph", value: true, setBy: "superadmin:ops@superatom.invalid", setAt: new Date("2026-12-09T10:00:00Z") }],
      projects: [{ id: MINE, orgId: ORG, engineFeatures: ["intent_graph"], engineFeaturesAt: new Date("2026-12-09T09:00:00Z") }],
    });
    const r = await project(rows, "", await signedIn());
    assert.equal(r.status, 200);
    const by = Object.fromEntries(r.body.features.map((f: any) => [f.key, f]));
    assert.equal(by.intent_graph.value, true);
    assert.equal(by.intent_graph.set.setBy, "superadmin:ops@superatom.invalid");
    assert.equal(by.intent_graph.inEngine, true);
    assert.equal(by.intent_learner.value, true, "its default");
    assert.equal(by.intent_learner.inEngine, false);
    assert.deepEqual(r.body.engine.features, ["intent_graph"]);
  });

  it("refused without a sign-in, and for a project key", async () => {
    assert.equal((await project(world(), "", {})).status, 401);
    assert.notEqual((await project(world(), "", { Authorization: `Bearer ${MY_KEY}` })).status, 200);
  });
});

describe("features: the superadmin console", () => {
  it("switches on, records who, logs it, and shows the result", async () => {
    const rows = world();
    const r = await console_(rows, "PUT", { intent_graph: true, intent_learner: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual(r.body.changed, ["intent_graph", "intent_learner"]);
    assert.deepEqual(rows.project_features.map((x) => [x.key, x.value, x.setBy]), [
      ["intent_graph", true, "superadmin:ops@superatom.invalid"], ["intent_learner", true, "superadmin:ops@superatom.invalid"],
    ]);
    assert.deepEqual(rows.access_log.map((x) => x.action), ["feature.set", "feature.set"]);
    assert.equal(rows.access_log[0].after.by, "superadmin:ops@superatom.invalid");
  });

  it("refuses the learner with the intent graph switched off, an unknown feature, a wrong value: nothing saved", async () => {
    const rows = world();
    assert.match((await console_(rows, "PUT", { intent_graph: false, intent_learner: true })).body.error, /needs Intent graph/);
    assert.match((await console_(rows, "PUT", { nope: true })).body.error, /Unknown feature/);
    assert.match((await console_(rows, "PUT", { intent_graph: "on" })).body.error, /true or false/);
    assert.equal(rows.project_features.length, 0);
    assert.equal(rows.access_log.length, 0);
  });

  it("refuses switching on what the engine said it does not have; null puts a feature back to its default", async () => {
    const rows = world({ projects: [{ id: MINE, orgId: ORG, engineFeatures: ["intent_learner"], engineFeaturesAt: new Date() }] });
    assert.match((await console_(rows, "PUT", { intent_graph: true })).body.error, /does not have Intent graph/);
    rows.projects[0].engineFeatures = null;
    assert.equal((await console_(rows, "PUT", { intent_graph: true })).status, 200);
    const back = await console_(rows, "PUT", { intent_graph: null });
    assert.deepEqual(back.body.changed, ["intent_graph"]);
    assert.equal(rows.project_features.length, 0);
    assert.deepEqual(rows.access_log.map((x) => x.action), ["feature.set", "feature.cleared"]);
  });

  it("the one load of every card carries each project's features", async () => {
    const rows = world({
      projects: [{ id: MINE, orgId: ORG, engineFeatures: ["intent_graph", "intent_learner"], engineFeaturesAt: new Date() }, { id: THEIRS, orgId: ORG }],
      project_features: [{ projectId: MINE, key: "intent_graph", value: true, setBy: "superadmin:x", setAt: new Date() }],
    });
    const app = new Hono<any>();
    app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); c.set("admin", { id: "sa-1", email: "ops@superatom.invalid", name: "Ops" }); await next(); });
    app.route("/orgs/:orgId/projects", orgProjects as any);
    const res = await app.request(`/orgs/${ORG}/projects/details`, {}, ENV);
    const body = JSON.parse(await res.text()) as any;
    assert.equal(res.status, 200, JSON.stringify(body));
    const mine = Object.fromEntries(body.details[MINE].features.features.map((f: any) => [f.key, f]));
    assert.equal(mine.intent_graph.value, true);
    assert.equal(mine.intent_graph.inEngine, true);
    const theirs = Object.fromEntries(body.details[THEIRS].features.features.map((f: any) => [f.key, f]));
    assert.equal(theirs.intent_graph.value, false, "nothing set: the default");
    assert.equal(theirs.intent_graph.inEngine, null, "its engine never said");
  });

  it("another organization's project is not found", async () => {
    const rows = world({ projects: [{ id: MINE, orgId: OTHER_ORG }] });
    assert.equal((await console_(rows, "GET")).status, 404);
  });
});

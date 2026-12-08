import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import { hashApiKey } from "../../../../websocket/src/api-keys/service";
import { decryptValue, encryptValue } from "../../../src/lib/secret-values";
import { BUILT_IN_PROJECT_ROLES } from "../../../src/lib/project-roles";
import secretsRouter from "../../../src/routes/secrets";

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
    if (!["api_keys", "project_secrets"].includes(getTableName(t))) return of(t);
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
        const push = () => { of(table).push({ ...(getTableName(table) === "project_secrets" ? { programs: [] } : {}), ...row }); };
        return {
          then: (done: any) => { push(); return Promise.resolve().then(done); },
          onConflictDoUpdate: async ({ set }: any) => {
            const there = of(table).find((r) => r.projectId === row.projectId && r.name === row.name);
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

/** A project with one published program, `stock`, and Sam's unpublished `secret-plan`. */
function project(user: Partial<typeof jane> = {}): Rows {
  const manifest = { capabilities: { secrets: ["AGILITY_PASSWORD"] } };
  return {
    projects: [{ id: MINE, orgId: ORG }],
    users: [{ ...jane, ...user }],
    api_keys: [...KEYS],
    objects: [{ id: "plan", orgId: ORG, type: "program", refId: `${MINE}:secret-plan`, ownerId: SAM }],
    project_programs: [
      { projectId: MINE, name: "stock", publishedAt: "2026-12-01", manifest },
      { projectId: MINE, name: "secret-plan", publishedAt: null, manifest },
    ],
  };
}

const ENV = { SA_INTERNAL_SERVICE_TOKEN: "shared", PROJECT_SECRETS_KEY: "test-only-key", JWT_SECRETS: { get: async () => SIGNING } };

const signedIn = async (claims: Record<string, unknown> = {}) =>
  ({ Authorization: `Bearer ${await new SignJWT({ userId: JANE, orgId: ORG, ...claims }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SIGNING))}` });
const engine = (key: string) => ({ Authorization: `Bearer ${key}` });

async function ask(rows: Rows, method: string, path: string, headers: Record<string, string>, body?: unknown, env: object = ENV) {
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); await next(); });
  app.route("/projects/:projectId/secrets", secretsRouter as any);
  const res = await app.request(`/projects/${MINE}/secrets${path}`, { method, headers: { "content-type": "application/json", ...headers }, ...(body ? { body: JSON.stringify(body) } : {}) }, env);
  const text = await res.text();
  return { status: res.status, text, body: JSON.parse(text) as any, cache: res.headers.get("cache-control") };
}

const save = async (rows: Rows, value = PASSWORD) => ask(rows, "PUT", "/AGILITY_PASSWORD", await signedIn(), { value });
const allow = async (rows: Rows, program: string) => ask(rows, "PUT", `/AGILITY_PASSWORD/programs/${program}`, await signedIn());

describe("saving a secret", () => {
  it("is stored encrypted, listed without its value, and logged without it", async () => {
    const rows = project();
    assert.equal((await save(rows)).status, 200);
    assert.ok(!JSON.stringify(rows.project_secrets).includes(PASSWORD));

    const list = await ask(rows, "GET", "", await signedIn());
    assert.equal(list.status, 200, list.body.error);
    assert.deepEqual(list.body.secrets.map((s: any) => Object.keys(s).sort()), [["name", "programs", "setAt", "setByName"]]);
    assert.ok(!list.text.includes(PASSWORD) && !list.text.includes("v1:"));
    assert.deepEqual(rows.access_log.map((e) => [e.action, e.after]), [["secret.saved", { name: "AGILITY_PASSWORD" }]]);
  });

  it("lists the programs the person can see and what each asks for", async () => {
    const list = await ask(project(), "GET", "", await signedIn());
    assert.deepEqual(list.body.programs, [{ name: "stock", asks: ["AGILITY_PASSWORD"] }]);
  });

  it("again keeps which programs may use it", async () => {
    const rows = project();
    await save(rows);
    await allow(rows, "stock");
    await save(rows, "a-newer-one");
    assert.deepEqual(rows.project_secrets.map((r) => r.programs), [["stock"]]);
    assert.equal((await ask(rows, "GET", "/values", engine(MY_KEY))).body.secrets[0].value, "a-newer-one");
  });

  it("needs a proper name, a value, and the platform's own encryption key", async () => {
    const who = await signedIn();
    assert.equal((await ask(project(), "PUT", "/lower_case", who, { value: "x" })).status, 400);
    assert.equal((await ask(project(), "PUT", "/AGILITY_PASSWORD", who, { value: "" })).status, 400);
    assert.equal((await ask(project(), "PUT", "/AGILITY_PASSWORD", who, { value: "x".repeat(8193) })).status, 400);
    const rows = project();
    assert.equal((await ask(rows, "PUT", "/AGILITY_PASSWORD", who, { value: "x" }, { ...ENV, PROJECT_SECRETS_KEY: undefined })).status, 503);
    assert.equal(rows.project_secrets?.length ?? 0, 0);
  });
});

describe("who may manage secrets", () => {
  const attempts = async (rows: Rows, headers: Record<string, string>) => [
    (await ask(rows, "GET", "", headers)).status,
    (await ask(rows, "PUT", "/AGILITY_PASSWORD", headers, { value: "x" })).status,
    (await ask(rows, "DELETE", "/AGILITY_PASSWORD", headers)).status,
    (await ask(rows, "PUT", "/AGILITY_PASSWORD/programs/stock", headers)).status,
  ];

  it("not a member without the permission, an admin of another organization, or an SDK session", async () => {
    assert.deepEqual(await attempts(project({ role: "member" }), await signedIn()), [403, 403, 403, 403]);
    assert.deepEqual(await attempts(project({ orgId: OTHER_ORG }), await signedIn({ orgId: OTHER_ORG })), [403, 403, 403, 403]);
    assert.deepEqual(await attempts(project(), await signedIn({ src: "sdk" })), [403, 403, 403, 403]);
  });

  it("not an engine, whatever it holds", async () => {
    assert.deepEqual(await attempts(project(), engine(MY_KEY)), [401, 401, 401, 401]);
    assert.deepEqual(await attempts(project(), { "X-SA-Service-Token": "shared" }), [401, 401, 401, 401]);
  });

  it("the project's Admin role has the permission and its Viewer role does not", () => {
    assert.ok(BUILT_IN_PROJECT_ROLES.project_admin.includes("program.secrets"));
    assert.ok(!BUILT_IN_PROJECT_ROLES.project_viewer.includes("program.secrets"));
  });
});

describe("allowing programs", () => {
  it("only one the person can see", async () => {
    const rows = project();
    await save(rows);
    assert.equal((await allow(rows, "no-such")).status, 404);
    assert.equal((await allow(rows, "secret-plan")).status, 404);
    assert.deepEqual((await allow(rows, "stock")).body.programs, ["stock"]);
  });

  it("can be undone, and each change is logged once", async () => {
    const rows = project();
    await save(rows);
    await allow(rows, "stock");
    await allow(rows, "stock");
    const off = await ask(rows, "DELETE", "/AGILITY_PASSWORD/programs/stock", await signedIn());
    assert.deepEqual(off.body.programs, []);
    assert.deepEqual(rows.access_log.map((e) => e.action), ["secret.saved", "secret.program_allowed", "secret.program_removed"]);
  });

  it("deleting a secret removes it", async () => {
    const rows = project();
    await save(rows);
    assert.equal((await ask(rows, "DELETE", "/AGILITY_PASSWORD", await signedIn())).status, 200);
    assert.deepEqual(rows.project_secrets, []);
    assert.equal((await ask(rows, "DELETE", "/AGILITY_PASSWORD", await signedIn())).status, 404);
  });
});

describe("the engine reading values", () => {
  it("gets a value only once a program may use it", async () => {
    const rows = project();
    await save(rows);
    const before = await ask(rows, "GET", "/values", engine(MY_KEY));
    assert.deepEqual(before.body.secrets, [{ name: "AGILITY_PASSWORD", programs: [], value: null }]);
    await allow(rows, "stock");
    const after = await ask(rows, "GET", "/values", engine(MY_KEY));
    assert.deepEqual(after.body.secrets, [{ name: "AGILITY_PASSWORD", programs: ["stock"], value: PASSWORD }]);
    assert.equal(after.cache, "no-store");
  });

  it("only with this project's own key", async () => {
    const rows = project();
    await save(rows);
    await allow(rows, "stock");
    for (const [headers, status] of [
      [{ "X-SA-Service-Token": "shared" }, 403],
      [engine(THEIR_KEY), 403],
      [engine(REVOKED), 403],
      [await signedIn(), 401],
      [{}, 401],
    ] as const) {
      const got = await ask(rows, "GET", "/values", headers as Record<string, string>);
      assert.equal(got.status, status);
      assert.ok(!got.text.includes(PASSWORD));
    }
  });
});

describe("a stored value", () => {
  it("cannot be read as another project's or another secret's", async () => {
    const stored = await encryptValue(ENV, MINE, "A", PASSWORD);
    assert.equal(await decryptValue(ENV, MINE, "A", stored), PASSWORD);
    await assert.rejects(decryptValue(ENV, THEIRS, "A", stored));
    await assert.rejects(decryptValue(ENV, MINE, "B", stored));
  });
});

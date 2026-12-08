import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { hashApiKey } from "../../../../websocket/src/api-keys/service";
import sourceUploadRouter from "../../../src/routes/source-upload";
import chatAttachmentRouter from "../../../src/routes/chat-attachment-upload";
import filesRouter from "../../../src/routes/files";
import programsRouter from "../../../src/routes/programs";
import answerFeedbackRouter from "../../../src/routes/answer-feedback";

const MINE = "11111111-1111-4111-8111-111111111111";
const THEIRS = "12121212-1212-4121-8121-121212121212";
const OLD = "older_client_application";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG = "99999999-9999-4999-8999-999999999999";
const JANE = "33333333-3333-4333-8333-333333333333";
const FILE = "44444444-4444-4444-8444-444444444444";
const MY_KEY = "sa_live_" + "a".repeat(32);
const THEIR_KEY = "sa_live_" + "b".repeat(32);
const OLD_KEY = "sa_live_" + "c".repeat(32);
const REVOKED = "sa_live_" + "d".repeat(32);

type Rows = Record<string, Record<string, unknown>[]>;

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

let KEYS: Record<string, unknown>[] = [];
before(async () => {
  const row = async (projectId: string, key: string, isActive = true) => ({ project_id: projectId, key_hash: await hashApiKey(key), is_active: isActive, orgId: ORG });
  KEYS = [await row(MINE, MY_KEY), await row(THEIRS, THEIR_KEY), await row(OLD, OLD_KEY), await row(MINE, REVOKED, false)];
});

/** Rows by table. Only the key lookup's conditions are evaluated: it is what these tests are about. */
function fakeDb(rows: Rows, writes: any[]) {
  return {
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const name = getTableName(table);
        const keys = Object.entries(getTableColumns(table));
        let found = name === "api_keys" ? KEYS : (rows[name] ?? []);
        const pick = (row: Record<string, unknown>) =>
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        const query: any = { then: (done: any, fail: any) => Promise.resolve(found.map(pick)).then(done, fail) };
        for (const step of ["limit", "leftJoin", "innerJoin", "orderBy"]) query[step] = () => query;
        query.where = (condition: unknown) => {
          if (name === "api_keys") found = found.filter((r) => wanted(condition).every(([c, v]) => r[c] === v));
          return query;
        };
        return query;
      },
    }),
    insert: (table: Table) => ({
      values: (row: any) => {
        const write: any = { table: getTableName(table), row };
        writes.push(write);
        const returning = async () => [{ id: FILE, version: 1, createdAt: new Date(), updatedAt: new Date(), ...row }];
        return { returning, onConflictDoUpdate: (conflict: any) => { write.conflict = conflict; return { returning }; } };
      },
    }),
    update: () => ({ set: () => ({ where: async () => {} }) }),
  };
}

const ENV = {
  SA_INTERNAL_SERVICE_TOKEN: "shared", R2_ACCESS_KEY_ID: "t", R2_SECRET_ACCESS_KEY: "t", R2_ACCOUNT_ID: "account",
  R2_SOURCE_FILES_BUCKET_NAME: "bucket", R2_SOURCE_FILES: { delete: async () => {} }, JWT_SECRETS: { get: async () => null },
};

let logged: string[] = [];
const warn = console.warn;
before(() => { console.warn = (...a: unknown[]) => { logged.push(a.join(" ")); }; });
after(() => { console.warn = warn; });

async function ask(path: string, as: string | { token: true }, o: { body?: unknown; rows?: Rows; method?: string } = {}) {
  const rows: Rows = {
    projects: [{ id: MINE, orgId: ORG }],
    users: [{ id: JANE, orgId: ORG, role: "member" }],
    ...o.rows,
  };
  const writes: any[] = [];
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows, writes)); await next(); });
  app.route("/upload/source-file", sourceUploadRouter as any);
  app.route("/upload/chat-attachment", chatAttachmentRouter as any);
  app.route("/files", filesRouter as any);
  app.route("/projects/:projectId/programs", programsRouter as any);
  app.route("/answer-feedback", answerFeedbackRouter as any);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (typeof as === "string") headers["Authorization"] = `Bearer ${as}`;
  else headers["X-SA-Service-Token"] = "shared";
  logged = [];
  const res = await app.request(path, { method: o.method ?? "POST", headers, ...(o.method === "GET" ? {} : { body: JSON.stringify(o.body ?? {}) }) }, ENV);
  const text = await res.text();
  return { status: res.status, body: text.startsWith("{") ? JSON.parse(text) : text, writes, logged };
}

const sharedUse = (r: { logged: string[] }) => r.logged.filter((l) => l.includes("[engine-auth] shared service token used"));
const dataFile = (project: string) => ({ key: `sources/${project}/u1/stock.xlsx` });
const attachment = (project: string, userId = JANE) => ({ key: `chat-attachments/${project}/app/${userId}/u1/a.pdf` });
const output = (projectId: string) => ({ projectId, userId: JANE, threadId: "t1", fileName: "r.xlsx", fileSize: 10 });
const feedback = (projectId: string | undefined, over: Record<string, unknown> = {}) => ({ projectId, orgId: OTHER_ORG, userId: JANE, uiBlockId: "b1", userPrompt: "q", status: "correct", ...over });

describe("an engine's own project key", () => {
  it("reads and deletes its own data files, and nobody else's", async () => {
    for (const route of ["signed-get", "delete"]) {
      const path = `/upload/source-file/${route}`;
      assert.equal((await ask(path, MY_KEY, { body: dataFile(MINE) })).status, 200, route);
      assert.equal((await ask(path, OLD_KEY, { body: dataFile(OLD) })).status, 200, "an older client has a key and no project row");
      for (const key of [THEIR_KEY, REVOKED, "sa_live_unknown"]) assert.equal((await ask(path, key, { body: dataFile(MINE) })).status, 403, `${route} ${key}`);
    }
  });

  it("reaches its own chat attachments only", async () => {
    const path = "/upload/chat-attachment/signed-get";
    assert.equal((await ask(path, MY_KEY, { body: { ...attachment(MINE), projectId: MINE, userId: JANE } })).status, 200);
    assert.equal((await ask(path, MY_KEY, { body: attachment(THEIRS) })).status, 403);
    assert.equal((await ask(path, MY_KEY, { body: { ...attachment(MINE), projectId: MINE, userId: FILE } })).status, 403, "names another user");
  });

  it("saves generated files in its own project, for its organization's people", async () => {
    const mine = await ask("/files/register", MY_KEY, { body: output(MINE) });
    assert.equal(mine.status, 200);
    assert.equal(mine.writes[0].row.projectId, MINE);
    assert.equal((await ask("/files/register", THEIR_KEY, { body: output(MINE) })).status, 403);
    assert.equal((await ask("/files/register", MY_KEY, { body: output(MINE), rows: { users: [{ id: JANE, orgId: OTHER_ORG, role: "member" }] } })).status, 404);
    // Deleted already, so an allowed caller is told that, without reaching storage.
    const row = { files: [{ id: FILE, projectId: MINE, kind: "agent_output", status: "deleted" }] };
    assert.equal((await ask(`/files/${FILE}/complete`, MY_KEY, { rows: row })).status, 410);
    assert.equal((await ask(`/files/${FILE}/complete`, THEIR_KEY, { rows: row })).status, 404);
  });

  it("reaches its own project's programs only", async () => {
    const path = `/projects/${MINE}/programs`;
    assert.equal((await ask(path, MY_KEY, { method: "GET" })).status, 200);
    assert.equal((await ask(path, THEIR_KEY, { method: "GET" })).status, 403);
    assert.equal((await ask(`${path}/register`, THEIR_KEY)).status, 403);
  });

  it("records feedback for its own project, under that project's organization whatever the request says", async () => {
    const ok = await ask("/answer-feedback", MY_KEY, { body: feedback(MINE) });
    assert.equal(ok.status < 300, true, JSON.stringify(ok.body));
    assert.equal(ok.writes[0].row.orgId, ORG);
    assert.ok(ok.writes[0].conflict.setWhere, "an existing row of another project is left alone");
    assert.equal((await ask("/answer-feedback", OLD_KEY, { body: feedback(OLD), rows: { projects: [] } })).writes[0].row.orgId, ORG, "from the key's record");
    for (const projectId of [THEIRS, undefined]) {
      const no = await ask("/answer-feedback", MY_KEY, { body: feedback(projectId) });
      assert.equal(no.status, 403);
      assert.deepEqual(no.writes, []);
    }
  });
});

describe("the shared service token", () => {
  it("still works on every one, and each use is logged with the project", async () => {
    const token = { token: true } as const;
    const calls: Array<[string, Parameters<typeof ask>[2]]> = [
      ["/upload/source-file/signed-get", { body: dataFile(MINE) }],
      ["/upload/chat-attachment/signed-get", { body: { ...attachment(MINE), projectId: MINE, userId: JANE } }],
      ["/files/register", { body: output(MINE) }],
      [`/projects/${MINE}/programs`, { method: "GET" }],
      ["/answer-feedback", { body: feedback(MINE) }],
    ];
    for (const [path, o] of calls) {
      const r = await ask(path, token, o);
      assert.equal(r.status < 300, true, `${path} ${JSON.stringify(r.body)}`);
      assert.equal(sharedUse(r).length, 1, path);
      assert.match(sharedUse(r)[0]!, new RegExp(`project=${MINE}`));
    }
    const fed = await ask("/answer-feedback", token, { body: feedback(MINE) });
    assert.equal(fed.writes[0].row.orgId, OTHER_ORG, "as before: what the request says");
    assert.equal(fed.writes[0].conflict.setWhere, undefined);
    assert.equal(sharedUse(await ask("/upload/source-file/delete", MY_KEY, { body: dataFile(MINE) })).length, 0);
  });
});

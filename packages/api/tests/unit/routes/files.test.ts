import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import filesRouter from "../../../src/routes/files";
import { sweepFiles } from "../../../src/lib/files-sweep";

const PROJECT = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG = "99999999-9999-4999-8999-999999999999";
const JANE = "33333333-3333-4333-8333-333333333333";
const FILE = "44444444-4444-4444-8444-444444444444";
const SECRET = "ab".repeat(32);
const ENV = {
  SA_INTERNAL_SERVICE_TOKEN: "engine",
  JWT_SECRETS: { get: async () => SECRET },
  R2_ACCESS_KEY_ID: "test", R2_SECRET_ACCESS_KEY: "test", R2_ACCOUNT_ID: "account", R2_SOURCE_FILES_BUCKET_NAME: "bucket",
};

type Rows = Record<string, Record<string, unknown>[]>;

/** Rows by table; conditions are not evaluated, so each test holds only the rows its request should find. Writes are recorded. */
function fakeDb(rows: Rows) {
  const writes: Array<{ op: string; table: string; values?: any }> = [];
  const result = (list: unknown[]) => {
    const q: any = { then: (done: any, fail: any) => Promise.resolve(list).then(done, fail) };
    for (const step of ["where", "limit", "leftJoin", "innerJoin", "orderBy", "groupBy"]) q[step] = () => q;
    return q;
  };
  return {
    writes,
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const keys = Object.entries(getTableColumns(table));
        const pick = (row: Record<string, unknown>) =>
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        return result((rows[getTableName(table)] ?? []).map(pick));
      },
    }),
    insert: (table: Table) => ({
      values: (values: any) => {
        writes.push({ op: "insert", table: getTableName(table), values });
        const returning = async () => [{ id: FILE, version: values.version }];
        return { returning, onConflictDoNothing: () => Object.assign(Promise.resolve(), { returning }) };
      },
    }),
    update: (table: Table) => ({
      set: (values: any) => {
        writes.push({ op: "update", table: getTableName(table), values });
        const done: any = Promise.resolve();
        return { where: () => Object.assign(done, { returning: async () => (rows.files ?? []).map((f) => ({ id: f.id })) }) };
      },
    }),
    delete: (table: Table) => ({ where: async () => { writes.push({ op: "delete", table: getTableName(table) }); } }),
  };
}

const jane = (over: Record<string, unknown> = {}) => ({ id: JANE, role: "member", roleId: null, orgId: ORG, projectScope: "all", isActive: true, sessionActive: true, email: "jane@example.invalid", ...over });

async function call(method: string, path: string, rows: Rows, as: "engine" | "jane" | "nobody", body?: unknown) {
  const db = fakeDb(rows);
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", db); await next(); });
  app.route("/files", filesRouter as any);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (as === "engine") headers["X-SA-Service-Token"] = "engine";
  if (as === "jane") {
    const who = (rows.users ?? [])[0] ?? jane();
    const token = await new SignJWT({ userId: JANE, orgId: who.orgId }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SECRET));
    headers["Authorization"] = `Bearer ${token}`;
  }
  const res = await app.request(`/files${path}`, { method, headers, ...(body ? { body: JSON.stringify(body) } : {}) }, ENV);
  return { status: res.status, body: (await res.json()) as any, writes: db.writes };
}

const stored = (over: Record<string, unknown> = {}) => ({
  id: FILE, orgId: ORG, projectId: PROJECT, userId: JANE, kind: "chat_answer_data", ownerType: "thread", ownerId: "t1",
  fileName: "shipments.json.gz", r2Key: `chat-answer-data/${PROJECT}/${JANE}/x/shipments.json.gz`, status: "ready", version: 1, ...over,
});

const SHA = "ab".repeat(32);
const answerData = (over: Record<string, unknown> = {}) =>
  ({ projectId: PROJECT, userId: JANE, threadId: "t1", fileName: "shipments.json", fileSize: 500_000, kind: "chat_answer_data", sha256: SHA, ...over });

describe("files: an answer's table data", () => {
  it("is stored by its content, in its thread's folder, never versioned by name", async () => {
    const got = await call("POST", "/register", { projects: [{ orgId: ORG }], users: [jane()], files: [] }, "engine", answerData());
    assert.equal(got.status, 200);
    const insert = got.writes.find((w) => w.op === "insert")!;
    assert.equal(insert.values.kind, "chat_answer_data");
    assert.equal(insert.values.version, 1);
    assert.equal(insert.values.previousVersionId, null);
    assert.equal(insert.values.r2Key, `chat-answer-data/${PROJECT}/${JANE}/t1/${SHA}.json`);
    assert.equal(insert.values.fileName, "shipments.json");
    assert.equal(new URL(got.body.uploadUrl).pathname, `/bucket/chat-answer-data/${PROJECT}/${JANE}/t1/${SHA}.json`);
  });

  it("the same data again in the thread is the file already kept: its id, nothing to upload", async () => {
    const got = await call("POST", "/register", { projects: [{ orgId: ORG }], users: [jane()], files: [stored()] }, "engine", answerData());
    assert.equal(got.status, 200);
    assert.deepEqual([got.body.fileId, got.body.exists, got.body.uploadUrl], [FILE, true, undefined]);
    assert.equal(got.writes.length, 0);
  });

  it("deleted but not yet swept, or never finished: uploaded again under the same file", async () => {
    for (const status of ["deleted", "pending"]) {
      const got = await call("POST", "/register", { projects: [{ orgId: ORG }], users: [jane()], files: [stored({ status })] }, "engine", answerData());
      assert.equal(got.status, 200);
      assert.equal(got.body.fileId, FILE);
      assert.ok(got.body.uploadUrl);
      assert.equal(got.writes[0].op, "update");
      assert.equal(got.writes[0].values.status, "pending");
      assert.equal(got.writes[0].values.deletedAt, null);
    }
  });

  it("needs a sha256 and a thread id safe in a path", async () => {
    const rows = { projects: [{ orgId: ORG }], users: [jane()], files: [] };
    for (const bad of [{ sha256: undefined }, { sha256: "abc" }, { threadId: "../t1" }, { threadId: "a/b" }]) {
      assert.equal((await call("POST", "/register", rows, "engine", answerData(bad))).status, 400, JSON.stringify(bad));
    }
  });

  it("an unknown kind is refused, and no kind stays an agent output", async () => {
    const rows = { projects: [{ orgId: ORG }], users: [jane()], files: [] };
    const bad = await call("POST", "/register", rows, "engine", { projectId: PROJECT, userId: JANE, threadId: "t1", fileName: "a.json", fileSize: 10, kind: "secrets" });
    assert.equal(bad.status, 400);
    const plain = await call("POST", "/register", rows, "engine", { projectId: PROJECT, userId: JANE, threadId: "t1", fileName: "a.xlsx", fileSize: 10 });
    assert.equal(plain.writes.find((w) => w.op === "insert")!.values.kind, "agent_output");
  });

  it("downloads as a plain link the page can read; an agent output still downloads as a file", async () => {
    const data = await call("POST", `/${FILE}/download`, { users: [jane()], files: [stored()] }, "jane");
    assert.equal(data.status, 200);
    assert.equal(new URL(data.body.url).searchParams.get("response-content-disposition"), null);
    const output = await call("POST", `/${FILE}/download`, { users: [jane()], files: [stored({ kind: "agent_output", fileName: "list.xlsx" })] }, "jane");
    assert.match(new URL(output.body.url).searchParams.get("response-content-disposition")!, /^attachment;/);
  });

  it("is only the owner's to download, or a super admin's", async () => {
    const other = await call("POST", `/${FILE}/download`, { users: [jane()], files: [stored({ userId: "55555555-5555-4555-8555-555555555555" })] }, "jane");
    assert.equal(other.status, 403);
    const admin = await call("POST", `/${FILE}/download`, { users: [jane({ role: "super_admin", orgId: OTHER_ORG })], files: [stored({ userId: "55555555-5555-4555-8555-555555555555" })] }, "jane");
    assert.equal(admin.status, 200);
  });
});

describe("files: a deleted thread", () => {
  it("the engine marks its files deleted", async () => {
    const got = await call("POST", "/thread-delete", { files: [stored(), stored({ id: "x" })] }, "engine", { projectId: PROJECT, threadId: "t1" });
    assert.equal(got.status, 200);
    assert.equal(got.body.deleted, 2);
    assert.equal(got.writes[0].values.status, "deleted");
  });

  it("only an engine may, with a project and a thread", async () => {
    assert.equal((await call("POST", "/thread-delete", { users: [jane()] }, "jane", { projectId: PROJECT, threadId: "t1" })).status, 401);
    assert.equal((await call("POST", "/thread-delete", {}, "engine", { projectId: "nope", threadId: "t1" })).status, 400);
    assert.equal((await call("POST", "/thread-delete", {}, "engine", { projectId: PROJECT })).status, 400);
  });
});

describe("files: a deleted answer", () => {
  it("the engine marks the files it names deleted", async () => {
    const got = await call("POST", "/delete", { files: [stored()] }, "engine", { projectId: PROJECT, fileIds: [FILE] });
    assert.equal(got.status, 200);
    assert.equal(got.body.deleted, 1);
    assert.equal(got.writes[0].values.status, "deleted");
  });

  it("only an engine may, with file ids", async () => {
    assert.equal((await call("POST", "/delete", { users: [jane()] }, "jane", { projectId: PROJECT, fileIds: [FILE] })).status, 401);
    for (const fileIds of [undefined, [], ["not-a-uuid"], Array(501).fill(FILE)]) {
      assert.equal((await call("POST", "/delete", {}, "engine", { projectId: PROJECT, fileIds })).status, 400, JSON.stringify(fileIds)?.slice(0, 40));
    }
  });
});

describe("files: usage", () => {
  const usage = [{ userId: JANE, kind: "chat_answer_data", bytes: 500, files: 2 }, { userId: JANE, kind: "agent_output", bytes: 1500, files: 1 }];

  it("an org admin sees a project's totals, by user and kind", async () => {
    const got = await call("GET", `/usage?projectId=${PROJECT}`, { users: [jane({ role: "org_admin" })], projects: [{ orgId: ORG }], files: usage }, "jane");
    assert.equal(got.status, 200);
    assert.equal(got.body.totalBytes, 2000);
    assert.equal(got.body.files, 3);
    assert.equal(got.body.rows.length, 2);
  });

  it("a member may not; an admin may not see another organization", async () => {
    assert.equal((await call("GET", `/usage?projectId=${PROJECT}`, { users: [jane()], projects: [{ orgId: ORG }], files: usage }, "jane")).status, 403);
    assert.equal((await call("GET", `/usage?orgId=${OTHER_ORG}`, { users: [jane({ role: "org_admin" })], files: usage }, "jane")).status, 403);
    assert.equal((await call("GET", `/usage`, { users: [jane({ role: "org_admin" })] }, "jane")).status, 400);
  });
});

describe("files: the sweep", () => {
  it("removes deleted files from R2 and their rows, and expires uploads never completed", async () => {
    const db = fakeDb({ files: [stored({ status: "deleted" }), stored({ id: "p", status: "pending", r2Key: "chat-answer-data/p" })] });
    const deleted: string[] = [];
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: any, init?: any) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (req.method === "DELETE") deleted.push(new URL(req.url).pathname);
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    try {
      const got = await sweepFiles(ENV as any, db as any);
      assert.deepEqual(got, { removed: 1, expired: 1 });
    } finally { globalThis.fetch = realFetch; }
    assert.equal(deleted.length, 2);
    assert.ok(db.writes.some((w) => w.op === "delete" && w.table === "files"));
    assert.ok(db.writes.some((w) => w.op === "update" && w.values.status === "expired"));
  });

  it("a file R2 would not delete keeps its row for the next run", async () => {
    const db = fakeDb({ files: [stored({ status: "deleted" })] });
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response("boom", { status: 500 })) as typeof fetch;
    try {
      assert.deepEqual(await sweepFiles(ENV as any, db as any), { removed: 0, expired: 0 });
    } finally { globalThis.fetch = realFetch; }
    assert.equal(db.writes.length, 0);
  });
});

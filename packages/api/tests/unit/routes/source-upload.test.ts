import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import sourceUploadRouter from "../../../src/routes/source-upload";

const PROJECT = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG = "99999999-9999-4999-8999-999999999999";
const JANE = "33333333-3333-4333-8333-333333333333";
const SECRET = "ab".repeat(32);
const KEY = `sources/${PROJECT}/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/stock.xlsx`;

type Rows = Record<string, Record<string, unknown>[]>;

/** Rows by table. Conditions are not evaluated, so each test holds only the rows its request should find. */
function fakeDb(rows: Rows) {
  return {
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const keys = Object.entries(getTableColumns(table));
        const pick = (row: Record<string, unknown>) =>
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        const query: any = { then: (done: any, fail: any) => Promise.resolve((rows[getTableName(table)] ?? []).map(pick)).then(done, fail) };
        for (const step of ["where", "limit", "leftJoin", "innerJoin", "orderBy"]) query[step] = () => query;
        return query;
      },
    }),
    update: () => ({ set: () => ({ where: async () => {} }) }),
  };
}

const user = (over: Record<string, unknown> = {}) => ({ role: "org_admin", roleId: null, orgId: ORG, projectScope: "all", isActive: true, sessionActive: true, email: "jane@example.invalid", ...over });

async function ask(route: "signed-get" | "delete", key: string, as: "engine" | "jane" | "nobody", who = user()) {
  const rows: Rows = { users: [who], projects: [{ id: PROJECT, orgId: ORG }] };
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); await next(); });
  app.route("/upload/source-file", sourceUploadRouter as any);
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (as === "engine") headers["X-SA-Service-Token"] = "engine";
  if (as === "jane") {
    const token = await new SignJWT({ userId: JANE, orgId: who.orgId }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SECRET));
    headers["Authorization"] = `Bearer ${token}`;
  }
  const deleted: string[] = [];
  const res = await app.request(`/upload/source-file/${route}`, { method: "POST", headers, body: JSON.stringify({ key }) }, {
    SA_INTERNAL_SERVICE_TOKEN: "engine",
    JWT_SECRETS: { get: async () => SECRET },
    R2_ACCESS_KEY_ID: "test", R2_SECRET_ACCESS_KEY: "test", R2_ACCOUNT_ID: "account", R2_SOURCE_FILES_BUCKET_NAME: "bucket",
    R2_SOURCE_FILES: { delete: async (k: string) => { deleted.push(k); } },
  });
  const body = (await res.json()) as { url?: string; deleted?: boolean };
  return { status: res.status, url: body.url, deleted };
}

describe("a stored data file: who may download or delete it", () => {
  it("an engine may, as before", async () => {
    const got = await ask("signed-get", KEY, "engine");
    assert.equal(got.status, 200);
    assert.equal(new URL(got.url!).pathname, `/bucket/${KEY}`);
    assert.deepEqual((await ask("delete", KEY, "engine")).deleted, [KEY]);
  });

  it("an admin of the file's organization may", async () => {
    assert.equal((await ask("signed-get", KEY, "jane")).status, 200);
    assert.deepEqual((await ask("delete", KEY, "jane")).deleted, [KEY]);
  });

  it("someone of another organization may not, nor a member without the permission, nor anyone signed out", async () => {
    for (const route of ["signed-get", "delete"] as const) {
      for (const [as, who, status] of [
        ["jane", user({ orgId: OTHER_ORG }), 403],
        ["jane", user({ role: "member" }), 403],
        ["jane", user({ projectScope: "selected", role: "member" }), 403],
        ["nobody", user(), 401],
      ] as const) {
        const got = await ask(route, KEY, as, who);
        assert.equal(got.status, status, `${route} ${as} ${JSON.stringify(who)}`);
        assert.equal(got.url, undefined);
        assert.deepEqual(got.deleted, []);
      }
    }
  });

  it("only data files, and no path that climbs into another place, whoever asks", async () => {
    const bad = [
      `chat-attachments/${PROJECT}/u/file.pdf`,
      `sources/${PROJECT}/x/../../${OTHER_ORG}/y/stock.xlsx`,
      `sources/${PROJECT}/../other`,
      `sources/${PROJECT}/x/%2e%2e/stock.xlsx`,
      `sources/${PROJECT}/x/stock.xlsx?versionId=1`,
      `sources/${PROJECT}/x/a\\..\\b`,
      `sources/${PROJECT}//stock.xlsx`,
      `sources/${PROJECT}`,
    ];
    for (const key of bad) {
      for (const route of ["signed-get", "delete"] as const) {
        const got = await ask(route, key, "engine");
        assert.equal(got.status, 400, `${route} ${key}`);
        assert.deepEqual(got.deleted, []);
      }
    }
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import { getTableColumns, getTableName, type Table } from "drizzle-orm";
import { SignJWT } from "jose";
import { OBJECT_ACTIONS } from "../../../src/lib/object-policy";
import accessRouter from "../../../src/routes/access";
import programsRouter from "../../../src/routes/programs";

const PROJECT = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const JANE = "33333333-3333-4333-8333-333333333333";
const SAM = "44444444-4444-4444-8444-444444444444";
const RAVI = "66666666-6666-4666-8666-666666666666";

type Rows = Record<string, Record<string, unknown>[]>;

/** Rows by table. Conditions are not evaluated, so each test holds only the rows its request should find. */
function fakeDb(rows: Rows) {
  const of = (t: Table) => (rows[getTableName(t)] ??= []);
  return {
    select: (fields?: Record<string, unknown>) => ({
      from: (table: Table) => {
        const keys = Object.entries(getTableColumns(table));
        const pick = (row: Record<string, unknown>) =>
          // A computed field (sql`…`) is read from the row under its own name.
          fields ? Object.fromEntries(Object.entries(fields).map(([as, col]) => [as, row[keys.find(([, c]) => c === col)?.[0] ?? as]])) : row;
        const query: any = { then: (done: any, fail: any) => Promise.resolve(of(table).map(pick)).then(done, fail) };
        for (const step of ["where", "limit", "leftJoin", "orderBy"]) query[step] = () => query;
        return query;
      },
    }),
    insert: (table: Table) => ({
      values: (row: Record<string, unknown> | Record<string, unknown>[]) => {
        of(table).push(...[row].flat().map((r) => ({ id: "new-id", ...r })));
        const returning = async () => [{ id: "new-id", ...[row].flat()[0] }];
        return { onConflictDoNothing: () => Object.assign(Promise.resolve(), { returning }), returning };
      },
    }),
    // Conditions aren't evaluated, so a delete can't know which rows: nothing goes.
    delete: () => ({ where: async () => {} }),
    update: (table: Table) => ({
      set: (patch: Record<string, unknown>) => ({
        where: () => {
          for (const row of of(table)) Object.assign(row, patch);
          return Object.assign(Promise.resolve(), { returning: async () => of(table) });
        },
      }),
    }),
  };
}

function appWith(rows: Rows) {
  const app = new Hono<any>();
  app.use("*", async (c, next) => { c.set("db", fakeDb(rows)); await next(); });
  app.route("/projects/:projectId/programs", programsRouter as any);
  app.route("/projects", accessRouter as any);
  return app;
}

const admin = { role: "org_admin", roleId: null, orgId: ORG, projectScope: "all", isActive: true, email: "jane@example.invalid" };

/** The engine registers kpi 1.0.0, for `creatorId` when given. */
async function engineRegisters(rows: Rows, creatorId?: string) {
  const all: Rows = { projects: [{ id: PROJECT, orgId: ORG }], ...rows };
  const res = await appWith(all).request(`/projects/${PROJECT}/programs/register`, {
    method: "POST",
    headers: { "content-type": "application/json", "X-SA-Service-Token": "engine" },
    body: JSON.stringify({ name: "kpi", version: "1.0.0", hash: "a".repeat(64), bytes: 1, manifest: { name: "kpi", version: "1.0.0", server: true }, creatorId }),
  }, { SA_INTERNAL_SERVICE_TOKEN: "engine" });
  return { status: res.status, error: ((await res.json()) as { error?: string }).error, builds: all.project_programs ?? [], objects: all.objects ?? [] };
}

const BUILD = "55555555-5555-4555-8555-555555555555";
const SECRET = "ab".repeat(32);

/** The program kpi, owned by `ownerId`. */
const kpiOf = (ownerId: string) => ({ id: "kpi-object", orgId: ORG, type: "program", refId: `${PROJECT}:kpi`, ownerId });
/** Ticks saved on kpi for whoever asks. */
const ticked = (...actions: string[]) => [{ objectId: "kpi-object", principalType: "user", principalId: JANE, actions }];
const unticked = (action: string) => [{ objectId: "kpi-object", principalType: "user", principalId: JANE, action }];

/** Jane, an org Admin who doesn't own the project, asks about kpi 1.0.0, which `owner` owns. */
async function janeAsks(method: "GET" | "POST" | "PUT" | "DELETE", path: string, owner: string, build: Record<string, unknown>, more: Rows = {}, body?: unknown) {
  const rows: Rows = {
    projects: [{ id: PROJECT, orgId: ORG }],
    users: [{ ...admin, id: JANE, name: "Jane", sessionActive: true }],
    objects: [kpiOf(owner)],
    project_programs: [{ id: BUILD, projectId: PROJECT, name: "kpi", version: "1.0.0", status: "ready", key: "k", uploadedAt: "2026-12-01", ...build }],
    ...more,
  };
  const token = await new SignJWT({ userId: JANE, orgId: ORG }).setProtectedHeader({ alg: "HS256" }).setIssuedAt().sign(new TextEncoder().encode(SECRET));
  const res = await appWith(rows).request(`/projects/${PROJECT}/programs${path}`, { method, headers: { Authorization: `Bearer ${token}` }, ...(body ? { body: JSON.stringify(body) } : {}) }, {
    JWT_SECRETS: { get: async () => SECRET },
    PROGRAMS: { head: async () => ({}) },
  });
  return { status: res.status, body: (await res.json()) as any, build: rows.project_programs[0], rows };
}

const published = { publishedAt: "2026-12-02T00:00:00Z", current: true };

describe("publishing and unpublishing, signed in", () => {
  it("the owner publishes, unpublishes, and publishes again", async () => {
    const first = await janeAsks("POST", `/${BUILD}/publish`, JANE, { publishedAt: null });
    assert.equal(first.status, 200, first.body.error);
    assert.ok(first.build.publishedAt);

    const off = await janeAsks("POST", `/${BUILD}/unpublish`, JANE, published);
    assert.equal(off.status, 200, off.body.error);
    assert.deepEqual([off.build.publishedAt, off.build.status], [null, "unpublished"]);

    const again = await janeAsks("POST", `/${BUILD}/publish`, JANE, { publishedAt: null, status: "unpublished" });
    assert.equal(again.status, 200, again.body.error);
    assert.equal(again.build.status, "ready");
  });

  it("an Admin can't unpublish someone else's published program, and nothing changes", async () => {
    const got = await janeAsks("POST", `/${BUILD}/unpublish`, SAM, published);
    assert.equal(got.status, 403);
    assert.match(got.body.error, /Its owner can let you/);
    assert.equal(got.build.publishedAt, published.publishedAt);
  });

  it("ticked to publish it, an Admin can, private or not", async () => {
    const grants = { object_grants: ticked("view", "edit") };
    assert.equal((await janeAsks("POST", `/${BUILD}/unpublish`, SAM, published, grants)).status, 200);
    assert.equal((await janeAsks("POST", `/${BUILD}/publish`, SAM, { publishedAt: null }, grants)).status, 200);
  });

  it("someone else's private program isn't there for an Admin", async () => {
    assert.equal((await janeAsks("POST", `/${BUILD}/publish`, SAM, { publishedAt: null })).status, 404);
    assert.deepEqual((await janeAsks("GET", "", SAM, { publishedAt: null })).body.programs, []);
  });

  it("the list says whose each program is, and what the caller may do with it", async () => {
    const [mine] = (await janeAsks("GET", "", JANE, published)).body.programs;
    assert.deepEqual([mine.ownerId, mine.ownerName, mine.private, mine.actions], [JANE, "Jane", false, [...OBJECT_ACTIONS]]);
    const [sams] = (await janeAsks("GET", "", SAM, published)).body.programs;
    assert.deepEqual([sams.ownerId, sams.private, sams.actions], [SAM, false, ["view", "share"]]);
  });
});

describe("a program's permissions, through the routes every item is shared with", () => {
  // Analysts is one of the project's own roles.
  const ANALYSTS = "77777777-7777-4777-8777-777777777777";
  const GRANT = "88888888-8888-4888-8888-888888888888";
  const more: Rows = { roles: [{ id: ANALYSTS, key: "analysts", name: "Analysts", scope: "project", isSystem: false, projectId: PROJECT }] };
  const withRole = (...actions: string[]) => ({ principalType: "role", principalId: ANALYSTS, actions });
  const shared = (...actions: string[]): Rows => ({ ...more, object_grants: [{ id: GRANT, objectId: "kpi-object", ...withRole(...actions) }] });
  const unpublishable = { principalType: "role", principalId: ANALYSTS, action: "edit" };

  it("its owner sees who has access, and may restrict", async () => {
    const list = await janeAsks("GET", "/kpi/access-list", JANE, published);
    assert.deepEqual(list.body.people.map((p: any) => [p.name, p.via]), [["Jane", "owner"]]);
    const { mayRestrict, givenByOwners } = (await janeAsks("GET", "/kpi/grants", JANE, published)).body;
    assert.deepEqual([mayRestrict, givenByOwners], [true, ["edit"]]);
  });

  it("its owner lets a role publish it; it's logged", async () => {
    const got = await janeAsks("POST", "/kpi/grants", JANE, published, more, withRole("view", "edit"));
    assert.equal(got.status, 201, got.body.error);
    assert.deepEqual(got.rows.object_grants.map((g) => [g.principalId, g.actions]), [[ANALYSTS, ["view", "edit"]]]);
    assert.equal(got.rows.access_log[0].action, "grant.added");
  });

  it("an Admin who doesn't own it lets a role change users' access, but never publish, even when they may themselves", async () => {
    assert.equal((await janeAsks("POST", "/kpi/grants", SAM, published, more, withRole("view", "share"))).status, 201);
    for (const rows of [more, { ...more, object_grants: ticked("view", "edit") }]) {
      const got = await janeAsks("POST", "/kpi/grants", SAM, published, rows, withRole("view", "edit"));
      assert.deepEqual([got.status, got.body.error], [400, "Only its owner and the project's owner can change that"]);
    }
  });

  it("an Admin keeps Publish as the owner left it: they can add to that share, not take Publish off it", async () => {
    assert.equal((await janeAsks("PUT", `/kpi/grants/${GRANT}`, SAM, published, shared("view", "edit"), { actions: ["view", "edit", "share"] })).status, 200);
    assert.equal((await janeAsks("PUT", `/kpi/grants/${GRANT}`, SAM, published, shared("view", "edit"), { actions: ["view"] })).status, 400);
    assert.equal((await janeAsks("DELETE", `/kpi/grants/${GRANT}`, SAM, published, shared("view", "edit"))).status, 403);
    assert.equal((await janeAsks("DELETE", `/kpi/grants/${GRANT}`, JANE, published, shared("view", "edit"))).status, 200);
  });

  it("only its owner and the project's owner restrict anyone on it, not its Admins", async () => {
    assert.equal((await janeAsks("POST", "/kpi/denials", JANE, published, more, unpublishable)).status, 201);
    assert.equal((await janeAsks("POST", "/kpi/denials", SAM, published, more, unpublishable)).status, 403);
    const projectOwner = { ...more, objects: [kpiOf(SAM), { id: "project-object", type: "project", refId: PROJECT, ownerId: JANE }] };
    assert.equal((await janeAsks("POST", "/kpi/denials", SAM, published, projectOwner, unpublishable)).status, 201);
  });

  it("an Admin its owner restricted can't change access; someone else's private one, or one with no owner, isn't there", async () => {
    assert.equal((await janeAsks("GET", "/kpi/grants", SAM, published, { object_denials: unticked("share") })).status, 403);
    assert.equal((await janeAsks("GET", "/kpi/grants", SAM, { publishedAt: null })).status, 404);
    assert.equal((await janeAsks("GET", "/kpi/grants", SAM, published, { objects: [] })).status, 404);
  });
});

describe("an engine asking whether someone may choose who uses a program", () => {
  /** `owner`: who owns kpi; none when absent. */
  async function engineAsks(person: Record<string, unknown>, owner?: string, more: Rows = {}, headers: Record<string, string> = { "X-SA-Service-Token": "engine" }, user = JANE) {
    const res = await appWith({
      projects: [{ id: PROJECT, orgId: ORG }], users: [person], objects: owner ? [kpiOf(owner)] : [], project_programs: [{ name: "kpi", ...published }], ...more,
    })
      .request(`/projects/${PROJECT}/programs/kpi/access?user=${user}`, { headers }, { SA_INTERNAL_SERVICE_TOKEN: "engine" });
    return { status: res.status, allowed: ((await res.json()) as { allowed?: boolean }).allowed };
  }

  it("its owner: yes, with no Admin role", async () => {
    assert.deepEqual(await engineAsks({ ...admin, role: "member" }, JANE), { status: 200, allowed: true });
  });
  it("an Admin: yes, until its owner unticks them", async () => {
    assert.deepEqual(await engineAsks(admin, SAM), { status: 200, allowed: true });
    assert.deepEqual(await engineAsks(admin, SAM, { object_denials: unticked("share") }), { status: 200, allowed: false });
  });
  it("no owner: an Admin yes, a member no", async () => {
    assert.equal((await engineAsks(admin)).allowed, true);
    assert.equal((await engineAsks({ ...admin, role: "member" })).allowed, false);
  });
  it("an owner who was deactivated, or is of another organization: no", async () => {
    assert.equal((await engineAsks({ ...admin, isActive: false }, JANE)).allowed, false);
    assert.equal((await engineAsks({ ...admin, orgId: SAM }, JANE)).allowed, false);
  });
  it("answers engines only, and needs to know who", async () => {
    assert.equal((await engineAsks(admin, JANE, {}, {})).status, 401);
    assert.equal((await engineAsks(admin, JANE, {}, undefined, "nobody")).status, 400);
  });
});

describe("an engine uploading a program for someone (sa push)", () => {
  it("an Admin: uploaded, and theirs", async () => {
    const got = await engineRegisters({ users: [admin] }, JANE);
    assert.equal(got.status, 200, got.error);
    assert.equal(got.builds[0].creatorId, JANE);
    assert.deepEqual(got.objects.map((o) => [o.type, o.refId, o.ownerId]), [["program", `${PROJECT}:kpi`, JANE]]);
  });

  it("someone without the publish permission: refused, and nothing is saved", async () => {
    const got = await engineRegisters({ users: [{ ...admin, role: "member" }] }, JANE);
    assert.equal(got.status, 403);
    assert.match(got.error!, /program\.publish/);
    assert.deepEqual([got.builds, got.objects], [[], []]);
  });

  it("someone deactivated, or of another organization: refused", async () => {
    assert.equal((await engineRegisters({ users: [{ ...admin, isActive: false }] }, JANE)).status, 403);
    assert.equal((await engineRegisters({ users: [{ ...admin, orgId: SAM }] }, JANE)).status, 403);
  });

  it("the name of someone else's private program: taken, even for an Admin", async () => {
    const got = await engineRegisters({ users: [admin], objects: [kpiOf(SAM)], project_programs: [{ name: "kpi", version: "0.9.0", publishedAt: null }] }, JANE);
    assert.equal(got.status, 409);
    assert.match(got.error!, /already taken/);
    assert.equal(got.builds.length, 1);
  });

  it("a new version of someone else's published program: refused, even for an Admin", async () => {
    const got = await engineRegisters({ users: [admin], objects: [kpiOf(SAM)], project_programs: [{ name: "kpi", version: "0.9.0", publishedAt: "2026-12-01" }] }, JANE);
    assert.equal(got.status, 403);
    assert.match(got.error!, /Only this program's owner/);
    assert.equal(got.builds.length, 1);
  });

  it("for nobody in particular: uploaded, with no owner", async () => {
    const got = await engineRegisters({});
    assert.equal(got.status, 200, got.error);
    assert.deepEqual([got.builds[0].creatorId, got.objects], [null, []]);
  });
});

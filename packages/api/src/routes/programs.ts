/**
 * The program catalogue of one project.
 *
 * Two callers. Engines, with the internal service token, list what to run and
 * fetch signed download links. Admins (and the publish CLI, which also carries
 * the service token) register builds, complete uploads, publish, unpublish and
 * pin. Archive bytes go through the worker's R2 binding (small files; R2
 * verifies the sha256 on upload), so no S3 token scope is involved.
 *
 * A program belongs to whoever first uploads it. Publishing lets the whole project use it; with
 * no published build it is private. Who may see, publish and share it: programActions
 * (lib/access/rules.ts). It is shared like everything else (routes/access.ts).
 */
import { Hono } from "hono";
import { and, desc, eq } from "drizzle-orm";
import { projectPrograms, projects, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authenticateRequest } from "../middleware/auth";
import { can, signsIn, type Caller as AccessCaller } from "../lib/access";
import { ownerNames } from "../lib/owner-names";
import { roleAndPermissions } from "../lib/permissions";
import { projectPermissionsIn, projectsOwnedBy } from "../lib/project-roles";
import type { AppContext } from "../lib/project-access";
import { adminView, builtKey, currentRows, draftsFor, engineView, parseRegistration, pinPlan, pinsOf, publishPlan, removePlan, sourceKey, unpublishPlan, type FlagChanges } from "../lib/programs/catalogue";
import { claimProgram, programsAccess, type ProgramAccess } from "../lib/programs/access";
import { notifyPrograms } from "../lib/programs/notify";
import { projectAllowed } from "../lib/project-scope";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Caller = { kind: "service"; who: string } | { kind: "user"; email: string; access: AccessCaller; tokenSource?: AppVariables["tokenSource"] };

function hasServiceToken(c: AppContext): boolean {
  const token = c.req.header("X-SA-Service-Token");
  return Boolean(token) && token === c.env.SA_INTERNAL_SERVICE_TOKEN;
}

type Checked = { ok: true; caller: Caller; orgId: string } | { ok: false; status: 401 | 403 | 404; error: string };
type Project = { id: string; orgId: string };
type Person = {
  userId: string; role: AppVariables["userRole"]; roleId: string | null; orgId: string | null; orgRole: string; projectScope: string;
  permissions: readonly string[]; tokenSource?: AppVariables["tokenSource"];
};

/** A person in the project: of its org, with it in their scope, and holding program.publish when `adminOnly`. */
async function checkPerson(db: AppContext["var"]["db"], project: Project, person: Person, opts: { adminOnly: boolean }): Promise<Checked> {
  if (person.role !== "super_admin" && person.orgId !== project.orgId) return { ok: false, status: 403, error: "Not permitted for this project" };
  const access: AccessCaller = {
    userId: person.userId, userRole: person.role, roleId: person.roleId, orgId: person.orgId, orgRole: person.orgRole,
    projectScope: person.projectScope, permissions: person.permissions,
  };
  // Project scope (lib/project-scope.ts): a project outside it is closed to them.
  if (!(await projectAllowed(db, access, project.id))) return { ok: false, status: 403, error: "Not permitted for this project" };
  const permissions = (await projectPermissionsIn(db, {
    userId: person.userId, orgRole: person.orgRole, orgPermissions: person.permissions,
  }, [project.id])).get(project.id) ?? [];
  if (opts.adminOnly && !permissions.includes("program.publish")) {
    return { ok: false, status: 403, error: "Forbidden: requires program.publish in this project" };
  }
  const [[u], owned] = await Promise.all([
    db.select({ email: users.email }).from(users).where(eq(users.id, person.userId)).limit(1),
    projectsOwnedBy(db, person.userId, [project.id]),
  ]);
  access.projectPermissions = new Map([[project.id, permissions]]);
  if (signsIn(access)) access.ownsProjects = owned;
  return { ok: true, caller: { kind: "user", email: u?.email ?? person.userId, access, tokenSource: person.tokenSource }, orgId: project.orgId };
}

/** Whoever an engine acts for (`sa push`, the Access panel): held to the same rules as if they asked themselves. */
async function checkUser(db: AppContext["var"]["db"], project: Project, userId: string, opts: { adminOnly: boolean }): Promise<Checked> {
  const [u] = await db.select({ role: users.role, roleId: users.roleId, orgId: users.orgId, projectScope: users.projectScope, isActive: users.isActive })
    .from(users).where(eq(users.id, userId)).limit(1);
  if (!u?.isActive) return { ok: false, status: 403, error: "Not an active user" };
  const access = await roleAndPermissions(db, { id: userId, role: u.role, roleId: u.roleId });
  return checkPerson(db, project, { userId, role: u.role, roleId: u.roleId, orgId: u.orgId, projectScope: u.projectScope, ...access }, opts);
}

/**
 * Service token, or a signed-in user of the project's org. `adminOnly` routes
 * (register, upload, download the source) need the program.publish permission. Publishing
 * doesn't: that is decided per program.
 */
async function caller(c: AppContext, projectId: string, opts: { adminOnly: boolean }): Promise<Checked> {
  if (!UUID.test(projectId)) return { ok: false, status: 404, error: "Project not found" };
  const db = c.get("db");
  const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
  if (!project) return { ok: false, status: 404, error: "Project not found" };
  if (hasServiceToken(c)) return { ok: true, caller: { kind: "service", who: c.req.header("X-SA-Actor") ?? "service" }, orgId: project.orgId };
  const auth = await authenticateRequest(c as any);
  if (!auth.ok) return { ok: false, status: 401, error: auth.error };
  return checkPerson(db, { id: projectId, orgId: project.orgId }, auth, opts);
}

function actor(k: Caller): string { return k.kind === "user" ? k.email : k.who; }

/** What the rules decide from; null for the service token, which may do everything. */
const accessCaller = (k: Caller): AccessCaller | null => (k.kind === "user" ? k.access : null);

const REFUSED = {
  create: "Only this program's owner and the project's owner can upload a new version of it",
  edit: "You can't publish or unpublish this program. Its owner can let you.",
  share: "You can't change who can use this program. Its owner can let you.",
} as const;

/** Why the caller may not do this with a program, or null. Someone else's private one is simply not there. */
function refusal(p: ProgramAccess, action: keyof typeof REFUSED): { error: string; status: 403 | 404 } | null {
  if (!can(p, "view")) return { error: "Program not found", status: 404 };
  return can(p, action) ? null : { error: REFUSED[action], status: 403 };
}

/** Every build of one program, and what the caller may do with it. */
async function programOf(db: AppContext["var"]["db"], k: Caller, projectId: string, name: string) {
  const builds = await db.select().from(projectPrograms).where(and(eq(projectPrograms.projectId, projectId), eq(projectPrograms.name, name)));
  return { builds, ...(await programsAccess(db, accessCaller(k), projectId, builds, name))(name) };
}

function runLater(c: AppContext, p: Promise<unknown>): void {
  try { c.executionCtx.waitUntil(p); } catch { void p; }
}

/** Writes a plan's current/pinned changes, one update per row. */
async function applyFlags(db: AppContext["var"]["db"], changes: FlagChanges): Promise<void> {
  for (const [id, f] of Object.entries(changes)) {
    await db.update(projectPrograms).set({ current: f.current, ...(f.pinned !== undefined ? { pinned: f.pinned } : {}) }).where(eq(projectPrograms.id, id));
  }
}

async function rowsOf(c: AppContext, projectId: string) {
  return c.get("db").select().from(projectPrograms).where(eq(projectPrograms.projectId, projectId)).orderBy(desc(projectPrograms.uploadedAt));
}

/* ------------------------------ list (engine / admin) ------------------------------ */

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: false });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const db = c.get("db");
  const rows = await rowsOf(c, projectId);
  // The pointer on the row decides what runs; `pins` is derived for callers that still read the old map.
  const pins = pinsOf(rows);
  if (who.caller.kind === "service" || c.req.query("view") === "engine") {
    // The engine view: what to run, plus the creator's drafts when asked for. A signed-in person gets only their own.
    const creatorId = c.req.query("drafts") ?? "";
    const allowed = UUID.test(creatorId) && (who.caller.kind === "service" || creatorId === who.caller.access.userId);
    const live = currentRows(rows);
    const drafts = draftsFor(rows, allowed ? creatorId : undefined);
    return c.json({ pins, programs: [...live.map((r) => engineView(r)), ...drafts.map((r) => engineView(r, true))] });
  }
  const live = new Set(currentRows(rows).map((r) => r.id));
  const accessTo = await programsAccess(db, accessCaller(who.caller), projectId, rows);
  const visible = rows.map((r) => ({ r, access: accessTo(r.name) })).filter(({ access }) => can(access, "view"));
  const names = await ownerNames(db, visible.map(({ access }) => access.object?.ownerId ?? null));
  return c.json({
    pins,
    programs: visible.map(({ r, access }) => {
      const ownerId = access.object?.ownerId ?? null;
      return { ...adminView(r, live.has(r.id)), private: access.private, actions: access.actions, ownerId, ownerName: names.get(ownerId ?? "") ?? null };
    }),
  });
});

/** The engine asks before someone reads or changes who may use a program: the rules it applies are kept there. */
router.get("/:name/access", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: false });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  if (who.caller.kind !== "service") return c.json({ error: "For engines only" }, 403);
  const userId = c.req.query("user") ?? "";
  if (!UUID.test(userId)) return c.json({ error: "user is required" }, 400);
  const db = c.get("db");
  const person = await checkUser(db, { id: projectId, orgId: who.orgId }, userId, { adminOnly: false });
  return c.json({ allowed: person.ok && can(await programOf(db, person.caller, projectId, c.req.param("name")), "share") });
});

/* ------------------------------ register + complete ------------------------------ */

router.post("/register", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: true });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const parsed = parseRegistration(await c.req.json().catch(() => null));
  if (!parsed.ok) return c.json({ error: parsed.error }, 400);
  const r = parsed.value;
  const db = c.get("db");

  const uploader = who.caller.kind === "service" && r.creatorId ? await checkUser(db, { id: projectId, orgId: who.orgId }, r.creatorId, { adminOnly: true }) : who;
  if (!uploader.ok) return c.json({ error: uploader.error }, uploader.status);
  const creatorId = uploader.caller.kind === "user" ? uploader.caller.access.userId : null;
  let program = await programOf(db, uploader.caller, projectId, r.name);
  // A new name belongs to whoever uploads it first; read back, as someone else may have just taken it.
  if (!program.builds.length && !program.object && creatorId) {
    await claimProgram(db, { orgId: who.orgId, projectId, name: r.name, ownerId: creatorId });
    program = await programOf(db, uploader.caller, projectId, r.name);
  }
  const refused = refusal(program, "create");
  if (refused?.status === 404) return c.json({ error: `The name "${r.name}" is already taken. Choose another one.` }, 409);
  if (refused) return c.json({ error: refused.error }, refused.status);
  const dup = program.builds.find((b) => b.version === r.version);
  // A finished build is immutable under its version; one that never uploaded can be replaced.
  if (dup && dup.status !== "pending" && dup.hash !== r.hash) return c.json({ error: `${r.name}@${r.version} is already registered with a different hash; bump the version` }, 409);
  if (dup && dup.status === "ready") return c.json({ error: `${r.name}@${r.version} is already uploaded`, id: dup.id }, 409);

  const key = builtKey(projectId, r.name, r.version, r.hash);
  const sKey = r.sourceHash ? sourceKey(projectId, r.name, r.version, r.hash) : null;
  const values = {
    projectId, name: r.name, version: r.version, hash: r.hash, bytes: r.bytes, commit: r.commit ?? "", builtBy: r.builtBy ?? actor(who.caller),
    notes: r.notes ?? null, manifest: r.manifest, status: "pending", key, sourceKey: sKey, sourceHash: r.sourceHash ?? null, sourceBytes: r.sourceBytes ?? null,
    creatorId, uploadedAt: new Date(),
  };
  const [row] = dup
    ? await db.update(projectPrograms).set(values).where(eq(projectPrograms.id, dup.id)).returning({ id: projectPrograms.id })
    : await db.insert(projectPrograms).values(values).returning({ id: projectPrograms.id });

  return c.json({ id: row.id, key, sourceKey: sKey, upload: `/projects/${projectId}/programs/${row.id}/archive`, sourceUpload: sKey ? `/projects/${projectId}/programs/${row.id}/source` : null });
});

/**
 * PUT the archive bytes. R2 checks the sha256 against the registration, so a
 * corrupt or swapped upload is refused by R2 itself; the size is checked here.
 * The row becomes ready once the built archive (and the source, if declared) is in.
 */
async function putArchive(c: AppContext, source: boolean) {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: true });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const id = c.req.param("id") ?? "";
  if (!UUID.test(id)) return c.json({ error: "Program not found" }, 404);
  const db = c.get("db");
  const [row] = await db.select().from(projectPrograms).where(and(eq(projectPrograms.id, id), eq(projectPrograms.projectId, projectId))).limit(1);
  if (!row || !row.key) return c.json({ error: "Program not found" }, 404);
  const refused = refusal(await programOf(db, who.caller, projectId, row.name), "create");
  if (refused) return c.json({ error: refused.error }, refused.status);
  if (row.status === "ready" && row.publishedAt) return c.json({ error: "A published build cannot be replaced; bump the version" }, 409);
  const key = source ? row.sourceKey : row.key;
  const hash = source ? row.sourceHash : row.hash;
  const bytes = source ? row.sourceBytes : row.bytes;
  if (!key || !hash || !bytes) return c.json({ error: "No source archive was declared for this build" }, 400);
  const declared = Number(c.req.header("content-length") ?? 0);
  if (declared && declared !== bytes) return c.json({ error: `upload is ${declared} bytes, registered as ${bytes}` }, 400);
  if (!c.req.raw.body) return c.json({ error: "No body" }, 400);
  let obj: R2Object;
  try {
    obj = await c.env.PROGRAMS.put(key, c.req.raw.body, { sha256: hash, httpMetadata: { contentType: "application/gzip" } });
  } catch (err) {
    return c.json({ error: `R2 refused the upload: ${(err as Error)?.message ?? err}` }, 400);
  }
  if (obj.size !== bytes) {
    await c.env.PROGRAMS.delete(key).catch(() => {});
    return c.json({ error: `upload is ${obj.size} bytes, registered as ${bytes}` }, 400);
  }
  // Ready when everything declared is in.
  const have = async (k: string | null) => !k || Boolean(await c.env.PROGRAMS.head(k));
  const ready = (await have(row.key)) && (await have(row.sourceKey));
  if (ready && row.status !== "ready") {
    await db.update(projectPrograms).set({ status: "ready" }).where(eq(projectPrograms.id, id));
    runLater(c, notifyPrograms(c.env, projectId)); // a draft: the creator's dev engine picks it up
  }
  return c.json({ id, name: row.name, version: row.version, hash: row.hash, uploaded: source ? "source" : "archive", status: ready ? "ready" : "pending" }, 201);
}
router.put("/:id/archive", (c) => putArchive(c, false));
router.put("/:id/source", (c) => putArchive(c, true));

/* ------------------------------ publish / unpublish / pin ------------------------------ */

async function setPublished(c: AppContext, projish: boolean) {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: false });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const id = c.req.param("id") ?? "";
  if (!UUID.test(id)) return c.json({ error: "Program not found" }, 404);
  const db = c.get("db");
  const [row] = await db.select().from(projectPrograms).where(and(eq(projectPrograms.id, id), eq(projectPrograms.projectId, projectId))).limit(1);
  if (!row) return c.json({ error: "Program not found" }, 404);
  const program = await programOf(db, who.caller, projectId, row.name);
  const refused = refusal(program, "edit");
  if (refused) return c.json({ error: refused.error }, refused.status);
  const siblings = program.builds;
  let current = false;
  if (projish) {
    // An unpublished build can be published again: its archive is still in storage.
    const uploaded = row.status === "ready" || (row.status === "unpublished" && row.key !== null && Boolean(await c.env.PROGRAMS.head(row.key)));
    if (!uploaded) return c.json({ error: "The archive has not been uploaded yet" }, 409);
    const body = await c.req.json<{ notes?: unknown }>().catch(() => ({} as { notes?: unknown }));
    const notes = typeof body?.notes === "string" ? body.notes.slice(0, 4000) : row.notes;
    const publishedAt = new Date();
    const plan = publishPlan(siblings.map((s) => (s.id === id ? { ...s, status: "ready", publishedAt } : s)), id);
    await db.update(projectPrograms).set({ status: "ready", publishedAt, publishedBy: actor(who.caller), notes }).where(eq(projectPrograms.id, id));
    await applyFlags(db, plan.changes);
    current = plan.becameCurrent;
  } else {
    const plan = unpublishPlan(siblings, id);
    await db.update(projectPrograms).set({ publishedAt: null, publishedBy: null, status: "unpublished" }).where(eq(projectPrograms.id, id));
    await applyFlags(db, plan.changes);
  }
  runLater(c, notifyPrograms(c.env, projectId));
  return c.json({ id, name: row.name, version: row.version, published: projish, current });
}
router.post("/:id/publish", (c) => setPublished(c, true));
router.post("/:id/unpublish", (c) => setPublished(c, false));

/** Remove a program from the project: every published build of the name is unpublished in one go. */
router.post("/remove", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: false });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const body = await c.req.json<{ name?: unknown }>().catch(() => null);
  const name = typeof body?.name === "string" ? body.name : "";
  if (!name) return c.json({ error: "name is required" }, 400);
  const db = c.get("db");
  const program = await programOf(db, who.caller, projectId, name);
  if (!program.builds.length) return c.json({ error: "Program not found" }, 404);
  const refused = refusal(program, "edit");
  if (refused) return c.json({ error: refused.error }, refused.status);
  const mine = program.builds;
  const plan = removePlan(mine, name);
  for (const id of plan.ids) {
    await db.update(projectPrograms).set({ publishedAt: null, publishedBy: null, status: "unpublished" }).where(eq(projectPrograms.id, id));
  }
  await applyFlags(db, plan.changes);
  if (plan.ids.length) runLater(c, notifyPrograms(c.env, projectId));
  return c.json({ name, unpublished: plan.ids.length });
});

router.post("/pin", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await caller(c, projectId, { adminOnly: false });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  // Pin by hash (the build's identity); `version` is accepted for older callers and resolved to the row's hash.
  const body = await c.req.json<{ name?: unknown; hash?: unknown; version?: unknown }>().catch(() => null);
  const name = typeof body?.name === "string" ? body.name : "";
  if (!name) return c.json({ error: "name and hash (or null to unpin) are required" }, 400);
  const db = c.get("db");
  const program = await programOf(db, who.caller, projectId, name);
  const refused = refusal(program, "edit");
  if (refused) return c.json({ error: refused.error }, refused.status);
  const mine = program.builds;
  let hash: string | null | undefined;
  if (body?.hash === null || body?.version === null) hash = null;
  else if (typeof body?.hash === "string") hash = body.hash.toLowerCase();
  else if (typeof body?.version === "string") hash = mine.find((r) => r.version === body.version)?.hash ?? "";
  if (hash === undefined) return c.json({ error: "name and hash (or null to unpin) are required" }, 400);
  const plan = pinPlan(mine, name, hash);
  if (!plan.ok) return c.json({ error: plan.error }, 404);
  await applyFlags(db, plan.changes);
  runLater(c, notifyPrograms(c.env, projectId));
  return c.json({ pins: pinsOf(mine.map((r) => ({ ...r, ...(plan.changes[r.id] ?? {}) }))) });
});

/* ------------------------------ download (engine / admin) ------------------------------ */

router.get("/:hash/download", async (c) => {
  const projectId = c.req.param("projectId")!;
  const source = c.req.query("source") === "1";
  // A build runs in everyone's browser, but its source is the project's code: admins and the engine only.
  const who = await caller(c, projectId, { adminOnly: source });
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const hash = (c.req.param("hash") ?? "").toLowerCase();
  const db = c.get("db");
  const [row] = await db.select().from(projectPrograms).where(and(eq(projectPrograms.projectId, projectId), eq(projectPrograms.hash, hash))).limit(1);
  if (!row || row.status === "pending") return c.json({ error: "No such program build" }, 404);
  if (!can(await programOf(db, who.caller, projectId, row.name), "view")) return c.json({ error: "No such program build" }, 404);
  // Engines get live and draft builds only; a retracted build must not be re-fetched.
  if (who.caller.kind === "service" && row.status === "unpublished") return c.json({ error: "This build is unpublished" }, 410);
  const key = source ? row.sourceKey : row.key;
  if (!key) return c.json({ error: source ? "No source archive for this build" : "No archive for this build" }, 404);
  const obj = await c.env.PROGRAMS.get(key);
  if (!obj) return c.json({ error: "The archive is missing from storage" }, 404);
  return new Response(obj.body, {
    headers: {
      "content-type": "application/gzip",
      "content-length": String(obj.size),
      "content-disposition": `attachment; filename="${row.name}-${row.version}${source ? ".src" : ""}.tar.gz"`,
      "x-sa-program-hash": row.hash,
      "x-sa-program-bytes": String(source ? row.sourceBytes ?? obj.size : row.bytes),
    },
  });
});

export default router;

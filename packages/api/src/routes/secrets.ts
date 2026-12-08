/**
 * Secrets a project's programs use. Mounted at /projects/:projectId/secrets.
 *
 * People holding program.secrets in the project save them and choose which programs may use each.
 * A value is never sent back to a person. The project's engine reads them at GET /values with its
 * own project key — never the shared service token, or one leak would open every project's secrets.
 */
import { Hono } from "hono";
import { and, asc, eq } from "drizzle-orm";
import { projectPrograms, projects, projectSecrets } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authenticateRequest } from "../middleware/auth";
import { can, type Caller } from "../lib/access";
import { actorOf, logAccess, type AccessAction } from "../lib/access-log";
import { engineFor } from "../lib/engine-auth";
import { ownerNames } from "../lib/owner-names";
import type { AppContext } from "../lib/project-access";
import { programsAccess } from "../lib/programs/access";
import { notifyPrograms } from "../lib/programs/notify";
import { decryptValue, encryptValue } from "../lib/secret-values";
import { checkPerson } from "./programs";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NAME = /^[A-Z][A-Z0-9_]{0,127}$/;
const MAX_VALUE = 8192;

type Manager = { ok: true; orgId: string; userId: string; access: Caller } | { ok: false; status: 401 | 403 | 404 | 503; error: string };

/** A signed-in person who may manage this project's secrets. */
async function manager(c: AppContext, projectId: string): Promise<Manager> {
  if (!UUID.test(projectId)) return { ok: false, status: 404, error: "Project not found" };
  const auth = await authenticateRequest(c as any);
  if (!auth.ok) return { ok: false, status: 401, error: auth.error };
  if (auth.tokenSource === "sdk") return { ok: false, status: 403, error: "Not available to SDK sessions" };
  const db = c.get("db");
  const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
  if (!project) return { ok: false, status: 404, error: "Project not found" };
  const person = await checkPerson(db, { id: projectId, orgId: project.orgId }, auth, { adminOnly: false });
  if (!person.ok) return person;
  const access = person.caller.kind === "user" ? person.caller.access : null;
  if (!access?.projectPermissions?.get(projectId)?.includes("program.secrets")) {
    return { ok: false, status: 403, error: "Forbidden: requires program.secrets in this project" };
  }
  c.set("userId", auth.userId);
  return { ok: true, orgId: project.orgId, userId: auth.userId, access };
}

const secretNamed = (projectId: string, name: string) => and(eq(projectSecrets.projectId, projectId), eq(projectSecrets.name, name));

async function findSecret(c: AppContext, projectId: string, name: string) {
  const [row] = await c.get("db").select().from(projectSecrets).where(secretNamed(projectId, name)).limit(1);
  return row;
}

/** The programs of the project this person can see, with the secrets any of their builds asks for. */
async function programsAsking(c: AppContext, projectId: string, access: Caller) {
  const db = c.get("db");
  const builds = await db.select({ name: projectPrograms.name, publishedAt: projectPrograms.publishedAt, manifest: projectPrograms.manifest })
    .from(projectPrograms).where(eq(projectPrograms.projectId, projectId));
  const accessTo = await programsAccess(db, access, projectId, builds);
  const asked = new Map<string, Set<string>>();
  for (const b of builds) {
    if (!can(accessTo(b.name), "view")) continue;
    const secrets = (b.manifest as { capabilities?: { secrets?: unknown } } | null)?.capabilities?.secrets;
    const into = asked.get(b.name) ?? new Set<string>();
    if (Array.isArray(secrets)) for (const s of secrets) if (typeof s === "string") into.add(s);
    asked.set(b.name, into);
  }
  return [...asked].map(([name, secrets]) => ({ name, asks: [...secrets].sort() })).sort((a, b) => a.name.localeCompare(b.name));
}

/** Records the change (never the value) and tells the project's engines to read the secrets again. */
async function changed(c: AppContext, who: { orgId: string }, projectId: string, action: AccessAction, detail: { name: string; program?: string }) {
  await logAccess(c.get("db"), { orgId: who.orgId, actorId: actorOf(c), action, target: { type: "project", id: projectId }, after: detail });
  const told = notifyPrograms(c.env, projectId);
  try { c.executionCtx.waitUntil(told); } catch { void told; }
}

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const db = c.get("db");
  // The value column is not even read.
  const rows = await db.select({ name: projectSecrets.name, programs: projectSecrets.programs, setBy: projectSecrets.setBy, setAt: projectSecrets.setAt })
    .from(projectSecrets).where(eq(projectSecrets.projectId, projectId)).orderBy(asc(projectSecrets.name));
  const names = await ownerNames(db, rows.map((r) => r.setBy));
  return c.json({
    secrets: rows.map((r) => ({ name: r.name, programs: r.programs, setByName: names.get(r.setBy ?? "") ?? null, setAt: r.setAt })),
    programs: await programsAsking(c, projectId, who.access),
  });
});

/** For the project's engine: the values, each with the programs that may use it. */
router.get("/values", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Secrets need the project's own key" }, 403);
  const rows = await c.get("db").select().from(projectSecrets).where(eq(projectSecrets.projectId, projectId));
  const secrets = [];
  for (const r of rows) {
    let value: string | null = null;
    // One no program may use does not leave the platform; the engine only needs to know it exists.
    if (r.programs.length) {
      try { value = await decryptValue(c.env, projectId, r.name, r.valueEnc); }
      catch (err) { console.error(`[secrets] ${r.name} of project ${projectId} could not be read: ${(err as Error).message}`); }
    }
    secrets.push({ name: r.name, programs: r.programs, value });
  }
  c.header("Cache-Control", "no-store");
  return c.json({ secrets });
});

router.put("/:name", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const name = c.req.param("name");
  if (!NAME.test(name)) return c.json({ error: "A secret's name is capital letters, digits and _, starting with a letter" }, 400);
  const body = await c.req.json<{ value?: unknown }>().catch(() => null);
  const value = body?.value;
  if (typeof value !== "string" || !value || value.length > MAX_VALUE) return c.json({ error: `value is required, up to ${MAX_VALUE} characters` }, 400);
  if (!c.env.PROJECT_SECRETS_KEY) return c.json({ error: "Secrets are not set up on this platform yet" }, 503);
  const saved = { valueEnc: await encryptValue(c.env, projectId, name, value), setBy: who.userId, setAt: new Date() };
  // Saving again keeps which programs may use it.
  await c.get("db").insert(projectSecrets).values({ projectId, name, ...saved })
    .onConflictDoUpdate({ target: [projectSecrets.projectId, projectSecrets.name], set: saved });
  await changed(c, who, projectId, "secret.saved", { name });
  return c.json({ saved: true });
});

router.delete("/:name", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const name = c.req.param("name");
  if (!(await findSecret(c, projectId, name))) return c.json({ error: "Secret not found" }, 404);
  await c.get("db").delete(projectSecrets).where(secretNamed(projectId, name));
  await changed(c, who, projectId, "secret.deleted", { name });
  return c.json({ deleted: true });
});

/** Allow a program to use a secret (PUT), or stop it (DELETE). */
async function setProgram(c: AppContext, allow: boolean) {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const name = c.req.param("name")!;
  const program = c.req.param("program")!;
  const row = await findSecret(c, projectId, name);
  if (!row) return c.json({ error: "Secret not found" }, 404);
  // Only a program they can see can be allowed; anyone managing secrets can stop one.
  if (allow && !(await programsAsking(c, projectId, who.access)).some((p) => p.name === program)) {
    return c.json({ error: "Program not found" }, 404);
  }
  if (row.programs.includes(program) === allow) return c.json({ programs: row.programs });
  const programs = allow ? [...row.programs, program].sort() : row.programs.filter((p) => p !== program);
  await c.get("db").update(projectSecrets).set({ programs }).where(secretNamed(projectId, name));
  await changed(c, who, projectId, allow ? "secret.program_allowed" : "secret.program_removed", { name, program });
  return c.json({ programs });
}

router.put("/:name/programs/:program", (c) => setProgram(c, true));
router.delete("/:name/programs/:program", (c) => setProgram(c, false));

export default router;

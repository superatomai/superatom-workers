/**
 * Which AI model answers a project's chat questions. Mounted at /projects/:projectId/models.
 *
 * People holding project.models in the project choose a model for each user, from the platform's list of
 * models (kept by super admins, which also set the project's own). The project's engine reads the result
 * at GET /engine with its own project key, never the shared service token. A model taken off the list
 * is left out there, so the engine falls back instead of failing.
 */
import { Hono } from "hono";
import { and, asc, eq } from "drizzle-orm";
import { aiModels, projectUserModels, projects, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authenticateRequest } from "../middleware/auth";
import { actorOf, logAccess } from "../lib/access-log";
import { engineFor } from "../lib/engine-auth";
import type { AppContext } from "../lib/project-access";
import { notifyPrograms } from "../lib/programs/notify";
import { checkPerson } from "./programs";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Manager = { ok: true; orgId: string; userId: string } | { ok: false; status: 401 | 403 | 404 | 503; error: string };

/** A signed-in person who may choose models in this project. */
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
  if (!access?.projectPermissions?.get(projectId)?.includes("project.models")) {
    return { ok: false, status: 403, error: "Forbidden: requires project.models in this project" };
  }
  c.set("userId", auth.userId);
  return { ok: true, orgId: project.orgId, userId: auth.userId };
}

/** What the project's people may choose from: the platform's models that are switched on. */
const available = async (c: AppContext) =>
  c.get("db").select({ id: aiModels.id, label: aiModels.label, note: aiModels.note }).from(aiModels).where(eq(aiModels.enabled, true)).orderBy(asc(aiModels.label));

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const db = c.get("db");
  const [project] = await db.select({ model: projects.answerModel }).from(projects).where(eq(projects.id, projectId)).limit(1);
  const set = await db.select({ userId: projectUserModels.userId, model: projectUserModels.model }).from(projectUserModels).where(eq(projectUserModels.projectId, projectId));
  return c.json({ models: await available(c), projectModel: project?.model ?? null, users: Object.fromEntries(set.map((r) => [r.userId, r.model])) });
});

/** For the project's engine: the project's model and each user's, leaving out any no longer on the list. */
router.get("/engine", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Needs the project's own key" }, 403);
  const db = c.get("db");
  const on = new Set((await db.select({ id: aiModels.id }).from(aiModels).where(eq(aiModels.enabled, true))).map((m) => m.id));
  const [project] = await db.select({ model: projects.answerModel }).from(projects).where(eq(projects.id, projectId)).limit(1);
  const set = await db.select({ userId: projectUserModels.userId, model: projectUserModels.model }).from(projectUserModels).where(eq(projectUserModels.projectId, projectId));
  c.header("Cache-Control", "no-store");
  return c.json({
    projectModel: project?.model && on.has(project.model) ? project.model : null,
    users: Object.fromEntries(set.filter((r) => on.has(r.model)).map((r) => [r.userId, r.model])),
  });
});

/** { model: "<id on the list>" } to choose one for the user, { model: null } to give them the project's. */
router.put("/users/:userId", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const userId = c.req.param("userId")!;
  if (!UUID.test(userId)) return c.json({ error: "User not found" }, 404);
  const db = c.get("db");
  const [user] = await db.select({ id: users.id, orgId: users.orgId }).from(users).where(eq(users.id, userId)).limit(1);
  if (!user || user.orgId !== who.orgId) return c.json({ error: "User not found" }, 404);
  const body = await c.req.json<{ model?: unknown }>().catch(() => null);
  const model = body?.model;
  if (model !== null && typeof model !== "string") return c.json({ error: "model must be a model on the list, or null" }, 400);

  if (model === null) {
    await db.delete(projectUserModels).where(and(eq(projectUserModels.projectId, projectId), eq(projectUserModels.userId, userId)));
  } else {
    const [row] = await db.select({ id: aiModels.id }).from(aiModels).where(and(eq(aiModels.id, model), eq(aiModels.enabled, true))).limit(1);
    if (!row) return c.json({ error: "That model is not on the list" }, 400);
    const saved = { model, setBy: who.userId, setAt: new Date() };
    await db.insert(projectUserModels).values({ projectId, userId, ...saved })
      .onConflictDoUpdate({ target: [projectUserModels.projectId, projectUserModels.userId], set: saved });
  }
  await logAccess(db, {
    orgId: who.orgId, actorId: actorOf(c), action: model === null ? "model.user_cleared" : "model.user_set",
    target: { type: "project", id: projectId }, subjectId: userId, after: { model },
  });
  const told = notifyPrograms(c.env, projectId);
  try { c.executionCtx.waitUntil(told); } catch { void told; }
  return c.json({ userId, model });
});

export default router;

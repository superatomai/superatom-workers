/**
 * Which AI models answer a project's chat questions: the answer model (the quick agent) and the analytics
 * model (the agent that explores the data in depth). Mounted at /projects/:projectId/models.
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
import { effortOf } from "../lib/efforts";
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
  const [project] = await db.select({ model: projects.answerModel, analytics: projects.analyticsModel, effort: projects.answerEffort, analyticsEffort: projects.analyticsEffort }).from(projects).where(eq(projects.id, projectId)).limit(1);
  const set = await db.select({ userId: projectUserModels.userId, model: projectUserModels.model, analytics: projectUserModels.analyticsModel }).from(projectUserModels).where(eq(projectUserModels.projectId, projectId));
  return c.json({
    models: await available(c),
    projectModel: project?.model ?? null,
    users: Object.fromEntries(set.flatMap((r) => (r.model ? [[r.userId, r.model]] : []))),
    projectAnalyticsModel: project?.analytics ?? null,
    analyticsUsers: Object.fromEntries(set.flatMap((r) => (r.analytics ? [[r.userId, r.analytics]] : []))),
    // Set by super admins, for the whole project; shown here, not changed here.
    projectEffort: effortOf(project?.effort),
    projectAnalyticsEffort: effortOf(project?.analyticsEffort),
  });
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
  const [project] = await db.select({ model: projects.answerModel, analytics: projects.analyticsModel, effort: projects.answerEffort, analyticsEffort: projects.analyticsEffort }).from(projects).where(eq(projects.id, projectId)).limit(1);
  const set = await db.select({ userId: projectUserModels.userId, model: projectUserModels.model, analytics: projectUserModels.analyticsModel }).from(projectUserModels).where(eq(projectUserModels.projectId, projectId));
  const live = (m: string | null | undefined) => (m && on.has(m) ? m : null);
  const per = (pick: (r: (typeof set)[number]) => string | null) =>
    Object.fromEntries(set.flatMap((r) => (live(pick(r)) ? [[r.userId, pick(r)!]] : [])));
  c.header("Cache-Control", "no-store");
  // projectModel and users are the answer model, as the first engines read them; the analytics ones are added.
  return c.json({
    projectModel: live(project?.model),
    users: per((r) => r.model),
    projectAnalyticsModel: live(project?.analytics),
    analyticsUsers: per((r) => r.analytics),
    // How hard each agent thinks, for the whole project; null = the model's default. An engine from before reads past them.
    projectEffort: effortOf(project?.effort),
    projectAnalyticsEffort: effortOf(project?.analyticsEffort),
  });
});

/**
 * { model?, analyticsModel? }: each a model on the list to choose it for the user, null to give them the
 * project's, left out to leave it as it is.
 */
router.put("/users/:userId", async (c) => {
  const projectId = c.req.param("projectId")!;
  const who = await manager(c, projectId);
  if (!who.ok) return c.json({ error: who.error }, who.status);
  const userId = c.req.param("userId")!;
  if (!UUID.test(userId)) return c.json({ error: "User not found" }, 404);
  const db = c.get("db");
  const [user] = await db.select({ id: users.id, orgId: users.orgId }).from(users).where(eq(users.id, userId)).limit(1);
  if (!user || user.orgId !== who.orgId) return c.json({ error: "User not found" }, 404);
  const body = await c.req.json<{ model?: unknown; analyticsModel?: unknown }>().catch(() => null);
  const kinds = [
    { key: "model", column: "model", label: "answer" },
    { key: "analyticsModel", column: "analyticsModel", label: "analytics" },
  ] as const;
  const change: { model?: string | null; analyticsModel?: string | null } = {};
  for (const k of kinds) {
    const value = body?.[k.key];
    if (value === undefined) continue;
    if (value !== null && typeof value !== "string") return c.json({ error: `${k.key} must be a model on the list, or null` }, 400);
    if (value !== null) {
      const [row] = await db.select({ id: aiModels.id }).from(aiModels).where(and(eq(aiModels.id, value), eq(aiModels.enabled, true))).limit(1);
      if (!row) return c.json({ error: "That model is not on the list" }, 400);
    }
    change[k.column] = value;
  }
  if (!Object.keys(change).length) return c.json({ error: "Nothing to change" }, 400);

  const [there] = await db.select({ model: projectUserModels.model, analytics: projectUserModels.analyticsModel })
    .from(projectUserModels).where(and(eq(projectUserModels.projectId, projectId), eq(projectUserModels.userId, userId))).limit(1);
  const next = {
    model: change.model !== undefined ? change.model : (there?.model ?? null),
    analyticsModel: change.analyticsModel !== undefined ? change.analyticsModel : (there?.analytics ?? null),
  };
  if (!next.model && !next.analyticsModel) {
    await db.delete(projectUserModels).where(and(eq(projectUserModels.projectId, projectId), eq(projectUserModels.userId, userId)));
  } else {
    const saved = { ...next, setBy: who.userId, setAt: new Date() };
    await db.insert(projectUserModels).values({ projectId, userId, ...saved })
      .onConflictDoUpdate({ target: [projectUserModels.projectId, projectUserModels.userId], set: saved });
  }
  // One entry for each kind changed, so the history says which.
  for (const k of kinds) {
    if (change[k.column] === undefined) continue;
    await logAccess(db, {
      orgId: who.orgId, actorId: actorOf(c), action: change[k.column] === null ? "model.user_cleared" : "model.user_set",
      target: { type: "project", id: projectId }, subjectId: userId, after: { model: change[k.column], kind: k.label },
    });
  }
  const told = notifyPrograms(c.env, projectId);
  try { c.executionCtx.waitUntil(told); } catch { void told; }
  return c.json({ userId, ...next });
});

export default router;

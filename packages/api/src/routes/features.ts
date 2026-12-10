/**
 * A project's features (lib/features.ts). Mounted at /projects/:projectId/features.
 *
 * - GET /engine: for the project's engine, with its own project key only (never the shared service token): the
 *   features set for the project. The engine sends the features its code has in `x-sa-features`, kept so the
 *   console can tell which it may switch on.
 * - GET /: for a signed-in member of the project: every feature, its value and who set it. Read only; the admin
 *   web app uses it to show what is switched on. Super admins change features in the console.
 */
import { Hono } from "hono";
import { eq } from "drizzle-orm";
import { projects } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authenticateRequest } from "../middleware/auth";
import { engineFor } from "../lib/engine-auth";
import { reportedKeys } from "../lib/features";
import { featuresView, recordEngineReport, storedFeatures } from "../lib/project-features";
import { checkPerson } from "./programs";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.get("/engine", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Needs the project's own key" }, 403);
  const db = c.get("db");
  const keys = reportedKeys(c.req.header("x-sa-features"));
  if (keys) {
    const kept = recordEngineReport(db, projectId, keys);
    try { c.executionCtx.waitUntil(kept); } catch { await kept; }
  }
  const stored = await storedFeatures(db, projectId);
  c.header("Cache-Control", "no-store");
  // Only what was set: for the rest the engine uses its own setting, then its default.
  return c.json({ features: Object.fromEntries(Object.entries(stored).map(([k, v]) => [k, v.value])) });
});

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const auth = await authenticateRequest(c as any);
  if (!auth.ok) return c.json({ error: auth.error }, 401);
  if (auth.tokenSource === "sdk") return c.json({ error: "Not available to SDK sessions" }, 403);
  const db = c.get("db");
  const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
  if (!project) return c.json({ error: "Project not found" }, 404);
  const person = await checkPerson(db, { id: projectId, orgId: project.orgId }, auth, { adminOnly: false });
  if (!person.ok) return c.json({ error: person.error }, person.status);
  c.header("Cache-Control", "no-store");
  return c.json(await featuresView(db, projectId));
});

export default router;

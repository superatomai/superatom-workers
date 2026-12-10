/**
 * What a project's engine needs to know about itself, so it need not be written into its settings.
 * Mounted at /projects/:projectId/engine-info; read with the project's own key.
 */
import { Hono } from "hono";
import { eq } from "drizzle-orm";
import { organizations, projects } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { engineFor } from "../lib/engine-auth";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Needs the project's own key" }, 403);
  const db = c.get("db");
  const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
  // Older clients have a key and no project row; the key says the organization.
  const orgId = project?.orgId ?? engine.orgId;
  const [org] = orgId ? await db.select({ slug: organizations.slug }).from(organizations).where(eq(organizations.id, orgId)).limit(1) : [];
  return c.json({ orgId, orgSlug: org?.slug ?? null });
});

export default router;

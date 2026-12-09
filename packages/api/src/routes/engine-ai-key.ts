/**
 * The AI key a project's engine uses, so it need not be written into its settings.
 * Mounted at /projects/:projectId/ai-key; the project's own key only (the shared service token is refused,
 * or one leaked token would hand out every project's AI key).
 */
import { Hono } from "hono";
import type { Env, AppVariables } from "../types";
import { engineFor } from "../lib/engine-auth";
import { readAiKey } from "../lib/project-ai-key";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.get("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Needs the project's own key" }, 403);
  let key: string | null;
  try {
    key = await readAiKey(c.env, c.get("db"), projectId);
  } catch {
    return c.json({ error: "The saved AI key cannot be read" }, 500);
  }
  if (!key) return c.json({ error: "No AI key is saved for this project" }, 404);
  c.header("Cache-Control", "no-store");
  return c.json({ key });
});

export default router;

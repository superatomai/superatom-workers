import { Hono } from "hono";
import type { Env, AppVariables } from "../types";
import { authMiddleware } from "../middleware/auth";
import { accessibleApps, appAccess, callerOf, can, legacyPermission, type AppAccess } from "../lib/access";
import { hiddenProjects, platformOf } from "../lib/platforms";
import { ownerNames } from "../lib/owner-names";

const myApps = new Hono<{ Bindings: Env; Variables: AppVariables }>();

myApps.use("*", authMiddleware);

/**
 * The runtime's view of an app. `permission` keeps the old name for the
 * caller's level (view | edit | admin); `level` is the new one
 * (view | comment | edit | manage | owner).
 */
function shape(a: AppAccess, names?: ReadonlyMap<string, string>) {
  return {
    ...a.app,
    projectName: a.projectName,
    projectEnvironment: a.projectEnvironment,
    status: a.object.status,
    ownerId: a.object.ownerId,
    ...(names && { ownerName: (a.object.ownerId && names.get(a.object.ownerId)) ?? null }),
    level: a.level,
    actions: a.actions,
    permission: legacyPermission(a.level),
  };
}

/**
 * GET /my/apps[?platform=web|mobile]
 * Every app the signed-in user may use (lib/access accessibleApps): all of
 * the organization's for an Owner or Admin; otherwise what they own, what is
 * shared with them, their role or the organization, and anything open to
 * everyone. A super admin belongs to no organization and gets none, as before.
 * With `platform`, without the apps of projects hidden there (lib/platforms.ts).
 */
myApps.get("/", async (c) => {
  const db = c.get("db");
  const asked = platformOf(c.req.query("platform"));
  if (!asked.ok) return c.json({ error: asked.error }, 400);
  const all = await accessibleApps(db, callerOf(c));
  const hidden = asked.platform ? await hiddenProjects(db, all.map((a) => a.app.projectId), asked.platform) : new Set<string>();
  const list = all.filter((a) => !hidden.has(a.app.projectId));
  const names = await ownerNames(db, list.map((a) => a.object.ownerId));
  return c.json(list.map((a) => shape(a, names)));
});

/**
 * GET /my/apps/:appId
 * One app, only when the user may at least view it.
 */
myApps.get("/:appId", async (c) => {
  const access = await appAccess(c.get("db"), callerOf(c), c.req.param("appId"));
  if (!access) {
    return c.json({ error: "App not found" }, 404);
  }
  if (!can(access, "view")) {
    return c.json({ error: "Forbidden" }, 403);
  }
  return c.json(shape(access));
});

export default myApps;

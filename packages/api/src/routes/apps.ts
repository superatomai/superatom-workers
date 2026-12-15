import { Hono } from "hono";
import { eq, and } from "drizzle-orm";
import { apps, objects, projects, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, hasProjectPermission } from "../middleware/auth";
import { roleAndPermissions } from "../lib/permissions";
import {
  APP_OBJECT_TYPES,
  CREATE_PERMISSION,
  accessibleApps,
  appAccess,
  callerOf,
  can,
  ensureAppObjects,
  legacyPermission,
  projectAccess,
  projectActionDenied,
  type AppAccess,
} from "../lib/access";
import { projectAllowed, scopeOfRequest, scopeOfUser } from "../lib/project-scope";
import { actorOf, logAccess, logRefusal } from "../lib/access-log";
import { notifyAccess } from "../lib/access/notify";
import { OBJECT_ACTIONS } from "../lib/object-policy";
import { ownsSameName, sameNameMessage } from "../lib/item-names";
import { ownerNames } from "../lib/owner-names";

const appsRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

/**
 * These routes are mounted at "/" rather than under /orgs/:orgId, so there is no
 * org in the path for orgScopeGuard to check. Tenant isolation therefore has to
 * be enforced per request by resolving the project or app back to an
 * organization — without it, any authenticated user could read, and any admin
 * could modify or delete, apps belonging to any other tenant.
 *
 * Each route checks the specific action returned by lib/access.
 * Explicit denies can remove an action even from an org Owner or Admin.
 */
const DENIED_PROJECT = "Not permitted for this project";
const DENIED_APP = "Not permitted for this app";

async function denyProjectAccess(c: any, projectId: string): Promise<string | null> {
  const role = c.get("userRole");
  const callerOrgId = c.get("orgId");

  if (role === "super_admin") return null;
  if (!callerOrgId) return DENIED_PROJECT;

  const db = c.get("db");
  const [row] = await db
    .select({ orgId: projects.orgId })
    .from(projects)
    .where(eq(projects.id, projectId))
    .limit(1);

  if (!row || row.orgId !== callerOrgId) return DENIED_PROJECT;
  // Project scope (lib/project-scope.ts), and a deny on View: either closes the project to them.
  const scope = await scopeOfRequest(c);
  if (scope && !(await projectAllowed(db, scope, projectId))) return DENIED_PROJECT;
  if (scope && (await projectActionDenied(db, callerOf(c), projectId, "view"))) return DENIED_PROJECT;
  return null;
}

/**
 * A change from an SDK session. Someone signed in through a customer's app may
 * read what their level allows, but not change apps: the customer's backend
 * chooses which user its token names (same rule as adminOnly).
 */
function isSdkWrite(c: any): boolean {
  return c.get("tokenSource") === "sdk" && c.req.method !== "GET" && c.req.method !== "HEAD";
}

/** An app as returned: the app, plus who owns it, its status and the caller's level. Lists pass `names` for `ownerName`. */
function shape(a: AppAccess, names?: ReadonlyMap<string, string>) {
  return {
    ...a.app,
    projectName: a.projectName,
    ownerId: a.object.ownerId,
    ...(names && { ownerName: (a.object.ownerId && names.get(a.object.ownerId)) ?? null }),
    createdBy: a.object.createdBy ?? a.app.createdBy,
    status: a.object.status,
    level: a.level,
    actions: a.actions,
    // The old name for the level, read by the platform and runtime until they move to `level`.
    permission: legacyPermission(a.level),
  };
}

/**
 * The app and its effective actions, or a 404/403 response when the
 * app is missing or the caller lacks the requested action.
 */
async function requireLevel(
  c: any,
  appId: string,
  needed: "view" | "edit" | "delete" | "share" | "disable" | "handover"
): Promise<{ ok: false; response: Response } | { ok: true; access: AppAccess }> {
  const access = await appAccess(c.get("db"), callerOf(c), appId);
  if (!access) return { ok: false, response: c.json({ error: "App not found" }, 404) };
  if (!can(access, needed)) {
    await logRefusal(c, `needs ${needed} on this app`, { type: "object", id: access.object.id });
    const error = needed === "handover" ? "Only the owner can transfer this" : DENIED_APP;
    return { ok: false, response: c.json({ error }, 403) };
  }
  if (isSdkWrite(c)) return { ok: false, response: c.json({ error: "Not available to SDK sessions" }, 403) };
  return { ok: true, access };
}

/**
 * POST /projects/:projectId/apps
 * Create app in project. Needs the permission for that type of app (for
 * example dashboards.create); the creator becomes the owner.
 */
appsRouter.post("/projects/:projectId/apps", authMiddleware, async (c) => {
  const db = c.get("db");
  const projectId = c.req.param("projectId");
  const userId = c.get("userId");
  const { name, type, description, config, icon, isDefault } = await c.req.json<{
    name: string;
    type: "dashboard" | "app" | "report" | "chat_agent";
    description?: string;
    config?: Record<string, unknown>;
    icon?: string;
    isDefault?: boolean;
  }>();

  if (!name || !type) {
    return c.json({ error: "name and type are required" }, 400);
  }
  if (typeof name !== "string" || !name.trim() || name.length > 255) {
    return c.json({ error: "Invalid name" }, 400);
  }
  if (!(APP_OBJECT_TYPES as readonly string[]).includes(type)) {
    return c.json({ error: "Invalid type" }, 400);
  }
  if (isSdkWrite(c)) {
    return c.json({ error: "Not available to SDK sessions" }, 403);
  }

  const denied = await denyProjectAccess(c, projectId);
  if (denied) return c.json({ error: denied }, 403);
  const caller = callerOf(c);
  const projectRights = await projectAccess(db, caller, projectId);
  const canCreate = can(projectRights, "create") || (await hasProjectPermission(c, projectId, CREATE_PERMISSION[type]));
  if (!canCreate || await projectActionDenied(db, caller, projectId, "create")) {
    return c.json({ error: "Not permitted to create this app in the project" }, 403);
  }

  const [project] = await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, projectId)).limit(1);
  if (!project) return c.json({ error: "Project not found" }, 404);
  // The creator becomes its owner.
  if (await ownsSameName(db, userId, name, { projectId, type })) {
    return c.json({ error: sameNameMessage(type, name, "you") }, 409);
  }

  const [app] = await db
    .insert(apps)
    .values({ projectId, name, type, description, config, icon, isDefault, createdBy: userId })
    .returning();

  const object = (await ensureAppObjects(db, [{ app, orgId: project.orgId }])).get(app.id)!;
  return c.json({ ...app, ownerId: object.ownerId, status: object.status, level: "owner", actions: [...OBJECT_ACTIONS], permission: "admin" }, 201);
});

/**
 * GET /projects/:projectId/apps
 * The project's apps the caller may at least view, with their level.
 */
appsRouter.get("/projects/:projectId/apps", authMiddleware, async (c) => {
  const db = c.get("db");
  const projectId = c.req.param("projectId");

  const denied = await denyProjectAccess(c, projectId);
  if (denied) return c.json({ error: denied }, 403);

  const list = await accessibleApps(db, callerOf(c), projectId);
  const names = await ownerNames(db, list.map((a) => a.object.ownerId));
  return c.json(list.map((a) => shape(a, names)));
});

/**
 * GET /apps/:appId
 * Get app details (needs view).
 */
appsRouter.get("/apps/:appId", authMiddleware, async (c) => {
  const checked = await requireLevel(c, c.req.param("appId"), "view");
  if (!checked.ok) return checked.response;
  return c.json(shape(checked.access));
});

/**
 * PUT /apps/:appId
 * Update app. Its content (name, description, icon, config) needs edit; who
 * sees it and whether it exists (isDefault, isActive, type) needs manage.
 */
appsRouter.put("/apps/:appId", authMiddleware, async (c) => {
  const db = c.get("db");
  const appId = c.req.param("appId");
  const body = await c.req.json<{
    name?: string;
    type?: "dashboard" | "app" | "report" | "chat_agent";
    description?: string;
    config?: Record<string, unknown>;
    icon?: string | null;
    isActive?: boolean;
    isDefault?: boolean;
  }>();

  const checked = await requireLevel(c, appId, "edit");
  if (!checked.ok) return checked.response;
  if ((body.type !== undefined || body.isDefault !== undefined) && !can(checked.access, "share")) {
    return c.json({ error: DENIED_APP }, 403);
  }
  if (body.isActive !== undefined && !can(checked.access, "disable")) {
    return c.json({ error: DENIED_APP }, 403);
  }

  // Explicit allowlist. Spreading the body allowed setting any column —
  // including `projectId`, which would move an app into another tenant's project.
  const updates: {
    name?: string;
    type?: "dashboard" | "app" | "report" | "chat_agent";
    description?: string;
    config?: Record<string, unknown>;
    icon?: string | null;
    isActive?: boolean;
    isDefault?: boolean;
    updatedAt: Date;
  } = { updatedAt: new Date() };

  if (body.name !== undefined) {
    if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 255) {
      return c.json({ error: "Invalid name" }, 400);
    }
    // Checked against its owner, whoever renames it.
    const { app, object } = checked.access;
    if (object.ownerId && (await ownsSameName(db, object.ownerId, body.name, app))) {
      return c.json({ error: sameNameMessage(app.type, body.name, object.ownerId === c.get("userId") ? "you" : "they") }, 409);
    }
    updates.name = body.name;
  }
  if (body.type !== undefined) {
    if (!["dashboard", "app", "report", "chat_agent"].includes(body.type)) {
      return c.json({ error: "Invalid type" }, 400);
    }
    updates.type = body.type;
  }
  if (body.description !== undefined) {
    if (typeof body.description !== "string") {
      return c.json({ error: "Invalid description" }, 400);
    }
    updates.description = body.description;
  }
  if (body.icon !== undefined) {
    // null is a legitimate value here — it means "clear the icon", not "unset the field".
    if (body.icon !== null && typeof body.icon !== "string") {
      return c.json({ error: "Invalid icon" }, 400);
    }
    updates.icon = body.icon;
  }
  if (body.isActive !== undefined) {
    if (typeof body.isActive !== "boolean") {
      return c.json({ error: "Invalid isActive" }, 400);
    }
    updates.isActive = body.isActive;
  }
  if (body.isDefault !== undefined) {
    if (typeof body.isDefault !== "boolean") {
      return c.json({ error: "Invalid isDefault" }, 400);
    }
    updates.isDefault = body.isDefault;
  }
  if (body.config !== undefined) updates.config = body.config;

  const [updated] = await db
    .update(apps)
    .set(updates)
    .where(eq(apps.id, appId))
    .returning();

  if (!updated) {
    return c.json({ error: "App not found" }, 404);
  }
  // The object's type follows the app's, so a changed type keeps its owner and grants.
  if (updates.type && updates.type !== checked.access.object.type) {
    await db.update(objects).set({ type: updates.type, updatedAt: new Date() }).where(eq(objects.id, checked.access.object.id));
  }

  return c.json(shape({ ...checked.access, app: updated }));
});

/**
 * PUT /apps/:appId/owner — { userId }
 * Transfer the app to another active member of the same organization. Only its
 * current owner may (lib/access/rules.ts onlyOwnerHandsOver), not an org Owner or
 * Admin. The creator stays recorded as created_by.
 */
appsRouter.put("/apps/:appId/owner", authMiddleware, async (c) => {
  const db = c.get("db");
  const appId = c.req.param("appId");
  const body = await c.req.json<{ userId?: unknown }>().catch(() => ({}) as { userId?: unknown });

  const checked = await requireLevel(c, appId, "handover");
  if (!checked.ok) return checked.response;

  const userId = typeof body.userId === "string" ? body.userId : "";
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)) {
    return c.json({ error: "userId must be a valid UUID" }, 400);
  }
  const [target] = await db
    .select({ id: users.id, role: users.role, roleId: users.roleId })
    .from(users)
    .where(and(eq(users.id, userId), eq(users.orgId, checked.access.orgId), eq(users.isActive, true)))
    .limit(1);
  if (!target) return c.json({ error: "The new owner must be an active user of this organization" }, 400);
  // As for a project: an owner who can't sign in couldn't manage what they own.
  if (!(await roleAndPermissions(db, target)).permissions.includes("platform.access")) {
    return c.json({ error: "The new owner must be able to sign in to the platform" }, 400);
  }
  // They must be able to reach the app's project, or they would own something they cannot see.
  const targetScope = await scopeOfUser(db, userId);
  if (!targetScope || !(await projectAllowed(db, targetScope, checked.access.app.projectId))) {
    return c.json({ error: "The new owner cannot reach this app's project. Add them to the project first." }, 400);
  }
  const { app } = checked.access;
  if (await ownsSameName(db, userId, app.name, app)) {
    return c.json({ error: sameNameMessage(app.type, app.name, "they") }, 409);
  }

  const [object] = await db
    .update(objects)
    .set({ ownerId: userId, updatedAt: new Date() })
    .where(eq(objects.id, checked.access.object.id))
    .returning();
  await logAccess(db, {
    orgId: checked.access.orgId,
    actorId: actorOf(c),
    action: "object.handed_over",
    target: { type: "object", id: object.id },
    subjectId: userId,
    before: { ownerId: checked.access.object.ownerId },
    after: { ownerId: userId },
  });
  await notifyAccess(c.env, app.projectId);
  return c.json(shape({ ...checked.access, object }));
});

/**
 * PUT /apps/:appId/status — { status: "active" | "disabled" }
 * Disable an app (for example a chat agent) without deleting it, or enable it
 * again (needs manage). A disabled app stays visible only to those who manage it.
 */
appsRouter.put("/apps/:appId/status", authMiddleware, async (c) => {
  const db = c.get("db");
  const appId = c.req.param("appId");
  const body = await c.req.json<{ status?: unknown }>().catch(() => ({}) as { status?: unknown });
  if (body.status !== "active" && body.status !== "disabled") {
    return c.json({ error: "status must be active or disabled" }, 400);
  }

  const checked = await requireLevel(c, appId, "disable");
  if (!checked.ok) return checked.response;

  const [object] = await db
    .update(objects)
    .set({ status: body.status, updatedAt: new Date() })
    .where(eq(objects.id, checked.access.object.id))
    .returning();
  if (checked.access.object.status !== body.status) {
    await logAccess(db, {
      orgId: checked.access.orgId,
      actorId: actorOf(c),
      action: "object.status_changed",
      target: { type: "object", id: object.id },
      before: { status: checked.access.object.status },
      after: { status: body.status },
    });
  }
  return c.json(shape({ ...checked.access, object }));
});

/**
 * DELETE /apps/:appId
 * Delete app (needs Editor: an editor deletes, a manager also shares and
 * disables). Its object and every grant on it go with it.
 */
appsRouter.delete("/apps/:appId", authMiddleware, async (c) => {
  const db = c.get("db");
  const appId = c.req.param("appId");

  const checked = await requireLevel(c, appId, "delete");
  if (!checked.ok) return checked.response;

  const [deleted] = await db
    .delete(apps)
    .where(eq(apps.id, appId))
    .returning({ id: apps.id });

  if (!deleted) {
    return c.json({ error: "App not found" }, 404);
  }
  // Not a foreign key (objects can point at engine rows), so removed here; grants cascade.
  await db.delete(objects).where(eq(objects.id, checked.access.object.id));

  return c.json({ message: "App deleted" });
});

export default appsRouter;

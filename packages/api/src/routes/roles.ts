import { Hono } from "hono";
import { and, count, eq, inArray, isNull, or } from "drizzle-orm";
import { rolePermissions, roles, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, orgScopeGuard, requireFixed, requirePermission } from "../middleware/auth";
import { BUILT_IN_ROLES, ORG_PERMISSIONS, PERMISSION_CATALOGUE, PROJECT_PERMISSIONS, builtInRoleId, missingRequirements, recordRoleChange } from "../lib/permissions";
import { BUILT_IN_PROJECT_ROLES } from "../lib/project-roles";
import { actorOf, logAccess } from "../lib/access-log";
import { writeTogether } from "../lib/write-together";

/**
 * The organization's roles. Mounted at /orgs/:orgId/roles.
 *
 * - Org roles: the built-in Owner, Admin and Member, and the org's custom roles,
 *   each a set of org permissions. Owner and Admin are Admin in every project;
 *   anyone else gets a role in each project they are added to.
 * - The built-in project roles (Admin, Editor, Viewer) are listed too, read only. A
 *   project's own custom roles are made inside the project (routes/projects.ts).
 *
 * Anyone on the platform may read them (the users screens need the list);
 * creating, editing and deleting a custom org role is fixed to the Owner (FIXED
 * in lib/permissions.ts), never a permission a role could carry. Built-in roles
 * cannot be edited or deleted.
 */
const rolesRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

rolesRouter.use("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);
rolesRouter.post("*", requireFixed("manageRoles"));
rolesRouter.put("*", requireFixed("manageRoles"));
rolesRouter.delete("*", requireFixed("manageRoles"));

export const RESERVED_KEYS = ["owner", "admin", "member", "org_admin", "super_admin", "project_admin", "project_editor", "project_viewer"];

/** A key from a name: "Data Lead" → "data_lead". */
export const keyFrom = (name: string) =>
  name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 64);

export type RoleScope = "org" | "project";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The permissions a request asks for at one level, or the reason they are refused. */
export function checkedPermissions(value: unknown, scope: RoleScope = "org"): { ok: true; permissions: string[] } | { ok: false; error: string } {
  if (!Array.isArray(value)) return { ok: false, error: "permissions must be a list" };
  const allowed: readonly string[] = scope === "project" ? PROJECT_PERMISSIONS : ORG_PERMISSIONS;
  const list = [...new Set(value.map(String))];
  const unknown = list.filter((p) => !allowed.includes(p));
  if (unknown.length) {
    const other: readonly string[] = scope === "project" ? ORG_PERMISSIONS : PROJECT_PERMISSIONS;
    const misplaced = unknown.filter((p) => other.includes(p));
    return {
      ok: false,
      error: misplaced.length === unknown.length
        ? `${misplaced.join(", ")} belong in ${scope === "project" ? "an org role" : "a project role"}`
        : `Unknown permissions: ${unknown.join(", ")}`,
    };
  }
  const missing = missingRequirements(list, allowed);
  if (missing) return { ok: false, error: missing };
  return { ok: true, permissions: list };
}

/** A custom org role of this org, or undefined. */
async function customOrgRole(db: any, orgId: string, roleId: string) {
  if (!UUID_RE.test(roleId)) return undefined;
  const [row] = await db
    .select()
    .from(roles)
    .where(and(eq(roles.id, roleId), eq(roles.orgId, orgId), eq(roles.scope, "org"), isNull(roles.projectId)))
    .limit(1);
  return row as typeof roles.$inferSelect | undefined;
}

/**
 * GET /orgs/:orgId/roles/catalogue
 * Every permission, grouped by module, with what it allows, what it requires
 * (`requires`, one step) and its level (org or project). What a role screen offers.
 */
rolesRouter.get("/catalogue", (c) => c.json({ modules: PERMISSION_CATALOGUE }));

/**
 * GET /orgs/:orgId/roles
 * The org roles (built-in and this org's), each with its permissions, how many
 * active people hold it; and the built-in project
 * roles (Admin, Editor, Viewer).
 */
rolesRouter.get("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;

  const rows = await db
    .select()
    .from(roles)
    // Never super_admin (scope platform), nor one project's own roles.
    .where(
      or(
        and(eq(roles.scope, "org"), isNull(roles.projectId), or(isNull(roles.orgId), eq(roles.orgId, orgId))),
        and(eq(roles.scope, "project"), eq(roles.isSystem, true))
      )
    );
  const customIds = rows.filter((r) => !r.isSystem).map((r) => r.id);
  const [perms, holders] = await Promise.all([
    customIds.length ? db.select().from(rolePermissions).where(inArray(rolePermissions.roleId, customIds)) : Promise.resolve([]),
    db.select({ roleId: users.roleId, n: count() }).from(users)
      .where(and(eq(users.orgId, orgId), eq(users.isActive, true)))
      .groupBy(users.roleId),
  ]);

  const BUILT_IN_ORDER = ["owner", "admin", "member", "project_admin", "project_viewer"];
  const builtInPermissions = (key: string) =>
    [...((BUILT_IN_ROLES as Record<string, readonly string[]>)[key] ?? (BUILT_IN_PROJECT_ROLES as Record<string, readonly string[]>)[key] ?? [])];

  return c.json(
    rows
      // Built-in first (in their order), then custom roles by name.
      .sort((a, b) => Number(b.isSystem) - Number(a.isSystem) || BUILT_IN_ORDER.indexOf(a.key) - BUILT_IN_ORDER.indexOf(b.key) || a.name.localeCompare(b.name))
      .map((r) => ({
        id: r.id,
        key: r.key,
        name: r.name,
        description: r.description,
        scope: r.scope,
        projectId: r.projectId,
        isSystem: r.isSystem,
        permissions: r.isSystem ? builtInPermissions(r.key) : perms.filter((p) => p.roleId === r.id).map((p) => p.permission),
        members: r.scope === "org" ? Number(holders.find((x) => x.roleId === r.id)?.n ?? 0) : 0,
        createdAt: r.createdAt,
        updatedAt: r.updatedAt,
      }))
  );
});

/**
 * POST /orgs/:orgId/roles — { name, description?, permissions: string[] }
 * Create a custom org role. Its key is made from the name and is unique in the org.
 * A project's own roles are made in the project: POST /orgs/:orgId/projects/:projectId/roles.
 */
rolesRouter.post("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const body = await c.req.json<{ name?: unknown; description?: unknown; scope?: unknown; permissions?: unknown }>().catch(() => ({}) as any);

  if (body.scope !== undefined && body.scope !== "org") return c.json({ error: "A project's roles are made inside the project" }, 400);
  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!name || name.length > 255) return c.json({ error: "name is required (at most 255 characters)" }, 400);
  if (body.description !== undefined && body.description !== null && typeof body.description !== "string") {
    return c.json({ error: "description must be text" }, 400);
  }
  const checked = checkedPermissions(body.permissions ?? [], "org");
  if (!checked.ok) return c.json({ error: checked.error }, 400);

  const key = keyFrom(name);
  if (!key || RESERVED_KEYS.includes(key)) return c.json({ error: `"${name}" is reserved for a built-in role` }, 400);
  const [clash] = await db
    .select({ id: roles.id })
    .from(roles)
    .where(and(eq(roles.orgId, orgId), isNull(roles.projectId), eq(roles.key, key)))
    .limit(1);
  if (clash) return c.json({ error: `A role named "${name}" already exists` }, 409);

  // The id is made here so the role and its permissions are saved together.
  const roleId = crypto.randomUUID();
  const description = (body.description as string | undefined) ?? null;
  await writeTogether(db, [
    db.insert(roles).values({ id: roleId, orgId, key, name, description, scope: "org", isSystem: false, createdBy: c.get("userId") }),
    checked.permissions.length > 0 &&
      db.insert(rolePermissions).values(checked.permissions.map((permission) => ({ roleId, permission }))),
  ]);
  const [role] = await db.select().from(roles).where(eq(roles.id, roleId)).limit(1);
  await logAccess(db, {
    orgId,
    actorId: actorOf(c),
    action: "role.created",
    target: { type: "role", id: role.id },
    after: { key, name: role.name, permissions: checked.permissions },
  });
  return c.json({ ...role, permissions: checked.permissions, members: 0 }, 201);
});

/**
 * PUT /orgs/:orgId/roles/:roleId — { name?, description?, permissions? }
 * Edit a custom org role. Its holders get the new permissions on their next request.
 */
rolesRouter.put("/:roleId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const role = await customOrgRole(db, orgId, c.req.param("roleId"));
  if (!role) return c.json({ error: "Role not found" }, 404);
  if (role.isSystem) return c.json({ error: "Built-in roles cannot be edited" }, 400);

  const body = await c.req.json<{ name?: unknown; description?: unknown; permissions?: unknown }>().catch(() => ({}) as any);
  const updates: { name?: string; description?: string | null; updatedAt: Date } = { updatedAt: new Date() };
  if (body.name !== undefined) {
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name || name.length > 255) return c.json({ error: "name is required (at most 255 characters)" }, 400);
    updates.name = name;
  }
  if (body.description !== undefined) {
    if (body.description !== null && typeof body.description !== "string") return c.json({ error: "description must be text" }, 400);
    updates.description = body.description as string | null;
  }
  let permissions: string[] | undefined;
  if (body.permissions !== undefined) {
    const checked = checkedPermissions(body.permissions, "org");
    if (!checked.ok) return c.json({ error: checked.error }, 400);
    permissions = checked.permissions;
  }

  const previous = (await db.select().from(rolePermissions).where(eq(rolePermissions.roleId, role.id))).map((p) => p.permission);
  await writeTogether(db, [
    db.update(roles).set(updates).where(eq(roles.id, role.id)),
    permissions && db.delete(rolePermissions).where(eq(rolePermissions.roleId, role.id)),
    !!permissions?.length && db.insert(rolePermissions).values(permissions.map((permission) => ({ roleId: role.id, permission }))),
  ]);
  const [updated] = await db.select().from(roles).where(eq(roles.id, role.id)).limit(1);
  const current = permissions ?? previous;
  await logAccess(db, {
    orgId,
    actorId: actorOf(c),
    action: "role.edited",
    target: { type: "role", id: role.id },
    before: { name: role.name, description: role.description, permissions: previous },
    after: { name: updated.name, description: updated.description, permissions: current },
  });
  return c.json({ ...updated, permissions: current });
});

/**
 * DELETE /orgs/:orgId/roles/:roleId
 * Delete a custom org role. Whoever holds it becomes a Member, so nobody is left without a role.
 */
rolesRouter.delete("/:roleId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const role = await customOrgRole(db, orgId, c.req.param("roleId"));
  if (!role) return c.json({ error: "Role not found" }, 404);
  if (role.isSystem) return c.json({ error: "Built-in roles cannot be deleted" }, 400);
  const memberId = await builtInRoleId(db, "member");
  if (!memberId) return c.json({ error: "The Member role is not set up yet; run the roles migration" }, 500);

  const [permissions, holders] = await Promise.all([
    db.select().from(rolePermissions).where(eq(rolePermissions.roleId, role.id)),
    db.select({ id: users.id }).from(users).where(eq(users.roleId, role.id)),
  ]);
  await writeTogether(db, [
    holders.length > 0 && db.update(users).set({ roleId: memberId, updatedAt: new Date() }).where(eq(users.roleId, role.id)),
    db.delete(roles).where(eq(roles.id, role.id)),
  ]);

  const actorId = actorOf(c);
  await logAccess(db, {
    orgId,
    actorId,
    action: "role.deleted",
    target: { type: "role", id: role.id },
    before: { key: role.key, name: role.name, permissions: permissions.map((p) => p.permission) },
  });
  for (const { id } of holders) {
    await recordRoleChange(db, { orgId, userId: id, changedBy: actorId, fromRole: role.key, toRole: "member" });
  }
  return c.json({ message: "Role deleted", moved: holders.length });
});

export default rolesRouter;

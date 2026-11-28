import { Hono } from "hono";
import { and, eq, inArray, isNull, or } from "drizzle-orm";
import { objectGrants, objectRoleActions, objectRoles } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, orgScopeGuard, requireFixed, requirePermission } from "../middleware/auth";
import { OBJECT_ACTIONS } from "../lib/object-policy";
import { actorOf, logAccess } from "../lib/access-log";

/**
 * Access levels a share can have. Mounted at /orgs/:orgId/object-roles.
 *
 * Sharing uses the built-in Viewer, Editor and Manager only; narrowing one
 * share further is done by taking actions away (denials). An org can no
 * longer create or change its own (custom) levels. One made earlier is still
 * listed, so a share saved with it shows its name, and the Owner can delete it.
 */
const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);
router.delete("*", requireFixed("manageRoles"));

async function withActions(db: any, roles: (typeof objectRoles.$inferSelect)[]) {
  const rows = roles.length
    ? await db.select().from(objectRoleActions).where(inArray(objectRoleActions.roleId, roles.map((r) => r.id)))
    : [];
  return roles.map((role) => ({
    ...role,
    actions: OBJECT_ACTIONS.filter((action) => rows.some((row: typeof objectRoleActions.$inferSelect) => row.roleId === role.id && row.action === action)),
  }));
}

/** GET / — the built-in levels first, then any this org made earlier. */
router.get("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const roles = await db.select().from(objectRoles)
    .where(or(isNull(objectRoles.orgId), eq(objectRoles.orgId, orgId)))
    .orderBy(objectRoles.isSystem, objectRoles.name);
  return c.json(await withActions(db, roles.sort((a, b) => Number(b.isSystem) - Number(a.isSystem))));
});

/** DELETE /:roleId — removes an old custom level; refused while a share still uses it. */
router.delete("/:roleId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const roleId = c.req.param("roleId");
  if (!UUID.test(roleId)) return c.json({ error: "Role not found" }, 404);
  const [role] = await db.select().from(objectRoles)
    .where(and(eq(objectRoles.id, roleId), eq(objectRoles.orgId, orgId), eq(objectRoles.isSystem, false))).limit(1);
  if (!role) return c.json({ error: "Role not found" }, 404);
  const [assigned] = await db.select({ id: objectGrants.id }).from(objectGrants).where(eq(objectGrants.objectRoleId, roleId)).limit(1);
  if (assigned) return c.json({ error: "Remove this role from all grants first" }, 409);
  const [withItsActions] = await withActions(db, [role]);
  await db.delete(objectRoles).where(eq(objectRoles.id, roleId));
  // The name and actions are kept in the log: the role itself is gone.
  await logAccess(db, { orgId, actorId: actorOf(c), action: "role.deleted",
    target: { type: "role", id: roleId },
    before: { kind: "object", name: role.name, objectType: role.objectType, actions: withItsActions.actions } });
  return c.json({ message: "Object role deleted" });
});

export default router;

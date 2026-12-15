import { Hono } from "hono";
import { eq, and, or, isNull, inArray } from "drizzle-orm";
import { apps, objectDenials, objectGrants, objects, organizations, rolePermissions, roles, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware } from "../middleware/auth";
import { APP_OBJECT_TYPES, appAccess, callerOf, can, givenByOwners, isOwnedType, mayRestrict, roleRestrictionsOn, sharedFreely, type AppAccess } from "../lib/access";
import { projectPermissions } from "../middleware/auth";
import { projectAllowed, scopeOfUser } from "../lib/project-scope";
import { accessList, appItem, defaultAppOf, shareCeiling } from "../lib/access-list";
import { actorOf, logAccess, logRefusal } from "../lib/access-log";
import { notifyAccess } from "../lib/access/notify";
import { OBJECT_ACTIONS, isObjectAction, type ObjectAction } from "../lib/object-policy";
import { BUILT_IN_ROLES, hasFixedPower, orgRoleOf, roleAndPermissions, type BuiltInRole } from "../lib/permissions";
import type { Database } from "../db";

const permissionsRouter = new Hono<{
  Bindings: Env;
  Variables: AppVariables;
}>();

/**
 * Sharing one app with people (object_grants, principal "user").
 *
 * These routes are NOT nested under /orgs/:orgId, so tenant isolation is
 * enforced per request by resolving the app and the target user back to an
 * organization. Without it, a caller who knew an appId could grant themselves
 * access to another tenant's app.
 *
 * Who may share: anyone with `manage` on the app (its owner, a manager, an org
 * Owner or Admin). The request and response keep the old `permission` field
 * (view | edit | admin, admin meaning manage) and add `level`
 * (view | comment | edit | manage).
 */
permissionsRouter.use("*", authMiddleware);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const DENIED_APP = "Not permitted for this app";
const DENIED_USER = "Not permitted for this user";

/** Whether the caller may change restrictions on an item (lib/access/rules.ts mayRestrict): its owner, org Owner/Admins, the project's Admins. */
async function callerMayRestrict(c: any, target: ShareTarget): Promise<boolean> {
  if (givenByOwners(target.object.type).length) return can(target, "handover");
  return mayRestrict({
    isItemOwner: !!target.object.ownerId && target.object.ownerId === c.get("userId"),
    userRole: c.get("userRole"),
    projectPermissions: await projectPermissions(c, target.projectId),
  });
}

async function projectOwnerOf(db: Database, projectId: string): Promise<string | null> {
  const [project] = await db.select({ ownerId: objects.ownerId }).from(objects)
    .where(and(eq(objects.type, "project"), eq(objects.refId, projectId))).limit(1);
  return project?.ownerId ?? null;
}

/**
 * The restrictions on the caller's own role here, which they may not lift: only someone above them
 * does. None for its owner, the project's owner and the org Owner, who are above every role here.
 */
async function onOwnRole(c: any, target: ShareTarget): Promise<{ id: string; action: string }[]> {
  const db: Database = c.get("db");
  const caller = callerOf(c);
  if (hasFixedPower(caller.orgRole, "manageRoles") || target.object.ownerId === caller.userId) return [];
  const restrictions = await roleRestrictionsOn(db, caller, target.object.id);
  return restrictions.length && (await projectOwnerOf(db, target.projectId)) === caller.userId ? [] : restrictions;
}
const OWN_ROLE = "That was taken away from your own role. Only its owner, the project's owner or the org Owner can give it back";

/**
 * The app's object when the caller may manage it, or the response to send
 * instead. Another organization's app reads as 403, as before.
 */
async function managedObject(c: any, appId: string): Promise<{ ok: false; response: Response } | { ok: true; access: AppAccess }> {
  if (!UUID_RE.test(appId)) return { ok: false, response: c.json({ error: "appId must be a valid UUID" }, 400) };
  const access = await appAccess(c.get("db"), callerOf(c), appId);
  if (!access) return { ok: false, response: c.json({ error: DENIED_APP }, 403) };
  if (!can(access, "share")) {
    await logRefusal(c, "needs share on this app", { type: "object", id: access.object.id });
    return { ok: false, response: c.json({ error: DENIED_APP }, 403) };
  }
  if (c.get("tokenSource") === "sdk" && c.req.method !== "GET") {
    return { ok: false, response: c.json({ error: "Not available to SDK sessions" }, 403) };
  }
  return { ok: true, access };
}

/**
 * Project scope (lib/project-scope.ts): sharing with someone who cannot reach
 * the app's project would give them nothing, so it is refused with the reason
 * instead of quietly doing nothing.
 */
async function userReachesProject(db: any, userId: string, projectId: string): Promise<string | null> {
  const scope = await scopeOfUser(db, userId);
  if (scope && (await projectAllowed(db, scope, projectId))) return null;
  return "They cannot reach this app's project. Add them to the project first.";
}

/** The user being given access must belong to the app's organization, and reach its project. */
async function denyUser(c: any, userId: string, orgId: string, projectId: string): Promise<string | null> {
  const [row] = await c
    .get("db")
    .select({ orgId: users.orgId })
    .from(users)
    .where(eq(users.id, userId))
    .limit(1);
  if (!row || row.orgId !== orgId) return DENIED_USER;
  return userReachesProject(c.get("db"), userId, projectId);
}

/** An app as something shared, for the access log. */
const appTarget = (access: AppAccess): ShareTarget => ({ object: access.object, orgId: access.orgId, projectId: access.app.projectId, actions: access.actions });

// ═══ Grants to anyone: a user, a role or the whole organization ═══
//
// By grant id, for every kind of recipient:
//   user     that person
//   role     everyone holding that role (built-in or this org's custom role)
//   org      everyone in the organization
// A project's members are not a recipient: something inside a project is for
// that project's people already, and another project's members may not reach it.

const PRINCIPAL_TYPES = ["user", "role", "org"] as const;
type PrincipalType = (typeof PRINCIPAL_TYPES)[number];

/** Whether the recipient exists and belongs to the app's organization; the error when not. */
async function denyPrincipal(c: any, type: PrincipalType, id: string, orgId: string, projectId: string): Promise<string | null> {
  const db = c.get("db");
  if (type === "org") return id === orgId ? null : "The organization must be the app's own";
  if (type === "user") {
    const [u] = await db.select({ id: users.id }).from(users).where(and(eq(users.id, id), eq(users.orgId, orgId))).limit(1);
    if (!u) return DENIED_USER;
    return userReachesProject(db, id, projectId);
  }
  // A role is a group of people in the project: a built-in project role, or this project's own.
  const [r] = await db
    .select({ id: roles.id })
    .from(roles)
    .where(and(
      eq(roles.id, id),
      eq(roles.scope, "project"),
      or(and(isNull(roles.orgId), isNull(roles.projectId)), and(eq(roles.orgId, orgId), eq(roles.projectId, projectId)))
    ))
    .limit(1);
  return r ? null : "Share with one of this project's roles";
}

/** What a set of sharing routes acts on: an app, a project or a data source. */
export type ShareTarget = { object: typeof objects.$inferSelect; orgId: string; projectId: string; actions: ObjectAction[] };
type Resolved = { ok: false; response: Response } | { ok: true; target: ShareTarget };

/**
 * Whether whoever a share is for uses the platform, and so may be given more
 * than View. A person or role without platform.access only views (as a Viewer
 * site role caps everything shared in Tableau); so do a project's members and
 * everyone in the org, as both include such people.
 */
async function usesPlatform(db: Database, principalType: string, principalId: string): Promise<boolean> {
  if (principalType === "user") {
    const [user] = await db.select({ id: users.id, role: users.role, roleId: users.roleId }).from(users)
      .where(eq(users.id, principalId)).limit(1);
    return !!user && (await roleAndPermissions(db, user)).permissions.includes("platform.access");
  }
  if (principalType === "role") {
    const [role] = await db.select({ key: roles.key, isSystem: roles.isSystem, scope: roles.scope }).from(roles)
      .where(eq(roles.id, principalId)).limit(1);
    if (!role) return false;
    // A project role counts only for people who sign in (lib/project-roles.ts).
    if (role.scope === "project") return true;
    if (role.isSystem) return (BUILT_IN_ROLES[role.key as BuiltInRole] ?? []).includes("platform.access");
    const [held] = await db.select({ p: rolePermissions.permission }).from(rolePermissions)
      .where(and(eq(rolePermissions.roleId, principalId), eq(rolePermissions.permission, "platform.access"))).limit(1);
    return !!held;
  }
  return false;
}

/** What a share may carry: every action but transferring ownership (the owner's alone). */
const SHAREABLE: readonly ObjectAction[] = OBJECT_ACTIONS.filter((a) => a !== "handover");

/** For someone callerMayRestrict refuses: who may. */
const narrowersOnly = (target: ShareTarget) =>
  `Only its owner${givenByOwners(target.object.type).length ? " and the project's owner" : ", an org Owner or Admin, or the project's Admins"} can take actions away on it, or give them back`;

/** Why the caller may not change a share from `before` to `after`, or null: some actions only the owners give or take away. */
function ownersChange(target: ShareTarget, before: readonly unknown[], after: readonly unknown[]): string | null {
  if (can(target, "handover")) return null;
  return givenByOwners(target.object.type).some((a) => before.includes(a) !== after.includes(a)) ? "Only its owner and the project's owner can change that" : null;
}

/**
 * The actions a share request gives, ticked one by one; `before`: what the share gives now.
 * Refused without View, with an action the sharer lacks, with more than View for someone who
 * does not use the platform, or with what was taken from their role, unless the sharer may give that back.
 */
async function chosenActions(
  c: any,
  target: ShareTarget,
  principal: { type: string; id: string },
  body: { actions?: unknown },
  before: readonly string[] = []
): Promise<{ ok: true; actions: ObjectAction[] } | { ok: false; error: string }> {
  const db: Database = c.get("db");
  if (!Array.isArray(body.actions)) return { ok: false, error: 'Give the actions to share, e.g. ["view", "edit"]' };
  const refused = ownersChange(target, before, body.actions);
  if (refused) return { ok: false, error: refused };
  // What only the owners give is unchanged by now, so anyone else may keep it as it is.
  const checked = checkedShareActions(body.actions, [...target.actions, ...givenByOwners(target.object.type)]);
  if (!checked.ok) return checked;
  if (checked.actions.some((a) => a !== "view") && !(await usesPlatform(db, principal.type, principal.id))) {
    return { ok: false, error: "Only View can be given to someone who does not use the platform" };
  }
  // What a share may give (lib/access-list.ts shareCeiling): on a dashboard, data source and the
  // like, anything but delete and hand over; on a project, within the person's role.
  const ceiling = await shareCeiling(db, target, principal);
  if (!ceiling) return { ok: false, error: "They aren't in this project: add them to it first" };
  const givenBack = checked.actions.filter((a) => ceiling.takenFromRole.includes(a) && !before.includes(a));
  if (givenBack.length && !(await callerMayRestrict(c, target))) {
    return { ok: false, error: `Their role can't ${givenBack.join(", ")} here. ${narrowersOnly(target)}` };
  }
  // Nor hand on, person by person, what was taken from the sharer's own role.
  if (givenBack.length && (await onOwnRole(c, target)).some((r) => givenBack.some((a) => a === r.action))) return { ok: false, error: OWN_ROLE };
  const beyond = checked.actions.filter((a) => !ceiling.actions.includes(a));
  return beyond.length ? { ok: false, error: beyondCeiling(target.object.type, principal.type, beyond, ceiling.roleName) } : checked;
}

/** Why a share asks for more than it may give (shareCeiling), in words for the person sharing. Exported for its tests. */
export function beyondCeiling(type: string, principalType: string, beyond: ObjectAction[], roleName: string | null): string {
  if (isOwnedType(type)) {
    return beyond.includes("delete") ? "Only its owner can delete it: that can't be shared" : "Everyone in this project can be given View only";
  }
  if (principalType !== "user") return "A share with a role or everyone gives View only: what else they may do comes from their role";
  if (sharedFreely(type)) return "Delete comes only from their role in the project: it can't be shared";
  return `Their role here (${roleName ?? "none"}) doesn't allow ${beyond.join(", ")}. Change their role in the project to give more.`;
}

/** The ticked actions, in order, if a sharer holding `sharerActions` may give them. Exported for its tests. */
export function checkedShareActions(wanted: unknown[], sharerActions: readonly ObjectAction[]): { ok: true; actions: ObjectAction[] } | { ok: false; error: string } {
  if (wanted.some((a) => !SHAREABLE.includes(a as ObjectAction))) return { ok: false, error: `Actions must be among: ${SHAREABLE.join(", ")}` };
  const actions = SHAREABLE.filter((a) => wanted.includes(a));
  if (!actions.includes("view")) return { ok: false, error: "A share needs View" };
  if (actions.some((a) => !sharerActions.includes(a))) return { ok: false, error: "Cannot give actions you do not have" };
  return { ok: true, actions };
}

const sameActions = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x) => b.includes(x));

/**
 * The four sharing routes (list, share, change the role, stop sharing) on any
 * kind of object, at `path`. `resolve` finds the object and refuses anyone who
 * cannot manage it, so every kind is shared by the same rules.
 */
export function shareRoutes(router: Hono<any>, path: string, resolve: (c: any) => Promise<Resolved>) {
  router.get(path, async (c) => {
    const checked = await resolve(c);
    if (!checked.ok) return checked.response;
    const { target } = checked;
    const db = c.get("db");
    return c.json({
      ...(await sharingOf(db, target.object)),
      // For the Permissions panel: what you can give (only what you hold), what only the owners
      // give, whether you may take actions away, and whether it's available to everyone.
      myActions: target.actions,
      givenByOwners: givenByOwners(target.object.type),
      mayRestrict: await callerMayRestrict(c, target),
      everyone: await openToEveryone(db, target),
    });
  });

  router.post(path, async (c) => {
    const db = c.get("db");
    const checked = await resolve(c);
    if (!checked.ok) return checked.response;
    const { target } = checked;
    // A whole project is not shared any more: a person's role in it is their project
    // role (the project's Users page). Shares made before stay readable and removable.
    if (target.object.type === "project") {
      return c.json({ error: "Give them a role in the project instead of sharing it" }, 400);
    }

    const body = await c.req.json<{ principalType?: unknown; principalId?: unknown; actions?: unknown }>().catch(() => ({}) as any);
    const principalType = body.principalType as PrincipalType;
    const principalId = typeof body.principalId === "string" ? body.principalId : "";
    if (!(PRINCIPAL_TYPES as readonly string[]).includes(principalType)) {
      return c.json({ error: "principalType must be user, role or org" }, 400);
    }
    if (!UUID_RE.test(principalId)) return c.json({ error: "principalId must be a valid UUID" }, 400);
    const chosen = await chosenActions(c, target, { type: principalType, id: principalId }, body);
    if (!chosen.ok) return c.json({ error: chosen.error }, 400);

    const denied = await denyPrincipal(c, principalType, principalId, target.orgId, target.projectId);
    if (denied) return c.json({ error: denied }, 403);

    const [grant] = await db
      .insert(objectGrants)
      .values({ objectId: target.object.id, principalType, principalId, actions: chosen.actions, grantedBy: c.get("userId") })
      .onConflictDoNothing()
      .returning();
    if (!grant) return c.json({ error: "Already shared with them. Change what they can do instead." }, 409);
    await logGrant(c, target, "grant.added", grant, null, chosen.actions);
    return c.json(grant, 201);
  });

  router.put(`${path}/:grantId`, async (c) => {
    const db = c.get("db");
    const checked = await resolve(c);
    if (!checked.ok) return checked.response;

    // Whole-project shares are only readable and removable now (see POST).
    if (checked.target.object.type === "project") {
      return c.json({ error: "Give them a role in the project instead of sharing it" }, 400);
    }
    const body = await c.req.json<{ actions?: unknown }>().catch(() => ({}) as any);
    const grantId = c.req.param("grantId");
    if (!UUID_RE.test(grantId)) return c.json({ error: "Grant not found" }, 404);

    const where = and(eq(objectGrants.id, grantId), eq(objectGrants.objectId, checked.target.object.id));
    const [before] = await db.select().from(objectGrants).where(where).limit(1);
    if (!before) return c.json({ error: "Grant not found" }, 404);
    const principal = { type: before.principalType, id: before.principalId };
    const chosen = await chosenActions(c, checked.target, principal, body, before.actions);
    if (!chosen.ok) return c.json({ error: chosen.error }, 400);
    const [updated] = await db.update(objectGrants).set({ actions: chosen.actions }).where(where).returning();
    if (!sameActions(before.actions, chosen.actions)) {
      await logGrant(c, checked.target, "grant.changed", updated, before.actions, chosen.actions);
    }
    return c.json(updated);
  });

  router.delete(`${path}/:grantId`, async (c) => {
    const checked = await resolve(c);
    if (!checked.ok) return checked.response;
    const grantId = c.req.param("grantId");
    if (!UUID_RE.test(grantId)) return c.json({ error: "Grant not found" }, 404);

    const db: Database = c.get("db");
    const [grant] = await db.select().from(objectGrants)
      .where(and(eq(objectGrants.id, grantId), eq(objectGrants.objectId, checked.target.object.id))).limit(1);
    if (!grant) return c.json({ error: "Grant not found" }, 404);
    const refused = ownersChange(checked.target, grant.actions, []);
    if (refused) return c.json({ error: refused }, 403);
    // Restrictions stay: they narrow what the role gives, not the share.
    await db.delete(objectGrants).where(eq(objectGrants.id, grant.id));
    await logGrant(c, checked.target, "grant.removed", grant, grant.actions, null);
    return c.json({ message: "No longer shared" });
  });
}


/** Each user's org role (owner, admin, member, a custom key, or super_admin), by id. */
async function orgRolesOf(db: Database, ids: (string | null)[]): Promise<Map<string, string>> {
  const wanted = [...new Set(ids.filter((id): id is string => !!id))];
  if (!wanted.length) return new Map();
  const rows = await db
    .select({ id: users.id, role: users.role, roleKey: roles.key })
    .from(users)
    .leftJoin(roles, eq(users.roleId, roles.id))
    .where(inArray(users.id, wanted));
  return new Map(rows.map((r) => [r.id, orgRoleOf(r)]));
}

/** Whether an Owner made a deny rule; one whose maker is gone counts as the Owner's, so it stays protected. */
const byOwner = (roleOf: Map<string, string>, createdBy: string | null) =>
  !createdBy || hasFixedPower(roleOf.get(createdBy), "manageRoles");

/**
 * Deny rules on one object. Each takes one action away from a person, a role or
 * everyone, an Admin included, but never from its own owner. Only the org Owner
 * and the item's owner add or remove them; whoever can share it may read them.
 */
export function denialRoutes(router: Hono<any>, path: string, resolve: (c: any) => Promise<Resolved>) {
  type Checked = { ok: false; response: Response } | { ok: true; target: ShareTarget; isOwner: boolean };

  async function checked(c: any): Promise<Checked> {
    const resolved = await resolve(c);
    if (!resolved.ok) return resolved;
    const { target } = resolved;
    if (c.get("userRole") !== "super_admin" && c.get("orgId") !== target.orgId) {
      return { ok: false, response: c.json({ error: "Not permitted for this object" }, 403) };
    }
    if (!(await projectAllowed(c.get("db"), callerOf(c), target.projectId))) {
      return { ok: false, response: c.json({ error: "Not permitted for this project" }, 403) };
    }
    const isOwner = await callerMayRestrict(c, target);
    if (!isOwner && !can(target, "share")) {
      await logRefusal(c, "needs share to restrict access", { type: "object", id: target.object.id });
      return { ok: false, response: c.json({ error: "Requires share on this" }, 403) };
    }
    const refused = refuseSdkChange(c);
    return refused ? { ok: false, response: refused } : { ok: true, target, isOwner };
  }

  const SELF = "You can't change your own access";

  router.get(path, async (c) => {
    const result = await checked(c);
    if (!result.ok) return result.response;
    const db: Database = c.get("db");
    const rows = await db.select().from(objectDenials).where(eq(objectDenials.objectId, result.target.object.id));
    const roleOf = await orgRolesOf(db, rows.map((r) => r.createdBy));
    const own = await onOwnRole(c, result.target);
    return c.json(rows.map((r) => ({ ...r, byOwner: byOwner(roleOf, r.createdBy), onYourRole: own.some((o) => o.id === r.id) })));
  });

  router.post(path, async (c) => {
    const result = await checked(c);
    if (!result.ok) return result.response;
    const body = await c.req.json<{ principalType?: unknown; principalId?: unknown; action?: unknown; reason?: unknown }>().catch(() => ({} as any));
    const principalType = body.principalType as PrincipalType;
    const principalId = typeof body.principalId === "string" ? body.principalId : "";
    if (!(PRINCIPAL_TYPES as readonly string[]).includes(principalType) || !UUID_RE.test(principalId) || !isObjectAction(body.action)) {
      return c.json({ error: "principalType, principalId and a known action are required" }, 400);
    }
    if (body.reason != null && typeof body.reason !== "string") return c.json({ error: "Invalid reason" }, 400);
    const denied = await denyPrincipal(c, principalType, principalId, result.target.orgId, result.target.projectId);
    if (denied) return c.json({ error: denied }, 403);
    // Its own owner keeps everything, whoever asks.
    if (principalType === "user" && principalId === result.target.object.ownerId) {
      return c.json({ error: "Cannot restrict its owner" }, 403);
    }
    // Nor the project's owner, on anything in their project: they can do anything there (1 Dec).
    if (principalType === "user" && isOwnedType(result.target.object.type)) {
      if ((await projectOwnerOf(c.get("db"), result.target.projectId)) === principalId) return c.json({ error: "Cannot restrict the project's owner: they can do anything in their project" }, 403);
    }
    // Nobody changes their own access.
    if (principalType === "user" && principalId === c.get("userId")) {
      await logRefusal(c, SELF, { type: "object", id: result.target.object.id });
      return c.json({ error: SELF }, 403);
    }
    if (!result.isOwner) {
      await logRefusal(c, narrowersOnly(result.target), { type: "object", id: result.target.object.id });
      return c.json({ error: narrowersOnly(result.target) }, 403);
    }
    const [row] = await c.get("db").insert(objectDenials).values({
      objectId: result.target.object.id, principalType, principalId,
      action: body.action, reason: body.reason as string | undefined, createdBy: c.get("userId"),
    }).onConflictDoNothing().returning();
    if (!row) return c.json({ error: "This deny already exists" }, 409);
    await notifyAccess(c.env, result.target.projectId);
    await logAccess(c.get("db"), { orgId: result.target.orgId, actorId: actorOf(c), action: "denial.added",
      target: { type: "object", id: result.target.object.id }, subjectId: principalType === "user" ? principalId : null,
      after: { principalType, principalId, action: body.action, reason: row.reason } });
    return c.json(row, 201);
  });

  router.delete(`${path}/:denialId`, async (c) => {
    const result = await checked(c);
    if (!result.ok) return result.response;
    const denialId = c.req.param("denialId");
    if (!UUID_RE.test(denialId)) return c.json({ error: "Deny not found" }, 404);
    const where = and(eq(objectDenials.id, denialId), eq(objectDenials.objectId, result.target.object.id));
    const [existing] = await c.get("db").select().from(objectDenials).where(where).limit(1);
    if (!existing) return c.json({ error: "Deny not found" }, 404);
    // Nobody lifts a restriction on themselves (an Admin could otherwise undo one put on them).
    if (existing.principalType === "user" && existing.principalId === c.get("userId")) {
      await logRefusal(c, SELF, { type: "object", id: result.target.object.id });
      return c.json({ error: SELF }, 403);
    }
    if (!result.isOwner) {
      await logRefusal(c, narrowersOnly(result.target), { type: "object", id: result.target.object.id });
      return c.json({ error: narrowersOnly(result.target) }, 403);
    }
    // Nor one on their own role.
    if ((await onOwnRole(c, result.target)).some((r) => r.id === existing.id)) {
      await logRefusal(c, OWN_ROLE, { type: "object", id: result.target.object.id });
      return c.json({ error: OWN_ROLE }, 403);
    }
    const [row] = await c.get("db").delete(objectDenials).where(where).returning();
    if (!row) return c.json({ error: "Deny not found" }, 404);
    await notifyAccess(c.env, result.target.projectId);
    await logAccess(c.get("db"), { orgId: result.target.orgId, actorId: actorOf(c), action: "denial.removed",
      target: { type: "object", id: result.target.object.id }, subjectId: row.principalType === "user" ? row.principalId : null,
      before: { principalType: row.principalType, principalId: row.principalId, action: row.action, reason: row.reason } });
    return c.json({ message: "Deny removed" });
  });
}

/**
 * Logs a share: on the object, about who it is for (a person, when it is one),
 * with the role before and after by name, as it was called at the time.
 */
/** Records a share change and tells the project's engines (every share route ends here). */
async function logGrant(
  c: any,
  target: ShareTarget,
  action: "grant.added" | "grant.changed" | "grant.removed",
  grant: typeof objectGrants.$inferSelect,
  beforeActions: readonly string[] | null,
  afterActions: readonly string[] | null
) {
  const who = { principalType: grant.principalType, principalId: grant.principalId };
  await notifyAccess(c.env, target.projectId);
  return logAccess(c.get("db"), {
    orgId: target.orgId,
    actorId: actorOf(c),
    action,
    target: { type: "object", id: target.object.id },
    subjectId: grant.principalType === "user" ? grant.principalId : null,
    before: beforeActions && { ...who, actions: beforeActions },
    after: afterActions && { ...who, actions: afterActions },
  });
}

/** Refuses SDK sessions changing access, as every other access change does. */
export function refuseSdkChange(c: any): Response | null {
  return c.get("tokenSource") === "sdk" && c.req.method !== "GET" ? c.json({ error: "Not available to SDK sessions" }, 403) : null;
}

/** An object's owner, status, and everyone it is shared with, with a name for each. */
export async function sharingOf(db: any, object: typeof objects.$inferSelect) {
  const grants = await db.select().from(objectGrants).where(eq(objectGrants.objectId, object.id));
  return { type: object.type, ownerId: object.ownerId, createdBy: object.createdBy, status: object.status, grants: await withNames(db, grants) };
}

/** Whether an app is open to everyone in the project ("available to everyone", or the org's landing app). Apps only. */
async function openToEveryone(db: any, target: ShareTarget): Promise<boolean> {
  if (!(APP_OBJECT_TYPES as readonly string[]).includes(target.object.type)) return false;
  const [app] = await db.select({ isDefault: apps.isDefault }).from(apps).where(eq(apps.id, target.object.refId)).limit(1);
  if (app?.isDefault) return true;
  const [org] = await db.select({ defaultAppId: organizations.defaultAppId }).from(organizations).where(eq(organizations.id, target.orgId)).limit(1);
  return org?.defaultAppId === target.object.refId;
}

/** Grant rows with the name (and, for a person, the email) of who they are for. */
export async function withNames(db: any, grants: (typeof objectGrants.$inferSelect)[]) {
  const idsOf = (t: PrincipalType) => grants.filter((g) => g.principalType === t).map((g) => g.principalId);
  const names = new Map<string, { name: string; email?: string }>();
  if (idsOf("user").length) {
    for (const u of await db.select({ id: users.id, name: users.name, email: users.email }).from(users).where(inArray(users.id, idsOf("user")))) names.set(u.id, { name: u.name, email: u.email });
  }
  if (idsOf("role").length) {
    for (const r of await db.select({ id: roles.id, name: roles.name }).from(roles).where(inArray(roles.id, idsOf("role")))) names.set(r.id, { name: r.name });
  }
  if (idsOf("org").length) {
    for (const o of await db.select({ id: organizations.id, name: organizations.name }).from(organizations).where(inArray(organizations.id, idsOf("org")))) names.set(o.id, { name: o.name });
  }

  return grants.map((g) => ({
    id: g.id,
    principalType: g.principalType,
    principalId: g.principalId,
    principalName: names.get(g.principalId)?.name ?? null,
    principalEmail: names.get(g.principalId)?.email ?? null,
    actions: g.actions,
    grantedBy: g.grantedBy,
    createdAt: g.createdAt,
  }));
}

/**
 * GET /apps/:appId/access-list
 * Everyone in the app's project (and anyone it's shared with), each with what they
 * can actually do and why (lib/access-list.ts). Needs share on the app.
 */
permissionsRouter.get("/:appId/access-list", async (c) => {
  const checked = await managedObject(c, c.req.param("appId"));
  if (!checked.ok) return checked.response;
  const { access } = checked;
  const db = c.get("db");
  const defaultAppId = await defaultAppOf(db, access.orgId);
  const people = await accessList(db, { object: access.object, orgId: access.orgId, projectId: access.app.projectId }, () => appItem(access, defaultAppId));
  return c.json({ people });
});

/**
 * GET, POST /apps/:appId/grants and PUT, DELETE /apps/:appId/grants/:grantId:
 * share an app with a person, a project role or the whole org, with ticked actions.
 */
shareRoutes(permissionsRouter, "/:appId/grants", async (c) => {
  const checked = await managedObject(c, c.req.param("appId"));
  if (!checked.ok) return checked;
  const { access } = checked;
  return { ok: true, target: appTarget(access) };
});

denialRoutes(permissionsRouter, "/:appId/denials", async (c) => {
  const access = await appAccess(c.get("db"), callerOf(c), c.req.param("appId"));
  return access ? { ok: true, target: appTarget(access) } : { ok: false, response: c.json({ error: DENIED_APP }, 403) };
});

export default permissionsRouter;

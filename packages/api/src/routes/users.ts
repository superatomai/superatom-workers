import { Hono } from "hono";
import { eq, and, sql, desc, inArray, isNull } from "drizzle-orm";
import { accessConfigs, users, apps, roles, objects, objectGrants, projects, projectMembers, userPermissionLimits, userProjectAccessConfigs } from "../db/schema";
import { PROJECT_SCOPES, allowedProjects, projectAllowed, scopeOfRequest, scopeOfUser } from "../lib/project-scope";
import { findProjectRole, permissionsOfRole, projectRoleError, projectRoleRule, projectRoleRuleOf, type ProjectRoleRule } from "../lib/project-roles";
import { actorOf, logAccess } from "../lib/access-log";
import { legacyPermission } from "../lib/access";
import { isObjectAction, levelForActions } from "../lib/object-policy";
import type { Database } from "../db";
import { validatePassword } from "../lib/password-policy";
import { orgRequiresSso } from "../lib/sso-required";
import { clearAttempts } from "../lib/login-lock";
import { revokeAllForUser } from "../lib/refresh-tokens";
import { buildFiltersConfig } from "../lib/sdk-access";
import {
  ADMIN_ROLES,
  BUILT_IN_ROLES,
  PEOPLE_PERMISSIONS,
  activeOwnersExcept,
  limitsOf,
  mayGrantRole,
  missingRequirements,
  orgRoleOf,
  recordRoleChange,
  resolveRole,
  setLimits,
  type Permission,
  type ResolvedRole,
} from "../lib/permissions";
import type { Env, AppVariables } from "../types";
import { authMiddleware, requirePermission, orgScopeGuard, hasFixed, hasPermission, projectPermissions } from "../middleware/auth";

const usersRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

/** A user of this org with their organization role, or undefined. */
async function loadMember(db: Database, orgId: string, userId: string) {
  const [row] = await db
    .select({ id: users.id, role: users.role, roleKey: roles.key, isActive: users.isActive })
    .from(users)
    .leftJoin(roles, eq(roles.id, users.roleId))
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .limit(1);
  return row ? { ...row, orgRole: orgRoleOf(row) } : undefined;
}

/**
 * Admins are managed only by the Owner (FIXED.manageAdmins). Another Owner is
 * managed only by the platform super admin: an Owner cannot demote, deactivate,
 * edit or reset the password of another Owner. Anyone may act on themselves.
 */
function mayActOn(c: { get: (k: "orgRole") => string }, target: { orgRole: string }, isSelf: boolean, actorRole: string): boolean {
  if (isSelf) return true;
  if (target.orgRole === "owner") return actorRole === "super_admin";
  return !ADMIN_ROLES.includes(target.orgRole) || hasFixed(c, "manageAdmins");
}

const OWNERS_ARE_SUPER_ADMINS = "Only the SuperAtom super admin can make, change or remove an Owner";

/**
 * Sets someone's project scope (lib/project-scope.ts): `all`, or `selected` with
 * exactly the projects in `projectIds` (their project_members rows, which also
 * decide who a project-wide grant reaches). `projectIds` alone replaces the
 * list and leaves the scope as it is.
 *
 * Rules: an Owner always reaches every project, so cannot be limited; and
 * someone who is limited themselves can only give projects they reach, never
 * "all", so nobody hands out more than they have.
 *
 * Returns the error to send, or null once applied.
 */
/**
 * The role to save in each of `projectIds` (lib/project-roles.ts projectRoleError rules):
 * none for an Owner/Admin or someone who can't sign in, else the one given in
 * `given` ({ projectId: roleId }), which is required, must be the project's, and held by the giver.
 */
async function checkedProjectRoles(
  c: any,
  db: Database,
  orgId: string,
  rule: ProjectRoleRule,
  projectIds: string[],
  given: unknown
): Promise<{ ok: true; roles: Map<string, string | null> } | { ok: false; error: string }> {
  if (given !== undefined && (typeof given !== "object" || given === null || Array.isArray(given) || Object.values(given).some((v) => typeof v !== "string"))) {
    return { ok: false, error: "projectRoles must map each project id to a role id" };
  }
  const asked = (given ?? {}) as Record<string, string>;
  const out = new Map<string, string | null>();
  for (const projectId of projectIds) {
    const value = asked[projectId];
    const error = projectRoleError(rule, value);
    if (error) return { ok: false, error: rule === "any" ? "Choose their role in every project they're in (projectRoles)" : error };
    if (rule !== "any") {
      out.set(projectId, null);
    } else {
      const role = await findProjectRole(db, orgId, projectId, value);
      if (!role) return { ok: false, error: "A role given isn't one of that project's roles" };
      if (!mayGrantRole(await projectPermissions(c, projectId), { permissions: permissionsOfRole(role) })) {
        return { ok: false, error: "You can only give a project role whose permissions you hold in that project" };
      }
      out.set(projectId, role.id);
    }
  }
  return { ok: true, roles: out };
}

async function applyProjectScope(
  c: any,
  db: Database,
  orgId: string,
  target: { id: string; orgRole: string; rule: ProjectRoleRule },
  scope: unknown,
  projectIds: unknown,
  /** { projectId: roleId }: required for each project they're added to; changes the role in others listed. */
  projectRoles: unknown,
  /** Only check, write nothing: so a create can be refused before the user exists. */
  checkOnly = false
): Promise<{ error: string; status: 400 | 403 } | null> {
  if (scope !== undefined && !(PROJECT_SCOPES as readonly unknown[]).includes(scope)) {
    return { error: "projectScope must be all or selected", status: 400 };
  }
  if (scope === "selected" && target.orgRole === "owner") {
    return { error: "An Owner always reaches every project", status: 400 };
  }

  let ids: string[] | undefined;
  if (projectIds !== undefined) {
    if (!Array.isArray(projectIds) || projectIds.some((p) => typeof p !== "string" || !/^[0-9a-f-]{36}$/i.test(p))) {
      return { error: "projectIds must be a list of project ids", status: 400 };
    }
    ids = [...new Set(projectIds as string[])];
    if (ids.length) {
      const found = await db.select({ id: projects.id }).from(projects).where(and(eq(projects.orgId, orgId), inArray(projects.id, ids)));
      if (found.length !== ids.length) return { error: "Every project must belong to this organization", status: 400 };
    }
  }

  // Someone limited to some projects gives only those, never "all".
  const callerScope = await scopeOfRequest(c);
  const callerReach = callerScope ? await allowedProjects(db, callerScope) : null;
  if (callerReach) {
    if (scope === "all") return { error: "You can only give projects you can reach yourself", status: 403 };
    if (ids?.some((p) => !callerReach.has(p))) return { error: "You can only give projects you can reach yourself", status: 403 };
  }

  // Everyone in a project has a role: one for each project added, and any changed.
  const rows = target.id
    ? await db.select({ projectId: projectMembers.projectId, roleId: projectMembers.roleId }).from(projectMembers).where(eq(projectMembers.userId, target.id))
    : [];
  const current = rows.map((r) => r.projectId);
  const added = (ids ?? []).filter((p) => !current.includes(p));
  const asked = projectRoles && typeof projectRoles === "object" ? Object.keys(projectRoles) : [];
  const staying = rows.filter((r) => !ids || ids.includes(r.projectId));
  if (callerReach && staying.some((r) => asked.includes(r.projectId) && !callerReach.has(r.projectId))) {
    return { error: "You can only give projects you can reach yourself", status: 403 };
  }
  // Also those left without a role they need. An old role on someone who can't sign in is ignored, so left.
  const invalid = (r: { roleId: string | null }) => target.rule === "any" && !r.roleId;
  const kept = staying
    .filter((r) => asked.includes(r.projectId) || (invalid(r) && (!callerReach || callerReach.has(r.projectId))))
    .map((r) => r.projectId);
  const roles = await checkedProjectRoles(c, db, orgId, target.rule, [...added, ...kept], projectRoles);
  if (!roles.ok) return { error: roles.error, status: 400 };
  if (checkOnly) return null;

  const before = await scopeOf(db, target.id);
  if (scope !== undefined) {
    await db.update(users).set({ projectScope: scope as string, updatedAt: new Date() }).where(eq(users.id, target.id));
  }
  if (ids !== undefined) {
    // A limited caller can only change memberships in projects they reach.
    const removable = current.filter((p) => !ids!.includes(p) && (!callerReach || callerReach.has(p)));
    if (removable.length) {
      await db.delete(projectMembers).where(and(eq(projectMembers.userId, target.id), inArray(projectMembers.projectId, removable)));
    }
    if (added.length) {
      await db.insert(projectMembers)
        .values(added.map((projectId) => ({ projectId, userId: target.id, roleId: roles.roles.get(projectId) ?? null, addedBy: c.get("userId") })))
        .onConflictDoNothing();
    }
  }
  for (const projectId of kept) {
    const roleId = roles.roles.get(projectId) ?? null;
    const was = rows.find((r) => r.projectId === projectId)?.roleId ?? null;
    if (roleId === was) continue;
    await db.update(projectMembers).set({ roleId }).where(and(eq(projectMembers.userId, target.id), eq(projectMembers.projectId, projectId)));
    await logAccess(db, { orgId, actorId: actorOf(c), action: "project.member_role_changed", target: { type: "project", id: projectId },
      subjectId: target.id, before: { roleId: was }, after: { roleId } });
  }
  const after = await scopeOf(db, target.id);
  if (before.projectScope !== after.projectScope || !sameIds(before.projectIds, after.projectIds)) {
    await logAccess(db, {
      orgId,
      actorId: actorOf(c),
      action: "member.projects_changed",
      target: { type: "user", id: target.id },
      subjectId: target.id,
      before,
      after,
    });
  }
  return null;
}

const sameIds = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/**
 * Sets someone's role in all projects (used when they're on "all projects" and a
 * project gives them none): a built-in project role, or null. Only an org Owner
 * or Admin may, since it reaches every project. On "all projects" it's required, except
 * for an Owner/Admin or someone who can't sign in, who get none.
 * `scopeAfter`: their project scope once saved. Error to send, or null once applied.
 */
async function applyAllProjectsRole(
  c: any,
  db: Database,
  orgId: string,
  target: { id: string; orgRole: string; rule: ProjectRoleRule },
  asked: unknown,
  scopeAfter: string,
  checkOnly = false
): Promise<{ error: string; status: 400 | 403 } | null> {
  const value = asked;
  const onAll = scopeAfter !== "selected";
  if (target.rule === "runtime") {
    const error = projectRoleError("runtime", value as string | null | undefined);
    if (error) return { error, status: 400 };
  } else if (target.rule === "any" && onAll) {
    const [saved] = target.id ? await db.select({ id: users.allProjectsRoleId }).from(users).where(eq(users.id, target.id)).limit(1) : [];
    if (!(value === undefined ? saved?.id : value)) return { error: "Choose their role in all projects", status: 400 };
  }
  if (value === undefined) return null;
  if (asked !== undefined && c.get("userRole") !== "org_admin" && c.get("userRole") !== "super_admin") {
    return { error: "Only an org Owner or Admin can set someone's role in all projects", status: 403 };
  }
  if (value !== null) {
    if (typeof value !== "string" || !/^[0-9a-f-]{36}$/i.test(value)) return { error: "allProjectsRoleId must be a role id or null", status: 400 };
    if (ADMIN_ROLES.includes(target.orgRole)) return { error: "An org Owner or Admin is already Admin in every project", status: 400 };
    const [role] = await db.select({ id: roles.id }).from(roles)
      .where(and(eq(roles.id, value), eq(roles.scope, "project"), eq(roles.isSystem, true), isNull(roles.orgId), isNull(roles.projectId))).limit(1);
    if (!role) return { error: "The role in all projects must be Admin or Viewer", status: 400 };
  }
  if (checkOnly) return null;

  const [before] = await db.select({ allProjectsRoleId: users.allProjectsRoleId }).from(users).where(eq(users.id, target.id)).limit(1);
  if ((before?.allProjectsRoleId ?? null) === value) return null;
  await db.update(users).set({ allProjectsRoleId: value as string | null, updatedAt: new Date() }).where(and(eq(users.id, target.id), eq(users.orgId, orgId)));
  await logAccess(db, {
    orgId, actorId: actorOf(c), action: "member.projects_changed", target: { type: "user", id: target.id }, subjectId: target.id,
    before: { allProjectsRoleId: before?.allProjectsRoleId ?? null }, after: { allProjectsRoleId: value },
  });
  return null;
}

/**
 * Everything a member owns (apps, projects, data sources, programs…), with each one's
 * name, so whoever deactivates them can see what will be handed over. An app's
 * name is in apps, a project's in projects; a data source's or program's is what
 * follows "<projectId>:" in its ref.
 */
async function ownedBy(db: Database, userId: string) {
  return db
    .select({
      objectId: objects.id,
      type: objects.type,
      refId: objects.refId,
      projectId: objects.projectId,
      name: sql<string | null>`coalesce(${apps.name}, ${projects.name}, case when ${objects.type} in ('source', 'program') then split_part(${objects.refId}, ':', 2) end)`,
      status: objects.status,
    })
    .from(objects)
    .leftJoin(apps, sql`${apps.id}::text = ${objects.refId}`)
    .leftJoin(projects, sql`${objects.type} = 'project' and ${projects.id}::text = ${objects.refId}`)
    .where(eq(objects.ownerId, userId));
}

/**
 * Hands over everything `fromUserId` owns to `toUserId` (or, when not given,
 * to whoever is removing them), so nothing is left without an owner. The new
 * owner must be an active member of the org other than the one leaving, and
 * reach every item's project; otherwise nothing moves and the reason is returned.
 */
async function handOverOwned(
  c: any,
  db: Database,
  orgId: string,
  fromUserId: string,
  toUserId: unknown
): Promise<{ error: string; status: 400 } | { moved: number; to: string | null }> {
  const owned = await ownedBy(db, fromUserId);
  if (!owned.length) return { moved: 0, to: null };

  const to = typeof toUserId === "string" && toUserId ? toUserId : (c.get("userId") as string);
  if (to === fromUserId) return { error: "Hand their items to someone other than them", status: 400 };
  if (!/^[0-9a-f-]{36}$/i.test(to)) return { error: "transferTo must be a user id", status: 400 };
  const [recipient] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, to), eq(users.orgId, orgId), eq(users.isActive, true)))
    .limit(1);
  if (!recipient) return { error: "Their items must go to an active user of this organization", status: 400 };

  const scope = await scopeOfUser(db, to);
  const unreachable: string[] = [];
  for (const o of owned) {
    if (o.projectId && !(scope && (await projectAllowed(db, scope, o.projectId)))) unreachable.push(o.name ?? o.refId);
  }
  if (unreachable.length) {
    return { error: `The new owner cannot reach the project of: ${unreachable.join(", ")}. Add them to it, or choose someone else.`, status: 400 };
  }

  await db.update(objects).set({ ownerId: to, updatedAt: new Date() }).where(eq(objects.ownerId, fromUserId));
  // One entry per item, so each one's history shows who it went to and why.
  for (const o of owned) {
    await logAccess(db, {
      orgId,
      actorId: actorOf(c),
      action: "object.handed_over",
      target: { type: "object", id: o.objectId },
      subjectId: to,
      before: { ownerId: fromUserId },
      after: { ownerId: to, reason: "previous owner removed" },
    });
  }
  return { moved: owned.length, to };
}

/** A member's project scope and the projects they belong to. */
async function scopeOf(db: Database, userId: string) {
  const [u] = await db.select({ projectScope: users.projectScope, allProjectsRoleId: users.allProjectsRoleId }).from(users).where(eq(users.id, userId)).limit(1);
  const rows = await db.select({ projectId: projectMembers.projectId, roleId: projectMembers.roleId }).from(projectMembers).where(eq(projectMembers.userId, userId));
  return {
    projectScope: u?.projectScope ?? "all",
    projectIds: rows.map((r) => r.projectId),
    // Their role in each project that gives one, and their role in all projects.
    projectRoles: Object.fromEntries(rows.filter((r) => r.roleId).map((r) => [r.projectId, r.roleId])),
    allProjectsRoleId: u?.allProjectsRoleId ?? null,
  };
}

/** Why a global access configuration is refused: it is set per project now. */
const PER_PROJECT_CONFIG = "Access configuration is set in each project: Project → Users → Access configuration";

/**
 * An access configuration is data access, so it gets the same check an SDK token's
 * `access` claim gets at sign-in — the one validator, so the two ways of
 * stating a user's access cannot drift into accepting different shapes.
 *
 * Worth doing because an unreadable policy is not ignored downstream: the
 * policy gate refuses every query against that whole source rather than
 * guessing. Written unchecked, a typo here looks fine until someone asks a
 * question and gets refused, with nothing connecting the two.
 *
 * Returns the NORMALISED config to store, matching what the token path keeps,
 * so the relay only ever reads a shape the validator has passed. `null` means
 * no restriction and is left alone.
 */
function checkedConfig(config: unknown): { ok: true; config: unknown } | { ok: false; error: string } {
  if (config === undefined || config === null) return { ok: true, config: null };
  const result = buildFiltersConfig(config);
  return result.ok ? { ok: true, config: result.config } : { ok: false, error: result.error };
}

// Names and roles in the member list are for anyone on the platform (other
// screens pick people from it); people's data rules, external roles and access
// history need members.view. Each change needs its own people power (members.*),
// and on top: nobody acts on Admins or the Owner but the Owner, nobody on
// themselves, and only the Owner gives roles that carry people powers.
usersRouter.use("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);

/** People powers (members.*) are the Owner's to hand out: in a role, or to an Admin. */
const carriesPeoplePowers = (permissions: readonly string[]) => permissions.some((p) => p.startsWith("members."));

/**
 * The limits a request asks for, for an Admin: permissions they do NOT get.
 * Each must be a permission the Admin role carries (limits only narrow).
 */
function checkedLimits(value: unknown): { ok: true; limits: string[] } | { ok: false; error: string } {
  if (!Array.isArray(value) || value.some((p) => typeof p !== "string")) return { ok: false, error: "limits must be a list of permissions" };
  const limits = [...new Set(value as string[])];
  const unknown = limits.filter((p) => !(BUILT_IN_ROLES.admin as readonly string[]).includes(p));
  if (unknown.length) return { ok: false, error: `Unknown permissions in limits: ${unknown.join(", ")}` };
  const missing = missingRequirements(BUILT_IN_ROLES.admin.filter((p) => !limits.includes(p)));
  if (missing) return { ok: false, error: missing };
  return { ok: true, limits };
}

/**
 * Hash a password using SHA-256 (same as auth login check)
 */
async function hashPassword(password: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * POST /orgs/:orgId/users
 * Create/invite user to org
 */
usersRouter.post("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const { email, name, password, role, config, projectScope, projectIds, projectRoles, allProjectsRoleId, limits } = await c.req.json<{
    email: string;
    name: string;
    password?: string;
    // member, admin, owner, the old org_admin (read as admin), or a custom
    // role's key or id. Typed as a string because the body is unchecked JSON;
    // resolveRole validates it.
    role?: string;
    config?: unknown;
    // all, or selected with projectIds (lib/project-scope.ts). Someone limited
    // to some projects themselves creates only limited users.
    projectScope?: unknown;
    projectIds?: unknown;
    // { projectId: roleId }: their role in each project they're added to (required).
    projectRoles?: unknown;
    // On "all projects": their role in every project that doesn't give one.
    allProjectsRoleId?: unknown;
    // For an Admin: permissions they do NOT get. A new Admin starts without the
    // people powers (members.*) unless the Owner sends limits without them.
    limits?: unknown;
  }>();

  if (!hasPermission(c, "members.create")) {
    return c.json({ error: "Forbidden: requires members.create" }, 403);
  }
  if (!email || !name) {
    return c.json({ error: "email and name are required" }, 400);
  }
  // SSO-only users get no password, even if one is sent (the form may still send it).
  const ssoOnly = await orgRequiresSso(db, orgId, email);
  if (!ssoOnly && !password) {
    return c.json({ error: "email, name, and password are required" }, 400);
  }

  // Stored as typed — comparisons (below and at login) are case-insensitive,
  // so this doesn't need to be normalized to match later.

  // Enforce password strength on creation. Login is not gated, so existing
  // accounts with older passwords keep working.
  const pwError = ssoOnly ? null : validatePassword(password);
  if (pwError) {
    return c.json({ error: pwError }, 400);
  }

  // Nobody should create super_admin via this endpoint
  if (role === "super_admin") {
    return c.json({ error: "Cannot create super_admin users via this endpoint" }, 403);
  }

  // A built-in role (member, admin, owner) or one of this org's custom roles.
  const resolved = await resolveRole(db, orgId, role ?? "member");
  if (!resolved) {
    return c.json({ error: "Invalid role" }, 400);
  }
  const orgRole = resolved.key;
  const roleId = resolved.id;

  // Owners are made only by the super admin, never from inside the organization.
  if (orgRole === "owner" && c.get("userRole") !== "super_admin") {
    return c.json({ error: OWNERS_ARE_SUPER_ADMINS }, 403);
  }
  // Admins are added only by the Owner: an admin cannot make another admin.
  if (ADMIN_ROLES.includes(orgRole) && !hasFixed(c, "manageAdmins")) {
    return c.json({ error: "Only an Owner can add admins" }, 403);
  }
  // Any role but plain Member, or a choice of projects, is giving a role and projects.
  if ((orgRole !== "member" || projectScope !== undefined || projectIds !== undefined) && !hasPermission(c, "members.assign")) {
    return c.json({ error: "Forbidden: requires members.assign" }, 403);
  }
  // A role carrying people powers is the Owner's to give.
  if (carriesPeoplePowers(resolved.permissions) && !resolved.isSystem && !hasFixed(c, "manageAdmins")) {
    return c.json({ error: "Only the Owner can give a role that manages users" }, 403);
  }
  // No one gives a role carrying more than they hold.
  if (!mayGrantRole(c.get("permissions"), resolved)) {
    return c.json({ error: "You can only give a role whose permissions you hold yourself" }, 403);
  }
  if (orgRole === "owner" && !roleId) {
    return c.json({ error: "The Owner role is not set up yet; run the roles migration" }, 400);
  }
  // Access configuration is set per project now (/:userId/project-access/:projectId).
  if (config !== undefined && config !== null) {
    return c.json({ error: PER_PROJECT_CONFIG }, 400);
  }
  // Limits are only for an Admin; a new Admin starts without the people powers.
  if (limits !== undefined && orgRole !== "admin") {
    return c.json({ error: "Limits apply to Admins only" }, 400);
  }
  const startLimits = orgRole !== "admin" ? null : limits === undefined ? { ok: true as const, limits: [...PEOPLE_PERMISSIONS] } : checkedLimits(limits);
  if (startLimits && !startLimits.ok) return c.json({ error: startLimits.error }, 400);

  // Project scope. Someone limited to some projects creates only limited users;
  // checked now, before anyone is created, and applied once they exist.
  const creatorScope = await scopeOfRequest(c);
  const creatorLimited = !!creatorScope && !!(await allowedProjects(db, creatorScope));
  const startScope = projectScope ?? (creatorLimited ? "selected" : undefined);
  // Everyone in a project has a role (lib/project-roles.ts projectRoleRuleOf).
  const rule = projectRoleRuleOf(orgRole, resolved.permissions);
  const scopeAfter = typeof startScope === "string" ? startScope : "all";
  const scopeError = await applyProjectScope(c, db, orgId, { id: "", orgRole, rule }, startScope, projectIds, projectRoles, true);
  if (scopeError) return c.json({ error: scopeError.error }, scopeError.status);
  const allRoleError = await applyAllProjectsRole(c, db, orgId, { id: "", orgRole, rule }, allProjectsRoleId, scopeAfter, true);
  if (allRoleError) return c.json({ error: allRoleError.error }, allRoleError.status);

  // Case-insensitive email lookup within this org
  const [existing] = await db
    .select()
    .from(users)
    .where(and(sql`lower(${users.email}) = lower(${email})`, eq(users.orgId, orgId)))
    .limit(1);

  if (existing) {
    // A removed person is never overwritten by adding their email again: that
    // replaced their password and role silently. They come back through
    // reactivation (PUT { isActive: true }), which keeps their own credentials.
    if (!existing.isActive) {
      return c.json(
        {
          error: `${existing.name} was removed from this organization. Reactivate them instead; their password and settings are kept.`,
          removed: true,
          userId: existing.id,
          name: existing.name,
        },
        409
      );
    }
    return c.json({ error: "A user with this email already exists in this organization" }, 409);
  }

  const passwordHash = ssoOnly ? null : await hashPassword(password!);

  const [user] = await db
    .insert(users)
    .values({
      orgId,
      email,
      name,
      passwordHash,
      role: resolved.kind,
      roleId,
    })
    .returning({
      id: users.id,
      orgId: users.orgId,
      email: users.email,
      name: users.name,
      role: users.role,
      isActive: users.isActive,
      createdAt: users.createdAt,
    });

  await recordRoleChange(db, { orgId, userId: user.id, changedBy: c.get("userId"), fromRole: null, toRole: orgRole });
  await applyProjectScope(c, db, orgId, { id: user.id, orgRole, rule }, startScope, projectIds, projectRoles);
  await applyAllProjectsRole(c, db, orgId, { id: user.id, orgRole, rule }, allProjectsRoleId, scopeAfter);
  if (startLimits?.ok) {
    await setLimits(db, user.id, startLimits.limits, actorOf(c));
    await logAccess(db, { orgId, actorId: actorOf(c), action: "member.limits_changed", target: { type: "user", id: user.id }, subjectId: user.id, before: null, after: { limits: startLimits.limits } });
  }
  return c.json({ ...user, orgRole, ...(await scopeOf(db, user.id)), limits: startLimits?.ok ? startLimits.limits : [] }, 201);
});

/**
 * GET /orgs/:orgId/users
 * List all users in org
 */
usersRouter.get("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;

  const orgUsers = await db
    .select({
      id: users.id,
      email: users.email,
      name: users.name,
      role: users.role,
      roleKey: roles.key,
      // Their role names in the customer's own system, from an SDK sign-in.
      // Read-only: the token owns them and overwrites them on every sign-in.
      externalRoles: users.externalRoles,
      projectScope: users.projectScope,
      allProjectsRoleId: users.allProjectsRoleId,
      isActive: users.isActive,
      createdAt: users.createdAt,
    })
    .from(users)
    .leftJoin(roles, eq(roles.id, users.roleId))
    .where(eq(users.orgId, orgId));

  // Each member's projects and role in each, in one query.
  const memberships = await db
    .select({ userId: projectMembers.userId, projectId: projectMembers.projectId, roleId: projectMembers.roleId })
    .from(projectMembers)
    .innerJoin(projects, eq(projects.id, projectMembers.projectId))
    .where(eq(projects.orgId, orgId));

  // People's external roles and limits are members.view's; anyone else on the
  // platform gets names and roles only (to pick people to share with).
  const seesPeople = hasPermission(c, "members.view");
  const limits = seesPeople
    ? await db
        .select({ userId: userPermissionLimits.userId, permission: userPermissionLimits.permission })
        .from(userPermissionLimits)
        .innerJoin(users, eq(users.id, userPermissionLimits.userId))
        .where(eq(users.orgId, orgId))
    : [];

  return c.json(
    orgUsers.map(({ roleKey, externalRoles, ...u }) => ({
      ...u,
      ...(seesPeople ? { externalRoles, limits: limits.filter((l) => l.userId === u.id).map((l) => l.permission) } : {}),
      orgRole: orgRoleOf({ role: u.role, roleKey }),
      projectIds: memberships.filter((m) => m.userId === u.id).map((m) => m.projectId),
      projectRoles: Object.fromEntries(memberships.filter((m) => m.userId === u.id && m.roleId).map((m) => [m.projectId, m.roleId])),
    }))
  );
});

/**
 * GET /orgs/:orgId/users/:userId
 * Get user details + their app permissions
 */
/**
 * GET /orgs/:orgId/users/:userId/access-history[?hash=a,b,c]
 *
 * Deliberately not `/access`: their CURRENT access is each project's access
 * configuration. This is the record of what they have had, by fingerprint.
 *
 * What this user was allowed to see, by fingerprint. The feedback screen gets a
 * hash from the answer's own conversation row — which lives in the CLIENT's
 * database, so it cannot join to this one — and resolves it here.
 *
 * Several hashes per call because a thread is read beside one answer: showing
 * where access changed between questions means resolving a few at once. With no
 * `hash`, every config this user has ever had, newest first.
 *
 * Keyed on (user_id, access_hash), the table's own primary key, so knowing a
 * hash is not enough to read another user's — or another org's — access.
 */
usersRouter.get("/:userId/access-history", requirePermission("members.view"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");

  // The user must be in the org in the path. orgScopeGuard proves the caller
  // owns the ROUTE's org, not that the target user belongs to it.
  const [owner] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .limit(1);
  if (!owner) return c.json({ error: "User not found" }, 404);

  const hashes = (c.req.query("hash") || "")
    .split(",")
    .map((h) => h.trim())
    .filter((h) => /^[0-9a-f]{64}$/.test(h));
  if (c.req.query("hash") !== undefined && hashes.length === 0) {
    return c.json({ error: "hash must be one or more 64-character hex fingerprints" }, 400);
  }

  const conditions = [eq(accessConfigs.userId, userId)];
  if (hashes.length) conditions.push(inArray(accessConfigs.accessHash, hashes));

  const rows = await db
    .select({
      accessHash: accessConfigs.accessHash,
      config: accessConfigs.config,
      firstSeenAt: accessConfigs.firstSeenAt,
    })
    .from(accessConfigs)
    .where(and(...conditions))
    .orderBy(desc(accessConfigs.firstSeenAt));

  // A hash with no row is not an error: the caller holds a fingerprint from
  // somewhere else, and "we have never seen this one" is the answer.
  return c.json(rows);
});

usersRouter.get("/:userId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");

  const [user] = await db
    .select({
      id: users.id,
      email: users.email,
      name: users.name,
      role: users.role,
      roleKey: roles.key,
      externalRoles: users.externalRoles,
      isActive: users.isActive,
      createdAt: users.createdAt,
    })
    .from(users)
    .leftJoin(roles, eq(roles.id, users.roleId))
    // Scope to the org in the path. orgScopeGuard proves the ROUTE orgId matches
    // the caller's token, but says nothing about which org the TARGET user is in,
    // so an unscoped lookup by id reaches users in any other tenant.
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .limit(1);

  if (!user) {
    return c.json({ error: "User not found" }, 404);
  }

  // The apps shared with this user directly (object_grants), with what each share allows.
  const grants = await db
    .select({
      appId: apps.id,
      appName: apps.name,
      appType: apps.type,
      actions: objectGrants.actions,
      createdAt: objectGrants.createdAt,
    })
    .from(objectGrants)
    .innerJoin(objects, eq(objects.id, objectGrants.objectId))
    .innerJoin(apps, sql`${apps.id}::text = ${objects.refId}`)
    .where(and(eq(objectGrants.principalType, "user"), eq(objectGrants.principalId, userId)));
  const permissions = grants.map((g) => {
    const actions = g.actions.filter(isObjectAction);
    const level = levelForActions(actions);
    return { ...g, actions, level, permission: legacyPermission(level) };
  });

  // External roles and limits are members.view's (except your own).
  const seesPeople = hasPermission(c, "members.view") || userId === c.get("userId");
  const { roleKey, externalRoles, ...rest } = user;
  return c.json({
    ...rest,
    ...(seesPeople ? { externalRoles, limits: await limitsOf(db, userId) } : {}),
    orgRole: orgRoleOf({ role: user.role, roleKey }),
    ...(await scopeOf(db, userId)),
    permissions,
  });
});

/**
 * PUT /orgs/:orgId/users/:userId
 * Update user (role, name, active status)
 */
usersRouter.put("/:userId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");
  const actorRole = c.get("userRole");
  const actorId = c.get("userId");

  // `role` is deliberately typed as string, not "org_admin" | "member":
  // c.req.json<T>() is an unchecked assertion over arbitrary JSON, not
  // validation. The narrow type used to read like a constraint while permitting
  // any value at runtime — which is exactly how super_admin got through.
  const body = await c.req.json<{
    name?: string;
    email?: string;
    role?: string;
    isActive?: boolean;
    config?: unknown;
    // all, or selected; projectIds replaces the list (lib/project-scope.ts).
    projectScope?: unknown;
    projectIds?: unknown;
    // { projectId: roleId }: their role in projects added (required) or changed.
    projectRoles?: unknown;
    // On "all projects": their role in every project that doesn't give one.
    allProjectsRoleId?: unknown;
    // Deactivating: who gets what they own (default: whoever deactivates them).
    transferTo?: unknown;
    // For an Admin, set by the Owner: exactly the permissions they do NOT get.
    limits?: unknown;
  }>();

  const target = await loadMember(db, orgId, userId);
  if (!target) {
    return c.json({ error: "User not found" }, 404);
  }
  const isSelf = userId === actorId;

  // Admins are changed only by the Owner, another Owner only by the super admin;
  // anyone may edit themselves.
  if (!mayActOn(c, target, isSelf, actorRole)) {
    return c.json({ error: target.orgRole === "owner" ? OWNERS_ARE_SUPER_ADMINS : "Only an Owner can change an admin" }, 403);
  }

  // Each kind of change needs its own people power. Your own name and email are yours.
  const need = (permission: Permission, asked: boolean) => asked && !hasPermission(c, permission);
  if (!isSelf && need("members.edit", body.name !== undefined || body.email !== undefined || body.isActive !== undefined)) {
    return c.json({ error: "Forbidden: requires members.edit" }, 403);
  }
  if (need("members.assign", body.role !== undefined || body.projectScope !== undefined || body.projectIds !== undefined || body.allProjectsRoleId !== undefined)) {
    return c.json({ error: "Forbidden: requires members.assign" }, 403);
  }
  // Access configuration is set per project now (/:userId/project-access/:projectId).
  if (body.config !== undefined) {
    return c.json({ error: PER_PROJECT_CONFIG }, 400);
  }

  // Resolved only after validation below; stays undefined when role is absent
  // or unchanged, which leaves the stored role untouched.
  let validatedRole: ResolvedRole | undefined;

  if (body.role !== undefined) {
    // Mirrors the POST guard this path never had. Unconditional: super_admin is
    // granted via the database, never over the API.
    if (body.role === "super_admin") {
      return c.json({ error: "Cannot assign super_admin via this endpoint" }, 403);
    }

    // Whitelist: a built-in role or one of this org's custom roles, nothing else.
    const requested = await resolveRole(db, orgId, body.role);
    if (!requested) {
      return c.json({ error: "Invalid role" }, 400);
    }

    // No self-promotion — the reported attack was an org_admin editing its own row.
    if (isSelf && actorRole !== "super_admin") {
      return c.json({ error: "Cannot change your own role" }, 403);
    }

    if (requested.key !== target.orgRole) {
      // Making someone an Owner is the super admin's alone (unmaking one is
      // refused above: only the super admin acts on another Owner).
      if (requested.key === "owner" && actorRole !== "super_admin") {
        return c.json({ error: OWNERS_ARE_SUPER_ADMINS }, 403);
      }
      // Making or unmaking an admin is the Owner's alone.
      if ((ADMIN_ROLES.includes(requested.key) || ADMIN_ROLES.includes(target.orgRole)) && !hasFixed(c, "manageAdmins")) {
        return c.json({ error: "Only an Owner can make or change an admin" }, 403);
      }
      // A role carrying people powers is the Owner's to give or take away.
      const current = await resolveRole(db, orgId, target.orgRole);
      const peoplePowers = [requested, current].some((r) => r && !r.isSystem && carriesPeoplePowers(r.permissions));
      if (peoplePowers && !hasFixed(c, "manageAdmins")) {
        return c.json({ error: "Only the Owner can give or take away a role that manages users" }, 403);
      }
      // No one hands out, or strips, more than they hold themselves.
      if (!mayGrantRole(c.get("permissions"), requested) || (current && !mayGrantRole(c.get("permissions"), current))) {
        return c.json({ error: "You can only give or take away a role whose permissions you hold yourself" }, 403);
      }
      // An organization always keeps an Owner.
      if (target.orgRole === "owner" && target.isActive && (await activeOwnersExcept(db, orgId, userId)) === 0) {
        return c.json({ error: "This is the only Owner. Make someone else Owner first." }, 409);
      }
      if (requested.key === "owner" && !requested.id) {
        return c.json({ error: "The Owner role is not set up yet; run the roles migration" }, 400);
      }
      validatedRole = requested;
    }
  }

  // An Admin's limits: the Owner's alone, never your own, and only for an Admin.
  const roleAfterChange = validatedRole?.key ?? target.orgRole;
  let newLimits: string[] | undefined;
  if (body.limits !== undefined) {
    if (!hasFixed(c, "manageAdmins")) return c.json({ error: "Only the Owner can set what an Admin may do" }, 403);
    if (isSelf) return c.json({ error: "Cannot change your own limits" }, 403);
    if (roleAfterChange !== "admin") return c.json({ error: "Limits apply to Admins only" }, 400);
    const checked = checkedLimits(body.limits);
    if (!checked.ok) return c.json({ error: checked.error }, 400);
    newLimits = checked.limits;
  } else if (validatedRole && roleAfterChange === "admin" && target.orgRole !== "admin") {
    // Made an Admin just now: starts without the people powers, as a new Admin does.
    newLimits = [...PEOPLE_PERMISSIONS];
  } else if (validatedRole && roleAfterChange !== "admin") {
    // No longer an Admin: limits no longer mean anything.
    newLimits = [];
  }

  if (body.isActive === false && target.isActive) {
    if (isSelf) {
      return c.json({ error: "Cannot deactivate yourself" }, 403);
    }
    if (target.orgRole === "owner" && (await activeOwnersExcept(db, orgId, userId)) === 0) {
      return c.json({ error: "This is the only Owner. Make someone else Owner first." }, 409);
    }
  }

  // Project scope: never your own (that would let someone widen their reach),
  // and checked before anything is written.
  const changesScope = body.projectScope !== undefined || body.projectIds !== undefined || body.projectRoles !== undefined || body.allProjectsRoleId !== undefined;
  if (changesScope && isSelf && actorRole !== "super_admin") {
    return c.json({ error: "Cannot change your own projects" }, 403);
  }
  const roleAfter = validatedRole?.key ?? target.orgRole;
  // A new org role can change which project roles they may hold: checked too.
  const checksProjects = changesScope || validatedRole !== undefined;
  const ruleAfter = validatedRole ? projectRoleRuleOf(validatedRole.key, validatedRole.permissions) : await projectRoleRule(db, userId);
  const [scopeRow] = await db.select({ projectScope: users.projectScope }).from(users).where(eq(users.id, userId)).limit(1);
  const scopeAfter = typeof body.projectScope === "string" ? body.projectScope : (scopeRow?.projectScope ?? "all");
  const projectTarget = { id: userId, orgRole: roleAfter, rule: ruleAfter ?? "any" };
  if (checksProjects) {
    const scopeError = await applyProjectScope(c, db, orgId, projectTarget, body.projectScope, body.projectIds, body.projectRoles, true);
    if (scopeError) return c.json({ error: scopeError.error }, scopeError.status);
    const allRoleError = await applyAllProjectsRole(c, db, orgId, projectTarget, body.allProjectsRoleId, scopeAfter, true);
    if (allRoleError) return c.json({ error: allRoleError.error }, allRoleError.status);
  }

  // Deactivating: what they own goes to someone else first, as on removal.
  if (body.isActive === false && target.isActive) {
    const handed = await handOverOwned(c, db, orgId, userId, body.transferTo);
    if ("error" in handed) return c.json({ error: handed.error }, handed.status);
  }

  // Explicit allowlist. Spreading the request body let a caller set ANY column on
  // `users`: passwordHash (account takeover — login compares the same SHA-256),
  // orgId (move a user into another tenant), email or ssoSubject (hijack the SSO
  // identity mapping). Unknown keys are now ignored instead of written.
  const updates: {
    name?: string;
    email?: string;
    role?: "org_admin" | "member";
    roleId?: string | null;
    isActive?: boolean;
    config?: unknown;
    updatedAt: Date;
  } = { updatedAt: new Date() };

  if (body.name !== undefined) {
    if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 255) {
      return c.json({ error: "Invalid name" }, 400);
    }
    updates.name = body.name;
  }

  // Email is the login identity, so a change here is how this user signs in from
  // now on. Taken on the admin's word — there is no confirmation to the new
  // address — which means a typo locks the account out, since nothing else
  // identifies it. Worth a confirm step in the UI.
  if (body.email !== undefined) {
    const email = typeof body.email === "string" ? body.email.trim() : "";
    if (!email || email.length > 255 || !email.includes("@")) {
      return c.json({ error: "Invalid email" }, 400);
    }
    // Case-insensitive within the org, matching how login looks an address up —
    // otherwise two rows could differ only by case and either could win.
    const [clash] = await db
      .select({ id: users.id })
      .from(users)
      .where(and(sql`lower(${users.email}) = lower(${email})`, eq(users.orgId, orgId)))
      .limit(1);
    if (clash && clash.id !== userId) {
      return c.json({ error: "A user with this email already exists in this organization" }, 409);
    }
    updates.email = email;
  }

  if (body.isActive !== undefined) {
    if (typeof body.isActive !== "boolean") {
      return c.json({ error: "Invalid isActive" }, 400);
    }
    updates.isActive = body.isActive;
  }

  // Role comes from the validated variable, never straight off the body.
  if (validatedRole !== undefined) {
    updates.role = validatedRole.kind;
    updates.roleId = validatedRole.id;
  }

  const [updated] = await db
    .update(users)
    .set(updates)
    // Org-scoped: without this, an admin can edit users in any other tenant,
    // since orgScopeGuard only validates the ROUTE orgId against the token.
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .returning({
      id: users.id,
      email: users.email,
      name: users.name,
      role: users.role,
      isActive: users.isActive,
      updatedAt: users.updatedAt,
    });

  if (!updated) {
    return c.json({ error: "User not found" }, 404);
  }

  if (validatedRole !== undefined) {
    await recordRoleChange(db, { orgId, userId, changedBy: actorId, fromRole: target.orgRole, toRole: validatedRole.key });
  }
  if (body.isActive !== undefined && body.isActive !== target.isActive) {
    await logAccess(db, {
      orgId,
      actorId: actorOf(c),
      action: body.isActive ? "member.reactivated" : "member.removed",
      target: { type: "user", id: userId },
      subjectId: userId,
      before: { isActive: target.isActive },
      after: { isActive: body.isActive },
    });
  }
  if (checksProjects) {
    await applyProjectScope(c, db, orgId, projectTarget, body.projectScope, body.projectIds, body.projectRoles);
    await applyAllProjectsRole(c, db, orgId, projectTarget, body.allProjectsRoleId, scopeAfter);
  }
  if (newLimits !== undefined) {
    const before = await limitsOf(db, userId);
    if (!sameIds(before, newLimits)) {
      await setLimits(db, userId, newLimits, actorId);
      await logAccess(db, {
        orgId,
        actorId: actorOf(c),
        action: "member.limits_changed",
        target: { type: "user", id: userId },
        subjectId: userId,
        before: { limits: before },
        after: { limits: newLimits },
      });
    }
  }

  return c.json({ ...updated, orgRole: roleAfter, ...(await scopeOf(db, userId)), limits: await limitsOf(db, userId) });
});

/**
 * POST /orgs/:orgId/users/:userId/password
 * Set a user's password. No current password: this is an admin resetting someone
 * else's, which is the case where they do not have it.
 *
 * Its own route rather than a field on PUT, so an ordinary profile save never
 * carries a password and cannot change one by accident.
 *
 * Every session of that user ends — the same cutoff logout uses. A reset exists
 * because something is wrong with the account; leaving the old sessions alive
 * would mean the password changed but whoever was already in stayed in.
 */
usersRouter.post("/:userId/password", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");

  const target = await loadMember(db, orgId, userId);
  if (!target) return c.json({ error: "User not found" }, 404);
  // Someone else's password needs members.reset_password; your own is yours.
  if (userId !== c.get("userId") && !hasPermission(c, "members.reset_password")) {
    return c.json({ error: "Forbidden: requires members.reset_password" }, 403);
  }
  // An admin's password is reset only by the Owner, another Owner's only by the
  // super admin; anyone may set their own.
  if (!mayActOn(c, target, userId === c.get("userId"), c.get("userRole"))) {
    return c.json({ error: target.orgRole === "owner" ? OWNERS_ARE_SUPER_ADMINS : "Only an Owner can set an admin's password" }, 403);
  }

  const body = await c.req.json<{ password?: unknown }>().catch(() => ({}) as { password?: unknown });
  const pwError = validatePassword(body.password);
  if (pwError) return c.json({ error: pwError }, 400);

  const [updated] = await db
    .update(users)
    .set({
      passwordHash: await hashPassword(body.password as string),
      // Seconds, matching the `iat` resolution tokens are compared against.
      tokensValidAfter: new Date(Math.floor(Date.now() / 1000) * 1000),
      updatedAt: new Date(),
    })
    // Org-scoped: orgScopeGuard only proves the caller owns the ROUTE's org.
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .returning({ id: users.id, email: users.email });

  if (!updated) return c.json({ error: "User not found" }, 404);

  // The access token dies at the cutoff; without this the refresh cookie could
  // still mint new ones and the reset would not stick.
  await revokeAllForUser(db, userId);
  // The new password works at once, even if the old one had been tried too often.
  await clearAttempts(db, updated.email, [orgId]);

  await logAccess(db, {
    orgId,
    actorId: actorOf(c),
    action: "member.password_reset",
    target: { type: "user", id: userId },
    subjectId: userId,
  });
  return c.json({ success: true });
});

/**
 * GET /orgs/:orgId/users/:userId/owned
 * What the member owns, which is handed over when they are removed.
 */
usersRouter.get("/:userId/owned", requirePermission("members.view"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");
  if (!(await loadMember(db, orgId, userId))) return c.json({ error: "User not found" }, 404);
  return c.json(await ownedBy(db, userId));
});

// ─── A user's access configuration in one project ───────────
//
// Access configuration lives only here, per user per project (no global one,
// no fallback). In a project the relay uses an SDK token's `access` when it
// carries one, else this row; no row: no restriction in that project.

/**
 * GET /orgs/:orgId/users/:userId/project-access
 * The projects where this user has their own access configuration.
 */
usersRouter.get("/:userId/project-access", requirePermission("members.view"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");
  if (!(await loadMember(db, orgId, userId))) return c.json({ error: "User not found" }, 404);
  const rows = await db
    .select({
      projectId: userProjectAccessConfigs.projectId,
      projectName: projects.name,
      config: userProjectAccessConfigs.config,
      updatedAt: userProjectAccessConfigs.updatedAt,
    })
    .from(userProjectAccessConfigs)
    .innerJoin(projects, eq(projects.id, userProjectAccessConfigs.projectId))
    .where(and(eq(userProjectAccessConfigs.userId, userId), eq(projects.orgId, orgId)));
  return c.json(rows);
});

/**
 * Whether the caller may set or remove this user's access configuration in a
 * project (members.data_rules, never your own, an Admin's only by the Owner),
 * and the project must be this org's. `before`: their config there now (null: none).
 */
async function projectAccessChange(c: any): Promise<
  { ok: false; response: Response } | { ok: true; orgId: string; userId: string; projectId: string; before: unknown }
> {
  const db: Database = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");
  const projectId = c.req.param("projectId");
  const actorRole = c.get("userRole");
  if (!hasPermission(c, "members.data_rules")) {
    return { ok: false, response: c.json({ error: "Forbidden: requires members.data_rules" }, 403) };
  }
  const target = await loadMember(db, orgId, userId);
  if (!target) return { ok: false, response: c.json({ error: "User not found" }, 404) };
  const isSelf = userId === c.get("userId");
  if (isSelf && actorRole !== "super_admin") {
    return { ok: false, response: c.json({ error: "Cannot change your own access configuration" }, 403) };
  }
  if (!mayActOn(c, target, isSelf, actorRole)) {
    return { ok: false, response: c.json({ error: "Only an Owner can change an admin" }, 403) };
  }
  const [project] = await db.select({ id: projects.id }).from(projects)
    .where(and(eq(projects.id, projectId), eq(projects.orgId, orgId))).limit(1);
  if (!project) return { ok: false, response: c.json({ error: "Project not found" }, 404) };
  const [row] = await db.select({ config: userProjectAccessConfigs.config }).from(userProjectAccessConfigs)
    .where(and(eq(userProjectAccessConfigs.userId, userId), eq(userProjectAccessConfigs.projectId, projectId))).limit(1);
  return { ok: true, orgId, userId, projectId, before: row?.config ?? null };
}

/** Saves (or, for null, removes) a user's config in a project, and logs a real change. */
async function saveProjectAccess(c: any, checked: { orgId: string; userId: string; projectId: string; before: unknown }, config: unknown) {
  const db: Database = c.get("db");
  const where = and(eq(userProjectAccessConfigs.userId, checked.userId), eq(userProjectAccessConfigs.projectId, checked.projectId));
  if (config === null) {
    await db.delete(userProjectAccessConfigs).where(where);
  } else {
    const values = { config, updatedBy: c.get("userId"), updatedAt: new Date() };
    await db
      .insert(userProjectAccessConfigs)
      .values({ userId: checked.userId, projectId: checked.projectId, ...values })
      .onConflictDoUpdate({ target: [userProjectAccessConfigs.userId, userProjectAccessConfigs.projectId], set: values });
  }
  if (JSON.stringify(checked.before) === JSON.stringify(config)) return;
  await logAccess(db, {
    orgId: checked.orgId,
    actorId: actorOf(c),
    action: "member.project_access_changed",
    target: { type: "project", id: checked.projectId },
    subjectId: checked.userId,
    before: { config: checked.before },
    after: { config },
  });
}

/**
 * PUT /orgs/:orgId/users/:userId/project-access/:projectId — { config }
 * Set the user's access configuration in this project. `config: null` removes
 * it: no restriction in this project.
 */
usersRouter.put("/:userId/project-access/:projectId", async (c) => {
  const checked = await projectAccessChange(c);
  if (!checked.ok) return checked.response;
  const body = await c.req.json<{ config?: unknown }>().catch(() => ({}) as { config?: unknown });
  if (body.config === undefined) return c.json({ error: "config is required (null: no restriction in this project)" }, 400);
  const valid = checkedConfig(body.config);
  if (!valid.ok) return c.json({ error: `The access configuration is not valid: ${valid.error}` }, 400);
  await saveProjectAccess(c, checked, valid.config);
  return c.json({ projectId: checked.projectId, config: valid.config });
});

/**
 * DELETE /orgs/:orgId/users/:userId/project-access/:projectId
 * Remove the user's access configuration in this project: no restriction there.
 */
usersRouter.delete("/:userId/project-access/:projectId", async (c) => {
  const checked = await projectAccessChange(c);
  if (!checked.ok) return checked.response;
  await saveProjectAccess(c, checked, null);
  return c.json({ ok: true });
});

/**
 * DELETE /orgs/:orgId/users/:userId — optional { transferTo: userId }
 * Deactivate user (sets isActive = false, revokes all app access). Everything
 * they own is handed over first: to `transferTo`, or to whoever removes them.
 */
usersRouter.delete("/:userId", requirePermission("members.edit"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.req.param("userId");
  const body = await c.req.json<{ transferTo?: unknown }>().catch(() => ({}) as { transferTo?: unknown });

  const target = await loadMember(db, orgId, userId);
  if (!target) return c.json({ error: "User not found" }, 404);
  if (userId === c.get("userId")) {
    return c.json({ error: "Cannot remove yourself" }, 403);
  }
  if (!mayActOn(c, target, false, c.get("userRole"))) {
    return c.json({ error: target.orgRole === "owner" ? OWNERS_ARE_SUPER_ADMINS : "Only an Owner can deactivate an admin" }, 403);
  }
  if (target.orgRole === "owner" && target.isActive && (await activeOwnersExcept(db, orgId, userId)) === 0) {
    return c.json({ error: "This is the only Owner. Make someone else Owner first." }, 409);
  }

  // What they own goes to someone else first, so nothing is left without an owner.
  const handed = await handOverOwned(c, db, orgId, userId, body.transferTo);
  if ("error" in handed) return c.json({ error: handed.error }, handed.status);

  // Deactivate user. Org-scoped so an admin cannot deactivate users in another
  // tenant; the permission revoke below only runs once this matched in-org.
  const [deactivated] = await db
    .update(users)
    .set({ isActive: false, updatedAt: new Date() })
    .where(and(eq(users.id, userId), eq(users.orgId, orgId)))
    .returning({ id: users.id });

  if (!deactivated) {
    return c.json({ error: "User not found" }, 404);
  }

  // Revoke everything shared with them directly.
  const revoked = await db
    .delete(objectGrants)
    .where(and(eq(objectGrants.principalType, "user"), eq(objectGrants.principalId, userId)))
    .returning({ objectId: objectGrants.objectId, actions: objectGrants.actions });

  await logAccess(db, {
    orgId,
    actorId: actorOf(c),
    action: "member.removed",
    target: { type: "user", id: userId },
    subjectId: userId,
    before: { isActive: true, role: target.orgRole, shares: revoked },
    after: { isActive: false, handedOverTo: handed.to, handedOver: handed.moved },
  });

  return c.json({
    message: "User deactivated and all permissions revoked",
    handedOver: handed.moved,
    handedOverTo: handed.to,
  });
});

export default usersRouter;

/**
 * A person's role in a project, and what it lets them do there. Org Owner/Admin and the
 * project's owner: Admin. Anyone else: their project_members role; none means no access.
 */
import { and, eq, inArray, isNull } from "drizzle-orm";
import { objects, projectMembers, rolePermissions, roles, users } from "../db/schema";
import type { Database } from "../db";
import { BUILT_IN_ROLES, PROJECT_PERMISSIONS, isAdminEverywhere, orgRoleOf, roleAndPermissions, withRequirementsMet, type BuiltInRole, type Permission } from "./permissions";

export type BuiltInProjectRole = "project_admin" | "project_viewer";

/** What each built-in project role may do: Admin and Viewer. */
export const BUILT_IN_PROJECT_ROLES: Record<BuiltInProjectRole, readonly Permission[]> = {
  project_admin: PROJECT_PERMISSIONS,
  project_viewer: PROJECT_PERMISSIONS.filter((p) => p.endsWith(".view")),
};

/**
 * Which project role someone may hold: "none" (an org Owner/Admin, Admin everywhere),
 * "runtime" (can't sign in: no role, they see only what's shared with them), or "any" (must be given one).
 */
export type ProjectRoleRule = "none" | "runtime" | "any";
export function projectRoleRuleOf(orgRole: string, orgPermissions: readonly string[]): ProjectRoleRule {
  if (isAdminEverywhere(orgRole)) return "none";
  return orgPermissions.includes("platform.access") ? "any" : "runtime";
}

/** Why a project role asked for breaks the rule, or null when it's fine. Pure, for its tests. */
export function projectRoleError(rule: ProjectRoleRule, value: string | null | undefined): string | null {
  if (rule === "none" && value) return "An org Owner or Admin is Admin in every project: they get no project role";
  if (rule === "runtime" && value) return "Someone who can't sign in to the platform gets no project role: they see only what's shared with them";
  if (rule === "any" && !value) return "Choose a role for them in this project";
  return null;
}

/** The same, looked up for a user of the org. Null: no such user. */
export async function projectRoleRule(db: Database, userId: string): Promise<ProjectRoleRule | null> {
  const [u] = await db.select({ id: users.id, role: users.role, roleId: users.roleId }).from(users).where(eq(users.id, userId)).limit(1);
  if (!u) return null;
  const { orgRole, permissions } = await roleAndPermissions(db, u);
  return projectRoleRuleOf(orgRole, permissions);
}

/**
 * The project role to save for someone, by the rules above: none for an Owner/Admin or
 * someone who can't sign in; anyone else must be given one. `value`: the role id asked for.
 */
export async function requiredProjectRole(
  db: Database,
  userId: string,
  value: string | null | undefined
): Promise<{ ok: true; roleId: string | null } | { ok: false; error: string }> {
  const rule = await projectRoleRule(db, userId);
  if (!rule) return { ok: false, error: "User not found" };
  const error = projectRoleError(rule, value);
  return error ? { ok: false, error } : { ok: true, roleId: rule === "any" ? value! : null };
}

/** A project role as stored: built-in (permissions in code) or custom (its rows). */
export type ProjectRole = { id: string; key: string; name?: string; isSystem: boolean; permissions: readonly string[] };

/** The person a lookup is for: who they are, their org role and what it allows. */
export type ProjectPerson = { userId: string; orgRole: string; orgPermissions: readonly string[] };

/** What one person may do in a project: from their org role, owning it, or their role there. */
export function projectPermissionsOf(person: Omit<ProjectPerson, "userId">, role: ProjectRole | null, ownsProject = false): Permission[] {
  if (isAdminEverywhere(person.orgRole)) return [...PROJECT_PERMISSIONS];
  if (!person.orgPermissions.includes("platform.access")) return [];
  if (ownsProject) return [...PROJECT_PERMISSIONS];
  if (!role) return [];
  // A custom role saved before the rules may hold one without what it needs: it grants nothing.
  return withRequirementsMet(permissionsOfRole(role), PROJECT_PERMISSIONS);
}

/** What a project role holds: a built-in one's list from code, a custom one's rows. */
export function permissionsOfRole(role: ProjectRole): Permission[] {
  return role.isSystem
    ? [...(BUILT_IN_PROJECT_ROLES[role.key as BuiltInProjectRole] ?? [])]
    : role.permissions.filter((p): p is Permission => PROJECT_PERMISSIONS.includes(p as Permission));
}

/**
 * A project role that may be given in this project: a built-in one, or one of
 * this project's own. A role of another project (or org) is null.
 */
export async function findProjectRole(db: Database, orgId: string, projectId: string, roleId: string): Promise<ProjectRole | null> {
  const role = (await projectRolesById(db, [roleId])).get(roleId);
  if (!role) return null;
  const [row] = await db.select({ orgId: roles.orgId, projectId: roles.projectId }).from(roles).where(eq(roles.id, roleId)).limit(1);
  const builtIn = row && row.orgId === null && row.projectId === null;
  const ofThisProject = row && row.orgId === orgId && row.projectId === projectId;
  return builtIn || ofThisProject ? role : null;
}

/** Project roles by id, each with its permissions, in one pair of queries. */
export async function projectRolesById(db: Database, ids: string[]): Promise<Map<string, ProjectRole>> {
  const out = new Map<string, ProjectRole>();
  if (!ids.length) return out;
  const [rows, perms] = await Promise.all([
    db.select({ id: roles.id, key: roles.key, name: roles.name, isSystem: roles.isSystem }).from(roles)
      .where(and(inArray(roles.id, ids), eq(roles.scope, "project"))),
    db.select().from(rolePermissions).where(inArray(rolePermissions.roleId, ids)),
  ]);
  for (const r of rows) out.set(r.id, { ...r, permissions: perms.filter((p) => p.roleId === r.id).map((p) => p.permission) });
  return out;
}

/** A person's role in each of `projectIds` (null: none), from their project_members rows. */
export async function projectRolesOf(db: Database, userId: string, projectIds: string[]): Promise<Map<string, ProjectRole | null>> {
  if (!projectIds.length) return new Map();
  const [rows, [me]] = await Promise.all([
    db.select({ projectId: projectMembers.projectId, roleId: projectMembers.roleId }).from(projectMembers)
      .where(and(eq(projectMembers.userId, userId), inArray(projectMembers.projectId, projectIds))),
    db.select({ projectScope: users.projectScope, allProjectsRoleId: users.allProjectsRoleId }).from(users).where(eq(users.id, userId)).limit(1),
  ]);
  const roleIdIn = new Map(rows.map((r) => [r.projectId, r.roleId]));
  const idIn = (pid: string) => effectiveProjectRoleId(roleIdIn.get(pid) ?? null, me?.projectScope ?? "selected", me?.allProjectsRoleId ?? null);
  const found = await projectRolesById(db, [...new Set(projectIds.map(idIn).filter((id): id is string => !!id))]);
  return new Map(projectIds.map((pid) => [pid, found.get(idIn(pid) ?? "") ?? null]));
}

/**
 * Who may be handed a project: only one of its Admins — an org Owner or Admin (Admin in
 * every project), or someone given the project's built-in Admin role. A custom role is
 * never enough, whatever it ticks: full control goes to someone already trusted with it.
 */
export function mayReceiveProject(orgRole: string | null | undefined, roleInProject: ProjectRole | null): boolean {
  return isAdminEverywhere(orgRole) || (roleInProject?.isSystem === true && roleInProject.key === "project_admin");
}

/**
 * The role a person has in one project: the one that project gives them, else
 * (on "all projects") their role in all projects, else none. Org Owner/Admin and
 * the project's owner are Admin before this is asked (projectPermissionsOf).
 */
export function effectiveProjectRoleId(projectRoleId: string | null, projectScope: string, allProjectsRoleId: string | null): string | null {
  return projectRoleId ?? (projectScope !== "selected" ? allProjectsRoleId : null);
}

/** The built-in Admin role of every project. */
export async function projectAdminRoleId(db: Database): Promise<string | null> {
  const [role] = await db.select({ id: roles.id }).from(roles)
    .where(and(eq(roles.key, "project_admin"), eq(roles.isSystem, true), isNull(roles.orgId))).limit(1);
  return role?.id ?? null;
}

/**
 * How many active people hold each project role in one project, as they really
 * get it: org Owners and Admins and the project's own owner as its Admin,
 * everyone else by their project_members row. Only people in the project who
 * sign in count (a role means nothing to anyone else). Keyed by role id.
 */
export async function projectRoleHolders(db: Database, orgId: string, projectId: string): Promise<Map<string, number>> {
  const [people, rows, owner, adminId] = await Promise.all([
    db.select({
      id: users.id, role: users.role, roleId: users.roleId, roleKey: roles.key, roleIsSystem: roles.isSystem,
      projectScope: users.projectScope, allProjectsRoleId: users.allProjectsRoleId,
    })
      .from(users)
      .leftJoin(roles, eq(roles.id, users.roleId))
      .where(and(eq(users.orgId, orgId), eq(users.isActive, true))),
    db.select({ userId: projectMembers.userId, roleId: projectMembers.roleId }).from(projectMembers).where(eq(projectMembers.projectId, projectId)),
    db.select({ ownerId: objects.ownerId }).from(objects).where(and(eq(objects.type, "project"), eq(objects.refId, projectId))).limit(1),
    projectAdminRoleId(db),
  ]);
  // Custom org roles that let their holders sign in.
  const customIds = [...new Set(people.filter((p) => p.roleId && !p.roleIsSystem).map((p) => p.roleId!))];
  const signInRoles = new Set(
    customIds.length
      ? (await db.select({ roleId: rolePermissions.roleId }).from(rolePermissions)
          .where(and(inArray(rolePermissions.roleId, customIds), eq(rolePermissions.permission, "platform.access")))).map((r) => r.roleId)
      : []
  );

  const rowOf = new Map(rows.map((r) => [r.userId, r.roleId]));
  const ownerId = owner[0]?.ownerId ?? null;
  const counts = new Map<string, number>();
  for (const p of people) {
    const orgRole = orgRoleOf(p);
    const inProject = orgRole === "owner" || p.projectScope !== "selected" || rowOf.has(p.id);
    if (!inProject) continue;
    const isAdmin = isAdminEverywhere(orgRole);
    const signsIn = isAdmin || (p.roleIsSystem ? (BUILT_IN_ROLES[orgRole as BuiltInRole] ?? []).includes("platform.access") : signInRoles.has(p.roleId ?? ""));
    if (!signsIn) continue;
    const held = isAdmin || p.id === ownerId ? adminId : effectiveProjectRoleId(rowOf.get(p.id) ?? null, p.projectScope, p.allProjectsRoleId);
    if (held) counts.set(held, (counts.get(held) ?? 0) + 1);
  }
  return counts;
}

/** Which of `projectIds` this person owns (created, or was handed): they are Admin there. */
export async function projectsOwnedBy(db: Database, userId: string, projectIds: string[]): Promise<Set<string>> {
  if (!projectIds.length) return new Set();
  const rows = await db.select({ projectId: objects.refId }).from(objects)
    .where(and(eq(objects.type, "project"), inArray(objects.refId, projectIds), eq(objects.ownerId, userId)));
  return new Set(rows.map((r) => r.projectId));
}

/** A person's permissions in each of `projectIds`, in one round of queries. */
export async function projectPermissionsIn(db: Database, person: ProjectPerson, projectIds: string[]): Promise<Map<string, Permission[]>> {
  // Owner, Admin and the super admin hold everything everywhere: nothing to look up.
  if (isAdminEverywhere(person.orgRole)) return new Map(projectIds.map((pid) => [pid, [...PROJECT_PERMISSIONS]]));
  const [rolesIn, owned] = await Promise.all([projectRolesOf(db, person.userId, projectIds), projectsOwnedBy(db, person.userId, projectIds)]);
  return new Map(projectIds.map((pid) => [pid, projectPermissionsOf(person, rolesIn.get(pid) ?? null, owned.has(pid))]));
}

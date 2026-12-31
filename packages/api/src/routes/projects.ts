import { Hono, type Context } from "hono";
import { eq, and, count, inArray, isNull, or, type SQL } from "drizzle-orm";
import { projectEnvironmentEnum, projects, apps, objects, projectMembers, rolePermissions, roles, users, userProjectAccessConfigs } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, requirePermission, hasFixed, hasProjectPermission, orgScopeGuard, projectPermissions } from "../middleware/auth";
import { deleteProject, projectDeleteSteps, deleteProjectObjects } from "../lib/project-delete";
import { allowedProjects, projectAllowed, scopeOfRequest, scopeOfUser } from "../lib/project-scope";
import { ADMIN_ROLES, builtInRoleId, mayGrantRole, resolveRole } from "../lib/permissions";
import { BUILT_IN_PROJECT_ROLES, findProjectRole, mayReceiveProject, permissionsOfRole, projectRoleHolders, projectRolesOf, requiredProjectRole } from "../lib/project-roles";
import { RESERVED_KEYS, checkedPermissions, keyFrom } from "./roles";
import { configWithPlatforms, platformOf, readPlatforms, shownOn } from "../lib/platforms";
import { writeTogether } from "../lib/write-together";
import { actorOf, logAccess } from "../lib/access-log";
import { notifyAccess } from "../lib/access/notify";
import { callerOf, projectAccess, projectPowers, projectsAccess, projectsSharedWith, projectsWithGraphItems, type ProjectAccess } from "../lib/access";

export const DEFAULT_DESIGN_SYSTEM = {
  colors: {
    primary: "#009193",
    secondary: "#FFFFFF",
  },
};

const projectsRouter = new Hono<{
  Bindings: Env;
  Variables: AppVariables;
}>();

// Read routes: any authenticated user in the org (including members)
projectsRouter.get("*", authMiddleware, orgScopeGuard);
// Write routes: platform users; each route then needs its own permission
// (project.create, project.edit, project.delete, design.edit).
projectsRouter.post("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);
projectsRouter.put("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);
projectsRouter.delete("*", authMiddleware, requirePermission("platform.access"), orgScopeGuard);

type ProjectEnvironment = (typeof projectEnvironmentEnum.enumValues)[number];

type ProjectsContext = Context<{ Bindings: Env; Variables: AppVariables }>;

/**
 * Closes a project outside the caller's scope, or whose View a deny takes away.
 * Keeps the access it looked up on the request for the route.
 */
const scopeGuard = async (c: ProjectsContext, next: () => Promise<void>) => {
  const projectId = c.req.param("projectId");
  // A service token has no scope and reaches every project.
  if (projectId && (await scopeOfRequest(c))) {
    const access = await projectAccess(c.get("db"), callerOf(c), projectId);
    if (access && (!access.inScope || access.denied.includes("view"))) {
      return c.json({ error: "Not permitted for this project" }, 403);
    }
    c.set("projectAccess", access);
  }
  await next();
};
projectsRouter.use("/:projectId", scopeGuard);
projectsRouter.use("/:projectId/*", scopeGuard);

/** The caller's access to the project in the path: the guard's, or looked up now. */
const accessFor = async (c: ProjectsContext, projectId: string) =>
  c.get("projectAccess") ?? (await projectAccess(c.get("db"), callerOf(c), projectId));

/**
 * Whether the caller may rename or delete the project (lib/access/rules.ts projectPowers):
 * their org permissions and their role in the project, already loaded with `access`.
 */
const powersOf = (c: ProjectsContext, access: ProjectAccess | null | undefined) => {
  const caller = callerOf(c);
  const held = [...(caller.permissions ?? []), ...((access && caller.projectPermissions?.get(access.projectId)) || [])];
  return projectPowers(access && { actions: access.actions, ownerId: access.object.ownerId }, { userId: caller.userId, permissions: held });
};

/**
 * A project with the caller's actions on it, their powers over it, and what
 * their role in it allows (`permissions`: the platform checks these per project).
 */
const withPowers = (c: ProjectsContext, project: typeof projects.$inferSelect, access: ProjectAccess | null | undefined, graphItemShared = false) => {
  const permissions = (access && callerOf(c).projectPermissions?.get(access.projectId)) || [];
  return {
    ...project,
    actions: access?.actions ?? [],
    permissions,
    // Opens the knowledge graph: through their role, or a domain or concept shared with them (1 Dec).
    seesGraph: permissions.includes("graph.view") || graphItemShared,
    // Who owns it: created it, or was handed it. They are its Admin.
    ownerId: access?.object.ownerId ?? null,
    // The same rule as managesProjectUsers below: its owner, or project.users in it (the project role decides, not the org's).
    canManageUsers: access?.object.ownerId === c.get("userId") || permissions.includes("project.users"),
    ...powersOf(c, access),
  };
};

/**
 * POST /orgs/:orgId/projects
 * Create project
 */
projectsRouter.post("/", requirePermission("project.create"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const userId = c.get("userId");
  const { name, slug, description, icon, designSystem } = await c.req.json<{
    name: string;
    slug: string;
    description?: string;
    icon?: string;
    designSystem?: Record<string, unknown>;
  }>();

  if (!name || !slug) {
    return c.json({ error: "name and slug are required" }, 400);
  }

  // Check slug uniqueness within org
  const [existing] = await db
    .select()
    .from(projects)
    .where(and(eq(projects.orgId, orgId), eq(projects.slug, slug)))
    .limit(1);

  if (existing) {
    return c.json(
      { error: "A project with this slug already exists in the organization" },
      409
    );
  }

  const [project] = await db
    .insert(projects)
    .values({ orgId, name, slug, description, icon, designSystem: designSystem || DEFAULT_DESIGN_SYSTEM, createdBy: userId })
    .returning();

  // The creator is in the project, so someone limited to some projects can
  // reach what they just made (lib/project-scope.ts).
  await db.insert(projectMembers).values({ projectId: project.id, userId, addedBy: userId }).onConflictDoNothing();

  // As the projects list returns it.
  return c.json(withPowers(c, project, await projectAccess(db, callerOf(c), project.id)), 201);
});

/**
 * GET /orgs/:orgId/projects[?platform=web|mobile]
 * The org's projects within the caller's project scope (all of them for an
 * Owner, a super admin, or anyone whose scope is "all"), each with the
 * caller's `actions` on it, so the platform shows only the buttons they may use.
 * Access for every project is read in one round of queries (projectsAccess).
 * With `platform`, without the projects hidden there (lib/platforms.ts).
 */
projectsRouter.get("/", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const asked = platformOf(c.req.query("platform"));
  if (!asked.ok) return c.json({ error: asked.error }, 400);

  const orgProjects = (await db
    .select()
    .from(projects)
    .where(eq(projects.orgId, orgId)))
    .filter((p) => shownOn(p.config, asked.platform));

  const scope = await scopeOfRequest(c);
  const allowed = scope ? await allowedProjects(db, scope) : null;
  const inScope = allowed ? orgProjects.filter((p) => allowed.has(p.id)) : orgProjects;
  const caller = callerOf(c);
  // Only a signed-in person has actions: a service token (no scope) gets the projects without them.
  const [access, graphItems] = scope
    ? await Promise.all([projectsAccess(db, caller, inScope.map((p) => p.id)), projectsWithGraphItems(db, caller)])
    : [null, new Set<string>()];
  // A deny on View hides the project outright, whatever else would show it.
  const visible = inScope
    .filter((p) => !access?.get(p.id)?.denied.includes("view"))
    .map((p) => (access ? withPowers(c, p, access.get(p.id), graphItems.has(p.id)) : p));

  // A project they can open in their role there (project.view; the Owner and
  // Admins in every project) is listed; otherwise only if something in it is
  // shared with them.
  if (!scope || c.get("userRole") === "super_admin") return c.json(visible);
  const opens = (projectId: string) => !!caller.projectPermissions?.get(projectId)?.includes("project.view");
  const shared = visible.every((p) => opens(p.id)) ? new Set<string>() : await projectsSharedWith(db, caller);
  return c.json(visible.filter((p) => opens(p.id) || shared.has(p.id)));
});

/**
 * GET /orgs/:orgId/projects/:projectId
 * Get project details + its apps
 */
projectsRouter.get("/:projectId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");

  // Scoped to the org in the path. orgScopeGuard proves that :orgId matches the
  // caller's token, but says nothing about which org the PROJECT belongs to — an
  // unscoped lookup by id reaches projects in any other tenant.
  const [project] = await db
    .select()
    .from(projects)
    .where(and(eq(projects.id, projectId), eq(projects.orgId, orgId)))
    .limit(1);

  if (!project) {
    return c.json({ error: "Project not found" }, 404);
  }

  const projectApps = await db
    .select()
    .from(apps)
    .where(and(eq(apps.projectId, projectId), eq(apps.isActive, true)));

  return c.json({ ...project, apps: projectApps });
});

/**
 * PUT /orgs/:orgId/projects/:projectId
 * Update project. `config` replaces the whole config; `platforms`
 * ({ web?, mobile? }) changes only where the project is listed.
 */
projectsRouter.put("/:projectId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  const body = await c.req.json<{ name?: string; slug?: string; description?: string; icon?: string | null; designSystem?: Record<string, unknown>; config?: Record<string, unknown>; platforms?: unknown; environment?: ProjectEnvironment | null }>();

  // The design system is design.edit's; the rest needs the right to rename it.
  const access = await accessFor(c, projectId);
  const editsProject = ["name", "slug", "description", "icon", "config", "platforms", "environment"].some((k) => (body as any)[k] !== undefined);
  if (editsProject && !powersOf(c, access).canRename) {
    return c.json({ error: "Not permitted to change this project" }, 403);
  }
  if (body.designSystem !== undefined && !(await hasProjectPermission(c, projectId, "design.edit"))) {
    return c.json({ error: "Forbidden: requires design.edit in this project" }, 403);
  }

  // Explicit allowlist. Spreading the body allowed setting any column — notably
  // `orgId`, which would move a project into another tenant.
  const updates: {
    name?: string;
    slug?: string;
    description?: string;
    icon?: string | null;
    designSystem?: Record<string, unknown>;
    config?: Record<string, unknown> | SQL;
    environment?: ProjectEnvironment | null;
    updatedAt: Date;
  } = { updatedAt: new Date() };

  if (body.name !== undefined) {
    if (typeof body.name !== "string" || !body.name.trim() || body.name.length > 255) {
      return c.json({ error: "Invalid name" }, 400);
    }
    updates.name = body.name;
  }
  if (body.slug !== undefined) {
    if (typeof body.slug !== "string" || !body.slug.trim() || body.slug.length > 100) {
      return c.json({ error: "Invalid slug" }, 400);
    }
    updates.slug = body.slug;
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
  if (body.designSystem !== undefined) updates.designSystem = body.designSystem;
  if (body.environment !== undefined) {
    // null clears it.
    if (body.environment !== null && !projectEnvironmentEnum.enumValues.includes(body.environment)) {
      return c.json({ error: `environment must be one of: ${projectEnvironmentEnum.enumValues.join(", ")}, or null` }, 400);
    }
    updates.environment = body.environment;
  }
  if (body.config !== undefined) updates.config = body.config;
  if (body.platforms !== undefined) {
    const platforms = readPlatforms(body.platforms);
    if (!platforms) return c.json({ error: "platforms must be { web?: boolean, mobile?: boolean }" }, 400);
    updates.config = configWithPlatforms(platforms, body.config);
  }

  const [updated] = await db
    .update(projects)
    .set(updates)
    // Org-scoped: otherwise an admin can edit projects in any other tenant.
    .where(and(eq(projects.id, projectId), eq(projects.orgId, orgId)))
    .returning();

  if (!updated) {
    return c.json({ error: "Project not found" }, 404);
  }

  // Renaming changes nobody's access, so `access` still holds.
  return c.json(withPowers(c, updated, access));
});

/**
 * DELETE /orgs/:orgId/projects/:projectId
 * Delete project (cascades to apps + permissions via FK); revokes its API keys and LLM proxy clients.
 * For project.delete or the project's owner (projectPowers).
 */
projectsRouter.delete("/:projectId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!powersOf(c, await accessFor(c, projectId)).canDelete) {
    return c.json({ error: "Not permitted to delete this project" }, 403);
  }

  // Org-scoped: an unscoped delete let an admin destroy another tenant's project.
  const result = await deleteProject(projectDeleteSteps(db, c.env, orgId, projectId));
  if (result.status === "not_found") {
    return c.json({ error: "Project not found" }, 404);
  }
  if (result.status === "proxy_failed") {
    return c.json({ error: `Could not disable LLM proxy client '${result.clientId}'; the project was not deleted. Retry.` }, 502);
  }

  // Its files in R2 (data sources, attachments, delivered files, answers' data), after the reply.
  c.executionCtx.waitUntil(
    deleteProjectObjects(c.env.R2_SOURCE_FILES, projectId)
      .then((n) => console.log(`[project-delete] ${projectId}: ${n} stored file(s) removed`))
      .catch((err) => console.error(`[project-delete] ${projectId}: stored files not removed:`, err)),
  );
  return c.json({ message: "Project deleted" });
});

// ═══ Members ═══════════════════════════════════════════
//
// Who belongs to a project. A grant to the project (sharing an app with "this
// project") reaches exactly these people. Who may open the project in the
// platform is not decided here.

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The project, when it belongs to the org in the path. */
async function projectOfOrg(c: any, orgId: string, projectId: string) {
  if (!UUID_RE.test(projectId)) return undefined;
  const [row] = await c
    .get("db")
    .select({ id: projects.id })
    .from(projects)
    .where(and(eq(projects.id, projectId), eq(projects.orgId, orgId)))
    .limit(1);
  return row as { id: string } | undefined;
}

/**
 * GET /orgs/:orgId/projects/:projectId/members
 * The project's members, with names, emails and the role this project sets for
 * them (null: no access to the project).
 */
projectsRouter.get("/:projectId/members", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);

  const rows = await db
    .select({ userId: users.id, name: users.name, email: users.email, isActive: users.isActive, roleId: projectMembers.roleId, addedAt: projectMembers.createdAt })
    .from(projectMembers)
    .innerJoin(users, eq(users.id, projectMembers.userId))
    .where(eq(projectMembers.projectId, projectId));
  return c.json(rows);
});

/**
 * Who may manage a project's users: its owner, or project.users in it (its Admins; org Owners
 * and Admins are Admin everywhere). Inside a project the project role decides: the org's
 * members.assign works on the org Users page only, not here.
 */
async function managesProjectUsers(c: ProjectsContext, projectId: string): Promise<boolean> {
  const access = await accessFor(c, projectId);
  if (access?.object.ownerId === c.get("userId")) return true;
  return hasProjectPermission(c, projectId, "project.users");
}

/** Why the caller may not add, remove or re-role `userId` here, or null. Same rules as the Users page. */
async function projectUserChangeRefused(c: ProjectsContext, projectId: string, userId: string): Promise<string | null> {
  if (!(await managesProjectUsers(c, projectId))) {
    return "Managing this project's users needs \"Manage this project's users\" in it (the project's Admins), or owning the project";
  }
  if (userId === c.get("userId")) return "You can't change your own projects";
  const db = c.get("db");
  const target = await scopeOfUser(db, userId);
  if (target && ADMIN_ROLES.includes(target.orgRole ?? "") && !hasFixed(c, "manageAdmins")) {
    return "Only the Owner can change an Admin's projects";
  }
  const me = await scopeOfRequest(c);
  if (me && !(await projectAllowed(db, me, projectId))) return "You can only add people to projects you reach yourself";
  return null;
}

/**
 * The project role a request gives, or why it's refused: none chosen (one is required),
 * not this project's, more than the giver holds here, or any for someone who can't sign in
 * or an org Owner/Admin (already Admin everywhere).
 */
async function chosenProjectRole(c: ProjectsContext, orgId: string, projectId: string, userId: string, value: unknown): Promise<{ ok: true; roleId: string | null } | { ok: false; error: string }> {
  if (value !== undefined && value !== null && (typeof value !== "string" || !UUID_RE.test(value))) return { ok: false, error: "roleId must be a project role's id" };
  const required = await requiredProjectRole(c.get("db"), userId, value as string | null | undefined);
  if (!required.ok || !required.roleId) return required;
  const role = await findProjectRole(c.get("db"), orgId, projectId, required.roleId);
  if (!role) return { ok: false, error: "Not a role of this project" };
  if (!mayGrantRole(await projectPermissions(c, projectId), { permissions: permissionsOfRole(role) })) {
    return { ok: false, error: "You can only give a project role whose permissions you hold in this project" };
  }
  return { ok: true, roleId: role.id };
}

/**
 * POST /orgs/:orgId/projects/:projectId/members — { userId, roleId? }
 * Add an active user of the organization to the project, with a project role
 * (required; someone who can't sign in gets none: they see only what's shared with them).
 */
projectsRouter.post("/:projectId/members", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);

  const body = await c.req.json<{ userId?: unknown; roleId?: unknown }>().catch(() => ({}) as { userId?: unknown; roleId?: unknown });
  const userId = typeof body.userId === "string" ? body.userId : "";
  if (!UUID_RE.test(userId)) return c.json({ error: "userId must be a valid UUID" }, 400);
  const refused = await projectUserChangeRefused(c, projectId, userId);
  if (refused) return c.json({ error: refused }, 403);
  const role = await chosenProjectRole(c, orgId, projectId, userId, body.roleId);
  if (!role.ok) return c.json({ error: role.error }, 400);
  const [user] = await db
    .select({ id: users.id })
    .from(users)
    .where(and(eq(users.id, userId), eq(users.orgId, orgId), eq(users.isActive, true)))
    .limit(1);
  if (!user) return c.json({ error: "Only an active user of this organization can be added" }, 400);

  const [added] = await db
    .insert(projectMembers)
    .values({ projectId, userId, roleId: role.roleId, addedBy: c.get("userId") })
    .onConflictDoNothing()
    .returning();
  if (!added) return c.json({ error: "This user is already in this project" }, 409);
  await logAccess(db, { orgId, actorId: actorOf(c), action: "project.member_added", target: { type: "project", id: projectId }, subjectId: userId, after: { roleId: role.roleId } });
  return c.json(added, 201);
});

/**
 * PUT /orgs/:orgId/projects/:projectId/members/:userId — { roleId }
 * Set someone's role in this project (required: to take access away, remove them).
 * Someone on every project gets a row here just to hold it.
 */
projectsRouter.put("/:projectId/members/:userId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  const userId = c.req.param("userId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);
  if (!UUID_RE.test(userId)) return c.json({ error: "User not found" }, 404);
  const refused = await projectUserChangeRefused(c, projectId, userId);
  if (refused) return c.json({ error: refused }, 403);
  const body = await c.req.json<{ roleId?: unknown }>().catch(() => ({}) as { roleId?: unknown });
  const role = await chosenProjectRole(c, orgId, projectId, userId, body.roleId);
  if (!role.ok) return c.json({ error: role.error }, 400);

  const target = await scopeOfUser(db, userId);
  const [member] = await db.select().from(projectMembers)
    .where(and(eq(projectMembers.projectId, projectId), eq(projectMembers.userId, userId))).limit(1);
  // Someone on selected projects must be in this one first.
  if (!member && target?.projectScope === "selected") return c.json({ error: "Add them to this project first" }, 409);
  const [saved] = member
    ? await db.update(projectMembers).set({ roleId: role.roleId })
        .where(and(eq(projectMembers.projectId, projectId), eq(projectMembers.userId, userId))).returning()
    : await db.insert(projectMembers).values({ projectId, userId, roleId: role.roleId, addedBy: c.get("userId") }).returning();
  await logAccess(db, { orgId, actorId: actorOf(c), action: "project.member_role_changed", target: { type: "project", id: projectId },
    subjectId: userId, before: { roleId: member?.roleId ?? null }, after: { roleId: role.roleId } });
  return c.json(saved);
});

/**
 * DELETE /orgs/:orgId/projects/:projectId/members/:userId
 * Remove someone from the project. What was shared with the project no longer
 * reaches them.
 */
projectsRouter.delete("/:projectId/members/:userId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);
  const refused = await projectUserChangeRefused(c, projectId, c.req.param("userId"));
  if (refused) return c.json({ error: refused }, 403);

  const [removed] = await db
    .delete(projectMembers)
    .where(and(eq(projectMembers.projectId, projectId), eq(projectMembers.userId, c.req.param("userId"))))
    .returning();
  if (!removed) return c.json({ error: "This user is not in this project" }, 404);
  await logAccess(db, { orgId, actorId: actorOf(c), action: "project.member_removed", target: { type: "project", id: projectId }, subjectId: removed.userId });
  return c.json({ message: "Removed from the project" });
});

/**
 * PUT /orgs/:orgId/projects/:projectId/owner — { userId }
 * Transfer the project to another active user of the organization. Only its
 * current owner may (the `handover` action, lib/access/rules.ts onlyOwnerHandsOver),
 * not an org Owner or Admin. The new owner must already be one of its Admins
 * (mayReceiveProject), able to sign in and reach the project; the old one keeps
 * only what their role gives. The creator stays recorded as created_by.
 */
projectsRouter.put("/:projectId/owner", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);
  const access = await accessFor(c, projectId);
  if (!access?.actions.includes("handover")) {
    return c.json({ error: "Only the project's owner can transfer it" }, 403);
  }

  const body = await c.req.json<{ userId?: unknown }>().catch(() => ({}) as { userId?: unknown });
  const userId = typeof body.userId === "string" ? body.userId : "";
  if (!UUID_RE.test(userId)) return c.json({ error: "userId must be a valid UUID" }, 400);
  if (userId === access.object.ownerId) return c.json({ error: "They already own this project" }, 400);
  const target = await scopeOfUser(db, userId);
  const [row] = await db.select({ id: users.id }).from(users)
    .where(and(eq(users.id, userId), eq(users.orgId, orgId), eq(users.isActive, true))).limit(1);
  if (!row || !target) return c.json({ error: "The new owner must be an active user of this organization" }, 400);
  // Someone who cannot sign in, or reach the project, would own what they cannot open.
  const role = await resolveRole(db, orgId, target.orgRole);
  if (!role?.permissions.includes("platform.access")) return c.json({ error: "The new owner must be able to sign in to the platform" }, 400);
  if (!(await projectAllowed(db, target, projectId))) return c.json({ error: "The new owner cannot reach this project. Add them to it first." }, 400);
  const roleHere = (await projectRolesOf(db, userId, [projectId])).get(projectId) ?? null;
  if (!mayReceiveProject(target.orgRole, roleHere)) {
    return c.json({ error: "The new owner must be an Admin of this project. Make them Admin here first." }, 400);
  }

  await db.update(objects).set({ ownerId: userId, updatedAt: new Date() }).where(eq(objects.id, access.object.id));
  await logAccess(db, {
    orgId, actorId: actorOf(c), action: "object.handed_over", target: { type: "project", id: projectId },
    subjectId: userId, before: { ownerId: access.object.ownerId }, after: { ownerId: userId },
  });
  await notifyAccess(c.env, projectId);
  return c.json({ ownerId: userId });
});

/**
 * GET /orgs/:orgId/projects/:projectId/access-configs
 * Who has an access configuration in this project (members.view, as seeing
 * anyone's access configuration needs). Everyone else has no restriction here.
 * Changed through /orgs/:orgId/users/:userId/project-access.
 */
projectsRouter.get("/:projectId/access-configs", requirePermission("members.view"), async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);
  const rows = await db
    .select({
      userId: userProjectAccessConfigs.userId,
      config: userProjectAccessConfigs.config,
      updatedAt: userProjectAccessConfigs.updatedAt,
    })
    .from(userProjectAccessConfigs)
    .where(eq(userProjectAccessConfigs.projectId, projectId));
  return c.json(rows);
});

// ─── A project's own roles ──────────────────────────────────
// Besides the built-in Admin, Editor and Viewer; managed by whoever manages the project's users.

/** A custom role of this project, or undefined. */
async function roleOfProject(c: ProjectsContext, orgId: string, projectId: string, roleId: string) {
  if (!UUID_RE.test(roleId)) return undefined;
  const [row] = await c.get("db").select().from(roles)
    .where(and(eq(roles.id, roleId), eq(roles.orgId, orgId), eq(roles.projectId, projectId), eq(roles.scope, "project")))
    .limit(1);
  return row as typeof roles.$inferSelect | undefined;
}

/** Why the caller may not make or change this project's roles with these permissions, or null. */
async function projectRoleChangeRefused(c: ProjectsContext, projectId: string, permissions: string[]): Promise<string | null> {
  if (!(await managesProjectUsers(c, projectId))) return "Managing this project's roles needs managing its users";
  if (!mayGrantRole(await projectPermissions(c, projectId), { permissions })) {
    return "You can only make a role with permissions you hold in this project";
  }
  return null;
}

/**
 * GET /orgs/:orgId/projects/:projectId/roles
 * The roles a person may be given here: the built-in Admin, Editor and Viewer,
 * then this project's own, each with its permissions and how many people in the
 * project have it.
 */
projectsRouter.get("/:projectId/roles", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);

  const rows = await db.select().from(roles).where(
    and(eq(roles.scope, "project"), or(and(isNull(roles.orgId), isNull(roles.projectId)), eq(roles.projectId, projectId)))
  );
  const customIds = rows.filter((r) => !r.isSystem).map((r) => r.id);
  // Who really holds each role here: org Owners and Admins and the project's owner count as Admin.
  const [perms, holders] = await Promise.all([
    customIds.length ? db.select().from(rolePermissions).where(inArray(rolePermissions.roleId, customIds)) : Promise.resolve([]),
    projectRoleHolders(db, orgId, projectId),
  ]);
  const ORDER = ["project_admin", "project_viewer"];
  return c.json(
    rows
      .sort((a, b) => Number(b.isSystem) - Number(a.isSystem) || ORDER.indexOf(a.key) - ORDER.indexOf(b.key) || a.name.localeCompare(b.name))
      .map((r) => ({
        id: r.id,
        key: r.key,
        name: r.name,
        description: r.description,
        scope: r.scope,
        projectId: r.projectId,
        isSystem: r.isSystem,
        permissions: r.isSystem
          ? [...(BUILT_IN_PROJECT_ROLES[r.key as keyof typeof BUILT_IN_PROJECT_ROLES] ?? [])]
          : perms.filter((p) => p.roleId === r.id).map((p) => p.permission),
        members: holders.get(r.id) ?? 0,
      }))
  );
});

/**
 * POST /orgs/:orgId/projects/:projectId/roles — { name, description?, permissions }
 * Make a role of this project's own.
 */
projectsRouter.post("/:projectId/roles", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  if (!(await projectOfOrg(c, orgId, projectId))) return c.json({ error: "Project not found" }, 404);
  const body = await c.req.json<{ name?: unknown; description?: unknown; permissions?: unknown }>().catch(() => ({}) as any);

  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!name || name.length > 255) return c.json({ error: "name is required (at most 255 characters)" }, 400);
  if (body.description !== undefined && body.description !== null && typeof body.description !== "string") {
    return c.json({ error: "description must be text" }, 400);
  }
  const checked = checkedPermissions(body.permissions ?? [], "project");
  if (!checked.ok) return c.json({ error: checked.error }, 400);
  const refused = await projectRoleChangeRefused(c, projectId, checked.permissions);
  if (refused) return c.json({ error: refused }, 403);

  const key = keyFrom(name);
  if (!key || RESERVED_KEYS.includes(key) || ["admin", "editor", "viewer"].includes(key)) {
    return c.json({ error: `"${name}" is the name of a built-in role` }, 400);
  }
  const [clash] = await db.select({ id: roles.id }).from(roles).where(and(eq(roles.projectId, projectId), eq(roles.key, key))).limit(1);
  if (clash) return c.json({ error: `This project already has a role named "${name}"` }, 409);

  // The id is made here so the role and its permissions are saved together.
  const roleId = crypto.randomUUID();
  await writeTogether(db, [
    db.insert(roles).values({
      id: roleId, orgId, projectId, key, name, description: (body.description as string | undefined) ?? null,
      scope: "project", isSystem: false, createdBy: c.get("userId"),
    }),
    checked.permissions.length > 0 && db.insert(rolePermissions).values(checked.permissions.map((permission) => ({ roleId, permission }))),
  ]);
  const [role] = await db.select().from(roles).where(eq(roles.id, roleId)).limit(1);
  await logAccess(db, { orgId, actorId: actorOf(c), action: "role.created", target: { type: "role", id: roleId },
    after: { key, name, scope: "project", projectId, permissions: checked.permissions } });
  return c.json({ ...role, permissions: checked.permissions, members: 0 }, 201);
});

/**
 * PUT /orgs/:orgId/projects/:projectId/roles/:roleId — { name?, description?, permissions? }
 * Change one of this project's roles. Its holders here get the change on their next request.
 */
projectsRouter.put("/:projectId/roles/:roleId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  const role = await roleOfProject(c, orgId, projectId, c.req.param("roleId"));
  if (!role) return c.json({ error: "Role not found" }, 404);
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
  const previous = (await db.select().from(rolePermissions).where(eq(rolePermissions.roleId, role.id))).map((p) => p.permission);
  let permissions: string[] | undefined;
  if (body.permissions !== undefined) {
    const checked = checkedPermissions(body.permissions, "project");
    if (!checked.ok) return c.json({ error: checked.error }, 400);
    permissions = checked.permissions;
  }
  // Both what it gives now and what it would give: nobody changes a role beyond what they hold.
  const refused = await projectRoleChangeRefused(c, projectId, [...previous, ...(permissions ?? [])]);
  if (refused) return c.json({ error: refused }, 403);

  await writeTogether(db, [
    db.update(roles).set(updates).where(eq(roles.id, role.id)),
    permissions && db.delete(rolePermissions).where(eq(rolePermissions.roleId, role.id)),
    !!permissions?.length && db.insert(rolePermissions).values(permissions.map((permission) => ({ roleId: role.id, permission }))),
  ]);
  const [updated] = await db.select().from(roles).where(eq(roles.id, role.id)).limit(1);
  const current = permissions ?? previous;
  await logAccess(db, { orgId, actorId: actorOf(c), action: "role.edited", target: { type: "role", id: role.id },
    before: { name: role.name, description: role.description, permissions: previous },
    after: { name: updated.name, description: updated.description, permissions: current } });
  return c.json({ ...updated, permissions: current });
});

/**
 * DELETE /orgs/:orgId/projects/:projectId/roles/:roleId
 * Delete one of this project's roles. Whoever holds it here becomes a Viewer.
 */
projectsRouter.delete("/:projectId/roles/:roleId", async (c) => {
  const db = c.get("db");
  const orgId = c.req.param("orgId")!;
  const projectId = c.req.param("projectId");
  const role = await roleOfProject(c, orgId, projectId, c.req.param("roleId"));
  if (!role) return c.json({ error: "Role not found" }, 404);
  const permissions = (await db.select().from(rolePermissions).where(eq(rolePermissions.roleId, role.id))).map((p) => p.permission);
  const refused = await projectRoleChangeRefused(c, projectId, permissions);
  if (refused) return c.json({ error: refused }, 403);

  const viewerId = await builtInRoleId(db, "project_viewer");
  if (!viewerId) return c.json({ error: "The Viewer role is not set up yet; run the roles migration" }, 500);

  const holders = await db.select({ userId: projectMembers.userId }).from(projectMembers)
    .where(and(eq(projectMembers.projectId, projectId), eq(projectMembers.roleId, role.id)));
  await writeTogether(db, [
    holders.length > 0 && db.update(projectMembers).set({ roleId: viewerId })
      .where(and(eq(projectMembers.projectId, projectId), eq(projectMembers.roleId, role.id))),
    db.delete(roles).where(eq(roles.id, role.id)),
  ]);

  const actorId = actorOf(c);
  await logAccess(db, { orgId, actorId, action: "role.deleted", target: { type: "role", id: role.id },
    before: { key: role.key, name: role.name, scope: "project", projectId, permissions } });
  for (const { userId } of holders) {
    await logAccess(db, { orgId, actorId, action: "project.member_role_changed", target: { type: "project", id: projectId },
      subjectId: userId, before: { roleId: role.id }, after: { roleId: viewerId } });
  }
  return c.json({ message: "Role deleted", moved: holders.length });
});

export default projectsRouter;

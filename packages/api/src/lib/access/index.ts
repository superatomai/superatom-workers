/**
 * What the caller may do with an app, domain, concept, project or data source.
 *
 * Each function here loads the facts (the item's row, the shares and restrictions
 * reaching the caller, their project scope and project roles) and hands them to
 * the rules in lib/access/rules.ts, which decide. Routes ask here, then check
 * `can(access, "edit")`; they never work an answer out themselves.
 *
 * A caller's `level` on something is a conservative summary of their actions
 * for older clients; new callers use `actions`.
 */
import { and, eq, sql } from "drizzle-orm";
import { apps, objects, organizations, projects } from "../../db/schema";
import type { Database } from "../../db";
import { levelForActions, type ObjectAction } from "../object-policy";
import { allowedProjects, projectAllowed } from "../project-scope";
import { projectPermissionsIn } from "../project-roles";
import { deniedActionsFor, ensureAppObjects, ensureGraphObjects, ensureProjectObjects, grantActionsFor, graphItemKey, projectsWithGraphItems, publishedObjects, sourceRef, type GraphItemRef } from "./records";
import {
  APP_OBJECT_TYPES, SOURCE_OBJECT, appActions, catalogueActions, graphItemActions, objectActions, sourceActions,
  type AppRow, type Caller, type Level, type ObjectRow,
} from "./rules";

export * from "./rules";
export { ensureAppObjects, ensureProjectObjects, graphItemKey, projectsSharedWith, projectsWithGraphItems, roleRestrictionsOn, sourceRef, type GraphItemRef } from "./records";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether the caller may take this action on an item they asked about (null: no such item). */
export function can(access: { actions: readonly ObjectAction[] } | null | undefined, action: ObjectAction): boolean {
  return !!access && access.actions.includes(action);
}

// ── The caller ─────────────────────────────────────────────────────────────────

/**
 * The caller of a request. Their permissions per project are kept on the request,
 * so every lookup during it shares one cache (middleware/auth.ts projectPermissions too).
 */
export function callerOf(c: { get: (key: any) => any; set?: (key: any, value: any) => void }): Caller {
  let projectPermissions: Map<string, readonly string[]> | undefined = c.get("projectPermissions");
  if (!projectPermissions && c.set) {
    projectPermissions = new Map();
    c.set("projectPermissions", projectPermissions);
  }
  return {
    userId: c.get("userId"),
    orgId: c.get("orgId"),
    userRole: c.get("userRole"),
    roleId: c.get("roleId") ?? null,
    orgRole: c.get("orgRole") ?? null,
    projectScope: c.get("projectScope") ?? null,
    permissions: c.get("permissions") ?? [],
    projectPermissions,
  };
}

/** Fills in the caller's permissions in these projects, each looked up once. */
export async function loadProjectPermissions(db: Database, caller: Caller, projectIds: Iterable<string>): Promise<void> {
  caller.projectPermissions ??= new Map();
  const missing = [...new Set(projectIds)].filter((id) => !caller.projectPermissions!.has(id));
  if (!missing.length) return;
  const found = await projectPermissionsIn(db, {
    userId: caller.userId,
    orgRole: caller.orgRole ?? (caller.userRole === "super_admin" ? "super_admin" : "member"),
    orgPermissions: caller.permissions ?? [],
  }, missing);
  for (const [id, held] of found) caller.projectPermissions.set(id, held);
}

/** The caller, also knowing which of these projects they own (from the projects' object rows). */
export function withOwnedProjects(caller: Caller, projectObjects: readonly ({ ownerId: string | null; refId: string } | undefined)[]): Caller {
  const owned = projectObjects.filter((o) => !!o && !!o.ownerId && o.ownerId === caller.userId).map((o) => o!.refId);
  return owned.length ? { ...caller, ownsProjects: new Set([...(caller.ownsProjects ?? []), ...owned]) } : caller;
}

// ── Apps ───────────────────────────────────────────────────────────────────────

export type AppAccess = {
  app: AppRow;
  projectName: string;
  projectEnvironment: typeof projects.$inferSelect.environment;
  orgId: string;
  object: ObjectRow;
  /** Null: the caller may not even view it (or it is another organization's). */
  level: Level | null;
  actions: ObjectAction[];
};

/** One app with the caller's actions on it, or null when there is no such app. */
export async function appAccess(db: Database, caller: Caller, appId: string): Promise<AppAccess | null> {
  if (!UUID.test(appId)) return null;
  const [row] = await db
    .select({ app: apps, projectName: projects.name, projectEnvironment: projects.environment, orgId: projects.orgId, defaultAppId: organizations.defaultAppId })
    .from(apps)
    .innerJoin(projects, eq(projects.id, apps.projectId))
    .innerJoin(organizations, eq(organizations.id, projects.orgId))
    .where(eq(apps.id, appId))
    .limit(1);
  if (!row) return null;
  const object = (await ensureAppObjects(db, [{ app: row.app, orgId: row.orgId }])).get(row.app.id)!;
  const projectObject = (await ensureProjectObjects(db, [row.app.projectId])).get(row.app.projectId);
  // The app's own grants, and its project's: a role on the project covers its apps.
  const ids = [object.id, ...(projectObject ? [projectObject.id] : [])];
  const [allowedActions, deniedActions] = await Promise.all([
    grantActionsFor(db, caller, ids), deniedActionsFor(db, caller, ids),
  ]);
  const inScope = await projectAllowed(db, caller, row.app.projectId);
  await loadProjectPermissions(db, caller, [row.app.projectId]);
  const actions = appActions(withOwnedProjects(caller, [projectObject]), row.app, row.orgId, object,
    ids.flatMap((id) => allowedActions.get(id) ?? []), ids.flatMap((id) => deniedActions.get(id) ?? []), row.defaultAppId, inScope);
  return {
    app: row.app,
    projectName: row.projectName,
    projectEnvironment: row.projectEnvironment,
    orgId: row.orgId,
    object,
    level: levelForActions(actions),
    actions,
  };
}

/**
 * Every active app in the caller's organization they may at least view, with
 * their actions. `projectId` narrows it to one project. A super admin belongs to
 * no organization and gets none, as before.
 */
export async function accessibleApps(db: Database, caller: Caller, projectId?: string): Promise<AppAccess[]> {
  if (!caller.orgId) return [];
  const rows = await db
    .select({ app: apps, projectName: projects.name, projectEnvironment: projects.environment, orgId: projects.orgId })
    .from(apps)
    .innerJoin(projects, eq(projects.id, apps.projectId))
    .where(
      and(
        eq(projects.orgId, caller.orgId),
        eq(apps.isActive, true),
        projectId ? eq(apps.projectId, projectId) : sql`true`
      )
    );
  if (!rows.length) return [];
  const [org] = await db
    .select({ defaultAppId: organizations.defaultAppId })
    .from(organizations)
    .where(eq(organizations.id, caller.orgId))
    .limit(1);
  const objectsByApp = await ensureAppObjects(db, rows);
  const projectObjects = await ensureProjectObjects(db, rows.map((r) => r.app.projectId));
  const objectIds = [...objectsByApp.values(), ...projectObjects.values()].map((o) => o.id);
  const [grants, denied] = await Promise.all([
    grantActionsFor(db, caller, objectIds), deniedActionsFor(db, caller, objectIds),
  ]);
  // Null: every project.
  const allowed = await allowedProjects(db, caller);
  await loadProjectPermissions(db, caller, rows.map((r) => r.app.projectId));
  const who = withOwnedProjects(caller, [...projectObjects.values()]);

  const out: AppAccess[] = [];
  for (const r of rows) {
    const object = objectsByApp.get(r.app.id);
    if (!object) continue;
    const inScope = !allowed || allowed.has(r.app.projectId);
    // The app's own grants, and its project's: a role on the project covers its apps.
    const projectObject = projectObjects.get(r.app.projectId);
    const ids = [object.id, ...(projectObject ? [projectObject.id] : [])];
    const actions = appActions(who, r.app, r.orgId, object,
      ids.flatMap((id) => grants.get(id) ?? []), ids.flatMap((id) => denied.get(id) ?? []), org?.defaultAppId ?? null, inScope);
    const level = levelForActions(actions);
    if (level) out.push({ app: r.app, projectName: r.projectName, projectEnvironment: r.projectEnvironment, orgId: r.orgId, object, level, actions });
  }
  return out;
}

// ── Domains and concepts ───────────────────────────────────────────────────────

/** `published`: shared with its whole project. */
export type GraphItemAccess = { object: ObjectRow; actions: ObjectAction[]; builtIn: boolean; published: boolean };

/**
 * Whether a domain or concept of this project is shared with the caller, or theirs (1 Dec): that lets
 * someone whose role doesn't show the graph open it. Only within the projects they reach.
 */
export async function reachesGraphThroughItems(db: Database, caller: Caller, projectId: string): Promise<boolean> {
  return (await projectAllowed(db, caller, projectId)) && (await projectsWithGraphItems(db, caller, projectId)).has(projectId);
}

/** The caller's actions on these domains and concepts of one project, by graphItemKey. */
export async function graphItemsAccess(
  db: Database, caller: Caller, scope: { orgId: string; projectId: string }, items: GraphItemRef[]
): Promise<Map<string, GraphItemAccess>> {
  const out = new Map<string, GraphItemAccess>();
  if (!items.length) return out;
  const [byKey, projectObjects] = await Promise.all([
    ensureGraphObjects(db, scope.orgId, scope.projectId, items),
    ensureProjectObjects(db, [scope.projectId]),
  ]);
  const projectObject = projectObjects.get(scope.projectId);
  // Its own shares and restrictions, and its project's (as for an app).
  const ids = [...[...byKey.values()].map((o) => o.id), ...(projectObject ? [projectObject.id] : [])];
  const [grants, denied, inScope, published] = await Promise.all([
    grantActionsFor(db, caller, ids), deniedActionsFor(db, caller, ids), projectAllowed(db, caller, scope.projectId),
    publishedObjects(db, [...byKey.values()].map((o) => o.id)),
  ]);
  await loadProjectPermissions(db, caller, [scope.projectId]);
  const who = withOwnedProjects(caller, [projectObject]);
  const onProject = (m: Map<string, ObjectAction[]>) => (projectObject ? m.get(projectObject.id) ?? [] : []);
  const builtIns = new Set(items.filter((i) => i.builtIn).map((i) => graphItemKey(i.type, i.id)));
  for (const [key, object] of byKey) {
    const builtIn = builtIns.has(key);
    const actions = graphItemActions(who, object,
      [...(grants.get(object.id) ?? []), ...onProject(grants)], [...(denied.get(object.id) ?? []), ...onProject(denied)], inScope, builtIn,
      published.has(object.id));
    out.set(key, { object, actions, builtIn, published: published.has(object.id) });
  }
  return out;
}

// ── Projects ───────────────────────────────────────────────────────────────────

/** A project or a data source, with the caller's actions on it. */
export type ObjectAccess = {
  object: ObjectRow;
  orgId: string;
  projectId: string;
  /** Null: the caller may not even view it. */
  level: Level | null;
  actions: ObjectAction[];
};

/**
 * A project with the caller's access to it: their actions, whether it is in
 * their project scope, and what a restriction takes from them there.
 */
export type ProjectAccess = ObjectAccess & { inScope: boolean; denied: ObjectAction[] };

/** A restriction on the project applies when creating a new item in it. */
export async function projectActionDenied(db: Database, caller: Caller, projectId: string, action: ObjectAction): Promise<boolean> {
  const object = (await ensureProjectObjects(db, [projectId])).get(projectId);
  if (!object || caller.userId === object.ownerId) return false;
  const denied = await deniedActionsFor(db, caller, [object.id]);
  return (denied.get(object.id) ?? []).includes(action) || (denied.get(object.id) ?? []).includes("view");
}

/** One project with the caller's access to it, or null when there is no such project. */
export async function projectAccess(db: Database, caller: Caller, projectId: string): Promise<ProjectAccess | null> {
  return (await projectsAccess(db, caller, [projectId])).get(projectId) ?? null;
}

/**
 * Several projects with the caller's access to each, in one round of queries
 * rather than three per project (the projects list reads every one).
 */
export async function projectsAccess(db: Database, caller: Caller, projectIds: string[]): Promise<Map<string, ProjectAccess>> {
  const out = new Map<string, ProjectAccess>();
  const byProject = await ensureProjectObjects(db, projectIds.filter((id) => UUID.test(id)));
  if (!byProject.size) return out;

  const objectIds = [...byProject.values()].map((o) => o.id);
  const [grants, denied, allowed] = await Promise.all([
    grantActionsFor(db, caller, objectIds),
    deniedActionsFor(db, caller, objectIds),
    allowedProjects(db, caller),
    loadProjectPermissions(db, caller, byProject.keys()),
  ]);
  for (const [projectId, object] of byProject) {
    const inScope = !allowed || allowed.has(projectId);
    const deniedHere = denied.get(object.id) ?? [];
    const actions = objectActions(caller, object, grants.get(object.id) ?? [], deniedHere, inScope);
    out.set(projectId, { object, orgId: object.orgId, projectId, level: levelForActions(actions), actions, inScope, denied: deniedHere });
  }
  return out;
}

// ── Data sources ───────────────────────────────────────────────────────────────

/**
 * One data source with the caller's actions on it: its own shares and its
 * project's. A source nobody has shared yet has no row of its own, so it simply
 * takes the project's actions; `create` makes the row (to share it), with no
 * owner: it was created in the engine, outside SA-API.
 */
export async function sourceAccess(
  db: Database,
  caller: Caller,
  projectId: string,
  sourceId: string,
  create = false
): Promise<ObjectAccess | null> {
  const project = await projectAccess(db, caller, projectId);
  if (!project || !(await projectAllowed(db, caller, projectId))) return null;
  const ref = sourceRef(projectId, sourceId);
  let [object] = await db.select().from(objects).where(and(eq(objects.type, SOURCE_OBJECT), eq(objects.refId, ref))).limit(1);
  if (!object && create) {
    await db
      .insert(objects)
      .values({ orgId: project.orgId, projectId, type: SOURCE_OBJECT, refId: ref, createdBy: caller.userId })
      .onConflictDoNothing({ target: [objects.type, objects.refId] });
    [object] = await db.select().from(objects).where(and(eq(objects.type, SOURCE_OBJECT), eq(objects.refId, ref))).limit(1);
  }
  const projectDenials = (await deniedActionsFor(db, caller, [project.object.id])).get(project.object.id) ?? [];
  if (!object) {
    const inherited = sourceActions(caller, projectId, project.actions, projectDenials, null, [], []);
    return { ...project, level: levelForActions(inherited), actions: inherited };
  }
  const [grants, denied] = await Promise.all([
    grantActionsFor(db, caller, [object.id]), deniedActionsFor(db, caller, [object.id]),
  ]);
  const visible = sourceActions(caller, projectId, project.actions, projectDenials, object, grants.get(object.id) ?? [], denied.get(object.id) ?? []);
  return { object, orgId: project.orgId, projectId, level: levelForActions(visible), actions: visible };
}

/**
 * The caller's actions on every data source in a project that has its own shares,
 * by source id. Any other source takes `defaultSourceActions`, returned alongside,
 * with what they may create there.
 */
export async function sourceLevels(
  db: Database,
  caller: Caller,
  projectId: string
): Promise<{
  project: Level | null;
  projectActions: ObjectAction[];
  defaultSourceActions: ObjectAction[];
  canCreate: Record<string, boolean>;
  sources: Record<string, Level | null>;
  sourceActions: Record<string, ObjectAction[]>;
}> {
  const project = await projectAccess(db, caller, projectId);
  if (!project || !(await projectAllowed(db, caller, projectId))) {
    return { project: null, projectActions: [], defaultSourceActions: [], canCreate: {}, sources: {}, sourceActions: {} };
  }
  const rows = await db.select().from(objects).where(and(eq(objects.type, SOURCE_OBJECT), eq(objects.projectId, projectId)));
  const [grants, denied, projectDenials] = await Promise.all([
    grantActionsFor(db, caller, rows.map((o) => o.id)),
    deniedActionsFor(db, caller, rows.map((o) => o.id)),
    deniedActionsFor(db, caller, [project.object.id]),
  ]);
  const projectDenied = projectDenials.get(project.object.id) ?? [];
  const defaultSourceActions = sourceActions(caller, projectId, project.actions, projectDenied, null, [], []);
  const canCreate: Record<string, boolean> = {};
  for (const type of APP_OBJECT_TYPES) {
    canCreate[type] = !projectDenied.includes("view") && !projectDenied.includes("create") &&
      (project.actions.includes("create") || catalogueActions(caller, type, projectId).includes("create"));
  }
  const sources: Record<string, Level | null> = {};
  const actionsBySource: Record<string, ObjectAction[]> = {};
  for (const object of rows) {
    const id = object.refId.slice(projectId.length + 1);
    const visible = sourceActions(caller, projectId, project.actions, projectDenied, object, grants.get(object.id) ?? [], denied.get(object.id) ?? []);
    actionsBySource[id] = visible;
    sources[id] = levelForActions(visible);
  }
  return { project: project.level, projectActions: project.actions, defaultSourceActions, canCreate, sources, sourceActions: actionsBySource };
}

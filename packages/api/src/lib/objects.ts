/**
 * Object access for apps, projects and data sources.
 *
 * Grants add the actions from a reusable object role. Project grants also
 * apply to children. Matching explicit denies remove actions from every
 * grant, including ownership and organization administration. Project scope
 * and tenant boundaries are checked before returning effective actions.
 * A caller's `level` on something is a conservative summary of their actions
 * for older clients; new callers use `actions` to decide which controls to
 * show or which request to allow. A grant itself holds only its role.
 */
import { and, eq, inArray, or, sql } from "drizzle-orm";
import { apps, objectDenials, objectGrants, objects, organizations, projects } from "../db/schema";
import { BUILTIN_ACTIONS, OBJECT_ACTIONS, effectiveActions, isObjectAction, levelForActions, type ObjectAction } from "./object-policy";
import type { Database } from "../db";
import { allowedProjects, projectAllowed } from "./project-scope";
import { PROJECT_PERMISSIONS, type Permission } from "./permissions";
import { projectPermissionsIn } from "./project-roles";

export const LEVELS = ["view", "edit", "manage", "owner"] as const;
export type Level = (typeof LEVELS)[number];

export const APP_OBJECT_TYPES = ["dashboard", "chat_agent", "report", "app"] as const;
/** The knowledge graph's owned items: a domain (a graph node of kind `domain`) and a concept. */
export const GRAPH_OBJECT_TYPES = ["domain", "concept"] as const;
export type GraphObjectType = (typeof GRAPH_OBJECT_TYPES)[number];
/** A project and a data source can be shared too; a project's role covers what is in it. */
export const PROJECT_OBJECT = "project";
export const SOURCE_OBJECT = "source";

/**
 * The old app-permission name for a level, so the platform and runtime keep
 * working until they read `level`: view → view, edit → edit, manage and owner → admin.
 */
export function legacyPermission(level: Level | null): "view" | "edit" | "admin" | null {
  if (!level) return null;
  if (level === "view") return "view";
  return level === "edit" ? "edit" : "admin";
}

export type Caller = {
  userId: string;
  orgId: string | null;
  userRole: "super_admin" | "org_admin" | "member";
  roleId: string | null;
  /** For project scope (lib/project-scope.ts); absent means every project. */
  orgRole?: string | null;
  projectScope?: string | null;
  /** The org role's permissions (lib/permissions.ts). */
  permissions?: readonly string[];
  /**
   * Their permissions in each project, from their role there (lib/project-roles.ts):
   * `dashboard.view` and the like. Filled in by loadProjectPermissions.
   */
  projectPermissions?: Map<string, readonly string[]>;
  /** The projects they own: there they can do anything with every item, delete and transfer included (1 Dec). */
  ownsProjects?: ReadonlySet<string>;
};

/** The caller, also knowing which of these projects they own (from the projects' object rows). */
export function withOwnedProjects(caller: Caller, projectObjects: readonly ({ ownerId: string | null; refId: string } | undefined)[]): Caller {
  const owned = projectObjects.filter((o) => !!o && !!o.ownerId && o.ownerId === caller.userId).map((o) => o!.refId);
  return owned.length ? { ...caller, ownsProjects: new Set([...(caller.ownsProjects ?? []), ...owned]) } : caller;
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

/** The catalogue's resource name for each kind of app. */
const RESOURCE_OF: Record<string, string> = { dashboard: "dashboard", chat_agent: "agent", report: "report", app: "app" };

/**
 * Org Owners and Admins (both `org_admin`) and the platform super admin see and
 * change everything in the organization, whatever is shared, as they could
 * before objects existed, so nothing becomes unreachable.
 */
function isOrgAdmin(caller: Caller): boolean {
  return caller.userRole === "org_admin" || caller.userRole === "super_admin";
}

type ObjectRow = typeof objects.$inferSelect;
type AppRow = typeof apps.$inferSelect;

/**
 * The object rows for these apps, creating any that are missing (an app made
 * before objects existed, or by code that does not register one). The creator
 * becomes the owner.
 */
export async function ensureAppObjects(
  db: Database,
  rows: { app: Pick<AppRow, "id" | "type" | "projectId" | "createdBy">; orgId: string }[]
): Promise<Map<string, ObjectRow>> {
  const byApp = new Map<string, ObjectRow>();
  if (!rows.length) return byApp;
  const ids = rows.map((r) => r.app.id);
  const found = await db
    .select()
    .from(objects)
    .where(and(inArray(objects.type, [...APP_OBJECT_TYPES]), inArray(objects.refId, ids)));
  for (const o of found) byApp.set(o.refId, o);

  const missing = rows.filter((r) => !byApp.has(r.app.id));
  if (missing.length) {
    await db
      .insert(objects)
      .values(
        missing.map((r) => ({
          orgId: r.orgId,
          projectId: r.app.projectId,
          type: r.app.type,
          refId: r.app.id,
          ownerId: r.app.createdBy,
          createdBy: r.app.createdBy,
        }))
      )
      // Two requests may register the same app at once; the first one wins.
      .onConflictDoNothing({ target: [objects.type, objects.refId] });
    const created = await db
      .select()
      .from(objects)
      .where(and(inArray(objects.type, [...APP_OBJECT_TYPES]), inArray(objects.refId, missing.map((r) => r.app.id))));
    for (const o of created) byApp.set(o.refId, o);
  }
  return byApp;
}

/**
 * The object rows for these projects, creating any that are missing. The
 * project's creator becomes its owner. A project's object has itself as its
 * project, so it sits beside its own apps.
 */
export async function ensureProjectObjects(db: Database, projectIds: string[]): Promise<Map<string, ObjectRow>> {
  const byProject = new Map<string, ObjectRow>();
  const ids = [...new Set(projectIds)];
  if (!ids.length) return byProject;
  const load = async (refs: string[]) => {
    for (const o of await db.select().from(objects).where(and(eq(objects.type, PROJECT_OBJECT), inArray(objects.refId, refs)))) {
      byProject.set(o.refId, o);
    }
  };
  await load(ids);
  const missing = ids.filter((id) => !byProject.has(id));
  if (missing.length) {
    const rows = await db
      .select({ id: projects.id, orgId: projects.orgId, createdBy: projects.createdBy })
      .from(projects)
      .where(inArray(projects.id, missing));
    if (rows.length) {
      await db
        .insert(objects)
        .values(rows.map((p) => ({ orgId: p.orgId, projectId: p.id, type: PROJECT_OBJECT, refId: p.id, ownerId: p.createdBy, createdBy: p.createdBy })))
        .onConflictDoNothing({ target: [objects.type, objects.refId] });
      await load(rows.map((p) => p.id));
    }
  }
  return byProject;
}

/** A data source lives in its project's engine, so it is known by project and id together. */
export const sourceRef = (projectId: string, sourceId: string) => `${projectId}:${sourceId}`;

/**
 * Whether a share or restriction row is for this caller: them, their org role,
 * their role in the item's project, or everyone in the org. One rule for both tables.
 */
function principalsOf(caller: Caller, t: typeof objectGrants | typeof objectDenials = objectGrants) {
  const principals = [and(eq(t.principalType, "user"), eq(t.principalId, caller.userId))];
  if (caller.roleId) principals.push(and(eq(t.principalType, "role"), eq(t.principalId, caller.roleId)));
  principals.push(and(
    eq(t.principalType, "role"),
    sql`${t.principalId} IN (SELECT pm.role_id FROM project_members pm JOIN objects o ON o.id = ${t.objectId}
      WHERE pm.user_id = ${caller.userId} AND pm.project_id = o.project_id AND pm.role_id IS NOT NULL)`
  ));
  // Or the role they hold there by inheritance: "all projects", and that project gives them none.
  principals.push(and(
    eq(t.principalType, "role"),
    sql`${t.principalId} IN (SELECT u.all_projects_role_id FROM users u JOIN objects o ON o.id = ${t.objectId}
      WHERE u.id = ${caller.userId} AND u.project_scope <> 'selected' AND NOT EXISTS (
        SELECT 1 FROM project_members pm WHERE pm.user_id = u.id AND pm.project_id = o.project_id AND pm.role_id IS NOT NULL))`
  ));
  if (caller.orgId) principals.push(and(eq(t.principalType, "org"), eq(t.principalId, caller.orgId)));
  return or(...principals)!;
}

/**
 * The projects a caller reaches through sharing: a role on the project, or
 * anything inside it shared with them or owned by them. With `project.view`
 * (or as an Owner or Admin) they see every project in their scope instead.
 */
export async function projectsSharedWith(db: Database, caller: Caller): Promise<Set<string>> {
  if (!caller.orgId) return new Set();
  const granted = db.select({ id: objectGrants.objectId }).from(objectGrants).where(principalsOf(caller));
  const rows = await db
    .selectDistinct({ projectId: objects.projectId })
    .from(objects)
    .where(and(eq(objects.orgId, caller.orgId), or(eq(objects.ownerId, caller.userId), inArray(objects.id, granted))));
  return new Set(rows.map((r) => r.projectId).filter((p): p is string => !!p));
}

/** The actions every share that reaches the caller gives, per object. */
async function grantActionsFor(db: Database, caller: Caller, objectIds: string[]): Promise<Map<string, ObjectAction[]>> {
  const out = new Map<string, ObjectAction[]>();
  if (!objectIds.length) return out;
  const grants = await db.select({ objectId: objectGrants.objectId, actions: objectGrants.actions })
    .from(objectGrants).where(and(inArray(objectGrants.objectId, objectIds), principalsOf(caller)));
  for (const grant of grants) {
    out.set(grant.objectId, [...(out.get(grant.objectId) ?? []), ...grant.actions.filter(isObjectAction)]);
  }
  return out;
}

/** Denies on the object or its project remove actions from every source of access. */
async function deniedActionsFor(db: Database, caller: Caller, objectIds: string[]): Promise<Map<string, ObjectAction[]>> {
  const out = new Map<string, ObjectAction[]>();
  if (!objectIds.length) return out;
  const rows = await db.select({ objectId: objectDenials.objectId, action: objectDenials.action }).from(objectDenials)
    .where(and(inArray(objectDenials.objectId, objectIds), principalsOf(caller, objectDenials)));
  for (const row of rows) {
    if (isObjectAction(row.action)) out.set(row.objectId, [...(out.get(row.objectId) ?? []), row.action]);
  }
  return out;
}

/**
 * The actions the caller's roles give on one kind of thing in a project: their
 * role in that project (`dashboard.edit`…), and their org role for what is
 * decided at the org (`project.delete`). Needs loadProjectPermissions first.
 */
function catalogueActions(caller: Caller, type: string, projectId: string | null): ObjectAction[] {
  const resource = RESOURCE_OF[type] ?? type;
  const inProject = (projectId && caller.projectPermissions?.get(projectId)) || [];
  const held = [...(caller.permissions ?? []), ...inProject];
  // A project's Admin (every project permission there) manages what is in it.
  const projectAdmin = type !== PROJECT_OBJECT && PROJECT_PERMISSIONS.every((p) => inProject.includes(p));
  // Owned items (dashboards, reports, chat agents, apps): ownership first, a role is only a
  // shortcut. No role gives anything on someone else's item; its owner shares it. Only the
  // project's Admin manages them all: everything but delete and hand over (the owner's alone).
  if (isOwnedType(type)) return projectAdmin ? [...ADMIN_ON_ITEMS] : [];
  const actions = OBJECT_ACTIONS.filter((action) => held.includes(`${resource}.${action}`));
  // A project or data source: what the role names; an Admin may also share and disable.
  return projectAdmin ? [...new Set<ObjectAction>([...actions, ...BUILTIN_ACTIONS.manage])] : actions;
}

/** Dashboards, reports, chat agents, apps, domains and concepts: each owned by one person, who decides who gets what. */
export const isOwnedType = (type: string) => (APP_OBJECT_TYPES as readonly string[]).includes(type) || (GRAPH_OBJECT_TYPES as readonly string[]).includes(type);

/**
 * Who may take actions away on an item, and give them back (restrictions): its owner,
 * an org Owner/Admin (and the platform super admin), and the project's Admins (every
 * project permission there, the project's owner included). Pure, for its tests.
 */
export function mayRestrict(who: { isItemOwner: boolean; userRole: string; projectPermissions: readonly string[] }): boolean {
  if (who.isItemOwner || who.userRole === "org_admin" || who.userRole === "super_admin") return true;
  return PROJECT_PERMISSIONS.every((p) => who.projectPermissions.includes(p));
}

/** Only an owned item's owner deletes it or hands it over. */
const OWNER_ONLY: readonly ObjectAction[] = ["delete", "handover"];
/** What an Admin (project Admin, org Owner/Admin) gets on every owned item. */
const ADMIN_ON_ITEMS: readonly ObjectAction[] = OBJECT_ACTIONS.filter((a) => !OWNER_ONLY.includes(a));

/**
 * A share never gives more than the role: for someone who signs in, only what their
 * role already gives (`fromRole`); for someone who can't, only View. For projects and
 * data sources (role-based, shared resources); owned items use `sharedOnItem`.
 */
export function withinRole(caller: Caller, grants: ObjectAction[], fromRole: ObjectAction[]): ObjectAction[] {
  const signsIn = isOrgAdmin(caller) || (caller.permissions ?? []).includes("platform.access");
  const ceiling: readonly ObjectAction[] = signsIn ? fromRole : ["view"];
  return grants.filter((a) => ceiling.includes(a));
}

/**
 * What a share on an owned item gives: whatever its owner ticked (no role ceiling), but
 * never delete or hand over; someone who can't sign in, View only.
 */
export function sharedOnItem(caller: Caller, grants: ObjectAction[]): ObjectAction[] {
  const signsIn = isOrgAdmin(caller) || (caller.permissions ?? []).includes("platform.access");
  return grants.filter((a) => (signsIn ? !OWNER_ONLY.includes(a) : a === "view"));
}

function baseActions(caller: Caller, object: ObjectRow): ObjectAction[] {
  if (object.ownerId === caller.userId) return [...OBJECT_ACTIONS];
  if (!isOrgAdmin(caller)) return [];
  // An org Owner/Admin: everything; on an owned item, not delete (its owner's), unless nobody owns it.
  return isOwnedType(object.type) && object.ownerId ? OBJECT_ACTIONS.filter((a) => a !== "delete") : [...OBJECT_ACTIONS];
}

/** Only the current owner may transfer something; with no owner yet, an org Owner/Admin may give it one. */
export function onlyOwnerHandsOver(actions: ObjectAction[], caller: Caller, object: ObjectRow | null): ObjectAction[] {
  const mayHandOver = object ? (object.ownerId ? object.ownerId === caller.userId : isOrgAdmin(caller)) : false;
  return mayHandOver ? actions : actions.filter((a) => a !== "handover");
}

/**
 * The caller's actions on one owned item (dashboard, report, chat agent, app, domain, concept),
 * from everything already loaded: owning it, being an Owner/Admin or the project's Admin or owner,
 * its shares, and `seen` (View anyone may have: an app open to everyone, the graph for whoever
 * may see it); minus restrictions. Outside the caller's org or project scope: nothing. A disabled
 * item only for those who can share or disable it. Exported for its tests.
 */
export function ownedItemActions(caller: Caller, item: { type: string; projectId: string }, orgId: string, object: ObjectRow,
  grants: ObjectAction[], denies: ObjectAction[], inScope: boolean, seen: boolean): ObjectAction[] {
  if (caller.userRole !== "super_admin" && caller.orgId !== orgId || !inScope) return [];
  // The project's owner can do anything with everything in it (delete and transfer included,
  // so mistakes can be put right); no restriction applies to them (1 Dec).
  if (caller.ownsProjects?.has(item.projectId)) return [...OBJECT_ACTIONS];
  // A project Admin's actions on every item; nothing from any other role (ownership first).
  const fromAdmin = catalogueActions(caller, item.type, item.projectId);
  // Its own owner keeps everything: no deny rule applies to them.
  const allowed = onlyOwnerHandsOver(
    effectiveActions([...baseActions(caller, object), ...sharedOnItem(caller, grants), ...fromAdmin, ...(seen ? ["view" as const] : [])], caller.userId === object.ownerId ? [] : denies),
    caller,
    object
  );
  return object.status === "disabled" && !allowed.includes("share") && !allowed.includes("disable") ? [] : allowed;
}

/** An app: an owned item everyone views when it's open to everyone (isDefault, the org's landing app). */
export function appActions(caller: Caller, app: AppRow, orgId: string, object: ObjectRow,
  grants: ObjectAction[], denies: ObjectAction[], defaultAppId: string | null, inScope: boolean): ObjectAction[] {
  return ownedItemActions(caller, app, orgId, object, grants, denies, inScope, app.isDefault || defaultAppId === app.id);
}

/**
 * A domain or concept: an owned item anyone whose role shows the graph (`graph.view`) views (1 Dec).
 * `builtIn`: the shared or default domain, which a role with `instructions.edit` edits as if shared Edit.
 */
export function graphItemActions(caller: Caller, object: ObjectRow, grants: ObjectAction[], denies: ObjectAction[], inScope: boolean, builtIn = false): ObjectAction[] {
  const projectId = object.projectId!;
  const held = caller.projectPermissions?.get(projectId) ?? [];
  const fromRole: ObjectAction[] = builtIn && held.includes("instructions.edit") ? ["view", "edit"] : [];
  return ownedItemActions(caller, { type: object.type, projectId }, object.orgId, object, [...grants, ...fromRole], denies, inScope, held.includes("graph.view"));
}

/** The same for a project or data source object. Exported for its tests. */
export function objectActions(caller: Caller, object: ObjectRow, grants: ObjectAction[], denies: ObjectAction[], inScope: boolean): ObjectAction[] {
  if (caller.userRole !== "super_admin" && caller.orgId !== object.orgId || !inScope) return [];
  // project.create creates a new project at organization scope. It does not
  // grant creation of every kind of object inside an existing project.
  const catalogue = catalogueActions(caller, object.type, object.projectId).filter((action) => object.type !== PROJECT_OBJECT || action !== "create");
  // Its own owner keeps everything: no deny rule (on them, a role or everyone) applies to them.
  const allowed = onlyOwnerHandsOver(
    effectiveActions([...baseActions(caller, object), ...withinRole(caller, grants, catalogue), ...catalogue], caller.userId === object.ownerId ? [] : denies),
    caller,
    object
  );
  return object.status === "disabled" && !allowed.includes("share") && !allowed.includes("disable") ? [] : allowed;
}

export type AppAccess = {
  app: AppRow;
  projectName: string;
  orgId: string;
  object: ObjectRow;
  /** Null: the caller may not even view it (or it is another organization's). */
  level: Level | null;
  actions: ObjectAction[];
};

/** One app with the caller's level on it, or null when there is no such app. */
export async function appAccess(db: Database, caller: Caller, appId: string): Promise<AppAccess | null> {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(appId)) return null;
  const [row] = await db
    .select({ app: apps, projectName: projects.name, orgId: projects.orgId, defaultAppId: organizations.defaultAppId })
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
    orgId: row.orgId,
    object,
    level: levelForActions(actions),
    actions,
  };
}

/**
 * Every active app in the caller's organization they may at least view, with
 * their level. `projectId` narrows it to one project. A super admin belongs to
 * no organization and gets none, as before.
 */
export async function accessibleApps(db: Database, caller: Caller, projectId?: string): Promise<AppAccess[]> {
  if (!caller.orgId) return [];
  const rows = await db
    .select({ app: apps, projectName: projects.name, orgId: projects.orgId })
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
    if (level) out.push({ app: r.app, projectName: r.projectName, orgId: r.orgId, object, level, actions });
  }
  return out;
}

/** A domain or concept, as its graph row knows it. `builtIn`: the shared or default domain. */
export type GraphItemRef = { type: GraphObjectType; id: number; ownerId: string | null; builtIn?: boolean };
export type GraphItemAccess = { object: ObjectRow; actions: ObjectAction[]; builtIn: boolean };
export const graphItemKey = (type: string, id: number | string) => `${type}:${id}`;

/** The object rows for these domains and concepts, creating any missing (owned by the item's owner). */
export async function ensureGraphObjects(db: Database, orgId: string, projectId: string, items: GraphItemRef[]): Promise<Map<string, ObjectRow>> {
  const out = new Map<string, ObjectRow>();
  const load = async (list: GraphItemRef[]) => {
    const rows = await db.select().from(objects)
      .where(and(inArray(objects.type, [...GRAPH_OBJECT_TYPES]), inArray(objects.refId, list.map((i) => String(i.id)))));
    const wanted = new Set(list.map((i) => graphItemKey(i.type, i.id)));
    for (const o of rows) if (wanted.has(graphItemKey(o.type, o.refId))) out.set(graphItemKey(o.type, o.refId), o);
  };
  if (!items.length) return out;
  await load(items);
  const missing = items.filter((i) => !out.has(graphItemKey(i.type, i.id)));
  if (missing.length) {
    await db.insert(objects)
      .values(missing.map((i) => ({ orgId, projectId, type: i.type, refId: String(i.id), ownerId: i.ownerId, createdBy: i.ownerId })))
      .onConflictDoNothing({ target: [objects.type, objects.refId] });
    await load(missing);
  }
  return out;
}

/**
 * Whether a domain or concept of this project is shared with the caller, or theirs (1 Dec): that lets
 * someone whose role doesn't show the graph open it. Only within the projects they reach.
 */
export async function reachesGraphThroughItems(db: Database, caller: Caller, projectId: string): Promise<boolean> {
  return (await projectAllowed(db, caller, projectId)) && (await projectsWithGraphItems(db, caller, projectId)).has(projectId);
}

/** The projects where a domain or concept is shared with the caller, or theirs (`only`: just that one). */
export async function projectsWithGraphItems(db: Database, caller: Caller, only?: string): Promise<Set<string>> {
  if (!caller.orgId) return new Set();
  const granted = db.select({ id: objectGrants.objectId }).from(objectGrants).where(principalsOf(caller));
  const rows = await db.selectDistinct({ projectId: objects.projectId }).from(objects)
    .where(and(
      eq(objects.orgId, caller.orgId),
      inArray(objects.type, [...GRAPH_OBJECT_TYPES]),
      or(eq(objects.ownerId, caller.userId), inArray(objects.id, granted)),
      ...(only ? [eq(objects.projectId, only)] : [])
    ));
  return new Set(rows.map((r) => r.projectId).filter((p): p is string => !!p));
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
  const [grants, denied, inScope] = await Promise.all([
    grantActionsFor(db, caller, ids), deniedActionsFor(db, caller, ids), projectAllowed(db, caller, scope.projectId),
  ]);
  await loadProjectPermissions(db, caller, [scope.projectId]);
  const who = withOwnedProjects(caller, [projectObject]);
  const onProject = (m: Map<string, ObjectAction[]>) => (projectObject ? m.get(projectObject.id) ?? [] : []);
  const builtIns = new Set(items.filter((i) => i.builtIn).map((i) => graphItemKey(i.type, i.id)));
  for (const [key, object] of byKey) {
    const builtIn = builtIns.has(key);
    const actions = graphItemActions(who, object,
      [...(grants.get(object.id) ?? []), ...onProject(grants)], [...(denied.get(object.id) ?? []), ...onProject(denied)], inScope, builtIn);
    out.set(key, { object, actions, builtIn });
  }
  return out;
}

/** A project or a data source, with the caller's role on it. */
export type ObjectAccess = {
  object: ObjectRow;
  orgId: string;
  projectId: string;
  /** Null: the caller may not even view it. */
  level: Level | null;
  actions: ObjectAction[];
};

/** An explicit project deny applies when creating a new child object. */
export async function projectActionDenied(db: Database, caller: Caller, projectId: string, action: ObjectAction): Promise<boolean> {
  const object = (await ensureProjectObjects(db, [projectId])).get(projectId);
  if (!object || caller.userId === object.ownerId) return false;
  const denied = await deniedActionsFor(db, caller, [object.id]);
  return (denied.get(object.id) ?? []).includes(action) || (denied.get(object.id) ?? []).includes("view");
}

/**
 * A project with the caller's access to it: their actions, whether it is in
 * their project scope, and what a deny rule takes from them there.
 */
export type ProjectAccess = ObjectAccess & { inScope: boolean; denied: ObjectAction[] };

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

/**
 * What someone may do to a project itself, deny rules applied (they are already
 * out of `actions`). Rename it or change its details: project.edit, or Manager
 * on it. Delete it: project.delete, or being its owner; never a shared Editor
 * or Manager, as deleting takes everything in it and cannot be undone.
 */
export function projectPowers(
  access: { actions: readonly ObjectAction[]; ownerId: string | null } | null | undefined,
  caller: { userId: string; permissions?: readonly string[] }
): { canRename: boolean; canDelete: boolean } {
  if (!access) return { canRename: false, canDelete: false };
  const holds = (permission: Permission) => caller.permissions?.includes(permission) ?? false;
  const isManager = access.actions.includes("share");
  const isOwner = access.ownerId !== null && access.ownerId === caller.userId;
  return {
    canRename: access.actions.includes("edit") && (holds("project.edit") || isManager),
    canDelete: access.actions.includes("delete") && (holds("project.delete") || isOwner),
  };
}

/**
 * One data source with the caller's role on it: its own grants and its
 * project's, the highest winning. A source nobody has shared yet has no row of
 * its own, so it simply takes the project's role; `create` makes the row (to
 * share it), with no owner: it was created in the engine, outside SA-API.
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
 * A data source's actions: the project's (never its hand-over: that is per owner),
 * plus its own owner, shares and the catalogue, minus restrictions on either.
 * `source` null: it has no row of its own yet. Pure, also used by the access list.
 */
export function sourceActions(caller: Caller, projectId: string, projectActions: ObjectAction[], projectDenies: ObjectAction[],
  source: ObjectRow | null, grants: ObjectAction[], denies: ObjectAction[]): ObjectAction[] {
  const catalogue = catalogueActions(caller, SOURCE_OBJECT, projectId);
  const inherited = onlyOwnerHandsOver(effectiveActions([...projectActions, ...catalogue], projectDenies), caller, null);
  if (!source) return inherited;
  const actions = onlyOwnerHandsOver(
    effectiveActions([...inherited, ...baseActions(caller, source), ...withinRole(caller, grants, [...inherited, ...catalogue]), ...catalogue], [...projectDenies, ...denies]),
    caller,
    source
  );
  return source.status === "disabled" && !actions.includes("share") && !actions.includes("disable") ? [] : actions;
}

/**
 * The caller's role on every data source in a project that has its own shares,
 * by source id. Any other source takes the project's role, returned alongside.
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
  const defaultSourceActions = onlyOwnerHandsOver(
    effectiveActions([...project.actions, ...catalogueActions(caller, SOURCE_OBJECT, projectId)], projectDenied),
    caller,
    null
  );
  const canCreate: Record<string, boolean> = {};
  for (const type of APP_OBJECT_TYPES) {
    canCreate[type] = !projectDenied.includes("view") && !projectDenied.includes("create") &&
      (project.actions.includes("create") || catalogueActions(caller, type, projectId).includes("create"));
  }
  const sources: Record<string, Level | null> = {};
  const sourceActions: Record<string, ObjectAction[]> = {};
  for (const object of rows) {
    const id = object.refId.slice(projectId.length + 1);
    const actions = onlyOwnerHandsOver(
      effectiveActions([...defaultSourceActions, ...baseActions(caller, object), ...(grants.get(object.id) ?? []), ...catalogueActions(caller, SOURCE_OBJECT, projectId)],
        [...(projectDenials.get(project.object.id) ?? []), ...(denied.get(object.id) ?? [])]),
      caller,
      object
    );
    const visible = object.status === "disabled" && !actions.includes("share") && !actions.includes("disable") ? [] : actions;
    sourceActions[id] = visible;
    sources[id] = levelForActions(visible);
  }
  return { project: project.level, projectActions: project.actions, defaultSourceActions, canCreate, sources, sourceActions };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The permission each kind of app needs to be created (lib/permissions.ts). */
export const CREATE_PERMISSION: Record<(typeof APP_OBJECT_TYPES)[number], Permission> = {
  dashboard: "dashboard.create",
  chat_agent: "agent.create",
  report: "report.create",
  app: "app.create",
};

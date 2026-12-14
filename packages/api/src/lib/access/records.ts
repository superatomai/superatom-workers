/**
 * The stored side of access: each item's object row (its owner and status), and the
 * shares and restrictions that reach a caller. The rules that use them: lib/access/rules.ts.
 */
import { and, eq, inArray, or, sql } from "drizzle-orm";
import { objectDenials, objectGrants, objects, projects } from "../../db/schema";
import type { Database } from "../../db";
import { isObjectAction, type ObjectAction } from "../object-policy";
import { APP_OBJECT_TYPES, GRAPH_OBJECT_TYPES, PROJECT_OBJECT, takenFrom, type AppRow, type Caller, type GraphObjectType, type ObjectRow } from "./rules";

// ── Object rows ────────────────────────────────────────────────────────────────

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

/** A domain or concept, as its graph row knows it. `builtIn`: the shared or default domain. */
export type GraphItemRef = { type: GraphObjectType; id: number; ownerId: string | null; builtIn?: boolean };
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

/** A data source lives in its project's engine, so it is known by project and id together. */
export const sourceRef = (projectId: string, sourceId: string) => `${projectId}:${sourceId}`;

// ── Shares and restrictions ────────────────────────────────────────────────────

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
  // An org Admin is an Admin in every project, so what's set for that role is for them too (not for the org Owner).
  if (caller.orgRole === "admin") {
    principals.push(and(
      eq(t.principalType, "role"),
      sql`${t.principalId} IN (SELECT r.id FROM roles r WHERE r.key = 'project_admin' AND r.is_system AND r.org_id IS NULL)`
    ));
  }
  if (caller.orgId) principals.push(and(eq(t.principalType, "org"), eq(t.principalId, caller.orgId)));
  return or(...principals)!;
}

/** The actions every share that reaches the caller gives, per object. */
export async function grantActionsFor(db: Database, caller: Caller, objectIds: string[]): Promise<Map<string, ObjectAction[]>> {
  const out = new Map<string, ObjectAction[]>();
  if (!objectIds.length) return out;
  const grants = await db.select({ objectId: objectGrants.objectId, actions: objectGrants.actions })
    .from(objectGrants).where(and(inArray(objectGrants.objectId, objectIds), principalsOf(caller)));
  for (const grant of grants) {
    out.set(grant.objectId, [...(out.get(grant.objectId) ?? []), ...grant.actions.filter(isObjectAction)]);
  }
  return out;
}

/** Which of these objects are published: shared with their whole project, whoever asks. */
export async function publishedObjects(db: Database, objectIds: string[]): Promise<Set<string>> {
  if (!objectIds.length) return new Set();
  const rows = await db.select({ objectId: objectGrants.objectId }).from(objectGrants)
    .where(and(inArray(objectGrants.objectId, objectIds), eq(objectGrants.principalType, "project")));
  return new Set(rows.map((r) => r.objectId));
}

/** The actions restrictions take from the caller, per object (on the object or its project). */
export async function deniedActionsFor(db: Database, caller: Caller, objectIds: string[]): Promise<Map<string, ObjectAction[]>> {
  if (!objectIds.length) return new Map();
  const rows = await db.select({ objectId: objectDenials.objectId, principalType: objectDenials.principalType, action: objectDenials.action })
    .from(objectDenials).where(and(inArray(objectDenials.objectId, objectIds), principalsOf(caller, objectDenials)));
  const onRole = rows.filter((r) => r.principalType !== "user").map((r) => r.objectId);
  const own = onRole.length
    ? await db.select({ objectId: objectGrants.objectId, actions: objectGrants.actions }).from(objectGrants)
        .where(and(inArray(objectGrants.objectId, onRole), eq(objectGrants.principalType, "user"), eq(objectGrants.principalId, caller.userId)))
    : [];
  const ownOn = new Map(own.map((g) => [g.objectId, g.actions]));
  return new Map(rows.map(({ objectId }) => [objectId, takenFrom(rows.filter((r) => r.objectId === objectId), ownOn.get(objectId) ?? [])]));
}

/** The restrictions on an object that reach the caller through a role of theirs (or everyone), not by name. */
export async function roleRestrictionsOn(db: Database, caller: Caller, objectId: string): Promise<{ id: string; action: string }[]> {
  const rows = await db.select({ id: objectDenials.id, principalType: objectDenials.principalType, action: objectDenials.action })
    .from(objectDenials).where(and(eq(objectDenials.objectId, objectId), principalsOf(caller, objectDenials)));
  return rows.filter((r) => r.principalType !== "user");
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

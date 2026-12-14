import { Hono } from "hono";
import { and, eq, inArray, isNull, ne } from "drizzle-orm";
import { apps, concepts, graphNodes, objectGrants, objects, projectPrograms, projects } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, projectPermissions } from "../middleware/auth";
import {
  APP_OBJECT_TYPES, GRAPH_OBJECT_TYPES, PROJECT_OBJECT, SOURCE_OBJECT, callerOf, ensureAppObjects, graphItemKey, graphItemsAccess,
  can, loadProjectPermissions, projectAccess, signsIn, sourceAccess, sourceLevels, sourceRef, type GraphObjectType,
} from "../lib/access";
import { denialRoutes, refuseSdkChange, shareRoutes, withNames, type ShareTarget } from "./permissions";
// A domain's or concept's project share is its "published" switch (the publish route below), not a share in the list.
import { accessList, appItem, defaultAppOf, graphItem, personAccess, programItem, projectItem, sourceItem, type ListItem } from "../lib/access-list";
import { actorOf, logAccess, logRefusal } from "../lib/access-log";
import { isBuiltIn } from "../lib/graph/store";
import { programsAccess } from "../lib/programs/access";
import { projectsOwnedBy } from "../lib/project-roles";
import { projectAllowed } from "../lib/project-scope";
import { notifyAccess } from "../lib/access/notify";

/**
 * Access to a project and to its data sources. Mounted at /projects.
 *
 * A role on a project (Viewer, Editor, Manager) covers everything inside it:
 * its dashboards, reports, chat agents, apps and data sources. A role on one
 * of those can raise that, never lower it. Sharing needs Manager on what is
 * shared (an org Owner or Admin always has it).
 *
 * Data sources live in the project's engine, so SA-API knows them only by id:
 * a share is saved here, and the platform uses it to show or hide what someone
 * can do. The engine enforcing it comes later.
 */
const accessRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();
// Only these paths: other routers serve the rest of /projects/:projectId/….
for (const path of ["/:projectId/grants", "/:projectId/grants/*", "/:projectId/denials", "/:projectId/denials/*", "/:projectId/sources/*", "/:projectId/access", "/:projectId/access/*", "/:projectId/my-access"]) {
  accessRouter.use(path, authMiddleware);
}

const SOURCE_ID = /^[A-Za-z0-9_-]{1,128}$/;
const DENIED = "Not permitted for this project";

/**
 * GET, POST /projects/:projectId/grants and PUT, DELETE …/grants/:grantId:
 * give a person, a role or the whole org a role on the project.
 */
shareRoutes(
  accessRouter,
  "/:projectId/grants",
  async (c) => {
    const refused = refuseSdkChange(c);
    if (refused) return { ok: false, response: refused };
    const access = await projectAccess(c.get("db"), callerOf(c), c.req.param("projectId"));
    if (!access || !access.actions.includes("share")) {
      if (access) await logRefusal(c, "needs share on this project", { type: "object", id: access.object.id });
      return { ok: false, response: c.json({ error: DENIED }, 403) };
    }
    return { ok: true, target: access };
  }
);

/**
 * GET, POST /projects/:projectId/sources/:sourceId/grants and PUT, DELETE …/:grantId:
 * give someone a role on one data source.
 */
shareRoutes(accessRouter, "/:projectId/sources/:sourceId/grants", async (c) => {
  const refused = refuseSdkChange(c);
  if (refused) return { ok: false, response: refused };
  const sourceId = c.req.param("sourceId");
  if (!SOURCE_ID.test(sourceId)) return { ok: false, response: c.json({ error: "Data source not found" }, 404) };
  const access = await sourceAccess(c.get("db"), callerOf(c), c.req.param("projectId"), sourceId, true);
  if (!access || !access.actions.includes("share")) {
    if (access) await logRefusal(c, "needs share on this data source", { type: "object", id: access.object.id });
    return { ok: false, response: c.json({ error: DENIED }, 403) };
  }
  return { ok: true, target: access };
});

/**
 * GET /projects/:projectId/access-list and …/sources/:sourceId/access-list:
 * everyone in the project with what they can actually do (lib/access-list.ts). Needs share.
 */
accessRouter.get("/:projectId/access-list", async (c) => {
  const access = await projectAccess(c.get("db"), callerOf(c), c.req.param("projectId"));
  if (!access || !access.actions.includes("share")) return c.json({ error: DENIED }, 403);
  return c.json({ people: await accessList(c.get("db"), access, () => projectItem(access)) });
});

accessRouter.get("/:projectId/sources/:sourceId/access-list", async (c) => {
  const sourceId = c.req.param("sourceId");
  if (!SOURCE_ID.test(sourceId)) return c.json({ error: "Data source not found" }, 404);
  const access = await sourceAccess(c.get("db"), callerOf(c), c.req.param("projectId"), sourceId, true);
  if (!access || !access.actions.includes("share")) return c.json({ error: DENIED }, 403);
  return c.json({ people: await accessList(c.get("db"), access, (projectObject) => sourceItem(access, projectObject)) });
});

// ═══ A domain, concept or program: shared, restricted and listed like a dashboard ═══

/** A live domain or concept of the project with the caller's actions on it; null when there's none. */
async function graphItemTarget(c: any): Promise<(ShareTarget & { builtIn: boolean; published: boolean }) | null> {
  const projectId = c.req.param("projectId");
  const kind = c.req.param("kind") as GraphObjectType;
  const id = Number(c.req.param("itemId"));
  if (!(GRAPH_OBJECT_TYPES as readonly string[]).includes(kind) || !Number.isInteger(id) || id <= 0) return null;
  const db = c.get("db");
  const [row] = kind === "domain"
    ? await db.select({ ownerId: graphNodes.ownerId, orgId: graphNodes.orgId, name: graphNodes.name, meta: graphNodes.meta }).from(graphNodes)
      .where(and(eq(graphNodes.id, id), eq(graphNodes.projectId, projectId), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt))).limit(1)
    : await db.select({ ownerId: concepts.ownerId, orgId: concepts.orgId }).from(concepts)
      .where(and(eq(concepts.id, id), eq(concepts.projectId, projectId), isNull(concepts.deletedAt))).limit(1);
  const caller = callerOf(c);
  if (!row || row.orgId !== caller.orgId) return null;
  const builtIn = kind === "domain" && isBuiltIn(row);
  const access = (await graphItemsAccess(db, caller, { orgId: row.orgId, projectId }, [{ type: kind, id, ownerId: row.ownerId, builtIn }])).get(graphItemKey(kind, id));
  return access ? { ...access, orgId: row.orgId, projectId } : null;
}

/**
 * Everything the Permissions panel needs for one kind of item, under `path`: its shares (grants),
 * its restrictions (denials), and everyone in the project with what they can do on it
 * (access-list). A new kind needs only this, with how to find one (null: there's none for the
 * caller) and its rule (lib/access-list.ts).
 */
function itemRoutes<T extends ShareTarget>(path: string, notFound: string, find: (c: any) => Promise<T | null>, listItem: (target: T) => ListItem) {
  for (const p of ["grants", "grants/*", "denials", "denials/*", "access-list"]) accessRouter.use(`${path}/${p}`, authMiddleware);

  shareRoutes(accessRouter, `${path}/grants`, async (c) => {
    const refused = refuseSdkChange(c);
    if (refused) return { ok: false, response: refused };
    const target = await find(c);
    if (!target) return { ok: false, response: c.json({ error: notFound }, 404) };
    if (!can(target, "share")) {
      await logRefusal(c, "needs share on this item", { type: "object", id: target.object.id });
      return { ok: false, response: c.json({ error: DENIED }, 403) };
    }
    return { ok: true, target };
  });

  denialRoutes(accessRouter, `${path}/denials`, async (c) => {
    const target = await find(c);
    return target ? { ok: true, target } : { ok: false, response: c.json({ error: notFound }, 404) };
  });

  accessRouter.get(`${path}/access-list`, async (c) => {
    const target = await find(c);
    if (!target) return c.json({ error: notFound }, 404);
    if (!can(target, "share")) return c.json({ error: DENIED }, 403);
    return c.json({ people: await accessList(c.get("db"), target, () => listItem(target)) });
  });
}

itemRoutes("/:projectId/graph-items/:kind/:itemId", "Domain or concept not found", graphItemTarget, graphItem);

/**
 * POST /projects/:projectId/graph-items/:kind/:itemId/publish — { published }: a domain or concept is
 * published when it's shared with its whole project (View); unpublished, only its owner and whom it's
 * shared with see it (14 Dec). Needs Share on it, as sharing does.
 */
accessRouter.use("/:projectId/graph-items/:kind/:itemId/publish", authMiddleware);
accessRouter.post("/:projectId/graph-items/:kind/:itemId/publish", async (c) => {
  const refused = refuseSdkChange(c);
  if (refused) return refused;
  const body = await c.req.json<{ published?: unknown }>().catch(() => ({}) as { published?: unknown });
  if (typeof body.published !== "boolean") return c.json({ error: "published must be true or false" }, 400);
  const target = await graphItemTarget(c);
  if (!target) return c.json({ error: "Domain or concept not found" }, 404);
  if (!can(target, "share")) {
    await logRefusal(c, "needs share on this item", { type: "object", id: target.object.id });
    return c.json({ error: DENIED }, 403);
  }
  const db = c.get("db");
  const who = { principalType: "project", principalId: target.projectId };
  if (body.published) {
    const [added] = await db.insert(objectGrants)
      .values({ objectId: target.object.id, ...who, actions: ["view"], grantedBy: c.get("userId") })
      .onConflictDoNothing().returning({ id: objectGrants.id });
    if (added) {
      await logAccess(db, { orgId: target.orgId, actorId: actorOf(c), action: "grant.added", target: { type: "object", id: target.object.id }, after: { ...who, actions: ["view"] } });
    }
  } else {
    const removed = await db.delete(objectGrants)
      .where(and(eq(objectGrants.objectId, target.object.id), eq(objectGrants.principalType, "project")))
      .returning({ id: objectGrants.id });
    if (removed.length) {
      await logAccess(db, { orgId: target.orgId, actorId: actorOf(c), action: "grant.removed", target: { type: "object", id: target.object.id }, before: { ...who, actions: ["view"] } });
    }
  }
  await notifyAccess(c.env, target.projectId);
  return c.json({ published: body.published });
});

/** A program with an owner, and the caller's actions on it; null when there's none they can see. */
async function programTarget(c: any): Promise<ShareTarget | null> {
  const { projectId, name } = c.req.param();
  const db = c.get("db");
  const caller = callerOf(c);
  if (!(await projectAllowed(db, caller, projectId))) return null;
  const [builds, owned] = await Promise.all([
    db.select({ name: projectPrograms.name, publishedAt: projectPrograms.publishedAt }).from(projectPrograms)
      .where(and(eq(projectPrograms.projectId, projectId), eq(projectPrograms.name, name))),
    projectsOwnedBy(db, caller.userId, [projectId]),
    loadProjectPermissions(db, caller, [projectId]),
  ]);
  const who = signsIn(caller) ? { ...caller, ownsProjects: owned } : caller;
  const { object, actions } = (await programsAccess(db, who, projectId, builds, name))(name);
  return object && object.orgId === caller.orgId && actions.includes("view") ? { object, orgId: object.orgId, projectId, actions: [...actions] } : null;
}

itemRoutes("/:projectId/programs/:name", "Program not found", programTarget, programItem);

denialRoutes(accessRouter, "/:projectId/denials", async (c) => {
  const access = await projectAccess(c.get("db"), callerOf(c), c.req.param("projectId"));
  return access ? { ok: true, target: access } : { ok: false, response: c.json({ error: DENIED }, 403) };
});

denialRoutes(accessRouter, "/:projectId/sources/:sourceId/denials", async (c) => {
  const sourceId = c.req.param("sourceId");
  if (!SOURCE_ID.test(sourceId)) return { ok: false, response: c.json({ error: "Data source not found" }, 404) };
  const access = await sourceAccess(c.get("db"), callerOf(c), c.req.param("projectId"), sourceId, true);
  return access ? { ok: true, target: access } : { ok: false, response: c.json({ error: DENIED }, 403) };
});

/**
 * GET /projects/:projectId/my-access
 * The caller's role on the project, and on each data source that has its own
 * shares (any other takes the project's). For the platform to show only what
 * someone can do.
 */
accessRouter.get("/:projectId/my-access", async (c) => {
  const levels = await sourceLevels(c.get("db"), callerOf(c), c.req.param("projectId"));
  if (!levels.project && !levels.defaultSourceActions.includes("view") && !Object.values(levels.canCreate).some(Boolean) && !Object.values(levels.sourceActions).some((actions) => actions.includes("view"))) return c.json({ error: DENIED }, 403);
  return c.json(levels);
});

/**
 * GET /projects/:projectId/access
 * Who has a role on the project, and on each thing in it that is shared on its
 * own (apps by name, data sources by id: their names are in the engine). For
 * the project's Access view; needs Manager on the project.
 */
accessRouter.get("/:projectId/access", async (c) => {
  const db = c.get("db");
  const projectId = c.req.param("projectId");
  const access = await projectAccess(db, callerOf(c), projectId);
  if (!access || !access.actions.includes("share")) return c.json({ error: DENIED }, 403);

  const inside = await db
    .select()
    .from(objects)
    .where(and(eq(objects.projectId, projectId), ne(objects.type, PROJECT_OBJECT)));
  const ids = [access.object.id, ...inside.map((o) => o.id)];
  const grants = await db.select().from(objectGrants).where(inArray(objectGrants.objectId, ids));
  const named = await withNames(db, grants);
  const grantsOf = (objectId: string) => named.filter((g, i) => grants[i].objectId === objectId);

  // Only an app's ref is an id in `apps`.
  const appIds = inside.filter((o) => (APP_OBJECT_TYPES as readonly string[]).includes(o.type)).map((o) => o.refId);
  const appNames = new Map(
    appIds.length ? (await db.select({ id: apps.id, name: apps.name }).from(apps).where(inArray(apps.id, appIds))).map((a) => [a.id, a.name]) : []
  );

  return c.json({
    project: { ownerId: access.object.ownerId, grants: grantsOf(access.object.id) },
    objects: inside
      .map((o) => ({
        type: o.type,
        id: o.type === SOURCE_OBJECT ? o.refId.slice(projectId.length + 1) : o.refId,
        name: o.type === SOURCE_OBJECT ? null : appNames.get(o.refId) ?? null,
        ownerId: o.ownerId,
        status: o.status,
        grants: grantsOf(o.id),
      }))
      .filter((o) => o.grants.length),
  });
});

/**
 * DELETE /projects/:projectId/sources/:sourceId
 * Removes a data source's access record (its shares and restrictions go with it),
 * e.g. once it's deleted in the engine. Needs share on the project.
 */
accessRouter.delete("/:projectId/sources/:sourceId", async (c) => {
  const refused = refuseSdkChange(c);
  if (refused) return refused;
  const db = c.get("db");
  const projectId = c.req.param("projectId");
  const sourceId = c.req.param("sourceId");
  if (!SOURCE_ID.test(sourceId)) return c.json({ error: "Data source not found" }, 404);
  const access = await projectAccess(db, callerOf(c), projectId);
  if (!access || !access.actions.includes("share")) {
    if (access) await logRefusal(c, "needs share on this project", { type: "object", id: access.object.id });
    return c.json({ error: DENIED }, 403);
  }
  const [removed] = await db
    .delete(objects)
    .where(and(eq(objects.type, SOURCE_OBJECT), eq(objects.refId, sourceRef(projectId, sourceId))))
    .returning({ id: objects.id });
  if (!removed) return c.json({ error: "This data source has no access record" }, 404);
  await logAccess(db, { orgId: access.orgId, actorId: actorOf(c), action: "object.removed", target: { type: "object", id: removed.id }, before: { type: SOURCE_OBJECT, sourceId } });
  return c.json({ ok: true });
});

/**
 * GET /projects/:projectId/access/person?userId=…
 * One person's actual actions on the project and on each app and data source in it,
 * from the same code as every access check and the Permissions panel. For whoever manages
 * the project's users (project.users: its Admins), or can share the project.
 */
accessRouter.get("/:projectId/access/person", async (c) => {
  const db = c.get("db");
  const projectId = c.req.param("projectId");
  const userId = c.req.query("userId") ?? "";
  const access = await projectAccess(db, callerOf(c), projectId);
  const managesUsers = (await projectPermissions(c, projectId)).includes("project.users");
  if (!access || (!access.actions.includes("share") && !managesUsers)) return c.json({ error: DENIED }, 403);
  if (!/^[0-9a-f-]{36}$/i.test(userId)) return c.json({ error: "userId must be a user id" }, 400);

  const appRows = await db.select({ app: apps, orgId: projects.orgId }).from(apps).innerJoin(projects, eq(projects.id, apps.projectId)).where(eq(apps.projectId, projectId));
  const [appObjects, sourceObjects, defaultAppId] = await Promise.all([
    ensureAppObjects(db, appRows),
    db.select().from(objects).where(and(eq(objects.projectId, projectId), eq(objects.type, SOURCE_OBJECT))),
    defaultAppOf(db, access.orgId),
  ]);
  const listed = appRows.filter(({ app }) => appObjects.has(app.id));
  const entries = await personAccess(db, access, (projectObject) => [
    projectItem(access),
    ...listed.map(({ app }) => appItem({ app, orgId: access.orgId, object: appObjects.get(app.id)! }, defaultAppId)),
    ...sourceObjects.map((o) => sourceItem({ object: o, orgId: access.orgId, projectId }, projectObject)),
  ], userId);
  if (!entries.length) return c.json({ error: "Not an active user of this organization" }, 404);

  const [project, ...rest] = entries;
  const items = [
    ...listed.map(({ app }) => ({ type: app.type, id: app.id, name: app.name as string | null, status: appObjects.get(app.id)!.status })),
    ...sourceObjects.map((o) => ({ type: "source", id: o.refId.slice(projectId.length + 1), name: null as string | null, status: o.status })),
  ].map((item, i) => ({ ...item, entry: rest[i] }));
  return c.json({ project, items });
});

export default accessRouter;

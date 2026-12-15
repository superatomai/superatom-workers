import { Hono } from "hono";
import { and, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import { concepts, graphChangeHeads, graphChangeRequests, graphChanges, graphEdges, graphEngineState, graphNodes, graphReleaseEvents, graphReleases, objects, users } from "../db/schema";
import { withTransaction, type Tx } from "../db/tx";
import type { Env, AppVariables } from "../types";
import { authMiddleware, projectPermissions, requireProjectPermission } from "../middleware/auth";
import { PROJECT_PERMISSIONS, roleAndPermissions } from "../lib/permissions";
import { callerOf, graphItemKey, graphItemsAccess, reachesGraphThroughItems, type GraphItemRef } from "../lib/access";
import { ensureGraphObjects } from "../lib/access/records";
import type { ObjectAction } from "../lib/object-policy";
import { projectPermissionsIn } from "../lib/project-roles";
import { assertProjectAccess, type AppContext } from "../lib/project-access";
import { HttpError } from "../lib/graph/errors";
import {
  conceptFieldsOf,
  deleteConcept,
  deleteNode,
  getConcept,
  getNode,
  isBuiltIn,
  loadNodeProposal,
  loadWorkingCopy,
  lockProject,
  logChange,
  ownerNames,
  sortedEdges,
  writeConcept,
  writeNode,
  type Scope,
} from "../lib/graph/store";
import { parseConceptInput, parseEditVersion, parseId, parseNodeInput } from "../lib/graph/validate";
import {
  currentTarget,
  getRequest,
  mergeRequest,
  rejectRequest,
  updateOwnRequest,
} from "../lib/graph/requests";
import { currentRelease, diffItems, discardDraft, getRelease, notifyChanges, notifyRelease, pendingChanges, publish, releaseContent, rollback, type ReleaseItem } from "../lib/graph/release";
import { notifyAccess } from "../lib/access/notify";
import { importGraph, type ImportMode, type ImportRights } from "../lib/graph/import";
import { applyMovedRules, parseMovedRules } from "../lib/graph/moved-access";

/**
 * Knowledge graph routes. Seeing the graph needs graph.view (the caller's role in that project);
 * each change is checked on the domain or concept it touches, as on a dashboard.
 */

const graphRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();
graphRouter.use("*", authMiddleware, async (c, next) => {
  const projectId = c.req.param("projectId") ?? "";
  // The role shows the graph: the usual check (it also refuses changes from SDK sessions).
  if ((await projectPermissions(c, projectId)).includes("graph.view")) return requireProjectPermission("graph.view")(c, next);
  // Or a domain or concept here is shared with them, or theirs (1 Dec): that opens the graph too.
  const viaItems = await reachesGraphThroughItems(c.get("db"), callerOf(c), projectId);
  if (!viaItems) return c.json({ error: "Your role in this project doesn't let you see the knowledge graph" }, 403);
  if (c.get("tokenSource") === "sdk" && c.req.method !== "GET" && c.req.method !== "HEAD") return c.json({ error: "Not available to SDK sessions" }, 403);
  return next();
});

/** Resolves the project, builds the caller's scope, and turns HttpError into a JSON response. */
function handler(fn: (c: AppContext, s: Scope) => Promise<Response>) {
  return async (c: AppContext) => {
    try {
      const projectId = c.req.param("projectId") ?? "";
      const access = await assertProjectAccess(c, projectId);
      if (!access.ok) return c.json({ error: access.error }, access.status);
      const res = await fn(c, { projectId, orgId: access.orgId, userId: c.get("userId"), role: c.get("userRole") });
      // Any write may have changed the working copy; engines pull what's new (nothing, if it didn't).
      if (c.req.method !== "GET" && res.ok) runLater(c, notifyChanges(c.env, projectId));
      return res;
    } catch (err) {
      if (err instanceof HttpError) return c.json({ error: err.message, ...(err.details ?? {}) }, err.status);
      throw err;
    }
  };
}

async function readBody(c: AppContext): Promise<Record<string, unknown>> {
  const body = await c.req.json().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body)) throw new HttpError(400, "Invalid JSON body");
  return body as Record<string, unknown>;
}

function tx<T>(c: AppContext, fn: (q: Tx) => Promise<T>, isolationLevel?: "repeatable read" | "serializable") {
  return withTransaction(c.env.DATABASE_URL, fn, isolationLevel ? { isolationLevel } : undefined);
}

/** Runs after the response; engines catch up on their own if it fails. */
function notifyLater(c: AppContext, projectId: string, notice: Parameters<typeof notifyRelease>[2]) {
  runLater(c, notifyRelease(c.env, projectId, notice));
}

function runLater(c: AppContext, task: Promise<void>) {
  try {
    c.executionCtx.waitUntil(task);
  } catch {
    void task; // no execution context (tests): let it run unawaited
  }
}

const withOwner = <T extends { ownerId: string | null }>(row: T, owners: Map<string, { name: string; email: string }>) => ({
  ...row,
  owner: row.ownerId ? { id: row.ownerId, ...(owners.get(row.ownerId) ?? { name: null, email: null }) } : null,
});

/** The new owner must be an active user of the org who sees the knowledge graph in this project. */
async function assertSeesGraph(c: AppContext, s: Scope, userId: unknown): Promise<string> {
  if (typeof userId !== "string" || !/^[0-9a-f-]{36}$/i.test(userId)) throw new HttpError(400, "ownerId must be a user id");
  const db = c.get("db");
  const [u] = await db
    .select({ orgId: users.orgId, role: users.role, roleId: users.roleId, isActive: users.isActive })
    .from(users)
    .where(eq(users.id, userId))
    .limit(1);
  const refused = new HttpError(400, "The new owner must be an active user who can see the knowledge graph in this project");
  if (!u || !u.isActive || u.orgId !== s.orgId) throw refused;
  const { orgRole, permissions } = await roleAndPermissions(db, u);
  const inProject = (await projectPermissionsIn(db, { userId, orgRole, orgPermissions: permissions }, [s.projectId])).get(s.projectId) ?? [];
  if (!inProject.includes("graph.view")) throw refused;
  return userId;
}

// ═══ Who may do what (1 Dec): domains and concepts are owned like dashboards ═══
// Its owner does everything; the project's owner too; the project's Admins all but delete and
// transfer; anyone else what its owner shares. Seeing the graph is the role's (graph.view).

const domainRef = (node: { id: number; ownerId: string | null; name: string; meta: unknown }): GraphItemRef =>
  ({ type: "domain", id: node.id, ownerId: node.ownerId, builtIn: isBuiltIn(node) });
const conceptRef = (concept: { id: number; ownerId: string | null }): GraphItemRef => ({ type: "concept", id: concept.id, ownerId: concept.ownerId });

/** How a new item's access record is made and the engines told; replaced in tests. */
export interface RegisterSteps {
  ensure: (items: GraphItemRef[]) => Promise<unknown>;
  notify: () => Promise<void>;
}

const stepsFor = (c: AppContext, s: Scope): RegisterSteps => ({
  ensure: (items) => ensureGraphObjects(c.get("db"), s.orgId, s.projectId, items),
  notify: () => notifyAccess(c.env, s.projectId),
});

/**
 * New or imported domains and concepts: their access records now, not at their first access check,
 * then the engines are told, so they fetch the owner rule at once (records first, or they'd fetch nothing new).
 */
export async function registerItems(items: GraphItemRef[], steps: RegisterSteps): Promise<void> {
  if (items.length) await steps.ensure(items);
  await steps.notify();
}

const registerNew = (c: AppContext, s: Scope, item: GraphItemRef) => registerItems([item], stepsFor(c, s));

/** After an import: every domain and concept has its access record, then the engines are told. */
async function registerAll(c: AppContext, s: Scope): Promise<void> {
  const db = c.get("db");
  const [cs, ds] = await Promise.all([
    db.select({ id: concepts.id, ownerId: concepts.ownerId }).from(concepts)
      .where(and(eq(concepts.projectId, s.projectId), isNull(concepts.deletedAt))),
    db.select({ id: graphNodes.id, ownerId: graphNodes.ownerId }).from(graphNodes)
      .where(and(eq(graphNodes.projectId, s.projectId), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt))),
  ]);
  await registerItems([
    ...cs.map((x): GraphItemRef => ({ type: "concept", id: x.id, ownerId: x.ownerId })),
    ...ds.map((x): GraphItemRef => ({ type: "domain", id: x.id, ownerId: x.ownerId })),
  ], stepsFor(c, s));
}

/** The caller's actions on these domains and concepts, by graphItemKey. */
const actionsOn = (c: AppContext, s: Scope, items: GraphItemRef[]) => graphItemsAccess(c.get("db"), callerOf(c), s, items);

/** Refuses unless the caller may `action` the item. Pure wording, for its tests. */
export function refusalFor(type: GraphItemRef["type"], action: ObjectAction): string {
  if (action === "delete") return `Only its owner can delete this ${type}`;
  if (action === "handover") return `Only its owner can transfer this ${type}`;
  return `You can't change this ${type}: ask its owner to share Edit with you`;
}

async function requireOn(c: AppContext, s: Scope, item: GraphItemRef, action: ObjectAction): Promise<void> {
  const actions = (await actionsOn(c, s, [item])).get(graphItemKey(item.type, item.id))?.actions ?? [];
  if (!actions.includes(action)) throw new HttpError(403, refusalFor(item.type, action));
}

/**
 * A domain's piece (prompt part, file, setting…) goes with the domains that use it: changed by whoever
 * may edit one of them. One no domain uses yet: by its owner.
 */
async function requireEditPiece(c: AppContext, s: Scope, piece: { id: number; ownerId: string | null }): Promise<void> {
  const domains = await c.get("db")
    .select({ id: graphNodes.id, ownerId: graphNodes.ownerId, name: graphNodes.name, meta: graphNodes.meta })
    .from(graphEdges)
    .innerJoin(graphNodes, eq(graphNodes.id, graphEdges.parentId))
    .where(and(eq(graphEdges.childNodeId, piece.id), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt)));
  if (!domains.length) {
    if (piece.ownerId === s.userId) return;
    throw new HttpError(403, "You can't change this part: it isn't in a domain yet, and it isn't yours");
  }
  const access = await actionsOn(c, s, domains.map(domainRef));
  if (![...access.values()].some((a) => a.actions.includes("edit"))) {
    throw new HttpError(403, "You can't change this part: ask the owner of a domain that uses it to share Edit with you");
  }
}

/** What a graph permission lets someone do, for its refusal. */
const ROLE_GIVES = {
  "domain.create": "create domains",
  "concept.create": "create concepts",
  "graph.import": "import into the knowledge graph",
} as const;

async function requireRolePermission(c: AppContext, s: Scope, permission: keyof typeof ROLE_GIVES): Promise<void> {
  if (!(await projectPermissions(c, s.projectId)).includes(permission)) {
    throw new HttpError(403, `Your role in this project doesn't let you ${ROLE_GIVES[permission]}`);
  }
}

/**
 * A new instruction (part, file…) is for a domain: created by someone whose role creates domains or
 * writes the shared and default instructions, or who may edit some domain (its owner shared Edit).
 */
async function requireCreatePiece(c: AppContext, s: Scope): Promise<void> {
  const held = await projectPermissions(c, s.projectId);
  if (held.includes("domain.create") || held.includes("instructions.edit")) return;
  const domains = await c.get("db")
    .select({ id: graphNodes.id, ownerId: graphNodes.ownerId, name: graphNodes.name, meta: graphNodes.meta })
    .from(graphNodes)
    .where(and(eq(graphNodes.projectId, s.projectId), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt)));
  const access = await actionsOn(c, s, domains.map(domainRef));
  if (![...access.values()].some((a) => a.actions.includes("edit"))) {
    throw new HttpError(403, "You can't create instructions: you can't edit any domain they could go in");
  }
}

/** The project's Admins: every project permission there (the project's owner and org Owners/Admins included). */
async function isProjectAdmin(c: AppContext, s: Scope): Promise<boolean> {
  const held = await projectPermissions(c, s.projectId);
  return PROJECT_PERMISSIONS.every((p) => held.includes(p));
}

/** Publishing, rolling back and discarding change everyone's items at once: the project's Admins only. */
async function requireProjectAdmin(c: AppContext, s: Scope): Promise<void> {
  if (!(await isProjectAdmin(c, s))) {
    throw new HttpError(403, "Only the project's Admins can do this: it changes the whole knowledge graph");
  }
}

/** Domains and concepts with the caller's actions on each (other nodes as they are). */
async function withActions<N extends { id: number; kind: string; ownerId: string | null; name: string; meta: unknown }, C extends { id: number; ownerId: string | null }>(
  c: AppContext, s: Scope, nodes: N[], conceptRows: C[]
) {
  const access = await actionsOn(c, s, [...nodes.filter((n) => n.kind === "domain").map(domainRef), ...conceptRows.map(conceptRef)]);
  const actionsOf = (key: string) => access.get(key)?.actions ?? [];
  // A domain or concept they can't view (unpublished and not shared with them) is left out (14 Dec).
  const sees = (key: string) => actionsOf(key).includes("view");
  return {
    nodes: nodes
      .filter((n) => n.kind !== "domain" || sees(graphItemKey("domain", n.id)))
      .map((n) => (n.kind === "domain" ? { ...n, actions: actionsOf(graphItemKey("domain", n.id)) } : n)),
    concepts: conceptRows
      .filter((x) => sees(graphItemKey("concept", x.id)))
      .map((x) => ({ ...x, actions: actionsOf(graphItemKey("concept", x.id)) })),
  };
}

/** A change, request or release item, as every graph read names one. `id` null: a proposal for a new item. */
type ItemRef = { entity: string; id: number | null };

/**
 * Whether someone who isn't the project's Admin sees an item: a part (prompt part, file, setting) that
 * still exists, or a domain or concept they can view. Pure; `viewable` holds the graphItemKeys they view.
 */
export function seesItem(r: ItemRef, nodeKinds: Map<number, string>, viewable: Set<string>): boolean {
  if (r.id === null) return true;
  if (r.entity === "node") {
    const kind = nodeKinds.get(r.id);
    return kind !== undefined && (kind !== "domain" || viewable.has(graphItemKey("domain", r.id)));
  }
  return r.entity === "concept" && viewable.has(graphItemKey("concept", r.id));
}

/**
 * Which of these items the caller sees: Admins all; anyone else as seesItem. Deleted items only Admins.
 * `strict` (publishing): an Admin too only as their access says (a restriction narrows them), deleted items still.
 */
async function itemViewer(c: AppContext, s: Scope, refs: ItemRef[], strict = false): Promise<(r: ItemRef) => boolean> {
  const admin = await isProjectAdmin(c, s);
  if (admin && !strict) return () => true;
  const db = c.get("db");
  const idsOf = (entity: string) => [...new Set(refs.filter((r) => r.entity === entity && r.id !== null).map((r) => r.id!))];
  const [nodeIds, conceptIds] = [idsOf("node"), idsOf("concept")];
  const [nodes, conceptRows] = await Promise.all([
    nodeIds.length
      ? db.select({ id: graphNodes.id, kind: graphNodes.kind, ownerId: graphNodes.ownerId, name: graphNodes.name, meta: graphNodes.meta }).from(graphNodes)
        .where(and(eq(graphNodes.projectId, s.projectId), inArray(graphNodes.id, nodeIds), isNull(graphNodes.deletedAt)))
      : [],
    conceptIds.length
      ? db.select({ id: concepts.id, ownerId: concepts.ownerId }).from(concepts)
        .where(and(eq(concepts.projectId, s.projectId), inArray(concepts.id, conceptIds), isNull(concepts.deletedAt)))
      : [],
  ]);
  const access = await actionsOn(c, s, [...nodes.filter((n) => n.kind === "domain").map(domainRef), ...conceptRows.map(conceptRef)]);
  const viewable = new Set([...access].filter(([, a]) => a.actions.includes("view")).map(([key]) => key));
  const nodeKinds = new Map(nodes.map((n) => [n.id, n.kind]));
  const existing = new Set([...nodes.map((n) => `node:${n.id}`), ...conceptRows.map((x) => `concept:${x.id}`)]);
  // An Admin sees a deleted item's removal: nothing is left to restrict.
  return (r) => seesItem(r, nodeKinds, viewable) || (admin && r.id !== null && !existing.has(`${r.entity}:${r.id}`));
}

/** The preview's lists with only what the caller sees, and how many changes they can't. Pure. */
export function splitSeen<T>(d: { added: T[]; changed: T[]; removed: T[] }, sees: (r: T) => boolean) {
  const all = [...d.added, ...d.changed, ...d.removed];
  return {
    added: d.added.filter(sees),
    changed: d.changed.filter(sees),
    removed: d.removed.filter(sees),
    hidden: all.filter((r) => !sees(r)).length,
  };
}

/** Why this caller can't publish: changes in items they can't see. Null: they may. Pure. */
export function publishBlockedReason(hidden: number): string | null {
  if (!hidden) return null;
  return `This draft has ${hidden} change${hidden === 1 ? "" : "s"} in items you can't see. `
    + "The project's owner, or the owner of those items, has to publish it.";
}

/** The publish preview as this caller may see it, strict: a restricted Admin doesn't see restricted items. */
async function previewFor(c: AppContext, s: Scope) {
  const pending = await pendingChanges(c.get("db"), s);
  const sees = await itemViewer(c, s, [...pending.added, ...pending.changed, ...pending.removed], true);
  return { ...pending, ...splitSeen(pending, sees) };
}

/** A diff or the publish preview, with only the items the caller sees. */
async function onlySeen<T extends ItemRef & { id: number }>(c: AppContext, s: Scope, d: { added: T[]; changed: T[]; removed: T[] }) {
  const sees = await itemViewer(c, s, [...d.added, ...d.changed, ...d.removed]);
  return { added: d.added.filter(sees), changed: d.changed.filter(sees), removed: d.removed.filter(sees) };
}

/** Only the links and terms of what's left in: none to or from a domain or concept left out. */
export function visibleLinks<E extends { parentId: number; childNodeId: number | null; childConceptId: number | null }, T extends { nodeId: number }>(
  edges: E[], terms: T[], nodeIds: Set<number>, conceptIds: Set<number>,
): { edges: E[]; terms: T[] } {
  return {
    edges: edges.filter((e) => nodeIds.has(e.parentId)
      && (e.childNodeId === null || nodeIds.has(e.childNodeId))
      && (e.childConceptId === null || conceptIds.has(e.childConceptId))),
    terms: terms.filter((t) => nodeIds.has(t.nodeId)),
  };
}

/** A domain or concept deleted: its object row (and so its shares and restrictions) goes too. */
const dropObject = (q: Tx, item: GraphItemRef) =>
  q.delete(objects).where(and(eq(objects.type, item.type), eq(objects.refId, String(item.id))));

/** Hands a domain or concept to a new owner: the graph row and its object row together. */
async function handOver(c: AppContext, s: Scope, item: GraphItemRef): Promise<string> {
  await requireOn(c, s, item, "handover");
  return assertSeesGraph(c, s, (await readBody(c)).ownerId);
}

// ═══ Overview ══════════════════════════════════════════

/** GET / — the whole working copy, the current release and the open request count. */
graphRouter.get(
  "/",
  handler(async (c, s) => {
    const db = c.get("db");
    const [wc, current, [open]] = await Promise.all([
      loadWorkingCopy(db, s.projectId),
      currentRelease(db, s.projectId),
      db
        .select({ count: sql<number>`count(*)::int` })
        .from(graphChangeRequests)
        .where(and(eq(graphChangeRequests.projectId, s.projectId), eq(graphChangeRequests.status, "open"))),
    ]);
    const [owners, mine, mayPublish] = await Promise.all([
      ownerNames(db, [...wc.nodes.map((n) => n.ownerId), ...wc.concepts.map((x) => x.ownerId)]),
      withActions(c, s, wc.nodes, wc.concepts),
      isProjectAdmin(c, s),
    ]);
    const links = visibleLinks(wc.edges, wc.terms, new Set(mine.nodes.map((n) => n.id)), new Set(mine.concepts.map((x) => x.id)));
    return c.json({
      nodes: mine.nodes.map((n) => withOwner(n, owners)),
      concepts: mine.concepts.map((x) => withOwner(x, owners)),
      edges: sortedEdges(links.edges),
      terms: links.terms,
      currentRelease: current
        ? { id: current.release.id, seq: current.release.seq, rootHash: current.release.rootHash, createdAt: current.release.createdAt, eventSeq: current.eventSeq }
        : null,
      openChangeRequests: open?.count ?? 0,
      // Publish, roll back, discard and import: the project's Admins only.
      mayPublish,
    });
  }),
);

// ═══ Nodes ═════════════════════════════════════════════

/** GET /nodes?kind=domain */
graphRouter.get(
  "/nodes",
  handler(async (c, s) => {
    const db = c.get("db");
    const kind = c.req.query("kind");
    const rows = await db
      .select()
      .from(graphNodes)
      .where(and(eq(graphNodes.projectId, s.projectId), isNull(graphNodes.deletedAt), kind ? eq(graphNodes.kind, kind) : undefined))
      .orderBy(graphNodes.kind, graphNodes.name);
    const [owners, mine] = await Promise.all([ownerNames(db, rows.map((r) => r.ownerId)), withActions(c, s, rows, [])]);
    return c.json(mine.nodes.map((r) => withOwner(r, owners)));
  }),
);

/** GET /nodes/:id — with its edges, terms and open change requests. */
graphRouter.get(
  "/nodes/:id",
  handler(async (c, s) => {
    const db = c.get("db");
    const node = await getNode(db, s.projectId, parseId(c.req.param("id"), "node"));
    if (!node) throw new HttpError(404, "Node not found");
    const [proposal, requests, owners, mine] = await Promise.all([
      loadNodeProposal(db, node),
      db
        .select()
        .from(graphChangeRequests)
        .where(and(eq(graphChangeRequests.entity, "node"), eq(graphChangeRequests.entityId, node.id), eq(graphChangeRequests.status, "open"))),
      ownerNames(db, [node.ownerId]),
      withActions(c, s, [node], []),
    ]);
    if (!mine.nodes.length) throw new HttpError(404, "Node not found");
    return c.json({ ...withOwner(mine.nodes[0], owners), edges: proposal.edges, terms: proposal.terms, openChangeRequests: requests });
  }),
);

/**
 * POST /nodes — { kind, name, title?, body, meta?, status?, edges?, terms? }. The creator owns it.
 * A domain needs domain.create; a piece (part, file…) requireCreatePiece. A piece only becomes part
 * of the graph when a domain it's added to is edited, which needs Edit on that domain.
 */
graphRouter.post(
  "/nodes",
  handler(async (c, s) => {
    const p = parseNodeInput(await readBody(c));
    if (p.fields.kind === "domain") await requireRolePermission(c, s, "domain.create");
    else await requireCreatePiece(c, s);
    const node = await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      return writeNode(q, s, null, p);
    });
    if (node.kind === "domain") await registerNew(c, s, domainRef(node));
    return c.json({ ...node, edges: p.edges, terms: p.terms }, 201);
  }),
);

/** Edit on a domain (its links to concepts and parts included), or on a domain using a piece. */
async function requireEditNode(c: AppContext, s: Scope, node: { id: number; kind: string; ownerId: string | null; name: string; meta: unknown }): Promise<void> {
  if (node.kind === "domain") await requireOn(c, s, domainRef(node), "edit");
  else await requireEditPiece(c, s, node);
}

/** PUT /nodes/:id — { editVersion, …fields, edges?, terms? }. Needs Edit (see requireEditNode). */
graphRouter.put(
  "/nodes/:id",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "node");
    const body = await readBody(c);
    const editVersion = parseEditVersion(body.editVersion);
    const found = await getNode(c.get("db"), s.projectId, id);
    if (!found) throw new HttpError(404, "Node not found");
    await requireEditNode(c, s, found);
    const node = await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      const current = await getNode(q, s.projectId, id);
      if (!current) throw new HttpError(404, "Node not found");
      return writeNode(q, s, current, parseNodeInput(body, await loadNodeProposal(q, current)), { expectedEditVersion: editVersion });
    });
    return c.json(node);
  }),
);

/** DELETE /nodes/:id?editVersion=N — soft. A domain: its owner (or the project's owner); a piece: Edit as above. */
graphRouter.delete(
  "/nodes/:id",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "node");
    const editVersion = parseEditVersion(c.req.query("editVersion"));
    const found = await getNode(c.get("db"), s.projectId, id);
    if (!found) throw new HttpError(404, "Node not found");
    if (found.kind === "domain") await requireOn(c, s, domainRef(found), "delete");
    else await requireEditPiece(c, s, found);
    await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      const current = await getNode(q, s.projectId, id);
      if (!current) throw new HttpError(404, "Node not found");
      await deleteNode(q, s, current, editVersion);
      if (current.kind === "domain") await dropObject(q, domainRef(current));
    });
    if (found.kind === "domain") await notifyAccess(c.env, s.projectId);
    return c.json({ message: "Node deleted" });
  }),
);

/** PUT /nodes/:id/owner — { ownerId }: a domain's owner hands it to someone who sees the graph. */
graphRouter.put(
  "/nodes/:id/owner",
  handler(async (c, s) => {
    const node = await getNode(c.get("db"), s.projectId, parseId(c.req.param("id"), "node"));
    if (!node) throw new HttpError(404, "Node not found");
    if (node.kind !== "domain") throw new HttpError(400, "A part goes with the domains that use it: transfer the domain instead");
    const ownerId = await handOver(c, s, domainRef(node));
    const row = await tx(c, async (q) => {
      const [updated] = await q
        .update(graphNodes)
        .set({ ownerId, updatedBy: s.userId, updatedAt: new Date() })
        .where(eq(graphNodes.id, node.id))
        .returning();
      await q.update(objects).set({ ownerId, updatedAt: new Date() }).where(and(eq(objects.type, "domain"), eq(objects.refId, String(node.id))));
      await logChange(q, s, { entity: "node", entityId: node.id, action: "owner", before: { ownerId: node.ownerId }, after: { ownerId } });
      return updated;
    });
    await notifyAccess(c.env, s.projectId);
    return c.json(row);
  }),
);

// ═══ Concepts ══════════════════════════════════════════

/** GET /concepts?kind=&type= */
graphRouter.get(
  "/concepts",
  handler(async (c, s) => {
    const db = c.get("db");
    const kind = c.req.query("kind");
    const type = c.req.query("type");
    const rows = await db
      .select()
      .from(concepts)
      .where(
        and(
          eq(concepts.projectId, s.projectId),
          isNull(concepts.deletedAt),
          kind ? eq(concepts.kind, kind) : undefined,
          type === "global" || type === "user" || type === "group" ? eq(concepts.type, type) : undefined,
        ),
      )
      .orderBy(concepts.name);
    const [owners, mine] = await Promise.all([ownerNames(db, rows.map((r) => r.ownerId)), withActions(c, s, [], rows)]);
    return c.json(mine.concepts.map((r) => withOwner(r, owners)));
  }),
);

/** GET /concepts/:id — with the nodes that use it and its open change requests. */
graphRouter.get(
  "/concepts/:id",
  handler(async (c, s) => {
    const db = c.get("db");
    const concept = await getConcept(db, s.projectId, parseId(c.req.param("id"), "concept"));
    if (!concept) throw new HttpError(404, "Concept not found");
    const [usedBy, requests, owners] = await Promise.all([
      db
        .select({ id: graphNodes.id, kind: graphNodes.kind, name: graphNodes.name, title: graphNodes.title, role: graphEdges.role, position: graphEdges.position })
        .from(graphEdges)
        .innerJoin(graphNodes, eq(graphNodes.id, graphEdges.parentId))
        .where(and(eq(graphEdges.childConceptId, concept.id), isNull(graphNodes.deletedAt))),
      db
        .select()
        .from(graphChangeRequests)
        .where(and(eq(graphChangeRequests.entity, "concept"), eq(graphChangeRequests.entityId, concept.id), eq(graphChangeRequests.status, "open"))),
      ownerNames(db, [concept.ownerId]),
    ]);
    const mine = await withActions(c, s, [], [concept]);
    if (!mine.concepts.length) throw new HttpError(404, "Concept not found");
    return c.json({ ...withOwner(mine.concepts[0], owners), usedBy, openChangeRequests: requests });
  }),
);

/** POST /concepts — { name, body, kind?, type?, requires?, returns?, aliases?, description?, sourceId?, originRef? }. Needs concept.create; the creator owns it. */
graphRouter.post(
  "/concepts",
  handler(async (c, s) => {
    const fields = parseConceptInput(await readBody(c));
    await requireRolePermission(c, s, "concept.create");
    const concept = await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      return writeConcept(q, s, null, fields);
    });
    await registerNew(c, s, conceptRef(concept));
    return c.json(concept, 201);
  }),
);

/** PUT /concepts/:id — { editVersion, …fields }. Needs Edit on the concept. */
graphRouter.put(
  "/concepts/:id",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "concept");
    const body = await readBody(c);
    const editVersion = parseEditVersion(body.editVersion);
    const found = await getConcept(c.get("db"), s.projectId, id);
    if (!found) throw new HttpError(404, "Concept not found");
    await requireOn(c, s, conceptRef(found), "edit");
    const concept = await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      const current = await getConcept(q, s.projectId, id);
      if (!current) throw new HttpError(404, "Concept not found");
      return writeConcept(q, s, current, parseConceptInput(body, conceptFieldsOf(current)), { expectedEditVersion: editVersion });
    });
    return c.json(concept);
  }),
);

/** DELETE /concepts/:id?editVersion=N — soft; its owner (or the project's owner). */
graphRouter.delete(
  "/concepts/:id",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "concept");
    const editVersion = parseEditVersion(c.req.query("editVersion"));
    const found = await getConcept(c.get("db"), s.projectId, id);
    if (!found) throw new HttpError(404, "Concept not found");
    await requireOn(c, s, conceptRef(found), "delete");
    await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      const current = await getConcept(q, s.projectId, id);
      if (!current) throw new HttpError(404, "Concept not found");
      await deleteConcept(q, s, current, editVersion);
      await dropObject(q, conceptRef(current));
    });
    await notifyAccess(c.env, s.projectId);
    return c.json({ message: "Concept deleted" });
  }),
);

/** PUT /concepts/:id/owner — { ownerId }: its owner hands it to someone who sees the graph. */
graphRouter.put(
  "/concepts/:id/owner",
  handler(async (c, s) => {
    const concept = await getConcept(c.get("db"), s.projectId, parseId(c.req.param("id"), "concept"));
    if (!concept) throw new HttpError(404, "Concept not found");
    const ownerId = await handOver(c, s, conceptRef(concept));
    const row = await tx(c, async (q) => {
      const [updated] = await q
        .update(concepts)
        .set({ ownerId, updatedBy: s.userId, updatedAt: new Date() })
        .where(eq(concepts.id, concept.id))
        .returning();
      await q.update(objects).set({ ownerId, updatedAt: new Date() }).where(and(eq(objects.type, "concept"), eq(objects.refId, String(concept.id))));
      await logChange(q, s, { entity: "concept", entityId: concept.id, action: "owner", before: { ownerId: concept.ownerId }, after: { ownerId } });
      return updated;
    });
    await notifyAccess(c.env, s.projectId);
    return c.json(row);
  }),
);

// ═══ Change requests ═══════════════════════════════════

/** GET /change-requests?status=open|merged|rejected|withdrawn|all (default open) */
graphRouter.get(
  "/change-requests",
  handler(async (c, s) => {
    const db = c.get("db");
    const status = c.req.query("status") ?? "open";
    const rows = await db
      .select()
      .from(graphChangeRequests)
      .where(and(eq(graphChangeRequests.projectId, s.projectId), status === "all" ? undefined : eq(graphChangeRequests.status, status)))
      .orderBy(desc(graphChangeRequests.createdAt))
      .limit(200);
    const sees = await itemViewer(c, s, rows.map((r) => ({ entity: r.entity, id: r.entityId })));
    const shown = rows.filter((r) => sees({ entity: r.entity, id: r.entityId }));
    const people = await ownerNames(db, shown.flatMap((r) => [r.authorId, r.reviewedBy]));
    return c.json(
      shown.map((r) => ({
        ...r,
        author: r.authorId ? { id: r.authorId, ...(people.get(r.authorId) ?? {}) } : null,
        reviewer: r.reviewedBy ? { id: r.reviewedBy, ...(people.get(r.reviewedBy) ?? {}) } : null,
      })),
    );
  }),
);

/** GET /change-requests/:id — the request and the item as it is now, for a side-by-side diff. */
graphRouter.get(
  "/change-requests/:id",
  handler(async (c, s) => {
    const db = c.get("db");
    const request = await getRequest(db, s.projectId, parseId(c.req.param("id"), "change request"));
    const ref = { entity: request.entity, id: request.entityId };
    if (!(await itemViewer(c, s, [ref]))(ref)) throw new HttpError(404, "Change request not found");
    const target = await currentTarget(db, s, request);
    // A merged request: what the merge actually changed (before → after), from the history.
    const [merged] =
      request.status === "merged"
        ? await db
            .select({ before: graphChanges.before, after: graphChanges.after, changedAt: graphChanges.changedAt })
            .from(graphChanges)
            .where(and(eq(graphChanges.projectId, s.projectId), eq(graphChanges.changeRequestId, request.id)))
            .limit(1)
        : [];
    return c.json({
      ...request,
      current: target?.content ?? null,
      currentEditVersion: target?.row.editVersion ?? null,
      conflict: !!target && request.baseEditVersion !== null && target.row.editVersion !== request.baseEditVersion,
      merged: merged ?? null,
    });
  }),
);

/** PUT /change-requests/:id — { proposed }: the author revises an open request. */
graphRouter.put(
  "/change-requests/:id",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "change request");
    const body = await readBody(c);
    if (!body.proposed || typeof body.proposed !== "object") throw new HttpError(400, "proposed is required");
    const row = await tx(c, (q) => updateOwnRequest(q, s, id, { proposed: body.proposed as Record<string, unknown> }));
    return c.json(row);
  }),
);

/** POST /change-requests/:id/withdraw — the author takes it back. */
graphRouter.post(
  "/change-requests/:id/withdraw",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "change request");
    return c.json(await tx(c, (q) => updateOwnRequest(q, s, id, { withdraw: true })));
  }),
);

/** POST /change-requests/:id/merge — { force?, comment? }. 409 with both versions if the item changed meanwhile. */
graphRouter.post(
  "/change-requests/:id/merge",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "change request");
    const body = await c.req.json().catch(() => ({}) as Record<string, unknown>);
    const force = (body as { force?: unknown }).force === true;
    const comment = typeof (body as { comment?: unknown }).comment === "string" ? ((body as { comment: string }).comment.trim() || null) : null;
    const result = await tx(c, async (q) => {
      await lockProject(q, s.projectId);
      return mergeRequest(q, s, id, force, comment);
    });
    return c.json(result);
  }),
);

/** POST /change-requests/:id/reject — { comment } (required). */
graphRouter.post(
  "/change-requests/:id/reject",
  handler(async (c, s) => {
    const id = parseId(c.req.param("id"), "change request");
    const body = await readBody(c);
    const comment = typeof body.comment === "string" ? body.comment.trim() : "";
    if (!comment) throw new HttpError(400, "A comment is required when rejecting");
    return c.json(await tx(c, (q) => rejectRequest(q, s, id, comment)));
  }),
);

// ═══ Releases ══════════════════════════════════════════

/** GET /releases — newest first, without their item lists. */
graphRouter.get(
  "/releases",
  handler(async (c, s) => {
    const db = c.get("db");
    const [rows, current] = await Promise.all([
      db
        .select({
          id: graphReleases.id,
          seq: graphReleases.seq,
          rootHash: graphReleases.rootHash,
          parentReleaseId: graphReleases.parentReleaseId,
          notes: graphReleases.notes,
          createdBy: graphReleases.createdBy,
          createdAt: graphReleases.createdAt,
          itemCount: sql<number>`jsonb_array_length(${graphReleases.items})`,
        })
        .from(graphReleases)
        .where(eq(graphReleases.projectId, s.projectId))
        .orderBy(desc(graphReleases.seq))
        .limit(200),
      currentRelease(db, s.projectId),
    ]);
    const people = await ownerNames(db, rows.map((r) => r.createdBy));
    return c.json({
      currentReleaseId: current?.release.id ?? null,
      releases: rows.map((r) => ({ ...r, isCurrent: r.id === current?.release.id, publisher: r.createdBy ? people.get(r.createdBy) ?? null : null })),
    });
  }),
);

/** GET /releases/current — the release engines should run, or null before the first publish. */
graphRouter.get(
  "/releases/current",
  handler(async (c, s) => {
    const current = await currentRelease(c.get("db"), s.projectId);
    return c.json(current ? { ...current.release, eventSeq: current.eventSeq } : null);
  }),
);

/** GET /releases/:seq — with its item list. */
graphRouter.get(
  "/releases/:seq",
  handler(async (c, s) => c.json(await getRelease(c.get("db"), s.projectId, parseId(c.req.param("seq"), "release")))),
);

/** GET /releases/:seq/content — every item's full content, as frozen in that release. */
graphRouter.get(
  "/releases/:seq/content",
  handler(async (c, s) => {
    const db = c.get("db");
    const release = await getRelease(db, s.projectId, parseId(c.req.param("seq"), "release"));
    const content = await releaseContent(db, s.projectId, release.items as ReleaseItem[]);
    const sees = await itemViewer(c, s, content);
    return c.json({ ...release, content: content.filter(sees) });
  }),
);

/** GET /releases/:seq/diff?from=<seq> — what changed since `from` (default: the release it was built on). */
graphRouter.get(
  "/releases/:seq/diff",
  handler(async (c, s) => {
    const db = c.get("db");
    const to = await getRelease(db, s.projectId, parseId(c.req.param("seq"), "release"));
    const fromParam = c.req.query("from");
    let fromItems: ReleaseItem[] = [];
    let fromSeq: number | null = null;
    if (fromParam) {
      const from = await getRelease(db, s.projectId, parseId(fromParam, "release"));
      fromItems = from.items as ReleaseItem[];
      fromSeq = from.seq;
    } else if (to.parentReleaseId !== null) {
      const [parent] = await db.select().from(graphReleases).where(eq(graphReleases.id, to.parentReleaseId)).limit(1);
      fromItems = (parent?.items as ReleaseItem[] | undefined) ?? [];
      fromSeq = parent?.seq ?? null;
    }
    const diff = await diffItems(db, s.projectId, fromItems, to.items as ReleaseItem[]);
    return c.json({ from: fromSeq, to: to.seq, ...(await onlySeen(c, s, diff)) });
  }),
);

/** GET /events — publish / rollback history, newest first. */
graphRouter.get(
  "/events",
  handler(async (c, s) => {
    const db = c.get("db");
    const rows = await db
      .select()
      .from(graphReleaseEvents)
      .where(eq(graphReleaseEvents.projectId, s.projectId))
      .orderBy(desc(graphReleaseEvents.eventSeq))
      .limit(200);
    const people = await ownerNames(db, rows.map((r) => r.actor));
    return c.json(rows.map((r) => ({ ...r, actorName: r.actor ? people.get(r.actor)?.name ?? null : null })));
  }),
);

/** GET /history?entity=node|concept&entityId=N — edit history, newest first (whole project if no item). */
graphRouter.get(
  "/history",
  handler(async (c, s) => {
    const db = c.get("db");
    const entity = c.req.query("entity");
    const entityId = c.req.query("entityId");
    if (entity !== undefined && entity !== "node" && entity !== "concept") throw new HttpError(400, "entity must be node or concept");
    const changes = await db
      .select()
      .from(graphChanges)
      .where(
        and(
          eq(graphChanges.projectId, s.projectId),
          entity ? eq(graphChanges.entity, entity) : undefined,
          entity && entityId !== undefined ? eq(graphChanges.entityId, parseId(entityId, entity)) : undefined,
        ),
      )
      .orderBy(desc(graphChanges.changedAt), desc(graphChanges.id))
      .limit(200);
    const sees = await itemViewer(c, s, changes.map((r) => ({ entity: r.entity, id: r.entityId })));
    const rows = changes.filter((r) => sees({ entity: r.entity, id: r.entityId }));
    // Merged changes also name the request's author.
    const requestIds = [...new Set(rows.flatMap((r) => (r.changeRequestId !== null ? [r.changeRequestId] : [])))];
    const requests = requestIds.length
      ? await db
          .select({ id: graphChangeRequests.id, authorId: graphChangeRequests.authorId })
          .from(graphChangeRequests)
          .where(inArray(graphChangeRequests.id, requestIds))
      : [];
    const authorOf = new Map(requests.map((r) => [r.id, r.authorId]));
    const people = await ownerNames(db, [
      ...rows.map((r) => r.changedBy),
      ...requests.map((r) => r.authorId),
      // Owner hand-overs name both admins.
      ...rows.flatMap((r) => (r.action === "owner" ? [(r.before as { ownerId?: string })?.ownerId ?? null, (r.after as { ownerId?: string })?.ownerId ?? null] : [])),
    ]);
    const person = (id: string | null | undefined) => (id ? { id, name: people.get(id)?.name ?? null } : null);
    return c.json(
      rows.map((r) => ({
        ...r,
        changedByUser: person(r.changedBy),
        requestAuthor: r.changeRequestId !== null ? person(authorOf.get(r.changeRequestId)) : null,
        ...(r.action === "owner"
          ? { fromOwner: person((r.before as { ownerId?: string })?.ownerId), toOwner: person((r.after as { ownerId?: string })?.ownerId) }
          : {}),
      })),
    );
  }),
);

/** GET /publish/preview — what publishing now would change; 409 if the graph can't be published. */
graphRouter.get(
  "/publish/preview",
  handler(async (c, s) => c.json(await previewFor(c, s))),
);

/** POST /discard — put the working copy back to the live release (any admin). Nothing is published. */
graphRouter.post(
  "/discard",
  handler(async (c, s) => {
    await requireProjectAdmin(c, s);
    return c.json(await tx(c, (q) => discardDraft(q, s)));
  }),
);

/** POST /publish — { notes? }: freeze the working copy as the next release and make it current. */
graphRouter.post(
  "/publish",
  handler(async (c, s) => {
    await requireProjectAdmin(c, s);
    // Publishing sends every change out: not by someone who can't see all of them.
    const blocked = publishBlockedReason((await previewFor(c, s)).hidden);
    if (blocked) throw new HttpError(409, blocked);
    const body = await c.req.json().catch(() => ({}) as Record<string, unknown>);
    const notes = typeof (body as { notes?: unknown }).notes === "string" ? ((body as { notes: string }).notes.trim() || null) : null;
    const result = await tx(c, (q) => publish(q, s, notes), "repeatable read");
    notifyLater(c, s.projectId, { releaseId: result.release.id, seq: result.release.seq, rootHash: result.release.rootHash, eventSeq: result.eventSeq });
    return c.json(result, 201);
  }),
);

/** POST /rollback — { toSeq, reason }: make an earlier release current again. */
graphRouter.post(
  "/rollback",
  handler(async (c, s) => {
    await requireProjectAdmin(c, s);
    const body = await readBody(c);
    const toSeq = parseId(String(body.toSeq ?? ""), "release");
    const reason = typeof body.reason === "string" ? body.reason.trim() : "";
    if (!reason) throw new HttpError(400, "A reason is required to roll back");
    const result = await tx(c, (q) => rollback(q, s, toSeq, reason));
    notifyLater(c, s.projectId, { releaseId: result.release.id, seq: result.release.seq, rootHash: result.release.rootHash, eventSeq: result.eventSeq });
    return c.json(result);
  }),
);

// ═══ Engines ═══════════════════════════════════════════

/** GET /engines — which release each engine runs, from its acks. */
graphRouter.get(
  "/engines",
  handler(async (c, s) => {
    const db = c.get("db");
    const [rows, current, [head]] = await Promise.all([
      db.select().from(graphEngineState).where(eq(graphEngineState.projectId, s.projectId)),
      currentRelease(db, s.projectId),
      db.select({ seq: graphChangeHeads.seq }).from(graphChangeHeads).where(eq(graphChangeHeads.projectId, s.projectId)),
    ]);
    // An engine's draft is in sync when its appliedChangeSeq equals currentChangeSeq.
    return c.json({ currentReleaseId: current?.release.id ?? null, currentChangeSeq: head?.seq ?? null, engines: rows });
  }),
);

// ═══ Import ════════════════════════════════════════════

/** Thrown to roll back a dry run while keeping its result. */
class DryRun extends Error {
  constructor(public result: unknown) {
    super("dry run");
  }
}

/**
 * What an import may change, from the importer's actions on each item now: domains and concepts they
 * may edit (or delete), and the parts of domains they may edit (or parts that are theirs).
 */
async function importRights(c: AppContext, s: Scope): Promise<ImportRights> {
  const db = c.get("db");
  const [domainRows, conceptRows] = await Promise.all([
    db.select({ id: graphNodes.id, ownerId: graphNodes.ownerId, name: graphNodes.name, meta: graphNodes.meta }).from(graphNodes)
      .where(and(eq(graphNodes.projectId, s.projectId), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt))),
    db.select({ id: concepts.id, ownerId: concepts.ownerId }).from(concepts)
      .where(and(eq(concepts.projectId, s.projectId), isNull(concepts.deletedAt))),
  ]);
  const access = await actionsOn(c, s, [...domainRows.map(domainRef), ...conceptRows.map(conceptRef)]);
  const allowed = (type: GraphItemRef["type"], action: ObjectAction) =>
    new Set([...access.values()].filter((a) => a.object.type === type && a.actions.includes(action)).map((a) => Number(a.object.refId)));
  const editableDomains = allowed("domain", "edit");
  const editableConcepts = allowed("concept", "edit");
  const deletableConcepts = allowed("concept", "delete");
  const editableParts = new Set(
    editableDomains.size
      ? (await db.select({ id: graphEdges.childNodeId }).from(graphEdges).where(inArray(graphEdges.parentId, [...editableDomains])))
        .flatMap((e) => (e.id !== null ? [e.id] : []))
      : []
  );
  return {
    editNode: (n) => (n.kind === "domain" ? editableDomains.has(n.id) : editableParts.has(n.id) || n.ownerId === s.userId),
    editConcept: (x) => editableConcepts.has(x.id),
    deleteConcept: (x) => deletableConcepts.has(x.id),
  };
}

/** POST /import — { data, mode?: "merge" | "replace", dryRun? }: the platform's export file into the working copy. Needs graph.import. */
graphRouter.post(
  "/import",
  handler(async (c, s) => {
    await requireRolePermission(c, s, "graph.import");
    const body = await readBody(c);
    const mode: ImportMode = body.mode === "replace" ? "replace" : "merge";
    const dryRun = body.dryRun === true;
    // Moving an engine's graph: its rules come along (owners, published, shares, restrictions). They
    // give items to other people, so only the project's Admins may send them.
    const moved = parseMovedRules(body.access);
    if (moved.length && !(await isProjectAdmin(c, s))) {
      return c.json({ error: "Only the project's Admins can move a graph with its access rules" }, 403);
    }
    const may = await importRights(c, s);
    let result: unknown;
    try {
      result = await tx(c, async (q) => {
        const r = await importGraph(q, s, body.data, mode, may);
        const access = await applyMovedRules(q, s, moved);
        if (dryRun) throw new DryRun({ ...r, access });
        return { ...r, access };
      });
    } catch (err) {
      if (!(err instanceof DryRun)) throw err;
      result = err.result;
    }
    // Any import can add or remove domains and concepts, so engines fetch the rules again.
    if (!dryRun) await registerAll(c, s);
    return c.json({ dryRun, ...(result as object) });
  }),
);

export default graphRouter;

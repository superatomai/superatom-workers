import { and, eq, inArray, isNull } from "drizzle-orm";
import { concepts, graphNodes, objectDenials, objectGrants, objects, users } from "../../db/schema";
import type { Q } from "../../db/tx";
import { HttpError } from "./errors";
import { isBuiltIn, type Scope } from "./store";

/**
 * Moving an engine's graph to the platform carries its rules (ENGINE-ACCESS-PLAN part 7): each domain's
 * and concept's owner, whether it's published, its shares and its restrictions, as the engine kept them
 * (its `graph-access.exportRules`). Items are matched by name, and a concept by its data source too.
 */

export interface MovedRule { subjectType: string; subjectId: string; actions: string[] }
export interface MovedRules {
  kind: "concept" | "domain";
  name: string;
  sourceId: string | null;
  ownerId: string | null;
  published: boolean;
  shares: MovedRule[];
  restrictions: MovedRule[];
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** What a share or restriction on a domain or concept may name. */
const ITEM_ACTIONS = ["view", "edit", "delete", "share"];
const SHARE_TO = ["user", "role", "org"];
const RESTRICT = ["user", "role", "project", "org"];
const MAX_RULES = 20_000;

const bad = (why: string) => new HttpError(400, `access: ${why}`);

function parseRule(raw: any, kinds: string[], what: string): MovedRule {
  const subjectType = raw?.subjectType;
  if (!kinds.includes(subjectType)) throw bad(`a ${what} is for ${kinds.join(", ")}`);
  // The engine names its whole project '*'.
  const subjectId = subjectType === "project" ? "*" : String(raw?.subjectId ?? "");
  if (subjectType !== "project" && !UUID.test(subjectId)) throw bad(`a ${what} names an id that isn't one`);
  if (!Array.isArray(raw?.actions) || raw.actions.some((a: unknown) => !ITEM_ACTIONS.includes(a as string))) {
    throw bad(`a ${what}'s actions must be some of ${ITEM_ACTIONS.join(", ")}`);
  }
  return { subjectType, subjectId, actions: [...new Set<string>(raw.actions)] };
}

/** The import's `access` list, checked. Pure; throws a 400 on anything malformed. */
export function parseMovedRules(raw: unknown): MovedRules[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) throw bad("must be a list");
  if (raw.length > MAX_RULES) throw bad(`at most ${MAX_RULES} items`);
  return raw.map((r: any) => {
    if (r?.kind !== "concept" && r?.kind !== "domain") throw bad("kind must be concept or domain");
    const name = typeof r.name === "string" ? r.name.trim() : "";
    if (!name) throw bad("every item needs its name");
    const ownerId = r.ownerId == null ? null : String(r.ownerId);
    if (ownerId !== null && !UUID.test(ownerId)) throw bad(`"${name}": its owner isn't a user id`);
    return {
      kind: r.kind,
      name,
      sourceId: typeof r.sourceId === "string" && r.sourceId ? r.sourceId : null,
      ownerId,
      published: r.published === true,
      shares: Array.isArray(r.shares) ? r.shares.map((x: any) => parseRule(x, SHARE_TO, "share")) : [],
      restrictions: Array.isArray(r.restrictions) ? r.restrictions.map((x: any) => parseRule(x, RESTRICT, "restriction")) : [],
    };
  });
}

const keyOf = (kind: string, name: string, sourceId: string | null) =>
  `${kind}:${name.trim().toLowerCase()}:${kind === "concept" ? sourceId ?? "" : ""}`;

/**
 * Writes the rules onto the items just imported. An owner who isn't an active member of the org is
 * left as the importer; a built-in domain keeps no owner. Shares and restrictions are added (an
 * existing one is kept). Run in the import's transaction. Returns how many items it found.
 */
export async function applyMovedRules(q: Q, s: Scope, rules: MovedRules[]): Promise<{ applied: number; unmatched: string[] }> {
  if (!rules.length) return { applied: 0, unmatched: [] };
  const [conceptRows, domainRows, members] = await Promise.all([
    q.select({ id: concepts.id, name: concepts.name, sourceId: concepts.sourceId, ownerId: concepts.ownerId }).from(concepts)
      .where(and(eq(concepts.projectId, s.projectId), isNull(concepts.deletedAt))),
    q.select({ id: graphNodes.id, name: graphNodes.name, kind: graphNodes.kind, meta: graphNodes.meta, ownerId: graphNodes.ownerId }).from(graphNodes)
      .where(and(eq(graphNodes.projectId, s.projectId), eq(graphNodes.kind, "domain"), isNull(graphNodes.deletedAt))),
    q.select({ id: users.id }).from(users).where(and(eq(users.orgId, s.orgId), eq(users.isActive, true))),
  ]);
  const inOrg = new Set(members.map((m) => m.id));
  const items = new Map<string, { type: "concept" | "domain"; id: number; ownerId: string | null; builtIn: boolean }>();
  for (const c of conceptRows) items.set(keyOf("concept", c.name, c.sourceId), { type: "concept", id: c.id, ownerId: c.ownerId, builtIn: false });
  for (const d of domainRows) items.set(keyOf("domain", d.name, null), { type: "domain", id: d.id, ownerId: d.ownerId, builtIn: isBuiltIn(d) });

  const unmatched: string[] = [];
  let applied = 0;
  for (const r of rules) {
    const item = items.get(keyOf(r.kind, r.name, r.sourceId));
    if (!item) {
      unmatched.push(`${r.kind} "${r.name}"`);
      continue;
    }
    const owner = item.builtIn ? null : r.ownerId && inOrg.has(r.ownerId) ? r.ownerId : item.ownerId;
    if (owner !== item.ownerId) {
      if (item.type === "concept") await q.update(concepts).set({ ownerId: owner }).where(eq(concepts.id, item.id));
      else await q.update(graphNodes).set({ ownerId: owner }).where(eq(graphNodes.id, item.id));
    }
    const object = await objectFor(q, s, item.type, item.id, owner);
    const principal = (x: MovedRule) => (x.subjectType === "project" ? s.projectId : x.subjectId);
    const grants = [
      ...(r.published ? [{ principalType: "project", principalId: s.projectId, actions: ["view"] }] : []),
      ...r.shares.filter((x) => x.actions.length).map((x) => ({
        principalType: x.subjectType, principalId: principal(x), actions: x.actions.includes("view") ? x.actions : ["view", ...x.actions],
      })),
    ];
    if (grants.length) {
      await q.insert(objectGrants).values(grants.map((g) => ({ objectId: object, ...g, grantedBy: s.userId }))).onConflictDoNothing();
    }
    const denials = r.restrictions.flatMap((x) => x.actions.map((action) => ({ principalType: x.subjectType, principalId: principal(x), action })));
    if (denials.length) {
      await q.insert(objectDenials).values(denials.map((d) => ({ objectId: object, ...d, createdBy: s.userId }))).onConflictDoNothing();
    }
    applied++;
  }
  return { applied, unmatched };
}

/** The item's object row, made if missing, owned by `owner`. Returns its id. */
async function objectFor(q: Q, s: Scope, type: "concept" | "domain", id: number, owner: string | null): Promise<string> {
  const ref = String(id);
  await q.insert(objects)
    .values({ orgId: s.orgId, projectId: s.projectId, type, refId: ref, ownerId: owner, createdBy: owner ?? s.userId })
    .onConflictDoNothing({ target: [objects.type, objects.refId] });
  await q.update(objects).set({ ownerId: owner }).where(and(eq(objects.type, type), eq(objects.refId, ref)));
  const [row] = await q.select({ id: objects.id }).from(objects).where(and(eq(objects.type, type), inArray(objects.refId, [ref])));
  return row.id;
}

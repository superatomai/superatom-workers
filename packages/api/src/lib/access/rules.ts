/**
 * Who may do what with an item: every rule, in one place. Pure: the facts arrive
 * already loaded (lib/access/index.ts loads them), so each rule is tested on its own.
 *
 * Read top to bottom; each rule applies in this order:
 *
 *  1. Reach.  Outside the item's org, or outside their project scope: nothing.
 *  2. Project owner.  The project's owner can do anything with everything in it,
 *     delete and hand over included; no restriction applies to them (1 Dec).
 *  3. Item owner.  An item's owner can do anything with it; no restriction applies to them.
 *  4. Admins.  An org Owner or Admin (and the platform super admin) can do everything,
 *     except delete someone else's owned item. A project's Admin manages every owned
 *     item there, except delete and hand over.
 *  5. Roles.  On a project or data source, the role's permissions (`source.edit`…)
 *     give those actions. On an owned item a role gives nothing: ownership first.
 *  6. Shares.  On an owned item or a data source, whatever was ticked, never delete or
 *     hand over. On a project, never more than the role gives. Someone who can't sign
 *     in: View only.
 *  7. Restrictions take actions away from everyone but the owner (rules 2 and 3). The person
 *     comes before their role: what was shared with them stays, though their role is restricted.
 *     Nobody lifts one on themselves or their own role; someone above them does.
 *  8. Only the current owner hands over; with no owner yet, an org Owner/Admin may give it one.
 *  9. A disabled item shows only to those who can share or disable it.
 *
 * Owned items: dashboards, reports, chat agents, apps, domains and concepts.
 * Shared resources: projects and data sources, reached through roles.
 * Programs: owned too, but publishing one is never a role's (programActions).
 */
import { BUILTIN_ACTIONS, OBJECT_ACTIONS, effectiveActions, isObjectAction, type ObjectAction } from "../object-policy";
import { PROJECT_PERMISSIONS, type Permission } from "../permissions";
import type { objects, apps } from "../../db/schema";

export type ObjectRow = typeof objects.$inferSelect;
export type AppRow = typeof apps.$inferSelect;

export const LEVELS = ["view", "edit", "manage", "owner"] as const;
export type Level = (typeof LEVELS)[number];

export const APP_OBJECT_TYPES = ["dashboard", "chat_agent", "report", "app"] as const;
/** The knowledge graph's owned items: a domain (a graph node of kind `domain`) and a concept. */
export const GRAPH_OBJECT_TYPES = ["domain", "concept"] as const;
export type GraphObjectType = (typeof GRAPH_OBJECT_TYPES)[number];
/** A project and a data source can be shared too; a project's role covers what is in it. */
export const PROJECT_OBJECT = "project";
export const SOURCE_OBJECT = "source";
/** A program, known by project and name together (lib/programs/access.ts). */
export const PROGRAM_OBJECT = "program";

/** The permission each kind of app needs to be created (lib/permissions.ts). */
export const CREATE_PERMISSION: Record<(typeof APP_OBJECT_TYPES)[number], Permission> = {
  dashboard: "dashboard.create",
  chat_agent: "agent.create",
  report: "report.create",
  app: "app.create",
};

/** The catalogue's resource name for each kind of app. */
const RESOURCE_OF: Record<string, string> = { dashboard: "dashboard", chat_agent: "agent", report: "report", app: "app" };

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

/** Dashboards, reports, chat agents, apps, domains, concepts and programs: each owned by one person, who decides who gets what. */
export const isOwnedType = (type: string) =>
  (APP_OBJECT_TYPES as readonly string[]).includes(type) || (GRAPH_OBJECT_TYPES as readonly string[]).includes(type) || type === PROGRAM_OBJECT;

/**
 * What only an item's owner and its project's owner give or take away on this kind of item, not
 * even its Admins: publishing a program. There, only those two restrict anyone either.
 */
export const givenByOwners = (type: string): readonly ObjectAction[] => (type === PROGRAM_OBJECT ? ["edit"] : []);

/** A share on it gives what was ticked, with no role ceiling: owned items and data sources (rule 6). */
export const sharedFreely = (type: string) => isOwnedType(type) || type === SOURCE_OBJECT;

/** Only an owned item's owner deletes it or hands it over. */
const OWNER_ONLY: readonly ObjectAction[] = ["delete", "handover"];

/**
 * Everything on an owned item but delete and hand over: what a project's Admin gets
 * on every item, and the most a share on one may give.
 */
export const ITEM_SHAREABLE: readonly ObjectAction[] = OBJECT_ACTIONS.filter((a) => !OWNER_ONLY.includes(a));

// ── Who someone is ─────────────────────────────────────────────────────────────

/**
 * Org Owners and Admins (both `org_admin`) and the platform super admin see and
 * change everything in the organization, whatever is shared, as they could
 * before objects existed, so nothing becomes unreachable.
 */
export function isOrgAdmin(caller: Pick<Caller, "userRole">): boolean {
  return caller.userRole === "org_admin" || caller.userRole === "super_admin";
}

/** Whether they can sign in to the platform; someone who can't gets View at most, and only from shares. */
export function signsIn(caller: Pick<Caller, "userRole" | "permissions">): boolean {
  return isOrgAdmin(caller) || (caller.permissions ?? []).includes("platform.access");
}

/** A project's Admin: holds every project permission there (the project's owner and org Owner/Admins do). */
export function isProjectAdmin(projectPermissions: readonly string[]): boolean {
  return PROJECT_PERMISSIONS.every((p) => projectPermissions.includes(p));
}

/** Rule 1: someone outside the item's org (super admins aside) or outside their project scope. */
function outOfReach(caller: Caller, orgId: string, inScope: boolean): boolean {
  return (caller.userRole !== "super_admin" && caller.orgId !== orgId) || !inScope;
}

/** Rule 9: a disabled item only for those who can share or disable it. */
function hiddenWhenDisabled(status: string | null, actions: ObjectAction[]): ObjectAction[] {
  return status === "disabled" && !actions.includes("share") && !actions.includes("disable") ? [] : actions;
}

// ── Where actions come from ────────────────────────────────────────────────────

/**
 * Rules 4 and 5: the actions the caller's roles give on one kind of thing in a project:
 * their role in that project (`dashboard.edit`…), and their org role for what is
 * decided at the org (`project.delete`). Needs loadProjectPermissions first.
 */
export function catalogueActions(caller: Caller, type: string, projectId: string | null): ObjectAction[] {
  const resource = RESOURCE_OF[type] ?? type;
  const inProject = (projectId && caller.projectPermissions?.get(projectId)) || [];
  const held = [...(caller.permissions ?? []), ...inProject];
  const projectAdmin = type !== PROJECT_OBJECT && isProjectAdmin(inProject);
  // Owned items: ownership first, a role is only a shortcut. No role gives anything on
  // someone else's item; its owner shares it. Only the project's Admin manages them all.
  if (isOwnedType(type)) return projectAdmin ? [...ITEM_SHAREABLE] : [];
  const actions = OBJECT_ACTIONS.filter((action) => held.includes(`${resource}.${action}`));
  // A project or data source: what the role names; an Admin may also share and disable.
  return projectAdmin ? [...new Set<ObjectAction>([...actions, ...BUILTIN_ACTIONS.manage])] : actions;
}

/** Rules 3 and 4: owning it, or being an org Owner/Admin. */
function baseActions(caller: Caller, object: ObjectRow): ObjectAction[] {
  if (object.ownerId === caller.userId) return [...OBJECT_ACTIONS];
  if (!isOrgAdmin(caller)) return [];
  // An org Owner/Admin: everything; on an owned item, not delete (its owner's), unless nobody owns it.
  return isOwnedType(object.type) && object.ownerId ? OBJECT_ACTIONS.filter((a) => a !== "delete") : [...OBJECT_ACTIONS];
}

/**
 * Rule 6 on a project: a share never gives more than the role. For someone who signs
 * in, only what their role already gives (`fromRole`); for someone who can't, only View.
 */
export function withinRole(caller: Caller, grants: ObjectAction[], fromRole: ObjectAction[]): ObjectAction[] {
  const ceiling: readonly ObjectAction[] = signsIn(caller) ? fromRole : ["view"];
  return grants.filter((a) => ceiling.includes(a));
}

/** Rule 6 on an owned item or data source: whatever was ticked, but never delete or hand over; someone who can't sign in, View only. */
export function sharedOnItem(caller: Caller, grants: ObjectAction[]): ObjectAction[] {
  return grants.filter((a) => (signsIn(caller) ? ITEM_SHAREABLE.includes(a) : a === "view"));
}

/** Rule 7: what the restrictions reaching one person take from them on one object, where `own` is shared with them by name. */
export function takenFrom(restrictions: readonly { principalType: string; action: string }[], own: readonly string[]): ObjectAction[] {
  return restrictions.filter((r) => r.principalType === "user" || !own.includes(r.action)).map((r) => r.action).filter(isObjectAction);
}

/** Rule 8: only the current owner may transfer something; with no owner yet, an org Owner/Admin may give it one. */
export function onlyOwnerHandsOver(actions: ObjectAction[], caller: Caller, object: ObjectRow | null): ObjectAction[] {
  const mayHandOver = object ? (object.ownerId ? object.ownerId === caller.userId : isOrgAdmin(caller)) : false;
  return mayHandOver ? actions : actions.filter((a) => a !== "handover");
}

// ── The decision for each kind of item ─────────────────────────────────────────

/**
 * The caller's actions on one owned item (dashboard, report, chat agent, app, domain, concept),
 * from everything already loaded: owning it, being an Owner/Admin or the project's Admin or owner,
 * its shares, and `seen` (View anyone may have: an app open to everyone, the graph for whoever
 * may see it); minus restrictions.
 */
export function ownedItemActions(caller: Caller, item: { type: string; projectId: string }, orgId: string, object: ObjectRow,
  grants: ObjectAction[], denies: ObjectAction[], inScope: boolean, seen: boolean): ObjectAction[] {
  if (outOfReach(caller, orgId, inScope)) return [];
  if (caller.ownsProjects?.has(item.projectId)) return [...OBJECT_ACTIONS];
  const fromAdmin = catalogueActions(caller, item.type, item.projectId);
  const allowed = onlyOwnerHandsOver(
    effectiveActions([...baseActions(caller, object), ...sharedOnItem(caller, grants), ...fromAdmin, ...(seen ? ["view" as const] : [])], caller.userId === object.ownerId ? [] : denies),
    caller,
    object
  );
  return hiddenWhenDisabled(object.status, allowed);
}

/** An app: an owned item everyone views when it's open to everyone (isDefault, the org's landing app). */
export function appActions(caller: Caller, app: AppRow, orgId: string, object: ObjectRow,
  grants: ObjectAction[], denies: ObjectAction[], defaultAppId: string | null, inScope: boolean): ObjectAction[] {
  return ownedItemActions(caller, app, orgId, object, grants, denies, inScope, app.isDefault || defaultAppId === app.id);
}

/**
 * A domain or concept: an owned item, as a dashboard (15 Dec). Its owner, the project's owner and the Admins
 * always; everyone in the project views it when it's available to everyone (`everyone`, the project share);
 * restrictions narrow it. `builtIn`: the shared or default domain, always available to everyone, which a role
 * with `instructions.edit` edits as if shared Edit.
 */
export function graphItemActions(caller: Caller, object: ObjectRow, grants: ObjectAction[], denies: ObjectAction[], inScope: boolean,
  builtIn = false, everyone = false): ObjectAction[] {
  const projectId = object.projectId!;
  const held = caller.projectPermissions?.get(projectId) ?? [];
  const fromRole: ObjectAction[] = builtIn && held.includes("instructions.edit") ? ["view", "edit"] : [];
  return ownedItemActions(caller, { type: object.type, projectId }, object.orgId, object, [...grants, ...fromRole], denies, inScope, everyone || builtIn);
}

/**
 * A program (4 Dec). Create is uploading a new version, Edit is publishing (unpublishing and
 * choosing the live version too), Share is choosing who may use it.
 *
 * Its owner and the project's owner can do everything, and only they let others publish it,
 * Admins included. Admins get Share unless an owner takes it away. While nothing is published
 * it's private: besides the owners, only those ticked see it.
 * `object` null: uploaded before owners were kept, so roles decide, as they did then.
 */
export function programActions(caller: Caller, projectId: string, object: ObjectRow | null, published: boolean,
  grants: ObjectAction[], denies: ObjectAction[]): ObjectAction[] {
  const held = caller.projectPermissions?.get(projectId) ?? [];
  if (!object) {
    return effectiveActions([
      "view",
      ...(held.includes("program.publish") ? (["create", "edit"] as const) : []),
      ...(held.includes("program.access") ? (["share"] as const) : []),
    ], []);
  }
  if (object.ownerId === caller.userId || caller.ownsProjects?.has(projectId)) return [...OBJECT_ACTIONS];
  const fromRole: ObjectAction[] = !published ? [] : isProjectAdmin(held) ? ["view", "share"] : ["view"];
  const actions = effectiveActions([...fromRole, ...sharedOnItem(caller, grants)], denies);
  // Someone whose role is ticked but who was unticked themselves has only View left: not while it's private.
  return published || actions.some((a) => a !== "view") ? actions : [];
}

/** A project or data source object. */
export function objectActions(caller: Caller, object: ObjectRow, grants: ObjectAction[], denies: ObjectAction[], inScope: boolean): ObjectAction[] {
  if (outOfReach(caller, object.orgId, inScope)) return [];
  // project.create creates a new project at organization scope. It does not
  // grant creation of every kind of object inside an existing project.
  const catalogue = catalogueActions(caller, object.type, object.projectId).filter((action) => object.type !== PROJECT_OBJECT || action !== "create");
  const allowed = onlyOwnerHandsOver(
    effectiveActions([...baseActions(caller, object), ...withinRole(caller, grants, catalogue), ...catalogue], caller.userId === object.ownerId ? [] : denies),
    caller,
    object
  );
  return hiddenWhenDisabled(object.status, allowed);
}

/**
 * A data source's actions: the project's (never its hand-over: that is per owner),
 * plus its own owner, shares (whatever was ticked, rule 6) and the catalogue, minus
 * restrictions on either. `source` null: it has no row of its own yet.
 */
export function sourceActions(caller: Caller, projectId: string, projectActions: ObjectAction[], projectDenies: ObjectAction[],
  source: ObjectRow | null, grants: ObjectAction[], denies: ObjectAction[]): ObjectAction[] {
  const catalogue = catalogueActions(caller, SOURCE_OBJECT, projectId);
  const inherited = onlyOwnerHandsOver(effectiveActions([...projectActions, ...catalogue], projectDenies), caller, null);
  if (!source) return inherited;
  const actions = onlyOwnerHandsOver(
    effectiveActions([...inherited, ...baseActions(caller, source), ...sharedOnItem(caller, grants), ...catalogue], [...projectDenies, ...denies]),
    caller,
    source
  );
  return hiddenWhenDisabled(source.status, actions);
}

// ── Powers decided apart from an item's actions ────────────────────────────────

/**
 * Who may take actions away on an item, and give them back (restrictions): its owner,
 * an org Owner/Admin (and the platform super admin), and the project's Admins (every
 * project permission there, the project's owner included).
 */
export function mayRestrict(who: { isItemOwner: boolean; userRole: string; projectPermissions: readonly string[] }): boolean {
  if (who.isItemOwner || isOrgAdmin({ userRole: who.userRole as Caller["userRole"] })) return true;
  return isProjectAdmin(who.projectPermissions);
}

/**
 * What someone may do to a project itself, restrictions applied (they are already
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
 * The old app-permission name for a level, so the platform and runtime keep
 * working until they read `level`: view → view, edit → edit, manage and owner → admin.
 */
export function legacyPermission(level: Level | null): "view" | "edit" | "admin" | null {
  if (!level) return null;
  if (level === "view") return "view";
  return level === "edit" ? "edit" : "admin";
}

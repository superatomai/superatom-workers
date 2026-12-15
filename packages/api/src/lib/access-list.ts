/**
 * Who can do what on one item (app, data source or project), for its Access panel:
 * everyone in its project (and anyone else it's shared with), each with their
 * actual actions, worked out by the same code that allows or refuses them, and
 * where they come from.
 */
import { and, eq, inArray } from "drizzle-orm";
import { apps, objectDenials, objectGrants, objects, organizations, projectMembers, rolePermissions, roles, userPermissionLimits, users } from "../db/schema";
import type { Database } from "../db";
import {
  GRAPH_OBJECT_TYPES, ITEM_SHAREABLE, PROGRAM_OBJECT, PROJECT_OBJECT, SOURCE_OBJECT, appActions, graphItemActions, isOwnedType, objectActions, programActions, sharedFreely, sourceActions, takenFrom,
  type AppAccess, type Caller, type ObjectAccess,
} from "./access";
import { isObjectAction, type ObjectAction } from "./object-policy";
import { publishedObjects } from "./access/records";
import { isAdminEverywhere, orgRoleOf, permissionsOf, type UserRoleKind } from "./permissions";
import { effectiveProjectRoleId, projectAdminRoleId, projectPermissionsOf, projectRolesById, type ProjectRole } from "./project-roles";

export type AccessEntry = {
  userId: string;
  name: string;
  email: string;
  orgRole: string;
  orgRoleName: string;
  signsIn: boolean;
  adminEverywhere: boolean;
  /** Owns the item's project: can do anything with it, no restriction applies (1 Dec). */
  ownsProject: boolean;
  inProject: boolean;
  /** Where their access comes from first; "none": in the project, but can't open it. */
  via: "owner" | "admin" | "role" | "share" | "none";
  roleName: string | null;
  /** What their org role, project role, ownership or a share with their role gives here (restrictions narrow this). */
  base: ObjectAction[];
  /** Their own share on it; null when none. */
  shared: ObjectAction[] | null;
  /** Restrictions on them here. */
  taken: ObjectAction[];
  /** Restrictions on their role here; what's shared with them by name stays. */
  takenFromRole: ObjectAction[];
  /** What they can actually do, as the API decides it. */
  actions: ObjectAction[];
  /** View comes only from "Available to everyone": switching it off takes their View away. */
  viewOnlyFromEveryone: boolean;
};

/** One person, with everything about them already loaded. */
export type PersonInput = {
  userId: string;
  name: string;
  email: string;
  userRole: UserRoleKind;
  roleId: string | null;
  orgRole: string;
  orgRoleName: string;
  orgPermissions: readonly string[];
  inProject: boolean;
  projectRole: ProjectRole | null;
  ownsProject: boolean;
  /** Shares and restrictions reaching them (on them, their org role, their project role, or everyone), on the item and on its project. */
  onItem: Reach;
  onProject: Reach;
  /** The item's shares with a role of theirs. */
  sharedWithRole: ObjectAction[];
  shared: ObjectAction[] | null;
  taken: ObjectAction[];
  takenFromRole: ObjectAction[];
};

export type Reach = { grants: ObjectAction[]; denies: ObjectAction[] };
const NOTHING: Reach = { grants: [], denies: [] };

/** The item, and the decision code for its kind (the one its routes use). `everyone: false`: as if not open to everyone. */
export type ListItem = Pick<ObjectAccess, "object" | "orgId" | "projectId"> & {
  decide: (caller: Caller, onItem: Reach, onProject: Reach, inScope: boolean, everyone?: boolean) => ObjectAction[];
};

/** An app: appActions, with its own and its project's shares together (as appAccess). */
export const appItem = (a: Pick<AppAccess, "app" | "orgId" | "object">, defaultAppId: string | null): ListItem => ({
  object: a.object,
  orgId: a.orgId,
  projectId: a.app.projectId,
  decide: (caller, item, project, inScope, everyone = true) =>
    appActions(caller, everyone ? a.app : { ...a.app, isDefault: false }, a.orgId, a.object,
      [...item.grants, ...project.grants], [...item.denies, ...project.denies], everyone ? defaultAppId : null, inScope),
});

/** A domain or concept: graphItemActions, with its own and its project's shares together (as an app). */
export const graphItem = (a: Pick<ObjectAccess, "object" | "orgId" | "projectId"> & { builtIn?: boolean; published?: boolean }): ListItem => ({
  ...a,
  decide: (caller, item, project, inScope) =>
    graphItemActions(caller, a.object, [...item.grants, ...project.grants], [...item.denies, ...project.denies], inScope, a.builtIn, a.published),
});

/** A program, as it is once published: what its owner's ticks are about. */
export const programItem = (a: Pick<ObjectAccess, "object" | "orgId" | "projectId">): ListItem => ({
  ...a,
  decide: (caller, item, _project, inScope) => (inScope ? programActions(caller, a.projectId, a.object, true, item.grants, item.denies) : []),
});

/** A project: objectActions on it. */
export const projectItem = (a: Pick<ObjectAccess, "object" | "orgId" | "projectId">): ListItem => ({
  ...a,
  decide: (caller, item, _project, inScope) => objectActions(caller, a.object, item.grants, item.denies, inScope),
});

/** A data source: its project's actions, then its own (sourceActions, as sourceAccess). */
export const sourceItem = (a: Pick<ObjectAccess, "object" | "orgId" | "projectId">, projectObject: ObjectAccess["object"]): ListItem => ({
  ...a,
  decide: (caller, item, project, inScope) => {
    if (!inScope) return [];
    const projectActions = objectActions(caller, projectObject, project.grants, project.denies, inScope);
    return sourceActions(caller, a.projectId, projectActions, project.denies, a.object, item.grants, item.denies);
  },
});

/** One person's entry, from the real decision code. Pure, for its tests. */
export function accessEntryFor(p: PersonInput, item: ListItem): AccessEntry {
  const adminEverywhere = isAdminEverywhere(p.orgRole);
  const signsIn = adminEverywhere || p.orgPermissions.includes("platform.access");
  const caller: Caller = {
    userId: p.userId,
    orgId: item.orgId,
    userRole: p.userRole,
    roleId: p.roleId,
    orgRole: p.orgRole,
    projectScope: null,
    permissions: [...p.orgPermissions],
    projectPermissions: new Map([[item.projectId, projectPermissionsOf({ orgRole: p.orgRole, orgPermissions: p.orgPermissions }, p.projectRole, p.ownsProject)]]),
    // The project's owner can do anything with everything in it (lib/access/rules.ts, rule 2).
    ...(p.ownsProject && p.orgPermissions.includes("platform.access") ? { ownsProjects: new Set([item.projectId]) } : {}),
  };
  const actions = item.decide(caller, p.onItem, p.onProject, p.inProject);
  // What they'd have without a share of their own, and with no restrictions.
  const base = item.decide(caller, { grants: p.sharedWithRole, denies: [] }, NOTHING, p.inProject);
  const withoutEveryone = item.decide(caller, p.onItem, p.onProject, p.inProject, false);
  const via: AccessEntry["via"] =
    item.object.ownerId === p.userId ? "owner" : adminEverywhere ? "admin" : base.includes("view") ? "role" : p.shared ? "share" : "none";
  return {
    userId: p.userId,
    name: p.name,
    email: p.email,
    orgRole: p.orgRole,
    orgRoleName: p.orgRoleName,
    signsIn,
    adminEverywhere,
    ownsProject: p.ownsProject && signsIn,
    inProject: p.inProject,
    via,
    // No project role (or can't sign in, so it's ignored) but still a base: the org's default app, open to everyone.
    roleName: via === "role" ? (p.ownsProject ? "Project owner" : ((signsIn && p.projectRole?.name) || "Everyone in this project")) : null,
    base,
    shared: p.shared,
    taken: p.taken,
    takenFromRole: p.takenFromRole,
    actions,
    viewOnlyFromEveryone: actions.includes("view") && !withoutEveryone.includes("view"),
  };
}

/** The list item for any shared object: a project, a data source, or an app. */
export async function itemFor(db: Database, target: Pick<ObjectAccess, "object" | "orgId" | "projectId">): Promise<(projectObject: ObjectAccess["object"]) => ListItem> {
  if (target.object.type === PROJECT_OBJECT) return () => projectItem(target);
  if (target.object.type === SOURCE_OBJECT) return (projectObject) => sourceItem(target, projectObject);
  if ((GRAPH_OBJECT_TYPES as readonly string[]).includes(target.object.type)) {
    const published = (await publishedObjects(db, [target.object.id])).has(target.object.id);
    return () => graphItem({ ...target, published });
  }
  if (target.object.type === PROGRAM_OBJECT) return () => programItem(target);
  const [[app], defaultAppId] = await Promise.all([
    db.select().from(apps).where(eq(apps.id, target.object.refId)).limit(1),
    defaultAppOf(db, target.orgId),
  ]);
  return () => appItem({ app, orgId: target.orgId, object: target.object }, defaultAppId);
}

/**
 * The most a share may give (lib/access/rules.ts, rule 6). To a person who signs in: on an
 * owned item or a data source, anything but delete and hand over; on a project, only what
 * their role gives. To a role: on an owned item, anything but delete and hand over; else
 * View. Someone who can't sign in, or everyone in the org: View only.
 * `takenFromRole`: what a restriction on their role takes, which a share with them gives back.
 * Null: the person isn't in the item's project.
 */
export async function shareCeiling(
  db: Database,
  target: Pick<ObjectAccess, "object" | "orgId" | "projectId">,
  principal: { type: string; id: string }
): Promise<{ actions: ObjectAction[]; roleName: string | null; takenFromRole: ObjectAction[] } | null> {
  const owned = isOwnedType(target.object.type);
  if (principal.type !== "user") {
    return { actions: owned && principal.type === "role" ? [...ITEM_SHAREABLE] : ["view"], roleName: null, takenFromRole: [] };
  }
  const entry = (await accessList(db, target, await itemFor(db, target))).find((e) => e.userId === principal.id);
  if (!entry || (!entry.inProject && entry.via !== "owner")) return null;
  const { roleName, takenFromRole } = entry;
  if (!entry.signsIn) return { actions: ["view"], roleName, takenFromRole };
  return { actions: sharedFreely(target.object.type) ? [...ITEM_SHAREABLE] : entry.base, roleName, takenFromRole };
}

/** The org's default app (open to everyone), for appItem. */
export async function defaultAppOf(db: Database, orgId: string): Promise<string | null> {
  const [org] = await db.select({ defaultAppId: organizations.defaultAppId }).from(organizations).where(eq(organizations.id, orgId)).limit(1);
  return org?.defaultAppId ?? null;
}

/**
 * Everyone in the item's project, plus anyone it's shared with or who owns it; the
 * owner first. `itemOf` builds the item once its project's row is read.
 */
export async function accessList(
  db: Database,
  ref: Pick<ObjectAccess, "object" | "orgId" | "projectId">,
  itemOf: (projectObject: ObjectAccess["object"]) => ListItem
): Promise<AccessEntry[]> {
  const [entries] = await entriesFor(db, ref, (projectObject) => [itemOf(projectObject)]);
  // Someone outside the project shows only if they own it or it's shared with them.
  const shown = entries.filter((e) => e.inProject || e.via === "owner" || e.shared);
  const rank = (e: AccessEntry) => (e.via === "owner" ? 0 : e.via === "admin" ? 1 : e.via === "none" ? 3 : 2);
  return shown.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

/**
 * One person's entry on each of `items` (all in `ref`'s project), from the same code
 * as accessList. Empty when they aren't an active user of the org.
 */
export async function personAccess(
  db: Database,
  ref: Pick<ObjectAccess, "object" | "orgId" | "projectId">,
  itemsOf: (projectObject: ObjectAccess["object"]) => ListItem[],
  userId: string
): Promise<AccessEntry[]> {
  return (await entriesFor(db, ref, itemsOf, userId)).map((perItem) => perItem[0]).filter((e): e is AccessEntry => !!e);
}

/** Every active person (or just `onlyUserId`) on each item, in the items' order. */
async function entriesFor(
  db: Database,
  ref: Pick<ObjectAccess, "object" | "orgId" | "projectId">,
  itemsOf: (projectObject: ObjectAccess["object"]) => ListItem[],
  onlyUserId?: string
): Promise<AccessEntry[][]> {
  const projectId = ref.projectId;
  const who = onlyUserId
    ? and(eq(users.orgId, ref.orgId), eq(users.isActive, true), eq(users.id, onlyUserId))
    : and(eq(users.orgId, ref.orgId), eq(users.isActive, true));
  const [people, members, [projectObject]] = await Promise.all([
    db.select({
      id: users.id, name: users.name, email: users.email, role: users.role, roleId: users.roleId,
      roleKey: roles.key, roleIsSystem: roles.isSystem, roleName: roles.name,
      projectScope: users.projectScope, allProjectsRoleId: users.allProjectsRoleId,
    }).from(users).leftJoin(roles, eq(roles.id, users.roleId)).where(who),
    db.select({ userId: projectMembers.userId, roleId: projectMembers.roleId }).from(projectMembers).where(eq(projectMembers.projectId, projectId)),
    db.select().from(objects).where(and(eq(objects.type, "project"), eq(objects.refId, projectId))).limit(1),
  ]);
  const items = itemsOf(projectObject ?? ref.object);
  const ids = people.map((p) => p.id);
  const customRoleIds = [...new Set(people.filter((p) => p.roleId && !p.roleIsSystem).map((p) => p.roleId!))];
  const objectIds = [...new Set([...items.map((i) => i.object.id), ...(projectObject ? [projectObject.id] : [])])];
  const [customPerms, limits, grants, denials, adminRoleId] = await Promise.all([
    customRoleIds.length ? db.select().from(rolePermissions).where(inArray(rolePermissions.roleId, customRoleIds)) : Promise.resolve([]),
    ids.length ? db.select().from(userPermissionLimits).where(inArray(userPermissionLimits.userId, ids)) : Promise.resolve([]),
    db.select().from(objectGrants).where(inArray(objectGrants.objectId, objectIds)),
    db.select().from(objectDenials).where(inArray(objectDenials.objectId, objectIds)),
    projectAdminRoleId(db),
  ]);
  const rowOf = new Map(members.map((m) => [m.userId, m.roleId]));
  const roleIdOf = (p: (typeof people)[number]) => effectiveProjectRoleId(rowOf.get(p.id) ?? null, p.projectScope, p.allProjectsRoleId);
  const projectRoles = await projectRolesById(db, [...new Set(people.map(roleIdOf).filter((id): id is string => !!id))]);

  const out: AccessEntry[][] = items.map(() => []);
  for (const p of people) {
    const orgRole = orgRoleOf(p);
    const orgPermissions = permissionsOf({
      role: p.role,
      roleKey: p.roleKey,
      roleIsSystem: p.roleIsSystem,
      customPermissions: customPerms.filter((r) => r.roleId === p.roleId).map((r) => r.permission),
      limits: limits.filter((l) => l.userId === p.id).map((l) => l.permission),
    });
    const projectRoleId = roleIdOf(p);
    // Theirs as in lib/access/records.ts principalsOf: an org Admin is an Admin in every project.
    const roleIds = [p.roleId, projectRoleId, orgRole === "admin" ? adminRoleId : null];
    const reaches = (r: { principalType: string; principalId: string }) =>
      (r.principalType === "user" && r.principalId === p.id) ||
      (r.principalType === "role" && roleIds.includes(r.principalId)) ||
      (r.principalType === "org" && r.principalId === ref.orgId);
    const actionsOf = (rows: { actions?: string[]; action?: string }[]) =>
      rows.flatMap((r) => (r.actions ?? (r.action ? [r.action] : []))).filter(isObjectAction);
    const ownOn = (objectId: string) => grants.find((g) => g.objectId === objectId && g.principalType === "user" && g.principalId === p.id);
    const deniesOn = (objectId: string) => denials.filter((d) => d.objectId === objectId && reaches(d));
    const reach = (objectId: string): Reach => ({
      grants: actionsOf(grants.filter((g) => g.objectId === objectId && reaches(g))),
      denies: takenFrom(deniesOn(objectId), ownOn(objectId)?.actions ?? []),
    });
    items.forEach((item, i) => {
      const own = ownOn(item.object.id);
      // The project's own entry: the item is the project, so nothing comes twice.
      const onProject = projectObject && projectObject.id !== item.object.id ? reach(projectObject.id) : NOTHING;
      out[i].push(accessEntryFor(
        {
          userId: p.id,
          name: p.name,
          email: p.email,
          userRole: p.role,
          roleId: p.roleId,
          orgRole,
          orgRoleName: p.roleName ?? orgRole,
          orgPermissions,
          inProject: orgRole === "owner" || p.projectScope !== "selected" || rowOf.has(p.id),
          projectRole: projectRoles.get(projectRoleId ?? "") ?? null,
          ownsProject: projectObject?.ownerId === p.id,
          onItem: reach(item.object.id),
          onProject,
          sharedWithRole: actionsOf(grants.filter((g) => g.objectId === item.object.id && g.principalType === "role" && reaches(g))),
          shared: own ? own.actions.filter(isObjectAction) : null,
          taken: actionsOf(deniesOn(item.object.id).filter((d) => d.principalType === "user")),
          takenFromRole: actionsOf(deniesOn(item.object.id).filter((d) => d.principalType !== "user")),
        },
        item
      ));
    });
  }
  return out;
}

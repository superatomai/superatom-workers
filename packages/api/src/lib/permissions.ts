/**
 * Organization roles and permissions.
 *
 * Code checks PERMISSIONS, never role names, so a custom role (a named set of
 * permissions) needs no new checks. The built-in roles' permissions are defined
 * here rather than in role_permissions, so they cannot drift between databases.
 *
 * `users.role` stays the coarse kind other services read (super_admin, org_admin,
 * member). The organization role is `users.role_id`: an Owner is an org_admin
 * whose role_id is the built-in `owner` role. See ROLES-IMPLEMENTATION.md.
 */
import { and, count, eq, isNull, ne } from "drizzle-orm";
import { rolePermissions, roles, userPermissionLimits, users } from "../db/schema";
import type { Database } from "../db";
import { logAccess } from "./access-log";
import { writeTogether } from "./write-together";
import type { BuiltInProjectRole } from "./project-roles";

/** Every permission needs this one: without signing in, a person only uses the apps shared with them. */
const SIGN_IN = "platform.access";
/** What lives inside a project (dashboards, data sources…) needs seeing the projects. */
const IN_A_PROJECT = "project.view";

/**
 * The same four actions on every kind of object. Viewing needs `viewNeeds`;
 * creating, editing and deleting need viewing.
 */
const crud = <R extends string>(resource: R, label: string, viewNeeds: string) =>
  [
    { key: `${resource}.view` as `${R}.view`, label: `View ${label}`, requires: [viewNeeds] },
    { key: `${resource}.create` as `${R}.create`, label: `Create ${label}`, requires: [`${resource}.view`] },
    { key: `${resource}.edit` as `${R}.edit`, label: `Edit ${label}`, requires: [`${resource}.view`] },
    { key: `${resource}.delete` as `${R}.delete`, label: `Delete ${label}`, requires: [`${resource}.view`] },
  ] as const;

/** Sharing one with others (within their own roles), as its own permission. */
const share = <R extends string>(resource: R, label: string) =>
  [{ key: `${resource}.share` as `${R}.share`, label: `Share ${label} with others`, requires: [`${resource}.view`] }] as const;

/**
 * An owned kind (dashboards, reports, chat agents, apps; 30 Nov, ownership first): a role only
 * decides who may create them. Whoever creates one owns it and can do everything with it;
 * anyone else gets access only when its owner shares it.
 */
const creates = <R extends string>(resource: R, label: string) =>
  [{ key: `${resource}.create` as `${R}.create`, label: `Create ${label} (they own what they create)`, requires: [IN_A_PROJECT] }] as const;

/**
 * Every permission a role can carry, as `resource.action`, grouped by module
 * with what each one allows: the list a role screen offers. Built-in roles take
 * theirs from BUILT_IN_ROLES below.
 *
 * Managing people (members.*) is here, so the Owner can give it deliberately,
 * but only the Owner can put it in a role or give such a role (routes/roles.ts,
 * routes/users.ts), and nobody acts on Admins, the Owner or themselves.
 *
 * Deliberately NOT here, and so never part of any role: managing admins and
 * roles, and the organization's settings and SSO. Those are fixed to the Owner
 * (and Admins, for org settings) in code (see FIXED below).
 *
 * `requires` lists what a permission needs to mean anything, one step only:
 * "Edit dashboards" needs "View dashboards", which needs "Open the project", which
 * needs "Sign in to the platform". `requirementsOf` follows the chain. A role
 * must hold everything its permissions require; the role screen ticks it for you.
 *
 * `level` says where a permission applies. `org`: across the organization, held
 * through the org role. `project`: inside one project, held through the person's
 * role in that project (lib/project-roles.ts).
 */
export const PERMISSION_CATALOGUE = [
  {
    module: "platform",
    label: "Platform",
    level: "org",
    permissions: [{ key: "platform.access", label: "Sign in to the platform", requires: [] }],
  },
  {
    module: "members",
    label: "Users",
    level: "org",
    permissions: [
      { key: "members.view", label: "See users' details: access configuration, external roles and access history", requires: [SIGN_IN] },
      { key: "members.history", label: "See the access log: who gave or took away whose access, and when", requires: [SIGN_IN] },
      { key: "members.create", label: "Add users", requires: ["members.view"] },
      { key: "members.edit", label: "Change users' name and email, deactivate and reactivate them", requires: ["members.view"] },
      // On the org Users page only: inside a project, managing its users is the project role's (project.users).
      { key: "members.assign", label: "Give users a role and choose their projects (from the organization's Users page)", requires: ["members.view"] },
      { key: "members.data_rules", label: "Set users' access configuration", requires: ["members.view"] },
      { key: "members.reset_password", label: "Reset users' passwords", requires: ["members.view"] },
    ],
  },
  {
    // Making and removing projects is the organization's; the project's own creator may also delete it.
    module: "projects",
    label: "Projects",
    level: "org",
    permissions: [
      { key: "project.create", label: "Create projects", requires: [SIGN_IN] },
      { key: "project.delete", label: "Delete projects", requires: [SIGN_IN] },
    ],
  },
  {
    module: "project",
    label: "This project",
    level: "project",
    permissions: [
      { key: "project.view", label: "Open the project", requires: [SIGN_IN] },
      { key: "project.edit", label: "Change the project's name, description and settings", requires: [IN_A_PROJECT] },
      { key: "project.users", label: "Manage this project's users and their roles in it", requires: [IN_A_PROJECT] },
      { key: "project.models", label: "Choose which AI model answers for each user", requires: [IN_A_PROJECT] },
    ],
  },
  // Data sources are shared resources: role-based, with sharing as its own permission. Writing SQL is
  // apart from viewing (as in Metabase, Looker): custom SQL can get around row and column rules.
  {
    module: "sources",
    label: "Data sources",
    level: "project",
    permissions: [
      ...crud("source", "data sources", IN_A_PROJECT),
      ...share("source", "data sources"),
      { key: "source.query", label: "Run SQL queries on data sources", requires: ["source.view"] },
    ],
  },
  // Owned kinds: a role only decides who creates them (access to each comes from its owner).
  { module: "dashboards", label: "Dashboards", level: "project", permissions: creates("dashboard", "dashboards") },
  {
    module: "reports",
    label: "Reports",
    level: "project",
    permissions: [
      ...creates("report", "reports"),
      // Emailing sends the data out of the platform, so it is its own permission.
      { key: "report.send", label: "Email reports (send now or on a schedule)", requires: [IN_A_PROJECT] },
    ],
  },
  { module: "agents", label: "Chat agents", level: "project", permissions: creates("agent", "chat agents") },
  { module: "apps", label: "Apps", level: "project", permissions: creates("app", "mobile apps") },
  {
    module: "model",
    label: "Data model",
    level: "project",
    permissions: [
      { key: "model.view", label: "See the data model (schema and semantic models)", requires: [IN_A_PROJECT] },
      { key: "model.edit", label: "Edit the data model", requires: ["model.view"] },
    ],
  },
  {
    module: "graph",
    label: "Knowledge graph",
    level: "project",
    permissions: [
      { key: "graph.view", label: "See the knowledge graph (domains and concepts)", requires: [IN_A_PROJECT] },
      // Domains and concepts are owned like dashboards (1 Dec): changing one comes from its owner's
      // share; publishing is the project's Admins' alone.
      { key: "domain.create", label: "Create domains (they own what they create)", requires: ["graph.view"] },
      { key: "concept.create", label: "Create concepts (they own what they create)", requires: ["graph.view"] },
      // The two built-in domains have no owner to share them: this role permission gives Edit on both.
      { key: "instructions.edit", label: "Write and edit the shared and default instructions", requires: ["graph.view"] },
      { key: "graph.export", label: "Export the knowledge graph", requires: ["graph.view"] },
      // Import creates what's new (owned by the importer) and changes only what they may edit.
      { key: "graph.import", label: "Import into the knowledge graph", requires: ["domain.create", "concept.create"] },
    ],
  },
  {
    module: "design",
    label: "Design system",
    level: "project",
    permissions: [
      { key: "design.view", label: "View the design system", requires: [IN_A_PROJECT] },
      { key: "design.edit", label: "Edit the design system", requires: ["design.view"] },
    ],
  },
  {
    module: "releases",
    label: "Programs and updates",
    level: "project",
    permissions: [
      // A program is anything built and versioned in the project: a dashboard, a workflow, a piece of UI.
      { key: "program.view", label: "View programs and their versions", requires: [IN_A_PROJECT] },
      { key: "program.publish", label: "Publish, unpublish and pin programs", requires: ["program.view"] },
      // Not whether they can open programs: who else may use each one. You must see the programs first.
      { key: "program.access", label: "Choose who may use each program: the assistant and each member", requires: ["program.view"] },
      // Passwords and keys programs use. Kept apart from publishing: writing a program and handing it a password are two things.
      { key: "program.secrets", label: "Save secrets and choose which programs may use them", requires: ["program.view"] },
      { key: "update.view", label: "View the project's engine updates", requires: [IN_A_PROJECT] },
      { key: "update.apply", label: "Update the project's engine servers", requires: ["update.view"] },
    ],
  },
  {
    module: "feedback",
    label: "Feedback",
    level: "project",
    permissions: [
      { key: "feedback.view", label: "View feedback", requires: [IN_A_PROJECT] },
      { key: "feedback.triage", label: "Set feedback resolutions", requires: ["feedback.view"] },
    ],
  },
  {
    // Organization-wide reports (a project is only a filter), so no project needed.
    module: "analytics",
    label: "Analytics",
    level: "org",
    permissions: [
      { key: "analytics.view", label: "See analytics, usage and checklist reports", requires: [SIGN_IN] },
      { key: "analytics.export", label: "Export analytics", requires: ["analytics.view"] },
    ],
  },
  {
    // Emails belong to the organization. One sent to a project's users also needs
    // that project; routes/emails.ts checks it, as it depends on the project picked.
    module: "emails",
    label: "Emails",
    level: "org",
    permissions: [
      { key: "email.view", label: "View organization emails", requires: [SIGN_IN] },
      { key: "email.send", label: "Write, schedule and send organization emails", requires: ["email.view"] },
    ],
  },
] as const;

/** Every permission a role can carry. */
export const PERMISSIONS = PERMISSION_CATALOGUE.flatMap((m) => m.permissions.map((p) => p.key));

export type Permission = (typeof PERMISSION_CATALOGUE)[number]["permissions"][number]["key"];

export type PermissionLevel = "org" | "project";
const permissionsAt = (level: PermissionLevel) =>
  PERMISSION_CATALOGUE.filter((m) => m.level === level).flatMap((m) => m.permissions.map((p) => p.key)) as Permission[];
/** Permissions held through the org role: across the organization. */
export const ORG_PERMISSIONS: readonly Permission[] = permissionsAt("org");
/** Permissions held through a person's role in one project. */
export const PROJECT_PERMISSIONS: readonly Permission[] = permissionsAt("project");

export type BuiltInRole = "owner" | "admin" | "member";

/**
 * What an Admin holds of the org permissions, written out on purpose rather than
 * "everything": an org permission added later goes to the Owner only, until
 * someone deliberately adds it here (or to ADMIN_WITHHELD). A test checks every
 * org permission is in one list or the other, so none is decided by accident.
 * In every project an Admin (like the Owner) is project Admin: lib/project-roles.ts.
 */
const ADMIN_PERMISSIONS: readonly Permission[] = [
  "platform.access",
  "members.view", "members.history", "members.create", "members.edit", "members.assign", "members.data_rules", "members.reset_password",
  "project.create", "project.delete",
  "analytics.view", "analytics.export",
  "email.view", "email.send",
];

/** Org permissions deliberately kept from Admins (the Owner's alone). None today. */
export const ADMIN_WITHHELD: readonly Permission[] = [];

/**
 * The org permissions each built-in org role holds. The Owner holds all of them;
 * an Admin holds ADMIN_PERMISSIONS; what else separates them is FIXED, below.
 * Members use the runtime only. One Admin can hold less: the Owner's per-person
 * limits (user_permission_limits). Inside projects: lib/project-roles.ts.
 */
export const BUILT_IN_ROLES: Record<BuiltInRole, readonly Permission[]> = {
  owner: ORG_PERMISSIONS,
  admin: ADMIN_PERMISSIONS,
  member: [],
};

/** The people powers: what a new Admin starts WITHOUT, until the Owner ticks them. */
export const PEOPLE_PERMISSIONS = PERMISSIONS.filter((p) => p.startsWith("members.")) as Permission[];

type CatalogueEntry = { key: string; label: string; requires: readonly string[] };
const ALL_PERMISSIONS = PERMISSION_CATALOGUE.flatMap((m): readonly CatalogueEntry[] => m.permissions);
const LABEL = new Map(ALL_PERMISSIONS.map((p) => [p.key, p.label]));
const REQUIRES = new Map(ALL_PERMISSIONS.map((p) => [p.key, p.requires]));

/**
 * Everything a permission needs, following the chain:
 * dashboard.edit → dashboard.view, project.view, platform.access.
 */
export function requirementsOf(permission: string): string[] {
  const found = new Set<string>();
  const visit = (key: string) => {
    for (const needed of REQUIRES.get(key) ?? []) {
      if (!found.has(needed)) {
        found.add(needed);
        visit(needed);
      }
    }
  };
  visit(permission);
  return [...found];
}

/**
 * Why a set of permissions is incomplete, or null. For example:
 * `"Edit dashboards" needs "View dashboards", "Open the project"`.
 *
 * `within`: only requirements at this level count. A project role is checked
 * within PROJECT_PERMISSIONS: signing in is its holder's org role's business.
 */
export function missingRequirements(held: readonly string[], within: readonly string[] = PERMISSIONS): string | null {
  const problems = held.flatMap((permission) => {
    const missing = requirementsOf(permission).filter((needed) => within.includes(needed) && !held.includes(needed));
    if (!missing.length) return [];
    const name = (key: string) => `"${LABEL.get(key) ?? key}"`;
    return [`${name(permission)} needs ${missing.map(name).join(", ")}`];
  });
  return problems.length ? problems.join("; ") : null;
}

/**
 * Only the permissions whose requirements are all held. A role saved before the
 * rules may hold one without what it needs: it grants nothing. `within`: as in
 * missingRequirements.
 */
export function withRequirementsMet(held: Permission[], within: readonly string[] = PERMISSIONS): Permission[] {
  return held.filter((permission) =>
    requirementsOf(permission).every((needed) => !within.includes(needed) || held.includes(needed as Permission))
  );
}

/** Roles that manage other members; only the Owner gives, changes or removes them. */
export const ADMIN_ROLES: readonly string[] = ["owner", "admin"];

/** An org Owner or Admin, or the platform super admin: Admin in every project, with no project role. */
export function isAdminEverywhere(orgRole: string | null | undefined): boolean {
  return orgRole === "super_admin" || ADMIN_ROLES.includes(orgRole ?? "");
}

/**
 * Powers fixed to the built-in roles in code, never part of any role. Each maps
 * to the org roles allowed (the platform super admin is always allowed).
 * Nobody may use any of them on themselves; routes/users.ts enforces that.
 */
export const FIXED = {
  /** Make, change or remove Admins and Owners, and set an Admin's limits. */
  manageAdmins: ["owner"],
  /** Create, edit and delete custom roles. */
  manageRoles: ["owner"],
  /** The organization's name, icon and landing app. */
  editOrg: ["owner", "admin"],
  /** SSO and sign-in rules. */
  orgSettings: ["owner"],
} as const satisfies Record<string, readonly BuiltInRole[]>;

export type FixedPower = keyof typeof FIXED;

/** Whether an org role (or the platform super admin) has a fixed power. */
export function hasFixedPower(orgRole: string | null | undefined, power: FixedPower): boolean {
  return orgRole === "super_admin" || (FIXED[power] as readonly string[]).includes(orgRole ?? "");
}

export type UserRoleKind = "super_admin" | "org_admin" | "member";

/**
 * A user's organization role: the key of their role row, or, when role_id is
 * empty, what `users.role` implies.
 */
export function orgRoleOf(user: { role: UserRoleKind; roleKey?: string | null }): string {
  if (user.role === "super_admin") return "super_admin";
  if (user.roleKey) return user.roleKey;
  return user.role === "org_admin" ? "admin" : "member";
}

/**
 * The org permissions a user holds (inside a project: lib/project-roles.ts). The
 * platform super admin holds all of them; a built-in role holds its list from
 * BUILT_IN_ROLES; a custom role holds its rows (passed in as `customPermissions`).
 */
export function permissionsOf(user: {
  role: UserRoleKind;
  roleKey?: string | null;
  roleIsSystem?: boolean | null;
  customPermissions?: readonly string[] | null;
  /** Per-person limits (user_permission_limits): removed, applied to Admins only. */
  limits?: readonly string[] | null;
}): Permission[] {
  if (user.role === "super_admin") return [...ORG_PERMISSIONS];
  const key = orgRoleOf(user);
  if (!user.roleKey || user.roleIsSystem) {
    const builtIn = [...(BUILT_IN_ROLES[key as BuiltInRole] ?? [])];
    // Limits only narrow an Admin; an Owner always holds everything.
    return key === "admin" && user.limits?.length ? withRequirementsMet(builtIn.filter((p) => !user.limits!.includes(p))) : builtIn;
  }
  // Only org permissions still in the catalogue: a permission renamed or retired
  // since the role was saved grants nothing, and project permissions come from
  // a project role.
  return withRequirementsMet((user.customPermissions ?? []).filter((p): p is Permission => (ORG_PERMISSIONS as readonly string[]).includes(p)));
}

/** The `users.role` value an organization role is stored with. */
export function roleKindFor(orgRole: BuiltInRole): "org_admin" | "member" {
  return orgRole === "member" ? "member" : "org_admin";
}

/**
 * Reads the organization role a request asks for: `member`, `admin`, `owner`, and
 * the old `org_admin` (read as `admin`). Anything else is null.
 */
export function parseOrgRole(value: unknown): BuiltInRole | null {
  if (value === "org_admin") return "admin";
  if (value === "member" || value === "admin" || value === "owner") return value;
  return null;
}

/** A role a request names, resolved: built-in (owner, admin, member) or one of the org's custom roles. */
export type ResolvedRole = {
  key: string;
  id: string | null;
  /** The users.role it is stored with: org_admin for Owner and Admin, member for everything else. */
  kind: "org_admin" | "member";
  isSystem: boolean;
  permissions: Permission[];
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The role a request names: a built-in key (owner, admin, member, or the old
 * org_admin), or a custom role of this org by its key or id. Null when there is
 * no such role. A custom role is stored with users.role = member, so services
 * that only know the old kinds treat its holders as members; what they may do
 * on top comes from its permissions.
 */
export async function resolveRole(db: Database, orgId: string, value: unknown): Promise<ResolvedRole | null> {
  const builtIn = parseOrgRole(value);
  if (builtIn) {
    return {
      key: builtIn,
      id: await builtInRoleId(db, builtIn),
      kind: roleKindFor(builtIn),
      isSystem: true,
      permissions: [...BUILT_IN_ROLES[builtIn]],
    };
  }
  if (typeof value !== "string" || !value) return null;
  const [row] = await db
    .select({ id: roles.id, key: roles.key })
    .from(roles)
    .where(and(eq(roles.orgId, orgId), eq(roles.scope, "org"), eq(roles.isSystem, false), UUID_RE.test(value) ? eq(roles.id, value) : eq(roles.key, value)))
    .limit(1);
  if (!row) return null;
  const custom = (await db.select({ p: rolePermissions.permission }).from(rolePermissions).where(eq(rolePermissions.roleId, row.id))).map((r) => r.p);
  return {
    key: row.key,
    id: row.id,
    kind: "member",
    isSystem: false,
    permissions: permissionsOf({ role: "member", roleKey: row.key, roleIsSystem: false, customPermissions: custom }),
  };
}

/**
 * Whether someone holding `held` may give a role, or take it away: only when
 * they hold every permission it carries, so no one can hand out (or strip) more
 * than they have themselves.
 */
export function mayGrantRole(held: readonly string[], role: { permissions: readonly string[] }): boolean {
  return role.permissions.every((p) => held.includes(p));
}

/** The id of a built-in role's row; null when the migration has not added it yet. */
export async function builtInRoleId(db: Database, key: BuiltInRole | BuiltInProjectRole): Promise<string | null> {
  const [row] = await db
    .select({ id: roles.id })
    .from(roles)
    .where(and(isNull(roles.orgId), eq(roles.key, key)))
    .limit(1);
  return row?.id ?? null;
}

/**
 * A user's organization role and permissions, for code that has a user row but
 * did not come through authMiddleware (the login response).
 */
export async function roleAndPermissions(
  db: Database,
  user: { id?: string; role: UserRoleKind; roleId?: string | null }
): Promise<{ orgRole: string; permissions: Permission[] }> {
  let roleKey: string | null = null;
  let roleIsSystem: boolean | null = null;
  let customPermissions: string[] | null = null;
  if (user.roleId) {
    const [row] = await db
      .select({ key: roles.key, isSystem: roles.isSystem })
      .from(roles)
      .where(eq(roles.id, user.roleId))
      .limit(1);
    roleKey = row?.key ?? null;
    roleIsSystem = row?.isSystem ?? null;
    if (row && !row.isSystem) {
      customPermissions = (
        await db.select({ p: rolePermissions.permission }).from(rolePermissions).where(eq(rolePermissions.roleId, user.roleId))
      ).map((r) => r.p);
    }
  }
  const limits = user.id && orgRoleOf({ role: user.role, roleKey }) === "admin" ? await limitsOf(db, user.id) : [];
  const resolved = { role: user.role, roleKey, roleIsSystem, customPermissions, limits };
  return { orgRole: orgRoleOf(resolved), permissions: permissionsOf(resolved) };
}

/** One person's limits: the permissions their role carries that they do not get. */
export async function limitsOf(db: Database, userId: string): Promise<string[]> {
  return (await db.select({ p: userPermissionLimits.permission }).from(userPermissionLimits).where(eq(userPermissionLimits.userId, userId))).map(
    (r) => r.p
  );
}

/**
 * Sets one Admin's limits to exactly `limits` (permissions they do not get).
 * Only ever narrows: every entry must be a permission the Admin role carries.
 */
export async function setLimits(db: Database, userId: string, limits: readonly string[], setBy: string | null): Promise<void> {
  await writeTogether(db, [
    db.delete(userPermissionLimits).where(eq(userPermissionLimits.userId, userId)),
    limits.length > 0 &&
      db.insert(userPermissionLimits).values(limits.map((permission) => ({ userId, permission, createdBy: setBy }))),
  ]);
}

/** How many active Owners an organization has, leaving one user out (the one being changed). */
export async function activeOwnersExcept(db: Database, orgId: string, exceptUserId: string): Promise<number> {
  const ownerId = await builtInRoleId(db, "owner");
  if (!ownerId) return 0;
  const [row] = await db
    .select({ n: count() })
    .from(users)
    .where(and(eq(users.orgId, orgId), eq(users.roleId, ownerId), eq(users.isActive, true), ne(users.id, exceptUserId)));
  return Number(row?.n ?? 0);
}

/** Records a change of a user's organization role in the access log (a new member: fromRole null). */
export async function recordRoleChange(
  db: Database,
  change: { orgId: string; userId: string; changedBy: string | null; fromRole: string | null; toRole: string | null }
): Promise<void> {
  await logAccess(db, {
    orgId: change.orgId,
    actorId: change.changedBy,
    action: change.fromRole === null ? "member.added" : "member.role_changed",
    target: { type: "user", id: change.userId },
    subjectId: change.userId,
    before: change.fromRole === null ? null : { role: change.fromRole },
    after: { role: change.toRole },
  });
}

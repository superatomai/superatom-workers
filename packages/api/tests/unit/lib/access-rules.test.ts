import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { appActions, isOrgAdmin, isProjectAdmin, legacyPermission, mayRestrict, objectActions, projectPowers, sharedFreely, signsIn, sourceActions, takenFrom, type Caller } from "../../../src/lib/access/rules";
import { beyondCeiling } from "../../../src/routes/permissions";
import { BUILTIN_ACTIONS, OBJECT_ACTIONS, type ObjectAction } from "../../../src/lib/object-policy";
import { PROJECT_PERMISSIONS, isAdminEverywhere, requirementsOf } from "../../../src/lib/permissions";
import { can } from "../../../src/lib/access";
import { BUILT_IN_PROJECT_ROLES } from "../../../src/lib/project-roles";

describe("legacy sharing compatibility", () => {
  it("returns the old permission names for built-in levels", () => {
    assert.equal(legacyPermission("view"), "view");
    assert.equal(legacyPermission("edit"), "edit");
    assert.equal(legacyPermission("manage"), "admin");
    assert.equal(legacyPermission(null), null);
  });
});

// ── The rules for one app ────────────────────────────────────────────────────
const ORG = "org-a";
const member: Caller = { userId: "u-member", orgId: ORG, userRole: "member", roleId: "r-member", permissions: [] };
const admin: Caller = { userId: "u-admin", orgId: ORG, userRole: "org_admin", roleId: "r-admin", permissions: [] };
const superAdmin: Caller = { userId: "u-super", orgId: null, userRole: "super_admin", roleId: null, permissions: [] };
const withPermissions = (permissions: string[]): Caller => ({ ...member, permissions });

const app = (over: Partial<{ id: string; type: string; isDefault: boolean }> = {}) =>
  ({ id: "app-1", type: "dashboard", isDefault: false, ...over }) as Parameters<typeof appActions>[1];
const object = (over: Partial<{ ownerId: string | null; status: string; orgId: string; type: string }> = {}) =>
  ({ ownerId: "u-someone", status: "active", orgId: ORG, type: "dashboard", ...over }) as Parameters<typeof appActions>[3];

/** The caller's actions on one dashboard, with the options a test cares about. */
const on = (
  caller: Caller,
  opts: { grants?: ObjectAction[]; denies?: ObjectAction[]; isDefault?: boolean; orgDefault?: string | null; ownerId?: string | null; status?: string; appOrg?: string; inScope?: boolean; type?: string } = {}
) =>
  appActions(
    caller,
    app({ isDefault: opts.isDefault ?? false, type: opts.type ?? "dashboard" }),
    opts.appOrg ?? ORG,
    // `ownerId: null` means nobody owns it, so only a missing key falls back to someone else.
    object({ ownerId: "ownerId" in opts ? (opts.ownerId ?? null) : "u-someone", status: opts.status ?? "active", type: opts.type ?? "dashboard" }),
    opts.grants ?? [],
    opts.denies ?? [],
    opts.orgDefault ?? null,
    opts.inScope ?? true
  );
const ALL = [...OBJECT_ACTIONS];
/** Everything but transferring ownership, which is the owner's alone. */
const ALL_BUT_HANDOVER = OBJECT_ACTIONS.filter((a) => a !== "handover");
/** What an Admin gets on someone else's item: everything but delete and transfer (the owner's alone). */
const ADMIN_ON_ITEM = OBJECT_ACTIONS.filter((a) => a !== "delete" && a !== "handover");

describe("appActions: who can do what on one app", () => {
  it("gives an org Owner or Admin everything on someone else's item but deleting and transferring it", () => {
    assert.deepEqual(on(admin), ADMIN_ON_ITEM);
  });

  it("lets an org Owner or Admin delete an item nobody owns any more", () => {
    assert.deepEqual(on(admin, { ownerId: null }), ALL);
  });

  it("gives the platform super admin the same as an org Admin, in any org", () => {
    assert.deepEqual(on(superAdmin, { appOrg: "org-b" }), ADMIN_ON_ITEM);
  });

  it("gives nothing on another organization's app, whatever is granted", () => {
    assert.deepEqual(on(member, { appOrg: "org-b", grants: [...BUILTIN_ACTIONS.manage], isDefault: true }), []);
    assert.deepEqual(on(admin, { appOrg: "org-b" }), []);
  });

  it("gives nothing outside the caller's project scope, whatever else applies", () => {
    assert.deepEqual(on(member, { inScope: false, grants: [...BUILTIN_ACTIONS.manage] }), []);
    assert.deepEqual(on(member, { inScope: false, ownerId: "u-member" }), []);
    assert.deepEqual(on(member, { inScope: false, isDefault: true }), []);
  });

  it("limits a scoped Admin too: outside their projects they have nothing", () => {
    assert.deepEqual(on(admin, { inScope: false }), []);
    assert.deepEqual(on(admin, { inScope: true }), ADMIN_ON_ITEM);
  });

  it("gives a member nothing without an owner, a grant, a permission or a default", () => {
    assert.deepEqual(on(member), []);
  });

  it("gives the owner every action, handing it over included", () => {
    assert.deepEqual(on(member, { ownerId: "u-member" }), ALL);
  });

  it("lets only the owner transfer it: never a grant, even one carrying hand-over", () => {
    assert.ok(!on(member, { grants: [...OBJECT_ACTIONS] }).includes("handover"));
    assert.ok(!on(admin, { grants: [...OBJECT_ACTIONS] }).includes("handover"));
    assert.ok(on(admin, { ownerId: "u-admin" }).includes("handover"));
  });

  it("a share gives someone who can't sign in View, never more", () => {
    assert.deepEqual(on(member, { grants: [...BUILTIN_ACTIONS.view] }), ["view"]);
    assert.deepEqual(on(member, { grants: [...BUILTIN_ACTIONS.manage] }), ["view"]);
    assert.deepEqual(on(member, { grants: ["edit"] }), []); // without View, nothing
  });

  it("a share gives someone who signs in what the owner ticked, whatever their role, but never delete", () => {
    const signsIn = withPermissions(["platform.access"]);
    assert.deepEqual(on(signsIn, { grants: [...BUILTIN_ACTIONS.view] }), ["view"]);
    assert.deepEqual(on(signsIn, { grants: [...BUILTIN_ACTIONS.manage] }), ["view", "create", "edit", "share", "disable"]);
  });

  it("gives view on an app open to everyone, and on the org's landing app", () => {
    assert.deepEqual(on(member, { isDefault: true }), ["view"]);
    assert.deepEqual(on(member, { orgDefault: "app-1" }), ["view"]);
  });

  it("a share can't raise an app open to everyone above what the role gives", () => {
    assert.deepEqual(on(member, { isDefault: true, grants: [...BUILTIN_ACTIONS.manage] }), ["view"]);
  });

  it("hides a disabled app from anyone who cannot share or disable it", () => {
    assert.deepEqual(on(member, { status: "disabled", grants: [...BUILTIN_ACTIONS.edit] }), []);
    assert.deepEqual(on(member, { status: "disabled", isDefault: true }), []);
  });

  it("keeps a disabled app for those shared share or disable, its owner and admins", () => {
    assert.deepEqual(on(withPermissions(["platform.access"]), { status: "disabled", grants: ["view", "share"] }), ["view", "share"]);
    assert.deepEqual(on(member, { status: "disabled", grants: [...BUILTIN_ACTIONS.manage] }), []); // can't sign in: View only, so not a manager
    assert.deepEqual(on(member, { status: "disabled", ownerId: "u-member" }), ALL);
    assert.deepEqual(on(admin, { status: "disabled" }), ADMIN_ON_ITEM);
  });
});

describe("appActions: the caller's role in the app's project", () => {
  const inProject = (permissions: readonly string[]): Caller => ({ ...member, projectPermissions: new Map([["p-1", permissions]]) });
  const onInProject = (caller: Caller) =>
    appActions(caller, { ...app(), projectId: "p-1" } as Parameters<typeof appActions>[1], ORG, object(), [], [], null, true);

  it("lets the project's Admin manage its items: all but delete and hand over (the owner's)", () => {
    assert.deepEqual(onInProject(inProject(PROJECT_PERMISSIONS)), ADMIN_ON_ITEM);
  });

  it("gives a Viewer nothing on someone else's item until it's shared with them", () => {
    assert.deepEqual(onInProject(inProject(BUILT_IN_PROJECT_ROLES.project_viewer)), []);
  });

  it("a custom role with every dashboard permission still gives nothing on someone else's dashboard (ownership first)", () => {
    const manager = ["project.view", "dashboard.view", "dashboard.edit", "dashboard.share", "dashboard.disable"];
    assert.deepEqual(onInProject(inProject(manager)), []);
  });
});

describe("share and disable in the catalogue", () => {
  it("only data sources keep Share as a permission (needing View); owned kinds have only Create", () => {
    assert.ok(PROJECT_PERMISSIONS.includes("source.share" as never));
    assert.ok(requirementsOf("source.share").includes("source.view"));
    assert.ok(BUILT_IN_PROJECT_ROLES.project_admin.includes("source.share" as never));
    assert.ok(!BUILT_IN_PROJECT_ROLES.project_viewer.includes("source.share" as never));
    for (const p of ["dashboard.share", "dashboard.disable", "report.share", "agent.disable", "app.share"]) assert.ok(!PROJECT_PERMISSIONS.includes(p as never), p);
  });
});

describe("mayRestrict: who takes actions away on an item (and gives them back)", () => {
  const who = (over: Partial<Parameters<typeof mayRestrict>[0]> = {}) => mayRestrict({ isItemOwner: false, userRole: "member", projectPermissions: [], ...over });

  it("its owner, an org Owner or Admin, the platform super admin", () => {
    assert.ok(who({ isItemOwner: true }));
    assert.ok(who({ userRole: "org_admin" }));
    assert.ok(who({ userRole: "super_admin" }));
  });

  it("the project's Admins (every project permission there)", () => {
    assert.ok(who({ projectPermissions: BUILT_IN_PROJECT_ROLES.project_admin }));
  });

  it("not a Viewer, or a custom role short of Admin, even one that can share", () => {
    assert.ok(!who());
    assert.ok(!who({ projectPermissions: BUILT_IN_PROJECT_ROLES.project_viewer }));
    assert.ok(!who({ projectPermissions: ["project.view", "dashboard.view", "dashboard.share"] }));
  });
});

describe("appActions: role permissions don't open someone else's item", () => {
  it("dashboard or chat agent permissions give nothing on an item someone else owns", () => {
    assert.deepEqual(on(withPermissions(["dashboard.view", "dashboard.edit"])), []);
    assert.deepEqual(on(withPermissions(["agent.view"]), { type: "chat_agent" }), []);
  });

  it("only a share opens it: the role's permissions add nothing to what was shared", () => {
    assert.deepEqual(on(withPermissions(["platform.access", "dashboard.view", "dashboard.delete"]), { grants: ["view", "edit"] }), ["view", "edit"]);
  });

  it("a share can never give delete or hand over", () => {
    const actions = on(withPermissions(["platform.access"]), { grants: [...OBJECT_ACTIONS] });
    for (const a of ["delete", "handover"] as const) assert.equal(actions.includes(a), false, a);
  });
});

describe("appActions: deny rules", () => {
  it("a deny beats a share", () => {
    assert.deepEqual(on(member, { grants: [...BUILTIN_ACTIONS.view], denies: ["view"] }), []);
  });

  it("a deny beats a share's other actions", () => {
    assert.deepEqual(on(withPermissions(["platform.access"]), { grants: ["view", "edit"], denies: ["edit"] }), ["view"]);
  });

  it("a deny beats an Admin", () => {
    assert.equal(on(admin, { denies: ["edit"] }).includes("edit"), false);
  });

  it("no deny touches its own owner", () => {
    assert.deepEqual(on(member, { ownerId: "u-member", denies: ["share", "view"] }), ALL);
  });

  it("denying view takes everything away, even from an Admin", () => {
    assert.deepEqual(on(admin, { denies: ["view"] }), []);
    assert.deepEqual(on(member, { grants: [...BUILTIN_ACTIONS.manage], denies: ["view"] }), []);
  });

  it("a deny on an action someone never had changes nothing", () => {
    assert.deepEqual(on(member, { grants: ["view"], denies: ["delete"] }), ["view"]);
  });
});

// ── Projects and data sources ───────────────────────────────────────────────
const project = (over: Partial<{ ownerId: string | null; status: string; orgId: string }> = {}) =>
  ({ ownerId: "u-someone", status: "active", orgId: ORG, type: "project", ...over }) as Parameters<typeof objectActions>[1];
const source = (over: Partial<{ ownerId: string | null; status: string }> = {}) =>
  ({ ownerId: null, status: "active", orgId: ORG, type: "source", ...over }) as Parameters<typeof objectActions>[1];

describe("objectActions: projects and data sources", () => {
  it("gives the owner everything; an Admin and the super admin everything but transferring it", () => {
    assert.deepEqual(objectActions(member, project({ ownerId: "u-member" }), [], [], true), ALL);
    assert.deepEqual(objectActions(admin, project(), [], [], true), ALL_BUT_HANDOVER);
    assert.deepEqual(objectActions(superAdmin, project({ orgId: "org-b" }), [], [], true), ALL_BUT_HANDOVER);
  });

  it("lets an Admin give a first owner to a data source nobody owns yet (made in the engine)", () => {
    assert.ok(objectActions(admin, source(), [], [], true).includes("handover"));
    assert.ok(!objectActions(admin, source({ ownerId: "u-someone" }), [], [], true).includes("handover"));
    assert.ok(!objectActions(member, source(), [...OBJECT_ACTIONS], [], true).includes("handover"));
  });

  it("gives nothing outside the org or the caller's project scope", () => {
    assert.deepEqual(objectActions(member, project({ orgId: "org-b" }), [...BUILTIN_ACTIONS.manage], [], true), []);
    assert.deepEqual(objectActions(admin, project(), [], [], false), []);
  });

  it("a share on a project gives at most View to someone who can't sign in, nothing beyond the role to others", () => {
    assert.deepEqual(objectActions(member, project(), [...BUILTIN_ACTIONS.manage], [], true), ["view"]);
    assert.deepEqual(objectActions(withPermissions(["platform.access", "project.view"]), project(), [...BUILTIN_ACTIONS.manage], [], true), ["view"]);
  });

  it("project.create does not let someone create things inside an existing project", () => {
    const actions = objectActions(withPermissions(["project.view", "project.create"]), project(), [], [], true);
    assert.deepEqual(actions, ["view"]);
  });

  it("gives a data source the role's source permissions", () => {
    assert.deepEqual(objectActions(withPermissions(["source.view", "source.edit"]), source(), [], [], true), ["view", "edit"]);
  });

  it("a deny on a project or source beats everything, an Admin included", () => {
    assert.deepEqual(objectActions(admin, project(), [], ["view"], true), []);
    assert.equal(objectActions(admin, source(), [], ["delete"], true).includes("delete"), false);
  });

  it("no deny touches the project's own owner", () => {
    assert.deepEqual(objectActions(member, project({ ownerId: "u-member" }), [], ["view"], true), ALL);
  });

  it("hides a disabled source from those who cannot share or disable it", () => {
    assert.deepEqual(objectActions(member, source({ status: "disabled" }), [...BUILTIN_ACTIONS.edit], [], true), []);
    assert.deepEqual(objectActions(withPermissions(["platform.access", "source.view", "source.share"]), source({ status: "disabled" }), [], [], true), ["view", "share"]);
  });
});

describe("projectPowers: renaming or deleting a project itself", () => {
  const someone = { userId: "u1", permissions: [] as string[] };
  const holder = { userId: "u1", permissions: ["project.edit", "project.delete"] };
  const project = (actions: readonly ObjectAction[], ownerId: string | null = "u9") => ({ actions, ownerId });

  it("lets a shared Manager rename the project, but not delete it", () => {
    assert.deepEqual(projectPowers(project(BUILTIN_ACTIONS.manage), someone), { canRename: true, canDelete: false });
  });

  it("lets a shared Editor do neither", () => {
    assert.deepEqual(projectPowers(project(BUILTIN_ACTIONS.edit), someone), { canRename: false, canDelete: false });
  });

  it("lets the project's owner delete it", () => {
    assert.equal(projectPowers(project(OBJECT_ACTIONS, "u1"), someone).canDelete, true);
  });

  it("lets project.edit and project.delete rename and delete", () => {
    assert.deepEqual(projectPowers(project(["view", "edit", "delete"]), holder), { canRename: true, canDelete: true });
  });

  it("follows a deny rule over the permission", () => {
    assert.deepEqual(projectPowers(project(["view"]), holder), { canRename: false, canDelete: false });
  });

  it("gives nothing without access, and never treats a missing owner as the caller", () => {
    assert.deepEqual(projectPowers(null, someone), { canRename: false, canDelete: false });
    assert.equal(projectPowers(project(OBJECT_ACTIONS, null), someone).canDelete, false);
  });
});

// ── Who someone is: the checks every rule shares ──────────────────────────────
describe("who someone is", () => {
  it("isOrgAdmin: org Owners and Admins (org_admin) and the super admin, nobody else", () => {
    assert.equal(isOrgAdmin(admin), true);
    assert.equal(isOrgAdmin(superAdmin), true);
    assert.equal(isOrgAdmin(member), false);
  });

  it("signsIn: an Owner/Admin always; anyone else only with platform.access", () => {
    assert.equal(signsIn(admin), true);
    assert.equal(signsIn(withPermissions(["platform.access"])), true);
    assert.equal(signsIn(member), false);
  });

  it("isProjectAdmin: every project permission there, and nothing less", () => {
    assert.equal(isProjectAdmin(PROJECT_PERMISSIONS), true);
    assert.equal(isProjectAdmin(PROJECT_PERMISSIONS.slice(1)), false);
    assert.equal(isProjectAdmin([]), false);
  });

  it("isAdminEverywhere: org Owner, Admin and the super admin; never a member or custom role", () => {
    for (const role of ["owner", "admin", "super_admin"]) assert.equal(isAdminEverywhere(role), true, role);
    for (const role of ["member", "analyst", "", null, undefined]) assert.equal(isAdminEverywhere(role), false, String(role));
  });
});

// ── Data sources ──────────────────────────────────────────────────────────────
describe("data source actions", () => {
  const PROJECT = "p-1";
  const signedIn = (projectPermissions: string[]): Caller => ({
    ...withPermissions(["platform.access"]), projectPermissions: new Map([[PROJECT, projectPermissions]]),
  });
  const source = (over: Partial<{ ownerId: string | null; status: string }> = {}) =>
    ({ ownerId: null, status: "active", orgId: ORG, type: "source", projectId: PROJECT, ...over }) as Parameters<typeof sourceActions>[4] & object;

  it("with no row of its own, takes the project's actions minus its restrictions, never hand over", () => {
    const caller = signedIn(["source.view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view", "edit", "handover"], ["edit"], null, [], []), ["view"]);
  });

  it("a share gives what was ticked, beyond the role: a Viewer shared Edit can edit", () => {
    const caller = signedIn(["source.view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view"], [], source(), ["view", "edit", "share"], []), ["view", "edit", "share"]);
  });

  it("a share never gives delete or hand over (those come from the role or owning it)", () => {
    const caller = signedIn(["source.view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view"], [], source(), ["view", "delete", "handover"], []), ["view"]);
  });

  it("someone who can't sign in gets View only from a share", () => {
    const runtime: Caller = { ...member, projectPermissions: new Map([[PROJECT, []]]) };
    assert.deepEqual(sourceActions(runtime, PROJECT, [], [], source(), ["view", "edit"], []), ["view"]);
  });

  it("a restriction on the project or the source takes a shared action away", () => {
    const caller = signedIn(["source.view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view"], [], source(), ["view", "edit"], ["edit"]), ["view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view"], ["edit"], source(), ["view", "edit"], []), ["view"]);
  });

  it("a disabled source only for those who can share or disable it", () => {
    const caller = signedIn(["source.view"]);
    assert.deepEqual(sourceActions(caller, PROJECT, ["view"], [], source({ status: "disabled" }), [], []), []);
    assert.ok(sourceActions(admin, PROJECT, ["view"], [], source({ status: "disabled" }), [], []).includes("disable"));
  });

  it("sharedFreely: owned items and data sources, never a project", () => {
    for (const type of ["dashboard", "report", "chat_agent", "app", "domain", "concept", "source"]) assert.equal(sharedFreely(type), true, type);
    assert.equal(sharedFreely("project"), false);
  });
});

describe("beyondCeiling: why a share asks for too much", () => {
  it("owned item: delete is its owner's; anything else to everyone is View only", () => {
    assert.match(beyondCeiling("dashboard", "user", ["delete"], null), /Only its owner can delete it/);
    assert.match(beyondCeiling("dashboard", "org", ["edit"], null), /View only/);
  });

  it("data source: a person can't be given delete; a role or everyone gets View only", () => {
    assert.match(beyondCeiling("source", "user", ["delete"], "Viewer"), /Delete comes only from their role/);
    assert.match(beyondCeiling("source", "role", ["edit"], null), /gives View only/);
  });

  it("project: no more than their role", () => {
    assert.match(beyondCeiling("project", "user", ["edit"], "Viewer"), /Their role here \(Viewer\) doesn't allow edit/);
  });
});

describe("takenFrom: the person comes before their role", () => {
  const onRole = { principalType: "role", action: "edit" };
  const onThem = { principalType: "user", action: "edit" };

  it("a restriction on their role, or on everyone, takes it from them", () => {
    assert.deepEqual(takenFrom([onRole, { principalType: "org", action: "share" }], []), ["edit", "share"]);
  });
  it("shared with them by name, they keep that, and only that", () => {
    assert.deepEqual(takenFrom([onRole, { principalType: "role", action: "share" }], ["view", "edit"]), ["share"]);
  });
  it("a restriction on them takes it, whatever was shared with them", () => {
    assert.deepEqual(takenFrom([onRole, onThem], ["view", "edit"]), ["edit"]);
  });
});

describe("can", () => {
  it("is true only when the item was found and its actions include the one asked", () => {
    assert.equal(can({ actions: ["view", "edit"] }, "edit"), true);
    assert.equal(can({ actions: ["view"] }, "edit"), false);
    assert.equal(can(null, "view"), false);
    assert.equal(can(undefined, "view"), false);
  });
});

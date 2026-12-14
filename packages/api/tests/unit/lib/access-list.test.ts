import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { accessEntryFor, appItem, graphItem, projectItem, sourceItem, type PersonInput, type Reach } from "../../../src/lib/access-list";
import { ORG_PERMISSIONS } from "../../../src/lib/permissions";
import { BUILTIN_ACTIONS, OBJECT_ACTIONS, type ObjectAction } from "../../../src/lib/object-policy";

const ORG = "org-a";
const object = (over: Record<string, unknown>) => ({ id: "o-1", ownerId: "u-owner", status: "active", orgId: ORG, projectId: "p-1", type: "dashboard", ...over }) as never;
const app = appItem(
  { app: { id: "app-1", type: "dashboard", isDefault: false, projectId: "p-1" }, orgId: ORG, object: object({}) } as never,
  null
);
const projectObject = object({ id: "o-p", type: "project", ownerId: "u-powner" });
const source = sourceItem({ object: object({ id: "o-s", type: "source", ownerId: null }), orgId: ORG, projectId: "p-1" }, projectObject);
const project = projectItem({ object: projectObject, orgId: ORG, projectId: "p-1" });

const role = (key: string, name: string, permissions: string[] = []) => ({ id: key, key, name, isSystem: key.startsWith("project_"), permissions });
const on = (grants: ObjectAction[] = [], denies: ObjectAction[] = []): Reach => ({ grants, denies });
const person = (over: Partial<PersonInput>): PersonInput => ({
  userId: "u-x",
  name: "X",
  email: "x@x.com",
  userRole: "member",
  roleId: "r-analyst",
  orgRole: "analyst",
  orgRoleName: "Analyst",
  orgPermissions: ["platform.access"],
  inProject: true,
  projectRole: null,
  ownsProject: false,
  onItem: on(),
  onProject: on(),
  sharedWithRole: [],
  shared: null,
  taken: [],
  takenFromRole: [],
  ...over,
});
const entry = (over: Partial<PersonInput>, item = app) => accessEntryFor(person(over), item);

describe("accessEntryFor: one person's row in an item's Access panel", () => {
  it("the item's owner: everything, via owner", () => {
    const e = entry({ userId: "u-owner" });
    assert.equal(e.via, "owner");
    assert.deepEqual(e.actions, [...OBJECT_ACTIONS]);
  });

  it("an org Admin: everything but deleting and transferring someone else's item, via admin", () => {
    const e = entry({ userRole: "org_admin", orgRole: "admin", orgPermissions: [...ORG_PERMISSIONS] });
    assert.equal(e.via, "admin");
    assert.ok(e.actions.includes("share") && !e.actions.includes("delete") && !e.actions.includes("handover"));
  });

  it("a project Admin: everything but delete and transfer, via their role, named", () => {
    const e = entry({ projectRole: role("project_admin", "Admin") });
    assert.equal(e.via, "role");
    assert.equal(e.roleName, "Admin");
    assert.deepEqual(e.actions, ["view", "create", "edit", "share", "disable"]);
  });

  it("a project Viewer, or a custom role with dashboard permissions: nothing until it's shared (ownership first)", () => {
    assert.deepEqual(entry({ projectRole: role("project_viewer", "Viewer") }).actions, []);
    assert.deepEqual(entry({ projectRole: role("test", "Test", ["project.view", "dashboard.view", "dashboard.edit"]) }).actions, []);
  });

  it("the project's owner (not the item's): anything with it, delete and transfer included; shown as Project owner", () => {
    const e = entry({ ownsProject: true });
    assert.equal(e.roleName, "Project owner");
    assert.deepEqual(e.actions, [...OBJECT_ACTIONS]);
  });

  it("the project's owner: no restriction applies to them", () => {
    assert.deepEqual(entry({ ownsProject: true, onItem: on([], ["edit", "view"]) }).actions, [...OBJECT_ACTIONS]);
  });

  it("signs in, shared directly: what the owner ticked, whatever their role", () => {
    const e = entry({ projectRole: role("project_viewer", "Viewer"), onItem: on(["view", "edit"]), shared: ["view", "edit"] });
    assert.equal(e.via, "share");
    assert.deepEqual(e.actions, ["view", "edit"]);
  });

  it("shared with their role: theirs through the role, not a share of their own; a restriction takes it from them alone", () => {
    const viaRole = { projectRole: role("analysts", "Analysts"), sharedWithRole: ["view", "edit"] as ObjectAction[] };
    const e = entry({ ...viaRole, onItem: on(["view", "edit"]) });
    assert.deepEqual([e.via, e.roleName, e.base, e.shared], ["role", "Analysts", ["view", "edit"], null]);
    const less = entry({ ...viaRole, onItem: on(["view", "edit"], ["edit"]), taken: ["edit"] });
    assert.deepEqual([less.base, less.actions], [["view", "edit"], ["view"]]);
  });

  it("in the project with no role and no share: listed, can't open it (via none)", () => {
    const e = entry({});
    assert.equal(e.via, "none");
    assert.deepEqual(e.actions, []);
  });

  it("can't sign in: a project role gives nothing; a share gives View only", () => {
    const e = entry({ orgPermissions: [], projectRole: role("project_viewer", "Viewer"), onItem: on(["view", "edit"]), shared: ["view", "edit"] });
    assert.equal(e.signsIn, false);
    assert.equal(e.via, "share");
    assert.deepEqual(e.actions, ["view"]);
  });

  it("can't sign in, an old Viewer role left on them: not named; the org's default app shows as Everyone in this project", () => {
    const defaultApp = appItem({ app: { id: "app-d", type: "dashboard", isDefault: true, projectId: "p-1" }, orgId: ORG, object: object({ id: "o-d" }) } as never, "app-d");
    const e = accessEntryFor(person({ orgPermissions: [], projectRole: role("project_viewer", "Viewer") }), defaultApp);
    assert.deepEqual(e.actions, ["view"]);
    assert.equal(e.roleName, "Everyone in this project");
  });

  it("a restriction takes away from the actual actions, not from what Admin gives", () => {
    const e = entry({ projectRole: role("project_admin", "Admin"), onItem: on([], ["edit"]), taken: ["edit"] });
    assert.deepEqual(e.base, ["view", "create", "edit", "share", "disable"]);
    assert.deepEqual(e.actions, ["view", "create", "share", "disable"]);
  });

  it("a restriction on the project reaches its apps too", () => {
    assert.deepEqual(entry({ projectRole: role("project_admin", "Admin"), onProject: on([], ["edit"]) }).actions, ["view", "create", "share", "disable"]);
  });

  it("a share can't give delete: that's the owner's alone", () => {
    const e = entry({ projectRole: role("project_viewer", "Viewer"), onItem: on(["view", "delete"]), shared: ["view", "delete"] });
    assert.equal(e.via, "share");
    assert.deepEqual(e.actions, ["view"]);
  });

  it("outside the project: nothing, whatever is shared", () => {
    assert.deepEqual(entry({ inProject: false, onItem: on([...BUILTIN_ACTIONS.manage]) }).actions, []);
  });

  it("a data source: a project Viewer views it; shared Edit, they edit; outside the project nothing", () => {
    const viewer = role("project_viewer", "Viewer");
    assert.ok(entry({ projectRole: viewer }, source).actions.includes("view"));
    assert.ok(!entry({ projectRole: viewer }, source).actions.includes("edit"));
    assert.ok(entry({ projectRole: viewer, onItem: on(["view", "edit"]), shared: ["view", "edit"] }, source).actions.includes("edit"));
    assert.deepEqual(entry({ projectRole: viewer, inProject: false }, source).actions, []);
  });

  it("a data source: a restriction on the project reaches it", () => {
    const e = entry({ projectRole: role("project_admin", "Admin"), onProject: on([], ["edit"]) }, source);
    assert.ok(!e.actions.includes("edit"));
  });

  it("a project: its owner is the owner row; a Viewer is via their role", () => {
    assert.equal(entry({ userId: "u-powner" }, project).via, "owner");
    assert.equal(entry({ projectRole: role("project_viewer", "Viewer") }, project).via, "role");
  });
});

describe("viewOnlyFromEveryone: View that switching off \"Available to everyone\" takes away", () => {
  const open = appItem({ app: { id: "app-o", type: "dashboard", isDefault: true, projectId: "p-1" }, orgId: ORG, object: object({ id: "o-o" }) } as never, null);
  const viewer = { projectRole: role("project_viewer", "Viewer") };

  it("a Viewer who sees it only because it's open to everyone", () => {
    const e = accessEntryFor(person(viewer), open);
    assert.deepEqual(e.actions, ["view"]);
    assert.equal(e.viewOnlyFromEveryone, true);
  });

  it("not when they also have their own share, or a role's share", () => {
    assert.equal(accessEntryFor(person({ ...viewer, onItem: on(["view"]), shared: ["view"] }), open).viewOnlyFromEveryone, false);
    assert.equal(accessEntryFor(person({ ...viewer, onItem: on(["view"]) }), open).viewOnlyFromEveryone, false);
  });

  it("not for its owner, a project Admin or an org Admin", () => {
    assert.equal(accessEntryFor(person({ userId: "u-owner" }), open).viewOnlyFromEveryone, false);
    assert.equal(accessEntryFor(person({ projectRole: role("project_admin", "Admin") }), open).viewOnlyFromEveryone, false);
    assert.equal(accessEntryFor(person({ userRole: "org_admin", orgRole: "admin", orgPermissions: [...ORG_PERMISSIONS] }), open).viewOnlyFromEveryone, false);
  });

  it("the org's default app counts as open to everyone too", () => {
    const orgDefault = appItem({ app: { id: "app-d", type: "dashboard", isDefault: false, projectId: "p-1" }, orgId: ORG, object: object({ id: "o-d" }) } as never, "app-d");
    assert.equal(accessEntryFor(person(viewer), orgDefault).viewOnlyFromEveryone, true);
  });

  it("never on an item that isn't open to everyone", () => {
    assert.equal(entry(viewer).viewOnlyFromEveryone, false);
  });
});

describe("a domain's Access panel (1 Dec: owned like a dashboard)", () => {
  const domain = graphItem({ object: object({ id: "o-g", type: "domain" }), orgId: ORG, projectId: "p-1", published: true });
  const graphViewer = { projectRole: role("project_viewer", "Viewer") };

  it("a Viewer views it through their role (the whole graph is seen), nothing more", () => {
    const e = accessEntryFor(person(graphViewer), domain);
    assert.equal(e.via, "role");
    assert.deepEqual(e.actions, ["view"]);
  });

  it("its owner shares Edit: the Viewer can change it", () => {
    assert.deepEqual(accessEntryFor(person({ ...graphViewer, onItem: on(["view", "edit"]), shared: ["view", "edit"] }), domain).actions, ["view", "edit"]);
  });

  it("its owner: everything", () => {
    assert.deepEqual(accessEntryFor(person({ userId: "u-owner" }), domain).actions, [...OBJECT_ACTIONS]);
  });

  it("unpublished: the Viewer sees nothing until it's shared with them (14 Dec)", () => {
    const draft = graphItem({ object: object({ id: "o-g", type: "domain" }), orgId: ORG, projectId: "p-1", published: false });
    assert.deepEqual(accessEntryFor(person(graphViewer), draft).actions, []);
    assert.deepEqual(accessEntryFor(person({ ...graphViewer, onItem: on(["view"]), shared: ["view"] }), draft).actions, ["view"]);
  });
});

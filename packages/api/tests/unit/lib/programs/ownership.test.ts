import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { programActions, type Caller, type ObjectRow } from "../../../../src/lib/access/rules";
import { OBJECT_ACTIONS, type ObjectAction } from "../../../../src/lib/object-policy";
import { PROJECT_PERMISSIONS } from "../../../../src/lib/permissions";

const person = (userId: string, held: readonly string[], patch: Partial<Caller> = {}): Caller => ({
  userId, orgId: "org", userRole: "member", roleId: null, permissions: ["platform.access"], projectPermissions: new Map([["p", held]]), ...patch,
});
const jane = person("u-jane", ["program.view"]);
const sam = person("u-sam", ["program.view", "program.publish"]);
const admin = person("u-admin", PROJECT_PERMISSIONS);
const orgAdmin = person("u-boss", PROJECT_PERMISSIONS, { userRole: "org_admin" });
const projectOwner = person("u-owner", PROJECT_PERMISSIONS, { ownsProjects: new Set(["p"]) });

const ownedBy = (ownerId: string | null) => ({ id: "o", type: "program", ownerId }) as ObjectRow;
/** What someone may do with Jane's published program, unless said otherwise. */
const on = (caller: Caller, o: { object?: ObjectRow | null; published?: boolean; grants?: ObjectAction[]; denies?: ObjectAction[] } = {}) =>
  programActions(caller, "p", o.object === undefined ? ownedBy("u-jane") : o.object, o.published ?? true, o.grants ?? [], o.denies ?? []);

describe("a program's owner and the project's owner", () => {
  it("can do everything, private or published, whatever their role; nothing is taken from them", () => {
    for (const who of [jane, projectOwner]) {
      assert.deepEqual(on(who), [...OBJECT_ACTIONS]);
      assert.deepEqual(on(who, { published: false, denies: ["view", "share"] }), [...OBJECT_ACTIONS]);
    }
  });
  it("handed over, it's the new owner's", () => {
    assert.deepEqual(on(sam, { object: ownedBy("u-sam") }), [...OBJECT_ACTIONS]);
    assert.deepEqual(on(jane, { object: ownedBy("u-sam") }), ["view"]);
  });
  it("its owner's account gone: the project's owner", () => {
    assert.deepEqual(on(projectOwner, { object: ownedBy(null) }), [...OBJECT_ACTIONS]);
    assert.deepEqual(on(admin, { object: ownedBy(null), published: false }), []);
  });
});

describe("Admins, of the project or the organization", () => {
  it("choose who may use it, but don't publish it", () => {
    for (const who of [admin, orgAdmin]) assert.deepEqual(on(who), ["view", "share"]);
  });
  it("publish once ticked, and stop choosing who uses it once unticked", () => {
    assert.deepEqual(on(admin, { grants: ["view", "edit"] }), ["view", "edit", "share"]);
    assert.deepEqual(on(admin, { grants: ["view", "edit"], denies: ["share"] }), ["view", "edit"]);
    assert.deepEqual(on(orgAdmin, { denies: ["share"] }), ["view"]);
  });
  it("don't see it while it's private, unless ticked to publish it", () => {
    for (const who of [admin, orgAdmin]) assert.deepEqual(on(who, { published: false }), []);
    assert.deepEqual(on(admin, { published: false, grants: ["view", "edit"] }), ["view", "edit"]);
  });
});

describe("everyone else in the project", () => {
  it("uses it once published; the role's publish permission doesn't reach someone else's program", () => {
    assert.deepEqual(on(sam), ["view"]);
    assert.deepEqual(on(sam, { published: false }), []);
  });
  it("gets what's ticked, but never delete or hand over", () => {
    assert.deepEqual(on(sam, { grants: ["view", "share"] }), ["view", "share"]);
    const most = on(sam, { grants: [...OBJECT_ACTIONS] });
    assert.ok(!most.includes("delete") && !most.includes("handover"));
  });
  it("their role ticked, but they were unticked: they use it, and don't see it while it's private", () => {
    const left = { grants: ["view", "edit"], denies: ["edit"] } satisfies Parameters<typeof on>[1];
    assert.deepEqual([on(sam, left), on(sam, { ...left, published: false })], [["view"], []]);
  });
  it("gets nothing from a tick if they can't sign in", () => {
    assert.deepEqual(on(person("u-x", [], { permissions: [] }), { grants: ["view", "edit", "share"] }), ["view"]);
  });
});

describe("a program from before owners were kept", () => {
  it("is open to everyone, and roles decide the rest", () => {
    const old = { object: null, published: false };
    assert.deepEqual(on(jane, old), ["view"]);
    assert.deepEqual(on(sam, old), ["view", "create", "edit"]);
    assert.deepEqual(on(person("u-x", ["program.access"]), old), ["view", "share"]);
  });
});

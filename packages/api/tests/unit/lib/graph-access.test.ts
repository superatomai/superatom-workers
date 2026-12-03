import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { graphItemActions, isOwnedType, type Caller } from "../../../src/lib/access/rules";
import { OBJECT_ACTIONS, type ObjectAction } from "../../../src/lib/object-policy";
import { PROJECT_PERMISSIONS } from "../../../src/lib/permissions";
import { refusalFor } from "../../../src/routes/graph";
import { isBuiltIn } from "../../../src/lib/graph/store";

const ORG = "org-a";
const PROJECT = "p-1";
/** Someone who signs in, with these permissions in the project. */
const person = (userId: string, inProject: string[], over: Partial<Caller> = {}): Caller => ({
  userId, orgId: ORG, userRole: "member", roleId: "r-x", permissions: ["platform.access"],
  projectPermissions: new Map([[PROJECT, inProject]]), ...over,
});
const object = (type: "domain" | "concept", ownerId: string | null = "u-owner") =>
  ({ id: "o-1", type, ownerId, status: "active", orgId: ORG, projectId: PROJECT, refId: "7" }) as Parameters<typeof graphItemActions>[1];
const on = (caller: Caller, opts: { type?: "domain" | "concept"; ownerId?: string | null; grants?: ObjectAction[]; denies?: ObjectAction[]; inScope?: boolean } = {}) =>
  graphItemActions(caller, object(opts.type ?? "domain", "ownerId" in opts ? opts.ownerId ?? null : "u-owner"), opts.grants ?? [], opts.denies ?? [], opts.inScope ?? true);

const VIEWER = ["project.view", "graph.view"];
const ADMIN_ON_ITEM = OBJECT_ACTIONS.filter((a) => a !== "delete" && a !== "handover");

describe("domains and concepts are owned like dashboards (1 Dec)", () => {
  it("count as owned items", () => {
    assert.ok(isOwnedType("domain") && isOwnedType("concept"));
  });

  it("their owner can do everything", () => {
    assert.deepEqual(on(person("u-owner", VIEWER)), [...OBJECT_ACTIONS]);
    assert.deepEqual(on(person("u-owner", VIEWER), { type: "concept" }), [...OBJECT_ACTIONS]);
  });

  it("a Viewer sees every one (the whole graph) but changes none until it's shared", () => {
    assert.deepEqual(on(person("u-v", VIEWER)), ["view"]);
  });

  it("a share gives what its owner ticked, never delete or transfer", () => {
    assert.deepEqual(on(person("u-v", VIEWER), { grants: ["view", "edit"] }), ["view", "edit"]);
    assert.ok(!on(person("u-v", VIEWER), { grants: ["view", "edit", "delete"] }).includes("delete"));
  });

  it("someone whose role doesn't show the graph sees nothing, unless it's shared", () => {
    assert.deepEqual(on(person("u-x", ["project.view"])), []);
    assert.deepEqual(on(person("u-x", ["project.view"]), { grants: ["view"] }), ["view"]);
  });

  it("the project's Admins get everything but delete and transfer", () => {
    assert.deepEqual(on(person("u-a", [...PROJECT_PERMISSIONS])), ADMIN_ON_ITEM);
  });

  it("the project's owner gets everything, delete and transfer included, whatever is restricted", () => {
    const owner = person("u-po", VIEWER, { ownsProjects: new Set([PROJECT]) });
    assert.deepEqual(on(owner, { denies: ["edit"] }), [...OBJECT_ACTIONS]);
  });

  it("a restriction takes an action away from anyone but its owner", () => {
    assert.deepEqual(on(person("u-a", [...PROJECT_PERMISSIONS]), { denies: ["edit"] }), ADMIN_ON_ITEM.filter((a) => a !== "edit"));
    assert.deepEqual(on(person("u-owner", VIEWER), { denies: ["edit"] }), [...OBJECT_ACTIONS]);
  });

  it("nothing outside the caller's project scope", () => {
    assert.deepEqual(on(person("u-owner", VIEWER), { inScope: false }), []);
  });
});

describe("the shared and default instructions (built-in domains, no owner)", () => {
  const WRITER = [...VIEWER, "instructions.edit"];
  const builtIn = (caller: Caller, opts: { denies?: ObjectAction[]; inScope?: boolean } = {}) =>
    graphItemActions(caller, object("domain", null), [], opts.denies ?? [], opts.inScope ?? true, true);

  it("a role with instructions.edit edits them, but can't delete, transfer or share them", () => {
    assert.deepEqual(builtIn(person("u-w", WRITER)), ["view", "edit"]);
  });

  it("without it, a Viewer only sees them", () => {
    assert.deepEqual(builtIn(person("u-v", VIEWER)), ["view"]);
  });

  it("the permission does nothing on an ordinary domain", () => {
    assert.deepEqual(on(person("u-w", WRITER)), ["view"]);
  });

  it("a restriction still wins over it", () => {
    assert.deepEqual(builtIn(person("u-w", WRITER), { denies: ["edit"] }), ["view"]);
  });

  it("the project's Admins hold it (every project permission)", () => {
    assert.ok(PROJECT_PERMISSIONS.includes("instructions.edit"));
    assert.deepEqual(builtIn(person("u-a", [...PROJECT_PERMISSIONS])), ADMIN_ON_ITEM);
  });

  it("nothing outside the caller's project scope", () => {
    assert.deepEqual(builtIn(person("u-w", WRITER), { inScope: false }), []);
  });

  it("are recognised by their marker or their name", () => {
    assert.ok(isBuiltIn({ name: "anything", meta: { shared: true } }));
    assert.ok(isBuiltIn({ name: "anything", meta: { fallback: true } }));
    assert.ok(isBuiltIn({ name: "Generic", meta: {} }));
    assert.ok(!isBuiltIn({ name: "sales", meta: { threshold: 2 } }));
  });
});

describe("refusals say who to ask", () => {
  it("edit: ask the owner to share Edit; delete and transfer: only its owner", () => {
    assert.equal(refusalFor("domain", "edit"), "You can't change this domain: ask its owner to share Edit with you");
    assert.equal(refusalFor("concept", "delete"), "Only its owner can delete this concept");
    assert.equal(refusalFor("domain", "handover"), "Only its owner can transfer this domain");
  });
});

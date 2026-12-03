import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { ORG_PERMISSIONS, PERMISSIONS, PROJECT_PERMISSIONS } from "../../../src/lib/permissions";
import { BUILT_IN_PROJECT_ROLES, effectiveProjectRoleId, mayReceiveProject, projectPermissionsOf, projectRoleError, projectRoleRuleOf, type ProjectRole } from "../../../src/lib/project-roles";

const signsIn = { orgRole: "lead", orgPermissions: ["platform.access"] };
const builtIn = (key: string): ProjectRole => ({ id: key, key, isSystem: true, permissions: [] });
const custom = (permissions: string[]): ProjectRole => ({ id: "c", key: "custom", isSystem: false, permissions });

describe("which project role someone may hold", () => {
  it("an org Owner or Admin: none (Admin in every project)", () => {
    assert.equal(projectRoleRuleOf("owner", []), "none");
    assert.equal(projectRoleRuleOf("admin", ["platform.access"]), "none");
  });

  it("someone who can't sign in (a Member): no project role", () => {
    assert.equal(projectRoleRuleOf("member", []), "runtime");
    assert.equal(projectRoleRuleOf("runtime-only", []), "runtime");
  });

  it("anyone who signs in: must be given one", () => {
    assert.equal(projectRoleRuleOf("analyst", ["platform.access"]), "any");
  });
});

describe("a project role asked for", () => {
  it("someone who can't sign in: any role is refused (Viewer too); none is fine", () => {
    assert.match(projectRoleError("runtime", "viewer-id") ?? "", /can't sign in .* gets no project role/);
    assert.equal(projectRoleError("runtime", null), null);
    assert.equal(projectRoleError("runtime", undefined), null);
  });

  it("an org Owner or Admin: any role is refused", () => {
    assert.match(projectRoleError("none", "editor-id") ?? "", /Admin in every project/);
    assert.equal(projectRoleError("none", undefined), null);
  });

  it("anyone who signs in: one is required", () => {
    assert.match(projectRoleError("any", undefined) ?? "", /Choose a role/);
    assert.match(projectRoleError("any", null) ?? "", /Choose a role/);
    assert.equal(projectRoleError("any", "editor-id"), null);
  });

  it("an old Viewer role left on someone who can't sign in gives them nothing", () => {
    assert.deepEqual(projectPermissionsOf({ orgRole: "member", orgPermissions: [] }, builtIn("project_viewer")), []);
  });
});

describe("the two catalogues", () => {
  it("put every permission at exactly one level", () => {
    assert.deepEqual([...ORG_PERMISSIONS, ...PROJECT_PERMISSIONS].sort(), [...PERMISSIONS].sort());
    assert.ok(ORG_PERMISSIONS.every((p) => !PROJECT_PERMISSIONS.includes(p)));
  });

  it("keep creating and deleting projects at the org, and everything inside a project at the project", () => {
    for (const p of ["platform.access", "members.assign", "project.create", "project.delete", "email.send", "analytics.view"]) {
      assert.ok((ORG_PERMISSIONS as readonly string[]).includes(p), p);
    }
    for (const p of ["project.view", "project.edit", "project.users", "dashboard.create", "model.edit", "domain.create", "concept.create", "program.publish", "feedback.triage"]) {
      assert.ok((PROJECT_PERMISSIONS as readonly string[]).includes(p), p);
    }
  });
});

describe("a person's role in a project", () => {
  it("is the project's own role first, else (on all projects) their role in all projects, else none", () => {
    assert.equal(effectiveProjectRoleId("editor", "all", "viewer"), "editor");
    assert.equal(effectiveProjectRoleId(null, "all", "viewer"), "viewer");
    assert.equal(effectiveProjectRoleId(null, "selected", "viewer"), null);
    assert.equal(effectiveProjectRoleId(null, "all", null), null);
  });
});

describe("data model and knowledge graph", () => {
  it("are separate: a role can give one without the other", () => {
    const graphOnly = projectPermissionsOf(signsIn, custom(["project.view", "graph.view", "domain.create"]));
    assert.ok(graphOnly.includes("domain.create") && !graphOnly.includes("model.view"));
    const modelOnly = projectPermissionsOf(signsIn, custom(["project.view", "model.view", "model.edit"]));
    assert.ok(modelOnly.includes("model.edit") && !modelOnly.includes("graph.view"));
  });

  it("creating domains or concepts needs seeing the graph", () => {
    assert.ok(!projectPermissionsOf(signsIn, custom(["project.view", "domain.create"])).includes("domain.create"));
    assert.ok(!projectPermissionsOf(signsIn, custom(["project.view", "concept.create"])).includes("concept.create"));
  });
});

describe("built-in project roles", () => {
  it("Admin holds every project permission", () => {
    assert.deepEqual([...BUILT_IN_PROJECT_ROLES.project_admin].sort(), [...PROJECT_PERMISSIONS].sort());
  });

  it("only Admin and Viewer are built in (no Editor)", () => {
    assert.deepEqual(Object.keys(BUILT_IN_PROJECT_ROLES).sort(), ["project_admin", "project_viewer"]);
  });

  it("Viewer only views: it creates nothing", () => {
    for (const p of BUILT_IN_PROJECT_ROLES.project_viewer) assert.match(p, /\.view$/);
  });

  it("only Admin emails reports by default; a custom role can carry it (it needs the project open)", () => {
    assert.ok(BUILT_IN_PROJECT_ROLES.project_admin.includes("report.send"));
    assert.ok(!BUILT_IN_PROJECT_ROLES.project_viewer.includes("report.send"));
    assert.ok(!projectPermissionsOf(signsIn, custom(["report.send"])).includes("report.send"));
    assert.ok(projectPermissionsOf(signsIn, custom(["project.view", "report.send"])).includes("report.send"));
  });

  it("Viewer only views", () => {
    for (const p of BUILT_IN_PROJECT_ROLES.project_viewer) assert.match(p, /\.view$/);
    assert.ok(BUILT_IN_PROJECT_ROLES.project_viewer.includes("project.view"));
  });

  it("hold only project permissions", () => {
    for (const role of Object.values(BUILT_IN_PROJECT_ROLES)) {
      for (const p of role) assert.ok((PROJECT_PERMISSIONS as readonly string[]).includes(p), p);
    }
  });
});

describe("a person's permissions in a project", () => {
  it("are everything for the Owner, an Admin and the super admin, whatever the project says", () => {
    for (const orgRole of ["owner", "admin", "super_admin"]) {
      assert.deepEqual(projectPermissionsOf({ orgRole, orgPermissions: [] }, null).sort(), [...PROJECT_PERMISSIONS].sort());
    }
  });

  it("come from their project role", () => {
    assert.deepEqual(projectPermissionsOf(signsIn, builtIn("project_viewer")).sort(), [...BUILT_IN_PROJECT_ROLES.project_viewer].sort());
  });

  it("are nothing without a project role, or without signing in", () => {
    assert.deepEqual(projectPermissionsOf(signsIn, null), []);
    assert.deepEqual(projectPermissionsOf({ orgRole: "member", orgPermissions: [] }, builtIn("project_admin")), []);
  });

  it("from a custom role, keep only project permissions whose requirements it holds", () => {
    // dashboard.edit no longer exists (owned kinds have only Create); source.edit without source.view gives nothing.
    const got = projectPermissionsOf(signsIn, custom(["project.view", "dashboard.create", "dashboard.edit", "source.edit", "members.view", "made.up"]));
    assert.deepEqual(got.sort(), ["dashboard.create", "project.view"]);
  });
});

describe("who may be handed a project", () => {
  it("an org Owner or Admin (Admin in every project)", () => {
    assert.equal(mayReceiveProject("owner", null), true);
    assert.equal(mayReceiveProject("admin", null), true);
  });

  it("someone given the project's Admin role", () => {
    assert.equal(mayReceiveProject("lead", builtIn("project_admin")), true);
  });

  it("not a Viewer, nor someone with no role here", () => {
    assert.equal(mayReceiveProject("lead", builtIn("project_viewer")), false);
    assert.equal(mayReceiveProject("lead", null), false);
  });

  it("not a custom role, even one that ticks everything", () => {
    assert.equal(mayReceiveProject("lead", custom([...PROJECT_PERMISSIONS])), false);
    assert.equal(mayReceiveProject("lead", { id: "x", key: "project_admin", isSystem: false, permissions: [] }), false);
  });
});

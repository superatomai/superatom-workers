/**
 * Consistency check: every combination of who someone is and what applies to
 * them, run through the real decision code (appActions) and compared with the
 * agreed rules written out plainly below, plus rules that must always hold.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { appActions, type Caller } from "../../../src/lib/access/rules";
import { BUILTIN_ACTIONS, OBJECT_ACTIONS, type ObjectAction } from "../../../src/lib/object-policy";
import { ORG_PERMISSIONS, PROJECT_PERMISSIONS } from "../../../src/lib/permissions";
import { BUILT_IN_PROJECT_ROLES, effectiveProjectRoleId, projectPermissionsOf, type ProjectRole } from "../../../src/lib/project-roles";
import { checkedShareActions } from "../../../src/routes/permissions";

const ORG = "org-a";
const PROJECT = "p-1";
const ME = "u-me";

// ─── The dimensions ──────────────────────────────────────────
const ORG_KINDS = ["admin", "signs-in", "no-sign-in"] as const;
const PROJECT_ROLES = ["none", "viewer", "admin", "custom", "custom-broken"] as const;
// Their role in all projects (built-in only: Admin or Viewer), and whether they're on all projects.
const INHERITED = ["none", "viewer", "admin"] as const;
const SCOPES = ["all", "selected"] as const;
const ITEM_OWNERS = ["me", "someone else", "nobody"] as const;
const SHARES: ObjectAction[][] = [[], ["view"], ["view", "edit"], [...BUILTIN_ACTIONS.manage]];
const DENIES: ObjectAction[][] = [[], ["edit"], ["view"], ["delete", "share"]];
const BOOLS = [false, true];

type Case = {
  org: (typeof ORG_KINDS)[number];
  /** The role this project gives them ("none": it gives none). */
  projectRole: (typeof PROJECT_ROLES)[number];
  inherited: (typeof INHERITED)[number];
  scope: (typeof SCOPES)[number];
  ownsProject: boolean;
  itemOwner: (typeof ITEM_OWNERS)[number];
  share: ObjectAction[];
  deny: ObjectAction[];
  inScope: boolean;
  disabled: boolean;
  everyone: boolean;
};

function* everyCase(): Generator<Case> {
  for (const org of ORG_KINDS) for (const projectRole of PROJECT_ROLES) for (const inherited of INHERITED) for (const scope of SCOPES)
    for (const ownsProject of BOOLS) for (const itemOwner of ITEM_OWNERS) for (const share of SHARES) for (const deny of DENIES)
      for (const inScope of BOOLS) for (const disabled of BOOLS) for (const everyone of BOOLS)
        yield { org, projectRole, inherited, scope, ownsProject, itemOwner, share, deny, inScope, disabled, everyone };
}

// A custom role that sees and deletes dashboards; a broken one edits without seeing.
const CUSTOM = ["project.view", "dashboard.view", "dashboard.delete"];
const CUSTOM_BROKEN = ["project.view", "dashboard.edit"];

// ─── The real code ───────────────────────────────────────────
const ROLES: Record<string, ProjectRole> = {
  viewer: { id: "viewer", key: "project_viewer", isSystem: true, permissions: [] },
  admin: { id: "admin", key: "project_admin", isSystem: true, permissions: [] },
  custom: { id: "custom", key: "c", isSystem: false, permissions: CUSTOM },
  "custom-broken": { id: "custom-broken", key: "b", isSystem: false, permissions: CUSTOM_BROKEN },
};

/** Their role here through the real rule: this project's, else (all projects) the inherited one. */
function roleOf(c: Case): ProjectRole | null {
  const own = c.projectRole === "none" ? null : c.projectRole;
  const inherited = c.inherited === "none" ? null : c.inherited;
  const id = effectiveProjectRoleId(own, c.scope, inherited);
  return id ? ROLES[id] : null;
}

function actual(c: Case): ObjectAction[] {
  const isAdmin = c.org === "admin";
  const orgRole = isAdmin ? "admin" : c.org === "signs-in" ? "lead" : "member";
  const orgPermissions = isAdmin ? [...ORG_PERMISSIONS] : c.org === "signs-in" ? ["platform.access"] : [];
  const inProject = projectPermissionsOf({ orgRole, orgPermissions }, roleOf(c), c.ownsProject);
  const caller: Caller = {
    userId: ME, orgId: ORG, userRole: isAdmin ? "org_admin" : "member", roleId: null, orgRole,
    projectScope: "all", permissions: orgPermissions, projectPermissions: new Map([[PROJECT, inProject]]),
    // Owning the project counts only for someone who signs in (as projectPermissionsOf).
    ...(c.ownsProject && orgPermissions.includes("platform.access") ? { ownsProjects: new Set([PROJECT]) } : {}),
  };
  const ownerId = c.itemOwner === "me" ? ME : c.itemOwner === "nobody" ? null : "u-other";
  const app = { id: "app-1", type: "dashboard", isDefault: c.everyone, projectId: PROJECT } as Parameters<typeof appActions>[1];
  const object = { ownerId, status: c.disabled ? "disabled" : "active", orgId: ORG, type: "dashboard" } as Parameters<typeof appActions>[3];
  return appActions(caller, app, ORG, object, c.share, c.deny, null, c.inScope);
}

// ─── The agreed rules, written out plainly ───────────────────
function expected(c: Case): ObjectAction[] {
  if (!c.inScope) return []; // outside their projects: nothing, whatever applies
  const isAdmin = c.org === "admin"; // org Owner/Admin: Admin in every project
  const signsIn = isAdmin || c.org === "signs-in"; // a project role only counts for those who sign in
  const ownsItem = c.itemOwner === "me";
  // The project's owner can do anything with everything in it, whatever else applies (1 Dec).
  if (c.ownsProject && signsIn) return [...OBJECT_ACTIONS];

  const roleHolds: Record<Case["projectRole"], readonly string[]> = {
    none: [],
    viewer: BUILT_IN_PROJECT_ROLES.project_viewer,
    admin: PROJECT_PERMISSIONS,
    custom: CUSTOM,
    "custom-broken": ["project.view"], // editing without seeing gives nothing
  };
  // The project's own role wins; with none, someone on all projects gets their inherited one.
  const role = c.projectRole !== "none" ? c.projectRole : c.scope === "all" ? c.inherited : "none";
  const inProject = isAdmin || (signsIn && c.ownsProject) ? PROJECT_PERMISSIONS : signsIn ? roleHolds[role] : [];
  const projectAdmin = PROJECT_PERMISSIONS.every((p) => inProject.includes(p));

  // Ownership first (30 Nov): the owner decides; a role is only a shortcut.
  const has = new Set<ObjectAction>();
  if (ownsItem) OBJECT_ACTIONS.forEach((a) => has.add(a));
  // An org Owner/Admin: everything but delete (the owner's), unless nobody owns it.
  if (isAdmin) OBJECT_ACTIONS.forEach((a) => (a !== "delete" || c.itemOwner === "nobody") && has.add(a));
  // A project Admin: everything but delete and hand over. No other role gives anything here.
  if (projectAdmin) OBJECT_ACTIONS.forEach((a) => a !== "delete" && a !== "handover" && has.add(a));
  // A share gives what the owner ticked, never delete or hand over; View only for those who can't sign in.
  c.share.forEach((a) => (signsIn ? a !== "delete" && a !== "handover" : a === "view") && has.add(a));
  if (c.everyone) has.add("view");
  if (!ownsItem) c.deny.forEach((a) => has.delete(a)); // a restriction wins, except over the owner
  if (!has.has("view")) return []; // nothing without view
  const mayTransfer = ownsItem || (c.itemOwner === "nobody" && isAdmin); // the owner's alone
  if (!mayTransfer) has.delete("handover");
  if (c.disabled && !has.has("share") && !has.has("disable")) return []; // disabled: managers only
  return OBJECT_ACTIONS.filter((a) => has.has(a));
}

const describeCase = (c: Case) => JSON.stringify(c);

describe("every combination of roles, ownership, shares and restrictions", () => {
  const cases = [...everyCase()];

  it(`matches the agreed rules in all ${cases.length} cases`, () => {
    const wrong = cases.filter((c) => JSON.stringify(actual(c)) !== JSON.stringify(expected(c)));
    const sample = wrong.slice(0, 5).map((c) => `${describeCase(c)}\n    got ${JSON.stringify(actual(c))}, expected ${JSON.stringify(expected(c))}`);
    assert.equal(wrong.length, 0, `${wrong.length} cases differ:\n  ${sample.join("\n  ")}`);
  });

  it("never loses an action when something more is shared", () => {
    for (const c of cases) {
      const without = actual({ ...c, share: [] });
      const withShare = actual(c);
      assert.ok(without.every((a) => withShare.includes(a)), describeCase(c));
    }
  });

  it("never gains an action from a restriction", () => {
    for (const c of cases) {
      const free = actual({ ...c, deny: [] });
      assert.ok(actual(c).every((a) => free.includes(a)), describeCase(c));
    }
  });

  it("lets only the owner or the project's owner transfer (or an Admin give something unowned its first owner)", () => {
    for (const c of cases) {
      if (!actual(c).includes("handover")) continue;
      const ownsProject = c.ownsProject && c.org !== "no-sign-in";
      assert.ok(c.itemOwner === "me" || ownsProject || (c.itemOwner === "nobody" && c.org === "admin"), describeCase(c));
    }
  });

  it("gives the owner everything inside their projects, whatever else applies", () => {
    for (const c of cases) {
      if (c.itemOwner === "me" && c.inScope) assert.deepEqual(actual(c), [...OBJECT_ACTIONS], describeCase(c));
    }
  });

  it("never gives an action without view", () => {
    for (const c of cases) {
      const got = actual(c);
      if (got.length) assert.ok(got.includes("view"), describeCase(c));
    }
  });

  it("gives someone who can't sign in at most View (shared or open to everyone), unless they own it", () => {
    for (const c of cases) {
      if (c.org !== "no-sign-in" || c.itemOwner === "me") continue;
      const got = actual(c);
      assert.ok(got.every((a) => a === "view" && (c.share.includes("view") || c.everyone)), describeCase(c));
    }
  });

  it("lets nobody but its owner, or the project's owner, delete an item someone owns", () => {
    for (const c of cases) {
      const ownsProject = c.ownsProject && c.org !== "no-sign-in";
      if (c.itemOwner === "someone else" && !ownsProject) assert.ok(!actual(c).includes("delete"), describeCase(c));
    }
  });

  it("gives the project's owner everything on every item in it, whatever else applies", () => {
    for (const c of cases) {
      if (c.ownsProject && c.org !== "no-sign-in" && c.inScope) assert.deepEqual(actual(c), [...OBJECT_ACTIONS], describeCase(c));
    }
  });

  it("gives nothing on someone else's item from a role alone: only Admins, a share or 'available to everyone'", () => {
    for (const c of cases) {
      if (c.org === "admin" || c.ownsProject || c.projectRole === "admin" || c.itemOwner === "me") continue;
      if (c.projectRole === "none" && c.scope === "all" && c.inherited === "admin") continue; // Admin in all projects
      assert.deepEqual(actual({ ...c, share: [], everyone: false }), [], describeCase(c));
    }
  });
});

describe("every combination of what a share asks for and what the sharer holds", () => {
  const subsets = <T,>(xs: readonly T[]): T[][] => xs.reduce<T[][]>((all, x) => [...all, ...all.map((s) => [...s, x])], [[]]);
  const sharers: ObjectAction[][] = [[...OBJECT_ACTIONS], [...BUILTIN_ACTIONS.manage], ["view", "edit"], ["view"]];

  it("accepts a share only with view, within what the sharer holds, and never transfer", () => {
    for (const wanted of subsets(OBJECT_ACTIONS)) {
      for (const sharer of sharers) {
        const result = checkedShareActions(wanted, sharer);
        const allowed = wanted.includes("view") && !wanted.includes("handover") && wanted.every((a) => sharer.includes(a));
        assert.equal(result.ok, allowed, `${JSON.stringify(wanted)} by ${JSON.stringify(sharer)}`);
        if (result.ok) assert.deepEqual([...result.actions].sort(), [...new Set(wanted)].sort());
      }
    }
  });
});

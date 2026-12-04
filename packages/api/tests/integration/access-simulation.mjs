#!/usr/bin/env node
/**
 * Access simulation: tries every way someone could get more access than they
 * were given (privilege escalation) against a running SA-API, and checks each
 * one is refused. Proof that the hierarchy holds:
 *   Owner > Admin > custom roles and Members; nobody acts on themselves; a role
 *   (org or project), a share or a project boundary never reaches further than
 *   it should; a person's role in one project says nothing about another.
 *
 * It signs in as the org's Owner, creates its own test people, roles and apps,
 * runs the attacks, and removes everything it created.
 *
 *   SIM_API=http://127.0.0.1:8787 \
 *   SIM_ORG_SLUG=superatom SIM_OWNER_EMAIL=… SIM_OWNER_PASSWORD=… \
 *   SIM_PROJECT_A=<project id> SIM_PROJECT_B=<another project id> \
 *   node tests/integration/access-simulation.mjs
 *
 * Run it against a local or development API only: it creates and removes users.
 * SIM_PROGRAMS=1 also checks programs. Only on a throwaway database: a program can't be deleted yet, so one stays behind.
 */
import { createHash } from "node:crypto";

const API = process.env.SIM_API ?? "http://127.0.0.1:8787";
const { SIM_ORG_SLUG: SLUG, SIM_OWNER_EMAIL, SIM_OWNER_PASSWORD, SIM_PROJECT_A: A, SIM_PROJECT_B: B } = process.env;
if (!SLUG || !SIM_OWNER_EMAIL || !SIM_OWNER_PASSWORD || !A || !B) {
  console.error("Set SIM_ORG_SLUG, SIM_OWNER_EMAIL, SIM_OWNER_PASSWORD, SIM_PROJECT_A and SIM_PROJECT_B (see the top of this file).");
  process.exit(2);
}
const PASSWORD = "Sim@Test12345";
const stamp = Date.now().toString(36);

// ── HTTP ────────────────────────────────────────────────────────────────────
// Sign-ins last 15 minutes and a run takes longer: an expired one signs in again.
// `sessions`: each token we signed in with → that person; `renewed`: old token → new.
const sessions = new Map();
const renewed = new Map();
const current = (token) => { while (renewed.has(token)) token = renewed.get(token); return token; };

async function send(method, path, token, body) {
  const r = await fetch(API + path, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let b = null;
  try { b = await r.json(); } catch {}
  return { s: r.status, b };
}
async function call(method, path, token, body) {
  token = current(token);
  const r = await send(method, path, token, body);
  if (r.s !== 401 || !sessions.has(token)) return r;
  // Someone who may no longer sign in (removed, deactivated) keeps the refusal.
  const fresh = await signIn(sessions.get(token)).catch(() => null);
  return fresh ? send(method, path, fresh, body) : r;
}
/** Signs `person` in again and gives them the new token. */
async function signIn(person) {
  const r = await send("POST", "/auth/login", null, { email: person.email, password: person.password, orgSlug: SLUG });
  if (!r.b?.token) throw new Error(`sign-in failed for ${person.email}: ${r.s} ${JSON.stringify(r.b)}`);
  if (person.token) renewed.set(person.token, r.b.token);
  person.token = r.b.token;
  person.id = r.b.user.id;
  sessions.set(person.token, person);
  return person.token;
}
const login = async (email, password = PASSWORD) => {
  const person = { email, password, token: null, id: null };
  await signIn(person);
  return person;
};

// ── Results ─────────────────────────────────────────────────────────────────
const results = [];
let n = 0;
/**
 * One attack: `attempt` runs it; `held` says whether the system did the right
 * thing. `opts.allowed`: something that SHOULD work, checked so the safety
 * rules are not simply refusing everything. `opts.note`: what `held` checked,
 * when it looks at the result rather than the response.
 */
async function attack(who, what, attempt, held, opts = {}) {
  n++;
  let r, ok, detail;
  try {
    r = await attempt();
    ok = await held(r);
    detail = opts.note ?? (r?.b?.error ? `${r.s} "${r.b.error}"` : String(r?.s ?? ""));
  } catch (e) {
    ok = false;
    detail = String(e);
  }
  results.push({ n, ok });
  const verdict = opts.allowed ? (ok ? "works" : "BROKEN") : ok ? "stopped" : "NOT STOPPED";
  console.log(`  ${ok ? "✔" : "✘"} ${String(n).padStart(2)}. ${who}: ${what}  →  ${verdict} (${detail})`);
}
const refused = (r) => r.s === 403 || r.s === 400 || r.s === 401 || r.s === 404 || r.s === 409;

// ── Setup ───────────────────────────────────────────────────────────────────
console.log(`Access simulation against ${API}\n`);
const owner = await login(SIM_OWNER_EMAIL, SIM_OWNER_PASSWORD);
const me = await call("GET", "/auth/me", owner.token);
const ORG = me.b.organization.id;
const made = { users: [], roles: [], apps: [], projectRoles: [] };

/** Removes everything the run made; also on a crash or Ctrl+C, so nothing is left in the org. */
let cleaned = false;
async function cleanUp() {
  if (cleaned) return;
  cleaned = true;
  // Users first: their dashboards pass to the owner, who may then delete them.
  for (const u of made.users) await call("DELETE", `/orgs/${ORG}/users/${u}`, owner.token, { transferTo: owner.id });
  for (const a of made.apps) await call("DELETE", `/apps/${a}`, owner.token);
  for (const r of made.roles) await call("DELETE", `/orgs/${ORG}/roles/${r}`, owner.token);
  for (const r of made.projectRoles) await call("DELETE", `/orgs/${ORG}/projects/${r.projectId}/roles/${r.id}`, owner.token);
}
process.on("uncaughtException", async (e) => {
  console.error("\nThe run stopped:", e);
  await cleanUp().catch((err) => console.error("Cleanup failed:", err));
  process.exit(2);
});
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, async () => { await cleanUp().catch(() => {}); process.exit(130); });

const newRole = async (name, permissions) => {
  const r = await call("POST", `/orgs/${ORG}/roles`, owner.token, { name: `${name} ${stamp}`, permissions });
  if (r.s !== 201) throw new Error(`could not create role ${name}: ${JSON.stringify(r.b)}`);
  made.roles.push(r.b.id);
  return r.b;
};
const newUser = async (name, role, extra = {}) => {
  const email = `sim.${name}.${stamp}@example.com`;
  const r = await call("POST", `/orgs/${ORG}/users`, owner.token, { email, name: `Sim ${name}`, password: PASSWORD, role, ...extra });
  if (r.s !== 201) throw new Error(`could not create ${name}: ${JSON.stringify(r.b)}`);
  made.users.push(r.b.id);
  return login(email);
};
const newApp = async (name, projectId = A) => {
  const r = await call("POST", `/projects/${projectId}/apps`, owner.token, { name: `Sim ${name} ${stamp}`, type: "dashboard" });
  if (r.s !== 201) throw new Error(`could not create app ${name}: ${JSON.stringify(r.b)}`);
  made.apps.push(r.b.id);
  return r.b.id;
};

// The built-in roles, by key (owner, admin, member; project_admin, project_viewer). Editor is retired.
const builtInRoles = (await call("GET", `/orgs/${ORG}/roles`, owner.token)).b;
const roleIdOf = (key) => builtInRoles.find((r) => r.key === key).id;

// An org role signs in; what its holders do inside a project is the role that
// project gives them (Admin, Viewer or one of its own), set below.
const analystRole = await newRole("Analyst", ["platform.access"]);
// Runtime only: no platform access, so no other permission either (a role holding
// one without platform access is refused; see "Dependent permissions" below).
const noPlatformRole = await newRole("No Platform", []);
// Edits in its projects but holds no user permissions: may not change who is in a project.
const projectEditorRole = await newRole("Project Editor", ["platform.access"]);
// A new Admin starts without the people powers (members.*); the Owner ticks
// them all for admin1 and the limited Admin (limits: []), and leaves admin2 as created.
const admin1 = await newUser("admin1", "admin", { limits: [] });
const admin2 = await newUser("admin2", "admin");
const limitedAdmin = await newUser("limitedadmin", "admin", { projectScope: "selected", projectIds: [A], limits: [] });
// Everyone on all projects who signs in needs a role there: Viewer, each project overriding it below.
const viewerEverywhere = { allProjectsRoleId: roleIdOf("project_viewer") };
const analyst = await newUser("analyst", analystRole.key, viewerEverywhere);
// A second platform user (same custom role), for the cases that need a Manager who is not an Admin.
const curator = await newUser("curator", analystRole.key, viewerEverywhere);
const noPlatform = await newUser("noplatform", noPlatformRole.key);
const projectEditor = await newUser("projecteditor", projectEditorRole.key, viewerEverywhere);
const member = await newUser("member", "member");
const outsider = await newUser("outsider", "member", { projectScope: "selected", projectIds: [B] });
// Each person's role in a project is given in that project.
const setRoleIn = (projectId, userId, roleId, token = owner.token) =>
  call("PUT", `/orgs/${ORG}/projects/${projectId}/members/${userId}`, token, { roleId });
for (const projectId of [A, B]) {
  await setRoleIn(projectId, analyst.id, roleIdOf("project_viewer"));
  await setRoleIn(projectId, curator.id, roleIdOf("project_viewer"));
  await setRoleIn(projectId, projectEditor.id, roleIdOf("project_viewer"));
}
const X = await newApp("Revenue");
const Y = await newApp("Draft");
const Z = await newApp("Scratch");
const ownerRoleId = roleIdOf("owner");
const shareX = (principalId, actions, token = owner.token) => call("POST", `/apps/${X}/grants`, token, { principalType: "user", principalId, actions });
const actionsOnX = async (token) => (await call("GET", `/apps/${X}`, token)).b?.actions ?? [];

// ── Attacks ─────────────────────────────────────────────────────────────────
console.log("Nobody changes their own role or reach");
await attack("A Member", "makes themselves Admin", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, member.token, { role: "admin" }), refused);
await attack("An Admin", "makes themselves Owner", () => call("PUT", `/orgs/${ORG}/users/${admin1.id}`, admin1.token, { role: "owner" }), refused);
await attack("The Owner", "changes their own role (could leave the org without an Owner)", () => call("PUT", `/orgs/${ORG}/users/${owner.id}`, owner.token, { role: "admin" }), refused);
await attack("An Admin", "changes their own projects", () => call("PUT", `/orgs/${ORG}/users/${admin1.id}`, admin1.token, { projectScope: "selected", projectIds: [A] }), refused);
await attack("The Owner", "removes themselves", () => call("DELETE", `/orgs/${ORG}/users/${owner.id}`, owner.token), refused);

console.log("\nThe hierarchy: Owner > Admin > everyone else");
await attack("An Admin", "makes a Member an Admin", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, admin1.token, { role: "admin" }), refused);
await attack("An Admin", "makes a Member the Owner", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, admin1.token, { role: "owner" }), refused);

console.log("\nOnly the super admin makes Owners");
await attack("The Owner", "makes a Member an Owner", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, owner.token, { role: "owner" }), refused);
await attack("The Owner", "makes an Admin an Owner", () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, owner.token, { role: "owner" }), refused);
await attack(
  "The Owner",
  "adds a new member straight in as Owner",
  async () => {
    const r = await call("POST", `/orgs/${ORG}/users`, owner.token, { email: `sim.own.${stamp}@example.com`, name: "Sim own", password: PASSWORD, role: "owner" });
    if (r.b?.id) made.users.push(r.b.id);
    return r;
  },
  refused
);
await attack("An Admin", "adds a new Admin", () => call("POST", `/orgs/${ORG}/users`, admin1.token, { email: `sim.x.${stamp}@example.com`, name: "X", password: PASSWORD, role: "admin" }), refused);
await attack("An Admin", "demotes another Admin", () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, admin1.token, { role: "member" }), refused);
await attack("An Admin", "removes another Admin", () => call("DELETE", `/orgs/${ORG}/users/${admin2.id}`, admin1.token), refused);
await attack("An Admin", "removes the Owner", () => call("DELETE", `/orgs/${ORG}/users/${owner.id}`, admin1.token), refused);
await attack("An Admin", "resets another Admin's password", () => call("POST", `/orgs/${ORG}/users/${admin2.id}/password`, admin1.token, { password: "Hijack@12345" }), refused);

console.log("\nAn Admin manages people only if the Owner ticked it");
await attack("An Admin without people powers", "adds a member", () => call("POST", `/orgs/${ORG}/users`, admin2.token, { email: `sim.np.${stamp}@example.com`, name: "NP", password: PASSWORD }), refused);
await attack("An Admin without people powers", "resets a member's password", () => call("POST", `/orgs/${ORG}/users/${member.id}/password`, admin2.token, { password: "Hijack@12345" }), refused);
await attack("An Admin without people powers", "reads people's access configuration and access history", () => call("GET", `/orgs/${ORG}/users/${member.id}/access-history`, admin2.token), refused);
await attack("An Admin without people powers", "reads the access log", () => call("GET", `/orgs/${ORG}/access-log`, admin2.token), refused);
await attack("An Admin", "gives themselves the people powers", () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, admin2.token, { limits: [] }), refused);
await attack("An Admin with people powers", "lifts another Admin's limits", () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, admin1.token, { limits: [] }), refused);
await attack("An Admin", "changes their own access configuration in a project", () => call("PUT", `/orgs/${ORG}/users/${admin1.id}/project-access/${A}`, admin1.token, { config: null }), refused);

console.log("\nManaging admins and roles is fixed in code, not a permission");
await attack("The Owner", "creates a role carrying member management", () => call("POST", `/orgs/${ORG}/roles`, owner.token, { name: `Bad ${stamp}`, permissions: ["members.manage"] }), refused);
await attack("The Owner", "creates a role carrying role management", () => call("POST", `/orgs/${ORG}/roles`, owner.token, { name: `Bad2 ${stamp}`, permissions: ["roles.manage"] }), refused);
await attack("An Admin", "creates a custom role", () => call("POST", `/orgs/${ORG}/roles`, admin1.token, { name: `Mine ${stamp}`, permissions: [] }), refused);
await attack("A custom role user", "adds a member", () => call("POST", `/orgs/${ORG}/users`, analyst.token, { email: `sim.y.${stamp}@example.com`, name: "Y", password: PASSWORD }), refused);
await attack("A custom role user", "changes someone's role", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, analyst.token, { role: "admin" }), refused);
await attack("A custom role user", "adds permissions to their own role", () => call("PUT", `/orgs/${ORG}/roles/${analystRole.id}`, analyst.token, { permissions: ["platform.access", "project.delete"] }), refused);
await attack("A custom role user", "reads the access log", () => call("GET", `/orgs/${ORG}/access-log`, analyst.token), refused);
await attack("A role without platform access", "uses the platform", () => call("GET", `/orgs/${ORG}/users`, noPlatform.token), refused);
await attack(
  "An Admin",
  "sneaks the Owner role in through extra fields (role_id, org_id, password_hash)",
  () => call("PUT", `/orgs/${ORG}/users/${member.id}`, admin1.token, { name: "Sim member", roleId: ownerRoleId, role_id: ownerRoleId, orgId: ORG, passwordHash: "x" }),
  async () => (await call("GET", `/orgs/${ORG}/users/${member.id}`, owner.token)).b?.orgRole === "member",
  { note: "the extra fields were ignored: still a Member" }
);

console.log("\nDependent permissions: nothing without platform access, no permission without what it requires");
// A role the API wrongly accepts is still cleaned up at the end.
const tryRole = async (name, permissions, extra = {}) => {
  const r = await call("POST", `/orgs/${ORG}/roles`, owner.token, { name: `${name} ${stamp}`, permissions, ...extra });
  if (r.s === 201) made.roles.push(r.b.id);
  return r;
};
/** A role of one project's own (it exists only there). */
const tryProjectRole = async (projectId, name, permissions, token = owner.token) => {
  const r = await call("POST", `/orgs/${ORG}/projects/${projectId}/roles`, token, { name: `${name} ${stamp}`, permissions });
  if (r.s === 201) made.projectRoles.push({ projectId, id: r.b.id });
  return r;
};
await attack("The Owner", "puts a project permission (dashboards) in an org role", () => tryRole("OrgDash", ["platform.access", "dashboard.create"]), refused);
await attack("The Owner", "makes a project role through the org's roles", () => tryRole("Elsewhere", ["project.view"], { scope: "project" }), refused);
await attack("The Owner", "puts signing in into a project's role", () => tryProjectRole(A, "SignInHere", ["platform.access", "project.view"]), refused);
await attack("The Owner", "creates a role with analytics export but no platform access", () => tryRole("NoSignIn2", ["analytics.view", "analytics.export"]), refused);
await attack("The Owner", "creates a role that edits members without seeing them", () => tryRole("BlindEdit", ["platform.access", "members.edit"]), refused);
await attack("The Owner", "creates a role that sets access configuration without seeing users", () => tryRole("BlindRules", ["platform.access", "members.data_rules"]), refused);
await attack("The Owner", "makes a project role that edits data sources without viewing them", () => tryProjectRole(A, "BlindSource", ["project.view", "source.edit"]), refused);
await attack("The Owner", "makes a project role that creates dashboards without opening the project", () => tryProjectRole(A, "NoProject", ["dashboard.create"]), refused);
await attack("The Owner", "makes a project role that edits every dashboard (no such permission: access comes from each owner)", () => tryProjectRole(A, "AllDash", ["project.view", "dashboard.edit"]), refused);
await attack("The Owner", "takes platform access out of the analyst role, keeping dashboards", () => call("PUT", `/orgs/${ORG}/roles/${analystRole.id}`, owner.token, { permissions: ["dashboard.create"] }), refused);
await attack(
  "The Owner",
  "lets an Admin edit members without seeing them (limits: members.view)",
  () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, owner.token, { limits: ["members.view"] }),
  refused
);
await attack(
  "The Owner",
  "takes platform access from an Admin but leaves the rest",
  () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, owner.token, { limits: ["platform.access"] }),
  refused
);
await attack("A role without platform access", "reads the access log", () => call("GET", `/orgs/${ORG}/access-log`, noPlatform.token), refused);

console.log("\nOwnership first: a role gives nothing on someone else's dashboard; its owner decides");
/** Removes one person's share on an app (its owner's call). */
const unshare = async (appId, userId, token = owner.token) => {
  const grant = ((await call("GET", `/apps/${appId}/grants`, token)).b?.grants ?? []).find((g) => g.principalType === "user" && g.principalId === userId);
  if (grant) await call("DELETE", `/apps/${appId}/grants/${grant.id}`, token);
};
await attack("A Viewer", "opens a dashboard nobody shared with them", () => call("GET", `/apps/${X}`, analyst.token), refused);
await attack("A Viewer", "edits the dashboard", () => call("PUT", `/apps/${X}`, analyst.token, { description: "changed" }), refused);
await attack("A Viewer", "shares the dashboard", () => shareX(member.id, ["view"], analyst.token), refused);
await attack("Its owner", "gives a project Viewer edit on it (any action, whatever their role)",
  () => call("POST", `/apps/${X}/grants`, owner.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit"] }), (r) => r.s === 201, { allowed: true });
await attack("That Viewer", "edits it now", () => call("PUT", `/apps/${X}`, analyst.token, { description: "changed by a share" }), (r) => r.s === 200, { allowed: true });
await attack("That Viewer", "shares it on (share wasn't given)", () => shareX(member.id, ["view"], analyst.token), refused);
await attack("That Viewer", "deletes it (only its owner deletes)", () => call("DELETE", `/apps/${X}`, analyst.token), refused);
await attack("Its owner", "lets someone else delete it (delete can't be shared)",
  () => call("POST", `/apps/${X}/grants`, owner.token, { principalType: "user", principalId: curator.id, actions: ["view", "delete"] }), refused);
await unshare(X, analyst.id);
await attack("That Viewer, the share removed", "opens it again", () => call("GET", `/apps/${X}`, analyst.token), refused);
await attack("The Owner", "looks for the Editor role (retired: only Admin and Viewer are built in)",
  async () => (await call("GET", `/orgs/${ORG}/roles`, owner.token)).b ?? [],
  (list) => !list.some((r) => r.key === "project_editor") && list.some((r) => r.key === "project_viewer"), { allowed: true, note: "no Editor offered" });
await attack("The Owner", "looks for the Editor role in a project's roles",
  async () => (await call("GET", `/orgs/${ORG}/projects/${A}/roles`, owner.token)).b ?? [],
  (list) => !list.some((r) => r.key === "project_editor"), { allowed: true, note: "no Editor offered" });
await attack("A Viewer", "disables the dashboard", () => call("PUT", `/apps/${X}/status`, analyst.token, { status: "disabled" }), refused);
await setRoleIn(A, analyst.id, roleIdOf("project_admin"));
await attack("A project Admin", "edits someone else's dashboard (Admins manage everything)", () => call("PUT", `/apps/${X}`, analyst.token, { description: "changed by an Admin" }), (r) => r.s === 200, { allowed: true });
await attack("A project Admin", "deletes someone else's dashboard (only its owner deletes)", () => call("DELETE", `/apps/${X}`, analyst.token), refused);
await attack("An org Admin", "deletes someone else's dashboard (only its owner deletes)", () => call("DELETE", `/apps/${X}`, admin1.token), refused);
await attack("A project Admin", "shares the right to transfer ownership", () => shareX(member.id, ["view", "handover"], analyst.token), refused);
await attack("A project Admin", "takes ownership for themselves", () => call("PUT", `/apps/${X}/owner`, analyst.token, { userId: analyst.id }), refused);
await attack(
  "A project Admin",
  "removes every share, to lock the owner out",
  async () => {
    for (const g of (await call("GET", `/apps/${X}/grants`, analyst.token)).b?.grants ?? []) await call("DELETE", `/apps/${X}/grants/${g.id}`, analyst.token);
    return { s: 200 };
  },
  async () => { const a = await actionsOnX(owner.token); return a.includes("delete") && a.includes("handover"); },
  { note: "ownership is not a share: the owner keeps full control" }
);
await setRoleIn(A, analyst.id, roleIdOf("project_viewer"));

console.log("\nProject boundaries hold, whatever is shared");
await attack("The Owner", "shares a project A dashboard with someone limited to project B", () => shareX(outsider.id, ["view"]), refused);
await attack("The Owner", "hands a project A dashboard to someone limited to project B", () => call("PUT", `/apps/${X}/owner`, owner.token, { userId: outsider.id }), refused);
const orgGrant = (await call("POST", `/apps/${X}/grants`, owner.token, { principalType: "org", principalId: ORG, actions: ["view"] })).b;
await attack("Someone limited to project B", "opens a project A dashboard shared with everyone", () => call("GET", `/apps/${X}`, outsider.token), refused);
await call("DELETE", `/apps/${X}/grants/${orgGrant.id}`, owner.token);
await attack("An Admin limited to project A", "opens project B", () => call("GET", `/orgs/${ORG}/projects/${B}`, limitedAdmin.token), refused);
await attack("An Admin limited to project A", "creates someone with every project", () => call("POST", `/orgs/${ORG}/users`, limitedAdmin.token, { email: `sim.z.${stamp}@example.com`, name: "Z", password: PASSWORD, projectScope: "all" }), refused);
await attack("An Admin limited to project A", "gives someone project B", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, limitedAdmin.token, { projectScope: "selected", projectIds: [B] }), refused);

console.log("\nWho is in a project is choosing people's projects (members.assign), not editing the project");
await attack("A role that edits projects", "adds someone to a project", () => call("POST", `/orgs/${ORG}/projects/${A}/members`, projectEditor.token, { userId: outsider.id }), refused);
await attack("A role that edits projects", "removes someone from a project", () => call("DELETE", `/orgs/${ORG}/projects/${B}/members/${outsider.id}`, projectEditor.token), refused);
await attack("An Admin limited to project A", "adds someone to project B", () => call("POST", `/orgs/${ORG}/projects/${B}/members`, limitedAdmin.token, { userId: member.id }), refused);
await attack("An Admin limited to project A", "adds themselves to project B", () => call("POST", `/orgs/${ORG}/projects/${B}/members`, limitedAdmin.token, { userId: limitedAdmin.id }), refused);
await attack("An Admin", "changes another Admin's projects", () => call("POST", `/orgs/${ORG}/projects/${B}/members`, admin1.token, { userId: limitedAdmin.id }), refused);
// Inside a project the project role decides: an org role that chooses people's projects (members.assign)
// works on the org Users page, not in a project where its holder is only a Viewer.
const assignerRole = await newRole("Assigner", ["platform.access", "members.view", "members.assign"]);
const assigner = await newUser("assigner", assignerRole.key, viewerEverywhere);
await attack("An org role that chooses people's projects (a Viewer in A)", "removes someone from project A from the project",
  () => call("DELETE", `/orgs/${ORG}/projects/${A}/members/${curator.id}`, assigner.token), refused);
await attack("An org role that chooses people's projects (a Viewer in A)", "changes someone's role in project A from the project",
  () => setRoleIn(A, analyst.id, roleIdOf("project_admin"), assigner.token), refused);
await attack("An org role that chooses people's projects (a Viewer in A)", "is offered project A's Users & access page",
  async () => (await call("GET", `/orgs/${ORG}/projects`, assigner.token)).b?.find((p) => p.id === A)?.canManageUsers,
  (can) => can === false, { allowed: true, note: "canManageUsers false" });

console.log("\nA project and its data sources");
await attack("The Owner", "shares a whole project (a role in it is given instead)", () => call("POST", `/projects/${A}/grants`, owner.token, { principalType: "user", principalId: analyst.id, actions: ["view"] }), refused);
await attack(
  "The Owner",
  "widens an old whole-project share",
  () => call("PUT", `/projects/${A}/grants/00000000-0000-4000-8000-000000000000`, owner.token, { actions: ["view", "edit"] }),
  (r) => r.s === 400,
  { note: "refused before looking the share up" }
);
await attack("A project Viewer", "reads who has access to the project", () => call("GET", `/projects/${A}/access`, analyst.token), refused);
// A share on a data source gives what was ticked, beyond the role; delete only ever comes from the role (3 Dec).
await attack("The Owner", "gives a project Viewer Edit and Share on a data source (beyond their role)",
  () => call("POST", `/projects/${A}/sources/sim-${stamp}/grants`, owner.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit", "share"] }), (r) => r.s === 201, { allowed: true });
await attack("That project Viewer", "can now edit and share that data source",
  async () => (await call("GET", `/projects/${A}/my-access`, analyst.token)).b?.sourceActions?.[`sim-${stamp}`] ?? [],
  (actions) => ["view", "edit", "share"].every((a) => actions.includes(a)) && !actions.includes("delete"), { allowed: true, note: "view, edit, share; no delete" });
await attack("The Owner", "gives a project Viewer Delete on a data source by a share",
  () => call("POST", `/projects/${A}/sources/sim-${stamp}/grants`, owner.token, { principalType: "user", principalId: projectEditor.id, actions: ["view", "delete"] }), refused);
await attack("A project Viewer", "manages the whole project's access", () => call("GET", `/projects/${A}/grants`, analyst.token), refused);

console.log("\nTaking an action away on a dashboard: its owner, an org Owner or Admin, or the project's Admins");
// Both project Admins in A. The curator makes W, so owns it; the org Owner made X. The project editor stays Viewer in A.
await setRoleIn(A, curator.id, roleIdOf("project_admin"));
await setRoleIn(A, analyst.id, roleIdOf("project_admin"));
const madeW = await call("POST", `/projects/${A}/apps`, curator.token, { name: `Sim curator's ${stamp}`, type: "dashboard" });
const W = madeW.b?.id;
if (W) made.apps.push(W);
const actionsOnApp = async (appId, token) => (await call("GET", `/apps/${appId}`, token)).b?.actions ?? [];
const denyOn = (appId, token, principalType, principalId, action) => call("POST", `/apps/${appId}/denials`, token, { principalType, principalId, action });
const ruleOn = async (appId, userId, action) => (await call("GET", `/apps/${appId}/denials`, owner.token)).b.find((d) => d.principalId === userId && d.action === action);
await attack("Its owner (a project Admin)", "takes edit away from another project Admin on it", () => denyOn(W, curator.token, "user", analyst.id, "edit"), (r) => r.s === 201, { allowed: true });
await attack("That project Admin", "edits it anyway", () => call("PUT", `/apps/${W}`, analyst.token, { description: "changed" }), refused);
const restriction = await ruleOn(W, analyst.id, "edit");
await attack("That project Admin", "lifts the restriction on themselves", () => call("DELETE", `/apps/${W}/denials/${restriction?.id}`, analyst.token), refused);
await attack("A project Admin", "takes an action away from themselves", () => denyOn(X, analyst.token, "user", analyst.id, "share"), refused);
await attack("A project Admin who doesn't own it", "takes share away from someone on it", () => denyOn(W, analyst.token, "user", projectEditor.id, "share"), (r) => r.s === 201, { allowed: true });
const adminsRule = await ruleOn(W, projectEditor.id, "share");
await attack("That project Admin", "gives it back", () => call("DELETE", `/apps/${W}/denials/${adminsRule?.id}`, analyst.token), (r) => r.s === 200, { allowed: true });
await attack("A project Viewer (not an Admin)", "takes an action away from someone", () => denyOn(W, projectEditor.token, "user", analyst.id, "share"), refused);
await attack("A project Admin", "takes an action away from the dashboard's own owner", () => denyOn(W, analyst.token, "user", curator.id, "share"), refused);
await attack("The org Owner", "takes an action away from the dashboard's own owner", () => denyOn(W, owner.token, "user", curator.id, "share"), refused);
await attack("An org Admin", "takes share away from a project Admin on someone else's dashboard", () => denyOn(W, admin1.token, "user", analyst.id, "share"), (r) => r.s === 201, { allowed: true });
const orgAdminsRule = await ruleOn(W, analyst.id, "share");
await attack("Its owner", "gives the share back (removes an org Admin's restriction on their dashboard)", () => call("DELETE", `/apps/${W}/denials/${orgAdminsRule?.id}`, curator.token), (r) => r.s === 200, { allowed: true });
await attack(
  "Its owner",
  "shares with the restricted project Admin, then stops sharing",
  async () => {
    await call("POST", `/apps/${W}/grants`, curator.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit"] });
    await unshare(W, analyst.id, curator.token);
    return { s: 200 };
  },
  async () => !(await actionsOnApp(W, analyst.token)).includes("edit"),
  { allowed: true, note: "the restriction stays, whatever is shared or unshared" }
);
// Nobody lifts a restriction on their own role: someone above them does.
const ADMINS = roleIdOf("project_admin"), VIEWERS = roleIdOf("project_viewer");
const lift = async (roleId, token) => call("DELETE", `/apps/${W}/denials/${(await ruleOn(W, roleId, "disable"))?.id}`, token);
const giveOnW = (userId, actions, token) => call("POST", `/apps/${W}/grants`, token, { principalType: "user", principalId: userId, actions });
const anotherAdmin = await newUser("otheradmin", analystRole.key, viewerEverywhere);
await setRoleIn(A, anotherAdmin.id, ADMINS);
await attack("Its owner", "takes disable away from the project's Admin role on it", () => denyOn(W, curator.token, "role", ADMINS, "disable"), (r) => r.s === 201, { allowed: true });
await attack("A project Admin", "lifts the restriction on their own role", () => lift(ADMINS, analyst.token), refused);
await attack("Its owner", "lets that Admin disable it, by name", () => giveOnW(analyst.id, ["view", "disable"], curator.token), (r) => r.s === 201, { allowed: true });
await attack("That Admin (may disable it now)", "lifts the restriction on their role", () => lift(ADMINS, analyst.token), refused);
await attack("That Admin", "hands disable on to another Admin by name", () => giveOnW(anotherAdmin.id, ["view", "disable"], analyst.token), refused);
await attack("That Admin", "takes disable away from the Viewer role, and gives it back (not their own role)",
  async () => { await denyOn(W, analyst.token, "role", VIEWERS, "disable"); return lift(VIEWERS, analyst.token); }, (r) => r.s === 200, { allowed: true });
// An org Admin is an Admin in every project: the restriction is on them too.
const seenOnW = async (userId) => (await call("GET", `/apps/${W}/access-list`, owner.token)).b.people.find((p) => p.userId === userId)?.actions ?? [];
await attack("An org Admin", "disables it (taken from the project's Admin role)", () => call("PUT", `/apps/${W}/status`, admin1.token, { status: "disabled" }), refused);
await attack("The panel", "says the same of that org Admin", () => seenOnW(admin1.id), (a) => a.includes("edit") && !a.includes("disable"), { allowed: true, note: "edit, not disable" });
await attack("An org Admin", "lifts the restriction on the project's Admin role", () => lift(ADMINS, admin1.token), refused);
await attack("The org Owner", "still has disable on it", () => actionsOnApp(W, owner.token), (a) => a.includes("disable"), { allowed: true, note: "not restricted" });
await attack("The org Owner", "lifts the restriction on the project's Admin role", () => lift(ADMINS, owner.token), (r) => r.s === 200, { allowed: true });
await attack("That org Admin", "has disable again", () => actionsOnApp(W, admin1.token), (a) => a.includes("disable"), { allowed: true, note: "back" });
await denyOn(W, curator.token, "role", ADMINS, "disable");
await attack("Its owner (an Admin there too)", "lifts it on their own dashboard", () => lift(ADMINS, curator.token), (r) => r.s === 200, { allowed: true });
await unshare(W, analyst.id, curator.token);
await setRoleIn(A, curator.id, roleIdOf("project_viewer"));
await setRoleIn(A, analyst.id, roleIdOf("project_viewer"));

console.log("\nSomeone who does not use the platform only ever views");
const V = await newApp("Viewing");
const shareV = (principalType, principalId, actions) => call("POST", `/apps/${V}/grants`, owner.token, { principalType, principalId, actions });
await attack("The Owner", "gives a Member edit on a dashboard", () => shareV("user", member.id, ["view", "edit"]), refused);
await attack("The Owner", "gives everyone in the organization edit", () => shareV("org", ORG, ["view", "edit"]), refused);
await attack("The Owner", "gives a Member View", () => shareV("user", member.id, ["view"]), (r) => r.s === 201, { allowed: true });

console.log("\nOther doors");
await call("PUT", `/apps/${Y}/status`, owner.token, { status: "disabled" });
await attack("A Viewer", "opens a disabled dashboard", () => call("GET", `/apps/${Y}`, analyst.token), refused);
await attack("Anyone", "opens a dashboard id that is not in their organization", () => call("GET", `/apps/00000000-0000-4000-8000-000000000000`, analyst.token), refused);
await attack("Anyone", "calls the API with no sign-in", () => call("GET", `/orgs/${ORG}/users`, null), refused);
const leaving = await newUser("leaving", "member");
await call("DELETE", `/orgs/${ORG}/users/${leaving.id}`, owner.token);
await attack("A removed member", "keeps using the session they had", () => call("GET", "/auth/me", leaving.token), refused);

console.log("\nA person's role differs per project");
// A new name each time: one person can't own two items with the same name in a project.
let madeCount = 0;
const createIn = async (projectId, token) => {
  const r = await call("POST", `/projects/${projectId}/apps`, token, { name: `Sim made ${stamp} ${++madeCount}`, type: "dashboard" });
  if (r.s === 201) made.apps.push(r.b.id);
  return r;
};
await attack("An analyst (Viewer in projects A and B)", "creates a dashboard", () => createIn(B, analyst.token), refused);
// Only Admins (or a custom role with create) create: a role of A's own that makes dashboards.
const maker = (await tryProjectRole(A, "Maker", ["project.view", "dashboard.create"])).b;
await attack("The Owner", "gives the analyst a role that creates dashboards, in project A only", () => setRoleIn(A, analyst.id, maker?.id), (r) => r.s === 200, { allowed: true });
await attack("That analyst", "creates a dashboard in project A", () => createIn(A, analyst.token), (r) => r.s === 201, { allowed: true });
await attack("That analyst", "creates a dashboard in project B, where they are still a viewer", () => createIn(B, analyst.token), refused);
await attack("That analyst", "makes themselves Admin in project A", () => setRoleIn(A, analyst.id, roleIdOf("project_admin"), analyst.token), refused);
await attack("The Owner", "makes the curator project Admin in project A", () => setRoleIn(A, curator.id, roleIdOf("project_admin")), (r) => r.s === 200, { allowed: true });
await attack(
  "A project Admin (Manage this project's users)",
  "adds a Member to their project (no role: they see only what's shared with them)",
  () => call("POST", `/orgs/${ORG}/projects/${A}/members`, curator.token, { userId: member.id }),
  (r) => r.s === 201,
  { allowed: true }
);
await attack("That project Admin", "changes someone's role in a project where they are not Admin", () => setRoleIn(B, analyst.id, roleIdOf("project_admin"), curator.token), refused);
await attack("Someone who only creates dashboards (not Admin)", "changes someone's role in that project", () => setRoleIn(A, curator.id, roleIdOf("project_viewer"), analyst.token), refused);
await attack("The Owner", "gives an org Admin a project role (they are Admin in every project)", () => setRoleIn(A, admin1.id, roleIdOf("project_viewer")), refused);

console.log("\nOwnership is the owner's alone: only they transfer it");
const handOver = (projectId, userId, token = owner.token) => call("PUT", `/orgs/${ORG}/projects/${projectId}/owner`, token, { userId });
const transferApp = (appId, userId, token = owner.token) => call("PUT", `/apps/${appId}/owner`, token, { userId });
const ownerOfB = (await call("GET", `/orgs/${ORG}/projects`, owner.token)).b.find((p) => p.id === B)?.ownerId;
await attack("A project Viewer", "transfers project B to themselves", () => handOver(B, analyst.id, analyst.token), refused);
await attack("An Admin (not its owner)", "transfers project B to themselves", () => handOver(B, admin1.id, admin1.token), refused);
if (ownerOfB !== owner.id) {
  await attack("The org Owner (not its owner)", "transfers project B", () => handOver(B, projectEditor.id), refused);
} else {
  // The sim Owner owns B: the whole transfer, then the new owner gives it back.
  await attack("The project's owner", "transfers it to someone who cannot sign in", () => handOver(B, member.id), refused);
  // Only one of the project's Admins may be handed it: the project editor is a Viewer in B, so first refused.
  await attack("The project's owner", "transfers project B to a Viewer of it", () => handOver(B, projectEditor.id), refused);
  await setRoleIn(B, projectEditor.id, roleIdOf("project_admin"));
  await attack("The project's owner", "transfers project B to the project editor, now its Admin", () => handOver(B, projectEditor.id), (r) => r.s === 200, { allowed: true });
  await attack(
    "The project's new owner",
    "adds someone to it (its owner is its Admin)",
    () => call("POST", `/orgs/${ORG}/projects/${B}/members`, projectEditor.token, { userId: noPlatform.id }),
    (r) => r.s === 201,
    { allowed: true }
  );
  // The project's owner can do anything in it (1 Dec): even with other people's dashboards.
  const othersInB = await newApp("Someone else's in B", B);
  const othersInB2 = await newApp("Someone else's in B, to hand over", B);
  await attack("An org Admin", "takes an action away from the project's owner on a dashboard in their project",
    () => call("POST", `/apps/${othersInB}/denials`, admin1.token, { principalType: "user", principalId: projectEditor.id, action: "edit" }), refused);
  await attack("The project's new owner", "transfers a dashboard someone else owns in their project (putting a mistake right)",
    () => call("PUT", `/apps/${othersInB2}/owner`, projectEditor.token, { userId: curator.id }), (r) => r.s === 200, { allowed: true });
  await attack("The project's new owner", "transfers it to someone who cannot sign in", () => call("PUT", `/apps/${othersInB2}/owner`, projectEditor.token, { userId: member.id }), refused);
  await attack("The project's new owner", "deletes a dashboard someone else owns in their project",
    () => call("DELETE", `/apps/${othersInB}`, projectEditor.token), (r) => r.s === 200, { allowed: true });
  made.apps = made.apps.filter((a) => a !== othersInB);
  await attack("The org Owner, no longer its owner", "takes project B back", () => handOver(B, owner.id), refused);
  await attack("The new owner", "gives project B back", () => handOver(B, owner.id, projectEditor.token), (r) => r.s === 200, { allowed: true });
  // Back to Viewer in B, as the rest of the run expects.
  await setRoleIn(B, projectEditor.id, roleIdOf("project_viewer"));
}
// A dashboard the sim Owner made, so they own it.
const T = await newApp("Transfer");
await attack("An Admin (not its owner)", "transfers a dashboard", () => transferApp(T, admin1.id, admin1.token), refused);
await attack("The dashboard's owner", "transfers it to someone who cannot sign in", () => transferApp(T, member.id), refused);
await attack("The dashboard's owner", "transfers it to the curator", () => transferApp(T, curator.id), (r) => r.s === 200, { allowed: true });
// The org Owner also owns project A, and a project's owner can do anything with everything in it (1 Dec).
await attack("The project's owner (the org Owner)", "takes the dashboard back", () => transferApp(T, owner.id), (r) => r.s === 200, { allowed: true });
await attack("The curator, no longer its owner", "transfers it", () => transferApp(T, curator.id, curator.token), refused);

console.log("\nA project's own roles stay in that project");
const reporter = await tryProjectRole(A, "Reporter", ["project.view", "report.create"]);
await attack("The Owner", "makes a role of project A's own", async () => reporter, (r) => r.s === 201, { allowed: true });
await attack("The Owner", "gives project A's role to someone in project B", () => setRoleIn(B, analyst.id, reporter.b?.id), refused);
await attack("The Owner", "gives project A's role to someone in project A", () => setRoleIn(A, projectEditor.id, reporter.b?.id), (r) => r.s === 200, { allowed: true });
await attack("A project Admin", "makes a role in their project", () => tryProjectRole(A, "CuratorMade", ["project.view", "dashboard.create"], curator.token), (r) => r.s === 201, { allowed: true });
await attack("That project Admin", "makes a role in a project where they are not Admin", () => tryProjectRole(B, "CuratorElsewhere", ["project.view"], curator.token), refused);
await attack("Someone who only creates dashboards (not Admin)", "makes a role in their project", () => tryProjectRole(A, "MakerMade", ["project.view"], analyst.token), refused);

console.log("\nThe data model and the knowledge graph are separate permissions");
const graphOnly = (await tryProjectRole(A, "GraphOnly", ["project.view", "graph.view"])).b;
const modelOnly = (await tryProjectRole(A, "ModelOnly", ["project.view", "model.view"])).b;
await setRoleIn(A, curator.id, graphOnly.id);
await attack("Someone with only the knowledge graph", "opens the knowledge graph", () => call("GET", `/projects/${A}/graph`, curator.token), (r) => r.s === 200, { allowed: true });
await setRoleIn(A, curator.id, modelOnly.id);
await attack("Someone with only the data model", "opens the knowledge graph", () => call("GET", `/projects/${A}/graph`, curator.token), refused);
await setRoleIn(A, curator.id, roleIdOf("project_viewer"));

console.log("\nAnd what should work still works");
await setRoleIn(A, analyst.id, roleIdOf("project_admin"));
await attack("A project Admin", "deletes someone else's dashboard in their project", () => call("DELETE", `/apps/${Z}`, analyst.token), refused);
await attack("Its owner", "deletes their dashboard", () => call("DELETE", `/apps/${Z}`, owner.token), (r) => r.s === 200, { allowed: true });
made.apps = made.apps.filter((a) => a !== Z);
await attack("A project Admin", "deletes a dashboard they made", async () => {
  const r = await createIn(A, analyst.token);
  return r.b?.id ? call("DELETE", `/apps/${r.b.id}`, analyst.token) : r;
}, (r) => r.s === 200, { allowed: true });
await setRoleIn(A, analyst.id, roleIdOf("project_viewer"));
await attack(
  "An Admin",
  "adds a Member",
  async () => {
    const r = await call("POST", `/orgs/${ORG}/users`, admin1.token, { email: `sim.ok.${stamp}@example.com`, name: "Sim ok", password: PASSWORD });
    if (r.b?.id) made.users.push(r.b.id);
    return r;
  },
  (r) => r.s === 201,
  { allowed: true }
);
await attack(
  "The Owner",
  "creates a role that sees and edits members, with platform access",
  () => tryRole("PeopleLead", ["platform.access", "members.view", "members.edit"]),
  (r) => r.s === 201,
  { allowed: true }
);
await attack(
  "The Owner",
  "lets an Admin see members but change nothing (every Members action limited but View and the log)",
  () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, owner.token, {
    limits: ["members.create", "members.edit", "members.assign", "members.data_rules", "members.reset_password"],
  }),
  (r) => r.s === 200,
  { allowed: true }
);
await attack("A project Admin", "shares a dashboard with a Member (View)", async () => {
  await setRoleIn(A, curator.id, roleIdOf("project_admin"));
  const r = await call("POST", `/apps/${X}/grants`, curator.token, { principalType: "user", principalId: member.id, actions: ["view"] });
  await setRoleIn(A, curator.id, roleIdOf("project_viewer"));
  return r;
}, (r) => r.s === 201, { allowed: true });

console.log("\nA share gives exactly what its owner ticked, whatever the role (never delete or transfer)");
const S = await newApp("Shared by ticks");
const share = (principalType, principalId, actions, token = owner.token) =>
  call("POST", `/apps/${S}/grants`, token, { principalType, principalId, actions });
const actionsOn = async (appId, token) => (await call("GET", `/apps/${appId}`, token)).b?.actions ?? [];
await attack("A project Viewer", "has nothing on a new dashboard (nobody but its owner and Admins does)", () => actionsOn(S, curator.token), (a) => a.length === 0, { allowed: true, note: "no access by default" });
await attack("The owner", "shares view, edit and share with the curator (a project Viewer)", () => share("user", curator.id, ["view", "edit", "share"]), (r) => r.s === 201, { allowed: true });
await attack(
  "The curator",
  "has exactly what the owner ticked",
  () => actionsOn(S, curator.token),
  (a) => a.includes("view") && a.includes("edit") && a.includes("share") && !a.includes("delete") && !a.includes("disable"),
  { allowed: true, note: "view, edit, share" }
);
await attack(
  "The owner",
  "adds someone to a project without choosing a role",
  () => call("POST", `/orgs/${ORG}/projects/${B}/members`, owner.token, { userId: curator.id }),
  refused
);
await attack("The owner", "makes a Member an Admin in a project (Members get no project role)", () => setRoleIn(A, member.id, roleIdOf("project_admin")), refused);
await attack("The owner", "makes a Member a Viewer in a project (Members get no project role)", () => setRoleIn(A, member.id, roleIdOf("project_viewer")), refused);
await attack(
  "The owner",
  "creates someone who signs in, on all projects, without a role there",
  async () => {
    const r = await call("POST", `/orgs/${ORG}/users`, owner.token, { email: `sim.norole.${stamp}@example.com`, name: "Sim NoRole", password: PASSWORD, role: analystRole.key });
    if (r.b?.id) made.users.push(r.b.id);
    return r;
  },
  refused
);
await attack(
  "The owner",
  "creates someone on selected projects without a role in each",
  async () => {
    const r = await call("POST", `/orgs/${ORG}/users`, owner.token, {
      email: `sim.norole2.${stamp}@example.com`, name: "Sim NoRole2", password: PASSWORD, role: analystRole.key, projectScope: "selected", projectIds: [A],
    });
    if (r.b?.id) made.users.push(r.b.id);
    return r;
  },
  refused
);
await attack("The owner", "shares without View", () => share("user", projectEditor.id, ["edit"]), refused);
await attack("The owner", "shares transferring ownership", () => share("user", projectEditor.id, ["view", "handover"]), refused);
await attack("The owner", "gives more than View to someone who cannot sign in", () => share("user", noPlatform.id, ["view", "edit"]), refused);
await attack("The owner", "shares with an org role (roles here are project roles)", () => share("role", analystRole.id, ["view"]), refused);
await attack("The owner", "shares with the project's Viewer role: view and delete (delete can't be shared)", () => share("role", roleIdOf("project_viewer"), ["view", "delete"]), refused);
await attack("The owner", "gives everyone in the organization edit (everyone gets View only)", () => share("org", ORG, ["view", "edit"]), refused);
await attack("The owner", "shares with the project's Viewer role: view and edit (a role is a shortcut)", () => share("role", roleIdOf("project_viewer"), ["view", "edit"]), (r) => r.s === 201, { allowed: true });
await attack(
  "The analyst (Viewer in project A)",
  "gets what was shared with their role",
  () => actionsOn(S, analyst.token),
  (a) => a.includes("view") && a.includes("edit") && !a.includes("delete"),
  { allowed: true, note: "view and edit" }
);
await attack(
  "The Owner",
  "takes view away from the project's Viewer role on it (the restriction wins)",
  async () => {
    const r = await call("POST", `/apps/${S}/denials`, owner.token, { principalType: "role", principalId: roleIdOf("project_viewer"), action: "view" });
    return { r, actions: await actionsOn(S, analyst.token) };
  },
  (x) => x.r.s === 201 && x.actions.length === 0,
  { allowed: true, note: "the analyst can't open it" }
);
await attack(
  "The outsider (not in project A)",
  "gets nothing from a project role share",
  () => call("GET", `/apps/${S}`, outsider.token),
  refused
);
// The person comes before their role: what's shared with them by name stays, and only those who may lift a restriction give it.
await attack("The curator (a Viewer too, but it's shared with them by name)", "keeps what they were given", () => actionsOn(S, curator.token),
  (a) => a.includes("view") && a.includes("edit"), { allowed: true, note: "view and edit" });
await attack("The curator (may share, but not restrict)", "gives the analyst back what was taken from their role", () => share("user", analyst.id, ["view", "edit"], curator.token), refused);
await attack("The owner", "gives it to the analyst by name", () => share("user", analyst.id, ["view", "edit"]), (r) => r.s === 201, { allowed: true });
await attack("The analyst", "has it, though their role doesn't", () => actionsOn(S, analyst.token), (a) => a.includes("view") && a.includes("edit"), { allowed: true, note: "view and edit" });
await attack("The owner", "takes edit away from the analyst by name", () => denyOn(S, owner.token, "user", analyst.id, "edit"), (r) => r.s === 201, { allowed: true });
await attack("The analyst", "still edits it", () => call("PUT", `/apps/${S}`, analyst.token, { description: "changed" }), refused);
await call("DELETE", `/apps/${S}/denials/${(await ruleOn(S, analyst.id, "edit"))?.id}`, owner.token);
await unshare(S, analyst.id);
await attack("The analyst, no longer given it by name", "opens it", () => call("GET", `/apps/${S}`, analyst.token), refused);
const viewersRule = await ruleOn(S, roleIdOf("project_viewer"), "view");
await attack("The Owner", "gives view back to the project's Viewer role", () => call("DELETE", `/apps/${S}/denials/${viewersRule?.id}`, owner.token), (r) => r.s === 200, { allowed: true });

console.log("\nThe Access panel's list comes from the API: everyone in the project, with what they can actually do");
const listOf = (appId, token = owner.token) => call("GET", `/apps/${appId}/access-list`, token);
await attack(
  "The owner",
  "reads the list: themselves first, the project's people with their real actions",
  async () => (await listOf(S)).b?.people ?? [],
  (people) => {
    const me = people[0];
    const curatorRow = people.find((p) => p.userId === curator.id);
    return me?.userId === owner.id && me.via === "owner" && curatorRow?.via === "role" && curatorRow.shared?.includes("share") && curatorRow.actions.includes("edit") && !curatorRow.actions.includes("delete");
  },
  { allowed: true, note: "owner first; the curator via the Viewer role it's shared with, and the owner's own share: edit, no delete" }
);
await attack(
  "The Permissions panel",
  "learns what you can give, whether you may take actions away, and 'available to everyone'",
  async () => ({ owner: (await call("GET", `/apps/${S}/grants`, owner.token)).b, curator: (await call("GET", `/apps/${S}/grants`, curator.token)).b }),
  ({ owner: o, curator: c }) =>
    o?.mayRestrict === true && o?.myActions?.includes("delete") && o?.everyone === false &&
    c?.mayRestrict === false && c?.myActions?.includes("share") && !c?.myActions?.includes("delete"),
  { allowed: true, note: "owner: may restrict, holds delete; a sharer: neither" }
);
await attack("The owner", "reads a data source's list", () => call("GET", `/projects/${A}/sources/sim-${stamp}/access-list`, owner.token), (r) => r.s === 200 && Array.isArray(r.b?.people), { allowed: true });
await attack("A project Viewer (no share right)", "removes a data source's access record", () => call("DELETE", `/projects/${A}/sources/sim-${stamp}`, outsider.token), refused);
await attack("A project Viewer (no share right)", "reads the access list", () => listOf(S, outsider.token), refused);
const personIn = (userId, token = owner.token) => call("GET", `/projects/${A}/access/person?userId=${userId}`, token);
await attack(
  "The owner",
  "reads one person's access across project A: the same actions as the item's own list",
  async () => ({ person: (await personIn(curator.id)).b, list: (await listOf(S)).b?.people ?? [] }),
  ({ person, list }) => {
    const onS = person?.items?.find((i) => i.id === S)?.entry;
    const inList = list.find((p) => p.userId === curator.id);
    return !!person?.project && !!onS && !!inList && JSON.stringify(onS.actions) === JSON.stringify(inList.actions);
  },
  { allowed: true, note: "per-person view and the Permissions panel agree" }
);
await attack("A project Viewer (no share right)", "reads someone's access across the project", () => personIn(curator.id, outsider.token), refused);
await attack("A project Admin (not an org Admin)", "reads someone's access across their project (they manage its users)", async () => {
  await setRoleIn(A, curator.id, roleIdOf("project_admin"));
  const r = await personIn(analyst.id, curator.token);
  await setRoleIn(A, curator.id, roleIdOf("project_viewer"));
  return r;
}, (r) => r.s === 200 && !!r.b?.project, { allowed: true });

console.log("\nA custom role is a shortcut: it reaches a dashboard only when its owner shares it with that role");
const M = await newApp("Managed by a custom role", B);
const mgrRole = await tryProjectRole(B, "DashMgr", ["project.view", "dashboard.create"]);
await attack("The Owner", "creates a project role for dashboard people (it can create dashboards)", async () => mgrRole, (r) => r.s === 201, { allowed: true });
await attack("The Owner", "creates a role that shares every dashboard (no such permission: each owner shares)", () => tryProjectRole(B, "ShareAll", ["project.view", "dashboard.share"]), refused);
await attack("The Owner", "gives the project editor that role in B", () => setRoleIn(B, projectEditor.id, mgrRole.b?.id), (r) => r.s === 200, { allowed: true });
await attack("Someone with that role", "has nothing on someone else's dashboard until it's shared (ownership first)",
  () => actionsOnApp(M, projectEditor.token), (a) => a.length === 0, { allowed: true, note: "no access by default" });
await attack("Its owner", "shares it with that role: view, edit, share and disable",
  () => call("POST", `/apps/${M}/grants`, owner.token, { principalType: "role", principalId: mgrRole.b?.id, actions: ["view", "edit", "share", "disable"] }), (r) => r.s === 201, { allowed: true });
await attack(
  "Someone with that role",
  "now has what was shared with the role, but not delete or hand over",
  () => actionsOnApp(M, projectEditor.token),
  (a) => a.includes("share") && a.includes("disable") && a.includes("edit") && !a.includes("delete") && !a.includes("handover"),
  { allowed: true, note: "view, edit, share, disable" }
);
await attack("Someone with that role", "shares it with a project Viewer",
  () => call("POST", `/apps/${M}/grants`, projectEditor.token, { principalType: "user", principalId: curator.id, actions: ["view"] }), (r) => r.s === 201, { allowed: true });
await attack("Someone with that role", "shares edit with another project Viewer (no role ceiling any more)",
  () => call("POST", `/apps/${M}/grants`, projectEditor.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit"] }), (r) => r.s === 201, { allowed: true });
await attack("Someone with that role", "lets someone delete it (only its owner deletes)",
  // Someone not shared with yet, so it's refused for delete, not as a duplicate share.
  () => call("POST", `/apps/${M}/grants`, projectEditor.token, { principalType: "user", principalId: admin2.id, actions: ["view", "delete"] }), refused);
await attack("Someone with that role", "disables the dashboard", () => call("PUT", `/apps/${M}/status`, projectEditor.token, { status: "disabled" }), (r) => r.s === 200, { allowed: true });
await attack("Someone with that role", "enables it again", () => call("PUT", `/apps/${M}/status`, projectEditor.token, { status: "active" }), (r) => r.s === 200, { allowed: true });
await attack("A project Viewer (no share permission)", "shares the dashboard",
  () => call("POST", `/apps/${M}/grants`, curator.token, { principalType: "user", principalId: analyst.id, actions: ["view"] }), refused);
await attack("A project Viewer (no disable permission)", "disables the dashboard", () => call("PUT", `/apps/${M}/status`, curator.token, { status: "disabled" }), refused);
await attack("A Viewer shared view and edit (not share)", "shares the dashboard",
  () => call("POST", `/apps/${M}/grants`, analyst.token, { principalType: "user", principalId: curator.id, actions: ["view"] }), refused);
await attack("A Viewer shared view and edit (not disable)", "disables the dashboard", () => call("PUT", `/apps/${M}/status`, analyst.token, { status: "disabled" }), refused);
// Back as they were, for the sections after this one.
await setRoleIn(B, analyst.id, roleIdOf("project_viewer"));
await setRoleIn(B, projectEditor.id, roleIdOf("project_viewer"));

console.log("\nOn all projects, a role in all projects is inherited; a project can override it");
const inheritor = await newUser("inheritor", analystRole.key, { allProjectsRoleId: roleIdOf("project_viewer") });
const canOpenA = async (token) => ((await call("GET", `/orgs/${ORG}/projects`, token)).b ?? []).some((p) => p.id === A);
await attack("An org Admin", "takes away their role in all projects (one is required there)",
  () => call("PUT", `/orgs/${ORG}/users/${inheritor.id}`, admin1.token, { allProjectsRoleId: null }), refused);
await attack("Now Viewer in all projects", "opens project A (inherited Viewer)", () => canOpenA(inheritor.token), (open) => open, { allowed: true, note: "listed" });
await attack("The Owner", "sets an org Admin's role in all projects", () => call("PUT", `/orgs/${ORG}/users/${admin2.id}`, owner.token, { allProjectsRoleId: roleIdOf("project_viewer") }), refused);
await attack("The Owner", "sets a Member's role in all projects (Members get no project role)", () => call("PUT", `/orgs/${ORG}/users/${member.id}`, owner.token, { allProjectsRoleId: roleIdOf("project_viewer") }), refused);
await attack("The Owner", "sets a project's own role as someone's role in all projects", () => call("PUT", `/orgs/${ORG}/users/${inheritor.id}`, owner.token, { allProjectsRoleId: graphOnly.id }), refused);
await attack("A custom role user", "sets someone's role in all projects", () => call("PUT", `/orgs/${ORG}/users/${inheritor.id}`, analyst.token, { allProjectsRoleId: null }), refused);
await attack(
  "Project A",
  "gives them Admin, overriding the inherited Viewer (the project's own choice wins)",
  async () => {
    await setRoleIn(A, inheritor.id, roleIdOf("project_admin"));
    return (await call("GET", `/orgs/${ORG}/projects`, inheritor.token)).b?.find((p) => p.id === A)?.permissions ?? [];
  },
  (perms) => perms.includes("dashboard.create") && perms.includes("project.users"),
  { allowed: true, note: "Admin in A, from A's own role" }
);

console.log("\nAccess configuration is set per project only");
// Row filters an admin could set: analyst sees only EU orders.
const EU_ONLY = [{ table: "orders", column: "region", op: "in", values: ["EU"] }];
const setAccess = (userId, projectId, config, token = owner.token) =>
  call("PUT", `/orgs/${ORG}/users/${userId}/project-access/${projectId}`, token, { config });
const accessIn = async (projectId) => (await call("GET", `/orgs/${ORG}/projects/${projectId}/access-configs`, owner.token)).b ?? [];
await attack("The Owner", "sets a global (all-projects) access configuration on a user", () => call("PUT", `/orgs/${ORG}/users/${analyst.id}`, owner.token, { config: EU_ONLY }), refused);
await attack(
  "The Owner",
  "creates a user with a global access configuration",
  () => call("POST", `/orgs/${ORG}/users`, owner.token, { email: `sim.withconfig.${stamp}@example.com`, name: "Sim WithConfig", password: PASSWORD, role: "member", config: EU_ONLY }),
  refused
);
await attack("The Owner", "sets the analyst's access configuration in project A", () => setAccess(analyst.id, A, EU_ONLY), (r) => r.s === 200, { allowed: true });
await attack(
  "The Owner",
  "sees it on project A only, not on B",
  async () => ({ a: await accessIn(A), b: await accessIn(B) }),
  (r) => r.a.some((x) => x.userId === analyst.id) && !r.b.some((x) => x.userId === analyst.id),
  { allowed: true, note: "listed in A, not in B" }
);
await attack("The Owner", "saves a configuration that is not valid", () => setAccess(analyst.id, A, { policies: "nope" }), refused);
await attack("The analyst", "changes their own access configuration in A", () => setAccess(analyst.id, A, null, analyst.token), refused);
await attack("A project Viewer (no user permissions)", "sets someone's access configuration in A", () => setAccess(analyst.id, A, null, projectEditor.token), refused);
await attack("An Admin with people powers", "sets another Admin's access configuration", () => setAccess(admin2.id, A, EU_ONLY, admin1.token), refused);
await attack("An Admin with people powers", "sets the curator's access configuration in B", () => setAccess(curator.id, B, EU_ONLY, admin1.token), (r) => r.s === 200, { allowed: true });
await attack(
  "The Owner",
  "removes the analyst's configuration in A (saving none: no restriction there)",
  async () => {
    const r = await setAccess(analyst.id, A, null);
    return { r, listed: (await accessIn(A)).some((x) => x.userId === analyst.id) };
  },
  (x) => x.r.s === 200 && !x.listed,
  { allowed: true, note: "no longer listed in A" }
);
await call("DELETE", `/orgs/${ORG}/users/${curator.id}/project-access/${B}`, owner.token);

console.log("\nUnique names per owner: you can't own two with the same name; someone else's with that name is fine");
// A = the org Owner; B = the curator, made a project Admin in A so they can create there.
await setRoleIn(A, curator.id, roleIdOf("project_admin"));
const dupName = `Sim Test ${stamp}`;
const makeIn = async (token, name) => {
  const r = await call("POST", `/projects/${A}/apps`, token, { name, type: "dashboard" });
  if (r.s === 201) made.apps.push(r.b.id);
  return r;
};
const ownersTest = await makeIn(owner.token, dupName);
await attack("A", "creates a dashboard called 'Test'", async () => ownersTest, (r) => r.s === 201, { allowed: true });
await attack("A", "creates a second dashboard called 'Test' (same name, any case and spacing)", () => makeIn(owner.token, `  ${dupName.toUpperCase()} `), (r) => r.s === 409);
await attack("A", "creates a report called 'Test' (another kind: allowed)",
  async () => { const r = await call("POST", `/projects/${A}/apps`, owner.token, { name: dupName, type: "report" }); if (r.s === 201) made.apps.push(r.b.id); return r; },
  (r) => r.s === 201, { allowed: true });
const curatorsTest = await makeIn(curator.token, dupName);
await attack("B", "creates their own dashboard called 'Test' (a different owner: allowed)", async () => curatorsTest, (r) => r.s === 201, { allowed: true });
await attack("B", "shares their 'Test' with A (A then sees two called 'Test': fine)",
  () => call("POST", `/apps/${curatorsTest.b?.id}/grants`, curator.token, { principalType: "user", principalId: owner.id, actions: ["view"] }), (r) => r.s === 201, { allowed: true });
await attack("A", "sees who owns B's shared 'Test' in the list (ownerName)",
  async () => { const r = await call("GET", `/projects/${A}/apps`, owner.token); return r.b?.find?.((a) => a.id === curatorsTest.b?.id); },
  (row) => row?.ownerName === "Sim curator", { allowed: true });
const ownersOther = await makeIn(owner.token, `Sim Other ${stamp}`);
await attack("A", "renames another dashboard of theirs to 'Test'", () => call("PUT", `/apps/${ownersOther.b?.id}`, owner.token, { name: dupName }), (r) => r.s === 409);
await attack("A", "renames it to a new name", () => call("PUT", `/apps/${ownersOther.b?.id}`, owner.token, { name: `Sim Other 2 ${stamp}` }), (r) => r.s === 200, { allowed: true });
await attack("B", "transfers their 'Test' to A, who already owns a 'Test'", () => call("PUT", `/apps/${curatorsTest.b?.id}/owner`, curator.token, { userId: owner.id }), (r) => r.s === 409);
await setRoleIn(A, curator.id, roleIdOf("project_viewer"));

console.log("\nDeleting a role people hold: they move to Member (org role) or Viewer (project role)");
const doomedOrgRole = await newRole("Doomed", ["platform.access"]);
const holder = await newUser("holder", doomedOrgRole.key, viewerEverywhere);
await attack("The Owner", "deletes an org role someone holds", () => call("DELETE", `/orgs/${ORG}/roles/${doomedOrgRole.id}`, owner.token), (r) => r.s === 200 && r.b.moved === 1, { allowed: true });
await attack("The holder", "is now a Member", async () => (await call("GET", `/orgs/${ORG}/users/${holder.id}`, owner.token)).b, (u) => u?.orgRole === "member", { allowed: true });
const doomedProjectRole = await tryProjectRole(A, "DoomedHere", ["project.view"]);
await setRoleIn(A, curator.id, doomedProjectRole.b?.id);
await attack("The Owner", "deletes a project role someone holds there", () => call("DELETE", `/orgs/${ORG}/projects/${A}/roles/${doomedProjectRole.b?.id}`, owner.token), (r) => r.s === 200 && r.b.moved === 1, { allowed: true });
await attack("Its holder", "is now a Viewer in that project",
  async () => (await call("GET", `/orgs/${ORG}/projects/${A}/members`, owner.token)).b?.find?.((m) => m.userId === curator.id),
  (m) => m?.roleId === roleIdOf("project_viewer"), { allowed: true });

console.log("\nDomains and concepts: owned like dashboards; a Viewer sees the graph; only project Admins publish");
// The Owner owns them; the analyst is a Viewer in A; the curator is made a project Admin there.
const G = `/projects/${A}/graph`;
const simDomain = (await call("POST", `${G}/nodes`, owner.token, { kind: "domain", name: `sim_domain_${stamp}`, body: "Sim domain" })).b;
const simConcept = (await call("POST", `${G}/concepts`, owner.token, { name: `Sim concept ${stamp}`, body: "Sim concept" })).b;
await attack("The Owner", "creates a domain and a concept", async () => ({ s: simDomain?.id && simConcept?.id ? 201 : 0 }), (r) => r.s === 201, { allowed: true });
await attack("A Viewer", "sees them in the graph (View only)",
  async () => (await call("GET", G, analyst.token)).b?.nodes?.find?.((n) => n.id === simDomain?.id),
  (n) => JSON.stringify(n?.actions) === JSON.stringify(["view"]), { allowed: true });
await attack("A Viewer", "is told they can't publish (mayPublish)", async () => (await call("GET", G, analyst.token)).b, (b) => b?.mayPublish === false, { allowed: true });
await attack("A Viewer", "creates a domain", () => call("POST", `${G}/nodes`, analyst.token, { kind: "domain", name: `sim_mine_${stamp}`, body: "x" }), refused);
await attack("A Viewer", "creates a concept", () => call("POST", `${G}/concepts`, analyst.token, { name: `Sim mine ${stamp}`, body: "x" }), refused);
await attack("A Viewer", "changes the Owner's domain", () => call("PUT", `${G}/nodes/${simDomain?.id}`, analyst.token, { editVersion: simDomain?.editVersion, body: "changed" }), refused);
await attack("A Viewer", "changes the Owner's concept", () => call("PUT", `${G}/concepts/${simConcept?.id}`, analyst.token, { editVersion: simConcept?.editVersion, body: "changed" }), refused);
await attack("A Viewer", "shares the Owner's domain with themselves", () => call("POST", `/projects/${A}/graph-items/domain/${simDomain?.id}/grants`, analyst.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit"] }), refused);
await attack("The Owner", "shares Edit on the domain with the Viewer",
  () => call("POST", `/projects/${A}/graph-items/domain/${simDomain?.id}/grants`, owner.token, { principalType: "user", principalId: analyst.id, actions: ["view", "edit"] }),
  (r) => r.s === 201, { allowed: true });
const viewerEdit = await call("PUT", `${G}/nodes/${simDomain?.id}`, analyst.token, { editVersion: simDomain?.editVersion, body: "changed by the Viewer" });
await attack("The Viewer, given Edit", "changes the domain", async () => viewerEdit, (r) => r.s === 200, { allowed: true });
const domainVersion = viewerEdit.b?.editVersion ?? simDomain?.editVersion;
await attack("The Viewer, given Edit", "deletes the domain (its owner's alone)", () => call("DELETE", `${G}/nodes/${simDomain?.id}?editVersion=${domainVersion}`, analyst.token), refused);
await attack("The Viewer, given Edit", "publishes the graph", () => call("POST", `${G}/publish`, analyst.token, {}), refused);
await attack("The Viewer, given Edit", "imports a graph file", () => call("POST", `${G}/import`, analyst.token, { data: {}, dryRun: true }), refused);
await attack("The Viewer", "transfers the domain to themselves", () => call("PUT", `${G}/nodes/${simDomain?.id}/owner`, analyst.token, { ownerId: analyst.id }), refused);
// A role that opens the project but not the graph: a share on one domain lets them in (1 Dec, option a).
const noGraphRole = await tryProjectRole(A, "NoGraph", ["project.view"]);
await setRoleIn(A, curator.id, noGraphRole.b?.id);
await attack("Someone whose role can't see the graph", "opens the knowledge graph", () => call("GET", G, curator.token), refused);
await call("POST", `/projects/${A}/graph-items/domain/${simDomain?.id}/grants`, owner.token, { principalType: "user", principalId: curator.id, actions: ["view"] });
await attack("…once a domain is shared with them", "opens the knowledge graph", () => call("GET", G, curator.token), (r) => r.s === 200, { allowed: true });
await attack("…and their project", "says they see the graph (seesGraph)",
  async () => (await call("GET", `/orgs/${ORG}/projects`, curator.token)).b?.find?.((p) => p.id === A),
  (p) => p?.seesGraph === true, { allowed: true });
await attack("…but they", "change that domain (shared View only)", () => call("PUT", `${G}/nodes/${simDomain?.id}`, curator.token, { editVersion: domainVersion, body: "x" }), refused);
await setRoleIn(A, curator.id, roleIdOf("project_admin"));
await attack("A project Admin", "is told they can publish (mayPublish)", async () => (await call("GET", G, curator.token)).b, (b) => b?.mayPublish === true, { allowed: true });
await attack("A project Admin", "changes the Owner's concept",
  () => call("PUT", `${G}/concepts/${simConcept?.id}`, curator.token, { editVersion: simConcept?.editVersion, body: "changed by an Admin" }),
  (r) => r.s === 200, { allowed: true });
await attack("A project Admin", "deletes the Owner's concept (its owner's alone)", () => call("DELETE", `${G}/concepts/${simConcept?.id}?editVersion=${(simConcept?.editVersion ?? 0) + 1}`, curator.token), refused);
await setRoleIn(A, curator.id, roleIdOf("project_viewer"));
await attack("The Owner", "deletes their domain and concept",
  async () => {
    const d = await call("DELETE", `${G}/nodes/${simDomain?.id}?editVersion=${domainVersion}`, owner.token);
    const c = await call("DELETE", `${G}/concepts/${simConcept?.id}?editVersion=${(simConcept?.editVersion ?? 0) + 1}`, owner.token);
    return { s: d.s === 200 && c.s === 200 ? 200 : `${d.s}/${c.s}` };
  },
  (r) => r.s === 200, { allowed: true });

if (process.env.SIM_PROGRAMS) {
  console.log("\nPrograms: private to whoever uploads them until published; only their owner and the project's owner give Publish");
  // The curator uploads it, through a role of the project's own; the analyst gets nothing from a role; the project editor is a project Admin.
  const uploaders = (await tryProjectRole(A, "Uploaders", ["project.view", "program.view", "program.publish"])).b;
  const helpers = (await tryProjectRole(A, "Helpers", ["project.view", "program.view"])).b;
  await setRoleIn(A, curator.id, uploaders.id);
  await setRoleIn(A, analyst.id, helpers.id);
  await setRoleIn(A, projectEditor.id, roleIdOf("project_admin"));
  const P = `/projects/${A}/programs`;
  const name = `sim-${stamp}`;
  const archive = `archive of ${name}`;
  const register = (version, token) => call("POST", `${P}/register`, token, {
    name, version, hash: createHash("sha256").update(archive).digest("hex"), bytes: archive.length, manifest: { name, version, server: {} },
  });
  const build = (await register("1.0.0", curator.token)).b;
  const uploaded = await fetch(`${API}${P}/${build?.id}/archive`, { method: "PUT", headers: { Authorization: `Bearer ${current(curator.token)}` }, body: archive });
  await attack("Someone whose role uploads programs", "uploads one", async () => ({ s: uploaded.status }), (r) => r.s === 201, { allowed: true });

  const seenBy = async (token) => (await call("GET", P, token)).b?.programs?.find((p) => p.name === name)?.actions ?? [];
  const publish = (token, what = "publish") => call("POST", `${P}/${build.id}/${what}`, token, {});
  const giveOn = (token, principalType, principalId, actions) => call("POST", `${P}/${name}/grants`, token, { principalType, principalId, actions });
  const grantOf = async (id) => (await call("GET", `${P}/${name}/grants`, curator.token)).b?.grants?.find((g) => g.principalId === id)?.id;
  const restrict = (token, principalId, action) => call("POST", `${P}/${name}/denials`, token, { principalType: "user", principalId, action });

  for (const [who, p] of [["A project Admin", projectEditor], ["An org Admin", admin1], ["Someone else in the project", analyst]]) {
    await attack(who, "sees it while it's private", () => seenBy(p.token), (a) => a.length === 0, { note: "not there" });
    await attack(who, "publishes it", () => publish(p.token), refused);
    await attack(who, "opens its permissions", () => call("GET", `${P}/${name}/grants`, p.token), refused);
  }
  await attack("The project's owner", "sees it while it's private", () => seenBy(owner.token), (a) => a.includes("edit") && a.includes("handover"), { allowed: true, note: "everything" });
  await attack("Its owner", "publishes it", () => publish(curator.token), (r) => r.s === 200, { allowed: true });
  await attack("Someone else in the project", "sees it once published (and only uses it)", () => seenBy(analyst.token), (a) => a.join() === "view", { allowed: true, note: "view" });
  await attack("A project Admin", "unpublishes it", () => publish(projectEditor.token, "unpublish"), refused);
  await attack("A project Admin", "uploads a new version of it", () => register("1.1.0", projectEditor.token), refused);

  await attack("A project Admin", "lets a role publish it", () => giveOn(projectEditor.token, "role", helpers.id, ["view", "edit"]), refused);
  await attack("A project Admin", "lets a person publish it", () => giveOn(projectEditor.token, "user", analyst.id, ["view", "edit"]), refused);
  await attack("A project Admin", "lets a role change users' access", () => giveOn(projectEditor.token, "role", helpers.id, ["view", "share"]), (r) => r.s === 201, { allowed: true });
  await attack("Someone with that role", "can change users' access, not publish", () => seenBy(analyst.token), (a) => a.includes("share") && !a.includes("edit"), { allowed: true, note: "view and share" });
  await attack("Someone with that role", "lets themselves publish it", () => giveOn(analyst.token, "user", analyst.id, ["view", "edit"]), refused);
  const helpersGrant = await grantOf(helpers.id);
  await attack("Its owner", "lets that role publish it too", () => call("PUT", `${P}/${name}/grants/${helpersGrant}`, curator.token, { actions: ["view", "edit", "share"] }), (r) => r.s === 200, { allowed: true });
  await attack("Someone with that role", "unpublishes it", () => publish(analyst.token, "unpublish"), (r) => r.s === 200, { allowed: true });
  await attack("Someone with that role", "publishes it again", () => publish(analyst.token), (r) => r.s === 200, { allowed: true });
  await attack("A project Admin", "stops that role publishing", () => call("PUT", `${P}/${name}/grants/${helpersGrant}`, projectEditor.token, { actions: ["view", "share"] }), refused);
  await attack("A project Admin", "removes that role's permissions", () => call("DELETE", `${P}/${name}/grants/${helpersGrant}`, projectEditor.token), refused);

  await attack("A project Admin", "takes Publish away from one person", () => restrict(projectEditor.token, analyst.id, "edit"), refused);
  await attack("Its owner", "takes Publish away from one person, though their role has it", () => restrict(curator.token, analyst.id, "edit"), (r) => r.s === 201, { allowed: true });
  await attack("That person", "publishes it", () => publish(analyst.token), refused);
  await attack("Its owner", "stops a project Admin changing users' access", () => restrict(curator.token, projectEditor.id, "share"), (r) => r.s === 201, { allowed: true });
  await attack("That project Admin", "opens its permissions", () => call("GET", `${P}/${name}/grants`, projectEditor.token), refused);
  await attack("Its owner", "takes anything away from the project's owner", () => restrict(curator.token, owner.id, "edit"), refused);
  await attack("Its owner", "lets someone who can't sign in publish it", () => giveOn(curator.token, "user", member.id, ["view", "edit"]), refused);
  await attack("Someone outside the project", "opens its permissions", () => call("GET", `${P}/${name}/grants`, outsider.token), refused);
  await publish(curator.token, "unpublish");
  for (const p of [curator, analyst, projectEditor]) await setRoleIn(A, p.id, roleIdOf("project_viewer"));
}

// ── Cleanup ─────────────────────────────────────────────────────────────────
// The test data source's access record (its shares and restrictions go with it).
await attack("The owner", "removes the test data source's access record", () => call("DELETE", `/projects/${A}/sources/sim-${stamp}`, owner.token), (r) => r.s === 200, { allowed: true });
await attack("The owner", "removes it again (already gone)", () => call("DELETE", `/projects/${A}/sources/sim-${stamp}`, owner.token), (r) => r.s === 404, { allowed: true, note: "404" });
await cleanUp();

const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length} of ${results.length} held.${failed.length ? ` NOT stopped: ${failed.map((f) => f.n).join(", ")}` : " The hierarchy holds."}`);
process.exit(failed.length ? 1 : 0);

import {
  pgTable,
  uuid,
  varchar,
  text,
  boolean,
  timestamp,
  jsonb,
  serial,
  integer,
  numeric,
  pgEnum,
  uniqueIndex,
  index,
  bigserial,
  bigint,
  primaryKey,
  check,
  type AnyPgColumn,
} from "drizzle-orm/pg-core";
import { relations, sql } from "drizzle-orm";

// ─── Enums ───────────────────────────────────────────────

export const userRoleEnum = pgEnum("user_role", ["super_admin", "org_admin", "member"]);

export const projectEnvironmentEnum = pgEnum("project_environment", ["prod", "dev"]);

export const appTypeEnum = pgEnum("app_type", [
  "dashboard",
  "app",
  "report",
  "chat_agent",
]);

export const permissionEnum = pgEnum("permission_level", [
  "view",
  "edit",
  "admin",
]);

export const ssoProviderEnum = pgEnum("sso_provider", [
  "microsoft_entra",
  "okta",
  "generic_oidc",
  "saml",
]);

// ─── Organizations ───────────────────────────────────────

export const organizations = pgTable("organizations", {
  id: uuid("id").defaultRandom().primaryKey(),
  name: varchar("name", { length: 255 }).notNull(),
  slug: varchar("slug", { length: 100 }).unique().notNull(),
  icon: text("icon"),
  defaultAppId: uuid("default_app_id"),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

export const organizationsRelations = relations(organizations, ({ many }) => ({
  users: many(users),
  projects: many(projects),
}));

// ─── Users ───────────────────────────────────────────────

export const users = pgTable(
  "users",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "cascade" }),
    email: varchar("email", { length: 255 }).notNull(),
    name: varchar("name", { length: 255 }).notNull(),
    passwordHash: varchar("password_hash", { length: 255 }),
    ssoSubject: varchar("sso_subject", { length: 500 }),
    role: userRoleEnum("role").default("member").notNull(),
    /**
     * The user's role inside their organization (Owner, Admin, Member, or a custom
     * role). `role` above stays the coarse kind every other service reads: an
     * Owner is an `org_admin` whose role_id is the built-in `owner` role. Empty
     * falls back to `role` (lib/permissions.ts orgRoleOf).
     */
    roleId: uuid("role_id").references((): AnyPgColumn => roles.id, { onDelete: "set null" }),
    /**
     * Which projects this user may reach: `all`, or `selected` (only the
     * projects they are a member of, project_members). Strict: nothing in a
     * project outside it is visible, whatever is shared. An Owner and the
     * platform super admin always reach every project (lib/project-scope.ts).
     */
    projectScope: varchar("project_scope", { length: 16 }).default("all").notNull(),
    // For "all" projects: their role in every project that doesn't set one (built-in only).
    allProjectsRoleId: uuid("all_projects_role_id").references((): AnyPgColumn => roles.id, { onDelete: "set null" }),
    isActive: boolean("is_active").default(true).notNull(),
    /**
     * NO LONGER USED: the old global (all-projects) access configuration. Access
     * configuration is set per project now (user_project_access_configs); nothing
     * reads or writes this. Kept until it is dropped in a later cleanup.
     */
    config: jsonb("config"),
    /**
     * The user's role names in the CUSTOMER's own system (e.g. ["sales_manager"]),
     * as sent in the `roles` claim of an SDK sign-in. A list, since a user can hold
     * several. Stored only: it never grants our permissions — `role` above alone
     * decides those. Nullable — NULL for users who never signed in through the SDK.
     */
    externalRoles: jsonb("external_roles").$type<string[]>(),
    /**
     * Session revocation cutoff: tokens issued before this instant are rejected.
     * This is what makes logout actually invalidate a JWT rather than merely
     * asking the browser to forget it. Nullable — NULL means "never revoked", so
     * adding this column leaves every existing token working.
     */
    tokensValidAfter: timestamp("tokens_valid_after", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("users_org_email_idx").on(table.orgId, table.email),
    uniqueIndex("users_org_sso_subject_idx").on(table.orgId, table.ssoSubject),
  ]
);

/**
 * Organization roles. Built-in ones (owner, admin, member) have no org_id and
 * their permissions are defined in code (lib/permissions.ts BUILT_IN_ROLES), so
 * they cannot drift; a custom role belongs to one org and its permissions are
 * rows in role_permissions.
 */
export const roles = pgTable(
  "roles",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    // Whose role it is. Built-in roles: neither. A custom org role: its org. A
    // custom project role: its org AND its project (it exists only in that project).
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id").references((): AnyPgColumn => projects.id, { onDelete: "cascade" }),
    key: varchar("key", { length: 64 }).notNull(),
    name: varchar("name", { length: 255 }).notNull(),
    description: text("description"),
    isSystem: boolean("is_system").default(false).notNull(),
    // Where the role applies: `org` (Owner, Admin, Member and custom roles: what
    // an organization hands out), `project` (Admin, Editor, Viewer, and a project's
    // own custom roles: what someone may do inside a project) or `platform`
    // (super_admin: access to every organization and its data).
    scope: varchar("scope", { length: 16 }).default("org").notNull(),
    createdBy: uuid("created_by").references((): AnyPgColumn => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    // A name is unique among an org's own roles, and among one project's roles.
    uniqueIndex("roles_org_key_idx").on(table.orgId, table.key).where(sql`${table.projectId} IS NULL`),
    uniqueIndex("roles_project_key_idx").on(table.projectId, table.key).where(sql`${table.projectId} IS NOT NULL`),
    // Postgres treats NULLs as distinct, so built-in keys need their own index.
    uniqueIndex("roles_builtin_key_idx").on(table.key).where(sql`${table.orgId} IS NULL`),
  ]
);

/** A custom role's permissions, one `module.action` per row (built-in roles use code). */
export const rolePermissions = pgTable(
  "role_permissions",
  {
    roleId: uuid("role_id")
      .notNull()
      .references(() => roles.id, { onDelete: "cascade" }),
    permission: varchar("permission", { length: 64 }).notNull(),
  },
  (table) => [primaryKey({ columns: [table.roleId, table.permission] })]
);

/**
 * Per-person limits: permissions one person does NOT get, though their role
 * carries them. Only ever narrows a role, never widens it. Used for Admins,
 * whose built-in role cannot be edited: the Owner unticks what one Admin may do
 * (for example the people powers, members.*, which a new Admin starts without).
 */
export const userPermissionLimits = pgTable(
  "user_permission_limits",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    permission: varchar("permission", { length: 64 }).notNull(),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.permission] })]
);

/**
 * The access audit log: one row for every change to who can do what, never
 * edited or deleted (lib/access-log.ts). Like GitHub's audit log or AWS
 * CloudTrail: one table for every kind of change, with before and after as
 * JSON so a new kind needs no new column.
 */
export const accessLog = pgTable(
  "access_log",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    // Who did it; empty for the system or a service token. Kept when they leave.
    actorId: uuid("actor_id").references(() => users.id, { onDelete: "set null" }),
    // What happened, as thing.verb: member.role_changed, grant.added, object.handed_over…
    action: varchar("action", { length: 64 }).notNull(),
    // What it was done to: user | role | project | object (an app, a shared project or data source).
    targetType: varchar("target_type", { length: 16 }).notNull(),
    targetId: varchar("target_id", { length: 255 }).notNull(),
    // Who it affects, when that is a person (whose access changed), for "everything about Ravi".
    subjectId: uuid("subject_id").references(() => users.id, { onDelete: "set null" }),
    before: jsonb("before"),
    after: jsonb("after"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("access_log_org_idx").on(table.orgId, table.createdAt),
    index("access_log_target_idx").on(table.targetType, table.targetId),
    index("access_log_subject_idx").on(table.subjectId),
    index("access_log_actor_idx").on(table.actorId),
  ]
);

export const usersRelations = relations(users, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [users.orgId],
    references: [organizations.id],
  }),
  appPermissions: many(appPermissions),
  createdProjects: many(projects),
  createdApps: many(apps),
}));

// ─── Projects ────────────────────────────────────────────

export const projects = pgTable(
  "projects",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: varchar("name", { length: 255 }).notNull(),
    slug: varchar("slug", { length: 100 }).notNull(),
    description: text("description"),
    icon: text("icon"),
    designSystem: jsonb("design_system"),
    config: jsonb("config"),
    // What the project is for; null = not set.
    environment: projectEnvironmentEnum("environment"),
    // Which superatom-setup-code branch the publish script builds for this project.
    // A build input, not a delivery one: the VM pulls an image, never a git ref.
    codeBranch: varchar("code_branch", { length: 255 }).notNull().default("main"),
    // Set to roll back; null means the newest row in project_releases.
    pinnedVersion: varchar("pinned_version", { length: 255 }),
    // The model that answers this project's chat questions (one of ai_models); null = the engine's own.
    answerModel: varchar("answer_model", { length: 100 }),
    // The same for the analytics agent, the one that explores the data in depth; null = the engine's own.
    analyticsModel: varchar("analytics_model", { length: 100 }),
    // How hard each of those two thinks (lib/efforts.ts); null = the model's own default.
    answerEffort: varchar("answer_effort", { length: 16 }),
    analyticsEffort: varchar("analytics_effort", { length: 16 }),
    // The features (lib/features.ts) this project's engine last said its code has, and when; null = never said.
    engineFeatures: jsonb("engine_features").$type<string[]>(),
    engineFeaturesAt: timestamp("engine_features_at", { withTimezone: true }),
    // Per program name, the version to run instead of the newest published one —
    // e.g. { "home": "0.1.0" } rolls home back. A name not listed runs its newest.
    programPins: jsonb("program_pins").$type<Record<string, string>>().notNull().default({}),
    // +1 on every change to this project's objects, shares or restrictions (a database trigger):
    // an engine holding an older number fetches the access rules again.
    accessSeq: bigint("access_seq", { mode: "number" }).notNull().default(0),
    createdBy: uuid("created_by").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("projects_org_slug_idx").on(table.orgId, table.slug)]
);

/**
 * One row per published release: the image, the engine it expects and the bundle
 * that goes with it, pinned together so a rollback cannot mix versions. Written
 * by the publish script; read by redeem/update to tell a VM what to run.
 */
export const projectReleases = pgTable(
  "project_releases",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    version: varchar("version", { length: 255 }).notNull(),
    branch: varchar("branch", { length: 255 }).notNull(),
    commit: varchar("commit", { length: 40 }).notNull(),
    // Repository and tag; the registry host comes from config, so an image stays
    // valid if the host ever changes.
    image: varchar("image", { length: 512 }).notNull(),
    imageDigest: varchar("image_digest", { length: 71 }).notNull(),
    bundleSha256: varchar("bundle_sha256", { length: 64 }).notNull(),
    // Null means "whatever engine/current.json publishes".
    engineVersion: varchar("engine_version", { length: 32 }),
    composeVersion: varchar("compose_version", { length: 32 }),
    // Migration count in this release, so a rollback across a schema change can warn.
    migrations: integer("migrations"),
    publishedBy: varchar("published_by", { length: 255 }),
    // The commit log since the project's previous release, as RELEASE.md shows it.
    // Stored so the UI can say what changed without fetching the bundle from R2.
    notes: text("notes"),
    publishedAt: timestamp("published_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("project_releases_version_idx").on(table.projectId, table.version),
    index("project_releases_latest_idx").on(table.projectId, table.publishedAt),
  ]
);

export const projectReleasesRelations = relations(projectReleases, ({ one }) => ({
  project: one(projects, { fields: [projectReleases.projectId], references: [projects.id] }),
}));

/**
 * One row per uploaded program build — the catalogue (architecture doc §11).
 *
 * A project has many programs, each one job's server side and/or UI, versioned
 * apart from the engine and from each other. A build is its archive,
 * programs/<projectId>/<hash>.tar.gz in the install bucket; the hash is the
 * archive's sha256, so every hop can check what it got.
 *
 * An uploaded build is a draft until it is published (published_at set). What a
 * project runs, per program name: its pin in projects.program_pins, else its
 * newest published build.
 */
export const projectPrograms = pgTable(
  "project_programs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // The program's name and version, from its program.json.
    name: varchar("name", { length: 255 }).notNull(),
    version: varchar("version", { length: 255 }).notNull(),
    hash: varchar("hash", { length: 64 }).notNull(),
    // The archive's size, checked with the hash.
    bytes: integer("bytes").notNull(),
    // The program repository's commit it was built from.
    commit: varchar("commit", { length: 40 }).notNull(),
    builtBy: varchar("built_by", { length: 255 }),
    uploadedAt: timestamp("uploaded_at", { withTimezone: true }).defaultNow().notNull(),
    // Null while a draft.
    publishedBy: varchar("published_by", { length: 255 }),
    publishedAt: timestamp("published_at", { withTimezone: true }),
    notes: text("notes"),
    // Who registered the build; drafts are served only to this user's dev engine.
    creatorId: uuid("creator_id").references(() => users.id, { onDelete: "set null" }),
    // program.json, so lists and the engine prompt need not open the archive.
    manifest: jsonb("manifest").$type<Record<string, unknown>>(),
    // pending until the archive is in R2 and its size checked; then ready. unpublished = retracted after a publish.
    status: varchar("status", { length: 16 }).notNull().default("pending"),
    // The build the project's engines run (one per project + name). `pinned` freezes it against newer publishes.
    current: boolean("current").notNull().default(false),
    pinned: boolean("pinned").notNull().default(false),
    // R2 keys in the programs bucket: the built archive and the source archive.
    key: varchar("key", { length: 512 }),
    sourceKey: varchar("source_key", { length: 512 }),
    sourceHash: varchar("source_hash", { length: 64 }),
    sourceBytes: integer("source_bytes"),
  },
  (table) => [
    uniqueIndex("project_programs_version_idx").on(table.projectId, table.name, table.version),
    // One row per build: the same archive cannot be registered twice.
    uniqueIndex("project_programs_hash_idx").on(table.projectId, table.hash),
    index("project_programs_latest_idx").on(table.projectId, table.name, table.publishedAt),
  ]
);

/**
 * A password or key the project's programs use (lib/secret-values.ts, routes/secrets.ts). Saved once;
 * `programs` names who may use it, so a new version of one keeps its access.
 */
export const projectSecrets = pgTable(
  "project_secrets",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // As program.json lists it in capabilities.secrets.
    name: varchar("name", { length: 128 }).notNull(),
    // Encrypted; never sent to a browser.
    valueEnc: text("value_enc").notNull(),
    programs: jsonb("programs").$type<string[]>().notNull().default([]),
    // Who last saved the value, and when.
    setBy: uuid("set_by").references(() => users.id, { onDelete: "set null" }),
    setAt: timestamp("set_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("project_secrets_name_idx").on(table.projectId, table.name)]
);

// The AI key a project's engine uses (an `sk-prox-` key at the LLM proxy), so a client server need not
// hold it. One per project, set by a super admin or when the project is installed. Encrypted.
export const projectAiKeys = pgTable("project_ai_keys", {
  projectId: uuid("project_id")
    .primaryKey()
    .references(() => projects.id, { onDelete: "cascade" }),
  keyEnc: text("key_enc").notNull(),
  keyLast4: varchar("key_last4", { length: 4 }).notNull(),
  setBy: varchar("set_by", { length: 255 }),
  setAt: timestamp("set_at", { withTimezone: true }).defaultNow().notNull(),
});

// The models a project or a user may be given to answer chat questions. One list for the platform,
// kept by super admins. `id` is the name the engine passes on as it is; only ones the LLM proxy can price.
export const aiModels = pgTable("ai_models", {
  id: varchar("id", { length: 100 }).primaryKey(),
  label: varchar("label", { length: 100 }).notNull(),
  note: varchar("note", { length: 300 }),
  enabled: boolean("enabled").notNull().default(true),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
});

// A user's own models in one project; each wins over the project's. A row holds at least one.
/**
 * A project's features (lib/features.ts) that someone set; a feature not here is at its default, or the engine's
 * own setting. One row per feature. `setBy` says who: a user's id, or `superadmin:<email>`.
 */
export const projectFeatures = pgTable(
  "project_features",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    key: varchar("key", { length: 64 }).notNull(),
    value: jsonb("value").$type<boolean | string>().notNull(),
    setBy: varchar("set_by", { length: 320 }),
    setAt: timestamp("set_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.projectId, table.key] })]
);

export const projectUserModels = pgTable(
  "project_user_models",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    model: varchar("model", { length: 100 }),
    analyticsModel: varchar("analytics_model", { length: 100 }),
    setBy: uuid("set_by").references(() => users.id, { onDelete: "set null" }),
    setAt: timestamp("set_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.projectId, table.userId] })]
);

export const projectProgramsRelations = relations(projectPrograms, ({ one }) => ({
  project: one(projects, { fields: [projectPrograms.projectId], references: [projects.id] }),
}));

/**
 * One row per installed copy of a project — a client VM. The VM reports what it is
 * running and reads targetVersion to know where to converge. Nothing derivable is
 * stored (behind / in sync / updating), so the row cannot go stale.
 */
export const projectInstalls = pgTable(
  "project_installs",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // Matches install_tokens.install_name: one project can run on several VMs.
    installName: varchar("install_name", { length: 255 }).notNull(),
    // What the VM last reported running; null until it reports for the first time.
    releaseVersion: varchar("release_version", { length: 255 }),
    imageDigest: varchar("image_digest", { length: 71 }),
    // What an admin approved. The updater only ever moves towards this, so
    // publishing a release does not deploy it.
    targetVersion: varchar("target_version", { length: 255 }),
    targetSetBy: varchar("target_set_by", { length: 255 }),
    targetSetAt: timestamp("target_set_at", { withTimezone: true }),
    // The updater's last failure, cleared on its next successful report.
    lastError: text("last_error"),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.projectId, table.installName] })]
);

export const projectInstallsRelations = relations(projectInstalls, ({ one }) => ({
  project: one(projects, { fields: [projectInstalls.projectId], references: [projects.id] }),
}));

export const checklistRunStatusEnum = pgEnum("checklist_run_status", ["pass", "fail", "partial"]);
export const checklistRanByEnum = pgEnum("checklist_ran_by", ["agent", "human"]);

/**
 * One row per checklist run, indexing a report stored in R2 (full JSON body,
 * including per-item results — too large/variable-shaped for a query table).
 * `checklistId` + `scope` cover both today's project-scoped deploy checklists
 * (scope: {orgSlug, projectId}) and a future repo-scoped one, e.g. a
 * dev->prod merge gate (scope: {repo, commit}) — no schema change needed to
 * add that later. orgId/projectId are nullable for exactly that reason.
 */
export const checklistRuns = pgTable(
  "checklist_runs",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    checklistId: varchar("checklist_id", { length: 100 }).notNull(),
    scope: jsonb("scope").notNull(),
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "set null" }),
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "set null" }),
    status: checklistRunStatusEnum("status").notNull(),
    ranBy: checklistRanByEnum("ran_by").notNull(),
    summary: text("summary"),
    findingsCount: integer("findings_count").notNull().default(0),
    failedCount: integer("failed_count").notNull().default(0),
    // Git sha/tag or release version this run is against, when known.
    version: varchar("version", { length: 255 }),
    // Key of the full report JSON in the CHECKLIST_REPORTS bucket.
    r2Key: varchar("r2_key", { length: 512 }).notNull(),
    startedAt: timestamp("started_at", { withTimezone: true }).notNull(),
    finishedAt: timestamp("finished_at", { withTimezone: true }).notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("checklist_runs_checklist_idx").on(table.checklistId, table.createdAt),
    index("checklist_runs_project_idx").on(table.projectId, table.createdAt),
    index("checklist_runs_org_idx").on(table.orgId, table.createdAt),
  ]
);

export const checklistRunsRelations = relations(checklistRuns, ({ one }) => ({
  project: one(projects, { fields: [checklistRuns.projectId], references: [projects.id] }),
  organization: one(organizations, { fields: [checklistRuns.orgId], references: [organizations.id] }),
}));

export const projectsRelations = relations(projects, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [projects.orgId],
    references: [organizations.id],
  }),
  creator: one(users, {
    fields: [projects.createdBy],
    references: [users.id],
  }),
  apps: many(apps),
}));

// ─── Apps ────────────────────────────────────────────────

export const apps = pgTable("apps", {
  id: uuid("id").defaultRandom().primaryKey(),
  projectId: uuid("project_id")
    .notNull()
    .references(() => projects.id, { onDelete: "cascade" }),
  type: appTypeEnum("type").notNull(),
  name: varchar("name", { length: 255 }).notNull(),
  description: varchar("description"),
  icon: text("icon"),
  config: jsonb("config"),
  createdBy: uuid("created_by").references(() => users.id, {
    onDelete: "set null",
  }),
  isActive: boolean("is_active").default(true).notNull(),
  // Bypasses app_permissions entirely — every member of this app's org can see
  // and open it, with no per-user grant needed. Separate from
  // organizations.defaultAppId (the single "land here by default" app); this
  // can be set on any number of apps. Name may get revisited later.
  isDefault: boolean("is_default").default(false).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

export const appsRelations = relations(apps, ({ one, many }) => ({
  project: one(projects, {
    fields: [apps.projectId],
    references: [projects.id],
  }),
  creator: one(users, {
    fields: [apps.createdBy],
    references: [users.id],
  }),
  permissions: many(appPermissions),
}));

// ─── App Permissions ─────────────────────────────────────

export const appPermissions = pgTable(
  "app_permissions",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    appId: uuid("app_id")
      .notNull()
      .references(() => apps.id, { onDelete: "cascade" }),
    permission: permissionEnum("permission").notNull(),
    grantedBy: uuid("granted_by").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_permissions_user_app_idx").on(table.userId, table.appId),
  ]
);

// ─── Objects and sharing ────────────────────────────────
//
// Ownership and sharing for every kind of thing, in one place (see
// ROLES-AND-PERMISSIONS.md). An object points at its row by `type` + `ref_id`
// rather than a foreign key, so objects that live in a project's engine
// database can be registered too. Today: every app, all four app types.
// app_permissions is superseded by object_grants and no longer read.

export const objects = pgTable(
  "objects",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
    // dashboard | chat_agent | report | app (the app types); more kinds later.
    type: varchar("type", { length: 32 }).notNull(),
    // The id of the row this object stands for, in its own table.
    refId: varchar("ref_id", { length: 255 }).notNull(),
    // Can be handed over; created_by never changes.
    ownerId: uuid("owner_id").references(() => users.id, { onDelete: "set null" }),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    // active | disabled. A disabled object stays listed for whoever manages it.
    status: varchar("status", { length: 16 }).default("active").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("objects_type_ref_idx").on(table.type, table.refId),
    index("objects_org_idx").on(table.orgId),
  ]
);

export const objectGrants = pgTable(
  "object_grants",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    objectId: uuid("object_id")
      .notNull()
      .references(() => objects.id, { onDelete: "cascade" }),
    // user | role | project | org — whose grant this is.
    principalType: varchar("principal_type", { length: 16 }).notNull(),
    principalId: uuid("principal_id").notNull(),
    // The actions this share allows (view, edit, delete, share, disable).
    actions: text("actions").array().default(sql`'{}'::text[]`).notNull(),
    grantedBy: uuid("granted_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("object_grants_principal_idx").on(table.objectId, table.principalType, table.principalId),
    index("object_grants_lookup_idx").on(table.principalType, table.principalId),
  ]
);

/**
 * Explicit action denies. A deny on a project object can also cover its
 * descendants when the authorization evaluator implements inheritance.
 */
export const objectDenials = pgTable(
  "object_denials",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    objectId: uuid("object_id")
      .notNull()
      .references(() => objects.id, { onDelete: "cascade" }),
    // user | role | project | org, with the same meaning as object_grants.
    principalType: varchar("principal_type", { length: 16 }).notNull(),
    principalId: uuid("principal_id").notNull(),
    action: varchar("action", { length: 32 }).notNull(),
    reason: text("reason"),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("object_denials_rule_idx").on(table.objectId, table.principalType, table.principalId, table.action),
    index("object_denials_lookup_idx").on(table.principalType, table.principalId),
  ]
);

/**
 * Who belongs to a project. Someone with users.project_scope = 'selected' reaches
 * only the projects they are a member of (lib/project-scope.ts). A project is not
 * a share recipient: sharing goes to a person, a role or the org.
 */
export const projectMembers = pgTable(
  "project_members",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    // Their role in this project: a built-in project role or one of this project's
    // own. Null: no access to it (only apps shared with them).
    roleId: uuid("role_id").references(() => roles.id, { onDelete: "set null" }),
    addedBy: uuid("added_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.projectId, table.userId] }),
    index("project_members_user_idx").on(table.userId),
  ]
);

// ─── A user's access configuration in one project ────────
//
// Which rows and fields one user may see in one project. The only place an
// access configuration is set (users.config, the old global one, is no longer
// read). In a project: an SDK token's `access` claim when it carries one, else
// this row; no row: no restriction there. Read by the relay when a browser
// connects (websocket auth/session.ts).
export const userProjectAccessConfigs = pgTable(
  "user_project_access_configs",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // Normalised by lib/sdk-access.ts. The API removes the row rather than store null.
    config: jsonb("config"),
    updatedBy: uuid("updated_by").references(() => users.id, { onDelete: "set null" }),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.userId, table.projectId] }),
    index("user_project_access_configs_project_idx").on(table.projectId),
  ]
);

export const appPermissionsRelations = relations(
  appPermissions,
  ({ one }) => ({
    user: one(users, {
      fields: [appPermissions.userId],
      references: [users.id],
    }),
    app: one(apps, {
      fields: [appPermissions.appId],
      references: [apps.id],
    }),
    granter: one(users, {
      fields: [appPermissions.grantedBy],
      references: [users.id],
      relationName: "grantedPermissions",
    }),
  })
);

// ─── API Keys (existing table, updated) ──────────────────

export const apiKeys = pgTable("api_keys", {
  id: serial("id").primaryKey(),
  projectId: varchar("project_id", { length: 255 }).notNull(),
  orgId: uuid("org_id").references(() => organizations.id, {
    onDelete: "set null",
  }),
  keyHash: varchar("key_hash", { length: 255 }).notNull(),
  keyPrefix: varchar("key_prefix", { length: 20 }).notNull(),
  isActive: boolean("is_active").default(true).notNull(),
  createdBy: varchar("created_by", { length: 255 }),
  description: varchar("description", { length: 500 }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
}, (table) => [
  // At most one ACTIVE API key per project. Revoked rows (is_active = false)
  // stay for history, so revoke→create rotation works. Replaces the need for a
  // full UNIQUE(project_id) constraint, which would block rotation.
  uniqueIndex("idx_api_keys_active")
    .on(table.projectId)
    .where(sql`${table.isActive} = true`),
]);

export const apiKeysRelations = relations(apiKeys, ({ one }) => ({
  organization: one(organizations, {
    fields: [apiKeys.orgId],
    references: [organizations.id],
  }),
}));

// ─── Personal keys (the `sa` command line tool) ─────────

/**
 * A key a person made for the `sa` tool, by signing in in the browser and allowing it
 * (routes/cli-auth.ts). It acts as that person and nothing more: the API reads the person's
 * role from `users` on every request, so a key never holds more than its owner holds now,
 * and a deactivated account's keys stop working at once.
 *
 * Only the SHA-256 of the key is kept; the key itself is shown once, to the tool. `code_id`
 * is the one-time sign-in code the key came from: unique, so a code makes one key at most.
 *
 * Created by hand on production first (scripts/sql/person-keys.sql), because the migration
 * numbers are taken on the permissions branch; the migration is added there.
 */
export const personKeys = pgTable(
  "person_keys",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id").notNull().references(() => users.id, { onDelete: "cascade" }),
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "set null" }),
    /** What the person called it, or the machine it was made on ("sa on laptop"). */
    name: varchar("name", { length: 120 }).notNull(),
    /** The first characters of the key, so a list can tell keys apart. */
    keyPrefix: varchar("key_prefix", { length: 16 }).notNull(),
    keyHash: varchar("key_hash", { length: 64 }).notNull().unique(),
    codeId: uuid("code_id").notNull().unique(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
  },
  (table) => [index("person_keys_user_idx").on(table.userId)]
);

// ─── SSO Configs ────────────────────────────────────────

export const ssoConfigs = pgTable("sso_configs", {
  id: uuid("id").defaultRandom().primaryKey(),
  orgId: uuid("org_id")
    .notNull()
    .unique()
    .references(() => organizations.id, { onDelete: "cascade" }),
  provider: ssoProviderEnum("provider").notNull(),
  protocol: varchar("protocol", { length: 10 }).default("oidc").notNull(),
  // OIDC fields (nullable — not used for SAML configs)
  clientId: varchar("client_id", { length: 500 }),
  clientSecret: text("client_secret"),
  issuerUrl: varchar("issuer_url", { length: 1000 }),
  scopes: varchar("scopes", { length: 500 }).default("openid email profile"),
  // SAML fields (nullable — not used for OIDC configs)
  samlIdpEntityId: varchar("saml_idp_entity_id", { length: 1000 }),
  samlIdpSsoUrl: varchar("saml_idp_sso_url", { length: 1000 }),
  samlIdpCertificates: jsonb("saml_idp_certificates"),
  // Email domains that must sign in through this SSO (no password login); null/empty = off.
  ssoRequiredDomains: jsonb("sso_required_domains").$type<string[]>(),
  isActive: boolean("is_active").default(true).notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

export const ssoConfigsRelations = relations(ssoConfigs, ({ one }) => ({
  organization: one(organizations, {
    fields: [ssoConfigs.orgId],
    references: [organizations.id],
  }),
}));

// ─── Analytics Status Enum ──────────────────────────────

export const analyticsStatusEnum = pgEnum("analytics_status", [
  "success",
  "error",
  "aborted",
  // A workflow visit with no error, where nothing says it reached its result.
  "used",
]);

// One row shape covers chat, dashboard-agent, and report-generation usage —
// `type` is the discriminator; the fields specific to one type (threadId/
// messageIndex/question for chat, appId for dashboard/report) are nullable
// and only populated for their own type. Kept as one table with one
// ingest/query path rather than per-type tables so all three can be
// queried/filtered together via a single `type` param instead of juggling
// separate endpoints.
export const accessSourceEnum = pgEnum("access_source", [
  // The customer's own backend signed the access into the token.
  "token",
  // Nothing in the token, so the platform's stored configuration applied: the
  // user's one for that project (before 29 Nov 2026: their global users.config).
  "stored",
  // Neither — the user was unrestricted.
  "none",
]);

export const analyticsTypeEnum = pgEnum("analytics_type", [
  "chat_agent",
  "dashboard",
  "report",
  "workflow",
]);

// ─── Chat Analytics ─────────────────────────────────────

export const chatAnalytics = pgTable(
  "chat_analytics",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    type: analyticsTypeEnum("type").notNull().default("chat_agent"),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    orgId: uuid("org_id")
      .references(() => organizations.id, { onDelete: "set null" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // Chat-only grouping fields — null for dashboard/report rows, which group
    // by appId instead (see below).
    threadId: varchar("thread_id", { length: 255 }),
    messageIndex: integer("message_index"),
    question: text("question"),
    sourcesUsed: jsonb("sources_used"), // [{ sourceId, sourceName, sourceType }]
    sqlGenerated: text("sql_generated"),
    // The full saved-conversation response object — same shape as fusion-5's
    // user_conversations.response ({ id, component, analysis, user_prompt,
    // error?, scriptBinding? }), mirrored here centrally (same pattern as
    // answer_feedback.answerSnapshot). Nullable — older SDK versions won't
    // send it, and aborted/error turns may have a partial one.
    response: jsonb("response"),
    // Dashboard-agent / report-generation identifier — null for chat rows.
    // One column for both, not separate dashboardId/reportId, since both are
    // just "apps" (see appTypeEnum above — dashboard/report/chat_agent/app
    // are all app types already).
    appId: varchar("app_id", { length: 255 }),
    // Row id of the saved conversation in the main backend's OWN Postgres
    // (user_conversations / dashboard_agent_conversations / reports_conversations
    // — a different database this service has no connection to, hence no FK).
    // Nullable/optional: older SDK versions won't send it.
    conversationId: integer("conversation_id"),
    model: varchar("model", { length: 255 }).notNull(),
    inputTokens: integer("input_tokens").notNull(),
    outputTokens: integer("output_tokens").notNull(),
    cost: numeric("cost", { precision: 12, scale: 6 }).notNull(),
    // What inputTokens / outputTokens / cost add up from: every model the answer called, one entry each
    // — [{ step, phase?, model, inputTokens, outputTokens, cacheReadTokens?, cacheWriteTokens?, costUsd,
    // cost: 'billed' | 'estimated', ms? }]. An engine that sends none gets one entry made from the
    // totals (lib/cost-breakdown.ts), so every row has one.
    costBreakdown: jsonb("cost_breakdown"),
    latencyMs: integer("latency_ms").notNull(),
    status: analyticsStatusEnum("status").notNull(),
    errorMessage: text("error_message"),
    feedback: varchar("feedback", { length: 50 }), // 'thumbs_up' | 'thumbs_down' | null
    // Where this answer's access came from, and what it was. Read together:
    //   'token' | 'stored' + a hash  → restricted; the hash resolves in access_configs
    //   'none'              + NULL   → no restriction, and we know that
    //   NULL                + NULL   → never recorded (older SDK, or the write
    //                                  never arrived) — the one case worth chasing
    // The source is stated rather than inferred, so a NULL never has to mean two
    // things at once.
    accessSource: accessSourceEnum("access_source"),
    accessHash: varchar("access_hash", { length: 64 }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("chat_analytics_type_idx").on(table.type),
    index("chat_analytics_app_id_idx").on(table.appId),
    index("chat_analytics_conversation_id_idx").on(table.conversationId),
    index("chat_analytics_user_id_idx").on(table.userId),
    index("chat_analytics_org_id_idx").on(table.orgId),
    index("chat_analytics_project_id_idx").on(table.projectId),
    index("chat_analytics_created_at_idx").on(table.createdAt),
    // A project's rows in a date range — what every summary, trend and list reads first.
    index("chat_analytics_project_created_idx").on(table.projectId, table.createdAt),
    // Finding rows by what their steps hold (e.g. answers a guardrail ran on: @> '[{"step":"guardrails"}]').
    index("chat_analytics_cost_breakdown_idx").using("gin", table.costBreakdown),
    index("chat_analytics_model_idx").on(table.model),
    index("chat_analytics_status_idx").on(table.status),
    index("chat_analytics_access_hash_idx").on(table.accessHash),
  ]
);

export const chatAnalyticsRelations = relations(chatAnalytics, ({ one }) => ({
  user: one(users, {
    fields: [chatAnalytics.userId],
    references: [users.id],
  }),
  organization: one(organizations, {
    fields: [chatAnalytics.orgId],
    references: [organizations.id],
  }),
  project: one(projects, {
    fields: [chatAnalytics.projectId],
    references: [projects.id],
  }),
}));

// ─── Access Configs ──────────────────────────────────────
//
// What a user was allowed to see, kept so a question answered last week can say
// what it was answered under. Access is decided per connection and otherwise
// thrown away (sdk-auth.ts never writes it to the user), so this is the only
// record.
//
// Only ever holds real restrictions. A user with no restriction gets no row —
// chat_analytics.access_source says 'none' and that is the whole answer.
//
// Keyed by a sha256 of the canonical config, per user. Written once per user per
// distinct config and never updated — the relay keeps the hashes it has already
// written, so a returning config costs nothing.
//
// A DICTIONARY, not a log: a user going A → B → A leaves two rows, and the
// sequence lives in the analytics rows, which carry the hash and a timestamp.
// Neither `effective_from` nor `last_seen_at` belongs here; both would read as a
// timeline this table cannot give.

export const accessConfigs = pgTable(
  "access_configs",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    // Canonical form is a contract shared with the engine (access-hash.ts in the
    // websocket package, mirrored in sdk-nodejs). Change the rules in both or
    // every lookup silently misses.
    accessHash: varchar("access_hash", { length: 64 }).notNull(),
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "set null" }),
    // Holds real customer values, as chat_analytics.question and .sql_generated
    // already do. Whatever clears a user's analytics rows should clear these.
    config: jsonb("config").notNull(),
    firstSeenAt: timestamp("first_seen_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.userId, table.accessHash] }),
    // Who else is on this exact access?
    index("access_configs_access_hash_idx").on(table.accessHash),
    index("access_configs_org_id_idx").on(table.orgId),
  ]
);

// ─── Speech (voice input) Usage ──────────────────────────
//
// Deliberately no FK references (unlike chatAnalytics above) — this is a
// best-effort metering log (see logUsage() in routes/speech.ts, which never
// blocks or fails the user's transcription on an insert error) and must
// never itself fail because a referenced org/user/project row is missing.

export const speechUsage = pgTable(
  "speech_usage",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: varchar("org_id", { length: 255 }),
    userId: varchar("user_id", { length: 255 }),
    projectId: varchar("project_id", { length: 255 }),
    model: varchar("model", { length: 128 }).notNull(),
    audioBytes: integer("audio_bytes").notNull(),
    audioSeconds: numeric("audio_seconds"),
    cost: numeric("cost"),
    latencyMs: integer("latency_ms"),
    ok: boolean("ok").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("speech_usage_org_id_idx").on(table.orgId),
    index("speech_usage_user_id_idx").on(table.userId),
    index("speech_usage_created_at_idx").on(table.createdAt),
  ]
);

// ─── Refresh Tokens ──────────────────────────────────────

/**
 * Rotating refresh tokens.
 *
 * Access tokens are short-lived (15m) and stateless; refreshing them needs
 * server state, because a stateless token cannot be revoked. Each refresh
 * consumes the presented token and issues a replacement in the same `familyId`.
 *
 * Presenting an ALREADY-ROTATED token means two parties hold it — the real user
 * and a thief — so the whole family is revoked and everyone re-authenticates.
 * That does not prevent theft; it makes theft self-limiting and detectable.
 *
 * Only the SHA-256 of the secret is stored, so a database leak does not yield
 * usable tokens.
 */
export const refreshTokens = pgTable(
  "refresh_tokens",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    /** Shared by every token descended from one login; revoked as a unit. */
    familyId: uuid("family_id").notNull(),
    tokenHash: varchar("token_hash", { length: 64 }).notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    /** Set when this token has been exchanged. Non-null + past grace = reuse. */
    rotatedAt: timestamp("rotated_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    replacedById: uuid("replaced_by_id"),
    userAgent: varchar("user_agent", { length: 500 }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("refresh_tokens_family_idx").on(table.familyId),
    index("refresh_tokens_user_idx").on(table.userId),
    index("refresh_tokens_expires_idx").on(table.expiresAt),
  ]
);

// ─── Sign-in lock ────────────────────────────────────────

/** Wrong passwords in a row, per email per org, and the lock they lead to (lib/login-lock.ts). */
export const loginAttempts = pgTable(
  "login_attempts",
  {
    /** The org's id, or "none" for an email in no org. */
    scope: varchar("scope", { length: 36 }).notNull(),
    /** Lowercase, as typed: it may be nobody's. */
    email: varchar("email", { length: 255 }).notNull(),
    failures: integer("failures").notNull(),
    lastFailedAt: timestamp("last_failed_at", { withTimezone: true }).defaultNow().notNull(),
    lockedUntil: timestamp("locked_until", { withTimezone: true }),
  },
  (table) => [primaryKey({ columns: [table.scope, table.email] })]
);

// ─── Answer Feedback (Feedback 1) ───────────────────────
// Dual-write: local Postgres (authoritative) + central Neon (aggregate mirror)
// This is the central Neon table. Local table lives in superatom-setup-code.

export const feedbackStatus = pgEnum('feedback_status', ['correct', 'incorrect', 'partial'])

/**
 * Where a piece of feedback GOT TO, which is not what it SAID.
 *
 * `status` is the reader's verdict on the answer. This is the triage outcome,
 * set afterwards by whoever worked through it. Two different questions, so two
 * columns — and the reason this one is not also called `status`.
 *
 * Short codes: the wording on screen is the UI's to change. "Won't fix / Not an
 * issue" is a label; `not_an_issue` is the value.
 */
export const feedbackResolution = pgEnum('feedback_resolution', [
  'open',
  'resolved',
  'later_scope',
  'not_an_issue',
  'duplicate',
  'needs_info',
])

export const answerFeedback = pgTable("answer_feedback", {
  id: uuid("id").defaultRandom().primaryKey(),
  orgId: varchar("org_id", { length: 255 }),
  projectId: varchar("project_id", { length: 255 }),
  userId: varchar("user_id", { length: 255 }),
  threadId: varchar("thread_id", { length: 255 }),
  uiBlockId: varchar("ui_block_id", { length: 255 }).notNull(),
  userPrompt: text("user_prompt").notNull(),
  status: feedbackStatus(),
  feedbackText: text("feedback_text"),
  answerSnapshot: jsonb("answer_snapshot"),
  /* Every row that exists already becomes `open`, which is what it is. */
  resolution: feedbackResolution("resolution").default('open').notNull(),
  /* Why it was closed. Kept on the row rather than in a thread: one reason is
     what a closure has. A conversation about it would be a second table. */
  resolutionNote: text("resolution_note"),
  resolvedBy: varchar("resolved_by", { length: 255 }),
  resolvedAt: timestamp("resolved_at", { withTimezone: true }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  // Unique constraint for UPSERT: (userId, uiBlockId) — mirrors the local
  // idx_answer_feedback_user_uiblock constraint in superatom-setup-code.
  uniqueIndex("answer_feedback_user_uiblock_unique").on(
    table.userId,
    table.uiBlockId
  ),
  index("answer_feedback_org_id_idx").on(table.orgId),
  index("answer_feedback_thread_id_idx").on(table.threadId),
  index("answer_feedback_ui_block_id_idx").on(table.uiBlockId),
  index("answer_feedback_created_at_idx").on(table.createdAt),
  index("answer_feedback_resolution_idx").on(table.resolution),
]);

// ─── Product Feedback (Feedback 2) ──────────────────────
// Central Neon only — aggregates feedback from all client deployments

export const productFeedback = pgTable("product_feedback", {
  id: uuid("id").defaultRandom().primaryKey(),
  orgId: varchar("org_id", { length: 255 }),
  userId: varchar("user_id", { length: 255 }),
  category: varchar("category", { length: 50 }),
  message: text("message").notNull(),
  pageContext: varchar("page_context", { length: 255 }),
  createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
}, (table) => [
  index("product_feedback_org_id_idx").on(table.orgId),
  index("product_feedback_category_idx").on(table.category),
  index("product_feedback_created_at_idx").on(table.createdAt),
]);

// ─── Super Admins ────────────────────────────────────────
// Superatom staff who use the super-admin console. Kept out of `users` so they
// never collide with a client-org account and sa-api's login can't load them.

export const superAdmins = pgTable(
  "super_admins",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    email: varchar("email", { length: 255 }).notNull(),
    name: varchar("name", { length: 255 }).notNull(),
    /** PBKDF2-SHA256, formatted `pbkdf2_sha256$<iterations>$<salt>$<hash>`. */
    passwordHash: varchar("password_hash", { length: 255 }).notNull(),
    isActive: boolean("is_active").default(true).notNull(),
    /** Sessions issued before this instant are rejected (logout, reset, deactivate). */
    tokensValidAfter: timestamp("tokens_valid_after", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("super_admins_email_idx").on(sql`lower(${table.email})`)]
);

// ─── Install Tokens ─────────────────────────────────────
// One-time tokens for `curl -fsSL https://install.superatom.ai | sh`, generated in the
// super-admin console. Only the SHA-256 is stored; redeeming issues the project's API key.

export const installTokens = pgTable(
  "install_tokens",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    tokenHash: varchar("token_hash", { length: 64 }).notNull(),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    orgId: uuid("org_id").notNull(),
    /** Stack / folder name on the VM, and the LLM proxy clientId. */
    installName: varchar("install_name", { length: 63 }).notNull(),
    /** 0 = unlimited. */
    llmBudgetCents: integer("llm_budget_cents").default(0).notNull(),
    /** Set once this token created the LLM proxy client, so a retry after a failed redeem may rotate it. */
    llmClientId: varchar("llm_client_id", { length: 100 }),
    createdBy: varchar("created_by", { length: 255 }).notNull(),
    expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
    redeemedAt: timestamp("redeemed_at", { withTimezone: true }),
    redeemedIp: varchar("redeemed_ip", { length: 64 }),
    redeemedCommit: varchar("redeemed_commit", { length: 40 }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("install_tokens_hash_idx").on(table.tokenHash),
    index("install_tokens_project_idx").on(table.projectId),
  ]
);

// ═════════════════════════════════════════════════════════
// Composition graph — authored on the platform, replicated to engines.
// Working tables keep the engine's columns (plus org/project/owner) and global
// integer ids, so an engine's replica keeps the same ids.
// ═════════════════════════════════════════════════════════

/** Who a concept applies to: everyone in the project, one user, or a group. */
export const conceptTypeEnum = pgEnum("concept_type", ["global", "user", "group"]);

// ─── Graph Nodes ─────────────────────────────────────────
// Every node (a domain or any other kind); non-owner edits go to graph_change_requests.

export const graphNodes = pgTable(
  "graph_nodes",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    ownerId: uuid("owner_id").references(() => users.id, { onDelete: "set null" }),
    // domain | part | file | setting | program | … (intermediate kinds to confirm)
    kind: varchar("kind", { length: 16 }).notNull(),
    name: varchar("name", { length: 96 }).notNull(),
    title: varchar("title", { length: 160 }),
    body: text("body").notNull(),
    // Kind-specific: a domain's threshold/shared/fallback, a file's path, a setting's key/value.
    meta: jsonb("meta").default({}).notNull(),
    // sha256 of kind + name + body + meta, computed by sa-api on save.
    hash: varchar("hash", { length: 64 }).notNull(),
    // draft | published | retired — whether a domain is routable. Versioned with the content.
    status: varchar("status", { length: 12 }).default("draft").notNull(),
    // platform | import | agent
    origin: varchar("origin", { length: 24 }),
    // Optimistic concurrency: a save sends the version it read; a mismatch is a 409.
    editVersion: integer("edit_version").default(1).notNull(),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    updatedBy: uuid("updated_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
    // Soft delete: ids are never reused; deleted rows are left out of new releases.
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("graph_nodes_project_kind_name_idx")
      .on(table.projectId, table.kind, sql`lower(${table.name})`)
      .where(sql`${table.deletedAt} IS NULL`),
    index("graph_nodes_project_kind_idx").on(table.projectId, table.kind),
    index("graph_nodes_owner_idx").on(table.ownerId),
  ]
);

// ─── Concepts ────────────────────────────────────────────
// Same columns as the engine's `concepts`; proposals live in graph_change_requests.

export const concepts = pgTable(
  "concepts",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    ownerId: uuid("owner_id").references(() => users.id, { onDelete: "set null" }),
    name: varchar("name", { length: 64 }).notNull(),
    body: text("body").notNull(),
    // definition | lookup | filter | formula | invariant (invariant = always injected)
    kind: varchar("kind", { length: 24 }).default("definition").notNull(),
    // Optional: null until type-based routing exists.
    type: conceptTypeEnum("type"),
    // Names of concepts this one depends on (as in the engine).
    requires: text("requires").array().default(sql`'{}'::text[]`).notNull(),
    // Output contract: { type, unit, grain, caveats }.
    returns: jsonb("returns").default({}).notNull(),
    aliases: text("aliases").array().default(sql`'{}'::text[]`).notNull(),
    description: varchar("description", { length: 240 }),
    // How it shows in the chat (plug-ins): an Iconify name ("mdi:mail") or SVG code. Null: the default.
    icon: text("icon"),
    // platform | data_source | knowledge_node | user_question | agent_validated
    origin: varchar("origin", { length: 24 }),
    // The engine's project_sources.id; null = any source. Not an FK (sources live in the engine).
    sourceId: varchar("source_id", { length: 100 }),
    // Which item it came from, e.g. 'kb:42'.
    originRef: varchar("origin_ref", { length: 100 }),
    // Parity with the engine: always null here.
    supersedes: integer("supersedes"),
    // Parity with the engine: rows here are always verified.
    verified: boolean("verified").default(true).notNull(),
    // Off: answers leave it out (its domain links stay, so turning it back on puts it back).
    // Versioned like any field. Not the engine's review status, which is a separate thing.
    active: boolean("active").default(true).notNull(),
    editVersion: integer("edit_version").default(1).notNull(),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    updatedBy: uuid("updated_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("concepts_project_name_source_idx")
      .on(table.projectId, sql`lower(${table.name})`, sql`coalesce(${table.sourceId}, '')`)
      .where(sql`${table.deletedAt} IS NULL`),
    index("concepts_aliases_idx").using("gin", table.aliases),
    index("concepts_project_kind_idx").on(table.projectId, table.kind),
    index("concepts_project_type_idx").on(table.projectId, table.type),
    index("concepts_owner_idx").on(table.ownerId),
  ]
);

// ─── Graph Edges ─────────────────────────────────────────
// Links node → node and node → concept, owned with their parent node. Must stay acyclic.

export const graphEdges = pgTable(
  "graph_edges",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    parentId: integer("parent_id")
      .notNull()
      .references(() => graphNodes.id, { onDelete: "cascade" }),
    childNodeId: integer("child_node_id").references(() => graphNodes.id, { onDelete: "cascade" }),
    childConceptId: integer("child_concept_id").references(() => concepts.id, { onDelete: "cascade" }),
    // concept | prompt | file | setting | program | domain (+ intermediate roles to confirm)
    role: varchar("role", { length: 12 }).notNull(),
    // Order within the parent and role: 1, 2, 3 …
    position: integer("position").notNull(),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    // Exactly one child: a node or a concept.
    check("graph_edges_one_child", sql`(${table.childNodeId} IS NULL) <> (${table.childConceptId} IS NULL)`),
    check("graph_edges_no_self_link", sql`${table.childNodeId} IS NULL OR ${table.childNodeId} <> ${table.parentId}`),
    index("graph_edges_parent_idx").on(table.parentId, table.role, table.position),
    index("graph_edges_child_node_idx").on(table.childNodeId),
    index("graph_edges_child_concept_idx").on(table.childConceptId),
  ]
);

// ─── Graph Domain Terms ──────────────────────────────────
// A domain's routing keywords. Belong to the domain (same ownership).

export const graphDomainTerms = pgTable(
  "graph_domain_terms",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    nodeId: integer("node_id")
      .notNull()
      .references(() => graphNodes.id, { onDelete: "cascade" }),
    // Lower-case; a multi-word term matches as a phrase.
    term: varchar("term", { length: 64 }).notNull(),
    weight: integer("weight").default(1).notNull(),
  },
  (table) => [
    uniqueIndex("graph_domain_terms_node_term_idx").on(table.nodeId, sql`lower(${table.term})`),
  ]
);

// ─── Graph Change Requests ───────────────────────────────
// Non-owner edits and agent proposals, held until the owner merges or rejects them.

export const graphChangeRequests = pgTable(
  "graph_change_requests",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // node | concept
    entity: varchar("entity", { length: 8 }).notNull(),
    // graph_nodes.id or concepts.id per `entity` (not an FK); null when proposing a new item.
    entityId: integer("entity_id"),
    // create | update | delete
    action: varchar("action", { length: 8 }).notNull(),
    // The item's edit_version when the request was started; a mismatch at merge is a conflict.
    baseEditVersion: integer("base_edit_version"),
    // Full proposed content (for a node: fields + edges + terms).
    proposed: jsonb("proposed").notNull(),
    // Null for an agent proposal.
    authorId: uuid("author_id").references(() => users.id, { onDelete: "set null" }),
    // user | agent | import
    source: varchar("source", { length: 12 }).notNull(),
    originRef: varchar("origin_ref", { length: 100 }),
    // open | merged | rejected | withdrawn
    status: varchar("status", { length: 10 }).default("open").notNull(),
    reviewedBy: uuid("reviewed_by").references(() => users.id, { onDelete: "set null" }),
    reviewedAt: timestamp("reviewed_at", { withTimezone: true }),
    // Required when rejecting.
    reviewComment: text("review_comment"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("graph_change_requests_project_status_idx").on(table.projectId, table.status),
    index("graph_change_requests_entity_idx").on(table.entity, table.entityId, table.status),
    index("graph_change_requests_author_idx").on(table.authorId),
  ]
);

// ─── Graph Changes ───────────────────────────────────────
// Append-only edit history of the working copy (before/after per change). Releases don't use it.

export const graphChanges = pgTable(
  "graph_changes",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // 1, 2, 3 … per project with no gaps, in commit order (from graph_change_heads); engines follow it.
    seq: bigint("seq", { mode: "number" }).notNull(),
    // node | concept
    entity: varchar("entity", { length: 8 }).notNull(),
    // graph_nodes.id or concepts.id per `entity` (not an FK: history outlives the row).
    entityId: integer("entity_id").notNull(),
    // create | update | delete | restore | owner
    action: varchar("action", { length: 8 }).notNull(),
    // edit | merge | import | discard
    via: varchar("via", { length: 8 }).notNull(),
    // Set when `via` is merge.
    changeRequestId: integer("change_request_id").references(() => graphChangeRequests.id, { onDelete: "set null" }),
    // The item before and after (for a node: fields + edges + terms; for owner: { ownerId }). Null for create / delete.
    before: jsonb("before"),
    after: jsonb("after"),
    changedBy: uuid("changed_by").references(() => users.id, { onDelete: "set null" }),
    changedAt: timestamp("changed_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("graph_changes_item_idx").on(table.entity, table.entityId, table.changedAt),
    index("graph_changes_project_idx").on(table.projectId, table.changedAt),
    uniqueIndex("graph_changes_project_seq_idx").on(table.projectId, table.seq),
  ]
);

// ─── Graph Change Heads ──────────────────────────────────
// The last graph_changes.seq per project. Taking the next number locks this row
// until the edit commits, so numbers are handed out in commit order with no gaps.

export const graphChangeHeads = pgTable("graph_change_heads", {
  projectId: uuid("project_id")
    .primaryKey()
    .references(() => projects.id, { onDelete: "cascade" }),
  orgId: uuid("org_id")
    .notNull()
    .references(() => organizations.id, { onDelete: "cascade" }),
  seq: bigint("seq", { mode: "number" }).notNull(),
});

// ─── Graph Revisions ─────────────────────────────────────
// Append-only: an immutable copy of an item each time a release includes a change to it.

export const graphRevisions = pgTable(
  "graph_revisions",
  {
    // node | concept
    entity: varchar("entity", { length: 8 }).notNull(),
    // graph_nodes.id or concepts.id per `entity` (not an FK: history outlives the row).
    entityId: integer("entity_id").notNull(),
    // 1, 2, 3 … per item.
    rev: integer("rev").notNull(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // Full snapshot (for a node: fields + edges + terms).
    content: jsonb("content").notNull(),
    // Hash of content plus its children's hashes (Merkle).
    hash: varchar("hash", { length: 64 }).notNull(),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.entity, table.entityId, table.rev] }),
    index("graph_revisions_project_idx").on(table.projectId),
  ]
);

// ─── Graph Releases ──────────────────────────────────────
// Append-only: a published, immutable snapshot of a project's whole graph.

export const graphReleases = pgTable(
  "graph_releases",
  {
    id: serial("id").primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // Release number per project: 1, 2, 3 …
    seq: integer("seq").notNull(),
    // [{ entity, id, rev, hash }] — exactly which revision of every node and concept.
    items: jsonb("items").notNull(),
    // Hash over all items; engines compare it to verify their copy.
    rootHash: varchar("root_hash", { length: 64 }).notNull(),
    // The release this one was built on (for diffs).
    parentReleaseId: integer("parent_release_id").references((): AnyPgColumn => graphReleases.id, {
      onDelete: "set null",
    }),
    notes: text("notes"),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("graph_releases_project_seq_idx").on(table.projectId, table.seq)]
);

// ─── Graph Release Events ────────────────────────────────
// Append-only publish/rollback log; the latest event's to_release_id is current.
// Engines order by event_seq, so a rollback to an older release still applies.

export const graphReleaseEvents = pgTable(
  "graph_release_events",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // +1 per event per project.
    eventSeq: bigint("event_seq", { mode: "number" }).notNull(),
    // publish | rollback
    action: varchar("action", { length: 12 }).notNull(),
    // Null on the first release.
    fromReleaseId: integer("from_release_id").references(() => graphReleases.id),
    toReleaseId: integer("to_release_id")
      .notNull()
      .references(() => graphReleases.id),
    // Required for rollback.
    reason: text("reason"),
    actor: uuid("actor").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("graph_release_events_project_seq_idx").on(table.projectId, table.eventSeq)]
);

// ─── Graph Engine State ──────────────────────────────────
// Which release each engine runs, from its GRAPH_ACK / GRAPH_NACK.

export const graphEngineState = pgTable(
  "graph_engine_state",
  {
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // The id the engine sends in GRAPH_HELLO (a UUID stored on the engine machine).
    engineId: varchar("engine_id", { length: 64 }).notNull(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    // Last release it acknowledged.
    appliedReleaseId: integer("applied_release_id").references(() => graphReleases.id, {
      onDelete: "set null",
    }),
    appliedRootHash: varchar("applied_root_hash", { length: 64 }),
    // Last working-copy change (graph_changes.seq) it applied to its draft.
    appliedChangeSeq: bigint("applied_change_seq", { mode: "number" }),
    // in_sync | behind | error
    status: varchar("status", { length: 12 }).notNull(),
    // Error from the last GRAPH_NACK.
    lastError: text("last_error"),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }),
    lastAckAt: timestamp("last_ack_at", { withTimezone: true }),
  },
  (table) => [primaryKey({ columns: [table.projectId, table.engineId] })]
);

// ─── Files ───────────────────────────────────────────────
// One row per file kept in R2, whatever put it there. The row is the record of
// the file; the object in R2 is its content. A changed file is a new row that
// points at the one it replaces, never an overwrite.

export const files = pgTable(
  "files",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    projectId: uuid("project_id")
      .notNull()
      .references(() => projects.id, { onDelete: "cascade" }),
    // The chat agent the file belongs to, when it belongs to one.
    appId: uuid("app_id").references(() => apps.id, { onDelete: "set null" }),
    // Who put it there; null once that user is removed.
    userId: uuid("user_id").references(() => users.id, { onDelete: "set null" }),
    // chat_attachment now; agent_output and source_file later.
    kind: varchar("kind", { length: 32 }).notNull(),
    // What the file belongs to: ownerType "thread" with the thread id, "source" with
    // the data source's id, and so on. These ids live in the project's own database
    // (thread ids are nanoids, source ids look like "excel-168814462398"), so they
    // are plain strings with no foreign key. Both set, or both empty.
    ownerType: varchar("owner_type", { length: 32 }),
    ownerId: varchar("owner_id", { length: 255 }),
    fileName: text("file_name").notNull(),
    contentType: varchar("content_type", { length: 255 }),
    sizeBytes: bigint("size_bytes", { mode: "number" }),
    r2Key: text("r2_key").notNull(),
    etag: varchar("etag", { length: 128 }),
    // pending: reserved, not yet confirmed in R2 | ready | deleted | expired: never completed
    status: varchar("status", { length: 16 }).notNull().default("pending"),
    version: integer("version").notNull().default(1),
    // The row this one replaces, when it is a changed copy.
    previousVersionId: uuid("previous_version_id").references((): AnyPgColumn => files.id, {
      onDelete: "set null",
    }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    deletedAt: timestamp("deleted_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("files_r2_key_unique").on(table.r2Key),
    index("files_org_idx").on(table.orgId),
    index("files_project_kind_idx").on(table.projectId, table.kind),
    index("files_owner_idx").on(table.ownerType, table.ownerId),
    check("files_owner_check", sql`(${table.ownerType} is null) = (${table.ownerId} is null)`),
    // The sweep that expires uploads that never completed.
    index("files_status_created_idx").on(table.status, table.createdAt),
    check("files_status_check", sql`${table.status} in ('pending', 'ready', 'deleted', 'expired')`),
  ]
);

// ─── Emails (announcements to users) ─────────────────────

export const emailCampaigns = pgTable(
  "email_campaigns",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    // Null = platform-wide (superadmin, every org).
    orgId: uuid("org_id").references(() => organizations.id, { onDelete: "cascade" }),
    // { type: "all" | "admins" | "members" | "project" | "users", projectId?, userIds? }
    audience: jsonb("audience").notNull(),
    // Unsubscribe category, e.g. "announcements" or "usage".
    category: varchar("category", { length: 32 }).notNull().default("announcements"),
    subject: varchar("subject", { length: 255 }).notNull(),
    // The body as written: markdown, or HTML when bodyFormat is "html".
    bodyMarkdown: text("body_markdown").notNull(),
    bodyFormat: varchar("body_format", { length: 8 }).notNull().default("markdown"),
    // Heading in the email's header band; null = the subject.
    title: varchar("title", { length: 200 }),
    status: varchar("status", { length: 16 }).notNull().default("draft"),
    // EmailSchedule (lib/email-schedule.ts); null = send now. Recurring ones stay "scheduled",
    // scheduledAt is the next run, and each run is a child row (parentId) holding its own sends.
    schedule: jsonb("schedule"),
    parentId: uuid("parent_id").references((): AnyPgColumn => emailCampaigns.id, { onDelete: "cascade" }),
    scheduledAt: timestamp("scheduled_at", { withTimezone: true }),
    sentAt: timestamp("sent_at", { withTimezone: true }),
    recipientCount: integer("recipient_count").notNull().default(0),
    sentCount: integer("sent_count").notNull().default(0),
    failedCount: integer("failed_count").notNull().default(0),
    // Why the campaign failed as a whole (e.g. daily limit), not per-recipient errors.
    error: text("error"),
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    // ui = written on the Emails page; api = one POST /emails/messages call (per-person content, not stored).
    source: varchar("source", { length: 16 }).notNull().default("ui"),
    apiKeyId: uuid("api_key_id").references((): AnyPgColumn => emailApiKeys.id, { onDelete: "set null" }),
    // The caller's Idempotency-Key; a repeat returns the first call's results.
    idempotencyKey: varchar("idempotency_key", { length: 255 }),
    // Set: a report's email. The body is the sender's message; title, link and button are added at send.
    appId: uuid("app_id").references(() => apps.id, { onDelete: "cascade" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("email_campaigns_org_idx").on(table.orgId, table.createdAt),
    // One schedule per report; its runs and send-now rows aren't schedules.
    uniqueIndex("email_campaigns_app_schedule_idx").on(table.appId).where(sql`${table.parentId} IS NULL AND ${table.schedule} IS NOT NULL`),
    index("email_campaigns_app_idx").on(table.appId, table.createdAt),
    uniqueIndex("email_campaigns_api_idempotency_idx").on(table.apiKeyId, table.idempotencyKey),
    index("email_campaigns_parent_idx").on(table.parentId, table.createdAt),
    // The cron's "what's due" scan.
    index("email_campaigns_due_idx").on(table.status, table.scheduledAt),
    check(
      "email_campaigns_status_check",
      sql`${table.status} in ('draft', 'scheduled', 'sending', 'sent', 'cancelled', 'failed')`
    ),
    check("email_campaigns_body_format_check", sql`${table.bodyFormat} in ('markdown', 'html')`),
  ]
);

// An org's look and sender for its emails (lib/email-layout.ts); no row = the defaults.
export const emailBranding = pgTable("email_branding", {
  orgId: uuid("org_id")
    .primaryKey()
    .references(() => organizations.id, { onDelete: "cascade" }),
  // Unused since headers moved into the HTML body; kept until a cleanup migration drops them.
  headerColor: varchar("header_color", { length: 7 }),
  logoUrl: text("logo_url"),
  showSuperatomLogo: boolean("show_superatom_logo").notNull().default(true),
  // Sender: the address must be in the worker's allowed list (EMAIL_FROM + EMAIL_SENDERS).
  senderName: varchar("sender_name", { length: 100 }),
  senderEmail: varchar("sender_email", { length: 255 }),
  whyText: varchar("why_text", { length: 500 }),
  footerNote: varchar("footer_note", { length: 300 }),
  // "default" = why-you-got-this + unsubscribe; "custom" = footerHtml, which must hold {{unsubscribeUrl}}.
  footerMode: varchar("footer_mode", { length: 8 }).notNull().default("default"),
  footerHtml: text("footer_html"),
  buttonColor: varchar("button_color", { length: 7 }),
  // The org's own Resend key (encrypted, lib/email-keys.ts): its emails are sent and billed there.
  resendKeyEnc: text("resend_key_enc"),
  resendKeyLast4: varchar("resend_key_last4", { length: 4 }),
  // Domains verified in that account; null = unknown (a sending-only key can't list them).
  senderDomains: jsonb("sender_domains"),
  updatedBy: uuid("updated_by").references(() => users.id, { onDelete: "set null" }),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

export const emailSends = pgTable(
  "email_sends",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => emailCampaigns.id, { onDelete: "cascade" }),
    userId: uuid("user_id").references(() => users.id, { onDelete: "set null" }),
    email: varchar("email", { length: 255 }).notNull(),
    // Set for API sends, where each person gets their own subject.
    subject: varchar("subject", { length: 255 }),
    // skipped = unsubscribed or inactive at send time
    status: varchar("status", { length: 16 }).notNull().default("pending"),
    resendId: varchar("resend_id", { length: 64 }),
    error: text("error"),
    sentAt: timestamp("sent_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    // A retried send never mails the same address twice for one campaign.
    uniqueIndex("email_sends_campaign_email_idx").on(table.campaignId, table.email),
    index("email_sends_campaign_status_idx").on(table.campaignId, table.status),
    check(
      "email_sends_status_check",
      sql`${table.status} in ('pending', 'sent', 'failed', 'skipped')`
    ),
  ]
);

/** Files sent with an announcement; a recurring email's runs reuse the parent's. Kept in R2. */
export const emailAttachments = pgTable(
  "email_attachments",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => emailCampaigns.id, { onDelete: "cascade" }),
    fileName: varchar("file_name", { length: 255 }).notNull(),
    contentType: varchar("content_type", { length: 255 }),
    sizeBytes: integer("size_bytes").notNull(),
    r2Key: text("r2_key").notNull(),
    // pending: upload URL handed out | ready: the object is confirmed in R2
    status: varchar("status", { length: 16 }).notNull().default("pending"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("email_attachments_campaign_idx").on(table.campaignId),
    check("email_attachments_status_check", sql`${table.status} in ('pending', 'ready')`),
  ]
);

/** Org-scoped keys for scripts sending through POST /orgs/:orgId/emails/messages. Only the hash is kept. */
export const emailApiKeys = pgTable(
  "email_api_keys",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    orgId: uuid("org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: varchar("name", { length: 100 }).notNull(),
    // First characters of the key, shown so admins can tell keys apart.
    keyPrefix: varchar("key_prefix", { length: 20 }).notNull(),
    keyHash: varchar("key_hash", { length: 64 }).notNull(),
    // The key acts for its creator; it stops working when they're no longer an active admin.
    createdBy: uuid("created_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
    revokedAt: timestamp("revoked_at", { withTimezone: true }),
  },
  (table) => [
    uniqueIndex("email_api_keys_hash_idx").on(table.keyHash),
    index("email_api_keys_org_idx").on(table.orgId, table.createdAt),
  ]
);

export const emailUnsubscribes = pgTable(
  "email_unsubscribes",
  {
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    category: varchar("category", { length: 32 }).notNull(),
    // self = the person's own unsubscribe link; admin = an org admin turned it off.
    source: varchar("source", { length: 16 }).notNull().default("self"),
    changedBy: uuid("changed_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [primaryKey({ columns: [table.userId, table.category] })]
);

/** Every subscribe/unsubscribe, kept after the current state changes back. */
export const emailSubscriptionEvents = pgTable(
  "email_subscription_events",
  {
    id: uuid("id").defaultRandom().primaryKey(),
    userId: uuid("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    category: varchar("category", { length: 32 }).notNull(),
    subscribed: boolean("subscribed").notNull(),
    source: varchar("source", { length: 16 }).notNull(),
    changedBy: uuid("changed_by").references(() => users.id, { onDelete: "set null" }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("email_subscription_events_user_idx").on(table.userId, table.createdAt)]
);

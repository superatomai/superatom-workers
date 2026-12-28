import { Hono } from "hono";
import { and, asc, desc, eq, inArray, sql } from "drizzle-orm";
import { aiModels, apiKeys, installTokens, organizations, projectAiKeys, projects } from "../../db/schema";
import type { Env } from "../../types";
import type { SuperAdminVariables } from "../types";
import { DEFAULT_DESIGN_SYSTEM } from "../../routes/projects";
// Same generator/hash the websocket worker validates against — one key format.
import { generateApiKey, getKeyPrefix, hashApiKey } from "../../../../websocket/src/api-keys/service";
import { EFFORTS, effortOf, isEffort } from "../../lib/efforts";
import { assignBaseline, readBaseline } from "../../lib/baseline";
import { cleanName, codeBranchError, isUniqueViolation, isUuid, projectSlugError } from "../lib/validate";
import { branchExists } from "../../install/lib";
import { projectReleases } from "../../db/schema";
import { aiKeyError, saveAiKey } from "../../lib/project-ai-key";
import { notifyPrograms } from "../../lib/programs/notify";
import { changeFeatures, engineReport, featuresView, storedFeaturesOf, viewOf } from "../../lib/project-features";
import { installTokenColumns, status as installTokenStatus } from "./install-tokens";

type Vars = SuperAdminVariables & { org: { id: string; slug: string } };

/** Projects of one org and their API keys. Mounted at /api/orgs/:orgId/projects. */
const orgProjects = new Hono<{ Bindings: Env; Variables: Vars }>();

orgProjects.use("*", async (c, next) => {
  const orgId = c.req.param("orgId");
  if (!isUuid(orgId)) return c.json({ error: "Organization not found" }, 404);
  const [org] = await c.var.db
    .select({ id: organizations.id, slug: organizations.slug })
    .from(organizations)
    .where(eq(organizations.id, orgId))
    .limit(1);
  if (!org) return c.json({ error: "Organization not found" }, 404);
  c.set("org", org);
  return next();
});

// api_keys.project_id is varchar; projects.id is uuid.
const activeKeyJoin = and(eq(apiKeys.projectId, sql`${projects.id}::text`), eq(apiKeys.isActive, true));

const projectColumns = {
  id: projects.id,
  name: projects.name,
  slug: projects.slug,
  description: projects.description,
  codeBranch: projects.codeBranch,
  pinnedVersion: projects.pinnedVersion,
  createdAt: projects.createdAt,
  apiKey: {
    prefix: apiKeys.keyPrefix,
    createdAt: apiKeys.createdAt,
    lastUsedAt: apiKeys.lastUsedAt,
  },
};

/**
 * A branch that is not on the remote yet is allowed — it may be created later —
 * but say so, because publishing from it would fail until then.
 */
async function branchWarning(env: Env, branch: string): Promise<string | undefined> {
  return (await branchExists(env, branch)) === false
    ? `Branch "${branch}" is not on the remote yet. Push it before publishing a release for this project.`
    : undefined;
}

async function findProject(c: { var: Vars }, projectId: string | undefined) {
  if (!isUuid(projectId)) return null;
  const [project] = await c.var.db
    .select({ id: projects.id })
    .from(projects)
    .where(and(eq(projects.id, projectId), eq(projects.orgId, c.var.org.id)))
    .limit(1);
  return project ?? null;
}

/** GET /api/orgs/:orgId/projects — with each project's active key (prefix only). */
orgProjects.get("/", async (c) => {
  const rows = await c.var.db
    .select(projectColumns)
    .from(projects)
    .leftJoin(apiKeys, activeKeyJoin)
    .where(eq(projects.orgId, c.var.org.id))
    .orderBy(asc(projects.createdAt));
  return c.json({ projects: rows });
});

/**
 * GET /api/orgs/:orgId/projects/details — what each project's card shows besides the project itself, for
 * every project of the org at once: its AI key (never the key), its answer and analytics models, and its
 * install tokens. One request in place of four per card.
 */
orgProjects.get("/details", async (c) => {
  const db = c.var.db;
  const mine = await db.select({
    id: projects.id, model: projects.answerModel, analyticsModel: projects.analyticsModel,
    effort: projects.answerEffort, analyticsEffort: projects.analyticsEffort,
    engineFeatures: projects.engineFeatures, engineFeaturesAt: projects.engineFeaturesAt,
  }).from(projects).where(eq(projects.orgId, c.var.org.id));
  const ids = mine.map((p) => p.id);
  if (!ids.length) return c.json({ details: {} });
  const [keys, tokens, features] = await Promise.all([
    db.select({ projectId: projectAiKeys.projectId, last4: projectAiKeys.keyLast4, setBy: projectAiKeys.setBy, setAt: projectAiKeys.setAt }).from(projectAiKeys).where(inArray(projectAiKeys.projectId, ids)),
    db.select(installTokenColumns).from(installTokens).where(inArray(installTokens.projectId, ids)).orderBy(desc(installTokens.createdAt)),
    storedFeaturesOf(db, ids),
  ]);
  const details: Record<string, unknown> = {};
  for (const p of mine) {
    const key = keys.find((k) => k.projectId === p.id);
    details[p.id] = {
      aiKey: key ? { set: true, last4: key.last4, setBy: key.setBy, setAt: key.setAt } : { set: false },
      model: p.model ?? null,
      analyticsModel: p.analyticsModel ?? null,
      effort: effortOf(p.effort),
      analyticsEffort: effortOf(p.analyticsEffort),
      installTokens: tokens.filter((t) => t.projectId === p.id).map(({ projectId: _p, ...t }) => ({ ...t, status: installTokenStatus(t) })),
      features: viewOf(features.get(p.id) ?? {}, p.engineFeatures
        ? { features: p.engineFeatures, reportedAt: p.engineFeaturesAt instanceof Date ? p.engineFeaturesAt.toISOString() : String(p.engineFeaturesAt ?? "") }
        : null),
    };
  }
  return c.json({ details });
});

/** POST /api/orgs/:orgId/projects — { name, slug, description? } */
/**
 * POST /:projectId/baseline — point an existing project at the current baseline, so
 * it moves from building source to pulling the platform image. Deliberate rather
 * than automatic: it changes what that client's next update installs.
 */
orgProjects.post("/:projectId/baseline", async (c) => {
  const projectId = c.req.param("projectId");
  if (!isUuid(projectId)) return c.json({ error: "Unknown project." }, 404);
  const db = c.var.db;
  const [project] = await db
    .select({ id: projects.id })
    .from(projects)
    .where(and(eq(projects.id, projectId), eq(projects.orgId, c.var.org.id)))
    .limit(1);
  if (!project) return c.json({ error: "Unknown project." }, 404);

  const baseline = await readBaseline(c.env);
  if (!baseline) {
    return c.json(
      { error: "No baseline is published yet. Run `pnpm publish-release --baseline` first." },
      409
    );
  }
  const version = await assignBaseline(db, c.env, projectId);
  return c.json({ version, commit: baseline.commit.slice(0, 12), branch: baseline.branch });
});

orgProjects.post("/", async (c) => {
  const body = await c.req
    .json<{ name?: unknown; slug?: unknown; description?: unknown; codeBranch?: unknown }>()
    .catch(() => null);
  const name = cleanName(body?.name);
  if (!name) return c.json({ error: "Project name is required (max 255 characters)." }, 400);
  const slug = typeof body?.slug === "string" ? body.slug.trim() : "";
  const slugError = projectSlugError(slug);
  if (slugError) return c.json({ error: slugError }, 400);
  let description: string | null = null;
  if (body?.description !== undefined && body.description !== null && body.description !== "") {
    description = cleanName(body.description, 1000);
    if (!description) return c.json({ error: "Description must be at most 1000 characters." }, 400);
  }

  let codeBranch: string | undefined;
  if (body?.codeBranch !== undefined && body.codeBranch !== null && body.codeBranch !== "") {
    const branchError = codeBranchError(body.codeBranch);
    if (branchError) return c.json({ error: branchError }, 400);
    codeBranch = body.codeBranch as string;
  }

  const taken = `The slug "${slug}" is already used by another project in this organization.`;
  const db = c.var.db;
  const [existing] = await db
    .select({ id: projects.id })
    .from(projects)
    .where(and(eq(projects.orgId, c.var.org.id), eq(projects.slug, slug)))
    .limit(1);
  if (existing) return c.json({ error: taken }, 409);

  try {
    const [project] = await db
      .insert(projects)
      .values({ orgId: c.var.org.id, name, slug, description, designSystem: DEFAULT_DESIGN_SYSTEM,
                ...(codeBranch ? { codeBranch } : {}) })
      .returning({
        id: projects.id,
        name: projects.name,
        slug: projects.slug,
        description: projects.description,
        codeBranch: projects.codeBranch,
        createdAt: projects.createdAt,
      });
    // So `curl … | sh` works for this project straight away, with no per-client
    // build. Best-effort: with no baseline published the install still works from
    // the source tarball.
    const baselineVersion = await assignBaseline(db, c.env, project.id).catch((err) => {
      console.error("[projects] baseline assignment failed:", err);
      return null;
    });
    const warning = codeBranch ? await branchWarning(c.env, codeBranch) : undefined;
    return c.json({ project: { ...project, apiKey: null }, warning, baselineVersion }, 201);
  } catch (err) {
    if (isUniqueViolation(err)) return c.json({ error: taken }, 409);
    throw err;
  }
});

/**
 * PATCH /api/orgs/:orgId/projects/:projectId — { codeBranch?, pinnedVersion? }
 * `codeBranch` is what the publish script builds. `pinnedVersion` rolls this
 * project back to a published release; null follows the newest again. Neither
 * touches a running VM — they apply on its next install or update.
 */
orgProjects.patch("/:projectId", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);

  const body = await c.req.json<{ codeBranch?: unknown; pinnedVersion?: unknown }>().catch(() => null);
  const patch: { codeBranch?: string; pinnedVersion?: string | null; updatedAt: Date } = { updatedAt: new Date() };

  if (body?.codeBranch !== undefined) {
    const branchError = codeBranchError(body.codeBranch);
    if (branchError) return c.json({ error: branchError }, 400);
    patch.codeBranch = body.codeBranch as string;
  }
  if (body?.pinnedVersion !== undefined) {
    if (body.pinnedVersion === null || body.pinnedVersion === "") {
      patch.pinnedVersion = null;
    } else {
      const version = cleanName(body.pinnedVersion);
      if (!version) return c.json({ error: "Pinned version must be a non-empty string." }, 400);
      const [release] = await c.var.db
        .select({ id: projectReleases.id })
        .from(projectReleases)
        .where(and(eq(projectReleases.projectId, project.id), eq(projectReleases.version, version)))
        .limit(1);
      // Pinning to something unpublished would break that project's next install.
      if (!release) return c.json({ error: `Version "${version}" is not published for this project.` }, 404);
      patch.pinnedVersion = version;
    }
  }
  if (patch.codeBranch === undefined && patch.pinnedVersion === undefined) {
    return c.json({ error: "Nothing to update." }, 400);
  }

  const [updated] = await c.var.db
    .update(projects)
    .set(patch)
    .where(eq(projects.id, project.id))
    .returning({ id: projects.id, name: projects.name, slug: projects.slug,
                 codeBranch: projects.codeBranch, pinnedVersion: projects.pinnedVersion });
  console.log(`[superadmin] project updated: ${project.id} ${JSON.stringify(patch)} by=${c.var.admin.email}`);
  return c.json({
    project: updated,
    warning: patch.codeBranch ? await branchWarning(c.env, patch.codeBranch) : undefined,
  });
});

/** GET /api/orgs/:orgId/projects/:projectId/releases — newest first, for the pin picker. */
orgProjects.get("/:projectId/releases", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const releases = await c.var.db
    .select({
      version: projectReleases.version,
      branch: projectReleases.branch,
      commit: projectReleases.commit,
      imageDigest: projectReleases.imageDigest,
      migrations: projectReleases.migrations,
      publishedBy: projectReleases.publishedBy,
      publishedAt: projectReleases.publishedAt,
    })
    .from(projectReleases)
    .where(eq(projectReleases.projectId, project.id))
    .orderBy(desc(projectReleases.publishedAt))
    .limit(50);
  return c.json({ releases });
});

/**
 * POST /api/orgs/:orgId/projects/:projectId/api-key — { rotate?: boolean }
 * Returns the key ONCE (only its hash is stored). Rotation revokes the old key and
 * inserts the new one in one transaction; without `rotate`, an existing key is a 409.
 */
orgProjects.post("/:projectId/api-key", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const body = await c.req.json<{ rotate?: unknown }>().catch(() => null);
  const rotate = body?.rotate === true;

  const db = c.var.db;
  const [active] = await db
    .select({ id: apiKeys.id })
    .from(apiKeys)
    .where(and(eq(apiKeys.projectId, project.id), eq(apiKeys.isActive, true)))
    .limit(1);
  if (active && !rotate) {
    return c.json({ error: "This project already has an active API key. Rotate it to issue a new one.", code: "KEY_EXISTS" }, 409);
  }

  const apiKey = generateApiKey();
  const insert = db
    .insert(apiKeys)
    .values({
      projectId: project.id,
      orgId: c.var.org.id,
      keyHash: await hashApiKey(apiKey),
      keyPrefix: getKeyPrefix(apiKey),
      createdBy: c.var.admin.email,
    })
    .returning({ prefix: apiKeys.keyPrefix, createdAt: apiKeys.createdAt });
  const revokeActive = db
    .update(apiKeys)
    .set({ isActive: false })
    .where(and(eq(apiKeys.projectId, project.id), eq(apiKeys.isActive, true)));

  try {
    const [created] = active ? (await db.batch([revokeActive, insert]))[1] : await insert;
    return c.json(
      {
        apiKey,
        prefix: created.prefix,
        createdAt: created.createdAt,
        setup: {
          SUPERATOM_PROJECT_ID: project.id,
          SUPERATOM_API_KEY: apiKey,
          SA_ORG_ID: c.var.org.id,
          SA_ORG_SLUG: c.var.org.slug,
        },
      },
      201
    );
  } catch (err) {
    // Another request created a key between our check and insert.
    if (isUniqueViolation(err)) {
      return c.json({ error: "This project already has an active API key. Rotate it to issue a new one.", code: "KEY_EXISTS" }, 409);
    }
    throw err;
  }
});

/** DELETE /api/orgs/:orgId/projects/:projectId/api-key — revoke the active key. */
orgProjects.delete("/:projectId/api-key", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const revoked = await c.var.db
    .update(apiKeys)
    .set({ isActive: false })
    .where(and(eq(apiKeys.projectId, project.id), eq(apiKeys.isActive, true)))
    .returning({ id: apiKeys.id });
  if (revoked.length === 0) return c.json({ error: "This project has no active API key." }, 404);
  return c.json({ ok: true });
});

/** GET /api/orgs/:orgId/projects/:projectId/ai-key — whether one is saved; never the key. */
orgProjects.get("/:projectId/ai-key", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const [row] = await c.var.db
    .select({ last4: projectAiKeys.keyLast4, setBy: projectAiKeys.setBy, setAt: projectAiKeys.setAt })
    .from(projectAiKeys)
    .where(eq(projectAiKeys.projectId, project.id))
    .limit(1);
  return c.json(row ? { set: true, ...row } : { set: false });
});

/** PUT /api/orgs/:orgId/projects/:projectId/ai-key {key} — save or replace the project's AI key. */
orgProjects.put("/:projectId/ai-key", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const body = await c.req.json<{ key?: unknown }>().catch(() => null);
  const bad = aiKeyError(body?.key);
  if (bad) return c.json({ error: bad }, 400);
  await saveAiKey(c.env, c.var.db, project.id, body!.key as string, c.var.admin.email);
  return c.json({ ok: true });
});

/** DELETE /api/orgs/:orgId/projects/:projectId/ai-key — forget it. */
orgProjects.delete("/:projectId/ai-key", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const gone = await c.var.db.delete(projectAiKeys).where(eq(projectAiKeys.projectId, project.id)).returning({ id: projectAiKeys.projectId });
  if (!gone.length) return c.json({ error: "No AI key is saved for this project." }, 404);
  return c.json({ ok: true });
});

/** GET /api/orgs/:orgId/projects/:projectId/model — the answer and analytics models of this project and how hard each thinks, or null. */
orgProjects.get("/:projectId/model", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const [row] = await c.var.db.select({ model: projects.answerModel, analyticsModel: projects.analyticsModel, effort: projects.answerEffort, analyticsEffort: projects.analyticsEffort }).from(projects).where(eq(projects.id, project.id)).limit(1);
  return c.json({ model: row?.model ?? null, analyticsModel: row?.analyticsModel ?? null, effort: effortOf(row?.effort), analyticsEffort: effortOf(row?.analyticsEffort), efforts: EFFORTS });
});

/**
 * PUT /api/orgs/:orgId/projects/:projectId/model {model?, analyticsModel?, effort?, analyticsEffort?} — a model on
 * the platform's list or null for the engine's own; an effort (lib/efforts.ts) or null for the model's default;
 * each left out to keep.
 */
orgProjects.put("/:projectId/model", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const body = await c.req.json<{ model?: unknown; analyticsModel?: unknown; effort?: unknown; analyticsEffort?: unknown }>().catch(() => null);
  const set: { answerModel?: string | null; analyticsModel?: string | null; answerEffort?: string | null; analyticsEffort?: string | null } = {};
  for (const [key, column] of [["model", "answerModel"], ["analyticsModel", "analyticsModel"]] as const) {
    const value = body?.[key];
    if (value === undefined) continue;
    if (value !== null && typeof value !== "string") return c.json({ error: `${key} must be a model on the list, or null` }, 400);
    if (value !== null) {
      const [on] = await c.var.db.select({ id: aiModels.id }).from(aiModels).where(and(eq(aiModels.id, value), eq(aiModels.enabled, true))).limit(1);
      if (!on) return c.json({ error: "That model is not on the list" }, 400);
    }
    set[column] = value;
  }
  for (const [key, column] of [["effort", "answerEffort"], ["analyticsEffort", "analyticsEffort"]] as const) {
    const value = body?.[key];
    if (value === undefined) continue;
    if (value !== null && !isEffort(value)) return c.json({ error: `${key} must be one of ${EFFORTS.join(", ")}, or null` }, 400);
    set[column] = value;
  }
  if (!Object.keys(set).length) return c.json({ error: "Nothing to change" }, 400);
  await c.var.db.update(projects).set(set).where(eq(projects.id, project.id));
  const told = notifyPrograms(c.env, project.id);
  try { c.executionCtx.waitUntil(told); } catch { void told; }
  return c.json({ ok: true });
});

/** GET /api/orgs/:orgId/projects/:projectId/features — every feature, its value for this project, and what the engine has. */
orgProjects.get("/:projectId/features", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  return c.json(await featuresView(c.var.db, project.id));
});

/**
 * PUT /api/orgs/:orgId/projects/:projectId/features { key: value | null } — each a feature on the list; null puts
 * it back to its default (or the engine's own setting). Refused whole when anything in it is not allowed.
 */
orgProjects.put("/:projectId/features", async (c) => {
  const project = await findProject(c, c.req.param("projectId"));
  if (!project) return c.json({ error: "Project not found" }, 404);
  const body = await c.req.json<Record<string, unknown>>().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body)) return c.json({ error: "Send { feature: value }" }, 400);
  const engine = await engineReport(c.var.db, project.id);
  const r = await changeFeatures(c.var.db, {
    projectId: project.id, orgId: c.var.org.id, change: body, by: `superadmin:${c.var.admin.email}`, actorId: null,
    engineHas: engine?.features ?? null,
  });
  if (!r.ok) return c.json({ error: r.error }, 400);
  if (r.changed.length) {
    const told = notifyPrograms(c.env, project.id);
    try { c.executionCtx.waitUntil(told); } catch { void told; }
  }
  return c.json({ changed: r.changed, ...(await featuresView(c.var.db, project.id)) });
});

export default orgProjects;

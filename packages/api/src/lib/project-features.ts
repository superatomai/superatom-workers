/**
 * A project's features in the database: what is stored, what the engine reported, and the one way to change
 * them (checked against lib/features.ts, logged, and the engine told). Shared by the project route the engine and
 * the admin app read, and the superadmin console's.
 */
import { and, eq, inArray } from "drizzle-orm";
import { projectFeatures, projects } from "../db/schema";
import type { Database } from "../db";
import { FEATURES, applyChange, featureOf, setOff, valueOf, type FeatureValue } from "./features";
import { logAccess } from "./access-log";

export interface StoredFeature { value: FeatureValue; setBy: string | null; setAt: string }

/** The features set for a project, by key. Keys no longer in the list are left out. */
export async function storedFeatures(db: Database, projectId: string): Promise<Record<string, StoredFeature>> {
  const rows = await db.select({ key: projectFeatures.key, value: projectFeatures.value, setBy: projectFeatures.setBy, setAt: projectFeatures.setAt })
    .from(projectFeatures).where(eq(projectFeatures.projectId, projectId));
  return Object.fromEntries(rows.filter((r) => featureOf(r.key)).map((r) => [r.key, {
    value: r.value, setBy: r.setBy ?? null, setAt: r.setAt instanceof Date ? r.setAt.toISOString() : String(r.setAt),
  }]));
}

const valuesOf = (stored: Record<string, StoredFeature>): Record<string, FeatureValue> =>
  Object.fromEntries(Object.entries(stored).map(([k, v]) => [k, v.value]));

/** What the engine last reported its code has, or null when it never did. */
export async function engineReport(db: Database, projectId: string): Promise<{ features: string[]; reportedAt: string } | null> {
  const [row] = await db.select({ features: projects.engineFeatures, reportedAt: projects.engineFeaturesAt })
    .from(projects).where(eq(projects.id, projectId)).limit(1);
  if (!row?.features) return null;
  const at = row.reportedAt;
  return { features: row.features, reportedAt: at instanceof Date ? at.toISOString() : String(at ?? "") };
}

/** Keeps what the engine says its code has. Never throws; a project without a row (older clients) keeps nothing. */
export async function recordEngineReport(db: Database, projectId: string, keys: string[]): Promise<void> {
  try {
    await db.update(projects).set({ engineFeatures: keys, engineFeaturesAt: new Date() }).where(eq(projects.id, projectId));
  } catch (err) {
    console.warn("[features] engine report not kept:", (err as Error)?.message ?? err);
  }
}

/** Everything a page shows: each feature with its definition, its value for the project, who set it, and whether the engine has it. */
export function viewOf(stored: Record<string, StoredFeature>, engine: { features: string[]; reportedAt: string } | null) {
  const values = valuesOf(stored);
  return {
    features: FEATURES.map((f) => ({
      ...f,
      value: valueOf(f.key, values),
      set: stored[f.key] ?? null,
      // Switched on, but something it needs is switched off here: the engine treats it as off. A need left
      // to the engine's own setting is not counted: the platform cannot see it.
      blockedBy: setOff(f.needs ?? [], values),
      inEngine: engine ? engine.features.includes(f.key) : null,
    })),
    engine,
  };
}

export async function featuresView(db: Database, projectId: string) {
  const [stored, engine] = await Promise.all([storedFeatures(db, projectId), engineReport(db, projectId)]);
  return viewOf(stored, engine);
}

/** What is set for many projects at once (the console's one load of every card): one query. */
export async function storedFeaturesOf(db: Database, projectIds: string[]): Promise<Map<string, Record<string, StoredFeature>>> {
  const out = new Map<string, Record<string, StoredFeature>>(projectIds.map((id) => [id, {}]));
  if (!projectIds.length) return out;
  const rows = await db.select({ projectId: projectFeatures.projectId, key: projectFeatures.key, value: projectFeatures.value, setBy: projectFeatures.setBy, setAt: projectFeatures.setAt })
    .from(projectFeatures).where(inArray(projectFeatures.projectId, projectIds));
  for (const r of rows) {
    if (!featureOf(r.key)) continue;
    const forProject = out.get(r.projectId);
    if (forProject) forProject[r.key] = {
      value: r.value, setBy: r.setBy ?? null, setAt: r.setAt instanceof Date ? r.setAt.toISOString() : String(r.setAt),
    };
  }
  return out;
}

/**
 * Changes a project's features: { key: value, or null for the default }. Refused as a whole if any key is
 * unknown, any value is not allowed, or a feature would be on without what it needs. Logged per feature changed.
 */
export async function changeFeatures(db: Database, p: {
  projectId: string; orgId: string; change: Record<string, unknown>; by: string;
  /** The signed-in user, when a person (not a super admin) made the change. */
  actorId: string | null;
  /** Features the engine says it has; a feature it lacks cannot be switched on. Null: not known, allowed. */
  engineHas?: string[] | null;
}): Promise<{ ok: true; changed: string[] } | { ok: false; error: string }> {
  const stored = await storedFeatures(db, p.projectId);
  const before = valuesOf(stored);
  const r = applyChange(before, p.change);
  if (!r.ok) return r;
  if (p.engineHas) {
    const missing = r.changed.filter((k) => r.next[k] === true && !p.engineHas!.includes(k));
    if (missing.length) {
      return { ok: false, error: `This project's engine does not have ${missing.map((k) => featureOf(k)?.label ?? k).join(", ")} yet: update it first` };
    }
  }
  if (!r.changed.length) return { ok: true, changed: [] };

  const cleared = r.changed.filter((k) => !(k in r.next));
  const set = r.changed.filter((k) => k in r.next);
  for (const key of cleared) {
    await db.delete(projectFeatures).where(and(eq(projectFeatures.projectId, p.projectId), eq(projectFeatures.key, key)));
  }
  for (const key of set) {
    const row = { value: r.next[key], setBy: p.by, setAt: new Date() };
    await db.insert(projectFeatures).values({ projectId: p.projectId, key, ...row })
      .onConflictDoUpdate({ target: [projectFeatures.projectId, projectFeatures.key], set: row });
  }
  for (const key of r.changed) {
    await logAccess(db, {
      orgId: p.orgId, actorId: p.actorId, action: key in r.next ? "feature.set" : "feature.cleared",
      target: { type: "project", id: p.projectId },
      before: { key, value: before[key] ?? null },
      after: { key, value: r.next[key] ?? null, by: p.by },
    });
  }
  return { ok: true, changed: r.changed };
}

/**
 * Which of our clients list a project: projects.config.platforms, e.g.
 * { "web": true, "mobile": false }. Not set means shown. "mobile" is iOS and Android.
 *
 * It only leaves a project out of lists asked for with ?platform=. It is not a
 * permission: whoever may open the project still may.
 */
import { and, inArray, sql } from "drizzle-orm";
import type { Database } from "../db";
import { projects } from "../db/schema";

export const PLATFORMS = ["web", "mobile"] as const;
export type Platform = (typeof PLATFORMS)[number];

const isPlatform = (value: string): value is Platform => (PLATFORMS as readonly string[]).includes(value);

/** The ?platform= of a request; undefined when not given: nothing is left out. */
export function platformOf(value: string | undefined): { ok: true; platform?: Platform } | { ok: false; error: string } {
  if (value === undefined) return { ok: true };
  return isPlatform(value) ? { ok: true, platform: value } : { ok: false, error: `platform must be one of: ${PLATFORMS.join(", ")}` };
}

/** Whether a project is listed there: always, unless its config says false. */
export function shownOn(config: unknown, platform: Platform | undefined): boolean {
  return !platform || (config as { platforms?: Partial<Record<Platform, unknown>> } | null)?.platforms?.[platform] !== false;
}

/** Of these projects, the ones hidden there. */
export async function hiddenProjects(db: Database, projectIds: string[], platform: Platform): Promise<Set<string>> {
  if (!projectIds.length) return new Set();
  const rows = await db
    .select({ id: projects.id })
    .from(projects)
    .where(and(inArray(projects.id, [...new Set(projectIds)]), sql`${projects.config}->'platforms'->${platform}::text = 'false'::jsonb`));
  return new Set(rows.map((r) => r.id));
}

/** A `platforms` change from a request body: { web?: boolean, mobile?: boolean }, or null when it isn't one. */
export function readPlatforms(value: unknown): Partial<Record<Platform, boolean>> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const entries = Object.entries(value);
  if (!entries.length || entries.some(([k, v]) => !isPlatform(k) || typeof v !== "boolean")) return null;
  return value as Partial<Record<Platform, boolean>>;
}

/** projects.config with these platforms changed and everything else in it kept. `replace`: a config sent with them. */
export function configWithPlatforms(platforms: Partial<Record<Platform, boolean>>, replace?: unknown) {
  const base = replace === undefined ? sql`${projects.config}` : sql`${JSON.stringify(replace)}::jsonb`;
  const object = (value: ReturnType<typeof sql>) => sql`(case when jsonb_typeof(${value}) = 'object' then ${value} else '{}'::jsonb end)`;
  return sql`${object(base)} || jsonb_build_object('platforms', ${object(sql`${base}->'platforms'`)} || ${JSON.stringify(platforms)}::jsonb)`;
}

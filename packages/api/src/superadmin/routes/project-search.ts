import { Hono } from "hono";
import { asc, eq, ilike, or, sql } from "drizzle-orm";
import { organizations, projects } from "../../db/schema";
import type { Env } from "../../types";
import type { SuperAdminVariables } from "../types";

/**
 * Find a project in any organization, for the console's search box. Mounted at /api/projects.
 * GET /?q= — matches a project's name, slug or org name (any part, any case), or the start of its ID (8
 * characters or more): the SUPERATOM_PROJECT_ID pasted from a log, or the short one a table shows. At most 20, by name.
 */
const projectSearch = new Hono<{ Bindings: Env; Variables: SuperAdminVariables }>();

/** Text that can be the start of a project ID. */
export const ID_START = /^[0-9a-f]{8}[0-9a-f-]{0,28}$/i;
export const SEARCH_LIMIT = 20;

/** The text as a LIKE pattern that matches it literally anywhere. */
export const containing = (q: string) => `%${q.replace(/[\\%_]/g, (ch) => `\\${ch}`)}%`;

projectSearch.get("/", async (c) => {
  const q = (c.req.query("q") ?? "").trim().slice(0, 100);
  if (q.length < 2) return c.json({ projects: [] });
  const pattern = containing(q);
  const rows = await c.var.db
    .select({ id: projects.id, name: projects.name, slug: projects.slug, orgId: organizations.id, orgName: organizations.name })
    .from(projects)
    .innerJoin(organizations, eq(organizations.id, projects.orgId))
    .where(or(
      ilike(projects.name, pattern),
      ilike(projects.slug, pattern),
      ilike(organizations.name, pattern),
      ...(ID_START.test(q) ? [sql`${projects.id}::text like ${`${q.toLowerCase()}%`}`] : []),
    ))
    .orderBy(asc(projects.name))
    .limit(SEARCH_LIMIT);
  return c.json({ projects: rows });
});

export default projectSearch;

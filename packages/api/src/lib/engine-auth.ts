/**
 * Who an engine is. Its own project key (`Authorization: Bearer sa_live_…`) says which project it
 * runs, and is good for that project only. The shared service token, which every engine also holds,
 * says nothing about the sender: it is accepted until every engine sends its key, and each use is
 * logged so the ones left can be found.
 */
import { and, eq } from "drizzle-orm";
import { apiKeys } from "../db/schema";
import { hashApiKey } from "../../../websocket/src/api-keys/service";

export type Engine =
  | { ok: true; via: "key"; orgId: string | null }
  | { ok: true; via: "token" }
  | { ok: false; status: 403 | 503; error: string };

function projectKey(c: any): string | null {
  const header: string = c.req.header("Authorization") ?? "";
  const bearer = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  return bearer.startsWith("sa_live_") || bearer.startsWith("sa_test_") ? bearer : null;
}

function sharedToken(c: any): boolean {
  const token = c.req.header("X-SA-Service-Token");
  return Boolean(token) && token === c.env.SA_INTERNAL_SERVICE_TOKEN;
}

/** Whether the request carries an engine's credential at all, before it is known which project it is about. */
export const fromEngine = (c: any): boolean => Boolean(projectKey(c)) || sharedToken(c);

/**
 * An engine asking about `projectId`; null when the request is not an engine's (a person's sign-in, or nothing).
 * A key of another project is refused outright, whatever else the request carries.
 */
export async function engineFor(c: any, projectId: unknown): Promise<Engine | null> {
  const key = projectKey(c);
  if (!key) {
    if (!sharedToken(c)) return null;
    console.warn(`[engine-auth] shared service token used: ${c.req.method} ${c.req.path} project=${typeof projectId === "string" ? projectId : "-"}`);
    return { ok: true, via: "token" };
  }
  const refused = { ok: false, status: 403, error: "Not permitted for this project" } as const;
  if (typeof projectId !== "string" || !projectId) return refused;
  try {
    // By the key's own record, not the projects table: older clients have a key and no project row.
    const [row] = await c.get("db")
      .select({ orgId: apiKeys.orgId })
      .from(apiKeys)
      .where(and(eq(apiKeys.projectId, projectId), eq(apiKeys.keyHash, await hashApiKey(key)), eq(apiKeys.isActive, true)))
      .limit(1);
    return row ? { ok: true, via: "key", orgId: row.orgId ?? null } : refused;
  } catch (err: any) {
    console.error("[engine-auth] key lookup failed:", err?.message ?? err);
    return { ok: false, status: 503, error: "Authorization service unavailable" };
  }
}

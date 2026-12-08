/**
 * A user's access configurations, as /auth/me sends them: one per project.
 *
 * The runtime keeps them in its session and sends the open project's with each
 * question, so the engine's chat can tell the AI what this user may see. The
 * data itself is limited by the relay's copy (packages/websocket/src/auth/session.ts),
 * never by this one: a browser can change what it stores.
 */
import { eq } from "drizzle-orm";
import { userProjectAccessConfigs } from "../db/schema";
import type { Database } from "../db";

/** Keyed by project id; null when they have none (no restriction anywhere). */
export function configsByProject(rows: { projectId: string; config: unknown }[]): Record<string, unknown> | null {
  const set = rows.filter((r) => r.config != null);
  return set.length ? Object.fromEntries(set.map((r) => [r.projectId, r.config])) : null;
}

export async function projectConfigsOf(db: Database, userId: string): Promise<Record<string, unknown> | null> {
  const rows = await db
    .select({ projectId: userProjectAccessConfigs.projectId, config: userProjectAccessConfigs.config })
    .from(userProjectAccessConfigs)
    .where(eq(userProjectAccessConfigs.userId, userId));
  return configsByProject(rows);
}

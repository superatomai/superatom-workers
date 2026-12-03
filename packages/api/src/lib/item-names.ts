/**
 * Unique names per owner (1 Dec): within a project, one person can't own two dashboards (or two
 * reports, chat agents, apps) with the same name. Someone else's item with that name, shared with
 * them, is fine. Names compare trimmed and case-insensitively. Checked on create, rename and transfer.
 */
import { and, eq, ne, sql } from "drizzle-orm";
import { apps, objects } from "../db/schema";
import type { Database } from "../db";

/** The form names are compared in: "  Sales Q4 " and "sales q4" are the same. Pure, for its tests. */
export const nameKey = (name: string) => name.trim().replace(/\s+/g, " ").toLowerCase();

const KIND: Record<string, string> = { dashboard: "a dashboard", report: "a report", chat_agent: "a chat agent", app: "an app" };

/** The refusal, said for who it's about: "You already own…" or "They already own…". Pure. */
export function sameNameMessage(type: string, name: string, who: "you" | "they"): string {
  const kind = KIND[type] ?? "an item";
  return who === "you"
    ? `You already own ${kind} called "${name.trim()}" in this project. Pick another name.`
    : `They already own ${kind} called "${name.trim()}" in this project. Rename one of them first.`;
}

/** Whether `ownerId` already owns another active item like `item` (same project and type) named `name`. */
export async function ownsSameName(
  db: Database,
  ownerId: string,
  name: string,
  item: { projectId: string; type: string; id?: string }
): Promise<boolean> {
  const [hit] = await db
    .select({ id: apps.id })
    .from(apps)
    // objects.type is text, apps.type an enum: compare as text.
    .innerJoin(objects, sql`${objects.type} = ${apps.type}::text and ${objects.refId} = ${apps.id}::text`)
    .where(and(
      eq(apps.projectId, item.projectId),
      eq(apps.type, item.type as typeof apps.$inferSelect.type),
      eq(apps.isActive, true),
      eq(objects.ownerId, ownerId),
      sql`lower(regexp_replace(trim(${apps.name}), '\\s+', ' ', 'g')) = ${nameKey(name)}`,
      ...(item.id ? [ne(apps.id, item.id)] : [])
    ))
    .limit(1);
  return !!hit;
}

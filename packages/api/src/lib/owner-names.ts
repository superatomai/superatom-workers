import { inArray } from "drizzle-orm";
import { users } from "../db/schema";
import type { Database } from "../db";

/** Owners' names by id, for lists that show who owns each item. One query. */
export async function ownerNames(db: Database, ownerIds: readonly (string | null)[]): Promise<ReadonlyMap<string, string>> {
  const ids = [...new Set(ownerIds.filter((id): id is string => !!id))];
  if (!ids.length) return new Map();
  const rows = await db.select({ id: users.id, name: users.name }).from(users).where(inArray(users.id, ids));
  return new Map(rows.map((r) => [r.id, r.name]));
}

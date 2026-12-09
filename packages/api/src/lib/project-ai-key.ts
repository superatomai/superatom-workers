/**
 * A project's AI key (its key at the LLM proxy), kept encrypted so its engine can fetch it with the
 * project's own key instead of holding it in its settings. Never sent to a browser: a super admin sees
 * only that one is set, the last four characters and when.
 */
import { eq } from "drizzle-orm";
import { projectAiKeys } from "../db/schema";
import type { Database } from "../db";
import type { Env } from "../types";
import { decryptValue, encryptValue } from "./secret-values";

const NAME = "ai-key";

export const aiKeyError = (key: unknown): string | null =>
  typeof key !== "string" || !/^[\x21-\x7e]{16,300}$/.test(key.trim()) ? "The key must be 16–300 visible characters with no spaces" : null;

export async function saveAiKey(env: Env, db: Database, projectId: string, key: string, by: string | null): Promise<void> {
  const k = key.trim();
  const values = { keyEnc: await encryptValue(env, projectId, NAME, k), keyLast4: k.slice(-4), setBy: by, setAt: new Date() };
  await db.insert(projectAiKeys).values({ projectId, ...values }).onConflictDoUpdate({ target: projectAiKeys.projectId, set: values });
}

export async function readAiKey(env: Env, db: Database, projectId: string): Promise<string | null> {
  const [row] = await db.select({ keyEnc: projectAiKeys.keyEnc }).from(projectAiKeys).where(eq(projectAiKeys.projectId, projectId)).limit(1);
  return row ? decryptValue(env, projectId, NAME, row.keyEnc) : null;
}

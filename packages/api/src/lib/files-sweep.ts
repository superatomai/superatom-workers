/**
 * The cron's clean-up of the `files` table (routes/files.ts):
 *   - a deleted file's object leaves R2, then its row goes;
 *   - an upload still pending after a day never completed: its object (if any) leaves R2
 *     and the row is kept as expired.
 * Bounded per run; what is left is picked up by the next one.
 */
import { and, eq, inArray, lt, or } from "drizzle-orm";
import { files } from "../db/schema";
import type { Database } from "../db";
import type { Env } from "../types";
import { deleteObject } from "./r2-objects";

const PENDING_FOR_MS = 24 * 60 * 60 * 1000;
const BATCH = 200;

export async function sweepFiles(env: Env, db: Database, now = new Date()): Promise<{ removed: number; expired: number }> {
	const due = await db
		.select({ id: files.id, r2Key: files.r2Key, status: files.status })
		.from(files)
		.where(or(eq(files.status, "deleted"), and(eq(files.status, "pending"), lt(files.createdAt, new Date(now.getTime() - PENDING_FOR_MS)))))
		.limit(BATCH);

	// A failed delete leaves its row as it was, for the next run.
	const done = await Promise.allSettled(due.map(async (f) => { await deleteObject(env, f.r2Key); return f; }));
	const gone = done.flatMap((d) => (d.status === "fulfilled" ? [d.value] : []));
	for (const d of done) if (d.status === "rejected") console.error("[files-sweep] R2 delete failed:", d.reason);

	const removed = gone.filter((f) => f.status === "deleted").map((f) => f.id);
	const expired = gone.filter((f) => f.status === "pending").map((f) => f.id);
	if (removed.length) await db.delete(files).where(inArray(files.id, removed));
	if (expired.length) await db.update(files).set({ status: "expired" }).where(inArray(files.id, expired));
	return { removed: removed.length, expired: expired.length };
}

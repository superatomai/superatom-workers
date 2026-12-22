/**
 * The sign-in lock: MAX_ATTEMPTS wrong passwords for an email in one org lock that
 * email in that org for LOCK_MINUTES, on every device. Other emails and other orgs
 * are untouched, as are SSO and sessions already open.
 *
 * Counted by the email as typed, so an email nobody has behaves the same as a real one.
 */
import { and, eq, gt, inArray, lt, sql } from "drizzle-orm";
import type { Database } from "../db";
import { loginAttempts } from "../db/schema";
import { withDbRetry } from "./db-retry";

export const MAX_ATTEMPTS = 5;
export const LOCK_MINUTES = 15;

/** What a count is for: an org's id, or this when the email is in no org (unknown, or a super admin). */
const NO_ORG = "none";
export const lockScope = (orgId: string | null) => orgId ?? NO_ORG;

const window = sql.raw(`interval '${LOCK_MINUTES} minutes'`);
const retryAfterSeconds = sql<number>`greatest(1, ceil(extract(epoch from (${loginAttempts.lockedUntil} - now()))))::int`;

export type Attempt = {
  /** Scopes whose password may be checked now; the rest are locked. */
  open: Set<string>;
  /** Tries left if this one is wrong: the most any open scope has. */
  attemptsLeft: number;
  /** If this one is wrong and none are left: when the first scope opens again. */
  retryAfterSeconds: number;
};

/**
 * Counts one try in each scope BEFORE the password is checked, in one statement, so
 * guesses sent at the same moment cannot share a count. A right password then clears it.
 *
 * `failures` past MAX_ATTEMPTS means "refused while locked"; that never extends the lock.
 */
export async function startAttempt(db: Database, email: string, scopes: string[]): Promise<Attempt> {
  const t = loginAttempts;
  const locked = sql`${t.lockedUntil} > now()`;
  const stale = sql`(${t.lockedUntil} is not null or ${t.lastFailedAt} < now() - ${window})`;
  const next = sql`(case when ${stale} then 1 else ${t.failures} + 1 end)`;

  // Sorted, so two sign-ins counting the same orgs lock the rows in the same order.
  const values = [...new Set(scopes)].sort().map((scope) => ({ scope, email, failures: 1 }));
  const rows = await withDbRetry("login:count-attempt", () =>
    db
      .insert(t)
      .values(values)
      .onConflictDoUpdate({
        target: [t.scope, t.email],
        set: {
          failures: sql`case when ${locked} then ${MAX_ATTEMPTS + 1}::int else ${next} end`,
          lockedUntil: sql`case when ${locked} then ${t.lockedUntil} when ${next} >= ${MAX_ATTEMPTS}::int then now() + ${window} else null end`,
          lastFailedAt: sql`case when ${locked} then ${t.lastFailedAt} else now() end`,
        },
      })
      .returning({ scope: t.scope, failures: t.failures, retryAfterSeconds })
  );

  const open = rows.filter((r) => r.failures <= MAX_ATTEMPTS);
  return {
    open: new Set(open.map((r) => r.scope)),
    attemptsLeft: Math.max(0, ...open.map((r) => MAX_ATTEMPTS - r.failures)),
    // greatest() skips NULL, so a scope that is not locked reads 1; only used when all are.
    retryAfterSeconds: Math.min(...rows.map((r) => r.retryAfterSeconds)),
  };
}

/** Forgets the count: after a right password, or an admin's password reset. */
export async function clearAttempts(db: Database, email: string, orgIds: (string | null)[]): Promise<void> {
  await withDbRetry("login:clear-attempts", () =>
    db.delete(loginAttempts).where(and(inArray(loginAttempts.scope, orgIds.map(lockScope)), eq(loginAttempts.email, email.trim().toLowerCase())))
  );
}

/** Seconds until this email can try again in one of these scopes, or null when any is open now. */
export async function lockedFor(db: Database, email: string, scopes: string[]): Promise<number | null> {
  const wanted = [...new Set(scopes)];
  const rows = await withDbRetry("login:locked-for", () =>
    db
      .select({ retryAfterSeconds })
      .from(loginAttempts)
      .where(and(inArray(loginAttempts.scope, wanted), eq(loginAttempts.email, email), gt(loginAttempts.lockedUntil, sql`now()`)))
  );
  return rows.length > 0 && rows.length === wanted.length ? Math.min(...rows.map((r) => r.retryAfterSeconds)) : null;
}

/** Drops counts that no longer mean anything (cron). */
export async function deleteOldAttempts(db: Database): Promise<void> {
  await db.delete(loginAttempts).where(lt(loginAttempts.lastFailedAt, sql`now() - interval '1 day'`));
}

export function lockedMessage(seconds: number): string {
  const minutes = Math.ceil(seconds / 60);
  return `Too many wrong passwords. Try again in ${minutes} minute${minutes === 1 ? "" : "s"}.`;
}

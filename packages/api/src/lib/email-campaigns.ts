/**
 * Announcement campaigns: who receives one, what it looks like, and the send loop
 * shared by "Send now" (waitUntil) and the cron (scheduled sends + stalled retries).
 */
import { and, eq, gte, inArray, lt, lte, ne, or, sql } from "drizzle-orm";
import type { Database } from "../db";
import {
  apps,
  objects,
  objectGrants,
  projectMembers,
  roles,
  emailAttachments,
  emailBranding,
  emailCampaigns,
  emailSends,
  emailSubscriptionEvents,
  emailUnsubscribes,
  organizations,
  users,
} from "../db/schema";
import type { Env } from "../types";
import {
  RESEND_BATCH_LIMIT,
  fromAddress,
  sendEmail,
  sendEmailsEach,
  signUnsubscribeToken,
  unsubscribeHeaders,
  type EmailMessage,
} from "./email";
import { signObjectUrl } from "./r2-objects";
import { isRecurring, nextRun, parseSchedule } from "./email-schedule";
import { buildEmailHtml, type Branding } from "./email-layout";
import { orgResendKey } from "./email-keys";
import { reportEmailContent, reportReaders } from "./report-emails";

export const DAILY_ORG_LIMIT = 2000;
export const ANNOUNCEMENTS = "announcements";
// A "sending" campaign untouched this long lost its worker; the cron resumes it.
const STALE_MS = 10 * 60 * 1000;
// Per invocation, then the rest is handed to the next cron tick. Keeps a run inside
// the Worker's time and subrequest limits; "Send now" gets the short budget.
export const CRON_BUDGET_MS = 4 * 60 * 1000;
export const REQUEST_BUDGET_MS = 20 * 1000;
const MAX_SENDS_PER_RUN = 600;
// Emails with files go one by one (batch can't attach); Resend allows ~2 requests/second.
const SINGLE_SEND_INTERVAL_MS = 550;
const ATTACHMENT_URL_TTL_SECONDS = 6 * 60 * 60;

export type Audience =
  | { type: "all" | "admins" | "members" }
  | { type: "project"; projectId: string }
  | { type: "users"; userIds: string[] };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function parseAudience(raw: unknown): Audience | null {
  const a = raw as { type?: string; projectId?: unknown; userIds?: unknown } | null;
  if (!a || typeof a !== "object") return null;
  if (a.type === "all" || a.type === "admins" || a.type === "members") return { type: a.type };
  if (a.type === "project" && typeof a.projectId === "string" && UUID.test(a.projectId)) {
    return { type: "project", projectId: a.projectId };
  }
  if (
    a.type === "users" &&
    Array.isArray(a.userIds) &&
    a.userIds.length > 0 &&
    a.userIds.every((id) => typeof id === "string" && UUID.test(id))
  ) {
    return { type: "users", userIds: [...new Set(a.userIds as string[])] };
  }
  return null;
}

export interface Recipient {
  userId: string;
  email: string;
  name: string;
  unsubscribed: boolean;
}

/** Active users of the org matching the audience, one per address. */
export async function resolveRecipients(
  db: Database,
  orgId: string,
  audience: Audience,
  category: string
): Promise<Recipient[]> {
  const conds = [eq(users.orgId, orgId), eq(users.isActive, true)];
  if (audience.type === "admins") conds.push(eq(users.role, "org_admin"));
  if (audience.type === "members") conds.push(eq(users.role, "member"));
  if (audience.type === "users") conds.push(inArray(users.id, audience.userIds));
  if (audience.type === "project") {
    // Same rule as /my/apps (lib/access): admins see every app; others see
    // what they own, what is shared with them, their role or the org, and default apps.
    const pid = audience.projectId;
    conds.push(
      or(
        eq(users.role, "org_admin"),
        sql`exists (select 1 from ${objects} o join ${apps} a on a.id::text = o.ref_id
                    where a.project_id = ${pid} and a.is_active and o.status = 'active'
                      and (o.owner_id = ${users.id}
                        or exists (select 1 from ${objectGrants} g where g.object_id = o.id
                                     and ((g.principal_type = 'user' and g.principal_id = ${users.id})
                                       or (g.principal_type = 'role' and g.principal_id = ${users.roleId})
                                       or (g.principal_type = 'org' and g.principal_id = ${users.orgId})))))`,
        // A role on the project itself covers every app in it.
        sql`exists (select 1 from ${objects} po join ${objectGrants} g on g.object_id = po.id
                    where po.type = 'project' and po.ref_id = ${pid}
                      and ((g.principal_type = 'user' and g.principal_id = ${users.id})
                        or (g.principal_type = 'role' and g.principal_id = ${users.roleId})
                        or (g.principal_type = 'org' and g.principal_id = ${users.orgId})))`,
        sql`exists (select 1 from ${apps} a where a.project_id = ${pid} and a.is_active and a.is_default)`,
        sql`exists (select 1 from ${organizations} o join ${apps} a on a.id = o.default_app_id
                    where o.id = ${orgId} and a.project_id = ${pid} and a.is_active)`
      )!
    );
    // Project scope (lib/project-scope.ts): someone limited to other projects
    // cannot reach this one, so its emails are not theirs. Owners reach all.
    conds.push(
      sql`(${users.projectScope} <> 'selected'
           or exists (select 1 from ${roles} r where r.id = ${users.roleId} and r.org_id is null and r.key = 'owner')
           or exists (select 1 from ${projectMembers} pm where pm.project_id = ${pid} and pm.user_id = ${users.id}))`
    );
  }

  const rows = await db
    .select({
      userId: users.id,
      email: users.email,
      name: users.name,
      unsubscribed: sql<boolean>`${emailUnsubscribes.userId} is not null`,
    })
    .from(users)
    .leftJoin(
      emailUnsubscribes,
      and(eq(emailUnsubscribes.userId, users.id), eq(emailUnsubscribes.category, category))
    )
    .where(and(...conds));

  const seen = new Set<string>();
  return rows.filter((r) => {
    const key = r.email.trim().toLowerCase();
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** Sets one person's subscription and logs the change; one atomic batch. */
export async function setSubscription(
  db: Database,
  p: { userId: string; category: string; subscribed: boolean; source: "self" | "admin"; changedBy?: string | null }
): Promise<void> {
  const changedBy = p.changedBy ?? null;
  const change = p.subscribed
    ? db
        .delete(emailUnsubscribes)
        .where(and(eq(emailUnsubscribes.userId, p.userId), eq(emailUnsubscribes.category, p.category)))
    : db
        .insert(emailUnsubscribes)
        .values({ userId: p.userId, category: p.category, source: p.source, changedBy })
        .onConflictDoUpdate({
          target: [emailUnsubscribes.userId, emailUnsubscribes.category],
          set: { source: p.source, changedBy, createdAt: new Date() },
        });
  await db.batch([
    change,
    db.insert(emailSubscriptionEvents).values({
      userId: p.userId,
      category: p.category,
      subscribed: p.subscribed,
      source: p.source,
      changedBy,
    }),
  ]);
}

/** Emails sent (or queued) for the org in the last 24h, excluding one campaign. */
export async function dailyUsage(db: Database, orgId: string, excludeCampaignId?: string): Promise<number> {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const conds = [
    eq(emailCampaigns.orgId, orgId),
    inArray(emailSends.status, ["pending", "sent"]),
    gte(emailSends.createdAt, since),
  ];
  if (excludeCampaignId) conds.push(ne(emailCampaigns.id, excludeCampaignId));
  const [row] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(emailSends)
    .innerJoin(emailCampaigns, eq(emailCampaigns.id, emailSends.campaignId))
    .where(and(...conds));
  return row?.n ?? 0;
}

// ─── Rendering ───────────────────────────────────────────

/** The org's branding row, or null for the defaults. */
export async function loadBranding(db: Database, orgId: string): Promise<typeof emailBranding.$inferSelect | null> {
  const [row] = await db.select().from(emailBranding).where(eq(emailBranding.orgId, orgId));
  return row ?? null;
}

/** One recipient's copy of a stored email: placeholders filled, body rendered, wrapped in the org layout. */
export function renderCampaign(p: {
  orgName: string;
  branding: Branding | null;
  campaign: { bodyMarkdown: string; bodyFormat: string };
  recipientName?: string | null;
  unsubscribeUrl?: string;
}): string {
  return buildEmailHtml({
    orgName: p.orgName,
    body: p.campaign.bodyMarkdown,
    format: p.campaign.bodyFormat === "html" ? "html" : "markdown",
    branding: p.branding,
    recipientName: p.recipientName,
    unsubscribeUrl: p.unsubscribeUrl,
  });
}

/** Why someone doesn't get this send, or null. `readers`: for an app's email, who can open the app now. */
export function skipReason(r: Pick<Recipient, "userId" | "unsubscribed">, readers: Set<string> | null): string | null {
  if (r.unsubscribed) return "Unsubscribed";
  if (readers && !readers.has(r.userId)) return "No access";
  return null;
}

/** Public base for unsubscribe links: this worker's own URL. */
export function unsubscribeUrl(env: Env, token: string): string {
  return `${env.INSTALL_SA_API_URL.replace(/\/+$/, "")}/email/unsubscribe?token=${encodeURIComponent(token)}`;
}

// ─── Sending ─────────────────────────────────────────────

/** Cron entry: due scheduled campaigns plus "sending" ones whose worker died. */
export async function processDueCampaigns(env: Env, db: Database): Promise<void> {
  const now = new Date();
  const stale = new Date(now.getTime() - STALE_MS);
  // An API send keeps no content to resume from, so one cut off mid-request is closed out instead.
  const cutOff = await db
    .update(emailCampaigns)
    .set({ status: "failed", error: "Interrupted while sending; delivery unknown", updatedAt: now })
    .where(and(eq(emailCampaigns.source, "api"), eq(emailCampaigns.status, "sending"), lt(emailCampaigns.updatedAt, stale)))
    .returning({ id: emailCampaigns.id });
  if (cutOff.length) {
    await db
      .update(emailSends)
      .set({ status: "failed", error: "Interrupted; delivery unknown" })
      .where(and(inArray(emailSends.campaignId, cutOff.map((r) => r.id)), eq(emailSends.status, "pending")));
  }
  const due = await db
    .select({ id: emailCampaigns.id })
    .from(emailCampaigns)
    .where(
      and(
        eq(emailCampaigns.source, "ui"),
        or(
          and(eq(emailCampaigns.status, "scheduled"), lte(emailCampaigns.scheduledAt, now)),
          and(eq(emailCampaigns.status, "sending"), lt(emailCampaigns.updatedAt, stale))
        )
      )
    )
    .limit(10);
  for (const { id } of due) {
    try {
      await processCampaign(env, db, id, CRON_BUDGET_MS);
    } catch (err) {
      console.error(`[email] campaign ${id} failed:`, err);
    }
  }
}

/** Ready files of a campaign; a recurring email's run uses its parent's. */
export async function readyAttachments(db: Database, campaignId: string) {
  return db
    .select()
    .from(emailAttachments)
    .where(and(eq(emailAttachments.campaignId, campaignId), eq(emailAttachments.status, "ready")))
    .orderBy(emailAttachments.createdAt);
}

/** Signed links Resend fetches the files from. */
export async function attachmentLinks(env: Env, rows: Array<{ fileName: string; r2Key: string }>) {
  return Promise.all(
    rows.map(async (a) => ({
      filename: a.fileName,
      path: await signObjectUrl(env, a.r2Key, "GET", ATTACHMENT_URL_TTL_SECONDS, {}, env.EMAIL_ATTACHMENTS_BUCKET_NAME),
    }))
  );
}

/**
 * Sends a campaign, within `budgetMs`. The claim UPDATE makes concurrent runs a no-op;
 * anything left when the budget runs out goes back to "scheduled" for the next cron tick.
 */
export async function processCampaign(env: Env, db: Database, campaignId: string, budgetMs = CRON_BUDGET_MS): Promise<void> {
  const started = Date.now();
  const [head] = await db
    .select({ schedule: emailCampaigns.schedule })
    .from(emailCampaigns)
    .where(eq(emailCampaigns.id, campaignId));
  if (head && isRecurring(parseSchedule(head.schedule))) return runRecurring(env, db, campaignId, budgetMs);

  const now = new Date();
  const [campaign] = await db
    .update(emailCampaigns)
    .set({ status: "sending", updatedAt: now })
    .where(
      and(
        eq(emailCampaigns.id, campaignId),
        eq(emailCampaigns.source, "ui"),
        or(
          and(eq(emailCampaigns.status, "scheduled"), lte(emailCampaigns.scheduledAt, now)),
          and(eq(emailCampaigns.status, "sending"), lt(emailCampaigns.updatedAt, new Date(now.getTime() - STALE_MS)))
        )
      )
    )
    .returning();
  if (!campaign || !campaign.orgId) return;
  const orgId = campaign.orgId;

  const fail = (error: string) =>
    db.update(emailCampaigns).set({ status: "failed", error, updatedAt: new Date() }).where(eq(emailCampaigns.id, campaignId));
  const branding = await loadBranding(db, orgId);
  const key = await orgResendKey(env, branding);
  if (!key.ok) return void (await fail(key.error));
  if (!key.apiKey || !env.EMAIL_UNSUBSCRIBE_SECRET) {
    return void (await fail("Email sending is not configured (RESEND_API_KEY / EMAIL_UNSUBSCRIBE_SECRET)"));
  }
  // An app's email (today a report): subject and body built from the app at send time.
  const appEmail = campaign.appId ? await reportEmailContent(env, db, { ...campaign, appId: campaign.appId }) : null;
  if (campaign.appId && !appEmail) return void (await fail("Its app was deleted or switched off"));

  // First run materialises the recipient list; a resumed run just drains what's pending.
  const [{ n: existing }] = await db
    .select({ n: sql<number>`count(*)::int` })
    .from(emailSends)
    .where(eq(emailSends.campaignId, campaignId));
  if (existing === 0) {
    const audience = parseAudience(campaign.audience);
    if (!audience) return void (await fail("Invalid audience"));
    const resolved = await resolveRecipients(db, orgId, audience, campaign.category);
    const readers = campaign.appId ? await reportReaders(db, campaign.appId) : null;
    const recipients = resolved.map((r) => ({ ...r, skip: skipReason(r, readers) }));
    const toSend = recipients.filter((r) => !r.skip).length;
    if (toSend === 0) return void (await fail(readers ? "No recipient has access" : "No recipients"));
    const used = await dailyUsage(db, orgId, campaignId);
    if (used + toSend > DAILY_ORG_LIMIT) {
      return void (await fail(`Daily limit reached: ${used} of ${DAILY_ORG_LIMIT} sent in the last 24 hours, this needs ${toSend}`));
    }
    for (let i = 0; i < recipients.length; i += 500) {
      await db
        .insert(emailSends)
        .values(
          recipients.slice(i, i + 500).map((r) => ({
            campaignId,
            userId: r.userId,
            email: r.email,
            status: r.skip ? "skipped" : "pending",
            error: r.skip,
          }))
        )
        .onConflictDoNothing();
    }
    await db
      .update(emailCampaigns)
      .set({ recipientCount: toSend, updatedAt: new Date() })
      .where(eq(emailCampaigns.id, campaignId));
  }

  const [org] = await db.select({ name: organizations.name }).from(organizations).where(eq(organizations.id, orgId));
  const [author] = campaign.createdBy
    ? await db.select({ email: users.email }).from(users).where(eq(users.id, campaign.createdBy))
    : [];
  const orgName = org?.name ?? "Your organization";
  const from = fromAddress(env, orgName, branding);
  // An org sender is a no-reply address of its own; otherwise replies reach the author.
  const replyTo = branding?.senderEmail ? undefined : author?.email;

  const files = await attachmentLinks(env, await readyAttachments(db, campaign.parentId ?? campaignId));
  const buildMessage = async (r: { email: string; userId: string | null; name: string | null }): Promise<EmailMessage> => {
    const url = r.userId ? unsubscribeUrl(env, await signUnsubscribeToken(env, r.userId, campaign.category)) : undefined;
    return {
      from,
      to: [r.email],
      subject: appEmail?.subject ?? campaign.subject,
      html: renderCampaign({
        orgName,
        branding,
        campaign: appEmail ? { bodyMarkdown: appEmail.body, bodyFormat: "markdown" } : campaign,
        recipientName: r.name,
        unsubscribeUrl: url,
      }),
      replyTo,
      headers: url ? unsubscribeHeaders(url) : undefined,
      tags: [{ name: "campaign", value: campaignId }],
      ...(files.length ? { attachments: files } : {}),
    };
  };

  let sentThisRun = 0;
  for (;;) {
    if (Date.now() - started > budgetMs || sentThisRun >= MAX_SENDS_PER_RUN) {
      // Hand the rest to the next cron tick (it claims "scheduled" campaigns that are due).
      await db
        .update(emailCampaigns)
        .set({ status: "scheduled", scheduledAt: new Date(), updatedAt: new Date() })
        .where(eq(emailCampaigns.id, campaignId));
      return;
    }
    const batch = await db
      .select({ id: emailSends.id, email: emailSends.email, userId: emailSends.userId, name: users.name })
      .from(emailSends)
      .leftJoin(users, eq(users.id, emailSends.userId))
      .where(and(eq(emailSends.campaignId, campaignId), eq(emailSends.status, "pending")))
      .orderBy(emailSends.id)
      .limit(files.length ? 25 : RESEND_BATCH_LIMIT);
    if (batch.length === 0) break;

    const results: Array<{ id: string; resendId?: string; error?: string }> = [];
    if (!files.length) {
      const messages = await Promise.all(batch.map(buildMessage));
      const each = await sendEmailsEach(env, messages, `campaign-${campaignId}-${await digest(batch.map((r) => r.id).join(","))}`, key.apiKey);
      batch.forEach((r, i) => results.push({ id: r.id, resendId: each[i].id, error: each[i].error }));
    } else {
      for (const r of batch) {
        const result = await sendEmail(env, await buildMessage(r), `campaign-${campaignId}-${r.id}`, key.apiKey);
        results.push(result.success ? { id: r.id, resendId: result.ids?.[0] } : { id: r.id, error: result.error ?? "Send failed" });
        await sleep(SINGLE_SEND_INTERVAL_MS);
      }
    }

    const values = sql.join(
      results.map((r) => sql`(${r.id}::uuid, ${r.error ? "failed" : "sent"}, ${r.resendId ?? null}, ${r.error ?? null})`),
      sql`, `
    );
    await db.execute(sql`
      update ${emailSends} set status = v.status, resend_id = v.rid, error = v.err,
        sent_at = case when v.status = 'sent' then now() else null end
      from (values ${values}) as v(id, status, rid, err) where ${emailSends.id} = v.id`);
    sentThisRun += batch.length;
    // Heartbeat, so the cron doesn't treat a long send as stalled.
    await db.update(emailCampaigns).set({ updatedAt: new Date() }).where(eq(emailCampaigns.id, campaignId));
  }

  const [counts] = await db
    .select({
      sent: sql<number>`count(*) filter (where ${emailSends.status} = 'sent')::int`,
      failed: sql<number>`count(*) filter (where ${emailSends.status} = 'failed')::int`,
    })
    .from(emailSends)
    .where(eq(emailSends.campaignId, campaignId));
  await db
    .update(emailCampaigns)
    .set({
      status: counts.sent === 0 && counts.failed > 0 ? "failed" : "sent",
      sentCount: counts.sent,
      failedCount: counts.failed,
      sentAt: new Date(),
      updatedAt: new Date(),
    })
    .where(eq(emailCampaigns.id, campaignId));
}

/**
 * A due recurring email: move it on to its next run, then send this occurrence as a child
 * campaign. Moving scheduledAt is the claim, so a concurrent cron/send can't spawn it twice.
 */
async function runRecurring(env: Env, db: Database, campaignId: string, budgetMs: number): Promise<void> {
  const now = new Date();
  const [parent] = await db
    .select()
    .from(emailCampaigns)
    .where(and(eq(emailCampaigns.id, campaignId), eq(emailCampaigns.status, "scheduled"), lte(emailCampaigns.scheduledAt, now)));
  if (!parent?.orgId || !parent.scheduledAt) return;

  // Next run counts from now, so a missed run (cron down) is skipped rather than replayed.
  const next = nextRun(parseSchedule(parent.schedule)!, now);
  const [claimed] = await db
    .update(emailCampaigns)
    .set({ scheduledAt: next, status: next ? "scheduled" : "sent", updatedAt: now })
    .where(
      and(
        eq(emailCampaigns.id, campaignId),
        eq(emailCampaigns.status, "scheduled"),
        eq(emailCampaigns.scheduledAt, parent.scheduledAt)
      )
    )
    .returning({ id: emailCampaigns.id });
  if (!claimed) return;

  const [run] = await db
    .insert(emailCampaigns)
    .values({
      orgId: parent.orgId,
      parentId: parent.id,
      audience: parent.audience,
      category: parent.category,
      subject: parent.subject,
      bodyMarkdown: parent.bodyMarkdown,
      bodyFormat: parent.bodyFormat,
      title: parent.title,
      appId: parent.appId,
      status: "scheduled",
      scheduledAt: now,
      createdBy: parent.createdBy,
    })
    .returning({ id: emailCampaigns.id });
  await processCampaign(env, db, run.id, budgetMs);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function digest(value: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(buf).slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
}

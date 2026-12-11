/**
 * A report's email, on the report: its one schedule, a send now, and a preview.
 * Mounted at /apps/:appId/email-schedule. Needs view on the report and "Email reports"
 * (report.send) in its project; recipients must be people who can open it.
 */
import { Hono, type MiddlewareHandler } from "hono";
import { and, eq, isNotNull, isNull } from "drizzle-orm";
import type { Database } from "../db";
import { emailCampaigns, organizations, users } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { authMiddleware, hasProjectPermission } from "../middleware/auth";
import { appAccess, callerOf, can, type AppAccess } from "../lib/access";
import type { AppContext } from "../lib/project-access";
import { REQUEST_BUDGET_MS, loadBranding, processCampaign, renderCampaign } from "../lib/email-campaigns";
import { nextRun, parseSchedule } from "../lib/email-schedule";
import {
  MAX_MESSAGE, REPORTS, checkRecipients, loadReport, reportBody, reportReaders, reportSubject, reportUrl, type ReportRef,
} from "../lib/report-emails";

type Ctx = AppContext;
type Guard = { ok: true; access: AppAccess } | { ok: false; response: Response };

/** What the routes use from outside; tests pass their own. */
export interface ReportEmailDeps {
  auth: MiddlewareHandler<{ Bindings: Env; Variables: AppVariables }>;
  appAccess: (c: Ctx, appId: string) => Promise<AppAccess | null>;
  mayEmail: (c: Ctx, projectId: string) => Promise<boolean>;
  readers: (db: Database, appId: string) => Promise<Set<string>>;
  report: (db: Database, appId: string) => Promise<ReportRef | null>;
  branding: typeof loadBranding;
  send: (env: Env, db: Database, campaignId: string) => Promise<void>;
}

const realDeps: ReportEmailDeps = {
  auth: authMiddleware,
  appAccess: (c, appId) => appAccess(c.get("db"), callerOf(c), appId),
  mayEmail: (c, projectId) => hasProjectPermission(c, projectId, "report.send"),
  readers: reportReaders,
  report: loadReport,
  branding: loadBranding,
  send: (env, db, id) => processCampaign(env, db, id, REQUEST_BUDGET_MS),
};

/** Subject and message as sent: optional, subject one line. */
function readText(body: { subject?: unknown; message?: unknown }): { ok: true; subject: string; message: string } | { ok: false; error: string } {
  if (body.subject !== undefined && typeof body.subject !== "string") return { ok: false, error: "subject must be text" };
  if (body.message !== undefined && typeof body.message !== "string") return { ok: false, error: "message must be text" };
  const subject = ((body.subject as string | undefined) ?? "").trim();
  const message = (body.message as string | undefined) ?? "";
  if (subject.length > 255 || /[\r\n]/.test(subject)) return { ok: false, error: "subject must be one line of at most 255 characters" };
  if (message.length > MAX_MESSAGE) return { ok: false, error: "message is too long" };
  return { ok: true, subject, message };
}

/** The report's schedule row (not its runs or send-nows). */
async function scheduleRow(db: Database, appId: string) {
  const [row] = await db
    .select()
    .from(emailCampaigns)
    .where(and(eq(emailCampaigns.appId, appId), isNull(emailCampaigns.parentId), isNotNull(emailCampaigns.schedule)));
  return row;
}

const shape = (row: typeof emailCampaigns.$inferSelect) => ({
  schedule: row.schedule,
  recipients: (row.audience as { userIds?: string[] }).userIds ?? [],
  subject: row.subject,
  message: row.bodyMarkdown,
  enabled: row.status === "scheduled",
  nextRunAt: row.status === "scheduled" ? row.scheduledAt : null,
  updatedAt: row.updatedAt,
});

const bodyOf = (c: Ctx) => c.req.json<Record<string, unknown>>().catch(() => ({}) as Record<string, unknown>);

export function reportEmailRouter(deps: ReportEmailDeps = realDeps) {
  const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();
  router.use("*", deps.auth);

  /** The report, when the caller may email it. */
  async function guard(c: Ctx, write: boolean): Promise<Guard> {
    const access = await deps.appAccess(c, c.req.param("appId")!);
    if (!access || access.app.type !== "report" || !can(access, "view")) {
      return { ok: false, response: c.json({ error: "Report not found" }, 404) };
    }
    if (!(await deps.mayEmail(c, access.app.projectId))) {
      return { ok: false, response: c.json({ error: 'Emailing reports needs "Email reports" in this project' }, 403) };
    }
    if (write && c.get("tokenSource") === "sdk") return { ok: false, response: c.json({ error: "Not available to SDK sessions" }, 403) };
    return { ok: true, access };
  }

  /** GET — the schedule, or null. */
  router.get("/", async (c) => {
    const g = await guard(c, false);
    if (!g.ok) return g.response;
    const row = await scheduleRow(c.get("db"), g.access.app.id);
    return c.json({ schedule: row ? shape(row) : null });
  });

  /** PUT { schedule, recipients: userIds, subject?, message?, enabled } — create or replace the schedule. */
  router.put("/", async (c) => {
    const g = await guard(c, true);
    if (!g.ok) return g.response;
    const db = c.get("db");
    const appId = g.access.app.id;
    const body = await bodyOf(c);
    const schedule = parseSchedule(body.schedule);
    if (!schedule) return c.json({ error: "schedule is invalid" }, 400);
    if (typeof body.enabled !== "boolean") return c.json({ error: "enabled must be true or false" }, 400);
    const text = readText(body);
    if (!text.ok) return c.json({ error: text.error }, 400);
    const people = checkRecipients(body.recipients, await deps.readers(db, appId));
    if (!people.ok) return c.json({ error: people.error }, 400);
    const now = new Date();
    const next = body.enabled ? nextRun(schedule, now) : null;
    if (body.enabled && !next) return c.json({ error: "That time has already passed" }, 400);

    const values = {
      schedule,
      audience: { type: "users", userIds: people.userIds },
      subject: text.subject,
      bodyMarkdown: text.message,
      bodyFormat: "markdown",
      status: next ? "scheduled" : "draft",
      scheduledAt: next,
      error: null,
      updatedAt: now,
    };
    const existing = await scheduleRow(db, appId);
    const [row] = existing
      ? await db.update(emailCampaigns).set(values).where(eq(emailCampaigns.id, existing.id)).returning()
      : await db
          .insert(emailCampaigns)
          .values({ ...values, orgId: g.access.orgId, appId, category: REPORTS, source: "ui", createdBy: c.get("userId") })
          .returning();
    return c.json({ schedule: shape(row) });
  });

  /** DELETE — removes the schedule and its run history. */
  router.delete("/", async (c) => {
    const g = await guard(c, true);
    if (!g.ok) return g.response;
    const db = c.get("db");
    const existing = await scheduleRow(db, g.access.app.id);
    if (existing) await db.delete(emailCampaigns).where(eq(emailCampaigns.id, existing.id));
    return c.json({ deleted: Boolean(existing) });
  });

  /** POST /send { recipients, subject?, message? } — once, now; answers with what actually happened. */
  router.post("/send", async (c) => {
    const g = await guard(c, true);
    if (!g.ok) return g.response;
    const db = c.get("db");
    const appId = g.access.app.id;
    const body = await bodyOf(c);
    const text = readText(body);
    if (!text.ok) return c.json({ error: text.error }, 400);
    const people = checkRecipients(body.recipients, await deps.readers(db, appId));
    if (!people.ok) return c.json({ error: people.error }, 400);

    const [row] = await db
      .insert(emailCampaigns)
      .values({
        orgId: g.access.orgId,
        appId,
        audience: { type: "users", userIds: people.userIds },
        category: REPORTS,
        subject: text.subject,
        bodyMarkdown: text.message,
        status: "scheduled",
        scheduledAt: new Date(),
        source: "ui",
        createdBy: c.get("userId"),
      })
      .returning({ id: emailCampaigns.id });
    await deps.send(c.env, db, row.id);
    const [done] = await db.select().from(emailCampaigns).where(eq(emailCampaigns.id, row.id));
    const result = { status: done.status, sentCount: done.sentCount, failedCount: done.failedCount, error: done.error };
    // Out of time: the cron sends the rest.
    if (done.status === "scheduled") return c.json({ ...result, status: "sending" }, 202);
    if (done.status === "failed") return c.json({ ...result, error: done.error ?? "Send failed" }, 502);
    return c.json(result);
  });

  /** POST /preview { subject?, message?, schedule? } — the email as a recipient would get it. */
  router.post("/preview", async (c) => {
    const g = await guard(c, false);
    if (!g.ok) return g.response;
    const db = c.get("db");
    const body = await bodyOf(c);
    const text = readText(body);
    if (!text.ok) return c.json({ error: text.error }, 400);
    const schedule = body.schedule === undefined || body.schedule === null ? null : parseSchedule(body.schedule);
    if (body.schedule && !schedule) return c.json({ error: "schedule is invalid" }, 400);
    const report = await deps.report(db, g.access.app.id);
    if (!report) return c.json({ error: "Report not found" }, 404);

    const [[me], [org], branding] = await Promise.all([
      db.select({ name: users.name }).from(users).where(eq(users.id, c.get("userId"))),
      db.select({ name: organizations.name }).from(organizations).where(eq(organizations.id, report.orgId)),
      deps.branding(db, report.orgId),
    ]);
    const html = renderCampaign({
      orgName: org?.name ?? "Your organization",
      branding,
      campaign: { bodyMarkdown: reportBody({ reportName: report.name, message: text.message, url: reportUrl(c.env, report), schedule }), bodyFormat: "markdown" },
      recipientName: me?.name,
    });
    return c.json({ subject: reportSubject(text.subject, report.name), html });
  });

  return router;
}

export default reportEmailRouter();

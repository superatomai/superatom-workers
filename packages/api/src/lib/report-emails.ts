/**
 * A report's email: its schedule lives in email_campaigns (appId set), sent by the same cron as
 * announcements. The stored body is only the sender's message; the report's current name, its
 * link and the schedule line are added at each send, and only people who can open it get it.
 */
import { and, eq } from "drizzle-orm";
import type { Database } from "../db";
import { apps, emailCampaigns, organizations, projects } from "../db/schema";
import type { Env } from "../types";
import { ensureAppObjects } from "./access";
import { accessList, itemFor } from "./access-list";
import type { EmailSchedule } from "./email-schedule";

/** Unsubscribe category: leaving report emails keeps announcements. */
export const REPORTS = "reports";
export const MAX_REPORT_RECIPIENTS = 50;
export const MAX_MESSAGE = 20_000;

export interface ReportRef {
  appId: string;
  name: string;
  projectId: string;
  orgId: string;
  orgSlug: string;
}

/** The report behind an email, or null when it's gone, switched off or not a report. */
export async function loadReport(db: Database, appId: string): Promise<ReportRef | null> {
  const [row] = await db
    .select({ id: apps.id, name: apps.name, type: apps.type, isActive: apps.isActive, projectId: apps.projectId, orgId: projects.orgId, orgSlug: organizations.slug })
    .from(apps)
    .innerJoin(projects, eq(projects.id, apps.projectId))
    .innerJoin(organizations, eq(organizations.id, projects.orgId))
    .where(eq(apps.id, appId))
    .limit(1);
  if (!row || !row.isActive || row.type !== "report") return null;
  return { appId: row.id, name: row.name, projectId: row.projectId, orgId: row.orgId, orgSlug: row.orgSlug };
}

/** Who can open the report right now: the same decision as its Access panel. */
export async function reportReaders(db: Database, appId: string): Promise<Set<string>> {
  const [row] = await db
    .select({ app: apps, orgId: projects.orgId })
    .from(apps)
    .innerJoin(projects, eq(projects.id, apps.projectId))
    .where(eq(apps.id, appId))
    .limit(1);
  if (!row) return new Set();
  const object = (await ensureAppObjects(db, [{ app: row.app, orgId: row.orgId }])).get(row.app.id)!;
  const ref = { object, orgId: row.orgId, projectId: row.app.projectId };
  const entries = await accessList(db, ref, await itemFor(db, ref));
  return new Set(entries.filter((e) => e.actions.includes("view")).map((e) => e.userId));
}

/** Recipient user ids, each one able to open the report; or why not. */
export function checkRecipients(raw: unknown, readers: Set<string>): { ok: true; userIds: string[] } | { ok: false; error: string } {
  if (!Array.isArray(raw) || raw.length === 0) return { ok: false, error: "Pick at least one recipient" };
  if (!raw.every((id) => typeof id === "string")) return { ok: false, error: "recipients must be user ids" };
  const userIds = [...new Set(raw as string[])];
  if (userIds.length > MAX_REPORT_RECIPIENTS) return { ok: false, error: `At most ${MAX_REPORT_RECIPIENTS} recipients` };
  const outside = userIds.filter((id) => !readers.has(id));
  if (outside.length) return { ok: false, error: `${outside.length === 1 ? "One recipient" : `${outside.length} recipients`} can't open this report` };
  return { ok: true, userIds };
}

/** Where the report opens in the runtime: {INSTALL_USER_UI_URL}/{projectId}/apps/{appId}. */
export function reportUrl(env: Pick<Env, "INSTALL_USER_UI_URL">, report: Pick<ReportRef, "orgSlug" | "projectId" | "appId">): string {
  const base = env.INSTALL_USER_UI_URL.replace("{slug}", report.orgSlug).replace(/\/+$/, "");
  return `${base}/${report.projectId}/apps/${report.appId}`;
}

const DAYS: Record<string, string> = {
  monday: "Monday", tuesday: "Tuesday", wednesday: "Wednesday", thursday: "Thursday", friday: "Friday", saturday: "Saturday", sunday: "Sunday",
};
const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

function ordinal(n: number): string {
  const tens = n % 100;
  if (tens >= 11 && tens <= 13) return `${n}th`;
  return `${n}${({ 1: "st", 2: "nd", 3: "rd" } as Record<number, string>)[n % 10] ?? "th"}`;
}

const dayOf = (d?: string) => (d === "last" ? "last day" : ordinal(Number(d)));

/** "Sent every Monday at 09:00 (Asia/Kolkata)." */
export function describeSchedule(s: EmailSchedule): string {
  const when = (() => {
    switch (s.frequency) {
      case "once": return `on ${s.scheduledDate}`;
      case "daily": return "every day";
      case "weekly": return `every ${DAYS[s.dayOfWeek ?? ""] ?? s.dayOfWeek}`;
      case "monthly": return `on the ${dayOf(s.dayOfMonth)} of every month`;
      case "quarterly": return `on the ${dayOf(s.dayOfMonth)} of month ${s.monthOfQuarter} of every quarter`;
      case "yearly": return `every year on the ${dayOf(s.dayOfMonth)} of ${MONTHS[Number(s.monthOfYear) - 1]}`;
    }
  })();
  return `Sent ${when} at ${s.time} (${s.timezone}).`;
}

/** The subject: the sender's, else the report's current name. */
export function reportSubject(subject: string, reportName: string): string {
  return subject.trim() || `Report: ${reportName}`;
}

/** The body as markdown for the org layout: title, message, button, and the schedule line. */
export function reportBody(p: { reportName: string; message: string; url: string; schedule: EmailSchedule | null }): string {
  return [
    `## ${p.reportName}`,
    p.message.trim(),
    `[button: View report](${p.url})`,
    p.schedule ? `*${describeSchedule(p.schedule)}*` : "",
  ]
    .filter(Boolean)
    .join("\n\n");
}

/** Subject and markdown body for one stored report email (a schedule, a run of one, or a send-now). */
export async function reportEmailContent(
  env: Env,
  db: Database,
  campaign: { appId: string; subject: string; bodyMarkdown: string; schedule: unknown; parentId: string | null }
): Promise<{ subject: string; body: string } | null> {
  const report = await loadReport(db, campaign.appId);
  if (!report) return null;
  let schedule = campaign.schedule as EmailSchedule | null;
  if (!schedule && campaign.parentId) {
    const [parent] = await db
      .select({ schedule: emailCampaigns.schedule })
      .from(emailCampaigns)
      .where(and(eq(emailCampaigns.id, campaign.parentId), eq(emailCampaigns.appId, campaign.appId)));
    schedule = (parent?.schedule as EmailSchedule | null) ?? null;
  }
  return {
    subject: reportSubject(campaign.subject, report.name),
    body: reportBody({ reportName: report.name, message: campaign.bodyMarkdown, url: reportUrl(env, report), schedule }),
  };
}

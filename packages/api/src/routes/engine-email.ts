/**
 * Email sent for a project's engine: alerts and report links, so a client server needs no email key.
 * Mounted at /projects/:projectId/email; the project's own key only (the shared service token is refused).
 *
 * The engine builds the message; this sends it from the organization's sender, through the
 * organization's own Resend key when it has one. Each call is recorded as one campaign row with who
 * and how many, never the subject or body. A project may send only so many a day.
 */
import { Hono } from "hono";
import { and, eq, gte, sql } from "drizzle-orm";
import { emailCampaigns, organizations } from "../db/schema";
import type { Env, AppVariables } from "../types";
import { engineFor } from "../lib/engine-auth";
import { loadBranding } from "../lib/email-campaigns";
import { orgResendKey } from "../lib/email-keys";
import { fromAddress, sendEmail } from "../lib/email";

const router = new Hono<{ Bindings: Env; Variables: AppVariables }>();

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL = /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]+$/;
export const MAX_RECIPIENTS = 50;
export const DAILY_PROJECT_LIMIT = 500;
const MAX_SUBJECT = 255;
const MAX_HTML = 500_000;

router.post("/", async (c) => {
  const projectId = c.req.param("projectId")!;
  if (!UUID.test(projectId)) return c.json({ error: "Project not found" }, 404);
  const engine = await engineFor(c, projectId);
  if (!engine) return c.json({ error: "Unauthorized" }, 401);
  if (!engine.ok) return c.json({ error: engine.error }, engine.status);
  if (engine.via !== "key") return c.json({ error: "Needs the project's own key" }, 403);

  const body = await c.req.json<{ recipients?: unknown; subject?: unknown; html?: unknown; text?: unknown }>().catch(() => null);
  const recipients = Array.isArray(body?.recipients) ? body!.recipients : null;
  if (!recipients?.length) return c.json({ error: "recipients must be a non-empty list" }, 400);
  if (recipients.length > MAX_RECIPIENTS) return c.json({ error: `At most ${MAX_RECIPIENTS} recipients per call` }, 400);
  if (!recipients.every((r) => typeof r === "string" && EMAIL.test(r.trim()))) return c.json({ error: "recipients must be email addresses" }, 400);
  const to = [...new Set((recipients as string[]).map((r) => r.trim()))];
  const subject = typeof body!.subject === "string" ? body!.subject.trim() : "";
  if (!subject || subject.length > MAX_SUBJECT || /[\r\n]/.test(subject)) return c.json({ error: `subject must be one line of at most ${MAX_SUBJECT} characters` }, 400);
  const html = typeof body!.html === "string" ? body!.html : "";
  if (!html || html.length > MAX_HTML) return c.json({ error: `html is required (at most ${MAX_HTML} characters)` }, 400);
  if (body!.text !== undefined && typeof body!.text !== "string") return c.json({ error: "text must be a string" }, 400);

  const db = c.get("db");
  const orgId = engine.orgId;
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const [used] = await db
    .select({ n: sql<number>`coalesce(sum(${emailCampaigns.recipientCount}), 0)::int` })
    .from(emailCampaigns)
    .where(and(eq(emailCampaigns.source, "engine"), sql`${emailCampaigns.audience}->>'projectId' = ${projectId}`, gte(emailCampaigns.createdAt, since)));
  if ((used?.n ?? 0) + to.length > DAILY_PROJECT_LIMIT) {
    return c.json({ error: `Daily limit of ${DAILY_PROJECT_LIMIT} emails for this project reached; nothing was sent` }, 429);
  }

  const branding = orgId ? await loadBranding(db, orgId) : null;
  const key = await orgResendKey(c.env, branding);
  if (!key.ok) return c.json({ error: key.error }, 503);
  if (!key.apiKey) return c.json({ error: "Email sending is not configured" }, 503);
  const [org] = orgId ? await db.select({ name: organizations.name }).from(organizations).where(eq(organizations.id, orgId)).limit(1) : [];

  const sent = await sendEmail(
    c.env,
    { from: fromAddress(c.env, org?.name, branding), to, subject, html, ...(body!.text ? { text: body!.text as string } : {}) },
    undefined,
    key.apiKey,
  );
  // Who and how many, not what.
  await db.insert(emailCampaigns).values({
    orgId: orgId ?? null,
    source: "engine",
    category: "alerts",
    audience: { type: "project", projectId },
    subject: "(engine email)",
    bodyMarkdown: "",
    status: sent.success ? "sent" : "failed",
    recipientCount: to.length,
    sentCount: sent.success ? to.length : 0,
    failedCount: sent.success ? 0 : to.length,
    error: sent.success ? null : (sent.error ?? "Send failed").slice(0, 500),
    sentAt: sent.success ? new Date() : null,
  });
  if (!sent.success) return c.json({ error: sent.error ?? "Send failed" }, sent.validation ? 400 : 502);
  return c.json({ sent: to.length });
});

export default router;

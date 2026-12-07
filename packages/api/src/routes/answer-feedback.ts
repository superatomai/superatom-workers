import { Hono } from "hono";
import { eq, and, or, isNull, sql } from "drizzle-orm";
import { answerFeedback, chatAnalytics, projects } from "../db/schema";
import { resolutionUpdate } from "../lib/feedback-resolution";
import type { Env, AppVariables } from "../types";
import { engineFor, fromEngine } from "../lib/engine-auth";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const answerFeedbackRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

/**
 * POST /answer-feedback
 * Create or update answer feedback (server-to-server from the project's engine, lib/engine-auth.ts)
 *
 * UPSERT behavior: Updates existing record if (userId, uiBlockId) matches.
 * Otherwise creates new record. Mirrors the local upsert key in
 * superatom-setup-code's answer_feedback table.
 *
 * Receives dual-write from backend collection after local upsert succeeds.
 * Central mirror of local answer_feedback table in superatom-setup-code.
 */
answerFeedbackRouter.post("/", async (c) => {
  const db = c.get("db");

  if (!fromEngine(c)) {
    return c.json({ error: "Unauthorized: invalid or missing service token" }, 401);
  }

  const payload = await c.req.json<{
    orgId?: string;
    projectId?: string;
    userId?: string;
    threadId?: string;
    uiBlockId: string;
    userPrompt: string;
    status?: string;
    feedbackText?: string;
    answerSnapshot?: unknown;
    // Triage, forwarded by the engine when someone closes or reopens a row.
    resolution?: string;
    resolutionNote?: string | null;
    resolvedBy?: string | null;
    resolvedAt?: string | null;
  }>();

  const engine = await engineFor(c, payload.projectId);
  if (!engine?.ok) return c.json({ error: engine?.error ?? "Unauthorized" }, engine?.status ?? 401);

  // An engine with its own key writes its own project's rows, under that project's organization: neither is taken from the request.
  const own = engine.via === "key" ? payload.projectId! : null;
  let orgId = payload.orgId || null;
  if (engine.via === "key") {
    // Older clients' project ids are not uuids and have no project row.
    const [project] = UUID.test(payload.projectId!)
      ? await db.select({ orgId: projects.orgId }).from(projects).where(eq(projects.id, payload.projectId!)).limit(1)
      : [];
    orgId = project?.orgId ?? engine.orgId;
  }

  if (!payload.uiBlockId || !payload.userPrompt) {
    return c.json(
      { error: "uiBlockId and userPrompt are required" },
      400
    );
  }

  // Validate status is one of the enum values or null
  const validStatuses = ['correct', 'incorrect', 'partial'];
  let status: any = null;

  if (payload.status) {
    if (!validStatuses.includes(payload.status)) {
      return c.json(
        { error: `status must be one of: ${validStatuses.join(', ')}, or null` },
        400
      );
    }
    status = payload.status;
  }

  /**
   * Triage, and only when the engine sent it.
   *
   * Absent means "this forward is not about triage" — a feedback write carries
   * no resolution, and defaulting it to `open` here would reopen a closed row
   * every time its text was edited.
   */
  /* The rule itself lives in `lib/feedback-resolution.ts`, pure and tested. */
  const triage = resolutionUpdate(payload);
  if (!triage.ok) return c.json({ error: triage.error }, 400);
  const resolutionFields = triage.fields;

  // UPSERT: Insert or update if (userId, uiBlockId) exists
  const [inserted] = await db
    .insert(answerFeedback)
    .values({
      orgId,
      projectId: payload.projectId || null,
      userId: payload.userId || null,
      threadId: payload.threadId || null,
      uiBlockId: payload.uiBlockId,
      userPrompt: payload.userPrompt,
      status: status as any,
      feedbackText: payload.feedbackText || null,
      answerSnapshot: payload.answerSnapshot || null,
      ...resolutionFields,
    } as any)
    .onConflictDoUpdate({
      target: [
        answerFeedback.userId,
        answerFeedback.uiBlockId,
      ] as any,
      set: {
        status: status as any,
        feedbackText: payload.feedbackText || null,
        userPrompt: payload.userPrompt,
        answerSnapshot: payload.answerSnapshot || null,
        /* Spread last, and empty unless the forward was about triage. Without
           it here a resolution would only ever land on a row that did not yet
           exist — the mirror's rows almost always do. */
        ...resolutionFields,
      } as any,
      ...(own ? { setWhere: or(isNull(answerFeedback.projectId), eq(answerFeedback.projectId, own)) } : {}),
    })
    .returning();
  if (!inserted) return c.json({ error: "Not permitted for this project" }, 403);

  // Mirror the verdict onto the event row so the analytics list/export can show
  // it without joining answer_feedback on every read. The event is found the same
  // way the feedback is keyed: same user, and the event's saved response id is the
  // feedback's uiBlockId. Best-effort — must never fail the feedback write itself.
  if (payload.userId) {
    try {
      await db
        .update(chatAnalytics)
        .set({ feedback: status ?? (payload.feedbackText ? "comment" : null) })
        .where(
          and(
            sql`${chatAnalytics.userId}::text = ${payload.userId}`,
            sql`${chatAnalytics.response}->>'id' = ${payload.uiBlockId}`,
            eq(chatAnalytics.type, "chat_agent"),
            ...(own ? [eq(chatAnalytics.projectId, own)] : []),
          ),
        );
    } catch (err) {
      console.error("[answer-feedback] failed to mirror feedback onto chat_analytics:", err);
    }
  }

  // Format timestamp to ISO string to preserve timezone info
  const formattedInserted = {
    ...inserted,
    createdAt: inserted.createdAt.toISOString(),
  };

  return c.json(formattedInserted, 201);
});

export default answerFeedbackRouter;

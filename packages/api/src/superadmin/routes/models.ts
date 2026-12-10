import { Hono } from "hono";
import { asc, eq } from "drizzle-orm";
import { aiModels } from "../../db/schema";
import { modelCatalog } from "../../lib/model-catalog";
import type { Env } from "../../types";
import type { SuperAdminVariables } from "../types";

/** The platform's list of AI models a project or user may be given. Mounted at /api/models. */
const models = new Hono<{ Bindings: Env; Variables: SuperAdminVariables }>();

const ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$/;

/** The latest two versions of each model line from OpenAI, Anthropic, Google and DeepSeek, to pick from when adding one. */
models.get("/catalog", async (c) => {
  try {
    return c.json({ models: await modelCatalog() });
  } catch (err) {
    console.warn("[models] catalog could not be read:", (err as Error)?.message ?? err);
    return c.json({ error: "The list of models could not be read from OpenRouter just now. Type the name instead." }, 502);
  }
});

models.get("/", async (c) => {
  const rows = await c.var.db.select().from(aiModels).orderBy(asc(aiModels.label));
  return c.json({ models: rows });
});

/** { id, label, note? } — id is the name the engine passes to the model as it is. */
models.post("/", async (c) => {
  const body = await c.req.json<{ id?: unknown; label?: unknown; note?: unknown }>().catch(() => null);
  const id = typeof body?.id === "string" ? body.id.trim() : "";
  const label = typeof body?.label === "string" ? body.label.trim() : "";
  const note = typeof body?.note === "string" ? body.note.trim() : "";
  if (!ID.test(id)) return c.json({ error: "id is the model's name as the engine uses it, e.g. gpt-6-luna" }, 400);
  if (!label || label.length > 100) return c.json({ error: "label is required (up to 100 characters)" }, 400);
  if (note.length > 300) return c.json({ error: "note is up to 300 characters" }, 400);
  const [there] = await c.var.db.select({ id: aiModels.id }).from(aiModels).where(eq(aiModels.id, id)).limit(1);
  if (there) return c.json({ error: "That model is already on the list" }, 409);
  await c.var.db.insert(aiModels).values({ id, label, note: note || null });
  return c.json({ ok: true }, 201);
});

/** { id, label?, note?, enabled? } — turning one off leaves it out for engines at once; nothing breaks. The id is in the body: it may hold a "/". */
models.patch("/", async (c) => {
  const body = await c.req.json<{ id?: unknown; label?: unknown; note?: unknown; enabled?: unknown }>().catch(() => null);
  const id = typeof body?.id === "string" ? body.id : "";
  const set: Partial<typeof aiModels.$inferInsert> = {};
  if (body?.label !== undefined) {
    if (typeof body.label !== "string" || !body.label.trim() || body.label.length > 100) return c.json({ error: "label is up to 100 characters" }, 400);
    set.label = body.label.trim();
  }
  if (body?.note !== undefined) {
    if (typeof body.note !== "string" || body.note.length > 300) return c.json({ error: "note is up to 300 characters" }, 400);
    set.note = body.note.trim() || null;
  }
  if (body?.enabled !== undefined) {
    if (typeof body.enabled !== "boolean") return c.json({ error: "enabled is true or false" }, 400);
    set.enabled = body.enabled;
  }
  if (!Object.keys(set).length) return c.json({ error: "Nothing to change" }, 400);
  const done = await c.var.db.update(aiModels).set(set).where(eq(aiModels.id, id)).returning({ id: aiModels.id });
  return done.length ? c.json({ ok: true }) : c.json({ error: "No such model" }, 404);
});

export default models;

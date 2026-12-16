import { Hono } from "hono";
import { eq, and, sql, desc, gte, lte, count, sum, avg } from "drizzle-orm";
import type { Env, AppVariables } from "../types";
import { authMiddleware, requirePermission, scopedOrgId } from "../middleware/auth";
import { speechUsage } from "../db/schema";

const speechRouter = new Hono<{ Bindings: Env; Variables: AppVariables }>();

/**
 * MAI-Transcribe 2.5: as accurate as Chirp 3 on our questions, about 4x faster (0.85 s
 * against 3.4 s) and a tenth of the price, and it takes the vocabulary as real key terms.
 * It does not read WebM, which Chrome and Edge record: the client sends WAV, and anything
 * MAI refuses is transcribed by Chirp 3 instead, so older clients keep working.
 */
const MODEL = "microsoft/mai-transcribe-2.5";
const FALLBACK_MODEL = "google/chirp-3";
/** MAI's limit on key terms. */
const MAX_KEYTERMS = 1000;
const MAX_AUDIO_BYTES = 10 * 1024 * 1024;
const MAX_VOCAB_CHARS = 2000;

/**
 * Browser MIME → OpenRouter `format`. The browser sends whatever MediaRecorder
 * gave it; we never assume a container. A wrong format is not rejected upstream,
 * it silently transcribes nothing (see docs/SPEECH-TO-TEXT-DESIGN.md §2.2) — so
 * unknown types are rejected here.
 */
const FORMATS: Record<string, string> = {
  "audio/webm": "webm",   // Chrome, Edge
  "audio/ogg": "ogg",     // Firefox
  "audio/mp4": "m4a",     // Safari
  "audio/x-m4a": "m4a",
  "audio/aac": "aac",
  "audio/mpeg": "mp3",
  "audio/mp3": "mp3",
  "audio/wav": "wav",
  "audio/wave": "wav",
  "audio/x-wav": "wav",
  "audio/flac": "flac",
};

/** "audio/webm;codecs=opus" → "webm" */
function toFormat(mime: string): string | undefined {
  return FORMATS[mime.split(";")[0].trim().toLowerCase()];
}

speechRouter.use("*", authMiddleware);   // NOT adminOnly — every signed-in user gets voice

/**
 * GET /speech/capabilities
 * Lets the UI decide whether to render the mic button without a per-client build
 * flag — the worker is the single source of truth for whether voice is configured.
 */
speechRouter.get("/capabilities", (c) =>
  c.json({
    available: Boolean(c.env.OPENROUTER_API_KEY),
    maxDurationMs: 30_000,
    // Spoken replies: the voices this deployment can produce, best first.
    tts: { providers: ttsProviders(c.env) },
  })
);

/**
 * POST /speech/synthesize
 * JSON: { text: string, provider?: "cartesia" | "openrouter" | "mai-harper" | "mai-emily" }
 * → audio/mpeg bytes, streamed through as the provider produces them.
 *
 * Short spoken lines only (an agent's progress line or the first sentences of an
 * answer), so the text is capped. Nothing is logged: the text can carry customer
 * data, the same rule as transcripts (docs/SPEECH-TO-TEXT-DESIGN.md §9).
 */
speechRouter.post("/synthesize", async (c) => {
  const userId = c.get("userId");
  const providers = ttsProviders(c.env);
  if (!providers.length) return c.json({ error: "Spoken replies are not configured on this deployment" }, 503);

  // Separate key from transcription, so speaking an answer never uses up the mic's allowance.
  const { success } = await c.env.SPEECH_RATE_LIMITER.limit({ key: `tts:${userId}` });
  if (!success) return c.json({ error: "Too many voice requests. Wait a moment and try again." }, 429);

  const body = await c.req.json().catch(() => null) as { text?: unknown; provider?: unknown } | null;
  const text = typeof body?.text === "string" ? body.text.replace(/\s+/g, " ").trim() : "";
  if (!text) return c.json({ error: "No text to speak" }, 400);
  if (text.length > MAX_TTS_CHARS) return c.json({ error: `Text too long (max ${MAX_TTS_CHARS} characters)` }, 400);

  const asked = typeof body?.provider === "string" ? body.provider : "";
  if (asked && !providers.includes(asked as TtsProvider)) return c.json({ error: `Voice provider not available: ${asked}` }, 400);
  const provider = (asked || providers[0]) as TtsProvider;

  let upstream: Response;
  try {
    upstream = provider === "cartesia" ? await cartesiaSpeech(c.env, text)
      : provider in MAI_VOICES ? await maiSpeech(c.env, text, MAI_VOICES[provider as keyof typeof MAI_VOICES])
      : await openRouterSpeech(c.env, text);
  } catch (err: any) {
    console.error(`[speech] synthesis (${provider}) failed:`, err?.message);
    return c.json({ error: "Could not produce the voice. Please try again." }, 502);
  }
  if (!upstream.ok || !upstream.body) {
    console.error(`[speech] synthesis (${provider}) ${upstream.status}:`, (await upstream.text().catch(() => "")).slice(0, 300));
    return c.json({ error: "Could not produce the voice. Please try again." }, 502);
  }

  return new Response(upstream.body, {
    headers: {
      "Content-Type": upstream.headers.get("Content-Type") || "audio/mpeg",
      "Cache-Control": "no-store",
      "X-Voice-Provider": provider,
    },
  });
});

/**
 * POST /speech/transcribe
 * multipart/form-data: audio (File), vocabulary? (string), projectId? (string)
 * → { text: string }
 */
speechRouter.post("/transcribe", async (c) => {
  const userId = c.get("userId");
  const orgId = c.get("orgId");

  if (!c.env.OPENROUTER_API_KEY) {
    return c.json({ error: "Voice input is not configured on this deployment" }, 503);
  }

  const { success } = await c.env.SPEECH_RATE_LIMITER.limit({ key: userId });
  if (!success) {
    return c.json({ error: "Too many voice requests. Wait a moment and try again." }, 429);
  }

  const form = await c.req.formData();
  const file = form.get("audio");
  if (!(file instanceof File)) return c.json({ error: "No audio provided" }, 400);

  const format = toFormat(file.type);
  if (!format) return c.json({ error: `Unsupported audio type: ${file.type}` }, 400);
  if (file.size > MAX_AUDIO_BYTES) return c.json({ error: "Audio too large" }, 400);
  if (file.size < 1024) return c.json({ text: "" });   // tapped the mic, said nothing

  const vocabulary = String(form.get("vocabulary") || "").slice(0, MAX_VOCAB_CHARS);
  const projectId = String(form.get("projectId") || "") || null;

  const startedAt = Date.now();
  let text: string;
  let seconds = 0;
  let cost = 0;
  let model = MODEL;

  try {
    const res = await transcribe(c.env.OPENROUTER_API_KEY, await file.arrayBuffer(), format, vocabulary);
    text = res.text;
    seconds = res.seconds;
    cost = res.cost;
    model = res.model;
  } catch (err: any) {
    c.executionCtx.waitUntil(logUsage(c, { userId, orgId, projectId, bytes: file.size, latencyMs: Date.now() - startedAt, ok: false }));
    console.error("[speech] transcription failed:", err?.message);
    return c.json({ error: "Transcription failed. Please try again." }, 502);
  }

  c.executionCtx.waitUntil(logUsage(c, {
    userId, orgId, projectId, bytes: file.size,
    latencyMs: Date.now() - startedAt, seconds, cost, model, ok: true,
  }));

  return c.json({ text });
});

// Shared by /usage, /usage/summary, /usage/trends — same org/project/user/date scoping.
function parseUsageScopeParams(c: any) {
  const orgId = scopedOrgId(c);
  const projectId = c.req.query("projectId");
  const userId = c.req.query("userId");
  const from = c.req.query("from");
  const to = c.req.query("to");

  const conditions = [];
  if (orgId) conditions.push(eq(speechUsage.orgId, orgId));
  if (projectId) conditions.push(eq(speechUsage.projectId, projectId));
  if (userId) conditions.push(eq(speechUsage.userId, userId));
  if (from) conditions.push(gte(speechUsage.createdAt, new Date(from)));
  if (to) conditions.push(lte(speechUsage.createdAt, new Date(to)));

  return { orgId, projectId, userId, from, to, where: conditions.length > 0 ? and(...conditions) : undefined };
}

/**
 * GET /speech/usage?orgId=&projectId=&userId=&ok=&from=&to=&limit=&offset=
 * Raw usage rows (admin only). Bytes/seconds/cost/latency only — transcript
 * content is never logged (docs/SPEECH-TO-TEXT-DESIGN.md §9), so there's
 * nothing sensitive in these rows beyond the usual usage-metering shape.
 */
speechRouter.get("/usage", requirePermission("analytics.view"), async (c) => {
  const db = c.get("db");
  const { where } = parseUsageScopeParams(c);
  const ok = c.req.query("ok");
  const limit = Math.min(Number(c.req.query("limit") || 50), 200);
  const offset = Number(c.req.query("offset") || 0);

  const conditions = where ? [where] : [];
  if (ok === "true" || ok === "false") conditions.push(eq(speechUsage.ok, ok === "true"));
  const finalWhere = conditions.length > 0 ? and(...conditions) : undefined;

  const rows = await db
    .select()
    .from(speechUsage)
    .where(finalWhere)
    .orderBy(desc(speechUsage.createdAt))
    .limit(limit)
    .offset(offset);

  return c.json(rows);
});

/**
 * GET /speech/usage/summary?orgId=&projectId=&from=&to=
 * Aggregated totals plus per-user and per-org breakdowns (admin only).
 */
speechRouter.get("/usage/summary", requirePermission("analytics.view"), async (c) => {
  const db = c.get("db");
  const { where } = parseUsageScopeParams(c);

  const [overall] = await db
    .select({
      totalRequests: count(),
      totalCost: sum(speechUsage.cost),
      totalSeconds: sum(speechUsage.audioSeconds),
      avgLatencyMs: avg(speechUsage.latencyMs),
      successCount: count(sql`CASE WHEN ${speechUsage.ok} = true THEN 1 END`),
      errorCount: count(sql`CASE WHEN ${speechUsage.ok} = false THEN 1 END`),
      uniqueUsers: sql<number>`COUNT(DISTINCT ${speechUsage.userId})`,
    })
    .from(speechUsage)
    .where(where);

  const userBreakdown = await db
    .select({
      userId: speechUsage.userId,
      requestCount: count(),
      totalCost: sum(speechUsage.cost),
      totalSeconds: sum(speechUsage.audioSeconds),
    })
    .from(speechUsage)
    .where(where)
    .groupBy(speechUsage.userId)
    .orderBy(desc(count()))
    .limit(20);

  const orgBreakdown = await db
    .select({
      orgId: speechUsage.orgId,
      requestCount: count(),
      totalCost: sum(speechUsage.cost),
      totalSeconds: sum(speechUsage.audioSeconds),
    })
    .from(speechUsage)
    .where(where)
    .groupBy(speechUsage.orgId)
    .orderBy(desc(count()));

  return c.json({ overall, userBreakdown, orgBreakdown });
});

// Same rationale as analytics.ts's MAX_TRENDS_SPAN_DAYS — dailyBreakdown is
// one row per day, so an unbounded range is an unbounded response.
const MAX_USAGE_TRENDS_SPAN_DAYS = 366;

/**
 * GET /speech/usage/trends?orgId=&projectId=&from=&to=
 * Per-day request counts plus a success/error breakdown (admin only).
 */
speechRouter.get("/usage/trends", requirePermission("analytics.view"), async (c) => {
  const db = c.get("db");
  const { where, from, to } = parseUsageScopeParams(c);

  if (from && to) {
    const spanDays = (new Date(to).getTime() - new Date(from).getTime()) / 86400000;
    if (spanDays > MAX_USAGE_TRENDS_SPAN_DAYS) {
      return c.json({ error: `from/to span too wide — max ${MAX_USAGE_TRENDS_SPAN_DAYS} days` }, 400);
    }
  }

  const dailyBreakdown = await db
    .select({
      date: sql<string>`to_char(${speechUsage.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD')`,
      requestCount: count(),
    })
    .from(speechUsage)
    .where(where)
    .groupBy(sql`to_char(${speechUsage.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD')`)
    .orderBy(sql`to_char(${speechUsage.createdAt} AT TIME ZONE 'UTC', 'YYYY-MM-DD')`);

  const statusBreakdown = await db
    .select({
      ok: speechUsage.ok,
      requestCount: count(),
    })
    .from(speechUsage)
    .where(where)
    .groupBy(speechUsage.ok);

  return c.json({ dailyBreakdown, statusBreakdown });
});

async function transcribe(apiKey: string, audio: ArrayBuffer, format: string, vocabulary: string) {
  const data = toBase64(audio);
  try {
    return await transcribeWith(apiKey, MODEL, data, format, vocabulary);
  } catch (err: any) {
    console.warn(`[speech] ${MODEL} failed (${format}), using ${FALLBACK_MODEL}:`, err?.message);
    return await transcribeWith(apiKey, FALLBACK_MODEL, data, format, vocabulary);
  }
}

async function transcribeWith(apiKey: string, model: string, data: string, format: string, vocabulary: string) {
  const body: Record<string, unknown> = {
    model,
    input_audio: { data, format },
    // NO `language` pin — see docs/SPEECH-TO-TEXT-DESIGN.md §4.4. Auto-detect,
    // and return whatever language was spoken. Forcing "en" would make the
    // recognizer decode non-English speech AS English, producing phonetic
    // garbage rather than a translation.
  };
  if (vocabulary) {
    if (model === FALLBACK_MODEL) {
      // Provider passthrough for vocabulary biasing — see §4.3. Harmless if unsupported:
      // unknown provider options are ignored, not rejected (verified).
      body.provider = { options: { google: { prompt: `Expected vocabulary: ${vocabulary}` } } };
    } else {
      const terms = [...new Set(vocabulary.split(",").map((t) => t.trim()).filter(Boolean))];
      if (terms.length) body.keyterms = terms.slice(0, MAX_KEYTERMS);
    }
  }

  const res = await fetch("https://openrouter.ai/api/v1/audio/transcriptions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${apiKey}`,
      "Content-Type": "application/json",
      "HTTP-Referer": "https://superatom.ai",
      "X-Title": "Superatom Voice Input",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(60_000),   // upstream caps processing at 60s
  });

  if (!res.ok) throw new Error(`OpenRouter ${res.status}: ${(await res.text()).slice(0, 300)}`);

  const json: any = await res.json();

  // Integrity guard (§2.2). `usage.seconds` is present only when audio was really
  // ingested. Without this, a dropped upload reads to the user as "you said nothing."
  const seconds = json?.usage?.seconds ?? 0;
  if (!seconds) throw new Error("audio was not ingested (no usage.seconds in response)");

  return {
    model,
    text: String(json?.text ?? "").trim(),
    seconds,
    cost: json?.usage?.cost ?? 0,
  };
}

// ─── Spoken replies (text-to-speech) ─────────────────────

type TtsProvider = "cartesia" | "openrouter" | "mai-harper" | "mai-emily";

/**
 * MAI-Voice 2.1 Flash (Microsoft, via OpenRouter): $15 per million characters, about 0.9 s a
 * line. Harper is American, Emily British; both picked by ear against Cartesia Jessica.
 */
const MAI_TTS_MODEL = "microsoft/mai-voice-2.1-flash";
const MAI_VOICES = {
  "mai-harper": "en-US-Harper:MAI-Voice-2.1-Flash",
  "mai-emily": "en-GB-Emily:MAI-Voice-2.1-Flash",
} as const;

/** A spoken line is a sentence or two; this leaves room for a long one. */
const MAX_TTS_CHARS = 1000;

/** Cartesia "Jessica", en: crisp and articulate, made for giving information. CARTESIA_VOICE_ID overrides it. */
const CARTESIA_DEFAULT_VOICE = "25d7abcb-4d6d-4aca-adce-8a1c85620c8b";
const CARTESIA_MODEL = "sonic-3.6";
const CARTESIA_VERSION = "2026-08-14";

const OPENROUTER_DEFAULT_TTS_MODEL = "elevenlabs/eleven-flash-v2.5";
const OPENROUTER_DEFAULT_TTS_VOICE = "sarah";

/** The providers whose keys are set, best first: Cartesia when it's configured. */
function ttsProviders(env: Env): TtsProvider[] {
  const list: TtsProvider[] = [];
  if (env.CARTESIA_API_KEY) list.push("cartesia");
  if (env.OPENROUTER_API_KEY) list.push("openrouter", "mai-harper", "mai-emily");
  return list;
}

function cartesiaSpeech(env: Env, text: string): Promise<Response> {
  return fetch("https://api.cartesia.ai/tts/bytes", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.CARTESIA_API_KEY}`,
      "Cartesia-Version": CARTESIA_VERSION,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model_id: CARTESIA_MODEL,
      transcript: text,
      voice: { id: env.CARTESIA_VOICE_ID || CARTESIA_DEFAULT_VOICE },
      language: "en",
      output_format: { container: "mp3", sample_rate: 44100, bit_rate: 128000 },
    }),
    signal: AbortSignal.timeout(20_000),
  });
}

function maiSpeech(env: Env, text: string, voice: string): Promise<Response> {
  return fetch("https://openrouter.ai/api/v1/audio/speech", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.OPENROUTER_API_KEY}`,
      "Content-Type": "application/json",
      "HTTP-Referer": "https://superatom.ai",
      "X-Title": "Superatom Voice Replies",
    },
    body: JSON.stringify({ model: MAI_TTS_MODEL, input: text, voice, response_format: "mp3" }),
    signal: AbortSignal.timeout(20_000),
  });
}

function openRouterSpeech(env: Env, text: string): Promise<Response> {
  return fetch("https://openrouter.ai/api/v1/audio/speech", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.OPENROUTER_API_KEY}`,
      "Content-Type": "application/json",
      "HTTP-Referer": "https://superatom.ai",
      "X-Title": "Superatom Voice Replies",
    },
    body: JSON.stringify({
      model: env.OPENROUTER_TTS_MODEL || OPENROUTER_DEFAULT_TTS_MODEL,
      input: text,
      voice: env.OPENROUTER_TTS_VOICE || OPENROUTER_DEFAULT_TTS_VOICE,
      response_format: "mp3",
      // Replies are English. Unpinned, ElevenLabs Flash guesses the language per line and can
      // drift on short or number-heavy ones. Unknown provider options are ignored, not rejected.
      provider: { options: { elevenlabs: { language_code: "en" } } },
    }),
    signal: AbortSignal.timeout(20_000),
  });
}

/** Chunked — String.fromCharCode(...bytes) blows the stack on ~1 MB inputs. */
function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK));
  }
  return btoa(binary);
}

/** Best-effort metering — never blocks or fails the user's transcription. */
async function logUsage(c: any, row: any) {
  try {
    await c.get("db").insert(speechUsage).values({
      orgId: row.orgId, userId: row.userId, projectId: row.projectId,
      model: row.model ?? MODEL, audioBytes: row.bytes,
      audioSeconds: row.seconds ? String(row.seconds) : null,
      cost: row.cost ? String(row.cost) : null,
      latencyMs: row.latencyMs, ok: row.ok,
    });
  } catch (err: any) {
    console.warn("[speech] usage log failed:", err?.message);
  }
}

export default speechRouter;

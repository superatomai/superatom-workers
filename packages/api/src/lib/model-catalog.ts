/**
 * The models offered when a super admin adds one to the platform's list: from OpenRouter's public list
 * (https://openrouter.ai/api/v1/models, no key needed), cut down to OpenAI, Anthropic, Google and DeepSeek,
 * and in each model line the latest two versions only (gpt-6-luna and gpt-5.6-luna, not every dated copy).
 *
 * A line is the name without its version: gpt-6.2-sol and gpt-6-sol are both "gpt-sol"; claude-opus-4.8 and
 * claude-opus-5 are both "claude-opus". Image, audio, code-only, preview-only copies, dated copies and
 * ":variant" copies are left out.
 */

export interface OpenRouterModel {
  id: string;
  name?: string;
  pricing?: { prompt?: string; completion?: string };
}

export interface CatalogModel {
  id: string;
  label: string;
  vendor: string;
  line: string;
  version: number[];
  /** "$2 in / $10 out per million tokens", when OpenRouter says. */
  price: string | null;
}

export const VENDORS = ["openai", "anthropic", "google", "deepseek"] as const;
const KEEP = 2;

// Not answer models, or not the model itself.
const LEFT_OUT = /image|audio|embed|codex|safeguard|oss|customtools|vision|exp\b|-exp|lyria|nano-banana|omni|cyber|gemma|tts|transcribe|realtime|moderation|search|chat-latest|-chat\b/;
const DATED = /-(\d{4}-\d{2}-\d{2}|\d{8}|\d{4})$/;

/** The line and version of a model name, or null when it is not one to offer. */
export function lineOf(vendor: string, name: string): { line: string; version: number[] } | null {
  if (LEFT_OUT.test(name) || DATED.test(name)) return null;
  const parts = name.replace(/-preview$/, "").split("-");
  const at = parts.findIndex((p) => /^v?\d+(\.\d+)*$/.test(p));
  const versioned = at >= 0;
  const version = versioned ? parts[at].replace(/^v/, "").split(".").map(Number) : [0];
  const line = parts.filter((_, i) => i !== at).join("-");
  // A name with no number (deepseek-chat, gpt-chat-latest) is not a line of versions.
  return versioned && line ? { line, version } : null;
}

const newer = (a: number[], b: number[]) => {
  for (let i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] ?? 0) !== (b[i] ?? 0)) return (b[i] ?? 0) - (a[i] ?? 0);
  return 0;
};

const perMillion = (v?: string) => {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? `$${+(n * 1e6).toFixed(3)}` : null;
};

export function trimCatalog(models: OpenRouterModel[]): CatalogModel[] {
  const lines = new Map<string, CatalogModel[]>();
  for (const m of models) {
    const [vendor, ...rest] = m.id.split("/");
    const name = rest.join("/");
    if (!(VENDORS as readonly string[]).includes(vendor) || !name || name.includes(":")) continue;
    const found = lineOf(vendor, name);
    if (!found) continue;
    const input = perMillion(m.pricing?.prompt);
    const output = perMillion(m.pricing?.completion);
    const entry: CatalogModel = {
      id: m.id,
      label: m.name?.replace(/^[^:]+:\s*/, "") || name,
      vendor,
      line: found.line,
      version: found.version,
      price: input && output ? `${input} in / ${output} out per million tokens` : null,
    };
    const key = `${vendor}/${found.line}`;
    lines.set(key, [...(lines.get(key) ?? []), entry]);
  }
  const out: CatalogModel[] = [];
  for (const group of lines.values()) out.push(...group.sort((a, b) => newer(a.version, b.version)).slice(0, KEEP));
  return out.sort((a, b) => a.vendor.localeCompare(b.vendor) || a.line.localeCompare(b.line) || newer(a.version, b.version));
}

let cached: { at: number; models: CatalogModel[] } | null = null;
const HOUR = 60 * 60 * 1000;

/** The trimmed list, kept for an hour. A failed fetch serves the last list, if there is one. */
export async function modelCatalog(fetchImpl: typeof fetch = fetch, now = Date.now()): Promise<CatalogModel[]> {
  if (cached && now - cached.at < HOUR) return cached.models;
  try {
    const res = await fetchImpl("https://openrouter.ai/api/v1/models", { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = (await res.json()) as { data?: OpenRouterModel[] };
    if (!Array.isArray(body.data)) throw new Error("unexpected reply");
    cached = { at: now, models: trimCatalog(body.data) };
  } catch (err) {
    if (!cached) throw err;
  }
  return cached!.models;
}

export const resetCatalogCache = () => { cached = null; };

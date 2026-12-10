/**
 * Project features: what a project's engine does, switched per project on the platform instead of in the engine's
 * `.env` (backend/docs/PROJECT-FEATURES-DESIGN.md in the engine repo). The list is code, not a table: a feature
 * means nothing until engine code reads it, so it ships with code.
 *
 * A project stores only the features someone set (`project_features`). The engine reads those, and for the rest
 * falls back to its own `.env`, then to the default here, so a live client keeps working until a value is set.
 */

export type FeatureValue = boolean | string;

export interface Feature {
  key: string;
  label: string;
  description: string;
  /** `switch`: on or off. `choice`: one of `choices`. */
  kind: "switch" | "choice";
  choices?: Array<{ value: string; label: string }>;
  default: FeatureValue;
  /** Who may change it: super admins in the console, or project admins (`project.features`) too. */
  changedBy: "super_admin" | "project_admin";
  /** Features that must be on (a switch) for this one to be switched on. */
  needs?: string[];
  /** The engine takes it only at its next start. */
  restart?: boolean;
  /** The `.env` setting it replaces on the engine, for the console to say. */
  env?: string;
}

export const FEATURES: readonly Feature[] = [
  {
    key: "intent_graph",
    label: "Intent graph",
    description:
      "Questions are matched to intents. One with a method is answered from it by the quick agent; the rest are explored. Methods are learnt from good answers, and next questions are suggested.",
    kind: "switch",
    default: false,
    changedBy: "super_admin",
    env: "SA_INTENT_GRAPH",
  },
  {
    key: "intent_learner",
    label: "Intent learner",
    description:
      "After a good answer, the steps that produced it are saved as the asker's method, with names and next questions. Off: intents are still matched and answered from the methods there are.",
    kind: "switch",
    default: true,
    changedBy: "super_admin",
    needs: ["intent_graph"],
    env: "SA_INTENT_LEARNER",
  },
];

const BY_KEY = new Map(FEATURES.map((f) => [f.key, f]));

export const featureOf = (key: string): Feature | undefined => BY_KEY.get(key);

/** Why `value` cannot be stored for `key`, or null when it can. */
export function valueError(key: string, value: unknown): string | null {
  const f = featureOf(key);
  if (!f) return `Unknown feature "${key}"`;
  if (f.kind === "switch") return typeof value === "boolean" ? null : `${key} is on or off: true or false`;
  return typeof value === "string" && f.choices?.some((c) => c.value === value)
    ? null
    : `${key} must be one of: ${(f.choices ?? []).map((c) => c.value).join(", ")}`;
}

/** What a feature is for this project as the platform sees it: its stored value, else its default. */
export const valueOf = (key: string, stored: Record<string, FeatureValue>): FeatureValue | undefined =>
  key in stored ? stored[key] : featureOf(key)?.default;

/**
 * Applies `change` ({ key: value, or null for the default }) to what is stored, checking every key and what each
 * needs afterwards. Returns the stored values after the change, or why it is refused.
 */
export function applyChange(
  stored: Record<string, FeatureValue>,
  change: Record<string, unknown>,
): { ok: true; next: Record<string, FeatureValue>; changed: string[] } | { ok: false; error: string } {
  const keys = Object.keys(change);
  if (!keys.length) return { ok: false, error: "Nothing to change" };
  const next = { ...stored };
  for (const key of keys) {
    const value = change[key];
    if (value === null) {
      if (!featureOf(key)) return { ok: false, error: `Unknown feature "${key}"` };
      delete next[key];
      continue;
    }
    const err = valueError(key, value);
    if (err) return { ok: false, error: err };
    next[key] = value as FeatureValue;
  }
  // Only what is being switched on needs its dependencies; switching one off never does. A dependency
  // blocks only when it is switched off here: one not set is the engine's own setting (its .env), which
  // the platform cannot see, and the engine checks the dependency itself.
  for (const key of keys) {
    const f = featureOf(key)!;
    if (!f.needs?.length || valueOf(key, next) !== true) continue;
    const off = setOff(f.needs, next);
    if (off.length) return { ok: false, error: `${f.label} needs ${off.map((n) => featureOf(n)?.label ?? n).join(", ")} switched on first` };
  }
  return { ok: true, next, changed: keys.filter((k) => JSON.stringify(stored[k]) !== JSON.stringify(next[k])) };
}

/** Of these features, the ones switched off on the platform (set, and not on). Unset ones are the engine's to decide. */
export function setOff(keys: string[], stored: Record<string, FeatureValue>): string[] {
  return keys.filter((n) => n in stored && stored[n] !== true);
}

/** The feature keys an engine says its code has (the `x-sa-features` header), well-formed ones, at most 100. */
export function reportedKeys(header: string | null | undefined): string[] | null {
  if (header == null) return null;
  return [...new Set(header.split(",").map((s) => s.trim()).filter((k) => /^[a-z][a-z0-9_]{0,63}$/.test(k)))].slice(0, 100);
}

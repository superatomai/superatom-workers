/**
 * How hard a model thinks before it acts, as the engine's coding agent names it. A project may set one for
 * its answer agent and one for its analytics agent; null leaves the model's own default.
 */
export const EFFORTS = ["minimal", "low", "medium", "high", "xhigh", "max", "ultra"] as const;
export type Effort = (typeof EFFORTS)[number];

export const isEffort = (x: unknown): x is Effort => typeof x === "string" && (EFFORTS as readonly string[]).includes(x);

/** What is stored, as an effort; null for nothing or for a value no longer on the list. */
export const effortOf = (x: string | null | undefined): Effort | null => (isEffort(x) ? x : null);

/**
 * An answer's cost, step by step: chat_analytics.cost_breakdown. Every model the answer called, one entry
 * each; the row's input_tokens / output_tokens / cost are their sum.
 *
 * The engine says what its steps were (the SDK's AnswerProviderReport.usage.breakdown, sent as
 * `costBreakdown`). An engine or SDK that predates it sends none: the row's totals then become one step,
 * named by what the row is, so every row has a breakdown and old and new rows read the same way.
 */

export interface CostBreakdownStep {
  /** answer_agent, narrator, guardrails, … — or, for a row whose engine sent none, what the row is. */
  step: string;
  /** Guardrails: before or after the agent answered. */
  phase?: "pre" | "post";
  model: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  costUsd: number;
  /** billed: what the provider charged. estimated: priced from the tokens. */
  cost: "billed" | "estimated";
  ms?: number;
}

/** More than this is not a breakdown anyone sent on purpose. */
const MAX_STEPS = 50;

/** The one step a row stands for when its engine sent none. */
const STEP_OF_TYPE: Record<string, string> = {
  chat_agent: "answer_agent",
  dashboard: "dashboard_agent",
  report: "report_agent",
  workflow: "workflow",
};

const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : undefined);
const str = (v: unknown, max: number) => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : undefined);

/** One entry as sent, kept to the fields above; undefined when it is not one. */
function stepOf(v: unknown): CostBreakdownStep | undefined {
  if (!v || typeof v !== "object" || Array.isArray(v)) return undefined;
  const o = v as Record<string, unknown>;
  const step = str(o.step, 40);
  const model = str(o.model, 255);
  const inputTokens = num(o.inputTokens);
  const outputTokens = num(o.outputTokens);
  const costUsd = num(o.costUsd);
  if (!step || !model || inputTokens === undefined || outputTokens === undefined || costUsd === undefined) return undefined;
  const cacheReadTokens = num(o.cacheReadTokens);
  const cacheWriteTokens = num(o.cacheWriteTokens);
  const ms = num(o.ms);
  return {
    step,
    ...(o.phase === "pre" || o.phase === "post" ? { phase: o.phase } : {}),
    model, inputTokens, outputTokens,
    ...(cacheReadTokens !== undefined ? { cacheReadTokens } : {}),
    ...(cacheWriteTokens !== undefined ? { cacheWriteTokens } : {}),
    costUsd,
    cost: o.cost === "billed" ? "billed" : "estimated",
    ...(ms !== undefined ? { ms } : {}),
  };
}

/**
 * The breakdown to store: what the engine sent, each entry checked (a bad entry is dropped, never the
 * event), or else the row's totals as one step.
 */
export function costBreakdownOf(
  sent: unknown,
  row: { type: string; model: string; inputTokens: number; outputTokens: number; cost: string | number },
): CostBreakdownStep[] {
  if (Array.isArray(sent) && sent.length > 0 && sent.length <= MAX_STEPS) {
    const steps = sent.map(stepOf).filter((s): s is CostBreakdownStep => !!s);
    if (steps.length) return steps;
  }
  return [{
    step: STEP_OF_TYPE[row.type] ?? row.type,
    model: row.model,
    inputTokens: row.inputTokens || 0,
    outputTokens: row.outputTokens || 0,
    costUsd: Number(row.cost) || 0,
    cost: "estimated",
  }];
}

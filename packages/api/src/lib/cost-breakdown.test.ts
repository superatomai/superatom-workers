import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { costBreakdownOf } from "./cost-breakdown";

const row = { type: "chat_agent", model: "openai/gpt-6.2-sol", inputTokens: 134445, outputTokens: 409, cost: "0.018473" };
const guardrails = { step: "guardrails", phase: "pre", model: "typesafe/jev-1.16-20261216", inputTokens: 468, outputTokens: 59, costUsd: 0.000009828, cost: "billed", ms: 448 };
const agent = { step: "answer_agent", model: "openai/gpt-6.2-sol", inputTokens: 133977, outputTokens: 350, cacheReadTokens: 133323, cacheWriteTokens: 645, costUsd: 0.018463, cost: "estimated" };

describe("costBreakdownOf", () => {
  it("keeps the engine's steps as sent", () => {
    assert.deepEqual(costBreakdownOf([guardrails, agent], row), [guardrails, agent]);
  });

  it("makes one step of the totals when the engine sent none", () => {
    assert.deepEqual(costBreakdownOf(undefined, row), [
      { step: "answer_agent", model: "openai/gpt-6.2-sol", inputTokens: 134445, outputTokens: 409, costUsd: 0.018473, cost: "estimated" },
    ]);
    assert.equal(costBreakdownOf(undefined, { ...row, type: "dashboard" })[0].step, "dashboard_agent");
    assert.equal(costBreakdownOf([], row)[0].step, "answer_agent", "an empty list is none");
  });

  it("drops what is not a step, keeps only the known fields, and never trusts 'billed' blindly", () => {
    const out = costBreakdownOf([agent, { step: "x" }, "junk", { ...guardrails, extra: "no", phase: "middle", cost: "free" }], row);
    assert.equal(out.length, 2);
    assert.equal("extra" in out[1], false);
    assert.equal(out[1].phase, undefined);
    assert.equal(out[1].cost, "estimated");
  });

  it("falls back to the totals when nothing sent is usable, or far too much is", () => {
    assert.equal(costBreakdownOf([{ step: "x" }], row)[0].step, "answer_agent");
    assert.equal(costBreakdownOf(Array(51).fill(agent), row).length, 1);
    assert.equal(costBreakdownOf({ step: "answer_agent" }, row).length, 1);
    assert.equal(costBreakdownOf([{ ...agent, costUsd: -1 }], row)[0].costUsd, 0.018473, "a negative cost is not a cost");
  });
});

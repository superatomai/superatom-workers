import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { registerItems, type RegisterSteps } from "../../../src/routes/graph";

/** Steps that record what was done, in order. */
function recorder(): { steps: RegisterSteps; log: string[] } {
  const log: string[] = [];
  return {
    log,
    steps: {
      ensure: async (items) => void log.push(`ensure ${items.map((i) => `${i.type}:${i.id}:${i.ownerId}`).join(",")}`),
      notify: async () => void log.push("notify"),
    },
  };
}

describe("a new or imported domain or concept reaches the engines at once", () => {
  it("makes its access record (with its owner), then tells the engines", async () => {
    const { steps, log } = recorder();
    await registerItems([{ type: "concept", id: 523, ownerId: "u-1" }], steps);
    assert.deepEqual(log, ["ensure concept:523:u-1", "notify"]);
  });

  it("an import registers every item, then tells the engines once", async () => {
    const { steps, log } = recorder();
    await registerItems([{ type: "concept", id: 1, ownerId: "u-1" }, { type: "domain", id: 2, ownerId: null }], steps);
    assert.deepEqual(log, ["ensure concept:1:u-1,domain:2:null", "notify"]);
  });

  it("with nothing to register, it still tells the engines (an import may only remove)", async () => {
    const { steps, log } = recorder();
    await registerItems([], steps);
    assert.deepEqual(log, ["notify"]);
  });
});

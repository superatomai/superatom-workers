import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { FEATURES, applyChange, reportedKeys, valueError, valueOf } from "../../../src/lib/features";

describe("features: the list and its rules", () => {
  it("every feature is well formed: unique keys, a default of its kind, needs only known switches", () => {
    const keys = FEATURES.map((f) => f.key);
    assert.equal(new Set(keys).size, keys.length);
    for (const f of FEATURES) {
      assert.match(f.key, /^[a-z][a-z0-9_]*$/);
      assert.equal(valueError(f.key, f.default), null, `${f.key}'s default`);
      for (const n of f.needs ?? []) assert.equal(FEATURES.find((x) => x.key === n)?.kind, "switch", `${f.key} needs ${n}`);
    }
  });

  it("values: a switch takes true or false; unknown features are refused", () => {
    assert.equal(valueError("intent_graph", true), null);
    assert.match(valueError("intent_graph", "on")!, /true or false/);
    assert.match(valueError("nope", true)!, /Unknown feature/);
  });

  it("the learner cannot be on while the intent graph is off; both together is fine; off is always fine", () => {
    assert.match((applyChange({}, { intent_learner: true }) as any).error, /needs Intent graph/);
    const both = applyChange({}, { intent_graph: true, intent_learner: true });
    assert.ok(both.ok);
    assert.deepEqual(both.ok && both.changed, ["intent_graph", "intent_learner"]);
    assert.ok(applyChange({}, { intent_learner: false }).ok);
    // Switching the graph off leaves the learner's value; the engine treats it as off.
    const off = applyChange({ intent_graph: true, intent_learner: true }, { intent_graph: false });
    assert.ok(off.ok && off.next.intent_learner === true);
  });

  it("null puts a feature back to its default; unchanged values are not counted as changed", () => {
    const r = applyChange({ intent_graph: true }, { intent_graph: null });
    assert.ok(r.ok && !("intent_graph" in r.next) && r.changed[0] === "intent_graph");
    assert.equal(valueOf("intent_graph", {}), false);
    const same = applyChange({ intent_graph: true }, { intent_graph: true });
    assert.ok(same.ok && same.changed.length === 0);
    assert.match((applyChange({}, {}) as any).error, /Nothing to change/);
  });

  it("what an engine reports: well-formed keys only, no repeats; no header is not a report", () => {
    assert.deepEqual(reportedKeys(" intent_graph, intent_learner ,intent_graph,Bad-Key,"), ["intent_graph", "intent_learner"]);
    assert.equal(reportedKeys(undefined), null);
    assert.deepEqual(reportedKeys(""), []);
  });
});

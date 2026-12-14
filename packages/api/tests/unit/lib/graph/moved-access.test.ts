import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { parseMovedRules } from "../../../../src/lib/graph/moved-access";

const A = "11111111-1111-4111-8111-111111111111";
const R = "22222222-2222-4222-8222-222222222222";

const item = (over: Record<string, unknown> = {}) => ({
  kind: "concept", name: "Revenue", sourceId: "src-1", ownerId: A, published: true,
  shares: [{ subjectType: "role", subjectId: R, actions: ["view", "edit"] }],
  restrictions: [{ subjectType: "project", subjectId: "*", actions: ["delete"] }],
  ...over,
});

describe("the rules a graph move carries", () => {
  it("none sent: nothing to apply", () => {
    assert.deepEqual(parseMovedRules(undefined), []);
    assert.deepEqual(parseMovedRules(null), []);
  });

  it("an item: its owner, published, shares and restrictions, as sent", () => {
    assert.deepEqual(parseMovedRules([item()]), [{
      kind: "concept", name: "Revenue", sourceId: "src-1", ownerId: A, published: true,
      shares: [{ subjectType: "role", subjectId: R, actions: ["view", "edit"] }],
      restrictions: [{ subjectType: "project", subjectId: "*", actions: ["delete"] }],
    }]);
  });

  it("a domain has no data source; no owner is kept as none", () => {
    const [d] = parseMovedRules([item({ kind: "domain", sourceId: undefined, ownerId: null, shares: [], restrictions: [] })]);
    assert.equal(d.sourceId, null);
    assert.equal(d.ownerId, null);
  });

  it("refuses what isn't a domain or concept, or has no name", () => {
    assert.throws(() => parseMovedRules([item({ kind: "dashboard" })]), /kind/);
    assert.throws(() => parseMovedRules([item({ name: " " })]), /name/);
    assert.throws(() => parseMovedRules("nope"), /list/);
  });

  it("refuses ids that aren't ids, unknown actions, and a share to the whole project (that's publishing)", () => {
    assert.throws(() => parseMovedRules([item({ ownerId: "bob" })]), /owner/);
    assert.throws(() => parseMovedRules([item({ shares: [{ subjectType: "user", subjectId: "x", actions: ["view"] }] })]), /id/);
    assert.throws(() => parseMovedRules([item({ shares: [{ subjectType: "role", subjectId: R, actions: ["fly"] }] })]), /actions/);
    assert.throws(() => parseMovedRules([item({ shares: [{ subjectType: "project", subjectId: "*", actions: ["view"] }] })]), /share/);
  });
});

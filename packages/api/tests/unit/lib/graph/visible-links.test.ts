import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { visibleLinks } from "../../../../src/routes/graph";

const edge = (parentId: number, child: { node?: number; concept?: number }) =>
  ({ parentId, childNodeId: child.node ?? null, childConceptId: child.concept ?? null });

describe("the graph page leaves out what the caller can't view", () => {
  const edges = [edge(1, { concept: 10 }), edge(1, { concept: 11 }), edge(2, { concept: 10 }), edge(1, { node: 5 }), edge(1, { node: 6 })];
  const terms = [{ nodeId: 1, term: "sales" }, { nodeId: 2, term: "hr" }];

  it("keeps links between items they see", () => {
    const out = visibleLinks(edges, terms, new Set([1, 2, 5, 6]), new Set([10, 11]));
    assert.equal(out.edges.length, 5);
    assert.equal(out.terms.length, 2);
  });

  it("drops a hidden domain's links and terms", () => {
    const out = visibleLinks(edges, terms, new Set([1, 5, 6]), new Set([10, 11]));
    assert.deepEqual(out.edges.map((e) => e.parentId), [1, 1, 1, 1]);
    assert.deepEqual(out.terms, [{ nodeId: 1, term: "sales" }]);
  });

  it("drops a link to a hidden concept, keeps the domain", () => {
    const out = visibleLinks(edges, terms, new Set([1, 2, 5, 6]), new Set([10]));
    assert.deepEqual(out.edges.filter((e) => e.childConceptId !== null).map((e) => e.childConceptId), [10, 10]);
  });

  it("drops a link to a part that isn't returned", () => {
    const out = visibleLinks(edges, terms, new Set([1, 2, 5]), new Set([10, 11]));
    assert.equal(out.edges.some((e) => e.childNodeId === 6), false);
  });
});

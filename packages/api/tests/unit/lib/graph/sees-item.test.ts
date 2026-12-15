import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { seesItem } from "../../../../src/routes/graph";

// Node 1 a domain they view, 2 a domain they don't, 3 a prompt part; concept 10 viewable, 11 not.
const kinds = new Map([[1, "domain"], [2, "domain"], [3, "part"]]);
const viewable = new Set(["domain:1", "concept:10"]);
const sees = (entity: string, id: number | null) => seesItem({ entity, id }, kinds, viewable);

describe("history, requests and releases show only what the caller sees", () => {
  it("a domain or concept they view", () => {
    assert.equal(sees("node", 1), true);
    assert.equal(sees("concept", 10), true);
  });

  it("not one they can't view (unpublished, not shared with them)", () => {
    assert.equal(sees("node", 2), false);
    assert.equal(sees("concept", 11), false);
  });

  it("a part that still exists", () => {
    assert.equal(sees("node", 3), true);
  });

  it("not a deleted item (only Admins see those)", () => {
    assert.equal(sees("node", 99), false);
    assert.equal(sees("concept", 99), false);
  });

  it("a proposal for a new item", () => {
    assert.equal(sees("concept", null), true);
  });

  it("nothing of an unknown kind", () => {
    assert.equal(sees("edge", 1), false);
  });
});

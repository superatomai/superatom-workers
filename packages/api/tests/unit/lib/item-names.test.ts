import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { nameKey, sameNameMessage } from "../../../src/lib/item-names";

describe("unique names per owner (1 Dec)", () => {
  it("compares names trimmed, with spaces collapsed, and case-insensitively", () => {
    assert.equal(nameKey("  Sales Q4 "), nameKey("sales q4"));
    assert.equal(nameKey("Sales   Q4"), nameKey("sales q4"));
    assert.notEqual(nameKey("Sales Q4"), nameKey("Sales Q5"));
  });

  it("says who already owns the name, and the kind of item", () => {
    assert.equal(sameNameMessage("dashboard", " Test ", "you"), 'You already own a dashboard called "Test" in this project. Pick another name.');
    assert.equal(sameNameMessage("chat_agent", "Bot", "they"), 'They already own a chat agent called "Bot" in this project. Rename one of them first.');
  });
});

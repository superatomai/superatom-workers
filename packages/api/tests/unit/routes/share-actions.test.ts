import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkedShareActions } from "../../../src/routes/permissions";
import { BUILTIN_ACTIONS } from "../../../src/lib/object-policy";

const MANAGER = [...BUILTIN_ACTIONS.manage];

describe("checkedShareActions: what a share may give", () => {
  it("keeps exactly the ticked actions, in a fixed order, without repeats", () => {
    assert.deepEqual(checkedShareActions(["edit", "view", "edit"], MANAGER), { ok: true, actions: ["view", "edit"] });
  });

  it("refuses a share without View", () => {
    assert.equal(checkedShareActions(["edit"], MANAGER).ok, false);
    assert.equal(checkedShareActions([], MANAGER).ok, false);
  });

  it("never shares transferring ownership, nor anything unknown", () => {
    assert.equal(checkedShareActions(["view", "handover"], [...BUILTIN_ACTIONS.owner]).ok, false);
    assert.equal(checkedShareActions(["view", "fly"], MANAGER).ok, false);
  });

  it("refuses giving an action the sharer does not have", () => {
    assert.equal(checkedShareActions(["view", "delete"], ["view", "share"]).ok, false);
    assert.deepEqual(checkedShareActions(["view", "share"], ["view", "share"]), { ok: true, actions: ["view", "share"] });
  });
});

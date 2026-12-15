import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { publishBlockedReason, splitSeen } from "../../../src/routes/graph";

type Row = { entity: string; id: number };
const draft = {
  added: [{ entity: "concept", id: 523 }, { entity: "concept", id: 524 }] as Row[],
  changed: [{ entity: "node", id: 7 }] as Row[],
  removed: [{ entity: "concept", id: 9 }] as Row[],
};

describe("publishing a draft with changes the caller can't see", () => {
  it("lists only what they see, and counts the rest", () => {
    const r = splitSeen(draft, (x) => x.id !== 523);
    assert.deepEqual(r.added, [{ entity: "concept", id: 524 }]);
    assert.equal(r.changed.length, 1);
    assert.equal(r.removed.length, 1);
    assert.equal(r.hidden, 1);
  });

  it("seeing everything: nothing hidden, and they may publish", () => {
    const r = splitSeen(draft, () => true);
    assert.equal(r.hidden, 0);
    assert.equal(publishBlockedReason(r.hidden), null);
  });

  it("any hidden change refuses the publish, saying who can", () => {
    assert.match(publishBlockedReason(1)!, /1 change in items you can't see/);
    assert.match(publishBlockedReason(3)!, /3 changes in items/);
    assert.match(publishBlockedReason(1)!, /project's owner, or the owner of those items/);
  });
});

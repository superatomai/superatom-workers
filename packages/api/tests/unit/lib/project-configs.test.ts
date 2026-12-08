import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { configsByProject } from "../../../src/lib/project-configs";

describe("configsByProject: the access configurations /auth/me sends", () => {
  it("one per project, each under its own project id", () => {
    const north = [{ prompt: "Only the north region" }];
    const south = [{ prompt: "Only the south region" }];
    assert.deepEqual(
      configsByProject([{ projectId: "p-1", config: north }, { projectId: "p-2", config: south }]),
      { "p-1": north, "p-2": south }
    );
  });

  it("null when the user has none", () => {
    assert.equal(configsByProject([]), null);
  });

  it("a project saved with no configuration is left out", () => {
    assert.deepEqual(configsByProject([{ projectId: "p-1", config: null }, { projectId: "p-2", config: [] }]), { "p-2": [] });
    assert.equal(configsByProject([{ projectId: "p-1", config: null }]), null);
  });
});

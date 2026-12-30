import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { platformOf, readPlatforms, shownOn } from "../../../src/lib/platforms";

describe("project platforms", () => {
  it("shows a project unless its config says false for that platform", () => {
    for (const config of [null, undefined, {}, { other: 1 }, { platforms: null }, { platforms: {} }, { platforms: { mobile: true } }, { platforms: { web: false } }]) {
      assert.equal(shownOn(config, "mobile"), true, JSON.stringify(config));
    }
    assert.equal(shownOn({ platforms: { web: true, mobile: false } }, "mobile"), false);
    assert.equal(shownOn({ platforms: { web: true, mobile: false } }, "web"), true);
    assert.equal(shownOn({ platforms: { web: false, mobile: false } }, undefined), true, "no platform asked: everything");
  });

  it("reads ?platform= and refuses an unknown one", () => {
    assert.deepEqual(platformOf(undefined), { ok: true });
    assert.deepEqual(platformOf("mobile"), { ok: true, platform: "mobile" });
    for (const bad of ["", "ios", "Mobile", "toString"]) assert.equal(platformOf(bad).ok, false, bad);
  });

  it("accepts only true or false for known platforms", () => {
    assert.deepEqual(readPlatforms({ mobile: false }), { mobile: false });
    for (const bad of [null, [], {}, "mobile", { ios: false }, { mobile: "false" }, { mobile: null }]) assert.equal(readPlatforms(bad), null, JSON.stringify(bad));
  });
});

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { notifyAccess } from "../../../src/lib/access/notify";

/** A BROADCASTER binding that records which DO was asked for which path. */
function broadcaster(fail = false) {
  const calls: { name: string; url: string; method?: string }[] = [];
  const env: any = {
    BROADCASTER: {
      idFromName: (name: string) => name,
      get: (name: string) => ({
        fetch: async (url: string, init?: RequestInit) => {
          if (fail) throw new Error("down");
          calls.push({ name, url, method: init?.method });
          return new Response("{}");
        },
      }),
    },
  };
  return { env, calls };
}

describe("notifyAccess: telling a project's engines its access changed", () => {
  it("posts /access-changed to the project's DO", async () => {
    const { env, calls } = broadcaster();
    await notifyAccess(env, "p1");
    assert.deepEqual(calls, [{ name: "p1", url: "https://do/access-changed?projectId=p1", method: "POST" }]);
  });

  it("does nothing without a project or a BROADCASTER", async () => {
    const { env, calls } = broadcaster();
    await notifyAccess(env, null);
    await notifyAccess({} as any, "p1");
    assert.equal(calls.length, 0);
  });

  it("never fails the change it follows when the DO is unreachable", async () => {
    const { env } = broadcaster(true);
    await assert.doesNotReject(notifyAccess(env, "p1"));
  });
});

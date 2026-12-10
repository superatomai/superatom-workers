import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { Hono } from "hono";
import projectSearch, { ID_START, containing } from "../../../src/superadmin/routes/project-search";

describe("project search", () => {
  it("matches the text literally: LIKE wildcards in it are escaped", () => {
    assert.equal(containing("install"), "%install%");
    assert.equal(containing("100%_a\\b"), "%100\\%\\_a\\\\b%");
  });

  it("the start of an ID: 8 characters or more of one, nothing else", () => {
    for (const ok of ["e65bce4f", "E65BCE4F-e37e", "e65bce4f-e37e-49de-8ffa-943fcb6c1bfb"]) assert.ok(ID_START.test(ok), ok);
    for (const no of ["e65bce4", "install-test", "e65bce4f%", "e65bce4f-e37e-49de-8ffa-943fcb6c1bfb0"]) assert.ok(!ID_START.test(no), no);
  });

  it("asks nothing for fewer than two characters", async () => {
    const app = new Hono<any>();
    app.use("*", async (c, next) => { c.set("db", new Proxy({}, { get() { throw new Error("no query expected"); } })); await next(); });
    app.route("/projects", projectSearch as any);
    for (const q of ["", "a", " b "]) {
      const res = await app.request(`/projects?q=${encodeURIComponent(q)}`);
      assert.deepEqual(await res.json(), { projects: [] });
    }
  });
});

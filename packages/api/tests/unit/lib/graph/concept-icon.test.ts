import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { MAX_SVG_ICON, parseConceptInput, parseIcon } from "../../../../src/lib/graph/validate";

const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M0 0h24v24H0z"/></svg>';

describe("a concept's icon", () => {
  it("takes an Iconify name", () => {
    assert.equal(parseIcon("mdi:file-chart"), "mdi:file-chart");
    assert.equal(parseIcon(" lucide:mail "), "lucide:mail");
  });

  it("takes SVG code", () => {
    assert.equal(parseIcon(SVG), SVG);
  });

  it("is none when empty", () => {
    assert.equal(parseIcon(undefined), null);
    assert.equal(parseIcon(null), null);
    assert.equal(parseIcon("  "), null);
  });

  it("refuses anything else", () => {
    for (const v of ["mail", "MDI:Mail", "https://x.test/a.svg", "<img src=x>", "<svg>", 3]) {
      assert.throws(() => parseIcon(v), `${String(v)} should be refused`);
    }
  });

  it("refuses an SVG over the limit", () => {
    const big = `<svg>${"a".repeat(MAX_SVG_ICON)}</svg>`;
    assert.throws(() => parseIcon(big));
  });

  it("is kept on update when left out", () => {
    const base = parseConceptInput({ name: "Summary", body: "b", icon: "mdi:mail" });
    assert.equal(parseConceptInput({ body: "new" }, base).icon, "mdi:mail");
    assert.equal(parseConceptInput({ icon: null }, base).icon, null);
  });
});

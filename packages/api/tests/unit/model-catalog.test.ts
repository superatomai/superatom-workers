import { describe, it, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { lineOf, modelCatalog, resetCatalogCache, trimCatalog } from "../../src/lib/model-catalog";

const m = (id: string, prompt = "0.000002", completion = "0.00001") => ({ id, name: `Vendor: ${id.split("/")[1]}`, pricing: { prompt, completion } });
const ids = (x: ReturnType<typeof trimCatalog>) => x.map((e) => e.id);

describe("which models are offered", () => {
  it("keeps the latest two versions of each line, newest first", () => {
    const out = trimCatalog([
      m("openai/gpt-5.6-luna"), m("openai/gpt-6-luna"), m("openai/gpt-5.5-luna"),
      m("openai/gpt-6.2-sol"), m("openai/gpt-6-sol"), m("openai/gpt-6.1-sol"),
      m("anthropic/claude-opus-4.7"), m("anthropic/claude-opus-5"), m("anthropic/claude-opus-5.5"),
    ]);
    assert.deepEqual(ids(out), [
      "anthropic/claude-opus-5.5", "anthropic/claude-opus-5",
      "openai/gpt-6-luna", "openai/gpt-5.6-luna",
      "openai/gpt-6.2-sol", "openai/gpt-6.1-sol",
    ]);
  });

  it("compares versions as numbers, not text (5.10 is after 5.9)", () => {
    assert.deepEqual(ids(trimCatalog([m("anthropic/claude-sonnet-5.9"), m("anthropic/claude-sonnet-5.10"), m("anthropic/claude-sonnet-5.2")])),
      ["anthropic/claude-sonnet-5.10", "anthropic/claude-sonnet-5.9"]);
  });

  it("keeps a pro or mini of a line apart from the line itself", () => {
    assert.deepEqual(ids(trimCatalog([m("openai/gpt-6-luna"), m("openai/gpt-6-luna-pro"), m("openai/gpt-5.4-mini")])).sort(),
      ["openai/gpt-5.4-mini", "openai/gpt-6-luna", "openai/gpt-6-luna-pro"]);
  });

  it("leaves out other vendors, variants, dated copies, image, audio and code-only models", () => {
    assert.deepEqual(trimCatalog([
      m("meta-llama/llama-4-70b"), m("openai/gpt-6-luna:batch"), m("openai/gpt-4o-2024-08-06"), m("openai/gpt-5.4-image-2"),
      m("openai/gpt-audio"), m("openai/gpt-5.1-codex"), m("deepseek/deepseek-v4-flash-0731"), m("deepseek/deepseek-chat"),
      m("google/gemini-3-pro-image"), m("openai/gpt-oss-120b"),
    ]), []);
  });

  it("says what it costs per million tokens, when OpenRouter says", () => {
    const [a] = trimCatalog([m("openai/gpt-6-luna", "0.0000001", "0.0000005")]);
    assert.equal(a.price, "$0.1 in / $0.5 out per million tokens");
    assert.equal(trimCatalog([m("openai/gpt-6-luna", "-1", "-1")])[0].price, null);
    assert.equal(a.label, "gpt-6-luna");
  });

  it("reads a name's line and version", () => {
    assert.deepEqual(lineOf("openai", "gpt-6.2-sol"), { line: "gpt-sol", version: [6, 2] });
    assert.deepEqual(lineOf("deepseek", "deepseek-v4.1-flash"), { line: "deepseek-flash", version: [4, 1] });
    assert.deepEqual(lineOf("google", "gemini-3.1-pro-preview"), { line: "gemini-pro", version: [3, 1] });
    assert.equal(lineOf("deepseek", "deepseek-chat"), null);
  });
});

describe("the list from OpenRouter", () => {
  beforeEach(resetCatalogCache);
  const answer = (models: unknown[], status = 200) => (async () => new Response(JSON.stringify({ data: models }), { status })) as typeof fetch;

  it("is kept for an hour, and the last one is served when OpenRouter fails", async () => {
    let calls = 0;
    const f = (async () => { calls++; return new Response(JSON.stringify({ data: [m("openai/gpt-6-luna")] })); }) as typeof fetch;
    const t0 = 1_000_000;
    assert.equal((await modelCatalog(f, t0)).length, 1);
    await modelCatalog(f, t0 + 59 * 60_000);
    assert.equal(calls, 1);
    const down = answer([], 500);
    assert.equal((await modelCatalog(down, t0 + 61 * 60_000)).length, 1);
  });

  it("fails when there is nothing to serve", async () => {
    await assert.rejects(modelCatalog(answer([], 503)));
  });
});

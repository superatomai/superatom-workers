import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  challengeOf, expiryFrom, hashKey, isChallenge, isLoopbackRedirect, isState, isVerifier, keyName, looksLikeKey, newKey, openCode, sameText, signCode,
  KEY_TTL_DAYS, type CodeClaims,
} from "./cli-keys";

const SECRET = "x".repeat(40);
const U = "6f1c2b7e-3a44-4d5e-9d36-0a1b2c3d4e5f";
const J = "0b9a8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d";
const verifier = "v".repeat(43);

describe("keys", () => {
  it("are 256 random bits behind a sak_ prefix, and recognised by shape", () => {
    const { key, prefix } = newKey();
    assert.match(key, /^sak_[A-Za-z0-9_-]{43}$/);
    assert.equal(prefix, key.slice(0, 12));
    assert.ok(looksLikeKey(key));
    assert.notEqual(newKey().key, key);
    for (const bad of ["", "sak_", "sak_short", `sak_${"a".repeat(44)}`, `xyz_${"a".repeat(43)}`, `sak_${"a".repeat(42)}!`]) assert.ok(!looksLikeKey(bad), bad);
  });
  it("are stored as a SHA-256 in hex, the same every time", async () => {
    const h = await hashKey("sak_" + "a".repeat(43));
    assert.match(h, /^[0-9a-f]{64}$/);
    assert.equal(h, await hashKey("sak_" + "a".repeat(43)));
    assert.notEqual(h, await hashKey("sak_" + "b".repeat(43)));
  });
  it("expire 90 days after they are made", () => {
    assert.equal(KEY_TTL_DAYS, 90);
    assert.equal(expiryFrom(new Date("2026-12-02T00:00:00Z")).toISOString(), "2027-03-02T00:00:00.000Z");
  });
});

describe("the sign-in address", () => {
  it("is exactly the tool's own loopback callback", () => {
    assert.ok(isLoopbackRedirect("http://127.0.0.1:53211/callback"));
    for (const bad of [
      "http://localhost:53211/callback", "https://127.0.0.1:53211/callback", "http://127.0.0.1/callback", "http://127.0.0.1:80/callback",
      "http://127.0.0.1:53211/other", "http://127.0.0.1:53211/callback?x=1", "http://127.0.0.1:53211/callback#a", "http://user@127.0.0.1:53211/callback",
      "http://127.0.0.1:053211/callback", "http://evil.test/callback", "http://127.0.0.1.evil.test:53211/callback", "javascript:alert(1)", "", 5, null,
    ]) assert.ok(!isLoopbackRedirect(bad), String(bad));
  });
  it("takes only well-formed challenge, verifier and state", () => {
    assert.ok(isChallenge("a".repeat(43)) && !isChallenge("a".repeat(42)) && !isChallenge("a".repeat(43) + "="));
    assert.ok(isVerifier("a".repeat(43)) && isVerifier("a".repeat(128)) && !isVerifier("a".repeat(42)) && !isVerifier("a".repeat(129)) && !isVerifier("a b".repeat(20)));
    assert.ok(isState("s".repeat(16)) && !isState("s".repeat(15)) && !isState("s".repeat(129)) && !isState("a b c d e f g h i j k l"));
  });
  it("names a key with printable text only", () => {
    assert.equal(keyName("  sa on Gopi's laptop  "), "sa on Gopi's laptop");
    assert.equal(keyName("tab\there\u0007"), "tabhere");
    assert.equal(keyName(""), "sa");
    assert.equal(keyName(undefined), "sa");
    assert.equal(keyName("x".repeat(200)).length, 80);
  });
});

describe("a one-time code", () => {
  const now = 1_800_000_000;
  const claims = async (over: Partial<CodeClaims> = {}): Promise<CodeClaims> => ({ u: U, c: await challengeOf(verifier), j: J, x: now + 60, n: "sa", ...over });
  it("is read back as it was signed", async () => {
    const code = await signCode(SECRET, await claims());
    assert.match(code, /^v1\.[\w-]+\.[\w-]+$/);
    assert.deepEqual(await openCode(SECRET, code, now), await claims());
  });
  it("is refused once expired, changed, signed by another secret, or malformed", async () => {
    const code = await signCode(SECRET, await claims());
    assert.equal(await openCode(SECRET, code, now + 60), null, "at its expiry");
    assert.equal(await openCode(SECRET, code, now + 3600), null);
    assert.equal(await openCode("y".repeat(40), code, now), null);
    const [v, p, s] = code.split(".");
    const forged = Buffer.from(JSON.stringify({ ...(await claims()), u: "11111111-1111-4111-8111-111111111111" })).toString("base64url");
    assert.equal(await openCode(SECRET, `${v}.${forged}.${s}`, now), null, "a payload swapped under the same signature");
    for (const bad of ["", "v1", `v2.${p}.${s}`, `${v}.${p}`, `${v}.${p}.${s}.x`, `${v}.${p}.!!`, 42, null, undefined, "x".repeat(2000)]) assert.equal(await openCode(SECRET, bad, now), null, String(bad));
  });
  it("is refused when its contents are not what a code holds", async () => {
    for (const over of [{ u: "not-a-uuid" }, { c: "short" }, { j: "no" }, { x: "soon" as unknown as number }, { n: 5 as unknown as string }]) {
      assert.equal(await openCode(SECRET, await signCode(SECRET, await claims(over as Partial<CodeClaims>)), now), null, JSON.stringify(over));
    }
  });
  it("belongs to the verifier it was made for", async () => {
    const code = await openCode(SECRET, await signCode(SECRET, await claims()), now);
    assert.ok(code && sameText(await challengeOf(verifier), code.c));
    assert.ok(!sameText(await challengeOf("w".repeat(43)), code!.c));
    assert.equal(await challengeOf("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "the RFC 7636 example");
  });
});

describe("sameText", () => {
  it("compares whole strings", () => {
    assert.ok(sameText("abc", "abc") && !sameText("abc", "abd") && !sameText("abc", "ab") && sameText("", ""));
  });
});

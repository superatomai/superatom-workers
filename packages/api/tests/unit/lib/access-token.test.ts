import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { decodeJwt } from "jose";
import { mintAccessToken } from "../../../src/lib/access-token";

// A KV namespace holding one org secret, as JWT_SECRETS would.
const kv = { get: async () => "a".repeat(64) } as unknown as KVNamespace;

describe("the access token", () => {
  it("carries only who the user is and their session: never a role or permissions (1 Dec)", async () => {
    const claims = decodeJwt(await mintAccessToken({ id: "u-1", orgId: "org-1", role: "org_admin" }, kv, "s-1"));
    assert.equal(claims.userId, "u-1");
    assert.equal(claims.orgId, "org-1");
    assert.equal(claims.sid, "s-1");
    for (const k of ["role", "roles", "permissions", "orgRole"]) assert.equal(k in claims, false, `token carries ${k}`);
  });
});

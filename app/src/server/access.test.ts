// The app's only gate is this check, so each way a token can be wrong is a case.

import assert from "node:assert/strict";
import { test } from "node:test";
import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair } from "jose";
import { verifier } from "./access.ts";

const team = "benchshed";
const audience = "findings-aud";
const issuer = `https://${team}.cloudflareaccess.com`;

// Cloudflare Access signs with RS256.
const ours = await generateKeyPair("RS256");
const theirs = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(ours.publicKey)), kid: "lab", alg: "RS256" };
const verify = verifier({ team, audience }, createLocalJWKSet({ keys: [jwk] }));

async function token(
  { iss = issuer, aud = audience, exp = "1h" } = {},
  key = ours.privateKey,
): Promise<string> {
  return new SignJWT({ email: "guest@example.com" })
    .setProtectedHeader({ alg: "RS256", kid: "lab" })
    .setIssuer(iss)
    .setAudience(aud)
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(key);
}

test("a valid token gives its email", async () => {
  assert.equal(await verify(await token()), "guest@example.com");
});

test("no token is refused", async () => {
  assert.equal(await verify(undefined), null);
});

test("a token for another Access application is refused", async () => {
  assert.equal(await verify(await token({ aud: "precogly-aud" })), null);
});

test("a token from another team is refused", async () => {
  assert.equal(await verify(await token({ iss: "https://other.cloudflareaccess.com" })), null);
});

test("an expired token is refused", async () => {
  assert.equal(await verify(await token({ exp: "-1m" })), null);
});

test("a token signed by another key is refused", async () => {
  assert.equal(await verify(await token({}, theirs.privateKey)), null);
});

test("an unsigned token is refused", async () => {
  const payload = (await token()).split(".")[1];
  const none = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url");
  assert.equal(await verify(`${none}.${payload}.`), null);
});

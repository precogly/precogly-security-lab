// Verifies the JWT Cloudflare Access signs for every request it lets through.
//
// cloudflared is the only path to the app today, because the app listens on
// 127.0.0.1. Checking the token anyway means a second path, such as a port
// published by mistake, cannot claim an identity by sending a header.

import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";

export interface AccessConfig {
  /** The Zero Trust team, the `<team>` in `<team>.cloudflareaccess.com`. */
  team: string;
  /** The findings application's AUD tag, from Terraform. */
  audience: string;
}

export type Verify = (token: string | undefined) => Promise<string | null>;

/**
 * Returns a function giving the signed-in email for a valid token, else null.
 * `keys` defaults to the team's published signing keys; tests pass their own.
 */
export function verifier(
  { team, audience }: AccessConfig,
  keys?: JWTVerifyGetKey,
): Verify {
  const issuer = `https://${team}.cloudflareaccess.com`;
  // jose caches the key set and refetches it when a token names an unknown
  // key, which is how Cloudflare's key rotation reaches the app.
  const signingKeys =
    keys ?? createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`));
  return async (token) => {
    if (!token) return null;
    try {
      // Access sets `nbf` to the second it issues the token, so a box clock a
      // second slow refused fresh logins. A minute is arbitrary; the cost is a
      // minute's grace past `exp`, against Access's 24-hour session.
      const { payload } = await jwtVerify(token, signingKeys, {
        issuer,
        audience,
        clockTolerance: 60,
      });
      return typeof payload.email === "string" ? payload.email : null;
    } catch (err) {
      // A bad token and an unreachable key endpoint both refuse the request;
      // the log line tells an attack from an outage.
      console.warn("access: token refused:", err instanceof Error ? err.message : err);
      return null;
    }
  };
}

import { create, verify, getNumericDate } from "djwt";
import type { JWTAccessPayload, JWTRefreshPayload } from "../types/JWTPayload.ts";

const textEncoder = new TextEncoder();
const accessSecretKey = await crypto.subtle.importKey(
  "raw",
  textEncoder.encode("some-secretkey"),
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign", "verify"]
);

const refreshSecretKey = await crypto.subtle.importKey(
  "raw",
  textEncoder.encode('some-secretkey'),
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign", "verify"]
);

export async function generateAccessToken(userId: string, name: string): Promise<string> {
  const payload: JWTAccessPayload = {
    sub: userId,
    name: name,
    iat: getNumericDate(new Date()),
    exp: getNumericDate(new Date(Date.now() + 15 * 60 * 1000)), // 15 minutes
    type: 'access'
  };

  return await create({ alg: "HS256", typ: "JWT" }, payload, accessSecretKey);
}

export async function generateRefreshToken(
  userId: string,
  sessionId: string
): Promise<{ token: string; jti: string }> {
  const jti = crypto.randomUUID();

  const payload: JWTRefreshPayload = {
    sub: userId,
    sessionId: sessionId,
    iat: getNumericDate(new Date()),
    exp: getNumericDate(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)), // 7 days
    type: 'refresh',
    jti: jti
  };

  const token = await create({ alg: "HS256", typ: "JWT" }, payload, refreshSecretKey);

  return { token, jti };
}

/**
 * Verify and decode an access token
 */
export async function verifyAccessToken(token: string): Promise<JWTAccessPayload | null> {
  try {
    const payload = await verify(token, accessSecretKey);

    // Type check
    if (payload.type !== 'access') {
      return null;
    }

    return payload as JWTAccessPayload;
  } catch (_error) {
    return null;
  }
}

/**
 * Verify and decode a refresh token
 */
export async function verifyRefreshToken(token: string): Promise<JWTRefreshPayload | null> {
  try {
    const payload = await verify(token, refreshSecretKey);

    // Type check
    if (payload.type !== 'refresh') {
      return null;
    }

    return payload as JWTRefreshPayload;
  } catch (_error) {
    return null;
  }
}

export function extractTokenFromHeader(authHeader: string): string | null {
  const parts = authHeader.split(' ');

  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return null;
  }

  return parts[1];
}

export async function hashTokenSync(token: string): Promise<string> {
  const hash = await crypto.subtle.digest("SHA-256", textEncoder.encode(token));
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

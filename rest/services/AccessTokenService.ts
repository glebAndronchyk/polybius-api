import {Polybius} from "../lib/Polybius.ts";
import {encodingAlphabet} from "../singletones/encodingAlphabet.ts";

const TOKEN_TYPE_IDENTIFIER = "POL";
const ACCESS_SECRET_KEY = "access_secret_key";
const TOKEN_ENTRY_SEPARATOR = "-sep-";

function getToken(userId: string, name: string) {
  const now = Date.now();

  return `${TOKEN_TYPE_IDENTIFIER}${TOKEN_ENTRY_SEPARATOR}${ACCESS_SECRET_KEY}${TOKEN_ENTRY_SEPARATOR}${userId}${TOKEN_ENTRY_SEPARATOR}${name}${TOKEN_ENTRY_SEPARATOR}${now}`
}

export function generateAccessToken(userId: string, name: string): string {
  const p = new Polybius(ACCESS_SECRET_KEY, encodingAlphabet.alphabet);
  return p.encode(getToken(userId, name));
}

export function verifyAccessToken(token: string):  { userId: string, name: string } | null {
  const p = new Polybius(ACCESS_SECRET_KEY, encodingAlphabet.alphabet);

  const decodedToken = p.decode(token);

  const entries = decodedToken.split(TOKEN_ENTRY_SEPARATOR);
  const type = entries[0];
  const secret = entries[1];
  const userId = entries[2];
  const name = entries[3];
  const date = entries[4];

  if (entries.length === 0
    || secret !== ACCESS_SECRET_KEY
      || type !== TOKEN_TYPE_IDENTIFIER
      || !userId || !name || !date
  ) return null;

  return {
    userId,
    name,
  }
}

export function extractTokenFromHeader(authHeader: string): string | null {
  const parts = authHeader.split(' ');

  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return null;
  }

  return parts[1];
}
import { Request } from "npm:express@5.2.1";

export interface JWTAccessPayload {
  sub: string;      // User ID
  name: string;     // Username
  iat: number;      // Issued at
  exp: number;      // Expiration
  type: 'access';
}

export interface JWTRefreshPayload {
  sub: string;      // User ID
  sessionId: string;
  iat: number;
  exp: number;
  type: 'refresh';
  jti: string;      // JWT ID for tracking
}

export interface AuthenticatedRequest extends Request {
  user?: {
    id: string;
    name: string;
  }
}

import { Response, NextFunction } from "npm:express@5.2.1";
import type { AuthenticatedRequest } from "../types/JWTPayload.ts";
import * as AccessTokenService from "../services/AccessTokenService.ts";

export async function authMiddleware(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({ error: "Authorization header missing" });
    }

    const token = AccessTokenService.extractTokenFromHeader(authHeader);

    if (!token) {
      return res.status(401).json({ error: "Invalid authorization format. Use: Bearer <token>" });
    }

    const payload = AccessTokenService.verifyAccessToken(token);

    if (!payload) {
      return res.status(401).json({ error: "Invalid or expired token" });
    }

    req.user = {
      id: payload.userId,
      name: payload.name
    };

    next();
  } catch (error) {
    console.error("JWT auth middleware error:", error);
    return res.status(500).json({ error: "Authentication error" });
  }
}

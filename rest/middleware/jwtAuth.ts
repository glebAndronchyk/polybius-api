import { Response, NextFunction } from "npm:express@5.2.1";
import type { AuthenticatedRequest } from "../types/JWTPayload.ts";
import { extractTokenFromHeader, verifyAccessToken } from "../services/JWTService.ts";

/**
 * Middleware to verify JWT access token
 * Requires valid Bearer token in Authorization header
 * Attaches user info to req.user on success
 */
export async function jwtAuthMiddleware(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
) {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader) {
      return res.status(401).json({ error: "Authorization header missing" });
    }

    const token = extractTokenFromHeader(authHeader);

    if (!token) {
      return res.status(401).json({ error: "Invalid authorization format. Use: Bearer <token>" });
    }

    const payload = await verifyAccessToken(token);

    if (!payload) {
      return res.status(401).json({ error: "Invalid or expired token" });
    }

    // Attach user to request for downstream handlers
    req.user = {
      id: payload.sub,
      name: payload.name
    };

    next();
  } catch (error) {
    console.error("JWT auth middleware error:", error);
    return res.status(500).json({ error: "Authentication error" });
  }
}

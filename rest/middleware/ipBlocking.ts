import { Request, Response, NextFunction } from "npm:express@5.2.1";
import type { BlacklistEntity } from "../types/BlacklistEntity.ts";

/**
 * Middleware to check if client IP is blacklisted
 * Blocks requests from blacklisted IPs with 403 Forbidden
 */
export async function ipBlockingMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
) {
  try {
    const clientIp = req.socket.remoteAddress;

    if (!clientIp) {
      return res.status(400).json({ error: "Unable to determine client IP" });
    }

    // Check blacklist
    const blackList = await Deno.readTextFile('./storage/blacklist.json');
    const jsonBlackList = JSON.parse(blackList) as Array<BlacklistEntity>;

    const isBlocked = jsonBlackList.some(entry => entry.ip === clientIp);

    if (isBlocked) {
      return res.status(403).json({ error: "IP blocked due to security violations" });
    }

    next();
  } catch (error) {
    console.error("IP blocking middleware error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}

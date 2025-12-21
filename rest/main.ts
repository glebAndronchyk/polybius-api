import express,  { type Request, type Response } from "express";
import crypto from "node:crypto";
import {RegistrationPayload} from "./types/RegistrationPayload.ts";
import {Alphabet, Polybius} from "./lib/Polybius.ts";
import {AuthSession} from "./types/AuthSession.ts";
import {BlacklistEntity} from "./types/BlacklistEntity.ts";
import type { AuthenticatedRequest } from "./types/JWTPayload.ts";
import { ipBlockingMiddleware } from "./middleware/ipBlocking.ts";
import { jwtAuthMiddleware } from "./middleware/jwtAuth.ts";
import { validate } from "./middleware/validate.ts";
import {
  RegisterSchema,
  LoginSchema,
  RefreshTokenSchema,
  SaveDataSchema,
  LogoutSchema
} from "./validation/schemas.ts";
import * as JWTService from "./services/JWTService.ts";

const app = express();

app.use(express.json());
app.use(ipBlockingMiddleware);

class IncorrectPasswordError extends Error {}

class AuthRepository {
  async createSession() {
    const sessionId = crypto.randomUUID();
    const sessions = await Deno.readTextFile('./storage/authSessions.json');
    const jsonSessions = JSON.parse(sessions) as Array<AuthSession>;

    await Deno.writeTextFile('./storage/authSessions.json', JSON.stringify([...jsonSessions, { id: sessionId, password_retries: 0 }]));

    return {
      id: sessionId,
    }
  }

  async blockIp(ip: string) {
    const blackList = await Deno.readTextFile('./storage/blacklist.json');
    const jsonBlackList = JSON.parse(blackList) as Array<BlacklistEntity>;

    await Deno.writeTextFile('./storage/blacklist.json', JSON.stringify([...jsonBlackList, { ip }]));
  }

  async isAllowed(ip: string) {
    const blackList = await Deno.readTextFile('./storage/blacklist.json');
    const jsonBlackList = JSON.parse(blackList) as Array<BlacklistEntity>;

    const isAllowed = jsonBlackList.every(entry => entry.ip !== ip);

    return { isAllowed }
  }

  async updateSessionRetriesCount(sessionId: string, count: number) {
    const sessions = await Deno.readTextFile('./storage/authSessions.json');
    const jsonSessions = JSON.parse(sessions) as Array<AuthSession>;

    const session = jsonSessions.find((session) => session.id === sessionId);

    if (!session) {
      throw new Error("Session does not exist");
    }

    session.password_retries = count

    await Deno.writeTextFile('./storage/authSessions.json', JSON.stringify(jsonSessions));

    return {
      attemptsLeft: session.password_retries
    }
  }

  async getSession(sessionId: string): Promise<AuthSession> {
    const sessions = await Deno.readTextFile('./storage/authSessions.json');
    const jsonSessions = JSON.parse(sessions) as Array<AuthSession>;

    const session = jsonSessions.find((session) => session.id === sessionId);

    if (!session) {
      throw new Error(`Session ${sessionId} not found`);
    }

    return session
  }

  async register(obj: RegistrationPayload) {
    const hashedPassword = crypto.hash("sha256", obj.password);
    const users = await Deno.readTextFile('./storage/users.json');
    const jsonUsers = JSON.parse(users) as Array<any>;
    const id = crypto.randomUUID();

    await Deno.writeTextFile('./storage/users.json', JSON.stringify([...jsonUsers, {
      id: id,
      name: obj.name,
      password_hash: hashedPassword,
    }]));

    return id;
  }

  async login(obj: RegistrationPayload) {
    const hashedPassword = crypto.hash("sha256", obj.password);
    const users = await Deno.readTextFile('./storage/users.json');
    const jsonUsers = JSON.parse(users) as Array<any>;

    const user = jsonUsers.find(user => user.name === obj.name);

    if (!user) {
      throw new Error(`Invalid user.`);
    }

    if (user.password_hash !== hashedPassword) {
      throw new IncorrectPasswordError(`Invalid password`);
    }

    return {
      user,
    }
  }

  private async getSessions(): Promise<Array<AuthSession>> {
    const sessions = await Deno.readTextFile('./storage/authSessions.json');
    return JSON.parse(sessions) as Array<AuthSession>;
  }

  private async saveSessions(sessions: Array<AuthSession>): Promise<void> {
    await Deno.writeTextFile('./storage/authSessions.json', JSON.stringify(sessions));
  }

  async storeRefreshToken(
    sessionId: string,
    userId: string,
    tokenHash: string,
    expiry: number
  ): Promise<void> {
    const sessions = await this.getSessions();
    const session = sessions.find(s => s.id === sessionId);

    if (!session) {
      throw new Error("Session not found");
    }

    session.userId = userId;
    session.refreshTokenHash = tokenHash;
    session.refreshTokenExpiry = expiry;
    session.status = 'authenticated';

    await this.saveSessions(sessions);
  }

  async validateRefreshToken(
    tokenHash: string
  ): Promise<{ userId: string; sessionId: string } | null> {
    const sessions = await this.getSessions();
    const session = sessions.find(s =>
      s.refreshTokenHash === tokenHash &&
      s.refreshTokenExpiry !== undefined &&
      s.refreshTokenExpiry > Date.now() &&
      s.status === 'authenticated'
    );

    if (!session || !session.userId) {
      return null;
    }

    return { userId: session.userId, sessionId: session.id };
  }

  async revokeRefreshToken(sessionId: string): Promise<void> {
    const sessions = await this.getSessions();
    const session = sessions.find(s => s.id === sessionId);

    if (session) {
      session.refreshTokenHash = undefined;
      session.status = 'expired';
      await this.saveSessions(sessions);
    }
  }

  async revokeAllUserTokens(userId: string): Promise<void> {
    const sessions = await this.getSessions();
    const userSessions = sessions.filter(s => s.userId === userId);

    userSessions.forEach(session => {
      session.refreshTokenHash = undefined;
      session.status = 'expired';
    });

    await this.saveSessions(sessions);
  }
}

class DataRepository {
  private allowedCharsAlphabet: Alphabet = new Alphabet(65, 26, [], [74])

  async getData(keyword: string, recordId: string) {
    const records = await Deno.readTextFile('./storage/data.json');
    const jsonRecords = JSON.parse(records) as Array<any>;

    const record = jsonRecords.find(record => record.id === recordId);

    if (!record) {
      return {
        error: "Record not found",
      }
    }

    return {
      id: record.id,
      data: this.deobfuscate(record.data, new Polybius(keyword, this.allowedCharsAlphabet.alphabet))
    }
  }

  async saveData(keyword: string, data: object) {
    const encoder = new Polybius(keyword, this.allowedCharsAlphabet.alphabet)
    const recordId = crypto.randomUUID();
    const records = await Deno.readTextFile('./storage/data.json');
    const jsonRecords = JSON.parse(records) as Array<any>;

    const obfuscatedData = this.obfuscate(data, encoder);

    await Deno.writeTextFile('./storage/data.json', JSON.stringify([...jsonRecords, { id: recordId, data: obfuscatedData }]));

    return { id: recordId }
  }

  obfuscate(data: object | string, encoder: Polybius): object | string {
    if (typeof data === "string") {
      return encoder.encode(data);
    }

    return Object.entries(data).reduce((acc, [key, value]) => {
      if (Array.isArray(value)) {
        acc[encoder.encode(key)] = value.map(x => this.obfuscate(x, encoder));
        return acc;
      }

      if (typeof value === 'object') {
        acc[encoder.encode(key)] = this.obfuscate(value, encoder) as never;
        return acc;
      }

      acc[encoder.encode(key)] = encoder.encode(value);
      return acc;
    }, {} as Record<string, any>);
  }

  deobfuscate(data: object | string, encoder: Polybius): object | string {
    if (typeof data === "string") {
      return encoder.decode(data);
    }

    return Object.entries(data).reduce((acc, [key, value]) => {
      if (Array.isArray(value)) {
        acc[encoder.decode(key)] = value.map(x => this.deobfuscate(x, encoder));
        return acc;
      }

      if (typeof value === 'object') {
        acc[encoder.decode(key)] = this.deobfuscate(value, encoder) as never;
        return acc;
      }

      acc[encoder.decode(key)] = encoder.decode(value);

      return acc;
    }, {} as Record<string, any>);
  }
}

const authRepository = new AuthRepository();
const dataRepository = new DataRepository();

app.post('/register', validate(RegisterSchema), async (req: Request<any, any, RegistrationPayload>, res: Response) => {
  const newUserId = await authRepository.register({
    name: req.body.name,
    password: req.body.password
  })

  res.json({
    id: newUserId,
  })
})

app.post('/login', validate(LoginSchema), async (req: Request<any, any, RegistrationPayload & {sessionId: string}>, res: Response) => {
  try {
    const { name, password, sessionId } = req.body;
    const session = await authRepository.getSession(sessionId);

    if (session.password_retries >= 3) {
      await authRepository.blockIp(req.socket.remoteAddress!);
      return res.status(403).json({ error: "Too many attempts. IP blocked" });
    }

    const loginResult = await authRepository.login({ name, password });
    const accessToken = await JWTService.generateAccessToken(loginResult.user.id, loginResult.user.name);
    const { token: refreshToken } = await JWTService.generateRefreshToken(loginResult.user.id, sessionId);
    const refreshTokenHash = await JWTService.hashTokenSync(refreshToken);
    const refreshExpiry = Date.now() + (7 * 24 * 60 * 60 * 1000);
    await authRepository.storeRefreshToken(sessionId, loginResult.user.id, refreshTokenHash, refreshExpiry);

    res.json({
      user: {
        id: loginResult.user.id,
        name: loginResult.user.name
      },
      accessToken,
      refreshToken,
      expiresIn: 900,
      tokenType: "Bearer"
    });
  } catch (err) {
    if (err instanceof IncorrectPasswordError) {
      const session = await authRepository.getSession(req.body.sessionId);
      await authRepository.updateSessionRetriesCount(req.body.sessionId, session.password_retries + 1);
      return res.status(401).json({ error: "Invalid credentials" });
    }
    throw err;
  }
})

app.post('/refresh-token', validate(RefreshTokenSchema), async (req: Request, res: Response) => {
  try {
    const { refreshToken } = req.body;
    const payload = await JWTService.verifyRefreshToken(refreshToken);

    if (!payload) {
      return res.status(401).json({ error: "Invalid or expired refresh token" });
    }

    const tokenHash = await JWTService.hashTokenSync(refreshToken);
    const validation = await authRepository.validateRefreshToken(tokenHash);

    if (!validation) {
      return res.status(401).json({ error: "Refresh token revoked or expired" });
    }

    const users = JSON.parse(await Deno.readTextFile('./storage/users.json'));
    const user = users.find((u: any) => u.id === validation.userId);

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    const newAccessToken = await JWTService.generateAccessToken(user.id, user.name);

    res.json({
      accessToken: newAccessToken,
      expiresIn: 900,
      tokenType: "Bearer"
    });
  } catch (error) {
    console.error("Refresh token error:", error);
    return res.status(500).json({ error: "Token refresh failed" });
  }
})

app.post('/logout', jwtAuthMiddleware, validate(LogoutSchema), async (req: AuthenticatedRequest, res: Response) => {
  try {
    const { refreshToken } = req.body;

    if (refreshToken) {
      const payload = await JWTService.verifyRefreshToken(refreshToken);
      if (payload) {
        await authRepository.revokeRefreshToken(payload.sessionId);
      }
    } else {
      await authRepository.revokeAllUserTokens(req.user!.id);
    }

    res.json({ message: "Logged out successfully" });
  } catch (error) {
    console.error("Logout error:", error);
    return res.status(500).json({ error: "Logout failed" });
  }
})

app.post('/save-data', jwtAuthMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const { keyword, data } = req.body;
    const result = await dataRepository.saveData(keyword, data);
    res.json(result);
  } catch (error) {
    console.error("Save data error:", error);
    return res.status(500).json({ error: "Failed to save data" });
  }
})

app.post('/get-data', jwtAuthMiddleware, async (req: AuthenticatedRequest, res: Response) => {
  try {
    const { keyword, recordId } = req.body;
    const result = await dataRepository.getData(keyword, recordId);
    res.json(result);
  } catch (error) {
    console.error("Get data error:", error);
    return res.status(500).json({ error: "Failed to retrieve data" });
  }
})

app.post('/create-session', async (req: Request, res: Response) => {
  try {
    const session = await authRepository.createSession();
    res.json(session);
  } catch (error) {
    console.error("Create session error:", error);
    return res.status(500).json({ error: "Failed to create session" });
  }
})

app.listen(3000, () => {
  console.log("Server started on port 3000");
})


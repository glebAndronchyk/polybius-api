import express,  { type Request, type Response } from "express";
import crypto from "node:crypto";
import {RegistrationPayload} from "./types/RegistrationPayload.ts";
import {DataSaveAction} from "./types/DataSaveAction.ts";
import {Alphabet, Polybius} from "./lib/Polybius.ts";
import {AuthSession} from "./types/AuthSession.ts";
import {BlacklistEntity} from "./types/BlacklistEntity.ts";

const app = express();

app.use(express.json());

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

app.post('/register', async (req: Request<any, any, RegistrationPayload>, res: Response) => {
  const isAllowed = await authRepository.isAllowed(req.socket.remoteAddress!);

  if (!isAllowed) {
    return res.status(403).send({
      error: "You are blocked",
    })
  }

  const newUserId = authRepository.register({
    name: req.body.name,
    password: req.body.password
  })

  res.send({
    status: "success",
    id: newUserId,
  })
})

app.post('/login', async (req: Request<any, any, RegistrationPayload & {sessionId: string}>, res) => {
  const isAllowed = await authRepository.isAllowed(req.socket.remoteAddress!);

  if (!req.body.sessionId) {
    return res.status(400).send({
      error: "Invalid session.",
    })
  }

  const session = await authRepository.getSession(req.body.sessionId);

  if (!isAllowed || session.password_retries >= 3) {
    await authRepository.blockIp(req.socket.remoteAddress!)

    return res.status(403).send({
      error: "You are blocked",
    })
  }

  try {
    res.send(await authRepository.login({
      name: req.body.name,
      password: req.body.password
    }))
  } catch (err) {
    switch (true) {
      case err instanceof IncorrectPasswordError: {
        return res.status(403).send(await authRepository.updateSessionRetriesCount(req.body.sessionId, session.password_retries + 1))
      }
      default: {
        throw err;
      }
    }
  }
})

app.post('/save-data', async (req: Request<any, any, DataSaveAction>, res) => {
  res.send(await dataRepository.saveData(req.body.keyword, req.body.data))
})

app.post('/get-data', async (req: Request<any, any, Omit<DataSaveAction, 'data'> & { recordId: string }>, res) => {
  res.send(await dataRepository.getData(req.body.keyword, req.body.recordId))
})

app.post('/create-session', async (req: Request<any, any, any>, res) => {
  res.send(await authRepository.createSession())
})

app.listen(3000, () => {
  console.log("Server started on port 3000");
})


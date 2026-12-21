// Realtime channel: wss://<host>/v1/realtime (architecture.md, section 8; FR-SYNC-02).
//
// The channel only signals ("changes up to seq 42", "a command for you"); all data still comes
// through the REST API, so a missed message only delays sync until the client's next pull.
//
// Protocol: the client's first message is {"type":"auth","token":"<ID token>","deviceId":"<id>"}
// within 10 seconds. The server answers {"type":"ready","latestSeq":N} and then sends the events
// that the routes pass to `notify`. Close codes: 4001 sign-in failed, 4003 device signed out,
// 4008 no auth message in time, 4009 replaced by newer connections.
import type { IncomingMessage, Server } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocket, WebSocketServer } from 'ws';
import type { TokenVerifier } from './auth.js';
import type { Database } from './db.js';
import type { Notifier } from './routes/devices.js';

export const REALTIME_PATH = '/v1/realtime';
const MAX_CONNECTIONS_PER_USER = 20;

interface Connection {
  socket: WebSocket;
  userId: string;
  deviceId: string;
  alive: boolean;
}

export interface RealtimeHub {
  /** Sends an event to the user's connected devices (pass as `notify` to createApp). */
  notify: Notifier;
  /** Starts accepting WebSocket upgrades on this HTTP server. */
  attach(server: Server): void;
  /** Open, signed-in connections (of one user, or of everyone). */
  connectionCount(userId?: string): number;
  close(): void;
}

export function createRealtimeHub(opts: {
  db: Database;
  verifier: TokenVerifier;
  pingIntervalMs?: number;
  authTimeoutMs?: number;
}): RealtimeHub {
  const { db, verifier, pingIntervalMs = 30_000, authTimeoutMs = 10_000 } = opts;
  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });
  const byUser = new Map<string, Set<Connection>>();

  const send = (c: Connection, message: object) => {
    if (c.socket.readyState === WebSocket.OPEN) c.socket.send(JSON.stringify(message));
  };

  const remove = (c: Connection) => {
    const set = byUser.get(c.userId);
    set?.delete(c);
    if (set && !set.size) byUser.delete(c.userId);
  };

  wss.on('connection', (socket: WebSocket) => {
    let conn: Connection | null = null;
    const authTimer = setTimeout(() => socket.close(4008, 'Send the auth message first.'), authTimeoutMs);

    socket.on('message', async (data) => {
      if (conn) return; // After sign-in the client has nothing to say; pings keep it alive.
      let msg: { type?: unknown; token?: unknown; deviceId?: unknown };
      try {
        msg = JSON.parse(data.toString());
      } catch {
        return socket.close(4001, 'Bad message.');
      }
      if (msg.type !== 'auth' || typeof msg.token !== 'string' || typeof msg.deviceId !== 'string') {
        return socket.close(4001, 'Send the auth message first.');
      }
      clearTimeout(authTimer);
      try {
        const user = await verifier.verify(msg.token);
        const device = await db.col.devices.findOne({ _id: msg.deviceId, userId: user.uid });
        if (!device || device.revokedAt) return socket.close(4003, 'This device was signed out.');
        const account = await db.col.users.findOne({ _id: user.uid }, { projection: { changeSeq: 1 } });
        if (!account) return socket.close(4001, 'Account not found.');
        if (socket.readyState !== WebSocket.OPEN) return;

        conn = { socket, userId: user.uid, deviceId: device._id, alive: true };
        const set = byUser.get(user.uid) ?? new Set<Connection>();
        byUser.set(user.uid, set);
        set.add(conn);
        // Bound the connections one account can hold open; the oldest go first.
        while (set.size > MAX_CONNECTIONS_PER_USER) {
          const oldest = set.values().next().value!;
          set.delete(oldest);
          oldest.socket.close(4009, 'Too many connections.');
        }
        send(conn, { type: 'ready', latestSeq: account.changeSeq });
      } catch {
        socket.close(4001, 'Sign in again.');
      }
    });

    socket.on('pong', () => {
      if (conn) conn.alive = true;
    });
    socket.on('close', () => {
      clearTimeout(authTimer);
      if (conn) remove(conn);
    });
    socket.on('error', () => socket.terminate());
  });

  // Drops connections that stopped answering pings (sleeping laptops, lost Wi-Fi).
  const heartbeat = setInterval(() => {
    for (const set of byUser.values()) {
      for (const c of set) {
        if (!c.alive) {
          c.socket.terminate();
          remove(c);
          continue;
        }
        c.alive = false;
        c.socket.ping();
      }
    }
  }, pingIntervalMs);
  heartbeat.unref();

  const onUpgrade = (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname;
    if (path !== REALTIME_PATH) {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  };

  return {
    notify(userId, event) {
      const set = byUser.get(userId);
      if (!set) return;
      const target = typeof event.deviceId === 'string' ? event.deviceId : null;
      for (const c of [...set]) {
        // A command is for one device only.
        if (event.type === 'command' && c.deviceId !== target) continue;
        send(c, event);
        if (event.type === 'device_revoked' && c.deviceId === target) {
          remove(c);
          c.socket.close(4003, 'This device was signed out.');
        }
      }
    },
    attach(server) {
      server.on('upgrade', onUpgrade);
    },
    connectionCount(userId) {
      if (userId) return byUser.get(userId)?.size ?? 0;
      let n = 0;
      for (const set of byUser.values()) n += set.size;
      return n;
    },
    close() {
      clearInterval(heartbeat);
      for (const set of byUser.values()) for (const c of set) c.socket.close(1001, 'Server shutting down.');
      byUser.clear();
      wss.close();
    },
  };
}

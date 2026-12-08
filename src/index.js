/**
 * Adda — private, end-to-end encrypted chat rooms.
 *
 * Worker entry point. Static files in /public are served automatically by
 * Workers Static Assets; this script only handles /api/* routes.
 *
 * The server never sees room keys, nicknames or message text. Clients derive
 * a room ID (a hash) and an AES key from the shared room key, and send only
 * ciphertext. The server just relays and stores opaque blobs.
 */
import { DurableObject } from "cloudflare:workers";

const ROOM_ID_RE = /^[a-f0-9]{64}$/; // SHA-256 hex, derived client-side
const MAX_HISTORY = 200; // messages kept per room
const MAX_BLOB = 16 * 1024; // max size of one encrypted message (chars)
const MAX_PRESENCE = 1024; // max size of encrypted nickname / typing blobs
const MAX_PEERS = 50; // max simultaneous connections per room
const ROOM_TTL_MS = 7 * 24 * 60 * 60 * 1000; // delete room after 7 days idle
const RATE_WINDOW_MS = 10_000;
const RATE_MAX = 40; // max messages per socket per window

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // /api/room/<roomId>/ws  -> WebSocket into that room's Durable Object
    const m = url.pathname.match(/^\/api\/room\/([^/]+)\/ws$/);
    if (m) {
      const roomId = m[1];
      if (!ROOM_ID_RE.test(roomId)) {
        return new Response("Invalid room id", { status: 400 });
      }
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("Expected WebSocket", { status: 426 });
      }
      const stub = env.ROOMS.get(env.ROOMS.idFromName(roomId));
      return stub.fetch(request);
    }

    if (url.pathname === "/api/health") {
      return Response.json({ ok: true });
    }

    // Anything else under /api is unknown; other paths fall through to assets.
    if (url.pathname.startsWith("/api/")) {
      return new Response("Not found", { status: 404 });
    }
    return env.ASSETS.fetch(request);
  },
};

/**
 * One Durable Object instance per room. Uses the WebSocket Hibernation API so
 * idle rooms cost nothing, and SQLite storage (required on the free plan).
 */
export class ChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    // Keep-alive pings are answered by the runtime without waking the room,
    // so idle connections cost nothing.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS messages (
        seq  INTEGER PRIMARY KEY AUTOINCREMENT,
        ts   INTEGER NOT NULL,
        blob TEXT    NOT NULL
      )
    `);
  }

  async fetch(request) {
    const sockets = this.ctx.getWebSockets();
    if (sockets.length >= MAX_PEERS) {
      return new Response("Room is full", { status: 429 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const sid = crypto.randomUUID().slice(0, 8);

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ sid, presence: null, win: 0, n: 0 });

    // Send this client its session id, recent (encrypted) history and the
    // current presence list.
    const history = this.sql
      .exec(
        `SELECT seq, ts, blob FROM messages ORDER BY seq DESC LIMIT ?`,
        MAX_HISTORY
      )
      .toArray()
      .reverse();

    server.send(
      JSON.stringify({ t: "welcome", sid, peers: this.presenceList() })
    );
    // History goes out in small batches to keep each frame well under limits.
    for (let i = 0; i < history.length; i += 25) {
      server.send(
        JSON.stringify({ t: "history", items: history.slice(i, i + 25) })
      );
    }
    server.send(JSON.stringify({ t: "ready" }));

    await this.touch();
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, raw) {
    if (typeof raw !== "string" || raw.length > MAX_BLOB + 512) {
      return this.sendErr(ws, "Message too large");
    }
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return this.sendErr(ws, "Bad JSON");
    }

    const att = ws.deserializeAttachment() || {};
    // Simple fixed-window rate limit per socket, to stay inside free limits.
    // (Kept tiny: attachments are limited to 2 KB.)
    const now = Date.now();
    if (!att.win || now - att.win >= RATE_WINDOW_MS) {
      att.win = now;
      att.n = 0;
    }
    att.n++;
    if (att.n > RATE_MAX) {
      ws.serializeAttachment(att);
      return this.sendErr(ws, "Slow down — too many messages");
    }

    switch (msg.t) {
      // A chat message: encrypted blob, stored and broadcast to everyone.
      case "msg": {
        if (!this.validBlob(msg.blob)) return this.sendErr(ws, "Bad payload");
        ws.serializeAttachment(att);
        const row = this.sql
          .exec(
            `INSERT INTO messages (ts, blob) VALUES (?, ?) RETURNING seq`,
            now,
            msg.blob
          )
          .one();
        // Trim old history.
        this.sql.exec(
          `DELETE FROM messages WHERE seq <= ?`,
          row.seq - MAX_HISTORY
        );
        this.broadcast({ t: "msg", seq: row.seq, ts: now, blob: msg.blob, from: att.sid });
        await this.touch();
        return;
      }

      // Presence: small encrypted blob containing the nickname. Not stored.
      case "hello": {
        if (!this.validBlob(msg.blob, MAX_PRESENCE)) {
          return this.sendErr(ws, "Bad payload");
        }
        att.presence = msg.blob;
        ws.serializeAttachment(att);
        this.broadcast({ t: "peers", peers: this.presenceList() });
        return;
      }

      // Ephemeral events (typing indicator etc). Relayed, never stored.
      case "eph": {
        if (!this.validBlob(msg.blob, MAX_PRESENCE)) {
          return this.sendErr(ws, "Bad payload");
        }
        ws.serializeAttachment(att);
        this.broadcast({ t: "eph", blob: msg.blob, from: att.sid }, ws);
        return;
      }

      // Anyone in the room can wipe its history (they hold the key).
      case "clear": {
        ws.serializeAttachment(att);
        this.sql.exec(`DELETE FROM messages`);
        this.broadcast({ t: "cleared", from: att.sid });
        return;
      }

      default:
        return this.sendErr(ws, "Unknown type");
    }
  }

  async webSocketClose(ws, code, reason) {
    try {
      ws.close(code, reason);
    } catch {}
    this.broadcast({ t: "peers", peers: this.presenceList(ws) }, ws);
  }

  async webSocketError(ws) {
    this.broadcast({ t: "peers", peers: this.presenceList(ws) }, ws);
  }

  // Auto-delete rooms that have been idle for ROOM_TTL_MS.
  async alarm() {
    const last = (await this.ctx.storage.get("lastActive")) || 0;
    if (Date.now() - last >= ROOM_TTL_MS && this.ctx.getWebSockets().length === 0) {
      await this.ctx.storage.deleteAll();
    } else {
      await this.ctx.storage.setAlarm(last + ROOM_TTL_MS);
    }
  }

  // ---- helpers ----

  async touch() {
    const now = Date.now();
    await this.ctx.storage.put("lastActive", now);
    const current = await this.ctx.storage.getAlarm();
    if (!current) await this.ctx.storage.setAlarm(now + ROOM_TTL_MS);
  }

  validBlob(b, max = MAX_BLOB) {
    return typeof b === "string" && b.length > 0 && b.length <= max;
  }

  presenceList(exclude) {
    const peers = [];
    for (const s of this.ctx.getWebSockets()) {
      if (s === exclude) continue;
      const a = s.deserializeAttachment();
      if (a && a.presence) peers.push({ sid: a.sid, blob: a.presence });
    }
    return peers;
  }

  broadcast(obj, exclude) {
    const data = JSON.stringify(obj);
    for (const s of this.ctx.getWebSockets()) {
      if (s === exclude) continue;
      try {
        s.send(data);
      } catch {}
    }
  }

  sendErr(ws, error) {
    try {
      ws.send(JSON.stringify({ t: "error", error }));
    } catch {}
  }
}

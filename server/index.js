import 'dotenv/config';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { WebSocketServer } from 'ws';
import { createApp } from './app.js';
import { prisma } from './db.js';
import { hashToken, safeEqualHex } from './auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.resolve(__dirname, '../dist');
const PORT = Number(process.env.PORT || 8080);

// In-memory map of profileId -> Set<WebSocket> for instant local/self-hosted push
const socketsByProfile = new Map();

function notify(profileIds, payload) {
  const raw = JSON.stringify(payload);
  for (const pid of new Set(profileIds)) {
    const set = socketsByProfile.get(pid);
    if (!set) continue;
    for (const ws of set) {
      if (ws.readyState === 1) {
        ws.send(raw);
      }
    }
  }
}

const app = createApp({ notify, wsEnabled: true });

if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/') || req.path === '/ws') return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

wss.on('connection', (ws) => {
  let profileId = null;

  const authTimer = setTimeout(() => {
    if (!profileId) ws.close(4001, 'Auth timeout');
  }, 10_000);

  ws.on('message', async (raw) => {
    try {
      const msg = JSON.parse(String(raw));

      if (msg.type === 'auth') {
        const token = typeof msg.token === 'string' ? msg.token.trim() : '';
        if (!token) return ws.close(4002, 'Missing token');
        const tokenHash = hashToken(token);
        const profile = await prisma.profile.findFirst({ where: { authTokenHash: tokenHash } });
        if (!profile || !safeEqualHex(profile.authTokenHash, tokenHash)) {
          return ws.close(4003, 'Invalid token');
        }
        clearTimeout(authTimer);
        profileId = profile.id;
        if (!socketsByProfile.has(profileId)) {
          socketsByProfile.set(profileId, new Set());
        }
        socketsByProfile.get(profileId).add(ws);
        ws.send(JSON.stringify({ type: 'auth:ok', profileId }));
        return;
      }

      if (!profileId) return;

      if (msg.type === 'typing' && msg.conversationId) {
        const members = await prisma.conversationMember.findMany({
          where: { conversationId: String(msg.conversationId) },
          select: { profileId: true },
        });
        if (!members.some((m) => m.profileId === profileId)) return;
        notify(
          members.map((m) => m.profileId).filter((id) => id !== profileId),
          {
            type: 'typing',
            conversationId: String(msg.conversationId),
            profileId,
            active: Boolean(msg.active),
          }
        );
      } else if (msg.type === 'ping') {
        ws.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
      }
    } catch {
      // Ignore malformed socket frames safely.
    }
  });

  ws.on('close', () => {
    clearTimeout(authTimer);
    if (profileId && socketsByProfile.has(profileId)) {
      socketsByProfile.get(profileId).delete(ws);
      if (socketsByProfile.get(profileId).size === 0) {
        socketsByProfile.delete(profileId);
      }
    }
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Cove server listening at http://localhost:${PORT}`);
});

import crypto from 'node:crypto';
import express from 'express';
import cookieParser from 'cookie-parser';
import { prisma } from './db.js';
import {
  clearAdminSessionCookie,
  generateAuthToken,
  getAdminEmails,
  getGoogleClientId,
  hashToken,
  optionalProfile,
  publicProfile,
  readAdminSession,
  requireAdmin,
  requireProfile,
  setAdminSessionCookie,
  verifyGoogleCredential,
} from './auth.js';

const CODE_WORDS = [
  'SAGE', 'COVE', 'PINE', 'MOSS', 'FERN', 'WREN', 'LARK', 'REED',
  'MINT', 'CLAY', 'SAND', 'DUNE', 'RAIN', 'VALE', 'GLEN', 'BROOK',
  'LOOM', 'KITE', 'MIST', 'LEAF', 'CEDAR', 'BIRCH', 'AMBER', 'HARP',
  'PLUM', 'PEAR', 'FINCH', 'TIDE', 'WAVE', 'DAWN', 'DUSK', 'CLOUD',
];

const MAX_CHUNK_BYTES = Number(process.env.MAX_CHUNK_BYTES || 2 * 1024 * 1024); // 2 MB chunk
const MAX_RELAY_FILE_BYTES = Number(process.env.MAX_RELAY_FILE_BYTES || 0); // 0 = no artificial app cap

const VALID_REPORT_CATEGORIES = new Set([
  'ABUSE', 'SPAM', 'BUG', 'SECURITY', 'FILE_TRANSFER', 'OTHER',
]);
const VALID_REPORT_STATUSES = new Set([
  'OPEN', 'IN_REVIEW', 'RESOLVED', 'DISMISSED',
]);
const VALID_PRIORITIES = new Set(['LOW', 'NORMAL', 'HIGH', 'URGENT']);

function randomInt(min, maxExclusive) {
  return crypto.randomInt(min, maxExclusive);
}

function generateChatCode() {
  const word = CODE_WORDS[randomInt(0, CODE_WORDS.length)];
  const digits = String(randomInt(1000, 9999));
  return `${word}-${digits}`;
}

function generateGroupCode() {
  const word = CODE_WORDS[randomInt(0, CODE_WORDS.length)];
  const digits = String(randomInt(1000, 9999));
  return `GRP-${word}-${digits}`;
}

function normalizeCode(value) {
  return String(value || '')
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9-]/g, '');
}

function safeColor(color) {
  if (typeof color === 'string' && /^#[0-9a-fA-F]{6}$/.test(color.trim())) {
    return color.trim();
  }
  return '#2d6a5c';
}

function safeJwk(jwk) {
  if (!jwk || typeof jwk !== 'object' || jwk.kty !== 'EC' || !jwk.crv || !jwk.x || !jwk.y) {
    return null;
  }
  // Never store private key parameter `d` even if a buggy client sends it!
  return {
    kty: jwk.kty,
    crv: jwk.crv,
    x: String(jwk.x),
    y: String(jwk.y),
    ext: true,
  };
}

function serializeConversation(conv, myProfileId, options = {}) {
  const members = (conv.members || []).map((m) => ({
    id: m.id,
    role: m.role,
    lastReadAt: m.lastReadAt,
    muted: m.muted,
    joinedAt: m.joinedAt,
    profile: publicProfile(m.profile),
  }));

  const otherMember =
    conv.type === 'DIRECT'
      ? members.find((m) => m.profile?.id !== myProfileId) || members[0]
      : null;

  const latestMessage = conv.messages?.[0] || null;
  const envelopes = (conv.keyEnvelopes || []).filter(
    (e) => e.recipientId === myProfileId
  );

  // Members missing an envelope for the current keyVersion (so online holders can wrap for them)
  const envelopedSet = new Set(
    (options.allKeyRecipients || [])
      .filter((r) => r.keyVersion === conv.keyVersion)
      .map((r) => r.recipientId)
  );
  const membersNeedingKey =
    conv.type === 'GROUP'
      ? members
          .filter((m) => m.profile && !envelopedSet.has(m.profile.id))
          .map((m) => ({
            profileId: m.profile.id,
            chatCode: m.profile.chatCode,
            identityPubJwk: m.profile.identityPubJwk,
          }))
      : [];

  return {
    id: conv.id,
    type: conv.type,
    title: conv.type === 'DIRECT' ? otherMember?.profile?.displayName || 'Private chat' : conv.title || 'Group chat',
    description: conv.description || '',
    avatarColor: conv.type === 'DIRECT' ? otherMember?.profile?.avatarColor || '#2d6a5c' : conv.avatarColor || '#3a6073',
    inviteCode: conv.inviteCode || null,
    keyVersion: conv.keyVersion,
    isDisabled: Boolean(conv.isDisabled),
    updatedAt: conv.updatedAt,
    createdAt: conv.createdAt,
    members,
    peer: otherMember?.profile || null,
    lastMessage: latestMessage
      ? {
          id: latestMessage.id,
          senderId: latestMessage.senderId,
          protocol: latestMessage.protocol,
          ciphertext: latestMessage.ciphertext,
          iv: latestMessage.iv,
          ephemeralPub: latestMessage.ephemeralPub,
          keyVersion: latestMessage.keyVersion,
          signature: latestMessage.signature,
          seq: latestMessage.seq,
          msgKindHint: latestMessage.msgKindHint,
          createdAt: latestMessage.createdAt,
        }
      : null,
    myKeyEnvelopes: envelopes.map((e) => ({
      id: e.id,
      conversationId: e.conversationId,
      senderId: e.senderId,
      keyVersion: e.keyVersion,
      ephemeralPub: e.ephemeralPub,
      iv: e.iv,
      ciphertext: e.ciphertext,
      signature: e.signature,
      createdAt: e.createdAt,
    })),
    membersNeedingKey,
  };
}

async function generateUniqueCode(generator, modelField) {
  for (let i = 0; i < 12; i += 1) {
    const code = generator();
    if (modelField === 'chatCode') {
      const exists = await prisma.profile.findUnique({ where: { chatCode: code }, select: { id: true } });
      if (!exists) return code;
    } else {
      const exists = await prisma.conversation.findUnique({ where: { inviteCode: code }, select: { id: true } });
      if (!exists) return code;
    }
  }
  return `${generator()}-${crypto.randomInt(10, 99)}`;
}

export function createApp({ notify = () => {}, wsEnabled = false } = {}) {
  const app = express();

  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(cookieParser());

  // Binary chunk endpoint parses octet-stream explicitly before JSON parser
  const jsonParser = express.json({ limit: '4mb' });
  app.use((req, res, next) => {
    if (req.path.includes('/chunks/') && req.method === 'PUT') {
      return next();
    }
    return jsonParser(req, res, next);
  });

  // Public runtime configuration
  app.get('/api/config', (_req, res) => {
    const googleClientId = getGoogleClientId();
    const adminEmails = getAdminEmails();
    res.json({
      appName: 'Cove',
      googleClientId,
      adminConfigured: Boolean(googleClientId && adminEmails.length > 0),
      wsEnabled,
      maxChunkBytes: MAX_CHUNK_BYTES,
      maxRelayFileBytes: MAX_RELAY_FILE_BYTES,
    });
  });

  app.get('/api/health', async (_req, res) => {
    try {
      await prisma.$queryRaw`SELECT 1`;
      res.json({ ok: true, database: 'connected', timestamp: new Date().toISOString() });
    } catch (err) {
      console.error('Healthcheck error:', err);
      res.status(503).json({ ok: false, database: 'disconnected' });
    }
  });

  // --- Profiles (no signup required — code-based anonymous identity) ---
  app.post('/api/profiles', async (req, res) => {
    try {
      const displayName = String(req.body?.displayName || '').trim().slice(0, 48);
      if (!displayName) {
        return res.status(400).json({ error: 'Please choose a display name.' });
      }
      const identityPubJwk = safeJwk(req.body?.identityPubJwk);
      const signingPubJwk = safeJwk(req.body?.signingPubJwk);
      if (!identityPubJwk || !signingPubJwk) {
        return res.status(400).json({ error: 'Valid public encryption and signing keys are required.' });
      }

      const bio = String(req.body?.bio || '').trim().slice(0, 160);
      const avatarColor = safeColor(req.body?.avatarColor);
      const avatarEmoji = String(req.body?.avatarEmoji || '🌿').slice(0, 8);
      const rawAvatar = typeof req.body?.avatarDataUrl === 'string' ? req.body.avatarDataUrl : null;
      const avatarDataUrl =
        rawAvatar && rawAvatar.startsWith('data:image/') && rawAvatar.length <= 180_000
          ? rawAvatar
          : null;

      let chatCode = '';
      if (req.body?.preferredCode) {
        const candidate = normalizeCode(req.body.preferredCode);
        if (candidate.length >= 4 && candidate.length <= 16) {
          const taken = await prisma.profile.findUnique({ where: { chatCode: candidate }, select: { id: true } });
          if (taken) {
            return res.status(409).json({ error: `Code ${candidate} is already taken. Try another one.` });
          }
          chatCode = candidate;
        }
      }
      if (!chatCode) {
        chatCode = await generateUniqueCode(generateChatCode, 'chatCode');
      }

      const authToken = generateAuthToken();
      const authTokenHash = hashToken(authToken);

      const profile = await prisma.profile.create({
        data: {
          chatCode,
          displayName,
          bio,
          avatarColor,
          avatarEmoji,
          avatarDataUrl,
          identityPubJwk,
          signingPubJwk,
          authTokenHash,
        },
      });

      return res.status(201).json({
        profile: publicProfile(profile),
        authToken,
      });
    } catch (err) {
      console.error('Create profile error:', err);
      return res.status(500).json({ error: 'Could not create your profile.' });
    }
  });

  app.get('/api/profiles/me', requireProfile, (req, res) => {
    res.json({ profile: publicProfile(req.profile) });
  });

  app.patch('/api/profiles/me', requireProfile, async (req, res) => {
    try {
      const data = {};
      if (req.body?.displayName !== undefined) {
        const name = String(req.body.displayName).trim().slice(0, 48);
        if (!name) return res.status(400).json({ error: 'Display name cannot be empty.' });
        data.displayName = name;
      }
      if (req.body?.bio !== undefined) {
        data.bio = String(req.body.bio).trim().slice(0, 160);
      }
      if (req.body?.avatarColor !== undefined) {
        data.avatarColor = safeColor(req.body.avatarColor);
      }
      if (req.body?.avatarEmoji !== undefined) {
        data.avatarEmoji = String(req.body.avatarEmoji).slice(0, 8);
      }
      if (req.body?.avatarDataUrl !== undefined) {
        const raw = req.body.avatarDataUrl;
        if (raw === null || raw === '') {
          data.avatarDataUrl = null;
        } else if (typeof raw === 'string' && raw.startsWith('data:image/') && raw.length <= 180_000) {
          data.avatarDataUrl = raw;
        } else {
          return res.status(400).json({ error: 'Profile image must be under 128 KB.' });
        }
      }
      if (typeof req.body?.readReceipts === 'boolean') {
        data.readReceipts = req.body.readReceipts;
      }
      if (typeof req.body?.typingPrivacy === 'boolean') {
        data.typingPrivacy = req.body.typingPrivacy;
      }
      data.lastSeenAt = new Date();

      const updated = await prisma.profile.update({
        where: { id: req.profile.id },
        data,
      });

      return res.json({ profile: publicProfile(updated) });
    } catch (err) {
      console.error('Update profile error:', err);
      return res.status(500).json({ error: 'Could not update profile.' });
    }
  });

  app.post('/api/profiles/me/keys', requireProfile, async (req, res) => {
    try {
      const identityPubJwk = safeJwk(req.body?.identityPubJwk);
      const signingPubJwk = safeJwk(req.body?.signingPubJwk);
      if (!identityPubJwk || !signingPubJwk) {
        return res.status(400).json({ error: 'Valid public keys are required.' });
      }
      const updated = await prisma.profile.update({
        where: { id: req.profile.id },
        data: { identityPubJwk, signingPubJwk },
      });
      return res.json({ profile: publicProfile(updated) });
    } catch (err) {
      console.error('Key rotation error:', err);
      return res.status(500).json({ error: 'Could not rotate public keys.' });
    }
  });

  app.get('/api/profiles/by-code/:code', requireProfile, async (req, res) => {
    try {
      const code = normalizeCode(req.params.code);
      if (!code) return res.status(400).json({ error: 'Invalid chat code.' });
      const found = await prisma.profile.findUnique({ where: { chatCode: code } });
      if (!found) {
        return res.status(404).json({ error: `No person found with code ${code}.` });
      }
      return res.json({ profile: publicProfile(found) });
    } catch (err) {
      console.error('Lookup code error:', err);
      return res.status(500).json({ error: 'Lookup failed.' });
    }
  });

  // --- Conversations ---
  app.get('/api/conversations', requireProfile, async (req, res) => {
    try {
      const convs = await prisma.conversation.findMany({
        where: {
          members: { some: { profileId: req.profile.id } },
        },
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
        orderBy: { updatedAt: 'desc' },
      });

      const groupIds = convs.filter((c) => c.type === 'GROUP').map((c) => c.id);
      const allKeyRecipients = groupIds.length
        ? await prisma.groupKeyEnvelope.findMany({
            where: { conversationId: { in: groupIds } },
            select: { conversationId: true, recipientId: true, keyVersion: true },
          })
        : [];

      const recipByConv = new Map();
      for (const r of allKeyRecipients) {
        if (!recipByConv.has(r.conversationId)) recipByConv.set(r.conversationId, []);
        recipByConv.get(r.conversationId).push(r);
      }

      const items = convs.map((c) =>
        serializeConversation(c, req.profile.id, {
          allKeyRecipients: recipByConv.get(c.id) || [],
        })
      );
      return res.json({ conversations: items });
    } catch (err) {
      console.error('List conversations error:', err);
      return res.status(500).json({ error: 'Could not load conversations.' });
    }
  });

  app.post('/api/conversations/direct', requireProfile, async (req, res) => {
    try {
      const peerCode = normalizeCode(req.body?.peerCode);
      if (!peerCode) return res.status(400).json({ error: 'Enter a chat code to connect.' });
      if (peerCode === req.profile.chatCode) {
        return res.status(400).json({ error: 'That is your own code — share it with someone else to start chatting.' });
      }
      const peer = await prisma.profile.findUnique({ where: { chatCode: peerCode } });
      if (!peer) {
        return res.status(404).json({ error: `No one is using code ${peerCode}. Double-check the spelling and try again.` });
      }
      if (peer.isFlagged) {
        return res.status(403).json({ error: 'This code has been restricted after a safety review.' });
      }

      const pairKey = [req.profile.id, peer.id].sort().join(':');
      let conv = await prisma.conversation.findUnique({
        where: { directPairKey: pairKey },
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
      });

      if (!conv) {
        conv = await prisma.conversation.create({
          data: {
            type: 'DIRECT',
            directPairKey: pairKey,
            members: {
              create: [
                { profileId: req.profile.id, role: 'MEMBER' },
                { profileId: peer.id, role: 'MEMBER' },
              ],
            },
          },
          include: {
            members: { include: { profile: true } },
            messages: { orderBy: { createdAt: 'desc' }, take: 1 },
            keyEnvelopes: { where: { recipientId: req.profile.id } },
          },
        });
        notify([peer.id, req.profile.id], {
          type: 'conversation:updated',
          conversationId: conv.id,
        });
      }

      return res.status(201).json({
        conversation: serializeConversation(conv, req.profile.id),
      });
    } catch (err) {
      console.error('Create direct error:', err);
      return res.status(500).json({ error: 'Could not open private chat.' });
    }
  });

  app.post('/api/conversations/group', requireProfile, async (req, res) => {
    try {
      const title = String(req.body?.title || '').trim().slice(0, 64);
      if (!title) return res.status(400).json({ error: 'Please give your group a name.' });
      const description = String(req.body?.description || '').trim().slice(0, 200);
      const avatarColor = safeColor(req.body?.avatarColor || '#3a6073');
      const initialEnvelope = req.body?.initialEnvelope;
      if (
        !initialEnvelope ||
        !initialEnvelope.ciphertext ||
        !initialEnvelope.iv ||
        !initialEnvelope.ephemeralPub ||
        !initialEnvelope.signature
      ) {
        return res.status(400).json({ error: 'Encrypted group key envelope is required.' });
      }

      const inviteCode = await generateUniqueCode(generateGroupCode, 'inviteCode');
      const conv = await prisma.conversation.create({
        data: {
          type: 'GROUP',
          title,
          description,
          avatarColor,
          inviteCode,
          keyVersion: 1,
          members: {
            create: [{ profileId: req.profile.id, role: 'OWNER' }],
          },
          keyEnvelopes: {
            create: [
              {
                recipientId: req.profile.id,
                senderId: req.profile.id,
                keyVersion: 1,
                ephemeralPub: safeJwk(initialEnvelope.ephemeralPub),
                iv: String(initialEnvelope.iv),
                ciphertext: String(initialEnvelope.ciphertext),
                signature: String(initialEnvelope.signature),
              },
            ],
          },
        },
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
      });

      return res.status(201).json({
        conversation: serializeConversation(conv, req.profile.id, {
          allKeyRecipients: [{ recipientId: req.profile.id, keyVersion: 1 }],
        }),
      });
    } catch (err) {
      console.error('Create group error:', err);
      return res.status(500).json({ error: 'Could not create group.' });
    }
  });

  app.post('/api/conversations/join', requireProfile, async (req, res) => {
    try {
      const inviteCode = normalizeCode(req.body?.inviteCode);
      if (!inviteCode) return res.status(400).json({ error: 'Enter a group invite code.' });

      const conv = await prisma.conversation.findUnique({
        where: { inviteCode },
        include: { members: { include: { profile: true } } },
      });
      if (!conv || conv.type !== 'GROUP') {
        return res.status(404).json({ error: `No group found for invite code ${inviteCode}.` });
      }
      if (conv.isDisabled) {
        return res.status(403).json({ error: 'This group has been disabled by an administrator.' });
      }

      const already = conv.members.some((m) => m.profileId === req.profile.id);
      if (!already) {
        await prisma.conversationMember.create({
          data: { conversationId: conv.id, profileId: req.profile.id, role: 'MEMBER' },
        });
        const memberIds = conv.members.map((m) => m.profileId);
        notify([...memberIds, req.profile.id], {
          type: 'group:member_joined',
          conversationId: conv.id,
          profile: publicProfile(req.profile),
        });
      }

      const refreshed = await prisma.conversation.findUnique({
        where: { id: conv.id },
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
      });
      const allKeyRecipients = await prisma.groupKeyEnvelope.findMany({
        where: { conversationId: conv.id },
        select: { recipientId: true, keyVersion: true },
      });

      return res.json({
        conversation: serializeConversation(refreshed, req.profile.id, { allKeyRecipients }),
      });
    } catch (err) {
      console.error('Join group error:', err);
      return res.status(500).json({ error: 'Could not join group.' });
    }
  });

  app.get('/api/conversations/:id', requireProfile, async (req, res) => {
    try {
      const conv = await prisma.conversation.findUnique({
        where: { id: req.params.id },
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
      });
      if (!conv || !conv.members.some((m) => m.profileId === req.profile.id)) {
        return res.status(404).json({ error: 'Conversation not found.' });
      }
      const allKeyRecipients =
        conv.type === 'GROUP'
          ? await prisma.groupKeyEnvelope.findMany({
              where: { conversationId: conv.id },
              select: { recipientId: true, keyVersion: true },
            })
          : [];
      return res.json({
        conversation: serializeConversation(conv, req.profile.id, { allKeyRecipients }),
      });
    } catch (err) {
      console.error('Get conversation error:', err);
      return res.status(500).json({ error: 'Could not load conversation.' });
    }
  });

  app.patch('/api/conversations/:id', requireProfile, async (req, res) => {
    try {
      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_profileId: { conversationId: req.params.id, profileId: req.profile.id } },
      });
      if (!member || (member.role !== 'OWNER' && member.role !== 'ADMIN')) {
        return res.status(403).json({ error: 'Only group owners or admins can edit group details.' });
      }
      const data = {};
      if (req.body?.title !== undefined) {
        const title = String(req.body.title).trim().slice(0, 64);
        if (!title) return res.status(400).json({ error: 'Group title cannot be empty.' });
        data.title = title;
      }
      if (req.body?.description !== undefined) {
        data.description = String(req.body.description).trim().slice(0, 200);
      }
      if (req.body?.avatarColor !== undefined) {
        data.avatarColor = safeColor(req.body.avatarColor);
      }
      const updated = await prisma.conversation.update({
        where: { id: req.params.id },
        data,
        include: {
          members: { include: { profile: true } },
          messages: { orderBy: { createdAt: 'desc' }, take: 1 },
          keyEnvelopes: { where: { recipientId: req.profile.id } },
        },
      });
      notify(
        updated.members.map((m) => m.profileId),
        { type: 'conversation:updated', conversationId: updated.id }
      );
      return res.json({ conversation: serializeConversation(updated, req.profile.id) });
    } catch (err) {
      console.error('Update conversation error:', err);
      return res.status(500).json({ error: 'Could not update group.' });
    }
  });

  app.post('/api/conversations/:id/envelopes', requireProfile, async (req, res) => {
    try {
      const conv = await prisma.conversation.findUnique({
        where: { id: req.params.id },
        include: { members: true },
      });
      if (!conv || conv.type !== 'GROUP') {
        return res.status(404).json({ error: 'Group conversation not found.' });
      }
      if (!conv.members.some((m) => m.profileId === req.profile.id)) {
        return res.status(403).json({ error: 'Not a member of this group.' });
      }
      const list = Array.isArray(req.body?.envelopes) ? req.body.envelopes : [];
      if (list.length === 0) {
        return res.status(400).json({ error: 'No envelopes provided.' });
      }

      const memberIds = new Set(conv.members.map((m) => m.profileId));
      const saved = [];
      for (const env of list) {
        if (!memberIds.has(env.recipientId)) continue;
        const pub = safeJwk(env.ephemeralPub);
        if (!pub || !env.iv || !env.ciphertext || !env.signature) continue;
        const keyVersion = Number(env.keyVersion) || conv.keyVersion;
        const row = await prisma.groupKeyEnvelope.upsert({
          where: {
            conversationId_recipientId_keyVersion: {
              conversationId: conv.id,
              recipientId: env.recipientId,
              keyVersion,
            },
          },
          update:
            env.recipientId === req.profile.id
              ? {
                  ephemeralPub: pub,
                  iv: String(env.iv),
                  ciphertext: String(env.ciphertext),
                  signature: String(env.signature),
                }
              : {},
          create: {
            conversationId: conv.id,
            recipientId: env.recipientId,
            senderId: req.profile.id,
            keyVersion,
            ephemeralPub: pub,
            iv: String(env.iv),
            ciphertext: String(env.ciphertext),
            signature: String(env.signature),
          },
        });
        saved.push(row.recipientId);
      }

      notify(saved, {
        type: 'group:key_shared',
        conversationId: conv.id,
      });

      return res.json({ sharedTo: saved });
    } catch (err) {
      console.error('Upload envelopes error:', err);
      return res.status(500).json({ error: 'Could not save encrypted group keys.' });
    }
  });

  app.post('/api/conversations/:id/rotate-key', requireProfile, async (req, res) => {
    try {
      const conv = await prisma.conversation.findUnique({
        where: { id: req.params.id },
        include: { members: true },
      });
      if (!conv || conv.type !== 'GROUP') {
        return res.status(404).json({ error: 'Group not found.' });
      }
      const member = conv.members.find((m) => m.profileId === req.profile.id);
      if (!member || (member.role !== 'OWNER' && member.role !== 'ADMIN')) {
        return res.status(403).json({ error: 'Only group admins can rotate the group key.' });
      }

      const nextVersion = conv.keyVersion + 1;
      const envelopes = Array.isArray(req.body?.envelopes) ? req.body.envelopes : [];
      const memberIds = new Set(conv.members.map((m) => m.profileId));

      await prisma.$transaction(async (tx) => {
        await tx.conversation.update({
          where: { id: conv.id },
          data: { keyVersion: nextVersion },
        });
        for (const env of envelopes) {
          if (!memberIds.has(env.recipientId)) continue;
          const pub = safeJwk(env.ephemeralPub);
          if (!pub || !env.iv || !env.ciphertext || !env.signature) continue;
          await tx.groupKeyEnvelope.create({
            data: {
              conversationId: conv.id,
              recipientId: env.recipientId,
              senderId: req.profile.id,
              keyVersion: nextVersion,
              ephemeralPub: pub,
              iv: String(env.iv),
              ciphertext: String(env.ciphertext),
              signature: String(env.signature),
            },
          });
        }
      });

      notify(
        conv.members.map((m) => m.profileId),
        { type: 'group:key_rotated', conversationId: conv.id, keyVersion: nextVersion }
      );
      return res.json({ keyVersion: nextVersion });
    } catch (err) {
      console.error('Rotate key error:', err);
      return res.status(500).json({ error: 'Could not rotate group key.' });
    }
  });

  app.post('/api/conversations/:id/leave', requireProfile, async (req, res) => {
    try {
      await prisma.conversationMember.deleteMany({
        where: { conversationId: req.params.id, profileId: req.profile.id },
      });
      return res.json({ ok: true });
    } catch (err) {
      console.error('Leave conversation error:', err);
      return res.status(500).json({ error: 'Could not leave conversation.' });
    }
  });

  app.post('/api/conversations/:id/read', requireProfile, async (req, res) => {
    try {
      await prisma.conversationMember.updateMany({
        where: { conversationId: req.params.id, profileId: req.profile.id },
        data: { lastReadAt: new Date() },
      });
      return res.json({ ok: true });
    } catch (err) {
      console.error('Mark read error:', err);
      return res.status(500).json({ error: 'Could not update read marker.' });
    }
  });

  // --- E2EE Ciphertext-Only Messages ---
  app.get('/api/conversations/:id/messages', requireProfile, async (req, res) => {
    try {
      const conv = await prisma.conversation.findUnique({
        where: { id: req.params.id },
        include: { members: true },
      });
      if (!conv || !conv.members.some((m) => m.profileId === req.profile.id)) {
        return res.status(404).json({ error: 'Conversation not found.' });
      }
      const limit = Math.min(Math.max(Number(req.query.limit) || 80, 1), 200);
      const after = typeof req.query.after === 'string' ? req.query.after : null;
      const where = { conversationId: conv.id };
      if (after) {
        const dt = new Date(after);
        if (!Number.isNaN(dt.getTime())) {
          where.createdAt = { gt: dt };
        }
      }

      const messages = await prisma.message.findMany({
        where,
        orderBy: { createdAt: 'asc' },
        take: limit,
        select: {
          id: true,
          conversationId: true,
          senderId: true,
          protocol: true,
          ciphertext: true,
          iv: true,
          ephemeralPub: true,
          keyVersion: true,
          signature: true,
          seq: true,
          msgKindHint: true,
          createdAt: true,
        },
      });

      const myKeyEnvelopes =
        conv.type === 'GROUP'
          ? await prisma.groupKeyEnvelope.findMany({
              where: { conversationId: conv.id, recipientId: req.profile.id },
            })
          : [];

      return res.json({ messages, myKeyEnvelopes, keyVersion: conv.keyVersion });
    } catch (err) {
      console.error('List messages error:', err);
      return res.status(500).json({ error: 'Could not load messages.' });
    }
  });

  app.post('/api/conversations/:id/messages', requireProfile, async (req, res) => {
    try {
      const conv = await prisma.conversation.findUnique({
        where: { id: req.params.id },
        include: { members: true },
      });
      if (!conv || !conv.members.some((m) => m.profileId === req.profile.id)) {
        return res.status(404).json({ error: 'Conversation not found.' });
      }
      if (conv.isDisabled) {
        return res.status(403).json({ error: 'This conversation has been disabled by an administrator.' });
      }

      const ciphertext = typeof req.body?.ciphertext === 'string' ? req.body.ciphertext : '';
      const iv = typeof req.body?.iv === 'string' ? req.body.iv : '';
      const signature = typeof req.body?.signature === 'string' ? req.body.signature : '';
      if (!ciphertext || !iv || !signature) {
        return res.status(400).json({ error: 'Only end-to-end encrypted ciphertext envelopes are accepted.' });
      }

      const ephemeralPub = req.body?.ephemeralPub ? safeJwk(req.body.ephemeralPub) : null;
      const keyVersion = Number(req.body?.keyVersion) || conv.keyVersion || 1;
      const seq = Number(req.body?.seq) || 0;
      const allowedKinds = new Set(['e2ee', 'file', 'location', 'system']);
      const msgKindHint = allowedKinds.has(req.body?.msgKindHint) ? req.body.msgKindHint : 'e2ee';

      const message = await prisma.$transaction(async (tx) => {
        const created = await tx.message.create({
          data: {
            conversationId: conv.id,
            senderId: req.profile.id,
            protocol: 'cove-e2ee-v1',
            ciphertext,
            iv,
            ephemeralPub,
            keyVersion,
            signature,
            seq,
            msgKindHint,
          },
          select: {
            id: true,
            conversationId: true,
            senderId: true,
            protocol: true,
            ciphertext: true,
            iv: true,
            ephemeralPub: true,
            keyVersion: true,
            signature: true,
            seq: true,
            msgKindHint: true,
            createdAt: true,
          },
        });
        await tx.conversation.update({
          where: { id: conv.id },
          data: { updatedAt: new Date() },
        });
        return created;
      });

      notify(
        conv.members.map((m) => m.profileId),
        { type: 'message:new', conversationId: conv.id, message }
      );

      return res.status(201).json({ message });
    } catch (err) {
      console.error('Send message error:', err);
      return res.status(500).json({ error: 'Could not send encrypted message.' });
    }
  });

  app.delete('/api/conversations/:id/messages/:msgId', requireProfile, async (req, res) => {
    try {
      const msg = await prisma.message.findUnique({ where: { id: req.params.msgId } });
      if (!msg || msg.conversationId !== req.params.id) {
        return res.status(404).json({ error: 'Message not found.' });
      }
      if (msg.senderId !== req.profile.id) {
        return res.status(403).json({ error: 'You can only unsend your own messages.' });
      }
      await prisma.message.delete({ where: { id: msg.id } });
      const members = await prisma.conversationMember.findMany({
        where: { conversationId: req.params.id },
        select: { profileId: true },
      });
      notify(
        members.map((m) => m.profileId),
        { type: 'message:deleted', conversationId: req.params.id, messageId: msg.id }
      );
      return res.json({ ok: true });
    } catch (err) {
      console.error('Delete message error:', err);
      return res.status(500).json({ error: 'Could not delete message.' });
    }
  });

  // --- Encrypted Chunked File Relay (any file type, chunked for serverless safety) ---
  app.post('/api/files', requireProfile, async (req, res) => {
    try {
      const conversationId = String(req.body?.conversationId || '');
      const totalBytes = BigInt(Math.max(0, Math.floor(Number(req.body?.totalBytes) || 0)));
      const chunkCount = Math.max(1, Math.floor(Number(req.body?.chunkCount) || 1));
      const sha256Hex = typeof req.body?.sha256Hex === 'string' ? req.body.sha256Hex.slice(0, 128) : null;

      if (MAX_RELAY_FILE_BYTES > 0 && totalBytes > BigInt(MAX_RELAY_FILE_BYTES)) {
        return res.status(413).json({
          error: 'This file exceeds the server relay limit. Use direct peer-to-peer transfer instead.',
        });
      }

      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_profileId: { conversationId, profileId: req.profile.id } },
      });
      if (!member) {
        return res.status(403).json({ error: 'You are not a member of this conversation.' });
      }

      const file = await prisma.encryptedFile.create({
        data: {
          conversationId,
          uploaderId: req.profile.id,
          totalBytes,
          chunkCount,
          sha256Hex,
        },
      });

      return res.status(201).json({
        fileId: file.id,
        maxChunkBytes: MAX_CHUNK_BYTES,
      });
    } catch (err) {
      console.error('Init file error:', err);
      return res.status(500).json({ error: 'Could not initialize encrypted file upload.' });
    }
  });

  app.put(
    '/api/files/:id/chunks/:index',
    requireProfile,
    express.raw({ type: 'application/octet-stream', limit: Math.max(MAX_CHUNK_BYTES + 65536, 4 * 1024 * 1024) }),
    async (req, res) => {
      try {
        const chunkIndex = Number(req.params.index);
        if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
          return res.status(400).json({ error: 'Invalid chunk index.' });
        }
        const file = await prisma.encryptedFile.findUnique({ where: { id: req.params.id } });
        if (!file || file.uploaderId !== req.profile.id) {
          return res.status(404).json({ error: 'File upload not found.' });
        }
        const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from(req.body || []);
        if (buf.length === 0) {
          return res.status(400).json({ error: 'Chunk body is empty.' });
        }

        await prisma.fileChunk.upsert({
          where: { fileId_chunkIndex: { fileId: file.id, chunkIndex } },
          update: { data: buf },
          create: { fileId: file.id, chunkIndex, data: buf },
        });

        const count = await prisma.fileChunk.count({ where: { fileId: file.id } });
        await prisma.encryptedFile.update({
          where: { id: file.id },
          data: { uploadedChunks: count },
        });

        return res.json({ ok: true, chunkIndex, uploadedChunks: count });
      } catch (err) {
        console.error('Upload chunk error:', err);
        return res.status(500).json({ error: 'Could not store encrypted file chunk.' });
      }
    }
  );

  app.post('/api/files/:id/complete', requireProfile, async (req, res) => {
    try {
      const file = await prisma.encryptedFile.findUnique({ where: { id: req.params.id } });
      if (!file || file.uploaderId !== req.profile.id) {
        return res.status(404).json({ error: 'File upload not found.' });
      }
      const updated = await prisma.encryptedFile.update({
        where: { id: file.id },
        data: { isComplete: true },
      });
      return res.json({
        fileId: updated.id,
        isComplete: updated.isComplete,
        totalBytes: Number(updated.totalBytes),
        chunkCount: updated.chunkCount,
      });
    } catch (err) {
      console.error('Complete file error:', err);
      return res.status(500).json({ error: 'Could not finalize encrypted file.' });
    }
  });

  app.get('/api/files/:id/meta', requireProfile, async (req, res) => {
    try {
      const file = await prisma.encryptedFile.findUnique({ where: { id: req.params.id } });
      if (!file) return res.status(404).json({ error: 'File not found.' });
      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_profileId: { conversationId: file.conversationId, profileId: req.profile.id } },
      });
      if (!member) return res.status(403).json({ error: 'Not authorized to access this file.' });
      return res.json({
        id: file.id,
        totalBytes: Number(file.totalBytes),
        chunkCount: file.chunkCount,
        isComplete: file.isComplete,
        sha256Hex: file.sha256Hex,
      });
    } catch (err) {
      console.error('File meta error:', err);
      return res.status(500).json({ error: 'Could not read file info.' });
    }
  });

  app.get('/api/files/:id/chunks/:index', requireProfile, async (req, res) => {
    try {
      const chunkIndex = Number(req.params.index);
      const file = await prisma.encryptedFile.findUnique({ where: { id: req.params.id } });
      if (!file) return res.status(404).json({ error: 'File not found.' });
      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_profileId: { conversationId: file.conversationId, profileId: req.profile.id } },
      });
      if (!member) return res.status(403).json({ error: 'Not authorized.' });
      const chunk = await prisma.fileChunk.findUnique({
        where: { fileId_chunkIndex: { fileId: file.id, chunkIndex } },
      });
      if (!chunk) return res.status(404).json({ error: 'Chunk not found.' });
      res.setHeader('Content-Type', 'application/octet-stream');
      res.setHeader('Cache-Control', 'private, max-age=3600');
      return res.send(Buffer.from(chunk.data));
    } catch (err) {
      console.error('Download chunk error:', err);
      return res.status(500).json({ error: 'Could not read encrypted chunk.' });
    }
  });

  // --- WebRTC Signaling Relay (works seamlessly on Netlify serverless too!) ---
  app.post('/api/signals', requireProfile, async (req, res) => {
    try {
      const conversationId = String(req.body?.conversationId || '');
      const toProfileId = String(req.body?.toProfileId || '');
      const signalType = String(req.body?.signalType || '').slice(0, 40);
      const payload = req.body?.payload;

      if (!conversationId || !toProfileId || !signalType || payload === undefined) {
        return res.status(400).json({ error: 'Incomplete signaling packet.' });
      }
      const member = await prisma.conversationMember.findUnique({
        where: { conversationId_profileId: { conversationId, profileId: req.profile.id } },
      });
      if (!member) return res.status(403).json({ error: 'Not a member of this conversation.' });

      const sig = await prisma.signalMessage.create({
        data: {
          conversationId,
          fromProfileId: req.profile.id,
          toProfileId,
          signalType,
          payload,
        },
      });

      notify([toProfileId], {
        type: 'webrtc:signal',
        signal: {
          id: sig.id,
          conversationId: sig.conversationId,
          fromProfileId: sig.fromProfileId,
          signalType: sig.signalType,
          payload: sig.payload,
          createdAt: sig.createdAt,
        },
      });

      return res.status(201).json({ id: sig.id });
    } catch (err) {
      console.error('Post signal error:', err);
      return res.status(500).json({ error: 'Could not relay signal.' });
    }
  });

  app.get('/api/signals', requireProfile, async (req, res) => {
    try {
      const signals = await prisma.signalMessage.findMany({
        where: { toProfileId: req.profile.id },
        orderBy: { createdAt: 'asc' },
        take: 100,
      });
      if (signals.length > 0) {
        await prisma.signalMessage.deleteMany({
          where: { id: { in: signals.map((s) => s.id) } },
        });
      }
      // Clean up stale signaling rows older than 5 minutes
      const cutoff = new Date(Date.now() - 5 * 60 * 1000);
      prisma.signalMessage.deleteMany({ where: { createdAt: { lt: cutoff } } }).catch(() => {});
      return res.json({ signals });
    } catch (err) {
      console.error('Poll signals error:', err);
      return res.status(500).json({ error: 'Could not fetch signals.' });
    }
  });

  // --- Issue & Safety Reports (Never auto-attaches E2EE plaintext!) ---
  app.post('/api/reports', optionalProfile, async (req, res) => {
    try {
      const rawCategory = String(req.body?.category || 'OTHER').toUpperCase();
      const category = VALID_REPORT_CATEGORIES.has(rawCategory) ? rawCategory : 'OTHER';
      const subject = String(req.body?.subject || '').trim().slice(0, 120);
      const description = String(req.body?.description || '').trim().slice(0, 3000);
      if (!subject || !description) {
        return res.status(400).json({ error: 'Please include both a short title and details about the issue.' });
      }
      const reportedCode = req.body?.reportedCode ? normalizeCode(req.body.reportedCode) : null;
      const conversationId = req.body?.conversationId ? String(req.body.conversationId).slice(0, 64) : null;
      const userContextNote = String(req.body?.userContextNote || '').trim().slice(0, 1000);
      const contactNote = String(req.body?.contactNote || '').trim().slice(0, 160);

      let validConvId = null;
      if (conversationId) {
        const conv = await prisma.conversation.findUnique({ where: { id: conversationId }, select: { id: true } });
        if (conv) validConvId = conv.id;
      }

      const ticketNumber = `CV-${crypto.randomInt(10000, 99999)}`;
      const report = await prisma.report.create({
        data: {
          ticketNumber,
          reporterId: req.profile?.id || null,
          reporterCode: req.profile?.chatCode || null,
          reportedCode: reportedCode || null,
          conversationId: validConvId,
          category,
          subject,
          description,
          userContextNote,
          contactNote,
          status: 'OPEN',
        },
      });

      return res.status(201).json({
        report: {
          id: report.id,
          ticketNumber: report.ticketNumber,
          status: report.status,
          category: report.category,
          createdAt: report.createdAt,
        },
      });
    } catch (err) {
      console.error('Create report error:', err);
      return res.status(500).json({ error: 'Could not submit report.' });
    }
  });

  // --- Admin Panel (Strictly protected by Google Sign-In + ADMIN_EMAILS) ---
  app.post('/api/admin/auth/google', async (req, res) => {
    try {
      const credential = typeof req.body?.credential === 'string' ? req.body.credential : '';
      if (!credential) {
        return res.status(400).json({ error: 'Google credential token is required.' });
      }
      const allowlist = getAdminEmails();
      if (allowlist.length === 0) {
        return res.status(403).json({
          error: 'ADMIN_EMAILS is not configured on the server. Add your Google email in environment variables to enable admin access.',
        });
      }
      const user = await verifyGoogleCredential(credential);
      if (!allowlist.includes(user.email)) {
        return res.status(403).json({
          error: `${user.email} is not authorized to access the Cove Admin Panel.`,
        });
      }
      setAdminSessionCookie(res, user);
      await prisma.adminAuditLog.create({
        data: {
          adminEmail: user.email,
          action: 'ADMIN_SIGN_IN',
          details: 'Signed in via Google Identity Services',
        },
      });
      return res.json({ admin: user });
    } catch (err) {
      console.error('Admin Google auth error:', err);
      return res.status(401).json({ error: err.message || 'Google Sign-In verification failed.' });
    }
  });

  app.get('/api/admin/auth/me', (req, res) => {
    const session = readAdminSession(req);
    if (!session) {
      return res.status(401).json({ error: 'Not signed in as admin.' });
    }
    return res.json({
      admin: {
        email: session.email,
        name: session.name,
        picture: session.picture,
      },
    });
  });

  app.post('/api/admin/auth/logout', (_req, res) => {
    clearAdminSessionCookie(res);
    return res.json({ ok: true });
  });

  app.get('/api/admin/stats', requireAdmin, async (_req, res) => {
    try {
      const [
        openReports,
        inReviewReports,
        resolvedReports,
        dismissedReports,
        totalProfiles,
        flaggedProfiles,
        directRooms,
        groupRooms,
        fileAgg,
        auditLogs,
      ] = await Promise.all([
        prisma.report.count({ where: { status: 'OPEN' } }),
        prisma.report.count({ where: { status: 'IN_REVIEW' } }),
        prisma.report.count({ where: { status: 'RESOLVED' } }),
        prisma.report.count({ where: { status: 'DISMISSED' } }),
        prisma.profile.count(),
        prisma.profile.count({ where: { isFlagged: true } }),
        prisma.conversation.count({ where: { type: 'DIRECT' } }),
        prisma.conversation.count({ where: { type: 'GROUP' } }),
        prisma.encryptedFile.aggregate({ _sum: { totalBytes: true }, _count: { id: true } }),
        prisma.adminAuditLog.findMany({ orderBy: { createdAt: 'desc' }, take: 20 }),
      ]);

      return res.json({
        reports: {
          open: openReports,
          inReview: inReviewReports,
          resolved: resolvedReports,
          dismissed: dismissedReports,
          total: openReports + inReviewReports + resolvedReports + dismissedReports,
        },
        profiles: { total: totalProfiles, flagged: flaggedProfiles },
        conversations: { direct: directRooms, group: groupRooms },
        relayFiles: {
          count: fileAgg._count.id || 0,
          totalBytes: Number(fileAgg._sum.totalBytes || 0),
        },
        auditLogs,
      });
    } catch (err) {
      console.error('Admin stats error:', err);
      return res.status(500).json({ error: 'Could not load admin metrics.' });
    }
  });

  app.get('/api/admin/reports', requireAdmin, async (req, res) => {
    try {
      const status = String(req.query.status || '').toUpperCase();
      const category = String(req.query.category || '').toUpperCase();
      const q = String(req.query.q || '').trim();

      const where = {};
      if (VALID_REPORT_STATUSES.has(status)) where.status = status;
      if (VALID_REPORT_CATEGORIES.has(category)) where.category = category;
      if (q) {
        where.OR = [
          { ticketNumber: { contains: q, mode: 'insensitive' } },
          { subject: { contains: q, mode: 'insensitive' } },
          { description: { contains: q, mode: 'insensitive' } },
          { reporterCode: { contains: q, mode: 'insensitive' } },
          { reportedCode: { contains: q, mode: 'insensitive' } },
        ];
      }

      const reports = await prisma.report.findMany({
        where,
        orderBy: [{ status: 'asc' }, { createdAt: 'desc' }],
        take: 150,
      });

      return res.json({ reports });
    } catch (err) {
      console.error('Admin list reports error:', err);
      return res.status(500).json({ error: 'Could not load reports.' });
    }
  });

  app.patch('/api/admin/reports/:id', requireAdmin, async (req, res) => {
    try {
      const existing = await prisma.report.findUnique({ where: { id: req.params.id } });
      if (!existing) return res.status(404).json({ error: 'Report not found.' });

      const data = {};
      if (req.body?.status !== undefined) {
        const status = String(req.body.status).toUpperCase();
        if (!VALID_REPORT_STATUSES.has(status)) {
          return res.status(400).json({ error: 'Invalid report status.' });
        }
        data.status = status;
        if (status === 'RESOLVED' || status === 'DISMISSED') {
          data.resolvedByEmail = req.admin.email;
          data.resolvedAt = new Date();
        } else {
          data.resolvedByEmail = null;
          data.resolvedAt = null;
        }
      }
      if (req.body?.priority !== undefined) {
        const priority = String(req.body.priority).toUpperCase();
        if (VALID_PRIORITIES.has(priority)) data.priority = priority;
      }
      if (req.body?.adminNotes !== undefined) {
        data.adminNotes = String(req.body.adminNotes).trim().slice(0, 2000);
      }

      const updated = await prisma.report.update({
        where: { id: existing.id },
        data,
      });

      await prisma.adminAuditLog.create({
        data: {
          adminEmail: req.admin.email,
          action: 'REPORT_UPDATED',
          targetId: updated.ticketNumber,
          details: `Status: ${updated.status} · Priority: ${updated.priority}`,
        },
      });

      return res.json({ report: updated });
    } catch (err) {
      console.error('Admin update report error:', err);
      return res.status(500).json({ error: 'Could not update report.' });
    }
  });

  app.post('/api/admin/codes/:code/flag', requireAdmin, async (req, res) => {
    try {
      const code = normalizeCode(req.params.code);
      const flagged = Boolean(req.body?.flagged);
      const reason = String(req.body?.reason || '').trim().slice(0, 300);

      if (code.startsWith('GRP-')) {
        const conv = await prisma.conversation.findUnique({ where: { inviteCode: code } });
        if (!conv) return res.status(404).json({ error: `Group ${code} not found.` });
        await prisma.conversation.update({
          where: { id: conv.id },
          data: { isDisabled: flagged },
        });
        await prisma.adminAuditLog.create({
          data: {
            adminEmail: req.admin.email,
            action: flagged ? 'GROUP_DISABLED' : 'GROUP_ENABLED',
            targetId: code,
            details: reason,
          },
        });
        return res.json({ ok: true, code, type: 'GROUP', isDisabled: flagged });
      }

      const profile = await prisma.profile.findUnique({ where: { chatCode: code } });
      if (!profile) return res.status(404).json({ error: `Chat code ${code} not found.` });
      await prisma.profile.update({
        where: { id: profile.id },
        data: { isFlagged: flagged, flaggedReason: flagged ? reason : null },
      });
      await prisma.adminAuditLog.create({
        data: {
          adminEmail: req.admin.email,
          action: flagged ? 'CODE_FLAGGED' : 'CODE_UNFLAGGED',
          targetId: code,
          details: reason,
        },
      });
      return res.json({ ok: true, code, type: 'PROFILE', isFlagged: flagged });
    } catch (err) {
      console.error('Admin flag code error:', err);
      return res.status(500).json({ error: 'Could not update code status.' });
    }
  });

  app.use('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  return app;
}

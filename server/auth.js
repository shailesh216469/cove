import crypto from 'node:crypto';
import { OAuth2Client } from 'google-auth-library';
import { prisma } from './db.js';

const SESSION_COOKIE = 'cove_admin_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

// Generate an ephemeral fallback secret only when unset in dev so signatures still fail safely across restarts.
const FALLBACK_DEV_SECRET = crypto.randomBytes(32).toString('hex');

function getSessionSecret() {
  return process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16
    ? process.env.SESSION_SECRET
    : FALLBACK_DEV_SECRET;
}

export function getAdminEmails() {
  return (process.env.ADMIN_EMAILS || '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

export function getGoogleClientId() {
  return (process.env.GOOGLE_CLIENT_ID || '').trim();
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

export function generateAuthToken() {
  return crypto.randomBytes(32).toString('base64url');
}

export function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function publicProfile(profile) {
  if (!profile) return null;
  return {
    id: profile.id,
    chatCode: profile.chatCode,
    displayName: profile.displayName,
    bio: profile.bio || '',
    avatarColor: profile.avatarColor || '#2d6a5c',
    avatarEmoji: profile.avatarEmoji || '🌿',
    avatarDataUrl: profile.avatarDataUrl || null,
    identityPubJwk: profile.identityPubJwk,
    signingPubJwk: profile.signingPubJwk,
    readReceipts: Boolean(profile.readReceipts),
    typingPrivacy: Boolean(profile.typingPrivacy),
    isFlagged: Boolean(profile.isFlagged),
    lastSeenAt: profile.lastSeenAt,
    createdAt: profile.createdAt,
  };
}

export async function requireProfile(req, res, next) {
  try {
    const authHeader = req.get('authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!token || token.length < 20) {
      return res.status(401).json({ error: 'Profile authentication token is required.' });
    }
    const tokenHash = hashToken(token);
    const profile = await prisma.profile.findFirst({
      where: { authTokenHash: tokenHash },
    });
    if (!profile || !safeEqualHex(profile.authTokenHash, tokenHash)) {
      return res.status(401).json({ error: 'Invalid or expired profile token.' });
    }
    req.profile = profile;
    // Best-effort heartbeat update (avoid blocking hot paths on errors)
    const staleMs = Date.now() - new Date(profile.lastSeenAt).getTime();
    if (staleMs > 60_000) {
      prisma.profile
        .update({ where: { id: profile.id }, data: { lastSeenAt: new Date() } })
        .catch(() => {});
    }
    return next();
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: 'Authentication check failed.' });
  }
}

export async function optionalProfile(req, _res, next) {
  try {
    const authHeader = req.get('authorization') || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (token && token.length >= 20) {
      const tokenHash = hashToken(token);
      const profile = await prisma.profile.findFirst({
        where: { authTokenHash: tokenHash },
      });
      if (profile && safeEqualHex(profile.authTokenHash, tokenHash)) {
        req.profile = profile;
      }
    }
  } catch {
    // Non-fatal for optional auth routes like issue reporting.
  }
  return next();
}

function signSessionPayload(payload) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionCookie(cookieValue) {
  if (!cookieValue || typeof cookieValue !== 'string') return null;
  const parts = cookieValue.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expected = crypto
    .createHmac('sha256', getSessionSecret())
    .update(encoded)
    .digest('base64url');
  if (!safeEqualHex(sig, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload.email || !payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

export async function verifyGoogleCredential(idToken) {
  const clientId = getGoogleClientId();
  if (!clientId) {
    throw new Error('GOOGLE_CLIENT_ID is not configured on the server.');
  }
  const client = new OAuth2Client(clientId);
  const ticket = await client.verifyIdToken({
    idToken,
    audience: clientId,
  });
  const payload = ticket.getPayload();
  if (!payload || !payload.email || !payload.email_verified) {
    throw new Error('Google account email could not be verified.');
  }
  return {
    email: payload.email.toLowerCase(),
    name: payload.name || payload.email,
    picture: payload.picture || null,
  };
}

export function setAdminSessionCookie(res, adminInfo) {
  const token = signSessionPayload({
    email: adminInfo.email,
    name: adminInfo.name,
    picture: adminInfo.picture,
    exp: Date.now() + SESSION_TTL_MS,
  });
  const isSecure =
    process.env.NODE_ENV === 'production' || Boolean(process.env.NETLIFY);
  res.cookie(SESSION_COOKIE, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: isSecure,
    path: '/',
    maxAge: SESSION_TTL_MS,
  });
}

export function clearAdminSessionCookie(res) {
  res.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
  });
}

export function readAdminSession(req) {
  const cookieVal = req.cookies?.[SESSION_COOKIE];
  const session = verifySessionCookie(cookieVal);
  if (!session) return null;
  const allowlist = getAdminEmails();
  if (allowlist.length > 0 && !allowlist.includes(session.email.toLowerCase())) {
    return null;
  }
  return session;
}

export function requireAdmin(req, res, next) {
  const session = readAdminSession(req);
  if (!session) {
    return res.status(401).json({ error: 'Admin Google Sign-In session required.' });
  }
  req.admin = session;
  return next();
}

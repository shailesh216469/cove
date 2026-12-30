/**
 * Cove End-to-End Encryption Engine (Web Crypto API)
 *
 * - Identity keys: ECDH P-256 (key agreement) + ECDSA P-256 (message authenticity)
 * - 1v1 messages: Dual-DH (identity DH || per-message ephemeral ECDH) -> HKDF-SHA-256 -> AES-256-GCM + ECDSA signature
 * - Group messages: Random 256-bit AES-GCM Group Sender Key, wrapped individually per member via pairwise ECDH + ECDSA
 * - Files: Per-file random 256-bit AES-GCM key with unique counter-derived IV per chunk
 * - Backups: PBKDF2-SHA-256 (210,000 iterations) + AES-256-GCM encrypted `.covekey` bundle
 * - Storage: Private keys & local sent-message cache stored strictly inside browser IndexedDB
 */

const DB_NAME = 'cove-secure-vault-v1';
const DB_VERSION = 1;
const STORE_KV = 'kv';
const STORE_CACHE = 'sentCache';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function bufToB64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function b64ToBuf(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bufToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a instanceof Uint8Array ? a : new Uint8Array(a), offset);
    offset += a.byteLength;
  }
  return out;
}

function openVault() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_KV)) db.createObjectStore(STORE_KV);
      if (!db.objectStoreNames.contains(STORE_CACHE)) db.createObjectStore(STORE_CACHE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function kvGet(key) {
  const db = await openVault();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readonly');
    const req = tx.objectStore(STORE_KV).get(key);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function kvSet(key, val) {
  const db = await openVault();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_KV, 'readwrite');
    tx.objectStore(STORE_KV).put(val, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

async function kvClearAll() {
  const db = await openVault();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_KV, STORE_CACHE], 'readwrite');
    tx.objectStore(STORE_KV).clear();
    tx.objectStore(STORE_CACHE).clear();
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
}

export async function cacheLocalPlaintext(messageId, payloadObj) {
  const db = await openVault();
  return new Promise((resolve) => {
    const tx = db.transaction(STORE_CACHE, 'readwrite');
    tx.objectStore(STORE_CACHE).put(payloadObj, messageId);
    tx.oncomplete = () => resolve();
    tx.onerror = () => resolve();
  });
}

export async function getCachedPlaintext(messageId) {
  const db = await openVault();
  return new Promise((resolve) => {
    const tx = db.transaction(STORE_CACHE, 'readonly');
    const req = tx.objectStore(STORE_CACHE).get(messageId);
    req.onsuccess = () => resolve(req.result ?? null);
    req.onerror = () => resolve(null);
  });
}

export async function generateIdentityKeys() {
  const ecdh = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const ecdsa = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const [identityPubJwk, identityPrivJwk, signingPubJwk, signingPrivJwk] = await Promise.all([
    crypto.subtle.exportKey('jwk', ecdh.publicKey),
    crypto.subtle.exportKey('jwk', ecdh.privateKey),
    crypto.subtle.exportKey('jwk', ecdsa.publicKey),
    crypto.subtle.exportKey('jwk', ecdsa.privateKey),
  ]);
  return { identityPubJwk, identityPrivJwk, signingPubJwk, signingPrivJwk };
}

export async function saveLocalSession(session) {
  await kvSet('session', session);
}

export async function loadLocalSession() {
  return kvGet('session');
}

export async function clearLocalVault() {
  await kvClearAll();
}

export async function saveGroupKeyLocally(conversationId, keyVersion, rawKeyB64) {
  await kvSet(`grpkey:${conversationId}:${keyVersion}`, rawKeyB64);
}

export async function loadGroupKeyLocally(conversationId, keyVersion) {
  return kvGet(`grpkey:${conversationId}:${keyVersion}`);
}

export async function saveVerifiedSafetyNumber(conversationId, safetyNumber) {
  await kvSet(`verified:${conversationId}`, { safetyNumber, at: new Date().toISOString() });
}

export async function getVerifiedSafetyNumber(conversationId) {
  return kvGet(`verified:${conversationId}`);
}

function importEcdhPub(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

function importEcdhPriv(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

function importEcdsaPub(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
}

function importEcdsaPriv(jwk) {
  return crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
}

async function hkdfToAesKey(ikmBytes, saltStr, infoStr) {
  const baseKey = await crypto.subtle.importKey('raw', ikmBytes, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: enc.encode(saltStr),
      info: enc.encode(infoStr),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function signBytes(signingPrivJwk, bytes) {
  const key = await importEcdsaPriv(signingPrivJwk);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, bytes);
  return bufToB64(sig);
}

async function verifyBytes(signingPubJwk, sigB64, bytes) {
  try {
    const key = await importEcdsaPub(signingPubJwk);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, b64ToBuf(sigB64), bytes);
  } catch {
    return false;
  }
}

/**
 * Signal-style 60-digit Safety Number computed from both parties' public identity keys.
 */
export async function computeSafetyNumber(pubJwkA, pubJwkB) {
  const norm = (j) => `${j.x}.${j.y}`;
  const pair = [norm(pubJwkA), norm(pubJwkB)].sort().join('|cove-safety-v1|');
  const hash1 = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(pair)));
  const hash2 = new Uint8Array(await crypto.subtle.digest('SHA-256', concatBytes(hash1, enc.encode('r2'))));
  const combined = concatBytes(hash1, hash2);

  // Produce 12 five-digit groups (60 digits)
  const groups = [];
  for (let i = 0; i < 12; i += 1) {
    const offset = i * 4;
    const num =
      ((combined[offset] << 24) |
        (combined[offset + 1] << 16) |
        (combined[offset + 2] << 8) |
        combined[offset + 3]) >>>
      0;
    groups.push(String(num % 100000).padStart(5, '0'));
  }
  return groups.join(' ');
}

/**
 * Compute short human fingerprint for a single profile key (shown in Profile & Settings).
 */
export async function computeKeyFingerprint(identityPubJwk) {
  const raw = enc.encode(`${identityPubJwk.crv}:${identityPubJwk.x}:${identityPubJwk.y}`);
  const digest = await crypto.subtle.digest('SHA-256', raw);
  const hex = bufToHex(digest).toUpperCase().slice(0, 24);
  return hex.match(/.{1,4}/g).join(' ');
}

/**
 * Encrypt a 1v1 message with Dual-DH (identity DH + per-message ephemeral ECDH)
 * plus ECDSA signature over ciphertext, iv, ephemeral public key, and conversation ID.
 */
export async function encryptDirectMessage({
  conversationId,
  payloadObj,
  myKeys,
  peerIdentityPubJwk,
  seq = 0,
}) {
  const ephPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const ephPubJwk = await crypto.subtle.exportKey('jwk', ephPair.publicKey);
  const peerPub = await importEcdhPub(peerIdentityPubJwk);
  const myPriv = await importEcdhPriv(myKeys.identityPrivJwk);

  const [identityDh, ephDh] = await Promise.all([
    crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, myPriv, 256),
    crypto.subtle.deriveBits({ name: 'ECDH', public: peerPub }, ephPair.privateKey, 256),
  ]);

  const ikm = concatBytes(new Uint8Array(identityDh), new Uint8Array(ephDh));
  const aesKey = await hkdfToAesKey(ikm, conversationId, 'cove-direct-e2ee-v1');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = enc.encode(JSON.stringify(payloadObj));

  const ciphertextBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(conversationId) },
    aesKey,
    plaintext
  );
  const ciphertext = bufToB64(ciphertextBuf);
  const ivB64 = bufToB64(iv);
  const authData = enc.encode(`${conversationId}|${ivB64}|${ephPubJwk.x}.${ephPubJwk.y}|${ciphertext}`);
  const signature = await signBytes(myKeys.signingPrivJwk, authData);

  return {
    ciphertext,
    iv: ivB64,
    ephemeralPub: ephPubJwk,
    signature,
    keyVersion: 1,
    seq,
  };
}

/**
 * Decrypt a 1v1 message from peer (or read own cached plaintext from IndexedDB).
 */
export async function decryptDirectMessage({
  message,
  conversationId,
  myProfileId,
  myKeys,
  peerIdentityPubJwk,
  peerSigningPubJwk,
}) {
  if (message.senderId === myProfileId) {
    const cached = await getCachedPlaintext(message.id);
    if (cached) return { payload: cached, verified: true, fromCache: true };
    return { payload: { kind: 'text', text: 'Sent encrypted message (local preview cleared)' }, verified: true };
  }

  const peerIdPub = await importEcdhPub(peerIdentityPubJwk);
  const ephPub = await importEcdhPub(message.ephemeralPub);
  const myPriv = await importEcdhPriv(myKeys.identityPrivJwk);

  const authData = enc.encode(
    `${conversationId}|${message.iv}|${message.ephemeralPub.x}.${message.ephemeralPub.y}|${message.ciphertext}`
  );
  const verified = await verifyBytes(peerSigningPubJwk, message.signature, authData);

  const [identityDh, ephDh] = await Promise.all([
    crypto.subtle.deriveBits({ name: 'ECDH', public: peerIdPub }, myPriv, 256),
    crypto.subtle.deriveBits({ name: 'ECDH', public: ephPub }, myPriv, 256),
  ]);

  const ikm = concatBytes(new Uint8Array(identityDh), new Uint8Array(ephDh));
  const aesKey = await hkdfToAesKey(ikm, conversationId, 'cove-direct-e2ee-v1');

  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBuf(message.iv), additionalData: enc.encode(conversationId) },
    aesKey,
    b64ToBuf(message.ciphertext)
  );
  return { payload: JSON.parse(dec.decode(ptBuf)), verified };
}

/**
 * Generate a fresh 256-bit Group Sender Key (returned as base64).
 */
export function generateGroupSenderKeyB64() {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return bufToB64(raw);
}

/**
 * Wrap a Group Sender Key for a specific recipient (including self) via pairwise ephemeral ECDH.
 */
export async function wrapGroupKeyForMember({
  conversationId,
  keyVersion,
  rawGroupKeyB64,
  recipientId,
  recipientIdentityPubJwk,
  myKeys,
}) {
  const ephPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const ephPubJwk = await crypto.subtle.exportKey('jwk', ephPair.publicKey);
  const recipPub = await importEcdhPub(recipientIdentityPubJwk);

  const ephDh = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: recipPub },
    ephPair.privateKey,
    256
  );
  const wrapKey = await hkdfToAesKey(
    new Uint8Array(ephDh),
    `${conversationId}:${keyVersion}`,
    'cove-group-wrap-v1'
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrapKey,
    b64ToBuf(rawGroupKeyB64)
  );
  const ciphertext = bufToB64(ctBuf);
  const ivB64 = bufToB64(iv);
  const authData = enc.encode(`${conversationId}|${keyVersion}|${ivB64}|${ephPubJwk.x}.${ephPubJwk.y}|${ciphertext}`);
  const signature = await signBytes(myKeys.signingPrivJwk, authData);

  return {
    recipientId,
    keyVersion,
    ephemeralPub: ephPubJwk,
    iv: ivB64,
    ciphertext,
    signature,
  };
}

/**
 * Unwrap a Group Sender Key addressed to me using my identity private key.
 */
export async function unwrapGroupKey({
  envelope,
  conversationId,
  senderSigningPubJwk,
  myKeys,
}) {
  const authData = enc.encode(
    `${conversationId}|${envelope.keyVersion}|${envelope.iv}|${envelope.ephemeralPub.x}.${envelope.ephemeralPub.y}|${envelope.ciphertext}`
  );
  if (senderSigningPubJwk) {
    const ok = await verifyBytes(senderSigningPubJwk, envelope.signature, authData);
    if (!ok) throw new Error('Group key envelope signature verification failed.');
  }
  const ephPub = await importEcdhPub(envelope.ephemeralPub);
  const myPriv = await importEcdhPriv(myKeys.identityPrivJwk);
  const ephDh = await crypto.subtle.deriveBits({ name: 'ECDH', public: ephPub }, myPriv, 256);
  const wrapKey = await hkdfToAesKey(
    new Uint8Array(ephDh),
    `${conversationId}:${envelope.keyVersion}`,
    'cove-group-wrap-v1'
  );
  const rawBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBuf(envelope.iv) },
    wrapKey,
    b64ToBuf(envelope.ciphertext)
  );
  return bufToB64(rawBuf);
}

/**
 * Encrypt a group message with the Group Sender Key + sender ECDSA signature.
 */
export async function encryptGroupMessage({
  conversationId,
  keyVersion,
  rawGroupKeyB64,
  payloadObj,
  myKeys,
  seq = 0,
}) {
  const aesKey = await crypto.subtle.importKey(
    'raw',
    b64ToBuf(rawGroupKeyB64),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = enc.encode(`${conversationId}:v${keyVersion}`);
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    enc.encode(JSON.stringify(payloadObj))
  );
  const ciphertext = bufToB64(ctBuf);
  const ivB64 = bufToB64(iv);
  const authData = enc.encode(`${conversationId}|v${keyVersion}|${ivB64}|${ciphertext}`);
  const signature = await signBytes(myKeys.signingPrivJwk, authData);

  return {
    ciphertext,
    iv: ivB64,
    keyVersion,
    signature,
    seq,
  };
}

export async function decryptGroupMessage({
  message,
  conversationId,
  rawGroupKeyB64,
  senderSigningPubJwk,
}) {
  const authData = enc.encode(
    `${conversationId}|v${message.keyVersion}|${message.iv}|${message.ciphertext}`
  );
  const verified = senderSigningPubJwk
    ? await verifyBytes(senderSigningPubJwk, message.signature, authData)
    : false;
  const aesKey = await crypto.subtle.importKey(
    'raw',
    b64ToBuf(rawGroupKeyB64),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const aad = enc.encode(`${conversationId}:v${message.keyVersion}`);
  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBuf(message.iv), additionalData: aad },
    aesKey,
    b64ToBuf(message.ciphertext)
  );
  return { payload: JSON.parse(dec.decode(ptBuf)), verified };
}

/**
 * File Chunk AES-GCM Encryption (deterministic unique IV per chunk index).
 */
export function generateFileCipherParams() {
  return {
    fileKeyB64: bufToB64(crypto.getRandomValues(new Uint8Array(32))),
    baseIvB64: bufToB64(crypto.getRandomValues(new Uint8Array(12))),
  };
}

function deriveChunkIv(baseIvBytes, chunkIndex) {
  const iv = new Uint8Array(baseIvBytes);
  const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  const tail = view.getUint32(8, false) ^ (chunkIndex >>> 0);
  view.setUint32(8, tail, false);
  return iv;
}

export async function encryptFileChunk(fileKeyB64, baseIvB64, chunkIndex, plainBytes) {
  const key = await crypto.subtle.importKey('raw', b64ToBuf(fileKeyB64), 'AES-GCM', false, ['encrypt']);
  const iv = deriveChunkIv(b64ToBuf(baseIvB64), chunkIndex);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
  return new Uint8Array(ct);
}

export async function decryptFileChunk(fileKeyB64, baseIvB64, chunkIndex, cipherBytes) {
  const key = await crypto.subtle.importKey('raw', b64ToBuf(fileKeyB64), 'AES-GCM', false, ['decrypt']);
  const iv = deriveChunkIv(b64ToBuf(baseIvB64), chunkIndex);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBytes);
  return new Uint8Array(pt);
}

/**
 * Passphrase-encrypted `.covekey` identity backup & restore (no signup needed across devices).
 */
export async function exportEncryptedBackup(session, passphrase) {
  if (!passphrase || passphrase.length < 6) {
    throw new Error('Use a passphrase with at least 6 characters.');
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 210_000, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    enc.encode(JSON.stringify(session))
  );
  return JSON.stringify(
    {
      format: 'cove-identity-backup-v1',
      chatCode: session.profile.chatCode,
      salt: bufToB64(salt),
      iv: bufToB64(iv),
      ciphertext: bufToB64(ct),
      exportedAt: new Date().toISOString(),
    },
    null,
    2
  );
}

export async function importEncryptedBackup(jsonText, passphrase) {
  const parsed = JSON.parse(jsonText);
  if (parsed.format !== 'cove-identity-backup-v1') {
    throw new Error('This file is not a valid Cove backup (.covekey).');
  }
  const base = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64ToBuf(parsed.salt), iterations: 210_000, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBuf(parsed.iv) },
    key,
    b64ToBuf(parsed.ciphertext)
  );
  const session = JSON.parse(dec.decode(pt));
  if (!session?.authToken || !session?.keys?.identityPrivJwk || !session?.profile?.chatCode) {
    throw new Error('Backup content is incomplete.');
  }
  return session;
}

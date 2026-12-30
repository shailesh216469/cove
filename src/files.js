/**
 * Unlimited Any-Type Encrypted File Transfer Engine
 *
 * Accepts ANY file type (no MIME restrictions):
 * 1) Direct Peer-to-Peer WebRTC DataChannel (truly unlimited file size, streamed in 64 KB encrypted chunks)
 * 2) Encrypted Chunked Relay (1.5 MB AES-GCM chunks uploaded to PostgreSQL so recipients download anytime)
 */

import { api } from './api.js';
import {
  encryptFileChunk,
  decryptFileChunk,
  generateFileCipherParams,
} from './crypto.js';

const P2P_CHUNK_SIZE = 64 * 1024; // 64 KB per WebRTC frame
const RELAY_CHUNK_SIZE = 1.5 * 1024 * 1024; // 1.5 MB per HTTP chunk (under serverless body limits)
const ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];

// Active peer connections keyed by transferId
const outgoingTransfers = new Map();
const incomingTransfers = new Map();
const completedLocalFiles = new Map(); // transferId -> { blob, url, name, mime, size }

export function formatBytes(bytes) {
  const num = Number(bytes) || 0;
  if (num < 1024) return `${num} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = num / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val < 10 ? val.toFixed(1) : Math.round(val)} ${units[i]}`;
}

export function getLocalFileUrl(transferId) {
  return completedLocalFiles.get(transferId)?.url || null;
}

export function cacheLocalBlob(transferId, file) {
  if (completedLocalFiles.has(transferId)) return completedLocalFiles.get(transferId);
  const url = URL.createObjectURL(file);
  const entry = {
    blob: file,
    url,
    name: file.name,
    mime: file.type || 'application/octet-stream',
    size: file.size,
  };
  completedLocalFiles.set(transferId, entry);
  return entry;
}

export async function uploadEncryptedFileRelay({
  conversationId,
  file,
  onProgress = () => {},
  chunkSize = RELAY_CHUNK_SIZE,
}) {
  const { fileKeyB64, baseIvB64 } = generateFileCipherParams();
  const safeChunkSize = Math.max(64 * 1024, Math.min(chunkSize, RELAY_CHUNK_SIZE));
  const chunkCount = Math.max(1, Math.ceil(file.size / safeChunkSize));

  const init = await api.initFile({
    conversationId,
    totalBytes: file.size,
    chunkCount,
    sha256Hex: null,
  });

  const fileId = init.fileId;
  for (let i = 0; i < chunkCount; i += 1) {
    const start = i * safeChunkSize;
    const end = Math.min(file.size, start + safeChunkSize);
    const plainSlice = new Uint8Array(await file.slice(start, end).arrayBuffer());
    const cipherBytes = await encryptFileChunk(fileKeyB64, baseIvB64, i, plainSlice);
    await api.uploadChunk(fileId, i, cipherBytes);
    onProgress({
      transferred: end,
      total: file.size,
      percent: file.size === 0 ? 100 : Math.round((end / file.size) * 100),
      mode: 'relay',
    });
  }

  await api.completeFile(fileId);
  cacheLocalBlob(fileId, file);

  return {
    kind: 'file',
    transport: 'relay',
    fileId,
    name: file.name || 'attachment',
    mime: file.type || 'application/octet-stream',
    size: file.size,
    chunkCount,
    chunkSize: safeChunkSize,
    fileKeyB64,
    baseIvB64,
  };
}

export async function downloadEncryptedFileRelay(meta, onProgress = () => {}) {
  const existing = completedLocalFiles.get(meta.fileId);
  if (existing) return existing;

  const chunks = [];
  let loaded = 0;
  for (let i = 0; i < meta.chunkCount; i += 1) {
    const cipherBytes = await api.downloadChunk(meta.fileId, i);
    const plainBytes = await decryptFileChunk(meta.fileKeyB64, meta.baseIvB64, i, cipherBytes);
    chunks.push(plainBytes);
    loaded += plainBytes.byteLength;
    onProgress({
      transferred: loaded,
      total: meta.size,
      percent: meta.size === 0 ? 100 : Math.round((loaded / meta.size) * 100),
    });
  }

  const blob = new Blob(chunks, { type: meta.mime || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const entry = { blob, url, name: meta.name, mime: meta.mime, size: meta.size };
  completedLocalFiles.set(meta.fileId, entry);
  return entry;
}

/**
 * Attempt Direct WebRTC P2P encrypted file transfer (unlimited file size, browser-to-browser).
 * Resolves with `{ ok: true, meta }` once the channel connects & finishes,
 * or `{ ok: false, reason }` if peer doesn't answer in time so caller can fall back to Encrypted Relay.
 */
export async function startP2PFileOffer({
  conversationId,
  peerProfileId,
  file,
  onProgress = () => {},
  timeoutMs = 3500,
}) {
  if (!window.RTCPeerConnection || !peerProfileId) {
    return { ok: false, reason: 'unavailable' };
  }

  const { fileKeyB64, baseIvB64 } = generateFileCipherParams();
  const transferId = `p2p-${crypto.randomUUID()}`;
  const chunkCount = Math.max(1, Math.ceil(file.size / P2P_CHUNK_SIZE));

  const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
  const dc = pc.createDataChannel('cove-files', { ordered: true });
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = 256 * 1024;

  const transfer = {
    transferId,
    conversationId,
    peerProfileId,
    pc,
    dc,
    file,
    fileKeyB64,
    baseIvB64,
    chunkCount,
    connected: false,
    started: false,
  };
  outgoingTransfers.set(transferId, transfer);

  pc.addEventListener('icecandidate', (evt) => {
    if (evt.candidate) {
      api
        .sendSignal({
          conversationId,
          toProfileId: peerProfileId,
          signalType: 'p2p:ice',
          payload: { transferId, role: 'sender', candidate: evt.candidate.toJSON() },
        })
        .catch(() => {});
    }
  });

  const meta = {
    kind: 'file',
    transport: 'p2p',
    fileId: transferId,
    name: file.name || 'attachment',
    mime: file.type || 'application/octet-stream',
    size: file.size,
    chunkCount,
    chunkSize: P2P_CHUNK_SIZE,
    fileKeyB64,
    baseIvB64,
  };
  cacheLocalBlob(transferId, file);

  const openPromise = new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (!transfer.connected) {
        cleanupTransfer(transferId);
        resolve({ ok: false, reason: 'peer-offline' });
      }
    }, timeoutMs);

    dc.addEventListener('open', async () => {
      clearTimeout(timer);
      transfer.connected = true;
      resolve({ ok: true, meta });
      await streamEncryptedOverDataChannel(transfer, onProgress);
    });

    dc.addEventListener('error', () => {
      clearTimeout(timer);
      if (!transfer.connected) {
        cleanupTransfer(transferId);
        resolve({ ok: false, reason: 'dc-error' });
      }
    });
  });

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await api.sendSignal({
    conversationId,
    toProfileId: peerProfileId,
    signalType: 'p2p:offer',
    payload: {
      transferId,
      sdp: offer.sdp,
      type: offer.type,
      meta: { chunkCount, size: file.size },
    },
  });

  return openPromise;
}

async function streamEncryptedOverDataChannel(transfer, onProgress) {
  const { dc, file, fileKeyB64, baseIvB64, chunkCount, transferId } = transfer;
  transfer.started = true;

  for (let i = 0; i < chunkCount; i += 1) {
    if (dc.readyState !== 'open') break;
    const start = i * P2P_CHUNK_SIZE;
    const end = Math.min(file.size, start + P2P_CHUNK_SIZE);
    const plain = new Uint8Array(await file.slice(start, end).arrayBuffer());
    const cipher = await encryptFileChunk(fileKeyB64, baseIvB64, i, plain);

    // Frame header: 4-byte uint32 chunkIndex + encrypted payload
    const frame = new Uint8Array(4 + cipher.byteLength);
    new DataView(frame.buffer).setUint32(0, i, false);
    frame.set(cipher, 4);

    if (dc.bufferedAmount > 1024 * 1024) {
      await new Promise((res) => {
        dc.addEventListener('bufferedamountlow', res, { once: true });
      });
    }
    dc.send(frame);
    onProgress({
      transferred: end,
      total: file.size,
      percent: file.size === 0 ? 100 : Math.round((end / file.size) * 100),
      mode: 'p2p',
    });
  }
  if (dc.readyState === 'open') {
    dc.send(JSON.stringify({ done: true, transferId }));
  }
}

export async function handleIncomingWebRtcSignal(signal, { onP2PProgress = () => {}, onP2PFileReady = () => {} } = {}) {
  const { conversationId, fromProfileId, signalType, payload } = signal;
  const transferId = payload?.transferId;
  if (!transferId) return;

  if (signalType === 'p2p:offer') {
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const incoming = {
      transferId,
      conversationId,
      fromProfileId,
      pc,
      cipherChunks: new Map(),
      expectedChunks: payload.meta?.chunkCount || 1,
      expectedSize: payload.meta?.size || 0,
      doneReceived: false,
      keyParams: null,
    };
    incomingTransfers.set(transferId, incoming);

    pc.addEventListener('icecandidate', (evt) => {
      if (evt.candidate) {
        api
          .sendSignal({
            conversationId,
            toProfileId: fromProfileId,
            signalType: 'p2p:ice',
            payload: { transferId, role: 'receiver', candidate: evt.candidate.toJSON() },
          })
          .catch(() => {});
      }
    });

    pc.addEventListener('datachannel', (evt) => {
      const dc = evt.channel;
      dc.binaryType = 'arraybuffer';
      dc.addEventListener('message', async (msgEvt) => {
        if (typeof msgEvt.data === 'string') {
          try {
            const ctrl = JSON.parse(msgEvt.data);
            if (ctrl.done) {
              incoming.doneReceived = true;
              await finalizeIncomingP2P(transferId, onP2PFileReady);
            }
          } catch {
            // ignore
          }
          return;
        }
        const buf = new Uint8Array(msgEvt.data);
        if (buf.byteLength < 4) return;
        const idx = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0, false);
        incoming.cipherChunks.set(idx, buf.subarray(4));
        onP2PProgress({
          transferId,
          receivedChunks: incoming.cipherChunks.size,
          expectedChunks: incoming.expectedChunks,
          percent: Math.round((incoming.cipherChunks.size / incoming.expectedChunks) * 100),
        });
      });
    });

    await pc.setRemoteDescription({ type: payload.type, sdp: payload.sdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await api.sendSignal({
      conversationId,
      toProfileId: fromProfileId,
      signalType: 'p2p:answer',
      payload: { transferId, sdp: answer.sdp, type: answer.type },
    });
  } else if (signalType === 'p2p:answer') {
    const t = outgoingTransfers.get(transferId);
    if (t && !t.pc.currentRemoteDescription) {
      await t.pc.setRemoteDescription({ type: payload.type, sdp: payload.sdp });
    }
  } else if (signalType === 'p2p:ice') {
    const target =
      payload.role === 'receiver'
        ? outgoingTransfers.get(transferId)
        : incomingTransfers.get(transferId);
    if (target && payload.candidate) {
      target.pc.addIceCandidate(payload.candidate).catch(() => {});
    }
  }
}

export async function attachP2PKeyMetadata(meta, onP2PFileReady = () => {}) {
  const incoming = incomingTransfers.get(meta.fileId);
  if (!incoming) return;
  incoming.keyParams = meta;
  if (incoming.doneReceived) {
    await finalizeIncomingP2P(meta.fileId, onP2PFileReady);
  }
}

async function finalizeIncomingP2P(transferId, onP2PFileReady) {
  const incoming = incomingTransfers.get(transferId);
  if (!incoming || !incoming.doneReceived || !incoming.keyParams) return;
  const meta = incoming.keyParams;
  const chunks = [];
  for (let i = 0; i < meta.chunkCount; i += 1) {
    const cipher = incoming.cipherChunks.get(i);
    if (!cipher) continue;
    const plain = await decryptFileChunk(meta.fileKeyB64, meta.baseIvB64, i, cipher);
    chunks.push(plain);
  }
  const blob = new Blob(chunks, { type: meta.mime || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const entry = { blob, url, name: meta.name, mime: meta.mime, size: meta.size };
  completedLocalFiles.set(transferId, entry);
  incoming.pc.close();
  incomingTransfers.delete(transferId);
  onP2PFileReady(transferId, entry);
}

function cleanupTransfer(transferId) {
  const out = outgoingTransfers.get(transferId);
  if (out) {
    try {
      out.dc.close();
      out.pc.close();
    } catch {
      // ignore
    }
    outgoingTransfers.delete(transferId);
  }
}

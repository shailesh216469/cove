/**
 * Dual-mode API client supporting both:
 * 1) Stateful WebSocket push (local / self-hosted Node server)
 * 2) Adaptive HTTP polling fallback (Netlify Functions serverless deployment)
 */

let authToken = null;
let ws = null;
let wsConnected = false;
let wsReconnectTimer = null;
let eventListeners = new Set();

export function setApiToken(token) {
  authToken = token || null;
}

export function onRealtimeEvent(fn) {
  eventListeners.add(fn);
  return () => eventListeners.delete(fn);
}

function emit(evt) {
  for (const fn of eventListeners) {
    try {
      fn(evt);
    } catch (e) {
      console.error('Realtime listener error:', e);
    }
  }
}

export async function apiRequest(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (authToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${authToken}`);
  }
  let body = options.body;
  if (body && !(body instanceof Blob) && !(body instanceof ArrayBuffer) && !(body instanceof Uint8Array)) {
    if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
    body = JSON.stringify(body);
  }
  const res = await fetch(path, {
    ...options,
    headers,
    body,
    credentials: 'include',
  });
  if (options.rawResponse) {
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(txt || `Request failed (${res.status})`);
    }
    return res;
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

export function connectWebSocket(wsEnabled) {
  if (!wsEnabled || !authToken) return;
  if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;

  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${window.location.host}/ws`;
  try {
    ws = new WebSocket(url);
  } catch {
    return;
  }

  ws.addEventListener('open', () => {
    wsConnected = true;
    ws.send(JSON.stringify({ type: 'auth', token: authToken }));
    emit({ type: 'transport:status', mode: 'ws' });
  });

  ws.addEventListener('message', (event) => {
    try {
      const data = JSON.parse(event.data);
      emit(data);
    } catch {
      // Ignore malformed frames
    }
  });

  ws.addEventListener('close', () => {
    wsConnected = false;
    ws = null;
    emit({ type: 'transport:status', mode: 'polling' });
    clearTimeout(wsReconnectTimer);
    if (authToken) {
      wsReconnectTimer = setTimeout(() => connectWebSocket(wsEnabled), 4000);
    }
  });

  ws.addEventListener('error', () => {
    wsConnected = false;
  });
}

export function disconnectWebSocket() {
  clearTimeout(wsReconnectTimer);
  if (ws) {
    ws.close();
    ws = null;
  }
  wsConnected = false;
}

export function sendTypingSignal(conversationId, active) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({ type: 'typing', conversationId, active }));
  }
}

export function isWsActive() {
  return wsConnected;
}

export const api = {
  config: () => apiRequest('/api/config'),
  health: () => apiRequest('/api/health'),

  createProfile: (payload) => apiRequest('/api/profiles', { method: 'POST', body: payload }),
  getMe: () => apiRequest('/api/profiles/me'),
  updateMe: (payload) => apiRequest('/api/profiles/me', { method: 'PATCH', body: payload }),
  rotateMyKeys: (payload) => apiRequest('/api/profiles/me/keys', { method: 'POST', body: payload }),
  lookupByCode: (code) => apiRequest(`/api/profiles/by-code/${encodeURIComponent(code)}`),

  listConversations: () => apiRequest('/api/conversations'),
  openDirect: (peerCode) => apiRequest('/api/conversations/direct', { method: 'POST', body: { peerCode } }),
  createGroup: (payload) => apiRequest('/api/conversations/group', { method: 'POST', body: payload }),
  joinGroup: (inviteCode) => apiRequest('/api/conversations/join', { method: 'POST', body: { inviteCode } }),
  getConversation: (id) => apiRequest(`/api/conversations/${id}`),
  updateGroup: (id, payload) => apiRequest(`/api/conversations/${id}`, { method: 'PATCH', body: payload }),
  uploadEnvelopes: (id, envelopes) =>
    apiRequest(`/api/conversations/${id}/envelopes`, { method: 'POST', body: { envelopes } }),
  rotateGroupKey: (id, envelopes) =>
    apiRequest(`/api/conversations/${id}/rotate-key`, { method: 'POST', body: { envelopes } }),
  leaveConversation: (id) => apiRequest(`/api/conversations/${id}/leave`, { method: 'POST' }),
  markRead: (id) => apiRequest(`/api/conversations/${id}/read`, { method: 'POST' }),

  listMessages: (convId, after = null) => {
    const q = after ? `?after=${encodeURIComponent(after)}` : '';
    return apiRequest(`/api/conversations/${convId}/messages${q}`);
  },
  sendMessage: (convId, envelope) =>
    apiRequest(`/api/conversations/${convId}/messages`, { method: 'POST', body: envelope }),
  deleteMessage: (convId, msgId) =>
    apiRequest(`/api/conversations/${convId}/messages/${msgId}`, { method: 'DELETE' }),

  initFile: (payload) => apiRequest('/api/files', { method: 'POST', body: payload }),
  uploadChunk: (fileId, index, bytes) =>
    apiRequest(`/api/files/${fileId}/chunks/${index}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: bytes,
    }),
  completeFile: (fileId) => apiRequest(`/api/files/${fileId}/complete`, { method: 'POST' }),
  getFileMeta: (fileId) => apiRequest(`/api/files/${fileId}/meta`),
  downloadChunk: async (fileId, index) => {
    const res = await apiRequest(`/api/files/${fileId}/chunks/${index}`, { rawResponse: true });
    return new Uint8Array(await res.arrayBuffer());
  },

  sendSignal: (payload) => apiRequest('/api/signals', { method: 'POST', body: payload }),
  pollSignals: () => apiRequest('/api/signals'),

  submitReport: (payload) => apiRequest('/api/reports', { method: 'POST', body: payload }),

  adminGoogleSignIn: (credential) =>
    apiRequest('/api/admin/auth/google', { method: 'POST', body: { credential } }),
  adminMe: () => apiRequest('/api/admin/auth/me'),
  adminLogout: () => apiRequest('/api/admin/auth/logout', { method: 'POST' }),
  adminStats: () => apiRequest('/api/admin/stats'),
  adminReports: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.status) qs.set('status', params.status);
    if (params.category) qs.set('category', params.category);
    if (params.q) qs.set('q', params.q);
    const tail = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest(`/api/admin/reports${tail}`);
  },
  adminUpdateReport: (id, payload) =>
    apiRequest(`/api/admin/reports/${id}`, { method: 'PATCH', body: payload }),
  adminFlagCode: (code, flagged, reason) =>
    apiRequest(`/api/admin/codes/${encodeURIComponent(code)}/flag`, {
      method: 'POST',
      body: { flagged, reason },
    }),
};

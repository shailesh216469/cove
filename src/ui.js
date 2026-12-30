/**
 * Safe DOM builders, Modern Web Guidance `<dialog>` light-dismiss fallback,
 * `popover="manual"` accessible toast notifications, QR code SVG helper, and time formatters.
 */
import QRCode from 'qrcode';

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs || {})) {
    if (val === null || val === undefined || val === false) continue;
    if (key === 'class') {
      node.className = val;
    } else if (key === 'text') {
      node.textContent = String(val);
    } else if (key === 'html') {
      // Reserved exclusively for trusted static inline SVG icons created by Cove.
      node.innerHTML = val;
    } else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (val === true) {
      node.setAttribute(key, '');
    } else {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function clearNode(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

export function formatTimeShort(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

export function formatRelativeDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const now = new Date();
  const diffDays = Math.floor((now - d) / (1000 * 60 * 60 * 24));
  if (diffDays === 0 && now.getDate() === d.getDate()) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  if (diffDays <= 1) return 'Yesterday';
  if (diffDays < 7) return d.toLocaleDateString([], { weekday: 'short' });
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

export function createAvatar(profileOrGroup, size = 'md', isGroup = false) {
  const wrap = el('div', {
    class: `avatar avatar--${size}`,
    style: `background-color: ${profileOrGroup?.avatarColor || (isGroup ? '#3a6073' : '#2d6a5c')};`,
    'aria-hidden': 'true',
  });
  if (!isGroup && profileOrGroup?.avatarDataUrl) {
    wrap.append(
      el('img', {
        src: profileOrGroup.avatarDataUrl,
        alt: '',
        class: 'avatar__img',
      })
    );
  } else if (isGroup) {
    const label = (profileOrGroup?.title || 'G').trim().slice(0, 2).toUpperCase();
    wrap.textContent = label;
  } else {
    wrap.textContent = profileOrGroup?.avatarEmoji || (profileOrGroup?.displayName || 'C').slice(0, 1).toUpperCase();
  }
  return wrap;
}

export async function renderQrSvg(container, text) {
  clearNode(container);
  try {
    const svg = await QRCode.toString(text, {
      type: 'svg',
      margin: 1,
      width: 176,
      color: { dark: '#1c1e1d', light: '#faf9f6' },
    });
    const wrapper = document.createElement('div');
    wrapper.className = 'qr-svg-wrap';
    // Safe: generated locally by qrcode library
    wrapper.innerHTML = svg;
    container.append(wrapper);
  } catch {
    container.append(el('p', { class: 'muted-sm', text: 'QR preview unavailable' }));
  }
}

/**
 * Installs Modern Web Guidance light-dismiss fallback for browsers without `<dialog closedby="any">`,
 * and resets `dialog.returnValue` cleanly on every `close`.
 */
export function wireDialogBehaviors() {
  const supportsClosedBy = 'closedBy' in HTMLDialogElement.prototype;
  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
    if (!supportsClosedBy && dialog.getAttribute('closedby') === 'any') {
      let pressedOutside = false;
      const outside = (e) => {
        const r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      dialog.addEventListener('pointerdown', (e) => {
        pressedOutside = outside(e);
      });
      dialog.addEventListener('pointerup', (e) => {
        if (pressedOutside && outside(e)) dialog.close();
      });
    }
  }
}

/**
 * Modern Web Guidance `popover="manual"` Toast Notification system with live-region announcement.
 */
export function showToast(message, variant = 'info', durationMs = 4200) {
  const region = document.getElementById('toast-region');
  const announcer = document.getElementById('sr-announcer');
  if (!region) return;

  // Defer toast while a modal dialog is open so it isn't trapped behind inert content.
  if (document.querySelector('dialog[open]')) {
    if (announcer) announcer.textContent = message;
    return;
  }

  const toast = el('div', {
    class: `toast toast--${variant}`,
    popover: 'manual',
    role: 'status',
  });
  const textSpan = el('span', { class: 'toast__text', text: message });
  const closeBtn = el('button', {
    type: 'button',
    class: 'toast__close',
    'aria-label': 'Dismiss notification',
    html: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
    onClick: () => dismiss(),
  });
  toast.append(textSpan, closeBtn);
  region.append(toast);

  if (typeof toast.showPopover === 'function') {
    toast.showPopover();
  }

  if (typeof document.ariaNotify === 'function') {
    document.ariaNotify(message);
  } else if (announcer) {
    announcer.textContent = '';
    setTimeout(() => {
      announcer.textContent = message;
    }, 30);
  }

  let timer = null;
  const dismiss = () => {
    clearTimeout(timer);
    if (typeof toast.hidePopover === 'function') {
      try {
        toast.hidePopover();
      } catch {
        // already hidden
      }
    }
    toast.remove();
  };

  const scheduleHide = () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      if (toast.contains(document.activeElement)) {
        scheduleHide();
        return;
      }
      dismiss();
    }, durationMs);
  };
  toast.addEventListener('pointerenter', () => clearTimeout(timer));
  toast.addEventListener('pointerleave', scheduleHide);
  scheduleHide();
}

/**
 * Tri-state color scheme (`system` / `light` / `dark`) synced to `<meta name="color-scheme">`
 */
export function applyColorScheme(mode) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (!meta) return;
  try {
    if (mode === 'light' || mode === 'dark') {
      localStorage.setItem('color-scheme', mode);
      meta.content = mode;
    } else {
      localStorage.removeItem('color-scheme');
      meta.content = 'light dark';
    }
  } catch {
    meta.content = mode === 'light' || mode === 'dark' ? mode : 'light dark';
  }
}

export function getStoredColorScheme() {
  try {
    const val = localStorage.getItem('color-scheme');
    return val === 'light' || val === 'dark' ? val : 'system';
  } catch {
    return 'system';
  }
}

/**
 * Crisp inline icons (Lucide-inspired minimal linework, 1.8 stroke).
 */
export const icons = {
  lock: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  shield: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
  plus: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
  users: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
  settings: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09A1.65 1.65 0 0 0 10 3.09V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.09a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
  flag: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>',
  paperclip: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.44 11.05-9.19 9.19a6 6 0 0 1-8.49-8.49l8.57-8.57A4 4 0 1 1 18 8.84l-8.59 8.57a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>',
  pin: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/></svg>',
  send: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 2 11 13"/><path d="M22 2 15 22 11 13 2 9l20-7z"/></svg>',
  copy: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  back: '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15 18-6-6 6-6"/></svg>',
  close: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
  download: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
  file: '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
  info: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
  trash: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></svg>',
  check: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
  admin: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>',
  key: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
};

export function createCoveLogoMark(size = 28) {
  return el('span', {
    class: 'cove-logo',
    html: `<svg width="${size}" height="${size}" viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <rect width="64" height="64" rx="18" fill="var(--accent)"/>
      <path d="M19 33c0-8.284 6.716-15 15-15 5.47 0 10.256 2.93 12.878 7.308-2.097-1.69-4.763-2.708-7.668-2.708-6.738 0-12.2 5.462-12.2 12.2 0 4.086 2.01 7.703 5.095 9.918A14.95 14.95 0 0 1 19 33Z" fill="var(--on-accent)"/>
      <circle cx="40.5" cy="36.5" r="7.5" fill="var(--accent-soft-bright)"/>
      <path d="M37.5 36.7l2.1 2.1 4.1-4.3" stroke="var(--accent-ink)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>`,
  });
}

export const AVATAR_COLORS = [
  '#2d6a5c', '#3a6073', '#7a5243', '#5c6b53', '#6b5b73', '#8a6d3b', '#3f6a72', '#6d4c5b',
];

export const AVATAR_EMOJIS = [
  '🌿', '🍵', '☁️', '🌙', '🌊', '🕊️', '🍃', '🦊', '🐱', '🌻', '⛵', '✨',
];

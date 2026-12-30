/**
 * Cove — Main Application Controller
 * Handles no-signup code identity onboarding, 1v1 Signal-style E2EE chats,
 * encrypted group chats, unlimited P2P/Relay file sharing, OpenStreetMap encrypted
 * location pins, profile & settings dialogs, encrypted backups, and /admin routing.
 */

import './styles.css';
import { api, connectWebSocket, disconnectWebSocket, isWsActive, onRealtimeEvent, sendTypingSignal, setApiToken } from './api.js';
import {
  cacheLocalPlaintext,
  clearLocalVault,
  computeKeyFingerprint,
  computeSafetyNumber,
  decryptDirectMessage,
  decryptGroupMessage,
  encryptDirectMessage,
  encryptGroupMessage,
  exportEncryptedBackup,
  generateGroupSenderKeyB64,
  generateIdentityKeys,
  getVerifiedSafetyNumber,
  importEncryptedBackup,
  loadGroupKeyLocally,
  loadLocalSession,
  saveGroupKeyLocally,
  saveLocalSession,
  saveVerifiedSafetyNumber,
  unwrapGroupKey,
  wrapGroupKeyForMember,
} from './crypto.js';
import {
  attachP2PKeyMetadata,
  downloadEncryptedFileRelay,
  formatBytes,
  getLocalFileUrl,
  handleIncomingWebRtcSignal,
  startP2PFileOffer,
  uploadEncryptedFileRelay,
} from './files.js';
import {
  destroyLocationPicker,
  getBrowserLocation,
  initLocationPicker,
  mountInlineLocationMap,
  searchOsmPlaces,
} from './maps.js';
import { renderAdminView } from './admin.js';
import {
  AVATAR_COLORS,
  AVATAR_EMOJIS,
  applyColorScheme,
  clearNode,
  createAvatar,
  createCoveLogoMark,
  el,
  formatRelativeDate,
  formatTimeShort,
  getStoredColorScheme,
  icons,
  renderQrSvg,
  showToast,
  wireDialogBehaviors,
} from './ui.js';

const appRoot = document.getElementById('app');

const state = {
  config: null,
  session: null, // { profile, authToken, keys }
  conversations: [],
  activeConvId: null,
  activeMessages: [], // decrypted objects aligned with raw messages
  groupKeys: new Map(), // `${convId}:${keyVersion}` -> rawB64
  searchQuery: '',
  mobileView: 'list', // 'list' | 'chat'
  typingPeers: new Map(), // convId -> { name, timer }
  transferMode: localStorage.getItem('cove_transfer_mode') || 'auto', // 'auto' | 'p2p'
  pollTimer: null,
  signalTimer: null,
  inlineMaps: [],
};

// ---------------- Bootstrap ----------------

async function bootstrap() {
  wireDialogBehaviors();
  document.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close-dialog]');
    if (closeBtn) {
      closeBtn.closest('dialog')?.close();
    }
  });

  // Wire global dialog forms once
  wireConnectDialog();
  wireReportDialog();
  document.getElementById('dlg-location').addEventListener('close', () => destroyLocationPicker());

  window.addEventListener('popstate', () => route());

  try {
    state.config = await api.config();
  } catch {
    state.config = { appName: 'Cove', adminConfigured: false, wsEnabled: false, maxChunkBytes: 2 * 1024 * 1024 };
  }

  const saved = await loadLocalSession();
  if (saved?.authToken && saved?.keys && saved?.profile) {
    state.session = saved;
    setApiToken(saved.authToken);
    try {
      const me = await api.getMe();
      state.session.profile = me.profile;
      await saveLocalSession(state.session);
    } catch (err) {
      if (err.status === 401) {
        await clearLocalVault();
        state.session = null;
        setApiToken(null);
      }
    }
  }

  route();
}

function route() {
  if (window.location.pathname === '/admin') {
    stopRealtime();
    renderAdminView({
      root: appRoot,
      config: state.config,
      onBackToChat: () => {
        window.history.pushState({}, '', '/');
        route();
      },
    });
    return;
  }

  if (!state.session) {
    stopRealtime();
    renderWelcomeScreen();
    return;
  }

  renderChatShell();
  startRealtime();
  refreshConversations().then(() => {
    const connectParam = new URLSearchParams(window.location.search).get('connect');
    if (connectParam) {
      window.history.replaceState({}, '', '/');
      openConnectDialog('direct', connectParam);
    }
  });
}

let unsubscribeRealtime = null;

function startRealtime() {
  stopRealtime();
  connectWebSocket(Boolean(state.config?.wsEnabled));

  unsubscribeRealtime = onRealtimeEvent(async (evt) => {
    if (evt.type === 'message:new') {
      await handleRealtimeNewMessage(evt.conversationId, evt.message);
    } else if (evt.type === 'message:deleted') {
      if (evt.conversationId === state.activeConvId) {
        state.activeMessages = state.activeMessages.filter((m) => m.raw.id !== evt.messageId);
        renderMessagesList();
      }
    } else if (evt.type === 'typing' && evt.conversationId) {
      handleTypingEvent(evt.conversationId, evt.profileId, evt.active);
    } else if (
      evt.type === 'conversation:updated' ||
      evt.type === 'group:member_joined' ||
      evt.type === 'group:key_shared' ||
      evt.type === 'group:key_rotated'
    ) {
      await refreshConversations();
      if (evt.conversationId === state.activeConvId) {
        await loadActiveMessages();
      }
    } else if (evt.type === 'webrtc:signal' && evt.signal) {
      await handleIncomingWebRtcSignal(evt.signal, {
        onP2PFileReady: () => {
          showToast('Direct encrypted file received!', 'ok');
          renderMessagesList();
        },
      });
    }
  });

  // Adaptive HTTP polling fallback (keeps Netlify serverless deployments real-time!)
  state.pollTimer = setInterval(async () => {
    if (!state.session || window.location.pathname === '/admin') return;
    if (isWsActive()) return;
    await refreshConversations({ silent: true });
    if (state.activeConvId) {
      await loadActiveMessages({ silent: true });
    }
  }, 3500);

  // Signaling drain loop (for WebRTC P2P when WebSockets aren't active)
  state.signalTimer = setInterval(async () => {
    if (!state.session || window.location.pathname === '/admin' || isWsActive()) return;
    try {
      const res = await api.pollSignals();
      for (const sig of res.signals || []) {
        await handleIncomingWebRtcSignal(sig, {
          onP2PFileReady: () => {
            showToast('Direct encrypted file received!', 'ok');
            renderMessagesList();
          },
        });
      }
    } catch {
      // ignore transient poll errors
    }
  }, 2000);
}

function stopRealtime() {
  if (unsubscribeRealtime) {
    unsubscribeRealtime();
    unsubscribeRealtime = null;
  }
  disconnectWebSocket();
  clearInterval(state.pollTimer);
  clearInterval(state.signalTimer);
  state.pollTimer = null;
  state.signalTimer = null;
}

// ---------------- Welcome / No-Signup Onboarding ----------------

function renderWelcomeScreen() {
  clearNode(appRoot);
  let chosenColor = AVATAR_COLORS[0];
  let chosenEmoji = AVATAR_EMOJIS[0];

  const colorRow = el('div', { class: 'swatches' });
  const emojiRow = el('div', { class: 'swatches' });
  const previewAvatar = createAvatar({ avatarColor: chosenColor, avatarEmoji: chosenEmoji }, 'lg');

  const syncSwatches = () => {
    previewAvatar.style.backgroundColor = chosenColor;
    previewAvatar.textContent = chosenEmoji;
    for (const b of colorRow.querySelectorAll('button')) {
      b.setAttribute('aria-pressed', String(b.dataset.color === chosenColor));
    }
    for (const b of emojiRow.querySelectorAll('button')) {
      b.setAttribute('aria-pressed', String(b.dataset.emoji === chosenEmoji));
    }
  };

  for (const c of AVATAR_COLORS) {
    colorRow.append(
      el('button', {
        type: 'button',
        class: 'swatch',
        'data-color': c,
        'aria-label': `Choose color ${c}`,
        'aria-pressed': String(c === chosenColor),
        style: `background-color:${c};`,
        onClick: () => {
          chosenColor = c;
          syncSwatches();
        },
      })
    );
  }
  for (const em of AVATAR_EMOJIS.slice(0, 8)) {
    emojiRow.append(
      el('button', {
        type: 'button',
        class: 'swatch',
        'data-emoji': em,
        'aria-label': `Choose avatar icon ${em}`,
        'aria-pressed': String(em === chosenEmoji),
        text: em,
        onClick: () => {
          chosenEmoji = em;
          syncSwatches();
        },
      })
    );
  }

  const errEl = el('p', { class: 'form-error', role: 'alert', hidden: true });
  const submitBtn = el('button', { type: 'submit', class: 'btn btn--primary', text: 'Create my code & enter Cove' });
  const nameInput = el('input', {
    id: 'onboard-name',
    name: 'displayName',
    type: 'text',
    maxlength: '48',
    placeholder: 'e.g. Maya, Arjun, Sam',
    autocomplete: 'nickname',
    required: true,
    autofocus: true,
  });
  const bioInput = el('input', {
    id: 'onboard-bio',
    name: 'bio',
    type: 'text',
    maxlength: '120',
    placeholder: 'Short note (optional)',
  });
  const customCodeInput = el('input', {
    id: 'onboard-code',
    name: 'preferredCode',
    type: 'text',
    class: 'mono-input',
    maxlength: '16',
    placeholder: 'Leave blank for automatic (e.g. PINE-4821)',
    autocomplete: 'off',
    autocorrect: 'off',
    autocapitalize: 'characters',
    spellcheck: 'false',
  });

  const form = el('form', {
    class: 'stack',
    noValidate: true,
    onSubmit: async (e) => {
      e.preventDefault();
      errEl.hidden = true;
      const displayName = nameInput.value.trim();
      if (!displayName) {
        errEl.textContent = 'Please enter a display name so friends recognize you.';
        errEl.hidden = false;
        nameInput.focus();
        return;
      }
      submitBtn.disabled = true;
      submitBtn.textContent = 'Generating encryption keys…';
      try {
        const keys = await generateIdentityKeys();
        const res = await api.createProfile({
          displayName,
          bio: bioInput.value.trim(),
          avatarColor: chosenColor,
          avatarEmoji: chosenEmoji,
          preferredCode: customCodeInput.value.trim() || undefined,
          identityPubJwk: keys.identityPubJwk,
          signingPubJwk: keys.signingPubJwk,
        });
        state.session = { profile: res.profile, authToken: res.authToken, keys };
        setApiToken(res.authToken);
        await saveLocalSession(state.session);
        showToast(`Welcome, ${res.profile.displayName}! Your code is ${res.profile.chatCode}.`, 'ok');
        route();
      } catch (err) {
        errEl.textContent = err.message || 'Could not start your profile.';
        errEl.hidden = false;
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create my code & enter Cove';
      }
    },
  }, [
    el('div', { class: 'row', style: 'gap:1rem;align-items:center;' }, [
      previewAvatar,
      el('div', { class: 'field' }, [
        el('label', { for: 'onboard-name', text: 'What should people call you?' }),
        nameInput,
      ]),
    ]),
    el('div', { class: 'field' }, [
      el('label', { for: 'onboard-bio', text: 'Status line' }),
      bioInput,
    ]),
    el('fieldset', { class: 'fieldset stack', style: 'gap:0.6rem;' }, [
      el('legend', { text: 'Pick your look' }),
      colorRow,
      emojiRow,
    ]),
    el('details', { class: 'disclosure' }, [
      el('summary', { text: 'Want a custom chat code? (optional)' }),
      el('div', { class: 'field' }, [
        el('label', { for: 'onboard-code', text: 'Preferred code' }),
        customCodeInput,
      ]),
    ]),
    errEl,
    submitBtn,
  ]);

  const restoreInput = el('input', {
    type: 'file',
    accept: '.covekey,.json,application/json',
    class: 'visually-hidden',
    onChange: async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const passphrase = window.prompt('Enter the passphrase you used to lock this .covekey backup:');
      if (!passphrase) return;
      try {
        const text = await file.text();
        const restored = await importEncryptedBackup(text, passphrase);
        state.session = restored;
        setApiToken(restored.authToken);
        await saveLocalSession(restored);
        showToast(`Restored profile ${restored.profile.chatCode}!`, 'ok');
        route();
      } catch (err) {
        showToast(err.message || 'Could not unlock backup.', 'err');
      } finally {
        e.target.value = '';
      }
    },
  });

  const card = el('main', { class: 'welcome-card', id: 'main-content' }, [
    el('div', { class: 'welcome-brand' }, [
      createCoveLogoMark(34),
      el('span', { class: 'wordmark', style: 'font-size:1.55rem;', text: 'Cove' }),
    ]),
    el('h1', { class: 'welcome-title', text: 'Quiet, private chats with just a code.' }),
    el('p', {
      class: 'welcome-sub',
      text: 'No email, no phone number, no signup. Your browser holds the keys, so only you and the people you talk to can read messages, files, and shared locations.',
    }),
    form,
    el('div', { class: 'welcome-trust' }, [
      el('div', { class: 'trust-item' }, [el('span', { html: icons.lock }), document.createTextNode('1v1 & group E2EE')]),
      el('div', { class: 'trust-item' }, [el('span', { html: icons.paperclip }), document.createTextNode('Any file, P2P ready')]),
      el('div', { class: 'trust-item' }, [el('span', { html: icons.pin }), document.createTextNode('Private OSM maps')]),
    ]),
    el('div', { class: 'welcome-footer' }, [
      el('button', {
        type: 'button',
        class: 'link-btn',
        text: 'Restore .covekey backup',
        onClick: () => restoreInput.click(),
      }),
      restoreInput,
      el('button', {
        type: 'button',
        class: 'link-btn',
        text: 'Admin panel',
        onClick: () => {
          window.history.pushState({}, '', '/admin');
          route();
        },
      }),
    ]),
  ]);

  appRoot.append(el('div', { class: 'welcome-screen' }, [card]));
}

// ---------------- Main Chat Workspace ----------------

function renderChatShell() {
  clearNode(appRoot);
  const shell = el('div', {
    class: 'chat-shell',
    id: 'chat-shell',
    'data-mobile-view': state.mobileView,
  });

  // Sidebar
  const sidebar = el('aside', { class: 'sidebar', 'aria-label': 'Conversations' });

  const sidebarHead = el('div', { class: 'sidebar__head' }, [
    el('div', { class: 'row' }, [
      createCoveLogoMark(28),
      el('span', { class: 'wordmark', text: 'Cove' }),
    ]),
    el('div', { class: 'row', style: 'gap:0.2rem;' }, [
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Open profile',
        title: 'Profile',
        onClick: () => openProfileDialog(),
      }, [createAvatar(state.session.profile, 'sm')]),
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Open settings',
        title: 'Settings',
        html: icons.settings,
        onClick: () => openSettingsDialog(),
      }),
    ]),
  ]);

  const myCodeCard = el('div', { class: 'my-code-card' }, [
    el('div', { class: 'my-code-meta' }, [
      el('span', { class: 'my-code-label', text: 'Your chat code' }),
      el('span', { class: 'my-code-val', id: 'sidebar-my-code', text: state.session.profile.chatCode }),
    ]),
    el('button', {
      type: 'button',
      class: 'btn btn--soft btn--sm',
      html: `${icons.copy}<span>Copy</span>`,
      onClick: () => copyText(state.session.profile.chatCode, `Copied ${state.session.profile.chatCode}`),
    }),
  ]);

  const searchBar = el('div', { class: 'sidebar__search' }, [
    el('search', {}, [
      el('label', { for: 'conv-search', class: 'visually-hidden', text: 'Search conversations' }),
      el('input', {
        id: 'conv-search',
        type: 'search',
        placeholder: 'Search chats or codes…',
        value: state.searchQuery,
        onInput: (e) => {
          state.searchQuery = e.target.value;
          renderSidebarList();
        },
      }),
    ]),
  ]);

  const quickActions = el('div', { class: 'sidebar__quick-actions' }, [
    el('button', {
      type: 'button',
      class: 'btn btn--primary btn--sm',
      html: `${icons.plus}<span>New 1v1</span>`,
      onClick: () => openConnectDialog('direct'),
    }),
    el('button', {
      type: 'button',
      class: 'btn btn--ghost btn--sm',
      html: `${icons.users}<span>Group</span>`,
      onClick: () => openConnectDialog('create-group'),
    }),
  ]);

  const convList = el('ul', { class: 'conv-list', id: 'conv-list' });

  const sidebarFoot = el('div', { class: 'sidebar__foot' }, [
    el('button', {
      type: 'button',
      class: 'sidebar__foot-btn',
      html: `${icons.flag}<span>Report issue</span>`,
      onClick: () => openReportDialog(),
    }),
    el('button', {
      type: 'button',
      class: 'sidebar__foot-btn',
      html: `${icons.admin}<span>Admin</span>`,
      onClick: () => {
        window.history.pushState({}, '', '/admin');
        route();
      },
    }),
  ]);

  sidebar.append(sidebarHead, myCodeCard, searchBar, quickActions, convList, sidebarFoot);

  // Main Chat Stage
  const stage = el('main', { class: 'chat-stage', id: 'main-content' });
  shell.append(sidebar, stage);
  appRoot.append(shell);

  renderSidebarList();
  renderChatStage();
}

function renderSidebarList() {
  const listEl = document.getElementById('conv-list');
  if (!listEl) return;
  clearNode(listEl);

  const q = state.searchQuery.trim().toLowerCase();
  const filtered = state.conversations.filter((c) => {
    if (!q) return true;
    return (
      c.title.toLowerCase().includes(q) ||
      (c.peer?.chatCode || '').toLowerCase().includes(q) ||
      (c.inviteCode || '').toLowerCase().includes(q)
    );
  });

  if (filtered.length === 0) {
    listEl.append(
      el('li', { class: 'sidebar__empty' }, [
        el('p', {
          style: 'margin:0;',
          text: q
            ? 'No chats match your search.'
            : 'No conversations yet. Share your code or enter a friend’s code to begin.',
        }),
      ])
    );
    return;
  }

  for (const conv of filtered) {
    const isActive = conv.id === state.activeConvId;
    const isGroup = conv.type === 'GROUP';
    const previewText = getConversationPreviewLabel(conv);
    const btn = el('button', {
      type: 'button',
      class: 'conv-item',
      'aria-current': isActive ? 'true' : 'false',
      onClick: () => selectConversation(conv.id),
    }, [
      createAvatar(isGroup ? conv : conv.peer || conv, 'md', isGroup),
      el('div', { class: 'conv-item__body' }, [
        el('div', { class: 'conv-item__top' }, [
          el('span', { class: 'conv-item__title', text: conv.title }),
          el('span', { class: 'conv-item__time', text: formatRelativeDate(conv.lastMessage?.createdAt || conv.updatedAt) }),
        ]),
        el('div', { class: 'conv-item__preview' }, [
          el('span', { html: icons.lock, style: 'opacity:0.65;display:inline-flex;' }),
          el('span', { text: previewText }),
        ]),
      ]),
    ]);
    listEl.append(el('li', {}, [btn]));
  }
}

function getConversationPreviewLabel(conv) {
  if (!conv.lastMessage) {
    return conv.type === 'GROUP' ? `Code: ${conv.inviteCode}` : 'Encrypted chat ready';
  }
  const kind = conv.lastMessage.msgKindHint;
  if (kind === 'file') return 'Encrypted file attachment';
  if (kind === 'location') return 'Shared location pin';
  return 'Encrypted message';
}

function renderChatStage() {
  const stage = document.getElementById('main-content');
  if (!stage) return;
  destroyInlineMaps();
  clearNode(stage);

  const active = state.conversations.find((c) => c.id === state.activeConvId);
  if (!active) {
    const qrHost = el('div');
    const shareUrl = `${window.location.origin}/?connect=${encodeURIComponent(state.session.profile.chatCode)}`;
    const card = el('div', { class: 'stage-empty__card' }, [
      createCoveLogoMark(44),
      el('h1', { class: 'stage-empty__title', text: `Hi, ${state.session.profile.displayName}` }),
      el('p', {
        class: 'muted',
        style: 'margin:0;font-size:0.93rem;',
        text: 'Share this code with someone to start an end-to-end encrypted 1v1 chat — or create a group with its own invite code.',
      }),
      el('button', {
        type: 'button',
        class: 'code-pill-lg',
        onClick: () => copyText(state.session.profile.chatCode, `Copied ${state.session.profile.chatCode}`),
      }, [
        el('span', { text: state.session.profile.chatCode }),
        el('span', { html: icons.copy }),
      ]),
      qrHost,
      el('div', { class: 'row-wrap', style: 'justify-content:center;' }, [
        el('button', {
          type: 'button',
          class: 'btn btn--primary',
          html: `${icons.plus}<span>Start 1v1 chat</span>`,
          onClick: () => openConnectDialog('direct'),
        }),
        el('button', {
          type: 'button',
          class: 'btn btn--soft',
          html: `${icons.users}<span>Create or join group</span>`,
          onClick: () => openConnectDialog('create-group'),
        }),
        el('button', {
          type: 'button',
          class: 'btn btn--ghost',
          text: 'Copy invite link',
          onClick: () => copyText(shareUrl, 'Invite link copied'),
        }),
      ]),
    ]);
    stage.append(el('div', { class: 'stage-empty' }, [card]));
    renderQrSvg(qrHost, shareUrl);
    return;
  }

  const isGroup = active.type === 'GROUP';
  const shell = document.getElementById('chat-shell');
  if (shell) shell.dataset.mobileView = state.mobileView;

  // Header
  const header = el('header', { class: 'chat-header' }, [
    el('div', { class: 'chat-header__left' }, [
      el('button', {
        type: 'button',
        class: 'icon-btn chat-header__back',
        'aria-label': 'Back to chats',
        html: icons.back,
        onClick: () => {
          state.mobileView = 'list';
          document.getElementById('chat-shell').dataset.mobileView = 'list';
        },
      }),
      createAvatar(isGroup ? active : active.peer || active, 'md', isGroup),
      el('div', { class: 'chat-header__info' }, [
        el('h1', { class: 'chat-header__title', text: active.title }),
        el('div', { class: 'chat-header__meta' }, [
          el('button', {
            type: 'button',
            class: 'e2ee-badge',
            html: `${icons.lock}<span>${isGroup ? 'Encrypted group' : 'End-to-end encrypted'}</span>`,
            onClick: () => openSafetyDialog(active),
          }),
          el('span', {
            class: 'mono',
            text: isGroup ? active.inviteCode : active.peer?.chatCode || '',
          }),
          isGroup ? el('span', { text: `· ${active.members.length} members` }) : null,
        ]),
      ]),
    ]),
    el('div', { class: 'row', style: 'gap:0.2rem;' }, [
      isGroup && active.inviteCode
        ? el('button', {
            type: 'button',
            class: 'btn btn--ghost btn--sm',
            html: `${icons.copy}<span>Code</span>`,
            onClick: () => copyText(active.inviteCode, `Copied group code ${active.inviteCode}`),
          })
        : null,
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Encryption details and info',
        title: 'Safety number & info',
        html: icons.shield,
        onClick: () => openSafetyDialog(active),
      }),
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Report conversation',
        title: 'Report',
        html: icons.flag,
        onClick: () =>
          openReportDialog({
            reportedCode: isGroup ? active.inviteCode : active.peer?.chatCode,
            conversationId: active.id,
          }),
      }),
    ]),
  ]);

  // Group key pending banner (if applicable)
  const keyBannerSlot = el('div', { id: 'key-banner-slot' });

  // Message scroll region
  const messagesScroll = el('div', {
    class: 'messages-scroll',
    id: 'messages-scroll',
    role: 'log',
    'aria-live': 'polite',
    'aria-label': 'Conversation messages',
  });

  // Typing & transfer progress strips
  const typingBar = el('div', { class: 'typing-bar', id: 'typing-bar' });
  const transferBar = el('div', { class: 'transfer-bar', id: 'transfer-bar', hidden: true });

  // Drag & drop overlay
  const dropOverlay = el('div', { class: 'drop-overlay', id: 'drop-overlay', hidden: true }, [
    el('div', { class: 'stack', style: 'align-items:center;gap:0.4rem;' }, [
      el('span', { html: icons.paperclip, style: 'transform:scale(1.6);color:var(--accent);' }),
      el('strong', { style: 'font-size:1.1rem;', text: 'Drop any file to encrypt & send' }),
      el('span', { class: 'muted-sm', text: 'All file types allowed. Large files stream directly P2P when online.' }),
    ]),
  ]);

  // Composer (NO `accept` limit -> any file type!)
  const fileInput = el('input', {
    type: 'file',
    id: 'file-input',
    multiple: true,
    class: 'visually-hidden',
    onChange: async (e) => {
      const files = Array.from(e.target.files || []);
      e.target.value = '';
      for (const file of files) {
        await sendAnyEncryptedFile(active, file);
      }
    },
  });

  const textarea = el('textarea', {
    id: 'composer-input',
    class: 'composer__input',
    rows: '1',
    placeholder: `Write a private message to ${active.title}…`,
    'aria-label': 'Message',
  });

  let typingTimeout = null;
  textarea.addEventListener('input', () => {
    textarea.style.height = 'auto';
    textarea.style.height = `${Math.min(textarea.scrollHeight, 140)}px`;
    if (!state.session.profile.typingPrivacy) {
      sendTypingSignal(active.id, true);
      clearTimeout(typingTimeout);
      typingTimeout = setTimeout(() => sendTypingSignal(active.id, false), 2200);
    }
  });

  // Modern Web Guidance: IME-safe Enter-to-submit (handles Safari keyCode 229 fallback!)
  const composerForm = el('form', {
    id: 'composer-form',
    class: 'composer',
    onSubmit: async (e) => {
      e.preventDefault();
      const text = textarea.value.trim();
      if (!text) return;
      textarea.value = '';
      textarea.style.height = 'auto';
      sendTypingSignal(active.id, false);
      await sendEncryptedPayload(active, { kind: 'text', text }, 'e2ee');
    },
  });

  textarea.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      if (event.isComposing || event.keyCode === 229) return;
      composerForm.requestSubmit();
    }
  });

  // Clipboard paste support for files/screenshots
  textarea.addEventListener('paste', async (event) => {
    const items = Array.from(event.clipboardData?.items || []);
    const pastedFiles = items
      .filter((item) => item.kind === 'file')
      .map((item) => item.getAsFile())
      .filter(Boolean);
    if (pastedFiles.length > 0) {
      event.preventDefault();
      for (const file of pastedFiles) {
        await sendAnyEncryptedFile(active, file);
      }
    }
  });

  composerForm.append(
    el('div', { class: 'composer__bar' }, [
      fileInput,
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Attach any file',
        title: 'Send any file (unlimited P2P + encrypted relay)',
        html: icons.paperclip,
        onClick: () => fileInput.click(),
      }),
      el('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Share OpenStreetMap location',
        title: 'Share encrypted location',
        html: icons.pin,
        onClick: () => openLocationPickerDialog(active),
      }),
      textarea,
      el('button', {
        type: 'submit',
        class: 'icon-btn icon-btn--accent',
        'aria-label': 'Send encrypted message',
        html: icons.send,
      }),
    ]),
    el('div', { class: 'composer__hint' }, [
      el('span', { text: 'Enter to send · Shift+Enter for new line · Drop any file anywhere' }),
      el('span', { text: state.transferMode === 'p2p' ? 'Files: P2P direct only' : 'Files: P2P + encrypted relay' }),
    ])
  );

  // Drag & Drop handlers on chat stage
  let dragDepth = 0;
  stage.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer?.types?.includes('Files')) return;
    e.preventDefault();
    dragDepth += 1;
    dropOverlay.hidden = false;
  });
  stage.addEventListener('dragover', (e) => {
    if (!e.dataTransfer?.types?.includes('Files')) return;
    e.preventDefault();
  });
  stage.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) dropOverlay.hidden = true;
  });
  stage.addEventListener('drop', async (e) => {
    e.preventDefault();
    dragDepth = 0;
    dropOverlay.hidden = true;
    const files = Array.from(e.dataTransfer?.files || []);
    for (const file of files) {
      await sendAnyEncryptedFile(active, file);
    }
  });

  stage.append(header, keyBannerSlot, messagesScroll, typingBar, transferBar, composerForm, dropOverlay);

  renderKeyBanner(active);
  renderMessagesList();
  updateTypingDisplay();
}

function renderKeyBanner(conv) {
  const slot = document.getElementById('key-banner-slot');
  if (!slot || !conv) return;
  clearNode(slot);
  if (conv.type !== 'GROUP') return;

  const hasKey = state.groupKeys.has(`${conv.id}:${conv.keyVersion}`);
  if (!hasKey) {
    slot.append(
      el('div', { class: 'key-banner' }, [
        el('span', { text: 'Waiting for an existing member to come online and privately wrap the group encryption key for your device.' }),
        el('button', {
          type: 'button',
          class: 'btn btn--ghost btn--sm',
          text: 'Check now',
          onClick: async () => {
            await refreshConversations();
            await loadActiveMessages();
          },
        }),
      ])
    );
  }
}

function destroyInlineMaps() {
  for (const m of state.inlineMaps) {
    try {
      m.remove();
    } catch {
      // ignore
    }
  }
  state.inlineMaps = [];
}

function renderMessagesList() {
  const scrollEl = document.getElementById('messages-scroll');
  const active = state.conversations.find((c) => c.id === state.activeConvId);
  if (!scrollEl || !active) return;

  destroyInlineMaps();
  const nearBottom = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight < 120 || state.activeMessages.length <= 20;
  clearNode(scrollEl);

  scrollEl.append(
    el('div', { class: 'e2ee-intro' }, [
      el('span', { html: icons.lock, style: 'color:var(--accent);' }),
      el('span', {
        text:
          active.type === 'GROUP'
            ? `Messages, files, and locations in ${active.title} are encrypted end-to-end with a rotating group key.`
            : `This private chat with ${active.title} is end-to-end encrypted. Only your devices can read messages, files, or shared locations.`,
      }),
      el('button', {
        type: 'button',
        class: 'link-btn',
        style: 'font-size:0.8rem;',
        text: active.type === 'GROUP' ? 'View group keys & members' : 'Verify safety number',
        onClick: () => openSafetyDialog(active),
      }),
    ])
  );

  let lastDay = '';
  for (const item of state.activeMessages) {
    const { raw, payload, verified } = item;
    const dayLabel = new Date(raw.createdAt).toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
    if (dayLabel !== lastDay) {
      lastDay = dayLabel;
      scrollEl.append(el('div', { class: 'date-divider', text: dayLabel }));
    }

    const isMine = raw.senderId === state.session.profile.id;
    const senderMember = active.members.find((m) => m.profile?.id === raw.senderId)?.profile;

    const row = el('div', { class: `msg-row ${isMine ? 'msg-row--out' : 'msg-row--in'}` });
    if (!isMine && active.type === 'GROUP') {
      row.append(createAvatar(senderMember || { displayName: '?' }, 'sm'));
    }

    const bubble = el('div', { class: 'msg-bubble' });
    if (!isMine && active.type === 'GROUP') {
      bubble.append(el('div', { class: 'msg-sender', text: senderMember?.displayName || 'Member' }));
    }

    if (payload?.kind === 'file') {
      bubble.append(buildFileBubble(payload, isMine));
    } else if (payload?.kind === 'location') {
      bubble.append(buildLocationBubble(payload));
    } else {
      bubble.append(el('p', { class: 'msg-text', text: payload?.text || 'Encrypted message' }));
    }

    const foot = el('div', { class: 'msg-foot' }, [
      el('span', { text: formatTimeShort(raw.createdAt) }),
      el('span', {
        title: verified ? 'Signature verified' : 'Encrypted',
        html: verified ? icons.check : icons.lock,
        style: 'display:inline-flex;opacity:0.85;',
      }),
    ]);
    bubble.append(foot);
    row.append(bubble);

    if (isMine) {
      row.append(
        el('button', {
          type: 'button',
          class: 'msg-delete-btn',
          'aria-label': 'Unsend message',
          title: 'Unsend',
          html: icons.trash,
          onClick: async () => {
            try {
              await api.deleteMessage(active.id, raw.id);
              state.activeMessages = state.activeMessages.filter((m) => m.raw.id !== raw.id);
              renderMessagesList();
            } catch (err) {
              showToast(err.message || 'Could not delete message.', 'err');
            }
          },
        })
      );
    }

    scrollEl.append(row);
  }

  if (nearBottom) {
    scrollEl.scrollTop = scrollEl.scrollHeight;
  }
}

function buildFileBubble(meta, isMine) {
  const card = el('div', { class: 'file-card' });
  const localUrl = getLocalFileUrl(meta.fileId);
  const isImage = (meta.mime || '').startsWith('image/');

  if (localUrl && isImage) {
    card.append(el('img', { src: localUrl, alt: meta.name, class: 'file-card__preview' }));
  }

  const progressEl = el('progress', { class: 'file-card__progress', max: '100', value: '0', hidden: true });
  const statusEl = el('span', {
    class: 'file-card__meta',
    text: `${formatBytes(meta.size)} · ${meta.transport === 'p2p' ? 'Direct P2P' : 'Encrypted relay'}`,
  });

  const actionWrap = el('div', { class: 'file-card__actions' });
  if (localUrl) {
    actionWrap.append(
      el('a', {
        href: localUrl,
        download: meta.name || 'file',
        class: `btn btn--sm ${isMine ? 'btn--ghost' : 'btn--soft'}`,
        style: isMine ? 'color:inherit;border-color:rgba(255,255,255,0.35);' : '',
        html: `${icons.download}<span>Save</span>`,
      })
    );
  } else if (meta.transport === 'relay') {
    const dlBtn = el('button', {
      type: 'button',
      class: 'btn btn--soft btn--sm',
      html: `${icons.download}<span>Decrypt & download</span>`,
      onClick: async () => {
        dlBtn.disabled = true;
        progressEl.hidden = false;
        try {
          const entry = await downloadEncryptedFileRelay(meta, ({ percent }) => {
            progressEl.value = percent;
          });
          progressEl.hidden = true;
          renderMessagesList();
          const a = document.createElement('a');
          a.href = entry.url;
          a.download = entry.name || 'file';
          a.click();
        } catch (err) {
          progressEl.hidden = true;
          dlBtn.disabled = false;
          showToast(err.message || 'Could not download file.', 'err');
        }
      },
    });
    actionWrap.append(dlBtn);
  } else {
    actionWrap.append(
      el('span', { class: 'muted-sm', style: isMine ? 'color:inherit;' : '', text: 'Receiving P2P stream…' })
    );
  }

  card.append(
    el('div', { class: 'file-card__head' }, [
      el('div', { class: 'file-card__icon', html: icons.file }),
      el('div', { class: 'file-card__info' }, [
        el('div', { class: 'file-card__name', text: meta.name || 'Attachment' }),
        statusEl,
      ]),
    ]),
    progressEl,
    actionWrap
  );
  return card;
}

function buildLocationBubble(loc) {
  const mapBox = el('div', { class: 'loc-card__map' });
  const osmUrl = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(loc.lat)}&mlon=${encodeURIComponent(loc.lng)}#map=15/${encodeURIComponent(loc.lat)}/${encodeURIComponent(loc.lng)}`;
  const card = el('div', { class: 'loc-card' }, [
    mapBox,
    el('div', { class: 'loc-card__label', text: loc.label || `${loc.lat}, ${loc.lng}` }),
    el('div', { class: 'row-between' }, [
      el('span', { class: 'muted-sm mono', style: 'color:inherit;opacity:0.8;', text: `${Number(loc.lat).toFixed(4)}, ${Number(loc.lng).toFixed(4)}` }),
      el('a', { href: osmUrl, target: '_blank', rel: 'noreferrer', class: 'loc-card__link', text: 'Open map' }),
    ]),
  ]);
  requestAnimationFrame(() => {
    try {
      const m = mountInlineLocationMap(mapBox, loc);
      state.inlineMaps.push(m);
    } catch {
      mapBox.textContent = 'Map preview unavailable';
    }
  });
  return card;
}

// ---------------- Data Sync & Crypto Orchestration ----------------

async function refreshConversations({ silent = false } = {}) {
  try {
    const res = await api.listConversations();
    state.conversations = res.conversations || [];

    // Decrypt any group keys addressed to me & auto-share group keys to newly joined members!
    for (const conv of state.conversations) {
      if (conv.type === 'GROUP') {
        await syncGroupKeys(conv);
      }
    }

    renderSidebarList();
    if (state.activeConvId) {
      const stillExists = state.conversations.find((c) => c.id === state.activeConvId);
      if (stillExists) renderKeyBanner(stillExists);
    }
  } catch (err) {
    if (!silent) showToast(err.message || 'Could not load chats.', 'err');
  }
}

async function syncGroupKeys(conv) {
  // 1. Load cached keys or unwrap new envelopes addressed to me
  for (const env of conv.myKeyEnvelopes || []) {
    const cacheId = `${conv.id}:${env.keyVersion}`;
    if (state.groupKeys.has(cacheId)) continue;
    const local = await loadGroupKeyLocally(conv.id, env.keyVersion);
    if (local) {
      state.groupKeys.set(cacheId, local);
      continue;
    }
    try {
      const sender = conv.members.find((m) => m.profile?.id === env.senderId)?.profile;
      const rawKeyB64 = await unwrapGroupKey({
        envelope: env,
        conversationId: conv.id,
        senderSigningPubJwk: sender?.signingPubJwk || null,
        myKeys: state.session.keys,
      });
      state.groupKeys.set(cacheId, rawKeyB64);
      await saveGroupKeyLocally(conv.id, env.keyVersion, rawKeyB64);
    } catch (err) {
      console.error('Could not unwrap group key:', err);
    }
  }

  // 2. If I hold the active keyVersion and someone new joined without one, wrap it privately for them!
  const activeKeyB64 = state.groupKeys.get(`${conv.id}:${conv.keyVersion}`);
  if (activeKeyB64 && conv.membersNeedingKey?.length > 0) {
    const envelopes = [];
    for (const target of conv.membersNeedingKey) {
      if (!target.identityPubJwk) continue;
      const wrapped = await wrapGroupKeyForMember({
        conversationId: conv.id,
        keyVersion: conv.keyVersion,
        rawGroupKeyB64: activeKeyB64,
        recipientId: target.profileId,
        recipientIdentityPubJwk: target.identityPubJwk,
        myKeys: state.session.keys,
      });
      envelopes.push(wrapped);
    }
    if (envelopes.length > 0) {
      api.uploadEnvelopes(conv.id, envelopes).catch(() => {});
    }
  }
}

async function selectConversation(convId) {
  state.activeConvId = convId;
  state.mobileView = 'chat';
  renderSidebarList();
  renderChatStage();
  await loadActiveMessages();
  api.markRead(convId).catch(() => {});
}

async function decryptSingleMessage(conv, rawMsg) {
  if (conv.type === 'DIRECT') {
    const peer = conv.peer;
    if (!peer) return { raw: rawMsg, payload: { kind: 'text', text: 'Encrypted message' }, verified: false };
    try {
      const dec = await decryptDirectMessage({
        message: rawMsg,
        conversationId: conv.id,
        myProfileId: state.session.profile.id,
        myKeys: state.session.keys,
        peerIdentityPubJwk: peer.identityPubJwk,
        peerSigningPubJwk: peer.signingPubJwk,
      });
      if (dec.payload?.kind === 'file' && dec.payload.transport === 'p2p') {
        attachP2PKeyMetadata(dec.payload, () => renderMessagesList());
      }
      return { raw: rawMsg, payload: dec.payload, verified: dec.verified };
    } catch {
      return { raw: rawMsg, payload: { kind: 'text', text: 'Could not decrypt (keys may have changed)' }, verified: false };
    }
  }

  // GROUP
  const rawGroupKeyB64 =
    state.groupKeys.get(`${conv.id}:${rawMsg.keyVersion}`) ||
    (await loadGroupKeyLocally(conv.id, rawMsg.keyVersion));
  if (!rawGroupKeyB64) {
    return { raw: rawMsg, payload: { kind: 'text', text: 'Waiting for group decryption key…' }, verified: false };
  }
  const sender = conv.members.find((m) => m.profile?.id === rawMsg.senderId)?.profile;
  try {
    const dec = await decryptGroupMessage({
      message: rawMsg,
      conversationId: conv.id,
      rawGroupKeyB64,
      senderSigningPubJwk: sender?.signingPubJwk || null,
    });
    return { raw: rawMsg, payload: dec.payload, verified: dec.verified };
  } catch {
    return { raw: rawMsg, payload: { kind: 'text', text: 'Encrypted group message' }, verified: false };
  }
}

async function loadActiveMessages({ silent = false } = {}) {
  const conv = state.conversations.find((c) => c.id === state.activeConvId);
  if (!conv) return;
  try {
    const res = await api.listMessages(conv.id);
    if (conv.type === 'GROUP' && res.myKeyEnvelopes?.length) {
      conv.myKeyEnvelopes = res.myKeyEnvelopes;
      conv.keyVersion = res.keyVersion || conv.keyVersion;
      await syncGroupKeys(conv);
      renderKeyBanner(conv);
    }

    const existingIds = new Set(state.activeMessages.map((m) => m.raw.id));
    if (silent && res.messages.length === state.activeMessages.length && res.messages.every((m) => existingIds.has(m.id))) {
      return;
    }

    const decrypted = [];
    for (const rawMsg of res.messages || []) {
      decrypted.push(await decryptSingleMessage(conv, rawMsg));
    }
    state.activeMessages = decrypted;
    renderMessagesList();
  } catch (err) {
    if (!silent) showToast(err.message || 'Could not load messages.', 'err');
  }
}

async function handleRealtimeNewMessage(conversationId, rawMsg) {
  await refreshConversations({ silent: true });
  if (conversationId !== state.activeConvId) {
    const conv = state.conversations.find((c) => c.id === conversationId);
    if (conv && rawMsg.senderId !== state.session.profile.id) {
      showToast(`New encrypted message from ${conv.title}`, 'info', 3000);
    }
    return;
  }
  if (state.activeMessages.some((m) => m.raw.id === rawMsg.id)) return;
  const conv = state.conversations.find((c) => c.id === conversationId);
  if (!conv) return;
  const item = await decryptSingleMessage(conv, rawMsg);
  state.activeMessages.push(item);
  renderMessagesList();
}

function handleTypingEvent(convId, profileId, active) {
  const conv = state.conversations.find((c) => c.id === convId);
  if (!conv) return;
  const existing = state.typingPeers.get(convId);
  if (existing?.timer) clearTimeout(existing.timer);
  if (!active) {
    state.typingPeers.delete(convId);
  } else {
    const member = conv.members.find((m) => m.profile?.id === profileId)?.profile;
    const timer = setTimeout(() => {
      state.typingPeers.delete(convId);
      updateTypingDisplay();
    }, 3500);
    state.typingPeers.set(convId, { name: member?.displayName || 'Someone', timer });
  }
  if (convId === state.activeConvId) updateTypingDisplay();
}

function updateTypingDisplay() {
  const bar = document.getElementById('typing-bar');
  if (!bar) return;
  const entry = state.typingPeers.get(state.activeConvId);
  bar.textContent = entry ? `${entry.name} is typing…` : '';
}

async function sendEncryptedPayload(conv, payloadObj, msgKindHint = 'e2ee') {
  try {
    let envelope;
    if (conv.type === 'DIRECT') {
      envelope = await encryptDirectMessage({
        conversationId: conv.id,
        payloadObj,
        myKeys: state.session.keys,
        peerIdentityPubJwk: conv.peer.identityPubJwk,
        seq: state.activeMessages.length + 1,
      });
    } else {
      const rawGroupKeyB64 = state.groupKeys.get(`${conv.id}:${conv.keyVersion}`);
      if (!rawGroupKeyB64) {
        showToast('Still waiting for the group encryption key.', 'err');
        return;
      }
      envelope = await encryptGroupMessage({
        conversationId: conv.id,
        keyVersion: conv.keyVersion,
        rawGroupKeyB64,
        payloadObj,
        myKeys: state.session.keys,
        seq: state.activeMessages.length + 1,
      });
    }

    const res = await api.sendMessage(conv.id, { ...envelope, msgKindHint });
    await cacheLocalPlaintext(res.message.id, payloadObj);
    if (!state.activeMessages.some((m) => m.raw.id === res.message.id)) {
      state.activeMessages.push({ raw: res.message, payload: payloadObj, verified: true });
      renderMessagesList();
    }
    refreshConversations({ silent: true });
  } catch (err) {
    showToast(err.message || 'Message failed to send.', 'err');
  }
}

async function sendAnyEncryptedFile(conv, file) {
  const bar = document.getElementById('transfer-bar');
  const setBar = (label, percent) => {
    if (!bar) return;
    bar.hidden = false;
    clearNode(bar);
    bar.append(
      el('div', { class: 'row-between' }, [
        el('span', { text: label }),
        el('span', { class: 'mono', text: `${percent}%` }),
      ]),
      el('progress', { max: '100', value: String(percent) })
    );
  };

  try {
    // 1. In 1v1 chats, try Direct WebRTC P2P first (truly unlimited file size, zero server storage!)
    if (conv.type === 'DIRECT' && conv.peer?.id) {
      setBar(`Connecting direct P2P channel for ${file.name}…`, 5);
      const p2p = await startP2PFileOffer({
        conversationId: conv.id,
        peerProfileId: conv.peer.id,
        file,
        onProgress: ({ percent }) => setBar(`Streaming ${file.name} directly P2P…`, percent),
      });
      if (p2p.ok) {
        await sendEncryptedPayload(conv, p2p.meta, 'file');
        setTimeout(() => { if (bar) bar.hidden = true; }, 800);
        showToast(`Sent ${file.name} directly P2P (encrypted).`, 'ok');
        return;
      }
      if (state.transferMode === 'p2p') {
        if (bar) bar.hidden = true;
        showToast('Peer is offline. Switch file mode to Auto in Settings to send via encrypted relay.', 'err');
        return;
      }
    }

    // 2. Encrypted Chunked Relay fallback (works offline & in groups!)
    setBar(`Encrypting & uploading ${file.name}…`, 2);
    const meta = await uploadEncryptedFileRelay({
      conversationId: conv.id,
      file,
      chunkSize: state.config?.maxChunkBytes ? Math.min(state.config.maxChunkBytes, 1.5 * 1024 * 1024) : 1.5 * 1024 * 1024,
      onProgress: ({ percent }) => setBar(`Uploading encrypted ${file.name}…`, percent),
    });
    await sendEncryptedPayload(conv, meta, 'file');
    showToast(`Sent ${file.name} (encrypted).`, 'ok');
  } catch (err) {
    showToast(err.message || 'Could not send file.', 'err');
  } finally {
    if (bar) bar.hidden = true;
  }
}

// ---------------- Native Modal Dialogs ----------------

let chosenGroupColor = AVATAR_COLORS[1];

function wireConnectDialog() {
  const dlg = document.getElementById('dlg-connect');
  const tabs = dlg.querySelectorAll('[data-connect-tab]');
  const forms = {
    direct: document.getElementById('form-direct'),
    'create-group': document.getElementById('form-create-group'),
    'join-group': document.getElementById('form-join-group'),
  };

  for (const tab of tabs) {
    tab.addEventListener('click', () => switchTab(tab.dataset.connectTab));
  }

  function switchTab(name) {
    for (const t of tabs) t.setAttribute('aria-selected', String(t.dataset.connectTab === name));
    for (const [k, f] of Object.entries(forms)) f.hidden = k !== name;
  }
  dlg._switchTab = switchTab;

  const swatches = document.getElementById('group-color-swatches');
  for (const c of AVATAR_COLORS) {
    swatches.append(
      el('button', {
        type: 'button',
        class: 'swatch',
        style: `background-color:${c};`,
        'aria-label': `Choose group color ${c}`,
        'aria-pressed': String(c === chosenGroupColor),
        onClick: (e) => {
          chosenGroupColor = c;
          for (const b of swatches.querySelectorAll('button')) {
            b.setAttribute('aria-pressed', String(b === e.currentTarget));
          }
        },
      })
    );
  }

  forms.direct.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = document.getElementById('err-direct');
    err.hidden = true;
    const code = document.getElementById('input-peer-code').value.trim();
    try {
      const res = await api.openDirect(code);
      dlg.close();
      document.getElementById('input-peer-code').value = '';
      await refreshConversations({ silent: true });
      await selectConversation(res.conversation.id);
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });

  forms['create-group'].addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = document.getElementById('err-create-group');
    err.hidden = true;
    const title = document.getElementById('input-group-title').value.trim();
    const description = document.getElementById('input-group-desc').value.trim();
    if (!title) {
      err.textContent = 'Please enter a group name.';
      err.hidden = false;
      return;
    }
    try {
      const rawGroupKeyB64 = generateGroupSenderKeyB64();
      // Placeholder id is not known until creation; wrap after creation for exact conversationId AAD!
      const tempId = 'bootstrap';
      const initialEnvelope = await wrapGroupKeyForMember({
        conversationId: tempId,
        keyVersion: 1,
        rawGroupKeyB64,
        recipientId: state.session.profile.id,
        recipientIdentityPubJwk: state.session.keys.identityPubJwk,
        myKeys: state.session.keys,
      });
      const res = await api.createGroup({ title, description, avatarColor: chosenGroupColor, initialEnvelope });
      const convId = res.conversation.id;
      // Cache raw group key immediately locally so creator never depends on tempId envelope
      state.groupKeys.set(`${convId}:1`, rawGroupKeyB64);
      await saveGroupKeyLocally(convId, 1, rawGroupKeyB64);
      // Also upload a proper conversationId-bound envelope for self backup consistency
      const properEnv = await wrapGroupKeyForMember({
        conversationId: convId,
        keyVersion: 1,
        rawGroupKeyB64,
        recipientId: state.session.profile.id,
        recipientIdentityPubJwk: state.session.keys.identityPubJwk,
        myKeys: state.session.keys,
      });
      api.uploadEnvelopes(convId, [properEnv]).catch(() => {});

      dlg.close();
      document.getElementById('input-group-title').value = '';
      document.getElementById('input-group-desc').value = '';
      showToast(`Group created! Invite code: ${res.conversation.inviteCode}`, 'ok');
      await refreshConversations({ silent: true });
      await selectConversation(convId);
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });

  forms['join-group'].addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = document.getElementById('err-join-group');
    err.hidden = true;
    const code = document.getElementById('input-invite-code').value.trim();
    try {
      const res = await api.joinGroup(code);
      dlg.close();
      document.getElementById('input-invite-code').value = '';
      await refreshConversations({ silent: true });
      await selectConversation(res.conversation.id);
      showToast(`Joined ${res.conversation.title}!`, 'ok');
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    }
  });
}

function openConnectDialog(tab = 'direct', prefillCode = '') {
  const dlg = document.getElementById('dlg-connect');
  dlg._switchTab(tab);
  if (prefillCode) {
    document.getElementById('input-peer-code').value = prefillCode.toUpperCase();
  }
  dlg.showModal();
}

async function openProfileDialog() {
  const dlg = document.getElementById('dlg-profile');
  const body = document.getElementById('dlg-profile-body');
  clearNode(body);

  const p = state.session.profile;
  let avatarColor = p.avatarColor;
  let avatarEmoji = p.avatarEmoji;
  let avatarDataUrl = p.avatarDataUrl;

  const preview = createAvatar({ ...p, avatarColor, avatarEmoji, avatarDataUrl }, 'lg');
  const qrHost = el('div');
  const shareUrl = `${window.location.origin}/?connect=${encodeURIComponent(p.chatCode)}`;

  const nameInput = el('input', { id: 'prof-name', type: 'text', maxlength: '48', value: p.displayName, required: true });
  const bioInput = el('input', { id: 'prof-bio', type: 'text', maxlength: '160', value: p.bio || '', placeholder: 'What are you up to?' });

  const photoInput = el('input', {
    type: 'file',
    accept: 'image/*',
    class: 'visually-hidden',
    onChange: async (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      try {
        avatarDataUrl = await resizeImageToDataUrl(f, 160);
        clearNode(preview);
        preview.append(el('img', { src: avatarDataUrl, alt: '', class: 'avatar__img' }));
      } catch (err) {
        showToast(err.message || 'Could not process image.', 'err');
      }
    },
  });

  const colorRow = el('div', { class: 'swatches' });
  const emojiRow = el('div', { class: 'swatches' });
  const repaint = () => {
    preview.style.backgroundColor = avatarColor;
    if (!avatarDataUrl) preview.textContent = avatarEmoji;
    for (const b of colorRow.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.color === avatarColor));
    for (const b of emojiRow.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.emoji === avatarEmoji));
  };
  for (const c of AVATAR_COLORS) {
    colorRow.append(el('button', {
      type: 'button',
      class: 'swatch',
      'data-color': c,
      style: `background-color:${c};`,
      'aria-label': `Select color ${c}`,
      'aria-pressed': String(c === avatarColor),
      onClick: () => { avatarColor = c; avatarDataUrl = null; clearNode(preview); preview.textContent = avatarEmoji; repaint(); },
    }));
  }
  for (const em of AVATAR_EMOJIS) {
    emojiRow.append(el('button', {
      type: 'button',
      class: 'swatch',
      'data-emoji': em,
      text: em,
      'aria-label': `Select icon ${em}`,
      'aria-pressed': String(em === avatarEmoji),
      onClick: () => { avatarEmoji = em; avatarDataUrl = null; clearNode(preview); preview.textContent = avatarEmoji; repaint(); },
    }));
  }

  const form = el('form', {
    class: 'stack',
    onSubmit: async (e) => {
      e.preventDefault();
      try {
        const res = await api.updateMe({
          displayName: nameInput.value.trim(),
          bio: bioInput.value.trim(),
          avatarColor,
          avatarEmoji,
          avatarDataUrl,
        });
        state.session.profile = res.profile;
        await saveLocalSession(state.session);
        dlg.close();
        renderChatShell();
        showToast('Profile updated.', 'ok');
      } catch (err) {
        showToast(err.message || 'Could not update profile.', 'err');
      }
    },
  }, [
    el('div', { class: 'row-between', style: 'padding:0.75rem 0.9rem;border-radius:var(--radius-md);background:var(--bg-app);border:1px solid var(--line);' }, [
      el('div', {}, [
        el('div', { class: 'my-code-label', text: 'Your personal chat code' }),
        el('div', { class: 'my-code-val', style: 'font-size:1.25rem;', text: p.chatCode }),
      ]),
      el('div', { class: 'row' }, [
        el('button', { type: 'button', class: 'btn btn--soft btn--sm', text: 'Copy code', onClick: () => copyText(p.chatCode, 'Chat code copied') }),
        el('button', { type: 'button', class: 'btn btn--ghost btn--sm', text: 'Copy link', onClick: () => copyText(shareUrl, 'Shareable link copied') }),
      ]),
    ]),
    el('div', { style: 'display:flex;justify-content:center;' }, [qrHost]),
    el('div', { class: 'row', style: 'gap:1rem;' }, [
      preview,
      el('div', { class: 'row-wrap' }, [
        photoInput,
        el('button', { type: 'button', class: 'btn btn--ghost btn--sm', text: 'Upload photo', onClick: () => photoInput.click() }),
      ]),
    ]),
    el('div', { class: 'field' }, [el('label', { for: 'prof-name', text: 'Display name' }), nameInput]),
    el('div', { class: 'field' }, [el('label', { for: 'prof-bio', text: 'Bio / status' }), bioInput]),
    el('fieldset', { class: 'fieldset stack', style: 'gap:0.55rem;' }, [
      el('legend', { text: 'Color & avatar mood' }),
      colorRow,
      emojiRow,
    ]),
    el('div', { class: 'modal__actions' }, [
      el('button', { type: 'button', class: 'btn btn--ghost', text: 'Close', onClick: () => dlg.close() }),
      el('button', { type: 'submit', class: 'btn btn--primary', text: 'Save profile' }),
    ]),
  ]);

  body.append(form);
  renderQrSvg(qrHost, shareUrl);
  dlg.showModal();
}

async function openSettingsDialog() {
  const dlg = document.getElementById('dlg-settings');
  const body = document.getElementById('dlg-settings-body');
  clearNode(body);

  const fp = await computeKeyFingerprint(state.session.keys.identityPubJwk);
  const currentScheme = getStoredColorScheme();
  const isOsDark = window.matchMedia?.('(prefers-color-scheme: dark)').matches;

  const themePills = el('div', { class: 'theme-pills' });
  const renderThemePills = (active) => {
    clearNode(themePills);
    const opts = [
      ['system', `System (${isOsDark ? 'dark' : 'light'})`],
      ['light', 'Light'],
      ['dark', 'Dark'],
    ];
    for (const [val, label] of opts) {
      themePills.append(
        el('button', {
          type: 'button',
          class: 'theme-pill',
          'aria-pressed': String(active === val),
          text: label,
          onClick: () => {
            applyColorScheme(val);
            renderThemePills(val);
          },
        })
      );
    }
  };
  renderThemePills(currentScheme);

  const readReceiptsToggle = el('input', {
    id: 'set-read-receipts',
    type: 'checkbox',
    checked: Boolean(state.session.profile.readReceipts),
    onChange: async (e) => {
      const res = await api.updateMe({ readReceipts: e.target.checked }).catch(() => null);
      if (res) {
        state.session.profile = res.profile;
        await saveLocalSession(state.session);
      }
    },
  });

  const typingPrivacyToggle = el('input', {
    id: 'set-typing-privacy',
    type: 'checkbox',
    checked: Boolean(state.session.profile.typingPrivacy),
    onChange: async (e) => {
      const res = await api.updateMe({ typingPrivacy: e.target.checked }).catch(() => null);
      if (res) {
        state.session.profile = res.profile;
        await saveLocalSession(state.session);
      }
    },
  });

  const transferSelect = el('select', {
    id: 'set-transfer-mode',
    style: 'inline-size:auto;',
    onChange: (e) => {
      state.transferMode = e.target.value;
      localStorage.setItem('cove_transfer_mode', state.transferMode);
      renderChatStage();
    },
  }, [
    el('option', { value: 'auto', text: 'Auto (P2P first, then encrypted relay)', selected: state.transferMode === 'auto' }),
    el('option', { value: 'p2p', text: 'Direct P2P only (zero server storage)', selected: state.transferMode === 'p2p' }),
  ]);

  const restoreInput = el('input', {
    type: 'file',
    accept: '.covekey,.json,application/json',
    class: 'visually-hidden',
    onChange: async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      const passphrase = window.prompt('Enter the passphrase for this .covekey backup:');
      if (!passphrase) return;
      try {
        const restored = await importEncryptedBackup(await file.text(), passphrase);
        state.session = restored;
        setApiToken(restored.authToken);
        await saveLocalSession(restored);
        dlg.close();
        route();
        showToast('Identity restored.', 'ok');
      } catch (err) {
        showToast(err.message || 'Restore failed.', 'err');
      }
    },
  });

  body.append(
    el('div', { class: 'setting-row' }, [
      el('div', {}, [
        el('div', { class: 'setting-row__title', text: 'Appearance' }),
        el('div', { class: 'setting-row__desc', text: 'Follow your device or pin light/dark mode.' }),
      ]),
      themePills,
    ]),
    el('div', { class: 'setting-row' }, [
      el('div', {}, [
        el('label', { for: 'set-transfer-mode', class: 'setting-row__title', text: 'File transfer mode' }),
        el('div', { class: 'setting-row__desc', text: 'All file types allowed. P2P streams directly with no size cap.' }),
      ]),
      transferSelect,
    ]),
    el('div', { class: 'setting-row' }, [
      el('div', {}, [
        el('label', { for: 'set-read-receipts', class: 'setting-row__title', text: 'Read receipts' }),
        el('div', { class: 'setting-row__desc', text: 'Share when you open a conversation.' }),
      ]),
      readReceiptsToggle,
    ]),
    el('div', { class: 'setting-row' }, [
      el('div', {}, [
        el('label', { for: 'set-typing-privacy', class: 'setting-row__title', text: 'Hide typing indicator' }),
        el('div', { class: 'setting-row__desc', text: 'Don’t broadcast when you are composing a message.' }),
      ]),
      typingPrivacyToggle,
    ]),
    el('div', { class: 'stack', style: 'padding-top:0.4rem;' }, [
      el('div', { class: 'setting-row__title', text: 'Your device key fingerprint' }),
      el('div', { class: 'code-pill-lg', style: 'font-size:0.86rem;justify-content:center;', text: fp }),
      el('p', { class: 'muted-sm', text: 'Export an encrypted .covekey file to carry your code and keys to another browser or phone — still with zero signup.' }),
      el('div', { class: 'row-wrap' }, [
        el('button', {
          type: 'button',
          class: 'btn btn--soft btn--sm',
          html: `${icons.key}<span>Export encrypted backup</span>`,
          onClick: async () => {
            const pass = window.prompt('Create a passphrase (6+ chars) to encrypt your .covekey backup:');
            if (!pass) return;
            try {
              const json = await exportEncryptedBackup(state.session, pass);
              const blob = new Blob([json], { type: 'application/json' });
              const a = document.createElement('a');
              a.href = URL.createObjectURL(blob);
              a.download = `${state.session.profile.chatCode.toLowerCase()}.covekey`;
              a.click();
              showToast('Encrypted backup downloaded.', 'ok');
            } catch (err) {
              showToast(err.message, 'err');
            }
          },
        }),
        restoreInput,
        el('button', {
          type: 'button',
          class: 'btn btn--ghost btn--sm',
          text: 'Import backup',
          onClick: () => restoreInput.click(),
        }),
        el('button', {
          type: 'button',
          class: 'btn btn--ghost btn--sm',
          text: 'Rotate keys',
          onClick: async () => {
            if (!window.confirm('Rotate your encryption keys? Older 1v1 messages from peers may stop decrypting on this device.')) return;
            try {
              const newKeys = await generateIdentityKeys();
              const res = await api.rotateMyKeys({
                identityPubJwk: newKeys.identityPubJwk,
                signingPubJwk: newKeys.signingPubJwk,
              });
              state.session.keys = newKeys;
              state.session.profile = res.profile;
              await saveLocalSession(state.session);
              dlg.close();
              showToast('Keys rotated cleanly.', 'ok');
            } catch (err) {
              showToast(err.message, 'err');
            }
          },
        }),
        el('button', {
          type: 'button',
          class: 'btn btn--danger btn--sm',
          text: 'Reset local device',
          onClick: async () => {
            if (!window.confirm('Clear your local Cove profile and private keys from this browser? Back up your .covekey first if you want to keep your code.')) return;
            await clearLocalVault();
            state.session = null;
            state.conversations = [];
            state.activeConvId = null;
            setApiToken(null);
            dlg.close();
            route();
          },
        }),
      ]),
    ])
  );

  dlg.showModal();
}

async function openSafetyDialog(conv) {
  const dlg = document.getElementById('dlg-safety');
  const body = document.getElementById('dlg-safety-body');
  const title = document.getElementById('dlg-safety-title');
  clearNode(body);

  if (conv.type === 'DIRECT' && conv.peer) {
    title.textContent = `Verify chat with ${conv.peer.displayName}`;
    const sn = await computeSafetyNumber(state.session.keys.identityPubJwk, conv.peer.identityPubJwk);
    const verifiedRecord = await getVerifiedSafetyNumber(conv.id);
    const isVerified = verifiedRecord?.safetyNumber === sn;

    const blocks = sn.split(' ');
    body.append(
      el('div', { class: 'row', style: 'gap:0.85rem;' }, [
        createAvatar(conv.peer, 'md'),
        el('div', {}, [
          el('strong', { text: conv.peer.displayName }),
          el('div', { class: 'muted-sm mono', text: conv.peer.chatCode }),
          conv.peer.bio ? el('div', { class: 'muted-sm', text: conv.peer.bio }) : null,
        ]),
      ]),
      el('p', {
        class: 'muted',
        style: 'margin:0;font-size:0.88rem;',
        text: 'Compare this 60-digit safety number with your friend over another channel. If it matches, no one is intercepting your encryption keys.',
      }),
      el('div', { class: 'safety-grid', 'aria-label': 'Safety number' }, blocks.map((b) => el('span', { text: b }))),
      el('div', { class: isVerified ? 'success-banner' : 'privacy-note', text: isVerified ? `Marked as verified on ${new Date(verifiedRecord.at).toLocaleDateString()}.` : 'Protocol: ECDH P-256 + per-message ephemeral keys + HKDF-SHA-256 + AES-256-GCM + ECDSA signatures.' }),
      el('div', { class: 'modal__actions' }, [
        el('button', { type: 'button', class: 'btn btn--ghost', text: 'Copy number', onClick: () => copyText(sn, 'Safety number copied') }),
        el('button', {
          type: 'button',
          class: 'btn btn--primary',
          text: isVerified ? 'Verified' : 'Mark as verified',
          onClick: async () => {
            await saveVerifiedSafetyNumber(conv.id, sn);
            dlg.close();
            showToast('Safety number marked verified.', 'ok');
          },
        }),
      ])
    );
  } else {
    title.textContent = conv.title || 'Group details';
    const myMember = conv.members.find((m) => m.profile?.id === state.session.profile.id);
    const isAdmin = myMember?.role === 'OWNER' || myMember?.role === 'ADMIN';
    const qrHost = el('div', { style: 'display:flex;justify-content:center;' });

    const memberList = el('ul', { class: 'audit-list' }, conv.members.map((m) =>
      el('li', {}, [
        el('div', { class: 'row' }, [
          createAvatar(m.profile, 'sm'),
          el('span', { text: m.profile?.displayName || 'Member' }),
          el('span', { class: 'muted-sm mono', text: m.profile?.chatCode || '' }),
        ]),
        el('span', { class: 'status-pill status-pill--RESOLVED', text: m.role }),
      ])
    ));

    body.append(
      el('div', { class: 'row-between', style: 'padding:0.75rem;border-radius:var(--radius-md);background:var(--bg-app);border:1px solid var(--line);' }, [
        el('div', {}, [
          el('div', { class: 'my-code-label', text: 'Group invite code' }),
          el('div', { class: 'my-code-val', text: conv.inviteCode }),
        ]),
        el('button', { type: 'button', class: 'btn btn--soft btn--sm', text: 'Copy', onClick: () => copyText(conv.inviteCode, 'Group code copied') }),
      ]),
      qrHost,
      el('div', { class: 'muted-sm', text: `Active encryption key version: v${conv.keyVersion} · ${conv.members.length} members` }),
      memberList,
      el('div', { class: 'modal__actions', style: 'flex-wrap:wrap;' }, [
        isAdmin
          ? el('button', {
              type: 'button',
              class: 'btn btn--soft btn--sm',
              html: `${icons.key}<span>Rotate group key</span>`,
              onClick: async () => {
                try {
                  const newKey = generateGroupSenderKeyB64();
                  const nextVer = conv.keyVersion + 1;
                  const envelopes = [];
                  for (const m of conv.members) {
                    if (!m.profile?.identityPubJwk) continue;
                    envelopes.push(
                      await wrapGroupKeyForMember({
                        conversationId: conv.id,
                        keyVersion: nextVer,
                        rawGroupKeyB64: newKey,
                        recipientId: m.profile.id,
                        recipientIdentityPubJwk: m.profile.identityPubJwk,
                        myKeys: state.session.keys,
                      })
                    );
                  }
                  await api.rotateGroupKey(conv.id, envelopes);
                  state.groupKeys.set(`${conv.id}:${nextVer}`, newKey);
                  await saveGroupKeyLocally(conv.id, nextVer, newKey);
                  dlg.close();
                  showToast(`Rotated group key to v${nextVer}.`, 'ok');
                  await refreshConversations();
                } catch (err) {
                  showToast(err.message || 'Could not rotate group key.', 'err');
                }
              },
            })
          : null,
        el('button', {
          type: 'button',
          class: 'btn btn--danger btn--sm',
          text: 'Leave group',
          onClick: async () => {
            if (!window.confirm(`Leave ${conv.title}?`)) return;
            await api.leaveConversation(conv.id);
            state.activeConvId = null;
            dlg.close();
            await refreshConversations();
            renderChatStage();
          },
        }),
      ])
    );
    renderQrSvg(qrHost, conv.inviteCode);
  }

  dlg.showModal();
}

function openLocationPickerDialog(conv) {
  const dlg = document.getElementById('dlg-location');
  const body = document.getElementById('dlg-location-body');
  clearNode(body);

  const searchInput = el('input', {
    id: 'osm-search-input',
    type: 'search',
    placeholder: 'Search a place or address…',
  });
  const resultsList = el('ul', { class: 'search-results', hidden: true });
  const mapEl = el('div', { class: 'picker-map' });
  const chosenLabel = el('p', { class: 'muted-sm', text: 'Click anywhere on the map or drag the pin.' });

  let pickerApi = null;

  const searchForm = el('search', {}, [
    el('form', {
      class: 'row',
      onSubmit: async (e) => {
        e.preventDefault();
        const places = await searchOsmPlaces(searchInput.value).catch(() => []);
        clearNode(resultsList);
        if (places.length === 0) {
          resultsList.hidden = true;
          showToast('No matching places found.', 'info');
          return;
        }
        for (const p of places) {
          resultsList.append(
            el('li', {}, [
              el('button', {
                type: 'button',
                text: p.label,
                onClick: () => {
                  pickerApi?.setPoint(p.lat, p.lng, p.label.split(',').slice(0, 3).join(','), 15);
                  resultsList.hidden = true;
                },
              }),
            ])
          );
        }
        resultsList.hidden = false;
      },
    }, [
      el('label', { for: 'osm-search-input', class: 'visually-hidden', text: 'Search OpenStreetMap' }),
      searchInput,
      el('button', { type: 'submit', class: 'btn btn--soft btn--sm', text: 'Search' }),
    ]),
  ]);

  const gpsBtn = el('button', {
    type: 'button',
    class: 'btn btn--ghost btn--sm',
    html: `${icons.pin}<span>Use my location</span>`,
    onClick: async () => {
      try {
        const pos = await getBrowserLocation();
        pickerApi?.setPoint(pos.lat, pos.lng, `Current location (±${pos.accuracy}m)`, 15);
      } catch (err) {
        showToast(err.message || 'Location access denied.', 'err');
      }
    },
  });

  body.append(
    el('p', {
      class: 'privacy-note',
      text: 'Coordinates are encrypted end-to-end before sending. The server never sees where you are.',
    }),
    searchForm,
    resultsList,
    mapEl,
    el('div', { class: 'row-between' }, [chosenLabel, gpsBtn]),
    el('div', { class: 'modal__actions' }, [
      el('button', { type: 'button', class: 'btn btn--ghost', text: 'Cancel', onClick: () => dlg.close() }),
      el('button', {
        type: 'button',
        class: 'btn btn--primary',
        text: 'Encrypt & send location',
        onClick: async () => {
          const sel = pickerApi?.getSelected();
          if (!sel) return;
          dlg.close();
          await sendEncryptedPayload(conv, { kind: 'location', lat: sel.lat, lng: sel.lng, label: sel.label }, 'location');
        },
      }),
    ])
  );

  dlg.showModal();
  pickerApi = initLocationPicker({
    containerEl: mapEl,
    onSelect: (sel) => {
      chosenLabel.textContent = `Selected: ${sel.label}`;
    },
  });
}

let activeReportConvId = null;

function wireReportDialog() {
  const form = document.getElementById('form-report');
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = document.getElementById('err-report');
    const ok = document.getElementById('report-success');
    const btn = document.getElementById('btn-submit-report');
    err.hidden = true;
    ok.hidden = true;

    const subject = document.getElementById('report-subject').value.trim();
    const description = document.getElementById('report-description').value.trim();
    if (!subject || !description) {
      err.textContent = 'Please fill in both the summary and details.';
      err.hidden = false;
      return;
    }

    btn.disabled = true;
    try {
      const res = await api.submitReport({
        category: document.getElementById('report-category').value,
        subject,
        description,
        reportedCode: document.getElementById('report-target-code').value.trim() || undefined,
        conversationId: activeReportConvId || undefined,
        contactNote: document.getElementById('report-contact').value.trim(),
      });
      ok.textContent = `Report received — ticket ${res.report.ticketNumber}. An administrator will review it shortly.`;
      ok.hidden = false;
      form.reset();
    } catch (ex) {
      err.textContent = ex.message || 'Could not submit report.';
      err.hidden = false;
    } finally {
      btn.disabled = false;
    }
  });
}

function openReportDialog({ reportedCode = '', conversationId = null } = {}) {
  activeReportConvId = conversationId;
  document.getElementById('report-target-code').value = reportedCode || '';
  document.getElementById('err-report').hidden = true;
  document.getElementById('report-success').hidden = true;
  document.getElementById('dlg-report').showModal();
}

// ---------------- Helpers ----------------

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg || 'Copied!', 'ok', 2600);
  } catch {
    showToast(text, 'info', 4000);
  }
}

function resizeImageToDataUrl(file, maxDim = 160) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        const scale = Math.min(maxDim / img.width, maxDim / img.height, 1);
        canvas.width = Math.round(img.width * scale);
        canvas.height = Math.round(img.height * scale);
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        resolve(canvas.toDataURL('image/jpeg', 0.82));
      };
      img.onerror = () => reject(new Error('Invalid image file.'));
      img.src = String(reader.result);
    };
    reader.onerror = () => reject(new Error('Could not read file.'));
    reader.readAsDataURL(file);
  });
}

bootstrap();

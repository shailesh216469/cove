/**
 * Cove Admin Panel (/admin)
 * Protected strictly by Google Identity Services ID token verification + ADMIN_EMAILS allowlist.
 */

import { api } from './api.js';
import { formatBytes } from './files.js';
import { el, clearNode, createCoveLogoMark, showToast, icons } from './ui.js';

let gisLoaded = false;

function loadGoogleIdentityScript() {
  if (gisLoaded || window.google?.accounts?.id) {
    gisLoaded = true;
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.defer = true;
    script.onload = () => {
      gisLoaded = true;
      resolve();
    };
    script.onerror = () => reject(new Error('Could not load Google Sign-In script.'));
    document.head.append(script);
  });
}

export async function renderAdminView({ root, config, onBackToChat }) {
  clearNode(root);
  const page = el('div', { class: 'admin-page' });
  const inner = el('div', { class: 'admin-inner', id: 'main-content' });
  page.append(inner);
  root.append(page);

  const header = el('header', { class: 'admin-header' }, [
    el('div', { class: 'row' }, [
      createCoveLogoMark(28),
      el('div', {}, [
        el('h1', { class: 'wordmark', text: 'Cove Admin' }),
        el('p', { class: 'muted-sm', text: 'Reports, safety reviews & service health' }),
      ]),
    ]),
    el('div', { class: 'row-wrap', id: 'admin-header-actions' }, [
      el('button', { type: 'button', class: 'btn btn--ghost btn--sm', text: 'Back to chat', onClick: onBackToChat }),
    ]),
  ]);
  inner.append(header);

  const body = el('div', { class: 'stack' });
  inner.append(body);

  let adminUser = null;
  try {
    const res = await api.adminMe();
    adminUser = res.admin;
  } catch {
    adminUser = null;
  }

  if (!adminUser) {
    await renderAdminSignIn(body, config, () => renderAdminView({ root, config, onBackToChat }));
    return;
  }

  const actions = header.querySelector('#admin-header-actions');
  actions.prepend(
    el('span', { class: 'muted-sm mono', text: adminUser.email }),
    el('button', {
      type: 'button',
      class: 'btn btn--ghost btn--sm',
      text: 'Sign out',
      onClick: async () => {
        await api.adminLogout().catch(() => {});
        showToast('Signed out of Admin Panel.', 'info');
        renderAdminView({ root, config, onBackToChat });
      },
    })
  );

  await renderAdminDashboard(body);
}

async function renderAdminSignIn(container, config, onSuccess) {
  const card = el('section', { class: 'admin-signin-card' });
  card.append(
    el('div', { class: 'row' }, [
      el('span', { html: icons.shield }),
      el('h2', { style: 'margin:0;font-family:var(--font-serif);font-size:1.4rem;', text: 'Admin sign-in' }),
    ]),
    el('p', {
      class: 'muted',
      style: 'margin:0;font-size:0.93rem;',
      text: 'Only authorized Google accounts listed in ADMIN_EMAILS can inspect and resolve reports.',
    })
  );

  const errBox = el('p', { class: 'form-error', role: 'alert', hidden: true });

  if (!config?.adminConfigured) {
    card.append(
      el('div', { class: 'privacy-note' }, [
        el('strong', { text: 'Google Sign-In is not configured yet.' }),
        document.createTextNode(
          ' Add these environment variables in your Netlify site settings or local .env file to enable admin access:'
        ),
      ]),
      el('pre', {
        class: 'admin-env-list',
        text: [
          'GOOGLE_CLIENT_ID="<your-oauth-web-client-id>"',
          'ADMIN_EMAILS="you@gmail.com"',
          'SESSION_SECRET="<32+ random characters>"',
          'DATABASE_URL="<your Prisma Postgres URL>"',
        ].join('\n'),
      }),
      el('p', {
        class: 'muted-sm',
        text: 'For security, Cove never uses hardcoded admin passwords or bypass logins.',
      })
    );
  } else {
    const btnSlot = el('div', { style: 'display:flex;justify-content:center;padding:0.5rem 0;' });
    card.append(btnSlot, errBox);
    try {
      await loadGoogleIdentityScript();
      window.google.accounts.id.initialize({
        client_id: config.googleClientId,
        callback: async (response) => {
          errBox.hidden = true;
          try {
            await api.adminGoogleSignIn(response.credential);
            showToast('Welcome to Cove Admin.', 'ok');
            onSuccess();
          } catch (err) {
            errBox.textContent = err.message || 'Sign-in rejected.';
            errBox.hidden = false;
          }
        },
      });
      window.google.accounts.id.renderButton(btnSlot, {
        theme: 'outline',
        size: 'large',
        width: 320,
        text: 'signin_with',
      });
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  }

  container.append(card);
}

async function renderAdminDashboard(container) {
  let stats = null;
  let reports = [];
  let filterStatus = '';
  let filterCategory = '';
  let filterQuery = '';

  const statsContainer = el('div', { class: 'stat-grid' });
  const toolbar = el('div', { class: 'admin-toolbar' });
  const tableContainer = el('div', { class: 'table-wrap' });
  const auditContainer = el('section', { class: 'stack' });

  const searchForm = el('search', {}, [
    el('form', {
      onSubmit: (e) => {
        e.preventDefault();
        loadAll();
      },
    }, [
      el('label', { for: 'admin-search', class: 'visually-hidden', text: 'Search reports' }),
      el('input', {
        id: 'admin-search',
        type: 'search',
        placeholder: 'Search ticket, subject, or chat code…',
        onInput: (e) => {
          filterQuery = e.target.value;
        },
      }),
    ]),
  ]);

  const statusSelect = el('select', {
    'aria-label': 'Filter by status',
    style: 'inline-size:auto;min-inline-size:150px;',
    onChange: (e) => {
      filterStatus = e.target.value;
      loadAll();
    },
  }, [
    el('option', { value: '', text: 'All statuses' }),
    el('option', { value: 'OPEN', text: 'Open' }),
    el('option', { value: 'IN_REVIEW', text: 'In Review' }),
    el('option', { value: 'RESOLVED', text: 'Resolved' }),
    el('option', { value: 'DISMISSED', text: 'Dismissed' }),
  ]);

  const catSelect = el('select', {
    'aria-label': 'Filter by category',
    style: 'inline-size:auto;min-inline-size:155px;',
    onChange: (e) => {
      filterCategory = e.target.value;
      loadAll();
    },
  }, [
    el('option', { value: '', text: 'All categories' }),
    el('option', { value: 'ABUSE', text: 'Abuse / Safety' }),
    el('option', { value: 'SPAM', text: 'Spam' }),
    el('option', { value: 'BUG', text: 'Bug / Technical' }),
    el('option', { value: 'SECURITY', text: 'Security' }),
    el('option', { value: 'FILE_TRANSFER', text: 'File Transfer' }),
    el('option', { value: 'OTHER', text: 'Other' }),
  ]);

  const refreshBtn = el('button', {
    type: 'button',
    class: 'btn btn--soft btn--sm',
    text: 'Refresh',
    onClick: () => loadAll(),
  });

  toolbar.append(searchForm, statusSelect, catSelect, refreshBtn);
  container.append(statsContainer, toolbar, tableContainer, auditContainer);

  async function loadAll() {
    try {
      const [sRes, rRes] = await Promise.all([
        api.adminStats(),
        api.adminReports({ status: filterStatus, category: filterCategory, q: filterQuery }),
      ]);
      stats = sRes;
      reports = rRes.reports || [];
      renderStats();
      renderTable();
      renderAudit();
    } catch (err) {
      showToast(err.message || 'Could not load admin data.', 'err');
    }
  }

  function renderStats() {
    clearNode(statsContainer);
    const items = [
      ['Open reports', stats.reports.open],
      ['In review', stats.reports.inReview],
      ['Resolved', stats.reports.resolved],
      ['Profiles', stats.profiles.total],
      ['Direct / Groups', `${stats.conversations.direct} / ${stats.conversations.group}`],
      ['Relay storage', formatBytes(stats.relayFiles.totalBytes)],
    ];
    for (const [label, value] of items) {
      statsContainer.append(
        el('div', { class: 'stat-card' }, [
          el('span', { class: 'stat-card__label', text: label }),
          el('span', { class: 'stat-card__value', text: String(value) }),
        ])
      );
    }
  }

  function renderTable() {
    clearNode(tableContainer);
    if (reports.length === 0) {
      tableContainer.append(
        el('p', {
          class: 'muted',
          style: 'padding:2rem;text-align:center;margin:0;',
          text: 'No reports match these filters.',
        })
      );
      return;
    }

    const tbody = el('tbody');
    for (const r of reports) {
      tbody.append(
        el('tr', {}, [
          el('td', { class: 'mono', text: r.ticketNumber }),
          el('td', { text: r.category.replace('_', ' ') }),
          el('td', { style: 'font-weight:600;', text: r.subject }),
          el('td', {}, [
            el('div', { class: 'mono', style: 'font-size:0.8rem;', text: r.reporterCode || 'Anonymous' }),
            r.reportedCode
              ? el('div', { class: 'muted-sm mono', text: `→ ${r.reportedCode}` })
              : null,
          ]),
          el('td', {}, [el('span', { class: `status-pill status-pill--${r.status}`, text: r.status.replace('_', ' ') })]),
          el('td', { class: 'muted-sm', text: new Date(r.createdAt).toLocaleString() }),
          el('td', {}, [
            el('button', {
              type: 'button',
              class: 'btn btn--ghost btn--sm',
              text: 'Review',
              onClick: () => openReportDetail(r),
            }),
          ]),
        ])
      );
    }

    tableContainer.append(
      el('table', { class: 'data-table' }, [
        el('caption', { class: 'visually-hidden', text: 'Submitted user reports' }),
        el('thead', {}, [
          el('tr', {}, [
            el('th', { scope: 'col', text: 'Ticket' }),
            el('th', { scope: 'col', text: 'Category' }),
            el('th', { scope: 'col', text: 'Subject' }),
            el('th', { scope: 'col', text: 'Codes' }),
            el('th', { scope: 'col', text: 'Status' }),
            el('th', { scope: 'col', text: 'Created' }),
            el('th', { scope: 'col', text: 'Action' }),
          ]),
        ]),
        tbody,
      ])
    );
  }

  function renderAudit() {
    clearNode(auditContainer);
    const logs = stats?.auditLogs || [];
    auditContainer.append(el('h2', { style: 'margin:0;font-family:var(--font-serif);font-size:1.15rem;', text: 'Recent admin activity' }));
    if (logs.length === 0) {
      auditContainer.append(el('p', { class: 'muted-sm', text: 'No actions recorded yet.' }));
      return;
    }
    const ul = el('ul', { class: 'audit-list' });
    for (const log of logs) {
      ul.append(
        el('li', {}, [
          el('span', {}, [
            el('strong', { text: log.action.replaceAll('_', ' ') }),
            log.targetId ? el('span', { class: 'mono', text: ` (${log.targetId})` }) : null,
            log.details ? document.createTextNode(` — ${log.details}`) : null,
          ]),
          el('span', { class: 'muted-sm', text: `${log.adminEmail} · ${new Date(log.createdAt).toLocaleString()}` }),
        ])
      );
    }
    auditContainer.append(ul);
  }

  function openReportDetail(report) {
    const dlg = document.getElementById('dlg-admin-report');
    const body = document.getElementById('dlg-admin-report-body');
    const title = document.getElementById('dlg-admin-report-title');
    title.textContent = `${report.ticketNumber} — ${report.category.replace('_', ' ')}`;
    clearNode(body);

    const statusSel = el('select', { id: 'adm-status' }, [
      el('option', { value: 'OPEN', text: 'Open', selected: report.status === 'OPEN' }),
      el('option', { value: 'IN_REVIEW', text: 'In Review', selected: report.status === 'IN_REVIEW' }),
      el('option', { value: 'RESOLVED', text: 'Resolved', selected: report.status === 'RESOLVED' }),
      el('option', { value: 'DISMISSED', text: 'Dismissed', selected: report.status === 'DISMISSED' }),
    ]);

    const prioSel = el('select', { id: 'adm-priority' }, [
      el('option', { value: 'LOW', text: 'Low', selected: report.priority === 'LOW' }),
      el('option', { value: 'NORMAL', text: 'Normal', selected: report.priority === 'NORMAL' }),
      el('option', { value: 'HIGH', text: 'High', selected: report.priority === 'HIGH' }),
      el('option', { value: 'URGENT', text: 'Urgent', selected: report.priority === 'URGENT' }),
    ]);

    const notesArea = el('textarea', {
      id: 'adm-notes',
      rows: '3',
      placeholder: 'Internal resolution notes…',
      text: report.adminNotes || '',
    });

    const form = el('form', {
      class: 'stack',
      onSubmit: async (e) => {
        e.preventDefault();
        try {
          await api.adminUpdateReport(report.id, {
            status: statusSel.value,
            priority: prioSel.value,
            adminNotes: notesArea.value,
          });
          dlg.close();
          showToast(`Updated ${report.ticketNumber}.`, 'ok');
          loadAll();
        } catch (err) {
          showToast(err.message || 'Could not update report.', 'err');
        }
      },
    }, [
      el('div', {}, [
        el('h3', { style: 'margin:0 0 0.25rem;', text: report.subject }),
        el('p', { style: 'margin:0;white-space:pre-wrap;color:var(--ink-secondary);', text: report.description }),
      ]),
      el('div', { class: 'field-row' }, [
        el('div', {}, [
          el('span', { class: 'muted-sm', text: 'Reporter code' }),
          el('div', { class: 'mono', text: report.reporterCode || 'Anonymous' }),
        ]),
        el('div', {}, [
          el('span', { class: 'muted-sm', text: 'Reported code' }),
          el('div', { class: 'mono', text: report.reportedCode || 'None' }),
        ]),
        el('div', {}, [
          el('span', { class: 'muted-sm', text: 'Reply contact' }),
          el('div', { text: report.contactNote || 'Not provided' }),
        ]),
      ]),
      el('div', { class: 'field-row' }, [
        el('div', { class: 'field' }, [el('label', { for: 'adm-status', text: 'Status' }), statusSel]),
        el('div', { class: 'field' }, [el('label', { for: 'adm-priority', text: 'Priority' }), prioSel]),
      ]),
      el('div', { class: 'field' }, [el('label', { for: 'adm-notes', text: 'Admin resolution notes' }), notesArea]),
      report.reportedCode
        ? el('div', { class: 'row-wrap' }, [
            el('button', {
              type: 'button',
              class: 'btn btn--danger btn--sm',
              text: report.reportedCode.startsWith('GRP-')
                ? `Disable group ${report.reportedCode}`
                : `Restrict code ${report.reportedCode}`,
              onClick: async () => {
                try {
                  await api.adminFlagCode(report.reportedCode, true, `Action from ${report.ticketNumber}`);
                  showToast(`Restricted ${report.reportedCode}.`, 'ok');
                  loadAll();
                } catch (err) {
                  showToast(err.message || 'Could not restrict code.', 'err');
                }
              },
            }),
          ])
        : null,
      el('div', { class: 'modal__actions' }, [
        el('button', { type: 'button', class: 'btn btn--ghost', text: 'Close', onClick: () => dlg.close() }),
        el('button', { type: 'submit', class: 'btn btn--primary', text: 'Save changes' }),
      ]),
    ]);

    body.append(form);
    dlg.showModal();
  }

  await loadAll();
}

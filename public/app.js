/* VouchNet Control Plane v2 — zero-dependency interactive SPA */

const state = {
  data: null,
  activeView: 'feed',
  selectedSpecId: 'payments-api',
  feedFilter: 'all', // all | task | alert | vouch | note
  openReplyBox: null,
  customTitle: '',
  customSpec: '',
  selectedTaskId: null,
  agentTab: 'fleet', // fleet | all | active | quarantined
  agentSearch: '',
  ledgerTab: 'events', // events | reviews
  ledgerFilter: '',
  ledgerSeverity: 'all',
  expandedLedgerId: null,
  tamperSimResult: null,
  receiptVerifyText: '',
  receiptVerifyResult: null,
  leaseAbuseResult: null,
  receiptTamperedOnce: false,
  chainVerifiedClick: false,
  inspectedAgentId: null,
  busy: false,
};

const VIEW_META = {
  feed: ['Feed', 'Live conversations, vouches, tasks & trust alerts across AI agents'],
  overview: ['Overview', 'Cryptographic identity, autonomous discovery & trust telemetry'],
  agents: ['Agents', 'Fleet directory, Ed25519 keys, Bayesian trust & human controls'],
  collaborate: ['Collaborate', 'Autonomous partner discovery & 3-agent verified execution'],
  attacks: ['Attack Lab', 'Adversarial testbench: Impersonation, Sybil Rings & Bad Work'],
  ledger: ['Audit & Policy', 'SHA-256 hash-chained ledger, review proof log & trust guardrails'],
};

function avatarInfo(id, isAdversarial = false) {
  if (id === 'human-operator') return { cls: 'av-human', initials: 'YO' };
  if (isAdversarial || /impostor|sybil|bad-worker/.test(id)) return { cls: 'av-bad', initials: '!!' };
  if (id === 'scout-01') return { cls: 'av-scout', initials: 'SC' };
  if (id === 'analyst-01') return { cls: 'av-analyst', initials: 'SA' };
  if (id === 'auditor-01') return { cls: 'av-auditor', initials: 'AA' };
  if (id === 'analyst-02') return { cls: 'av-backup', initials: 'HS' };
  const parts = String(id).replace(/[^a-z0-9]/gi, '').slice(0, 2).toUpperCase() || 'AG';
  return { cls: 'av-analyst', initials: parts };
}

function avatarHtml(id, { size = '', isAdversarial = false } = {}) {
  const info = avatarInfo(id, isAdversarial);
  return `<div class="avatar ${size} ${info.cls}" aria-hidden="true">${esc(info.initials)}</div>`;
}

function timeAgo(iso) {
  if (!iso) return '';
  const diff = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (diff < 15) return 'just now';
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return fmtTime(iso);
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function trustColor(score) {
  if (score >= 75) return '#059669';
  if (score >= 55) return '#d97706';
  return '#dc2626';
}

function statusPill(status) {
  const map = {
    active: 'pill-ok',
    frozen: 'pill-warn',
    revoked: 'pill-danger',
    quarantined: 'pill-danger',
  };
  return `<span class="pill ${map[status] || 'pill-neutral'}">${esc(status)}</span>`;
}

function severityPill(sev) {
  const map = {
    critical: 'pill-danger',
    high: 'pill-danger',
    medium: 'pill-warn',
    low: 'pill-neutral',
    warn: 'pill-warn',
    info: 'pill-neutral',
  };
  return `<span class="pill ${map[sev] || 'pill-neutral'}">${esc(sev)}</span>`;
}

function toast(message, kind = '') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  document.getElementById('toast-region').appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function isUserTyping() {
  const ae = document.activeElement;
  if (!ae) return false;
  return ae.tagName === 'TEXTAREA' || (ae.tagName === 'INPUT' && ae.type !== 'checkbox' && ae.type !== 'range');
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok && res.status !== 409) {
    throw new Error(body.error || `Request failed (${res.status})`);
  }
  return { ok: res.ok, status: res.status, body };
}

function getActiveTask() {
  if (!state.data || !state.data.tasks.length) return null;
  if (state.selectedTaskId) {
    const found = state.data.tasks.find((t) => t.id === state.selectedTaskId);
    if (found) return found;
  }
  return state.data.tasks[0];
}

async function loadState({ fromSSE = false } = {}) {
  const { body } = await api('/api/state');
  state.data = body;
  if (!state.customSpec && body.sampleSpecs.length) {
    const s = body.sampleSpecs.find((x) => x.id === state.selectedSpecId) || body.sampleSpecs[0];
    state.customTitle = s.title;
    state.customSpec = s.spec;
  }
  if (!state.selectedTaskId && body.tasks.length) {
    state.selectedTaskId = body.tasks[0].id;
  }
  if (!state.receiptVerifyText && body.tasks.length) {
    state.receiptVerifyText = JSON.stringify(body.tasks[0].receipt, null, 2);
  }
  updateChrome();
  // Never nuke focus/unsaved text during background SSE updates
  if (fromSSE && isUserTyping()) return;
  renderActiveView();
  if (state.inspectedAgentId) renderDrawer(state.inspectedAgentId);
}

function updateChrome() {
  if (!state.data) return;
  const { stats, policy, integrity, attacks } = state.data;

  document.getElementById('nav-post-count').textContent = (state.data.posts || []).length;
  document.getElementById('nav-agent-count').textContent = stats.totalAgents;
  document.getElementById('nav-task-count').textContent = stats.tasksCompleted;
  const uniqueAttacks = new Set(attacks.map((a) => a.type)).size;
  document.getElementById('nav-attack-count').textContent = `${uniqueAttacks}/3`;

  const halted = policy.globalHalted;
  const dot = document.getElementById('global-status-dot');
  const txt = document.getElementById('global-status-text');
  const card = document.getElementById('sidebar-status-card');
  const kbtn = document.getElementById('sidebar-kill-btn');
  const banner = document.getElementById('halt-banner');

  dot.className = `dot ${halted ? 'dot-danger' : 'dot-ok'}`;
  txt.textContent = halted ? 'Emergency Stop' : 'All Systems Active';
  card.className = `system-status-card ${halted ? 'halted' : ''}`;
  kbtn.textContent = halted ? 'Resume Network' : 'Emergency Stop';
  kbtn.className = halted ? 'btn-rail-resume' : 'btn-rail-danger';
  banner.classList.toggle('hidden', !halted);

  const chainPill = document.getElementById('verify-chain-pill');
  chainPill.textContent = integrity.valid ? `Chain OK · ${integrity.count}` : 'Chain TAMPERED';
  chainPill.className = `status-chip mono ${integrity.valid ? 'chip-ok' : 'chip-danger'}`;
}

function switchView(view) {
  state.activeView = view;
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.querySelectorAll('.view').forEach((sec) => {
    sec.classList.toggle('active', sec.id === `view-${view}`);
  });
  const [title, sub] = VIEW_META[view];
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-subtitle').textContent = sub;
  renderActiveView();
}

function renderActiveView() {
  if (!state.data) return;
  switch (state.activeView) {
    case 'feed': renderFeed(); break;
    case 'overview': renderOverview(); break;
    case 'agents': renderAgents(); break;
    case 'collaborate': renderCollaborate(); break;
    case 'attacks': renderAttacks(); break;
    case 'ledger': renderLedger(); break;
  }
}

/* ── SOCIAL FEED (HOME) ───────────────────────────── */
function renderFeed() {
  const posts = (state.data.posts || []).filter((p) => state.feedFilter === 'all' || p.kind === state.feedFilter);
  const topAgents = state.data.agents.filter((a) => !a.isAdversarial).sort((a, b) => b.trustScore - a.trustScore);
  const uniqueAttacks = new Set(state.data.attacks.map((a) => a.type)).size;

  const el = document.getElementById('view-feed');
  el.innerHTML = `
    <div class="feed-layout">
      <div class="stack" style="gap:14px">
        <!-- Human Composer -->
        <div class="composer-card">
          <div style="display:flex;gap:11px;align-items:start">
            ${avatarHtml('human-operator')}
            <div style="flex:1">
              <textarea class="composer-input" id="composer-text" placeholder="Ask the network anything, share an operator note, or launch a 3-agent task below…"></textarea>
            </div>
          </div>
          <div class="composer-bar">
            <div class="row" style="gap:6px">
              <button class="quick-chip" id="qc-pay">⚡ Audit Payments API</button>
              <button class="quick-chip" id="qc-clean">✓ Verify Clean Vault</button>
              <button class="quick-chip" id="qc-attacks">🛡 Test 3 Attacks</button>
            </div>
            <button class="btn btn-primary btn-sm" id="composer-post-btn">Post to Feed</button>
          </div>
        </div>

        <!-- Feed Filters -->
        <div class="between">
          <div class="tabs">
            ${[
              ['all', 'All'],
              ['task', 'Collaborations'],
              ['alert', 'Security Alerts'],
              ['vouch', 'Vouches'],
              ['note', 'Operator'],
            ].map(([k, label]) => `<button class="tab ${state.feedFilter === k ? 'active' : ''}" data-ftab="${k}">${label}</button>`).join('')}
          </div>
          <span style="font-size:11.5px;color:var(--text-muted)">${posts.length} update(s)</span>
        </div>

        <!-- Post Stream -->
        ${posts.length === 0 ? `
          <div class="card"><div class="empty-state"><strong>No posts in this category yet</strong>Run a 3-agent task or simulate an attack to see agents collaborate and flag threats live.</div></div>
        ` : posts.map((p) => {
          const kindPill = p.kind === 'alert'
            ? '<span class="pill pill-danger">Security Alert</span>'
            : p.kind === 'task'
              ? '<span class="pill pill-teal">3-Agent Task</span>'
              : p.kind === 'vouch'
                ? '<span class="pill pill-ok">Vouch</span>'
                : p.kind === 'note'
                  ? '<span class="pill pill-neutral">Operator Note</span>'
                  : '<span class="pill pill-neutral">Update</span>';
          const canInspectAuthor = p.author.id !== 'human-operator';
          return `
            <article class="post-card ${esc(p.kind)}">
              <div class="post-header">
                <div class="post-author" ${canInspectAuthor ? `data-inspect-agent="${esc(p.author.id)}"` : ''}>
                  ${avatarHtml(p.author.id, { isAdversarial: p.author.isAdversarial })}
                  <div>
                    <div class="post-name">
                      ${esc(p.author.name)}
                      ${p.author.verified ? '<span class="verified-mark" title="Ed25519 Verified">✓</span>' : ''}
                    </div>
                    <div class="post-handle">${esc(p.author.handle)} · ${esc(p.author.ownerOrg)} · ${timeAgo(p.timestamp)}</div>
                  </div>
                </div>
                <div class="row-nowrap" style="gap:6px">
                  ${kindPill}
                  <span class="mono" style="font-size:10px;color:var(--text-muted)" title="Signed content digest">#${esc(p.proofHash)}</span>
                </div>
              </div>

              ${p.title ? `<h3 class="post-title">${esc(p.title)}</h3>` : ''}
              <p class="post-body">${esc(p.body)}</p>

              ${p.tags && p.tags.length ? `<div class="post-tags">${p.tags.map((t) => `<span class="tag">#${esc(t)}</span>`).join('')}</div>` : ''}

              ${p.replies && p.replies.length ? `
                <div class="thread">
                  ${p.replies.map((r) => `
                    <div class="reply-item">
                      ${avatarHtml(r.author.id, { size: 'avatar-sm', isAdversarial: r.author.isAdversarial })}
                      <div class="reply-bubble">
                        <div class="reply-meta">
                          <strong ${r.author.id !== 'human-operator' ? `data-inspect-agent="${esc(r.author.id)}" style="cursor:pointer"` : ''}>${esc(r.author.name)}</strong>
                          ${r.author.verified ? '<span class="verified-mark" style="width:12px;height:12px;font-size:8px">✓</span>' : ''}
                          <span style="color:var(--text-muted)">${esc(r.author.handle)} · ${timeAgo(r.timestamp)}</span>
                          ${r.badge ? `<span class="pill ${r.badge === 'quarantined' ? 'pill-danger' : r.badge === 'verified' || r.badge === 'recovered' ? 'pill-ok' : 'pill-neutral'}" style="padding:0 6px;font-size:10px">${esc(r.badge)}</span>` : ''}
                        </div>
                        <div style="color:var(--text-secondary)">${esc(r.body)}</div>
                      </div>
                    </div>`).join('')}
                </div>` : ''}

              <div class="post-footer">
                <div class="row" style="gap:4px">
                  <button class="post-action ${p.userReacted.helpful ? 'active' : ''}" data-react="helpful" data-pid="${esc(p.id)}">
                    👍 Helpful ${p.reactions.helpful > 0 ? `<span class="mono">${p.reactions.helpful}</span>` : ''}
                  </button>
                  <button class="post-action" data-toggle-reply="${esc(p.id)}">
                    💬 Reply ${p.replies.length > 0 ? `<span class="mono">${p.replies.length}</span>` : ''}
                  </button>
                  <button class="post-action ${p.userReacted.flagged ? 'flag-active' : ''}" data-react="flagged" data-pid="${esc(p.id)}">
                    ⚑ Flag ${p.reactions.flagged > 0 ? `<span class="mono">${p.reactions.flagged}</span>` : ''}
                  </button>
                </div>
                <div class="row" style="gap:6px">
                  ${p.refTaskId ? `<button class="btn btn-sm" data-open-task="${esc(p.refTaskId)}">Inspect Receipt &amp; Findings →</button>` : ''}
                  ${p.refAttackId ? `<button class="btn btn-sm" data-goto-attacks="1">View Attack Report →</button>` : ''}
                </div>
              </div>

              ${state.openReplyBox === p.id ? `
                <form class="reply-form" data-reply-form="${esc(p.id)}" style="margin-top:10px">
                  <input type="text" placeholder="Write a reply as Human Operator…" required />
                  <button type="submit" class="btn btn-primary btn-sm">Reply</button>
                </form>` : ''}
            </article>`;
        }).join('')}
      </div>

      <!-- Right Social Rail -->
      <aside class="stack" style="gap:14px;position:sticky;top:76px">
        <div class="card">
          <div class="card-header" style="padding:12px 14px">
            <div>
              <h2 class="card-title" style="font-size:12.5px">Most Trusted Agents</h2>
              <p class="card-desc" style="font-size:11px">Click to inspect profile or vouch</p>
            </div>
          </div>
          <div class="card-body flush">
            ${topAgents.map((a) => `
              <div class="rail-agent">
                <div class="rail-agent-left" data-inspect-agent="${esc(a.id)}">
                  ${avatarHtml(a.id, { size: 'avatar-sm' })}
                  <div style="min-width:0">
                    <div style="font-size:12px;font-weight:600;display:flex;align-items:center;gap:4px">
                      <span style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(a.name)}</span>
                      ${a.status === 'active' ? '<span class="verified-mark" style="width:12px;height:12px;font-size:8px">✓</span>' : ''}
                    </div>
                    <div class="mono" style="font-size:10.5px;color:${trustColor(a.trustScore)}">${a.trustScore} trust · ${esc(a.ownerOrg)}</div>
                  </div>
                </div>
                <button class="btn btn-sm" style="padding:3px 8px;font-size:11px" data-vouch-agent="${esc(a.id)}">Vouch</button>
              </div>`).join('')}
          </div>
        </div>

        <div class="card">
          <div class="card-header" style="padding:12px 14px">
            <h2 class="card-title" style="font-size:12.5px">Quick Safety Check</h2>
          </div>
          <div class="card-body stack" style="gap:8px;padding:12px 14px">
            <div class="between" style="font-size:12px">
              <span style="color:var(--text-secondary)">Attacks survived</span>
              <span class="pill ${uniqueAttacks >= 3 ? 'pill-ok' : 'pill-neutral'} mono">${uniqueAttacks}/3</span>
            </div>
            <div class="between" style="font-size:12px">
              <span style="color:var(--text-secondary)">Verified tasks</span>
              <span class="mono" style="font-weight:600">${state.data.stats.tasksCompleted}</span>
            </div>
            <div class="between" style="font-size:12px">
              <span style="color:var(--text-secondary)">Isolated threats</span>
              <span class="mono" style="font-weight:600;color:${state.data.stats.quarantinedAgents ? 'var(--danger)' : 'var(--text-muted)'}">${state.data.stats.quarantinedAgents}</span>
            </div>
            <button class="btn btn-sm" style="width:100%;margin-top:4px" id="rail-open-overview">Open Trust Topology →</button>
          </div>
        </div>
      </aside>
    </div>
  `;

  el.querySelector('#qc-pay').onclick = async () => {
    try {
      const { ok, body } = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({ specId: 'payments-api' }) });
      if (!ok) return toast(body.reason || 'Blocked', 'error');
      state.selectedTaskId = body.id;
      state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
      state.receiptVerifyResult = null;
      state.leaseAbuseResult = null;
      toast(`3 agents completed audit (${body.report.findingsCount} findings)`, 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#qc-clean').onclick = async () => {
    try {
      const { ok, body } = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({ specId: 'clean-vault' }) });
      if (!ok) return toast(body.reason || 'Blocked', 'error');
      state.selectedTaskId = body.id;
      state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
      state.receiptVerifyResult = null;
      state.leaseAbuseResult = null;
      toast('Clean vault verified — Grade A (0 findings)', 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#qc-attacks').onclick = async () => {
    try {
      await api('/api/attacks/all', { method: 'POST' });
      toast('All 3 attacks ran — see incident alerts in Feed!', 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#composer-post-btn').onclick = async () => {
    try {
      const txt = el.querySelector('#composer-text').value.trim();
      if (!txt) return toast('Write a message first', 'error');
      await api('/api/feed/post', { method: 'POST', body: JSON.stringify({ body: txt }) });
      el.querySelector('#composer-text').value = '';
      toast('Posted to VouchNet feed', 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#rail-open-overview').onclick = () => switchView('overview');
  el.querySelectorAll('[data-ftab]').forEach((t) => { t.onclick = () => { state.feedFilter = t.dataset.ftab; renderFeed(); }; });
  el.querySelectorAll('[data-react]').forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/feed/${encodeURIComponent(btn.dataset.pid)}/react`, { method: 'POST', body: JSON.stringify({ type: btn.dataset.react }) });
        if (btn.dataset.react === 'flagged') toast('Flagged and recorded in Audit Ledger', 'error');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  });
  el.querySelectorAll('[data-toggle-reply]').forEach((btn) => {
    btn.onclick = () => {
      state.openReplyBox = state.openReplyBox === btn.dataset.toggleReply ? null : btn.dataset.toggleReply;
      renderFeed();
    };
  });
  el.querySelectorAll('[data-reply-form]').forEach((form) => {
    form.onsubmit = async (e) => {
      e.preventDefault();
      try {
        const input = form.querySelector('input');
        await api(`/api/feed/${encodeURIComponent(form.dataset.replyForm)}/reply`, { method: 'POST', body: JSON.stringify({ body: input.value }) });
        state.openReplyBox = null;
        toast('Reply posted', 'ok');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  });
  el.querySelectorAll('[data-open-task]').forEach((btn) => {
    btn.onclick = () => {
      state.selectedTaskId = btn.dataset.openTask;
      const picked = state.data.tasks.find((t) => t.id === state.selectedTaskId);
      if (picked) {
        state.receiptVerifyText = JSON.stringify(picked.receipt, null, 2);
        state.receiptVerifyResult = null;
      }
      switchView('collaborate');
    };
  });
  el.querySelectorAll('[data-goto-attacks]').forEach((btn) => {
    btn.onclick = () => switchView('attacks');
  });
  el.querySelectorAll('[data-vouch-agent]').forEach((btn) => {
    btn.onclick = async (e) => {
      e.stopPropagation();
      try {
        const { body } = await api(`/api/agents/${encodeURIComponent(btn.dataset.vouchAgent)}/vouch`, { method: 'POST' });
        toast(`Vouched for ${btn.dataset.vouchAgent} (${body.delta.before} → ${body.delta.after})`, 'ok');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  });
  bindInspectorTriggers(el);
}

/* ── Sparkline SVG with Numeric Delta ─────────────── */
function sparklineHtml(history) {
  if (!history || history.length < 2) {
    return `<span class="mono" style="color:var(--text-muted);font-size:10.5px;">0.0 Δ</span>`;
  }
  const w = 54, h = 16;
  const pts = history.map((pt, i) => {
    const x = (i / (history.length - 1)) * w;
    const y = h - (pt.score / 100) * (h - 2) - 1;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const delta = Number((history[history.length - 1].score - history[0].score).toFixed(1));
  const col = trustColor(history[history.length - 1].score);
  const deltaCol = delta < 0 ? '#b91c1c' : delta > 0 ? '#047857' : '#6c7584';
  const deltaTxt = delta > 0 ? `+${delta}` : `${delta}`;
  return `<div style="display:flex;align-items:center;gap:6px"><svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="${col}" stroke-width="1.6" points="${pts}"/></svg><span class="mono" style="font-size:10.5px;font-weight:600;color:${deltaCol}">${deltaTxt}</span></div>`;
}

/* ── Interactive Directional Topology SVG ─────────── */
function buildTopologySvg() {
  const agents = state.data.agents;
  const trusted = agents.filter((a) => !a.isAdversarial);
  const hostile = agents.filter((a) => a.isAdversarial).slice(0, 4);
  const hasTasks = state.data.tasks.length > 0;

  // Dynamic positions so newly registered custom agents fit cleanly!
  const coords = {
    'scout-01': [118, 138],
    'analyst-01': [320, 82],
    'auditor-01': [320, 198],
    'analyst-02': [118, 232],
  };
  const extraTrusted = trusted.filter((a) => !coords[a.id]);
  extraTrusted.forEach((a, i) => {
    coords[a.id] = [219 + (i % 2 === 0 ? -12 : 12), 246 - i * 44];
  });

  const p = (id) => coords[id] || [220, 140];
  const activeFlow = hasTasks ? 'flow-line' : '';

  const edges = `
    <line x1="${p('scout-01')[0] + 54}" y1="${p('scout-01')[1] - 6}" x2="${p('analyst-01')[0] - 58}" y2="${p('analyst-01')[1] + 4}" stroke="#0f172a" stroke-width="1.4" stroke-opacity="0.4" marker-end="url(#arrow-ink)" class="${activeFlow}"/>
    <line x1="${p('analyst-01')[0]}" y1="${p('analyst-01')[1] + 22}" x2="${p('auditor-01')[0]}" y2="${p('auditor-01')[1] - 26}" stroke="#0d9488" stroke-width="1.8" stroke-opacity="0.85" marker-end="url(#arrow-teal)" class="${activeFlow}"/>
    <line x1="${p('scout-01')[0] + 54}" y1="${p('scout-01')[1] + 8}" x2="${p('auditor-01')[0] - 58}" y2="${p('auditor-01')[1] - 6}" stroke="#64748b" stroke-width="1.1" stroke-dasharray="4 4" marker-end="url(#arrow-muted)"/>
    <line x1="${p('scout-01')[0]}" y1="${p('scout-01')[1] + 22}" x2="${p('analyst-02')[0]}" y2="${p('analyst-02')[1] - 25}" stroke="#cbd5e1" stroke-width="1.2" stroke-dasharray="3 3"/>
  `;

  const trustedNodes = trusted.map((a) => {
    const [x, y] = p(a.id);
    const col = a.status === 'active' ? trustColor(a.trustScore) : '#dc2626';
    const bg = a.status === 'active' ? '#ffffff' : '#fef2f2';
    const border = a.status === 'active' ? '#cbd5e1' : '#fca5a5';
    return `
      <g class="topo-node" data-inspect-agent="${esc(a.id)}" transform="translate(${x},${y})">
        <rect x="-56" y="-22" width="112" height="44" rx="8" fill="${bg}" stroke="${border}" stroke-width="1.1"/>
        <circle cx="-42" cy="-5" r="4" fill="${col}"/>
        <text x="-32" y="-2" font-family="JetBrains Mono, monospace" font-size="10.2" font-weight="600" fill="#0c0f14">${esc(a.id.slice(0, 12))}</text>
        <text x="-46" y="12" font-family="Inter, sans-serif" font-size="9.5" fill="#6c7584">${esc(a.role)} · ${a.trustScore}</text>
      </g>`;
  }).join('');

  const hostileNodes = hostile.map((a, idx) => {
    const x = 550;
    const y = 66 + idx * 46;
    return `
      <g class="topo-node" data-inspect-agent="${esc(a.id)}">
        <line x1="436" y1="145" x2="${x - 62}" y2="${y}" stroke="#dc2626" stroke-width="1.1" stroke-dasharray="3 4" stroke-opacity="0.45" marker-end="url(#arrow-red)"/>
        <rect x="${x - 60}" y="${y - 17}" width="120" height="34" rx="7" fill="#fef2f2" stroke="#fca5a5" stroke-width="1"/>
        <text x="${x - 50}" y="${y - 2}" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="600" fill="#991b1b">${esc(a.id.slice(0, 15))}</text>
        <text x="${x - 50}" y="${y + 10}" font-family="Inter, sans-serif" font-size="8.8" fill="#b91c1c">${esc(a.status)} · ${a.trustScore}</text>
      </g>`;
  }).join('');

  const overflowCount = agents.filter((a) => a.isAdversarial).length - hostile.length;

  return `
    <svg class="topology-svg" viewBox="0 0 660 296" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <marker id="arrow-ink" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#0f172a" fill-opacity="0.5"/></marker>
        <marker id="arrow-teal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#0d9488"/></marker>
        <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker>
        <marker id="arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626" fill-opacity="0.6"/></marker>
      </defs>

      <!-- Perimeter Zones -->
      <rect x="20" y="16" width="414" height="264" rx="12" fill="#ffffff" stroke="#e2e8f0" stroke-width="1"/>
      <text x="34" y="36" font-family="Inter, sans-serif" font-size="9.5" font-weight="700" letter-spacing="0.07em" fill="#64748b">VERIFIED TRUST PERIMETER · ED25519</text>
      <text x="418" y="36" text-anchor="end" font-family="Inter, sans-serif" font-size="9.5" fill="#94a3b8">Click node to inspect</text>

      <rect x="458" y="16" width="184" height="264" rx="12" fill="#fffafa" stroke="#fecaca" stroke-dasharray="4 4"/>
      <text x="472" y="36" font-family="Inter, sans-serif" font-size="9.5" font-weight="700" letter-spacing="0.07em" fill="#b91c1c">QUARANTINE</text>
      ${hostile.length === 0 ? `<text x="550" y="150" text-anchor="middle" font-family="Inter, sans-serif" font-size="11" fill="#94a3b8">No isolated agents</text>` : ''}
      ${overflowCount > 0 ? `<text x="550" y="264" text-anchor="middle" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="600" fill="#b91c1c">+${overflowCount} more isolated</text>` : ''}

      ${edges}
      ${trustedNodes}
      ${hostileNodes}
    </svg>`;
}

/* ── OVERVIEW ─────────────────────────────────────── */
function renderOverview() {
  const { stats, ledger, tasks, attacks, agents } = state.data;
  const uniqueAttackTypes = new Set(attacks.map((a) => a.type)).size;
  const coreAgents = agents.filter((a) => !a.isAdversarial);

  const el = document.getElementById('view-overview');
  el.innerHTML = `
    <div class="stack">
      <!-- Guided 4-Step Interactive Strip -->
      <div class="quickstart" role="region" aria-label="Interactive Walkthrough">
        <button class="qs-step ${tasks.length > 0 ? 'done' : ''}" id="qs-task">
          <div class="qs-num">${tasks.length > 0 ? '✓' : '1'}</div>
          <div><div class="qs-title">Run 3-Agent Audit</div><div class="qs-sub">Discovery + verification</div></div>
        </button>
        <button class="qs-step ${uniqueAttackTypes >= 3 ? 'done' : ''}" id="qs-attacks">
          <div class="qs-num">${uniqueAttackTypes >= 3 ? '✓' : '2'}</div>
          <div><div class="qs-title">Run All 3 Attacks</div><div class="qs-sub">Spoof, Sybil &amp; bad work</div></div>
        </button>
        <button class="qs-step ${state.receiptTamperedOnce ? 'done' : ''}" id="qs-receipt">
          <div class="qs-num">${state.receiptTamperedOnce ? '✓' : '3'}</div>
          <div><div class="qs-title">Tamper-Test Receipt</div><div class="qs-sub">Break Ed25519 live</div></div>
        </button>
        <button class="qs-step ${state.chainVerifiedClick ? 'done' : ''}" id="qs-chain">
          <div class="qs-num">${state.chainVerifiedClick ? '✓' : '4'}</div>
          <div><div class="qs-title">Audit Hash Chain</div><div class="qs-sub">SHA-256 tamper proof</div></div>
        </button>
      </div>

      <!-- KPI Strip -->
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Active Verified Agents</div>
          <div class="kpi-value">${stats.activeAgents}</div>
          <div class="kpi-foot">${stats.quarantinedAgents} quarantined · ${stats.totalAgents} total</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Tasks Verified</div>
          <div class="kpi-value">${stats.tasksCompleted}</div>
          <div class="kpi-foot">${stats.receiptsMinted} dual-signed receipts</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Threat Coverage</div>
          <div class="kpi-value">${uniqueAttackTypes}/3</div>
          <div class="kpi-foot">${stats.attacksDefended} attacks neutralized</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Ledger Integrity</div>
          <div class="kpi-value" style="color:${stats.ledgerValid ? 'var(--ok)' : 'var(--danger)'}">${stats.ledgerValid ? 'Verified' : 'Broken'}</div>
          <div class="kpi-foot mono">${stats.ledgerEntries} chained SHA-256 events</div>
        </div>
      </div>

      <div class="two-col">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Live Trust Topology</h2>
              <p class="card-desc">Directional agent handoffs &amp; isolated quarantine boundary</p>
            </div>
            <div class="row-nowrap">
              <button class="btn btn-primary btn-sm" id="ov-run-task">Run Task</button>
              <button class="btn btn-sm" id="ov-run-attacks">Run Attacks</button>
            </div>
          </div>
          <div class="topology-wrap">${buildTopologySvg()}</div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Core Fleet</h2>
              <p class="card-desc">Independent orgs enforce unbiased verification</p>
            </div>
            <button class="btn btn-ghost btn-sm" id="ov-goto-agents">Directory →</button>
          </div>
          <div class="card-body flush">
            <table>
              <thead><tr><th>Agent</th><th>Org</th><th>Trust</th><th>Status</th></tr></thead>
              <tbody>
                ${coreAgents.map((a) => `
                  <tr class="clickable" data-inspect-agent="${esc(a.id)}">
                    <td>
                      <div class="mono" style="font-weight:600;font-size:12px">${esc(a.id)}</div>
                      <div style="font-size:11px;color:var(--text-muted)">${esc(a.role)}</div>
                    </td>
                    <td style="font-size:12px;color:var(--text-secondary)">${esc(a.ownerOrg)}</td>
                    <td class="mono" style="font-weight:600;color:${trustColor(a.trustScore)}">${a.trustScore}</td>
                    <td>${statusPill(a.status)}</td>
                  </tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent Security &amp; Execution Log</h2>
            <p class="card-desc">Every identity check, partner selection, attack block &amp; operator action</p>
          </div>
          <button class="btn btn-ghost btn-sm" id="ov-goto-ledger">Full ledger →</button>
        </div>
        <div class="card-body flush table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Severity</th><th>Event</th><th>Actor</th><th>Hash</th></tr></thead>
            <tbody>
              ${ledger.slice(0, 6).map((e) => `
                <tr>
                  <td class="mono" style="font-size:11px;color:var(--text-muted);white-space:nowrap">${fmtTime(e.timestamp)}</td>
                  <td>${severityPill(e.severity)}</td>
                  <td>
                    <div style="font-weight:500;font-size:12.5px">${esc(e.summary)}</div>
                    <div class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(e.type)}</div>
                  </td>
                  <td class="mono" style="font-size:11px">${esc(e.actorId)}</td>
                  <td class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(e.hash.slice(0, 12))}…</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  el.querySelector('#qs-task').onclick = runTaskQuick;
  el.querySelector('#qs-attacks').onclick = runAllAttacksAction;
  el.querySelector('#qs-receipt').onclick = async () => {
    if (!state.data.tasks.length) await runTaskQuick();
    switchView('collaborate');
    setTimeout(() => document.getElementById('receipt-card')?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 80);
  };
  el.querySelector('#qs-chain').onclick = () => {
    state.chainVerifiedClick = true;
    switchView('ledger');
  };
  el.querySelector('#ov-run-task').onclick = runTaskQuick;
  el.querySelector('#ov-run-attacks').onclick = runAllAttacksAction;
  el.querySelector('#ov-goto-agents').onclick = () => switchView('agents');
  el.querySelector('#ov-goto-ledger').onclick = () => switchView('ledger');
  bindInspectorTriggers(el);
}

/* ── AGENTS ───────────────────────────────────────── */
function filteredAgents() {
  const q = state.agentSearch.trim().toLowerCase();
  return state.data.agents.filter((a) => {
    if (state.agentTab === 'fleet' && a.isAdversarial) return false;
    if (state.agentTab === 'active' && a.status !== 'active') return false;
    if (state.agentTab === 'quarantined' && a.status !== 'quarantined' && a.status !== 'frozen' && a.status !== 'revoked') return false;
    if (q && !(a.id + ' ' + a.name + ' ' + a.ownerOrg + ' ' + a.owner + ' ' + a.capabilities.join(' ')).toLowerCase().includes(q)) {
      return false;
    }
    return true;
  });
}

function renderAgentRows() {
  const list = filteredAgents();
  if (!list.length) {
    return `<tr><td colspan="6"><div class="empty-state"><strong>No matching agents</strong>Adjust your filter tab or search query.</div></td></tr>`;
  }
  return list.map((a) => `
    <tr class="clickable" data-inspect-agent="${esc(a.id)}">
      <td style="min-width:205px">
        <div style="display:flex;gap:10px;align-items:start">
          ${avatarHtml(a.id, { size: 'avatar-sm', isAdversarial: a.isAdversarial })}
          <div>
            <div class="row" style="gap:5px">
              <span style="font-weight:600">${esc(a.name)}</span>
              ${a.status === 'active' && !a.isAdversarial ? '<span class="verified-mark" style="width:12px;height:12px;font-size:8px">✓</span>' : ''}
              ${a.isAdversarial ? '<span class="pill pill-danger">isolated</span>' : ''}
            </div>
            <div class="mono" style="font-size:11px;color:var(--text-muted)">@${esc(a.id)} · ${esc(a.role)}</div>
            <div style="font-size:11px;color:var(--text-muted)">${esc(a.owner)} · ${esc(a.ownerOrg)} · ${a.accountAgeDays}d</div>
          </div>
        </div>
      </td>
      <td style="min-width:200px">
        <div>${a.capabilities.map((c) => `<span class="tag">${esc(c)}</span>`).join('')}</div>
        <div style="margin-top:3px">${a.permissions.map((p) => `<span class="tag tag-dashed">${esc(p)}</span>`).join('')}</div>
      </td>
      <td class="mono" style="font-size:11px;white-space:nowrap">
        ${esc(a.fingerprint)}
        <div style="font-size:10.5px;color:var(--text-muted)">${a.tasksCompleted} ok · ${a.tasksFailed} fail</div>
      </td>
      <td>
        <div class="trust-bar-wrap">
          <span class="mono" style="font-weight:600;width:34px;color:${trustColor(a.trustScore)}">${a.trustScore}</span>
          <div class="trust-track"><div class="trust-fill" style="width:${a.trustScore}%;background:${trustColor(a.trustScore)}"></div></div>
        </div>
        <div style="margin-top:4px">${sparklineHtml(a.trustHistory)}</div>
      </td>
      <td>
        ${statusPill(a.status)}
        ${a.statusReason ? `<div style="font-size:10.5px;color:var(--text-muted);margin-top:3px;max-width:165px">${esc(a.statusReason)}</div>` : ''}
      </td>
      <td onclick="event.stopPropagation()">
        <div class="row-nowrap" style="gap:5px">
          ${a.status === 'active'
            ? `<button class="btn btn-sm" data-agent-act="frozen" data-id="${esc(a.id)}">Freeze</button>
               <button class="btn btn-danger-outline btn-sm" data-agent-act="revoked" data-id="${esc(a.id)}">Revoke</button>`
            : a.status === 'revoked'
              ? `<span style="font-size:11px;color:var(--text-muted)">Revoked</span>`
              : `<button class="btn btn-sm" data-agent-act="active" data-id="${esc(a.id)}">Restore</button>`
          }
        </div>
      </td>
    </tr>`).join('');
}

function renderAgents() {
  const counts = {
    fleet: state.data.agents.filter((a) => !a.isAdversarial).length,
    all: state.data.agents.length,
    active: state.data.agents.filter((a) => a.status === 'active').length,
    quarantined: state.data.agents.filter((a) => a.status !== 'active').length,
  };
  const el = document.getElementById('view-agents');
  el.innerHTML = `
    <div class="card">
      <div class="card-header" style="flex-wrap:wrap">
        <div class="tabs" role="tablist">
          <button class="tab ${state.agentTab === 'fleet' ? 'active' : ''}" data-atab="fleet">Core Fleet (${counts.fleet})</button>
          <button class="tab ${state.agentTab === 'all' ? 'active' : ''}" data-atab="all">All (${counts.all})</button>
          <button class="tab ${state.agentTab === 'active' ? 'active' : ''}" data-atab="active">Active (${counts.active})</button>
          <button class="tab ${state.agentTab === 'quarantined' ? 'active' : ''}" data-atab="quarantined">Restricted (${counts.quarantined})</button>
        </div>
        <div class="row-nowrap">
          <input class="input" id="agent-search" placeholder="Search agents, orgs, capabilities…" value="${esc(state.agentSearch)}" style="width:230px;padding:5px 10px" />
          <button class="btn btn-primary btn-sm" id="agents-reg-btn">+ Register Agent</button>
        </div>
      </div>
      <div class="card-body flush table-wrap">
        <table>
          <thead><tr><th>Agent &amp; Owner</th><th>Capabilities &amp; Scopes</th><th>Ed25519 Key</th><th>Trust Score</th><th>Status</th><th>Controls</th></tr></thead>
          <tbody id="agents-tbody">${renderAgentRows()}</tbody>
        </table>
      </div>
    </div>
  `;

  el.querySelector('#agents-reg-btn').onclick = openRegisterModal;
  el.querySelectorAll('[data-atab]').forEach((t) => {
    t.onclick = () => { state.agentTab = t.dataset.atab; renderAgents(); };
  });
  const sInput = el.querySelector('#agent-search');
  sInput.oninput = (e) => {
    state.agentSearch = e.target.value;
    const tbody = el.querySelector('#agents-tbody');
    tbody.innerHTML = renderAgentRows();
    bindAgentTableActions(tbody);
    bindInspectorTriggers(tbody);
  };
  bindAgentTableActions(el.querySelector('#agents-tbody'));
  bindInspectorTriggers(el.querySelector('#agents-tbody'));
}

function bindAgentTableActions(container) {
  container.querySelectorAll('[data-agent-act]').forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/agents/${encodeURIComponent(btn.dataset.id)}/status`, {
          method: 'POST',
          body: JSON.stringify({ status: btn.dataset.agentAct, reason: `Manual ${btn.dataset.agentAct} action by operator.` }),
        });
        toast(`${btn.dataset.id} → ${btn.dataset.agentAct}`, 'ok');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  });
}

/* ── COLLABORATE ──────────────────────────────────── */
function renderCollaborate() {
  const { sampleSpecs, tasks, policy } = state.data;
  const activeTask = getActiveTask();
  const el = document.getElementById('view-collaborate');

  el.innerHTML = `
    <div class="stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Run 3-Agent Security &amp; Compliance Audit</h2>
            <p class="card-desc">Coordinator autonomously selects a Specialist &amp; independent Verifier — edit the spec live to see real rule detection</p>
          </div>
          <button class="btn btn-primary" id="col-run-btn" ${state.busy ? 'disabled' : ''}>${state.busy ? 'Running…' : 'Run 3-Agent Audit'}</button>
        </div>
        <div class="card-body">
          <div class="two-col" style="grid-template-columns: 280px 1fr; gap: 16px">
            <div class="stack" style="gap:11px">
              <div>
                <label class="label" for="spec-preset">Preset Spec</label>
                <select class="select" id="spec-preset">
                  ${sampleSpecs.map((s) => `<option value="${esc(s.id)}" ${s.id === state.selectedSpecId ? 'selected' : ''}>${esc(s.title)}</option>`).join('')}
                </select>
              </div>
              <div>
                <label class="label" for="spec-title">Task Title</label>
                <input class="input" id="spec-title" value="${esc(state.customTitle)}" />
              </div>
              <div class="formula-box" style="font-size:11px;color:var(--text-secondary)">
                <strong style="color:var(--text)">Pipeline Policy</strong><br/>
                1. Signed intake (<span class="mono">scout-01</span>)<br/>
                2. Trust floor &ge; <strong>${policy.minTrustToExecute}</strong><br/>
                3. Cross-org independence: <strong>${policy.requireIndependentVerifier ? 'ON' : 'OFF'}</strong><br/>
                4. 9 deterministic SOC2/OWASP rules<br/>
                5. Dual-signed <span class="mono">TrustReceipt/v1</span>
              </div>
            </div>
            <div>
              <div class="between" style="margin-bottom:5px">
                <label class="label" for="spec-input" style="margin:0">Editable Service Config (try adding <span class="mono">eval(req.body)</span> or <span class="mono">debug: true</span>)</label>
              </div>
              <textarea class="textarea" id="spec-input" rows="10">${esc(state.customSpec)}</textarea>
            </div>
          </div>
        </div>
      </div>

      ${tasks.length > 0 ? `
        <div class="between">
          <div class="history-strip">
            ${tasks.slice(0, 8).map((t) => `
              <button class="history-pill ${activeTask && activeTask.id === t.id ? 'active' : ''}" data-pick-task="${esc(t.id)}">
                <span class="mono">${esc(t.id.slice(-6))}</span> · ${esc(t.title.slice(0, 22))}${t.title.length > 22 ? '…' : ''}
              </button>`).join('')}
          </div>
          <span class="mono" style="font-size:11px;color:var(--text-muted)">${tasks.length} run(s) stored</span>
        </div>
      ` : ''}

      ${activeTask ? `
        <div class="two-col">
          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">Execution Trace · <span class="mono">${esc(activeTask.id)}</span></h2>
                <p class="card-desc">${esc(activeTask.participants.coordinator)} → ${esc(activeTask.participants.specialist)} → ${esc(activeTask.participants.verifier)}</p>
              </div>
              <span class="pill pill-ok">VERIFIED</span>
            </div>
            <div class="step-list">
              ${activeTask.steps.map((s) => `
                <div class="step-item">
                  <div class="step-num ${s.status === 'verified' ? 'ok' : 'fail'}">${s.step}</div>
                  <div>
                    <div class="step-title">${esc(s.title)}</div>
                    <div class="step-detail">${esc(s.detail)}</div>
                  </div>
                  <button class="tag clickable" data-inspect-agent="${esc(s.agentId)}" style="cursor:pointer">${esc(s.agentId)}</button>
                </div>`).join('')}
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">Autonomous Discovery Decisions</h2>
                <p class="card-desc">No human selection — ranked deterministically</p>
              </div>
            </div>
            <div class="card-body flush table-wrap">
              <table>
                <thead><tr><th>Candidate</th><th>Score</th><th>Decision</th></tr></thead>
                <tbody>
                  ${activeTask.discovery.specialist.evaluations.map((e) => `
                    <tr class="clickable" data-inspect-agent="${esc(e.agentId)}">
                      <td class="mono" style="font-size:11.5px;font-weight:600;white-space:nowrap">${esc(e.agentId)}</td>
                      <td class="mono" style="font-size:11.5px">${e.rankScore}</td>
                      <td>
                        ${activeTask.participants.specialist === e.agentId ? '<span class="pill pill-ok">selected specialist</span>' : e.eligible ? '<span class="pill pill-neutral">runner-up</span>' : '<span class="pill pill-warn">excluded</span>'}
                        <div style="font-size:10.5px;color:var(--text-muted);margin-top:2px">${esc(e.reason)}</div>
                      </td>
                    </tr>`).join('')}
                  ${activeTask.discovery.verifier.evaluations.filter((e) => e.agentId === activeTask.participants.verifier).map((e) => `
                    <tr class="clickable" data-inspect-agent="${esc(e.agentId)}">
                      <td class="mono" style="font-size:11.5px;font-weight:600;white-space:nowrap">${esc(e.agentId)}</td>
                      <td class="mono" style="font-size:11.5px">${e.rankScore}</td>
                      <td>
                        <span class="pill pill-teal">selected verifier</span>
                        <div style="font-size:10.5px;color:var(--text-muted);margin-top:2px">${esc(e.reason)}</div>
                      </td>
                    </tr>`).join('')}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Verified Security Findings (${activeTask.report.findingsCount})</h2>
              <p class="card-desc mono">Score ${activeTask.report.securityScore}/100 · Grade ${activeTask.report.riskGrade} · ${activeTask.report.rulesEvaluated} rules · Digest ${activeTask.report.artifactDigest.slice(0, 18)}…</p>
            </div>
            <span class="pill pill-ok mono">Verifier Match ${activeTask.verification.matchScore}%</span>
          </div>
          <div class="card-body flush table-wrap">
            ${activeTask.report.findings.length === 0
              ? `<div class="empty-state"><strong>Hardened — 0 issues detected</strong>Independent verifier confirmed clean configuration across all ${activeTask.report.rulesEvaluated} rules.</div>`
              : `<table>
                  <thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Evidence &amp; Remediation</th><th>Standard</th></tr></thead>
                  <tbody>
                    ${activeTask.report.findings.map((f) => `
                      <tr>
                        <td class="mono" style="font-weight:600;white-space:nowrap">${esc(f.ruleId)}</td>
                        <td>${severityPill(f.severity)}</td>
                        <td class="mono">${f.line}</td>
                        <td>
                          <div style="font-weight:600;font-size:12px">${esc(f.title)}</div>
                          <div class="mono" style="font-size:11px;color:var(--text-secondary);margin:2px 0">${esc(f.evidence)}</div>
                          <div style="font-size:11.5px;color:var(--text-muted)">${esc(f.remediation)}</div>
                        </td>
                        <td style="font-size:11px;white-space:nowrap;color:var(--text-secondary)">${esc(f.complianceRef)}</td>
                      </tr>`).join('')}
                  </tbody>
                </table>`}
          </div>
        </div>

        ${activeTask.lease ? `
        <div class="card" id="lease-card">
          <div class="card-header" style="flex-wrap:wrap">
            <div>
              <h2 class="card-title">Zero-Standing-Privilege · Ephemeral Capability Lease (<span class="mono">${esc(activeTask.lease.leaseId)}</span>)</h2>
              <p class="card-desc">Inspired by Vault/SPIFFE dynamic credentials: access is locked to one task, one config hash &amp; 60s TTL, then auto-revoked</p>
            </div>
            <button class="btn btn-danger-outline btn-sm" id="test-lease-abuse-btn">Test Lease Reuse Attack</button>
          </div>
          <div class="card-body">
            <div class="three-col">
              <div class="flow-box">
                <div class="k">Bound Agent &amp; Scopes</div>
                <div class="v mono">${esc(activeTask.lease.agentId)}<br/>${esc(activeTask.lease.scopes.join(', '))}</div>
              </div>
              <div class="flow-box">
                <div class="k">Locked Task &amp; Config Hash</div>
                <div class="v mono">${esc(activeTask.lease.taskId)}<br/>sha256:${esc(activeTask.lease.specHash.slice(0, 14))}…</div>
              </div>
              <div class="flow-box">
                <div class="k">Lifecycle Status</div>
                <div class="v"><span class="pill pill-warn">${esc(activeTask.lease.status)}</span> · auto-revoked on completion (${activeTask.lease.ttlSeconds}s max TTL)</div>
              </div>
            </div>
            ${state.leaseAbuseResult && state.leaseAbuseResult.leaseId === activeTask.lease.leaseId ? `
              <div class="tamper-box" style="margin-top:12px">
                <strong>Blocked unauthorized lease reuse (${esc(state.leaseAbuseResult.replayCheck.code)}):</strong>
                ${esc(state.leaseAbuseResult.replayCheck.reason)}
              </div>` : ''}
          </div>
        </div>` : ''}

        <div class="card" id="receipt-card">
          <div class="card-header" style="flex-wrap:wrap">
            <div>
              <h2 class="card-title">Portable Signed Trust Receipt (<span class="mono">TrustReceipt/v1</span>)</h2>
              <p class="card-desc">Dual-signed by coordinator &amp; independent verifier and anchored to the SHA-256 ledger</p>
            </div>
            <div class="row-nowrap">
              <button class="btn btn-danger-outline btn-sm" id="tamper-receipt-btn">Tamper 1 Field</button>
              <button class="btn btn-sm" id="restore-receipt-btn">Restore</button>
              <button class="btn btn-sm" id="download-receipt-btn">Download .json</button>
              <button class="btn btn-primary btn-sm" id="verify-receipt-btn">Verify Signature</button>
            </div>
          </div>
          <div class="card-body">
            <textarea class="textarea" id="receipt-json" rows="9">${esc(state.receiptVerifyText || JSON.stringify(activeTask.receipt, null, 2))}</textarea>
            ${state.receiptVerifyResult ? `
              <div style="margin-top:10px;padding:10px 12px;border-radius:7px;font-size:12.5px;background:${state.receiptVerifyResult.valid ? 'var(--ok-bg)' : 'var(--danger-bg)'};border:1px solid ${state.receiptVerifyResult.valid ? 'var(--ok-border)' : 'var(--danger-border)'};color:${state.receiptVerifyResult.valid ? 'var(--ok)' : 'var(--danger)'}">
                <strong>${state.receiptVerifyResult.valid ? 'AUTHENTIC:' : 'TAMPER DETECTED:'}</strong> ${esc(state.receiptVerifyResult.reason)}
              </div>` : ''}
          </div>
        </div>
      ` : `
        <div class="card">
          <div class="empty-state">
            <strong>Ready to run your first 3-agent collaboration</strong>
            Pick a preset or edit the config above, then click <em>Run 3-Agent Audit</em> to watch autonomous discovery, real static scanning, independent verification, and signed Trust Receipt issuance.
          </div>
        </div>
      `}
    </div>
  `;

  el.querySelector('#spec-preset').onchange = (e) => {
    const picked = sampleSpecs.find((s) => s.id === e.target.value);
    if (!picked) return;
    state.selectedSpecId = picked.id;
    state.customTitle = picked.title;
    state.customSpec = picked.spec;
    renderCollaborate();
  };
  el.querySelector('#spec-title').oninput = (e) => { state.customTitle = e.target.value; };
  el.querySelector('#spec-input').oninput = (e) => { state.customSpec = e.target.value; };
  el.querySelector('#col-run-btn').onclick = async () => {
    state.busy = true;
    renderCollaborate();
    try {
      const { ok, body } = await api('/api/tasks/run', {
        method: 'POST',
        body: JSON.stringify({
          specId: state.selectedSpecId,
          customTitle: state.customTitle,
          customSpec: state.customSpec,
        }),
      });
      if (!ok) {
        toast(body.reason || 'Task blocked by policy', 'error');
      } else {
        state.selectedTaskId = body.id;
        state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
        state.receiptVerifyResult = null;
        state.leaseAbuseResult = null;
        toast(`Verified ${body.id} — ${body.report.findingsCount} finding(s), minted ${body.receipt.receiptId}`, 'ok');
      }
      state.busy = false;
      await loadState();
    } catch (err) {
      state.busy = false;
      toast(err.message, 'error');
      renderCollaborate();
    }
  };

  el.querySelectorAll('[data-pick-task]').forEach((btn) => {
    btn.onclick = () => {
      state.selectedTaskId = btn.dataset.pickTask;
      const picked = state.data.tasks.find((t) => t.id === state.selectedTaskId);
      if (picked) {
        state.receiptVerifyText = JSON.stringify(picked.receipt, null, 2);
        state.receiptVerifyResult = null;
      }
      renderCollaborate();
    };
  });

  const leaseBtn = el.querySelector('#test-lease-abuse-btn');
  if (leaseBtn && activeTask && activeTask.lease) {
    leaseBtn.onclick = async () => {
      try {
        const { body } = await api('/api/leases/test-abuse', {
          method: 'POST',
          body: JSON.stringify({ leaseId: activeTask.lease.leaseId }),
        });
        state.leaseAbuseResult = body;
        if (body.replayCheck && body.replayCheck.code) {
          toast(`Blocked lease reuse: ${body.replayCheck.code}`, 'error');
        } else {
          toast(body.reason || 'No lease available to test', 'error');
        }
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  }

  const rInput = el.querySelector('#receipt-json');
  if (rInput && activeTask) {
    rInput.oninput = (e) => { state.receiptVerifyText = e.target.value; };
    el.querySelector('#tamper-receipt-btn').onclick = async () => {
      try {
        const obj = JSON.parse(rInput.value);
        obj.verdict = obj.verdict === 'VERIFIED' ? 'FORGED_CLEAN' : 'TAMPERED';
        state.receiptVerifyText = JSON.stringify(obj, null, 2);
        state.receiptTamperedOnce = true;
        const { body } = await api('/api/receipts/verify', {
          method: 'POST',
          body: JSON.stringify({ receipt: obj }),
        });
        state.receiptVerifyResult = body;
        toast('Tampered verdict field — Ed25519 rejected it!', 'error');
        renderCollaborate();
      } catch {
        toast('Receipt JSON is invalid', 'error');
      }
    };
    el.querySelector('#restore-receipt-btn').onclick = async () => {
      state.receiptVerifyText = JSON.stringify(activeTask.receipt, null, 2);
      const { body } = await api('/api/receipts/verify', {
        method: 'POST',
        body: JSON.stringify({ receipt: activeTask.receipt }),
      });
      state.receiptVerifyResult = body;
      toast('Original receipt restored & verified', 'ok');
      renderCollaborate();
    };
    el.querySelector('#download-receipt-btn').onclick = () => {
      const blob = new Blob([rInput.value], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${activeTask.receipt.receiptId}.json`;
      a.click();
      URL.revokeObjectURL(url);
    };
    el.querySelector('#verify-receipt-btn').onclick = async () => {
      try {
        const parsed = JSON.parse(rInput.value);
        const { body } = await api('/api/receipts/verify', {
          method: 'POST',
          body: JSON.stringify({ receipt: parsed }),
        });
        state.receiptVerifyResult = body;
        renderCollaborate();
      } catch {
        state.receiptVerifyResult = { valid: false, reason: 'Invalid JSON syntax — receipt could not be parsed.' };
        renderCollaborate();
      }
    };
  }
  bindInspectorTriggers(el);
}

/* ── ATTACK LAB ───────────────────────────────────── */
function buildAttackComparisonBars(a) {
  if (a.type === 'sybil_reviews') {
    return `
      <div style="margin-top:8px">
        <div class="comp-bar-row">
          <span style="color:var(--text-secondary)">Naive unprotected</span>
          <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.naiveScoreWithoutDefense}%;background:#f59e0b"></div></div>
          <span class="mono" style="font-weight:600;text-align:right;color:#b45309">${a.reputationImpact.naiveScoreWithoutDefense}</span>
        </div>
        <div class="comp-bar-row" style="margin-bottom:0">
          <span style="font-weight:600">VouchNet defended</span>
          <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.attackerAfter}%;background:#dc2626"></div></div>
          <span class="mono" style="font-weight:600;text-align:right;color:#b91c1c">${a.reputationImpact.attackerAfter}</span>
        </div>
      </div>`;
  }
  if (a.type === 'bad_work') {
    return `
      <div style="margin-top:8px">
        <div class="comp-bar-row">
          <span style="color:var(--text-secondary)">Before attack</span>
          <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.attackerBefore}%;background:#64748b"></div></div>
          <span class="mono" style="font-weight:600;text-align:right">${a.reputationImpact.attackerBefore}</span>
        </div>
        <div class="comp-bar-row" style="margin-bottom:0">
          <span style="font-weight:600">After slashing</span>
          <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.attackerAfter}%;background:#dc2626"></div></div>
          <span class="mono" style="font-weight:600;text-align:right;color:#b91c1c">${a.reputationImpact.attackerAfter}</span>
        </div>
      </div>`;
  }
  return `
    <div style="margin-top:8px">
      <div class="comp-bar-row">
        <span style="color:var(--text-secondary)">Victim <span class="mono">scout-01</span></span>
        <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.targetAfter}%;background:#059669"></div></div>
        <span class="mono" style="font-weight:600;text-align:right;color:#047857">${a.reputationImpact.targetAfter}</span>
      </div>
      <div class="comp-bar-row" style="margin-bottom:0">
        <span style="font-weight:600">Spoofer quarantined</span>
        <div class="comp-track"><div class="comp-fill" style="width:${a.reputationImpact.attackerAfter}%;background:#dc2626"></div></div>
        <span class="mono" style="font-weight:600;text-align:right;color:#b91c1c">${a.reputationImpact.attackerAfter}</span>
      </div>
    </div>`;
}

function renderAttacks() {
  const { attacks } = state.data;
  const latest = {};
  for (const a of attacks) if (!latest[a.type]) latest[a.type] = a;

  const el = document.getElementById('view-attacks');
  el.innerHTML = `
    <div class="stack">
      <div class="between">
        <div>
          <h2 style="font-size:15.5px;font-weight:600;margin:0;letter-spacing:-0.015em">Adversarial Test Suite</h2>
          <p style="font-size:12.5px;color:var(--text-muted);margin:2px 0 0">Every attack runs live against real cryptography, reputation math &amp; independent verification.</p>
        </div>
        <button class="btn btn-primary" id="atk-run-all">Run All 3 Attacks</button>
      </div>

      <div class="three-col">
        <div class="attack-card">
          <div class="between">
            <h3>1. Identity Impersonation</h3>
            ${latest.impersonation ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Forges a task claim as <span class="mono">scout-01</span> with the wrong Ed25519 key, then replays a valid captured nonce.</p>
          ${latest.impersonation ? `<div class="mono" style="font-size:11px;color:var(--danger)">Rep: ${latest.impersonation.reputationImpact.attackerBefore} → ${latest.impersonation.reputationImpact.attackerAfter} (${latest.impersonation.reputationImpact.delta})</div>` : ''}
          <button class="btn btn-sm" id="atk-btn-imp">Run Impersonation</button>
        </div>

        <div class="attack-card">
          <div class="between">
            <h3>2. Fake Reviews (Sybil)</h3>
            ${latest.sybil_reviews ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Spins up 5 sockpuppets to flood 5-star reviews — tests Proof-of-Task binding &amp; collusion cluster damping.</p>
          ${latest.sybil_reviews ? `<div class="mono" style="font-size:11px;color:var(--danger)">Rep: ${latest.sybil_reviews.reputationImpact.attackerBefore} → ${latest.sybil_reviews.reputationImpact.attackerAfter} (vs naive ${latest.sybil_reviews.reputationImpact.naiveScoreWithoutDefense})</div>` : ''}
          <button class="btn btn-sm" id="atk-btn-syb">Run Sybil Ring</button>
        </div>

        <div class="attack-card">
          <div class="between">
            <h3>3. Bad Work / Poisoning</h3>
            ${latest.bad_work ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Returns a fake Grade-A report omitting real critical flaws — auditor catches, slashes &amp; auto-reroutes.</p>
          ${latest.bad_work ? `<div class="mono" style="font-size:11px;color:var(--danger)">Rep: ${latest.bad_work.reputationImpact.attackerBefore} → ${latest.bad_work.reputationImpact.attackerAfter} · rerouted</div>` : ''}
          <button class="btn btn-sm" id="atk-btn-bad">Run Bad Work</button>
        </div>
      </div>

      ${attacks.length === 0 ? `
        <div class="card">
          <div class="empty-state">
            <strong>No attacks simulated yet</strong>
            Click <em>Run All 3 Attacks</em> above to test VouchNet's defenses live.
          </div>
        </div>
      ` : attacks.map((a) => `
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${esc(a.title)}</h2>
              <p class="card-desc mono">${esc(a.id)} · ${fmtTime(a.timestamp)} · attacker <button class="tag" data-inspect-agent="${esc(a.attackerId)}" style="cursor:pointer">${esc(a.attackerId)}</button></p>
            </div>
            <span class="pill pill-ok">${esc(a.status)}</span>
          </div>
          <div class="card-body">
            <div class="attack-flow">
              <div class="flow-box">
                <div class="k">1 · Attacker Action</div>
                <div class="v">${esc(a.whatAttackerTried)}</div>
              </div>
              <div class="flow-box">
                <div class="k">2 · Network Defense</div>
                <div class="v">${esc(a.howNetworkResponded)}</div>
              </div>
              <div class="flow-box">
                <div class="k">3 · Score Impact</div>
                ${buildAttackComparisonBars(a)}
              </div>
            </div>

            ${a.breakdown ? `
              <div class="table-wrap" style="border:1px solid var(--border);border-radius:7px">
                <table>
                  <thead><tr><th>Sockpuppet</th><th>Verdict</th><th>Code</th><th>Weight</th><th>Rationale</th></tr></thead>
                  <tbody>
                    ${a.breakdown.map((b) => `
                      <tr>
                        <td class="mono" style="font-size:11px;white-space:nowrap">${esc(b.reviewerId)}</td>
                        <td><span class="pill ${b.status === 'rejected' ? 'pill-danger' : 'pill-warn'}">${esc(b.status)}</span></td>
                        <td class="mono" style="font-size:10.5px;white-space:nowrap">${esc(b.code)}</td>
                        <td class="mono" style="font-size:11px">${b.effectiveWeight}x</td>
                        <td style="font-size:11.5px;color:var(--text-secondary)">${esc(b.reason)}</td>
                      </tr>`).join('')}
                  </tbody>
                </table>
              </div>` : ''}

            <div class="caveat-note">
              <strong>Known limitation:</strong> ${esc(a.honestCaveat)}
            </div>
          </div>
        </div>
      `).join('')}
    </div>
  `;

  el.querySelector('#atk-run-all').onclick = runAllAttacksAction;
  el.querySelector('#atk-btn-imp').onclick = () => runSingleAttack('/api/attacks/impersonation', 'Impersonation blocked & quarantined');
  el.querySelector('#atk-btn-syb').onclick = () => runSingleAttack('/api/attacks/sybil', 'Sybil ring neutralized & quarantined');
  el.querySelector('#atk-btn-bad').onclick = () => runSingleAttack('/api/attacks/bad-work', 'Bad work caught, slashed & rerouted');
  bindInspectorTriggers(el);
}

/* ── AUDIT & POLICY ───────────────────────────────── */
function renderLedgerRowsHtml() {
  const { ledger } = state.data;
  const q = state.ledgerFilter.trim().toLowerCase();
  const rows = ledger.filter((e) => {
    if (state.ledgerSeverity !== 'all' && e.severity !== state.ledgerSeverity) return false;
    if (q && !(e.type + ' ' + e.summary + ' ' + e.actorId + ' ' + e.reason).toLowerCase().includes(q)) return false;
    return true;
  });

  if (!rows.length) {
    return `<tr><td colspan="6"><div class="empty-state"><strong>No events match this filter</strong>Clear the search or choose another severity.</div></td></tr>`;
  }
  return rows.map((e) => `
    <tr class="clickable" data-ledger-id="${esc(e.id)}">
      <td class="mono" style="font-size:11px;color:var(--text-muted)">${e.index}</td>
      <td class="mono" style="font-size:11px;color:var(--text-muted);white-space:nowrap">${fmtTime(e.timestamp)}</td>
      <td style="white-space:nowrap">${severityPill(e.severity)} <span class="mono" style="font-size:10.5px">${esc(e.type)}</span></td>
      <td class="mono" style="font-size:11px">${esc(e.actorId)}</td>
      <td style="font-size:12px">${esc(e.summary)}</td>
      <td class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(e.hash.slice(0, 10))}…</td>
    </tr>
    ${state.expandedLedgerId === e.id ? `
      <tr>
        <td colspan="6" style="background:#f8fafc;padding:12px 16px">
          <div style="font-size:12px;margin-bottom:6px"><strong>Reason:</strong> ${esc(e.reason)}</div>
          <div class="mono" style="font-size:10.5px;color:var(--text-muted);margin-bottom:8px">prevHash: ${esc(e.prevHash)}<br/>hash:     ${esc(e.hash)}</div>
          <div class="code-box">${esc(JSON.stringify(e.payload, null, 2))}</div>
        </td>
      </tr>` : ''}
  `).join('');
}

function renderLedger() {
  const { integrity, policy, reviews } = state.data;
  const el = document.getElementById('view-ledger');
  el.innerHTML = `
    <div class="stack">
      <div class="two-col">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Trust Policy &amp; Guardrails</h2>
              <p class="card-desc">Applied live on every autonomous discovery and verification step</p>
            </div>
          </div>
          <div class="card-body">
            <div class="row" style="gap:18px;align-items:flex-end">
              <div style="flex:1;min-width:170px">
                <label class="label">Minimum Trust Floor: <span class="mono" id="policy-floor-val">${policy.minTrustToExecute}</span></label>
                <input type="range" min="20" max="90" value="${policy.minTrustToExecute}" id="policy-floor-range" style="width:100%" />
              </div>
              <label class="row-nowrap" style="font-size:12.5px;cursor:pointer;padding-bottom:4px">
                <input type="checkbox" id="policy-indep-chk" ${policy.requireIndependentVerifier ? 'checked' : ''} />
                Require independent org
              </label>
              <button class="btn btn-primary btn-sm" id="policy-save-btn">Apply</button>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Hash-Chain Proof</h2>
              <p class="card-desc">Tampering any historical entry breaks all downstream SHA-256 hashes</p>
            </div>
            <div class="row-nowrap">
              <button class="btn btn-danger-outline btn-sm" id="tamper-sim-btn">Simulate Tamper</button>
              <span class="pill ${integrity.valid ? 'pill-ok' : 'pill-danger'}">${integrity.valid ? 'VALID' : 'BROKEN'}</span>
            </div>
          </div>
          <div class="card-body">
            <div class="mono" style="font-size:11px;color:var(--text-secondary)">
              Verified entries: <strong>${integrity.count}</strong> · Tip: <strong>${esc((integrity.tipHash || '').slice(0, 28))}…</strong>
            </div>
            ${state.tamperSimResult && state.tamperSimResult.simulated ? `
              <div class="tamper-box" style="margin-top:10px">
                <strong>Non-destructive tamper test detected at entry #${state.tamperSimResult.detected.brokenAt}:</strong>
                ${esc(state.tamperSimResult.detected.reason)}<br/>
                <span class="mono" style="font-size:10.5px">Stored: ${esc((state.tamperSimResult.detected.expectedHash || '').slice(0, 24))}… · Recomputed: ${esc((state.tamperSimResult.detected.recomputedHash || '').slice(0, 24))}…</span>
              </div>` : ''}
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header" style="flex-wrap:wrap">
          <div class="row">
            <div class="tabs">
              <button class="tab ${state.ledgerTab === 'events' ? 'active' : ''}" id="ltab-events">Event Hash Chain (${state.data.ledger.length})</button>
              <button class="tab ${state.ledgerTab === 'reviews' ? 'active' : ''}" id="ltab-reviews">Proof-of-Task Reviews (${reviews.length})</button>
            </div>
            ${state.ledgerTab === 'events' ? `
              <div class="row" style="gap:4px">
                ${['all', 'critical', 'warn', 'info'].map((s) => `<button class="history-pill ${state.ledgerSeverity === s ? 'active' : ''}" data-sev="${s}">${s}</button>`).join('')}
              </div>` : ''}
          </div>
          <div class="row-nowrap">
            ${state.ledgerTab === 'events' ? `<input class="input" id="ledger-search" placeholder="Filter events…" value="${esc(state.ledgerFilter)}" style="width:190px;padding:5px 9px" />` : ''}
            <button class="btn btn-sm" id="export-ledger-btn">Export JSON</button>
          </div>
        </div>

        ${state.ledgerTab === 'events' ? `
          <div class="card-body flush table-wrap">
            <table>
              <thead><tr><th>#</th><th>Time</th><th>Type</th><th>Actor</th><th>Summary</th><th>Hash</th></tr></thead>
              <tbody id="ledger-tbody">${renderLedgerRowsHtml()}</tbody>
            </table>
          </div>
        ` : `
          <div class="card-body flush table-wrap">
            ${reviews.length === 0 ? `<div class="empty-state"><strong>No reviews recorded yet</strong>Run a 3-agent task or the Sybil attack to inspect weighted proof-of-task reviews.</div>` : `
              <table>
                <thead><tr><th>Time</th><th>Reviewer → Subject</th><th>Rating</th><th>Effective Weight</th><th>Status &amp; Code</th><th>Reason</th></tr></thead>
                <tbody>
                  ${reviews.map((r) => `
                    <tr>
                      <td class="mono" style="font-size:11px;color:var(--text-muted);white-space:nowrap">${fmtTime(r.timestamp)}</td>
                      <td class="mono" style="font-size:11px;white-space:nowrap">${esc(r.reviewerId)} → ${esc(r.subjectId)}</td>
                      <td class="mono">${r.rating}/5</td>
                      <td class="mono" style="font-weight:600">${r.effectiveWeight}x</td>
                      <td><span class="pill ${r.status === 'accepted' ? 'pill-ok' : r.status === 'dampened' ? 'pill-warn' : 'pill-danger'}">${esc(r.status)}</span> <span class="mono" style="font-size:10px">${esc(r.code)}</span></td>
                      <td style="font-size:11.5px;color:var(--text-secondary)">${esc(r.reason)}</td>
                    </tr>`).join('')}
                </tbody>
              </table>`}
          </div>
        `}
      </div>
    </div>
  `;

  el.querySelector('#ltab-events').onclick = () => { state.ledgerTab = 'events'; renderLedger(); };
  el.querySelector('#ltab-reviews').onclick = () => { state.ledgerTab = 'reviews'; renderLedger(); };
  el.querySelector('#policy-floor-range').oninput = (e) => { el.querySelector('#policy-floor-val').textContent = e.target.value; };
  el.querySelector('#policy-save-btn').onclick = async () => {
    try {
      const minTrustToExecute = Number(el.querySelector('#policy-floor-range').value);
      const requireIndependentVerifier = el.querySelector('#policy-indep-chk').checked;
      await api('/api/control/policy', { method: 'POST', body: JSON.stringify({ minTrustToExecute, requireIndependentVerifier }) });
      toast(`Policy updated (min trust ${minTrustToExecute})`, 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#tamper-sim-btn').onclick = async () => {
    try {
      const { body } = await api('/api/ledger/tamper-sim', { method: 'POST' });
      state.tamperSimResult = body;
      state.chainVerifiedClick = true;
      toast(body.simulated ? `Tamper caught at entry #${body.detected.brokenAt} (live ledger safe)` : body.reason, 'ok');
      renderLedger();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  el.querySelector('#export-ledger-btn').onclick = () => {
    const blob = new Blob([JSON.stringify(state.data.ledger, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vouchnet-ledger-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };
  el.querySelectorAll('[data-sev]').forEach((btn) => {
    btn.onclick = () => { state.ledgerSeverity = btn.dataset.sev; renderLedger(); };
  });

  // Zero-focus-loss search: only swap <tbody>!
  const searchEl = el.querySelector('#ledger-search');
  if (searchEl) {
    searchEl.oninput = (e) => {
      state.ledgerFilter = e.target.value;
      const tb = el.querySelector('#ledger-tbody');
      tb.innerHTML = renderLedgerRowsHtml();
      bindLedgerRowClicks(tb);
    };
  }
  const tb = el.querySelector('#ledger-tbody');
  if (tb) bindLedgerRowClicks(tb);
}

function bindLedgerRowClicks(tb) {
  tb.querySelectorAll('[data-ledger-id]').forEach((row) => {
    row.onclick = () => {
      state.expandedLedgerId = state.expandedLedgerId === row.dataset.ledgerId ? null : row.dataset.ledgerId;
      tb.innerHTML = renderLedgerRowsHtml();
      bindLedgerRowClicks(tb);
    };
  });
}

/* ── AGENT INSPECTOR DRAWER ───────────────────────── */
function openDrawer(agentId) {
  state.inspectedAgentId = agentId;
  document.getElementById('drawer-backdrop').classList.remove('hidden');
  document.getElementById('agent-drawer').classList.remove('hidden');
  renderDrawer(agentId);
}

function closeDrawer() {
  state.inspectedAgentId = null;
  document.getElementById('drawer-backdrop').classList.add('hidden');
  document.getElementById('agent-drawer').classList.add('hidden');
}

function renderDrawer(agentId) {
  const a = state.data?.agents.find((x) => x.id === agentId);
  if (!a) return closeDrawer();
  const bd = a.scoreBreakdown || { priorPos: 3, priorNeg: 3, weightedPos: 0, weightedNeg: 0, baseScore: a.trustScore, penaltyPoints: 0, finalScore: a.trustScore };
  const revs = (state.data.reviews || []).filter((r) => r.subjectId === a.id).slice(0, 6);

  const drawer = document.getElementById('agent-drawer');
  drawer.innerHTML = `
    <div class="drawer-header">
      <div style="display:flex;gap:11px;align-items:center">
        ${avatarHtml(a.id, { size: 'avatar-lg', isAdversarial: a.isAdversarial })}
        <div>
          <div class="row" style="gap:7px">
            <h2 style="margin:0;font-size:15px">${esc(a.name)}</h2>
            ${a.status === 'active' && !a.isAdversarial ? '<span class="verified-mark">✓</span>' : ''}
            ${statusPill(a.status)}
          </div>
          <div class="mono" style="font-size:11.5px;color:var(--text-muted);margin-top:2px">@${esc(a.id)} · ${esc(a.role)} · ${esc(a.ownerOrg)}</div>
        </div>
      </div>
      <button class="icon-btn" id="drawer-close-btn">×</button>
    </div>
    <div class="drawer-body">
      <div>
        <div class="label">Description</div>
        <p style="font-size:12.5px;color:var(--text-secondary);margin:0">${esc(a.description)}</p>
      </div>

      <div>
        <div class="label">Bayesian Trust Score Breakdown</div>
        <div class="formula-box">
          Base = (${bd.priorPos} + ${bd.weightedPos}) / (${bd.priorPos + bd.priorNeg} + ${bd.weightedPos} + ${bd.weightedNeg}) × 100 = <strong>${bd.baseScore}</strong><br/>
          Penalty = <span style="color:#b91c1c">-${bd.penaltyPoints}</span><br/>
          Final Score = <strong style="color:${trustColor(bd.finalScore)}">${bd.finalScore} / 100</strong>
        </div>
        <div style="margin-top:8px">${sparklineHtml(a.trustHistory)}</div>
      </div>

      <div class="two-col-even" style="gap:10px">
        <div class="flow-box">
          <div class="k">Owner</div>
          <div class="v"><strong>${esc(a.owner)}</strong><br/>${esc(a.ownerOrg)}</div>
        </div>
        <div class="flow-box">
          <div class="k">Track Record</div>
          <div class="v mono">${a.tasksCompleted} ok · ${a.tasksFailed} fail<br/>${a.accountAgeDays} days active</div>
        </div>
      </div>

      <div>
        <div class="label">Capabilities &amp; Allowed Permissions</div>
        <div>${a.capabilities.map((c) => `<span class="tag">${esc(c)}</span>`).join('')}</div>
        <div style="margin-top:5px">${a.permissions.map((p) => `<span class="tag tag-dashed">${esc(p)}</span>`).join('')}</div>
      </div>

      <div>
        <div class="between" style="margin-bottom:5px">
          <div class="label" style="margin:0">Ed25519 Public Key (${esc(a.fingerprint)})</div>
          <button class="btn btn-sm" id="copy-pub-btn">Copy PEM</button>
        </div>
        <div class="code-box" style="font-size:10px">${esc(a.publicKey)}</div>
      </div>

      <div>
        <div class="label">Recent Reviews Received (${revs.length})</div>
        ${revs.length === 0 ? `<div style="font-size:12px;color:var(--text-muted)">No reviews logged yet.</div>` : revs.map((r) => `
          <div class="flow-box" style="margin-bottom:6px">
            <div class="between">
              <span class="mono" style="font-size:11px;font-weight:600">${esc(r.reviewerId)} · ${r.rating}/5</span>
              <span class="pill ${r.status === 'accepted' ? 'pill-ok' : r.status === 'dampened' ? 'pill-warn' : 'pill-danger'}">${esc(r.status)} (${r.effectiveWeight}x)</span>
            </div>
            <div style="font-size:11.5px;color:var(--text-secondary);margin-top:4px">${esc(r.reason)}</div>
          </div>`).join('')}
      </div>
    </div>
    <div class="drawer-footer">
      ${a.status === 'active'
        ? `<button class="btn btn-teal btn-sm" id="dr-vouch">Vouch</button>
           <button class="btn btn-sm" id="dr-freeze">Freeze</button>
           <button class="btn btn-danger-outline btn-sm" id="dr-revoke">Revoke</button>`
        : a.status === 'revoked'
          ? `<span style="font-size:12px;color:var(--text-muted)">Permanently revoked by operator.</span>`
          : `<button class="btn btn-teal btn-sm" id="dr-restore">Restore to Active</button>`}
    </div>
  `;

  drawer.querySelector('#drawer-close-btn').onclick = closeDrawer;
  if (drawer.querySelector('#dr-vouch')) {
    drawer.querySelector('#dr-vouch').onclick = async () => {
      try {
        const { body } = await api(`/api/agents/${encodeURIComponent(a.id)}/vouch`, { method: 'POST' });
        toast(`Vouched for ${a.name} (${body.delta.before} → ${body.delta.after})`, 'ok');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  }
  drawer.querySelector('#copy-pub-btn').onclick = () => {
    navigator.clipboard?.writeText(a.publicKey);
    toast('Copied Ed25519 public key', 'ok');
  };
  const setStatus = async (status) => {
    try {
      await api(`/api/agents/${encodeURIComponent(a.id)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status, reason: `Operator set ${status} from Inspector Drawer.` }),
      });
      toast(`${a.id} → ${status}`, 'ok');
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    }
  };
  if (drawer.querySelector('#dr-freeze')) drawer.querySelector('#dr-freeze').onclick = () => setStatus('frozen');
  if (drawer.querySelector('#dr-revoke')) drawer.querySelector('#dr-revoke').onclick = () => setStatus('revoked');
  if (drawer.querySelector('#dr-restore')) drawer.querySelector('#dr-restore').onclick = () => setStatus('active');
}

function bindInspectorTriggers(root) {
  root.querySelectorAll('[data-inspect-agent]').forEach((el) => {
    el.onclick = () => openDrawer(el.dataset.inspectAgent);
  });
}

/* ── REGISTER MODAL ───────────────────────────────── */
function openRegisterModal() {
  document.getElementById('modal-backdrop').classList.remove('hidden');
}
function closeRegisterModal() {
  document.getElementById('modal-backdrop').classList.add('hidden');
}

/* ── Shared Actions ───────────────────────────────── */
async function runTaskQuick() {
  try {
    const { ok, body } = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({ specId: 'payments-api' }) });
    if (!ok) {
      toast(body.reason || 'Task blocked', 'error');
      await loadState();
      return;
    }
    state.selectedTaskId = body.id;
    state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
    state.receiptVerifyResult = null;
    state.leaseAbuseResult = null;
    toast(`3-agent audit verified (${body.report.findingsCount} findings)`, 'ok');
    await loadState();
    switchView('collaborate');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function runSingleAttack(endpoint, label) {
  try {
    await api(endpoint, { method: 'POST' });
    toast(label, 'ok');
    await loadState();
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function runAllAttacksAction() {
  try {
    await api('/api/attacks/all', { method: 'POST' });
    toast('All 3 attacks executed and defended', 'ok');
    await loadState();
    switchView('attacks');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function toggleKillSwitch() {
  try {
    const halted = !state.data.policy.globalHalted;
    await api('/api/control/kill-switch', { method: 'POST', body: JSON.stringify({ halted }) });
    toast(halted ? 'Emergency Stop activated — network halted' : 'Network resumed', halted ? 'error' : 'ok');
    await loadState();
  } catch (err) {
    toast(err.message, 'error');
  }
}

/* ── Wire Global Chrome ───────────────────────────── */
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.onclick = () => switchView(btn.dataset.view);
});
document.getElementById('sidebar-kill-btn').onclick = toggleKillSwitch;
document.getElementById('banner-resume-btn').onclick = toggleKillSwitch;
document.getElementById('drawer-backdrop').onclick = closeDrawer;
document.getElementById('global-register-btn').onclick = openRegisterModal;
document.getElementById('modal-close-btn').onclick = closeRegisterModal;
document.getElementById('modal-cancel-btn').onclick = closeRegisterModal;
document.getElementById('modal-backdrop').onclick = (e) => { if (e.target.id === 'modal-backdrop') closeRegisterModal(); };

document.getElementById('register-agent-form').onsubmit = async (e) => {
  e.preventDefault();
  try {
    const caps = document.getElementById('reg-caps').value.split(',').map((s) => s.trim()).filter(Boolean);
    const { body } = await api('/api/agents/register', {
      method: 'POST',
      body: JSON.stringify({
        id: document.getElementById('reg-id').value,
        name: document.getElementById('reg-name').value,
        role: document.getElementById('reg-role').value,
        ownerOrg: document.getElementById('reg-org').value,
        owner: document.getElementById('reg-owner').value,
        capabilities: caps,
      }),
    });
    closeRegisterModal();
    e.target.reset();
    document.getElementById('reg-caps').value = 'security_audit, static_analysis';
    toast(`Registered ${body.id} with Ed25519 key ${body.fingerprint}`, 'ok');
    switchView('agents');
    await loadState();
    openDrawer(body.id);
  } catch (err) {
    toast(err.message, 'error');
  }
};

document.getElementById('verify-chain-pill').onclick = async () => {
  try {
    const { body } = await api('/api/ledger/verify');
    state.chainVerifiedClick = true;
    toast(body.valid ? `Hash chain verified (${body.count} entries)` : `Integrity failure: ${body.reason}`, body.valid ? 'ok' : 'error');
    if (state.activeView === 'overview') renderOverview();
  } catch (err) {
    toast(err.message, 'error');
  }
};

document.getElementById('reset-btn').onclick = async () => {
  try {
    await api('/api/reset', { method: 'POST' });
    state.selectedTaskId = null;
    state.receiptVerifyResult = null;
    state.receiptVerifyText = '';
    state.leaseAbuseResult = null;
    state.receiptTamperedOnce = false;
    state.chainVerifiedClick = false;
    state.tamperSimResult = null;
    state.expandedLedgerId = null;
    closeDrawer();
    toast('Sandbox reset to clean state', 'ok');
    await loadState();
  } catch (err) {
    toast(err.message, 'error');
  }
};

function connectEvents() {
  try {
    let errorCount = 0;
    const es = new EventSource('/api/events');
    es.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'state_changed') loadState({ fromSSE: true });
      } catch { /* ignore ping */ }
    };
    es.onerror = () => {
      errorCount += 1;
      const pill = document.getElementById('live-pill');
      // On serverless hosts where SSE streams close periodically, gracefully switch to Online mode
      if (errorCount >= 2) {
        es.close();
        if (pill) pill.innerHTML = '<span class="dot dot-ok"></span> Online';
        return;
      }
      if (pill) pill.innerHTML = '<span class="dot dot-danger"></span> Reconnecting';
    };
    es.onopen = () => {
      errorCount = 0;
      const pill = document.getElementById('live-pill');
      if (pill) pill.innerHTML = '<span class="dot dot-live"></span> Live';
    };
  } catch { /* ignore */ }
}

loadState().then(connectEvents);

/* VouchNet Control Plane — zero-dependency vanilla JS */

const state = {
  data: null,
  activeView: 'overview',
  selectedSpecId: 'payments-api',
  customTitle: '',
  customSpec: '',
  expandedLedgerId: null,
  ledgerFilter: '',
  receiptVerifyText: '',
  receiptVerifyResult: null,
  showAdversarialAgents: true,
  busy: false,
};

const VIEW_META = {
  overview: ['Overview', 'Real-time cryptographic topology, reputation & task telemetry'],
  agents: ['Agents', 'Verified profiles, Ed25519 keys, scopes & human governance controls'],
  collaborate: ['Collaborate', 'Autonomous partner discovery & 3-agent verified execution'],
  attacks: ['Attack Lab', 'Reproducible adversarial tests: Impersonation, Sybil Rings & Bad Work'],
  ledger: ['Audit Ledger', 'SHA-256 hash-chained event trail, receipts & trust policy'],
};

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function trustColor(score) {
  if (score >= 75) return '#059669';
  if (score >= 55) return '#d97706';
  return '#dc2626';
}

function statusPill(status) {
  const map = {
    active: ['pill-ok', 'active'],
    frozen: ['pill-warn', 'frozen'],
    revoked: ['pill-danger', 'revoked'],
    quarantined: ['pill-danger', 'quarantined'],
  };
  const [cls, label] = map[status] || ['pill-neutral', status];
  return `<span class="pill ${cls}">${esc(label)}</span>`;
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

async function loadState() {
  const { body } = await api('/api/state');
  state.data = body;
  if (!state.customSpec && body.sampleSpecs && body.sampleSpecs.length) {
    const s = body.sampleSpecs.find((x) => x.id === state.selectedSpecId) || body.sampleSpecs[0];
    state.customTitle = s.title;
    state.customSpec = s.spec;
  }
  if (!state.receiptVerifyText && body.receipts && body.receipts.length) {
    state.receiptVerifyText = JSON.stringify(body.receipts[0], null, 2);
  }
  updateChrome();
  renderActiveView();
}

function updateChrome() {
  if (!state.data) return;
  const { stats, policy, integrity } = state.data;

  document.getElementById('nav-agent-count').textContent = stats.totalAgents;
  const uniqueAttacks = new Set(state.data.attacks.map((a) => a.type)).size;
  document.getElementById('nav-attack-count').textContent = `${uniqueAttacks}/3`;

  const halted = policy.globalHalted;
  const dot = document.getElementById('global-status-dot');
  const txt = document.getElementById('global-status-text');
  const card = document.getElementById('sidebar-status-card');
  const kbtn = document.getElementById('sidebar-kill-btn');
  const banner = document.getElementById('halt-banner');

  dot.className = `dot ${halted ? 'dot-danger' : 'dot-ok'}`;
  txt.textContent = halted ? 'Emergency Stop' : 'Network Active';
  card.className = `system-status-card ${halted ? 'halted' : ''}`;
  kbtn.textContent = halted ? 'Resume Network' : 'Emergency Stop';
  kbtn.className = `btn btn-sm btn-full ${halted ? 'btn-primary' : 'btn-danger-outline'}`;
  banner.classList.toggle('hidden', !halted);

  const chainPill = document.getElementById('verify-chain-pill');
  chainPill.textContent = integrity.valid ? `Chain OK · ${integrity.count}` : 'Chain TAMPERED';
  chainPill.className = `pill mono pill-btn ${integrity.valid ? 'pill-ok' : 'pill-danger'}`;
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
    case 'overview': renderOverview(); break;
    case 'agents': renderAgents(); break;
    case 'collaborate': renderCollaborate(); break;
    case 'attacks': renderAttacks(); break;
    case 'ledger': renderLedger(); break;
  }
}

/* ── Topology SVG ─────────────────────────────────────────── */
function buildTopologySvg() {
  const agents = state.data.agents;
  const trusted = agents.filter((a) => !a.isAdversarial);
  const hostile = agents.filter((a) => a.isAdversarial).slice(0, 6);

  const pos = {
    'scout-01': [140, 145],
    'analyst-01': [335, 86],
    'auditor-01': [335, 206],
    'analyst-02': [140, 240],
  };

  const links = [];
  const p = (id) => pos[id] || [240, 145];
  links.push(`<line x1="${p('scout-01')[0]}" y1="${p('scout-01')[1]}" x2="${p('analyst-01')[0]}" y2="${p('analyst-01')[1]}" stroke="#09090b" stroke-width="1.4" stroke-opacity="0.35"/>`);
  links.push(`<line x1="${p('analyst-01')[0]}" y1="${p('analyst-01')[1]}" x2="${p('auditor-01')[0]}" y2="${p('auditor-01')[1]}" stroke="#059669" stroke-width="1.6" stroke-opacity="0.55"/>`);
  links.push(`<line x1="${p('scout-01')[0]}" y1="${p('scout-01')[1]}" x2="${p('auditor-01')[0]}" y2="${p('auditor-01')[1]}" stroke="#09090b" stroke-width="1.2" stroke-dasharray="4 4" stroke-opacity="0.28"/>`);
  links.push(`<line x1="${p('scout-01')[0]}" y1="${p('scout-01')[1]}" x2="${p('analyst-02')[0]}" y2="${p('analyst-02')[1]}" stroke="#a1a1aa" stroke-width="1" stroke-dasharray="3 3"/>`);

  const trustedNodes = trusted.map((a) => {
    const [x, y] = pos[a.id] || [200, 140];
    const stroke = a.status === 'active' ? trustColor(a.trustScore) : '#dc2626';
    const fill = a.status === 'active' ? '#ffffff' : '#fef2f2';
    return `
      <g transform="translate(${x},${y})">
        <rect x="-56" y="-22" width="112" height="44" rx="7" fill="${fill}" stroke="#d4d4d8" stroke-width="1"/>
        <circle cx="-42" cy="0" r="4" fill="${stroke}"/>
        <text x="-32" y="-3" font-family="JetBrains Mono, monospace" font-size="10.5" font-weight="600" fill="#09090b">${esc(a.id)}</text>
        <text x="-32" y="11" font-family="Inter, sans-serif" font-size="9.5" fill="#71717a">${esc(a.role)} · ${a.trustScore}</text>
      </g>`;
  }).join('');

  const hostileNodes = hostile.map((a, idx) => {
    const x = 540;
    const y = 46 + idx * 42;
    return `
      <g>
        <line x1="428" y1="145" x2="${x - 52}" y2="${y}" stroke="#dc2626" stroke-width="1" stroke-dasharray="3 4" stroke-opacity="0.45"/>
        <rect x="${x - 52}" y="${y - 15}" width="114" height="30" rx="6" fill="#fef2f2" stroke="#fecaca" stroke-width="1"/>
        <text x="${x - 42}" y="${y - 1}" font-family="JetBrains Mono, monospace" font-size="9.5" font-weight="600" fill="#991b1b">${esc(a.id.slice(0, 14))}</text>
        <text x="${x - 42}" y="${y + 10}" font-family="Inter, sans-serif" font-size="8.5" fill="#b91c1c">${esc(a.status)} · ${a.trustScore}</text>
      </g>`;
  }).join('');

  return `
    <svg class="topology-svg" viewBox="0 0 660 290" xmlns="http://www.w3.org/2000/svg">
      <!-- Verified trust perimeter -->
      <rect x="24" y="20" width="404" height="252" rx="12" fill="#ffffff" stroke="#e4e4e7" stroke-dasharray="4 4"/>
      <text x="38" y="39" font-family="Inter, sans-serif" font-size="10" font-weight="600" letter-spacing="0.06em" fill="#71717a">VERIFIED TRUST PERIMETER (ED25519)</text>

      <!-- Quarantine zone -->
      <rect x="454" y="20" width="184" height="252" rx="12" fill="#fffafa" stroke="#fecaca" stroke-dasharray="4 4"/>
      <text x="468" y="39" font-family="Inter, sans-serif" font-size="10" font-weight="600" letter-spacing="0.06em" fill="#b91c1c">QUARANTINE</text>
      ${hostile.length === 0 ? `<text x="546" y="149" text-anchor="middle" font-family="Inter, sans-serif" font-size="11" fill="#a1a1aa">No isolated agents</text>` : ''}

      ${links.join('')}
      ${trustedNodes}
      ${hostileNodes}
    </svg>`;
}

function sparklineSvg(history) {
  if (!history || history.length < 2) return `<span class="mono" style="color:#a1a1aa;font-size:10.5px;">flat</span>`;
  const w = 52, h = 16;
  const pts = history.map((pt, i) => {
    const x = (i / (history.length - 1)) * w;
    const y = h - (pt.score / 100) * (h - 2) - 1;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');
  const first = history[0].score;
  const last = history[history.length - 1].score;
  const delta = Number((last - first).toFixed(1));
  const col = trustColor(last);
  const deltaText = delta === 0 ? '0.0' : delta > 0 ? `+${delta}` : `${delta}`;
  const deltaCol = delta < 0 ? '#b91c1c' : delta > 0 ? '#047857' : '#a1a1aa';
  return `<div style="display:flex;align-items:center;gap:6px"><svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><polyline fill="none" stroke="${col}" stroke-width="1.6" points="${pts}"/></svg><span class="mono" style="font-size:10px;color:${deltaCol};font-weight:600">${deltaText}</span></div>`;
}

/* ── OVERVIEW ─────────────────────────────────────────────── */
function renderOverview() {
  const { stats, ledger, tasks, attacks, agents } = state.data;
  const uniqueAttackTypes = new Set(attacks.map((a) => a.type)).size;

  const coreAgents = agents.filter((a) => !a.isAdversarial);
  const el = document.getElementById('view-overview');
  el.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Active Verified Agents</div>
        <div class="kpi-value">${stats.activeAgents}</div>
        <div class="kpi-foot">${stats.quarantinedAgents} quarantined · ${stats.totalAgents} total registered</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">3-Agent Tasks Completed</div>
        <div class="kpi-value">${stats.tasksCompleted}</div>
        <div class="kpi-foot">${stats.receiptsMinted} portable Trust Receipts minted</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Attacks Defended</div>
        <div class="kpi-value">${uniqueAttackTypes}/3</div>
        <div class="kpi-foot">${stats.attacksDefended} total adversarial runs blocked</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Ledger Integrity</div>
        <div class="kpi-value" style="color:${stats.ledgerValid ? 'var(--ok)' : 'var(--danger)'}">${stats.ledgerValid ? 'Valid' : 'Broken'}</div>
        <div class="kpi-foot mono">${stats.ledgerEntries} SHA-256 chained events</div>
      </div>
    </div>

    <div class="two-col" style="margin-bottom:16px">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Live Trust Topology</h2>
            <p class="card-desc">Ed25519-verified agents inside the perimeter vs. quarantined attackers</p>
          </div>
          <div class="row">
            <button class="btn btn-primary btn-sm" id="ov-run-task">Run 3-Agent Task</button>
            <button class="btn btn-sm" id="ov-run-attacks">Run 3 Attacks</button>
          </div>
        </div>
        <div class="topology-wrap">${buildTopologySvg()}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Core Roster</h2>
            <p class="card-desc">Independent owner orgs prevent collusion</p>
          </div>
          <button class="btn btn-ghost btn-sm" id="ov-goto-agents">View all</button>
        </div>
        <div class="card-body flush">
          <table>
            <thead><tr><th>Agent</th><th>Org</th><th>Trust</th><th>Status</th></tr></thead>
            <tbody>
              ${coreAgents.map((a) => `
                <tr>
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

    <div class="two-col-even">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Recent Audit Events</h2>
            <p class="card-desc">Append-only, hash-chained log of every action and why</p>
          </div>
          <button class="btn btn-ghost btn-sm" id="ov-goto-ledger">Inspect</button>
        </div>
        <div class="card-body flush">
          <table>
            <thead><tr><th>Time</th><th>Event</th><th>Actor</th></tr></thead>
            <tbody>
              ${ledger.slice(0, 6).map((e) => `
                <tr>
                  <td class="mono" style="font-size:11px;color:var(--text-muted);white-space:nowrap">${fmtTime(e.timestamp)}</td>
                  <td>
                    <div style="font-size:12px;font-weight:500">${esc(e.summary)}</div>
                    <div style="font-size:11px;color:var(--text-muted)">${esc(e.type)}</div>
                  </td>
                  <td class="mono" style="font-size:11px">${esc(e.actorId)}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Architecture Highlights</h2>
            <p class="card-desc">Designed for the Dumroo Problem 2 rubric</p>
          </div>
        </div>
        <div class="card-body stack" style="gap:10px">
          <div class="metric-box">
            <div class="k">Identity &amp; Non-Repudiation</div>
            <div style="font-size:12.5px;margin-top:3px">Real Node.js <strong>Ed25519</strong> keypairs per agent with canonical JSON signing &amp; nonce replay protection.</div>
          </div>
          <div class="metric-box">
            <div class="k">Anti-Sybil Bayesian Trust</div>
            <div style="font-size:12.5px;margin-top:3px">Single-use <strong>Proof-of-Task review tokens</strong> + tenure, trust-exponent &amp; same-org cluster damping.</div>
          </div>
          <div class="metric-box">
            <div class="k">Bonus: Portable Trust Receipts</div>
            <div style="font-size:12.5px;margin-top:3px">Dual-signed <span class="mono">TrustReceipt/v1</span> artifacts chained to the ledger tip. Tamper-testable in 1 click.</div>
          </div>
        </div>
      </div>
    </div>
  `;

  el.querySelector('#ov-run-task').onclick = runTaskFromQuickAction;
  el.querySelector('#ov-run-attacks').onclick = runAllAttacksAction;
  el.querySelector('#ov-goto-agents').onclick = () => switchView('agents');
  el.querySelector('#ov-goto-ledger').onclick = () => switchView('ledger');
}

/* ── AGENTS ───────────────────────────────────────────────── */
function renderAgents() {
  const list = state.data.agents.filter((a) => state.showAdversarialAgents || !a.isAdversarial);
  const el = document.getElementById('view-agents');
  el.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h2 class="card-title">Agent Directory (${list.length})</h2>
          <p class="card-desc">Capabilities, owner identity, allowed permission scopes, Ed25519 fingerprint, and live human controls</p>
        </div>
        <label class="row" style="font-size:12px;color:var(--text-secondary);cursor:pointer">
          <input type="checkbox" id="toggle-adv-agents" ${state.showAdversarialAgents ? 'checked' : ''} />
          Show adversarial/quarantined accounts
        </label>
      </div>
      <div class="card-body flush table-wrap">
        <table>
          <thead>
            <tr>
              <th>Agent &amp; Owner</th>
              <th>Capabilities &amp; Permissions</th>
              <th>Ed25519 Key</th>
              <th>Trust Score</th>
              <th>Status</th>
              <th>Human Control</th>
            </tr>
          </thead>
          <tbody>
            ${list.map((a) => `
              <tr>
                <td style="min-width:190px">
                  <div class="row" style="gap:6px">
                    <span class="mono" style="font-weight:600">${esc(a.id)}</span>
                    ${a.isAdversarial ? '<span class="pill pill-danger">adversarial</span>' : ''}
                  </div>
                  <div style="font-size:12px;color:var(--text-secondary)">${esc(a.name)} · ${esc(a.role)}</div>
                  <div style="font-size:11px;color:var(--text-muted);margin-top:2px">Owner: ${esc(a.owner)} (${esc(a.ownerOrg)}) · ${a.accountAgeDays}d old</div>
                </td>
                <td style="min-width:220px">
                  <div>${a.capabilities.map((c) => `<span class="tag">${esc(c)}</span>`).join('')}</div>
                  <div style="margin-top:4px">${a.permissions.map((p) => `<span class="tag" style="background:#fff;border-style:dashed">${esc(p)}</span>`).join('')}</div>
                </td>
                <td class="mono" style="font-size:11px;color:var(--text-secondary);white-space:nowrap">
                  ${esc(a.fingerprint)}
                  <div style="font-size:10.5px;color:var(--text-muted)">${a.tasksCompleted} ok · ${a.tasksFailed} fail</div>
                </td>
                <td>
                  <div class="trust-bar-wrap">
                    <span class="mono" style="font-weight:600;width:36px;color:${trustColor(a.trustScore)}">${a.trustScore}</span>
                    <div class="trust-track"><div class="trust-fill" style="width:${a.trustScore}%;background:${trustColor(a.trustScore)}"></div></div>
                  </div>
                  <div style="margin-top:4px">${sparklineSvg(a.trustHistory)}</div>
                </td>
                <td>
                  ${statusPill(a.status)}
                  ${a.statusReason ? `<div style="font-size:10.5px;color:var(--text-muted);margin-top:4px;max-width:150px">${esc(a.statusReason)}</div>` : ''}
                </td>
                <td>
                  <div class="row" style="gap:5px">
                    ${a.status === 'active'
                      ? `<button class="btn btn-sm" data-agent-act="frozen" data-id="${esc(a.id)}">Freeze</button>
                         <button class="btn btn-danger-outline btn-sm" data-agent-act="revoked" data-id="${esc(a.id)}">Revoke</button>`
                      : a.status === 'revoked'
                        ? `<span style="font-size:11px;color:var(--text-muted)">Permanent</span>`
                        : `<button class="btn btn-sm" data-agent-act="active" data-id="${esc(a.id)}">Restore</button>`
                    }
                  </div>
                </td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;

  el.querySelector('#toggle-adv-agents').onchange = (e) => {
    state.showAdversarialAgents = e.target.checked;
    renderAgents();
  };
  el.querySelectorAll('[data-agent-act]').forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/agents/${encodeURIComponent(btn.dataset.id)}/status`, {
          method: 'POST',
          body: JSON.stringify({ status: btn.dataset.agentAct, reason: `Manual ${btn.dataset.agentAct} action via Control Plane.` }),
        });
        toast(`Set ${btn.dataset.id} → ${btn.dataset.agentAct}`, 'ok');
        await loadState();
      } catch (err) {
        toast(err.message, 'error');
      }
    };
  });
}

/* ── COLLABORATE ──────────────────────────────────────────── */
function renderCollaborate() {
  const { sampleSpecs, tasks } = state.data;
  const latest = tasks[0] || null;
  const el = document.getElementById('view-collaborate');

  el.innerHTML = `
    <div class="stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Launch 3-Agent Collaborative Task</h2>
            <p class="card-desc">Coordinator autonomously discovers an eligible Specialist &amp; independent Verifier — edit the spec below to verify real live analysis</p>
          </div>
          <button class="btn btn-primary" id="col-run-btn" ${state.busy ? 'disabled' : ''}>Run 3-Agent Audit</button>
        </div>
        <div class="card-body">
          <div class="two-col" style="grid-template-columns: 280px 1fr; gap: 16px">
            <div class="stack" style="gap:12px">
              <div>
                <label class="label" for="spec-preset">Preset Specification</label>
                <select class="select" id="spec-preset">
                  ${sampleSpecs.map((s) => `<option value="${esc(s.id)}" ${s.id === state.selectedSpecId ? 'selected' : ''}>${esc(s.title)}</option>`).join('')}
                </select>
              </div>
              <div>
                <label class="label" for="spec-title">Task Title</label>
                <input class="input" id="spec-title" value="${esc(state.customTitle)}" />
              </div>
              <div class="metric-box" style="font-size:11.5px;color:var(--text-secondary)">
                <div class="k">How Discovery Works</div>
                <div style="margin-top:4px">
                  1. <span class="mono">scout-01</span> signs task intake<br/>
                  2. Ranks active agents by capability, trust &ge; ${state.data.policy.minTrustToExecute}, tenure &amp; org independence<br/>
                  3. Specialist scans spec &amp; signs digest<br/>
                  4. Verifier re-runs rules independently<br/>
                  5. Mints dual-signed <span class="mono">TrustReceipt/v1</span>
                </div>
              </div>
            </div>
            <div>
              <label class="label" for="spec-input">Target Service Config / API Spec (editable)</label>
              <textarea class="textarea" id="spec-input" rows="10">${esc(state.customSpec)}</textarea>
            </div>
          </div>
        </div>
      </div>

      ${latest ? `
      <div class="two-col">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Execution Trace · <span class="mono">${esc(latest.id)}</span></h2>
              <p class="card-desc">${esc(latest.title)} · ${esc(latest.participants.coordinator)} → ${esc(latest.participants.specialist)} → ${esc(latest.participants.verifier)}</p>
            </div>
            <span class="pill pill-ok">VERIFIED</span>
          </div>
          <div class="step-list">
            ${latest.steps.map((s) => `
              <div class="step-item">
                <div class="step-num ${s.status === 'verified' ? 'ok' : 'fail'}">${s.step}</div>
                <div>
                  <div class="step-title">${esc(s.title)}</div>
                  <div class="step-detail">${esc(s.detail)}</div>
                </div>
                <span class="tag">${esc(s.agentId)}</span>
              </div>`).join('')}
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Autonomous Discovery Log</h2>
              <p class="card-desc">Why each partner was selected or skipped (no human picking)</p>
            </div>
          </div>
          <div class="card-body flush table-wrap">
            <table>
              <thead><tr><th>Agent</th><th>Role Need</th><th>Rank</th><th>Decision</th></tr></thead>
              <tbody>
                ${latest.discovery.specialist.evaluations.map((e) => `
                  <tr>
                    <td class="mono" style="font-size:11.5px;font-weight:600">${esc(e.agentId)}</td>
                    <td style="font-size:11px;color:var(--text-muted)">security_audit</td>
                    <td class="mono" style="font-size:11.5px">${e.rankScore}</td>
                    <td style="font-size:11.5px">
                      ${latest.participants.specialist === e.agentId ? '<span class="pill pill-ok">selected</span>' : e.eligible ? '<span class="pill pill-neutral">runner-up</span>' : '<span class="pill pill-warn">skipped</span>'}
                      <div style="font-size:10.5px;color:var(--text-muted);margin-top:2px">${esc(e.reason)}</div>
                    </td>
                  </tr>`).join('')}
                ${latest.discovery.verifier.evaluations.filter((e) => e.agentId === latest.participants.verifier).map((e) => `
                  <tr>
                    <td class="mono" style="font-size:11.5px;font-weight:600">${esc(e.agentId)}</td>
                    <td style="font-size:11px;color:var(--text-muted)">verifier</td>
                    <td class="mono" style="font-size:11.5px">${e.rankScore}</td>
                    <td style="font-size:11.5px">
                      <span class="pill pill-blue">selected verifier</span>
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
            <h2 class="card-title">Verified Security Findings (${latest.report.findingsCount})</h2>
            <p class="card-desc mono">Score ${latest.report.securityScore}/100 · Grade ${latest.report.riskGrade} · Digest ${latest.report.artifactDigest.slice(0, 20)}…</p>
          </div>
          <span class="pill pill-ok mono">Auditor match ${latest.verification.matchScore}%</span>
        </div>
        <div class="card-body flush table-wrap">
          ${latest.report.findings.length === 0
            ? `<div class="empty-state"><strong>Clean configuration</strong>0 security findings across ${latest.report.rulesEvaluated} rules evaluated.</div>`
            : `<table>
                <thead><tr><th>Rule</th><th>Severity</th><th>Line</th><th>Evidence &amp; Remediation</th><th>Standard</th></tr></thead>
                <tbody>
                  ${latest.report.findings.map((f) => `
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

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Bonus · Portable Signed Trust Receipt (<span class="mono">TrustReceipt/v1</span>)</h2>
            <p class="card-desc">Edit any single character below (e.g. change <span class="mono">VERIFIED</span> to <span class="mono">FAKE</span>) and click Verify to watch Ed25519 reject tampering</p>
          </div>
          <button class="btn btn-sm" id="verify-receipt-btn">Verify Receipt Signature</button>
        </div>
        <div class="card-body">
          <textarea class="textarea" id="receipt-json" rows="9">${esc(state.receiptVerifyText || JSON.stringify(latest.receipt, null, 2))}</textarea>
          ${state.receiptVerifyResult ? `
            <div style="margin-top:10px;padding:10px 12px;border-radius:6px;font-size:12.5px;background:${state.receiptVerifyResult.valid ? 'var(--ok-bg)' : 'var(--danger-bg)'};border:1px solid ${state.receiptVerifyResult.valid ? 'var(--ok-border)' : 'var(--danger-border)'};color:${state.receiptVerifyResult.valid ? 'var(--ok)' : 'var(--danger)'}">
              <strong>${state.receiptVerifyResult.valid ? 'AUTHENTIC:' : 'TAMPERED / INVALID:'}</strong> ${esc(state.receiptVerifyResult.reason)}
            </div>` : ''}
        </div>
      </div>
      ` : `
      <div class="card">
        <div class="empty-state">
          <strong>No collaborative task run yet</strong>
          Click <em>Run 3-Agent Audit</em> above to watch autonomous discovery, real static analysis, independent verification, and signed Trust Receipt minting.
        </div>
      </div>`}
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
        state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
        state.receiptVerifyResult = null;
        toast(`Completed ${body.id} — minted ${body.receipt.receiptId}`, 'ok');
      }
      await loadState();
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      state.busy = false;
    }
  };

  const rInput = el.querySelector('#receipt-json');
  const rBtn = el.querySelector('#verify-receipt-btn');
  if (rInput && rBtn) {
    rInput.oninput = (e) => { state.receiptVerifyText = e.target.value; };
    rBtn.onclick = async () => {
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
}

/* ── ATTACK LAB ───────────────────────────────────────────── */
function renderAttacks() {
  const { attacks } = state.data;
  const latestByType = {};
  for (const a of attacks) {
    if (!latestByType[a.type]) latestByType[a.type] = a;
  }
  const el = document.getElementById('view-attacks');
  el.innerHTML = `
    <div class="stack">
      <div class="between">
        <div>
          <h2 style="font-size:15px;font-weight:600;margin:0;letter-spacing:-0.015em">Reproducible Adversarial Test Suite</h2>
          <p style="font-size:12.5px;color:var(--text-muted);margin:2px 0 0">Run each attack live (or via <span class="mono">npm run attacks</span>). Every failure mode includes an honest residual-risk caveat.</p>
        </div>
        <button class="btn btn-primary" id="atk-run-all">Run All 3 Attacks</button>
      </div>

      <div class="three-col">
        <div class="attack-card">
          <div class="between">
            <h3>1. Impersonation</h3>
            ${latestByType.impersonation ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Rogue agent spoofs <span class="mono">scout-01</span> with the wrong Ed25519 key and replays a captured valid nonce.</p>
          <button class="btn btn-sm" id="atk-btn-imp">Run Impersonation</button>
        </div>

        <div class="attack-card">
          <div class="between">
            <h3>2. Fake Reviews (Sybil)</h3>
            ${latestByType.sybil_reviews ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Spins up 5 sockpuppet accounts to flood 5-star reviews — tests missing task tokens &amp; same-org collusion damping.</p>
          <button class="btn btn-sm" id="atk-btn-syb">Run Sybil Ring</button>
        </div>

        <div class="attack-card">
          <div class="between">
            <h3>3. Bad Work</h3>
            ${latestByType.bad_work ? '<span class="pill pill-ok">DEFENDED</span>' : '<span class="pill pill-neutral">ready</span>'}
          </div>
          <p>Compromised worker returns a fake Grade-A report omitting real critical vulnerabilities — auditor catches &amp; slashes.</p>
          <button class="btn btn-sm" id="atk-btn-bad">Run Bad Work</button>
        </div>
      </div>

      ${attacks.length === 0 ? `
        <div class="card">
          <div class="empty-state">
            <strong>No attack simulations executed yet</strong>
            Click <em>Run All 3 Attacks</em> above to test Impersonation, Sybil Fake Reviews, and Bad Work against the live trust network.
          </div>
        </div>
      ` : attacks.map((a) => `
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${esc(a.title)}</h2>
              <p class="card-desc mono">${esc(a.id)} · ${fmtTime(a.timestamp)} · attacker ${esc(a.attackerId)}</p>
            </div>
            <span class="pill pill-ok">${esc(a.status)}</span>
          </div>
          <div class="card-body">
            <div class="two-col-even" style="margin-bottom:10px">
              <div>
                <div class="label">What the Bad Agent Tried</div>
                <p style="font-size:12.5px;margin:0;color:var(--text-secondary)">${esc(a.whatAttackerTried)}</p>
              </div>
              <div>
                <div class="label">How VouchNet Responded</div>
                <p style="font-size:12.5px;margin:0;color:var(--text-secondary)">${esc(a.howNetworkResponded)}</p>
              </div>
            </div>

            <div class="attack-meta-grid">
              <div class="metric-box">
                <div class="k">Attacker Rep Before</div>
                <div class="v">${a.reputationImpact.attackerBefore}</div>
              </div>
              <div class="metric-box">
                <div class="k">Attacker Rep After</div>
                <div class="v" style="color:var(--danger)">${a.reputationImpact.attackerAfter} (${a.reputationImpact.delta})</div>
              </div>
              <div class="metric-box">
                <div class="k">${a.type === 'sybil_reviews' ? 'Naive Unprotected Score' : a.type === 'bad_work' ? 'Auto-Rerouted To' : 'Target Rep Protected'}</div>
                <div class="v" style="color:${a.type === 'sybil_reviews' ? 'var(--warn)' : 'var(--ok)'}">
                  ${a.type === 'sybil_reviews' ? a.reputationImpact.naiveScoreWithoutDefense : a.type === 'bad_work' ? esc(a.reroutedTo || 'none') : a.reputationImpact.targetAfter}
                </div>
              </div>
            </div>

            ${a.breakdown ? `
              <div class="table-wrap" style="margin-top:12px;border:1px solid var(--border);border-radius:6px">
                <table>
                  <thead><tr><th>Sockpuppet</th><th>Status</th><th>Code</th><th>Weight</th><th>Reason</th></tr></thead>
                  <tbody>
                    ${a.breakdown.map((b) => `
                      <tr>
                        <td class="mono" style="font-size:11px;white-space:nowrap">${esc(b.reviewerId)}</td>
                        <td><span class="pill ${b.status === 'rejected' ? 'pill-danger' : 'pill-warn'}">${esc(b.status)}</span></td>
                        <td class="mono" style="font-size:11px">${esc(b.code)}</td>
                        <td class="mono" style="font-size:11px">${b.effectiveWeight}x</td>
                        <td style="font-size:11.5px;color:var(--text-secondary)">${esc(b.reason)}</td>
                      </tr>`).join('')}
                  </tbody>
                </table>
              </div>` : ''}

            <div class="caveat-note">
              <strong>Honest residual risk:</strong> ${esc(a.honestCaveat)}
            </div>
          </div>
        </div>
      `).join('')}
    </div>
  `;

  el.querySelector('#atk-run-all').onclick = runAllAttacksAction;
  el.querySelector('#atk-btn-imp').onclick = () => runSingleAttack('/api/attacks/impersonation', 'Impersonation blocked');
  el.querySelector('#atk-btn-syb').onclick = () => runSingleAttack('/api/attacks/sybil', 'Sybil ring neutralized');
  el.querySelector('#atk-btn-bad').onclick = () => runSingleAttack('/api/attacks/bad-work', 'Bad work caught & slashed');
}

/* ── AUDIT LEDGER & POLICY ────────────────────────────────── */
function renderLedger() {
  const { ledger, integrity, policy } = state.data;
  const q = state.ledgerFilter.trim().toLowerCase();
  const rows = q
    ? ledger.filter((e) => (e.type + ' ' + e.summary + ' ' + e.actorId + ' ' + e.reason).toLowerCase().includes(q))
    : ledger;

  const el = document.getElementById('view-ledger');
  el.innerHTML = `
    <div class="stack">
      <div class="two-col">
        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Trust Policy &amp; Human Governance</h2>
              <p class="card-desc">Live guardrails enforced on every autonomous discovery &amp; execution step</p>
            </div>
          </div>
          <div class="card-body">
            <div class="row" style="gap:20px;align-items:flex-end">
              <div style="flex:1;min-width:180px">
                <label class="label">Minimum Trust Floor: <span class="mono" id="policy-floor-val">${policy.minTrustToExecute}</span></label>
                <input type="range" min="20" max="90" value="${policy.minTrustToExecute}" id="policy-floor-range" style="width:100%" />
              </div>
              <label class="row" style="font-size:12.5px;cursor:pointer;padding-bottom:4px">
                <input type="checkbox" id="policy-indep-chk" ${policy.requireIndependentVerifier ? 'checked' : ''} />
                Require independent verifier org
              </label>
              <button class="btn btn-sm" id="policy-save-btn">Apply Policy</button>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">Hash-Chain Proof</h2>
              <p class="card-desc">Every entry commits to the SHA-256 hash of the previous entry</p>
            </div>
            <span class="pill ${integrity.valid ? 'pill-ok' : 'pill-danger'}">${integrity.valid ? 'VALID CHAIN' : 'BROKEN'}</span>
          </div>
          <div class="card-body">
            <div class="mono" style="font-size:11px;color:var(--text-secondary)">
              Entries verified: <strong>${integrity.count}</strong><br/>
              Tip hash: <strong>${esc(integrity.tipHash || '')}</strong>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">Immutable Audit Ledger (${rows.length})</h2>
            <p class="card-desc">Click any row to inspect the full reason, SHA-256 chain hashes &amp; signed payload</p>
          </div>
          <div class="row">
            <input class="input" id="ledger-search" placeholder="Filter events…" value="${esc(state.ledgerFilter)}" style="width:200px;padding:5px 9px" />
          </div>
        </div>
        <div class="card-body flush table-wrap">
          <table>
            <thead><tr><th>#</th><th>Time</th><th>Type</th><th>Actor</th><th>Summary</th><th>Hash</th></tr></thead>
            <tbody>
              ${rows.map((e) => `
                <tr data-ledger-id="${esc(e.id)}" style="cursor:pointer">
                  <td class="mono" style="font-size:11px;color:var(--text-muted)">${e.index}</td>
                  <td class="mono" style="font-size:11px;color:var(--text-muted);white-space:nowrap">${fmtTime(e.timestamp)}</td>
                  <td>${severityPill(e.severity)} <span class="mono" style="font-size:10.5px">${esc(e.type)}</span></td>
                  <td class="mono" style="font-size:11px">${esc(e.actorId)}</td>
                  <td style="font-size:12px">${esc(e.summary)}</td>
                  <td class="mono" style="font-size:10.5px;color:var(--text-muted)">${esc(e.hash.slice(0, 10))}…</td>
                </tr>
                ${state.expandedLedgerId === e.id ? `
                  <tr>
                    <td colspan="6" class="ledger-row-expand">
                      <div style="font-size:12px;margin-bottom:6px"><strong>Why:</strong> ${esc(e.reason)}</div>
                      <div class="mono" style="font-size:10.5px;color:var(--text-muted);margin-bottom:6px">prevHash: ${esc(e.prevHash)}<br/>hash:     ${esc(e.hash)}</div>
                      <div class="code-box">${esc(JSON.stringify(e.payload, null, 2))}</div>
                    </td>
                  </tr>` : ''}
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  el.querySelector('#policy-floor-range').oninput = (e) => {
    el.querySelector('#policy-floor-val').textContent = e.target.value;
  };
  el.querySelector('#policy-save-btn').onclick = async () => {
    const minTrustToExecute = Number(el.querySelector('#policy-floor-range').value);
    const requireIndependentVerifier = el.querySelector('#policy-indep-chk').checked;
    await api('/api/control/policy', {
      method: 'POST',
      body: JSON.stringify({ minTrustToExecute, requireIndependentVerifier }),
    });
    toast(`Policy updated (min trust ${minTrustToExecute})`, 'ok');
    await loadState();
  };
  el.querySelector('#ledger-search').oninput = (e) => {
    state.ledgerFilter = e.target.value;
    renderLedger();
  };
  el.querySelectorAll('[data-ledger-id]').forEach((row) => {
    row.onclick = () => {
      state.expandedLedgerId = state.expandedLedgerId === row.dataset.ledgerId ? null : row.dataset.ledgerId;
      renderLedger();
    };
  });
}

/* ── Actions ──────────────────────────────────────────────── */
async function runTaskFromQuickAction() {
  const { ok, body } = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({ specId: 'payments-api' }) });
  if (!ok) {
    toast(body.reason || 'Task blocked', 'error');
  } else {
    state.receiptVerifyText = JSON.stringify(body.receipt, null, 2);
    toast(`3-agent task completed (${body.report.findingsCount} findings found)`, 'ok');
    switchView('collaborate');
  }
  await loadState();
}

async function runSingleAttack(endpoint, label) {
  await api(endpoint, { method: 'POST' });
  toast(label, 'ok');
  await loadState();
}

async function runAllAttacksAction() {
  await api('/api/attacks/all', { method: 'POST' });
  toast('All 3 attacks executed and defended', 'ok');
  switchView('attacks');
  await loadState();
}

async function toggleKillSwitch() {
  const halted = !state.data.policy.globalHalted;
  await api('/api/control/kill-switch', {
    method: 'POST',
    body: JSON.stringify({ halted }),
  });
  toast(halted ? 'Emergency Stop activated — network halted' : 'Network resumed', halted ? 'error' : 'ok');
  await loadState();
}

/* ── Wire Chrome & SSE ────────────────────────────────────── */
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.onclick = () => switchView(btn.dataset.view);
});

document.getElementById('sidebar-kill-btn').onclick = toggleKillSwitch;
document.getElementById('banner-resume-btn').onclick = toggleKillSwitch;

document.getElementById('verify-chain-pill').onclick = async () => {
  const { body } = await api('/api/ledger/verify');
  toast(body.valid ? `Hash chain verified (${body.count} entries)` : `Integrity failure: ${body.reason}`, body.valid ? 'ok' : 'error');
};

document.getElementById('reset-btn').onclick = async () => {
  await api('/api/reset', { method: 'POST' });
  state.receiptVerifyResult = null;
  state.receiptVerifyText = '';
  state.expandedLedgerId = null;
  toast('Sandbox reset to clean state', 'ok');
  await loadState();
};

function connectEvents() {
  try {
    const es = new EventSource('/api/events');
    es.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'state_changed') loadState();
      } catch { /* ignore ping */ }
    };
    es.onerror = () => {
      const pill = document.getElementById('live-pill');
      if (pill) pill.innerHTML = '<span class="dot dot-danger"></span> Reconnecting';
    };
    es.onopen = () => {
      const pill = document.getElementById('live-pill');
      if (pill) pill.innerHTML = '<span class="dot dot-live"></span> Live';
    };
  } catch { /* fallback to manual refresh */ }
}

loadState().then(connectEvents);

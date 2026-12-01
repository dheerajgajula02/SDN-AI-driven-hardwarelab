'use strict';
/* Autopilot page — mirrors ai.js: populates the shared sidebar shell (so it is
   seamless with the rest of the UI) and renders the control panel into #page.
   CSP-safe: external file, no inline handlers. */
const config = JSON.parse(document.getElementById('app-config').textContent);
const $ = id => document.getElementById(id);
const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const badge = (t, c = '') => `<span class="badge ${c}">${esc(t)}</span>`;
const fmtTime = t => {
  if (!t) return '—';
  const d = new Date(t * 1000);
  const p = n => String(n).padStart(2, '0');
  const MON = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
  let h = d.getHours(); const ampm = h < 12 ? 'AM' : 'PM'; h = h % 12 || 12;
  const clock = `${MON[d.getMonth()]} ${d.getDate()}, ${h}:${p(d.getMinutes())}:${p(d.getSeconds())} ${ampm}`;
  const a = Math.max(0, Math.round(Date.now() / 1000 - t));
  const rel = a < 60 ? a + 's ago' : a < 3600 ? Math.round(a / 60) + 'm ago' : Math.round(a / 3600) + 'h ago';
  return `${clock}<span class="subcell">${rel}</span>`;
};
let data = null, busy = false, lastError = '';

async function api(path, values) {
  const opt = values ? { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRF-Token': config.csrf }, body: new URLSearchParams(values) } : {};
  const r = await fetch(path, opt);
  if (r.status === 401) { location.href = '/login'; throw Error('Sign in to continue'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(j.error || 'Request failed');
  return j;
}

async function act(values) {
  if (busy) return;
  busy = true;
  try { await api('/api/autopilot/control', values); lastError = ''; await load(); }
  catch (e) { lastError = e.message; draw(); }
  finally { busy = false; }
}

async function load() {
  try {
    data = await api('/api/autopilot/state');
    lastError = '';
    $('connection-status').innerHTML = '<span class="status-dot"></span> Autopilot live';
  } catch (e) {
    lastError = e.message;
    $('connection-status').innerHTML = '<span class="status-dot bad"></span> Unavailable';
  }
  draw();
}

const SEV = { critical: 'red', warning: 'amber', info: '' };
const STATUS_COLOR = { pending_approval: 'amber', applied: 'green', dry_run: 'blue', gate_only: 'blue', failed: 'red', rejected: '', skipped: '' };

function toggleRow(id, on, title, desc) {
  return `<div class="override-row"><label class="switch"><input id="${id}" type="checkbox" role="switch" ${on ? 'checked' : ''}><span class="switch-track"></span></label><div><strong>${esc(title)}</strong><p>${desc}</p></div></div>`;
}

function draw() {
  if (!data) { $('page').innerHTML = `<div class="loading-state">${esc(lastError || 'Loading autopilot…')}</div>`; return; }
  const s = data.settings;
  const rows = (data.proposals || []).map(r => {
    const c = r.candidate || {};
    const resp = c.kind === 'advisory' ? 'Alert only' : (c.name || '—');
    const extra = c.vendor_limit || c.note || '';
    const ai = c.ai || {};
    const aiLine = ai.decided_by === 'ai'
      ? `AI chose <strong>${esc(ai.choice)}</strong>${ai.confidence != null ? ' · confidence ' + esc((ai.confidence * 100).toFixed(0)) + '%' : ''}${ai.model ? ' · ' + esc(ai.model) : ''}`
      : (ai.decided_by ? 'decided by code mapping' : '');
    const actions = r.status === 'pending_approval'
      ? `<button class="button small primary" data-decision="approve" data-id="${esc(r.id)}">Approve</button> <button class="button small" data-decision="reject" data-id="${esc(r.id)}">Reject</button>`
      : '';
    return `<tr><td class="cell-wrap">${fmtTime(r.created)}</td><td>${esc(r.threat)}</td><td>${badge(r.severity || '—', SEV[r.severity] || '')}</td><td>${esc(r.device || '—')}</td><td class="cell-wrap">${esc(resp)}${aiLine ? `<span class="subcell">${aiLine}</span>` : ''}${extra ? `<span class="subcell">${esc(extra)}</span>` : ''}</td><td>${badge((r.status || '').replace(/_/g, ' '), STATUS_COLOR[r.status] || '')}</td><td>${actions}</td></tr>`;
  }).join('') || '<tr><td colspan="7" class="muted">No detections yet. Enable the loop and inject demo threats, or introduce a real one.</td></tr>';

  $('page').innerHTML = `<div class="page-heading"><div><h1>Autopilot</h1><p>Closed-loop threat detection &amp; response for the physical SDN lab.</p></div><div class="heading-actions">${badge(s.allow_hardware ? 'HARDWARE WRITES' : 'DRY-RUN / GATE', s.allow_hardware ? 'amber' : 'blue')}${badge(s.mode === 'hitl' ? 'HUMAN IN THE LOOP' : 'AUTONOMOUS', s.mode === 'hitl' ? 'blue' : 'amber')}${badge(s.enabled ? 'LOOP ON' : 'LOOP OFF', s.enabled ? 'green' : '')}${s.killed ? badge('KILLED', 'red') : ''}${data.loop ? badge('CYCLES ' + data.loop.iterations + '/' + (data.loop.max_iterations == null ? '\u221e' : data.loop.max_iterations), data.loop.running === false ? 'red' : 'blue') : ''}</div></div>
  ${lastError ? `<div class="inline-error" role="alert">${esc(lastError)}</div>` : ''}
  <section class="panel"><div class="panel-header"><div><h2>Response mode</h2><p class="panel-subtitle">How the loop responds to detected threats.</p></div><div class="panel-header-right"><button class="button small" id="ap-demo">Inject demo threats</button><button class="button small" id="ap-kill">Kill switch</button></div></div>
  ${toggleRow('ap-enabled', s.enabled, 'Loop enabled', 'The background loop detects and responds only while this is on.')}
  ${toggleRow('ap-hitl', s.mode === 'hitl', 'Human in the loop', 'On: every response waits for your approval below. Off: autonomous.')}
  ${toggleRow('ap-hw', s.allow_hardware, 'Allow hardware writes', 'Off: dry-run plans only. On: real flow changes — still gated by the b4-gate and read-back.')}
  <div class="rules-note"><small class="muted">Rate limit: ${esc(data.applied_last_hour)} of ${esc(s.max_per_hour)} auto-changes used this hour · each threat re-proposed at most once per ${esc(s.cooldown_s)}s.</small></div></section>
  <section class="panel section-gap"><div class="panel-header"><div><h2>Detections &amp; responses</h2><p class="panel-subtitle">Live from the collector snapshot. Approve/Reject appears for pending proposals.</p></div></div><div class="table-wrap"><table><thead><tr><th>Found</th><th>Threat</th><th>Severity</th><th>Device</th><th>Response</th><th>Status</th><th></th></tr></thead><tbody>${rows}</tbody></table></div></section>`;

  $('ap-enabled').addEventListener('change', e => act({ op: 'enabled', value: e.target.checked }));
  $('ap-hitl').addEventListener('change', e => act({ op: 'mode', value: e.target.checked ? 'hitl' : 'auto' }));
  $('ap-hw').addEventListener('change', e => {
    if (e.target.checked && !window.confirm('Allow REAL hardware writes? Each change still goes through the b4-gate + read-back.')) { e.target.checked = false; return; }
    act({ op: 'hardware', value: e.target.checked });
  });
  $('ap-demo').addEventListener('click', () => act({ op: 'tick', demo: true }));
  $('ap-kill').addEventListener('click', () => act({ op: 'kill', value: true }));
  document.querySelectorAll('[data-decision]').forEach(b => b.addEventListener('click', () => act({ op: 'decision', value: b.dataset.decision, id: b.dataset.id })));
}

/* ---- shared sidebar shell (mirrors ai.js) ---- */
$('username').textContent = config.username;
$('breadcrumb').textContent = 'Autopilot';
$('workspace-tag').textContent = config.workspace === 'hub' ? 'SDN Lab · AI operations' : 'AI operations';
$('footer-workspace').textContent = 'Closed-loop threat response';
$('primary-nav').innerHTML = config.workspace === 'hub'
  ? '<p class="nav-label">NETWORK</p><a class="nav-link" href="/#/trace">Trace explorer</a><a class="nav-link" href="/#/topology">Live topology</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">SERVICES</p><a class="nav-link" href="/#/dhcp">DHCP</a><a class="nav-link" href="/#/dns">DNS filter</a><p class="nav-label">MONITORING</p><a class="nav-link" href="/#/events">Port events</a><a class="nav-link" href="/monitoring/">Dashboards</a><p class="nav-label">AI &amp; DEVOPS</p><a class="nav-link" href="/ai">AI actions</a><a class="nav-link" href="/analyst">AI Analyst</a><a class="nav-link active" href="/autopilot">Autopilot</a><a class="nav-link" href="/#/pipeline">DevOps pipeline</a><a class="nav-link" href="/#/ask">Ask for a change</a><a class="nav-link" href="/#/changes">Change history</a><a class="nav-link" href="/#/logs">Logs</a>'
  : '<p class="nav-label">NETWORK</p><a class="nav-link" href="/">Trace explorer</a><a class="nav-link" href="/#/inventory">NSOT inventory</a><p class="nav-label">AI OPERATIONS</p><a class="nav-link" href="/ai">AI actions</a><a class="nav-link" href="/analyst">AI Analyst</a><a class="nav-link active" href="/autopilot">Autopilot</a>';
$('workspace-links').innerHTML = Object.entries(config.workspaces).map(([k, v]) => `<a class="nav-link" href="https://${esc(v.host)}">${esc(v.name)}</a>`).join('');
if (config.workspace === 'hub') document.querySelector('.team-nav').hidden = true;
$('logout').addEventListener('click', async () => { await fetch('/logout', { method: 'POST', headers: { 'X-CSRF-Token': config.csrf } }); location.href = '/login'; });
$('refresh').addEventListener('click', () => load());
$('menu-button').addEventListener('click', () => $('sidebar').classList.toggle('open'));

load();
setInterval(() => { if (!busy) load(); }, 2500);

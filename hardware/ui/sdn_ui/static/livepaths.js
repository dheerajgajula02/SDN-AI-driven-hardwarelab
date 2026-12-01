// Live-path layer for the Live topology page (#/topology).
// Additive only: it draws its own group into the existing topology picture and its own strip above it, from
// GET /api/paths (the gateway app's current path per host + packets each host sent through its own switch).
// It never changes app.js state, the existing drawing, its refresh timer or any other page.
(() => {
  'use strict';
  const NS = 'http://www.w3.org/2000/svg';
  // Same node centres as renderGraph() in app.js.
  const POS = {host1: [100, 235], host2: [545, 405], ovs1: [300, 235], arista1: [490, 100], hp1: [745, 100],
               ovs2: [745, 330], arista2: [970, 330], internet_router: [1190, 330], wan: [1190, 100]};
  const COLORS = ['#4fd1c5', '#f472b6', '#c4a5ff', '#f6c177'];
  const OFFSETS = [[-6, -6], [6, 6], [-6, 6], [6, -6]];
  const POLL_MS = 1000;
  const ACTIVE_PPS = 0.5;
  const reduceMotion = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;

  let inventory = null;   // {hosts: [{name, ip}], router}
  let latest = null;      // last /api/paths answer used for rates
  let rates = {};         // ip -> packets per second (null = counter unreadable)
  let failures = 0;
  let drawnKey = '';
  let busy = false;
  let stripShown = {el: null, html: ''};

  const onTopology = () => location.hash.replace(/^#\/?/, '').split('?')[0] === 'topology';
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const clock = at => new Date(at * 1000).toLocaleTimeString([], {hour12: false});
  const el = (name, attrs = {}) => { const e = document.createElementNS(NS, name); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v)); return e; };

  async function loadInventory() {
    const r = await fetch('/api/inventory', {headers: {Accept: 'application/json'}, cache: 'no-store'});
    if (!r.ok) throw new Error('inventory ' + r.status);
    const inv = await r.json();
    const hosts = Object.entries(inv.hosts || {}).filter(([, h]) => h && h.ip).map(([name, h]) => ({name, ip: h.ip}))
      .sort((a, b) => a.name.localeCompare(b.name));
    inventory = {hosts, router: (inv.router && inv.router.name) || 'internet_router'};
  }

  async function poll() {
    if (busy || !onTopology() || document.hidden) return;
    busy = true;
    try {
      if (!inventory) await loadInventory();
      const r = await fetch('/api/paths', {headers: {Accept: 'application/json'}, cache: 'no-store'});
      if (r.status === 401) return;  // app.js sends the browser to the sign-in page
      if (!r.ok) throw new Error('paths ' + r.status);
      const next = await r.json();
      if (!latest || next.at - latest.at > 0.2) {
        for (const [ip, n] of Object.entries(next.packets || {})) {
          const before = latest && latest.packets ? latest.packets[ip] : undefined;
          const dt = latest ? next.at - latest.at : 0;
          if (typeof n !== 'number') rates[ip] = null;
          // A reroute replaces the rules, so their counters restart at 0.
          else if (typeof before === 'number' && dt > 0) rates[ip] = (n >= before ? n - before : n) / dt;
        }
        latest = next;
      }
      failures = 0;
    } catch (error) {
      failures += 1;
    } finally {
      busy = false;
    }
    draw();
  }

  function hostViews() {
    if (!inventory || !latest) return [];
    return inventory.hosts.map((h, i) => {
      const path = latest.paths ? latest.paths[h.ip] : undefined;
      const rate = rates[h.ip];
      const switches = path ? path.switches || [] : [];
      const names = POS[h.name] ? [h.name, ...switches, inventory.router, 'wan'] : [];
      const points = names.every(n => POS[n]) ? names.map(n => POS[n]) : [];
      return {name: h.name, ip: h.ip, index: i % COLORS.length, path, switches, rate,
              active: typeof rate === 'number' && rate >= ACTIVE_PPS, standby: !!(path && path.uses_standby_link),
              points: path ? points : []};
    }).filter(v => latest.paths && v.ip in latest.paths);
  }

  function drawLayer(svg, views) {
    let layer = svg.querySelector('#live-path-layer');
    if (!layer) {
      layer = el('g', {id: 'live-path-layer', 'pointer-events': 'none'});
      svg.insertBefore(layer, svg.querySelector('g.node'));  // above the links, under the device boxes
      drawnKey = '';
    }
    const stale = failures >= 3;
    const key = JSON.stringify([stale, views.map(v => [v.name, v.points, v.active])]);
    if (key === drawnKey) return;
    drawnKey = key;
    layer.replaceChildren();
    if (stale) return;
    for (const v of views) {
      if (v.points.length < 2) continue;
      const [dx, dy] = OFFSETS[v.index];
      const pts = v.points.map(([x, y]) => [x + dx, y + dy]);
      const d = 'M' + pts.map(p => p.join(' ')).join(' L');
      const color = COLORS[v.index];
      const group = el('g', {class: 'lp-route'});
      group.appendChild(el('path', {d, fill: 'none', stroke: color, 'stroke-width': 10, 'stroke-opacity': v.active ? 0.16 : 0,
                                    'stroke-linejoin': 'round', 'stroke-linecap': 'round'}));
      const line = el('path', {d, fill: 'none', stroke: color, 'stroke-width': 3, 'stroke-opacity': v.active ? 1 : 0.45,
                               'stroke-dasharray': v.active ? '10 6' : '2 7', 'stroke-linejoin': 'round', 'stroke-linecap': 'round'});
      if (v.active && !reduceMotion) line.appendChild(el('animate', {attributeName: 'stroke-dashoffset', from: 0, to: -32, dur: '0.9s', repeatCount: 'indefinite'}));
      group.appendChild(line);
      if (v.active && !reduceMotion) {
        let length = 0;
        for (let i = 1; i < pts.length; i += 1) length += Math.hypot(pts[i][0] - pts[i - 1][0], pts[i][1] - pts[i - 1][1]);
        const dot = el('circle', {r: 5, fill: color, stroke: '#0a0b0d', 'stroke-width': 2});
        dot.appendChild(el('animateMotion', {path: d, dur: (length / 260).toFixed(2) + 's', repeatCount: 'indefinite'}));
        group.appendChild(dot);
      }
      layer.appendChild(group);
    }
  }

  function stripHTML(views) {
    const stale = failures >= 3;
    const meta = stale ? 'Live paths unavailable · retrying every second'
      : latest ? `The gateway app's path for each host · updated ${clock(latest.at)} · every 1 s` : 'Reading live paths…';
    const rows = views.map(v => {
      const route = v.path ? [v.name, ...v.switches, 'router', 'Internet'].map(esc).join(' → ') : 'No path: traffic dropped until a link returns';
      const badge = !v.path ? '<span class="badge red">NO PATH</span>'
        : v.standby ? '<span class="badge amber">STANDBY LINK</span>' : '<span class="badge green">PRIMARY</span>';
      const rate = v.rate === null ? '<span class="lp-rate">counter unreadable</span>'
        : typeof v.rate !== 'number' ? '<span class="lp-rate">measuring…</span>'
        : v.active ? `<span class="lp-rate on">sending · ${v.rate.toFixed(1)} pkt/s</span>` : '<span class="lp-rate">idle</span>';
      return `<div class="lp-row"><i class="lp-swatch lp-c${v.index}"></i><strong>${esc(v.name)}</strong><span class="lp-path">${route}</span>${badge}${rate}</div>`;
    }).join('');
    const names = Object.fromEntries((inventory ? inventory.hosts : []).map(h => [h.ip, h.name]));
    const log = (latest && latest.reroutes ? latest.reroutes : []).slice(-4).reverse().map(r => {
      const changes = (r.changes || []).map(c => {
        const who = esc(names[c.host] || c.host);
        if (!c.path) return `${who}: no path`;
        return `${who}: ${c.path.switches.map(esc).join(' → ')}${c.path.uses_standby_link ? ' (standby link)' : ''}`;
      }).join(' · ');
      return `<span>${esc(clock(r.at))} · ${esc(r.reason || 'path change')} · ${changes}</span>`;
    }).join('');
    return `<div class="lp-head"><span class="lp-title"><span class="lp-pulse${stale ? ' stale' : ''}"></span>Live paths</span><span class="lp-meta">${esc(meta)}</span></div>`
      + `<div class="lp-rows">${rows}</div>`
      + (log ? `<div class="lp-log"><span class="lp-log-title">Recent path changes</span>${log}</div>` : '');
  }

  function draw() {
    if (!onTopology()) return;
    const svg = document.getElementById('topology-svg');
    if (!svg) return;
    const views = hostViews();
    drawLayer(svg, views);
    const panel = svg.closest('.graph-panel');
    if (!panel) return;
    let strip = panel.querySelector('#live-path-strip');
    if (!strip) {
      strip = document.createElement('div');
      strip.id = 'live-path-strip';
      strip.className = 'lp-strip';
      const toolbar = panel.querySelector('.graph-toolbar');
      panel.insertBefore(strip, toolbar ? toolbar.nextSibling : panel.querySelector('.graph-scroll'));
    }
    const html = stripHTML(views);
    if (stripShown.el !== strip || stripShown.html !== html) { strip.innerHTML = html; stripShown = {el: strip, html}; }
  }

  // app.js redraws the page and the picture on its own timer; put the layer back as soon as that happens.
  function watch() {
    const page = document.getElementById('page');
    if (!page) return;
    new MutationObserver(() => {
      if (!onTopology()) return;
      const svg = document.getElementById('topology-svg');
      if (svg && (!svg.querySelector('#live-path-layer') || !svg.closest('.graph-panel')?.querySelector('#live-path-strip'))) draw();
    }).observe(page, {childList: true, subtree: true});
  }

  watch();
  window.addEventListener('hashchange', () => { drawnKey = ''; poll(); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
  setInterval(poll, POLL_MS);
  poll();
})();

/* DHCP unicast application page (Lab 9 Objective 4).
   Read-only. Polls /api/dhcp/status (proxied by server.py to Ryu's
   /walker/dhcp/status) and draws it with the shared UI styles.
   Active on the #/dhcp page. */
(function () {
  'use strict';
  var cfgEl = document.getElementById('app-config');
  var cfg = cfgEl ? JSON.parse(cfgEl.textContent) : {};
  if ((cfg.features || []).indexOf('dhcp') < 0) return;
  function active() {
    return location.hash.replace(/^#\/?/, '').split('?')[0] === 'dhcp';
  }

  var REFRESH_MS = 5000;
  var timer = null;
  var data = null;
  var lastError = '';

  function el(id) { return document.getElementById(id); }
  function esc(v) {
    return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function tag(text, color) { return '<span class="badge' + (color ? ' ' + color : '') + '">' + esc(text) + '</span>'; }
  function metric(label, value, caption) {
    return '<div class="metric"><div class="metric-label">' + esc(label) + '</div><div class="metric-value">' +
      esc(value) + '</div><div class="metric-caption">' + esc(caption) + '</div></div>';
  }
  function panel(title, subtitle, right, body) {
    return '<section class="panel section-gap"><div class="panel-header"><div><h2>' + esc(title) + '</h2>' +
      (subtitle ? '<p class="panel-subtitle">' + esc(subtitle) + '</p>' : '') + '</div>' + (right || '') +
      '</div>' + body + '</section>';
  }
  function table(headers, rows, empty) {
    if (!rows.length) return '<div class="empty-state"><h2>' + esc(empty) + '</h2></div>';
    return '<div class="table-wrap"><table><thead><tr>' + headers.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join('') +
      '</tr></thead><tbody>' + rows.join('') + '</tbody></table></div>';
  }
  function setStatus(ok, text) {
    var s = el('connection-status');
    if (s && active()) s.innerHTML = '<span class="status-dot' + (ok ? '' : ' bad') + '"></span> ' + esc(text);
  }

  function page() {
    var d = data;
    var head = '<div class="page-heading"><div><h1>DHCP unicast</h1><p>Host DHCP requests are caught at the edge switch, rewritten from broadcast to unicast (router MAC) and steered hop by hop to the Internet router. Replies are steered back to the client’s port.</p></div>' +
      '<div class="heading-actions">' + tag('OBJECTIVE 4', 'blue') + '</div></div>';
    if (!d) {
      return head + (lastError ? '<div class="inline-error">' + esc(lastError) + '</div>' : '<div class="loading-state">Loading DHCP status…</div>');
    }
    var st = d.stats || {};
    var drops = (st.dropped_no_path || 0) + (st.dropped_rogue_server || 0) + (st.dropped_unknown_client || 0);
    var r = d.router || {};
    var html = head + (lastError ? '<div class="inline-error">' + esc(lastError) + ' Showing the last good data.</div>' : '');
    html += '<div class="metrics">' +
      metric('Requests handled', st.requests || 0, 'client → router, every hop') +
      metric('Rewritten to unicast', st.rewritten_to_unicast || 0, 'at the edge switch only') +
      metric('Replies delivered', st.replies || 0, 'router → client, every hop') +
      metric('Dropped', drops, (st.dropped_rogue_server || 0) + ' rogue server · ' + (st.dropped_no_path || 0) + ' no path') +
      '</div>';

    html += '<section class="panel"><div class="panel-header"><div><h2>DHCP server</h2><p class="panel-subtitle">Read from the NSOT; every request is unicast to this MAC.</p></div>' + tag('INTERNET ROUTER', 'green') + '</div>' +
      '<div class="gateway-strip">' +
      '<div><span>Attached to</span><strong>' + esc(r.switch) + ' port ' + esc(r.port) + '</strong></div>' +
      '<div><span>Router MAC</span><strong>' + esc(r.mac) + '</strong></div>' +
      '<div><span>Router IP</span><strong>' + esc(r.ip) + '</strong></div>' +
      '<div><span>Connected switches</span><strong>' + esc((d.connected_switches || []).join(', ')) + '</strong></div>' +
      '</div></section>';

    var clients = Object.keys(d.clients || {}).map(function (mac) {
      var c = d.clients[mac];
      return '<tr><td class="mono">' + esc(mac) + '</td><td>' + esc(c.switch) + '</td><td class="mono">' + esc(c.port) + '</td><td class="mono">' +
        (c.ip ? esc(c.ip) : '<span class="faint">no lease yet</span>') + '</td><td class="mono">' + esc(c.last_seen) + '</td></tr>';
    });
    html += panel('Clients', 'Learned from DHCP requests on host ports.', tag(clients.length + ' CLIENTS'),
      table(['Client MAC', 'Switch', 'Port', 'Leased IP', 'Last request'], clients, 'No DHCP clients seen yet'));

    var ports = (d.edge_ports || []).map(function (p) {
      return '<tr><td>' + esc(p.switch) + '</td><td class="mono">' + esc(p.port) + '</td><td>' + (p.up ? tag('Up', 'green') : tag('Down', 'red')) + '</td></tr>';
    });
    html += panel('Host ports', 'Any OpenFlow port that is not a switch link or the router port.', '',
      table(['Switch', 'Port', 'State'], ports, 'No host ports in the NSOT'));

    var pk = (d.recent_packets || []).map(function (p) {
      var dst = p.rewritten_to_unicast
        ? '<span class="bad-text">' + esc(p.eth_dst_in) + '</span> → <span class="good">' + esc(p.eth_dst_out) + '</span>'
        : esc(p.eth_dst_out);
      var ok = String(p.result || '').indexOf('dropped') !== 0;
      return '<tr><td class="mono">' + esc(p.time) + '</td><td>' + esc(p.switch) + '</td><td class="mono">' + esc(p.in_port) +
        ' → ' + esc(p.out_port === null ? '—' : p.out_port) + '<span class="subcell">' + esc(p.in_role) + ' port in</span></td><td>' +
        tag(p.msg_type, p.msg_type === 'ACK' ? 'green' : '') + '</td><td class="mono">' + esc(p.client_mac) + '</td><td class="mono">' + dst +
        (p.rewritten_to_unicast ? '<span class="subcell">broadcast → unicast here</span>' : '') + '</td><td>' +
        (ok ? '<span class="good">' : '<span class="bad-text">') + esc(p.result) + '</span></td></tr>';
    });
    html += panel('Packet log', 'Newest first. One row per switch hop.', tag('AUTO REFRESH 5S'),
      table(['Time', 'Switch', 'In → out', 'Type', 'Client', 'Ethernet destination', 'Result'], pk, 'No DHCP packets yet. Run ipconfig /renew on a host.'));
    return html;
  }

  function draw() { var p = el('page'); if (p && active()) p.innerHTML = page(); }

  function refresh() {
    return fetch('/api/dhcp/status', { headers: { Accept: 'application/json' } }).then(function (res) {
      if (res.status === 401) { location.href = '/login'; throw new Error('Sign in to continue'); }
      return res.json().then(function (body) {
        if (!res.ok) throw new Error(body.error || 'The request could not be completed');
        return body;
      });
    }).then(function (body) {
      data = body; lastError = '';
      setStatus(true, 'DHCP app live');
    }).catch(function (err) {
      lastError = err.message || String(err);
      setStatus(false, 'DHCP app unreachable');
    }).then(draw);
  }

  window.dhcpRender = function () {
    draw();
    refresh();
    if (!timer) timer = setInterval(function () { if (!document.hidden && active()) refresh(); }, REFRESH_MS);
  };
})();

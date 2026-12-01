"""Autopilot web section: the operator control surface for the closed loop.

Self-contained stdlib HTTP server (no dependency on sdn-ui; additive, needs no
restart of the production UI). Serves the HITL/auto toggle, live status, the
detected-threat / proposal feed, approve/reject, the kill switch, and a demo
trigger. Reads/writes the same Store the CLI uses, so the two control surfaces
stay consistent. Bind to the NetBird address so it is reachable like the main UI.

  python3 -m sdn_autopilot.webui --bind 10.9.8.126 --port 8900
"""
import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .store import Store
from . import loop as L

PAGE = """<!doctype html><html><head><meta charset=utf-8>
<title>SDN Autopilot</title><meta name=viewport content="width=device-width,initial-scale=1">
<style>
:root{color-scheme:light dark}
body{font:14px/1.5 system-ui,sans-serif;margin:0;background:#0f1115;color:#e6e6e6}
header{padding:16px 24px;background:#161a22;border-bottom:1px solid #2a2f3a;display:flex;align-items:center;gap:16px}
h1{font-size:18px;margin:0}
.badge{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600}
.b-sim{background:#3a2d00;color:#ffd166}.b-hw{background:#3a0010;color:#ff6b81}
.b-hitl{background:#06283d;color:#7cc5ff}.b-auto{background:#2a1a3a;color:#c79bff}
main{padding:24px;max-width:1000px;margin:auto}
.card{background:#161a22;border:1px solid #2a2f3a;border-radius:10px;padding:16px 20px;margin-bottom:18px}
.row{display:flex;gap:24px;flex-wrap:wrap;align-items:center}
label.sw{display:flex;gap:8px;align-items:center;cursor:pointer}
button{background:#2563eb;color:#fff;border:0;border-radius:6px;padding:7px 12px;cursor:pointer;font-size:13px}
button.ghost{background:#2a2f3a}button.danger{background:#b91c1c}button.ok{background:#15803d}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #222733;vertical-align:top}
.sev-critical{color:#ff6b81;font-weight:600}.sev-warning{color:#ffd166}
.st{font-size:11px;padding:1px 7px;border-radius:999px;background:#222733}
.note{color:#8b93a7;font-size:12px}
</style></head><body>
<header><h1>SDN Autopilot</h1>
<span class=badge id=exec></span><span class=badge id=mode></span><span class=badge id=en></span>
<span style=flex:1></span><span class=note id=clock></span></header>
<main>
<div class=card><div class=row>
 <label class=sw><input type=checkbox id=enabled> Loop enabled</label>
 <label class=sw><input type=checkbox id=hitl> Human in the loop <span class=note>(off = autonomous)</span></label>
 <label class=sw><input type=checkbox id=hw> Allow hardware writes <span class=note>(gated by b4-gate)</span></label>
 <button class=danger id=kill>Kill switch</button>
 <button class=ghost id=demo>Inject demo threats (1 tick)</button>
</div><div class=note id=caps></div></div>
<div class=card><h3 style=margin-top:0>Detections &amp; responses</h3>
<table><thead><tr><th>Threat</th><th>Sev</th><th>Device</th><th>Response</th><th>Status</th><th></th></tr></thead>
<tbody id=rows></tbody></table></div>
</main>
<script>
const $=id=>document.getElementById(id);
async function post(p,b){await fetch(p,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});refresh();}
async function refresh(){
 const d=await (await fetch('/api/state')).json();const s=d.settings;
 $('exec').textContent=s.allow_hardware?'HARDWARE WRITES':'DRY-RUN / GATE';$('exec').className='badge '+(s.allow_hardware?'b-hw':'b-sim');
 $('mode').textContent=s.mode==='hitl'?'HUMAN IN THE LOOP':'AUTONOMOUS';$('mode').className='badge '+(s.mode==='hitl'?'b-hitl':'b-auto');
 $('en').textContent=s.enabled?'ENABLED':'DISABLED';$('en').className='badge '+(s.enabled?'b-hitl':'b-sim');
 $('enabled').checked=!!s.enabled;$('hitl').checked=s.mode==='hitl';$('hw').checked=!!s.allow_hardware;
 $('clock').textContent=(s.killed?'KILLED · ':'')+'applied last hour: '+d.applied_last_hour+'/'+s.max_per_hour;
 $('caps').textContent='cooldown '+s.cooldown_s+'s · revision '+s.revision;
 $('rows').innerHTML=d.proposals.map(r=>{const c=r.candidate||{};
  const resp=c.kind==='advisory'?'alert only':(c.name||'-');
  const act=r.status==='pending_approval'?
    `<button class=ok onclick="post('/api/decision',{id:'${r.id}',decision:'approve'})">Approve</button> `+
    `<button class=ghost onclick="post('/api/decision',{id:'${r.id}',decision:'reject'})">Reject</button>`:'';
  return `<tr><td>${r.threat}</td><td class=sev-${r.severity}>${r.severity||''}</td><td>${r.device||''}</td>`+
   `<td>${resp}<div class=note>${c.vendor_limit||c.note||''}</div></td><td><span class=st>${r.status}</span></td><td>${act}</td></tr>`;
 }).join('')||'<tr><td colspan=6 class=note>No detections yet. Toggle autonomous/HITL, then inject demo threats.</td></tr>';
}
$('enabled').onchange=e=>post('/api/config',{enabled:e.target.checked});
$('hitl').onchange=e=>post('/api/config',{mode:e.target.checked?'hitl':'auto'});
$('hw').onchange=e=>{if(e.target.checked&&!confirm('Allow REAL hardware writes? Each change still goes through b4-gate + read-back.')){e.target.checked=false;return;}post('/api/config',{allow_hardware:e.target.checked});};
$('kill').onclick=()=>post('/api/kill',{on:true});
$('demo').onclick=()=>post('/api/tick',{demo:true});
refresh();setInterval(refresh,2500);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    store = None

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype='application/json'):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get('Content-Length') or 0)
        return json.loads(self.rfile.read(n) or b'{}') if n else {}

    def do_GET(self):
        if self.path == '/' or self.path.startswith('/?'):
            return self._send(200, PAGE.encode(), 'text/html; charset=utf-8')
        if self.path == '/api/state':
            return self._send(200, self.store.overview())
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        try:
            b = self._body()
            if self.path == '/api/config':
                return self._send(200, self.store.configure('web', enabled=b.get('enabled'),
                                  mode=b.get('mode'), allow_hardware=b.get('allow_hardware')))
            if self.path == '/api/decision':
                return self._send(200, {'status': self.store.decide(b['id'], b['decision'], 'web')})
            if self.path == '/api/kill':
                self.store.kill(bool(b.get('on', True)))
                return self._send(200, self.store.settings())
            if self.path == '/api/tick':
                nsot = L.load_nsot()
                L.tick(self.store, nsot, None, {'demo': bool(b.get('demo')), 'gate_in_auto': False})
                return self._send(200, {'ok': True})
            self._send(404, {'error': 'not found'})
        except Exception as exc:
            self._send(400, {'error': '%s: %s' % (type(exc).__name__, exc)})


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument('--bind', default='127.0.0.1')
    p.add_argument('--port', type=int, default=8900)
    args = p.parse_args(argv)
    Handler.store = Store()
    srv = ThreadingHTTPServer((args.bind, args.port), Handler)
    print('autopilot web section on http://%s:%d' % (args.bind, args.port), flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()

"""HTTP-only lab block page, bound exclusively to the SDN data endpoint."""
import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import urllib.parse
import urllib.request


def render(domain, reason, verified):
    heading = 'This site is blocked' if verified else 'SDN DNS block page'
    return '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Site blocked · SDN Lab</title><style>
    :root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0d10;color:#e8ebf1;font:16px system-ui,sans-serif;padding:30px}.card{width:min(620px,100%);padding:42px;border:1px solid #303743;border-radius:18px;background:#13171d}.mark{width:54px;height:54px;display:grid;place-items:center;border-radius:14px;background:#372027;color:#ff8e9b;font-size:30px}small{display:block;color:#9ba6b6;letter-spacing:.13em;margin:24px 0 10px}h1{font-size:34px;letter-spacing:-.03em;margin:0 0 16px}.domain{font-family:monospace;color:#b7caff;overflow-wrap:anywhere}.reason{margin-top:24px;padding:18px;border:1px solid #343c49;border-radius:10px;line-height:1.6}footer{margin-top:26px;color:#9ba6b6;font-size:14px;line-height:1.6}</style></head><body><main class="card"><div class="mark" aria-hidden="true">⊘</div><small>SDN LAB · DNS POLICY</small><h1>HEADING</h1><p class="domain">DOMAIN</p><div class="reason">REASON</div><footer>The network controller checked this domain using the configured verdict service.<br>Contact your lab administrator if you believe this decision is incorrect.</footer></main></body></html>'''.replace('HEADING',html.escape(heading)).replace('DOMAIN',html.escape(domain)).replace('REASON',html.escape(reason))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        domain = self.headers.get('Host','').split(':',1)[0].lower().rstrip('.')
        # Explicit operator preview; the controller must still have an actual
        # blocked verdict before the page claims that a domain is blocked.
        preview = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('domain',[])
        if preview and domain in ['127.0.0.1','localhost','192.168.100.2']:
            domain = preview[0].lower().rstrip('.')
        if len(domain)>253 or not re.fullmatch(r'[a-z0-9._-]+',domain):
            domain = 'Unknown domain'
        verified = False
        reason = 'This endpoint displays domains redirected by the SDN DNS policy.'
        try:
            req = urllib.request.Request('http://10.200.0.70:8080/dj/dns/reason?'+urllib.parse.urlencode({'domain':domain}))
            with urllib.request.urlopen(req,timeout=2) as r:data=json.load(r)
            if data.get('blocked'):
                reason,verified = data['reason'],True
        except Exception:
            reason = 'The controller explanation is temporarily unavailable. This is the lab DNS block-page endpoint.'
        body = render(domain,reason,verified).encode()
        self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers();self.wfile.write(body)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--bind',default='192.168.100.2');parser.add_argument('--port',type=int,default=80)
    args=parser.parse_args();ThreadingHTTPServer((args.bind,args.port),Handler).serve_forever()

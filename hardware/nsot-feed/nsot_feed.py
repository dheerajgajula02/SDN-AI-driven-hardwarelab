#!/usr/bin/env python3
"""Read-only NSOT feed for the B4 gate (runs on controller .70, NetBird only).

Serves the exact NSOT file the production controller apps load
(/etc/sdn/nsot.json), re-read on every request, so the
virtual validation always uses the current source of truth.

  GET /nsot.json   the file, with X-NSOT-SHA256 / X-NSOT-Source / Last-Modified
  GET /health      source path, sha256, size and modification time
"""
import argparse
import hashlib
import json
import os
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NSOT = '/etc/sdn/nsot.json'


def read():
    with open(NSOT, 'rb') as f:
        raw = f.read()
    json.loads(raw.decode())  # refuse to serve a broken source of truth
    st = os.stat(NSOT)
    return raw, {'source': NSOT, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                 'modified': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(st.st_mtime)), 'mtime': st.st_mtime}


class Handler(BaseHTTPRequestHandler):
    server_version = 'sdn-nsot-feed/1.0'

    def reply(self, code, body, ctype='application/json', headers=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split('?', 1)[0].rstrip('/')
        try:
            raw, meta = read()
        except (OSError, ValueError) as e:
            return self.reply(500, json.dumps({'error': 'NSOT unavailable or invalid: %s' % e}).encode())
        if path == '/nsot.json':
            return self.reply(200, raw, headers={'X-NSOT-SHA256': meta['sha256'], 'X-NSOT-Source': meta['source'],
                                                 'Last-Modified': formatdate(meta['mtime'], usegmt=True)})
        if path in ('', '/health'):
            meta.pop('mtime')
            return self.reply(200, json.dumps(dict(meta, service='sdn-nsot-feed'), indent=2).encode())
        self.reply(404, b'{"error": "not found"}')

    def log_message(self, fmt, *args):
        print('%s %s' % (self.address_string(), fmt % args), flush=True)


def main():
    global NSOT
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='10.9.8.126')
    ap.add_argument('--port', type=int, default=8810)
    ap.add_argument('--nsot', default=NSOT)
    args = ap.parse_args()
    NSOT = args.nsot
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print('sdn-nsot-feed serving %s on %s:%d' % (NSOT, args.host, args.port), flush=True)
    httpd.serve_forever()


if __name__ == '__main__':
    main()

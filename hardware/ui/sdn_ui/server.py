"""Authenticated private UI server; exposes only a fixed read-only subset of Ryu."""
import argparse
import hmac
import html
import json
import logging
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import FEATURES, VERSION, WORKSPACES
from .auth import AuthStore, SESSION_SECONDS

ROOT = Path(__file__).resolve().parent
RYU = 'http://10.200.0.70:8080'
API_PATHS = {'/api/status': '/lab9/trace/status', '/api/topology': '/lab9/trace/topology',
             '/api/dns/status': '/dj/dns/status'}
# DevOps pipeline snapshot: the B4 gate API on Boulder and the controller's NSOT feed (both NetBird, read-only).
GATE_RUNS = 'http://10.9.8.182:8787/api/v1/builds?limit=12'
NSOT_FEED = 'http://10.9.8.126:8810/health'
GATE_VALIDATE = 'http://10.9.8.182:8787/api/v1/validate'


def safe_return_path(value):
    if not isinstance(value, str) or len(value) > 1024 or any(c in value for c in ['\\', '\r', '\n']):
        return '/'
    split = urllib.parse.urlsplit(value)
    if not split.scheme and not split.netloc and (split.path == '/monitoring' or split.path.startswith('/monitoring/')):
        return value
    return '/'


def public_inventory(nsot):
    return {'schema_version': nsot['schema_version'], 'description': nsot['description'],
            'switches': nsot['switches'], 'links': nsot['links'], 'router': nsot['router'],
            'hosts': nsot['hosts'], 'controller': {k: v for k, v in nsot['controller'].items()
                                               if k in ['ip', 'openflow_port', 'rest_port', 'openflow_version']},
            'protected_flows': nsot['protected_flows'], 'default_flows': nsot['default_flows']}


class Application:
    def __init__(self, workspace, state, nsot, development=False, fetch=None):
        self.workspace = workspace
        self.info = WORKSPACES[workspace]
        self.features = set(FEATURES[workspace])
        self.auth = AuthStore(Path(state) / 'auth.sqlite3')
        self.nsot = Path(nsot)
        self.development = development
        self.session_cookie = 'sdn_session' if development else '__Secure-sdn_session'
        self.login_cookie = 'sdn_login' if development else '__Host-sdn_login'
        self.cache = {}
        self.cache_lock = threading.Lock()
        self.cache_gates = {}
        self.fetch = fetch or self.ryu_fetch
        self.pipeline_fetch = self.http_json
        self.pipeline_lock = threading.Lock()
        self.state = Path(state)
        self._ai_workflow = None

    def ai_workflow(self):
        if 'ai' not in self.features:
            raise ValueError('The AI workflow is not served on this site')
        if self._ai_workflow is None:
            from .ai import AIWorkflow
            self._ai_workflow = AIWorkflow(self.state)
        return self._ai_workflow

    def ryu_fetch(self, path):
        if path not in ['/lab9/trace/status', '/lab9/trace/topology', '/walker/dhcp/status', '/dj/dns/status'] and not path.startswith('/lab9/trace?'):
            raise ValueError('Unsupported controller endpoint')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(RYU + path, timeout=18) as response:
            return json.load(response)

    @staticmethod
    def http_json(url):
        if url not in [GATE_RUNS, NSOT_FEED]:
            raise ValueError('Unsupported pipeline endpoint')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(url, timeout=8) as response:
            return json.load(response)

    def pipeline(self):
        """Read-only snapshot of the DevOps gate; cached briefly, one collection at a time."""
        with self.pipeline_lock:
            previous = self.cache.get('pipeline')
            if previous and time.monotonic() - previous[0] < 5:
                return previous[1]
            result = {'gate': None, 'nsot': None, 'errors': {}, 'validate_api': GATE_VALIDATE}
            for key, url in [('gate', GATE_RUNS), ('nsot', NSOT_FEED)]:
                try:
                    result[key] = self.pipeline_fetch(url)
                except Exception as error:
                    logging.warning('Pipeline %s unavailable: %s', key, error)
                    result['errors'][key] = 'unreachable'
            self.cache['pipeline'] = (time.monotonic(), result)
            return result

    def controller(self, path):
        # Only topology/status are cached; every trace explicitly requests current state.
        if '?' in path:
            return self.fetch(path)
        with self.cache_lock:
            previous = self.cache.get(path)
            if previous and time.monotonic() - previous[0] < 5:
                return previous[1]
            gate = self.cache_gates.setdefault(path, threading.Lock())
        # Never hold the global cache mutex over a network call: a stalled
        # topology request must not block independent controller status.
        with gate:
            with self.cache_lock:
                previous = self.cache.get(path)
                if previous and time.monotonic() - previous[0] < 5:
                    return previous[1]
            result = self.fetch(path)
            with self.cache_lock:
                self.cache[path] = (time.monotonic(), result)
            return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Unexpected controller redirect')


class Handler(BaseHTTPRequestHandler):
    server_version = 'SDN-UI'

    @property
    def app(self):
        return self.server.application

    def host_valid(self):
        host = self.headers.get('Host', '').split(':', 1)[0].lower()
        return host == self.app.info['host'] or self.app.development and host in ['localhost', '127.0.0.1']

    def cookie(self, name):
        try:
            parsed = cookies.SimpleCookie(self.headers.get('Cookie', ''))
            return parsed[name].value if name in parsed else None
        except cookies.CookieError:
            return None

    def set_cookie(self, name, value, max_age, shared=False):
        parts = [name + '=' + value, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=' + str(max_age)]
        if not self.app.development:
            parts.append('Secure')
            if shared:
                parts.append('Domain=dhcp.win')
        return '; '.join(parts)

    def respond(self, status, body=b'', content_type='application/json', headers=None):
        if isinstance(body, dict) or isinstance(body, list):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type + ('; charset=utf-8' if content_type.startswith('text/') else ''))
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self'; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def login_page(self, error=None, status=200):
        nonce = secrets.token_urlsafe(32)
        template = (ROOT / 'templates/login.html').read_text()
        body = template.replace('{{NONCE}}', nonce).replace('{{ERROR}}', html.escape(error or ''))
        body = body.replace('{{WORKSPACE}}', html.escape(self.app.info['name']))
        next_path = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('next', ['/'])[0]
        body = body.replace('{{NEXT}}', html.escape(safe_return_path(next_path), quote=True))
        return self.respond(status, body, 'text/html', [('Set-Cookie', self.set_cookie(self.app.login_cookie, nonce, 1200))])

    def session(self):
        return self.app.auth.session(self.cookie(self.app.session_cookie))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/healthz':
            return self.respond(200, {'ok': True, 'workspace': self.app.workspace})
        if not self.host_valid():
            return self.respond(421, {'error': 'Unexpected hostname'})
        if path in ['/assets/app.js', '/assets/style.css', '/assets/mark.svg', '/assets/ai.js', '/assets/ai.css', '/assets/dhcp.js']:
            asset = ROOT / 'static' / path.rsplit('/', 1)[1]
            content_type = 'text/javascript' if path.endswith('.js') else ('text/css' if path.endswith('.css') else 'image/svg+xml')
            return self.respond(200, asset.read_bytes(), content_type)
        session = self.session()
        if path == '/login':
            if session:
                next_path = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('next', ['/'])[0]
                return self.respond(303, headers=[('Location', safe_return_path(next_path))])
            return self.login_page()
        if not session:
            if path.startswith('/api/') or path.startswith('/monitoring/api/'):
                return self.respond(401, {'error': 'Sign in to continue'})
            redirect = '/login'
            if path == '/monitoring' or path.startswith('/monitoring/'):
                redirect += '?next=' + urllib.parse.quote(safe_return_path(self.path), safe='')
            return self.respond(303, headers=[('Location', redirect)])
        if 'monitoring' in self.app.features and (path == '/monitoring' or path.startswith('/monitoring/')):
            from .monitoring import proxy
            return proxy(self)
        if path == '/' or path == '/ai' and 'ai' in self.app.features:
            config = {'workspace': self.app.workspace, 'info': self.app.info, 'workspaces': WORKSPACES,
                      'features': FEATURES[self.app.workspace],
                      'username': session['username'], 'csrf': session['csrf'], 'version': VERSION,
                      'development': self.app.development}
            value = json.dumps(config).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
            template = 'ai.html' if path == '/ai' else 'index.html'
            body = (ROOT / ('templates/' + template)).read_text().replace('{{CONFIG}}', value)
            return self.respond(200, body, 'text/html')
        if path == '/api/session':
            return self.respond(200, {'username': session['username'], 'csrf': session['csrf'],
                                      'workspace': self.app.workspace, 'expires': session['expires']})
        if 'pipeline' in self.app.features and path == '/api/pipeline/status':
            return self.respond(200, self.app.pipeline())
        if 'dhcp' in self.app.features and path == '/api/dhcp/status':
            # DHCP app (Objective 4): one fixed read-only Ryu path.
            try:
                return self.respond(200, self.app.controller('/walker/dhcp/status'))
            except Exception:
                logging.exception('DHCP status collection failed')
                return self.respond(503, {'error': 'The DHCP app is unavailable. Try refreshing shortly.'})
        if 'trace' not in self.app.features:
            return self.respond(404, {'error': 'This workspace is ready for its application'})
        try:
            if path == '/api/ai/status':
                return self.respond(200, self.app.ai_workflow().status())
            if path == '/api/inventory':
                return self.respond(200, public_inventory(json.loads(self.app.nsot.read_text())))
            if path in API_PATHS:
                return self.respond(200, self.app.controller(API_PATHS[path]))
            if path == '/api/trace':
                params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                values = {k: params.get(k, [''])[0].strip() for k in ['src', 'dst']}
                if any(not v or len(v) > 128 for v in values.values()):
                    return self.respond(400, {'error': 'Enter a source and destination'})
                if 'packet' in params:
                    value = params['packet'][0]
                    if len(value) > 2048:
                        return self.respond(400, {'error': 'Packet details are too large'})
                    values['packet'] = value
                target = '/lab9/trace?' + urllib.parse.urlencode(values)
                return self.respond(200, self.app.controller(target))
        except urllib.error.HTTPError as error:
            if error.code == 400:
                try:
                    return self.respond(400, json.loads(error.read()))
                except ValueError:
                    return self.respond(400, {'error': 'The controller rejected that trace input'})
            return self.respond(503, {'error': 'The controller is unavailable. Try refreshing shortly.'})
        except Exception:
            logging.exception('Read-only UI collection failed')
            return self.respond(503, {'error': 'Live data is unavailable. Try refreshing shortly.'})
        return self.respond(404, {'error': 'Not found'})

    def do_POST(self):
        if not self.host_valid():
            return self.respond(421, {'error': 'Unexpected hostname'})
        path = urllib.parse.urlsplit(self.path).path
        if 'monitoring' in self.app.features and path.startswith('/monitoring/'):
            if not self.session():
                return self.respond(401, {'error': 'Sign in to continue'})
            from .monitoring import proxy
            return proxy(self)
        origin = self.headers.get('Origin')
        if origin:
            expected = ('http://' if self.app.development else 'https://') + self.headers.get('Host', '')
            if origin != expected:
                return self.respond(403, {'error': 'Invalid request origin'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            return self.respond(400, {'error': 'Invalid request length'})
        if not 0 <= length <= 4096:
            return self.respond(413, {'error': 'Request is too large'})
        form = urllib.parse.parse_qs(self.rfile.read(length).decode(errors='replace'))
        path = urllib.parse.urlsplit(self.path).path
        if path == '/login':
            nonce = self.cookie(self.app.login_cookie) or ''
            supplied = form.get('csrf', [''])[0]
            if not nonce or not hmac.compare_digest(nonce.encode(), supplied.encode()):
                return self.login_page('The sign-in page expired. Please try again.', 403)
            username, password = form.get('username', [''])[0], form.get('password', [''])[0]
            # Only nginx on the named NetBird GCP peer may supply the original client IP.
            address = self.client_address[0]
            if address == '10.9.8.171':
                address = self.headers.get('X-Real-IP', address)
            token, error = self.app.auth.login(username, password, address)
            if not token:
                return self.login_page(error, 401)
            return self.respond(303, headers=[('Location', safe_return_path(form.get('next', ['/'])[0])), ('Set-Cookie', self.set_cookie(
                self.app.session_cookie, token, SESSION_SECONDS, shared=True)),
                ('Set-Cookie', self.set_cookie(self.app.login_cookie, '', 0))])
        if path == '/logout':
            session = self.session()
            csrf = self.headers.get('X-CSRF-Token') or form.get('csrf', [''])[0]
            if not session or not hmac.compare_digest(session['csrf'].encode(), csrf.encode()):
                return self.respond(403, {'error': 'Invalid sign-out request'})
            self.app.auth.logout(self.cookie(self.app.session_cookie))
            return self.respond(303, headers=[('Location', '/login'), ('Set-Cookie', self.set_cookie(
                self.app.session_cookie, '', 0, shared=True))])
        if path.startswith('/api/ai/') and 'ai' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            csrf = self.headers.get('X-CSRF-Token', '')
            if not hmac.compare_digest(session['csrf'].encode(), csrf.encode()):
                return self.respond(403, {'error': 'Invalid AI request token'})
            try:
                return self.respond(200, self.app.ai_workflow().post(path, form, session['username']))
            except KeyError:
                return self.respond(404, {'error': 'Unknown proposal'})
            except ValueError as error:
                from .ai_store import Conflict
                return self.respond(409 if isinstance(error, Conflict) else 400, {'error': str(error)})
            except Exception:
                logging.exception('AI simulation request failed')
                return self.respond(503, {'error': 'The simulation worker could not complete the request'})
        return self.respond(405, {'error': 'This application exposes read-only controller operations'})

    def do_PUT(self):
        self.respond(405, {'error': 'Read-only application'})

    do_DELETE = do_PUT
    do_PATCH = do_PUT


def create_server(application, bind, port):
    server = ThreadingHTTPServer((bind, port), Handler)
    server.daemon_threads = True
    server.application = application
    return server


def main():
    project = ROOT.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', choices=WORKSPACES, default='hub')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int)
    parser.add_argument('--state', default=str(project / 'private'))
    parser.add_argument('--nsot', default=str(project / 'nsot.json'))
    parser.add_argument('--development', action='store_true')
    parser.add_argument('--initialize-from', help='Initialize the shared password hash from a private credentials file')
    args = parser.parse_args()
    if args.initialize_from:
        path = Path(args.initialize_from)
        if path.stat().st_mode & 0o077:
            raise ValueError('Credentials file must be private')
        data = dict(line.split(': ', 1) for line in path.read_text().splitlines() if ': ' in line)
        AuthStore(Path(args.state) / 'auth.sqlite3').initialize(data['Username'], data['Password'])
        print('Shared authentication initialized; no plaintext password stored')
        return
    app = Application(args.workspace, args.state, args.nsot, args.development)
    if not app.auth.path.exists():
        raise ValueError('Initialize authentication before starting a workspace')
    server = create_server(app, args.bind, args.port or app.info['port'])
    logging.info('Serving %s on %s:%s', args.workspace, args.bind, server.server_port)
    server.serve_forever()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    main()

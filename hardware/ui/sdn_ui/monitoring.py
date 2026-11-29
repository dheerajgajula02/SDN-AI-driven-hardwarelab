"""Authenticated, fixed-origin Grafana Viewer proxy under the shared SDN session."""
import json
from pathlib import Path
import re
import urllib.error
import urllib.parse
import urllib.request

PREFIX = '/monitoring'
ORIGIN = 'http://10.9.8.238:3000'
DASHBOARD = '/d/sdn-hardware-overview/sdn-hardware-monitoring'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def allowed(path, method):
    if method == 'POST':
        return path in ['/api/ds/query', '/api/frontend-metrics', '/api/user/helpflags', '/ofrep/v1/evaluate/flags']
    if method != 'GET':
        return False
    # Grafana 13 loads dashboards/preferences through its newer resource API.
    # Scope both the organization namespace and dashboard UID explicitly.
    if re.fullmatch(r'/apis/dashboard\.grafana\.app/(?:v[\w]+/namespaces/org-2/dashboards/sdn-hardware-overview(?:/dto)?|)', path):
        return True
    if re.fullmatch(r'/apis/(?:preferences\.grafana\.app/v1/namespaces/org-2/preferences(?:/merged)?|collections\.grafana\.app/v1alpha1/namespaces/org-2/stars|userstorage\.grafana\.app/v0alpha1/namespaces/org-2/user-storage/grafana-page-history:[\w-]+)', path):
        return True
    if re.fullmatch(r'/api/plugins/[\w-]+/settings', path):
        return True
    if path == '/apis/iam.grafana.app/v0alpha1/namespaces/org-2/display':
        return True
    if path == '/apis/folder.grafana.app/' or re.fullmatch(r'/apis/folder\.grafana\.app/v[\w]+/namespaces/org-2/folders/sdn-hardware(?:/parents|/access)?', path):
        return True
    return path in ['/', DASHBOARD, '/api/user', '/api/user/preferences', '/api/org', '/api/org/preferences',
                    '/api/search', '/api/frontend/settings', '/api/user/orgs', '/api/folders',
                    '/api/datasources', '/api/datasources/uid/sdn-prometheus',
                    '/api/dashboards/uid/sdn-hardware-overview', '/api/folders/sdn-hardware',
                    '/api/live/ws', '/api/health', '/api/plugins', '/api/login/ping',
                    '/api/annotations', '/api/prometheus/grafana/api/v1/rules'] or path.startswith(('/public/', '/avatar/'))


def proxy(handler):
    split = urllib.parse.urlsplit(handler.path)
    path = split.path[len(PREFIX):] or '/'
    if any(p in ['..', '.'] for p in urllib.parse.unquote(path).split('/')) or '\\' in path:
        return handler.respond(400, {'error': 'Invalid monitoring path'})
    if path in ['', '/']:
        return handler.respond(303, headers=[('Location', PREFIX + DASHBOARD + '?kiosk=tv')])
    if path == '/logout':
        return handler.respond(303, headers=[('Location', '/')])
    if not allowed(path, handler.command):
        return handler.respond(403, {'error': 'Only the SDN monitoring dashboard and read-only queries are exposed'})
    if path in ['/api/annotations', '/api/prometheus/grafana/api/v1/rules']:
        key = 'dashboardUID' if path == '/api/annotations' else 'dashboard_uid'
        if urllib.parse.parse_qs(split.query).get(key) != ['sdn-hardware-overview']:
            return handler.respond(403, {'error': 'Only the SDN dashboard is exposed'})
    if path == '/api/frontend-metrics' or path == '/api/user/helpflags':
        return handler.respond(200, {})
    if path == '/api/live/ws':
        return handler.respond(404, {'error': 'This dashboard uses periodic HTTP queries'})
    token_path = handler.app.auth.path.parent / 'grafana-viewer-token'
    try:
        token = token_path.read_text().strip()
    except OSError:
        return handler.respond(503, {'error': 'Monitoring access is not configured'})
    body = None
    if handler.command == 'POST':
        if handler.headers.get('Origin') != 'https://' + handler.headers.get('Host'):
            return handler.respond(403, {'error': 'Invalid monitoring request origin'})
        try:
            length = int(handler.headers.get('Content-Length', '0'))
            if not 0 <= length <= 2 * 1024 * 1024:
                raise ValueError()
            body = handler.rfile.read(length)
            if path == '/api/ds/query':
                value = json.loads(body)
                for query in value.get('queries', []):
                    if query.get('datasource', {}).get('uid') != 'sdn-prometheus':
                        raise ValueError('Wrong datasource')
                    # The fixed Viewer organization contains only the SDN dashboard/datasource.
                    # Enforce the project selector as well; arbitrary unscoped expressions are denied.
                    expression = query.get('expr', '')
                    approved = json.loads((Path(__file__).parent / 'monitoring_queries.json').read_text())
                    if expression not in approved or 'project="sdn-hardware"' not in expression:
                        raise ValueError('SDN project selector is required')
        except (ValueError, TypeError, KeyError):
            return handler.respond(400, {'error': 'Only SDN-scoped dashboard queries are accepted'})
    request = urllib.request.Request(ORIGIN + path + ('?' + split.query if split.query else ''), data=body,
                                     method=handler.command, headers={'Authorization': 'Bearer ' + token,
                                     'Accept-Encoding': 'identity', 'Content-Type': handler.headers.get('Content-Type', 'application/json')})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        response = opener.open(request, timeout=40)
    except urllib.error.HTTPError as e:
        response = e
    except Exception:
        return handler.respond(502, {'error': 'The private Grafana service is unavailable'})
    with response:
        payload, status = response.read(), response.code
        content_type = response.headers.get('Content-Type', 'application/octet-stream')
        location = response.headers.get('Location')
    if location:
        parsed = urllib.parse.urlsplit(location)
        location = PREFIX + parsed.path + ('?' + parsed.query if parsed.query else '')
    if content_type.startswith('text/html'):
        text = payload.decode('utf-8')
        text = re.sub(r'<base href="[^"]*"\s*/?>', '<base href="/monitoring/" />', text)
        text = text.replace('"appSubUrl":""', '"appSubUrl":"/monitoring"')
        text = re.sub(r'"appUrl":"[^"]*"', '"appUrl":"https://sdn.dhcp.win/monitoring/"', text)
        text = text.replace('"avatarUrl":"/avatar/', '"avatarUrl":"/monitoring/avatar/')
        text = text.replace('"gravatarUrl":"/avatar/', '"gravatarUrl":"/monitoring/avatar/')
        text = text.replace('"liveEnabled":true', '"liveEnabled":false')
        payload = text.encode()
    handler.send_response(status)
    handler.send_header('Content-Type', content_type)
    handler.send_header('Content-Length', str(len(payload)))
    handler.send_header('Cache-Control', 'private, no-store')
    handler.send_header('X-Content-Type-Options', 'nosniff')
    handler.send_header('X-Frame-Options', 'SAMEORIGIN')
    handler.send_header('Referrer-Policy', 'same-origin')
    handler.send_header('Content-Security-Policy', "default-src 'self' blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' blob: https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; base-uri 'self'; frame-ancestors 'self'")
    if location:
        handler.send_header('Location', location)
    handler.end_headers()
    handler.wfile.write(payload)

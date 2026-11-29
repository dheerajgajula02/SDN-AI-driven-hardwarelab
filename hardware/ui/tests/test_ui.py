"""Authentication and read-only API isolation on the single team site."""
import contextlib
import http.client
import json
import pathlib
import re
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.parse

from sdn_ui import WORKSPACES
from sdn_ui.auth import AuthStore
from sdn_ui.server import Application, create_server

ROOT = pathlib.Path(__file__).resolve().parents[1]


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = AuthStore(pathlib.Path(self.temp.name) / 'auth.sqlite3')
        self.store.initialize('sdn', 'test-lab-password')

    def test_password_hash_and_permissions(self):
        self.assertNotIn(b'test-lab-password', self.store.path.read_bytes())
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)

    def test_password_rejection_and_unicode_username(self):
        for user, password in [('sdn', 'wrong'), ('other', 'test-lab-password'), ('用户', 'test-lab-password')]:
            self.assertIsNone(self.store.login(user, password, 'a')[0])

    def test_token_is_hashed_revocable_and_expires(self):
        token, _ = self.store.login('sdn', 'test-lab-password', 'a')
        self.assertEqual(self.store.session(token)['username'], 'sdn')
        self.assertNotIn(token.encode(), self.store.path.read_bytes())
        self.store.logout(token)
        self.assertIsNone(self.store.session(token))
        token, _ = self.store.login('sdn', 'test-lab-password', 'a')
        with self.store.connect() as db:
            db.execute('UPDATE sessions SET expires=?', (time.time() - 1,))
        self.assertIsNone(self.store.session(token))

    def test_shared_store_preserves_sessions_on_same_password_init(self):
        token, _ = self.store.login('sdn', 'test-lab-password', 'a')
        self.store.initialize('sdn', 'test-lab-password')
        self.assertIsNotNone(AuthStore(self.store.path).session(token))

    def test_changed_password_revokes_old_sessions(self):
        token, _ = self.store.login('sdn', 'test-lab-password', 'a')
        self.store.initialize('sdn', 'new-password')
        self.assertIsNone(self.store.session(token))

    def test_bruteforce_is_bounded(self):
        for _ in range(10):
            self.store.login('sdn', 'wrong', 'a')
        self.assertIn('Too many', self.store.login('sdn', 'test-lab-password', 'a')[1])
        self.assertIsNotNone(self.store.login('sdn', 'test-lab-password', 'b')[0])


class WorkspaceHTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.calls = []

        def fake_fetch(path):
            cls.calls.append(path)
            return {'mode': 'topology_prediction', 'forwarding_verified': False, 'requested': path}

        cls.apps, cls.servers, cls.threads = {}, {}, []
        AuthStore(pathlib.Path(cls.temp.name) / 'auth.sqlite3').initialize('sdn', 'test-lab-password')
        for name in WORKSPACES:
            app = Application(name, cls.temp.name, ROOT.parent / 'tests/fixtures/nsot.json', development=False, fetch=fake_fetch)
            app.pipeline_fetch = lambda url: {'url': url}
            server = create_server(app, '127.0.0.1', 0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.apps[name], cls.servers[name] = app, server
            cls.threads.append(thread)

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers.values():
            server.shutdown()
            server.server_close()
        cls.temp.cleanup()

    def request(self, workspace, path, method='GET', body=None, token=None, headers=None):
        server = self.servers[workspace]
        connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
        fields = {'Host': WORKSPACES[workspace]['host']}
        if token:
            fields['Cookie'] = '__Secure-sdn_session=' + token
        fields.update(headers or {})
        connection.request(method, path, body=body, headers=fields)
        response = connection.getresponse()
        response_headers = dict(response.getheaders())
        response_headers['Set-Cookie-All'] = response.headers.get_all('Set-Cookie') or []
        value = (response.status, response_headers, response.read())
        connection.close()
        return value

    def token(self):
        return self.apps['hub'].auth.login('sdn', 'test-lab-password', 'test-request')[0]

    def test_every_workspace_requires_login(self):
        for name in WORKSPACES:
            self.assertEqual(self.request(name, '/')[0], 303)
            self.assertEqual(self.request(name, '/api/session')[0], 401)

    def test_session_opens_the_site(self):
        token = self.token()
        for name in WORKSPACES:
            response = self.request(name, '/', token=token)
            self.assertEqual(response[0], 200)
            self.assertIn(WORKSPACES[name]['name'].encode(), response[2])

    def test_login_rejects_missing_csrf_and_bad_origin(self):
        body = urllib.parse.urlencode({'username': 'sdn', 'password': 'test-lab-password'})
        self.assertEqual(self.request('hub', '/login', 'POST', body)[0], 403)
        self.assertEqual(self.request('hub', '/login', 'POST', body, headers={'Origin': 'https://outside.invalid'})[0], 403)

    def test_login_sets_shared_secure_httponly_cookie(self):
        code, headers, body = self.request('hub', '/login')
        nonce = re.search(rb'name="csrf" value="([^"]+)"', body).group(1).decode()
        form = urllib.parse.urlencode({'csrf': nonce, 'username': 'sdn', 'password': 'test-lab-password'})
        response = self.request('hub', '/login', 'POST', form,
                                headers={'Cookie': '__Host-sdn_login=' + nonce, 'Origin': 'https://sdn.dhcp.win'})
        self.assertEqual(response[0], 303)
        cookie = next(c for c in response[1]['Set-Cookie-All'] if c.startswith('__Secure-sdn_session='))
        for flag in ['Domain=dhcp.win', 'Secure', 'HttpOnly', 'SameSite=Lax']:
            self.assertIn(flag, cookie)
        token = self.token()
        session = self.request('hub', '/api/session', token=token)
        self.assertEqual(json.loads(session[2])['username'], 'sdn')

    def test_signout_revokes_session_across_every_workspace(self):
        token = self.token()
        csrf = self.apps['hub'].auth.session(token)['csrf']
        self.assertEqual(self.request('hub', '/logout', 'POST', token=token,
                                      headers={'X-CSRF-Token': csrf})[0], 303)
        for name in WORKSPACES:
            self.assertEqual(self.request(name, '/api/session', token=token)[0], 401)

    def test_signout_requires_csrf(self):
        self.assertEqual(self.request('hub', '/logout', 'POST', token=self.token())[0], 403)

    def test_controller_and_inventory_require_auth(self):
        self.assertEqual(self.request('hub', '/api/topology')[0], 401)
        token = self.token()
        data = json.loads(self.request('hub', '/api/inventory', token=token)[2])
        self.assertNotIn('access_scope', data)
        self.assertNotIn('venv', data['controller'])
        self.assertEqual(len(data['switches']), 5)

    def test_ryu_write_api_is_not_exposed(self):
        token = self.token()
        self.assertEqual(self.request('hub', '/stats/flowentry/add', 'POST', '{}', token)[0], 405)
        self.assertEqual(self.request('hub', '/api/trace', 'PUT', '{}', token)[0], 405)
        self.assertEqual(self.request('hub', '/stats/switches', token=token)[0], 404)

    def test_dns_status_is_authenticated_and_read_only(self):
        self.assertEqual(self.request('hub', '/api/dns/status')[0], 401)
        token = self.token()
        response = self.request('hub', '/api/dns/status', token=token)
        self.assertEqual(response[0], 200)
        self.assertEqual(json.loads(response[2])['requested'], '/dj/dns/status')
        self.assertEqual(self.request('hub', '/api/dns/status', token=token)[0], 200)

    def test_combined_site_serves_every_feature(self):
        token = self.token()
        for path in ['/api/topology', '/api/inventory', '/api/dhcp/status', '/api/dns/status', '/api/pipeline/status']:
            self.assertEqual(self.request('hub', path, token=token)[0], 200, path)
        self.assertEqual(self.request('hub', '/ai', token=token)[0], 200)
        pipeline = json.loads(self.request('hub', '/api/pipeline/status', token=token)[2])
        self.assertEqual(pipeline['gate']['url'], 'http://10.9.8.182:8787/api/v1/builds?limit=12')
        self.assertEqual(pipeline['nsot']['url'], 'http://10.9.8.126:8810/health')

    def test_trace_parameters_are_encoded_and_fixed_to_controller_path(self):
        token = self.token()
        path = '/api/trace?' + urllib.parse.urlencode({'src': 'ovs1', 'dst': '1.1.1.1&url=http://outside.invalid'})
        response = self.request('hub', path, token=token)
        self.assertEqual(response[0], 200)
        requested = json.loads(response[2])['requested']
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(requested).query)['dst'], ['1.1.1.1&url=http://outside.invalid'])

    def test_security_headers_and_wrong_host(self):
        response = self.request('hub', '/', token=self.token())
        self.assertEqual(response[1]['X-Frame-Options'], 'DENY')
        self.assertIn("script-src 'self'", response[1]['Content-Security-Policy'])
        self.assertEqual(self.request('hub', '/', headers={'Host': 'outside.invalid'})[0], 421)

    def test_packet_details_are_forwarded_without_changing_the_controller_target(self):
        token = self.token()
        packet = json.dumps({'in_port': 4, 'eth_src': '02:00:00:00:00:01'})
        path = '/api/trace?' + urllib.parse.urlencode({'src': 'ovs1', 'dst': '1.1.1.1', 'packet': packet})
        response = self.request('hub', path, token=token)
        self.assertEqual(response[0], 200)
        requested = urllib.parse.urlsplit(json.loads(response[2])['requested'])
        self.assertEqual(requested.path, '/lab9/trace')
        self.assertEqual(urllib.parse.parse_qs(requested.query)['packet'], [packet])
        self.assertEqual(self.request('hub', '/api/trace?src=ovs1&dst=router&packet=' + 'x' * 2049,
                                      token=token)[0], 400)


if __name__ == '__main__':
    unittest.main()


class CacheIsolationTests(unittest.TestCase):
    def test_slow_topology_does_not_block_status(self):
        entered, release, completed = threading.Event(), threading.Event(), threading.Event()
        def fetch(path):
            if path == '/lab9/trace/topology':
                entered.set();release.wait(2)
            return {'path': path}
        with tempfile.TemporaryDirectory() as folder:
            app=Application('hub',folder,ROOT.parent/'tests/fixtures/nsot.json',fetch=fetch)
            topology=threading.Thread(target=lambda:app.controller('/lab9/trace/topology'))
            status=threading.Thread(target=lambda:(app.controller('/lab9/trace/status'),completed.set()))
            topology.start();self.assertTrue(entered.wait(1));status.start()
            try:self.assertTrue(completed.wait(.5),'Status was held behind topology network I/O')
            finally:release.set();topology.join(3);status.join(3)

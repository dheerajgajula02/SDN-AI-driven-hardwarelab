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

    def test_change_history_is_authenticated_newest_first_and_read_only(self):
        self.assertEqual(self.request('hub', '/api/changes')[0], 401)
        folder = pathlib.Path(self.temp.name) / 'b2'
        folder.mkdir(exist_ok=True)
        (folder / 'history.jsonl').write_text('{"id": "a", "outcome": "installed"}\nnot json\n{"id": "b", "outcome": "blocked"}\n')
        (folder / 'active-flows.json').write_text('{"b2-x": {"request": "Block host1 from pinging host2."}}')
        app = self.apps['hub']
        previous, app.changes_dir = app.changes_dir, folder
        try:
            data = json.loads(self.request('hub', '/api/changes', token=self.token())[2])
        finally:
            app.changes_dir = previous
        self.assertEqual([e['id'] for e in data['history']], ['b', 'a'])
        self.assertEqual(list(data['active']), ['b2-x'])
        self.assertEqual(self.request('hub', '/api/changes', 'POST', '{}', self.token())[0], 405)

    def test_logs_list_failures_and_the_false_positives_you_mark(self):
        from sdn_ui.server import log_item
        folder = pathlib.Path(self.temp.name) / 'b2-logs'
        folder.mkdir()
        conflict = {'title': 'Rule 2: no conflict with existing policies', 'check': 'conflicts', 'ok': False, 'detail': 'gateway app'}
        unknown = {'title': 'Rule 1: no unknown hosts or devices', 'check': 'known', 'ok': False, 'detail': "unknown host 'host9'"}
        history = [
            {'id': 'ok', 'at': '2026-11-30T01:00:00Z', 'request': 'Block host1 from pinging host2.', 'outcome': 'installed',
             'ai': {'model': 'm', 'tool': 'propose_flow_add'}, 'policy': {'checks': []}},
            {'id': 'contra', 'at': '2026-11-30T02:00:00Z', 'request': 'Block host1 from pinging the gateway.', 'outcome': 'rejected',
             'ai': {'model': 'm', 'tool': 'propose_flow_add'}, 'policy': {'checks': [conflict, unknown]}},
            {'id': 'pipe', 'at': '2026-11-30T03:00:00Z', 'request': 'x', 'outcome': 'blocked',
             'pipeline': {'build': 9, 'failed_checks': [{'stage': 'verify', 'check': 'host1 -> gw', 'detail': '0/4'}]}},
            {'id': 'retry', 'at': '2026-11-30T04:00:00Z', 'request': 'allow h2 to ping h1', 'outcome': 'no_change',
             'ai': {'model': 'm', 'tool': None, 'text': 'Nothing blocks it', 'attempts': [
                 {'tool': 'propose_flow_remove', 'arguments': {'flow_id': 'b2-x'}, 'not_accepted': 'wrong direction'},
                 {'tool': None, 'arguments': None, 'not_accepted': None}]}},
            {'id': 'set', 'at': '2026-11-30T05:00:00Z', 'kind': 'setting', 'outcome': 'setting', 'request': 'Rule 2 turned off'}]
        (folder / 'history.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in history))
        self.assertIsNone(log_item(history[0]))
        self.assertEqual(log_item(history[1])['categories'], ['contradictory', 'rule_broken'])
        self.assertEqual(log_item(history[2])['reasons'], ['Pipeline #9 verify: host1 -> gw (0/4)'])
        self.assertEqual(log_item(history[3])['categories'], ['ai_retry', 'ai_declined'])
        app = self.apps['hub']
        previous, app.changes_dir = app.changes_dir, folder
        token = self.token()
        csrf = app.auth.session(token)['csrf']
        post = lambda body, headers: self.request('hub', '/api/logs/feedback', 'POST', body, token, headers)
        try:
            logs = json.loads(self.request('hub', '/api/logs', token=token)[2])
            self.assertEqual([i['id'] for i in logs['entries']], ['retry', 'pipe', 'contra'])
            self.assertEqual(logs['counts']['false_positive'], 0)
            self.assertEqual(self.request('hub', '/api/logs/feedback', 'POST', 'id=ok&false_positive=true')[0], 401)
            self.assertEqual(post('id=ok&false_positive=true', {'X-CSRF-Token': 'wrong'})[0], 403)
            self.assertEqual(post('id=nope&false_positive=true', {'X-CSRF-Token': csrf})[0], 400)
            self.assertEqual(post('id=set&false_positive=true', {'X-CSRF-Token': csrf})[0], 400)  # not a change
            self.assertEqual(post('id=ok&false_positive=true&note=' + 'x' * 301, {'X-CSRF-Token': csrf})[0], 400)
            marked = post('id=ok&false_positive=true&note=wrong+host%0A', {'X-CSRF-Token': csrf})
            self.assertEqual(marked[0], 200)
            logs = json.loads(self.request('hub', '/api/logs', token=token)[2])
            self.assertEqual(logs['entries'][-1]['id'], 'ok')  # a change that went through, rejected by you
            self.assertEqual(logs['entries'][-1]['categories'], ['false_positive'])
            self.assertEqual(logs['entries'][-1]['false_positive']['note'], 'wrong host')
            self.assertEqual(logs['counts']['false_positive'], 1)
            changes = json.loads(self.request('hub', '/api/changes', token=token)[2])
            self.assertTrue(changes['feedback']['ok']['false_positive'])
            self.assertEqual(post('id=ok&false_positive=false', {'X-CSRF-Token': csrf})[0], 200)
            logs = json.loads(self.request('hub', '/api/logs', token=token)[2])
        finally:
            app.changes_dir = previous
        self.assertNotIn('ok', [i['id'] for i in logs['entries']])
        self.assertEqual(len((folder / 'feedback.jsonl').read_text().splitlines()), 2)  # both kept, last one wins
        self.assertEqual(oct((folder / 'feedback.jsonl').stat().st_mode & 0o777), '0o600')
        self.assertEqual(len((folder / 'history.jsonl').read_text().splitlines()), 5)  # history untouched

    def test_conflict_override_needs_csrf_is_logged_and_waits_for_a_running_change(self):
        import fcntl
        folder = pathlib.Path(self.temp.name) / 'b2-settings'
        app = self.apps['hub']
        previous, app.changes_dir = app.changes_dir, folder
        token = self.token()
        csrf = app.auth.session(token)['csrf']
        post = lambda value, headers: self.request('hub', '/api/changes/settings', 'POST',
                                                   'allow_conflicts=' + value, token, headers)
        try:
            self.assertEqual(self.request('hub', '/api/changes/settings', 'POST', 'allow_conflicts=true')[0], 401)
            self.assertEqual(post('true', {'X-CSRF-Token': 'wrong'})[0], 403)
            self.assertEqual(post('maybe', {'X-CSRF-Token': csrf})[0], 400)
            self.assertFalse(json.loads(self.request('hub', '/api/changes', token=token)[2])['settings']['allow_conflicts'])
            on = post('true', {'X-CSRF-Token': csrf})
            self.assertEqual(on[0], 200)
            self.assertTrue(json.loads(on[2])['allow_conflicts'])
            self.assertEqual(json.loads((folder / 'settings.json').read_text())['changed_by'], 'sdn')
            post('true', {'X-CSRF-Token': csrf})  # unchanged: no second history row
            with open(folder / '.lock', 'a') as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertEqual(post('false', {'X-CSRF-Token': csrf})[0], 409)
            self.assertEqual(post('false', {'X-CSRF-Token': csrf})[0], 200)
            data = json.loads(self.request('hub', '/api/changes', token=token)[2])
        finally:
            app.changes_dir = previous
        self.assertFalse(data['settings']['allow_conflicts'])
        self.assertEqual([e['request'] for e in data['history']],
                         ['Rule 2 (conflicts with existing policies) turned back on', 'Rule 2 (conflicts with existing policies) turned off'])
        self.assertEqual(oct((folder / 'settings.json').stat().st_mode & 0o777), '0o600')

    def test_every_policy_rule_has_its_own_switch(self):
        folder = pathlib.Path(self.temp.name) / 'b2-rules'
        app = self.apps['hub']
        previous, app.changes_dir = app.changes_dir, folder
        token = self.token()
        csrf = {'X-CSRF-Token': app.auth.session(token)['csrf']}
        post = lambda body: self.request('hub', '/api/changes/settings', 'POST', body, token, csrf)
        rules = ['intent', 'nsot', 'known', 'conflicts', 'protected']
        try:
            self.assertEqual(post('rule=everything&enabled=false')[0], 400)
            self.assertEqual(post('rule=known&enabled=maybe')[0], 400)
            for rule in rules:
                self.assertEqual(post('rule=%s&enabled=false' % rule)[0], 200)
            saved = json.loads((folder / 'settings.json').read_text())
            self.assertEqual((saved['rules_off'], saved['allow_conflicts']), (rules, True))
            settings = json.loads(self.request('hub', '/api/changes', token=token)[2])['settings']
            self.assertEqual(settings['rules_off'], rules)
            self.assertEqual(json.loads(post('rule=known&enabled=true')[2])['rules_off'], ['intent', 'nsot', 'conflicts', 'protected'])
            data = json.loads(self.request('hub', '/api/changes', token=token)[2])
        finally:
            app.changes_dir = previous
        history = [e for e in data['history'] if e.get('kind') == 'setting']
        self.assertEqual(len(history), 6)
        self.assertEqual((history[0]['rule'], history[0]['enabled']), ('known', True))
        self.assertIn('Rule 1 (unknown hosts or devices) turned back on', history[0]['request'])
        self.assertIn('Turned off now:', history[0]['message'])

    def test_typed_change_starts_the_runner_once_and_reports_progress(self):
        import sys
        folder = pathlib.Path(self.temp.name) / 'b2-run'
        app = self.apps['hub']
        saved = app.changes_dir, app.runner_command, app.runner_dir, app.job
        script = ('import json,os,sys,time; d=sys.argv[1]; json.dump({"pid": os.getpid(), "step": "pipeline", '
                  '"request": sys.argv[-1]}, open(d + "/running.json", "w")); open(d + "/args.json", "w").write('
                  'json.dumps(sys.argv[2:])); time.sleep(1.5); os.remove(d + "/running.json")')
        app.changes_dir, app.runner_dir, app.job = folder, self.temp.name, None
        app.runner_command = [sys.executable, '-c', script, str(folder)]
        token = self.token()
        csrf = app.auth.session(token)['csrf']
        post = lambda body, headers: self.request('hub', '/api/changes/run', 'POST', body, token, headers)
        try:
            self.assertEqual(self.request('hub', '/api/changes/run', 'POST', 'request=x')[0], 401)
            self.assertEqual(post('request=Block+host1', {'X-CSRF-Token': 'wrong'})[0], 403)
            self.assertEqual(post('request=+++', {'X-CSRF-Token': csrf})[0], 400)
            started = post('request=--no-prod+Block%0Ahost1+from+pinging+host2.', {'X-CSRF-Token': csrf})
            self.assertEqual(started[0], 200)
            self.assertEqual(post('request=Again', {'X-CSRF-Token': csrf})[0], 409)
            time.sleep(0.6)
            data = json.loads(self.request('hub', '/api/changes', token=token)[2])
            self.assertEqual(data['running']['step'], 'pipeline')
            self.assertEqual(data['running']['request'], '--no-prod Block host1 from pinging host2.')
            args = json.loads((folder / 'args.json').read_text())
            self.assertEqual(args, ['--requested-by', 'sdn (web)', '--', '--no-prod Block host1 from pinging host2.'])
            app.job['proc'].wait(5)
            data = json.loads(self.request('hub', '/api/changes', token=token)[2])
            self.assertIsNone(data['running'])
            self.assertEqual((data['last_run']['finished'], data['last_run']['exit_code']), (True, 0))
        finally:
            app.changes_dir, app.runner_command, app.runner_dir, app.job = saved

    def test_apply_and_discard_the_change_waiting_for_approval(self):
        import sys
        folder = pathlib.Path(self.temp.name) / 'b2-approve'
        folder.mkdir()
        app = self.apps['hub']
        saved = app.changes_dir, app.runner_command, app.runner_dir, app.job
        script = 'import json,sys; open(sys.argv[1] + "/args.json", "w").write(json.dumps(sys.argv[2:]))'
        app.changes_dir, app.runner_dir, app.job = folder, self.temp.name, None
        app.runner_command = [sys.executable, '-c', script, str(folder)]
        token = self.token()
        csrf = {'X-CSRF-Token': app.auth.session(token)['csrf']}
        post = lambda path, body, headers=csrf: self.request('hub', path, 'POST', body, token, headers)
        waiting = {'id': 'run-1', 'request': 'Allow ping between host1 and host2.', 'by': 'sdn (web)', 'build': 7,
                   'expires_at': '2999-01-01T00:00:00Z', 'flows': [{}, {}], 'remove': [], 'switch_view': []}
        try:
            self.assertIsNone(json.loads(self.request('hub', '/api/changes', token=token)[2])['pending'])
            (folder / 'pending.json').write_text(json.dumps(waiting))
            shown = json.loads(self.request('hub', '/api/changes', token=token)[2])['pending']
            self.assertEqual((shown['id'], shown['rules_to_add'], shown['expired']), ('run-1', 2, False))
            self.assertEqual(self.request('hub', '/api/changes/apply', 'POST', 'id=run-1')[0], 401)
            self.assertEqual(post('/api/changes/apply', 'id=run-1', {'X-CSRF-Token': 'wrong'})[0], 403)
            self.assertEqual(post('/api/changes/apply', 'id=other')[0], 400)
            self.assertEqual(post('/api/changes/apply', 'id=run-1')[0], 200)
            app.job['proc'].wait(5)
            self.assertEqual(json.loads((folder / 'args.json').read_text()), ['--requested-by', 'sdn (web)', '--apply', 'run-1'])
            self.assertEqual(post('/api/changes/discard', 'id=other')[0], 400)
            gone = post('/api/changes/discard', 'id=run-1')
            self.assertEqual(gone[0], 200)
            self.assertFalse((folder / 'pending.json').exists())
            self.assertEqual(post('/api/changes/apply', 'id=run-1')[0], 400)  # nothing waits any more
            history = json.loads(self.request('hub', '/api/changes', token=token)[2])['history']
            self.assertEqual((history[0]['kind'], history[0]['outcome'], history[0]['of']), ('approval', 'discarded', 'run-1'))
            (folder / 'pending.json').write_text(json.dumps(dict(waiting, expires_at='2000-01-01T00:00:00Z')))
            self.assertTrue(json.loads(self.request('hub', '/api/changes', token=token)[2])['pending']['expired'])
        finally:
            app.changes_dir, app.runner_command, app.runner_dir, app.job = saved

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

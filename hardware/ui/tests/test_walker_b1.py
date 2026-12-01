"""Walker's B1 analyst panel: reads his saved runs only, newest first, needs a login, refuses other paths."""
import http.client
import json
import os
import pathlib
import tempfile
import threading
import unittest
from unittest import mock

from sdn_ui import WORKSPACES, walker_b1
from sdn_ui.auth import AuthStore
from sdn_ui.server import Application, create_server

ROOT = pathlib.Path(__file__).resolve().parents[1]


def save(root, name, report=None, raw=None):
    folder = pathlib.Path(root) / name
    folder.mkdir(parents=True)
    (folder / 'prompt.txt').write_text('model input')
    if report is not None or raw is not None:
        (folder / 'report.json').write_text(raw if raw is not None else json.dumps(report))
    return folder


GOOD = {'collected_at': '2026-11-30T17:24:43Z', 'run_dir': 'x', 'model': 'deepseek-flash', 'attempts': [],
        'report': {'network_health': 'critical', 'summary': 'host2 port down',
                   'anomalies_detected': [{'type': 'link_failure', 'affected_device': 'ovs2', 'severity': 'critical',
                                           'evidence': ['enp5s0f0 down'], 'description': 'host2 lost its link',
                                           'recommended_action': 'check the cable'},
                                          {'type': 'flow_anomaly', 'affected_device': 'ovs1', 'severity': 'warning',
                                           'evidence': 'one string', 'description': 'unknown rule',
                                           'recommended_action': ''}]}}


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = self.temp.name

    def test_no_folder_or_no_reports(self):
        self.assertEqual(walker_b1.report(root=pathlib.Path(self.root) / 'missing')[1]['available'], False)
        save(self.root, '20261130-153756-before_fix')  # a --no-llm run has no report.json
        code, body = walker_b1.report(root=self.root)
        self.assertEqual((code, body['available'], body['runs']), (200, False, []))

    def test_newest_run_with_a_report_is_shown_as_written(self):
        save(self.root, '20261130-164427', GOOD)
        save(self.root, '20261130-172443', GOOD)
        save(self.root, '20261130-180000-no_llm')
        save(self.root, 'calls.jsonl.d', GOOD)  # not a run name
        code, body = walker_b1.report(root=self.root)
        self.assertEqual(code, 200)
        self.assertEqual(body['runs'], ['20261130-172443', '20261130-164427'])
        self.assertEqual((body['run'], body['health'], body['model']), ('20261130-172443', 'critical', 'deepseek-flash'))
        self.assertEqual([a['device'] for a in body['anomalies']], ['ovs2', 'ovs1'])
        self.assertEqual(body['anomalies'][0]['evidence'], ['enp5s0f0 down'])
        self.assertEqual(body['anomalies'][1]['evidence'], ['one string'])

    def test_a_chosen_run_and_unknown_or_unsafe_names(self):
        save(self.root, '20261130-164427', GOOD)
        save(self.root, '20261130-172443', GOOD)
        self.assertEqual(walker_b1.report('20261130-164427', root=self.root)[1]['run'], '20261130-164427')
        for bad in ['../../etc', '20261130-999999', '/etc/passwd', '20261130-164427/../x']:
            self.assertEqual(walker_b1.report(bad, root=self.root)[0], 404, bad)

    def test_broken_or_odd_reports_do_not_fail_the_page(self):
        save(self.root, '20261130-160000', raw='{not json')
        self.assertEqual(walker_b1.report(root=self.root)[1]['available'], False)
        save(self.root, '20261130-170000', {'report': {'summary': 'x' * 9000, 'anomalies_detected': ['text', None]}})
        body = walker_b1.report(root=self.root)[1]
        self.assertTrue(body['available'])
        self.assertEqual(body['anomalies'], [])
        self.assertLess(len(body['summary']), 4100)

    def test_reading_never_writes_the_folder(self):
        save(self.root, '20261130-172443', GOOD)
        before = sorted((p, p.stat().st_mtime_ns) for p in pathlib.Path(self.root).rglob('*'))
        walker_b1.report(root=self.root)
        self.assertEqual(before, sorted((p, p.stat().st_mtime_ns) for p in pathlib.Path(self.root).rglob('*')))


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.runs = pathlib.Path(cls.temp.name) / 'walker-runs'
        save(cls.runs, '20261130-172443', GOOD)
        AuthStore(pathlib.Path(cls.temp.name) / 'auth.sqlite3').initialize('sdn', 'test-lab-password')
        cls.app = Application('hub', cls.temp.name, ROOT.parent / 'tests/fixtures/nsot.json', development=False,
                              fetch=lambda path: {'requested': path})
        cls.server = create_server(cls.app, '127.0.0.1', 0)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def get(self, path, token=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        headers = {'Host': WORKSPACES['hub']['host']}
        if token:
            headers['Cookie'] = '__Secure-sdn_session=' + token
        connection.request('GET', path, headers=headers)
        response = connection.getresponse()
        value = (response.status, response.read())
        connection.close()
        return value

    def test_needs_login_then_returns_the_newest_report(self):
        with mock.patch.object(walker_b1, 'RUNS', self.runs), \
                mock.patch.object(walker_b1, 'UI_RUNS', pathlib.Path(self.temp.name) / 'no-ui-runs'):
            self.assertEqual(self.get('/api/ai/walker')[0], 401)
            token = self.app.auth.login('sdn', 'test-lab-password', 'test')[0]
            code, body = self.get('/api/ai/walker', token)
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)['anomalies'][0]['type'], 'link_failure')
            self.assertEqual(self.get('/api/ai/walker?run=..%2F..%2Fetc', token)[0], 404)


class BothFoldersTests(unittest.TestCase):
    """Runs by hand (his folder) and runs started from the page (UI folder) are listed together, newest first."""
    def test_merged_newest_first_with_real_file_path(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            save(a, '20261130-172443', GOOD)
            save(b, '20261130-230000-ui', GOOD)
            with mock.patch.object(walker_b1, 'RUNS', pathlib.Path(a)), mock.patch.object(walker_b1, 'UI_RUNS', pathlib.Path(b)):
                code, body = walker_b1.report()
                self.assertEqual(body['runs'], ['20261130-230000-ui', '20261130-172443'])
                self.assertEqual(body['file'], str(pathlib.Path(b) / '20261130-230000-ui' / 'report.json'))
                self.assertEqual(walker_b1.report('20261130-172443')[1]['file'],
                                 str(pathlib.Path(a) / '20261130-172443' / 'report.json'))


class RunButtonTests(unittest.TestCase):
    """The Run analysis button: one background run at a time, status while running and after."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name) / 'b1runs'

    def test_start_then_busy_then_idle_with_last_result(self):
        started = []

        class Proc:
            pid = os.getpid()      # "alive" while the marker says so

        def popen(cmd, **kw):
            started.append(cmd)
            return Proc()
        code, body = walker_b1.start_run('sdn', root=self.root, popen=popen, runner='/x/run.py', python='/py')
        self.assertEqual((code, body['state']), (200, 'running'))
        self.assertEqual(started, [['/py', '/x/run.py', '--runs', str(self.root)]])
        self.assertEqual(walker_b1.start_run('sdn', root=self.root, popen=popen)[0], 409)
        self.assertEqual(walker_b1.run_status(self.root)[1]['state'], 'running')
        # the runner removes the marker and writes last-run.json when it ends
        (self.root / '.running.json').unlink()
        (self.root / 'last-run.json').write_text(json.dumps({'run': '20261130-230000-ui', 'exit_code': 0, 'error': None}))
        body = walker_b1.run_status(self.root)[1]
        self.assertEqual((body['state'], body['last']['run']), ('idle', '20261130-230000-ui'))

    def test_dead_runner_does_not_block_the_button(self):
        self.root.mkdir()
        (self.root / '.running.json').write_text(json.dumps({'pid': 2 ** 22 + 12345, 'started': 0, 'by': 'x'}))
        self.assertEqual(walker_b1.run_status(self.root)[1]['state'], 'idle')
        self.assertFalse((self.root / '.running.json').exists())


class RunRouteTests(RouteTests):
    """POST /api/ai/walker/run needs a login and the CSRF token; GET returns the status; /analyst is served."""
    test_needs_login_then_returns_the_newest_report = None

    def post(self, path, token=None, csrf=''):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        headers = {'Host': WORKSPACES['hub']['host'], 'X-CSRF-Token': csrf, 'Content-Length': '0'}
        if token:
            headers['Cookie'] = '__Secure-sdn_session=' + token
        connection.request('POST', path, headers=headers)
        response = connection.getresponse()
        value = (response.status, response.read())
        connection.close()
        return value

    def test_run_endpoint_guards_and_page(self):
        root = pathlib.Path(self.temp.name) / 'ui-b1runs'
        with mock.patch.object(walker_b1, 'UI_RUNS', root), \
                mock.patch.object(walker_b1, 'start_run', return_value=(200, {'state': 'running'})) as start:
            self.assertEqual(self.post('/api/ai/walker/run')[0], 401)
            token = self.app.auth.login('sdn', 'test-lab-password', 'test')[0]
            self.assertEqual(self.post('/api/ai/walker/run', token, 'wrong')[0], 403)
            start.assert_not_called()
            csrf = self.app.auth.session(token)['csrf']
            code, body = self.post('/api/ai/walker/run', token, csrf)
            self.assertEqual((code, json.loads(body)['state']), (200, 'running'))
            start.assert_called_once_with('sdn')
            code, body = self.get('/api/ai/walker/run', token)
            self.assertEqual((code, json.loads(body)['state']), (200, 'idle'))
            code, body = self.get('/analyst', token)
            self.assertEqual(code, 200)
            self.assertIn(b'/assets/analyst.js', body)
            self.assertEqual(self.get('/assets/analyst.js')[0], 200)


if __name__ == '__main__':
    unittest.main()

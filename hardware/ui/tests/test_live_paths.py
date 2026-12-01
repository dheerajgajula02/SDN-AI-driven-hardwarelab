"""Live-path layer: GET /api/paths is read only, needs a login, and reports each host's path and packet count."""
import http.client
import json
import pathlib
import tempfile
import threading
import unittest

from sdn_ui import WORKSPACES
from sdn_ui.auth import AuthStore
from sdn_ui.server import Application, create_server

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRIMARY = {'switches': ['ovs1', 'ovs2', 'arista2'], 'hops': [{'switch': 'ovs1', 'in_port': 4, 'out_port': 3}],
           'uses_standby_link': False}
STATUS = {'hosts': [{'ip': '192.168.100.103', 'mac': 'bc:24:11:66:fc:9f', 'dpid': 31, 'port': 4, 'last_seen': 1},
                    {'ip': '192.168.100.104', 'mac': 'bc:24:11:25:ce:c1', 'dpid': 32, 'port': 1, 'last_seen': 1}],
          'paths': {'192.168.100.103': PRIMARY, '192.168.100.104': None},
          'reroutes': [{'at': 10.0, 'reason': 'port down on ovs1', 'changes': [{'host': '192.168.100.103', 'path': PRIMARY}]}],
          'recent_packets': ['x' * 1000]}
OVS1 = {'31': [
    {'cookie': 0x444A4757D40CF51D, 'priority': 45, 'packet_count': 300, 'match': {'in_port': 4, 'nw_src': '192.168.100.103'}},
    {'cookie': 0x444A4757540CF51D, 'priority': 200, 'packet_count': 20, 'match': {'in_port': 4, 'nw_src': '192.168.100.103', 'nw_dst': '192.168.100.1'}},
    {'cookie': 0x444A4757540CF51D, 'priority': 200, 'packet_count': 999, 'match': {'in_port': 3, 'nw_src': '192.168.100.1'}},
    {'cookie': 0x4149000000000001, 'priority': 300, 'packet_count': 999, 'match': {'in_port': 4, 'nw_src': '192.168.100.103'}}]}


class LivePathsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.calls = []

        def fetch(path):
            self.calls.append(path)
            if path == '/dj/gateway/status':
                return STATUS
            if path == '/stats/flow/31':
                return OVS1
            raise OSError('switch unreachable')

        self.app = Application('hub', self.temp.name, ROOT.parent / 'tests/fixtures/nsot.json', fetch=fetch)

    def test_paths_and_packets_from_the_hosts_own_switch(self):
        body = self.app.live_paths()
        self.assertEqual(body['paths']['192.168.100.103'], {'switches': ['ovs1', 'ovs2', 'arista2'], 'uses_standby_link': False})
        self.assertIsNone(body['paths']['192.168.100.104'])
        # only gateway-app rules entering on the host's own port count; B2 and return-traffic rules do not
        self.assertEqual(body['packets'], {'192.168.100.103': 320, '192.168.100.104': None})
        self.assertEqual(body['reroutes'][0]['changes'][0]['path']['switches'], ['ovs1', 'ovs2', 'arista2'])
        self.assertNotIn('recent_packets', json.dumps(body))
        self.assertEqual(self.calls, ['/dj/gateway/status', '/stats/flow/31', '/stats/flow/32'])

    def test_answers_are_cached_briefly(self):
        self.app.live_paths()
        self.app.live_paths()
        self.assertEqual(self.calls.count('/dj/gateway/status'), 1)

    def test_only_fixed_read_only_controller_paths(self):
        for bad in ['/stats/flowentry/add', '/stats/flow/31/../x', '/dj/gateway/hosts', '/stats/flow/']:
            with self.assertRaises(ValueError, msg=bad):
                self.app.ryu_fetch(bad)


class RouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        AuthStore(pathlib.Path(cls.temp.name) / 'auth.sqlite3').initialize('sdn', 'test-lab-password')
        cls.app = Application('hub', cls.temp.name, ROOT.parent / 'tests/fixtures/nsot.json', development=False,
                              fetch=lambda path: STATUS if path == '/dj/gateway/status' else OVS1)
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

    def test_needs_login_then_returns_paths(self):
        self.assertEqual(self.get('/api/paths')[0], 401)
        token = self.app.auth.login('sdn', 'test-lab-password', 'test')[0]
        code, body = self.get('/api/paths', token)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)['packets']['192.168.100.103'], 320)

    def test_layer_assets_are_served_and_linked(self):
        token = self.app.auth.login('sdn', 'test-lab-password', 'test2')[0]
        self.assertEqual(self.get('/assets/livepaths.js')[0], 200)
        self.assertEqual(self.get('/assets/livepaths.css')[0], 200)
        page = self.get('/', token)[1].decode()
        self.assertIn('/assets/livepaths.js', page)
        self.assertIn('/assets/app.js', page)


if __name__ == '__main__':
    unittest.main()

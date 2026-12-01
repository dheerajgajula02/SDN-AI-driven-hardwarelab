import importlib.util
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch

FIXTURE = Path(__file__).resolve().parents[3] / 'tests/fixtures/nsot.json'


@unittest.skipUnless(importlib.util.find_spec('ryu'), 'Requires controller Ryu')
class BootstrapRestTests(unittest.TestCase):
    def setUp(self):
        import bootstrap_controller
        from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser
        class Wsgi:
            def register(self, c, d):self.controller, self.data = c, d
        with patch.dict('os.environ', {'SDN_NSOT': str(FIXTURE)}):
            self.app = bootstrap_controller.PhysicalBootstrap13(wsgi=Wsgi())
        self.dp = types.SimpleNamespace(id=31, ofproto=ofproto_v1_3, ofproto_parser=ofproto_v1_3_parser,
                                        address=('10.200.0.63', 51000), messages=[], close=lambda: None)
        self.dp.send_msg = self.dp.messages.append

    def api(self, path):
        from bootstrap_controller import NsotAPI
        from webob import Request
        api = NsotAPI(Request.blank('/'), None, {'app': self.app})
        handler = {'/nsot': api.nsot, '/nsot/plan': api.plan, '/nsot/status': api.status}[path]
        response = handler(Request.blank(path))
        return response.status_int, json.loads(response.body)

    def test_status_reports_sessions_and_checks_ports_against_the_nsot(self):
        code, status = self.api('/nsot/status')
        self.assertEqual((code, status['connected_count'], status['ok']), (200, 0, False))
        self.app.features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp, n_tables=254)))
        port = lambda name, no: types.SimpleNamespace(name=name.encode(), port_no=no)
        self.app.port_desc(types.SimpleNamespace(msg=types.SimpleNamespace(
            datapath=self.dp, body=[port('eno2', 2), port('eno3', 3), port('eno4', 4), port('dj-block', 100),
                                    port('br-sdn', 0xfffffffe)])))
        ovs1 = self.api('/nsot/status')[1]['switches']['ovs1']
        self.assertTrue(ovs1['connected'] and ovs1['data_ports_match'] and ovs1['management_excluded'])
        self.assertEqual(ovs1['extra_ports'], {'dj-block': 100})
        self.app.port_desc(types.SimpleNamespace(msg=types.SimpleNamespace(
            datapath=self.dp, body=[port('eno2', 2), port('eno3', 7)])))  # renumbered and missing ports
        self.assertFalse(self.api('/nsot/status')[1]['switches']['ovs1']['data_ports_match'])
        self.assertEqual((ovs1['negotiated_version'], ovs1['peer']), ('1.3', '10.200.0.63:51000'))
        self.app.gone(types.SimpleNamespace(datapath=self.dp))
        self.assertFalse(self.api('/nsot/status')[1]['switches']['ovs1']['connected'])

    def test_unknown_datapath_is_closed_and_not_reported(self):
        closed = []
        self.dp.id, self.dp.close = 99, lambda: closed.append(True)
        self.app.features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp, n_tables=1)))
        self.assertEqual(closed, [True])
        self.assertNotIn(99, self.app.sessions)

    def test_plan_is_the_cli_plan_for_every_switch(self):
        code, plan = self.api('/nsot/plan')
        self.assertEqual(code, 200)
        self.assertEqual(set(plan['switches']), {'arista1', 'arista2', 'hp1', 'ovs1', 'ovs2'})
        self.assertIn('controller tcp:10.200.0.70:6653', plan['switches']['arista1']['commands'])
        self.assertIn('version 1.3 only', plan['switches']['hp1']['commands'])
        self.assertTrue(plan['switches']['ovs1']['commands'][0].startswith('ovs-vsctl'))
        self.app.nsot['controller']['openflow_port'] = 6633
        self.assertEqual(self.api('/nsot/plan')[0], 400)

    def test_nsot_is_served_as_loaded(self):
        self.assertEqual(self.api('/nsot')[1]['controller']['ip'], '10.200.0.70')


if __name__ == '__main__':
    unittest.main()

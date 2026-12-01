"""Walker's analyst is loaded from his folder as is, and nothing is ever written there."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sdn_analyst import walker_view

FAKE = '''
def load_reference():
    return NSOT, {}
def collect_network_state(interval=5):
    CALLS.append(interval)
    return {'connected_dpids': [31]}
def build_snapshot(state, nsot, expected):
    return {'collected_at': 'now', 'switches': [{'name': 'ovs1', 'in_nsot': True, 'connected': True}],
            'ports': [{'switch': 'ovs1', 'port': 4, 'interface': 'eno4'}], 'links': [],
            'router': {'ip': '192.168.100.1/24', 'mac': 'aa', 'switch': 'ovs1', 'interface': 'eno3'},
            'flows': {'ovs1': []}, 'dhcp': {'available': True, 'clients': [
                {'mac': 'BC:24:11:66:FC:9F', 'ip': '192.168.100.103', 'switch': 'ovs1', 'port': 4}]},
            'collection_errors': []}
CALLS = []
NSOT = {'management': {'subnet': '10.200.0.0/24'}, 'protected_flows': {},
        'hosts': {'host1': {'mac': 'bc:24:11:66:fc:9f'}},
        'switches': {'ovs1': {'dpid': '000000000000001f', 'driver': 'ovs', 'openflow_ports': {'eno4': 4}}}}
'''


class WalkerViewTests(unittest.TestCase):
    def test_collect_runs_his_three_steps_and_leaves_his_folder_alone(self):
        with TemporaryDirectory() as tmp:
            (Path(tmp) / 'ai_analyst.py').write_text(FAKE)
            truth, snapshot = walker_view.collect(tmp)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ['ai_analyst.py'])
        self.assertEqual(truth['hosts']['host1']['attachment'], {'switch': 'ovs1', 'interface': 'eno4'})
        self.assertEqual(truth['connected_dpids'], [31])
        self.assertEqual(walker_view.summary(truth)['hosts'], {'host1': {'ip': '192.168.100.103', 'switch': 'ovs1', 'port': 4}})

    def test_unreachable_controller_is_an_error_not_an_empty_network(self):
        snap = {'collection_errors': ['controller REST unreachable: refused']}
        with self.assertRaises(RuntimeError) as caught:
            walker_view.truth_from_snapshot(snap, {'errors': []}, {})
        self.assertIn('controller REST unreachable', str(caught.exception))


if __name__ == '__main__':
    unittest.main()

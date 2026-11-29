import copy
import json
from pathlib import Path
import tempfile
import time
import unittest

from sdn_monitor.server import Collector, Metrics, devices, node_lines, snmp_metrics

ROOT = Path(__file__).resolve().parents[1]
NSOT = json.loads((ROOT.parent / 'tests/fixtures/nsot.json').read_text())


class Monitoring(unittest.TestCase):
    def test_inventory_includes_five_switches_router_management_and_controller(self):
        inventory = devices(NSOT)
        self.assertEqual(len(inventory), 8)
        self.assertEqual(inventory['management_switch']['ip'], '10.200.0.69')

    def test_outside_address_is_rejected(self):
        n = copy.deepcopy(NSOT)
        n['router']['mgmt_ip'] = '10.200.0.90'
        with self.assertRaises(ValueError):
            devices(n)

    def test_every_generated_metric_has_project_scope(self):
        m = Metrics()
        m.add('sdn_sample', 7, {'device': 'hp1'})
        self.assertIn('project="sdn-hardware"', m.text())

    def test_unusual_counter_is_not_changed(self):
        value = 361359276767182832
        m = Metrics()
        m.add('sdn_counter', value)
        self.assertIn(str(value), m.text())

    def test_host_exposition_retains_original_values_and_adds_identity(self):
        result = node_lines('# TYPE node_cpu_seconds_total counter\nnode_cpu_seconds_total{cpu="0",mode="idle"} 123.5\n', 'ovs1')
        self.assertTrue(result[-1].endswith(' 123.5'))
        self.assertIn('project="sdn-hardware"', result[-1])
        self.assertIn('device="ovs1"', result[-1])
        self.assertIn('cpu="0",mode="idle"', result[-1])

    def test_node_disk_and_nic_identity_does_not_duplicate_host_label(self):
        result = node_lines('node_network_receive_bytes_total{device="eno1"} 77\n', 'ovs1')[0]
        self.assertIn('source_device="eno1"', result)
        self.assertIn('device="ovs1"', result)
        self.assertEqual(result.count(',device='), 1)

    def test_snmp_untyped_timeticks_are_preserved_and_uptime_is_derived(self):
        m = Metrics()
        record = {'device': 'management_switch', 'ok': True, 'observed_at': 12,
                  'groups': {'system': {'ok': True, 'body': '.1.3.6.1.2.1.1.3.0 = 12541'}}}
        snmp_metrics(m, record)
        self.assertIn(' 12541', m.text())
        self.assertIn(' 125.41', m.text())

    def test_raw_journal_keeps_complete_original_response(self):
        with tempfile.TemporaryDirectory() as root:
            c = Collector(root, ROOT.parent / 'tests/fixtures/nsot.json')
            original = '{"byte_count":361359276767182832,"unusual":"unchanged"}'
            record = {'project': 'sdn-hardware', 'records': {'hp1:flow': {'body': original}}, 'extra': [1, 2, 3]}
            c.journal(record)
            self.assertEqual(json.loads((Path(root) / 'raw/latest.json').read_text()), record)
            import gzip
            p = next((Path(root) / 'raw').glob('*.gz'))
            self.assertEqual(json.loads(gzip.decompress(p.read_bytes())), record)

    def test_collection_error_is_not_fabricated_as_a_counter(self):
        with tempfile.TemporaryDirectory() as root:
            c = Collector(root, ROOT.parent / 'tests/fixtures/nsot.json')
            snapshot = {'started_at': time.time(), 'finished_at': time.time(), 'latest_snmp': {},
                        'records': {'connected': {'ok': False, 'observed_at': time.time(), 'error': 'TimeoutError'}}}
            text = c.build_metrics(snapshot)
            self.assertIn('sdn_source_collection_success', text)
            self.assertNotIn('sdn_port_rx_bytes{', text)
        self.assertTrue(all(line.endswith(' -1') for line in text.splitlines()
                            if line.startswith('sdn_switch_connected{')))

    def test_hardware_sensor_scale_and_storage_units_are_separate_from_raw_values(self):
        m = Metrics()
        body = '\n'.join([
            '.1.3.6.1.2.1.99.1.1.1.1.7 = INTEGER: 8',
            '.1.3.6.1.2.1.99.1.1.1.2.7 = INTEGER: 9',
            '.1.3.6.1.2.1.99.1.1.1.3.7 = INTEGER: 1',
            '.1.3.6.1.2.1.99.1.1.1.4.7 = INTEGER: 425',
            '.1.3.6.1.2.1.25.2.3.1.4.2 = INTEGER: 1024',
            '.1.3.6.1.2.1.25.2.3.1.5.2 = INTEGER: 1000',
            '.1.3.6.1.2.1.25.2.3.1.6.2 = INTEGER: 400'])
        snmp_metrics(m, {'device': 'arista1', 'ok': True, 'observed_at': 12,
                         'groups': {'sensors': {'ok': True, 'body': body}}})
        text = m.text()
        self.assertRegex(text, r'sdn_sensor_temperature_celsius\{[^\n]+ 42.5')
        self.assertRegex(text, r'sdn_device_storage_used_bytes\{[^\n]+ 409600')
        self.assertIn(' 425\n', text)

    def test_snmp_original_numeric_value_is_exposed_without_guessing(self):
        m = Metrics()
        record = {'device': 'arista1', 'ok': True, 'observed_at': 12,
                  'groups': {'system': {'ok': True, 'body': '.1.3.6.1.2.1.1.3.0 = Timeticks: 12300'}}}
        snmp_metrics(m, record)
        self.assertIn(' 12300', m.text())
        self.assertIn(' 123.0', m.text())


if __name__ == '__main__':
    unittest.main()

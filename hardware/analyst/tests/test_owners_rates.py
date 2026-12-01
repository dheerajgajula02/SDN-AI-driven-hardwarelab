"""Code-side tables added 2026-11-30: rule owners by cookie, and port rates against the usual rate."""
import json
import unittest

from sdn_analyst.evidence import rule_owners, port_rates, rate_queries, sources

NSOT = {'switches': {'ovs1': {'dpid': '1f'}, 'hp1': {'dpid': '2'}},
        'default_flows': [{'app': 'gateway', 'cookies': ['0x444A475700000001', '0x444A4757 + per-host value']},
                          {'app': 'dns', 'cookies': ['0x444A444E00000001-5']},
                          {'app': 'dhcp', 'cookies': ['0x40', '0x41']}]}


def flows(*cookies):
    return {'ok': True, 'body': json.dumps({'31': [{'cookie': c, 'table_id': 0, 'priority': 9, 'match': {},
                                                    'actions': [], 'packet_count': 3} for c in cookies]})}


class RuleOwnerTests(unittest.TestCase):
    def test_every_app_namespace_is_known(self):
        r = rule_owners(NSOT, {'ovs1:flow': flows(0x444A475700000001, 0x444A4757800000AB, 0x444A444E00000003,
                                                  0x40, 0x41, 0x4149000000000001, 0x4150000000000002),
                               'hp1:flow': flows(0)})
        self.assertEqual(r['unknown_owner_rules'], [])
        self.assertEqual(r['rules_per_owner']['ovs1']['gateway'], 2)
        self.assertEqual(r['rules_per_owner']['hp1'], {'switch default (cookie 0)': 1})

    def test_rule_from_no_known_app_is_listed_with_its_match(self):
        r = rule_owners(NSOT, {'ovs1:flow': flows(0x40, 0xDEAD00000000B101), 'hp1:flow': flows()})
        self.assertEqual([u['cookie'] for u in r['unknown_owner_rules']], ['0xdead00000000b101'])
        self.assertEqual(r['unknown_owner_rules'][0]['device'], 'ovs1')
        self.assertEqual(r['rules_per_owner']['ovs1']['UNKNOWN'], 1)

    def test_a_dns_like_prefix_with_other_low_bits_is_still_dns_but_a_near_miss_is_not(self):
        r = rule_owners(NSOT, {'ovs1:flow': flows(0x444A444EFFFFFFFF, 0x444A444F00000001), 'hp1:flow': flows()})
        self.assertEqual([u['cookie'] for u in r['unknown_owner_rules']], ['0x444a444f00000001'])

    def test_unreadable_table_is_reported_not_treated_as_empty(self):
        r = rule_owners(NSOT, {'ovs1:flow': {'ok': False}, 'hp1:flow': {'ok': True, 'body': 'not json'}})
        self.assertEqual(r['unreadable_flow_tables'], ['hp1', 'ovs1'])


def prom(rows):
    return {'ok': True, 'data': {'status': 'success', 'data': {'result': [
        {'metric': {'device': d, 'port': p, 'project': 'sdn-hardware', 'job': 'sdn_hardware'}, 'value': [1, v]}
        for d, p, v in rows]}}}


class PortRateTests(unittest.TestCase):
    def test_queries_are_scoped_to_the_sdn_job(self):
        for expr in rate_queries().values():
            self.assertIn('project="sdn-hardware",job="sdn_hardware"', expr)

    def test_surge_ratio_against_usual_rate(self):
        raw = {k: prom([]) for k in rate_queries()}
        raw['rx_packets/last_2m'] = prom([('ovs1', '4', '267.5'), ('ovs1', '2', '0.2')])
        raw['rx_packets/previous_1h_average'] = prom([('ovs1', '4', '18.1'), ('ovs1', '2', '0.01')])
        table = port_rates({'port_rates': raw, 'evaluation_time': 5})
        ports = {r['port']: r for r in table['ports']}
        self.assertEqual(ports['4']['rx_packets_per_s_last_2m'], '267.5')   # original string kept
        self.assertEqual(ports['4']['rx_packets_times_usual'], 14.8)
        self.assertEqual(ports['2']['rx_packets_times_usual'], 0.2)          # 1 packet/s floor, no fake spike

    def test_failed_query_is_visible(self):
        raw = {k: prom([]) for k in rate_queries()}
        raw['tx_bytes/last_2m'] = {'ok': False, 'error_type': 'URLError', 'http_status': None}
        self.assertIn('tx_bytes/last_2m', port_rates({'port_rates': raw})['failed_queries'])

    def test_older_inputs_without_rates_still_build_the_core(self):
        self.assertFalse(port_rates({})['available'])


if __name__ == '__main__':
    unittest.main()

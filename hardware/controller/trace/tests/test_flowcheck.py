"""Expected OpenFlow outcomes, safe unknowns, multi-table behavior and BFS comparisons."""
import copy
import json
import pathlib
import time
import unittest

from hardware_trace.engine import PathEngine
from hardware_trace.flowcheck import build_packet, crosscheck, packet_options, pipeline
from test_hardware_trace import snapshot, NSOT


def rule(actions, match=None, priority=10, table=0, cookie=0):
    return {'table_id': table, 'priority': priority, 'cookie': cookie,
            'match': {} if match is None else match, 'actions': actions}


PACKET = {'in_port': 4, 'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_src': '192.168.100.10',
          'ipv4_dst': '1.1.1.1', 'eth_src': '02:00:00:00:00:01',
          'eth_dst': '00:21:55:e7:58:00', 'vlan_vid': 0}


class PipelineTests(unittest.TestCase):
    def evaluate(self, rules, packet=None):
        return pipeline(rules, copy.deepcopy(PACKET if packet is None else packet))

    def test_empty_table_is_definite_drop_with_unknown_ingress(self):
        result = self.evaluate([], {})
        self.assertEqual(result['status'], 'drop')
        self.assertIsNone(result['steps'][0]['matched_rule'])

    def test_explicit_drop_beats_lower_priority_output(self):
        result = self.evaluate([rule(['OUTPUT:3'], priority=1), rule([], {'nw_dst': '1.1.1.0/24'}, priority=20)])
        self.assertEqual(result['status'], 'drop')
        self.assertEqual(result['steps'][0]['matched_rule']['priority'], 20)

    def test_highest_priority_rule_wins(self):
        result = self.evaluate([rule(['OUTPUT:2'], priority=1), rule(['OUTPUT:3'], priority=20)])
        self.assertEqual(result['output_port'], 3)

    def test_actual_hp_default_pipeline_drops_in_table_100(self):
        result = self.evaluate([rule(['GOTO_TABLE:100'], priority=0), rule([], table=100, priority=0),
                                rule([], table=200, priority=0)])
        self.assertEqual(result['status'], 'drop')
        self.assertEqual([s['table_id'] for s in result['steps']], [0, 100])

    def test_goto_uses_the_selected_later_table(self):
        result = self.evaluate([rule(['GOTO_TABLE:100']), rule(['OUTPUT:2'], table=100)])
        self.assertEqual(result['output_port'], 2)

    def test_table_miss_drops_pending_action_set(self):
        result = self.evaluate([rule([{'WRITE_ACTIONS': ['OUTPUT:3']}, 'GOTO_TABLE:100'])])
        self.assertEqual(result['status'], 'drop')

    def test_write_action_survives_to_pipeline_end(self):
        result = self.evaluate([rule([{'WRITE_ACTIONS': ['OUTPUT:3']}, 'GOTO_TABLE:100']), rule([], table=100)])
        self.assertEqual(result['output_port'], 3)

    def test_later_write_replaces_output_in_action_set(self):
        result = self.evaluate([rule([{'WRITE_ACTIONS': ['OUTPUT:3']}, 'GOTO_TABLE:100']),
                                rule([{'WRITE_ACTIONS': ['OUTPUT:2']}], table=100)])
        self.assertEqual(result['output_port'], 2)

    def test_clear_actions_removes_deferred_output(self):
        result = self.evaluate([rule([{'WRITE_ACTIONS': ['OUTPUT:3']}, 'GOTO_TABLE:100']),
                                rule(['CLEAR_ACTIONS'], table=100)])
        self.assertEqual(result['status'], 'drop')

    def test_applied_output_is_not_erased_by_later_drop(self):
        result = self.evaluate([rule(['OUTPUT:3', 'GOTO_TABLE:100']), rule([], table=100)])
        self.assertEqual(result['output_port'], 3)

    def test_two_applied_outputs_are_not_one_verified_path(self):
        self.assertEqual(self.evaluate([rule(['OUTPUT:2', 'OUTPUT:3'])])['status'], 'unverified')

    def test_missing_ingress_prevents_false_wildcard_output_proof(self):
        result = self.evaluate([rule(['OUTPUT:3'])], {'eth_type': 2048})
        self.assertEqual(result['status'], 'unverified')
        self.assertIn('in_port', result['missing_fields'])

    def test_unknown_high_priority_match_blocks_lower_priority_guess(self):
        result = self.evaluate([rule(['OUTPUT:3'], priority=0),
                                rule([], {'dl_src': '02:00:00:00:00:01'}, priority=20)], {'in_port': 4})
        self.assertEqual(result['status'], 'unverified')
        self.assertIn('eth_src', result['missing_fields'])

    def test_definite_mismatch_excludes_other_unknown_fields(self):
        result = self.evaluate([rule([], {'dl_src': '02:00:00:00:00:01', 'nw_proto': 17}, priority=20),
                                rule(['OUTPUT:3'], priority=0)], {'in_port': 4, 'ip_proto': 1})
        self.assertEqual(result['output_port'], 3)

    def test_equal_priority_overlap_is_not_arbitrarily_sorted(self):
        result = self.evaluate([rule(['OUTPUT:2']), rule(['OUTPUT:3'])])
        self.assertEqual(result['status'], 'unverified')

    def test_masked_mac_and_ipv4_prefix_matches(self):
        result = self.evaluate([rule(['OUTPUT:3'], {'dl_dst': '00:21:55:00:00:00/ff:ff:ff:00:00:00',
                                                   'nw_dst': '1.1.1.0/24'})])
        self.assertEqual(result['output_port'], 3)

    def test_vlan_push_set_pop_across_tables(self):
        result = self.evaluate([rule(['PUSH_VLAN:33024', 'SET_FIELD: {vlan_vid:100}', 'GOTO_TABLE:100']),
                                rule(['POP_VLAN', 'OUTPUT:3'], {'dl_vlan': '100'}, table=100)])
        self.assertEqual(result['output_port'], 3)
        self.assertEqual(result['packet_after']['vlan_vid'], 0)

    def test_vlan_mask_recognizes_tag_presence(self):
        packet = dict(PACKET, vlan_vid=0x1064)
        result = self.evaluate([rule(['OUTPUT:3'], {'vlan_vid': '0x1000/0x1000'})], packet)
        self.assertEqual(result['output_port'], 3)

    def test_metadata_write_mask_used_in_next_table(self):
        result = self.evaluate([rule(['WRITE_METADATA:0x12/0xff', 'GOTO_TABLE:100']),
                                rule(['OUTPUT:3'], {'metadata': '0x10/0xf0'}, table=100)])
        self.assertEqual(result['output_port'], 3)

    def test_ryu_metadata_string_without_mask_means_zero_wire_mask(self):
        result = self.evaluate([rule(['WRITE_METADATA:0x12', 'GOTO_TABLE:100']),
                                rule([], {'metadata': '0x12'}, table=100)])
        self.assertEqual(result['status'], 'drop')
        self.assertIsNone(result['steps'][-1]['matched_rule'])

    def test_plain_output_to_ingress_is_suppressed(self):
        self.assertEqual(self.evaluate([rule(['OUTPUT:4'])])['status'], 'drop')

    def test_reserved_in_port_explicitly_allows_reflection(self):
        self.assertEqual(self.evaluate([rule(['OUTPUT:IN_PORT'])])['output_port'], 4)

    def test_special_output_group_and_meter_are_not_guessed(self):
        for actions in [['OUTPUT:CONTROLLER'], ['OUTPUT:NORMAL'], ['OUTPUT:FLOOD'], ['GROUP:1'], ['METER:1', 'OUTPUT:3']]:
            with self.subTest(actions=actions):
                self.assertEqual(self.evaluate([rule(actions)])['status'], 'unverified')

    def test_backward_goto_is_rejected(self):
        self.assertEqual(self.evaluate([rule(['GOTO_TABLE:0'])])['status'], 'unverified')

    def test_missing_flow_fields_cannot_look_like_explicit_drop(self):
        self.assertEqual(self.evaluate([{'table_id': 0, 'priority': 0, 'match': {}}])['status'], 'unverified')


class CrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.nsot, self.snapshot = copy.deepcopy(NSOT), snapshot()
        for record in self.snapshot['switches'].values():
            record.update(flows=[], flows_observed_at=time.time())
        self.plan = PathEngine(self.nsot, self.snapshot).plan('ovs1', '1.1.1.1')

    def verify(self, packet=None):
        return crosscheck(self.nsot, self.snapshot, self.plan, packet)

    def rules_for_plan(self):
        for hop in self.plan['hops']:
            if hop['kind'] == 'switch' and hop['out_port'] is not None:
                self.snapshot['switches'][hop['name']]['flows'] = [rule(['OUTPUT:' + str(hop['out_port'])])]

    def test_live_no_forwarding_baseline_is_drop_despite_bfs_path(self):
        result = self.verify()
        self.assertEqual(self.plan['status'], 'boundary_reached')
        self.assertEqual(result['status'], 'drop')
        self.assertEqual(result['first_issue']['switch'], 'ovs1')
        self.assertFalse(result['rules_agree'])
        self.assertEqual(result['hops'][1]['status'], 'not_reached')

    def test_fully_supported_path_agrees_without_delivery_claim(self):
        self.rules_for_plan()
        result = self.verify({'in_port': 4})
        self.assertEqual(result['status'], 'matches')
        self.assertTrue(result['rules_agree'])
        self.assertFalse(result['packet_delivery_verified'])
        self.assertEqual(result['hops'][-1]['status'], 'route_lookup_only')

    def test_wrong_output_detected_without_a_second_route_search(self):
        self.rules_for_plan()
        self.snapshot['switches']['ovs1']['flows'] = [rule(['OUTPUT:2'])]
        result = self.verify({'in_port': 4})
        self.assertEqual(result['status'], 'different_output')
        self.assertEqual(result['first_issue']['actual_output'], 2)
        self.assertEqual(result['first_issue']['expected_output'], 3)

    def test_absent_packet_fields_are_explicit(self):
        self.rules_for_plan()
        result = self.verify()
        self.assertEqual(result['status'], 'unverified')
        self.assertIsNone(result['rules_agree'])
        self.assertIn('in_port', result['first_issue']['missing_fields'])

    def test_host_named_by_ip_gets_the_same_packet_as_by_name(self):
        self.nsot['hosts']['host1'].update(ip='192.168.100.103', mac='02:00:00:00:00:10')
        by_name = build_packet(self.nsot, {'source': 'host1', 'destination': '1.1.1.1', 'hops': []})
        by_ip = build_packet(self.nsot, {'source': '192.168.100.103', 'destination': '1.1.1.1', 'hops': []})
        self.assertEqual(by_ip, by_name)
        self.assertEqual(by_ip['ipv4_src'], '192.168.100.103')

    def test_stale_or_failed_flow_read_is_not_an_empty_table(self):
        self.snapshot['switches']['ovs1']['flow_error'] = 'TimeoutError'
        self.assertEqual(self.verify()['status'], 'unverified')
        del self.snapshot['switches']['ovs1']['flow_error']
        self.snapshot['switches']['ovs1']['flows_observed_at'] -= 60
        self.assertEqual(self.verify()['status'], 'unverified')

    def test_rewrites_are_carried_to_later_switches(self):
        self.rules_for_plan()
        self.snapshot['switches']['ovs1']['flows'] = [rule(['SET_FIELD: {eth_dst:02:00:00:00:00:99}', 'OUTPUT:3'])]
        self.snapshot['switches']['ovs2']['flows'] = [rule(['OUTPUT:4'], {'dl_dst': '02:00:00:00:00:99'})]
        self.assertEqual(self.verify({'in_port': 4})['status'], 'matches')

    def test_switch_destination_does_not_require_egress_from_destination(self):
        self.plan = PathEngine(self.nsot, self.snapshot).plan('ovs1', 'arista2')
        self.rules_for_plan()
        result = self.verify({'in_port': 4})
        self.assertEqual(result['status'], 'matches')
        self.assertEqual(result['hops'][-1]['status'], 'endpoint_reached')

    def test_no_path_does_not_claim_rule_agreement(self):
        self.plan['lab_path_complete'] = False
        self.assertEqual(self.verify()['status'], 'no_calculated_path')

    def test_packet_validation_rejects_invalid_and_conflicting_inputs(self):
        for value in ['[]', '{bad', {'in_port': 4.5}, {'eth_dst': 'not-a-mac'}, {'vlan_vid': 4096}, {'url': 'http://outside'}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                packet_options(value)
        with self.assertRaises(ValueError):
            self.verify({'in_port': 1})  # management/unknown port is not a data ingress
        with self.assertRaises(ValueError):
            self.verify({'ipv4_dst': '8.8.8.8'})


if __name__ == '__main__':
    unittest.main()

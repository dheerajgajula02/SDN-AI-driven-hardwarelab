"""Path/route correctness, empirical shutdown replay, and conservative failure handling."""
import copy
import itertools
import json
import pathlib
import time
import unittest

from hardware_trace.collect import Collector, router_snapshot
from hardware_trace.engine import PathEngine
from hardware_trace.inventory import validate
from hardware_trace.routing import RouteError, lookup, parse_interfaces, parse_routes

ROOT = pathlib.Path(__file__).resolve().parents[1]
NSOT = json.loads((ROOT.parents[1] / 'tests/fixtures/nsot.json').read_text())
ROUTER = json.loads((ROOT / 'tests/fixtures/router_cli.json').read_text())


def snapshot():
    now = time.time()
    data = {'started_at': now, 'finished_at': now, 'switches': {}, 'router': router_snapshot(ROUTER)}
    for name, sw in NSOT['switches'].items():
        data['switches'][name] = {'observed_at': now, 'connected': True, 'ports': [
            {'port_no': p, 'name': interface, 'config': 0, 'state': 4 if name == 'hp1' else 0}
            for interface, p in sw['openflow_ports'].items()]}
    return data


def port(data, name, number):
    return next(p for p in data['switches'][name]['ports'] if p['port_no'] == number)


class Paths(unittest.TestCase):
    def setUp(self):
        self.n, self.s = copy.deepcopy(NSOT), snapshot()

    def plan(self, src='ovs1', dst='arista2'):
        return PathEngine(self.n, self.s).plan(src, dst)

    def test_normal_shortest_path_and_port_numbers(self):
        r = self.plan()
        self.assertEqual(r['nodes'], ['ovs1', 'ovs2', 'arista2'])
        self.assertEqual([(h['in_port'], h['out_port']) for h in r['hops']], [(None, 3), (3, 4), (19, None)])
        self.assertFalse(r['forwarding_verified'])
        self.assertEqual(r['mode'], 'topology_prediction')

    def test_direct_link_failure_uses_physical_alternate(self):
        port(self.s, 'ovs1', 3)['state'] = 1
        r = self.plan()
        self.assertEqual(r['nodes'], ['ovs1', 'arista1', 'hp1', 'ovs2', 'arista2'])
        self.assertTrue(any(e['standby'] for e in r['links']))

    def test_empirical_arista_down_hp_still_up_is_excluded(self):
        port(self.s, 'arista1', 19).update(config=1, state=1)
        self.assertEqual(port(self.s, 'hp1', 1)['state'], 4)
        r = self.plan('arista1', 'hp1')
        self.assertEqual(r['nodes'], ['arista1', 'ovs1', 'ovs2', 'hp1'])

    def test_empirical_hp_down_and_arista_down_is_excluded(self):
        port(self.s, 'hp1', 1).update(config=1, state=1)
        port(self.s, 'arista1', 19).update(config=1, state=1)
        self.assertEqual(self.plan('arista1', 'hp1')['nodes'], ['arista1', 'ovs1', 'ovs2', 'hp1'])

    def test_admin_down_without_link_down_is_excluded(self):
        port(self.s, 'ovs1', 3)['config'] = 1
        self.assertEqual(len(self.plan()['nodes']), 5)

    def test_no_forward_flag_is_excluded(self):
        port(self.s, 'ovs1', 3)['config'] = 32
        self.assertEqual(len(self.plan()['nodes']), 5)

    def test_hp_live_bit_is_not_a_down_bit(self):
        self.assertEqual(self.plan('arista1', 'hp1')['nodes'], ['arista1', 'hp1'])

    def test_multiple_failures_disconnect_source(self):
        port(self.s, 'ovs1', 3)['state'] = 1
        port(self.s, 'ovs1', 2)['state'] = 1
        self.assertEqual(self.plan()['status'], 'no_verified_path')

    def test_stale_switch_not_used(self):
        self.s['switches']['ovs2']['observed_at'] -= 60
        self.assertEqual(self.plan()['status'], 'no_verified_path')

    def test_missing_port_not_assumed_up(self):
        self.s['switches']['ovs1']['ports'] = [p for p in self.s['switches']['ovs1']['ports'] if p['port_no'] != 3]
        self.assertEqual(len(self.plan()['nodes']), 5)

    def test_disconnected_switch_endpoint_rejected_even_for_zero_hops(self):
        self.s['switches']['ovs1']['connected'] = False
        self.assertEqual(self.plan('ovs1', 'ovs1')['status'], 'endpoint_unavailable')

    def test_future_observations_are_not_trusted(self):
        self.s['switches']['ovs1']['observed_at'] += 60
        self.assertEqual(self.plan()['status'], 'endpoint_unavailable')

    def test_same_switch_zero_link_path(self):
        r = self.plan('ovs1', 'ovs1')
        self.assertTrue(r['complete'])
        self.assertEqual(r['nodes'], ['ovs1'])

    def test_missing_physical_host_is_explicit(self):
        self.assertEqual(self.plan('host1', '1.1.1.1')['status'], 'unresolved_host')

    def test_management_destination_excluded(self):
        self.assertEqual(self.plan('ovs1', '10.200.0.69')['status'], 'outside_data_scope')

    def test_unknown_lan_host_not_sent_to_default_route(self):
        self.assertEqual(self.plan('ovs1', '192.168.100.77')['status'], 'unresolved_destination')

    def test_router_hop_is_after_arista2_not_hp(self):
        r = self.plan('ovs1', 'router')
        self.assertEqual(r['nodes'], ['ovs1', 'ovs2', 'arista2', 'internet_router'])
        self.assertEqual(r['hops'][-2]['out_interface'], 'Ethernet18')
        self.assertEqual(r['hops'][-1]['in_interface'], 'GigabitEthernet0/0')

    def test_default_gateway_wan_route_and_external_boundary(self):
        r = self.plan('ovs1', '1.1.1.1')
        self.assertEqual(r['status'], 'boundary_reached')
        self.assertFalse(r['complete'])
        self.assertTrue(r['lab_path_complete'])
        hop = r['hops'][-1]
        self.assertEqual(hop['out_interface'], 'GigabitEthernet0/1')
        self.assertEqual(hop['route']['prefix'], '0.0.0.0/0')
        self.assertEqual(hop['route']['next_hop'], '198.11.21.1')

    def test_router_wan_down(self):
        self.s['router']['interfaces']['GigabitEthernet0/1']['up'] = False
        self.assertEqual(self.plan('ovs1', '1.1.1.1')['status'], 'router_output_unavailable')

    def test_router_lan_down_breaks_attachment(self):
        self.s['router']['interfaces']['GigabitEthernet0/0']['up'] = False
        self.assertEqual(self.plan('ovs1', 'router')['status'], 'no_verified_path')

    def test_router_stale_does_not_guess_default(self):
        self.s['router']['observed_at'] -= 60
        self.assertEqual(self.plan('ovs1', '1.1.1.1')['status'], 'no_verified_path')

    def test_missing_default_route(self):
        self.s['router']['routes'] = [r for r in self.s['router']['routes'] if r['prefix'] != '0.0.0.0/0']
        self.assertEqual(self.plan('ovs1', '1.1.1.1')['status'], 'route_unavailable')

    def test_router_local_wan_address_not_traced_beyond_router(self):
        r = self.plan('ovs1', '198.11.21.113')
        self.assertEqual(r['status'], 'router_local')
        self.assertIsNone(r['hops'][-1]['out_interface'])

    def test_management_route_cannot_be_a_data_continuation(self):
        self.assertEqual(self.plan('ovs1', '192.168.200.11')['status'], 'outside_data_scope')

    def test_policy_routing_is_not_silently_ignored(self):
        self.s['router']['policy_routing'] = ['GigabitEthernet0/0 custom-policy']
        self.assertEqual(self.plan('ovs1', '1.1.1.1')['status'], 'unsupported_router_policy')

    def test_addressed_host_on_router_lan_uses_gateway(self):
        self.n['hosts']['host1'].update(ip='192.168.100.10/24', mac='02:00:00:00:00:10')
        self.assertEqual(self.plan('host1', '1.1.1.1')['status'], 'boundary_reached')
        self.assertEqual(self.plan('host1', 'router')['hops'][0]['in_port'], 4)

    def test_host_ip_recorded_without_prefix_is_on_the_router_lan(self):
        # The real NSOT stores DHCP host IPs bare (192.168.100.103), not as /24 interfaces.
        self.n['hosts']['host1'].update(ip='192.168.100.103', mac='02:00:00:00:00:10')
        self.assertEqual(self.plan('host1', '1.1.1.1')['status'], 'boundary_reached')
        self.assertEqual(self.plan('192.168.100.103', '192.168.100.1')['status'], 'path_found')
        self.n['hosts']['host1'].update(ip='192.0.2.10', mac='02:00:00:00:00:10')  # bare and off the LAN: still refused
        self.assertEqual(self.plan('host1', '1.1.1.1')['status'], 'gateway_not_defined')

    def test_unconfigured_source_subnet_not_assumed_to_use_gateway(self):
        self.n['hosts']['host1'].update(ip='192.0.2.10/24', mac='02:00:00:00:00:10')
        self.assertEqual(self.plan('host1', '1.1.1.1')['status'], 'gateway_not_defined')

    def test_bfs_against_exhaustive_simple_path_oracle(self):
        # Independent exhaustive enumeration for every failure subset of 5 links.
        names = list(self.n['switches'])
        for failed_bits in itertools.product([False, True], repeat=len(self.n['links'])):
            data = snapshot()
            adjacency = {name: [] for name in names}
            for link, failed in zip(self.n['links'], failed_bits):
                if failed:
                    sw = self.n['switches'][link['a']]
                    port(data, link['a'], sw['openflow_ports'][link['a_interface']])['state'] = 1
                else:
                    adjacency[link['a']].append(link['b'])
                    adjacency[link['b']].append(link['a'])

            def lengths(current, target, visited):
                if current == target:
                    return [len(visited) - 1]
                return [length for peer in adjacency[current] if peer not in visited
                        for length in lengths(peer, target, visited + [peer])]

            engine = PathEngine(self.n, data)
            for src, dst in itertools.permutations(names, 2):
                expected = lengths(src, dst, [src])
                found = engine.plan(src, dst)
                if expected:
                    self.assertEqual(len(found['links']), min(expected), (failed_bits, src, dst))
                    self.assertEqual(len(found['nodes']), len(set(found['nodes'])))
                else:
                    self.assertEqual(found['status'], 'no_verified_path')


class RoutesAndGuards(unittest.TestCase):
    def test_live_fixture_parses_prefixes_and_interfaces(self):
        r = router_snapshot(ROUTER)
        self.assertTrue(r['interfaces']['GigabitEthernet0/0']['up'])
        self.assertEqual(lookup(r['routes'], '1.1.1.1')['interface'], 'GigabitEthernet0/1')

    def test_more_specific_route_wins(self):
        routes = parse_routes('Gateway of last resort is 198.11.21.1\n'
                              'S* 0.0.0.0/0 [1/0] via 198.11.21.1\n'
                              'C 198.11.21.0/24 is directly connected, GigabitEthernet0/1\n'
                              'S 1.1.1.0/24 [1/0] via 192.168.100.2\n'
                              'C 192.168.100.0/24 is directly connected, GigabitEthernet0/0')
        self.assertEqual(lookup(routes, '1.1.1.1')['interface'], 'GigabitEthernet0/0')

    def test_equal_cost_routes_are_explicitly_ambiguous(self):
        routes = parse_routes('S 1.1.1.0/24 [1/0] via 198.11.21.1\n'
                              '                  [1/0] via 198.11.21.2')
        with self.assertRaisesRegex(RouteError, 'equal-cost'):
            lookup(routes, '1.1.1.1')

    def test_recursive_route_loop_is_bounded(self):
        routes = parse_routes('S* 0.0.0.0/0 [1/0] via 198.11.21.1')
        with self.assertRaises(RouteError):
            lookup(routes, '1.1.1.1')

    def test_bad_router_output_is_not_a_default_route(self):
        with self.assertRaises(RouteError):
            parse_routes('% Invalid input detected')
        with self.assertRaises(RouteError):
            parse_interfaces('connection failed')

    def test_unsupported_more_specific_route_fails_closed(self):
        with self.assertRaises(RouteError):
            parse_routes('S* 0.0.0.0/0 [1/0] via 198.11.21.1\nS 1.1.1.0/24 unsupported-output')

    def test_outside_machine_address_rejected_before_collection(self):
        n = copy.deepcopy(NSOT)
        n['controller']['ip'] = '10.200.0.71'
        with self.assertRaises(ValueError):
            Collector(n, ROOT)

    def test_management_attachment_rejected(self):
        n = copy.deepcopy(NSOT)
        n['links'][0]['a_interface'] = 'Management1'
        with self.assertRaises(ValueError):
            validate(n)

    def test_wrong_endpoint_and_unsafe_input_rejected(self):
        engine = PathEngine(NSOT, snapshot())
        for value in [None, '', 'unknown', 'http://10.200.0.71', 'x' * 129]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                engine.resolve(value)


if __name__ == '__main__':
    unittest.main()

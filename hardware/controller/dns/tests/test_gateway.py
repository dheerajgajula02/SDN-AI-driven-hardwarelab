import copy
import ipaddress
import json
from pathlib import Path
import struct
import unittest

from sdn_gateway.core import GatewayEngine, COOKIE_BASE, COOKIE_MASK, mac_bytes, parse_frame

ROOT = Path(__file__).resolve().parents[1]
HOST = '192.168.100.100'
MAC = '5c:26:0a:24:8f:5a'
GW = '192.168.100.1'
GMAC = '00:21:55:e7:58:00'


def arp(src=HOST, dst=GW, smac=MAC, dmac='ff:ff:ff:ff:ff:ff', op=1):
    dest = bytes.fromhex(dmac.replace(':', ''))
    sender = mac_bytes(smac)
    return struct.pack('!6s6sH', dest, sender, 0x0806) + struct.pack(
        '!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, op, sender,
        ipaddress.ip_address(src).packed, b'\0' * 6, ipaddress.ip_address(dst).packed)


def icmp(src=HOST, dst=GW, smac=MAC, dmac=GMAC):
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 28, 1, 0, 64, 1, 0,
                         ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed)
    return mac_bytes(dmac) + mac_bytes(smac) + b'\x08\x00' + header + b'\x08\0\0\0\0\1\0\1'


def engine(nsot=None):
    n = copy.deepcopy(nsot) if nsot else json.loads((ROOT.parents[1] / 'tests/fixtures/nsot.json').read_text())
    result = GatewayEngine(n, clock=lambda: 100)
    t = result.topology
    for dp, ports in t.allowed.items():
        t.connected.add(dp)
        for p in ports:
            t.port(dp, p, 0, 4)
    return result


class GatewayTests(unittest.TestCase):
    def test_arp_traverses_all_three_switches_as_unicast(self):
        e = engine();frame = arp()
        for dp, ingress, output in [(31, 4, 3), (32, 3, 4), (122196462433, 19, 18)]:
            result = e.handle(dp, ingress, frame)
            self.assertEqual(result['out_port'], output)
            frame = result['data']
            self.assertEqual(frame[:6], mac_bytes(GMAC))
            self.assertEqual(frame[6:], arp()[6:])
        self.assertEqual(e.counts['arp_forwarded'], 3)
        self.assertEqual(e.hosts[HOST]['dpid'], 31)

    def test_actual_gateway_reply_returns_over_all_hops(self):
        e = engine();e.handle(31, 4, arp())
        frame = arp(GW, HOST, GMAC, MAC, 2)
        for dp, ingress, output in [(122196462433, 18, 19), (32, 4, 3), (31, 3, 4)]:
            result = e.handle(dp, ingress, frame)
            self.assertEqual(result['out_port'], output)
            frame = result['data'];self.assertEqual(frame[:6], mac_bytes(MAC))

    def test_gateway_broadcast_request_is_unicast_before_entering_fabric(self):
        e = engine();e.handle(31, 4, arp())
        result = e.handle(122196462433, 18, arp(GW, HOST, GMAC))
        self.assertEqual(result['out_port'], 19)
        self.assertEqual(result['data'][:6], mac_bytes(MAC))

    def test_icmp_bootstrap_works_with_existing_host_arp_cache(self):
        e = engine();r = e.handle(31, 4, icmp())
        self.assertEqual(r['out_port'], 3)
        self.assertEqual(r['protocol'], 'icmp')
        plans = e.flow_plan(r['host'], r['path'])
        self.assertEqual(len(plans), 12)
        self.assertEqual({p['dpid'] for p in plans}, {31, 32, 122196462433})
        for p in plans:
            self.assertEqual(p['cookie'] & COOKIE_MASK, COOKIE_BASE)
            self.assertIn(p['output'], e.topology.allowed[p['dpid']])
            self.assertNotEqual(p['match']['in_port'], p['output'])
        pings = [p for p in plans if p['priority'] == 200]
        self.assertEqual(len(pings), 6)
        self.assertTrue(all(p['match']['ip_proto'] == 1 and p['idle_timeout'] == 120 for p in pings))

    def test_default_route_gives_the_host_internet_access_below_every_other_rule(self):
        from sdn_gateway.core import INTERNET_PRIORITY, is_default_route
        e = engine();r = e.handle(31, 4, arp())
        routes = [p for p in e.flow_plan(r['host'], r['path']) if p['priority'] == INTERNET_PRIORITY]
        self.assertEqual(len(routes), 6)
        self.assertLess(INTERNET_PRIORITY, 50)  # Walker's DHCP rules, the DNS punts and every AI rule stay above it
        for p in routes:
            self.assertTrue(is_default_route(p['cookie']))
            self.assertNotIn('ip_proto', p['match'])
            self.assertEqual(p['idle_timeout'], 0)
        out = [p['match'] for p in routes if p['dpid'] == 31 and p['match']['in_port'] == 4][0]
        self.assertEqual(out, {'in_port': 4, 'eth_type': 0x0800, 'ipv4_src': HOST, 'eth_src': MAC, 'eth_dst': GMAC})
        back = [p['match'] for p in routes if p['dpid'] == 122196462433 and p['match']['in_port'] == 18][0]
        self.assertEqual(back, {'in_port': 18, 'eth_type': 0x0800, 'ipv4_dst': HOST, 'eth_src': GMAC, 'eth_dst': MAC})
        ping_cookie = [p for p in e.flow_plan(r['host'], r['path']) if p['priority'] == 200][0]['cookie']
        self.assertFalse(is_default_route(ping_cookie))

    def test_failover_path_through_hp_uses_only_fields_its_table_100_accepts(self):
        from sdn_gateway.core import HP_NEXT_TABLE_COOKIE
        e = engine();e.topology.port(31, 3, 1, 1)  # primary OVS1-OVS2 link down
        r = e.handle(31, 4, arp())
        self.assertEqual(r['out_port'], 2)
        self.assertTrue(e.path_text(r['path'])['uses_standby_link'])
        hp = [p for p in e.flow_plan(r['host'], r['path']) if p['dpid'] == 28147649198985280]
        self.assertEqual(len(hp), 4)
        for p in hp:
            self.assertEqual(p['table_id'], 100)
            self.assertFalse({'eth_src', 'eth_dst'} & set(p['match']))
            self.assertEqual(p['match']['eth_type'], 0x0800)
        boot = e.boot_rules(28147649198985280)
        self.assertEqual({(b['table_id'], b['priority']) for b in boot}, {(100, 80), (100, 1), (200, 80)})
        self.assertEqual([b['goto'] for b in boot if b.get('goto')], [200])
        self.assertEqual([b['cookie'] for b in boot if b.get('goto')], [HP_NEXT_TABLE_COOKIE])
        arp_rule = [b for b in boot if b['match'].get('eth_type') == 0x0806][0]
        self.assertEqual(arp_rule['table_id'], 200)
        self.assertTrue(all(b['table_id'] == 0 for b in e.boot_rules(31)))
        e.topology.port(31, 3, 0, 4)  # primary back: the host returns to it
        self.assertFalse(e.path_text(e.routes()[HOST][1])['uses_standby_link'])

    def test_multiple_hosts_are_distinct(self):
        e = engine();a = e.handle(31, 4, arp())
        n = e.topology.nsot;n['switches']['ovs2']['data_interfaces'].append('usb-test')
        n['switches']['ovs2']['openflow_ports']['usb-test'] = 5
        e = engine(n);a = e.handle(31, 4, arp())
        b = e.handle(32, 5, arp('192.168.100.101', GW, '02:00:00:00:00:02'))
        self.assertEqual(b['path'], [(32, 5, 4), (122196462433, 19, 18)])
        self.assertNotEqual(e.flow_plan(a['host'], a['path'])[0]['cookie'],
                            e.flow_plan(b['host'], b['path'])[0]['cookie'])

    def test_new_ovs1_access_port_and_host_move(self):
        n = json.loads((ROOT.parents[1] / 'tests/fixtures/nsot.json').read_text())
        n['switches']['ovs1']['data_interfaces'].append('usb-test')
        n['switches']['ovs1']['openflow_ports']['usb-test'] = 5
        e = engine(n);e.handle(31, 4, arp())
        moved = e.handle(31, 5, arp())
        self.assertEqual(moved['host']['port'], 5)
        self.assertEqual(e.handle(31, 3, arp(GW, HOST, GMAC, MAC, 2))['out_port'], 5)

    def test_transit_cannot_create_or_move_host_binding(self):
        e = engine();self.assertIsNone(e.handle(32, 3, arp())['out_port'])
        self.assertFalse(e.hosts)
        e.handle(31, 4, arp());e.handle(32, 3, arp())
        self.assertEqual(e.hosts[HOST]['dpid'], 31)
        self.assertIsNone(e.handle(32, 2, arp())['out_port'])

    def test_management_and_local_ports_never_forward(self):
        e = engine()
        for p in (1, 0xfffffffe, 0xfffffffb, 1234):
            self.assertIsNone(e.handle(31, p, arp())['out_port'])
        self.assertFalse(e.hosts)

    def test_conflicting_source_and_wrong_gateway_mac_drop(self):
        e = engine();e.handle(31, 4, arp())
        self.assertIsNone(e.handle(31, 4, arp(smac='02:00:00:00:00:02'))['out_port'])
        self.assertIsNone(e.handle(122196462433, 18, arp(GW, HOST, '02:00:00:00:00:02', MAC, 2))['out_port'])

    def test_gateway_identity_from_host_port_cannot_spoof_reverse_direction(self):
        e = engine();e.handle(31, 4, arp())
        self.assertIsNone(e.handle(31, 4, arp(GW, HOST, GMAC, MAC, 2))['out_port'])

    def test_down_and_stale_ports_prevent_forwarding(self):
        e = engine();t = e.topology;t.port(31, 3, 1, 1)
        result = e.handle(31, 4, arp())
        self.assertEqual([h[0] for h in result['path']], [31, 122194256519, 28147649198985280, 32, 122196462433])
        t.port(122194256519, 19, 1, 1)
        self.assertIsNone(e.handle(31, 4, arp())['out_port'])
        e = engine();e.topology.clock = lambda: 146
        self.assertIsNone(e.handle(31, 4, arp())['out_port'])

    def test_non_gateway_outside_subnet_or_zero_source_drop(self):
        e = engine()
        for f in [arp(dst='192.168.100.50'), arp(src='0.0.0.0'), arp(src='10.200.0.63'), arp(src=GW), arp(src='192.168.100.255')]:
            self.assertIsNone(e.handle(31, 4, f)['out_port'])

    def test_unsupported_malformed_or_vlan_frames_are_ignored(self):
        for f in (b'', arp()[:30], b'\0' * 60, arp()[:12] + b'\x81\x00' + arp()[14:]):
            self.assertIsNone(parse_frame(f))

    def test_management_interface_inventory_is_rejected(self):
        n = json.loads((ROOT.parents[1] / 'tests/fixtures/nsot.json').read_text())
        n['switches']['ovs1']['data_interfaces'].append('eno1')
        n['switches']['ovs1']['openflow_ports']['eno1'] = 1
        with self.assertRaises(ValueError):engine(n)

    def test_primary_stage_does_not_route_through_unconfigured_hp(self):
        e = engine();t = e.topology
        t.forwarders = {t.dpids[n] for n in ['ovs1', 'ovs2', 'arista2']}
        t.port(31, 3, 1, 1)
        self.assertIsNone(e.handle(31, 4, arp())['out_port'])


if __name__ == '__main__':
    unittest.main()

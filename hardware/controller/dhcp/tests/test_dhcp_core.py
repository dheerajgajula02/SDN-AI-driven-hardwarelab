"""Offline tests for dhcp_core against the real lab NSOT (copied from the controller).

Run:  python3 -m unittest discover -s tests -v   (from the lab9-dhcp folder)
"""
import copy
import json
import os
import socket
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import dhcp_core as dc  # noqa: E402

NSOT = json.load(open(os.path.join(HERE, 'nsot_hardware.json')))
A1, A2, HP, O1, O2 = 0x1c73586287, 0x1c737a0b61, 0x0064002347c49040, 31, 32
ROUTER_MAC = '00:21:55:e7:58:00'
HOST_MAC = '52:54:00:aa:bb:01'


def ip_checksum(hdr):
    s = sum(struct.unpack('!10H', hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def dhcp_frame(msg_type, src_mac=HOST_MAC, eth_dst='ff:ff:ff:ff:ff:ff', sport=68, dport=67,
               ip_src='0.0.0.0', ip_dst='255.255.255.255', yiaddr='0.0.0.0', chaddr=HOST_MAC, vlan=None,
               options=b''):
    bootp = bytearray(240)
    bootp[0] = 1 if sport == 68 else 2
    bootp[1], bootp[2] = 1, 6
    bootp[4:8] = struct.pack('!I', 0x1234abcd)
    bootp[16:20] = socket.inet_aton(yiaddr)
    bootp[28:34] = dc.mac_to_bytes(chaddr)
    bootp[236:240] = dc.DHCP_MAGIC
    bootp += bytes([53, 1, msg_type]) + options + bytes([255])
    udp = struct.pack('!HHHH', sport, dport, 8 + len(bootp), 0) + bytes(bootp)
    ip = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                               socket.inet_aton(ip_src), socket.inet_aton(ip_dst)))
    ip[10:12] = struct.pack('!H', ip_checksum(bytes(ip)))
    eth = dc.mac_to_bytes(eth_dst) + dc.mac_to_bytes(src_mac)
    if vlan is not None:
        eth += struct.pack('!HH', 0x8100, vlan)
    eth += struct.pack('!H', 0x0800)
    return eth + bytes(ip) + udp


class TopologyTests(unittest.TestCase):
    def setUp(self):
        self.t = dc.Topology(NSOT)

    def test_router_location(self):
        self.assertEqual((self.t.router_dpid, self.t.router_port), (A2, 18))
        self.assertEqual(self.t.router_mac, ROUTER_MAC)

    def test_roles(self):
        self.assertEqual(self.t.role(O1, 4), dc.ROLE_EDGE)      # Host1 port
        self.assertEqual(self.t.role(O1, 3), dc.ROLE_LINK)
        self.assertEqual(self.t.role(A2, 18), dc.ROLE_ROUTER)
        self.assertEqual(self.t.role(A2, 7), dc.ROLE_EDGE)      # a port added later

    def test_primary_path_ovs1_to_router(self):
        self.assertEqual(self.t.next_hop(O1, A2), 3)   # ovs1 eno3 -> ovs2
        self.assertEqual(self.t.next_hop(O2, A2), 4)   # ovs2 eno4 -> arista2

    def test_every_switch_reaches_router(self):
        for dpid in (A1, HP, O1, O2):
            self.assertIsNotNone(self.t.next_hop(dpid, A2), self.t.name(dpid))

    def test_standby_only_used_when_needed(self):
        # arista1 normally reaches the router via ovs1 (Et18), not the standby Et19
        self.assertEqual(self.t.next_hop(A1, A2), 18)
        # if arista1 Et18 is down, arista1 must use the standby link to hp1
        self.assertEqual(self.t.next_hop(A1, A2, {(A1, 18)}), 19)

    def test_failover_when_ovs1_ovs2_link_down(self):
        down = {(O1, 3)}
        self.assertEqual(self.t.next_hop(O1, A2, down), 2)  # via arista1 -> hp1 -> ovs2

    def test_unreachable(self):
        self.assertIsNone(self.t.next_hop(O1, A2, {(O2, 4)}))  # only link to arista2 is down


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.e = dc.DhcpEngine(dc.Topology(NSOT))

    def walk(self, dpid, in_port, frame, max_hops=10):
        """Follow the engine hop by hop like the real switches would."""
        t = self.e.topo
        hops = []
        for _ in range(max_hops):
            out, frame = self.e.handle(dpid, in_port, frame)
            hops.append((t.name(dpid), in_port, out))
            if out is None:
                return hops, frame, None
            if t.role(dpid, out) != dc.ROLE_LINK:
                return hops, frame, (dpid, out)
            for a, b, _ in t.links:
                if a == (dpid, out):
                    dpid, in_port = b
                    break
                if b == (dpid, out):
                    dpid, in_port = a
                    break
        self.fail('loop')

    def test_discover_from_host1_is_unicast_to_router(self):
        hops, frame, end = self.walk(O1, 4, dhcp_frame(1))
        self.assertEqual(end, (A2, 18))
        self.assertEqual([h[0] for h in hops], ['ovs1', 'ovs2', 'arista2'])
        self.assertEqual(dc.bytes_to_mac(frame[0:6]), ROUTER_MAC)
        info = dc.parse_dhcp(frame)
        self.assertEqual(info['ip_dst'], '255.255.255.255')  # kept: client has no IP yet
        self.assertEqual(self.e.stats['rewritten_to_unicast'], 1)  # only at the edge

    def test_full_exchange_reply_reaches_host(self):
        self.walk(O1, 4, dhcp_frame(1))
        offer = dhcp_frame(2, src_mac=ROUTER_MAC, eth_dst=HOST_MAC, sport=67, dport=68,
                           ip_src='192.168.100.1', ip_dst='192.168.100.50', yiaddr='192.168.100.50')
        hops, _, end = self.walk(A2, 18, offer)
        self.assertEqual(end, (O1, 4))
        self.assertEqual([h[0] for h in hops], ['arista2', 'ovs2', 'ovs1'])
        ack = dhcp_frame(5, src_mac=ROUTER_MAC, eth_dst=HOST_MAC, sport=67, dport=68,
                         ip_src='192.168.100.1', ip_dst='192.168.100.50', yiaddr='192.168.100.50')
        self.walk(A2, 18, ack)
        self.assertEqual(self.e.clients[HOST_MAC]['ip'], '192.168.100.50')

    def test_host_on_any_switch(self):
        # a host on a new OpenFlow port of each switch gets a lease the same way
        for dpid, port in ((A1, 7), (HP, 5), (O2, 9), (A2, 7)):
            e = dc.DhcpEngine(dc.Topology(NSOT))
            self.e = e
            mac = '52:54:00:00:00:%02x' % port
            _, frame, end = self.walk(dpid, port, dhcp_frame(1, src_mac=mac, chaddr=mac))
            self.assertEqual(end, (A2, 18), e.topo.name(dpid))
            self.assertEqual(dc.bytes_to_mac(frame[0:6]), ROUTER_MAC)
            offer = dhcp_frame(2, src_mac=ROUTER_MAC, eth_dst='ff:ff:ff:ff:ff:ff', sport=67, dport=68,
                               ip_src='192.168.100.1', chaddr=mac)
            _, _, back = self.walk(A2, 18, offer)
            self.assertEqual(back, (dpid, port), e.topo.name(dpid))

    def test_failover_path(self):
        self.e.port_down(O1, 3, True)
        hops, _, end = self.walk(O1, 4, dhcp_frame(1))
        self.assertEqual(end, (A2, 18))
        self.assertEqual([h[0] for h in hops], ['ovs1', 'arista1', 'hp1', 'ovs2', 'arista2'])

    def test_rogue_server_on_host_port_dropped(self):
        offer = dhcp_frame(2, src_mac='de:ad:be:ef:00:01', sport=67, dport=68, ip_src='10.6.6.6')
        self.assertEqual(self.e.handle(O1, 4, offer), (None, None))
        self.assertEqual(self.e.stats['dropped_rogue_server'], 1)

    def test_reply_for_unknown_client_dropped(self):
        offer = dhcp_frame(2, src_mac=ROUTER_MAC, sport=67, dport=68, chaddr='52:54:00:99:99:99')
        self.assertEqual(self.e.handle(A2, 18, offer), (None, None))

    def test_ack_records_server_gateway_dns(self):
        self.walk(O1, 4, dhcp_frame(1))
        opts = (bytes([54, 4]) + socket.inet_aton('192.168.100.1') +
                bytes([3, 4]) + socket.inet_aton('192.168.100.1') +
                bytes([6, 8]) + socket.inet_aton('8.8.8.8') + socket.inet_aton('1.1.1.1'))
        ack = dhcp_frame(5, src_mac=ROUTER_MAC, eth_dst=HOST_MAC, sport=67, dport=68,
                         ip_src='192.168.100.1', yiaddr='192.168.100.50', options=opts)
        self.walk(A2, 18, ack)
        lease = self.e.clients[HOST_MAC]['lease']
        self.assertEqual(lease['dhcp_server'], '192.168.100.1')
        self.assertEqual(lease['gateway'], ['192.168.100.1'])
        self.assertEqual(lease['dns_servers'], ['8.8.8.8', '1.1.1.1'])
        self.assertEqual(lease['server_mac'], ROUTER_MAC)
        # a later renewal request keeps the last lease visible
        self.walk(O1, 4, dhcp_frame(3))
        self.assertEqual(self.e.clients[HOST_MAC]['lease']['dhcp_server'], '192.168.100.1')

    def test_no_path_dropped_not_flooded(self):
        self.e.port_down(O2, 4, True)
        _, _, end = self.walk(O1, 4, dhcp_frame(1))
        self.assertIsNone(end)
        self.assertEqual(self.e.stats['dropped_no_path'], 1)

    def test_vlan_tag_preserved(self):
        frame = dhcp_frame(1, vlan=100)
        out, data = self.e.handle(O1, 4, frame)
        self.assertEqual(data[12:16], struct.pack('!HH', 0x8100, 100))
        self.assertEqual(data[6:], frame[6:])

    def test_renewal_already_unicast_not_rewritten(self):
        frame = dhcp_frame(3, eth_dst=ROUTER_MAC, ip_src='192.168.100.50', ip_dst='192.168.100.1')
        out, data = self.e.handle(O1, 4, frame)
        self.assertEqual(out, 3)
        self.assertEqual(data, frame)
        self.assertEqual(self.e.stats['rewritten_to_unicast'], 0)

    def test_non_dhcp_ignored(self):
        frame = dhcp_frame(1, sport=5000, dport=53)
        self.assertIsNone(self.e.handle(O1, 4, frame))

    def test_status_lists_edge_ports(self):
        s = self.e.status()
        self.assertIn({'switch': 'ovs1', 'port': 4, 'up': True}, s['edge_ports'])
        json.dumps(s)


if __name__ == '__main__':
    unittest.main()

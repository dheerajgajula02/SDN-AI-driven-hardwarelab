import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch


@unittest.skipUnless(importlib.util.find_spec('ryu'), 'Requires controller Ryu')
class GatewayRyuTests(unittest.TestCase):
    def setUp(self):
        import gateway_app
        from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser
        class Wsgi:
            def register(self, c, d):self.controller, self.data = c, d
        self.wsgi = Wsgi()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = {'SDN_NSOT': str(Path(__file__).resolve().parents[3]/'tests/fixtures/nsot.json'),
                    'SDN_GATEWAY_STATE': str(Path(self.tmp.name) / 'gateway' / 'hosts.json')}
        self.app = self.new_app()
        self.dp = types.SimpleNamespace(id=31, ofproto=ofproto_v1_3,
                                        ofproto_parser=ofproto_v1_3_parser, messages=[])
        self.dp.send_msg = self.dp.messages.append

    def new_app(self):
        import gateway_app
        with patch.object(gateway_app.hub, 'spawn', return_value=None), patch.dict('os.environ', self.env):
            return gateway_app.GatewayApp(wsgi=self.wsgi)

    def test_learned_hosts_survive_a_controller_restart(self):
        from test_gateway import arp, engine, HOST, MAC
        from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser
        self.app.engine = engine()
        self.app.datapaths[31] = self.dp
        self.app.packet_in(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp, match={'in_port': 4}, data=arp())))
        saved = json.loads(Path(self.env['SDN_GATEWAY_STATE']).read_text())
        self.assertEqual(saved, [{'ip': HOST, 'mac': MAC, 'dpid': 31, 'port': 4}])
        restarted = self.new_app()  # a new Ryu process: the host is known before it sends anything
        self.assertEqual(restarted.restored_hosts, [HOST])
        t = restarted.engine.topology
        for dpid in t.names:
            t.connected.add(dpid)  # what switch_features does when each switch reconnects
            for port in t.allowed[dpid]:
                t.port(dpid, port, 0, 4)
            dp = types.SimpleNamespace(id=dpid, ofproto=ofproto_v1_3, ofproto_parser=ofproto_v1_3_parser, messages=[])
            dp.send_msg = dp.messages.append
            restarted.datapaths[dpid] = dp
        restarted._reroute_all('port refresh after restart')
        self.assertEqual({r['dpid'] for r in restarted.plans[HOST]['rules']}, {31, 32, 122196462433})

    def test_bad_saved_hosts_are_ignored(self):
        state = Path(self.env['SDN_GATEWAY_STATE'])
        state.parent.mkdir(parents=True)
        state.write_text(json.dumps([{'ip': '8.8.8.8', 'mac': '02:00:00:00:00:01', 'dpid': 31, 'port': 4},
                                     {'ip': '192.168.100.50', 'mac': '02:00:00:00:00:02', 'dpid': 31, 'port': 3},
                                     {'ip': '192.168.100.51'}]))
        self.assertEqual(self.new_app().restored_hosts, [])  # off-LAN, transit port, incomplete
        state.write_text('not json')
        self.assertEqual(self.new_app().restored_hosts, [])

    def test_bootstrap_deletes_only_own_namespace_and_installs_three_punts(self):
        from sdn_gateway.core import COOKIE_BASE, COOKIE_MASK, BOOT_COOKIES
        self.app.switch_features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp)))
        mods = [m for m in self.dp.messages if type(m).__name__ == 'OFPFlowMod']
        self.assertEqual(len(mods), 4)
        self.assertEqual((mods[0].cookie, mods[0].cookie_mask), (COOKIE_BASE, COOKIE_MASK))
        self.assertEqual({m.cookie for m in mods[1:]}, set(BOOT_COOKIES))
        self.assertTrue(all(m.priority == 80 for m in mods[1:]))

    def test_status_has_no_writes_or_flooding(self):
        from gateway_app import GatewayAPI
        from webob import Request
        api = GatewayAPI(Request.blank('/'), None, {'app': self.app})
        data = json.loads(api.status(Request.blank('/dj/gateway/status')).body)
        self.assertFalse(data['flooding_enabled'])
        self.assertFalse(self.dp.messages)

    def test_hp_gets_its_table_100_and_200_rules(self):
        self.dp.id = 28147649198985280
        self.app.switch_features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp)))
        mods = [m for m in self.dp.messages if type(m).__name__ == 'OFPFlowMod']
        deletes = [m for m in mods if m.command == self.dp.ofproto.OFPFC_DELETE]
        self.assertEqual(sorted(m.table_id for m in deletes), [100, 200])  # never table 0 or "all tables" on HP
        adds = [m for m in mods if m.command == self.dp.ofproto.OFPFC_ADD]
        self.assertEqual(sorted((m.table_id, m.priority) for m in adds), [(100, 1), (100, 80), (100, 80), (200, 80)])
        for m in adds:
            fields = dict(m.match.items())
            if m.table_id == 100:
                self.assertNotIn(fields.get('eth_type'), (0x0806,))
                self.assertFalse({'eth_src', 'eth_dst'} & set(fields))
        goto = [m for m in adds if m.priority == 1][0]
        self.assertEqual(type(goto.instructions[0]).__name__, 'OFPInstructionGotoTable')

    def test_port_down_moves_hosts_to_the_standby_path_and_back(self):
        from test_gateway import arp, engine
        from ryu.ofproto import ofproto_v1_3, ofproto_v1_3_parser
        self.app.engine = engine()
        dps = {}
        for dpid in self.app.engine.topology.names:
            dp = types.SimpleNamespace(id=dpid, ofproto=ofproto_v1_3, ofproto_parser=ofproto_v1_3_parser, messages=[])
            dp.send_msg = dp.messages.append
            dps[dpid] = self.app.datapaths[dpid] = dp
        self.app.packet_in(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dps[31], match={'in_port': 4}, data=arp())))
        self.assertEqual({r['dpid'] for r in self.app.plans['192.168.100.100']['rules']}, {31, 32, 122196462433})
        for dp in dps.values():
            dp.messages.clear()
        down = types.SimpleNamespace(port_no=3, config=1, state=1)
        self.app.port_status(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dps[31], desc=down)))
        rules = self.app.plans['192.168.100.100']['rules']
        self.assertEqual({r['dpid'] for r in rules}, {31, 122194256519, 28147649198985280, 32, 122196462433})
        self.assertTrue([m for m in dps[28147649198985280].messages if type(m).__name__ == 'OFPFlowMod'
                         and m.command == ofproto_v1_3.OFPFC_ADD])
        self.assertEqual(self.app.reroutes[-1]['changes'][0]['path']['uses_standby_link'], True)
        up = types.SimpleNamespace(port_no=3, config=0, state=4)
        self.app.port_status(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dps[31], desc=up)))
        self.assertEqual({r['dpid'] for r in self.app.plans['192.168.100.100']['rules']}, {31, 32, 122196462433})
        self.app.engine.topology.port(32, 4, 1, 1)  # router-side link down: no path at all, rules removed
        self.app._reroute_all('test')
        self.assertNotIn('192.168.100.100', self.app.plans)

    def test_dhcp_packet_is_ignored(self):
        from test_gateway import arp
        self.app.datapaths[31] = self.dp
        frame = arp()[:12] + b'\x08\x00' + b'\x45' + b'\0' * 8 + b'\x11' + b'\0' * 40
        msg = types.SimpleNamespace(datapath=self.dp, match={'in_port': 4}, data=frame)
        self.app.packet_in(types.SimpleNamespace(msg=msg))
        self.assertFalse(self.dp.messages)

    def test_non_gateway_arp_is_left_to_other_app_without_false_drop(self):
        from test_gateway import arp,engine
        self.app.engine = engine();self.app.datapaths[31] = self.dp
        msg = types.SimpleNamespace(datapath=self.dp,match={'in_port':4},data=arp(dst='192.168.100.2'))
        self.app.packet_in(types.SimpleNamespace(msg=msg))
        self.assertFalse(self.dp.messages)
        self.assertEqual(self.app.engine.counts['dropped'],0)

    def test_packetout_is_on_receiving_switch_and_single_physical_port(self):
        from test_gateway import arp, engine
        self.app.engine = engine()
        self.app.datapaths[31] = self.dp
        msg = types.SimpleNamespace(datapath=self.dp, match={'in_port': 4}, data=arp())
        with patch.object(self.app, '_install'):
            self.app.packet_in(types.SimpleNamespace(msg=msg))
        output = self.dp.messages[-1]
        self.assertEqual(type(output).__name__, 'OFPPacketOut')
        self.assertIs(output.datapath, self.dp)
        self.assertEqual([a.port for a in output.actions], [3])
        self.assertEqual(output.data[:6], bytes.fromhex('002155e75800'))


if __name__ == '__main__':unittest.main()

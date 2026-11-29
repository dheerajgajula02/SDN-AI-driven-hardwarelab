import importlib.util
import json
from pathlib import Path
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
        with patch.object(gateway_app.hub, 'spawn', return_value=None), patch.dict(
                'os.environ', {'SDN_NSOT': str(Path(__file__).resolve().parents[3]/'tests/fixtures/nsot.json')}):
            self.app = gateway_app.GatewayApp(wsgi=self.wsgi)
        self.dp = types.SimpleNamespace(id=31, ofproto=ofproto_v1_3,
                                        ofproto_parser=ofproto_v1_3_parser, messages=[])
        self.dp.send_msg = self.dp.messages.append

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

    def test_excluded_hp_receives_no_flow_mods(self):
        self.dp.id = 28147649198985280
        self.app.switch_features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=self.dp)))
        self.assertFalse([m for m in self.dp.messages if type(m).__name__ == 'OFPFlowMod'])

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

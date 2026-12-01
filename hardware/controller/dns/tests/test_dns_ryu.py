import importlib.util
import json
from pathlib import Path
import socket
import struct
import tempfile
import types
import unittest
from unittest.mock import patch


@unittest.skipUnless(importlib.util.find_spec('ryu'),'Requires controller Ryu')
class DnsRyuTests(unittest.TestCase):
    def setUp(self):
        import dns_app
        from ryu.ofproto import ofproto_v1_3,ofproto_v1_3_parser
        from test_gateway import engine
        self.gateway=engine()
        class Wsgi:
            def register(self,c,d):self.data=d
        self.tmp=tempfile.TemporaryDirectory();source=Path(self.tmp.name)/'.dns.source';source.write_text('http://52.86.141.106/check')
        self.source_patch=patch.dict('os.environ',{'SDN_DNS_SOURCE':str(source),'SDN_NSOT':str(Path(__file__).resolve().parents[3]/'tests/fixtures/nsot.json'),
            'SDN_DNS_STATE':str(Path(self.tmp.name)/'private')});self.source_patch.start()
        with patch.object(dns_app.hub,'spawn',return_value=None):self.app=dns_app.DnsApp(wsgi=Wsgi())
        self.lookup_patch=patch.object(dns_app.app_manager,'lookup_service_brick',return_value=types.SimpleNamespace(engine=self.gateway));self.lookup_patch.start()
        self.app.event_file=Path(self.tmp.name)/'events.jsonl'
        self.dps={}
        for d in self.app.topology.forwarders:
            dp=types.SimpleNamespace(id=d,ofproto=ofproto_v1_3,ofproto_parser=ofproto_v1_3_parser,messages=[])
            dp.send_msg=dp.messages.append;self.dps[d]=dp;self.app.datapaths[d]=dp
            self.app.topology.connected.add(d)
            for p in self.app.topology.allowed[d]:self.app.topology.port(d,p,0,4)

    def tearDown(self):
        self.lookup_patch.stop();self.source_patch.stop();self.tmp.cleanup()

    def test_bad_sends_only_sinkhole_reply_to_original_host_port(self):
        from test_dns import request
        from sdn_dns.core import udp_dns,PAGE_IP
        frame=request();info=udp_dns(frame);self.app._apply(self.dps[31],4,frame,info,{'verdict':'bad','reason':'test blacklist','available':True,'raw':{'verdict':'bad'}})
        self.assertEqual(len(self.dps[31].messages),1)
        reply=self.dps[31].messages[0]
        self.assertEqual(reply.in_port,self.dps[31].ofproto.OFPP_CONTROLLER)
        self.assertEqual([a.port for a in reply.actions],[4]);self.assertEqual(reply.data[-4:],socket.inet_aton(PAGE_IP))
        self.assertFalse(self.app.transactions)
        self.assertEqual(self.app.decisions.counts['blocked'],1)

    def test_good_physically_passes_through_each_switch(self):
        from test_dns import request
        from sdn_dns.core import udp_dns
        frame=request('google.com');self.app._apply(self.dps[31],4,frame,udp_dns(frame),{'verdict':'good','reason':'test clean','available':True,'raw':{}})
        self.assertEqual([a.port for a in self.dps[31].messages[-1].actions],[3])
        for d,i,o in [(32,3,4),(122196462433,19,18)]:
            frame=self.dps[31].messages[-1].data if d==32 else self.dps[32].messages[-1].data
            msg=types.SimpleNamespace(datapath=self.dps[d],match={'in_port':i},data=frame)
            self.app.packet_in(types.SimpleNamespace(msg=msg));self.assertEqual([a.port for a in self.dps[d].messages[-1].actions],[o])

    def test_unavailable_is_forwarded_and_logged(self):
        from test_dns import request
        from sdn_dns.core import udp_dns
        frame=request();self.app._apply(self.dps[31],4,frame,udp_dns(frame),{'verdict':'unavailable','reason':'timeout','available':False,'raw':None})
        self.assertEqual([a.port for a in self.dps[31].messages[-1].actions],[3])
        row=json.loads(self.app.event_file.read_text());self.assertEqual(row['action'],'allowed');self.assertFalse(row['available'])

    def test_page_arp_goes_to_actual_virtual_data_port(self):
        from test_gateway import arp
        from sdn_dns.core import PAGE_IP,PAGE_PORT,PAGE_MAC
        self.assertTrue(self.app._page_packet(self.dps[31],4,arp(dst=PAGE_IP)))
        msg=self.dps[31].messages[-1]
        self.assertEqual([a.port for a in msg.actions],[PAGE_PORT]);self.assertEqual(msg.data[:6],bytes.fromhex(PAGE_MAC.replace(':','')))

    def test_page_reply_uses_host_port_and_cannot_originate_from_wrong_port(self):
        from test_gateway import arp,HOST,MAC
        from sdn_dns.core import PAGE_IP,PAGE_PORT,PAGE_MAC
        self.app._page_packet(self.dps[31],4,arp(dst=PAGE_IP))
        self.app._page_packet(self.dps[31],PAGE_PORT,arp(PAGE_IP,HOST,PAGE_MAC,MAC,2))
        self.assertEqual([a.port for a in self.dps[31].messages[-1].actions],[4])
        count=len(self.dps[31].messages)
        self.app._page_packet(self.dps[31],4,arp(PAGE_IP,HOST,PAGE_MAC,MAC,2))
        self.assertEqual(len(self.dps[31].messages),count)

    def test_page_flow_reinstalls_after_idle_and_recomputes_after_move(self):
        from test_gateway import arp
        from sdn_dns.core import PAGE_IP
        self.app._page_packet(self.dps[31],4,arp(dst=PAGE_IP))
        host=self.gateway.hosts['192.168.100.100'];path=self.app.topology.route(31,4,self.app.page)
        self.app._page_rules(host,path);first=len(self.dps[31].messages)
        self.app.page_plans[host['ip']]['at']-=61
        self.app._page_rules(host,path)
        self.assertGreater(len(self.dps[31].messages),first)

    def test_bootstrap_does_not_target_hp_or_management_outputs(self):
        from sdn_dns.core import COOKIE_BASE,COOKIE_MASK
        dp=self.dps[31];dp.messages.clear();self.app.switch_features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dp)))
        flows=[m for m in dp.messages if type(m).__name__=='OFPFlowMod']
        self.assertEqual(len(flows),6);self.assertTrue(all(m.cookie&COOKIE_MASK==COOKIE_BASE for m in flows))
        self.assertTrue(all(a.port==dp.ofproto.OFPP_CONTROLLER for m in flows[1:] for inst in m.instructions for a in inst.actions))
        self.assertIn({'eth_type':2048,'ip_proto':6,'tcp_dst':53},[dict(m.match.items()) for m in flows[1:]])

    def test_hp_punts_live_in_its_table_100(self):
        dp=self.dps[28147649198985280];dp.messages.clear()
        self.app.switch_features(types.SimpleNamespace(msg=types.SimpleNamespace(datapath=dp)))
        flows=[m for m in dp.messages if type(m).__name__=='OFPFlowMod']
        self.assertEqual(sorted(m.table_id for m in flows if m.command==dp.ofproto.OFPFC_DELETE),[100,200])
        adds=[m for m in flows if m.command==dp.ofproto.OFPFC_ADD]
        self.assertEqual(len(adds),5);self.assertTrue(all(m.table_id==100 for m in adds))

    def test_dns_follows_the_standby_path_when_the_primary_link_is_down(self):
        self.app.topology.port(31,3,1,1);self.gateway.topology.port(31,3,1,1)
        self.gateway.handle(31,4,__import__('test_gateway').arp())
        path=self.app.topology.route(31,4)
        self.assertEqual([d for d,i,o in path],[31,122194256519,28147649198985280,32,122196462433])

    def test_reason_endpoint_uses_saved_blocked_verdict_not_recent_window(self):
        from dns_app import DnsAPI
        from webob import Request
        self.app.decisions.record('neverssl.com',{'verdict':'bad','reason':'saved block','available':True},'192.168.100.100')
        self.app.decisions.history.clear()
        api=DnsAPI(Request.blank('/'),None,{'app':self.app})
        result=json.loads(api.reason(Request.blank('/dj/dns/reason?domain=neverssl.com')).body)
        self.assertTrue(result['blocked']);self.assertEqual(result['reason'],'saved block')


if __name__=='__main__':unittest.main()

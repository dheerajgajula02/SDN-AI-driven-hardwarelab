"""User-directed gateway ARP/ICMP app. No AI integration or management writers."""
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.ofproto import ofproto_v1_3
from webob import Response

from sdn_gateway.core import BOOT_COOKIES, COOKIE_BASE, COOKIE_MASK, GatewayEngine, parse_frame


class GatewayApp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(GatewayApp, self).__init__(*args, **kwargs)
        path = os.environ.get('DJ_GATEWAY_NSOT', '/home/sdn/dj/hardware-bootstrap/nsot.json')
        self.engine = GatewayEngine(json.loads(Path(path).read_text()))
        # Current OVS host stage: keep HP's restricted multi-table pipeline
        # untouched. Its table 100 rejected a plain Ethernet-ARP match.
        names = os.environ.get('DJ_GATEWAY_SWITCHES', 'ovs1,ovs2,arista2').split(',')
        self.engine.topology.forwarders = {self.engine.topology.dpids[n.strip()] for n in names}
        self.datapaths = {}
        self.plans = {}
        self.errors = []
        self.started_at = time.time()
        kwargs['wsgi'].register(GatewayAPI, {'app': self})
        self._port_worker = hub.spawn(self._refresh_ports)

    def close(self):
        if self._port_worker is not None:
            hub.kill(self._port_worker)
            self._port_worker = None
        super(GatewayApp, self).close()

    def _refresh_ports(self):
        while self.is_active:
            hub.sleep(15)
            for dp in list(self.datapaths.values()):
                dp.send_msg(dp.ofproto_parser.OFPPortDescStatsRequest(dp, 0))

    def _delete_cookie(self, dp, cookie, mask=0xffffffffffffffff):
        p, o = dp.ofproto_parser, dp.ofproto
        dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE, cookie=cookie,
                                 cookie_mask=mask, table_id=o.OFPTT_ALL,
                                 out_port=o.OFPP_ANY, out_group=o.OFPG_ANY, match=p.OFPMatch()))

    def _clear_host_rules(self):
        cookies = {plan['cookie'] for record in self.plans.values() for plan in record['rules']}
        for dp in list(self.datapaths.values()):
            if dp.id not in self.engine.topology.forwarders:
                continue
            for cookie in cookies:
                self._delete_cookie(dp, cookie)
        self.plans.clear()

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        t = self.engine.topology
        if dp.id not in t.names:
            return
        self.datapaths[dp.id] = dp
        t.connected.add(dp.id)
        if dp.id not in t.forwarders:
            dp.send_msg(dp.ofproto_parser.OFPPortDescStatsRequest(dp, 0))
            return
        # Remove only this application's namespace, never teammate/bootstrap rules.
        self._delete_cookie(dp, COOKIE_BASE, COOKIE_MASK)
        self._clear_host_rules()
        p, o = dp.ofproto_parser, dp.ofproto
        table = 100 if t.drivers[dp.id] == 'procurve' else 0
        matches = [{'eth_type': 0x0806},
                   {'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_dst': t.gateway},
                   {'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_src': t.gateway}]
        for cookie, match in zip(BOOT_COOKIES, matches):
            actions = [p.OFPActionOutput(o.OFPP_CONTROLLER, o.OFPCML_NO_BUFFER)]
            inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions)]
            dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=table, cookie=cookie,
                                     priority=80, match=p.OFPMatch(**match), instructions=inst))
        dp.send_msg(p.OFPPortDescStatsRequest(dp, 0))

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def disconnected(self, ev):
        dp = ev.datapath
        self.datapaths.pop(dp.id, None)
        self.engine.topology.connected.discard(dp.id)
        self._clear_host_rules()

    def _port(self, dp, port):
        if self.engine.topology.port(dp.id, port.port_no, port.config, port.state):
            self._clear_host_rules()

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc(self, ev):
        for port in ev.msg.body:
            self._port(ev.msg.datapath, port)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status(self, ev):
        self._port(ev.msg.datapath, ev.msg.desc)

    def _install(self, host, path, force=False):
        plans = self.engine.flow_plan(host, path)
        key = host['ip']
        previous = self.plans.get(key)
        if previous and previous['rules'] == plans and not force and time.monotonic() - previous['at'] < 30:
            return
        if previous and previous['rules'] != plans:
            for dp in self.datapaths.values():
                self._delete_cookie(dp, previous['rules'][0]['cookie'])
        for rule in plans:
            dp = self.datapaths.get(rule['dpid'])
            if dp is None:
                return
            p, o = dp.ofproto_parser, dp.ofproto
            actions = [p.OFPActionOutput(rule['output'])]
            inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions)]
            dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=rule['table_id'],
                                     cookie=rule['cookie'], priority=rule['priority'],
                                     idle_timeout=rule['idle_timeout'], hard_timeout=rule['hard_timeout'],
                                     match=p.OFPMatch(**rule['match']), instructions=inst))
        self.plans[key] = {'at': time.monotonic(), 'rules': plans}

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        if msg.datapath.id not in self.datapaths:
            return
        info = parse_frame(bytes(msg.data))
        if info is None or self.engine.topology.gateway not in (info['src'], info['dst']):
            return
        # Protocol parsing and path checks remain authoritative when a vendor
        # reports cookie=0 on Packet-In (observed by Walker on Arista).
        result = self.engine.handle(msg.datapath.id, msg.match.get('in_port'), bytes(msg.data))
        if result is None or result['out_port'] is None:
            return
        self._install(result['host'], result['path'], force=result['protocol'] == 'icmp')
        dp, p, o = msg.datapath, msg.datapath.ofproto_parser, msg.datapath.ofproto
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=o.OFP_NO_BUFFER,
                                  in_port=msg.match['in_port'],
                                  actions=[p.OFPActionOutput(result['out_port'])], data=result['data']))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error(self, ev):
        msg = ev.msg
        data = bytes(msg.data)
        if len(data) >= 16 and data[1] == 14:
            cookie = int.from_bytes(data[8:16], 'big')
            if cookie & COOKIE_MASK == COOKIE_BASE:
                self.errors.append({'at': time.time(), 'dpid': msg.datapath.id,
                                    'type': msg.type, 'code': msg.code, 'cookie': cookie})
                self.errors = self.errors[-64:]
                self.logger.error('Gateway flow rejected dpid=%s type=%s code=%s', msg.datapath.id, msg.type, msg.code)


class GatewayAPI(ControllerBase):
    def __init__(self, req, link, data, **kwargs):
        super(GatewayAPI, self).__init__(req, link, data, **kwargs)
        self.app = data['app']

    @route('dj_gateway_status', '/dj/gateway/status', methods=['GET'])
    def status(self, req, **kwargs):
        value = self.app.engine.status()
        value.update(started_at=self.app.started_at, flow_errors=self.app.errors,
                     installed_plans={ip: item['rules'] for ip, item in self.app.plans.items()})
        return Response(content_type='application/json', body=json.dumps(value, indent=2).encode())

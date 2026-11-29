"""Lab 9 Objective 4 (DHCP) - Ryu application. Owner: Walker.

Load it in the SAME ryu-manager process as the other team apps, e.g.:

  ~/ryu/bin/ryu-manager --ofp-listen-host 10.200.0.70 --ofp-tcp-listen-port 6653 \
      --wsapi-host 10.200.0.70 --wsapi-port 8080 \
      /opt/sdn/controller/bootstrap/bootstrap_controller.py ryu.app.ofctl_rest \
      /opt/sdn/controller/trace/trace_app.py /opt/sdn/controller/dhcp/dhcp_app.py

What it does on every OpenFlow switch:
  1. Installs two protected rules (cookie 0x40/0x41) that send DHCP to the
     controller:  UDP 68->67 (client requests) and UDP 67->68 (server replies).
  2. A request entering on a host (edge) port is rewritten from Ethernet
     broadcast to unicast (router MAC) and sent out ONE port toward the router.
     It is never flooded. Each next switch repeats the hop decision.
  3. A reply from the router is sent hop by hop back to the switch and port
     the client was learned on. Replies entering on a host port are dropped
     (rogue DHCP server).

REST (same port as ofctl_rest, CORS open so the team UI can call it):
  GET  /walker/dhcp/status   router, edge ports, clients, stats, packet log
  POST /walker/dhcp/clear    clear stats and packet log

Settings via environment variables (all optional):
  SDN_NSOT      path to nsot.json (default /etc/sdn/nsot.json)
  SDN_DHCP_PRIORITY  priority of the two rules (default 50)
  SDN_DHCP_TABLE     table id for the rules (default 0)
  SDN_DHCP_HP_TABLE  table id on HP (procurve) switches (default 100; HP's
                        table 0 only allows a goto, so L4 matches live in 100)
"""

import json
import os
import sys

from ryu.app.wsgi import ControllerBase, Response, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dhcp_core  # noqa: E402

DEFAULT_NSOT = '/etc/sdn/nsot.json'
COOKIE_REQUEST = 0x40   # matches NSOT protected flow convention
COOKIE_REPLY = 0x41
APP_KEY = 'walker_dhcp_app'


class WalkerDhcpApp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(WalkerDhcpApp, self).__init__(*args, **kwargs)
        nsot_path = os.environ.get('SDN_NSOT', DEFAULT_NSOT)
        self.priority = int(os.environ.get('SDN_DHCP_PRIORITY', '50'))
        self.table_id = int(os.environ.get('SDN_DHCP_TABLE', '0'))
        self.hp_table_id = int(os.environ.get('SDN_DHCP_HP_TABLE', '100'))
        with open(nsot_path) as fh:
            nsot = json.load(fh)
        self.drivers = {dhcp_core.dpid_from_nsot(sw['dpid']): sw.get('driver', '')
                        for sw in nsot['switches'].values()}
        self.engine = dhcp_core.DhcpEngine(dhcp_core.load_topology(nsot_path))
        self.datapaths = {}
        topo = self.engine.topo
        self.logger.info('walker DHCP: NSOT %s, router %s port %s mac %s',
                         nsot_path, topo.name(topo.router_dpid), topo.router_port, topo.router_mac)
        kwargs['wsgi'].register(DhcpRest, {APP_KEY: self})

    # -- switch connects: install the two DHCP rules, ask for port states ----
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        to_controller = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, to_controller)]
        table_id = self.hp_table_id if self.drivers.get(dp.id) == 'procurve' else self.table_id
        for cookie, sport, dport in ((COOKIE_REQUEST, 68, 67), (COOKIE_REPLY, 67, 68)):
            match = parser.OFPMatch(eth_type=0x0800, ip_proto=17, udp_src=sport, udp_dst=dport)
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, table_id=table_id, priority=self.priority,
                cookie=cookie, match=match, instructions=inst))
        dp.send_msg(parser.OFPPortDescStatsRequest(dp, 0))
        self.logger.info('walker DHCP: rules sent to %s (dpid %s) table %s',
                         self.engine.topo.name(dp.id), dp.id, table_id)

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc(self, ev):
        dp = ev.msg.datapath
        for p in ev.msg.body:
            self._update_port(dp, p)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status(self, ev):
        self._update_port(ev.msg.datapath, ev.msg.desc)

    def _update_port(self, dp, p):
        ofp = dp.ofproto
        if p.port_no > ofp.OFPP_MAX:
            return
        down = bool(p.state & ofp.OFPPS_LINK_DOWN) or bool(p.config & ofp.OFPPC_PORT_DOWN)
        was_down = (dp.id, p.port_no) in self.engine.down_ports
        self.engine.port_down(dp.id, p.port_no, down)
        if down != was_down:
            self.logger.info('walker DHCP: %s port %s is %s',
                             self.engine.topo.name(dp.id), p.port_no, 'DOWN' if down else 'UP')

    # -- DHCP packet-in -------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']
        data = bytes(msg.data)
        ours = msg.cookie in (COOKIE_REQUEST, COOKIE_REPLY)
        # Do not rely on the cookie alone: some vendor switches (Arista) do not
        # echo the flow cookie in packet-ins. Any frame that parses as DHCP is ours.
        result = self.engine.handle(dp.id, in_port, data)
        if result is None:
            if ours:
                self.logger.warning(
                    'walker DHCP: %s sent a DHCP packet-in we could not parse: len=%s '
                    'buffer_id=%s reason=%s cookie=%s', self.engine.topo.name(dp.id),
                    len(data), msg.buffer_id, msg.reason, msg.cookie)
            return
        out_port, data = result
        last = self.engine.history[-1] if self.engine.history else {}
        self.logger.info('walker DHCP: %s %s in %s -> %s (%s) [cookie=%s len=%s]', last.get('switch'),
                         last.get('msg_type'), in_port, out_port, last.get('result'),
                         msg.cookie, len(msg.data))
        if out_port is None:
            return
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, in_port=in_port,
            actions=[parser.OFPActionOutput(out_port)], data=data))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error(self, ev):
        # Only report errors about our own flow-mods (other apps' errors,
        # e.g. Arista rejecting meter queries, are not ours).
        msg = ev.msg
        data = bytes(msg.data)
        if len(data) >= 16 and data[1] == 14:  # OFPT_FLOW_MOD
            cookie = int.from_bytes(data[8:16], 'big')
            if cookie in (COOKIE_REQUEST, COOKIE_REPLY):
                self.logger.warning('walker DHCP: %s REJECTED rule cookie=0x%x type=%s code=%s',
                                    self.engine.topo.name(msg.datapath.id), cookie, msg.type, msg.code)


class DhcpRest(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(DhcpRest, self).__init__(req, link, data, **config)
        self.app = data[APP_KEY]

    @staticmethod
    def _json(payload):
        return Response(content_type='application/json', charset='utf-8',
                        body=json.dumps(payload, indent=2, default=str),
                        headers={'Access-Control-Allow-Origin': '*'})

    @route('walker_dhcp', '/walker/dhcp/status', methods=['GET'])
    def status(self, req, **kwargs):
        body = self.app.engine.status()
        body['connected_switches'] = sorted(
            self.app.engine.topo.name(d) for d in self.app.datapaths)
        return self._json(body)

    @route('walker_dhcp', '/walker/dhcp/clear', methods=['POST'])
    def clear(self, req, **kwargs):
        self.app.engine.reset_stats()
        del self.app.engine.history[:]
        return self._json({'ok': True})

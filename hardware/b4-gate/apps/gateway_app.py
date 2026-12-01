"""B4 gate copy of the production gateway app (/opt/sdn/controller/gateway), synced 2026-11-30; only the
environment names (DJ_GATEWAY_*) and the hosts file (inside this per-run apps folder) differ.

User-directed gateway ARP/ICMP app. No AI integration or management writers."""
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

from sdn_gateway.core import (COOKIE_BASE, COOKIE_MASK, HP_SOFTWARE_TABLE, HP_TABLE, GatewayEngine,
                              parse_frame)

# All five switches forward: the primary path is OVS1-OVS2-Arista2; Arista1 and HP1 carry traffic only over the
# NSOT standby link (Arista1-HP1) when the primary path is down. HP rules follow its table 100/200 pipeline.
DEFAULT_SWITCHES = 'ovs1,ovs2,arista2,arista1,hp1'


class GatewayApp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(GatewayApp, self).__init__(*args, **kwargs)
        path = os.environ.get('DJ_GATEWAY_NSOT', '/home/sdn/dj/hardware-bootstrap/nsot.json')
        self.engine = GatewayEngine(json.loads(Path(path).read_text()))
        names = os.environ.get('DJ_GATEWAY_SWITCHES', DEFAULT_SWITCHES).split(',')
        self.engine.topology.forwarders = {self.engine.topology.dpids[n.strip()] for n in names}
        self.reroutes = []
        self.datapaths = {}
        self.plans = {}
        self.errors = []
        self.started_at = time.time()
        # Learned hosts survive a controller restart: they are reloaded here and their paths are reinstalled as soon
        # as the switches report their ports, instead of waiting for each host's next ARP (added 2026-11-30).
        self.state_file = Path(os.environ.get('DJ_GATEWAY_STATE', str(Path(__file__).resolve().parent / 'gateway-hosts.json')))
        self.restored_hosts = self._load_hosts()
        kwargs['wsgi'].register(GatewayAPI, {'app': self})
        self._port_worker = hub.spawn(self._refresh_ports)

    def _load_hosts(self):
        try:
            saved = json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return []
        restored = []
        for host in saved if isinstance(saved, list) else []:
            try:
                # The same checks as a learned ARP: LAN address, NSOT host port, no IP/MAC conflict.
                self.engine._binding(host['ip'], host['mac'], int(host['dpid']), int(host['port']))
                restored.append(host['ip'])
            except (KeyError, TypeError, ValueError):
                self.logger.warning('Gateway: ignored saved host %s', host)
        return restored

    def _save_hosts(self):
        rows = [{k: h[k] for k in ('ip', 'mac', 'dpid', 'port')} for h in self.engine.hosts.values()]
        try:
            self.state_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix('.tmp')
            tmp.write_text(json.dumps(rows, indent=1))
            tmp.replace(self.state_file)
        except OSError as error:
            self.logger.error('Gateway: cannot save hosts: %s', error)

    def _bindings(self):
        return {ip: (h['mac'], h['dpid'], h['port']) for ip, h in self.engine.hosts.items()}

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
        # HP: name its two writable tables (table 0 is fixed); every other switch: all tables.
        hp = self.engine.topology.drivers.get(dp.id) == 'procurve'
        for table in ((HP_TABLE, HP_SOFTWARE_TABLE) if hp else (o.OFPTT_ALL,)):
            dp.send_msg(p.OFPFlowMod(datapath=dp, command=o.OFPFC_DELETE, cookie=cookie,
                                     cookie_mask=mask, table_id=table,
                                     out_port=o.OFPP_ANY, out_group=o.OFPG_ANY, match=p.OFPMatch()))

    def _delete_plan(self, record):
        for cookie in {rule['cookie'] for rule in record['rules']}:
            for dp in list(self.datapaths.values()):
                if dp.id in self.engine.topology.forwarders:
                    self._delete_cookie(dp, cookie)

    def _clear_host_rules(self):
        for record in self.plans.values():
            self._delete_plan(record)
        self.plans.clear()

    def _reroute_all(self, reason):
        """Failover: recompute every known host's path and replace only the rules that changed. A host with no live
        path loses its rules (fail closed) until a path returns."""
        changes = []
        for ip, (host, path) in self.engine.routes().items():
            previous = self.plans.get(ip)
            if path is None:
                if previous:
                    self._delete_plan(previous)
                    del self.plans[ip]
                    changes.append({'host': ip, 'path': None})
                continue
            try:
                plans = self.engine.flow_plan(host, path)
            except ValueError:
                continue
            if not previous or previous['rules'] != plans:
                self._install(host, path, force=True)
                changes.append({'host': ip, 'path': self.engine.path_text(path)})
        if changes:
            self.reroutes.append({'at': time.time(), 'reason': reason, 'changes': changes})
            self.reroutes = self.reroutes[-50:]
            self.logger.info('Gateway reroute (%s): %s', reason, json.dumps(changes))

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
        for rule in self.engine.boot_rules(dp.id):
            if rule.get('goto'):
                inst = [p.OFPInstructionGotoTable(rule['goto'])]
            else:
                actions = [p.OFPActionOutput(o.OFPP_CONTROLLER, o.OFPCML_NO_BUFFER)]
                inst = [p.OFPInstructionActions(o.OFPIT_APPLY_ACTIONS, actions)]
            dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=rule['table_id'], cookie=rule['cookie'],
                                     priority=rule['priority'], match=p.OFPMatch(**rule['match']), instructions=inst))
        dp.send_msg(p.OFPPortDescStatsRequest(dp, 0))

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def disconnected(self, ev):
        dp = ev.datapath
        if self.datapaths.get(dp.id) is not dp:
            return
        self.datapaths.pop(dp.id, None)
        self.engine.topology.connected.discard(dp.id)
        self._reroute_all('%s disconnected' % self.engine.topology.names.get(dp.id, dp.id))

    def _port(self, dp, port):
        return self.engine.topology.port(dp.id, port.port_no, port.config, port.state)

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc(self, ev):
        changed = [port.port_no for port in ev.msg.body if self._port(ev.msg.datapath, port)]
        # Also runs after a (re)connect, when the ports are first seen: hosts get their rules back without waiting.
        self._reroute_all('port refresh on %s%s' % (self.engine.topology.names.get(ev.msg.datapath.id),
                                                   ' (changed %s)' % changed if changed else ''))

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status(self, ev):
        if self._port(ev.msg.datapath, ev.msg.desc):
            self._reroute_all('port %s on %s went %s' % (
                ev.msg.desc.port_no, self.engine.topology.names.get(ev.msg.datapath.id),
                'up' if self.engine.topology.up(ev.msg.datapath.id, ev.msg.desc.port_no) else 'down'))

    def _install(self, host, path, force=False):
        plans = self.engine.flow_plan(host, path)
        key = host['ip']
        previous = self.plans.get(key)
        if previous and previous['rules'] == plans and not force and time.monotonic() - previous['at'] < 30:
            return
        if previous and previous['rules'] != plans:
            self._delete_plan(previous)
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
        before = self._bindings()
        result = self.engine.handle(msg.datapath.id, msg.match.get('in_port'), bytes(msg.data))
        if self._bindings() != before:
            self._save_hosts()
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
        value.update(started_at=self.app.started_at, flow_errors=self.app.errors, reroutes=self.app.reroutes,
                     hosts_state_file=str(self.app.state_file), hosts_restored_at_start=self.app.restored_hosts,
                     installed_plans={ip: item['rules'] for ip, item in self.app.plans.items()})
        return Response(content_type='application/json', body=json.dumps(value, indent=2).encode())

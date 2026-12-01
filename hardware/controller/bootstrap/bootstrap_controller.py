"""Physical lab control-plane bootstrap: OpenFlow 1.3, known datapaths only.

The controller admits only the NSOT's five datapaths. Forwarding itself is done by the gateway, DHCP and DNS apps;
this app installs no forwarding rules. REST statistics are supplied by ryu.app.ofctl_rest.

REST (read-only, added 2026-11-30 for the NSOT application, Part A objectives 2 and 6):
  GET /nsot          the source of truth this controller loaded (switches, links, router, hosts, protected and
                     default flows)
  GET /nsot/plan     per switch, the configuration the NSOT application applies (tools/bootstrap.py --apply)
  GET /nsot/status   per switch, whether it holds an OpenFlow 1.3 session to this controller, with the NSOT's
                     DPID and data ports checked against what the switch reports
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from webob import Response

import nsot_config


class PhysicalBootstrap13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(PhysicalBootstrap13, self).__init__(*args, **kwargs)
        self.nsot_path = os.environ.get('SDN_NSOT', '/etc/sdn/nsot.json')
        with open(self.nsot_path) as f:
            self.nsot = json.load(f)
        self.allowed = {int(v['dpid'], 16): k for k, v in self.nsot['switches'].items()}
        self.sessions = {}
        self.started_at = time.time()
        kwargs['wsgi'].register(NsotAPI, {'app': self})

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features(self, ev):
        dp = ev.msg.datapath
        if dp.id not in self.allowed:
            self.logger.error('Rejecting unknown datapath %016x', dp.id)
            dp.close()
            return
        self.logger.info('VERIFIED_OPENFLOW13 name=%s dpid=%016x version=%s tables=%s',
                         self.allowed[dp.id], dp.id, dp.ofproto.OFP_VERSION, ev.msg.n_tables)
        self.sessions[dp.id] = {'datapath': dp, 'connected': True, 'connected_at': time.time(),
                                'negotiated_version': '1.3' if dp.ofproto.OFP_VERSION == 4 else dp.ofproto.OFP_VERSION,
                                'n_tables': ev.msg.n_tables, 'peer': '%s:%s' % dp.address if dp.address else None,
                                'ports': None}
        # Ports are filled from the port-description replies the gateway, DHCP and DNS apps already request at
        # connect; this app sends nothing to the switch.
        # A controller connection alone does not justify forwarding on a loop.
        # Do not install a learning/flooding app until loop prevention is ready.

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc(self, ev):
        session = self.sessions.get(ev.msg.datapath.id)
        if session and session['datapath'] is ev.msg.datapath:
            session['ports'] = {p.name.decode(errors='replace') if isinstance(p.name, bytes) else p.name: p.port_no
                                for p in ev.msg.body if p.port_no < 0xffffff00}
            session['ports_at'] = time.time()

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def gone(self, ev):
        session = self.sessions.get(ev.datapath.id)
        if session and session['datapath'] is ev.datapath:
            session.update(connected=False, disconnected_at=time.time())

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def error(self, ev):
        m = ev.msg
        self.logger.error('OPENFLOW_ERROR dpid=%016x type=%s code=%s data=%s',
                          m.datapath.id, m.type, m.code, m.data.hex())

    def status(self):
        c = self.nsot['controller']
        report = {'checked_at': time.time(), 'controller_started_at': self.started_at,
                  'controller': {k: c[k] for k in ('ip', 'openflow_port', 'openflow_version', 'transport')},
                  'expected_count': len(self.allowed), 'switches': {}}
        connected = 0
        for name, sw in self.nsot['switches'].items():
            dpid = int(sw['dpid'], 16)
            s = self.sessions.get(dpid)
            up = bool(s and s['connected'])
            connected += up
            entry = {'dpid': sw['dpid'], 'dpid_decimal': dpid, 'mgmt_ip': sw['mgmt_ip'], 'driver': sw['driver'],
                     'connected': up}
            if s:
                entry.update({k: s.get(k) for k in ('connected_at', 'disconnected_at', 'negotiated_version', 'n_tables', 'peer')})
                ports = s.get('ports')
                if ports is not None:
                    # Every NSOT data port must be there with its number; other ports (e.g. OVS1's dj-block block-page
                    # port 100, created by the DNS app's endpoint service) are listed, not treated as a mismatch.
                    entry.update(observed_ports=ports,
                                 data_ports_match=all(ports.get(n) == no for n, no in sw['openflow_ports'].items()),
                                 extra_ports={n: no for n, no in ports.items() if n not in sw['openflow_ports']},
                                 management_excluded=sw['management_interface'] not in ports)
            report['switches'][name] = entry
        report['connected_count'] = connected
        report['ok'] = connected == len(self.allowed) and all(
            e.get('data_ports_match') and e.get('management_excluded') for e in report['switches'].values())
        return report

    def plan(self):
        nsot_config.validate(self.nsot)
        c = self.nsot['controller']
        return {'controller': 'tcp:%s:%s' % (c['ip'], c['openflow_port']), 'openflow_version': c['openflow_version'],
                'applied_by': 'python3 tools/bootstrap.py --apply (operator CLI; management interfaces are never touched)',
                'switches': {name: {'mgmt_ip': sw['mgmt_ip'], 'driver': sw['driver'],
                                    'commands': nsot_config.commands(sw, c)}
                             for name, sw in self.nsot['switches'].items()}}


class NsotAPI(ControllerBase):
    def __init__(self, req, link, data, **kwargs):
        super(NsotAPI, self).__init__(req, link, data, **kwargs)
        self.app = data['app']

    @staticmethod
    def _json(value, status=200):
        return Response(status=status, content_type='application/json', body=json.dumps(value, indent=2).encode())

    @route('nsot', '/nsot', methods=['GET'])
    def nsot(self, req, **kwargs):
        return self._json(self.app.nsot)

    @route('nsot_plan', '/nsot/plan', methods=['GET'])
    def plan(self, req, **kwargs):
        try:
            return self._json(self.app.plan())
        except (KeyError, ValueError) as error:
            return self._json({'error': 'NSOT failed validation: %s' % error}, 400)

    @route('nsot_status', '/nsot/status', methods=['GET'])
    def status(self, req, **kwargs):
        return self._json(self.app.status())

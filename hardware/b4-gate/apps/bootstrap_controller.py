"""Physical lab control-plane bootstrap: OpenFlow 1.3, known datapaths only.

Forwarding starts closed to prevent a broadcast loop while the five physical
switches are being attached. REST statistics are supplied by ryu.app.ofctl_rest.
"""
import json
import os
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3

class PhysicalBootstrap13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(PhysicalBootstrap13, self).__init__(*args, **kwargs)
        with open(os.path.join(os.path.dirname(__file__), 'nsot.json')) as f:
            self.nsot = json.load(f)
        self.allowed = {int(v['dpid'], 16): k for k, v in self.nsot['switches'].items()}

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features(self, ev):
        dp = ev.msg.datapath
        if dp.id not in self.allowed:
            self.logger.error('Rejecting unknown datapath %016x', dp.id)
            dp.close()
            return
        self.logger.info('VERIFIED_OPENFLOW13 name=%s dpid=%016x version=%s tables=%s',
                         self.allowed[dp.id], dp.id, dp.ofproto.OFP_VERSION, ev.msg.n_tables)
        # A controller connection alone does not justify forwarding on a loop.
        # Do not install a learning/flooding app until loop prevention is ready.

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def error(self, ev):
        m = ev.msg
        self.logger.error('OPENFLOW_ERROR dpid=%016x type=%s code=%s data=%s',
                          m.datapath.id, m.type, m.code, m.data.hex())

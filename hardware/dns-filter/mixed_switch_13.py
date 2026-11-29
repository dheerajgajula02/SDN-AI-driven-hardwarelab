"""
Learning switch for a network that mixes HP and non-HP OpenFlow 1.3 switches.

Same behaviour as ryu.app.simple_switch_13, except that the flow table is
chosen per switch: each switch is asked for its manufacturer when it connects,
HP/Aruba switches (default pipeline, where table 0 is read-only) get HP_TABLE
and everything else gets table 0.

Run with the DNS filter:
    ryu-manager mixed_switch_13.py dns_filter.py
"""

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types, ethernet, packet
from ryu.ofproto import ofproto_v1_3

# Keep these three in step with dns_filter.py.
HP_TABLE = 100
HP_NAMES = ("hp", "hewlett", "aruba", "procurve")
TABLE_ID = {}       # manual override per datapath id, e.g. {0x0000aabbccddeeff: 100}


class MixedSwitch13(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}   # datapath id -> {mac: port}
        self.table = {}         # datapath id -> flow table to use

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        # Ask who made the switch; the table-miss flow goes in when it answers.
        dp = ev.msg.datapath
        dp.send_msg(dp.ofproto_parser.OFPDescStatsRequest(dp, 0))

    @set_ev_cls(ofp_event.EventOFPDescStatsReply,
                [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def desc_reply(self, ev):
        dp, body = ev.msg.datapath, ev.msg.body
        desc = " ".join(
            v.decode("ascii", "replace") if isinstance(v, bytes) else str(v)
            for v in (body.mfr_desc, body.hw_desc))
        is_hp = any(n in desc.lower() for n in HP_NAMES)
        self.table[dp.id] = TABLE_ID.get(dp.id, HP_TABLE if is_hp else 0)

        # Table-miss: unknown traffic goes to the controller.
        ofp, p = dp.ofproto, dp.ofproto_parser
        self.add_flow(dp, 0, p.OFPMatch(),
                      [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)])
        self.logger.info("switch %016x (%s) using table %d",
                         dp.id, desc.strip(), self.table[dp.id])

    def add_flow(self, dp, priority, match, actions, buffer_id=None):
        ofp, p = dp.ofproto, dp.ofproto_parser
        inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        kwargs = dict(datapath=dp, table_id=self.table.get(dp.id, 0),
                      priority=priority, match=match, instructions=inst)
        if buffer_id is not None:
            kwargs["buffer_id"] = buffer_id
        dp.send_msg(p.OFPFlowMod(**kwargs))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_msg(self, ev):
        m = ev.msg
        self.logger.error("OpenFlow error from %016x: type=%s code=%s",
                          m.datapath.id, m.type, m.code)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, p = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]

        eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        ports = self.mac_to_port.setdefault(dp.id, {})
        ports[eth.src] = in_port                    # learn where the sender is
        out_port = ports.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [p.OFPActionOutput(out_port)]

        if out_port != ofp.OFPP_FLOOD:              # known destination: add a flow
            match = p.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src)
            if msg.buffer_id != ofp.OFP_NO_BUFFER:
                self.add_flow(dp, 1, match, actions, msg.buffer_id)
                return
            self.add_flow(dp, 1, match, actions)

        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                   in_port=in_port, actions=actions, data=data))

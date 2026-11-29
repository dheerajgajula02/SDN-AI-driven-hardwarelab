"""
DNS filter for Ryu (OpenFlow 1.3). Run:
    ryu-manager dns_filter.py

This app only handles DNS. Forwarding of all other traffic is set up by hand
on each switch (for example a priority-0 match-all flow with output NORMAL).

How it works
  1. When a switch connects it gets high-priority flows that
       - send all UDP/53 queries to the controller,
       - drop DNS replies and TCP/53 in the dataplane, so the only DNS answer
         a host can ever receive is the one this app sends by packet-out.
  2. For each query the controller asks VERDICT_URL (HTTP, JSON) about the name.
  3. good -> the controller resolves the name itself at UPSTREAM_DNS and
             relays the real answer to the host.
     bad  -> the controller forges an answer pointing at BLOCK_PAGE_IP,
             where block_page.py serves the "blocked" page.
"""

import json
import socket
import struct
import time
import urllib.parse
import urllib.request

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import ethernet, ipv4, packet, udp, vlan
from ryu.ofproto import ofproto_v1_3

# ---------------------------------------------------------------- settings
VERDICT_URL = "http://52.86.141.106/check"   # verdict_server.py (AWS instance, port 80)
UPSTREAM_DNS = "8.8.8.8"
BLOCK_PAGE_IP = "192.168.100.250"             # CHANGE: host running block_page.py
FAIL_CLOSED = True                            # verdict service down -> block
CACHE_TTL = 300                               # seconds a verdict is remembered
BLOCK_TTL = 30                                # DNS TTL of the forged answer
PRIORITY = 1000
# Flow table. Each switch is asked for its manufacturer when it connects:
# HP/Aruba switches (default pipeline) get HP_TABLE, everything else table 0.
HP_TABLE = 100
HP_NAMES = ("hp", "hewlett", "aruba", "procurve")
# Manual override per datapath id, e.g. {0x0000aabbccddeeff: 100}
TABLE_ID = {}

TYPE_A = 1


# ------------------------------------------------------------- DNS helpers
def parse_query(data):
    """Return (txid, name, qtype, end_of_question) or None if not a plain query."""
    try:
        txid, flags, qdcount = struct.unpack("!HHH", data[:6])
        if flags & 0x8000 or qdcount != 1:
            return None
        labels, i = [], 12
        while data[i] != 0:
            n = data[i]
            if n > 63:
                return None
            labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
        qtype = struct.unpack("!H", data[i + 1:i + 3])[0]
        if len(data) < i + 5:
            return None
        return txid, ".".join(labels).lower(), qtype, i + 5
    except (IndexError, struct.error):
        return None


def blocked_reply(data, qend, qtype, ip):
    """Forge a reply. A queries get `ip`; other types get an empty NOERROR."""
    rd = struct.unpack("!H", data[2:4])[0] & 0x0100
    answer = b""
    if qtype == TYPE_A:
        answer = (b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, BLOCK_TTL, 4)
                  + socket.inet_aton(ip))
    header = data[:2] + struct.pack("!HHHHH", 0x8080 | rd, 1,
                                    1 if answer else 0, 0, 0)
    return header + data[12:qend] + answer


def resolve_upstream(data):
    """Send the raw query to the real resolver and return the raw reply."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(data, (UPSTREAM_DNS, 53))
        while True:
            reply, addr = s.recvfrom(4096)
            if addr[0] == UPSTREAM_DNS and reply[:2] == data[:2]:
                return reply
    except OSError:
        return None
    finally:
        s.close()


# --------------------------------------------------------------- Ryu app
class DnsFilter(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.cache = {}     # name -> (is_bad, expires)
        self.seen = {}      # (client ip, port, txid) -> expires
        self.table = {}     # datapath id -> flow table to use

    # ---- flows -----------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        # Ask who made the switch; flows are installed when it answers.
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

        ofp, p = dp.ofproto, dp.ofproto_parser
        to_ctrl = [p.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        ip4 = dict(eth_type=0x0800)
        self.add_flow(dp, p.OFPMatch(ip_proto=17, udp_dst=53, **ip4), to_ctrl)
        self.add_flow(dp, p.OFPMatch(ip_proto=17, udp_src=53, **ip4), [])
        self.add_flow(dp, p.OFPMatch(ip_proto=6, tcp_dst=53, **ip4), [])
        self.logger.info("DNS filter flows installed on %016x (%s) in table %d",
                         dp.id, desc.strip(), self.table[dp.id])

    def add_flow(self, dp, match, actions):
        ofp, p = dp.ofproto, dp.ofproto_parser
        inst = [p.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(p.OFPFlowMod(datapath=dp, table_id=self.table.get(dp.id, 0),
                                 priority=PRIORITY, match=match,
                                 instructions=inst))

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_msg(self, ev):
        m = ev.msg
        self.logger.error("OpenFlow error from %016x: type=%s code=%s",
                          m.datapath.id, m.type, m.code)

    # ---- packet-in -------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        pkt = packet.Packet(msg.data)
        u = pkt.get_protocol(udp.udp)
        ip = pkt.get_protocol(ipv4.ipv4)
        if not u or not ip or u.dst_port != 53:
            return                                  # not ours
        payload = pkt.protocols[-1]
        if not isinstance(payload, (bytes, bytearray)):
            return
        query = parse_query(bytes(payload))
        if not query:
            return

        # The same query is seen again at every switch on its path (and on
        # client retries). Answer it once, at the first switch that saw it.
        now = time.time()
        self.seen = {k: t for k, t in self.seen.items() if t > now}
        key = (ip.src, u.src_port, query[0])
        if key in self.seen:
            return
        self.seen[key] = now + 2

        # Lookups block on the network, so do them in their own green thread.
        hub.spawn(self.handle_query, msg.datapath, msg.match["in_port"],
                  pkt, bytes(payload), query)

    def handle_query(self, dp, in_port, pkt, data, query):
        _txid, name, qtype, qend = query
        client = pkt.get_protocol(ipv4.ipv4).src
        if self.is_bad(name):
            self.logger.info("BLOCK %s (asked by %s)", name, client)
            reply = blocked_reply(data, qend, qtype, BLOCK_PAGE_IP)
        else:
            self.logger.info("ALLOW %s (asked by %s)", name, client)
            reply = resolve_upstream(data)
            if reply is None:
                self.logger.warning("upstream DNS timeout for %s", name)
                return
        self.send_reply(dp, in_port, pkt, reply)

    # ---- verdict ---------------------------------------------------------
    def is_bad(self, name):
        now = time.time()
        hit = self.cache.get(name)
        if hit and hit[1] > now:
            return hit[0]
        url = VERDICT_URL + "?url=" + urllib.parse.quote(name)
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                verdict = json.load(r)["verdict"]
            bad = verdict != "good"
            self.cache[name] = (bad, now + CACHE_TTL)
            self.logger.info("verdict %s -> %s", name, verdict)
            return bad
        except Exception as e:                      # not cached: retry next time
            self.logger.error("verdict lookup failed for %s: %s", name, e)
            return FAIL_CLOSED

    # ---- reply -----------------------------------------------------------
    def send_reply(self, dp, port, req, dns_payload):
        eth = req.get_protocol(ethernet.ethernet)
        vl = req.get_protocol(vlan.vlan)
        ip = req.get_protocol(ipv4.ipv4)
        u = req.get_protocol(udp.udp)

        out = packet.Packet()
        out.add_protocol(ethernet.ethernet(dst=eth.src, src=eth.dst,
                                           ethertype=eth.ethertype))
        if vl:
            out.add_protocol(vlan.vlan(vid=vl.vid, ethertype=vl.ethertype))
        # Spoof the server the client asked, so it accepts the answer.
        out.add_protocol(ipv4.ipv4(src=ip.dst, dst=ip.src, proto=17))
        out.add_protocol(udp.udp(src_port=53, dst_port=u.src_port))
        out.add_protocol(dns_payload)
        out.serialize()

        ofp, p = dp.ofproto, dp.ofproto_parser
        dp.send_msg(p.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                   in_port=ofp.OFPP_CONTROLLER,
                                   actions=[p.OFPActionOutput(port)],
                                   data=out.data))

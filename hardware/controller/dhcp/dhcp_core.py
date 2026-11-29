"""Lab 9 Objective 4 - DHCP application: pure logic (no Ryu imports).

BIG PICTURE
-----------
A host that boots with no IP address asks for one by BROADCASTING a DHCP
DISCOVER (Ethernet dst ff:ff:ff:ff:ff:ff, IP dst 255.255.255.255, UDP 68->67).
In a normal network that broadcast floods to every port. The lab asks us to
"force DHCP requests to the Internet router" and make them "unicast" at the
edge switch instead.

So for every DHCP packet that a switch hands to the controller, this module
answers one question: "which ONE port should this packet leave by, and does it
need to be rewritten first?"

  - Request (client -> server, UDP 68->67):
      * if it came in on a HOST port (the "edge"), remember where the client is
        and rewrite the Ethernet destination from broadcast to the router's MAC
        (this is the "make it unicast" step);
      * send it one hop closer to the router.
  - Reply (server -> client, UDP 67->68, e.g. OFFER and ACK):
      * look up where we saw that client, and send it one hop closer to it;
      * drop it if it came in on a host port (only the router may answer).

WHAT LIVES IN THIS FILE
-----------------------
  - Topology:      built from the team NSOT file (switches, links, router).
  - Port roles:    every OpenFlow port is 'link', 'router' or 'edge' (a host
                   port). Edge ports are *derived*, not hard-coded, so a host
                   plugged into any OpenFlow port that is not a link works.
  - next_hop():    one output port on a switch toward a target switch, using
                   only links whose ports are up. Standby links are used only
                   when no path exists without them.
  - DHCP parsing:  message type, transaction id, client MAC (chaddr).
  - Rewrite:       broadcast Ethernet destination -> router MAC (unicast).
  - DhcpEngine:    puts the pieces together for one packet at a time and keeps
                   counters and a packet log for the REST API / web UI.

Nothing here talks to a switch. The Ryu app (dhcp_app.py) receives the
OpenFlow events, calls DhcpEngine.handle(), and sends the packet out. Keeping
the logic separate is what lets tests/test_dhcp_core.py and dry_run.py test it
on any machine without Ryu or hardware.
"""

import json
import socket
import struct
import time
from collections import deque

# Constants used when reading raw Ethernet frames byte by byte.
ETH_BROADCAST = b'\xff\xff\xff\xff\xff\xff'  # ff:ff:ff:ff:ff:ff
ETH_TYPE_IP = 0x0800                          # EtherType for IPv4
ETH_TYPE_VLAN = 0x8100                        # EtherType for an 802.1Q VLAN tag
DHCP_MAGIC = b'\x63\x82\x53\x63'              # marks the start of DHCP options

# DHCP option 53 ("message type") values -> readable names for logs and the UI.
DHCP_MSG_TYPES = {
    1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE',
    5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM',
}

# The three kinds of switch port, from this app's point of view.
ROLE_EDGE = 'edge'      # a host can be plugged in here
ROLE_LINK = 'link'      # switch-to-switch link
ROLE_ROUTER = 'router'  # the DHCP server / Internet router


def mac_to_bytes(mac):
    """'00:21:55:e7:58:00' -> 6 raw bytes (what goes on the wire)."""
    return bytes(int(part, 16) for part in mac.split(':'))


def bytes_to_mac(raw):
    """6 raw bytes -> '00:21:55:e7:58:00' (what humans and the UI read)."""
    return ':'.join('%02x' % b for b in raw)


def dpid_from_nsot(value):
    """NSOT stores DPIDs as hex strings ("0000001c73586287"); Ryu uses ints.

    The DPID (datapath ID) is the switch's OpenFlow identity. Ryu reports it as
    an integer (e.g. arista2 = 122196462433), so we convert once here and use
    integers everywhere else.
    """
    if isinstance(value, int):
        return value
    return int(value, 16)


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

class Topology(object):
    """Switches, links and the router location, read from nsot.json.

    The NSOT ("network source of truth") is the team's single description of
    the physical network. Reading it here means that if the network changes
    (a new link, a new host port), the NSOT is updated and this code does not
    have to change.
    """

    def __init__(self, nsot):
        switches = nsot['switches']

        # Step 1: name <-> DPID lookups, and the OpenFlow port numbers of each
        # switch. Example: ('arista2', 'Ethernet19') -> 19, ('ovs1', 'eno4') -> 4.
        self.names = {}        # dpid -> name
        self.dpids = {}        # name -> dpid
        self.port_numbers = {}  # (name, interface) -> OpenFlow port number
        self.of_ports = {}     # dpid -> set(OpenFlow ports from NSOT)
        for name, sw in switches.items():
            dpid = dpid_from_nsot(sw['dpid'])
            self.names[dpid] = name
            self.dpids[name] = dpid
            ports = sw.get('openflow_ports', {})
            self.of_ports[dpid] = set(int(p) for p in ports.values())
            for iface, num in ports.items():
                self.port_numbers[(name, str(iface))] = int(num)

        # Step 2: the cabled links between switches, as (dpid, port) pairs.
        # Example: ovs1 eno3 <-> ovs2 eno3 becomes ((31, 3), (32, 3), False).
        # The third value is True for the designated redundant (standby) link,
        # Arista1 <-> HP1, so the path finder can avoid it until it is needed.
        # links: list of ((dpid_a, port_a), (dpid_b, port_b), standby)
        self.links = []
        for link in nsot.get('links', []):
            a = (self.dpids[link['a']], self._port(link['a'], link['a_interface']))
            b = (self.dpids[link['b']], self._port(link['b'], link['b_interface']))
            self.links.append((a, b, bool(link.get('standby', False))))
        # Every (dpid, port) that is one end of a link. Used to tell link ports
        # apart from host ports in role().
        self.link_ports = set()
        for a, b, _ in self.links:
            self.link_ports.add(a)
            self.link_ports.add(b)

        # Step 3: where the router (the DHCP server) is plugged in, and its MAC.
        # In our lab: arista2 Ethernet18 (port 18), MAC 00:21:55:e7:58:00.
        # The MAC is what we write into every request to make it unicast.
        router = nsot['router']
        att = router['attachment']
        self.router_dpid = self.dpids[att['switch']]
        self.router_port = self._port(att['switch'], att['interface'])
        self.router_mac = router['data_mac'].lower()
        self.router_name = router.get('name', 'router')
        self.router_ip = router.get('lan_ip', '').split('/')[0] or None

    def _port(self, switch, interface):
        """Interface name from the NSOT -> OpenFlow port number. Fails loudly if
        the NSOT mentions an interface it never listed as an OpenFlow port, so a
        typo in the NSOT is caught at startup instead of misrouting packets."""
        key = (switch, str(interface))
        if key not in self.port_numbers:
            raise ValueError('NSOT: %s %s is not listed in openflow_ports' % key)
        return self.port_numbers[key]

    def name(self, dpid):
        """DPID -> switch name for logs ('dpid-123' if the NSOT does not know it)."""
        return self.names.get(dpid, 'dpid-%s' % dpid)

    def role(self, dpid, port):
        """'router', 'link' or 'edge'. Any port that is not a known link or the
        router port is treated as a host port, including ports added later.

        This is what makes "a host can be connected to any switch" work: we
        never list host ports, we only list links and the router, and anything
        else must be a host.
        """
        if (dpid, port) == (self.router_dpid, self.router_port):
            return ROLE_ROUTER
        if (dpid, port) in self.link_ports:
            return ROLE_LINK
        return ROLE_EDGE

    def next_hop(self, dpid, target_dpid, down_ports=()):
        """Output port on `dpid` toward `target_dpid`, or None if unreachable.

        Tries active links first; the standby (redundant) link is only used
        if there is no path without it, which mirrors how the network is
        designed to fail over.

        Example (normal):     ovs1 -> arista2   returns 3 (ovs1 eno3, toward ovs2)
        Example (eno3 down):  ovs1 -> arista2   returns 2 (ovs1 eno2, toward arista1,
                                                then hp1 over the standby link)
        """
        if dpid == target_dpid:
            return None
        down = set(down_ports)
        # Pass 1 without the standby link, pass 2 with it.
        for allow_standby in (False, True):
            port = self._bfs(dpid, target_dpid, down, allow_standby)
            if port is not None:
                return port
        return None

    def _bfs(self, src, dst, down, allow_standby):
        """Breadth-first search from switch `src` to switch `dst`.

        BFS explores the network one hop at a time, so the first time it
        reaches `dst` it has found a shortest path. We only need the FIRST port
        of that path (the port on `src` to send out of), because every switch
        along the way asks the controller again and gets its own next hop.
        """
        # Step 1: build an adjacency list of usable links.
        # adj[switch] = [(my_port, neighbour_switch), ...]
        # A link is skipped if it is the standby link (on pass 1) or if either
        # end is reported down by the switch (port status events).
        adj = {}
        for (da, pa), (db, pb), standby in self.links:
            if standby and not allow_standby:
                continue
            if (da, pa) in down or (db, pb) in down:
                continue
            adj.setdefault(da, []).append((pa, db))
            adj.setdefault(db, []).append((pb, da))

        # Step 2: start the search with src's direct neighbours, remembering
        # which of src's ports leads to each one ("first_port").
        visited = {src}
        queue = deque()
        for out_port, nbr in sorted(adj.get(src, [])):
            if nbr == dst:
                return out_port          # the target is directly connected
            if nbr not in visited:
                visited.add(nbr)
                queue.append((nbr, out_port))

        # Step 3: keep expanding outward. Every switch reached carries along
        # the first_port it was reached through, so when dst is found we know
        # which port on src starts that path.
        while queue:
            node, first_port = queue.popleft()
            for _, nbr in sorted(adj.get(node, [])):
                if nbr == dst:
                    return first_port
                if nbr not in visited:
                    visited.add(nbr)
                    queue.append((nbr, first_port))

        # No path at all (e.g. the only link to the router is down).
        return None


def load_topology(path):
    """Read nsot.json from disk and build a Topology."""
    with open(path) as fh:
        return Topology(json.load(fh))


# ---------------------------------------------------------------------------
# DHCP packet parsing (works on raw Ethernet frames, tagged or untagged)
# ---------------------------------------------------------------------------

def parse_dhcp(frame):
    """Return a dict describing a DHCP/BOOTP frame, or None if it is not one.

    The switch gives us the whole packet as raw bytes. We walk through the
    headers by offset:

      Ethernet (14 bytes, or 18 with a VLAN tag)
        -> IPv4 (normally 20 bytes; real length is in the header)
          -> UDP (8 bytes: source port, destination port, ...)
            -> BOOTP/DHCP (236 fixed bytes, the 4-byte magic cookie, options)
    """
    # Step 1: Ethernet header. Bytes 12-13 are the EtherType. If it is 0x8100
    # there is a 4-byte VLAN tag first and the real EtherType comes after it.
    if len(frame) < 14:
        return None
    eth_type = struct.unpack('!H', frame[12:14])[0]
    ip_off = 14
    vlan_id = None
    if eth_type == ETH_TYPE_VLAN:
        if len(frame) < 18:
            return None
        vlan_id = struct.unpack('!H', frame[14:16])[0] & 0x0FFF
        eth_type = struct.unpack('!H', frame[16:18])[0]
        ip_off = 18
    if eth_type != ETH_TYPE_IP or len(frame) < ip_off + 20:
        return None

    # Step 2: IPv4 header. The low 4 bits of the first byte are the header
    # length in 32-bit words; byte 9 is the protocol (17 = UDP).
    ihl = (frame[ip_off] & 0x0F) * 4
    if frame[ip_off + 9] != 17:  # not UDP
        return None

    # Step 3: UDP header. DHCP is exactly UDP 68->67 (client to server) or
    # 67->68 (server to client). Anything else is not ours.
    udp_off = ip_off + ihl
    if len(frame) < udp_off + 8:
        return None
    sport, dport = struct.unpack('!HH', frame[udp_off:udp_off + 4])
    if (sport, dport) not in ((68, 67), (67, 68)):
        return None

    # Step 4: BOOTP/DHCP body. Fixed fields we use (offsets inside the body):
    #   4-7   xid     transaction id (links DISCOVER/OFFER/REQUEST/ACK together)
    #   12-15 ciaddr  client's current IP (0.0.0.0 for a brand-new client)
    #   16-19 yiaddr  "your" IP: the address the server is handing out
    #   28-33 chaddr  client MAC: how we find the client again for replies
    bootp = frame[udp_off + 8:]
    if len(bootp) < 240:
        return None

    # Step 5: DHCP options come after the magic cookie, as
    # [option number][length][value...]. We only need option 53 (message type)
    # and option 50 (requested IP). 0 is padding, 255 is the end.
    # Options 54 (server identifier), 3 (router/gateway) and 6 (DNS servers)
    # are what a reply TELLS the client. B1 compares them with the NSOT to
    # catch a wrong DHCP server / gateway / DNS configuration.
    msg_type = 'BOOTP'
    requested_ip = None
    server_id = None
    routers = []
    dns_servers = []
    if bootp[236:240] == DHCP_MAGIC:
        idx = 240
        while idx < len(bootp):
            opt = bootp[idx]
            idx += 1
            if opt == 255:
                break
            if opt == 0:
                continue
            if idx >= len(bootp):
                break
            length = bootp[idx]
            idx += 1
            val = bootp[idx:idx + length]
            idx += length
            if opt == 53 and length >= 1:
                msg_type = DHCP_MSG_TYPES.get(val[0], 'TYPE_%d' % val[0])
            elif opt == 50 and length == 4:
                requested_ip = socket.inet_ntoa(val)
            elif opt == 54 and length == 4:
                server_id = socket.inet_ntoa(val)
            elif opt in (3, 6) and length >= 4 and length % 4 == 0:
                ips = [socket.inet_ntoa(val[i:i + 4]) for i in range(0, length, 4)]
                if opt == 3:
                    routers = ips
                else:
                    dns_servers = ips

    # Step 6: return everything the engine, the log and the UI need.
    return {
        'direction': 'request' if sport == 68 else 'reply',
        'msg_type': msg_type,
        'xid': '0x%08x' % struct.unpack('!I', bootp[4:8])[0],
        'client_mac': bytes_to_mac(bootp[28:34]),
        'ciaddr': socket.inet_ntoa(bootp[12:16]),
        'yiaddr': socket.inet_ntoa(bootp[16:20]),
        'requested_ip': requested_ip,
        'server_id': server_id,
        'routers': routers,
        'dns_servers': dns_servers,
        'eth_dst': bytes_to_mac(frame[0:6]),
        'eth_src': bytes_to_mac(frame[6:12]),
        'ip_src': socket.inet_ntoa(frame[ip_off + 12:ip_off + 16]),
        'ip_dst': socket.inet_ntoa(frame[ip_off + 16:ip_off + 20]),
        'vlan': vlan_id,
    }


def rewrite_to_unicast(frame, router_mac):
    """Replace the Ethernet destination with the router MAC.

    Only the first 6 bytes change, so the IP and UDP checksums stay valid and
    any VLAN tag is preserved. The IP destination is left alone on purpose:
    a new client has source 0.0.0.0, and a router drops unicast IP from
    0.0.0.0, so 255.255.255.255 inside a unicast frame is the safe form.

    Before: ff:ff:ff:ff:ff:ff  <- client MAC | IPv4 0.0.0.0 -> 255.255.255.255
    After:  00:21:55:e7:58:00  <- client MAC | IPv4 0.0.0.0 -> 255.255.255.255
    Every switch now forwards it like any unicast frame: to one port only.
    """
    return mac_to_bytes(router_mac) + bytes(frame[6:])


# ---------------------------------------------------------------------------
# Decision engine: what to do with one DHCP packet-in
# ---------------------------------------------------------------------------

class DhcpEngine(object):
    """Decides, for each DHCP packet that reaches the controller, which single
    port it leaves by and whether it is rewritten. Keeps stats for the UI.

    One DHCP lease = 4 messages, and each is handled once PER SWITCH it
    crosses. On the main path (ovs1 -> ovs2 -> arista2) that is 12 decisions:

      DISCOVER  ovs1 (edge: learn client, rewrite) -> ovs2 -> arista2 -> router
      OFFER     arista2 -> ovs2 -> ovs1 -> Host1
      REQUEST   ovs1 -> ovs2 -> arista2 -> router
      ACK       arista2 -> ovs2 -> ovs1 -> Host1   (we record the leased IP)
    """

    HISTORY_MAX = 200   # keep the newest 200 decisions for the UI packet log

    def __init__(self, topo):
        self.topo = topo
        # Where each client was first seen. Filled in from requests on edge
        # ports, used to steer replies back.
        self.clients = {}   # client MAC -> {'dpid', 'port', 'switch', 'last_seen', 'ip'}
        # (dpid, port) pairs that the switches report as down. The path finder
        # avoids them; the Ryu app keeps this up to date from port events.
        self.down_ports = set()
        self.history = []
        self.reset_stats()

    def reset_stats(self):
        """Counters shown in the UI. Each counts switch HOPS, not leases."""
        self.stats = {
            'requests': 0,
            'replies': 0,
            'rewritten_to_unicast': 0,
            'dropped_no_path': 0,
            'dropped_rogue_server': 0,
            'dropped_unknown_client': 0,
        }

    def port_down(self, dpid, port, is_down):
        """Called by the Ryu app whenever a switch reports a port up or down."""
        if is_down:
            self.down_ports.add((dpid, port))
        else:
            self.down_ports.discard((dpid, port))

    def handle(self, dpid, in_port, frame):
        """Return (out_port, data) to send, (None, None) to drop, or None if
        the frame is not DHCP.

        `dpid` and `in_port` say which switch and port the packet arrived on;
        `frame` is the raw packet. This is the one entry point the Ryu app uses.
        """
        info = parse_dhcp(frame)
        if info is None:
            return None                       # not DHCP: not our business
        role = self.topo.role(dpid, in_port)  # edge, link or router port?
        if info['direction'] == 'request':
            return self._request(dpid, in_port, role, frame, info)
        return self._reply(dpid, in_port, role, frame, info)

    def _request(self, dpid, in_port, role, frame, info):
        """Client -> server (DISCOVER, REQUEST, RELEASE...): move it toward the router."""
        self.stats['requests'] += 1
        rewritten = False

        # Step 1: only at the EDGE (the port the host is plugged into):
        #   a) remember which switch/port this client MAC lives on, so replies
        #      can be steered back here later;
        #   b) rewrite broadcast -> router MAC. This is the Objective 4
        #      requirement: the request is unicast from the first switch on.
        # On later hops (link ports) the frame is already unicast, so we leave
        # it unchanged and just forward it.
        if role == ROLE_EDGE:
            # Learn where this client lives, so replies can find it.
            self.clients[info['client_mac']] = {
                'dpid': dpid, 'port': in_port, 'switch': self.topo.name(dpid),
                'last_seen': time.strftime('%Y-%m-%d %H:%M:%S'),
                'ip': self.clients.get(info['client_mac'], {}).get('ip'),
                'lease': self.clients.get(info['client_mac'], {}).get('lease'),
            }
            if info['eth_dst'] != self.topo.router_mac:
                frame = rewrite_to_unicast(frame, self.topo.router_mac)
                rewritten = True
                self.stats['rewritten_to_unicast'] += 1

        # Step 2: pick the ONE output port.
        #   - On the router's own switch (arista2), that is the router port.
        #   - Anywhere else, the first port of the shortest working path to
        #     the router's switch.
        if dpid == self.topo.router_dpid:
            out_port = self.topo.router_port
            if (dpid, out_port) in self.down_ports:
                out_port = None
        else:
            out_port = self.topo.next_hop(dpid, self.topo.router_dpid, self.down_ports)

        # Step 3: no path (or the path would send it back where it came from):
        # drop it and log why. We never fall back to flooding.
        if out_port is None or out_port == in_port:
            self.stats['dropped_no_path'] += 1
            self._log(dpid, in_port, None, role, info, rewritten, 'dropped: no path to router')
            return (None, None)
        self._log(dpid, in_port, out_port, role, info, rewritten, 'forwarded toward router')
        return (out_port, frame)

    def _reply(self, dpid, in_port, role, frame, info):
        """Server -> client (OFFER, ACK, NAK): move it toward the client."""
        # Step 1: security check. Only the real router may answer. An OFFER/ACK
        # entering on a host port is a rogue DHCP server and is dropped.
        if role == ROLE_EDGE:
            self.stats['dropped_rogue_server'] += 1
            self._log(dpid, in_port, None, role, info, False, 'dropped: DHCP reply from a host port (rogue server)')
            return (None, None)
        self.stats['replies'] += 1

        # Step 2: find the client. The reply carries the client's MAC (chaddr),
        # and we learned that MAC's switch/port from its request. If we never
        # saw a request from it, we do not know where to send the reply.
        client = self.clients.get(info['client_mac'])
        if client is None:
            self.stats['dropped_unknown_client'] += 1
            self._log(dpid, in_port, None, role, info, False, 'dropped: client location unknown')
            return (None, None)

        # Step 3: on an ACK, remember the leased address so the UI can show it.
        # Also record WHO answered and WHAT settings it handed out (server IP,
        # gateway, DNS). This is read-only evidence for the B1 analyst.
        if info['msg_type'] == 'ACK' and info['yiaddr'] != '0.0.0.0':
            client['ip'] = info['yiaddr']
            client['lease'] = {
                'dhcp_server': info['server_id'] or info['ip_src'],
                'gateway': info['routers'],
                'dns_servers': info['dns_servers'],
                'server_mac': info['eth_src'],
                'time': time.strftime('%Y-%m-%d %H:%M:%S'),
            }

        # Step 4: pick the ONE output port: the client's own port if we are on
        # its switch, otherwise the next hop toward its switch.
        if dpid == client['dpid']:
            out_port = client['port']
        else:
            out_port = self.topo.next_hop(dpid, client['dpid'], self.down_ports)
        if out_port is None or out_port == in_port:
            self.stats['dropped_no_path'] += 1
            self._log(dpid, in_port, None, role, info, False, 'dropped: no path to client')
            return (None, None)
        self._log(dpid, in_port, out_port, role, info, False, 'forwarded toward client')
        return (out_port, frame)

    def _log(self, dpid, in_port, out_port, role, info, rewritten, result):
        """Record one decision. These rows are the UI's packet log and the
        evidence that the rewrite happens at the edge switch only."""
        self.history.append({
            'time': time.strftime('%H:%M:%S'),
            'switch': self.topo.name(dpid),
            'dpid': dpid,
            'in_port': in_port,
            'in_role': role,
            'out_port': out_port,
            'msg_type': info['msg_type'],
            'xid': info['xid'],
            'client_mac': info['client_mac'],
            'eth_dst_in': info['eth_dst'],
            'eth_dst_out': self.topo.router_mac if rewritten else info['eth_dst'],
            'ip_dst': info['ip_dst'],
            'rewritten_to_unicast': rewritten,
            'result': result,
        })
        # Bounded memory: drop the oldest row once we pass HISTORY_MAX.
        if len(self.history) > self.HISTORY_MAX:
            del self.history[0]

    def status(self):
        """Everything the REST endpoint /walker/dhcp/status returns (and the UI shows)."""
        topo = self.topo
        # List every host (edge) port from the NSOT and whether it is up.
        edge_ports = []
        for dpid in sorted(topo.of_ports):
            for port in sorted(topo.of_ports[dpid]):
                if topo.role(dpid, port) == ROLE_EDGE:
                    edge_ports.append({'switch': topo.name(dpid), 'port': port,
                                       'up': (dpid, port) not in self.down_ports})
        return {
            'router': {'switch': topo.name(topo.router_dpid), 'dpid': topo.router_dpid,
                       'port': topo.router_port, 'mac': topo.router_mac, 'ip': topo.router_ip},
            'edge_ports': edge_ports,
            'down_ports': [{'switch': topo.name(d), 'port': p} for d, p in sorted(self.down_ports)],
            'clients': self.clients,
            'stats': self.stats,
            'recent_packets': list(reversed(self.history[-50:])),
        }

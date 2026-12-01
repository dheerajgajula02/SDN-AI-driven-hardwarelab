"""Pure packet/path decisions for the physical gateway app; no I/O or SSH."""
from collections import deque
import copy
import ipaddress
import struct
import time
import zlib

COOKIE_BASE = 0x444A475700000000
COOKIE_MASK = 0xffffffff00000000
BOOT_COOKIES = (COOKIE_BASE | 1, COOKIE_BASE | 2, COOKIE_BASE | 3)
HP_NEXT_TABLE_COOKIE = COOKIE_BASE | 4   # HP only: table 100 passes unmatched packets on to table 200
DEFAULT_ROUTE_FLAG = 0x80000000          # set in the per-host cookie of the default-route (Internet) rules
PRIORITY = 200
# Default route to the router for any IPv4 a known host sends (the Internet). Kept below Walker's DHCP rules (50),
# the gateway punts (80), the web rules (110), the DNS punts (140), the gateway ping rules (200) and every AI rule
# (250/300), so all of those still win over it.
INTERNET_PRIORITY = 45
HP_TABLE, HP_SOFTWARE_TABLE = 100, 200


def table_for(driver):
    """HP's table 0 only passes packets to its hardware policy table 100; every other switch uses table 0."""
    return HP_TABLE if driver == 'procurve' else 0


def is_default_route(cookie):
    return cookie & COOKIE_MASK == COOKIE_BASE and bool(cookie & DEFAULT_ROUTE_FLAG)


def mac_bytes(value):
    raw = bytes.fromhex(value.replace(':', ''))
    if len(raw) != 6 or raw[0] & 1 or raw == b'\0' * 6:
        raise ValueError('A real unicast MAC is required')
    return raw


def mac_text(value):
    return ':'.join('%02x' % b for b in value)


def parse_frame(frame):
    if len(frame) < 14:
        return None
    dst, src, eth_type = struct.unpack('!6s6sH', frame[:14])
    info = {'eth_src': mac_text(src), 'eth_dst': mac_text(dst), 'eth_type': eth_type}
    if eth_type == 0x0806 and len(frame) >= 42:
        h, p, hl, pl, op, sha, spa, tha, tpa = struct.unpack('!HHBBH6s4s6s4s', frame[14:42])
        if (h, p, hl, pl) != (1, 0x0800, 6, 4) or op not in (1, 2) or sha != src:
            return None
        info.update(protocol='arp', opcode=op, src=str(ipaddress.ip_address(spa)),
                    dst=str(ipaddress.ip_address(tpa)))
        return info
    if eth_type == 0x0800 and len(frame) >= 34:
        data = frame[14:]
        ihl = (data[0] & 15) * 4
        size = struct.unpack('!H', data[2:4])[0]
        fragment = struct.unpack('!H', data[6:8])[0]
        if data[0] >> 4 != 4 or ihl < 20 or size < ihl + 8 or len(data) < size:
            return None
        if data[9] != 1 or fragment & 0x3fff:
            return None
        info.update(protocol='icmp', src=str(ipaddress.ip_address(data[12:16])),
                    dst=str(ipaddress.ip_address(data[16:20])), icmp_type=data[ihl])
        return info
    return None


class Topology:
    def __init__(self, nsot, clock=time.monotonic):
        self.clock = clock
        self.nsot = copy.deepcopy(nsot)
        self.names = {}
        self.dpids = {}
        self.allowed = {}
        self.drivers = {}
        self.ovs = set()
        expected = {'arista1': '10.200.0.64', 'arista2': '10.200.0.61',
                    'hp1': '10.200.0.65', 'ovs1': '10.200.0.63', 'ovs2': '10.200.0.62'}
        if set(nsot['switches']) != set(expected) or nsot['router']['mgmt_ip'] != '10.200.0.60':
            raise ValueError('Unexpected physical inventory')
        for name, sw in nsot['switches'].items():
            dp = int(sw['dpid'], 16)
            if sw['mgmt_ip'] != expected[name] or dp in self.names:
                raise ValueError('Unexpected switch identity')
            if sw['management_interface'] in sw['data_interfaces']:
                raise ValueError('Management cannot be a data port')
            if set(sw['data_interfaces']) != set(sw['openflow_ports']):
                raise ValueError('Interface/port inventory differs')
            ports = set(sw['openflow_ports'].values())
            if len(ports) != len(sw['openflow_ports']) or any(type(p) is not int or not 0 < p < 0xffffff00 for p in ports):
                raise ValueError('Invalid data port')
            self.names[dp], self.dpids[name] = name, dp
            self.allowed[dp], self.drivers[dp] = ports, sw['driver']
            if name in ('ovs1', 'ovs2'):
                self.ovs.add(dp)
        self.links = []
        self.link_ports = set()
        for link in nsot['links']:
            endpoints = []
            for side in ('a', 'b'):
                name, iface = link[side], link[side + '_interface']
                dp = self.dpids[name]
                port = nsot['switches'][name]['openflow_ports'][iface]
                if (dp, port) in self.link_ports:
                    raise ValueError('Duplicate link attachment')
                self.link_ports.add((dp, port))
                endpoints.append((dp, port))
            self.links.append((endpoints[0], endpoints[1], bool(link.get('standby'))))
        router = nsot['router']
        name, iface = router['attachment']['switch'], router['attachment']['interface']
        self.router = (self.dpids[name], nsot['switches'][name]['openflow_ports'][iface])
        if self.router in self.link_ports:
            raise ValueError('Router port is also a switch link')
        address = ipaddress.ip_interface(router['lan_ip'])
        self.gateway, self.subnet = str(address.ip), address.network
        self.router_mac = mac_text(mac_bytes(router['data_mac']))
        self.ports = {}
        self.connected = set()
        self.forwarders = set(self.names)

    def role(self, dp, port):
        if port not in self.allowed.get(dp, set()):
            return 'excluded'
        if (dp, port) == self.router:
            return 'router'
        if (dp, port) in self.link_ports:
            return 'link'
        return 'host' if dp in self.ovs else 'excluded'

    def port(self, dp, port, config, state):
        if port not in self.allowed.get(dp, set()):
            return False
        key = (dp, port)
        old = self.ports.get(key)
        up = not (config & (1 | 4 | 32) or state & (1 | 2))
        self.ports[key] = (up, self.clock())
        return old is not None and old[0] != up

    def up(self, dp, port):
        value = self.ports.get((dp, port))
        return bool(dp in self.connected and value and value[0] and self.clock() - value[1] < 45)

    def route(self, host_dp, host_port, target=None):
        target = target or self.router
        if self.role(host_dp, host_port) != 'host' or not self.up(host_dp, host_port) or not self.up(*target):
            raise ValueError('Host or gateway attachment is unavailable')
        for standby in (False, True):
            adjacency = {}
            for a, b, backup in self.links:
                if a[0] not in self.forwarders or b[0] not in self.forwarders or (backup and not standby) or not self.up(*a) or not self.up(*b):
                    continue
                adjacency.setdefault(a[0], []).append((b[0], a[1], b[1]))
                adjacency.setdefault(b[0], []).append((a[0], b[1], a[1]))
            q = deque([(host_dp, host_port, [])])
            visited = {host_dp}
            while q:
                dp, ingress, path = q.popleft()
                if dp == target[0]:
                    return path + [(dp, ingress, target[1])]
                for neighbor, output, peer_port in sorted(adjacency.get(dp, [])):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        q.append((neighbor, peer_port, path + [(dp, ingress, output)]))
        raise ValueError('No live path to gateway')


class GatewayEngine:
    def __init__(self, nsot, clock=time.monotonic):
        self.topology = Topology(nsot, clock)
        self.clock = clock
        self.hosts = {}
        self.history = []
        self.counts = {'arp_forwarded': 0, 'icmp_forwarded': 0, 'dropped': 0}

    def _binding(self, ip, mac, dp, port):
        address = ipaddress.ip_address(ip)
        t = self.topology
        if address not in t.subnet or address in (t.subnet.network_address, t.subnet.broadcast_address) or ip == t.gateway:
            raise ValueError('Host IP is outside the allowed LAN')
        mac_bytes(mac)
        old = self.hosts.get(ip)
        if t.role(dp, port) == 'host':
            if old and old['mac'] != mac:
                raise ValueError('IP/MAC conflict')
            for other_ip, other in self.hosts.items():
                if other_ip != ip and other['mac'] == mac:
                    raise ValueError('MAC already has a different active IP')
            self.hosts[ip] = {'ip': ip, 'mac': mac, 'dpid': dp, 'port': port, 'last_seen': self.clock()}
        binding = self.hosts.get(ip)
        if not binding or binding['mac'] != mac:
            raise ValueError('Unknown host; transit packets cannot create an attachment')
        return binding

    def handle(self, dp, port, frame):
        info = parse_frame(frame)
        if info is None:
            return None
        t = self.topology
        record = dict(info, switch=t.names.get(dp, str(dp)), in_port=port, at=time.time())
        try:
            if not t.up(dp, port):
                raise ValueError('Ingress is not a live allowed data port')
            if info['dst'] == t.gateway:
                host = self._binding(info['src'], info['eth_src'], dp, port)
                forward = True
            elif info['src'] == t.gateway:
                if info['eth_src'] != t.router_mac or info['dst'] not in self.hosts:
                    raise ValueError('Unknown host or unexpected gateway MAC')
                host = self.hosts[info['dst']]
                forward = False
            else:
                raise ValueError('Packet is not between a known host and the gateway')
            path = t.route(host['dpid'], host['port'])
            selected = path if forward else [(d, o, i) for d, i, o in reversed(path)]
            matches = [out for node, ingress, out in selected if node == dp and ingress == port]
            if len(matches) != 1 or matches[0] == port:
                raise ValueError('Packet arrived outside its expected physical path')
            out = matches[0]
            target = t.router_mac if forward else host['mac']
            data = mac_bytes(target) + frame[6:]
            # Every output remains a real, currently-up data port on THIS switch.
            if not t.up(dp, out):
                raise ValueError('Egress is unavailable')
            self.counts[info['protocol'] + '_forwarded'] += 1
            record.update(out_port=out, eth_dst_out=target, decision='forwarded',
                          direction='toward_gateway' if forward else 'toward_host')
            return {'out_port': out, 'data': data, 'host': dict(host), 'path': path,
                    'protocol': info['protocol'], 'record': record}
        except ValueError as error:
            self.counts['dropped'] += 1
            record.update(out_port=None, decision='dropped', reason=str(error))
            return {'out_port': None, 'record': record}
        finally:
            self.history.append(record)
            self.history = self.history[-200:]

    def boot_rules(self, dp):
        """Rules a forwarding switch gets when it connects: send ARP and gateway pings to the controller.

        HP's hardware table 100 can match only IP fields (no ARP, no MAC addresses: checked live, BAD_FIELD/BAD_TYPE),
        so on HP the gateway pings are punted from table 100, a priority-1 catch-all passes every other packet on to
        software table 200 (whose own default still drops it), and ARP is punted from table 200."""
        t = self.topology
        arp = {'eth_type': 0x0806}
        to_gw = {'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_dst': t.gateway}
        from_gw = {'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_src': t.gateway}
        if t.drivers[dp] == 'procurve':
            return [{'table_id': HP_TABLE, 'priority': 80, 'cookie': BOOT_COOKIES[1], 'match': to_gw, 'controller': True},
                    {'table_id': HP_TABLE, 'priority': 80, 'cookie': BOOT_COOKIES[2], 'match': from_gw, 'controller': True},
                    {'table_id': HP_TABLE, 'priority': 1, 'cookie': HP_NEXT_TABLE_COOKIE, 'match': {}, 'goto': HP_SOFTWARE_TABLE},
                    {'table_id': HP_SOFTWARE_TABLE, 'priority': 80, 'cookie': BOOT_COOKIES[0], 'match': arp, 'controller': True}]
        return [{'table_id': 0, 'priority': 80, 'cookie': cookie, 'match': match, 'controller': True}
                for cookie, match in zip(BOOT_COOKIES, (arp, to_gw, from_gw))]

    def flow_plan(self, host, path):
        """Per hop and direction: the gateway ping rule (as before) plus the default route for all of the host's IPv4
        to and from the router (Internet access). HP rules leave out the MAC fields its table 100 cannot match."""
        t = self.topology
        crc = zlib.crc32((host['ip'] + host['mac']).encode()) & 0x7fffffff
        cookie = COOKIE_BASE | max(16, crc)
        route_cookie = COOKIE_BASE | DEFAULT_ROUTE_FLAG | crc
        plans = []
        for dp, ingress, output in path:
            hp = t.drivers[dp] == 'procurve'
            for i, o, src, dst, smac, dmac in (
                    (ingress, output, host['ip'], t.gateway, host['mac'], t.router_mac),
                    (output, ingress, t.gateway, host['ip'], t.router_mac, host['mac'])):
                if i == o or i not in t.allowed[dp] or o not in t.allowed[dp]:
                    raise ValueError('Invalid data-only forwarding plan')
                ping = {'in_port': i, 'eth_type': 0x0800, 'ip_proto': 1, 'ipv4_src': src, 'ipv4_dst': dst}
                route = {'in_port': i, 'eth_type': 0x0800, ('ipv4_src' if src == host['ip'] else 'ipv4_dst'): host['ip']}
                if not hp:
                    for match in (ping, route):
                        match.update(eth_src=smac, eth_dst=dmac)
                plans.append({'dpid': dp, 'cookie': cookie, 'table_id': table_for(t.drivers[dp]),
                              'priority': PRIORITY, 'idle_timeout': 120, 'hard_timeout': 0, 'match': ping, 'output': o})
                plans.append({'dpid': dp, 'cookie': route_cookie, 'table_id': table_for(t.drivers[dp]),
                              'priority': INTERNET_PRIORITY, 'idle_timeout': 0, 'hard_timeout': 0, 'match': route, 'output': o})
        return plans

    def routes(self):
        """Current path for every known host (None when it has no live path to the router)."""
        result = {}
        for ip, host in self.hosts.items():
            try:
                result[ip] = (host, self.topology.route(host['dpid'], host['port']))
            except ValueError:
                result[ip] = (host, None)
        return result

    def path_text(self, path):
        t = self.topology
        if not path:
            return None
        standby = {frozenset((a, b)) for a, b, backup in t.links if backup}
        hops = [t.names[dp] for dp, _, _ in path]
        used = any(frozenset(((path[k][0], path[k][2]), (path[k + 1][0], path[k + 1][1]))) in standby
                   for k in range(len(path) - 1))
        return {'switches': hops, 'hops': [{'switch': t.names[d], 'in_port': i, 'out_port': o} for d, i, o in path],
                'uses_standby_link': used}

    def status(self):
        t = self.topology
        return {'application': 'dj_gateway', 'version': '0.2.0', 'mode': 'physical_gateway_forwarding',
                'gateway': {'ip': t.gateway, 'mac': t.router_mac, 'switch': t.names[t.router[0]], 'port': t.router[1]},
                'hosts': list(self.hosts.values()), 'counts': dict(self.counts), 'recent_packets': self.history,
                'paths': {ip: self.path_text(path) for ip, (host, path) in self.routes().items()},
                'internet_default_route': {'priority': INTERNET_PRIORITY, 'cookie_flag': hex(DEFAULT_ROUTE_FLAG)},
                'failover': 'Primary links first; the NSOT standby link (Arista1-HP1) is used only when no primary path is '
                            'live. Paths are recomputed and rules replaced as soon as a port or switch changes state.',
                'edge_ports': [{'switch': t.names[d], 'port': p, 'up': t.up(d, p)}
                               for d in sorted(t.ovs) for p in sorted(t.allowed[d]) if t.role(d, p) == 'host'],
                'connected': sorted(t.names[d] for d in t.connected), 'flooding_enabled': False,
                'forwarding_switches': sorted(t.names[d] for d in t.forwarders),
                'management_ports_excluded': True, 'icmp_idle_timeout': 120,
                'note': 'ARP uses per-hop Packet-In/Packet-Out; ICMP uses scoped installed rules with per-hop fallback.'}

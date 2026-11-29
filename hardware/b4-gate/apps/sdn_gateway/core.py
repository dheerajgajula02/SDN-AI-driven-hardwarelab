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
PRIORITY = 200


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

    def flow_plan(self, host, path):
        cookie = COOKIE_BASE | max(16, zlib.crc32((host['ip'] + host['mac']).encode()))
        plans = []
        for dp, ingress, output in path:
            for i, o, src, dst, smac, dmac in (
                    (ingress, output, host['ip'], self.topology.gateway, host['mac'], self.topology.router_mac),
                    (output, ingress, self.topology.gateway, host['ip'], self.topology.router_mac, host['mac'])):
                if i == o or i not in self.topology.allowed[dp] or o not in self.topology.allowed[dp]:
                    raise ValueError('Invalid data-only forwarding plan')
                plans.append({'dpid': dp, 'cookie': cookie,
                              'table_id': 100 if self.topology.drivers[dp] == 'procurve' else 0,
                              'priority': PRIORITY, 'idle_timeout': 120, 'hard_timeout': 0,
                              'match': {'in_port': i, 'eth_type': 0x0800, 'ip_proto': 1,
                                        'ipv4_src': src, 'ipv4_dst': dst, 'eth_src': smac, 'eth_dst': dmac},
                              'output': o})
        return plans

    def status(self):
        t = self.topology
        return {'application': 'dj_gateway', 'version': '0.1.0', 'mode': 'physical_gateway_forwarding',
                'gateway': {'ip': t.gateway, 'mac': t.router_mac, 'switch': t.names[t.router[0]], 'port': t.router[1]},
                'hosts': list(self.hosts.values()), 'counts': dict(self.counts), 'recent_packets': self.history,
                'edge_ports': [{'switch': t.names[d], 'port': p, 'up': t.up(d, p)}
                               for d in sorted(t.ovs) for p in sorted(t.allowed[d]) if t.role(d, p) == 'host'],
                'connected': sorted(t.names[d] for d in t.connected), 'flooding_enabled': False,
                'forwarding_switches': sorted(t.names[d] for d in t.forwarders),
                'management_ports_excluded': True, 'icmp_idle_timeout': 120,
                'note': 'ARP uses per-hop Packet-In/Packet-Out; ICMP uses scoped installed rules with per-hop fallback.'}

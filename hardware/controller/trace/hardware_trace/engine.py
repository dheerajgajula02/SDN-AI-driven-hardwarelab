"""BFS on the physical data graph, with an explicit Cisco routing boundary."""
import ipaddress
import time
from collections import deque

from .inventory import validate
from .routing import RouteError, lookup


class PathEngine:
    def __init__(self, nsot, snapshot, now=None, max_age=30):
        validate(nsot)
        self.n = nsot
        self.s = snapshot
        self.now = time.time() if now is None else now
        self.max_age = max_age
        self.edges = []
        self.graph = {name: [] for name in nsot['switches']}
        self.graph[nsot['router']['name']] = []
        for link in nsot['links']:
            a, b = link['a'], link['b']
            ai, bi = link['a_interface'], link['b_interface']
            self.add_edge(a, ai, b, bi, self.port(a, ai), self.port(b, bi), link.get('standby', False))
        r = nsot['router']
        attach = r['attachment']
        self.add_edge(attach['switch'], attach['interface'], r['name'], r['data_interface'],
                      self.port(attach['switch'], attach['interface']), self.router_interface(r['data_interface']))

    def fresh(self, record):
        timestamp = record.get('observed_at')
        return isinstance(timestamp, (int, float)) and -5 <= self.now - timestamp <= self.max_age

    def port(self, switch, interface):
        sw = self.s.get('switches', {}).get(switch, {})
        if not self.fresh(sw):
            return 'unknown'
        if not sw.get('connected'):
            return 'down'
        number = self.n['switches'][switch]['openflow_ports'][interface]
        port = next((p for p in sw.get('ports', []) if p.get('port_no') == number), None)
        if not port or type(port.get('config')) is not int or type(port.get('state')) is not int:
            return 'unknown'
        # Admin down, no-receive, no-forward, physical down, or protocol blocked.
        return 'down' if port['config'] & (1 | 4 | 32) or port['state'] & (1 | 2) else 'up'

    def router_interface(self, interface):
        r = self.s.get('router', {})
        if not self.fresh(r) or r.get('error'):
            return 'unknown'
        value = r.get('interfaces', {}).get(interface)
        if value is None:
            return 'unknown'
        return 'up' if value['up'] else 'down'

    def add_edge(self, a, ai, b, bi, ah, bh, standby=False):
        health = 'down' if 'down' in [ah, bh] else ('up' if ah == bh == 'up' else 'unknown')
        edge = {'a': a, 'a_interface': ai, 'b': b, 'b_interface': bi,
                'a_health': ah, 'b_health': bh, 'health': health, 'standby': bool(standby)}
        self.edges.append(edge)
        if health == 'up':
            self.graph[a].append((b, ai, bi, edge))
            self.graph[b].append((a, bi, ai, edge))

    def bfs(self, source, destination):
        queue = deque([source])
        previous = {source: None}
        while queue:
            current = queue.popleft()
            if current == destination:
                nodes, links = [current], []
                while previous[current] is not None:
                    parent, out_interface, in_interface, edge = previous[current]
                    links.append((parent, out_interface, current, in_interface, edge))
                    current = parent
                    nodes.append(current)
                return list(reversed(nodes)), list(reversed(links))
            for peer, out_interface, in_interface, edge in sorted(self.graph[current], key=lambda x: (x[3]['standby'], x[0], x[1])):
                if peer not in previous:
                    previous[peer] = (current, out_interface, in_interface, edge)
                    queue.append(peer)
        return None, None

    def resolve(self, text):
        if not isinstance(text, str) or not text or len(text) > 128:
            raise ValueError('A source and destination are required')
        if text in self.n['switches']:
            return {'kind': 'switch', 'node': text, 'interface': None}
        r = self.n['router']
        if text in [r['name'], 'router', str(ipaddress.ip_interface(r['lan_ip']).ip)]:
            return {'kind': 'router', 'node': r['name'], 'interface': r['data_interface']}
        if text in self.n['hosts']:
            host = self.n['hosts'][text]
            if not host.get('ip') or not host.get('mac'):
                return {'kind': 'unresolved_host', 'node': text}
            a = host['attachment']
            address = ipaddress.ip_interface(host['ip'])
            lan = ipaddress.ip_interface(r['lan_ip']).network
            # The NSOT records host IPs without a prefix (DHCP from the router): one inside the router's LAN is on
            # that LAN, not a /32 network of its own.
            network = lan if '/' not in str(host['ip']) and address.ip in lan else address.network
            return {'kind': 'host', 'node': a['switch'], 'interface': a['interface'],
                    'name': text, 'ip': str(address.ip), 'network': str(network)}
        try:
            ip = str(ipaddress.IPv4Address(text))
        except ipaddress.AddressValueError:
            raise ValueError('Unknown endpoint: ' + text)
        for name, host in self.n['hosts'].items():
            if host.get('ip') and str(ipaddress.ip_interface(host['ip']).ip) == ip:
                return self.resolve(name)
        if ipaddress.ip_address(ip) in ipaddress.ip_network(self.n['management']['subnet']):
            return {'kind': 'management', 'ip': ip}
        return {'kind': 'ip', 'ip': ip, 'node': r['name'], 'interface': r['data_interface']}

    def plan(self, source, destination):
        src, dst = self.resolve(source), self.resolve(destination)
        result = {'mode': 'topology_prediction', 'algorithm': 'BFS with IPv4 route lookup',
                  'source': source, 'destination': destination, 'status': None, 'complete': False,
                  'lab_path_complete': False, 'nodes': [], 'hops': [], 'links': [],
                  'evaluated_at': self.now, 'snapshot_started_at': self.s.get('started_at'),
                  'snapshot_finished_at': self.s.get('finished_at'),
                  'excluded_links': [e for e in self.edges if e['health'] != 'up'],
                  'forwarding_verified': False, 'warnings': [
                      'This is a calculated topology path; installed forwarding rules and packet delivery are not verified.']}

        def stop(status, reason):
            result.update(status=status, reason=reason)
            return result

        if src['kind'] == 'unresolved_host' or dst['kind'] == 'unresolved_host':
            return stop('unresolved_host', 'Host addressing/MAC is not yet recorded in the physical NSOT')
        if src['kind'] not in ['switch', 'host']:
            raise ValueError('Source must be a known data switch or an addressed NSOT host')
        if dst['kind'] == 'management':
            return stop('outside_data_scope', 'Management addressing is excluded from this data-path calculator')
        for endpoint in [src, dst]:
            if endpoint.get('node') in self.n['switches']:
                record = self.s.get('switches', {}).get(endpoint['node'], {})
                if not self.fresh(record) or not record.get('connected'):
                    return stop('endpoint_unavailable', 'Endpoint switch is disconnected or unverified')
        for endpoint in [src, dst]:
            if endpoint['kind'] == 'host' and self.port(endpoint['node'], endpoint['interface']) != 'up':
                return stop('host_attachment_unavailable', 'Host attachment is down or unverified')
        lan = ipaddress.ip_interface(self.n['router']['lan_ip'])
        if src['kind'] == 'host' and dst['kind'] == 'host' and src['network'] != dst['network']:
            return stop('unsupported_subnet', 'Multiple routed host subnets are not defined in this physical inventory')
        if dst['kind'] == 'ip' and ipaddress.ip_address(dst['ip']) in lan.network:
            return stop('unresolved_destination', 'Destination is on the LAN but has no known host attachment')
        if src['kind'] == 'host' and dst['kind'] in ['ip', 'router'] and src['network'] != str(lan.network):
            return stop('gateway_not_defined', 'The source subnet has no configured gateway in this inventory')
        nodes, links = self.bfs(src['node'], dst['node'])
        if nodes is None:
            return stop('no_verified_path', 'No path using endpoints currently verified Up')
        result['nodes'] = nodes
        result['links'] = [item[4] for item in links]
        if any(e['standby'] for e in result['links']):
            result['warnings'].append('This candidate uses a standby link; its forwarding activation is not verified.')
        for index, name in enumerate(nodes):
            incoming = links[index - 1][3] if index else src['interface']
            outgoing = links[index][1] if index < len(links) else dst.get('interface')
            if name == self.n['router']['name']:
                result['hops'].append({'kind': 'router', 'name': name, 'in_interface': incoming,
                                       'out_interface': None})
            else:
                sw = self.n['switches'][name]
                result['hops'].append({'kind': 'switch', 'name': name, 'dpid': sw['dpid'],
                                       'dpid_decimal': int(sw['dpid'], 16), 'in_interface': incoming,
                                       'out_interface': outgoing, 'in_port': sw['openflow_ports'].get(incoming),
                                       'out_port': sw['openflow_ports'].get(outgoing)})
        if dst['kind'] != 'ip':
            result.update(status='path_found', complete=True, lab_path_complete=True,
                          reason='Calculated path reaches the requested lab endpoint')
            return result
        router = self.s.get('router', {})
        if not self.fresh(router) or router.get('error'):
            return stop('router_unverified', 'Live router information is unavailable or stale')
        if router.get('policy_routing'):
            return stop('unsupported_router_policy', 'Policy routing requires packet-specific analysis')
        try:
            selected = lookup(router.get('routes', []), dst['ip'])
        except RouteError as error:
            return stop('route_unavailable', str(error))
        result['hops'][-1].update(out_interface=selected['interface'], route=selected)
        r = self.n['router']
        if selected['protocol'].startswith('L'):
            result['hops'][-1]['out_interface'] = None
            result.update(status='router_local', lab_path_complete=True, complete=True,
                          reason='Destination is a local router address; no forwarding beyond the router is inferred')
            return result
        if selected['interface'] != r['wan_interface']:
            return stop('outside_data_scope', 'Selected router output is not the documented WAN; no continuation is inferred')
        if self.router_interface(selected['interface']) != 'up':
            return stop('router_output_unavailable', 'Selected router output is down or unverified')
        result.update(status='boundary_reached', lab_path_complete=True, complete=False,
                      reason='Calculated path reaches the router WAN; upstream hops and destination delivery are unverified')
        return result

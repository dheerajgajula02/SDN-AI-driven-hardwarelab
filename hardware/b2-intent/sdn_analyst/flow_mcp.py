"""MCP stdio tools that create scoped OpenFlow proposals for B2."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path

from jsonschema import Draft7Validator, ValidationError

from .mcp_simulation import ProtocolServer, serve
from .policy_check import overlaps, verdict


AI_COOKIE_PREFIX = 0x4149
BLOCK_PRIORITY, ALLOW_PRIORITY = 300, 250  # a block is above an allow
ETH_TYPES = {'ipv4': 2048, 'arp': 2054}
IP_PROTOS = {'icmp': 1, 'tcp': 6, 'udp': 17}
L4_FIELDS = {'tcp_src': 'tcp', 'tcp_dst': 'tcp', 'udp_src': 'udp', 'udp_dst': 'udp'}
TOOLS = [
    {
        'name': 'propose_flow_add',
        'description': (
            'Add OpenFlow rules you write yourself, to make any traffic change: block, forward, limit traffic to a port, '
            'and so on. Read live_network first: switches, ports (by interface name), links, where each host is, and '
            'every rule already installed. Each rule is on one switch, matches packets, and either drops them or '
            'forwards them out of one port. A switch tries rules from the highest priority down; a packet no rule '
            'matches is dropped. Ping between two hosts needs ICMP and ARP forwarded both ways on every switch of the '
            'path. All rules of one call are one group: propose_flow_remove deletes the group. Give tests the DevOps '
            'pipeline runs in its virtual copy of the network (ping from a host to a host or the gateway, expect '
            'reachable or unreachable) that show the change works. Put the flow_id of any owned group your rules '
            'contradict or replace in replaces (the code also removes owned groups that directly contradict them).'),
        'inputSchema': {
            'type': 'object',
            'additionalProperties': False,
            'required': ['summary', 'flows', 'tests'],
            'properties': {
                'summary': {'type': 'string', 'minLength': 3, 'maxLength': 200,
                            'description': 'What the rules do, in a few words'},
                'flows': {'type': 'array', 'minItems': 1, 'maxItems': 20, 'items': {
                    'type': 'object', 'additionalProperties': False, 'required': ['switch', 'match', 'action'],
                    'properties': {
                        'switch': {'type': 'string', 'description': 'Switch name from live_network, e.g. ovs1, arista2'},
                        'priority': {'type': 'integer', 'minimum': 150, 'maximum': 400,
                                     'description': 'Default 300 for drop, 250 for forward'},
                        'match': {'type': 'object', 'additionalProperties': False, 'minProperties': 1, 'properties': {
                            'in_port': {'type': ['string', 'integer'], 'description': 'Interface name (e.g. eno4) or OpenFlow port number'},
                            'eth_type': {'type': 'string', 'enum': ['ipv4', 'arp']},
                            'ip_proto': {'type': 'string', 'enum': ['icmp', 'tcp', 'udp']},
                            'ipv4_src': {'type': 'string', 'description': 'Host name, gateway, IPv4 address or network'},
                            'ipv4_dst': {'type': 'string', 'description': 'Host name, gateway, IPv4 address or network'},
                            'arp_spa': {'type': 'string', 'description': 'ARP sender: host name, gateway or IPv4 address'},
                            'arp_tpa': {'type': 'string', 'description': 'ARP target: host name, gateway or IPv4 address'},
                            'tcp_src': {'type': 'integer', 'minimum': 1, 'maximum': 65535},
                            'tcp_dst': {'type': 'integer', 'minimum': 1, 'maximum': 65535},
                            'udp_src': {'type': 'integer', 'minimum': 1, 'maximum': 65535},
                            'udp_dst': {'type': 'integer', 'minimum': 1, 'maximum': 65535},
                            'eth_src': {'type': 'string', 'pattern': '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'},
                            'eth_dst': {'type': 'string', 'pattern': '^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$'},
                        }},
                        'action': {'type': 'string', 'enum': ['drop', 'forward']},
                        'out_port': {'type': ['string', 'integer'], 'description': 'For forward: interface name or port number'},
                    },
                }},
                'tests': {'type': 'array', 'maxItems': 6, 'items': {
                    'type': 'object', 'additionalProperties': False, 'required': ['from', 'to', 'expect'],
                    'properties': {'from': {'type': 'string', 'description': 'A host name'},
                                   'to': {'type': 'string', 'description': 'A host name, gateway, or an IPv4 address in the lab network'},
                                   'expect': {'type': 'string', 'enum': ['reachable', 'unreachable']}},
                }},
                'replaces': {'type': 'array', 'maxItems': 8, 'items': {'type': 'string', 'minLength': 1},
                             'description': 'flow_ids of owned groups to remove in the same change'},
            },
        },
    },
    {
        'name': 'propose_flow_remove',
        'description': ('Strictly delete one rule this system installed (a block or an allow), by its flow_id from '
                        'owned_flows. Only for requests to remove, delete or undo a rule.'),
        'inputSchema': {
            'type': 'object',
            'additionalProperties': False,
            'required': ['flow_id'],
            'properties': {'flow_id': {'type': 'string', 'minLength': 1}},
        },
    },
]


def canonical_sha(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class FlowProposalServer(ProtocolServer):
    server_name = 'sdn-b2-flow-proposals'
    instructions = 'Draft OpenFlow proposals for validation and operator approval.'

    def __init__(self, nsot, owned_flows):
        super().__init__([])
        self.nsot = nsot
        self.nsot_sha256 = canonical_sha(nsot)
        self.owned_flows = owned_flows

    def list_tools(self):
        return TOOLS

    def call_tool(self, params):
        name = params.get('name')
        arguments = params.get('arguments')
        specs = {tool['name']: tool['inputSchema'] for tool in TOOLS}
        try:
            if name not in specs:
                raise ValueError('Unknown proposal tool')
            Draft7Validator(specs[name]).validate(arguments)
            change = {'propose_flow_add': self.compile_add,
                      'propose_flow_remove': self.compile_remove}[name](arguments)
            plan = {'status': 'proposed', 'nsot_sha256': self.nsot_sha256, **change}
            result = {**plan, 'plan_sha256': canonical_sha(plan)}
            return {'isError': False, 'structuredContent': result,
                    'content': [{'type': 'text', 'text': json.dumps(result)}]}
        except (KeyError, TypeError, ValueError, ValidationError) as exc:
            reason = exc.message if isinstance(exc, ValidationError) else str(exc)
            return {'isError': True, 'content': [{'type': 'text', 'text': reason}]}

    def endpoint(self, name):
        router = ipaddress.ip_interface(self.nsot['router']['lan_ip'])
        if name == 'gateway':
            ip = router.ip
        else:
            host = self.nsot['hosts'].get(name)
            if not host or not host.get('ip'):
                raise ValueError(f'Host {name!r} is not in the inventory (no IP address)')
            ip = ipaddress.ip_interface(host['ip']).ip
        if ip.version != 4 or ip not in router.network or ip in ipaddress.ip_network(
            self.nsot['management']['subnet']
        ):
            raise ValueError(f'Endpoint {name!r} is outside the IPv4 lab data subnet')
        return str(ip)

    def table(self, switch):
        return 100 if self.nsot['switches'][switch]['driver'] == 'procurve' else 0

    def port(self, switch, interface):
        number = self.nsot['switches'][switch]['openflow_ports'].get(str(interface))
        if type(number) is not int or number < 1:
            raise ValueError(f'{switch} {interface} has no OpenFlow data port')
        return number

    def host_port(self, name):
        attachment = self.nsot['hosts'][name]['attachment']
        return attachment['switch'], self.port(attachment['switch'], attachment['interface'])

    def path(self, a, b):
        """Switches from host a to host b over the live links (both ends UP, not standby): [(switch, in, out)]."""
        (first, a_port), (last, b_port) = self.host_port(a), self.host_port(b)
        graph = {}
        for link in self.nsot.get('links') or []:
            ends = (link.get('a') or {}, link.get('b') or {})
            if link.get('standby') or any(e.get('state') != 'UP' or e.get('switch') not in self.nsot['switches'] for e in ends):
                continue
            x, y = ends
            try:
                px, py = self.port(x['switch'], x.get('interface')), self.port(y['switch'], y.get('interface'))
            except ValueError:
                continue  # a link end the switch does not report as an OpenFlow port
            graph.setdefault(x['switch'], []).append((y['switch'], px, py))
            graph.setdefault(y['switch'], []).append((x['switch'], py, px))
        previous, queue = {first: None}, [first]
        while queue and last not in previous:
            here = queue.pop(0)
            for there, out_port, in_port in sorted(graph.get(here, [])):
                if there not in previous:
                    previous[there] = (here, out_port, in_port)
                    queue.append(there)
        if last not in previous:
            raise ValueError(f'No live path between {a} ({first}) and {b} ({last})')
        hops, here, out_port = [], last, b_port
        while previous[here]:
            back, back_out, here_in = previous[here]
            hops.insert(0, (here, here_in, out_port))
            here, out_port = back, back_out
        hops.insert(0, (first, a_port, out_port))
        return hops

    def owned(self, kind, pair):
        """flow_ids of owned rules of this kind between these two endpoints (either direction)."""
        return sorted(fid for fid, rule in self.owned_flows.items()
                      if rule.get('kind', 'block') == kind and set(rule.get('pair') or ()) == set(pair))

    def removal(self, flow_id):
        rule = self.owned_flows.get(flow_id)
        if not rule:
            raise ValueError(f'Unknown B2-owned flow {flow_id!r}')
        switches = {int(sw['dpid'], 16): name for name, sw in self.nsot['switches'].items()}
        entries = []
        for entry in rule.get('entries') or [rule]:
            cookie, switch = entry.get('cookie'), switches.get(entry.get('dpid'))
            if type(cookie) is not int or cookie >> 48 != AI_COOKIE_PREFIX or not switch or not entry.get('match'):
                raise ValueError('The registry entry is outside the proposal scope')
            if entry.get('table_id') != self.table(switch) or type(entry.get('priority')) is not int:
                raise ValueError('The registered table or priority is invalid')
            ryu_entry = {key: entry[key] for key in ('dpid', 'table_id', 'priority', 'cookie', 'match')}
            ryu_entry['cookie_mask'] = (1 << 64) - 1
            entries.append(ryu_entry)
        return entries

    def already(self, cookie):
        return next((fid for fid, rule in self.owned_flows.items() if rule.get('cookie') == cookie), None)

    def change(self, operation, flow_id, name, flows, removes, tests, note):
        remove = [e for fid in removes for e in self.removal(fid)]
        return {'operation': operation, 'flow_id': flow_id, 'name': name, 'flows': flows, 'remove': remove,
                'removes': removes, 'tests': tests if flows or remove else [],
                'note': None if flows or remove else note}

    def address(self, value, single=False):
        """A host name, the gateway, an IPv4 address or (unless single) an IPv4 network, as Ryu takes it."""
        if value == 'gateway' or value in self.nsot['hosts']:
            return self.endpoint(value)
        try:
            net = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            raise ValueError(f'{value!r} is not a host name, the gateway or an IPv4 address')
        if net.version != 4 or (single and net.prefixlen != 32):
            raise ValueError(f'{value!r} must be one IPv4 address')
        return str(net.network_address) if net.prefixlen == 32 else str(net)

    def any_port(self, switch, value):
        """An interface name or OpenFlow port number of this switch's data ports."""
        ports = self.nsot['switches'][switch]['openflow_ports']
        if isinstance(value, int) or str(value).isdigit():
            if int(value) not in ports.values():
                raise ValueError(f'{switch} has no OpenFlow data port {value}')
            return int(value)
        return self.port(switch, value)

    def rule(self, i, f):
        switch = f['switch']
        if switch not in self.nsot['switches']:
            raise ValueError(f'flows[{i}]: unknown switch {switch!r}')
        m, match = dict(f['match']), {}
        if 'in_port' in m:
            match['in_port'] = self.any_port(switch, m.pop('in_port'))
        eth = ETH_TYPES[m.pop('eth_type')] if 'eth_type' in m else None
        proto = m.pop('ip_proto', None)
        for field, want in L4_FIELDS.items():
            if field in m:
                if proto not in (None, want):
                    raise ValueError(f'flows[{i}]: {field} needs ip_proto {want}')
                proto = want
        if proto or 'ipv4_src' in m or 'ipv4_dst' in m:
            if eth not in (None, 2048):
                raise ValueError(f'flows[{i}]: IPv4 fields need eth_type ipv4')
            eth = 2048
        if 'arp_spa' in m or 'arp_tpa' in m:
            if eth not in (None, 2054):
                raise ValueError(f'flows[{i}]: ARP fields need eth_type arp')
            eth = 2054
        if eth:
            match['eth_type'] = eth
        if proto:
            match['ip_proto'] = IP_PROTOS[proto]
        for field in ('ipv4_src', 'ipv4_dst', 'arp_spa', 'arp_tpa'):
            if field in m:
                match[field] = self.address(m.pop(field), single=field.startswith('arp'))
        for field in list(L4_FIELDS) + ['eth_src', 'eth_dst']:
            if field in m:
                value = m.pop(field)
                match[field] = value.lower() if isinstance(value, str) else value
        if f['action'] == 'forward':
            if 'out_port' not in f:
                raise ValueError(f'flows[{i}]: a forward rule needs out_port')
            out = self.any_port(switch, f['out_port'])
            if out == match.get('in_port'):
                raise ValueError(f'flows[{i}]: out_port is the port the packets came in on')
            actions = [{'type': 'OUTPUT', 'port': out}]
        else:
            if 'out_port' in f:
                raise ValueError(f'flows[{i}]: a drop rule has no out_port')
            actions = []
        priority = f.get('priority') or (BLOCK_PRIORITY if f['action'] == 'drop' else ALLOW_PRIORITY)
        return {'dpid': int(self.nsot['switches'][switch]['dpid'], 16), 'table_id': self.table(switch),
                'priority': priority, 'match': match, 'actions': actions}

    def name_of(self, address):
        ips = {self.endpoint(h): h for h, spec in self.nsot['hosts'].items() if spec.get('ip')}
        ips[str(ipaddress.ip_interface(self.nsot['router']['lan_ip']).ip)] = 'gateway'
        return ips.get(address, address)

    def compile_add(self, args):
        entries = [self.rule(i, f) for i, f in enumerate(args['flows'])]
        keys = [canonical_sha({k: e[k] for k in ('dpid', 'table_id', 'priority', 'match')}) for e in entries]
        if len(set(keys)) != len(keys):
            raise ValueError('Two rules have the same switch, priority and match')
        entries.sort(key=canonical_sha)
        identity = canonical_sha({'add': entries})
        cookie = (AI_COOKIE_PREFIX << 48) | int(identity[:12], 16)
        for entry in entries:
            entry['cookie'] = cookie
        replaces = list(args.get('replaces') or [])
        for fid in replaces:
            if fid not in self.owned_flows:
                raise ValueError(f'replaces names {fid!r}, which is not an owned rule group')
        for fid, rule in sorted(self.owned_flows.items()):  # owned groups the new rules directly contradict
            if fid not in replaces and any(
                    old.get('dpid') == new['dpid'] and old.get('table_id') == new['table_id'] and 'actions' in old
                    and verdict(old['actions']) != verdict(new['actions']) and overlaps(old['match'], new['match'])
                    for old in rule.get('entries') or [] for new in entries):
                replaces.append(fid)
        tests = []
        for t in args.get('tests') or []:
            if t['from'] not in self.nsot['hosts']:
                raise ValueError(f"tests: {t['from']!r} is not a host")
            tests.append({'from': t['from'], 'to': self.address(t['to'], single=True), 'expect': t['expect']})
        kinds = {verdict(e['actions']) for e in entries}
        kind = 'block' if kinds == {'drop'} else 'allow' if kinds == {'forward'} else 'rules'
        first = entries[0]['match']
        intent = {'action': kind, 'summary': args['summary'],
                  'src': self.name_of(first.get('ipv4_src') or first.get('arp_spa')) if first.get('ipv4_src') or first.get('arp_spa') else None,
                  'dst': self.name_of(first.get('ipv4_dst') or first.get('arp_tpa')) if first.get('ipv4_dst') or first.get('arp_tpa') else None}
        here = self.already(cookie)
        return dict(self.change('add', 'b2-' + identity[:20], args['summary'], [] if here else entries,
                                [] if here else replaces, tests, f'These exact rules are already on the switches ({here}).'),
                    intent=intent)

    def compile_remove(self, args):
        flow_id = args['flow_id']
        rule = self.owned_flows.get(flow_id) or {}
        return self.change('delete_strict', flow_id, 'Remove rule %s (%s)' % (flow_id, rule.get('kind', 'block')),
                           [], [flow_id], [], None)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--nsot', type=Path, required=True)
    cli.add_argument('--owned-flows', type=Path, required=True)
    args = cli.parse_args()
    serve(FlowProposalServer(json.loads(args.nsot.read_text()), json.loads(args.owned_flows.read_text())))


if __name__ == '__main__':
    main()

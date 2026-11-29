"""Conservative IOS IPv4 route/interface parsing and longest-prefix lookup."""
import ipaddress
import re


class RouteError(ValueError):
    pass


def parse_interfaces(text):
    result = {}
    pattern = (r'^\s*(\S+)\s+(\S+)\s+(?:YES|NO)\s+\S+\s+'
               r'(administratively down|up|down|deleted|reset)\s+(up|down)\s*$')
    for line in text.splitlines():
        match = re.match(pattern, line)
        if match:
            name, address, status, protocol = match.groups()
            result[name] = {'address': address, 'status': status, 'protocol': protocol,
                            'up': status == 'up' and protocol == 'up'}
    if not result:
        raise RouteError('No IOS interfaces could be parsed')
    return result


def parse_routes(text):
    if 'not in table' in text.lower():
        return []
    result = []
    prefix = None
    protocol = None
    for line in text.splitlines():
        match = re.match(r'^\s*([A-Z][A-Z* +]*)\s+(\d+\.\d+\.\d+\.\d+/\d+)\s+(.+)$', line)
        if match:
            protocol, prefix, tail = match.groups()
            prefix = str(ipaddress.ip_network(prefix, strict=False))
        elif prefix and re.match(r'^\s+\[\d+/\d+\]\s+via\s+', line):
            tail = line.strip()
        else:
            continue
        entry = {'prefix': prefix, 'protocol': protocol.strip(), 'next_hop': None, 'interface': None}
        connected = re.search(r'is directly connected,\s*(\S+)', tail)
        via = re.search(r'\bvia\s+(\d+\.\d+\.\d+\.\d+)', tail)
        if connected:
            entry['interface'] = connected.group(1)
        elif via:
            entry['next_hop'] = str(ipaddress.ip_address(via.group(1)))
            interface = re.search(r',\s*((?:GigabitEthernet|FastEthernet|Ethernet|Vlan|Serial|Tunnel|Null)\S*)', tail)
            if interface:
                entry['interface'] = interface.group(1)
        else:
            raise RouteError('Unsupported route format for ' + prefix)
        if entry not in result:
            result.append(entry)
    if not result and 'Gateway of last resort' not in text:
        raise RouteError('No supported IPv4 routing table in router output')
    # Never silently fall back to a less-specific route after ignoring an entry.
    represented = {r['prefix'] for r in result}
    for line in text.splitlines():
        match = re.match(r'^\s*[A-Z][A-Z* +]*\s+(\d+\.\d+\.\d+\.\d+(?:/\d+)?)\s+', line)
        if match and ('/' not in match.group(1) or
                      str(ipaddress.ip_network(match.group(1), strict=False)) not in represented):
            raise RouteError('Unsupported or incomplete route entry')
    return result


def lookup(routes, destination, visited=None):
    ip = ipaddress.ip_address(destination)
    matches = [r for r in routes if ip in ipaddress.ip_network(r['prefix'])]
    if not matches:
        raise RouteError('No route for ' + str(ip))
    length = max(ipaddress.ip_network(r['prefix']).prefixlen for r in matches)
    best = [r for r in matches if ipaddress.ip_network(r['prefix']).prefixlen == length]
    if len({(r['next_hop'], r['interface']) for r in best}) != 1:
        raise RouteError('Multiple equal-cost next hops; a single route cannot be asserted')
    selected = dict(best[0])
    selected['resolution'] = []
    if selected['interface']:
        return selected
    visited = set(visited or ())
    if str(ip) in visited or len(visited) >= 8 or not selected['next_hop']:
        raise RouteError('Unresolved or recursive routing loop')
    visited.add(str(ip))
    resolved = lookup(routes, selected['next_hop'], visited)
    selected['interface'] = resolved['interface']
    selected['resolution'] = [resolved['prefix']] + resolved['resolution']
    return selected


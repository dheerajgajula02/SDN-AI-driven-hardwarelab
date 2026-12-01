"""Policy checks a proposed B2 change must pass before it goes to the DevOps pipeline or the switches.

Plain code, not the AI. The AI's choice must match the words typed, every request is validated against the source
of truth (Walker's live snapshot in production; any dict with the NSOT's keys works, e.g. in tests), then three rules:
  intent     the AI's choice matches the request: same effect (block vs allow/remove) and same direction
  nsot       every field of the rule is what the NSOT says (switch, table, ingress port, addresses)
  rule 1     known: only hosts, rules and switches the NSOT / registry knows, and the switch is connected
  rule 2     conflicts: no rule live on that switch covers the same traffic with a different action (a rule that
             only sends packets to the controller is an app asking to see them: forwarding over it is no conflict,
             dropping is); rules the same change removes do not count. Two kinds of app rule are not policies and are
             skipped: the gateway's default route (priority 45, all of a host's IPv4 to and from the router; every
             policy refines it) and a rule that only passes packets on to the next table (HP table 100 -> 200).
  rule 3     protected: the rule does not touch the NSOT's protected traffic (management, DHCP, DNS)
"""
import ipaddress
import json
import re

AI_COOKIE_PREFIX = 0x4149
# Production Ryu reports OpenFlow 1.0 names; TCP/UDP ports are compared as one L4 field (ip_proto tells them apart).
MATCH_NAMES = {'dl_type': 'eth_type', 'nw_src': 'ipv4_src', 'nw_dst': 'ipv4_dst', 'nw_proto': 'ip_proto',
               'dl_src': 'eth_src', 'dl_dst': 'eth_dst', 'dl_vlan': 'vlan_vid',
               'tp_src': 'l4_src', 'tp_dst': 'l4_dst', 'tcp_src': 'l4_src', 'tcp_dst': 'l4_dst',
               'udp_src': 'l4_src', 'udp_dst': 'l4_dst'}
IP_FIELDS = ('ipv4_src', 'ipv4_dst', 'arp_spa', 'arp_tpa')
TITLES = {'intent': 'Matches your request', 'nsot': 'Validated against the NSOT', 'known': 'Rule 1: no unknown hosts or devices',
          'conflicts': 'Rule 2: no conflict with existing policies', 'protected': 'Rule 3: no disruption of a protected flow'}


def normalize(match):
    return {MATCH_NAMES.get(k, k): v for k, v in (match or {}).items()}


def _same(key, a, b):
    if key in IP_FIELDS:
        try:
            return ipaddress.ip_network(str(a), strict=False).overlaps(ipaddress.ip_network(str(b), strict=False))
        except ValueError:
            return True  # unreadable value: assume it may overlap
    if key in ('eth_src', 'eth_dst'):
        if '/' in str(a) or '/' in str(b):
            return True
        return str(a).lower() == str(b).lower()
    try:
        return int(a) == int(b)
    except (TypeError, ValueError):
        return str(a) == str(b)


def overlaps(a, b):
    """True when some packet could match both rules (a field missing on one side is a wildcard)."""
    a, b = normalize(a), normalize(b)
    return all(_same(k, a[k], b[k]) for k in set(a) & set(b))


def owner(cookie):
    if cookie >> 48 == AI_COOKIE_PREFIX:
        return 'B2 intent runner (AI)'
    names = {0x444A4757: 'gateway app', 0x444A444E: 'DNS filter', 0x444A4943: 'trace ICMP test'}
    if cookie >> 32 == 0x444A4757 and cookie & 0x80000000:
        return 'gateway app (default route)'
    if cookie >> 32 in names:
        return names[cookie >> 32]
    if cookie >> 16 == 0x444A5742:
        return 'web access rules'
    if cookie in (0x40, 0x41):
        return 'DHCP app'
    return 'switch default' if cookie == 0 else 'another app'


def protected_classes(nsot):
    """The NSOT's protected traffic, as matches a rule must not overlap."""
    p = nsot['protected_flows']
    classes = []
    mgmt = p['management']['subnet']
    classes += [('management network %s' % mgmt, {'eth_type': 2048, key: mgmt}) for key in ('ipv4_src', 'ipv4_dst')]
    for port in p['management']['tcp_ports']:
        classes += [('management TCP %d' % port, {'eth_type': 2048, 'ip_proto': 6, key: port}) for key in ('l4_src', 'l4_dst')]
    for proto in p['dns']['protocols']:
        for port in p['dns']['ports']:
            classes += [('DNS %s %d' % (proto.upper(), port), {'eth_type': 2048, 'ip_proto': 6 if proto == 'tcp' else 17, key: port})
                        for key in ('l4_src', 'l4_dst')]
    for port in p['dhcp']['ports']:
        classes += [('DHCP UDP %d' % port, {'eth_type': 2048, 'ip_proto': 17, key: port}) for key in ('l4_src', 'l4_dst')]
    return classes


def other_service_port(match, cls):
    """True when the rule pins an L4 port (either side) to another well-known port (< 1024) than this protected
    class: a protected flow always has its service port on one side and that port or a client port (>= 1024) on the
    other, so such a rule (e.g. TCP to port 80) cannot carry it. Each protected port has a src and a dst class, so a
    rule that pins a protected port itself is still caught by that port's class."""
    m, port = normalize(match), cls.get('l4_src', cls.get('l4_dst'))
    if port is None:
        return False
    try:
        return any(k in m and int(m[k]) < 1024 and int(m[k]) != port for k in ('l4_src', 'l4_dst'))
    except (TypeError, ValueError):
        return False


BLOCK_WORDS = re.compile(r"\b(block|deny|stop|prevent|drop|forbid|disable|isolate|reject|cut)\b")
ALLOW_WORDS = re.compile(r"\b(allow|permit|unblock|let|restore|enable|re-?enable|lift|unban|open)\b")
REMOVE_WORDS = re.compile(r"\b(remove|delete|undo|clear|revert|roll\s?back)\b")
RESTRICT_WORDS = re.compile(r"\b(only|limit|restrict|isolate|quarantine)\b")
FORWARD_WORDS = re.compile(r"\b(forward|route|send|reach|connect|talk|communicate)\b")
CHANGE_WORDS = re.compile(r"\b(add|install|put|make|set|change|forward|route|only|limit|restrict|create)\b")
QUESTION = re.compile(r"^\s*(can|could|does|do|did|is|are|was|were|what|whats|why|how|which|who|when|where|will|would|should|has|have)\b")


HOST_NAME = re.compile(r"\b(?:host|h)\s*-?\s*(\d{1,3})(?![\d.-])")


def unknown_names(request, nsot):
    """Host names the request types (host9, h 9) that are not in the inventory."""
    names = {'host%s' % int(n) for n in HOST_NAME.findall((request or '').lower())}
    return sorted(n for n in names if n not in nsot['hosts'])


def is_question(request):
    """A question that asks for no change ("can host1 ping host2 right now?"): no tool call may answer it."""
    text = (request or '').strip().lower()
    block, allow, remove = words(text)
    return bool((text.endswith('?') or QUESTION.match(text)) and not (block or allow or remove or CHANGE_WORDS.search(text)))


def actions_text(actions):
    """Ryu reports actions as 'OUTPUT:3'; proposals carry {'type': 'OUTPUT', 'port': 3}. [] is a drop."""
    return ['%s:%s' % (a.get('type'), a.get('port')) if isinstance(a, dict) else str(a) for a in actions or []]


def verdict(actions):
    text = actions_text(actions)
    if not text:
        return 'drop'
    return 'controller' if all(a == 'OUTPUT:CONTROLLER' for a in text) else 'forward'


def words(request):
    text = (request or '').lower()
    return bool(BLOCK_WORDS.search(text)), bool(ALLOW_WORDS.search(text)), bool(REMOVE_WORDS.search(text))


def mentions(request, nsot):
    """Endpoints named in the request, in the order they appear: host IDs ('host 1', 'h1', 'h-1' -> host1), their IPs,
    the gateway. A short form counts only when it fits exactly one NSOT host."""
    text = request.lower()
    names = {name.lower(): name for name in nsot['hosts']}
    split = {name: re.fullmatch(r'([a-z]+)(\d+)', name.lower()) for name in nsot['hosts']}

    def host(word, number):
        if word + number in names:
            return names[word + number]
        fits = [name for name, m in split.items() if m and m.group(2) == number and m.group(1).startswith(word)]
        return fits[0] if len(fits) == 1 else None
    found = []
    for m in re.finditer(r"\b([a-z]+)[\s_-]*(\d+)\b(?!\.\d)|\b(gateway|gw|router)\b|\b(\d{1,3}(?:\.\d{1,3}){3})\b", text):
        name = None
        if m.group(1):
            name = host(m.group(1), m.group(2))
        elif m.group(3):
            name = 'gateway'
        elif m.group(4):
            if m.group(4) == str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip):
                name = 'gateway'
            name = name or next((h for h, s in nsot['hosts'].items() if s.get('ip') and _ip(s['ip']) == m.group(4)), None)
        if name and (not found or found[-1] != name):
            found.append(name)
    return found


def reading(request, active, nsot):
    """What plain code reads in the request, as guidance when the AI is asked a second time. None if unclear."""
    named = mentions(request or '', nsot)
    block, allow, remove = words(request)
    if remove:
        return 'The request asks to remove a rule: propose_flow_remove with the flow_id of the owned rule it names.'
    if is_question(request):
        return 'The request is a question: answer it in words from live_network, with no tool call.'
    if len(named) < 2:
        return None
    src, dst = named[:2]
    if block and not allow and src != 'gateway':
        return ('The request asks to block traffic from %s to %s: propose_flow_add with a drop rule on the switch '
                'port where %s enters the network, matching ipv4_src=%s ipv4_dst=%s (and the protocol asked).' % (src, dst, src, src, dst))
    if allow and not block:
        return ('The request asks to let %s and %s ping each other: propose_flow_remove of an owned block of that '
                'traffic, else propose_flow_add with forward rules (ICMP and ARP, both directions, on every switch of '
                'the live path between %s and %s), or no tool call if live_network shows it is already forwarded.' % (src, dst, src, dst))
    return None


def missed_call(request, active, nsot):
    """When the AI answered in words, a reason to ask it once more: a plain block of two known endpoints. (An allow
    answered in words is fine: the AI may find the traffic is already forwarded, and then nothing should change.)"""
    named = mentions(request or '', nsot)
    block, allow, remove = words(request)
    if len(named) < 2 or remove:
        return None
    src, dst = named[:2]
    if block and not allow and src != 'gateway':
        return 'The request asks to block ICMP from %s to %s, and both are in the inventory.' % (src, dst)
    return None


def rule_names(flows, nsot):
    """(source, destination) names per rule: host IDs and gateway for their addresses, other addresses as given."""
    ips = {_ip(s['ip']): h for h, s in nsot['hosts'].items() if s.get('ip')}
    ips[str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip)] = 'gateway'
    name = lambda v: v if v in nsot['hosts'] or v == 'gateway' else ips.get(str(v).split('/')[0] if str(v).endswith('/32') else str(v), v)
    pairs = []
    for f in flows or []:
        m = f.get('match') or {}
        src, dst = m.get('ipv4_src', m.get('arp_spa')), m.get('ipv4_dst', m.get('arp_tpa'))
        pairs.append((name(src) if src is not None else None, name(dst) if dst is not None else None, f.get('action')))
    return pairs


def intent_problems(request, call, active, nsot):
    """The AI's choice must say what the operator typed: same effect and same endpoints. Plain text matching."""
    args = (call or {}).get('arguments') or {}
    text = (request or '').lower()
    named = mentions(request or '', nsot)
    block, allow, remove = words(request)
    name = (call or {}).get('name')
    if name and is_question(request):
        return ['the request is a question that asks for no change; answer it in words instead of changing the network']
    if name == 'propose_flow_add':
        flows = args.get('flows') or []
        pairs = rule_names(flows, nsot)
        actions = {a for _, _, a in pairs}
        if remove:
            return ['the AI chose to add rules, but the request asks to remove a rule']
        restrict = RESTRICT_WORDS.search(text)  # "only X" restricts by dropping the rest: either effect can fit
        if 'drop' in actions and not (block or restrict):
            return ['the AI wrote drop rules, but the request does not ask to block or restrict traffic']
        if 'forward' in actions and not (allow or restrict or FORWARD_WORDS.search(text)):
            return ['the AI wrote forwarding rules, but the request does not ask to allow or forward traffic']
        if not restrict:
            if actions == {'drop'} and allow and not block:
                return ['the AI wrote only drop rules, but the request asks to allow traffic']
            if actions == {'forward'} and block and not allow:
                return ['the AI wrote only forwarding rules, but the request asks to block traffic']
        seen = {n for pair in pairs for n in pair[:2] if n} | {t.get('from') for t in args.get('tests') or []} | {
            t.get('to') for t in args.get('tests') or []}
        ips = {_ip(s['ip']): h for h, s in nsot['hosts'].items() if s.get('ip')}
        seen |= {ips.get(str(v), v) for v in list(seen)}
        in_rules = {n for p in pairs for n in p[:2] if n in nsot['hosts'] or n == 'gateway'}
        invented = sorted(in_rules - set(named))
        if invented:
            return ['the AI\'s rules are about %s, but the request does not name %s' % (', '.join(sorted(in_rules)), ', '.join(invented))]
        missing = [n for n in named if n not in seen]
        if missing:
            return ['the request names %s, but no rule or test of the AI mentions %s' % (', '.join(named), ', '.join(missing))]
        if block and not allow and len(named) >= 2 and 'drop' in actions:
            if not any(s == named[0] and d == named[1] for s, d, a in pairs if a == 'drop'):
                return ['the request blocks %s -> %s, but no drop rule of the AI matches that direction' % tuple(named[:2])]
    elif name == 'propose_flow_remove':
        if not remove:
            return ['the AI chose to remove a rule, but the request does not ask to remove, delete or undo one']
        rule = active.get(args.get('flow_id'))
        if not rule:
            return ['the AI chose to remove %r, but no rule this system installed has that ID' % args.get('flow_id')]
        if args.get('flow_id', '').lower() not in text and named:
            wanted = [rule['intent'].get('src'), rule['intent'].get('dst')]
            if rule['intent'].get('action') == 'allow':
                same = set(named[:2]) == set(wanted)
            elif rule['intent'].get('action') == 'block':
                same = named[:2] == wanted
            else:  # a group of rules the AI wrote: every endpoint named must be one the group is about
                same = set(named) <= set(wanted) | {n for p in rule_names(rule.get('entries'), nsot) for n in p[:2] if n}
            if not same:
                return ['the rule to remove is the %s %s -> %s, but the request names %s' % (
                    rule['intent'].get('action', 'block'), wanted[0], wanted[1], ' -> '.join(named) or 'no known endpoints')]
    return []


def _ip(value):
    return str(ipaddress.ip_interface(value).ip)


RULES = tuple(TITLES)  # every check can be turned off from the UI (settings.json rules_off)


def check_policy(call, proposal, nsot, active, connected, tables, allow_conflicts, mcp_error=None, request=None,
                 disabled=()):
    """Run the checks. tables: {dpid: [installed flows]}, read live (Walker's snapshot). A check named in disabled
    (or conflicts, when allow_conflicts) is turned off: it is reported as skipped and cannot reject."""
    disabled = set(disabled) | ({'conflicts'} if allow_conflicts else set())
    checks = {name: [] for name in TITLES}
    source = nsot.get('_source', 'the NSOT')
    if request is not None:
        checks['intent'] = intent_problems(request, call, active, nsot)
    switches_by_dpid = {int(sw['dpid'], 16): name for name, sw in nsot['switches'].items()}
    args = (call or {}).get('arguments') or {}
    tool = (call or {}).get('name')
    hosts = nsot['hosts']
    router = ipaddress.ip_interface(nsot['router']['lan_ip'])
    mgmt = ipaddress.ip_network(nsot['management']['subnet'])
    flows = list((proposal or {}).get('flows') or [])
    remove = list((proposal or {}).get('remove') or [])
    removes = list((proposal or {}).get('removes') or [])

    # rule 1: known hosts, rules and devices
    if tool == 'propose_flow_add':
        for f in args.get('flows') or []:  # names the AI wrote that are neither a host nor an address
            for key, value in (f.get('match') or {}).items():
                if key in IP_FIELDS and value in hosts and not (hosts[value].get('ip') and hosts[value].get('mac')):
                    checks['known'].append('host %r has no IP and MAC in %s' % (value, source))
                elif key in IP_FIELDS and value != 'gateway' and value not in hosts:
                    try:
                        ipaddress.ip_network(str(value), strict=False)
                    except ValueError:
                        checks['known'].append('unknown host %r: it is not in %s' % (value, source))
            if f.get('switch') not in nsot['switches']:
                checks['known'].append('unknown switch %r: it is not in %s' % (f.get('switch'), source))
        for t in args.get('tests') or []:
            if t.get('from') not in hosts:
                checks['known'].append('unknown host %r: it is not in %s' % (t.get('from'), source))
        known_ips = {_ip(s['ip']) for s in hosts.values() if s.get('ip')} | {str(router.ip)}
        for e in flows:
            m = normalize(e.get('match'))
            for key in IP_FIELDS:
                if key not in m:
                    continue
                try:
                    net = ipaddress.ip_network(str(m[key]), strict=False)
                except ValueError:
                    checks['known'].append('%s %r is not an address' % (key, m[key]))
                    continue
                if net.prefixlen == 32 and net.network_address in router.network and str(net.network_address) not in known_ips:
                    checks['known'].append('unknown host %s: %s sees no host with that address' % (net.network_address, source))
        for t in (proposal or {}).get('tests') or []:
            if t.get('from') not in hosts:
                checks['known'].append('test from unknown host %r' % t.get('from'))
            elif t.get('to') not in known_ips:
                checks['known'].append('test to unknown address %s: %s sees no host there' % (t.get('to'), source))
    elif args.get('flow_id') not in active:
        checks['known'].append('unknown rule %r: it is not on the switches (this system did not install it)' % args.get('flow_id'))
    for fid in removes:
        if fid not in active:
            checks['known'].append('rule %s to remove is not on the switches' % fid)
    for e in flows + remove:
        if e['dpid'] not in switches_by_dpid:
            checks['known'].append('unknown switch dpid %s: it is not in %s' % (e['dpid'], source))
        elif e['dpid'] not in connected:
            checks['known'].append('switch %s is not connected to the controller' % switches_by_dpid[e['dpid']])

    for name in unknown_names(request, nsot):
        checks['known'].append('unknown host %r: the request names it, but it is not in %s' % (name, source))

    # every field agrees with the source of truth
    if not proposal:
        checks['nsot'].append('the MCP server could not build a rule from %s: %s' % (source, mcp_error or 'no proposal'))
    for e in flows + remove:
        name = switches_by_dpid.get(e['dpid'])
        if name is None:
            checks['nsot'].append('dpid %s is not a switch in %s' % (e['dpid'], source))
            continue
        want_table = 100 if nsot['switches'][name]['driver'] == 'procurve' else 0
        if e.get('table_id', 0) != want_table:
            checks['nsot'].append('%s rules belong in table %d, not %s' % (name, want_table, e.get('table_id')))
        if e.get('cookie', 0) >> 48 != AI_COOKIE_PREFIX:
            checks['nsot'].append('cookie %#x is outside the AI namespace' % e.get('cookie', 0))
    if flows and not checks['known']:
        checks['nsot'] += (rules_problems if tool == 'propose_flow_add' else allow_problems)(flows, args, nsot, source, router, mgmt)
    registered = {json.dumps([e.get(k) for k in ('dpid', 'table_id', 'priority', 'cookie')] + [normalize(e.get('match'))], sort_keys=True)
                  for fid in removes if fid in active
                  for e in (active[fid].get('entries') or [active[fid]['entry']])}
    for e in remove:
        if json.dumps([e.get(k) for k in ('dpid', 'table_id', 'priority', 'cookie')] + [normalize(e.get('match'))], sort_keys=True) not in registered:
            checks['nsot'].append('a rule to remove differs from the rule on the switch (dpid %s, cookie %#x)' % (e['dpid'], e.get('cookie', 0)))

    # rule 2: conflicts with rules live on the switches
    conflict_detail = None
    going = {e.get('cookie') for e in remove}
    if 'conflicts' in disabled:
        conflict_detail = 'Rule 2 is turned off: conflicts with installed rules are not checked.'
    else:
        for e in flows:
            mine = verdict(e.get('actions'))
            for f in tables.get(e['dpid'], []):
                if f.get('table_id', 0) != e.get('table_id', 0) or f.get('cookie') in going or f.get('cookie') == e.get('cookie'):
                    continue
                if f.get('priority') == 0 and not f.get('match'):
                    continue  # the table-miss default is not a policy
                if owner(f.get('cookie', 0)) == 'gateway app (default route)':
                    continue  # the default route to the router: every block or forward refines it
                if actions_text(f.get('actions')) and all(a.startswith('GOTO_TABLE') for a in actions_text(f.get('actions'))):
                    continue  # only passes packets on to the next table (HP 100 -> 200): pipeline, not a policy
                theirs = verdict(f.get('actions'))
                if theirs == 'controller' and mine == 'forward':
                    continue  # an app only asking to see these packets; forwarding them does not contradict it
                if overlaps(e['match'], f.get('match')) and actions_text(f.get('actions')) != actions_text(e.get('actions')):
                    checks['conflicts'].append(
                        'contradicts the %s rule on %s (priority %s, cookie %#x): %s -> %s' % (
                            owner(f.get('cookie', 0)), switches_by_dpid.get(e['dpid'], e['dpid']), f.get('priority'),
                            f.get('cookie', 0), ' '.join('%s=%s' % kv for kv in sorted(normalize(f.get('match')).items())),
                            ', '.join(actions_text(f.get('actions'))) or 'drop'))

    # rule 3: protected traffic (the NSOT's protected_flows)
    for e in flows:
        for label, cls in protected_classes(nsot):
            if overlaps(e['match'], cls) and not other_service_port(e['match'], cls):
                checks['protected'].append('would affect protected %s traffic' % label)

    results = []
    titles = dict(TITLES, nsot='Validated against ' + source)
    what = 'add' if tool == 'propose_flow_add' else 'removal'
    for name, title in titles.items():
        problems = sorted(set(checks[name]))
        skipped = name in disabled
        ok = not problems
        detail = (conflict_detail if name == 'conflicts' else 'Turned off: not checked.') if skipped else '; '.join(problems) if problems else {
            'intent': 'The AI\'s choice has the effect and endpoints you asked for.' if request is not None
            else 'No request text to compare.',
            'nsot': {'add': 'Every switch and port is live in %s, and rules on a host\'s own switch use the port where it '
                            'sees that host.' % source,
                     'allow': 'Every rule follows the live path in %s (ports up, both hosts\' addresses, ICMP and ARP only).' % source,
                     'removal': 'The rule is exactly the one on the switch.'}[what] if flows or what == 'removal'
            else 'Nothing new to install; the rules to remove are exactly the ones on the switch.',
            'known': 'Every host, rule and switch is known, and the switches are connected.',
            'conflicts': 'No live rule covers the same traffic with a different action.' if flows
            else 'Only this system\'s own rules are removed; that cannot contradict another rule.',
            'protected': 'Management, DHCP and DNS traffic are not matched.' if flows
            else 'Removing rules cannot disrupt protected traffic.'}[name]
        results.append({'check': name, 'title': title, 'ok': ok if not skipped else None, 'skipped': skipped,
                        'detail': detail})
    return {'passed': all(r['ok'] is not False for r in results), 'allow_conflicts': 'conflicts' in disabled,
            'rules_off': sorted(disabled), 'checks': results}


def rules_problems(flows, args, nsot, source, router, mgmt):
    """Rules the AI wrote, against the live data: ports exist on that switch, a forward has one data port, and on a
    host's own switch, its traffic enters on (and traffic to it leaves by) the port where the snapshot sees it."""
    problems = []
    by_dpid = {int(sw['dpid'], 16): n for n, sw in nsot['switches'].items()}
    host_at = {}
    for h, spec in nsot['hosts'].items():
        attach = spec.get('attachment') or {}
        if spec.get('ip') and attach.get('switch') in nsot['switches']:
            host_at[_ip(spec['ip'])] = (attach['switch'], nsot['switches'][attach['switch']]['openflow_ports'].get(attach.get('interface')), h)
    for e in flows:
        sw, m, out = by_dpid.get(e['dpid']), normalize(e['match']), actions_text(e.get('actions'))
        ports = set(nsot['switches'][sw]['openflow_ports'].values())
        if 'in_port' in m and m['in_port'] not in ports:
            problems.append('in_port %s is not a live OpenFlow port of %s in %s' % (m['in_port'], sw, source))
        out_port = None
        if out:
            if len(out) != 1 or not out[0].startswith('OUTPUT:') or not out[0][7:].isdigit():
                problems.append('a forward rule sends to exactly one data port (got %s)' % out)
            else:
                out_port = int(out[0][7:])
                if out_port not in ports:
                    problems.append('out port %s is not a live OpenFlow port of %s in %s' % (out_port, sw, source))
        src, dst = m.get('ipv4_src', m.get('arp_spa')), m.get('ipv4_dst', m.get('arp_tpa'))
        if src in host_at and host_at[src][0] == sw and 'in_port' in m and m['in_port'] != host_at[src][1]:
            problems.append('%s enters %s on port %s in %s, not port %s' % (host_at[src][2], sw, host_at[src][1], source, m['in_port']))
        if out_port is not None and dst in host_at and host_at[dst][0] == sw and out_port != host_at[dst][1]:
            problems.append('%s is on %s port %s in %s, but the rule forwards to port %s' % (host_at[dst][2], sw, host_at[dst][1], source, out_port))
        for key in ('ipv4_src', 'ipv4_dst'):
            try:
                if ipaddress.ip_network(str(m[key]), strict=False).overlaps(mgmt):
                    problems.append('%s %s is in the management network' % (key, m[key]))
            except (KeyError, ValueError):
                pass
    return problems


def block_problems(flows, args, nsot, source, router, mgmt):
    """A block: one drop on the source host's own switch port, IPv4 ICMP between the two named addresses."""
    problems = []
    if len(flows) != 1:
        return ['a block is exactly one rule, got %d' % len(flows)]
    e, hosts = flows[0], nsot['hosts']
    name = next(n for n, sw in nsot['switches'].items() if int(sw['dpid'], 16) == e['dpid'])
    m = normalize(e['match'])
    attach = hosts[args['src']]['attachment']
    want = {'switch': attach['switch'], 'in_port': nsot['switches'][attach['switch']]['openflow_ports'].get(attach['interface']),
            'ipv4_src': _ip(hosts[args['src']]['ip']),
            'ipv4_dst': str(router.ip) if args['dst'] == 'gateway' else _ip(hosts[args['dst']]['ip'])}
    got = {'switch': name, 'in_port': m.get('in_port'), 'ipv4_src': m.get('ipv4_src'), 'ipv4_dst': m.get('ipv4_dst')}
    for key in want:
        if want[key] != got[key]:
            problems.append('%s is %r but %s says %r' % (key, got[key], source, want[key]))
    problems += address_problems(m, router, mgmt)
    if m.get('eth_type') != 2048 or m.get('ip_proto') != 1:
        problems.append('only IPv4 ICMP rules are supported')
    if actions_text(e.get('actions')):
        problems.append('a block must drop (no actions)')
    return problems


def allow_problems(flows, args, nsot, source, router, mgmt):
    """An allow, checked against the live data on its own: every rule forwards only ICMP or ARP between the two
    hosts' addresses, enters and leaves through ports that are up, and the hops chain from the source host's port
    to the destination host's port over live links (and back)."""
    hosts = nsot['hosts']
    a, b = args.get('src'), args.get('dst')
    ip = {_ip(hosts[a]['ip']): a, _ip(hosts[b]['ip']): b}
    by_dpid = {int(sw['dpid'], 16): n for n, sw in nsot['switches'].items()}
    live_ports = {n: set(sw['openflow_ports'].values()) for n, sw in nsot['switches'].items()}
    links = set()
    for link in nsot.get('links') or []:
        x, y = link.get('a') or {}, link.get('b') or {}
        if link.get('standby') or x.get('state') != 'UP' or y.get('state') != 'UP':
            continue
        px = nsot['switches'].get(x.get('switch'), {}).get('openflow_ports', {}).get(str(x.get('interface')))
        py = nsot['switches'].get(y.get('switch'), {}).get('openflow_ports', {}).get(str(y.get('interface')))
        links |= {(x.get('switch'), px, y.get('switch'), py), (y.get('switch'), py, x.get('switch'), px)}
    problems, hops = [], {}
    for e in flows:
        sw, m, out = by_dpid.get(e['dpid']), normalize(e['match']), actions_text(e.get('actions'))
        kind = 'icmp' if (m.get('eth_type'), m.get('ip_proto')) == (2048, 1) else 'arp' if m.get('eth_type') == 2054 else None
        src, dst = (m.get('ipv4_src'), m.get('ipv4_dst')) if kind == 'icmp' else (m.get('arp_spa'), m.get('arp_tpa'))
        if kind is None or set(m) - {'in_port', 'eth_type', 'ip_proto', 'ipv4_src', 'ipv4_dst', 'arp_spa', 'arp_tpa'}:
            problems.append('an allow may only match ICMP or ARP between the two hosts (got %s)' % sorted(m.items()))
            continue
        if src not in ip or dst not in ip or src == dst:
            problems.append('addresses %s -> %s are not %s and %s' % (src, dst, a, b))
            continue
        problems += address_problems({'ipv4_src': src, 'ipv4_dst': dst}, router, mgmt)
        if len(out) != 1 or not out[0].startswith('OUTPUT:') or not out[0][7:].isdigit():
            problems.append('an allow rule must forward to one data port (got %s)' % out)
            continue
        out_port = int(out[0][7:])
        for port in (m.get('in_port'), out_port):
            if port not in live_ports.get(sw, ()):
                problems.append('port %s is not a live OpenFlow port of %s in %s' % (port, sw, source))
        hops.setdefault((ip[src], ip[dst], kind), {})[sw] = (m.get('in_port'), out_port)
    for (src, dst, kind), route in hops.items():
        first, start = hosts[src]['attachment']['switch'], nsot['switches'][hosts[src]['attachment']['switch']]['openflow_ports'].get(hosts[src]['attachment']['interface'])
        last, end = hosts[dst]['attachment']['switch'], nsot['switches'][hosts[dst]['attachment']['switch']]['openflow_ports'].get(hosts[dst]['attachment']['interface'])
        here, port, seen = first, start, set()
        while here in route and here not in seen:
            seen.add(here)
            in_port, out_port = route[here]
            if in_port != port:
                problems.append('%s %s -> %s enters %s on port %s, expected %s' % (kind, src, dst, here, in_port, port))
                break
            if here == last:
                if out_port != end:
                    problems.append('%s %s -> %s leaves %s on port %s, but %s is on port %s' % (kind, src, dst, here, out_port, dst, end))
                break
            nxt = [(s2, p2) for s1, p1, s2, p2 in links if s1 == here and p1 == out_port]
            if not nxt:
                problems.append('%s %s -> %s leaves %s on port %s, which is not a live link' % (kind, src, dst, here, out_port))
                break
            here, port = nxt[0]
        else:
            problems.append('%s %s -> %s does not reach %s over its rules' % (kind, src, dst, last))
        if len(route) != len(seen):
            problems.append('%s %s -> %s has rules on switches off its path' % (kind, src, dst))
    if len(hops) != 4:
        problems.append('an allow needs ICMP and ARP in both directions (got %d of 4)' % len(hops))
    return problems


def address_problems(m, router, mgmt):
    problems = []
    for key in ('ipv4_src', 'ipv4_dst'):
        try:
            address = ipaddress.ip_address(m.get(key))
        except ValueError:
            continue  # missing or unreadable: reported where it is compared
        if address not in router.network or address in mgmt:
            problems.append('%s %s is outside the lab data network %s' % (key, address, router.network))
    return problems

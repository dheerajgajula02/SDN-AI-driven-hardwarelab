"""Read-only OpenFlow 1.3 pipeline interpretation and comparison to an existing BFS plan.

Unknown packet fields, unsupported actions and ambiguous rules never become a match.
This models installed rules; it does not prove packet transmission or delivery.
"""
import copy
import ipaddress
import json
import re
import time

ALIASES = {'dl_src': 'eth_src', 'dl_dst': 'eth_dst', 'dl_type': 'eth_type',
           'dl_vlan': 'vlan_vid', 'nw_src': 'ipv4_src', 'nw_dst': 'ipv4_dst',
           'nw_proto': 'ip_proto'}
NUMERIC = {'in_port', 'eth_type', 'ip_proto', 'metadata', 'vlan_vid'}
FIELDS = NUMERIC | {'eth_src', 'eth_dst', 'ipv4_src', 'ipv4_dst'}
RESERVED = {0xfffffff8: 'IN_PORT', 0xfffffffa: 'NORMAL', 0xfffffffb: 'FLOOD',
            0xfffffffc: 'ALL', 0xfffffffd: 'CONTROLLER', 0xfffffffe: 'LOCAL'}


class Unverified(Exception):
    def __init__(self, reason, fields=None):
        super().__init__(reason)
        self.fields = sorted(set(fields or []))


def integer(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError('Expected an integer packet field')
    return int(value, 0) if isinstance(value, str) and value.lower().startswith('0x') else int(value)


def mac(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}', value):
        raise ValueError('Expected a colon-separated MAC address')
    return value.lower()


def packet_options(value):
    if value is None:
        return {}
    if isinstance(value, str):
        if len(value) > 4096:
            raise ValueError('Packet details are too large')
        try:
            value = json.loads(value)
        except ValueError:
            raise ValueError('Packet details must be a JSON object')
    if not isinstance(value, dict) or set(value) - (FIELDS - {'metadata'}):
        raise ValueError('Unsupported packet fields')
    result = {}
    for key, item in value.items():
        if item is None or item == '':
            continue
        if key in ['eth_src', 'eth_dst']:
            result[key] = mac(item)
        elif key in ['ipv4_src', 'ipv4_dst']:
            result[key] = str(ipaddress.IPv4Address(item))
        elif key == 'vlan_vid':
            number = 0 if item == 'untagged' else integer(item)
            if not 0 <= number <= 4095:
                raise ValueError('VLAN must be untagged/0 or a VID from 1 through 4095')
            result[key] = 0 if number == 0 else 0x1000 | number
        else:
            number = integer(item)
            limit = {'in_port': 0xffffff00 - 1, 'eth_type': 65535, 'ip_proto': 255}[key]
            if not 0 <= number <= limit or key == 'in_port' and number == 0:
                raise ValueError('Invalid packet field: ' + key)
            result[key] = number
    if result.get('eth_type', 0x0800) != 0x0800:
        raise ValueError('This validation profile supports IPv4 packets only')
    return result


def nsot_host(nsot, text):
    """An NSOT host named either by its name or by its IP (the trace accepts both, e.g. host1 or 192.168.100.103)."""
    if text in nsot['hosts']:
        return nsot['hosts'][text]
    for host in nsot['hosts'].values():
        if host.get('ip') and str(ipaddress.ip_interface(host['ip']).ip) == text:
            return host
    return None


def build_packet(nsot, plan, options=None):
    """Declared IPv4/ICMP example; unrecorded fields remain unknown."""
    packet = {'eth_type': 0x0800, 'ip_proto': 1, 'metadata': 0}
    source = nsot_host(nsot, plan['source'])
    if source and source.get('ip'):
        packet['ipv4_src'] = str(ipaddress.ip_interface(source['ip']).ip)
        if source.get('mac'):
            packet['eth_src'] = mac(source['mac'])
    first = next((h for h in plan['hops'] if h['kind'] == 'switch'), None)
    if first and first.get('in_port') is not None:
        packet['in_port'] = first['in_port']
    destination = nsot_host(nsot, plan['destination'])
    if destination and destination.get('ip'):
        packet['ipv4_dst'] = str(ipaddress.ip_interface(destination['ip']).ip)
        if destination.get('mac'):
            packet['eth_dst'] = mac(destination['mac'])
    else:
        try:
            packet['ipv4_dst'] = str(ipaddress.IPv4Address(plan['destination']))
        except ipaddress.AddressValueError:
            if plan['destination'] in ['router', nsot['router']['name']]:
                packet['ipv4_dst'] = str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip)
    if any(h['kind'] == 'router' for h in plan['hops']):
        packet['eth_dst'] = mac(nsot['router']['data_mac'])
    supplied = packet_options(options)
    if 'ipv4_dst' in supplied and packet.get('ipv4_dst') and supplied['ipv4_dst'] != packet['ipv4_dst']:
        raise ValueError('Packet destination IP conflicts with the requested trace destination')
    if source and first and 'in_port' in supplied and supplied['in_port'] != first['in_port']:
        raise ValueError('Ingress port conflicts with the source host attachment')
    if first and 'in_port' in supplied:
        if supplied['in_port'] not in nsot['switches'][first['name']]['openflow_ports'].values():
            raise ValueError('Ingress must be a known data port of the source switch')
    packet.update(supplied)
    return packet


def rule_match(match, packet):
    """Three-valued match: False, True, or unknown plus missing fields."""
    missing = []
    for raw, wanted in match.items():
        field = ALIASES.get(raw, raw)
        if field not in FIELDS or field not in packet:
            missing.append(field)
            continue
        actual = packet[field]
        try:
            if field.startswith('ipv4_'):
                agrees = ipaddress.IPv4Address(actual) in ipaddress.ip_network(str(wanted), strict=False)
            elif field.startswith('eth_') and field != 'eth_type':
                bits = str(wanted).split('/')
                got = int(mac(actual).replace(':', ''), 16)
                expected = int(mac(bits[0]).replace(':', ''), 16)
                mask = int(mac(bits[1]).replace(':', ''), 16) if len(bits) == 2 else (1 << 48) - 1
                agrees = got & mask == expected & mask
            else:
                bits = str(wanted).split('/')
                expected = integer(bits[0])
                mask = integer(bits[1]) if len(bits) == 2 else None
                # Ryu prints ordinary VLAN IDs without OFPVID_PRESENT; hex values
                # and masked fields retain their wire representation.
                if field == 'vlan_vid' and mask is None and expected and not str(wanted).lower().startswith('0x'):
                    expected |= 0x1000
                agrees = integer(actual) == expected if mask is None else integer(actual) & mask == expected & mask
            if not agrees:
                return False, []
        except (ValueError, TypeError):
            missing.append('unsupported match ' + raw)
    return (None, sorted(set(missing))) if missing else (True, [])


def select_rule(flows, table, packet):
    candidates = []
    for rule in flows:
        if not isinstance(rule, dict) or 'table_id' not in rule:
            raise Unverified('Incomplete flow record: table identifier is missing')
        if integer(rule['table_id']) != table:
            continue
        if not isinstance(rule.get('match'), dict) or not isinstance(rule.get('actions'), list) or 'priority' not in rule:
            raise Unverified('Incomplete flow record: match, actions or priority is missing')
        matched, missing = rule_match(rule['match'], packet)
        if matched is not False:
            candidates.append((integer(rule.get('priority', 0)), matched, missing, rule))
    if not candidates:
        return None
    priority = max(item[0] for item in candidates)
    best = [item for item in candidates if item[0] == priority]
    if any(item[1] is None for item in best):
        raise Unverified('Packet details or unsupported match fields prevent a unique highest-priority match',
                         [field for item in best for field in item[2]])
    if len(best) != 1:
        raise Unverified('Overlapping equal-priority rules do not identify a unique winner')
    return best[0][3]


def action_key(action):
    if not isinstance(action, str):
        raise Unverified('Unsupported action representation')
    if action.startswith('SET_FIELD:'):
        match = re.fullmatch(r'SET_FIELD:\s*\{\s*(\w+)\s*:\s*([^}]+)\}', action)
        if not match:
            raise Unverified('Unsupported SET_FIELD representation')
        return 'SET_FIELD:' + ALIASES.get(match.group(1), match.group(1))
    return action.split(':', 1)[0]


def apply_action(action, packet, outputs):
    kind = action_key(action)
    if kind == 'OUTPUT':
        target = action.split(':', 1)[1].split(',')[0].strip()
        try:
            target = RESERVED.get(integer(target), integer(target))
        except ValueError:
            target = target.upper()
        if target == 'CONTROLLER':
            raise Unverified('Rule sends the packet to the controller; its later decision is not modelled')
        reflect = target == 'IN_PORT'
        if reflect:
            if 'in_port' not in packet:
                raise Unverified('Ingress is needed to resolve OUTPUT:IN_PORT', ['in_port'])
            target = packet['in_port']
        if type(target) is not int or not 0 < target < 0xffffff00:
            raise Unverified('Unsupported/reserved output: ' + str(target))
        if 'in_port' not in packet:
            raise Unverified('Ingress is needed to check OpenFlow same-port output suppression', ['in_port'])
        if target != packet['in_port'] or reflect:
            outputs.append({'port': target, 'packet': copy.deepcopy(packet)})
    elif kind in ['PUSH_VLAN', 'POP_VLAN']:
        if 'vlan_vid' not in packet:
            raise Unverified('VLAN state is needed for this action', ['vlan_vid'])
        if kind == 'PUSH_VLAN':
            if packet['vlan_vid'] != 0 or integer(action.split(':')[1]) != 0x8100:
                raise Unverified('Stacked VLANs or non-802.1Q pushes are not modelled')
            packet['vlan_vid'] = 0x1000
        else:
            packet['vlan_vid'] = 0
    elif kind.startswith('SET_FIELD:'):
        match = re.fullmatch(r'SET_FIELD:\s*\{\s*(\w+)\s*:\s*([^}]+)\}', action)
        field, value = ALIASES.get(match.group(1), match.group(1)), match.group(2).strip()
        if field in ['eth_src', 'eth_dst']:
            packet[field] = mac(value)
        elif field in ['ipv4_src', 'ipv4_dst']:
            packet[field] = str(ipaddress.IPv4Address(value))
        elif field == 'vlan_vid':
            if 'vlan_vid' not in packet:
                raise Unverified('VLAN state is needed before setting a tag', ['vlan_vid'])
            if not packet['vlan_vid'] & 0x1000:
                raise Unverified('Cannot model setting a VLAN ID on an untagged packet without a push')
            packet[field] = 0x1000 | (integer(value) & 0xfff)
        else:
            raise Unverified('Unsupported SET_FIELD target: ' + field)
    else:
        raise Unverified('Unsupported action: ' + action)


def pipeline(flows, packet):
    packet = copy.deepcopy(packet)
    packet['metadata'] = 0
    table, steps, outputs, action_set = 0, [], [], {}
    try:
        for _ in range(256):
            rule = select_rule(flows, table, packet)
            if rule is None:
                steps.append({'table_id': table, 'matched_rule': None, 'decision': 'implicit table-miss drop'})
                # A miss discards deferred actions; prior APPLY_ACTIONS output copies remain.
                break
            step = {'table_id': table, 'matched_rule': copy.deepcopy({k: rule.get(k) for k in
                    ['priority', 'cookie', 'match', 'actions']}), 'decision': None}
            steps.append(step)
            actions = rule.get('actions', [])
            if not isinstance(actions, list):
                raise Unverified('Unsupported flow-action representation')
            goto, metadata, apply, write, clear = None, [], [], [], False
            for action in actions:
                if isinstance(action, dict) and set(action) == {'WRITE_ACTIONS'}:
                    write.extend(action['WRITE_ACTIONS'])
                elif isinstance(action, str) and action.startswith('GOTO_TABLE:'):
                    if goto is not None:
                        raise Unverified('Multiple GOTO_TABLE instructions')
                    goto = integer(action.split(':', 1)[1])
                elif isinstance(action, str) and action.startswith('WRITE_METADATA:'):
                    metadata.append(action.split(':', 1)[1])
                elif action == 'CLEAR_ACTIONS':
                    clear = True
                elif isinstance(action, str) and action.startswith('METER:'):
                    raise Unverified('Meter behavior requires live meter/band analysis')
                else:
                    apply.append(action)
            for action in apply:
                apply_action(action, packet, outputs)
            if clear:
                action_set.clear()
            for action in write:
                kind = action_key(action)
                if kind not in ['POP_VLAN', 'PUSH_VLAN', 'OUTPUT'] and not kind.startswith('SET_FIELD:'):
                    raise Unverified('Unsupported deferred action: ' + str(action))
                action_set[kind] = action
            for value in metadata:
                fields = value.split('/')
                # Ryu's formatter omits the suffix specifically when wire mask == 0.
                mask = integer(fields[1]) if len(fields) == 2 else 0
                packet['metadata'] = packet['metadata'] & ~mask | integer(fields[0]) & mask
            if goto is not None:
                if not table < goto <= 254:
                    raise Unverified('Invalid or backward table transition')
                step['decision'] = 'goto table ' + str(goto)
                table = goto
                continue
            order = ['POP_VLAN', 'PUSH_VLAN'] + sorted(k for k in action_set if k.startswith('SET_FIELD:')) + ['OUTPUT']
            for kind in order:
                if kind in action_set:
                    apply_action(action_set[kind], packet, outputs)
            step['decision'] = 'pipeline ended'
            break
        else:
            raise Unverified('Pipeline exceeded the OpenFlow table bound')
        if not outputs:
            reason = 'No matching rule: OpenFlow table-miss drops the packet' if steps[-1]['matched_rule'] is None else 'The matched pipeline ends without an output action'
            return {'status': 'drop', 'reason': reason, 'steps': steps}
        if len(outputs) != 1:
            raise Unverified('Multiple output copies cannot be represented by one BFS path')
        return {'status': 'forward', 'output_port': outputs[0]['port'], 'packet_after': outputs[0]['packet'],
                'steps': steps, 'reason': 'One physical output was selected'}
    except (Unverified, ValueError, TypeError, KeyError) as error:
        return {'status': 'unverified', 'reason': str(error), 'missing_fields': getattr(error, 'fields', []), 'steps': steps}


def crosscheck(nsot, snapshot, plan, options=None, now=None, max_age=30):
    now = time.time() if now is None else now
    packet = build_packet(nsot, plan, options)
    result = {'status': 'not_evaluated', 'rules_agree': None, 'read_only': True,
              'packet_delivery_verified': False, 'scope': 'OpenFlow rules along the calculated BFS path',
              'profile': 'Declared IPv4 packet (ICMP unless explicitly overridden)',
              'packet': packet, 'hops': [], 'first_issue': None,
              'limitations': ['No packet was sent; installed rules are a model, not delivery proof.',
                              'Flow tables are read over a collection interval; concurrent changes can invalidate the model.',
                              'Router ACL, ARP, NAT and upstream forwarding are outside this flow-table check.']}
    if not plan.get('lab_path_complete'):
        result.update(status='no_calculated_path', reason='There is no complete calculated lab path to compare')
        return result
    prefix_ok = True
    for hop in plan['hops']:
        name = hop['name']
        entry = {'name': name, 'kind': hop['kind'], 'reachable_by_validated_prefix': prefix_ok,
                 'expected_output': hop.get('out_port'), 'actual_output': None}
        result['hops'].append(entry)
        if hop['kind'] == 'router':
            entry.update(status='route_lookup_only' if prefix_ok else 'not_reached', route=hop.get('route'),
                         reason='Router routing-table lookup only; no OpenFlow table exists on this router')
            continue
        entry['dpid'] = hop['dpid']
        if hop.get('out_port') is None:
            entry.update(status='endpoint_reached' if prefix_ok else 'not_reached',
                         reason='The requested endpoint is this switch; no further output is required')
            continue
        record = snapshot.get('switches', {}).get(name, {})
        observed = record.get('flows_observed_at')
        local_packet = copy.deepcopy(packet)
        local_packet['metadata'] = 0
        if hop.get('in_port') is not None:
            local_packet['in_port'] = hop['in_port']
        if (record.get('flow_error') or 'flows' not in record or not isinstance(observed, (int, float)) or
                not -5 <= now - observed <= max_age):
            assessment = {'status': 'unverified', 'reason': 'Flow-table evidence is missing, stale or unavailable', 'steps': []}
        else:
            assessment = pipeline(record['flows'], local_packet)
        entry['pipeline'] = assessment
        entry['actual_output'] = assessment.get('output_port')
        verdict = assessment['status']
        if verdict == 'forward':
            verdict = 'matches' if assessment['output_port'] == hop['out_port'] else 'different_output'
        entry.update(status=verdict if prefix_ok else 'not_reached', local_assessment=verdict,
                     reason=assessment['reason'])
        if prefix_ok and verdict != 'matches':
            result['first_issue'] = {'switch': name, 'status': verdict, 'expected_output': hop['out_port'],
                                     'actual_output': assessment.get('output_port'), 'reason': assessment['reason'],
                                     'missing_fields': assessment.get('missing_fields', [])}
            result.update(status=verdict, rules_agree=False if verdict in ['drop', 'different_output'] else None)
            prefix_ok = False
        if prefix_ok and assessment.get('packet_after'):
            packet = assessment['packet_after']
    if prefix_ok:
        result.update(status='matches', rules_agree=True, reason='Modelled switch outputs agree with the calculated path')
    else:
        result['reason'] = 'The calculated path is not supported by a fully validated forwarding prefix'
    return result

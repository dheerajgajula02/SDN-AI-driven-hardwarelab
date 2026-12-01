"""The four policy checks, called directly (the runner tests cover how they gate the pipeline)."""
import copy
import unittest

from sdn_analyst.policy_check import check_policy, overlaps, owner

NSOT = {
    'management': {'subnet': '10.200.0.0/24'},
    'router': {'lan_ip': '192.168.100.1/24'},
    'hosts': {'host1': {'ip': '192.168.100.103', 'mac': 'bc:24:11:66:fc:9f', 'attachment': {'switch': 'ovs1', 'interface': 'eno4'}},
              'host2': {'ip': '192.168.100.104', 'mac': 'bc:24:11:25:ce:c1', 'attachment': {'switch': 'ovs2', 'interface': 'enp5s0f0'}},
              'host3': {'ip': None, 'mac': None, 'attachment': {'switch': 'ovs1', 'interface': 'eno4'}}},
    'protected_flows': {'management': {'subnet': '10.200.0.0/24', 'tcp_ports': [22, 6653, 8080]},
                        'dns': {'protocols': ['udp', 'tcp'], 'ports': [53]}, 'dhcp': {'protocol': 'udp', 'ports': [67, 68]}},
    'switches': {'ovs1': {'dpid': '000000000000001f', 'driver': 'ovs', 'openflow_ports': {'eno4': 4, 'eno3': 3}},
                 'ovs2': {'dpid': '0000000000000020', 'driver': 'ovs', 'openflow_ports': {'enp5s0f0': 1, 'eno3': 3, 'eno4': 4}},
                 'hp1': {'dpid': '0064001b3f5c2240', 'driver': 'procurve', 'openflow_ports': {}}},
    'links': [{'standby': False, 'a': {'switch': 'ovs1', 'interface': 'eno3', 'state': 'UP'},
               'b': {'switch': 'ovs2', 'interface': 'eno3', 'state': 'UP'}}],
}
RULE = {'dpid': 31, 'table_id': 0, 'priority': 300, 'cookie': 0x4149000000000001, 'actions': [],
        'match': {'in_port': 4, 'eth_type': 2048, 'ip_proto': 1, 'ipv4_src': '192.168.100.103', 'ipv4_dst': '192.168.100.104'}}

ATTACH = {'host1': ('ovs1', 'eno4'), 'host2': ('ovs2', 'enp5s0f0'),
          '192.168.100.103': ('ovs1', 'eno4'), '192.168.100.104': ('ovs2', 'enp5s0f0')}
HOST_OF = {'192.168.100.103': 'host1', '192.168.100.104': 'host2'}


def block_args(src, dst):
    """What the AI writes for "block <src> from pinging <dst>": one drop where src enters, and a test."""
    switch, port = ATTACH.get(src, ('ovs1', 'eno4'))
    return {'summary': 'Block %s ICMP to %s' % (src, dst),
            'flows': [{'switch': switch, 'match': {'in_port': port, 'ip_proto': 'icmp', 'ipv4_src': src, 'ipv4_dst': dst},
                       'action': 'drop'}],
            'tests': [{'from': HOST_OF.get(src, src), 'to': dst, 'expect': 'unreachable'}]}

CALL = {'name': 'propose_flow_add', 'arguments': block_args('host1', 'host2')}


def run(rule=RULE, call=CALL, tables=None, allow=False, connected=(31, 32), active=None, proposal=None):
    proposal = proposal or {'operation': 'add', 'flows': [rule], 'remove': [], 'removes': []}
    result = check_policy(call, proposal, NSOT, active or {}, set(connected), tables or {31: []}, allow)
    return result, {c['check']: c for c in result['checks']}


def compiled(tool, arguments, owned=None):
    """What the real MCP compiler proposes from this NSOT."""
    from sdn_analyst.flow_mcp import FlowProposalServer
    reply = FlowProposalServer(NSOT, owned or {}).call_tool({'name': tool, 'arguments': arguments})
    assert not reply['isError'], reply
    return reply['structuredContent']


def allow_args():
    """What the AI writes for "allow ping between host1 and host2" (live dry run, 2026-12-01): ICMP and ARP forwarded
    both ways on ovs1 (eno4 <-> eno3) and ovs2 (eno3 <-> enp5s0f0)."""
    flows = []
    for switch, a_port, b_port in (('ovs1', 'eno4', 'eno3'), ('ovs2', 'eno3', 'enp5s0f0')):
        for src, dst, in_port, out_port in (('host1', 'host2', a_port, b_port), ('host2', 'host1', b_port, a_port)):
            flows.append({'switch': switch, 'match': {'in_port': in_port, 'eth_type': 'ipv4', 'ip_proto': 'icmp',
                                                      'ipv4_src': src, 'ipv4_dst': dst}, 'action': 'forward', 'out_port': out_port})
            flows.append({'switch': switch, 'match': {'in_port': in_port, 'eth_type': 'arp', 'arp_spa': src, 'arp_tpa': dst},
                          'action': 'forward', 'out_port': out_port})
    return {'summary': 'Allow ping between host1 and host2', 'flows': flows,
            'tests': [{'from': 'host1', 'to': 'host2', 'expect': 'reachable'}, {'from': 'host2', 'to': 'host1', 'expect': 'reachable'}]}


ALLOW = {'name': 'propose_flow_add', 'arguments': allow_args()}


class PolicyCheckTests(unittest.TestCase):
    def test_a_correct_rule_passes_all_four(self):
        result, checks = run()
        self.assertTrue(result['passed'])
        self.assertTrue(all(c['ok'] for c in checks.values()))

    def test_fields_that_differ_from_the_nsot_are_rejected(self):
        wrong = copy.deepcopy(RULE)
        wrong['match']['in_port'] = 2
        result, checks = run(wrong)
        self.assertFalse(result['passed'])
        self.assertIn('in_port 2 is not a live OpenFlow port of ovs1', checks['nsot']['detail'])
        stranger = copy.deepcopy(RULE)
        stranger['match']['ipv4_src'] = '192.168.100.50'
        self.assertIn('unknown host 192.168.100.50', run(stranger)[1]['known']['detail'])
        moved = copy.deepcopy(RULE)  # a real port of host1's switch, but not the one host1 is on
        moved['match']['in_port'] = 3
        self.assertIn('host1 enters ovs1 on port 4', run(moved)[1]['nsot']['detail'])

    def test_unknown_or_unaddressed_hosts_and_disconnected_switches(self):
        call = {'name': 'propose_flow_add', 'arguments': block_args('host3', 'laptop')}
        _, checks = run(call=call, connected=(32,))
        self.assertFalse(checks['known']['ok'])
        for text in ("unknown host 'laptop'", "host 'host3' has no IP and MAC", 'ovs1 is not connected'):
            self.assertIn(text, checks['known']['detail'])

    def test_unknown_rule_to_remove(self):
        call = {'name': 'propose_flow_remove', 'arguments': {'flow_id': 'b2-nope'}}
        result = check_policy(call, None, NSOT, {}, {31}, {}, False, 'unknown flow_id')
        checks = {c['check']: c for c in result['checks']}
        self.assertFalse(result['passed'])
        self.assertIn("unknown rule 'b2-nope'", checks['known']['detail'])

    def test_contradicting_an_installed_rule_unless_the_override_is_on(self):
        to_gateway = copy.deepcopy(RULE)
        to_gateway['match']['ipv4_dst'] = '192.168.100.1'
        call = {'name': 'propose_flow_add', 'arguments': block_args('host1', 'gateway')}
        punt = {'table_id': 0, 'priority': 80, 'cookie': 0x444A475700000002, 'actions': ['OUTPUT:CONTROLLER'],
                'match': {'dl_type': 2048, 'nw_dst': '192.168.100.1', 'nw_proto': 1}}
        result, checks = run(to_gateway, call, {31: [punt]})
        self.assertFalse(result['passed'])
        self.assertIn('gateway app', checks['conflicts']['detail'])
        result, checks = run(to_gateway, call, {31: [punt]}, allow=True)
        self.assertTrue(result['passed'])
        self.assertTrue(checks['conflicts']['skipped'])
        self.assertIsNone(checks['conflicts']['ok'])

    def test_not_conflicts_same_action_other_traffic_or_table_miss(self):
        same_action = dict(RULE, cookie=0x4149000000000002, match={'eth_type': 2048, 'ipv4_dst': '192.168.100.104'})
        dns = {'table_id': 0, 'priority': 140, 'cookie': 0x444A444E00000001, 'actions': ['OUTPUT:CONTROLLER'],
               'match': {'dl_type': 2048, 'nw_proto': 17, 'tp_dst': 53}}
        miss = {'table_id': 0, 'priority': 0, 'cookie': 0, 'match': {}, 'actions': ['GOTO_TABLE:100']}
        _, checks = run(tables={31: [same_action, dns, miss]})
        self.assertTrue(checks['conflicts']['ok'], checks['conflicts']['detail'])

    def test_protected_management_dns_and_dhcp(self):
        for match, label in [({'eth_type': 2048, 'ipv4_dst': '10.200.0.70'}, 'management network'),
                             ({'eth_type': 2048, 'ip_proto': 17, 'udp_dst': 53}, 'DNS UDP 53'),
                             ({'eth_type': 2048, 'ip_proto': 17, 'udp_src': 68}, 'DHCP UDP 68'),
                             ({'eth_type': 2048, 'ip_proto': 6, 'tcp_dst': 22}, 'management TCP 22'),
                             ({'eth_type': 2048}, 'DNS TCP 53')]:
            _, checks = run(dict(RULE, match=match), allow=True)
            self.assertFalse(checks['protected']['ok'], match)
            self.assertIn(label, checks['protected']['detail'])

    def test_request_words_must_match_the_choice(self):
        from sdn_analyst.policy_check import intent_problems, mentions
        self.assertEqual(mentions('Allow ping from Host 1 to the gateway', NSOT), ['host1', 'gateway'])
        self.assertEqual(mentions('stop 192.168.100.104 pinging 192.168.100.1', NSOT), ['host2', 'gateway'])
        self.assertEqual(mentions('block ping from h1 to h2', NSOT), ['host1', 'host2'])
        self.assertEqual(mentions('allow ping from H-1 to ho 2', NSOT), ['host1', 'host2'])
        self.assertEqual(mentions('block vlan 10 on port 4', NSOT), [])
        self.assertEqual(intent_problems('block ping from h1 to h2', CALL, {}, NSOT), [])
        # allow, unblock, let ... -> the allow tool, endpoints in either order
        for request in ['allow host 1 to ping host 2', 'Allow ping between h1 and h2.', 'unblock host1 from pinging host2',
                        'let host2 ping host1 again', 'permit icmp from 192.168.100.103 to 192.168.100.104']:
            self.assertEqual(intent_problems(request, ALLOW, {}, NSOT), [], request)
        for request in ['block host1 from pinging host2', 'remove the allow between host1 and host2', 'allow it',
                        'allow host1 to ping the gateway']:
            self.assertTrue(intent_problems(request, ALLOW, {}, NSOT), request)
        # remove only when a rule is to be removed, deleted or undone
        active = {'b2-x': {'intent': {'src': 'host1', 'dst': 'host2', 'action': 'block'}},
                  'b2-y': {'intent': {'src': 'host1', 'dst': 'host2', 'action': 'allow'}}}
        remove = {'name': 'propose_flow_remove', 'arguments': {'flow_id': 'b2-x'}}
        for request in ['Remove the block from host1 to host2', 'undo the block of h1 to h2', 'delete flow b2-x']:
            self.assertEqual(intent_problems(request, remove, active, NSOT), [], request)
        for request in ['allow host 1 to ping host 2', 'remove the block from host2 to host1', 'block host1 from pinging host2']:
            self.assertTrue(intent_problems(request, remove, active, NSOT), request)
        remove_allow = {'name': 'propose_flow_remove', 'arguments': {'flow_id': 'b2-y'}}
        self.assertEqual(intent_problems('remove the allow between host2 and host1', remove_allow, active, NSOT), [])
        self.assertTrue(intent_problems('remove it', {'name': 'propose_flow_remove', 'arguments': {'flow_id': 'none'}}, active, NSOT))
        self.assertEqual(intent_problems('Block host1 from pinging host2.', CALL, {}, NSOT), [])
        for request in ['allow host1 to ping host2', 'block host2 from pinging host1', 'host1 to host2', 'remove the block from host1 to host2']:
            self.assertTrue(intent_problems(request, CALL, {}, NSOT), request)

    def test_an_allow_the_ai_writes_passes_the_checks(self):
        proposal = compiled('propose_flow_add', ALLOW['arguments'])
        self.assertEqual(len(proposal['flows']), 8)  # ICMP + ARP, both ways, on ovs1 and ovs2
        arp_punt = {'table_id': 0, 'priority': 80, 'cookie': 0x444A475700000003, 'actions': ['OUTPUT:CONTROLLER'],
                    'match': {'dl_type': 2054}}
        result, checks = run(call=ALLOW, proposal=proposal, tables={31: [arp_punt], 32: [arp_punt]})
        self.assertTrue(result['passed'], [c['detail'] for c in checks.values() if c['ok'] is False])
        # Since the allow tool was removed (2026-12-01) no code works out the path: these checks do not catch an
        # allow rule with a wrong out_port or wider traffic. Only the AI's own rules and tests describe the path.

    def test_an_allow_conflicts_with_forwarding_but_not_with_a_controller_punt(self):
        proposal = compiled('propose_flow_add', ALLOW['arguments'])
        other = {'table_id': 0, 'priority': 200, 'cookie': 0x444A475700000010, 'actions': ['OUTPUT:2'],
                 'match': {'dl_type': 2048, 'nw_src': '192.168.100.103', 'nw_proto': 1}}
        result, checks = run(call=ALLOW, proposal=proposal, tables={31: [other]})
        self.assertFalse(result['passed'])
        self.assertIn('gateway app', checks['conflicts']['detail'])

    def test_the_gateway_default_route_and_hp_next_table_rule_are_not_policies(self):
        route = {'table_id': 0, 'priority': 45, 'cookie': 0x444A4757801234AB, 'actions': ['OUTPUT:3'],
                 'match': {'in_port': 4, 'dl_type': 2048, 'nw_src': '192.168.100.103',
                           'dl_src': 'bc:24:11:66:fc:9f', 'dl_dst': '00:21:55:e7:58:00'}}
        self.assertEqual(owner(route['cookie']), 'gateway app (default route)')
        self.assertEqual(owner(0x444A4757001234AB), 'gateway app')
        _, checks = run(tables={31: [route]})  # a block of host1's traffic refines the default route
        self.assertTrue(checks['conflicts']['ok'], checks['conflicts']['detail'])
        result, checks = run(call=ALLOW, proposal=compiled('propose_flow_add', ALLOW['arguments']), tables={31: [route]})
        self.assertTrue(checks['conflicts']['ok'], checks['conflicts']['detail'])
        hp_next = {'table_id': 100, 'priority': 1, 'cookie': 0x444A475700000004, 'match': {}, 'actions': ['GOTO_TABLE:200']}
        hp_rule = dict(RULE, dpid=28147649198985280, table_id=100, match={'in_port': 1, 'eth_type': 2048})
        _, checks = run(hp_rule, tables={28147649198985280: [hp_next]})
        self.assertNotIn('GOTO_TABLE', str(checks['conflicts']['detail']))

    def test_rules_the_same_change_removes_are_not_conflicts(self):
        allow = compiled('propose_flow_add', ALLOW['arguments'])
        owned = {allow['flow_id']: {'kind': 'allow', 'pair': ['host1', 'host2'], 'cookie': allow['flows'][0]['cookie'],
                                    'entries': allow['flows']}}
        active = {allow['flow_id']: dict(owned[allow['flow_id']], intent={'src': 'host1', 'dst': 'host2', 'action': 'allow'})}
        block = compiled('propose_flow_add', CALL['arguments'], owned)
        self.assertEqual(block['removes'], [allow['flow_id']])
        live = [dict(f, actions=['OUTPUT:%d' % f['actions'][0]['port']]) for f in allow['flows'] if f['dpid'] == 31]
        result, checks = run(call=CALL, proposal=block, tables={31: live}, active=active)
        self.assertTrue(result['passed'], [c['detail'] for c in checks.values() if c['ok'] is False])

    def test_every_rule_can_be_turned_off(self):
        from sdn_analyst.policy_check import RULES
        self.assertEqual(RULES, ('intent', 'nsot', 'known', 'conflicts', 'protected'))
        bad_call = {'name': 'propose_flow_add', 'arguments': block_args('host3', 'laptop')}
        wrong = dict(RULE, cookie=0x1234, match={'eth_type': 2048, 'ip_proto': 6, 'tcp_dst': 22, 'in_port': 2})
        punt = {'table_id': 0, 'priority': 80, 'cookie': 0x444A475700000002, 'actions': ['OUTPUT:CONTROLLER'], 'match': {'dl_type': 2048}}
        proposal = {'operation': 'add', 'flows': [wrong], 'remove': [], 'removes': []}
        on = check_policy(bad_call, proposal, NSOT, {}, {32}, {31: [punt]}, False, request='allow it')
        self.assertEqual({c['check'] for c in on['checks'] if c['ok'] is False}, set(RULES))  # all five reject
        for rule in RULES:
            one = check_policy(bad_call, proposal, NSOT, {}, {32}, {31: [punt]}, False, request='allow it', disabled={rule})
            mine = [c for c in one['checks'] if c['check'] == rule][0]
            self.assertEqual((mine['ok'], mine['skipped']), (None, True), rule)
            self.assertFalse(one['passed'])  # the other four still reject
        off = check_policy(bad_call, proposal, NSOT, {}, {32}, {31: [punt]}, False, request='allow it', disabled=set(RULES))
        self.assertTrue(off['passed'])
        self.assertEqual(off['rules_off'], sorted(RULES))
        self.assertTrue(all(c['skipped'] and 'off' in c['detail'] for c in off['checks']))

    def test_overlap_understands_both_name_styles_and_prefixes(self):
        self.assertTrue(overlaps({'ipv4_dst': '192.168.100.0/24'}, {'nw_dst': '192.168.100.1'}))
        self.assertFalse(overlaps({'ip_proto': 1}, {'nw_proto': 17}))
        self.assertTrue(overlaps({'in_port': 4}, {}))


    def test_rules_the_ai_writes_are_checked_against_the_live_data_and_the_words(self):
        from sdn_analyst.policy_check import intent_problems, is_question
        to_host2 = {'summary': 'forward to host2', 'flows': [{'switch': 'ovs2', 'match': {'ipv4_dst': 'host2'},
                                                               'action': 'forward', 'out_port': 'eno3'}], 'tests': []}
        call = {'name': 'propose_flow_add', 'arguments': to_host2}
        wrong_port = compiled('propose_flow_add', to_host2)
        checks = {c['check']: c for c in check_policy(call, wrong_port, NSOT, {}, {31, 32}, {31: [], 32: []}, False)['checks']}
        self.assertIn('host2 is on ovs2 port 1', checks['nsot']['detail'])
        # a question never changes the network
        self.assertTrue(is_question('can host1 ping host2 right now?'))
        self.assertFalse(is_question('can you block host1 from pinging host2?'))
        self.assertTrue(intent_problems('can host1 ping host2 right now?', CALL, {}, NSOT))
        # drop rules for an allow request, forwarding rules for a block request: refused; "only" may use either
        self.assertTrue(intent_problems('allow host1 to ping host2', CALL, {}, NSOT))
        only = {'summary': 'host1 may only ping the gateway', 'tests': [{'from': 'host1', 'to': 'gateway', 'expect': 'reachable'}],
                'flows': [{'switch': 'ovs1', 'priority': 310, 'match': {'in_port': 'eno4', 'ip_proto': 'icmp', 'ipv4_src': 'host1', 'ipv4_dst': 'gateway'},
                           'action': 'forward', 'out_port': 'eno3'},
                          {'switch': 'ovs1', 'match': {'in_port': 'eno4', 'ip_proto': 'icmp', 'ipv4_src': 'host1'}, 'action': 'drop'}]}
        self.assertEqual(intent_problems('only let host1 ping the gateway', {'name': 'propose_flow_add', 'arguments': only}, {}, NSOT), [])
        forward = {'name': 'propose_flow_add', 'arguments': to_host2}
        self.assertTrue(intent_problems('block host1 from pinging host2', forward, {}, NSOT))
        # every endpoint the request names must be in a rule or a test
        self.assertIn('no rule or test', intent_problems('block host1 from pinging host2 and the gateway', CALL, {}, NSOT)[0])

    def test_endpoints_must_come_from_the_request_and_be_known(self):
        from sdn_analyst.policy_check import intent_problems, unknown_names
        self.assertIn('does not name host1, host2', intent_problems('Block it.', CALL, {}, NSOT)[0])
        self.assertEqual(unknown_names('Block host9 from pinging host2', NSOT), ['host9'])
        self.assertEqual(unknown_names('block h1 to h 2, and host-192-168-100-120, eth1', NSOT), [])
        result = check_policy(CALL, compiled('propose_flow_add', CALL['arguments']), NSOT, {}, {31, 32}, {31: [], 32: []}, False,
                              request='Block host9 from pinging host2.')
        known = [c for c in result['checks'] if c['check'] == 'known'][0]
        self.assertIn("unknown host 'host9'", known['detail'])

    def test_a_rule_on_another_well_known_port_is_not_a_protected_flow(self):
        web = {'summary': 'no web from host1 to the gateway', 'tests': [], 'flows': [
            {'switch': 'ovs1', 'match': {'in_port': 'eno4', 'ipv4_src': 'host1', 'ipv4_dst': 'gateway', 'tcp_dst': p}, 'action': 'drop'}
            for p in (80, 443)]}
        call = {'name': 'propose_flow_add', 'arguments': web}
        checks = {c['check']: c for c in check_policy(call, compiled('propose_flow_add', web), NSOT, {}, {31, 32}, {31: []}, False)['checks']}
        self.assertTrue(checks['protected']['ok'], checks['protected']['detail'])
        for port, proto in ((22, 'tcp'), (5000, 'tcp'), (68, 'udp'), (53, 'udp')):  # still protected
            rule = {'summary': 'x x x', 'tests': [], 'flows': [{'switch': 'ovs1', 'match': {'in_port': 'eno4', proto + '_dst': port}, 'action': 'drop'}]}
            c = {x['check']: x for x in check_policy({'name': 'propose_flow_add', 'arguments': rule}, compiled('propose_flow_add', rule),
                                                     NSOT, {}, {31, 32}, {31: []}, False)['checks']}
            self.assertFalse(c['protected']['ok'], (port, proto))

if __name__ == '__main__':
    unittest.main()

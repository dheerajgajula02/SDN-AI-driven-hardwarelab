"""Exact argument and proposal boundaries for the B2 flow tools."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sdn_analyst.flow_intent import parse_choice
from sdn_analyst.flow_mcp import AI_COOKIE_PREFIX, FlowProposalServer
from sdn_analyst.mcp_simulation import StdioMCPClient


NSOT = {
    'management': {'subnet': '10.200.0.0/24'},
    'router': {'lan_ip': '192.168.100.1/24'},
    'hosts': {'host1': {'ip': '192.168.100.103', 'attachment': {'switch': 'ovs1', 'interface': 'eno4'}},
              'unresolved': {'ip': None}},
    'switches': {'ovs1': {'dpid': '000000000000001f', 'driver': 'ovs', 'openflow_ports': {'eno4': 4}}},
}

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

ADD_ARGUMENTS = block_args('host1', 'gateway')


def allow_args():
    """What the AI writes for "allow ping between host1 and host2" on TWO (as in the live dry run of 2026-12-01):
    ICMP and ARP forwarded both ways on ovs1 (eno4 <-> eno3) and ovs2 (eno3 <-> enp5s0f0)."""
    flows = []
    for switch, a_port, b_port in (('ovs1', 'eno4', 'eno3'), ('ovs2', 'eno3', 'enp5s0f0')):
        for src, dst, in_port, out_port in (('host1', 'host2', a_port, b_port), ('host2', 'host1', b_port, a_port)):
            flows.append({'switch': switch, 'match': {'in_port': in_port, 'eth_type': 'ipv4', 'ip_proto': 'icmp',
                                                      'ipv4_src': src, 'ipv4_dst': dst}, 'action': 'forward', 'out_port': out_port})
            flows.append({'switch': switch, 'match': {'in_port': in_port, 'eth_type': 'arp', 'arp_spa': src, 'arp_tpa': dst},
                          'action': 'forward', 'out_port': out_port})
    return {'summary': 'Allow ping between host1 and host2', 'flows': flows,
            'tests': [{'from': 'host1', 'to': 'host2', 'expect': 'reachable'}, {'from': 'host2', 'to': 'host1', 'expect': 'reachable'}]}
TWO = {  # two hosts on two switches joined by one live link (eno3 <-> eno3), plus a standby link that must be ignored
    'management': {'subnet': '10.200.0.0/24'},
    'router': {'lan_ip': '192.168.100.1/24'},
    'hosts': {'host1': {'ip': '192.168.100.103', 'attachment': {'switch': 'ovs1', 'interface': 'eno4'}},
              'host2': {'ip': '192.168.100.104', 'attachment': {'switch': 'ovs2', 'interface': 'enp5s0f0'}}},
    'switches': {'ovs1': {'dpid': '000000000000001f', 'driver': 'ovs', 'openflow_ports': {'eno4': 4, 'eno3': 3, 'eno2': 2}},
                 'ovs2': {'dpid': '0000000000000020', 'driver': 'ovs', 'openflow_ports': {'enp5s0f0': 1, 'eno3': 3, 'eno2': 2}}},
    'links': [{'standby': False, 'a': {'switch': 'ovs1', 'interface': 'eno3', 'state': 'UP'}, 'b': {'switch': 'ovs2', 'interface': 'eno3', 'state': 'UP'}},
              {'standby': True, 'a': {'switch': 'ovs1', 'interface': 'eno2', 'state': 'UP'}, 'b': {'switch': 'ovs2', 'interface': 'eno2', 'state': 'UP'}}],
}


class FlowMCPTests(unittest.TestCase):
    def test_real_stdio_add_and_remove(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'nsot.json').write_text(json.dumps(NSOT))
            flow = FlowProposalServer(NSOT, {}).compile_add(ADD_ARGUMENTS)['flows'][0]
            (root / 'owned.json').write_text(json.dumps({'owned': {'kind': 'block', 'pair': ['host1', 'gateway'],
                                                                   'cookie': flow['cookie'], 'entries': [flow]}}))
            arguments = ['--nsot', str(root / 'nsot.json'), '--owned-flows', str(root / 'owned.json')]
            with StdioMCPClient('sdn_analyst.flow_mcp', arguments, root) as mcp:
                self.assertEqual([x['name'] for x in mcp.tools()], ['propose_flow_add', 'propose_flow_remove'])
                add = mcp.request('tools/call', {'name': 'propose_flow_add', 'arguments': ADD_ARGUMENTS})
                self.assertEqual(add['structuredContent']['flows'], [])  # already owned: nothing to add
                self.assertIn('already on the switch', add['structuredContent']['note'])
                remove = mcp.request('tools/call', {'name': 'propose_flow_remove', 'arguments': {'flow_id': 'owned'}})
                entry = remove['structuredContent']['remove'][0]
                self.assertEqual(entry['cookie_mask'], (1 << 64) - 1)
                self.assertEqual((entry['dpid'], entry['match'], entry['cookie']), (31, flow['match'], flow['cookie']))
                self.assertEqual(remove['structuredContent']['operation'], 'delete_strict')
                self.assertEqual(remove['structuredContent']['removes'], ['owned'])

    def test_a_block_is_one_drop_on_the_source_port(self):
        entry, = FlowProposalServer(NSOT, {}).compile_add(ADD_ARGUMENTS)['flows']
        self.assertEqual((entry['dpid'], entry['match']['in_port'], entry['actions'], entry['priority']), (31, 4, [], 300))
        self.assertEqual(entry['cookie'] >> 48, AI_COOKIE_PREFIX)

    def test_an_allow_the_ai_writes_forwards_icmp_and_arp_both_ways(self):
        one = FlowProposalServer(TWO, {}).compile_add(allow_args())
        hops = sorted((f['dpid'], f['match']['in_port'], f['actions'][0]['port'], f['match']['eth_type'],
                       f['match'].get('ipv4_src') or f['match']['arp_spa']) for f in one['flows'])
        self.assertEqual(hops, [(31, 3, 4, 2048, '192.168.100.104'), (31, 3, 4, 2054, '192.168.100.104'),
                                (31, 4, 3, 2048, '192.168.100.103'), (31, 4, 3, 2054, '192.168.100.103'),
                                (32, 1, 3, 2048, '192.168.100.104'), (32, 1, 3, 2054, '192.168.100.104'),
                                (32, 3, 1, 2048, '192.168.100.103'), (32, 3, 1, 2054, '192.168.100.103')])
        self.assertEqual(len({f['cookie'] for f in one['flows']}), 1)
        self.assertEqual({f['priority'] for f in one['flows']}, {250})
        self.assertEqual({t['expect'] for t in one['tests']}, {'reachable'})

    def test_a_block_removes_our_allow(self):
        allow = FlowProposalServer(TWO, {}).compile_add(allow_args())
        owned = {'a': {'kind': 'allow', 'pair': ['host1', 'host2'], 'cookie': allow['flows'][0]['cookie'], 'entries': allow['flows']}}
        blocking = FlowProposalServer(TWO, owned).compile_add(block_args('host1', 'host2'))
        self.assertEqual((blocking['removes'], len(blocking['remove']), len(blocking['flows'])), (['a'], 8, 1))

    def test_the_allow_tool_is_gone(self):
        result = FlowProposalServer(TWO, {}).call_tool({'name': 'propose_flow_allow',
                                                        'arguments': {'src': 'host1', 'dst': 'host2', 'protocol': 'icmp'}})
        self.assertTrue(result['isError'])
        self.assertIn('Unknown proposal tool', result['content'][0]['text'])

    def test_invalid_or_unresolved_arguments_cannot_compile(self):
        server = FlowProposalServer(NSOT, {})
        for changes in ({'src': 'unresolved'}, {'src': 'any'}, {'protocol': 'tcp'}, {'dpid': 31}):
            with self.subTest(changes=changes):
                result = server.call_tool({'name': 'propose_flow_add', 'arguments': ADD_ARGUMENTS | changes})
                self.assertTrue(result['isError'])
        result = server.call_tool({'name': 'propose_flow_remove', 'arguments': {'flow_id': 'foreign'}})
        self.assertTrue(result['isError'])

    def test_rules_the_ai_writes_on_any_switch_become_ryu_entries(self):
        nsot = json.loads(json.dumps(TWO))
        nsot['switches']['arista2'] = {'dpid': '00001c98ec0f5b2c', 'driver': 'eos', 'openflow_ports': {'Ethernet18': 18, 'Ethernet3': 3}}
        nsot['switches']['hp1'] = {'dpid': '0064001b3f5c2240', 'driver': 'procurve', 'openflow_ports': {'1': 1}}
        server = FlowProposalServer(nsot, {})
        out = server.compile_add({'summary': 'host1 to host2 ping, and nothing to the gateway web port from host2',
            'flows': [{'switch': 'ovs1', 'match': {'in_port': 'eno4', 'ip_proto': 'icmp', 'ipv4_src': 'host1', 'ipv4_dst': 'host2'},
                       'action': 'forward', 'out_port': 'eno3'},
                      {'switch': 'ovs1', 'match': {'eth_type': 'arp', 'arp_spa': 'host1', 'arp_tpa': '192.168.100.104'},
                       'action': 'forward', 'out_port': 3},
                      {'switch': 'arista2', 'match': {'in_port': 'Ethernet3', 'tcp_dst': 80, 'ipv4_src': 'host2', 'ipv4_dst': 'gateway'},
                       'action': 'drop'},
                      {'switch': 'hp1', 'match': {'ipv4_dst': '8.8.8.0/24'}, 'action': 'drop', 'priority': 320}],
            'tests': [{'from': 'host1', 'to': 'host2', 'expect': 'reachable'}]})
        by = {(e['dpid'], e['priority'], json.dumps(e['match'], sort_keys=True)): e for e in out['flows']}
        self.assertEqual(len(out['flows']), 4)
        self.assertEqual(len({e['cookie'] for e in out['flows']}), 1)
        self.assertEqual(out['flows'][0]['cookie'] >> 48, AI_COOKIE_PREFIX)
        icmp = [e for e in out['flows'] if e['match'].get('ip_proto') == 1][0]
        self.assertEqual(icmp, dict(icmp, dpid=31, table_id=0, priority=250, actions=[{'type': 'OUTPUT', 'port': 3}],
                                    match={'in_port': 4, 'eth_type': 2048, 'ip_proto': 1, 'ipv4_src': '192.168.100.103', 'ipv4_dst': '192.168.100.104'}))
        arp = [e for e in out['flows'] if e['match'].get('eth_type') == 2054][0]
        self.assertEqual(arp['match'], {'eth_type': 2054, 'arp_spa': '192.168.100.103', 'arp_tpa': '192.168.100.104'})
        web = [e for e in out['flows'] if e['dpid'] == 0x1c98ec0f5b2c][0]
        self.assertEqual((web['table_id'], web['priority'], web['actions']), (0, 300, []))
        self.assertEqual(web['match'], {'in_port': 3, 'eth_type': 2048, 'ip_proto': 6, 'ipv4_src': '192.168.100.104',
                                        'ipv4_dst': '192.168.100.1', 'tcp_dst': 80})
        hp = [e for e in out['flows'] if e['dpid'] == 0x64001b3f5c2240][0]
        self.assertEqual((hp['table_id'], hp['priority'], hp['match']), (100, 320, {'eth_type': 2048, 'ipv4_dst': '8.8.8.0/24'}))
        self.assertEqual(out['tests'], [{'from': 'host1', 'to': '192.168.100.104', 'expect': 'reachable'}])
        self.assertEqual(out['intent']['action'], 'rules')
        self.assertTrue(by)

    def test_bad_rules_from_the_ai_do_not_compile(self):
        server = FlowProposalServer(TWO, {})
        drop = {'switch': 'ovs1', 'match': {'in_port': 'eno4', 'ipv4_src': 'host1'}, 'action': 'drop'}
        for flow, text in [(dict(drop, switch='arista9'), 'unknown switch'),
                           (dict(drop, match={'in_port': 'eno9'}), 'eno9'),
                           (dict(drop, match={'in_port': 7}), 'no OpenFlow data port 7'),
                           (dict(drop, out_port='eno3'), 'a drop rule has no out_port'),
                           (dict(drop, action='forward'), 'needs out_port'),
                           (dict(drop, action='forward', out_port='eno4'), 'came in on'),
                           (dict(drop, match={'ipv4_src': 'laptop'}), 'not a host name'),
                           (dict(drop, match={'ip_proto': 'udp', 'tcp_dst': 80}), 'tcp_dst needs ip_proto tcp'),
                           (dict(drop, match={'eth_type': 'arp', 'ipv4_dst': 'host2'}), 'IPv4 fields need eth_type ipv4')]:
            with self.assertRaisesRegex(ValueError, text):
                server.compile_add({'summary': 'x x x', 'flows': [flow], 'tests': []})
        with self.assertRaisesRegex(ValueError, 'same switch, priority and match'):
            server.compile_add({'summary': 'twice', 'flows': [drop, drop], 'tests': []})
        with self.assertRaisesRegex(ValueError, 'not an owned rule group'):
            server.compile_add({'summary': 'x x x', 'flows': [drop], 'tests': [], 'replaces': ['b2-nope']})

    def test_drop_rules_replace_an_owned_allow_they_contradict(self):
        allow = FlowProposalServer(TWO, {}).compile_add(allow_args())
        owned = {allow['flow_id']: {'action': 'allow', 'src': 'host1', 'dst': 'host2',
                                    'entries': [dict(e, actions=e['actions']) for e in allow['flows']]}}
        out = FlowProposalServer(TWO, owned).compile_add(block_args('host1', 'host2'))
        self.assertEqual(out['removes'], [allow['flow_id']])
        unrelated = FlowProposalServer(TWO, owned).compile_add(
            {'summary': 'no web from host1', 'flows': [{'switch': 'ovs1', 'match': {'in_port': 'eno4', 'tcp_dst': 80}, 'action': 'drop'}], 'tests': []})
        self.assertEqual(unrelated['removes'], [])

    def test_native_parser_rejects_duplicate_fields(self):
        choice = {'model': 'fixture', 'choices': [{'message': {'tool_calls': [{
            'type': 'function', 'function': {'name': 'propose_flow_add', 'arguments': '{"src":"host1","src":"host2"}'},
        }]}}]}
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            parse_choice(choice, FlowProposalServer(NSOT, {}).list_tools())

    def test_native_parser_keeps_clarification_as_no_call(self):
        choice = {'model': 'fixture', 'choices': [{'message': {'content': 'Which host?'}}]}
        result = parse_choice(choice, FlowProposalServer(NSOT, {}).list_tools())
        self.assertIsNone(result['tool'])
        self.assertIsNone(result['arguments'])

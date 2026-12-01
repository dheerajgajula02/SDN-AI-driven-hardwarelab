"""The intent runner's order of steps: no hardware write unless the pipeline passed this exact change."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sdn_analyst.flow_mcp import FlowProposalServer
from sdn_analyst.walker_view import truth_from_snapshot
from tools.intent_change import Runner, endpoint_ids

NSOT = {
    'management': {'subnet': '10.200.0.0/24'},
    'router': {'lan_ip': '192.168.100.1/24'},
    'hosts': {'host1': {'ip': '192.168.100.103', 'mac': 'bc:24:11:66:fc:9f', 'attachment': {'switch': 'ovs1', 'interface': 'eno4'}},
              'host2': {'ip': '192.168.100.104', 'mac': 'bc:24:11:25:ce:c1', 'attachment': {'switch': 'ovs2', 'interface': 'enp5s0f0'}}},
    'protected_flows': {'management': {'subnet': '10.200.0.0/24', 'tcp_ports': [22, 6653, 8080]},
                        'dns': {'protocols': ['udp', 'tcp'], 'ports': [53]}, 'dhcp': {'protocol': 'udp', 'ports': [67, 68]}},
    'switches': {'ovs1': {'dpid': '000000000000001f', 'driver': 'ovs', 'openflow_ports': {'eno4': 4}},
                 'ovs2': {'dpid': '0000000000000020', 'driver': 'ovs', 'openflow_ports': {'enp5s0f0': 1}}},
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

BLOCK = {'name': 'propose_flow_add', 'arguments': block_args('host1', 'host2')}
TO_GATEWAY = {'name': 'propose_flow_add', 'arguments': block_args('host1', 'gateway')}
# Installed on the real OVS1 by the gateway app and the DHCP app, as the production Ryu reports them.
GATEWAY_PUNT = {'table_id': 0, 'priority': 80, 'cookie': 0x444A475700000002, 'actions': ['OUTPUT:CONTROLLER'],
                'match': {'dl_type': 2048, 'nw_dst': '192.168.100.1', 'nw_proto': 1}}
DHCP_PUNT = {'table_id': 0, 'priority': 50, 'cookie': 0x40, 'actions': ['OUTPUT:CONTROLLER'],
             'match': {'dl_type': 2048, 'nw_proto': 17, 'tp_src': 68, 'tp_dst': 67}}
ARP_PUNT = {'table_id': 0, 'priority': 80, 'cookie': 0x444A475700000003, 'actions': ['OUTPUT:CONTROLLER'], 'match': {'dl_type': 2054}}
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


class FakeNetwork:
    """The pipeline API and the controller's Ryu REST, as the runner sees them."""

    def __init__(self, passed=True, tamper=False):
        self.passed, self.tamper = passed, tamper
        self.tables = {31: [dict(GATEWAY_PUNT), dict(DHCP_PUNT), dict(ARP_PUNT)], 32: [dict(GATEWAY_PUNT), dict(ARP_PUNT)]}
        self.writes = []
        self.candidates = []

    def __call__(self, method, url, body=None, timeout=20):
        if url.endswith('/api/v1/validate'):
            self.candidates.append(copy.deepcopy(body))
            tested = dict(body, name='something else') if self.tamper else body
            return {'passed': self.passed, 'verdict': 'PASS' if self.passed else 'FAIL', 'build': 42,
                    'summary': '12 checks, %d failed' % (0 if self.passed else 1),
                    'links': {'build': 'https://jenkins.example/42/'},
                    'identity': {'candidate_sha256': hashlib.sha256(json.dumps(tested, sort_keys=True).encode()).hexdigest(),
                                 'nsot_sha256': self.nsot_sha}}
        path = url.split(':8080', 1)[1]
        if path == '/stats/switches':
            return list(self.tables)
        if path.startswith('/stats/flow/'):
            dpid = int(path.rsplit('/', 1)[1])
            return {str(dpid): copy.deepcopy(self.tables[dpid])}
        self.writes.append((path, body))
        if path == '/stats/flowentry/add':
            # Like the production Ryu: the read-back uses OpenFlow 1.0 match names.
            legacy = {'eth_type': 'dl_type', 'ipv4_src': 'nw_src', 'ipv4_dst': 'nw_dst', 'ip_proto': 'nw_proto'}
            self.tables[body['dpid']].append(dict(body, match={legacy.get(k, k): v for k, v in body['match'].items()},
                                                  actions=['%s:%s' % (a['type'], a['port']) for a in body.get('actions', [])]))
        elif path == '/stats/flowentry/delete_strict':
            legacy = {'eth_type': 'dl_type', 'ipv4_src': 'nw_src', 'ipv4_dst': 'nw_dst', 'ip_proto': 'nw_proto'}
            match = {legacy.get(k, k): v for k, v in body['match'].items()}
            self.tables[body['dpid']] = [f for f in self.tables[body['dpid']] if
                                         (f['cookie'], f['priority'], f['match']) != (body['cookie'], body['priority'], match)]
        return None


def walker_snapshot(net, clients=None, ports=None, connected=None):
    """What Walker's collect_network_state + build_snapshot return, built from the fake network."""
    names = {31: 'ovs1', 32: 'ovs2'}
    connected = list(net.tables) if connected is None else connected
    ports = ports or [{'switch': 'ovs1', 'port': 4, 'interface': 'eno4', 'state': 'UP'},
                      {'switch': 'ovs1', 'port': 3, 'interface': 'eno3', 'state': 'UP'},
                      {'switch': 'ovs2', 'port': 1, 'interface': 'enp5s0f0', 'state': 'UP'},
                      {'switch': 'ovs2', 'port': 3, 'interface': 'eno3', 'state': 'UP'}]
    links = [{'standby': False, 'a': {'switch': 'ovs1', 'interface': 'eno3', 'state': 'UP'},
              'b': {'switch': 'ovs2', 'interface': 'eno3', 'state': 'UP'}}]
    clients = [{'mac': 'bc:24:11:66:fc:9f', 'ip': '192.168.100.103', 'switch': 'ovs1', 'port': 4},
               {'mac': 'bc:24:11:25:ce:c1', 'ip': '192.168.100.104', 'switch': 'ovs2', 'port': 1}] if clients is None else clients
    snap = {'collected_at': '2026-11-30T03:30:00', 'switches': [{'name': n, 'in_nsot': True, 'connected': d in connected}
                                                                for d, n in names.items()],
            'ports': ports, 'links': links, 'router': {'ip': '192.168.100.1/24', 'mac': 'aa', 'switch': 'arista2', 'interface': 'Ethernet18'},
            'known_cookies': {'0': 'table_miss', '64': 'dhcp_intercept', '65': 'dhcp_reply'},
            'flows': {names[d]: [{'table': f.get('table_id', 0), 'priority': f['priority'], 'cookie': f['cookie'],
                                  'owner': {0: 'table_miss', 64: 'dhcp_intercept', 65: 'dhcp_reply'}.get(f['cookie'], 'unknown owner'),
                                  'match': f['match'], 'actions': f.get('actions', []), 'drop': not f.get('actions'),
                                  'packets': 0} for f in net.tables[d]] for d in connected},
            'dhcp': {'available': True, 'clients': clients}, 'collection_errors': []}
    return truth_from_snapshot(snap, {'connected_dpids': connected}, NSOT), snap


class Stubbed(Runner):
    """Replaces only the model; the MCP compiler is the real one. Clicks Apply right away unless told not to."""

    call = BLOCK
    auto_apply = True

    def run(self):
        record = super().run()
        if self.auto_apply and record['outcome'] == 'awaiting_approval':
            self.waited = record
            return self.apply(record['id'])
        return record

    def choose(self, run_dir, inventory, labels, nsot_path, registry_path, live=None):
        self.live_seen = live
        ai = {'model': 'test', 'resolved_model': 'test', 'tool': self.call and self.call['name'],
              'arguments': self.call and self.call['arguments'], 'text': None if self.call else 'Which direction?'}
        if not self.call:
            return ai, None, None
        registry = json.loads(Path(registry_path).read_text())
        nsot = json.loads(Path(nsot_path).read_text())
        call = dict(self.call, arguments=endpoint_ids(self.call['arguments'], nsot))  # as the real choose() does
        return ai, call, FlowProposalServer(nsot, registry).call_tool(call)


class IntentRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        raw = json.dumps(NSOT).encode()
        (root / 'nsot.json').write_bytes(raw)
        self.nsot_sha = hashlib.sha256(raw).hexdigest()
        self.args = argparse.Namespace(request='Block host1 from pinging host2.', no_prod=False, model=None,
                                       settings='unused', nsot=str(root / 'nsot.json'), data=str(root / 'b2'),
                                       gate='http://gate/api/v1/validate', ryu='http://10.200.0.70:8080')

    def tearDown(self):
        self.tmp.cleanup()

    def runner(self, network, call=BLOCK, **snapshot):
        network.nsot_sha = self.nsot_sha
        runner = Stubbed(self.args, http=network, sleep=lambda s: None, collect=lambda: walker_snapshot(network, **snapshot))
        runner.call = call
        return runner

    def history(self):
        return [json.loads(line) for line in (Path(self.args.data) / 'history.jsonl').read_text().splitlines()]

    def test_add_then_undo_both_go_through_the_pipeline(self):
        net = FakeNetwork()
        added = self.runner(net).run()
        self.assertEqual(added['outcome'], 'installed', added['message'])
        self.assertEqual(net.writes[0][0], '/stats/flowentry/add')
        rule = net.writes[0][1]
        self.assertEqual((rule['dpid'], rule['match']['in_port'], rule['match']['ipv4_dst'], rule['actions']),
                         (31, 4, '192.168.100.104', []))
        self.assertEqual(net.candidates[0]['tests'], [{'from': 'host1', 'to': '192.168.100.1', 'expect': 'reachable'},
                                                      {'from': 'host2', 'to': '192.168.100.1', 'expect': 'reachable'},
                                                      {'from': 'host1', 'to': '192.168.100.104', 'expect': 'unreachable'}])
        self.assertEqual(added['undo'], 'Remove the block from host1 to host2')
        active = json.loads((Path(self.args.data) / 'active-flows.json').read_text())
        self.assertEqual(list(active), [added['change']['flow_id']])

        self.args.request = 'Remove the block from host1 to host2.'
        undo = {'name': 'propose_flow_remove', 'arguments': {'flow_id': added['change']['flow_id']}}
        removed = self.runner(net, undo).run()
        self.assertEqual(removed['outcome'], 'removed', removed['message'])
        self.assertEqual(net.candidates[1]['existing'], [rule])
        self.assertEqual(net.candidates[1]['remove'][0]['cookie'], rule['cookie'])
        self.assertEqual(net.writes[-1][0], '/stats/flowentry/delete_strict')
        self.assertEqual([f['cookie'] for f in net.tables[31]], [GATEWAY_PUNT['cookie'], DHCP_PUNT['cookie'], ARP_PUNT['cookie']])
        self.assertEqual(json.loads((Path(self.args.data) / 'active-flows.json').read_text()), {})
        self.assertEqual([h['outcome'] for h in self.history()], ['awaiting_approval', 'installed', 'awaiting_approval', 'removed'])

    def test_nothing_reaches_the_switches_until_apply(self):
        net = FakeNetwork()
        runner = self.runner(net)
        runner.auto_apply = False
        waiting = runner.run()
        self.assertEqual(waiting['outcome'], 'awaiting_approval', waiting['message'])
        self.assertEqual(net.writes, [])
        pending = json.loads((Path(self.args.data) / 'pending.json').read_text())
        self.assertEqual((pending['id'], pending['build'], len(pending['flows'])), (waiting['id'], 42, 1))
        self.args.requested_by = 'sdn (web)'
        applied = self.runner(net).apply(waiting['id'])
        self.assertEqual(applied['outcome'], 'installed', applied['message'])
        self.assertEqual((applied['approval_of'], applied['approved_by'], applied['request']), (waiting['id'], 'sdn (web)', self.args.request))
        self.assertEqual(applied['pipeline']['build'], 42)  # the card keeps the whole chain
        self.assertEqual([w[0] for w in net.writes], ['/stats/flowentry/add'])
        self.assertFalse((Path(self.args.data) / 'pending.json').exists())
        again = self.runner(net).apply(waiting['id'])  # a second click does nothing
        self.assertEqual(again['outcome'], 'error')
        self.assertEqual(len(net.writes), 1)

    def test_expired_or_stale_changes_are_not_written(self):
        net = FakeNetwork()
        runner = self.runner(net)
        runner.auto_apply = False
        waiting = runner.run()
        path = Path(self.args.data) / 'pending.json'
        pending = json.loads(path.read_text())
        path.write_text(json.dumps(dict(pending, expires_at='2000-01-01T00:00:00Z')))
        self.assertEqual(self.runner(net).apply(waiting['id'])['outcome'], 'expired')
        self.assertEqual((net.writes, path.exists()), ([], False))
        # the B2 rules on the switches change between the pipeline and Apply (someone else adds one)
        runner = self.runner(net)
        runner.auto_apply = False
        waiting = runner.run()
        other = dict(net.candidates[-1]['flows'][0], cookie=(0x4149 << 48) | 0xabc, priority=301)
        net.tables[31].append(dict(other, actions=[]))
        stale = self.runner(net).apply(waiting['id'])
        self.assertEqual(stale['outcome'], 'stale', stale['message'])
        self.assertEqual(net.writes, [])
        self.assertEqual([h['outcome'] for h in self.history() if h.get('kind') == 'approval'], ['expired', 'stale'])

    def test_a_newer_change_replaces_the_one_waiting(self):
        net = FakeNetwork()
        first = self.runner(net)
        first.auto_apply = False
        one = first.run()
        second = self.runner(net, TO_GATEWAY)
        second.auto_apply = False
        self.args.request = 'Block host1 from pinging the gateway.'
        (Path(self.args.data) / 'settings.json').write_text(json.dumps({'rules_off': ['conflicts']}))
        two = second.run()
        self.assertEqual(two['outcome'], 'awaiting_approval', two['message'])
        self.assertEqual(self.runner(net).apply(one['id'])['outcome'], 'error')  # replaced: no longer waiting
        superseded = [h for h in self.history() if h.get('kind') == 'approval']
        self.assertEqual((superseded[0]['outcome'], superseded[0]['of']), ('superseded', one['id']))
        self.assertEqual(net.writes, [])

    def test_failed_pipeline_never_touches_hardware(self):
        net = FakeNetwork(passed=False)
        result = self.runner(net).run()
        self.assertEqual(result['outcome'], 'blocked')
        self.assertEqual(net.writes, [])
        self.assertEqual(result['pipeline']['jenkins_url'], 'https://jenkins.example/42/')

    def test_report_for_another_change_is_refused(self):
        net = FakeNetwork(tamper=True)
        result = self.runner(net).run()
        self.assertEqual(result['outcome'], 'error')
        self.assertIn('different change', result['message'])
        self.assertEqual(net.writes, [])

    def test_no_prod_stops_after_the_pipeline(self):
        self.args.no_prod = True
        net = FakeNetwork()
        self.assertEqual(self.runner(net).run()['outcome'], 'tested_only')
        self.assertEqual(net.writes, [])

    def test_no_tool_call_means_no_change(self):
        net = FakeNetwork()
        result = self.runner(net, call=None).run()
        self.assertEqual(result['outcome'], 'no_change')
        self.assertEqual((net.candidates, net.writes), ([], []))
        self.assertEqual(self.history()[0]['outcome'], 'no_change')

    def test_read_back_needs_the_same_match(self):
        from tools.intent_change import read_back
        rule = {'cookie': 7, 'priority': 300, 'table_id': 0, 'match': {'in_port': 4, 'eth_type': 2048, 'ipv4_dst': '1.2.3.4'}}
        legacy = {'cookie': 7, 'priority': 300, 'table_id': 0, 'match': {'in_port': 4, 'dl_type': 2048, 'nw_dst': '1.2.3.4'}}
        self.assertEqual(len(read_back([legacy], rule)), 1)
        self.assertEqual(read_back([dict(legacy, match={'in_port': 4, 'dl_type': 2048, 'nw_dst': '9.9.9.9'})], rule), [])

    def test_conflict_with_an_installed_rule_is_rejected_before_the_pipeline(self):
        self.args.request = 'Block host1 from pinging the gateway.'
        net = FakeNetwork()
        result = self.runner(net, TO_GATEWAY).run()
        self.assertEqual(result['outcome'], 'rejected', result['message'])
        self.assertEqual((net.candidates, net.writes), ([], []))
        checks = {c['check']: c for c in result['policy']['checks']}
        self.assertFalse(checks['conflicts']['ok'])
        self.assertIn('gateway app', checks['conflicts']['detail'])
        self.assertTrue(checks['nsot']['ok'] and checks['known']['ok'] and checks['protected']['ok'])

    def test_human_override_skips_only_the_conflict_check(self):
        Path(self.args.data).mkdir(parents=True)
        (Path(self.args.data) / 'settings.json').write_text('{"allow_conflicts": true}')
        self.args.no_prod = True
        self.args.request = 'Block host1 from pinging the gateway.'
        net = FakeNetwork()
        result = self.runner(net, TO_GATEWAY).run()
        self.assertEqual(result['outcome'], 'tested_only', result['message'])
        self.assertEqual(len(net.candidates), 1)  # the pipeline still runs
        checks = {c['check']: c for c in result['policy']['checks']}
        self.assertTrue(checks['conflicts']['skipped'])
        self.assertTrue(result['policy']['allow_conflicts'])

    def test_override_does_not_let_unknown_hosts_through(self):
        Path(self.args.data).mkdir(parents=True)
        (Path(self.args.data) / 'settings.json').write_text('{"allow_conflicts": true}')
        net = FakeNetwork()
        call = {'name': 'propose_flow_add', 'arguments': block_args('host9', 'host2')}
        result = self.runner(net, call).run()
        self.assertEqual(result['outcome'], 'rejected')
        self.assertIn('Rule 1: no unknown hosts or devices', result['message'])
        known = [c for c in result['policy']['checks'] if c['check'] == 'known'][0]
        self.assertIn("unknown host 'host9'", known['detail'])
        self.assertEqual((net.candidates, net.writes), ([], []))

    def test_with_every_rule_off_nothing_is_rejected_by_a_rule(self):
        Path(self.args.data).mkdir(parents=True)
        (Path(self.args.data) / 'settings.json').write_text(json.dumps({'rules_off': ['intent', 'nsot', 'known', 'conflicts', 'protected', 'bogus']}))
        self.args.no_prod = True
        self.args.request = 'allow host1 to ping the gateway'  # a block for an allow request, and it conflicts
        net = FakeNetwork()
        result = self.runner(net, TO_GATEWAY).run()
        self.assertEqual(result['outcome'], 'tested_only', result['message'])
        self.assertEqual(len(net.candidates), 1)  # it reached the pipeline
        self.assertEqual(result['policy']['rules_off'], ['conflicts', 'intent', 'known', 'nsot', 'protected'])
        self.assertTrue(all(c['skipped'] for c in result['policy']['checks']))
        # the same request with every rule on is rejected by two of them
        (Path(self.args.data) / 'settings.json').write_text('{}')
        again = self.runner(FakeNetwork(), TO_GATEWAY).run()
        self.assertEqual(again['outcome'], 'rejected')
        self.assertEqual({c['check'] for c in again['policy']['checks'] if c['ok'] is False}, {'intent', 'conflicts'})

    def test_nsot_check_off_still_stops_when_there_is_no_rule_to_send(self):
        Path(self.args.data).mkdir(parents=True)
        (Path(self.args.data) / 'settings.json').write_text(json.dumps({'rules_off': ['nsot', 'known', 'intent']}))
        call = {'name': 'propose_flow_add', 'arguments': block_args('host9', 'host2')}
        net = FakeNetwork()
        result = self.runner(net, call).run()
        self.assertEqual(result['outcome'], 'rejected', result['message'])
        self.assertIn('could not build this change', result['message'])
        self.assertEqual((net.candidates, net.writes), ([], []))

    def test_unreadable_settings_keep_the_conflict_check_on(self):
        Path(self.args.data).mkdir(parents=True)
        (Path(self.args.data) / 'settings.json').write_text('{not json')
        net = FakeNetwork()
        self.assertEqual(self.runner(net, TO_GATEWAY).run()['outcome'], 'rejected')

    def test_running_file_shows_the_step_and_is_removed_at_the_end(self):
        seen = []
        net = FakeNetwork()
        runner = self.runner(net)
        original = runner.progress
        runner.progress = lambda step: (original(step), seen.append(json.loads(runner.running_path.read_text())))
        self.args.requested_by = 'sdn (web)'
        result = runner.run()
        self.assertEqual([s['step'] for s in seen], ['collect', 'ai', 'policy', 'pipeline', 'collect', 'hardware'])  # Apply reads the network again
        self.assertEqual({s['request'] for s in seen}, {'Block host1 from pinging host2.'})
        self.assertFalse(runner.running_path.exists())
        self.assertEqual(result['by'], 'sdn (web)')
        self.assertIn('asked by sdn (web)', net.candidates[0]['requested_by'])

    def test_ai_choice_must_match_the_words_typed(self):
        net = FakeNetwork()
        added = self.runner(net).run()
        self.assertEqual(added['outcome'], 'installed')
        undo = {'name': 'propose_flow_remove', 'arguments': {'flow_id': added['change']['flow_id']}}
        reverse_block = {'name': 'propose_flow_add', 'arguments': block_args('host2', 'host1')}
        for request, call in [('remove the block from host 2 to host 1', undo),  # opposite direction
                              ('allow host 2 to ping host 1', reverse_block),     # a block when asked to allow
                              ('allow host 1 to ping host 2', undo),              # a bare removal when asked to allow
                              ('Block host2 from pinging host1.', undo),          # a removal when asked to block
                              ('Block host2 from pinging host1.', ALLOW)]:        # an allow when asked to block
            self.args.request = request
            result = self.runner(net, call).run()
            self.assertEqual(result['outcome'], 'rejected', (request, result['message']))
            self.assertIn('Matches your request', result['message'])
        self.assertEqual(len(net.candidates), 1)  # only the first, correct request reached the pipeline
        self.args.request = 'remove the block from host 1 to host 2'
        self.assertEqual(self.runner(net, undo).run()['outcome'], 'removed')

    def test_allow_installs_icmp_and_arp_both_ways_and_the_pipeline_tests_the_ping(self):
        net = FakeNetwork()
        self.args.request = 'allow ping between h1 and h2'
        result = self.runner(net, ALLOW).run()
        self.assertEqual(result['outcome'], 'installed', result['message'])
        added = [body for path, body in net.writes if path == '/stats/flowentry/add']
        self.assertEqual(len(added), 8)
        self.assertEqual({(b['dpid'], b['match']['eth_type']) for b in added}, {(31, 2048), (31, 2054), (32, 2048), (32, 2054)})
        tests = net.candidates[0]['tests']
        self.assertIn({'from': 'host1', 'to': '192.168.100.104', 'expect': 'reachable'}, tests)
        self.assertIn({'from': 'host2', 'to': '192.168.100.103', 'expect': 'reachable'}, tests)
        checks = {c['check']: c for c in result['policy']['checks']}
        self.assertTrue(checks['conflicts']['ok'], checks['conflicts']['detail'])  # over the gateway app's ARP punt
        self.assertTrue(all(c['ok'] for c in result['hardware']['checks']))
        self.assertIn(result['undo'], ('Remove the allow between host1 and host2', 'Remove the allow between host2 and host1'))
        self.assertIn('8 rules installed on ovs1, ovs2', result['message'])
        active = json.loads((Path(self.args.data) / 'active-flows.json').read_text())
        (fid, rule), = active.items()
        self.assertEqual((rule['kind'], sorted(rule['pair']), len(rule['entries'])), ('allow', ['host1', 'host2'], 8))
        # the same request again: nothing to do; found live even without the runner's own file
        (Path(self.args.data) / 'active-flows.json').unlink()
        self.args.request = 'let host2 ping host1'
        again = self.runner(net, ALLOW).run()
        self.assertEqual(again['outcome'], 'no_change', again['message'])
        self.assertIn('already on the switch', again['message'])
        self.assertEqual(len(net.candidates), 1)

    def test_block_then_allow_then_block_replace_each_other(self):
        net = FakeNetwork()
        self.args.request = 'block ping from h1 to h2'
        block = self.runner(net).run()
        self.assertEqual(block['outcome'], 'installed', block['message'])
        self.args.request = 'allow ping from h1 to h2'
        allow = self.runner(net, ALLOW).run()
        self.assertEqual(allow['outcome'], 'installed', allow['message'])
        self.assertEqual(allow['change']['removes'], [block['change']['flow_id']])
        self.assertIn('and removed ' + block['change']['flow_id'], allow['message'])
        ai_rules = lambda: [f for d in net.tables for f in net.tables[d] if f['cookie'] >> 48 == 0x4149]
        self.assertEqual(len(ai_rules()), 8)
        self.assertTrue(all(f['actions'] for f in ai_rules()))  # the drop is gone
        self.args.request = 'block ping from h1 to h2'
        again = self.runner(net).run()
        self.assertEqual(again['outcome'], 'installed', again['message'])
        self.assertEqual(again['change']['removes'], [allow['change']['flow_id']])
        self.assertEqual([f['actions'] for f in ai_rules()], [[]])  # only the drop is left
        self.assertIn('1 rule installed on ovs1 and read back', again['message'])
        views = again['change']['switch_view']
        self.assertEqual((len(views), views[0]['rule'].endswith('DROP')), (9, True))
        self.assertTrue(all('out ' in v['rule'] for v in views[1:]))  # the removed allow rules, as they were
        self.assertTrue({c['check']: c for c in again['policy']['checks']}['conflicts']['ok'])
        active = json.loads((Path(self.args.data) / 'active-flows.json').read_text())
        self.assertEqual([r['kind'] for r in active.values()], ['block'])
        self.assertEqual(len(net.candidates), 3)

    def test_an_allow_is_removed_as_one_rule(self):
        net = FakeNetwork()
        self.args.request = 'allow ping between h1 and h2'
        allow = self.runner(net, ALLOW).run()
        self.args.request = 'Remove the allow between host1 and host2'
        removed = self.runner(net, {'name': 'propose_flow_remove', 'arguments': {'flow_id': allow['change']['flow_id']}}).run()
        self.assertEqual(removed['outcome'], 'removed', removed['message'])
        self.assertEqual(len(net.candidates[1]['remove']), 8)
        self.assertEqual([f for d in net.tables for f in net.tables[d] if f['cookie'] >> 48 == 0x4149], [])
        self.assertEqual(json.loads((Path(self.args.data) / 'active-flows.json').read_text()), {})

    def test_ip_addresses_from_the_ai_become_host_ids(self):
        from tools.intent_change import ai_inventory, endpoint_ids
        self.assertEqual(ai_inventory(NSOT), {'hosts': {'host1': '192.168.100.103', 'host2': '192.168.100.104'},
                                              'gateway': 'gateway', 'gateway_ip': '192.168.100.1'})
        self.assertEqual(endpoint_ids({'src': '192.168.100.104', 'dst': '192.168.100.1', 'protocol': 'icmp'}, NSOT),
                         {'src': 'host2', 'dst': 'gateway', 'protocol': 'icmp'})
        self.assertEqual(endpoint_ids({'src': '10.0.0.9', 'dst': 'host1'}, NSOT), {'src': '10.0.0.9', 'dst': 'host1'})
        self.args.request = 'block 192.168.100.104 from pinging 192.168.100.103'
        self.args.no_prod = True
        call = {'name': 'propose_flow_add', 'arguments': block_args('192.168.100.104', '192.168.100.103')}
        result = self.runner(FakeNetwork(), call).run()
        self.assertEqual(result['outcome'], 'tested_only', result['message'])
        self.assertEqual((result['change']['intent']['src'], result['change']['intent']['dst']), ('host2', 'host1'))

    def test_a_host_an_owned_block_keeps_off_the_gateway_is_expected_unreachable_there(self):
        net = FakeNetwork()
        Path(self.args.data).mkdir(parents=True, exist_ok=True)
        (Path(self.args.data) / 'settings.json').write_text(json.dumps({'rules_off': ['conflicts']}))  # it overrides the gateway app
        self.args.request = 'Block host1 from pinging the gateway.'
        self.args.no_prod = False
        self.runner(net, {'name': 'propose_flow_add', 'arguments': block_args('host1', 'gateway')}).run()
        self.args.request = 'Block host2 from pinging host1.'
        self.runner(net, {'name': 'propose_flow_add', 'arguments': block_args('host2', 'host1')}).run()
        tests = {(t['from'], t['to']): t['expect'] for t in net.candidates[-1]['tests']}
        self.assertEqual(tests[('host1', '192.168.100.1')], 'unreachable')
        self.assertEqual(tests[('host2', '192.168.100.1')], 'reachable')

    def test_hosts_and_their_location_come_from_walkers_snapshot(self):
        net = FakeNetwork()
        # The DHCP app saw host1 on ovs1 port 5 (the NSOT file still says port 4): the rule follows the live location.
        moved = [{'mac': 'bc:24:11:66:fc:9f', 'ip': '192.168.100.103', 'switch': 'ovs1', 'port': 5},
                 {'mac': 'bc:24:11:25:ce:c1', 'ip': '192.168.100.104', 'switch': 'ovs2', 'port': 1},
                 {'mac': 'de:ad:be:ef:00:01', 'ip': '192.168.100.120', 'switch': 'ovs2', 'port': 1}]
        ports = [{'switch': 'ovs1', 'port': 4, 'interface': 'eno4'}, {'switch': 'ovs1', 'port': 5, 'interface': 'eno5'},
                 {'switch': 'ovs2', 'port': 1, 'interface': 'enp5s0f0'}]
        call = copy.deepcopy(BLOCK)  # the AI writes the port where Walker sees host1 now
        call['arguments']['flows'][0]['match']['in_port'] = 'eno5'
        result = self.runner(net, call, clients=moved, ports=ports).run()
        self.assertEqual(result['outcome'], 'installed', result['message'])
        self.assertEqual(net.writes[0][1]['match']['in_port'], 5)
        wrong = self.runner(FakeNetwork(), BLOCK, clients=moved, ports=ports).run()  # the old port: refused
        self.assertEqual(wrong['outcome'], 'rejected')
        self.assertIn('host1 enters ovs1 on port 5', wrong['message'] + json.dumps(wrong['policy']))
        self.assertEqual(result['truth']['source'], "Walker's live snapshot")
        self.assertEqual(sorted(result['truth']['hosts']), ['host-192-168-100-120', 'host1', 'host2'])
        self.assertEqual(result['truth']['hosts']['host1'], {'ip': '192.168.100.103', 'switch': 'ovs1', 'port': 5})
        # the pipeline only knows NSOT hosts, so the unnamed DHCP client is not given to it as a test source
        self.assertEqual([t['from'] for t in net.candidates[0]['tests']], ['host1', 'host2', 'host1'])
        nsot_check = [c for c in result['policy']['checks'] if c['check'] == 'nsot'][0]
        self.assertEqual(nsot_check['title'], "Validated against Walker's live snapshot")

    def test_a_host_walker_does_not_see_is_unknown(self):
        net = FakeNetwork()
        only_host2 = [{'mac': 'bc:24:11:25:ce:c1', 'ip': '192.168.100.104', 'switch': 'ovs2', 'port': 1}]
        result = self.runner(net, clients=only_host2).run()
        self.assertEqual(result['outcome'], 'rejected', result['message'])
        known = [c for c in result['policy']['checks'] if c['check'] == 'known'][0]
        self.assertIn("unknown host 'host1': it is not in Walker's live snapshot", known['detail'])
        self.assertEqual((net.candidates, net.writes), ([], []))

    def test_disconnected_switch_in_walkers_snapshot_is_refused(self):
        net = FakeNetwork()
        result = self.runner(net, connected=[32]).run()
        self.assertEqual(result['outcome'], 'rejected', result['message'])
        self.assertIn('ovs1 is not connected', [c for c in result['policy']['checks'] if c['check'] == 'known'][0]['detail'])

    def test_the_ai_gets_walkers_whole_snapshot(self):
        from sdn_analyst.flow_intent import FlowIntentClient
        net = FakeNetwork()
        runner = self.runner(net)
        self.args.no_prod = True
        runner.run()
        _, snapshot = walker_snapshot(net)
        live = runner.live_seen
        self.assertEqual(set(live), set(snapshot))  # every part of his snapshot
        self.assertEqual(live['dhcp'], snapshot['dhcp'])
        punt = [f for f in live['flows']['ovs1'] if f['cookie'] == GATEWAY_PUNT['cookie']][0]
        self.assertEqual((punt['owner'], punt['cookie_hex']), ('gateway app', '0x444a475700000002'))
        self.assertNotIn('cookie_hex', snapshot['flows']['ovs1'][0])  # his copy is not changed
        sent = {}
        client = FlowIntentClient.__new__(FlowIntentClient)
        client.request_tool_choice = lambda payload, *a: sent.update(payload)
        client.propose('block ping from h1 to h2', {'hosts': {}}, {}, [], 'm', None, live)
        context = json.loads(sent['messages'][1]['content'])
        self.assertEqual(context['live_network'], json.loads(json.dumps(live)))
        self.assertIn('live_network', sent['messages'][0]['content'])

    def test_existing_policies_are_tracked_live_from_walkers_snapshot(self):
        net = FakeNetwork()
        added = self.runner(net).run()
        fid = added['change']['flow_id']
        # Someone deletes the runner's file: the block on the switch is still found, with the same flow ID.
        (Path(self.args.data) / 'active-flows.json').unlink()
        self.args.request = 'block ping from h1 to h2'
        again = self.runner(net).run()
        self.assertEqual(again['outcome'], 'no_change', again['message'])
        self.assertIn(fid, json.loads((Path(self.args.data) / 'active-flows.json').read_text()))
        # The rule disappears from the switch (removed by hand): the stale record is dropped at the next run.
        net.tables[31] = [f for f in net.tables[31] if f['cookie'] >> 48 != 0x4149]
        self.args.request = 'remove the block from h1 to h2'
        undo = {'name': 'propose_flow_remove', 'arguments': {'flow_id': fid}}
        result = self.runner(net, undo).run()
        self.assertEqual(result['outcome'], 'rejected', result['message'])
        self.assertIn('unknown rule', [c for c in result['policy']['checks'] if c['check'] == 'known'][0]['detail'])
        self.assertEqual(json.loads((Path(self.args.data) / 'active-flows.json').read_text()), {})

    def test_live_blocks_rebuilds_the_flow_id_and_intent(self):
        from tools.intent_change import live_blocks
        net = FakeNetwork()
        self.runner(net).run()
        truth, _ = walker_snapshot(net)
        owned = live_blocks(truth, {})
        (fid, rule), = owned.items()
        self.assertTrue(fid.startswith('b2-') and not fid.startswith('b2-cookie-'))
        self.assertEqual(rule['intent'], {'src': 'host1', 'dst': 'host2', 'action': 'block'})
        self.assertEqual(rule['undo'], 'Remove the block from host1 to host2')
        self.assertEqual(rule['entry']['match']['ipv4_src'], '192.168.100.103')

    def test_walker_collector_failure_changes_nothing(self):
        net = FakeNetwork()
        runner = self.runner(net)
        runner.collect = lambda: (_ for _ in ()).throw(RuntimeError('controller REST unreachable'))
        result = runner.run()
        self.assertEqual(result['outcome'], 'error')
        self.assertIn("Walker's analyst could not read the network", result['message'])
        self.assertEqual((net.candidates, net.writes, result['ai']), ([], [], None))

    def test_same_rule_twice_is_not_reinstalled(self):
        net = FakeNetwork()
        self.runner(net).run()
        again = self.runner(net).run()
        self.assertEqual(again['outcome'], 'no_change')
        self.assertEqual(len(net.candidates), 1)


class RetryTests(unittest.TestCase):
    """The real choose() with the real MCP server; only the model's answers are scripted."""

    def choose(self, request, answers, active=None):
        net = FakeNetwork()
        truth, _ = walker_snapshot(net)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'truth.json').write_text(json.dumps(truth))
            labels = {fid: rule['intent'] for fid, rule in (active or {}).items()}
            (root / 'owned.json').write_text(json.dumps({fid: {'kind': rule['intent']['action'], 'pair': [rule['intent']['src'], rule['intent']['dst']],
                                                               'cookie': rule['entry']['cookie'], 'entries': [rule['entry']]}
                                                         for fid, rule in (active or {}).items()}))
            args = argparse.Namespace(request=request, model=None, settings='unused', data=tmp)
            runner = Runner(args, collect=lambda: None)
            seen = []

            def ask(client, models, inventory, labels_, tools, previous, live=None):
                seen.append(previous)
                tool, arguments, text = answers.pop(0)
                return {'model': 'test-model', 'answer': {'tool': tool, 'arguments': arguments, 'text': text}}, 'test', []
            runner.ask = ask
            with patch('tools.intent_change.settings', return_value={}), \
                    patch('tools.intent_change.model_order', return_value=[('primary', 'test')]), \
                    patch('tools.intent_change.FlowIntentClient'):
                ai, call, receipt = runner.choose(root, {}, labels, root / 'truth.json', root / 'owned.json')
        return ai, call, receipt, seen

    def test_a_pick_the_checks_reject_gets_one_more_try_with_the_reason(self):
        ai, call, receipt, seen = self.choose('block ping from h1 to h2', [
            ('propose_flow_remove', {'flow_id': 'nonexistent'}, None),
            ('propose_flow_add', BLOCK['arguments'], None)])
        self.assertEqual(call, BLOCK)
        self.assertFalse(receipt['isError'])
        self.assertIsNone(seen[0])
        self.assertIn('does not ask to remove', seen[1]['not_accepted_because'])
        self.assertIn('MCP server refused it', seen[1]['not_accepted_because'])
        self.assertEqual([a['not_accepted'] is None for a in ai['attempts']], [False, True])

    def test_words_instead_of_a_plain_block_get_one_more_try(self):
        ai, call, _, seen = self.choose('block ping from h1 to h2', [
            (None, None, 'Which direction?'), ('propose_flow_add', BLOCK['arguments'], None)])
        self.assertEqual(call, BLOCK)
        self.assertIn('block ICMP from host1 to host2', seen[1]['not_accepted_because'])

    def test_words_are_kept_for_a_question(self):
        ai, call, _, seen = self.choose('can h1 ping h2 right now?', [(None, None, 'No: nothing forwards it.')])
        self.assertIsNone(call)
        self.assertEqual(len(ai['attempts']), 1)

    def test_words_for_an_allow_are_accepted(self):
        # "already forwarded" is a valid answer now that the AI writes allow rules itself: no second ask
        ai, call, _, seen = self.choose('allow h2 to ping h1', [(None, None, 'Ping host2 -> host1 is already forwarded.')])
        self.assertIsNone(call)
        self.assertEqual(len(ai['attempts']), 1)

    def test_the_remove_tool_is_only_offered_when_something_can_be_removed(self):
        offered = []
        def spy(runner, client, models, inventory, labels, tools, previous, live=None):
            offered.append(sorted(t['name'] for t in tools))
            return {'model': 'm', 'answer': {'tool': None, 'arguments': None, 'text': 'ok'}}, 'test', []
        with patch.object(Runner, 'ask', spy):
            self.choose_plain('can h1 ping h2?', {})
        self.assertEqual(offered, [['propose_flow_add']])

    def test_the_second_ask_says_how_the_checks_read_the_request(self):
        ai, call, _, seen = self.choose('allow h2 to ping h1', [
            ('propose_flow_add', block_args('host2', 'host1'), None),
            ('propose_flow_add', allow_args(), None)])
        self.assertEqual(call['name'], 'propose_flow_add')
        self.assertIn('else propose_flow_add with forward rules', seen[1]['how_the_checks_read_the_request'])

    def choose_plain(self, request, active):
        net = FakeNetwork()
        truth, _ = walker_snapshot(net)
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'truth.json').write_text(json.dumps(truth))
            (root / 'owned.json').write_text('{}')
            runner = Runner(argparse.Namespace(request=request, model=None, settings='unused', data=tmp), collect=lambda: None)
            with patch('tools.intent_change.settings', return_value={}), \
                    patch('tools.intent_change.model_order', return_value=[('primary', 'test')]), \
                    patch('tools.intent_change.FlowIntentClient'):
                return runner.choose(root, {}, {}, root / 'truth.json', root / 'owned.json')

    def test_at_most_two_answers(self):
        wrong = ('propose_flow_add', block_args('host2', 'host1'), None)
        ai, call, _, seen = self.choose('block ping from h1 to h2', [wrong, wrong])
        self.assertEqual(len(ai['attempts']), 2)
        self.assertIsNotNone(ai['not_accepted'])  # the policy check then rejects it


if __name__ == '__main__':
    unittest.main()

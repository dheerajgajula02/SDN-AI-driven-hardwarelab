"""Unit tests for the B4 gate's static NSOT validation (no VMs needed)."""
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import sdn_gate  # noqa: E402

# Unit tests use a fixed NSOT fixture; real runs pull the live NSOT from the controller.
sdn_gate.NSOT_PATH = ROOT / 'tests' / 'fixtures' / 'nsot.json'
NSOT = sdn_gate.load_nsot()


def example(name):
    return json.loads((ROOT / 'examples' / (name + '.json')).read_text())


def errors_for(mutate):
    c = example('block-host1-icmp-to-gateway')
    mutate(c)
    return sdn_gate.validate_candidate(c, NSOT)


def test_examples_classified():
    assert sdn_gate.validate_candidate(example('block-host1-icmp-to-gateway'), NSOT) == []
    assert sdn_gate.validate_candidate(example('bad-drop-all-ovs2'), NSOT) == []  # caught by ping tests, not statically
    errs = sdn_gate.validate_candidate(example('reject-management-port'), NSOT)
    assert any('management' in e for e in errs)


def test_unknown_dpid():
    assert any('not an NSOT switch' in e for e in errors_for(lambda c: c['flows'][0].update(dpid=99)))


def test_non_data_port():
    assert any('not a data port' in e for e in errors_for(lambda c: c['flows'][0]['match'].update(in_port=1)))


def test_hp_rules_need_table_100():
    def hp(c):
        c['flows'][0].update(dpid=int(NSOT['switches']['hp1']['dpid'], 16), table_id=0)
        c['flows'][0]['match'].pop('in_port')
    assert any('table 100' in e for e in errors_for(hp))


def test_cookie_namespace():
    assert any('AI namespace' in e for e in errors_for(lambda c: c['flows'][0].update(cookie=0x444A475700000001)))


def test_prerequisites():
    assert any('eth_type' in e for e in errors_for(lambda c: c['flows'][0]['match'].pop('eth_type')))


def test_protected_dhcp_drop():
    def dhcp(c):
        c['flows'][0]['match'] = {'eth_type': 2048, 'ip_proto': 17, 'udp_dst': 67}
    assert any('DHCP/DNS' in e for e in errors_for(dhcp))


def removal_candidate():
    rule = example('block-host1-icmp-to-gateway')['flows'][0]
    target = {k: rule[k] for k in ('dpid', 'table_id', 'priority', 'cookie', 'match')}
    return {'name': 'Undo the host1 block', 'flows': [], 'remove': [dict(target, cookie_mask=(1 << 64) - 1)],
            'existing': [rule], 'tests': []}


def test_removal_of_an_existing_rule_is_valid():
    assert sdn_gate.validate_candidate(removal_candidate(), NSOT) == []


def test_removal_must_name_an_existing_rule():
    c = removal_candidate()
    c['existing'] = []
    assert any('not one of the existing' in e for e in sdn_gate.validate_candidate(c, NSOT))
    c = removal_candidate()
    c['remove'][0]['match'] = dict(c['remove'][0]['match'], ipv4_dst='192.168.100.9')
    assert any('not one of the existing' in e for e in sdn_gate.validate_candidate(c, NSOT))


def test_removal_scope_rules():
    c = removal_candidate()
    c['remove'][0]['cookie_mask'] = 0
    assert any('exact cookie' in e for e in sdn_gate.validate_candidate(c, NSOT))
    c = removal_candidate()
    c['remove'][0]['cookie'] = c['existing'][0]['cookie'] = 0x444A475700000001
    assert any('AI namespace' in e for e in sdn_gate.validate_candidate(c, NSOT))
    c = removal_candidate()
    c['remove'][0]['match'] = c['existing'][0]['match'] = {}
    assert any('naming the rule' in e for e in sdn_gate.validate_candidate(c, NSOT))


def test_candidate_needs_a_change():
    assert any('at least one rule' in e for e in errors_for(lambda c: c.update(flows=[])))


def test_existing_rules_are_checked_too():
    def bad_existing(c):
        c['existing'] = [dict(c['flows'][0], cookie=0x444A475700000001)]
    assert any(e.startswith('existing[0]') for e in errors_for(bad_existing))


def test_default_gateway_test_added():
    tests = sdn_gate.ping_tests({'tests': []}, NSOT)
    assert tests == [{'from': 'host1', 'to': '192.168.100.1', 'expect': 'reachable', 'default': True}]
    # Only the gateway pings run, whatever tests the candidate carries.
    assert sdn_gate.ping_tests(example('block-host1-icmp-to-gateway'), NSOT) == tests


def test_arp_forwarding_between_two_hosts_is_valid():
    def arp(c):
        c['flows'][0]['match'] = {'in_port': c['flows'][0]['match']['in_port'], 'eth_type': 2054,
                                  'arp_spa': '192.168.100.103', 'arp_tpa': '192.168.100.104'}
    assert errors_for(arp) == []


def test_arp_fields_need_the_arp_type_and_stay_off_management():
    assert any('eth_type 2054' in e for e in errors_for(lambda c: c['flows'][0]['match'].update(arp_spa='192.168.100.103')))
    def mgmt(c):
        c['flows'][0]['match'] = {'eth_type': 2054, 'arp_tpa': '10.200.0.70'}
    assert any('management' in e for e in errors_for(mgmt))

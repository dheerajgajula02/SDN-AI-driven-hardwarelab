"""Unit tests for the autopilot detectors and response safety guard.

Uses the live NSOT + collector snapshot as fixtures (present on the controller)
and the analyst's plant_fixture for the injected-threat cases. Run with:

  PYTHONPATH=/opt/sdn/b2-intent:/opt/sdn/autopilot \
  python3 -m unittest -v sdn_autopilot.tests.test_detect
"""
import copy
import json
import os
import unittest

import sdn_autopilot.detect as D
import sdn_autopilot.respond as R

NSOT_PATH = '/etc/sdn/nsot.json'
SNAP_PATH = '/var/lib/sdn/monitoring/raw/latest.json'


def _load():
    return json.load(open(NSOT_PATH)), json.load(open(SNAP_PATH))


@unittest.skipUnless(os.path.exists(NSOT_PATH) and os.path.exists(SNAP_PATH),
                     'live NSOT/snapshot not available')
class DetectTests(unittest.TestCase):
    def setUp(self):
        self.nsot, self.snap = _load()

    def test_live_is_clean_no_false_positives(self):
        self.assertEqual(D.detect_all(self.snap, self.nsot), [])

    def test_hp_vendor_default_drop_not_flagged(self):
        # a cookie-0 drop on protected traffic (the HP baseline) is NOT unauthorized
        snap = copy.deepcopy(self.snap)
        key = str(int(self.nsot['switches']['hp1']['dpid'], 16))
        rec = snap['records'].setdefault('hp1:flow', {'ok': True})
        rec['ok'] = True
        rec['body'] = json.dumps({key: [{'priority': 0, 'cookie': 0, 'table_id': 100,
                                         'actions': [], 'match': {'eth_type': 2048, 'ip_proto': 17, 'udp_dst': 53}}]})
        self.assertEqual([d for d in D.detect_unauthorized_flow(snap, self.nsot)], [])

    def test_injected_link_and_unauthorized(self):
        from sdn_analyst.evidence import plant_fixture
        ev, _ = plant_fixture({'collector': copy.deepcopy(self.snap), 'nsot': self.nsot})
        dets = D.detect_all(ev['collector'], self.nsot)
        threats = {d['threat'] for d in dets}
        self.assertIn('link_failure', threats)
        self.assertIn('unauthorized_flow', threats)
        # the rogue cookie 0x7a69 must be caught
        self.assertTrue(any(d.get('cookie') == 0x7a69 for d in dets if d['threat'] == 'unauthorized_flow'))

    def test_flood_fires_on_rate(self):
        prev = copy.deepcopy(self.snap)
        cur = copy.deepcopy(self.snap)
        cur['finished_at'] = prev['finished_at'] + 2.0
        body = json.loads(cur['records']['ovs1:port']['body'])
        for rows in body.values():
            for r in rows:
                if r.get('port_no') == 2:
                    r['rx_packets'] = (r.get('rx_packets') or 0) + 300000
                    r['rx_bytes'] = (r.get('rx_bytes') or 0) + 300000000
        cur['records']['ovs1:port']['body'] = json.dumps(body)
        flood = D.detect_traffic_flood(cur, self.nsot, prev, D.Config())
        self.assertTrue(any(d['threat'] == 'traffic_flood' for d in flood))

    def test_scan_fires_on_fanout(self):
        snap = copy.deepcopy(self.snap)
        key = str(int(self.nsot['switches']['ovs1']['dpid'], 16))
        rec = snap['records'].get('ovs1:flow', {'ok': True})
        body = json.loads(rec['body']) if rec.get('ok') and rec.get('body') else {key: []}
        rows = body.setdefault(key, [])
        for i in range(20):
            rows.append({'priority': 1, 'cookie': 1, 'table_id': 0, 'actions': [],
                         'match': {'dl_type': 2048, 'nw_proto': 6, 'nw_src': '192.168.100.103', 'tp_dst': 1000 + i}})
        rec['body'] = json.dumps(body)
        rec['ok'] = True
        snap['records']['ovs1:flow'] = rec
        scan = D.detect_port_scan(snap, self.nsot, None, D.Config())
        self.assertTrue(any(d['threat'] == 'port_scan' for d in scan))

    def test_safety_refuses_management_subnet(self):
        cand = {'kind': 'add', 'flows': [{'dpid': int(self.nsot['switches']['ovs1']['dpid'], 16),
                'table_id': 0, 'priority': 400, 'cookie': R.ai_cookie('t'),
                'match': {'eth_type': 2048, 'ipv4_src': '10.200.0.50'}, 'actions': []}], 'remove': []}
        ok, reasons = R.safety_check(cand, self.nsot, self.snap)
        self.assertFalse(ok)
        self.assertTrue(any('management subnet' in r for r in reasons))

    def test_safety_refuses_removing_known_owner(self):
        cand = {'kind': 'remove', 'flows': [], 'remove': [{
            'dpid': int(self.nsot['switches']['ovs1']['dpid'], 16), 'table_id': 0,
            'priority': 50, 'cookie': 0x40, 'match': {}}]}  # 0x40 == DHCP app
        ok, reasons = R.safety_check(cand, self.nsot, self.snap)
        self.assertFalse(ok)
        self.assertTrue(any('known-owner' in r for r in reasons))


if __name__ == '__main__':
    unittest.main()

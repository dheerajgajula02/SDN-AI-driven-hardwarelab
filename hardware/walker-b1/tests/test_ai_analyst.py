"""Offline tests for ai_analyst.py: no controller, no LLM, nothing sent.
Run from ~/walker/b1:  python3 -m unittest discover -s tests -v
"""
import copy
import io
import tempfile
import json
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import ai_analyst as A  # noqa: E402

with open(os.path.join(HERE, "nsot_hardware.json")) as fh:
    NSOT = json.load(fh)
NSOT["router"]["dhcp"] = {"dns_servers": ["8.8.8.8"]}   # the key B1 adds to the NSOT
EXPECTED = A.expected_from_nsot(NSOT)
KNOWN = [n for n in NSOT["switches"]] + ["router", "internet_router", "controller", "dhcp", "network"]
GOOD_LEASE = {"dhcp_server": "192.168.100.1", "gateway": ["192.168.100.1"],
              "dns_servers": ["8.8.8.8"], "server_mac": "00:21:55:e7:58:00"}


def healthy_state():
    """Every NSOT switch connected, every port up, only known rules, one good lease."""
    switches = {}
    for name, sw in NSOT["switches"].items():
        dpid = int(sw["dpid"], 16)
        ports = [{"port_no": n, "rx_packets": 100, "tx_packets": 100, "rx_dropped": 0,
                  "tx_dropped": 0, "rx_errors": 0, "tx_errors": 0} for n in sw["openflow_ports"].values()]
        after = [dict(p, rx_packets=150, tx_packets=150) for p in ports]
        switches[str(dpid)] = {
            "flows": [{"table_id": 0, "priority": 50, "cookie": 64, "match": {"tp_src": 68, "tp_dst": 67},
                       "actions": ["OUTPUT:CONTROLLER"], "packet_count": 4}],
            "ports": ports, "ports_after": after,
            "portdesc": [{"port_no": n, "name": i, "state": 0, "config": 0}
                         for i, n in sw["openflow_ports"].items()],
        }
    return {"collected_at": "2026-11-29T12:00:00", "rate_interval_s": 5,
            "connected_dpids": [int(s["dpid"], 16) for s in NSOT["switches"].values()],
            "switches": switches, "errors": [],
            "dhcp": {"clients": {"5c:26:0a:00:00:01": {"switch": "ovs1", "port": 4, "ip": "192.168.100.10",
                                                       "lease": dict(GOOD_LEASE)}}, "stats": {"requests": 2}}}


def dpid_of(name):
    return str(int(NSOT["switches"][name]["dpid"], 16))


class FormatTests(unittest.TestCase):
    def test_healthy_snapshot_has_no_alarms(self):
        text = A.format_for_llm(healthy_state(), NSOT, EXPECTED)
        self.assertNotIn("NOT CONNECTED", text)
        self.assertNotIn("DOWN", text.replace("DROP", ""))
        self.assertNotIn("DROP (no actions)", text)
        self.assertIn("rx 10.0 pps", text)            # (150-100)/5
        self.assertIn("[designated redundant/standby link]", text)
        self.assertIn("dhcp_intercept", text)

    def test_planted_redundant_link_failure(self):
        s = healthy_state()
        for p in s["switches"][dpid_of("arista1")]["portdesc"]:
            if p["name"] == "Ethernet19":
                p["state"] = 1                        # OFPPS_LINK_DOWN
        text = A.format_for_llm(s, NSOT, EXPECTED)
        self.assertIn("arista1 Ethernet19 DOWN <-> hp1 1 UP [designated redundant/standby link]", text)

    def test_planted_admin_down_port(self):
        s = healthy_state()
        s["switches"][dpid_of("ovs1")]["portdesc"][0]["config"] = 1   # OFPPC_PORT_DOWN
        self.assertIn("DOWN", A.format_for_llm(s, NSOT, EXPECTED))

    def test_planted_downed_device(self):
        s = healthy_state()
        d = dpid_of("ovs2")
        s["connected_dpids"].remove(int(d))
        del s["switches"][d]
        text = A.format_for_llm(s, NSOT, EXPECTED)
        self.assertIn("ovs2: NOT CONNECTED", text)
        self.assertIn("ovs1 eno3", text)               # link listed even with one end missing
        self.assertIn("NO DATA", text)

    def test_planted_rogue_drop_rule(self):
        s = healthy_state()
        s["switches"][dpid_of("ovs1")]["flows"].append(
            {"table_id": 0, "priority": 60000, "cookie": 3735928559, "match": {"nw_dst": "8.8.8.8"},
             "actions": [], "packet_count": 77})
        text = A.format_for_llm(s, NSOT, EXPECTED)
        self.assertIn("prio 60000 cookie 3735928559 (unknown owner)", text)
        self.assertIn("DROP (no actions)", text)

    def test_planted_wrong_dns_and_dhcp_server(self):
        s = healthy_state()
        s["dhcp"]["clients"]["5c:26:0a:00:00:01"]["lease"].update(
            dns_servers=["1.2.3.4"], dhcp_server="192.168.100.254")
        text = A.format_for_llm(s, NSOT, EXPECTED)
        self.assertIn("dns ['8.8.8.8']", text)        # expected line
        self.assertIn("dns ['1.2.3.4']", text)        # observed line
        self.assertIn("dhcp_server 192.168.100.254", text)

    def test_controller_unreachable_is_reported_not_crashed(self):
        state = {"collected_at": "x", "rate_interval_s": 5, "switches": {},
                 "errors": ["controller REST unreachable: refused"]}
        text = A.format_for_llm(state, NSOT, EXPECTED)
        self.assertIn("COLLECTION ERRORS", text)
        self.assertIn("DHCP app status: NOT AVAILABLE", text)
        self.assertEqual(text.count("NOT CONNECTED"), 5)

    def test_collect_records_failures(self):
        with mock.patch.object(A, "_get", side_effect=OSError("refused")):
            state = A.collect_network_state(interval=0)
        self.assertTrue(state["errors"][0].startswith("controller REST unreachable"))


class SnapshotJsonTests(unittest.TestCase):
    def test_planted_issues_are_explicit_fields(self):
        s = healthy_state()
        for p in s["switches"][dpid_of("arista1")]["portdesc"]:
            if p["name"] == "Ethernet19":
                p["state"] = 1
        s["switches"][dpid_of("ovs1")]["flows"].append(
            {"table_id": 0, "priority": 60000, "cookie": 3735928559, "match": {}, "actions": [], "packet_count": 1})
        snap = A.build_snapshot(s, NSOT, EXPECTED)
        json.dumps(snap)                                   # must be plain JSON
        standby = [l for l in snap["links"] if l["standby"]][0]
        self.assertEqual((standby["a"]["state"], standby["b"]["state"]), ("DOWN", "UP"))
        rogue = [f for f in snap["flows"]["ovs1"] if f["cookie"] == 3735928559][0]
        self.assertEqual((rogue["drop"], rogue["owner"]), (True, "unknown owner"))
        self.assertEqual(snap["dhcp"]["expected"]["server_mac"], "00:21:55:e7:58:00")
        self.assertEqual(snap["dhcp"]["clients"][0]["dns_servers"], ["8.8.8.8"])

    def test_not_collected_is_null_not_guessed(self):
        s = healthy_state()
        s["switches"][dpid_of("hp1")]["flows"] = None
        s["switches"][dpid_of("hp1")]["ports_after"] = None
        snap = A.build_snapshot(s, NSOT, EXPECTED)
        self.assertIsNone(snap["flows"]["hp1"])
        self.assertIsNone([p for p in snap["ports"] if p["switch"] == "hp1"][0]["rx_pps"])

    def test_cli_no_llm_prints_only_json_and_saves_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_file = os.path.join(tmp, "state.json")
            with open(state_file, "w") as fh:
                json.dump(healthy_state(), fh)
            out = io.StringIO()
            with mock.patch.object(A, "RUNS_DIR", tmp), \
                    mock.patch.object(A, "load_reference", return_value=(NSOT, EXPECTED)), \
                    mock.patch.object(sys, "argv", ["ai_analyst.py", "--no-llm", "--snapshot", state_file]), \
                    mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(A.main(), 0)
            printed = json.loads(out.getvalue())             # stdout is pure JSON
            self.assertEqual(len(printed["switches"]), 5)
            run = [d for d in os.listdir(tmp) if os.path.isdir(os.path.join(tmp, d))][0]
            self.assertEqual(sorted(os.listdir(os.path.join(tmp, run))),
                             ["prompt.txt", "snapshot.json", "state.json"])


GOOD_REPORT = {"network_health": "warning", "summary": "Standby link down.",
               "anomalies_detected": [{"type": "link_down", "affected_device": "arista1", "severity": "high",
                                       "evidence": "Ethernet19 DOWN", "description": "Redundant link lost.",
                                       "recommended_action": "Check the cable."}]}


class NsotTests(unittest.TestCase):
    def test_server_and_gateway_come_from_router_lan_ip(self):
        self.assertEqual(EXPECTED["dhcp"]["dhcp_server"], "192.168.100.1")
        self.assertEqual(EXPECTED["dhcp"]["gateway"], ["192.168.100.1"])
        self.assertEqual(EXPECTED["known_cookies"]["64"], "dhcp_intercept")

    def test_dns_defaults_to_gateway(self):
        n = copy.deepcopy(NSOT)
        del n["router"]["dhcp"]
        self.assertEqual(A.expected_from_nsot(n)["dhcp"]["dns_servers"], ["192.168.100.1"])

    def test_team_flow_cookies_used_and_about_skipped(self):
        team = {"flow_cookies": {"_about": "x", "48": "dns_intercept", "176": "ai_intent"}}
        c = A.expected_from_nsot(NSOT, team)["known_cookies"]
        self.assertEqual((c["48"], c["176"], c["65"]), ("dns_intercept", "ai_intent", "dhcp_reply"))
        self.assertNotIn("_about", c)


class ValidateTests(unittest.TestCase):
    def test_good_report_passes(self):
        self.assertEqual(A.validate_report(GOOD_REPORT, KNOWN), [])

    def test_bad_enum_and_invented_device_rejected(self):
        bad = copy.deepcopy(GOOD_REPORT)
        bad["network_health"] = "degraded"
        bad["anomalies_detected"][0]["affected_device"] = "core-switch-9"
        bad["anomalies_detected"][0]["severity"] = "urgent"
        problems = A.validate_report(bad, KNOWN)
        self.assertEqual(len(problems), 3)

    def test_json_in_fences_extracted(self):
        self.assertEqual(A._extract_json("Sure:\n```json\n" + json.dumps(GOOD_REPORT) + "\n```"), GOOD_REPORT)


SETTINGS = {"base_url": "http://x", "api_key": "k", "models": ["primary", "fallback"]}


class AnalyzeTests(unittest.TestCase):
    def test_retry_after_rejection_succeeds(self):
        bad = dict(GOOD_REPORT, network_health="degraded")
        with mock.patch.object(A, "_chat", side_effect=[json.dumps(bad), json.dumps(GOOD_REPORT)]) as chat:
            report, model, attempts = A.analyze_network("snap", KNOWN, SETTINGS)
        self.assertEqual((report, model, len(attempts)), (GOOD_REPORT, "primary", 1))
        self.assertIn("rejected", chat.call_args_list[1][0][2][-1]["content"])   # feedback sent

    def test_fallback_model_used_after_two_failures(self):
        with mock.patch.object(A, "_chat", side_effect=[OSError("503"), "not json", json.dumps(GOOD_REPORT)]):
            report, model, attempts = A.analyze_network("snap", KNOWN, SETTINGS)
        self.assertEqual(model, "fallback")
        self.assertEqual(len(attempts), 2)

    def test_bounded_gives_up(self):
        with mock.patch.object(A, "_chat", side_effect=OSError("down")) as chat:
            report, model, attempts = A.analyze_network("snap", KNOWN, SETTINGS)
        self.assertIsNone(report)
        self.assertEqual(chat.call_count, 4)          # 2 per model, never more


class CookieOwnerTests(unittest.TestCase):
    def test_team_cookie_scheme(self):
        self.assertEqual(A.cookie_owner(0x444A444E00000003), "DNS filter")
        self.assertEqual(A.cookie_owner(0x444A4757D40CF51D), "gateway app (default route)")
        self.assertEqual(A.cookie_owner(0x444A475700000002), "gateway app")
        self.assertEqual(A.cookie_owner(0x41), "DHCP app")
        self.assertEqual(A.cookie_owner(0), "switch default")

    def test_exact_nsot_entry_wins_and_unknown_stays_unknown(self):
        self.assertEqual(A.cookie_owner(64, {"64": "dhcp_intercept"}), "dhcp_intercept")
        self.assertEqual(A.cookie_owner(3735928559), "unknown owner")


if __name__ == "__main__":
    unittest.main()

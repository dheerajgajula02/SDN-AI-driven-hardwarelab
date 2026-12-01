"""Lab 9 Part B, Objective B1: AI Network Analyst (builds on Lab 6). Owner: Walker.

  collect (controller REST) -> format for the LLM -> LLM report -> check in code -> print + save

1. collect_network_state(): live state of every OpenFlow switch through the SAME
   controller REST API as Part A (Ryu ofctl_rest on 10.200.0.70:8080):
     - flow tables                 /stats/flow/<dpid>
     - port statistics + rates     /stats/port/<dpid>, sampled twice
     - link status                 /stats/portdesc/<dpid> + NSOT links
     - drop rules                  flows whose action list is empty
     - DHCP leases (what the DHCP server handed out)   /walker/dhcp/status
2. build_snapshot(): one structured JSON snapshot (printed, and saved as
   snapshot.json for other tools). render_text() turns it into the compact
   text the LLM reads. DPIDs become switch names, every
   observation sits next to what the NSOT says SHOULD be true. No verdicts are
   pre-computed: finding the problem is the model's job.
3. analyze_network(): one LLM call (OpenAI-compatible API, settings from the
   env file), JSON answer, checked in code. At most MAX_ATTEMPTS calls per
   model, then the fallback model, then stop: no unbounded loops.
4. Print the report and save everything under runs/<time>/ (state, prompt,
   report) plus one line per API call in runs/calls.jsonl (cost log, B5).

The AI here is READ-ONLY: it reports, it never changes the network.

Usage (on the controller). Output is JSON on stdout; progress goes to stderr.
  python3 ai_analyst.py                     # collect + analyze, print the report as JSON
  python3 ai_analyst.py --no-llm            # collect only, print the snapshot as JSON
  python3 ai_analyst.py --no-llm --text     # collect only, print the exact text the LLM reads
  python3 ai_analyst.py --text              # collect + analyze, readable report
  python3 ai_analyst.py --snapshot runs/<time>/state.json   # re-analyze a saved state
  python3 ai_analyst.py --no-llm > snap.json                # save the JSON for other tools
"""
import argparse
import json
import os
import re
import sys
import time
from datetime import datetime

import requests

# --- Where things live (each can be overridden with an environment variable) ---
# HERE            the folder this script is in (~/walker/b1); runs/ is created here
# CONTROLLER_URL  Ryu's REST API. ofctl_rest and the DHCP app both answer on it
# NSOT_PATH       hardware NSOT: the real switches, DPIDs, ports, links, router
# TEAM_NSOT_PATH  team NSOT: only its flow_cookies list (who owns which rule) is used
# ENV_PATH        team env file holding the LLM address, key and model names
HERE = os.path.dirname(os.path.abspath(__file__))
CONTROLLER_URL = os.environ.get("CONTROLLER_URL", "http://10.200.0.70:8080")
NSOT_PATH = os.environ.get("B1_NSOT", "/etc/sdn/nsot.json")
TEAM_NSOT_PATH = os.environ.get("B1_TEAM_NSOT", os.path.expanduser(
    "~/SDN-AI-driven-hardwarelab/part_a/nsot.json"))
ENV_PATH = os.environ.get("B1_ENV_FILE", "/etc/sdn/sdn.env")
RUNS_DIR = os.path.join(HERE, "runs")

# --- Limits and allowed answers ---
# The LLM is called at most MAX_ATTEMPTS times per model, so a bad model can never
# loop forever or run up cost. HEALTH and SEVERITY are the ONLY words the report
# may use; validate_report() rejects anything else.
MAX_ATTEMPTS = 2          # per model; then fallback model; then give up
RATE_INTERVAL = 5         # seconds between the two port-stat samples
HEALTH = ["normal", "warning", "critical"]
SEVERITY = ["low", "medium", "high"]


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def load_env(path=ENV_PATH):
    """Read the team env file (key=value lines). The API key never leaves this
    process: it is not printed, logged or saved."""
    # Each line looks like  key=value . Blank lines and # comments are skipped.
    # Keys are lower-cased so "API-KEY" and "api-key" both work.
    env = {}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key.strip().lower()] = value.strip()
    # Keep only the 3 things the LLM call needs. models = [primary, fallback]:
    # analyze_network() tries them in this order.
    return {
        "base_url": env["openai-base-url"].rstrip("/"),
        "api_key": env["api-key"],
        "models": [m for m in [env.get("primary-model"), env.get("fallback-model")] if m],
    }


DEFAULT_COOKIES = {"0": "table_miss", "64": "dhcp_intercept", "65": "dhcp_reply"}


def expected_from_nsot(nsot, team_nsot=None):
    """What the network SHOULD look like, from the NSOT files (no file of our own).

    Two NSOT files exist and each is the truth for a different thing:
      - hardware NSOT (/etc/sdn/nsot.json): the REAL switches,
        DPIDs, ports, links and router. Same file the DHCP app reads.
      - team NSOT (part_a/nsot.json): flow_cookies, the list of who owns each
        rule cookie. Any cookie not on that list is an unauthorized rule.
    Expected DHCP values:
      - DHCP server and gateway: the router's LAN IP (hardware NSOT router.lan_ip).
      - DNS: the gateway, because the team NSOT design makes the gateway the DNS
        server (protected_flows.dns_intercept). router.dhcp.dns_servers in the
        hardware NSOT overrides this if the router pool hands out something else.
    """
    # The router's LAN IP is "192.168.100.1/24" in the NSOT; drop the "/24".
    router = nsot["router"]
    router_ip = router["lan_ip"].split("/")[0]
    dhcp = router.get("dhcp", {})
    # Start from our built-in cookie owners, then add the team list, then any list
    # in the hardware NSOT (later wins). "_about" is a comment key, not a cookie.
    cookies = dict(DEFAULT_COOKIES)
    for source in (team_nsot or {}, nsot):
        cookies.update({str(k): v for k, v in source.get("flow_cookies", {}).items() if not k.startswith("_")})
    return {
        "dhcp": {"dhcp_server": dhcp.get("server", router_ip),
                 "gateway": dhcp.get("gateway", [router_ip]),
                 "dns_servers": dhcp.get("dns_servers", [router_ip])},
        "known_cookies": cookies,
    }


def load_reference():
    """Hardware NSOT (topology) + team NSOT (rule owners), if it is there."""
    with open(NSOT_PATH) as fh:
        nsot = json.load(fh)
    team = None
    if os.path.exists(TEAM_NSOT_PATH):
        with open(TEAM_NSOT_PATH) as fh:
            team = json.load(fh)
    return nsot, expected_from_nsot(nsot, team)


# ---------------------------------------------------------------------------
# 1. Collect
# ---------------------------------------------------------------------------

# Every collection call goes through _get(): one HTTP GET to the controller,
# 10 s timeout, and an exception if the answer is not 200 OK (so a failure is
# never mistaken for "no data").
def _get(path):
    r = requests.get(f"{CONTROLLER_URL}{path}", timeout=10)
    r.raise_for_status()
    return r.json()


def collect_network_state(interval=RATE_INTERVAL):
    """Objective B1.1: flows, port stats/rates, link status, drop rules, DHCP leases.

    A failure to collect something is recorded as a failure, never replaced by
    a made-up value, so the model can see (and report) what is missing.
    """
    # state is a plain dict so it can be saved as state.json and re-analyzed later
    # with --snapshot. "errors" collects everything that could not be fetched.
    state = {"collected_at": datetime.now().isoformat(timespec="seconds"),
             "rate_interval_s": interval, "switches": {}, "errors": []}
    try:
        # Step 1: which switches are connected right now (a list of DPIDs).
        connected = _get("/stats/switches")
    except Exception as exc:  # controller down = the most important finding
        state["errors"].append(f"controller REST unreachable: {exc}")
        return state
    state["connected_dpids"] = connected

    # Step 2: for every connected switch, fetch 3 things:
    #   flows    = the flow table (every rule, its match, actions, packet count)
    #   ports    = port counters (packets, drops, errors) - first sample
    #   portdesc = port description (name, and whether the link is up or down)
    # Ryu answers {"<dpid>": [...]}, so .get(str(dpid)) unwraps the list.
    # If one fetch fails, store None and record why; carry on with the rest.
    first = {}
    for dpid in connected:
        sw = {}
        for key, path in (("flows", f"/stats/flow/{dpid}"),
                          ("ports", f"/stats/port/{dpid}"),
                          ("portdesc", f"/stats/portdesc/{dpid}")):
            try:
                sw[key] = _get(path).get(str(dpid), [])
            except Exception as exc:
                sw[key] = None
                state["errors"].append(f"dpid {dpid} {key}: {exc}")
        state["switches"][str(dpid)] = sw
        first[dpid] = sw["ports"]

    # Step 3: counters only grow, so one sample says nothing about "now".
    # Wait `interval` seconds and sample again; the difference / interval is the
    # rate (packets per second) and the new drops/errors in that window.
    # Second port sample for rates (packets/s, errors added during the window).
    time.sleep(interval)
    for dpid in connected:
        try:
            state["switches"][str(dpid)]["ports_after"] = _get(f"/stats/port/{dpid}").get(str(dpid), [])
        except Exception as exc:
            state["switches"][str(dpid)]["ports_after"] = None
            state["errors"].append(f"dpid {dpid} second port sample: {exc}")

    # Step 4: ask our DHCP app which clients it has seen and what each lease
    # handed out (DHCP server, gateway, DNS, server MAC). This is how a wrong
    # DNS or a wrong DHCP server becomes visible: the app is the sensor.
    try:
        state["dhcp"] = _get("/walker/dhcp/status")
    except Exception as exc:
        state["dhcp"] = None
        state["errors"].append(f"DHCP app status: {exc}")
    return state


# ---------------------------------------------------------------------------
# 2. Format for the LLM
# ---------------------------------------------------------------------------

# The NSOT writes DPIDs as hex strings ("0000001c73586287"); Ryu uses integers.
# Converting both to int lets us match a connected DPID to its switch name.
def _dpid_int(value):
    return value if isinstance(value, int) else int(value, 16)


def _port_rates(before, after, interval):
    """{port_no: {...}} with per-second rates and counter changes in the window."""
    # Index the first sample by port number, then for each port in the second
    # sample subtract the first. A port missing from either sample is skipped.
    old = {str(p["port_no"]): p for p in (before or [])}
    rates = {}
    for p in after or []:
        b = old.get(str(p["port_no"]))
        if not b:
            continue
        d = {k: p.get(k, 0) - b.get(k, 0) for k in
             ("rx_packets", "tx_packets", "rx_dropped", "tx_dropped", "rx_errors", "tx_errors")}
        rates[str(p["port_no"])] = {
            "rx_pps": round(d["rx_packets"] / interval, 1),
            "tx_pps": round(d["tx_packets"] / interval, 1),
            "new_drops": d["rx_dropped"] + d["tx_dropped"],
            "new_errors": d["rx_errors"] + d["tx_errors"],
            "total_rx_packets": p.get("rx_packets"), "total_tx_packets": p.get("tx_packets"),
            "total_errors": p.get("rx_errors", 0) + p.get("tx_errors", 0),
        }
    return rates


def cookie_owner(cookie, exact=None):
    """Which app installed a rule, from its OpenFlow cookie.

    1. An exact entry from the NSOT (flow_cookies), if one exists.
    2. Otherwise the team's cookie scheme (the same names B2's policy_check uses,
       documented in the NSOT default_flows): the app is encoded in the high bits,
       so per-host rules (e.g. the gateway's default routes) are recognised too.
    3. Anything else is "unknown owner": a rule none of our apps installed.
    """
    exact = exact or {}
    if str(cookie) in exact:
        return exact[str(cookie)]
    try:
        c = int(cookie)
    except (TypeError, ValueError):
        return "unknown owner"
    if c == 0:
        return "switch default"
    if c in (0x40, 0x41):
        return "DHCP app"
    if c >> 48 == 0x4149:
        return "B2 intent runner (AI)"
    if c >> 32 == 0x444A4757:
        return "gateway app (default route)" if c & 0x80000000 else "gateway app"
    if c >> 32 == 0x444A444E:
        return "DNS filter"
    if c >> 32 == 0x444A4943:
        return "trace ICMP test"
    if c >> 16 == 0x444A5742:
        return "web access rules"
    return "unknown owner"


def build_snapshot(state, nsot, expected):
    """Objective B1.2, part 1: raw REST data -> one structured, named snapshot.

    This is the JSON that is printed and saved as snapshot.json, so other tools
    (UI, B2/B3, scripts) can use it. It is ALSO the only input to the text the
    LLM reads (render_text), so the JSON and the prompt can never disagree.
    Work an LLM is bad at is done here, in code:
      - DPIDs -> switch names, port numbers -> interface names
      - counters -> packets per second and new drops/errors in the window
      - port state bits -> "UP"/"DOWN"
      - rule with no actions -> drop: true; cookie -> owner ("unknown owner")
      - every observation next to what the NSOT says SHOULD be true
    A value that could not be collected is null, never a guess.
    """
    # Lookup tables: DPID -> switch name, (switch, port number) -> interface.
    names = {_dpid_int(sw["dpid"]): name for name, sw in nsot["switches"].items()}
    port_names = {}
    for name, sw in nsot["switches"].items():
        for iface, num in sw.get("openflow_ports", {}).items():
            port_names[(name, str(num))] = iface
    cookie_names = expected.get("known_cookies", {})

    def sw_name(dpid):
        return names.get(int(dpid), f"unknown-dpid-{dpid}")

    snap = {"collected_at": state["collected_at"], "rate_interval_s": state["rate_interval_s"]}

    # SWITCHES: every NSOT switch and whether it is connected; plus anything
    # connected that the NSOT does not know.
    connected = {sw_name(d) for d in state.get("connected_dpids", [])}
    snap["switches"] = [{"name": n, "in_nsot": True, "connected": n in connected}
                        for n in sorted(nsot["switches"])]
    snap["switches"] += [{"name": n, "in_nsot": False, "connected": True}
                         for n in sorted(connected - set(nsot["switches"]))]

    # PORTS: state + rates. OpenFlow bit 1 of "state" = link down; bit 1 of
    # "config" = administratively down. Either one means DOWN.
    snap["ports"] = []
    port_up = {}
    for dpid_s, sw in sorted(state["switches"].items()):
        name = sw_name(dpid_s)
        rates = _port_rates(sw.get("ports"), sw.get("ports_after"), state["rate_interval_s"])
        for p in sw.get("portdesc") or []:
            if not str(p.get("port_no")).isdigit():
                continue          # skip LOCAL/CONTROLLER pseudo-ports
            pn = str(p["port_no"])
            up = not (int(p.get("state", 0)) & 1) and not (int(p.get("config", 0)) & 1)
            port_up[(name, pn)] = up
            r = rates.get(pn, {})
            snap["ports"].append({
                "switch": name, "port": int(pn), "interface": port_names.get((name, pn), p.get("name", "")),
                "state": "UP" if up else "DOWN",
                "rx_pps": r.get("rx_pps"), "tx_pps": r.get("tx_pps"),
                "new_drops": r.get("new_drops"), "new_errors": r.get("new_errors"),
                "total_errors": r.get("total_errors")})

    # LINKS: every NSOT link with the state of BOTH ends. "NO DATA" = that
    # switch did not answer (e.g. disconnected).
    snap["links"] = []
    for link in nsot.get("links", []):
        entry = {"standby": bool(link.get("standby"))}
        for side in ("a", "b"):
            sw = link[side]
            pn = str(nsot["switches"][sw]["openflow_ports"][str(link[f"{side}_interface"])])
            st = port_up.get((sw, pn))
            entry[side] = {"switch": sw, "interface": str(link[f"{side}_interface"]),
                           "state": "UP" if st else "DOWN" if st is False else "NO DATA"}
        snap["links"].append(entry)
    att = nsot["router"]["attachment"]
    snap["router"] = {"ip": nsot["router"].get("lan_ip"), "mac": nsot["router"].get("data_mac"),
                      "switch": att["switch"], "interface": att["interface"]}

    # FLOWS: every rule with its owner; a rule with no actions is a drop rule.
    # null = the flow table could not be collected from that switch.
    snap["known_cookies"] = cookie_names
    snap["flows"] = {}
    for dpid_s, sw in sorted(state["switches"].items()):
        flows = sw.get("flows")
        snap["flows"][sw_name(dpid_s)] = None if flows is None else [{
            "table": f.get("table_id"), "priority": f.get("priority"), "cookie": f.get("cookie"),
            "owner": cookie_owner(f.get("cookie"), cookie_names),
            "match": f.get("match") or {}, "actions": f.get("actions") or [],
            "drop": not f.get("actions"), "packets": f.get("packet_count")} for f in flows]

    # DHCP: expected values (NSOT) next to what each client was actually given.
    dhcp = state.get("dhcp")
    exp = dict(expected.get("dhcp", {}), server_mac=nsot["router"].get("data_mac"))
    clients = []
    for mac, c in ((dhcp or {}).get("clients") or {}).items():
        lease = c.get("lease") or {}
        clients.append({"mac": mac, "switch": c.get("switch"), "port": c.get("port"), "ip": c.get("ip"),
                        "dhcp_server": lease.get("dhcp_server"), "gateway": lease.get("gateway"),
                        "dns_servers": lease.get("dns_servers"), "server_mac": lease.get("server_mac")})
    snap["dhcp"] = {"available": dhcp is not None, "expected": exp, "clients": clients,
                    "counters": (dhcp or {}).get("stats")}

    snap["collection_errors"] = list(state.get("errors", []))
    return snap


def _q(value):
    """Text form of a value; null (not collected) is shown as '?'."""
    return "?" if value is None else value


def render_text(snap):
    """Objective B1.2, part 2: the snapshot as compact text for the LLM.

    Same facts as the JSON, laid out as labelled lines so the model reads the
    expected value right next to the observed one.
    """
    lines = [f"NETWORK SNAPSHOT {snap['collected_at']} (rates over {snap['rate_interval_s']} s)", ""]

    # Section 1: SWITCHES
    lines.append("SWITCHES (expected from NSOT -> connected to controller?)")
    for sw in snap["switches"]:
        if sw["in_nsot"]:
            lines.append(f"  {sw['name']}: {'CONNECTED' if sw['connected'] else 'NOT CONNECTED'}")
        else:
            lines.append(f"  {sw['name']}: CONNECTED but NOT IN NSOT")
    lines.append("")

    # Section 2: PORTS
    lines.append("PORTS (link state | rx/tx packets per second | new drops/errors in window | total errors)")
    for p in snap["ports"]:
        lines.append(f"  {p['switch']} port {p['port']} ({p['interface']}): {p['state']} | "
                     f"rx {_q(p['rx_pps'])} pps tx {_q(p['tx_pps'])} pps | "
                     f"new drops {_q(p['new_drops'])} new errors {_q(p['new_errors'])} | "
                     f"total errors {_q(p['total_errors'])}")
    lines.append("")

    # Section 3: LINKS (the redundant link is tagged)
    lines.append("LINKS (from NSOT; state of each end as reported by the switches)")
    for link in snap["links"]:
        a, b = link["a"], link["b"]
        tag = " [designated redundant/standby link]" if link["standby"] else ""
        lines.append(f"  {a['switch']} {a['interface']} {a['state']} <-> {b['switch']} {b['interface']} {b['state']}{tag}")
    r = snap["router"]
    lines.append(f"  router ({r['ip']}) on {r['switch']} {r['interface']}")
    lines.append("")

    # Section 4: FLOW TABLES (drop rules and unknown owners spelled out)
    lines.append("FLOW TABLES (known cookie owners: "
                 + ", ".join(f"{k}={v}" for k, v in snap["known_cookies"].items()) + ")")
    for name, flows in snap["flows"].items():
        if flows is None:
            lines.append(f"  {name}: COLLECTION FAILED")
            continue
        lines.append(f"  {name}: {len(flows)} rules")
        for f in flows:
            action_text = ", ".join(str(a) for a in f["actions"]) if f["actions"] else "DROP (no actions)"
            match = ", ".join(f"{k}={v}" for k, v in sorted(f["match"].items())) or "everything"
            lines.append(f"    table {f['table']} prio {f['priority']} cookie {f['cookie']} ({f['owner']}) | "
                         f"match {match} | {action_text} | packets {f['packets']}")
    lines.append("")

    # Section 5: DHCP LEASES (expected first, then each client)
    d = snap["dhcp"]
    e = d["expected"]
    lines.append("DHCP LEASES (observed by the DHCP app; expected values from the NSOT)")
    lines.append(f"  expected: dhcp_server {e.get('dhcp_server')}, gateway {e.get('gateway')}, "
                 f"dns {e.get('dns_servers')}, server MAC {e.get('server_mac')}")
    if not d["available"]:
        lines.append("  DHCP app status: NOT AVAILABLE")
    else:
        if not d["clients"]:
            lines.append("  no DHCP clients seen")
        for c in d["clients"]:
            lines.append(f"  client {c['mac']} on {c['switch']} port {c['port']}: ip {c['ip']} | "
                         f"dhcp_server {c['dhcp_server']} gateway {c['gateway']} "
                         f"dns {c['dns_servers']} server MAC {c['server_mac']}")
        lines.append(f"  DHCP app counters: {json.dumps(d['counters'])}")
    lines.append("")

    # Section 6: anything that could not be collected
    if snap["collection_errors"]:
        lines.append("COLLECTION ERRORS")
        lines.extend(f"  {x}" for x in snap["collection_errors"])
    return "\n".join(lines)


def format_for_llm(state, nsot, expected):
    """Raw state -> the text the LLM reads (build_snapshot, then render_text)."""
    return render_text(build_snapshot(state, nsot, expected))


# ---------------------------------------------------------------------------
# 3. Ask the LLM, check the answer
# ---------------------------------------------------------------------------

# The instructions sent with every snapshot. It tells the model what the lab
# looks like, the 6 things to check, to quote evidence, not to invent devices,
# and the exact JSON shape to answer in (so code can check it).
SYSTEM_PROMPT = """You are a network operations analyst for a small OpenFlow 1.3 SDN lab.
Topology: Ryu controller; OpenFlow switches arista1, arista2, hp1, ovs1, ovs2; a Cisco
Internet router (also the DHCP server and default gateway) attached to arista2. The
arista1 <-> hp1 link is the designated redundant link. Hosts get addresses by DHCP.

You receive a snapshot: what the NSOT says should exist, and what the switches and the
DHCP app actually report. Find ANYTHING abnormal. Check at least:
  1. every expected switch is connected; nothing unexpected is connected
  2. every NSOT link has both ends UP (including the redundant link)
  3. flow rules: unknown owners, DROP rules, rules that look out of place
  4. traffic: unusually high packet rates, new drops or errors
  5. DHCP leases: server, gateway, DNS and server MAC match the expected values
  6. anything missing from the snapshot (collection errors)
Quote the exact numbers/values you rely on as evidence. Do not invent devices or
values that are not in the snapshot. If everything is fine, say so.

Answer with ONE JSON object and nothing else:
{"network_health": "normal|warning|critical",
 "anomalies_detected": [{"type": "<short name>", "affected_device": "<device name from the snapshot>",
   "severity": "low|medium|high", "evidence": "<values from the snapshot>",
   "description": "<what is wrong and why it matters>",
   "recommended_action": "<what a network engineer should do next>"}],
 "summary": "<2-3 sentences>"}"""


def _extract_json(text):
    """Models sometimes wrap JSON in ``` fences or add a sentence; take the object."""
    # Take everything from the first "{" to the last "}" and parse it as JSON.
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        raise ValueError("no JSON object in the answer")
    return json.loads(match.group(0))


def validate_report(report, known_devices):
    """Never trust model output: check shape, allowed values and device names in code."""
    # Collect every problem instead of stopping at the first one, so the model
    # gets the full list back and can fix all of them in one retry.
    problems = []
    if report.get("network_health") not in HEALTH:
        problems.append(f"network_health must be one of {HEALTH}")
    if not isinstance(report.get("summary"), str):
        problems.append("summary missing")
    anomalies = report.get("anomalies_detected")
    if not isinstance(anomalies, list):
        problems.append("anomalies_detected must be a list")
        anomalies = []
    for i, a in enumerate(anomalies):
        for key in ("type", "affected_device", "severity", "evidence", "description", "recommended_action"):
            if not isinstance(a.get(key), str) or not a.get(key).strip():
                problems.append(f"anomaly {i}: '{key}' missing")
        if a.get("severity") not in SEVERITY:
            problems.append(f"anomaly {i}: severity must be one of {SEVERITY}")
        # The device must be one we know (a switch, router, host...). This
        # catches the model inventing a device that is not in the snapshot.
        device = str(a.get("affected_device", "")).lower()
        if not any(d in device for d in known_devices):
            problems.append(f"anomaly {i}: unknown device '{a.get('affected_device')}'")
    return problems


# One JSON line per LLM call in runs/calls.jsonl: time, model, HTTP status,
# seconds and tokens. This is the cost log. The API key is never written.
def _log_call(entry):
    os.makedirs(RUNS_DIR, exist_ok=True)
    with open(os.path.join(RUNS_DIR, "calls.jsonl"), "a") as fh:
        fh.write(json.dumps(entry) + "\n")


# THE LLM CALL. A standard OpenAI-style request: POST <base_url>/chat/completions
# with the model name and the messages (system prompt + snapshot). The key goes
# only in the Authorization header. temperature 0 = as repeatable as possible.
def _chat(settings, model, messages):
    started = time.time()
    r = requests.post(f"{settings['base_url']}/chat/completions",
                      headers={"Authorization": f"Bearer {settings['api_key']}"},
                      json={"model": model, "messages": messages, "temperature": 0},
                      timeout=120)
    usage = {}
    try:
        body = r.json()
        usage = body.get("usage") or {}
    except ValueError:
        body = {}
    _log_call({"time": datetime.now().isoformat(timespec="seconds"), "objective": "B1", "model": model,
               "status": r.status_code, "seconds": round(time.time() - started, 2),
               "prompt_tokens": usage.get("prompt_tokens"), "completion_tokens": usage.get("completion_tokens"),
               "total_tokens": usage.get("total_tokens")})
    r.raise_for_status()
    return body["choices"][0]["message"]["content"]


def analyze_network(snapshot_text, known_devices, settings):
    """Objective B1.2/B1.3: ask the model, validate, retry at most MAX_ATTEMPTS per model.

    Returns (report, model_used, attempts_log). report is None if every attempt failed.
    """
    attempts = []
    # Outer loop: primary model first, then the fallback model.
    # Inner loop: at most MAX_ATTEMPTS tries per model.
    # A try fails if the call errors, the answer is not JSON, or validation
    # rejects it. Total calls are capped at MAX_ATTEMPTS x number of models.
    for model in settings["models"]:
        messages = [{"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": snapshot_text}]
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                answer = _chat(settings, model, messages)
                report = _extract_json(answer)
                problems = validate_report(report, known_devices)
            except Exception as exc:
                attempts.append(f"{model} attempt {attempt}: {exc}")
                continue
            if not problems:
                return report, model, attempts
            attempts.append(f"{model} attempt {attempt}: rejected: {'; '.join(problems)}")
            # Show the model exactly what was wrong, once.
            messages = messages + [{"role": "assistant", "content": answer},
                                   {"role": "user", "content": "Your answer was rejected: " + "; ".join(problems)
                                    + ". Reply again with ONE corrected JSON object."}]
    return None, None, attempts


# ---------------------------------------------------------------------------
# 4. Report
# ---------------------------------------------------------------------------

def print_report(report, model):
    print(f"\n=== AI NETWORK ANALYST ({model}) ===")
    print(f"Network health: {report['network_health'].upper()}")
    for i, a in enumerate(report["anomalies_detected"], 1):
        print(f"\n[{i}] {a['severity'].upper()} | {a['type']} | {a['affected_device']}")
        print(f"    Evidence:    {a['evidence']}")
        print(f"    Explanation: {a['description']}")
        print(f"    Action:      {a['recommended_action']}")
    if not report["anomalies_detected"]:
        print("\nNo anomalies reported.")
    print(f"\nSummary: {report['summary']}")


def _status(msg):
    """Progress messages go to stderr, so stdout carries ONLY the JSON and can be
    piped or saved:  python3 ai_analyst.py --no-llm > snapshot.json"""
    print(msg, file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Lab 9 B1 AI network analyst")
    parser.add_argument("--snapshot", help="analyze a saved state.json instead of collecting")
    parser.add_argument("--no-llm", action="store_true", help="collect and print the snapshot JSON only")
    parser.add_argument("--text", action="store_true",
                        help="print for humans instead of JSON (the LLM prompt text / a readable report)")
    parser.add_argument("--interval", type=int, default=RATE_INTERVAL, help="seconds between port samples")
    parser.add_argument("--label", default="", help="name for this run, e.g. planted_link_failure")
    args = parser.parse_args()

    # 1) Load what SHOULD be true (NSOT files).
    nsot, expected = load_reference()
    # 2) COLLECT: live from the controller, or reuse a saved state.json.
    if args.snapshot:
        with open(args.snapshot) as fh:
            state = json.load(fh)
    else:
        _status(f"Collecting from {CONTROLLER_URL} ({args.interval} s rate window)...")
        state = collect_network_state(args.interval)
    # 3) FORMAT: raw data -> structured snapshot (JSON) -> text the model reads.
    snap = build_snapshot(state, nsot, expected)
    text = render_text(snap)

    # Save everything BEFORE calling the model, so every run can be inspected
    # or replayed even if the LLM call fails:
    #   state.json    raw REST answers (input for --snapshot)
    #   snapshot.json the structured JSON (what other tools should use)
    #   prompt.txt    exactly what the model reads
    run_dir = os.path.join(RUNS_DIR, datetime.now().strftime("%Y%m%d-%H%M%S") + (f"-{args.label}" if args.label else ""))
    os.makedirs(run_dir, exist_ok=True)
    with open(os.path.join(run_dir, "state.json"), "w") as fh:
        json.dump(state, fh, indent=2)
    with open(os.path.join(run_dir, "snapshot.json"), "w") as fh:
        json.dump(snap, fh, indent=2)
    with open(os.path.join(run_dir, "prompt.txt"), "w") as fh:
        fh.write(text)

    # --no-llm stops here: print the snapshot (JSON), or with --text the prompt.
    if args.no_llm:
        print(text if args.text else json.dumps(snap, indent=2))
        _status(f"Saved to {run_dir}")
        return 0

    # 4) ANALYZE: the device names the model is allowed to mention, then the call.
    known = [n.lower() for n in nsot["switches"]] + ["router", "internet_router", "controller", "dhcp",
                                                     "network"] + [h.lower() for h in nsot.get("hosts", {})]
    report, model, attempts = analyze_network(text, known, load_env())
    result = {"collected_at": snap["collected_at"], "run_dir": run_dir, "model": model,
              "attempts": attempts, "report": report}
    if report is None:
        result["error"] = "the model did not return a valid report; see attempts"
        print(json.dumps(result, indent=2))
        return 1
    # 5) REPORT: save the checked answer and print it (JSON, or readable with --text).
    with open(os.path.join(run_dir, "report.json"), "w") as fh:
        json.dump(result, fh, indent=2)
    if args.text:
        for line in attempts:
            print("  note:", line)
        print_report(report, model)
    else:
        print(json.dumps(result, indent=2))
    _status(f"Saved to {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

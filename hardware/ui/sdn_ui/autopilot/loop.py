"""The closed loop: detect -> classify -> propose -> (auto respond | await approval).

Reads the live collector snapshot (no new polling), runs the detectors, and for
each new threat creates a proposal. In HITL mode proposals wait for approval
(CLI or web UI); in AUTO mode they are responded to immediately, subject to the
hardware gate, b4-gate validation, rate caps and the kill switch. Bounded by a
duration so it can be run for the required 5-minute window and stop cleanly.
"""
import copy
import json
import time
from pathlib import Path

from . import detect
from .store import Store, STOP_FILE

NSOT_PATH = Path('/etc/sdn/nsot.json')
SNAPSHOT_PATH = Path('/var/lib/sdn/monitoring/raw/latest.json')
JOURNAL = Store().root / 'loop.jsonl'


def load_nsot():
    return json.loads(NSOT_PATH.read_text())


def load_snapshot():
    return json.loads(SNAPSHOT_PATH.read_text())


def _demo_inject(snapshot, nsot, tick):
    """Introduce synthetic threats for an attended demo, mutating a COPY only
    (no real network change). Inlined so it has no jsonschema/sdn_analyst import
    dependency and works inside the UI venv. Mirrors the analyst's own fixtures:
    standby link down, ovs2 datapath absent, a rogue DNS-drop flow, plus a scan."""
    snap = copy.deepcopy(snapshot)
    rec = snap.get('records', {})
    sw = nsot['switches']
    # (1) standby link down: arista1 Ethernet19 admin-down + link-down
    try:
        pd = json.loads(rec['arista1:portdesc']['body'])
        port19 = sw['arista1']['openflow_ports'].get('Ethernet19')
        for rows in pd.values():
            for p in rows:
                if p.get('port_no') == port19:
                    p['config'], p['state'] = 1, 1
        rec['arista1:portdesc']['body'] = json.dumps(pd)
    except (KeyError, ValueError, TypeError):
        pass
    # (2) ovs2 datapath disconnected: drop it from the connected list
    try:
        dpid2 = int(sw['ovs2']['dpid'], 16)
        conn = [x for x in json.loads(rec['connected']['body']) if int(x) != dpid2]
        rec['connected']['body'] = json.dumps(conn)
    except (KeyError, ValueError, TypeError):
        pass
    # (3) unauthorized flow: an unexpected DNS drop on arista2 (cookie 0x7a69)
    try:
        a2 = str(int(sw['arista2']['dpid'], 16))
        flows = json.loads(rec['arista2:flow']['body'])
        flows.setdefault(a2, []).append({'table_id': 0, 'priority': 50000, 'cookie': 31337,
            'match': {'eth_type': 2048, 'ip_proto': 17, 'udp_dst': 53}, 'actions': [],
            'packet_count': 137, 'byte_count': 10412})
        rec['arista2:flow']['body'] = json.dumps(flows)
    except (KeyError, ValueError, TypeError):
        pass
    # (4) port scan: host1 -> many distinct L4 ports, observed on ovs1 (stays connected)
    try:
        key = str(int(sw['ovs1']['dpid'], 16))
        r = rec.get('ovs1:flow', {'ok': True})
        body = json.loads(r['body']) if r.get('ok') and r.get('body') else {key: []}
        rows = body.setdefault(key, [])
        for i in range(20):
            rows.append({'priority': 1, 'cookie': 1, 'table_id': 0, 'actions': [],
                         'match': {'dl_type': 2048, 'nw_proto': 6, 'nw_src': '192.168.100.103', 'tp_dst': 1000 + i}})
        r['body'], r['ok'] = json.dumps(body), True
        rec['ovs1:flow'] = r
    except (KeyError, ValueError, TypeError):
        pass
    return snap


def journal(entry):
    entry['at'] = time.time()
    with open(JOURNAL, 'a') as f:
        f.write(json.dumps(entry) + '\n')


def respond(store, pid, candidate, nsot, snapshot, settings, allow_gate, respond_mod):
    """Carry out the response for one proposal according to mode/hardware gate."""
    if candidate is None or candidate['kind'] in ('advisory', 'no_change'):
        note = candidate['note'] if candidate else 'no response mapping'
        store.finish(pid, 'skipped', {'note': note, 'ai': candidate.get('ai') if candidate else None})
        return 'skipped'
    ok, reasons = respond_mod.safety_check(candidate, nsot, snapshot)
    if not ok:
        store.finish(pid, 'skipped', {'safety_failed': reasons})
        return 'skipped'
    if not settings['allow_hardware']:
        if allow_gate:
            reply = respond_mod.validate_gate(candidate, nsot)
            store.finish(pid, 'gate_only', {'gate_passed': reply.get('passed'), 'verdict': reply.get('verdict')})
            return 'gate_only'
        store.finish(pid, 'dry_run', {'plan': candidate})
        return 'dry_run'
    # hardware allowed: rate cap, then gate, then write
    if store.applied_last_hour() >= settings['max_per_hour']:
        store.finish(pid, 'skipped', {'rate_capped': settings['max_per_hour']})
        return 'skipped'
    reply = respond_mod.validate_gate(candidate, nsot)
    if reply.get('passed') is not True:
        store.finish(pid, 'failed', {'gate': {'passed': reply.get('passed'), 'summary': reply.get('summary')}})
        return 'failed'
    result = respond_mod.enact(candidate)
    status = 'applied' if result.get('applied') else 'failed'
    store.finish(pid, status, {'gate_passed': True, 'enact': result})
    return status


def tick(store, nsot, prev, cfg):
    from . import respond as respond_mod
    settings = store.settings()
    if settings['killed']:
        journal({'event': 'killed_skip'})
        return prev
    snap = load_snapshot()
    if cfg.get('demo'):
        snap = _demo_inject(snap, nsot, cfg.get('_tick', 0))
    dcfg = cfg.get('detector_cfg') or detect.Config()
    dets = None
    source = None
    if not cfg.get('demo'):
        # Closed-loop architecture: Walker's analyst COLLECTS (no LLM) -> we send that JSON to
        # DeepSeek for an OPEN-ENDED diagnosis (port_scan/traffic_flood/unauthorized_flow/
        # link_failure + 'other') -> gated response. Falls back to code detectors on any failure.
        dets = detect.detect_via_walker(nsot, snap, prev, dcfg)
        if dets is not None:
            source = 'walker_deepseek'
    if dets is None:
        # Last-resort deterministic detectors so detection never goes dark.
        dets = detect.detect_all(snap, nsot, prev, dcfg)
        source = 'code_fallback'
    acted = 0
    force = bool(cfg.get('force') or cfg.get('demo'))  # manual/demo injects bypass the time cooldown
    seen = set()
    for det in dets:
        fp = det['fingerprint']
        if fp in seen:
            continue  # the same threat seen several times in one scan -> a single proposal
        if not force and store.recent_fingerprint(fp, settings['cooldown_s']):
            continue  # cross-tick cooldown (so a persisting condition is not re-proposed every tick)
        seen.add(fp)
        # NO Jev: the DeepSeek diagnosis IS the decision. Map it straight to the
        # safety-bounded remediation -- scan/flood -> drop, unauthorized_flow -> remove,
        # link_failure/'other' -> advisory alert. The controller is then allowed to fix it
        # per mode: AUTO enacts through the dev-ops gate (b4-gate), HITL files it for a
        # human to approve. allow_hardware + the b4-gate still guard every real write.
        candidate = respond_mod.build_candidate(det, nsot, snap)
        if candidate is None:
            continue
        candidate = dict(candidate, decided_by='deepseek',
                         issue_type=det.get('issue_type'),
                         category=(det.get('evidence') or {}).get('category'))
        passive = candidate['kind'] in ('advisory', 'no_change')
        if settings['mode'] == 'hitl' and not passive:
            pid = store.create(det, candidate, 'pending_approval')
            journal({'event': 'proposed_hitl', 'threat': det['threat'],
                     'device': det.get('device'), 'id': pid, 'issue_type': det.get('issue_type')})
        else:
            pid = store.create(det, candidate, 'auto' if settings['mode'] == 'auto' else 'pending_approval')
            status = respond(store, pid, candidate, nsot, snap, settings,
                             cfg.get('gate_in_auto', True), respond_mod)
            journal({'event': 'auto_response', 'threat': det['threat'], 'device': det.get('device'),
                     'id': pid, 'status': status, 'issue_type': det.get('issue_type')})
            acted += 1
    # enact anything a human approved since last tick
    for prop in store.approved_pending_apply():
        status = respond(store, prop['id'], prop.get('candidate'), nsot, snap, settings,
                         cfg.get('gate_in_auto', True), respond_mod)
        journal({'event': 'approved_applied', 'id': prop['id'], 'status': status})
    journal({'event': 'tick', 'detections': len(dets), 'acted': acted, 'mode': settings['mode'],
             'detector': source, 'allow_hardware': bool(settings['allow_hardware'])})
    return snap


SERVICE_STATUS = {'running': False, 'iterations': 0, 'max_iterations': None}


def run_service(store, cfg):
    """Continuous background mode for running inside the UI as a daemon thread.
    Never exits on its own; honours the kill switch and the enabled flag per tick
    (idles when disabled), so the web toggles control it live. Safe by default:
    with enabled=0 / allow_hardware=0 it observes and does nothing."""
    nsot = load_nsot()
    interval = cfg.get('interval', 120)
    max_iterations = cfg.get('max_iterations', 100)  # cap on closed-loop cycles; None = unbounded
    prev = None
    iterations = 0
    SERVICE_STATUS.update(running=True, iterations=0, max_iterations=max_iterations)
    journal({'event': 'service_start', 'interval': interval, 'max_iterations': max_iterations})
    while True:
        try:
            settings = store.settings()
            if settings['killed'] or not settings['enabled']:
                prev = None  # reset rate baseline while idle (idle passes do NOT count toward the cap)
            else:
                prev = tick(store, nsot, prev, cfg)
                iterations += 1
                SERVICE_STATUS['iterations'] = iterations
                if max_iterations is not None and iterations >= max_iterations:
                    SERVICE_STATUS['running'] = False
                    journal({'event': 'service_stop', 'reason': 'max_iterations reached',
                             'iterations': iterations})
                    break
        except Exception as exc:
            journal({'event': 'service_error', 'error': '%s: %s' % (type(exc).__name__, exc)})
        time.sleep(interval)


def run_loop(store, cfg):
    nsot = load_nsot()
    duration = cfg.get('duration', 300)
    interval = cfg.get('interval', 10)
    deadline = time.monotonic() + duration
    prev = None
    n = 0
    journal({'event': 'loop_start', 'duration': duration, 'interval': interval,
             'mode': store.settings()['mode'], 'demo': bool(cfg.get('demo'))})
    while time.monotonic() < deadline:
        if STOP_FILE.exists():
            journal({'event': 'loop_killed'})
            break
        if not store.settings()['enabled'] and not cfg.get('force'):
            journal({'event': 'loop_disabled_stop'})
            break
        cfg['_tick'] = n
        prev = tick(store, nsot, prev, cfg)
        n += 1
        if time.monotonic() >= deadline:
            break
        time.sleep(interval)
    journal({'event': 'loop_end', 'ticks': n})
    return n

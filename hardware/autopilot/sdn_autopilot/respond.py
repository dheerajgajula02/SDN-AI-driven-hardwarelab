"""Map a detected threat to a response, validate it, and (only when allowed) enact it.

Reuses the B2 safety primitives so autopilot cannot do what a human operator's
intent could not: the AI cookie namespace (0x4149), protected-traffic classes,
match normalisation, the b4-gate validation API, and the intent runner's own
read-back helper. Real hardware writes happen ONLY when allow_hardware is set
AND the b4-gate passed; otherwise the response is a dry-run plan or gate-only.
"""
import hashlib
import ipaddress
import json
import time
from pathlib import Path

from sdn_analyst.policy_check import protected_classes, overlaps, owner, normalize

try:
    from tools.intent_change import http as ryu_http, read_back, GATE, RYU
except Exception:  # pragma: no cover
    GATE = 'http://10.9.8.182:8787/api/v1/validate'
    RYU = 'http://10.200.0.70:8080'
    import urllib.request
    _OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def ryu_http(method, url, body=None, timeout=20):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={'Content-Type': 'application/json', 'Accept': 'application/json'})
        with _OPENER.open(req, timeout=timeout) as r:
            text = r.read().decode()
        return json.loads(text) if text.strip() else None

    def read_back(table, f):
        out = []
        for e in table:
            if (e.get('cookie') == f['cookie'] and e.get('priority') == f['priority']
                    and e.get('table_id') == f.get('table_id', 0)):
                out.append(e)
        return out

AI_COOKIE_PREFIX = 0x4149
COOKIE_MASK = 0xffffffffffffffff


def ai_cookie(identity):
    digest = hashlib.sha256(identity.encode()).hexdigest()
    return (AI_COOKIE_PREFIX << 48) | int(digest[:12], 16)


def dpid_int(nsot, name):
    return int(nsot['switches'][name]['dpid'], 16)


def _table_for(nsot, name):
    return 100 if nsot['switches'][name].get('driver') == 'procurve' else 0


def _host_by_ip(nsot, ip):
    for h, spec in nsot['hosts'].items():
        if spec.get('ip') and spec['ip'].split('/')[0] == str(ip):
            return h, spec
    return None, None

def _host_on_port(nsot, device, port_no):
    """Reverse NSOT lookup: IP of the host attached to (device, OpenFlow port)."""
    if port_no is None:
        return None
    ofp = nsot['switches'].get(device, {}).get('openflow_ports', {})
    for h, spec in nsot['hosts'].items():
        att = spec.get('attachment') or {}
        if att.get('switch') == device and ofp.get(att.get('interface')) == port_no:
            return ((spec.get('ip') or '').split('/')[0]) or None
    return None


def _flows_on(snapshot, device):
    rec = (snapshot.get('records') or {}).get(device + ':flow') or {}
    body = rec.get('body')
    if not body:
        return []
    try:
        parsed = json.loads(body) if isinstance(body, str) else body
    except (ValueError, TypeError):
        return []
    out = []
    if isinstance(parsed, dict):
        for rows in parsed.values():
            if isinstance(rows, list):
                out.extend(r for r in rows if isinstance(r, dict))
    elif isinstance(parsed, list):
        out = [r for r in parsed if isinstance(r, dict)]
    return out


def _dominant_dst(snapshot, device, src_ip):
    """The ipv4_dst src_ip sends the most to on this switch (busiest matching flow)."""
    best, best_cnt = None, -1
    for f in _flows_on(snapshot, device):
        m = normalize(f.get('match') or {})
        if m.get('ipv4_src') == src_ip and m.get('ipv4_dst'):
            cnt = f.get('packet_count') or 0
            if cnt > best_cnt:
                best, best_cnt = m.get('ipv4_dst'), cnt
    return best



def _connected(snapshot):
    rec = snapshot.get('records', {}).get('connected', {})
    try:
        return {int(x) for x in json.loads(rec['body'])} if rec.get('ok') else set()
    except (ValueError, TypeError, KeyError):
        return set()


def build_candidate(det, nsot, snapshot):
    """Turn a detection into a response plan, or None when no flow remedy applies.

    Returns a dict: kind, name, flows[], remove[], note, vendor_limit, switch.
    """
    threat = det['threat']
    device = det.get('device')

    if threat == 'link_failure':
        # No OpenFlow-flow remedy: a down link/port or an absent datapath needs a
        # port-mod / physical action, which the B2 flow API cannot express.
        return {'kind': 'advisory', 'name': 'Link failure: alert only', 'flows': [], 'remove': [],
                'switch': device, 'vendor_limit': None,
                'note': 'Detection required; automated flow response not applicable (needs port-mod/physical). '
                        'Fallback: raise alert + (optional) reroute via standby link is out of flow scope.'}

    if threat == 'unauthorized_flow':
        # Remove exactly the rogue rule (same identity), strict delete.
        entry = {'dpid': dpid_int(nsot, device), 'table_id': det.get('table_id', 0),
                 'priority': det.get('priority'), 'cookie': det['cookie'],
                 'cookie_mask': COOKIE_MASK, 'match': normalize(det.get('match', {}))}
        return {'kind': 'remove', 'name': 'Remove unauthorized flow cookie %#x on %s' % (det['cookie'], device),
                'flows': [], 'remove': [entry], 'switch': device, 'vendor_limit': None,
                'note': 'Strict-delete the unknown-owner rule (%s).' % det.get('owner', 'unknown')}

    if threat in ('port_scan', 'traffic_flood'):
        src = det.get('src')
        host, spec = (_host_by_ip(nsot, src) if src else (None, None))
        # For a flood the detection is per-port; try to read the source ip from
        # the port's host attachment if the port maps to a known host.
        in_port = None
        if host:
            attach = spec['attachment']
            if attach['switch'] == device:
                in_port = nsot['switches'][device]['openflow_ports'].get(attach['interface'])
        if threat == 'traffic_flood' and det.get('port') is not None:
            # A flood is detected per-port (the rate finding carries no src/dst). Scope
            # the drop to the offending HOST PAIR when resolvable, so we stop the flood
            # between h1 and h2 rather than blackholing everything h1 sends:
            #   src = host attached to the flooded ingress port (NSOT reverse lookup)
            #   dst = the host src is actually blasting (busiest dst in the flow table)
            # Graceful fallback to src-only, then whole-port, if a field is unknown.
            if in_port is None:
                in_port = det.get('port')
            if src is None:
                src = _host_on_port(nsot, device, det.get('port'))
        flood_dst = (det.get('dst') or
                     (_dominant_dst(snapshot, device, str(src).split('/')[0])
                      if (threat == 'traffic_flood' and src) else None))
        if threat == 'traffic_flood' and not (src and flood_dst):
            # Flood containment targets ONLY the host pair (src -> dst). If BOTH ends cannot
            # be resolved, refuse to fall back to a host-wide or whole-port drop -- alert instead.
            return {'kind': 'advisory',
                    'name': 'traffic_flood on %s: alert only (host pair unresolved)' % device,
                    'flows': [], 'remove': [], 'switch': device, 'vendor_limit': None,
                    'note': 'Flood detected but the src->dst host pair could not be resolved; '
                            'refusing a host-wide or port-wide drop, alerting instead.'}
        table = _table_for(nsot, device)
        match = {'eth_type': 2048}
        if src:
            match['ipv4_src'] = str(src).split('/')[0]
        if flood_dst:
            match['ipv4_dst'] = str(flood_dst).split('/')[0]
        if in_port is not None:
            match['in_port'] = in_port
        ident = '%s-%s-%s-%s' % (threat, device, src, det.get('fingerprint'))
        flow = {'dpid': dpid_int(nsot, device), 'table_id': table, 'priority': 400,
                'cookie': ai_cookie(ident), 'match': match, 'actions': []}
        vendor_limit = None
        note = 'Install a drop rule for the offending source at ingress.'
        if threat == 'traffic_flood' and nsot['switches'][device].get('driver') == 'procurve':
            vendor_limit = ('HP ProCurve (OpenFlow 1.3) does not support per-flow meters/rate-limit in this lab; '
                            'falling back to a drop rule instead of policing.')
            note = 'Flood response: meter unsupported on this vendor switch -> drop fallback.'
        return {'kind': 'add', 'name': '%s response: drop %s on %s' % (threat, src or 'source', device),
                'flows': [flow], 'remove': [], 'switch': device,
                'vendor_limit': vendor_limit, 'note': note}

    # Open-ended diagnosis: anything with no specific OpenFlow remedy becomes an alert-only
    # advisory (recorded and surfaced, never auto-enacted).
    return {'kind': 'advisory', 'name': 'Diagnosed issue: %s (alert only)' % (det.get('issue_type') or threat),
            'flows': [], 'remove': [], 'switch': device, 'vendor_limit': None,
            'note': 'Open-ended diagnosis; no automated OpenFlow remedy applies -- alert only.'}


def build_response_candidates(det, nsot, snapshot):
    """A small menu of VALID, safety-bounded response options for one detection,
    for the AI to choose from. Always includes a no-change option so the model can
    decline. Each option is a complete plan plus plain-text criteria for the AI."""
    action = build_candidate(det, nsot, snapshot)
    no_change = {'kind': 'no_change', 'name': 'No change (keep observing)', 'flows': [], 'remove': [],
                 'vendor_limit': None, 'note': 'No configuration change; the finding stays on the report.'}
    cands = []
    if action is not None and action['kind'] == 'advisory':
        cands.append({'candidate_id': 'alert', 'plan': action,
                      'criteria': 'Raise an alert only. A down link / admin-down port / absent datapath cannot be '
                                  'remedied by an OpenFlow flow; it needs a human or a physical fix. Prefer this for link failures.'})
    elif action is not None and action['kind'] == 'remove':
        cands.append({'candidate_id': 'remove_flow', 'plan': action,
                      'criteria': 'Strict-delete the exact unauthorized flow (an unknown-owner cookie). Choose this when a '
                                  'rogue or unexpected rule should be removed to restore the intended policy and protected traffic.'})
    elif action is not None and action['kind'] == 'add':
        cands.append({'candidate_id': 'drop_source', 'plan': action,
                      'criteria': 'Install a drop rule for the offending source at its ingress to actively contain the %s. '
                                  'Choose this when the evidence clearly identifies a hostile source and containment will not '
                                  'disrupt protected or legitimate traffic.' % det['threat']})
    cands.append({'candidate_id': 'no_change', 'plan': no_change,
                  'criteria': 'Take no action and keep observing. Choose this when the evidence is weak, ambiguous, stale, '
                              'expected baseline, or when acting could disrupt legitimate traffic.'})
    return cands


def _read_env(path):
    values = {}
    try:
        for line in open(path):
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                values[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


JEV_INSTRUCTIONS = (
    'Select exactly one response action for a detected SDN threat, using the supplied evidence. '
    'You are an advisory selector, not an executor; the chosen action is still validated and gated before any write. '
    'Prefer no_change when the evidence is weak, ambiguous, stale, or expected baseline, or when acting could disrupt '
    'protected traffic (management, DHCP, DNS) or legitimate flows. Choose an active response (remove a rogue flow, or '
    'drop a hostile source) only when the evidence clearly warrants containment.')


def ai_select(det, candidates, runs_root, env_path='/etc/sdn/sdn.env', timeout=30):
    """Let the configured AI selector (Jev) choose one candidate for this detection.
    Talks to the Jev Choice API directly with the standard library (the sdn_analyst.jev
    module can't be imported in the UI venv — it transitively needs jsonschema — so we
    reuse the service's API contract, not the module). Returns (plan, ai_info). AI-ONLY:
    the model's choice is the sole decider; if Jev is unreachable or errors, this falls
    back to no_change (NO response), never to a code-chosen action."""
    # AI-only: the fallback is "do nothing", not the code-built action.
    default = next((c['plan'] for c in candidates if c['candidate_id'] == 'no_change'),
                   candidates[0]['plan'])
    if len(candidates) < 2:
        return default, {'decided_by': 'no_ai', 'reason': 'single option'}
    env = _read_env(env_path)
    key = env.get('jev-api-key')
    if not key:
        return default, {'decided_by': 'no_ai', 'reason': 'AI selector not configured'}
    base = (env.get('jev-base-url') or 'https://api.typesafe.ai').rstrip('/')
    if not base.endswith('/v1'):
        base += '/v1'
    model = env.get('jev-model') or 'jev-1.14.0'
    options = {c['candidate_id']: c['criteria'] for c in candidates}
    state = {'project': 'sdn-hardware', 'purpose': 'threat_response_selection',
             'threat': det.get('threat'), 'severity': det.get('severity'), 'device': det.get('device'),
             'observation': det.get('observation'), 'evidence': det.get('evidence')}
    payload = {'model': model, 'state': state,
               'questions': {'action': {'type': 'choice', 'instructions': JEV_INSTRUCTIONS, 'criteria': options}}}
    try:
        import urllib.request
        raw = json.dumps(payload, allow_nan=False).encode()
        if len(raw) > 60000:
            return default, {'decided_by': 'no_ai', 'reason': 'decision context too large'}
        if key.encode() in raw:
            return default, {'decided_by': 'no_ai', 'reason': 'credential in payload; blocked'}
        req = urllib.request.Request(base + '/systemone', data=raw, method='POST',
            headers={'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json',
                     'User-Agent': 'sdn-autopilot/1.0'})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            answer = json.loads(resp.read())
        choice_block = (answer.get('answers') or {}).get('action') or {}
        choice = choice_block.get('choice')
        if choice not in options:
            return default, {'decided_by': 'no_ai', 'reason': 'selector returned an unoffered choice'}
        plan = next(c['plan'] for c in candidates if c['candidate_id'] == choice)
        info = {'decided_by': 'ai', 'model': answer.get('model') or model, 'choice': choice,
                'confidence': choice_block.get('confidence')}
        try:
            d = Path(runs_root) / 'jev'
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
            with open(d / 'decisions.jsonl', 'a') as f:
                f.write(json.dumps({'at': time.time(), 'fingerprint': det.get('fingerprint'),
                                    'threat': det.get('threat'), 'device': det.get('device'),
                                    'choice': choice, 'confidence': info['confidence'], 'model': info['model']}) + '\n')
        except OSError:
            pass
        return plan, info
    except Exception as exc:
        return default, {'decided_by': 'no_ai', 'reason': ('%s: %s' % (type(exc).__name__, exc))[:200]}


def safety_check(candidate, nsot, snapshot):
    """Autopilot's own guard, reusing the B2 protected-traffic definition. Returns
    (ok, reasons). Belt-and-braces: the b4-gate + the controller policy also apply."""
    reasons = []
    connected = _connected(snapshot)
    by_dpid = {int(sw['dpid'], 16): name for name, sw in nsot['switches'].items()}
    mgmt = nsot['management']['subnet']
    for f in candidate.get('flows', []):
        if f['dpid'] not in by_dpid:
            reasons.append('unknown switch dpid %s' % f['dpid'])
        elif f['dpid'] not in connected:
            reasons.append('switch %s not connected' % by_dpid.get(f['dpid'], f['dpid']))
        if f.get('cookie', 0) >> 48 != AI_COOKIE_PREFIX:
            reasons.append('cookie %#x outside AI namespace' % f.get('cookie', 0))
        # Hard invariant: never touch the out-of-band management subnet.
        m = normalize(f.get('match', {}))
        for key in ('ipv4_src', 'ipv4_dst'):
            v = m.get(key)
            if v is None:
                continue
            try:
                if ipaddress.ip_network(str(v), strict=False).overlaps(ipaddress.ip_network(mgmt, strict=False)):
                    reasons.append('refusing to match the management subnet %s' % mgmt)
            except ValueError:
                pass
        # DNS/DHCP preservation is enforced at enact time by the b4-gate (static
        # protected-traffic rejection + functional ping tests) and, defence in
        # depth, applies before any physical write. A broad drop that would
        # disrupt protected service is therefore rejected by the gate, not here.
    for e in candidate.get('remove', []):
        if e['dpid'] not in connected:
            reasons.append('switch for removal not connected')
        # Only ever remove an unknown-owner rule (defence in depth with detection).
        if owner(e.get('cookie', 0)) != 'another app':
            reasons.append('refusing to remove a known-owner rule (cookie %#x = %s)'
                           % (e.get('cookie', 0), owner(e.get('cookie', 0))))
    return (not reasons), reasons


def gate_candidate(candidate, nsot):
    """Build the b4-gate candidate JSON (same format the B2 runner submits)."""
    gateway = None
    try:
        import ipaddress
        gateway = str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip)
    except Exception:
        pass
    tests = []
    if gateway:
        tests = [{'from': h, 'to': gateway, 'expect': 'reachable'}
                 for h, s in sorted(nsot['hosts'].items()) if s.get('ip')]
    return {'name': candidate['name'], 'intent': 'autopilot ' + candidate['kind'],
            'requested_by': 'sdn-autopilot closed loop',
            'flows': candidate.get('flows', []), 'remove': candidate.get('remove', []),
            'tests': tests}


def validate_gate(candidate, nsot, timeout=1000):
    """POST to the b4-gate validate API; returns its reply (passed/verdict/...)."""
    reply = ryu_http('POST', GATE, gate_candidate(candidate, nsot), timeout=timeout)
    return reply or {}


def enact(candidate, ryu=RYU):
    """Write to the physical controller and read back. CALLER MUST have checked
    allow_hardware + gate pass. Reuses the intent runner's read_back."""
    flows = candidate.get('flows', [])
    remove = candidate.get('remove', [])
    connected = set(ryu_http('GET', ryu + '/stats/switches') or [])
    missing = sorted({f['dpid'] for f in flows + remove} - connected)
    if missing:
        return {'applied': False, 'error': 'dpid %s not connected' % missing, 'checks': []}
    for f in flows:
        ryu_http('POST', ryu + '/stats/flowentry/add', f)
    for f in remove:
        ryu_http('POST', ryu + '/stats/flowentry/delete_strict', f)
    time.sleep(1)

    def table(dpid):
        return (ryu_http('GET', '%s/stats/flow/%d' % (ryu, dpid)) or {}).get(str(dpid), [])
    checks = []
    for f in flows:
        hits = read_back(table(f['dpid']), f)
        checks.append({'check': 'rule installed', 'dpid': f['dpid'],
                       'ok': any(e.get('actions') == f['actions'] for e in hits)})
    for f in remove:
        checks.append({'check': 'rule removed', 'dpid': f['dpid'], 'ok': not read_back(table(f['dpid']), f)})
    after = set(ryu_http('GET', ryu + '/stats/switches') or [])
    checks.append({'check': 'all switches still connected', 'ok': after == connected})
    return {'applied': all(c['ok'] for c in checks), 'checks': checks}

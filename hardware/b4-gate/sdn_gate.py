#!/usr/bin/env python3
"""SDN hardware B4 gate (run by Jenkins sdn-hardware/flow-validation on Boulder).

A candidate OpenFlow change, for example one the AI analyst recommends, is
checked against the physical NSOT and then installed in a virtual copy of the
physical topology on the existing SDN virtual-lab VMs:

  mininet-ofm      Mininet builds the NSOT switches (same DPIDs and OpenFlow
                   port numbers), links, router and host, all named b4*.
  sdn-controllers  a separate Ryu runs the production apps (bootstrap,
                   ofctl_rest, gateway) on port 6653, REST on localhost:8090.

Ping tests run before and after the change. Only a PASS report may go on to
the hardware path, where B2 human approval still applies. The reference team's
virtual lab on the same VMs (Ryu 6633/8080, bridges cisco1..ovs2) is never
touched: everything here is b4-prefixed or under ~/sdn-b4.

Steps: validate, deploy, nsot, baseline, apply, verify, report, destroy.
VM passwords come from Jenkins credentials (SDNB4_MININET_PSW, SDNB4_CTL_PSW).
"""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from xml.sax.saxutils import escape

HERE = Path(__file__).resolve().parent
APPS = HERE / 'apps'
# The NSOT is pulled live from the controller on every run (the same file the
# production apps load); NSOT_PATH then points at that run's copy.
NSOT_FEED = os.environ.get('SDNB4_NSOT_URL', 'http://10.9.8.126:8810/nsot.json')
NSOT_PATH = None
KNOWN_HOSTS = HERE / 'known_hosts'
VMS = {
    'mininet': {'host': '10.9.8.132', 'user': 'mininet', 'secret': 'SDNB4_MININET_PSW', 'dir': '/home/mininet/sdn-b4'},
    'controller': {'host': '10.9.8.198', 'user': 'sdn', 'secret': 'SDNB4_CTL_PSW', 'dir': '/home/sdn/sdn-b4'},
}
CONTROLLER_LAN = '10.224.78.132'   # Mininet VM -> controller VM OpenFlow path
OF_PORT = 6653
REST_PORT = 8090
RYU = '/home/sdn/ryu-py3/bin/ryu-manager'
PREFIX = 'b4'
AI_COOKIE_PREFIX = 0x4149  # "AI": candidate flows own this cookie namespace
MATCH_FIELDS = {'in_port', 'eth_type', 'eth_src', 'eth_dst', 'ip_proto', 'ipv4_src', 'ipv4_dst',
                'tcp_src', 'tcp_dst', 'udp_src', 'udp_dst', 'icmpv4_type', 'icmpv4_code'}


class GateError(Exception):
    pass


# --------------------------------------------------------------------------- helpers

def load_nsot():
    if NSOT_PATH is None:
        raise GateError('no NSOT for this run; the validate step pulls it first')
    return json.loads(Path(NSOT_PATH).read_text())


def fetch_nsot(w):
    """Pull the current NSOT from the controller's feed; fail closed if unavailable."""
    global NSOT_PATH
    try:
        with urllib.request.urlopen(NSOT_FEED, timeout=10) as r:
            raw, headers = r.read(), r.headers
        json.loads(raw.decode())
    except (OSError, ValueError) as e:
        w.record('validate', 'pulled live NSOT from the controller', False, '%s: %s' % (NSOT_FEED, e))
        raise GateError('could not pull the live NSOT; refusing to test against a stale copy')
    digest = hashlib.sha256(raw).hexdigest()
    if headers.get('X-NSOT-SHA256') and headers['X-NSOT-SHA256'] != digest:
        w.record('validate', 'pulled live NSOT from the controller', False, 'hash mismatch in transfer')
        raise GateError('NSOT hash mismatch')
    w.file('nsot.json').write_bytes(raw)
    NSOT_PATH = w.file('nsot.json')
    meta = {'url': NSOT_FEED, 'source': headers.get('X-NSOT-Source'), 'sha256': digest,
            'last_modified': headers.get('Last-Modified'),
            'fetched_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    w.save('nsot-source.json', meta)
    w.record('validate', 'pulled live NSOT from the controller', True,
             '%s sha256 %s, modified %s' % (meta['source'], digest[:12], meta['last_modified']))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_hash(root):
    h = hashlib.sha256()
    for p in sorted(Path(root).rglob('*')):
        if p.is_file() and '__pycache__' not in p.parts and '.pytest_cache' not in p.parts:
            h.update(str(p.relative_to(root)).encode() + b'\0' + p.read_bytes())
    return h.hexdigest()


def dpids(nsot):
    return {int(sw['dpid'], 16): name for name, sw in nsot['switches'].items()}


def gateway_ip(nsot):
    return str(ipaddress.ip_interface(nsot['router']['lan_ip']).ip)


class Work:
    """The per-run directory: candidate, results and evidence."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)

    def file(self, name):
        return self.path / name

    def load(self, name, default=None):
        f = self.file(name)
        return json.loads(f.read_text()) if f.exists() else default

    def save(self, name, value):
        self.file(name).write_text(json.dumps(value, indent=2) + '\n')

    def record(self, stage, name, ok, detail=''):
        results = self.load('results.json', [])
        results.append({'stage': stage, 'name': name, 'ok': bool(ok), 'detail': detail,
                        'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())})
        self.save('results.json', results)
        print('[%s] %s: %s %s' % ('PASS' if ok else 'FAIL', stage, name, detail), flush=True)
        return ok


def _ssh_base(vm):
    v = VMS[vm]
    if v['secret'] not in os.environ:
        raise GateError('missing credential %s (Jenkins credential binding)' % v['secret'])
    opts = ['-o', 'UserKnownHostsFile=%s' % KNOWN_HOSTS, '-o', 'StrictHostKeyChecking=yes',
            '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password',
            '-o', 'ConnectTimeout=10', '-o', 'LogLevel=ERROR']
    return v, opts, dict(os.environ, SSHPASS=os.environ[v['secret']])


def ssh(vm, script, sudo=False, check=True, timeout=120, stdin=None):
    """Run a shell script on a VM. sudo reads the password from stdin, never argv."""
    v, opts, env = _ssh_base(vm)
    data = stdin
    if sudo:
        script = "sudo -S -p '' sh -c %s" % shlex.quote(script)
        data = os.environ[v['secret']] + '\n' + (stdin or '')
    p = subprocess.run(['sshpass', '-e', 'ssh'] + opts + ['%s@%s' % (v['user'], v['host']), script],
                       input=data, capture_output=True, text=True, timeout=timeout, env=env)
    if check and p.returncode:
        raise GateError('%s: command failed (%s): %s' % (vm, p.returncode, (p.stderr or p.stdout)[-600:]))
    return p


def upload(vm, sources, dest):
    v, opts, env = _ssh_base(vm)
    p = subprocess.run(['sshpass', '-e', 'scp', '-r', '-q'] + opts + [str(s) for s in sources] +
                       ['%s@%s:%s' % (v['user'], v['host'], dest)], capture_output=True, text=True,
                       timeout=120, env=env)
    if p.returncode:
        raise GateError('%s: upload failed: %s' % (vm, p.stderr[-400:]))


def rest(method, path, body=None):
    """Ryu REST on the controller VM, reached through SSH (it listens on localhost only)."""
    cmd = 'curl -s -m 10 -X %s http://127.0.0.1:%d%s' % (method, REST_PORT, path)
    if body is not None:
        cmd += " -H 'Content-Type: application/json' --data-binary @-"
    p = ssh('controller', cmd, check=False, timeout=30, stdin=json.dumps(body) if body is not None else None)
    if p.returncode:
        raise GateError('Ryu REST %s %s unavailable (curl %s)' % (method, path, p.returncode))
    return json.loads(p.stdout) if p.stdout.strip() else None


# --------------------------------------------------------------------------- validate

def validate_candidate(candidate, nsot):
    """Static checks against the NSOT. Returns a list of error strings."""
    errors = []
    if not isinstance(candidate, dict):
        return ['candidate must be a JSON object']
    flows = candidate.get('flows')
    if not isinstance(candidate.get('name'), str) or not candidate['name'].strip():
        errors.append('name is required')
    if not isinstance(flows, list) or not 1 <= len(flows) <= 20:
        return errors + ['flows must be a list of 1-20 flow entries']
    known = dpids(nsot)
    mgmt = ipaddress.ip_network(nsot['management']['subnet'])
    lan = ipaddress.ip_interface(nsot['router']['lan_ip']).network
    protected_tcp = set(nsot['protected_flows']['management']['tcp_ports'])
    protected_udp = set(nsot['protected_flows']['dhcp']['ports']) | set(nsot['protected_flows']['dns']['ports'])
    for i, f in enumerate(flows):
        tag = 'flow[%d]' % i
        if not isinstance(f, dict):
            errors.append(tag + ' must be an object')
            continue
        dp = f.get('dpid')
        if type(dp) is not int or dp not in known:
            errors.append('%s dpid %r is not an NSOT switch' % (tag, dp))
            continue
        name = known[dp]
        sw = nsot['switches'][name]
        ports = set(sw['openflow_ports'].values())
        want_table = 100 if sw['driver'] == 'procurve' else 0
        if f.get('table_id', 0) != want_table:
            errors.append('%s %s rules belong in table %d' % (tag, name, want_table))
        pr = f.get('priority')
        if type(pr) is not int or not 1 <= pr <= 65535:
            errors.append(tag + ' priority must be 1-65535')
        ck = f.get('cookie')
        if type(ck) is not int or ck >> 48 != AI_COOKIE_PREFIX:
            errors.append('%s cookie must be in the AI namespace 0x%04X000000000000' % (tag, AI_COOKIE_PREFIX))
        for t in ('idle_timeout', 'hard_timeout'):
            if type(f.get(t, 0)) is not int or not 0 <= f.get(t, 0) <= 86400:
                errors.append('%s %s must be 0-86400' % (tag, t))
        m = f.get('match', {})
        if not isinstance(m, dict):
            errors.append(tag + ' match must be an object')
            continue
        extra = set(m) - MATCH_FIELDS
        if extra:
            errors.append('%s unsupported match fields %s' % (tag, sorted(extra)))
        if 'in_port' in m and m['in_port'] not in ports:
            errors.append('%s in_port %r is not a data port of %s %s' % (tag, m['in_port'], name, sorted(ports)))
        if any(k in m for k in ('ip_proto', 'ipv4_src', 'ipv4_dst')) and m.get('eth_type') != 0x0800:
            errors.append(tag + ' IPv4 fields need eth_type 2048')
        if any(k in m for k in ('tcp_src', 'tcp_dst')) and m.get('ip_proto') != 6:
            errors.append(tag + ' TCP ports need ip_proto 6')
        if any(k in m for k in ('udp_src', 'udp_dst')) and m.get('ip_proto') != 17:
            errors.append(tag + ' UDP ports need ip_proto 17')
        if any(k in m for k in ('icmpv4_type', 'icmpv4_code')) and m.get('ip_proto') != 1:
            errors.append(tag + ' ICMP fields need ip_proto 1')
        for k in ('ipv4_src', 'ipv4_dst'):
            if k in m:
                try:
                    net = ipaddress.ip_network(str(m[k]), strict=False)
                except ValueError:
                    errors.append('%s %s is not an IPv4 address/prefix' % (tag, k))
                    continue
                if net.overlaps(mgmt):
                    errors.append('%s %s touches the management network %s' % (tag, k, mgmt))
        actions = f.get('actions', [])
        if not isinstance(actions, list):
            errors.append(tag + ' actions must be a list ([] means drop)')
            continue
        for a in actions:
            if not isinstance(a, dict) or a.get('type') != 'OUTPUT':
                errors.append('%s only OUTPUT actions (or [] to drop) are allowed' % tag)
            elif a.get('port') != 'CONTROLLER' and a.get('port') not in ports:
                errors.append('%s output port %r is not a data port of %s' % (tag, a.get('port'), name))
        if not actions:
            if m.get('ip_proto') == 6 and (protected_tcp & {m.get('tcp_src'), m.get('tcp_dst')}):
                errors.append(tag + ' drops protected management TCP traffic')
            if m.get('ip_proto') == 17 and (protected_udp & {m.get('udp_src'), m.get('udp_dst')}):
                errors.append(tag + ' drops protected DHCP/DNS traffic')
    tests = candidate.get('tests', [])
    if not isinstance(tests, list) or len(tests) > 10:
        errors.append('tests must be a list of at most 10 ping tests')
    else:
        for i, t in enumerate(tests):
            if not isinstance(t, dict) or t.get('from') not in nsot['hosts'] or \
                    t.get('expect') not in ('reachable', 'unreachable'):
                errors.append('tests[%d] needs from (an NSOT host), to and expect reachable|unreachable' % i)
                continue
            try:
                if ipaddress.ip_address(t.get('to')) not in lan:
                    errors.append('tests[%d] target must be inside %s' % (i, lan))
            except ValueError:
                errors.append('tests[%d] to must be an IPv4 address' % i)
    return errors


def ping_tests(candidate, nsot):
    """Candidate tests plus the protected default (every host reaches the gateway)."""
    tests = list(candidate.get('tests', []))
    gw = gateway_ip(nsot)
    for host in nsot['hosts']:
        if not any(t['from'] == host and t['to'] == gw for t in tests):
            tests.append({'from': host, 'to': gw, 'expect': 'reachable', 'default': True})
    return tests


# --------------------------------------------------------------------------- VM lifecycle

MININET_CLEANUP = r'''
d=/home/mininet/sdn-b4
if [ -f $d/topo.pid ] && grep -q b4_topo /proc/$(cat $d/topo.pid)/cmdline 2>/dev/null; then
  kill -TERM $(cat $d/topo.pid); for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 $(cat $d/topo.pid) 2>/dev/null || break; sleep 1; done
  kill -KILL $(cat $d/topo.pid) 2>/dev/null
fi
rm -f $d/topo.pid $d/ready.json
for b in $(ovs-vsctl list-br | grep '^b4'); do ovs-vsctl del-br $b; done
for i in $(ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | grep '^b4'); do ip link del $i 2>/dev/null; done
pkill -f 'mininet:[b]4' 2>/dev/null
pkill -f '[s]dn-b4/b4_topo.py' 2>/dev/null
echo "b4 bridges left: $(ovs-vsctl list-br | grep -c '^b4')"
'''

CONTROLLER_CLEANUP = r'''
d=/home/sdn/sdn-b4
if [ -f $d/ryu.pid ] && grep -q sdn-b4 /proc/$(cat $d/ryu.pid)/cmdline 2>/dev/null; then
  kill $(cat $d/ryu.pid); sleep 2; kill -9 $(cat $d/ryu.pid) 2>/dev/null
fi
pkill -f '[s]dn-b4/apps/bootstrap_controller' 2>/dev/null; sleep 1
rm -f $d/ryu.pid
'''

# Start a detached process (new session, only the log file open) and write its pid.
# A plain `nohup ... &` kept the SSH session's pipes open and hung the call.
LAUNCH = ("import subprocess,sys; log=open(sys.argv[1],'ab'); "
          "p=subprocess.Popen(sys.argv[3:],stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,"
          "start_new_session=True,close_fds=True); open(sys.argv[2],'w').write(str(p.pid))")


def launch(log, pidfile, argv, python='python3'):
    return '%s -c %s %s %s %s' % (python, shlex.quote(LAUNCH), log, pidfile, ' '.join(shlex.quote(a) for a in argv))


def step_validate(w, args):
    fetch_nsot(w)
    nsot = load_nsot()
    try:
        candidate = json.loads(Path(args.candidate).read_text())
    except (OSError, ValueError, TypeError) as e:
        w.record('validate', 'candidate is JSON', False, str(e))
        raise GateError('candidate is not readable JSON')
    errors = validate_candidate(candidate, nsot)
    w.save('candidate.json', candidate)
    w.save('identity.json', {
        'candidate_sha256': hashlib.sha256(json.dumps(candidate, sort_keys=True).encode()).hexdigest(),
        'nsot_sha256': sha256(NSOT_PATH), 'nsot_source': w.load('nsot-source.json'),
        'gate_tree_sha256': tree_hash(HERE),
        'apps': {str(p.relative_to(APPS)): sha256(p) for p in sorted(APPS.rglob('*.py'))}})
    if not w.record('validate', 'candidate matches NSOT and safety rules', not errors, '; '.join(errors)):
        raise GateError('static validation failed')


def step_deploy(w, args):
    """Spin up: own Ryu on the controller VM, then the b4 Mininet topology."""
    ssh('mininet', MININET_CLEANUP, sudo=True)
    ssh('controller', CONTROLLER_CLEANUP)
    busy = ssh('controller', 'ss -ltn | grep -E ":(%d|%d) " || true' % (OF_PORT, REST_PORT)).stdout.strip()
    if busy:
        raise GateError('controller VM ports %d/%d are already in use: %s' % (OF_PORT, REST_PORT, busy))
    c = VMS['controller']['dir']
    ssh('controller', 'rm -rf %s/apps && mkdir -p %s' % (c, c))
    upload('controller', [APPS], c + '/')
    upload('controller', [NSOT_PATH], c + '/apps/nsot.json')  # the live NSOT pulled for this run
    argv = [RYU, '--ofp-listen-host', CONTROLLER_LAN, '--ofp-tcp-listen-port', str(OF_PORT),
            '--wsapi-host', '127.0.0.1', '--wsapi-port', str(REST_PORT), c + '/apps/bootstrap_controller.py',
            'ryu.app.ofctl_rest', c + '/apps/gateway_app.py']
    ssh('controller', 'find %s/apps -name __pycache__ -prune -exec rm -rf {} +; cd %s/apps && DJ_GATEWAY_NSOT=%s/apps/nsot.json %s'
        % (c, c, c, launch(c + '/ryu.log', c + '/ryu.pid', argv)), timeout=30)
    for _ in range(30):
        try:
            if rest('GET', '/stats/switches') is not None:
                break
        except (GateError, ValueError):
            pass
        time.sleep(1)
    else:
        log = ssh('controller', 'tail -20 %s/ryu.log' % c, check=False).stdout
        w.record('deploy', 'controller apps started (bootstrap, ofctl_rest, gateway)', False, log[-500:])
        raise GateError('Ryu did not start on the controller VM')
    w.record('deploy', 'controller apps started (bootstrap, ofctl_rest, gateway)', True,
             'ryu %s:%d, REST localhost:%d' % (CONTROLLER_LAN, OF_PORT, REST_PORT))
    m = VMS['mininet']['dir']
    ssh('mininet', 'mkdir -p %s' % m)
    upload('mininet', [HERE / 'vm' / 'b4_topo.py', NSOT_PATH], m + '/')
    ssh('mininet', 'cd %s && %s' % (m, launch(m + '/topo.log', m + '/topo.pid',
        ['python3', m + '/b4_topo.py', '--nsot', m + '/nsot.json', '--controller', '%s:%d' % (CONTROLLER_LAN, OF_PORT)])),
        sudo=True, timeout=30)
    for _ in range(60):
        if ssh('mininet', 'test -f %s/ready.json' % m, check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        log = ssh('mininet', 'tail -20 %s/topo.log' % m, check=False).stdout
        w.record('deploy', 'Mininet topology from NSOT up', False, log[-500:])
        raise GateError('Mininet topology did not start')
    ready = json.loads(ssh('mininet', 'cat %s/ready.json' % m).stdout)
    w.save('mininet-ready.json', ready)
    w.record('deploy', 'Mininet topology from NSOT up', True, 'bridges %s' % ', '.join(ready['bridges']))


def step_nsot(w, args):
    """The controller admits exactly the NSOT datapaths with the NSOT port numbers."""
    nsot = load_nsot()
    want = dpids(nsot)
    connected = set()
    for _ in range(45):
        connected = set(rest('GET', '/stats/switches') or [])
        if connected == set(want):
            break
        time.sleep(2)
    ok = w.record('nsot', 'controller admitted exactly the NSOT datapaths', connected == set(want),
                  ', '.join(sorted(want.get(d, hex(d)) for d in connected)) or 'none connected')
    for dp, name in sorted(want.items(), key=lambda kv: kv[1]):
        try:
            desc = rest('GET', '/stats/portdesc/%d' % dp)[str(dp)]
            got = sorted(p['port_no'] for p in desc if isinstance(p['port_no'], int))
        except (GateError, ValueError, KeyError, TypeError) as e:
            got = str(e)
        expected = sorted(nsot['switches'][name]['openflow_ports'].values())
        ok &= w.record('nsot', '%s OpenFlow ports match NSOT' % name, got == expected,
                       'got %s want %s' % (got, expected))
    if not ok:
        raise GateError('virtual topology does not match the NSOT')
    time.sleep(3)  # let the gateway app record port states


def ping(host, target):
    ready = json.loads(ssh('mininet', 'cat %s/ready.json' % VMS['mininet']['dir']).stdout)
    pid = int(ready['hosts'][host])
    ssh('mininet', 'mnexec -a %d ping -c 2 -W 1 %s >/dev/null 2>&1' % (pid, target), sudo=True, check=False)
    out = ssh('mininet', 'mnexec -a %d ping -c 4 -i 0.3 -W 1 %s' % (pid, target), sudo=True, check=False).stdout
    m = re.search(r'(\d+) received', out)
    return int(m.group(1)) if m else 0


def run_pings(w, stage, tests):
    ok = True
    for t in tests:
        received = ping(t['from'], t['to'])
        passed = received >= 3 if t['expect'] == 'reachable' else received == 0
        label = '%s -> %s expect %s%s' % (t['from'], t['to'], t['expect'],
                                          ' (protected default)' if t.get('default') else '')
        ok &= w.record(stage, label, passed, '%d/4 replies' % received)
    return ok


def step_baseline(w, args):
    nsot = load_nsot()
    tests = [{'from': h, 'to': gateway_ip(nsot), 'expect': 'reachable', 'default': True} for h in nsot['hosts']]
    if not run_pings(w, 'baseline', tests):
        raise GateError('baseline connectivity failed before the candidate was installed')


def step_apply(w, args):
    candidate = w.load('candidate.json')
    for f in candidate['flows']:
        entry = dict(f)
        entry.setdefault('table_id', 0)
        entry.setdefault('actions', [])
        rest('POST', '/stats/flowentry/add', entry)
    time.sleep(2)
    ok = True
    for i, f in enumerate(candidate['flows']):
        table = (rest('GET', '/stats/flow/%d' % f['dpid']) or {}).get(str(f['dpid']), [])
        found = any(e.get('cookie') == f['cookie'] and e.get('priority') == f['priority'] and
                    e.get('table_id') == f.get('table_id', 0) for e in table)
        ok &= w.record('apply', 'flow[%d] installed and read back on dpid %d' % (i, f['dpid']), found,
                       '' if found else 'switch did not accept the rule')
    if not ok:
        raise GateError('candidate flows were not accepted by the virtual switches')


def step_verify(w, args):
    nsot = load_nsot()
    ok = run_pings(w, 'verify', ping_tests(w.load('candidate.json'), nsot))
    connected = set(rest('GET', '/stats/switches') or [])
    ok &= w.record('verify', 'all NSOT datapaths still connected', connected == set(dpids(nsot)),
                   '%d/%d' % (len(connected), len(dpids(nsot))))
    if not ok:
        raise GateError('the network does not behave as required after the candidate change')


def step_report(w, args):
    """Evidence + verdict. Safe to run after any failure."""
    nsot = load_nsot() if NSOT_PATH else None
    if nsot and w.file('mininet-ready.json').exists():
        for name in sorted(nsot['switches']):
            p = ssh('mininet', 'ovs-ofctl -O OpenFlow13 dump-flows %s%s' % (PREFIX, name), sudo=True, check=False)
            w.file('flows-%s.txt' % name).write_text(p.stdout + p.stderr)
        w.file('ryu.log').write_text(ssh('controller', 'tail -300 %s/ryu.log' % VMS['controller']['dir'],
                                         check=False).stdout)
        w.file('topo.log').write_text(ssh('mininet', 'tail -200 %s/topo.log' % VMS['mininet']['dir'],
                                          check=False).stdout)
    results = w.load('results.json', [])
    stages = ['validate', 'deploy', 'nsot', 'baseline', 'apply', 'verify']
    reached = {r['stage'] for r in results}
    passed = bool(results) and all(r['ok'] for r in results) and all(s in reached for s in stages)
    report = {
        'verdict': 'PASS' if passed else 'FAIL',
        'meaning': 'candidate may proceed to B2 human approval for hardware' if passed
        else 'candidate must not be applied to hardware',
        'candidate': w.load('candidate.json'), 'identity': w.load('identity.json'),
        'nsot': w.load('nsot-source.json'),
        'virtual_lab': {'mininet': 'mininet-ofm, b4-prefixed bridges', 'controller':
                        'sdn-controllers Ryu 4.34 :%d (bootstrap_controller + ofctl_rest + gateway_app)' % OF_PORT},
        'results': results,
        'limits': ['Arista/HP are emulated by OVS 2.0.2 with the physical DPIDs/port numbers and HP table 0->100; '
                   'vendor table restrictions and meters are not reproduced.',
                   'DHCP (Walker) and DNS (Sang) apps are not in the virtual copy; hosts use their NSOT IP/MAC, '
                   'or a static lab address while the NSOT has none.'],
        'finished_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    w.save('report.json', report)
    cases = []
    for r in results:
        body = '' if r['ok'] else '<failure message="%s"/>' % escape(r['detail'] or 'failed', {'"': '&quot;'})
        cases.append('<testcase classname="sdnb4.%s" name="%s">%s</testcase>'
                     % (r['stage'], escape(r['name'], {'"': '&quot;'}), body))
    w.file('gate-junit.xml').write_text(
        '<?xml version="1.0"?>\n<testsuite name="sdn-b4-gate" tests="%d" failures="%d">\n%s\n</testsuite>\n'
        % (len(results), sum(not r['ok'] for r in results), '\n'.join(cases)))
    print('VERDICT: %s (%d checks, %d failed)' % (report['verdict'], len(results),
                                                  sum(not r['ok'] for r in results)))


def step_destroy(w, args):
    out = ssh('mininet', MININET_CLEANUP, sudo=True, check=False)
    ssh('controller', CONTROLLER_CLEANUP, check=False)
    print('destroyed b4 lab: %s' % out.stdout.strip())


STEPS = {'validate': step_validate, 'deploy': step_deploy, 'nsot': step_nsot, 'baseline': step_baseline,
         'apply': step_apply, 'verify': step_verify, 'report': step_report, 'destroy': step_destroy}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('step', choices=sorted(STEPS))
    ap.add_argument('--work', default='run', help='per-run directory for results/evidence')
    ap.add_argument('--candidate', help='candidate JSON file (validate)')
    args = ap.parse_args()
    global NSOT_PATH
    w = Work(args.work)
    if w.file('nsot.json').exists():
        NSOT_PATH = w.file('nsot.json')  # the live NSOT pulled by this run's validate step
    try:
        STEPS[args.step](w, args)
    except GateError as e:
        print('GATE STOPPED: %s' % e, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

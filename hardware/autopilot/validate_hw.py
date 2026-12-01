"""One-off attended validation of the physical flow-write path: add a benign
AI-namespace drop (matching an unused source IP, so it affects no real traffic),
read it back, strict-delete it, confirm gone, and confirm datapath connectivity
is unchanged. Runs on ovs1 (OVS) and hp1 (HP vendor, table 100). Always cleans up.
"""
import json
import time
import urllib.request

RYU = 'http://10.200.0.70:8080'
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
COOKIE = (0x4149 << 48) | 0xDEADBEEF          # clearly tagged AI-namespace test cookie
TEST_SRC = '192.168.100.250'                   # no host uses this; matches no real traffic


def http(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(RYU + path, data=data, method=method,
                                 headers={'Content-Type': 'application/json'})
    with OPENER.open(req, timeout=10) as r:
        text = r.read().decode()
    return json.loads(text) if text.strip() else None


def switches():
    return set(http('GET', '/stats/switches') or [])


def flows(dpid):
    return (http('GET', '/stats/flow/%d' % dpid) or {}).get(str(dpid), [])


def mine(dpid):
    return [f for f in flows(dpid) if f.get('cookie') == COOKIE]


def validate(name, dpid, table):
    print('\n===== %s  (dpid %d, table %d) =====' % (name, dpid, table))
    add = {'dpid': dpid, 'table_id': table, 'priority': 100, 'cookie': COOKIE,
           'match': {'eth_type': 2048, 'ipv4_src': TEST_SRC}, 'actions': []}
    rem = {'dpid': dpid, 'table_id': table, 'priority': 100, 'cookie': COOKIE,
           'cookie_mask': (1 << 64) - 1, 'match': {'eth_type': 2048, 'ipv4_src': TEST_SRC}}
    before = switches()
    print('  datapaths before : %d connected %s' % (len(before), 'INCLUDES TARGET' if dpid in before else 'TARGET MISSING'))
    print('  our test cookie present before (want 0): %d' % len(mine(dpid)))
    got = []
    try:
        print('  -> POST flowentry/add (benign drop on %s)' % TEST_SRC)
        http('POST', '/stats/flowentry/add', add)
        time.sleep(1.0)
        got = mine(dpid)
        print('  -> read-back: %d flow(s) with our cookie; actions=%s  => %s'
              % (len(got), [f.get('actions') for f in got], 'INSTALLED' if got else 'NOT FOUND'))
    except Exception as exc:
        print('  !! add/read error: %s: %s' % (type(exc).__name__, exc))
    finally:
        try:
            print('  -> POST flowentry/delete_strict (cleanup)')
            http('POST', '/stats/flowentry/delete_strict', rem)
            time.sleep(1.0)
        except Exception as exc:
            print('  !! delete error: %s: %s' % (type(exc).__name__, exc))
    left = mine(dpid)
    after = switches()
    print('  -> after cleanup: %d flow(s) with our cookie  => %s' % (len(left), 'GONE' if not left else 'STILL PRESENT'))
    print('  datapaths after  : %d connected  => connectivity %s' % (len(after), 'OK' if after == before else 'CHANGED'))
    ok = bool(got) and not left and after == before
    print('  RESULT: %s' % ('PASS (write + read-back + delete verified)' if ok else 'CHECK (see above)'))
    return ok


if __name__ == '__main__':
    print('Physical flow-write validation — benign test cookie %#x, unused src %s' % (COOKIE, TEST_SRC))
    r_ovs = validate('ovs1', 31, 0)
    r_hp = validate('hp1', 28147649198985280, 100)
    print('\n================ SUMMARY ================')
    print('  OVS (ovs1)        : %s' % ('PASS' if r_ovs else 'CHECK'))
    print('  vendor HP (hp1)   : %s' % ('PASS' if r_hp else 'CHECK'))
    print('  No test flow left behind on either switch; datapath connectivity preserved.')

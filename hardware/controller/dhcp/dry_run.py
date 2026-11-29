"""Dry run: load the REAL NSOT and simulate a DHCP exchange from every host port.
Sends nothing to the network and doesn't need Ryu.

  ~/ryu/bin/python dry_run.py [path/to/nsot.json]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tests'))
import dhcp_core as dc  # noqa: E402
from test_dhcp_core import dhcp_frame  # noqa: E402

path = sys.argv[1] if len(sys.argv) > 1 else '/etc/sdn/nsot.json'
topo = dc.load_topology(path)
print('NSOT: %s' % path)
print('Router: %s port %s  mac %s  ip %s' % (topo.name(topo.router_dpid), topo.router_port, topo.router_mac, topo.router_ip))


def walk(engine, dpid, port, frame):
    hops = []
    for _ in range(12):
        out, frame = engine.handle(dpid, port, frame)
        hops.append('%s(%s->%s)' % (topo.name(dpid), port, out))
        if out is None:
            return hops, None, frame
        if topo.role(dpid, out) != dc.ROLE_LINK:
            return hops, (dpid, out), frame
        for a, b, _ in topo.links:
            if a == (dpid, out):
                dpid, port = b
                break
            if b == (dpid, out):
                dpid, port = a
                break
    return hops + ['LOOP'], None, frame


ok = True
for scenario, down in (('normal', set()), ('ovs1-ovs2 link down', {(topo.dpids['ovs1'], 3)})):
    print('\n== %s ==' % scenario)
    for dpid in sorted(topo.of_ports):
        for port in sorted(topo.of_ports[dpid]):
            if topo.role(dpid, port) != dc.ROLE_EDGE:
                continue
            e = dc.DhcpEngine(topo)
            for d, p in down:
                e.port_down(d, p, True)
            mac = '52:54:00:00:%02x:%02x' % (dpid & 0xff, port)
            hops, end, frame = walk(e, dpid, port, dhcp_frame(1, src_mac=mac, chaddr=mac))
            unicast = dc.bytes_to_mac(frame[0:6]) == topo.router_mac
            good_req = end == (topo.router_dpid, topo.router_port) and unicast
            offer = dhcp_frame(2, src_mac=topo.router_mac, eth_dst=mac, sport=67, dport=68, chaddr=mac)
            back_hops, back, _ = walk(e, topo.router_dpid, topo.router_port, offer)
            good_rep = back == (dpid, port)
            ok = ok and good_req and good_rep
            print('%-4s host on %s port %s' % ('PASS' if good_req and good_rep else 'FAIL', topo.name(dpid), port))
            print('     request: %s  unicast=%s' % (' > '.join(hops), unicast))
            print('     reply:   %s' % ' > '.join(back_hops))
print('\nRESULT: %s' % ('ALL PASS' if ok else 'FAILURES ABOVE'))
sys.exit(0 if ok else 1)

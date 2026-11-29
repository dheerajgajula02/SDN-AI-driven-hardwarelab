#!/usr/bin/env python3
"""B4 gate topology, run as root on the Mininet VM (Python 3.4, Mininet 2.3.0).

Builds the physical NSOT in Mininet: every switch keeps its DPID and OpenFlow
port numbers, plus the router (192.168.100.1, its real MAC) and host1. All
names carry the b4 prefix so the reference lab's bridges are never touched.
Writes ready.json, then waits for SIGTERM and removes only its own network.
"""
import argparse
import json
import os
import signal
import sys
import time

from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

PREFIX = 'b4'
LAB_HOSTS = {'host1': {'ip': '192.168.100.100/24', 'mac': '02:5d:b4:00:01:00'}}


def stop(signum, frame):
    raise SystemExit(0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--nsot', required=True)
    ap.add_argument('--controller', required=True)
    args = ap.parse_args()
    with open(args.nsot) as f:
        nsot = json.load(f)
    ctl_ip, ctl_port = args.controller.split(':')
    signal.signal(signal.SIGTERM, stop)
    setLogLevel('info')

    net = Mininet(controller=None, switch=OVSSwitch, autoSetMacs=False, build=False)
    net.addController(PREFIX + 'c0', controller=RemoteController, ip=ctl_ip, port=int(ctl_port))
    switches = {}
    for name, sw in sorted(nsot['switches'].items()):
        switches[name] = net.addSwitch(PREFIX + name, dpid=sw['dpid'], protocols='OpenFlow13', failMode='secure')
    router = nsot['router']
    r = net.addHost(PREFIX + 'router', ip=router['lan_ip'], mac=router['data_mac'])
    hosts = {}
    prefix = router['lan_ip'].split('/')[1]
    for i, name in enumerate(sorted(nsot['hosts'])):
        spec = nsot['hosts'][name]
        default = LAB_HOSTS.get(name, {'ip': '192.168.100.%d/%s' % (200 + i, prefix), 'mac': '02:5d:b4:00:%02x:00' % (i + 1)})
        ip = spec.get('ip') or default['ip']   # the NSOT address once recorded, else a lab default
        if '/' not in ip:
            ip = '%s/%s' % (ip, prefix)
        hosts[name] = net.addHost(PREFIX + name, ip=ip, mac=spec.get('mac') or default['mac'])

    def of(name, iface):
        return nsot['switches'][name]['openflow_ports'][iface]

    for link in nsot['links']:
        net.addLink(switches[link['a']], switches[link['b']],
                    port1=of(link['a'], link['a_interface']), port2=of(link['b'], link['b_interface']))
    att = router['attachment']
    net.addLink(switches[att['switch']], r, port1=of(att['switch'], att['interface']))
    for name, spec in sorted(nsot['hosts'].items()):
        a = spec['attachment']
        net.addLink(switches[a['switch']], hosts[name], port1=of(a['switch'], a['interface']))

    # Every NSOT data port must exist, even with nothing recorded on it yet
    # (e.g. a newly added host-facing NIC): give it a silent stub host.
    used = {(l['a'], of(l['a'], l['a_interface'])) for l in nsot['links']}
    used |= {(l['b'], of(l['b'], l['b_interface'])) for l in nsot['links']}
    used.add((att['switch'], of(att['switch'], att['interface'])))
    used |= {(s['attachment']['switch'], of(s['attachment']['switch'], s['attachment']['interface']))
             for s in nsot['hosts'].values()}
    stubs = []
    for name, sw in sorted(nsot['switches'].items()):
        for iface, port in sorted(sw['openflow_ports'].items(), key=lambda kv: kv[1]):
            if (name, port) not in used:
                stub = net.addHost('%sx%s%d' % (PREFIX, name, port))
                net.addLink(switches[name], stub, port1=port)
                stubs.append(stub)

    try:
        net.build()
        net.start()
        for node in [r] + list(hosts.values()) + stubs:
            node.cmd('sysctl -qw net.ipv6.conf.all.disable_ipv6=1')
        for name, sw in nsot['switches'].items():
            if sw['driver'] == 'procurve':
                # HP keeps its vendor pipeline: table 0 passes to table 100 (default drop).
                switches[name].dpctl('add-flow', 'table=0,priority=0,actions=goto_table:100')
        state = {'pid': os.getpid(), 'bridges': [s.name for s in switches.values()],
                 'hosts': dict((n, h.pid) for n, h in hosts.items()), 'router': r.pid,
                 'controller': args.controller, 'started': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        with open('ready.json', 'w') as f:
            json.dump(state, f, indent=2)
        print('READY %s' % json.dumps(state))
        sys.stdout.flush()
        while True:
            time.sleep(1)
    finally:
        try:
            os.remove('ready.json')
        except OSError:
            pass
        net.stop()


if __name__ == '__main__':
    main()

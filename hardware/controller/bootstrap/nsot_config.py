"""NSOT-driven OpenFlow configuration: validation and the per-switch configuration plan (2026-11-30).

The same validate() and commands() as the operator CLI tools/bootstrap.py (--plan / --verify / --apply), so the
controller's REST API (GET /nsot/plan) serves exactly what --apply would send. Applying stays CLI-only on purpose:
it briefly interrupts the data plane and needs the switch logins, which the controller's Ryu process does not hold.
"""
import ipaddress
import re

EXPECTED = {
    'arista1': ('10.200.0.64', 'eos', 'Management1'),
    'arista2': ('10.200.0.61', 'eos', 'Management1'),
    'hp1': ('10.200.0.65', 'procurve', '24'),
    'ovs1': ('10.200.0.63', 'ovs', 'eno1'),
    'ovs2': ('10.200.0.62', 'ovs', 'eno1'),
}


def validate(nsot):
    """Fail before any connection when scope, management separation or wiring is invalid."""
    first, last = map(ipaddress.ip_address, ['10.200.0.60', '10.200.0.70'])
    scope = nsot['access_scope']
    if scope['first_ip'] != str(first) or scope['last_ip'] != str(last):
        raise ValueError('The user-authorized access scope cannot be widened by the NSOT')
    addresses = [nsot['controller']['ip'], nsot['management']['switch_ip'], nsot['router']['mgmt_ip']]
    addresses += [s['mgmt_ip'] for s in nsot['switches'].values()]
    if any(not first <= ipaddress.ip_address(ip) <= last for ip in addresses):
        raise ValueError('NSOT contains an address outside the authorized machine range')
    if nsot['controller']['ip'] != '10.200.0.70':
        raise ValueError('Controller does not match the verified assignment')
    c = nsot['controller']
    if (c['openflow_version'], c['transport'], c['openflow_port'], c['rest_port']) != ('1.3', 'tcp', 6653, 8080):
        raise ValueError('Expected OpenFlow 1.3 TCP/6653 and REST/8080')
    if set(nsot['switches']) != set(EXPECTED):
        raise ValueError('Expected exactly the five verified data-plane switches')
    dpids = set()
    for name, sw in nsot['switches'].items():
        if (sw['mgmt_ip'], sw['driver'], sw['management_interface']) != EXPECTED[name]:
            raise ValueError('Device assignment or management interface changed: ' + name)
        if sw['management_interface'] in sw['data_interfaces']:
            raise ValueError('Management interface included in OpenFlow: ' + name)
        if set(sw['data_interfaces']) != set(sw['openflow_ports']):
            raise ValueError('Data interfaces and OpenFlow mapping differ: ' + name)
        if len(sw['data_interfaces']) != len(set(sw['data_interfaces'])):
            raise ValueError('Duplicate data interface')
        for interface in sw['data_interfaces']:
            if not re.fullmatch(r'[A-Za-z0-9/]+', interface):
                raise ValueError('Unsafe interface name')
        ports = list(sw['openflow_ports'].values())
        if any(type(p) is not int or not 0 < p < 0xffffff00 for p in ports) or len(set(ports)) != len(ports):
            raise ValueError('Invalid or duplicate OpenFlow port')
        if not re.fullmatch(r'[0-9a-f]{16}', sw['dpid']) or sw['dpid'] in dpids:
            raise ValueError('Invalid or duplicate DPID')
        dpids.add(sw['dpid'])
        if sw['driver'] == 'ovs' and not re.fullmatch(r'[A-Za-z0-9_-]+', sw['bridge']):
            raise ValueError('Unsafe bridge name')
        if sw['driver'] == 'procurve':
            if sw['management_vlan'] != 200 or sw['data_vlan'] == 200:
                raise ValueError('HP management VLAN must remain separate')
            if sw['data_vlan'] != 100 or sw['instance'] != 'lab9' or sw['controller_id'] != 1:
                raise ValueError('Unexpected HP instance assignment')
    occupied = set()
    for link in nsot['links']:
        for side in ['a', 'b']:
            name, interface = link[side], link[side + '_interface']
            if name not in nsot['switches'] or interface not in nsot['switches'][name]['data_interfaces']:
                raise ValueError('Link references an unknown switch or data interface')
            if (name, interface) in occupied:
                raise ValueError('An interface has more than one peer')
            occupied.add((name, interface))
    for kind in ['management', 'dns', 'dhcp']:
        if kind not in nsot['protected_flows']:
            raise ValueError('Missing protected traffic definition: ' + kind)


def commands(sw, controller):
    target = 'tcp:%s:%s' % (controller['ip'], controller['openflow_port'])
    if sw['driver'] == 'eos':
        return ['enable', 'terminal length 0', 'configure terminal', 'openflow', 'shutdown',
                'bind mode interface', 'bind interface ' + ','.join(sw['data_interfaces']),
                'controller ' + target, 'exit', 'no shutdown', 'end', 'show openflow', 'show openflow ports']
    if sw['driver'] == 'procurve':
        # Disable only our named instance before modifying it. Management VLAN 200 is never changed.
        return ['no page', 'configure terminal', 'openflow instance %s disable' % sw['instance'],
                'vlan %s' % sw['data_vlan'], 'name SDN_DATA',
                'untagged ' + ','.join(sw['data_interfaces']), 'exit', 'openflow',
                'controller-id %s ip %s port %s controller-interface vlan %s' % (
                    sw['controller_id'], controller['ip'], controller['openflow_port'], sw['management_vlan']),
                'instance ' + sw['instance'], 'member vlan %s' % sw['data_vlan'],
                'controller-id %s' % sw['controller_id'], 'version 1.3 only', 'enable',
                'exit', 'enable', 'exit', 'end', 'show openflow instance ' + sw['instance']]
    bridge = sw['bridge']
    parts = ['ovs-vsctl --may-exist add-br ' + bridge,
             'set Bridge %s protocols=OpenFlow13 other-config:datapath-id=%s' % (bridge, sw['dpid']),
             'set-fail-mode %s secure' % bridge, 'set-controller %s %s' % (bridge, target)]
    for interface in sw['data_interfaces']:
        parts += ['--may-exist add-port %s %s' % (bridge, interface),
                  'set Interface %s ofport_request=%s' % (interface, sw['openflow_ports'][interface])]
    return [' -- '.join(parts), 'ip link set %s up' % bridge]

"""Validate the physical data graph before making any network requests."""
import ipaddress

ROLES = {'arista1': '10.200.0.64', 'arista2': '10.200.0.61',
         'hp1': '10.200.0.65', 'ovs1': '10.200.0.63', 'ovs2': '10.200.0.62'}


def allowed_ip(value):
    ip = ipaddress.ip_address(value)
    if not ipaddress.ip_address('10.200.0.60') <= ip <= ipaddress.ip_address('10.200.0.70'):
        raise ValueError('Address outside authorized lab range')
    return str(ip)


def validate(nsot):
    scope = nsot['access_scope']
    if (scope['first_ip'], scope['last_ip']) != ('10.200.0.60', '10.200.0.70'):
        raise ValueError('The authorized range cannot be changed')
    if nsot['controller']['ip'] != '10.200.0.70' or nsot['controller']['rest_port'] != 8080:
        raise ValueError('Unexpected Ryu REST address')
    if nsot['router']['mgmt_ip'] != '10.200.0.60':
        raise ValueError('Unexpected router management address')
    if set(nsot['switches']) != set(ROLES):
        raise ValueError('Expected the five physical switches')
    occupied = set()
    dpids = set()
    for name, sw in nsot['switches'].items():
        if allowed_ip(sw['mgmt_ip']) != ROLES[name]:
            raise ValueError('Unexpected physical switch role')
        if sw['management_interface'] in sw['data_interfaces']:
            raise ValueError('Management interface cannot be a data interface')
        if set(sw['data_interfaces']) != set(sw['openflow_ports']):
            raise ValueError('Data interfaces and OpenFlow ports disagree')
        ports = list(sw['openflow_ports'].values())
        if any(type(p) is not int or not 0 < p < 0xffffff00 for p in ports) or len(set(ports)) != len(ports):
            raise ValueError('Invalid or duplicate OpenFlow ports')
        dpid = int(sw['dpid'], 16)
        if dpid in dpids:
            raise ValueError('Duplicate DPID')
        dpids.add(dpid)

    def endpoint(name, interface):
        if name not in nsot['switches'] or interface not in nsot['switches'][name]['data_interfaces']:
            raise ValueError('Unknown data interface in attachment/link')
        if (name, interface) in occupied:
            raise ValueError('Data interface has multiple attachments')
        occupied.add((name, interface))

    for link in nsot['links']:
        if link['a'] == link['b']:
            raise ValueError('Self-link in inventory')
        for side in ['a', 'b']:
            endpoint(link[side], link[side + '_interface'])
    attachments = [nsot['router']['attachment']] + [h['attachment'] for h in nsot['hosts'].values()]
    for item in attachments:
        endpoint(item['switch'], item['interface'])
    router = nsot['router']
    if router['management_interface'] in [router['data_interface'], router['wan_interface']]:
        raise ValueError('Router management interface cannot carry the calculated data path')
    ipaddress.ip_interface(router['lan_ip'])


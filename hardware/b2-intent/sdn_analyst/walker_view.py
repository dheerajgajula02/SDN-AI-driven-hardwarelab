"""The source of truth for B2 changes: Walker's B1 analyst, run live at the start of every change.

We call his own code (/home/sdn/walker/b1/ai_analyst.py), the same three steps his `--no-llm` command runs:
load_reference() -> collect_network_state() -> build_snapshot(). It asks the controller which switches are connected,
reads every flow table and port, and asks the DHCP app which hosts it served and where. From that snapshot:

  hosts      the DHCP clients his snapshot lists: IP, MAC and the switch + port they were actually seen on.
             Each is named with the host name his reference has for that MAC (host1, host2), else host-<ip>.
             A host his snapshot does not list is unknown, even if the NSOT file still records it.
  switches   connected or not, and the live port numbers / interface names
  tables     every rule installed on every switch (rule 2 compares against these)

His snapshot does not carry DPIDs, switch drivers (HP uses table 100), the management subnet or the protected
flows; those come from the reference his code loads alongside it. We never write into his folder: the module is
loaded without a bytecode cache and the snapshot is saved in our own run folder.
"""
import copy
import importlib.util
import json
from pathlib import Path
import sys

WALKER = '/home/sdn/walker/b1'
SOURCE = "Walker's live snapshot"


def load_walker(folder=WALKER):
    path = Path(folder) / 'ai_analyst.py'
    spec = importlib.util.spec_from_file_location('walker_ai_analyst', path)
    module = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # never leave a __pycache__ in Walker's folder
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def collect(folder=WALKER, interval=1):
    """Run Walker's collector now. Returns (truth, his snapshot)."""
    w = load_walker(folder)
    reference, expected = w.load_reference()
    state = w.collect_network_state(interval)
    snapshot = w.build_snapshot(state, reference, expected)
    return truth_from_snapshot(snapshot, state, reference), snapshot


def truth_from_snapshot(snap, state, reference):
    """Walker's snapshot -> the inventory the MCP compiler and the policy checks read (same keys as before)."""
    if 'connected_dpids' not in state:
        raise RuntimeError("Walker's analyst could not read the controller: %s"
                           % ('; '.join(snap.get('collection_errors') or []) or 'no data'))
    connected = {s['name'] for s in snap['switches'] if s['connected']}
    ports = {}
    for p in snap['ports']:
        ports.setdefault(p['switch'], {})[str(p['interface'])] = p['port']
    switches = {name: {'dpid': sw['dpid'], 'driver': sw.get('driver'), 'connected': name in connected,
                       'openflow_ports': ports.get(name, {})}
                for name, sw in reference['switches'].items()}
    by_mac = {str(spec.get('mac') or '').lower(): name for name, spec in reference.get('hosts', {}).items() if spec.get('mac')}
    hosts = {}
    for c in snap['dhcp']['clients']:
        if not c.get('ip') or c.get('switch') not in switches or c.get('port') is None:
            continue
        name = by_mac.get(str(c['mac']).lower()) or 'host-' + str(c['ip']).replace('.', '-')
        interface = next((i for i, n in ports.get(c['switch'], {}).items() if str(n) == str(c['port'])), None)
        hosts[name] = {'ip': c['ip'], 'mac': c['mac'], 'port': c['port'], 'in_nsot': name in reference.get('hosts', {}),
                       'attachment': {'switch': c['switch'], 'interface': interface}}
    tables = {}
    for name, flows in (snap.get('flows') or {}).items():
        if flows is not None and name in switches:
            tables[str(int(switches[name]['dpid'], 16))] = [
                {'table_id': f.get('table'), 'priority': f.get('priority'), 'cookie': f.get('cookie'),
                 'match': f.get('match') or {}, 'actions': f.get('actions') or []} for f in flows]
    truth = {'_source': SOURCE, 'collected_at': snap.get('collected_at'),
             'router': {'lan_ip': snap['router']['ip'], 'data_mac': snap['router'].get('mac'),
                        'attachment': {'switch': snap['router'].get('switch'), 'interface': snap['router'].get('interface')}},
             'management': reference['management'], 'protected_flows': reference.get('protected_flows', {}),
             'switches': switches, 'hosts': hosts,
             'connected_dpids': sorted(int(switches[n]['dpid'], 16) for n in connected if n in switches),
             'tables': tables, 'links': snap.get('links', []),
             'dhcp_available': bool(snap['dhcp'].get('available')),
             'collection_errors': list(snap.get('collection_errors') or [])}
    return json.loads(json.dumps(truth))  # exactly what the MCP server will read back from the file


def for_ai(snapshot):
    """Walker's whole snapshot, as the AI receives it. His owner list only knows his own cookies, so rules from the
    gateway, DNS, web and B2 apps read 'unknown owner'; those get their owner's name (his copy is not changed)."""
    from .policy_check import owner
    live = copy.deepcopy(snapshot)
    for flows in (live.get('flows') or {}).values():
        for f in flows or []:
            cookie = f.get('cookie')
            if isinstance(cookie, int):
                f['cookie_hex'] = '%#x' % cookie
                if f.get('owner') == 'unknown owner' and owner(cookie) != 'another app':
                    f['owner'] = owner(cookie)
    return live


def summary(truth):
    """The short form kept in the change history and shown on the page."""
    return {'source': truth['_source'], 'collected_at': truth['collected_at'],
            'hosts': {h: {'ip': s['ip'], 'switch': s['attachment']['switch'], 'port': s['port']}
                      for h, s in sorted(truth['hosts'].items())},
            'switches_connected': '%d/%d' % (sum(s['connected'] for s in truth['switches'].values()), len(truth['switches'])),
            'errors': truth['collection_errors']}

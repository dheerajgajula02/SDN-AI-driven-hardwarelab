"""Collect original telemetry, journal it privately, and expose SDN-labelled metrics."""
import argparse
import concurrent.futures
import datetime
import gzip
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request

from . import legacy_cli

PROJECT = 'sdn-hardware'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, timeout=8):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    started = time.time()
    try:
        with opener.open(urllib.request.Request(url, headers={'User-Agent': 'sdn-monitoring/1.0'}), timeout=timeout) as r:
            body = r.read().decode('utf-8', errors='replace')
            return {'url': url, 'started_at': started, 'observed_at': time.time(), 'ok': True,
                    'http_status': r.status, 'body': body}
    except urllib.error.HTTPError as e:
        return {'url': url, 'started_at': started, 'observed_at': time.time(), 'ok': False,
                'error': type(e).__name__, 'http_status': e.code,
                'body': e.read().decode('utf-8', errors='replace')}
    except Exception as e:
        return {'url': url, 'started_at': started, 'observed_at': time.time(), 'ok': False,
                'error': type(e).__name__, 'detail': str(e), 'http_status': getattr(e, 'code', None)}


def devices(nsot):
    result = {name: {'ip': sw['mgmt_ip'], 'role': 'openflow', 'driver': sw['driver']}
              for name, sw in nsot['switches'].items()}
    result[nsot['router']['name']] = {'ip': nsot['router']['mgmt_ip'], 'role': 'router', 'driver': 'ios'}
    result['management_switch'] = {'ip': nsot['management']['switch_ip'], 'role': 'management', 'driver': 'ios'}
    result['controller'] = {'ip': nsot['controller']['ip'], 'role': 'controller', 'driver': 'linux'}
    for record in result.values():
        if record['ip'] not in {'10.200.0.' + str(n) for n in range(60, 71)}:
            raise ValueError('Monitoring target outside authorized physical inventory')
    return result


def label_text(labels):
    return ','.join(k + '=' + json.dumps(str(v)) for k, v in sorted(labels.items()))


class Metrics:
    def __init__(self):
        self.definitions = {}
        self.samples = []

    def add(self, name, value, labels=None, kind='gauge'):
        if isinstance(value, bool):
            value = int(value)
        if not isinstance(value, (int, float)) or not math.isfinite(value):
            return
        self.definitions.setdefault(name, kind)
        labels = dict(labels or {}, project=PROJECT)
        self.samples.append(name + '{' + label_text(labels) + '} ' + str(value))

    def text(self):
        return '\n'.join('# HELP ' + k + ' Read-only reported SDN measurement.\n# TYPE ' + k + ' ' + v
                         for k, v in self.definitions.items()) + '\n' + '\n'.join(self.samples) + '\n'


def node_lines(body, device):
    """Re-expose numeric host series with an SDN prefix/labels; raw text is journalled separately."""
    output = []
    for line in body.splitlines():
        if line.startswith(('# HELP ', '# TYPE ')):
            output.append(re.sub(r'^(# (?:HELP|TYPE) )([a-zA-Z_:][a-zA-Z0-9_:]*)', r'\1sdn_\2', line))
        elif line and not line.startswith('#'):
            match = re.fullmatch(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+([^\s]+)(?:\s+[^\s]+)?', line)
            if match:
                name, existing, value = match.groups()
                # Node exporter uses device for NIC/disk identity. Preserve that
                # value separately so the SDN host label cannot collide with it.
                parts = re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)=("(?:[^"\\]|\\.)*")', existing or '')
                existing = ','.join(('source_device' if k == 'device' else 'source_project' if k == 'project' else k) + '=' + v for k, v in parts)
                labels = (existing + ',' if existing else '') + label_text({'project': PROJECT, 'device': device})
                output.append('sdn_' + name + '{' + labels + '} ' + value)
    return output


SNMP_ROOTS = [('system', '.1.3.6.1.2.1.1'), ('interfaces', '.1.3.6.1.2.1.2'),
              ('ifx', '.1.3.6.1.2.1.31'), ('ip', '.1.3.6.1.2.1.4'),
              ('icmp', '.1.3.6.1.2.1.5'), ('tcp', '.1.3.6.1.2.1.6'),
              ('udp', '.1.3.6.1.2.1.7'), ('host', '.1.3.6.1.2.1.25'),
              ('entity', '.1.3.6.1.2.1.47'), ('sensors', '.1.3.6.1.2.1.99')]


def snmp_poll(name, record, private):
    if name == 'management_switch' or record['ip'] == '10.200.0.69':
        raise ValueError('Legacy management-switch SNMP agent is disabled; use read-only SSH')
    roots = list(SNMP_ROOTS)
    if record['driver'] == 'ios':
        roots += [('cisco_cpu', '.1.3.6.1.4.1.9.9.109'), ('cisco_memory', '.1.3.6.1.4.1.9.9.48'),
                  ('cisco_environment', '.1.3.6.1.4.1.9.9.13')]
    elif record['driver'] == 'procurve':
        roots += [('hp_health', '.1.3.6.1.4.1.11.2.14.11.1.2'),
                  ('hp_switch_health', '.1.3.6.1.4.1.11.2.14.11.5.1.9')]
    elif record['driver'] == 'eos':
        roots += [('arista_health', '.1.3.6.1.4.1.30065.3')]
    out = {'device': name, 'source': 'snmp', 'observed_at': time.time(), 'groups': {}}
    env = {**os.environ, 'SNMPCONFPATH': str(private / 'snmp' / name), 'MIBS': ''}
    for group, oid in roots:
        started = time.time()
        try:
            command = ['snmpbulkwalk', '-v2c', '-t', '1', '-r', '0', '-On', '-Oe', '-Ot', record['ip'], oid]
            if group == 'system':
                # Avoid legacy sysORTable ordering loops: these six scalar
                # values are the system identity/uptime observations we need.
                command = ['snmpget', '-v2c', '-t', '1', '-r', '0', '-On', '-Oe', '-Ot', record['ip']] + [oid + '.' + str(v) + '.0' for v in [1, 2, 3, 4, 5, 6]]
            result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=8)
            out['groups'][group] = {'oid': oid, 'ok': result.returncode == 0,
                                     'body': result.stdout, 'stderr': result.stderr,
                                     'started_at': started, 'observed_at': time.time()}
        except subprocess.TimeoutExpired as e:
            partial = e.stdout or b''
            out['groups'][group] = {'oid': oid, 'ok': False, 'partial': True,
                                     'body': partial.decode(errors='replace') if isinstance(partial, bytes) else partial,
                                     'error': 'TimeoutExpired', 'started_at': started, 'observed_at': time.time()}
    # Reachability is distinct from a complete MIB walk. Some legacy agents
    # return valid system values followed by an ordering or subtree error.
    out['ok'] = bool(re.search(r'\.1\.3\.6\.1\.2\.1\.1\.(?:1|3)\.0\s*=', out['groups']['system']['body']))
    out['observed_at'] = time.time()
    return out


def snmp_metrics(metrics, record):
    name = record['device']
    metrics.add('sdn_device_reachable', record['ok'], {'device': name, 'source': 'snmp'})
    metrics.add('sdn_source_observation_timestamp_seconds', record['observed_at'], {'device': name, 'source': 'snmp'})
    for group, data in record['groups'].items():
        metrics.add('sdn_snmp_group_collection_success', data['ok'], {'device': name, 'group': group})
        for line in data.get('body', '').splitlines():
            match = re.match(r'(\.\d[\d.]*)\s*=\s*(?:(\w+):\s*)?([+-]?\d+)(?:\s|$)', line)
            if not match:
                continue
            oid, datatype, value = match.groups()
            metrics.add('sdn_snmp_numeric', int(value), {'device': name, 'oid': oid, 'type': datatype or 'untyped'})
            if oid == '.1.3.6.1.2.1.1.3.0':
                metrics.add('sdn_device_uptime_seconds', int(value) / 100, {'device': name})
            if oid.startswith('.1.3.6.1.2.1.25.3.3.1.2.'):
                metrics.add('sdn_device_cpu_utilization_percent', int(value), {'device': name, 'sensor': oid})
            if oid.startswith('.1.3.6.1.4.1.9.9.109.1.1.1.1.6.') or oid == '.1.3.6.1.4.1.11.2.14.11.5.1.9.6.1.0':
                metrics.add('sdn_device_cpu_utilization_percent', int(value), {'device': name, 'sensor': oid})
    numeric, strings = snmp_values(record)
    for oid, value in numeric.items():
        for column, family in [(8, 'oper_status'), (7, 'admin_status'), (10, 'receive_octets_total'), (16, 'transmit_octets_total'), (14, 'receive_errors_total'), (20, 'transmit_errors_total')]:
            prefix = '.1.3.6.1.2.1.2.2.1.' + str(column) + '.'
            if oid.startswith(prefix):
                index = oid[len(prefix):]
                interface = strings.get('.1.3.6.1.2.1.31.1.1.1.1.' + index, strings.get('.1.3.6.1.2.1.2.2.1.2.' + index, index))
                metrics.add('sdn_interface_' + family, value, {'device': name, 'interface': interface, 'ifindex': index})
        prefix = '.1.3.6.1.2.1.25.2.3.1.5.'
        if oid.startswith(prefix):
            index = oid[len(prefix):]
            used = numeric.get('.1.3.6.1.2.1.25.2.3.1.6.' + index)
            units = numeric.get('.1.3.6.1.2.1.25.2.3.1.4.' + index)
            labels = {'device': name, 'pool': strings.get('.1.3.6.1.2.1.25.2.3.1.3.' + index, index)}
            if units is not None:
                metrics.add('sdn_device_storage_size_bytes', value * units, labels)
                if used is not None:
                    metrics.add('sdn_device_storage_used_bytes', used * units, labels)
        prefix = '.1.3.6.1.4.1.9.9.48.1.1.1.5.'
        if oid.startswith(prefix):
            index = oid[len(prefix):]
            free = numeric.get('.1.3.6.1.4.1.9.9.48.1.1.1.6.' + index)
            labels = {'device': name, 'pool': strings.get('.1.3.6.1.4.1.9.9.48.1.1.1.2.' + index, index)}
            metrics.add('sdn_device_storage_used_bytes', value, labels)
            if free is not None:
                metrics.add('sdn_device_storage_size_bytes', value + free, labels)
        prefix = '.1.3.6.1.2.1.99.1.1.1.4.'
        if oid.startswith(prefix):
            index = oid[len(prefix):]
            typ = numeric.get('.1.3.6.1.2.1.99.1.1.1.1.' + index)
            scale = numeric.get('.1.3.6.1.2.1.99.1.1.1.2.' + index)
            precision = numeric.get('.1.3.6.1.2.1.99.1.1.1.3.' + index)
            labels = {'device': name, 'sensor': strings.get('.1.3.6.1.2.1.47.1.1.1.1.7.' + index, index)}
            if scale is not None and precision is not None and 1 <= scale <= 17 and 0 <= precision <= 9:
                scaled = value * 10 ** (3 * (scale - 9) - precision)
                if typ == 8:
                    metrics.add('sdn_sensor_temperature_celsius', scaled, labels)
                elif typ == 10:
                    metrics.add('sdn_sensor_fan_rpm', scaled, labels)


def snmp_values(record):
    numeric, strings = {}, {}
    for data in record.get('groups', {}).values():
        for line in data.get('body', '').splitlines():
            match = re.match(r'(\.\d[\d.]*)\s*=\s*(.*)', line)
            if not match:
                continue
            oid, raw = match.groups()
            value = re.fullmatch(r'(?:(?:\w+):\s*)?([+-]?\d+)', raw)
            if value:
                numeric[oid] = int(value.group(1))
            elif raw.startswith('STRING:'):
                strings[oid] = raw[7:].strip().strip('"')
    return numeric, strings


class Collector:
    def __init__(self, root, nsot_path, config=None):
        self.root = Path(root)
        self.config = Path(config) if config else self.root / 'private'
        self.n = json.loads(Path(nsot_path).read_text())
        self.inventory = devices(self.n)
        self.lock = threading.Lock()
        self.snapshot = {}
        self.exposition = ''
        self.snmp = {}
        self.cli = {}
        self.sequence = 0

    def poll(self):
        started = time.time()
        tasks = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            tasks['connected'] = pool.submit(fetch, 'http://10.200.0.70:8080/stats/switches')
            tasks['trace_status'] = pool.submit(fetch, 'http://10.200.0.70:8080/lab9/trace/status')
            for name, sw in self.n['switches'].items():
                dp = str(int(sw['dpid'], 16))
                for kind in ['portdesc', 'port', 'flow', 'table', 'aggregateflow', 'groupdesc', 'group', 'meterfeatures', 'meter']:
                    tasks[name + ':' + kind] = pool.submit(fetch, 'http://10.200.0.70:8080/stats/' + kind + '/' + dp)
            for name in ['ovs1', 'ovs2', 'controller']:
                tasks[name + ':node'] = pool.submit(fetch, 'http://' + self.inventory[name]['ip'] + ':9100/metrics')
            if self.sequence % 4 == 0:
                for name, record in self.inventory.items():
                    if name == 'management_switch':
                        tasks[name + ':ssh'] = pool.submit(legacy_cli.poll)
                    elif record['driver'] not in ['linux', 'ovs']:
                        tasks[name + ':snmp'] = pool.submit(snmp_poll, name, record, self.config)
            records = {key: future.result() for key, future in tasks.items()}
        for key, value in records.items():
            if key.endswith(':snmp'):
                self.snmp[key] = value
            elif key.endswith(':ssh'):
                self.cli[key] = value
        snapshot = {'project': PROJECT, 'sequence': self.sequence, 'started_at': started,
                    'finished_at': time.time(), 'inventory': self.inventory, 'records': records,
                    'latest_snmp': self.snmp, 'latest_cli': self.cli}
        metrics = self.build_metrics(snapshot)
        self.journal(snapshot)
        with self.lock:
            self.snapshot = snapshot
            self.exposition = metrics
        self.sequence += 1

    def build_metrics(self, snapshot):
        m = Metrics()
        m.add('sdn_collection_timestamp_seconds', snapshot['finished_at'])
        m.add('sdn_collection_duration_seconds', snapshot['finished_at'] - snapshot['started_at'])
        connected = None
        try:
            if snapshot['records']['connected']['ok']:
                connected = json.loads(snapshot['records']['connected']['body'])
        except (ValueError, KeyError):
            pass
        ports = {}
        node = []
        for name, record in self.inventory.items():
            m.add('sdn_inventory_device_info', 1, {'device': name, 'role': record['role'], 'ip': record['ip']})
        for key, record in snapshot['records'].items():
            device, _, source = key.partition(':')
            if key in ['connected', 'trace_status']:
                device, source = 'controller', key
            if source in ['snmp', 'ssh']:
                continue
            m.add('sdn_source_collection_success', record['ok'], {'device': device, 'source': source or key})
            m.add('sdn_source_observation_timestamp_seconds', record['observed_at'], {'device': device, 'source': source or key})
            if not record['ok']:
                continue
            if source == 'node':
                node += node_lines(record['body'], device)
                m.add('sdn_device_reachable', 1, {'device': device, 'source': 'host'})
                host_times = {}
                for field in ['node_time_seconds', 'node_boot_time_seconds']:
                    match = re.search(r'^' + field + r'\s+(\S+)', record['body'], re.M)
                    if match:
                        host_times[field] = float(match.group(1))
                if len(host_times) == 2:
                    m.add('sdn_device_uptime_seconds', host_times['node_time_seconds'] - host_times['node_boot_time_seconds'], {'device': device})
                continue
            if device not in self.n['switches']:
                continue
            dp = str(int(self.n['switches'][device]['dpid'], 16))
            try:
                rows = json.loads(record['body']).get(dp, [])
            except (ValueError, AttributeError):
                continue
            if source == 'portdesc':
                for r in rows:
                    number = r.get('port_no')
                    interface = next((k for k, v in self.n['switches'][device]['openflow_ports'].items() if v == number), None)
                    if interface is None:
                        continue
                    labels = {'device': device, 'port': number, 'interface': interface, 'plane': 'data'}
                    up = not (r.get('config', 0) & 1 or r.get('state', 0) & 1)
                    ports[(device, interface)] = int(up)
                    m.add('sdn_port_oper_up', up, labels)
                    m.add('sdn_port_admin_up', not bool(r.get('config', 0) & 1), labels)
            elif source == 'port':
                for r in rows:
                    labels = {'device': device, 'port': r.get('port_no')}
                    for field, value in r.items():
                        if field != 'port_no':
                            cumulative = field.startswith(('rx_', 'tx_')) or field == 'collisions'
                            m.add('sdn_port_' + field + ('_total' if cumulative else ''), value, labels,
                                  kind='counter' if cumulative else 'gauge')
            elif source == 'flow':
                m.add('sdn_flow_rule_count', len(rows), {'device': device})
                m.add('sdn_flow_drop_rule_count', sum(not r.get('actions') for r in rows), {'device': device})
                for r in rows:
                    identity = {k: r.get(k) for k in ['table_id', 'priority', 'cookie', 'match', 'actions']}
                    rid = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:16]
                    labels = {'device': device, 'table': r.get('table_id'), 'rule': rid, 'cookie': r.get('cookie')}
                    for field in ['packet_count', 'byte_count', 'duration_sec']:
                        m.add('sdn_flow_' + field + ('_total' if field != 'duration_sec' else ''), r.get(field), labels,
                              kind='counter' if field != 'duration_sec' else 'gauge')
            elif source in ['table', 'aggregateflow']:
                for r in rows:
                    for field, value in r.items():
                        if field != 'table_id':
                            m.add('sdn_' + source + '_' + field, value, {'device': device, 'table': r.get('table_id', 'all')})
        for name, sw in self.n['switches'].items():
            up = -1 if connected is None else int(sw['dpid'], 16) in connected
            m.add('sdn_switch_connected', up, {'device': name, 'dpid': sw['dpid']})
            m.add('sdn_device_reachable', up, {'device': name, 'source': 'openflow'})
        for link in self.n['links']:
            a, b = (link['a'], link['a_interface']), (link['b'], link['b_interface'])
            state = 0 if ports.get(a) == 0 or ports.get(b) == 0 else (1 if ports.get(a) == ports.get(b) == 1 else -1)
            m.add('sdn_link_oper_up', state, {'a': a[0], 'a_interface': a[1], 'b': b[0], 'b_interface': b[1]})
        router = self.n['router']
        rrecord = snapshot['latest_snmp'].get(router['name'] + ':snmp')
        rstate = None
        if rrecord:
            numeric, names = snmp_values(rrecord)
            for oid, name in names.items():
                if oid.startswith('.1.3.6.1.2.1.2.2.1.2.') and name == router['data_interface']:
                    rstate = numeric.get('.1.3.6.1.2.1.2.2.1.8.' + oid.rsplit('.', 1)[1])
        attachment = router['attachment']
        astate = ports.get((attachment['switch'], attachment['interface']))
        state = 0 if astate == 0 or rstate is not None and rstate != 1 else (1 if astate == 1 and rstate == 1 else -1)
        m.add('sdn_link_oper_up', state, {'a': attachment['switch'], 'a_interface': attachment['interface'],
                                        'b': router['name'], 'b_interface': router['data_interface']})
        for record in snapshot['latest_snmp'].values():
            snmp_metrics(m, record)
        for record in snapshot.get('latest_cli', {}).values():
            legacy_cli.metrics(m, record)
        headers = set()
        for line in node:
            if line.startswith('#'):
                if line in headers:
                    continue
                headers.add(line)
            m.samples.append(line)
        return m.text()

    def journal(self, snapshot):
        directory = self.root / 'raw'
        directory.mkdir(mode=0o700, exist_ok=True)
        day = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
        path = directory / (day + '.jsonl.gz')
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'ab') as f:
            f.write(gzip.compress((json.dumps(snapshot, separators=(',', ':')) + '\n').encode()))
        temporary = directory / 'latest.json.tmp'
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump(snapshot, f)
        os.replace(temporary, directory / 'latest.json')

    def loop(self):
        while True:
            try:
                self.poll()
            except Exception as e:
                print('Collection cycle failed:', type(e).__name__, str(e), flush=True)
            time.sleep(15)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', required=True)
    parser.add_argument('--nsot', required=True)
    parser.add_argument('--config', help='secrets directory (scrape token, SNMP)')
    parser.add_argument('--bind', default='10.9.8.126')
    parser.add_argument('--port', type=int, default=9160)
    args = parser.parse_args()
    collector = Collector(args.root, args.nsot, args.config)
    token = (collector.config / 'scrape-token').read_text().strip()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + token):
                self.send_error(401)
                return
            with collector.lock:
                if self.path == '/metrics':
                    body, content_type = collector.exposition.encode(), 'text/plain; version=0.0.4'
                elif self.path == '/snapshot':
                    body, content_type = json.dumps(collector.snapshot).encode(), 'application/json'
                elif self.path == '/health':
                    body = json.dumps({'project': PROJECT, 'last_collection': collector.snapshot.get('finished_at'),
                                       'sequence': collector.sequence}).encode()
                    content_type = 'application/json'
                else:
                    self.send_error(404)
                    return
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    threading.Thread(target=collector.loop, daemon=True).start()
    ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()


if __name__ == '__main__':
    main()

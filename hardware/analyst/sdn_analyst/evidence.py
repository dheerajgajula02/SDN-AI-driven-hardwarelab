"""Read existing sources only. No device polling, SSH, SNMP or write endpoints."""
from .paths import Layout
import copy
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
import os
import re
from pathlib import Path
import time
import urllib.parse
import urllib.request

from .model import NoRedirect, dump, utc

PROJECT = 'sdn-hardware'
PROM = 'http://10.9.8.99:9090'
GRAFANA = 'http://10.9.8.238:3000'
RAW_PANEL = 'sdn_snmp_numeric{project="sdn-hardware"}'
# Added 2026-11-30: per-port rates. Lifetime counters cannot show a surge; a rate over the last 2 minutes
# next to the same rate averaged over the hour before (ending 5 minutes ago) can.
RATE_SELECTOR = '{project="sdn-hardware",job="sdn_hardware"}'
RATE_METRICS = ('rx_packets', 'tx_packets', 'rx_bytes', 'tx_bytes')
# Added 2026-11-30: owners of installed rules, by cookie. Apps not listed in the NSOT default_flows:
EXTRA_OWNERS = {0x4149: 'B2 change runner (AI, approved changes; cookie >> 48 == 0x4149)',
                0x4150: 'B3 autopilot (cookie >> 48 == 0x4150)'}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)


def http(url, body=None, token=None):
    headers = {'User-Agent': 'sdn-hardware-analyst/1.0', 'Content-Type': 'application/json'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    request = urllib.request.Request(url, data=canonical(body).encode() if body is not None else None,
                                     headers=headers)
    start = time.time()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(request, timeout=45) as response:
            value = json.loads(response.read())
        return {'ok': True, 'started_at': start, 'observed_at': time.time(), 'data': value}
    except Exception as exc:
        # Do not propagate request headers or authentication material to a model.
        return {'ok': False, 'started_at': start, 'observed_at': time.time(),
                'error_type': type(exc).__name__, 'http_status': getattr(exc, 'code', None)}


def collect(project_root=None):
    layout = Layout(project_root)
    nsot = json.loads(layout.nsot.read_text())
    snapshot = json.loads(layout.monitoring_latest.read_text())
    if snapshot.get('project') != PROJECT:
        raise ValueError('Collector snapshot is outside the SDN project')
    expressions = json.loads(layout.monitoring_queries.read_text())
    if not all('project="sdn-hardware"' in expr for expr in expressions):
        raise ValueError('Unscoped dashboard expression blocked')
    token_path = layout.grafana_token
    if token_path.stat().st_mode & 0o077:
        raise ValueError('Grafana Viewer token must remain private')
    token = token_path.read_text().strip()
    when = time.time()
    query = '{__name__=~"sdn_.*",project="sdn-hardware",job="sdn_hardware"}'
    # The collapsed 41k-series raw SNMP panel is the same instant vector already
    # retrieved below. Represent that duplicate view explicitly by reference.
    selected = [expr for expr in expressions if expr != RAW_PANEL]
    queries = [{'refId': str(i), 'datasource': {'uid': 'sdn-prometheus', 'type': 'prometheus'},
                'expr': expr, 'instant': True, 'range': False, 'format': 'time_series',
                'intervalMs': 30000, 'maxDataPoints': 100} for i, expr in enumerate(selected)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        prom = pool.submit(http, PROM + '/api/v1/query?' + urllib.parse.urlencode({'query': query, 'time': when}))
        grafana = pool.submit(http, GRAFANA + '/api/ds/query', {
            'queries': queries, 'from': str(int((when - 120) * 1000)), 'to': str(int(when * 1000))}, token)
        dashboard = pool.submit(http, GRAFANA + '/api/dashboards/uid/sdn-hardware-overview', None, token)
        rates = {key: pool.submit(http, PROM + '/api/v1/query?' + urllib.parse.urlencode({'query': expr, 'time': when}))
                 for key, expr in rate_queries().items()}
        prom, grafana, dashboard = prom.result(), grafana.result(), dashboard.result()
        rates = {key: dict(future.result(), query=rate_queries()[key]) for key, future in rates.items()}
    if prom.get('ok'):
        if prom['data'].get('status') != 'success':
            prom['ok'] = False
        else:
            for row in prom['data'].get('data', {}).get('result', []):
                labels = row['metric']
                if labels.get('project') != PROJECT or labels.get('job') != 'sdn_hardware':
                    raise ValueError('Unrelated Prometheus sample blocked')
    for result in rates.values():
        for row in (result.get('data') or {}).get('data', {}).get('result', []) if result.get('ok') else []:
            if row['metric'].get('project') != PROJECT or row['metric'].get('job') != 'sdn_hardware':
                raise ValueError('Unrelated Prometheus sample blocked')
    return {'project': PROJECT, 'captured_at': utc(), 'evaluation_time': when,
            'nsot': nsot, 'collector': snapshot, 'prometheus': prom, 'port_rates': rates,
            'grafana': grafana, 'dashboard': dashboard, 'dashboard_expressions': selected,
            'raw_panel_view': {'expression': RAW_PANEL, 'data_source': 'prometheus',
                               'note': 'Same raw numeric series are in the full SDN Prometheus vector; not queried twice.'}}


def rate_queries():
    queries = {}
    for metric in RATE_METRICS:
        series = 'sdn_port_%s_total%s' % (metric, RATE_SELECTOR)
        queries[metric + '/last_2m'] = 'rate(%s[2m])' % series
        # offset 5m: the usual rate is the hour BEFORE the last 5 minutes, so a surge is not part of its own baseline.
        queries[metric + '/previous_1h_average'] = 'avg_over_time(rate(%s[2m])[1h:1m] offset 5m)' % series
    return queries


def port_rates(evidence):
    """Per OpenFlow port: rate over the last 2 minutes, and the same rate averaged over the hour before the last 5 minutes.

    Values are the original Prometheus strings (per second). Inputs saved before 2026-11-30 have no rates."""
    raw = evidence.get('port_rates')
    if not raw:
        return {'available': False, 'reason': 'not collected in this input'}
    rows, failures = {}, {}
    for key, result in sorted(raw.items()):
        if not result.get('ok') or result['data'].get('status') != 'success':
            failures[key] = {k: result.get(k) for k in ('error_type', 'http_status')}
            continue
        for row in result['data']['data']['result']:
            label = row['metric']
            item = rows.setdefault((label.get('device'), label.get('port')),
                                   {'device': label.get('device'), 'port': label.get('port')})
            item[key.replace('/', '_per_s_')] = row['value'][1]
    for item in rows.values():
        for metric in ('rx_packets', 'tx_packets'):
            try:
                now = float(item[metric + '_per_s_last_2m'])
                usual = float(item[metric + '_per_s_previous_1h_average'])
            except (KeyError, ValueError):
                continue
            # 1 packet/s floor so an idle port's tiny baseline does not turn noise into a huge ratio.
            item[metric + '_times_usual'] = round(now / max(usual, 1.0), 1)
    return {'available': True, 'source': 'prometheus (sdn_port_*_total, job sdn_hardware)',
            'queries': {k: v.get('query') for k, v in raw.items()}, 'evaluated_at': evidence.get('evaluation_time'),
            'ports': sorted(rows.values(), key=lambda r: (str(r['device']), str(r['port']))),
            'failed_queries': failures}


def app_namespaces(nsot):
    """Cookie owners from the NSOT default_flows: 64-bit cookies are owned by their high 32 bits, short ones exactly."""
    exact, prefix = {}, {}
    for entry in nsot.get('default_flows', []):
        for text in entry.get('cookies', []):
            match = re.match(r'0x([0-9A-Fa-f]+)', str(text))
            if not match:
                continue
            digits = match.group(1)
            if len(digits) >= 8:
                prefix[int(digits[:8], 16)] = entry.get('app')
            else:
                exact[int(digits, 16)] = entry.get('app')
    return exact, prefix


def rule_owners(nsot, records):
    """Which application owns each installed rule. Code, not the model, does this lookup."""
    exact, prefix = app_namespaces(nsot)
    counts, unknown, failed = {}, [], []
    for name in sorted(nsot.get('switches', {})):
        record = records.get(name + ':flow', {})
        try:
            flows = [f for table in json.loads(record['body']).values() for f in table] if record.get('ok') else None
        except (ValueError, TypeError, KeyError, AttributeError):
            flows = None
        if flows is None:
            failed.append(name)
            continue
        for flow in flows:
            cookie = flow.get('cookie', 0)
            owner = (exact.get(cookie) or prefix.get(cookie >> 32) or EXTRA_OWNERS.get(cookie >> 48)
                     or ('switch default (cookie 0)' if cookie == 0 else None))
            counts.setdefault(name, {}).setdefault(owner or 'UNKNOWN', 0)
            counts[name][owner or 'UNKNOWN'] += 1
            if owner is None:
                unknown.append({'device': name, 'source': 'collector/records/' + name + ':flow', 'cookie': hex(cookie),
                                'table_id': flow.get('table_id'), 'priority': flow.get('priority'),
                                'match': flow.get('match'), 'actions': flow.get('actions'),
                                'packet_count': flow.get('packet_count'), 'duration_sec': flow.get('duration_sec')})
    return {'rule': 'Owner = the application whose cookie namespace (NSOT default_flows) matches the rule cookie. '
                    'A rule with no owner was installed by no known application.',
            'known_namespaces': {'exact': {hex(k): v for k, v in exact.items()},
                                 'high_32_bits': {hex(k): v for k, v in prefix.items()},
                                 'high_16_bits': {hex(k): v for k, v in EXTRA_OWNERS.items()}},
            'rules_per_owner': counts, 'unknown_owner_rules': unknown, 'unreadable_flow_tables': failed}


def plant_fixture(evidence):
    """Change a copy, never a device. Ground truth is returned separately."""
    result = copy.deepcopy(evidence)
    snapshot, nsot = result['collector'], result['nsot']
    records = snapshot['records']
    # Loss of the standby link at one endpoint; the peer may still report up.
    r = records['arista1:portdesc']
    data = json.loads(r['body'])
    for ports in data.values():
        for port in ports:
            if port['port_no'] == nsot['switches']['arista1']['openflow_ports']['Ethernet19']:
                port.update(config=1, state=1)
    r['body'] = json.dumps(data)
    r['observed_at'] = time.time()
    # An OpenFlow control connection and its current reads disappear.
    dpid = int(nsot['switches']['ovs2']['dpid'], 16)
    connected = json.loads(records['connected']['body'])
    records['connected']['body'] = json.dumps([x for x in connected if int(x) != dpid])
    records['connected']['observed_at'] = time.time()
    for key, record in records.items():
        if key.startswith('ovs2:') and key != 'ovs2:node':
            record.update(ok=False, error='ConnectionError', observed_at=time.time(), http_status=None)
            record.pop('body', None)
    # An unexpected protected-DNS drop, not the known HP pipeline defaults.
    record = records['arista2:flow']
    flows = json.loads(record['body'])
    target = str(int(nsot['switches']['arista2']['dpid'], 16))
    flows.setdefault(target, []).append({'table_id': 0, 'priority': 50000, 'cookie': 31337,
        'match': {'eth_type': 2048, 'ip_proto': 17, 'udp_dst': 53}, 'actions': [],
        'packet_count': 137, 'byte_count': 10412, 'duration_sec': 60, 'duration_nsec': 0})
    record.update(body=json.dumps(flows), observed_at=time.time())
    truth = {'mode': 'fixture_only', 'network_mutated': False,
             'faults': [
                 {'id': 'standby_link', 'device': 'arista1', 'port': 19, 'category': 'link_failure'},
                 {'id': 'missing_datapath', 'device': 'ovs2', 'category': 'switch_disconnected'},
                 {'id': 'protected_dns_drop', 'device': 'arista2', 'category': 'flow_anomaly'}],
             'note': 'Overlay modifies copied Ryu records. Other source observations retain their original times/values.'}
    return result, truth


def pack_series(series):
    """Lossless columnar Prometheus JSON: constants + columns + original values."""
    groups = {}
    for row in series:
        metric = row['metric']
        key = (metric.get('__name__'), metric.get('device'), tuple(sorted(metric)))
        groups.setdefault(key, []).append(row)
    result = []
    for key, rows in sorted(groups.items(), key=lambda item: str(item[0])):
        common = dict(rows[0]['metric'])
        for row in rows[1:]:
            common = {k: v for k, v in common.items() if k in row['metric'] and row['metric'][k] == v}
        columns = sorted(set().union(*(row['metric'].keys() for row in rows)) - common.keys())
        first_value = rows[0].get('value')
        vector_time = first_value[0] if isinstance(first_value, list) and first_value else None
        vector = all(set(row) == {'metric', 'value'} and isinstance(row['value'], list)
                     and len(row['value']) == 2 and row['value'][0] == vector_time for row in rows)
        group = {'constant_labels': common, 'label_columns': columns,
            'rows': [[[row['metric'][k] for k in columns],
                      row['value'][1] if vector else {k: v for k, v in row.items() if k != 'metric'}]
                     for row in rows]}
        if vector:
            group['sample_time'] = vector_time
        result.append(group)
    return result


def unpack_series(groups):
    return [{'metric': dict(group['constant_labels'], **dict(zip(group['label_columns'], labels))),
             **({'value': [group['sample_time'], values]} if 'sample_time' in group else values)}
            for group in groups for labels, values in group['rows']]


def pack_record(record):
    """Reversible representations of repeated JSON keys and SNMP line prefixes."""
    packed = copy.deepcopy(record)
    body = packed.get('body')
    if isinstance(body, str):
        try:
            value = json.loads(body)
        except ValueError:
            value = None
        if isinstance(value, dict) and value and all(isinstance(v, list) for v in value.values()):
            tables = {}
            for key, rows in value.items():
                if rows and all(isinstance(row, dict) and set(row) == set(rows[0]) for row in rows):
                    columns = sorted(rows[0])
                    tables[key] = {'columns': columns, 'rows': [[row[c] for c in columns] for row in rows]}
                else:
                    tables[key] = {'original': rows}
            packed['body'] = {'encoding': 'json_columns_v1', 'tables': tables}
            decoded = {k: v['original'] if 'original' in v else [dict(zip(v['columns'], row)) for row in v['rows']]
                       for k, v in tables.items()}
            if decoded != value:
                raise ValueError('JSON body packing lost an original field')
    if isinstance(packed.get('groups'), dict):
        for group in packed['groups'].values():
            text = group.get('body')
            if not isinstance(text, str):
                continue
            lines = text.splitlines(keepends=True)
            prefix = os.path.commonprefix(lines)
            if len(prefix) >= 12 and len(lines) > 1:
                suffixes = [line[len(prefix):] for line in lines]
                if ''.join(prefix + line for line in suffixes) != text:
                    raise ValueError('Prefix packing lost original text')
                group['body'] = {'encoding': 'prefix_lines_v1', 'common_prefix': prefix, 'suffixes': suffixes}
    return packed


def sources(evidence):
    """All records included, with exact duplicate record aliases, not filtering."""
    core, extra, aliases, seen = {}, {}, {}, {}
    core['nsot'] = evidence['nsot']
    snapshot = evidence['collector']
    core['collector/metadata'] = {k: v for k, v in snapshot.items()
                                  if k not in ['records', 'latest_snmp', 'latest_cli']}
    for container in ['records', 'latest_snmp', 'latest_cli']:
        for key, record in snapshot.get(container, {}).items():
            name = 'collector/' + container + '/' + key
            digest = hashlib.sha256(canonical(record).encode()).hexdigest()
            identity = (key, digest)
            if identity in seen:
                aliases[name] = seen[identity]
                continue
            seen[identity] = name
            if container == 'records' and not key.endswith((':node', ':snmp', ':ssh')):
                core[name] = pack_record(record)
            else:
                extra[name] = pack_record(record)
    for name in ['captured_at', 'evaluation_time', 'raw_panel_view', 'dashboard_expressions']:
        core['capture/' + name] = evidence[name]
    connected = snapshot['records'].get('connected', {})
    if connected.get('ok'):
        try:
            dpids = json.loads(connected['body'])
            core['capture/observed_datapaths'] = {
                'source': 'collector/records/connected', 'observed_at': connected.get('observed_at'),
                'dpids': dpids, 'names': [name for name, sw in evidence['nsot']['switches'].items()
                                        if int(sw['dpid'], 16) in dpids]}
        except (ValueError, TypeError, KeyError):
            pass  # Original failed/unparseable record is still supplied intact.
    observations = []
    for name in evidence['nsot']['switches']:
        record = snapshot['records'].get(name + ':portdesc', {})
        if record.get('ok'):
            try:
                for row in next(iter(json.loads(record['body']).values()), []):
                    config, state = row.get('config'), row.get('state')
                    observations.append({'device': name, 'source': 'collector/records/' + name + ':portdesc',
                        'port': row.get('port_no'), 'name': row.get('name'), 'config': config, 'state': state,
                        'admin_enabled': not bool(config & 1) if isinstance(config, int) else None,
                        'link_down_flag': bool(state & 1) if isinstance(state, int) else None})
            except (ValueError, TypeError, StopIteration):
                pass
    core['capture/observed_ports'] = observations
    core['capture/rule_owners'] = rule_owners(evidence['nsot'], snapshot.get('records', {}))
    core['capture/port_rates'] = port_rates(evidence)
    prometheus = evidence['prometheus']
    if prometheus.get('ok'):
        rows = prometheus['data']['data']['result']
        packed = pack_series(rows)
        # A reversible packing assertion guards against accidental data reduction.
        original = sorted(canonical(x) for x in rows)
        if sorted(canonical(x) for x in unpack_series(packed)) != original:
            raise ValueError('Lossless Prometheus packing failed')
        extra['prometheus/metadata'] = {k: v for k, v in prometheus.items() if k != 'data'}
        extra['prometheus/response_metadata'] = {k: v for k, v in prometheus['data'].items() if k != 'data'}
        extra['prometheus/data_metadata'] = {k: v for k, v in prometheus['data']['data'].items() if k != 'result'}
        for i, group in enumerate(packed):
            extra['prometheus/series/' + str(i)] = group
    else:
        extra['prometheus/failure'] = prometheus
    extra['grafana/queries'] = evidence['grafana']
    extra['grafana/dashboard'] = evidence['dashboard']
    core['capture/source_aliases'] = aliases
    return core, extra, aliases


def nsot_refs(nsot):
    """Resolve citation aliases only for actual NSOT fields supplied in a prompt."""
    result = {'nsot'}
    def walk(value, path):
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = path + '.' + key
                result.add(child_path)
                walk(child, child_path)
    walk(nsot, 'nsot')
    return result


def record_context(value):
    """Repeat decoding headers when a large source spans several requests."""
    if isinstance(value, dict):
        return {k: record_context(v) for k, v in value.items()}
    if isinstance(value, list):
        if len(value) <= 20 and not any(isinstance(v, (dict, list)) for v in value):
            return value
        return {'contents_in_verbatim_fragment': True, 'item_count': len(value)}
    if isinstance(value, str) and len(value) > 1024:
        return {'contents_in_verbatim_fragment': True, 'characters': len(value)}
    return value


def packets(core, extra, max_chars=220000):
    """Partition all supplementary text; no source or value is silently omitted."""
    result = [{'index': 0, 'fragments': []}]
    fragments = []
    for name, source in extra.items():
        text = canonical(source)
        parts = max(1, (len(text) + max_chars - 1) // max_chars)
        for part in range(parts):
            fragment = text[part * max_chars:(part + 1) * max_chars]
            fragments.append({'source_id': name, 'part': part + 1, 'parts': parts,
                              'start_char': part * max_chars, 'text': fragment,
                              'record_context': record_context(source)})
    bucket, size = [], 0
    for fragment in fragments:
        length = len(canonical(fragment))
        if bucket and size + length > max_chars:
            result.append({'index': len(result), 'fragments': bucket})
            bucket, size = [], 0
        bucket.append(fragment)
        size += length
    if bucket:
        result.append({'index': len(result), 'fragments': bucket})
    # All text remains available verbatim after reassembly, including odd values.
    for name, source in extra.items():
        joined = ''.join(f['text'] for packet in result for f in packet['fragments'] if f['source_id'] == name)
        if joined != canonical(source):
            raise ValueError('Evidence partition lost source content')
    return result


def save_input(directory, evidence):
    directory = Path(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = canonical(evidence).encode()
    path = directory / 'input.json.gz'
    path.write_bytes(gzip.compress(data))
    path.chmod(0o600)
    return {'file': str(path), 'sha256': hashlib.sha256(data).hexdigest(),
            'uncompressed_bytes': len(data), 'captured_at': evidence['captured_at']}

"""NSOT-bound recommendation candidates and Jev selection. No executor exists."""
import copy
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import threading

from jsonschema import Draft7Validator

from .evidence import canonical, sources
from .model import dump, utc


BUNDLE_FIELDS = ['candidate_id', 'action_type', 'target', 'parameters', 'preconditions',
                 'execution_allowed', 'executed']
BUNDLE_SCHEMA = {
    'type': 'object', 'additionalProperties': False, 'required': BUNDLE_FIELDS,
    'properties': {
        'candidate_id': {'type': 'string', 'minLength': 1},
        'action_type': {'enum': ['no_change', 'inspect_evidence', 'set_port_admin_state',
                                 'inspect_openflow_connection', 'inspect_flow']},
        'target': {'type': 'object', 'additionalProperties': False, 'required': ['device'],
            'properties': {'device': {'type': ['string', 'null']}, 'interface': {'type': 'string'},
                'openflow_port': {'type': 'integer', 'minimum': 0}, 'dpid': {'type': 'string'},
                'bridge': {'type': 'string'}, 'table_id': {'type': 'integer', 'minimum': 0, 'maximum': 255},
                'cookie': {'type': 'string', 'pattern': '^[0-9]+$'}}},
        'parameters': {'type': 'object'},
        'preconditions': {'type': 'object', 'additionalProperties': {'type': 'boolean'}},
        'execution_allowed': {'const': False}, 'executed': {'const': False}
    }
}


def candidate(key, kind, target, parameters, criteria, checks=None):
    value = {'candidate_id': key, 'action_type': kind, 'target': copy.deepcopy(target),
             'parameters': copy.deepcopy(parameters), 'criteria': criteria,
             'preconditions': dict(checks or {}), 'execution_allowed': False, 'executed': False}
    validate_bundle(value)
    return value


def validate_bundle(value, offered=None):
    bundle = {k: value[k] for k in BUNDLE_FIELDS if k in value}
    errors = list(Draft7Validator(BUNDLE_SCHEMA).iter_errors(bundle))
    if errors:
        raise ValueError('Invalid typed action bundle: ' + errors[0].message)
    kind, target, parameters = bundle['action_type'], bundle['target'], bundle['parameters']
    if kind == 'set_port_admin_state':
        if set(target) != {'device', 'interface', 'openflow_port'} or parameters != {'admin_enabled': True}:
            raise ValueError('Admin-state recommendation must be a complete admin-up data-port bundle')
        required = {'known_device', 'known_data_port', 'not_management', 'mapped_link',
                    'observed_admin_down', 'source_ok', 'fresh_at_capture'}
        if not required.issubset(bundle['preconditions']) or not all(bundle['preconditions'][x] for x in required):
            raise ValueError('Admin-state bundle lacks verified preconditions')
    elif kind == 'inspect_evidence':
        if set(parameters) != {'source', 'evidence_refs'} or parameters['source'] != 'preserved_sdn_snapshot':
            raise ValueError('Inspection must use the preserved SDN snapshot')
    elif kind == 'no_change' and parameters:
        raise ValueError('No-change recommendation cannot contain parameters')
    elif kind == 'inspect_openflow_connection':
        if not {'dpid'}.issubset(target) or set(parameters) != {'controller_ip', 'controller_port', 'openflow_version'}:
            raise ValueError('OpenFlow inspection is missing its known endpoint')
    elif kind == 'inspect_flow':
        if not {'dpid', 'table_id', 'cookie'}.issubset(target) or set(parameters) != {'priority', 'match'}:
            raise ValueError('Flow inspection must identify an exact observed rule')
    if offered is not None:
        original = next((v for v in offered if v['candidate_id'] == bundle['candidate_id']), None)
        if original is None or bundle != {k: original[k] for k in BUNDLE_FIELDS}:
            raise ValueError('Selected action differs from the exact offered bundle')
    return bundle


def record(evidence, device, kind):
    return evidence['collector'].get('records', {}).get(device + ':' + kind, {})


def rows(value):
    if not value.get('ok'):
        return []
    try:
        parsed = json.loads(value['body'])
        return [row for group in parsed.values() if isinstance(group, list)
                for row in group if isinstance(row, dict)] if isinstance(parsed, dict) else []
    except (ValueError, KeyError, TypeError):
        return []


def connected(evidence):
    value = evidence['collector'].get('records', {}).get('connected', {})
    try:
        result = json.loads(value['body']) if value.get('ok') else None
        return result if isinstance(result, list) else None
    except (ValueError, KeyError, TypeError):
        return None


def build_candidates(evidence, finding):
    nsot = evidence['nsot']
    device, port = finding.get('device'), finding.get('port')
    known = device in evidence['collector'].get('inventory', {}) or device in nsot.get('hosts', {})
    target = {'device': device if known else None}
    result = [
        candidate('no_change', 'no_change', target, {},
            'No configuration update is justified by the original evidence. Expected baseline, inactive host ports and state=0 alone do not justify a change. Keep the finding in the report.'),
        candidate('inspect_evidence', 'inspect_evidence', target,
            {'source': 'preserved_sdn_snapshot', 'evidence_refs': list(finding.get('evidence_refs', []))},
            'Inspect preserved evidence only: facts are incomplete, ambiguous, stale or inconsistent, or the proposed remedy is not established.')]
    sw = nsot.get('switches', {}).get(device)
    if not sw or sw.get('mgmt_ip') not in {'10.200.0.' + str(i) for i in range(60, 71)}:
        return result
    if finding.get('category') == 'link_failure' and isinstance(port, int) and not isinstance(port, bool):
        interfaces = [name for name, number in sw.get('openflow_ports', {}).items() if number == port]
        if len(interfaces) == 1:
            interface = interfaces[0]
            mapped = any((edge.get('a') == device and edge.get('a_interface') == interface) or
                         (edge.get('b') == device and edge.get('b_interface') == interface)
                         for edge in nsot.get('links', []))
            source = record(evidence, device, 'portdesc')
            matches = [row for row in rows(source) if row.get('port_no') == port]
            timestamp, when = source.get('observed_at'), evidence.get('evaluation_time')
            fresh = isinstance(timestamp, (int, float)) and isinstance(when, (int, float)) and -15 <= when - timestamp <= 120
            if len(matches) == 1 and mapped and fresh and interface in sw.get('data_interfaces', []) and interface != sw.get('management_interface'):
                config, state = matches[0].get('config'), matches[0].get('state')
                if type(config) is int and type(state) is int and config & 1:
                    result.append(candidate('propose_admin_up_' + device + '_' + str(port), 'set_port_admin_state',
                        {'device': device, 'interface': interface, 'openflow_port': port}, {'admin_enabled': True},
                        'Recommend restoring this known mapped data port to admin-enabled: it is unexpectedly administratively disabled while the inter-switch link is intended up. Advisory only; revalidate actual live state before any future application.',
                        {'known_device': True, 'known_data_port': True, 'not_management': True,
                         'mapped_link': True, 'observed_admin_down': True, 'source_ok': True, 'fresh_at_capture': True}))
    datapaths = connected(evidence)
    if finding.get('category') == 'switch_disconnected' and datapaths is not None:
        if int(sw['dpid'], 16) not in datapaths:
            controller = nsot['controller']
            target = {'device': device, 'dpid': sw['dpid']}
            if sw.get('bridge'):
                target['bridge'] = sw['bridge']
            result.append(candidate('inspect_openflow_' + device, 'inspect_openflow_connection', target,
                {'controller_ip': controller['ip'], 'controller_port': controller['openflow_port'],
                 'openflow_version': controller['openflow_version']},
                'Inspect the expected but absent OpenFlow connection at this exact known endpoint. Management reachability does not prove the datapath is connected. Do not reconfigure or restart it.'))
    if finding.get('category') == 'flow_anomaly':
        for index, row in enumerate(rows(record(evidence, device, 'flow'))):
            table, cookie = row.get('table_id'), row.get('cookie')
            if not isinstance(table, int) or not 0 <= table <= 255 or not isinstance(cookie, int) or cookie < 0:
                continue
            result.append(candidate('inspect_flow_' + device + '_' + str(table) + '_' + str(cookie) + '_' + str(index), 'inspect_flow',
                {'device': device, 'dpid': sw['dpid'], 'table_id': table, 'cookie': str(cookie)},
                {'priority': row.get('priority'), 'match': copy.deepcopy(row.get('match', {}))},
                'Inspect this exact observed flow against NSOT and protected service expectations. Empty/default vendor pipeline rules can be expected. Unknown ownership is not permission to delete a rule. No deletion is offered.'))
    # Keep enough room for complete option descriptions; current physical tables are small.
    if len(result) > 255:
        return result[:2]
    return result


def source_view(source_id, value, maximum=12000):
    text = canonical(value)
    view = {'source_id': source_id, 'sha256': hashlib.sha256(text.encode()).hexdigest(),
            'characters': len(text)}
    if len(text) <= maximum:
        view.update(included=True, data=value)
    else:
        view.update(included=False, reason='record_exceeds_bounded_decision_view',
                    original_preserved=True, archive='input.json.gz')
    return view


def decision_state(evidence, finding, candidates, registry):
    core, extra, aliases = registry
    views, size = [], 0
    for ref in dict.fromkeys(finding.get('evidence_refs', [])):
        if ref == 'nsot' or ref.startswith('nsot.'):
            views.append({'source_id': ref, 'included': True, 'included_via': 'full_nsot'})
            continue
        resolved = aliases.get(ref, ref)
        value = core.get(resolved, extra.get(resolved))
        if value is None:
            views.append({'source_id': ref, 'included': False, 'reason': 'source_not_resolved', 'original_preserved': True})
            continue
        view = source_view(ref, value, maximum=min(12000, max(0, 18000 - size)))
        if view.get('included'):
            size += view['characters']
        views.append(view)
    return {'project': 'sdn-hardware', 'purpose': 'recommendation_only',
        'snapshot_time': evidence.get('evaluation_time'), 'captured_at': evidence.get('captured_at'),
        'nsot': evidence['nsot'], 'original_analyst_finding': finding,
        'observed_datapaths': core.get('capture/observed_datapaths'),
        'observed_ports': core.get('capture/observed_ports'), 'source_views': views,
        'original_raw_archive_preserved': True, 'candidates': candidates,
        'execution_allowed': False}


def select_actions(report, evidence, client, directory, workers=2):
    """One explicit selection per finding, while preserving the analyst output."""
    if evidence.get('project') != 'sdn-hardware' or report.get('project') != 'sdn-hardware':
        raise ValueError('Jev may only receive the SDN project')
    directory = Path(directory)
    registry = sources(evidence)
    findings = report['findings']
    selected = []
    # Exact identical states can reuse a decision; no finding or observation is removed.
    cache, cache_lock = {}, threading.Lock()

    def one(index, finding):
        options = build_candidates(evidence, finding)
        state = decision_state(evidence, finding, options, registry)
        state_hash = hashlib.sha256(canonical(state).encode()).hexdigest()
        entry = {'finding_index': index, 'finding_sha256': hashlib.sha256(canonical(finding).encode()).hexdigest(),
                 'decision_state_sha256': state_hash, 'execution_allowed': False, 'executed': False,
                 'basis': 'captured_snapshot', 'current_live_revalidation_required': True,
                 'offered_candidates': [v['candidate_id'] for v in options]}
        try:
            with cache_lock:
                previous = cache.get(state_hash)
            if previous is not None:
                answer = previous
                entry['reused_identical_state'] = True
            else:
                answer = client.choose(state, options, directory.name + '/finding-' + str(index))
                with cache_lock:
                    cache[state_hash] = answer
            chosen = next(v for v in options if v['candidate_id'] == answer['answer']['choice'])
            bundle = validate_bundle(chosen, options)
            entry.update(bundle)
            entry.update(status='selected', jev={'model': answer['model'], 'call': answer['call'],
                'choice': answer['answer']['choice'], 'confidence': answer['answer']['confidence'],
                'probabilities': answer['answer']['probabilities'], 'response_file': answer['response_file']},
                evidence_refs=list(finding.get('evidence_refs', [])),
                evidence_view_coverage=[{k: v for k, v in view.items() if k != 'data'} for view in state['source_views']])
        except Exception as exc:
            entry.update(status='not_selected', error_type=type(exc).__name__, detail=client.redact(exc)[:600])
        dump(directory / 'action-decisions' / ('%04d.json' % index), entry)
        return entry

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(one, i, finding) for i, finding in enumerate(findings)]
        for future in as_completed(futures):
            selected.append(future.result())
            if len(selected) % 10 == 0 or len(selected) == len(findings):
                print(json.dumps({'event': 'jev_selection_progress', 'done': len(selected),
                                  'total': len(findings), 'jev_calls': client.calls}), flush=True)
    selected.sort(key=lambda r: r['finding_index'])
    result = copy.deepcopy(report)
    result.update(schema_version='1.1', structured_actions=selected, execution_allowed=False)
    complete = all(row['status'] == 'selected' for row in selected)
    result['action_selection'] = {'provider': 'typesafe', 'requested_model': client.model,
        'complete': complete, 'findings_total': len(findings),
        'selected': sum(row['status'] == 'selected' for row in selected),
        'not_selected': sum(row['status'] != 'selected' for row in selected),
        'jev_calls_this_run': client.calls, 'finished_at': utc(), 'execution_allowed': False}
    result['pipeline_complete'] = bool(result['analysis_complete'] and complete)
    dump(directory / 'report.json', result)
    return result

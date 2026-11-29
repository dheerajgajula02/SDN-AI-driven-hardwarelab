"""CLI-only B1 analyst and optional Jev recommendations; no enforcement code."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import signal
import threading
import time
import uuid

from .paths import Layout
from .evidence import canonical, collect, packets, plant_fixture, save_input, sources, nsot_refs
from .model import Client, dump, settings, utc
from .jev import JevClient, configuration as jev_configuration
from .actions import select_actions


def identities(evidence):
    nsot = evidence['nsot']
    devices = set(evidence['collector']['inventory']) | set(nsot.get('hosts', {}))
    ports = {name: set(sw['openflow_ports'].values()) for name, sw in nsot['switches'].items()}
    return devices, ports


def aggregate(chunks, expected):
    findings, errors, notes = [], [], []
    states = []
    for chunk in chunks:
        report = chunk['result'].get('report')
        if report is None:
            errors.append({'chunk': chunk['index'], 'error': chunk['result'].get('error'),
                           'attempts': chunk['result'].get('attempts', [])})
        else:
            states.append(report['network_health'])
            notes.extend(report['coverage_notes'])
            for finding in report['findings']:
                item = dict(finding, chunk=chunk['index'])
                if finding not in [dict((k, v) for k, v in x.items() if k != 'chunk') for x in findings]:
                    findings.append(item)
    complete = len(chunks) == expected and not errors
    if 'critical' in states:
        health = 'critical'
    elif 'degraded' in states:
        health = 'degraded'
    elif not complete or 'unknown' in states:
        health = 'unknown'
    else:
        health = 'healthy'
    return {'network_health': health, 'analysis_complete': complete,
            'summary': 'Reviewed %d/%d evidence chunks; %d findings; %d failed chunks.' % (
                len(chunks) - len(errors), expected, len(findings), len(errors)),
            'findings': findings, 'errors': errors, 'coverage_notes': list(dict.fromkeys(notes)),
            'recommended_actions': list(dict.fromkeys(a for f in findings for a in f['recommended_actions']))}


def score_fixture(report, truth):
    found, missed = [], []
    for fault in truth['faults']:
        hits = [f for f in report['findings'] if f['device'] == fault['device']
                and f['category'] == fault['category']
                and ('port' not in fault or f['port'] == fault['port'])]
        (found if hits else missed).append(fault['id'])
    return {'mode': 'fixture_only', 'found': found, 'missed': missed,
            'hardware_fault_demonstration': False, 'ground_truth_sent_to_model': False}


def analyze_cycle(evidence, client, directory, workers=4, max_chars=220000, mode='live'):
    directory = Path(directory)
    input_ref = save_input(directory, evidence)
    core, extra, aliases = sources(evidence)
    chunks = packets(core, extra, max_chars)
    devices, ports = identities(evidence)
    manifest = {'project': 'sdn-hardware', 'mode': mode, 'input': input_ref,
        'core_sources': {k: hashlib.sha256(canonical(v).encode()).hexdigest() for k, v in core.items()},
        'supplementary_sources': {k: hashlib.sha256(canonical(v).encode()).hexdigest() for k, v in extra.items()},
        'duplicate_aliases': aliases, 'chunks_total': len(chunks),
        'chunk_sources': {str(p['index']): sorted(set(f['source_id'] for f in p['fragments'])) for p in chunks}}
    dump(directory / 'manifest.json', manifest)
    results = []

    def review(packet):
        if client.stopped():
            result = {'report': None, 'error': 'Stopped before chunk review', 'attempts': []}
        else:
            allowed = set(core) | nsot_refs(evidence['nsot']) | {f['source_id'] for f in packet['fragments']}
            text = canonical({'shared_core': core, 'chunk': packet, 'allowed_evidence_refs': sorted(allowed)})
            result = client.analyze(text, directory.name + '/chunk-' + str(packet['index']), devices, allowed, ports)
        record = {'index': packet['index'], 'result': result}
        dump(directory / 'chunks' / ('%04d.json' % packet['index']), record)
        return record

    # Produce the network-core JSON promptly, then review every bulk source too.
    results.append(review(chunks[0]))
    dump(directory / 'core-report.json', results[0])
    if results[0]['result'].get('report') is None:
        client.stop.set()  # Do not spend on bulk review after a failed core check.
    print(json.dumps({'event': 'core_report_ready', 'path': str(directory / 'core-report.json'),
                      'remaining_chunks': len(chunks) - 1}), flush=True)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(review, p) for p in chunks[1:]]
        for future in as_completed(futures):
            results.append(future.result())
            if len(results) % 5 == 0 or len(results) == len(chunks):
                print(json.dumps({'event': 'chunk_progress', 'done': len(results),
                                  'total': len(chunks), 'calls': client.calls}), flush=True)
    results.sort(key=lambda row: row['index'])
    report = dict(aggregate(results, len(chunks)), schema_version='1.0', project='sdn-hardware',
                  mode=mode, read_only=True, actions_executed=[], generated_at=utc(),
                  input=input_ref, manifest=str(directory / 'manifest.json'),
                  chunks=results, api_calls_this_run=client.calls,
                  observation_scope='Copied fixture overlay; not live faults' if mode == 'fixture' else 'Live read-only sources')
    dump(directory / 'report.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=None, help='test layout root')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--cycles', type=int, default=2)
    parser.add_argument('--interval', type=float, default=30)
    parser.add_argument('--max-calls', type=int, default=128)
    parser.add_argument('--max-seconds', type=float, default=1200)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--chunk-chars', type=int, default=220000)
    parser.add_argument('--fixture-first', action='store_true', help='Only first cycle gets a copied fixture overlay')
    parser.add_argument('--max-jev-calls', type=int, default=512)
    parser.add_argument('--jev-workers', type=int, default=2)
    args = parser.parse_args(argv)
    if args.cycles < 1 or args.interval < 0 or args.max_calls < 1 or args.max_seconds <= 0:
        parser.error('A finite positive cycle/time/call budget is required')
    if not 1 <= args.workers <= 8 or not 1000 <= args.chunk_chars <= 500000:
        parser.error('workers must be 1..8 and chunk-chars 1000..500000')
    if args.max_jev_calls < 1 or not 1 <= args.jev_workers <= 4:
        parser.error('Jev requires a positive call limit and 1..4 workers')
    os.umask(0o077)
    root = args.output or Layout(args.project_root).runs / (
        time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-' + uuid.uuid4().hex[:6])
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Prevent two loops spending against separate budgets over the same workspace.
    lock_path = Layout(args.project_root).run_lock
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    import fcntl
    lock = lock_path.open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('An analyst loop is already running')
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *unused: stop.set())
    signal.signal(signal.SIGTERM, lambda *unused: stop.set())
    deadline = time.monotonic() + args.max_seconds
    client = Client(settings(Layout(args.project_root).env), root, args.max_calls,
                    stop=stop, deadline=deadline)
    jev_config = jev_configuration(Layout(args.project_root).env)
    jev = JevClient(jev_config, root / 'jev', args.max_jev_calls, stop=stop, deadline=deadline) if jev_config else None
    run = {'schema_version': '1.1', 'started_at': utc(), 'interval_seconds_after_completion': args.interval,
           'max_cycles': args.cycles, 'max_seconds': args.max_seconds, 'max_calls': args.max_calls,
           'jev_enabled': jev is not None, 'jev_model': jev.model if jev else None,
           'max_jev_calls': args.max_jev_calls,
           'read_only': True, 'actions_executed': [], 'cycles': [], 'status': 'running'}
    dump(root / 'run.json', run)
    i = 0
    while i < args.cycles and not client.stopped():
        cycle = root / ('cycle-%03d' % (i + 1))
        started = time.monotonic()
        try:
            evidence = collect(args.project_root)
            truth = None
            if args.fixture_first and i == 0:
                evidence, truth = plant_fixture(evidence)
                dump(cycle / 'ground-truth-private.json', truth)
            report = analyze_cycle(evidence, client, cycle, args.workers, args.chunk_chars,
                                   'fixture' if truth else 'live')
            if jev:
                report = select_actions(report, evidence, jev, cycle, args.jev_workers)
            if truth:
                report['fixture_score'] = score_fixture(report, truth)
                dump(cycle / 'report.json', report)
            dump(root / 'latest.json', report)
            run['cycles'].append({'index': i + 1, 'report': str(cycle / 'report.json'),
                'mode': report['mode'], 'analysis_complete': report['analysis_complete'],
                'pipeline_complete': report.get('pipeline_complete', report['analysis_complete']),
                'action_selection': report.get('action_selection'),
                'network_health': report['network_health'], 'findings': len(report['findings']),
                'seconds': round(time.monotonic() - started, 3)})
        except Exception as exc:
            failure = {'mode': 'collection_or_processing_failure', 'at': utc(), 'read_only': True,
                       'actions_executed': [], 'error_type': type(exc).__name__,
                       'detail': jev.redact(exc) if jev else str(exc).replace(client.config['api-key'], '[REDACTED]')}
            dump(cycle / 'failure.json', failure)
            run['cycles'].append({'index': i + 1, 'error_type': type(exc).__name__, 'analysis_complete': False})
        i += 1
        run['api_calls'] = client.calls
        run['jev_calls'] = jev.calls if jev else 0
        dump(root / 'run.json', run)
        print(json.dumps({'event': 'cycle_finished', 'run': str(root), 'cycle': run['cycles'][-1]}), flush=True)
        if i < args.cycles and not client.stopped():
            # User chose a 30-second pause AFTER completion; cycles never overlap.
            until = time.monotonic() + args.interval
            while time.monotonic() < until and not client.stopped():
                stop.wait(min(1, max(0, until - time.monotonic())))
    run.update(status='finished' if i == args.cycles else 'stopped_by_limit_or_operator',
               finished_at=utc(), api_calls=client.calls, jev_calls=jev.calls if jev else 0)
    dump(root / 'run.json', run)
    print(json.dumps({'event': 'run_finished', 'path': str(root / 'run.json'), 'status': run['status']}), flush=True)
    lock.close()
    return 0 if len(run['cycles']) == args.cycles and all(
        c.get('pipeline_complete', c.get('analysis_complete')) for c in run['cycles']) else 1


if __name__ == '__main__':
    raise SystemExit(main())

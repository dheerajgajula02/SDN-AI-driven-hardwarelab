"""Verify Jev against preserved analyst results, without rerunning DeepSeek/Muse.

This is explicitly a historical replay, not fresh monitoring. The live run command
uses the same select_actions stage immediately after current analyst findings.
"""
import argparse
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import signal
import threading
import time

from .paths import Layout
from .actions import select_actions
from .evidence import canonical, save_input
from .jev import JevClient, configuration
from .model import dump, utc


def replay_cycle(source, client, destination, workers=2):
    source, destination = Path(source), Path(destination)
    original = json.loads((source / 'report.json').read_text())
    raw = gzip.decompress((source / 'input.json.gz').read_bytes())
    if hashlib.sha256(raw).hexdigest() != original['input']['sha256']:
        raise ValueError('Saved input differs from the analyst-reviewed snapshot')
    evidence = json.loads(raw)
    if original.get('structured_actions') is not None:
        raise ValueError('Replay requires original analyst findings, not an already-selected report')
    report = dict(original)
    report['input'] = save_input(destination, evidence)
    report['replay'] = {'historical': True, 'source_report': str(source / 'report.json'),
        'source_report_sha256': hashlib.sha256((source / 'report.json').read_bytes()).hexdigest(),
        'original_generated_at': original['generated_at'], 'selection_started_at': utc(),
        'new_primary_inference_calls': 0, 'new_device_faults': False}
    dump(destination / 'original-report.json', original)
    started = time.monotonic()
    report = select_actions(report, evidence, client, destination, workers)
    report['replay'].update(selection_finished_at=utc(), seconds=round(time.monotonic()-started, 3),
        original_findings_unchanged=report['findings'] == original['findings'])
    dump(destination / 'report.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=None, help='test layout root')
    parser.add_argument('--sources', type=Path, nargs='+', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--interval', type=float, default=30)
    parser.add_argument('--max-calls', type=int, default=512)
    parser.add_argument('--max-seconds', type=float, default=1200)
    parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args(argv)
    if args.interval < 0 or args.max_calls < 1 or args.max_seconds <= 0 or not 1 <= args.workers <= 4:
        parser.error('A finite positive budget and 1..4 workers are required')
    os.umask(0o077)
    root = args.output
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (root / 'run.json').exists():
        parser.error('Use a new output directory; existing run artifacts will not be overwritten')
    lock_path = Layout(args.project_root).run_lock
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stop = threading.Event()
        signal.signal(signal.SIGINT, lambda *unused: stop.set())
        signal.signal(signal.SIGTERM, lambda *unused: stop.set())
        config = configuration(Layout(args.project_root).env)
        if not config:
            raise ValueError('Jev key is not configured')
        client = JevClient(config, root / 'jev', args.max_calls, stop=stop,
                           deadline=time.monotonic() + args.max_seconds)
        run = {'schema_version': '1.1', 'started_at': utc(), 'status': 'running',
            'historical_replay': True, 'new_primary_inference_calls': 0,
            'read_only': True, 'actions_executed': [], 'max_calls': args.max_calls,
            'max_seconds': args.max_seconds, 'interval_seconds_after_completion': args.interval, 'cycles': []}
        dump(root / 'run.json', run)
        for index, source in enumerate(args.sources, 1):
            if client.stopped():
                break
            started_at = utc()
            report = replay_cycle(source, client, root / ('cycle-%03d' % index), args.workers)
            run['cycles'].append({'index': index, 'mode': report['mode'], 'started_at': started_at,
                'finished_at': utc(), 'pipeline_complete': report['pipeline_complete'],
                'findings': len(report['findings']), 'action_selection': report['action_selection'],
                'original_findings_unchanged': report['replay']['original_findings_unchanged']})
            run['jev_calls'] = client.calls
            dump(root / 'run.json', run)
            dump(root / 'latest.json', report)
            print(json.dumps({'event': 'replay_cycle_finished', 'cycle': run['cycles'][-1]}), flush=True)
            if index < len(args.sources) and not client.stopped():
                until = time.monotonic() + args.interval
                while time.monotonic() < until and not client.stopped():
                    stop.wait(min(1, max(0, until-time.monotonic())))
        complete = len(run['cycles']) == len(args.sources) and all(c['pipeline_complete'] for c in run['cycles'])
        run.update(status='finished' if complete else 'incomplete', finished_at=utc(), jev_calls=client.calls)
        dump(root / 'run.json', run)
        return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())

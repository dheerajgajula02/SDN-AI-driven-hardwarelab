"""Walker's B1 analyst on the AI Analyst page: his saved runs, plus a "Run analysis" button.

His analyst (/home/sdn/walker/b1/ai_analyst.py) saves each run with a valid model answer as
<runs>/<YYYYmmdd-HHMMSS>[-label]/report.json:
    {"collected_at", "run_dir", "model", "attempts", "report": {"network_health", "anomalies_detected", "summary"}}
Runs he starts by hand are in /home/sdn/walker/b1/runs. Runs started from the page (label "ui") are written by
walker_b1_run.py to UI_RUNS (/var/lib/sdn/ui/b1runs), because sdn-ui cannot write his home folder. The page lists
both, newest first. Reading never writes either folder; his ai_analyst.py file itself is never changed.
Text from the reports is passed through as written (shortened only if very long); the page escapes it.
"""
import json
import os
import re
import subprocess
import time
from pathlib import Path

RUNS = Path(os.environ.get('SDN_WALKER_B1_RUNS', '/home/sdn/walker/b1/runs'))
UI_RUNS = Path(os.environ.get('SDN_WALKER_B1_UI_RUNS', '/var/lib/sdn/ui/b1runs'))
RUNNER = Path(__file__).resolve().parent / 'walker_b1_run.py'
PYTHON = '/usr/bin/python3'      # the system Python his analyst runs with (it needs "requests")
RUN_TIMEOUT = 300                # seconds; the runner also stops itself at this limit
NAME = re.compile(r'[0-9]{8}-[0-9]{6}(-[A-Za-z0-9_.-]{1,64})?')
MAX_BYTES = 2_000_000
LISTED = 30


def _text(value, limit=4000):
    if value is None:
        return ''
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False)
    return value if len(value) <= limit else value[:limit] + '…'


def _roots(root=None):
    return [Path(root)] if root else [RUNS, UI_RUNS]


def _found(root=None):
    """{run name: folder it is in} for saved runs that have a report.json, across the run folders."""
    found = {}
    for folder in _roots(root):
        try:
            for p in folder.iterdir():
                if NAME.fullmatch(p.name) and p.name not in found and (p / 'report.json').is_file():
                    found[p.name] = folder
        except OSError:
            continue
    return found


def runs(root=None):
    """Names of saved runs that have a report.json, newest first (the names start with the run time)."""
    return sorted(_found(root), reverse=True)


def report(run='', root=None):
    """(HTTP status, body) for one saved run: the newest one unless `run` names another."""
    found = _found(root)
    names = sorted(found, reverse=True)
    base = {'source': ', '.join(str(r) for r in _roots(root)), 'runs': names[:LISTED], 'run_count': len(names)}
    if run and run not in names:
        return 404, {'error': 'Unknown run'}
    if not names:
        return 200, dict(base, available=False, message="No saved runs of Walker's analyst yet.")
    name = run or names[0]
    path = found[name] / name / 'report.json'
    try:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError('report too large')
        raw = json.loads(path.read_text())
        saved_at = path.stat().st_mtime
    except (OSError, ValueError):
        return 200, dict(base, available=False, run=name, message="This run's report could not be read.")
    raw = raw if isinstance(raw, dict) else {}
    body = raw.get('report') if isinstance(raw.get('report'), dict) else {}
    anomalies = []
    for item in body.get('anomalies_detected') or []:
        if not isinstance(item, dict):
            continue
        evidence = item.get('evidence')
        evidence = evidence if isinstance(evidence, list) else ([evidence] if evidence else [])
        anomalies.append({'type': _text(item.get('type'), 80), 'device': _text(item.get('affected_device'), 120),
                          'severity': _text(item.get('severity'), 20), 'description': _text(item.get('description')),
                          'evidence': [_text(e, 1000) for e in evidence[:20]],
                          'recommended_action': _text(item.get('recommended_action'))})
    return 200, dict(base, available=True, run=name, file=str(path), saved_at=saved_at,
                     collected_at=_text(raw.get('collected_at'), 64), model=_text(raw.get('model'), 80),
                     health=_text(body.get('network_health'), 20), summary=_text(body.get('summary')),
                     anomalies=anomalies, notes=[_text(n, 500) for n in (raw.get('attempts') or [])[:10]])


# --- "Run analysis" button: one run at a time, in the background ----------------------------------------------
# State files in UI_RUNS: .running.json while a run is going ({pid, started, by}); last-run.json when it ends
# (written by walker_b1_run.py: {started, finished, exit_code, run, error}); last-run.log = its output.

def _read(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # our own finished child stays a zombie until waited for: reap it, and then it has ended
        done, _ = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        return True       # not our child (e.g. started before a UI restart) and still running
    return done == 0


def run_status(root=None):
    """(HTTP status, body): whether a page-started run is going, and how the last one ended."""
    root = Path(root or UI_RUNS)
    running = _read(root / '.running.json')
    if running and isinstance(running.get('pid'), int):
        age = time.time() - float(running.get('started', 0))
        if _alive(running['pid']) and age < RUN_TIMEOUT + 30:
            return 200, {'state': 'running', 'started': running.get('started'), 'by': running.get('by'),
                         'seconds': round(age), 'timeout': RUN_TIMEOUT}
        try:
            (root / '.running.json').unlink()
        except OSError:
            pass
    last = _read(root / 'last-run.json')
    return 200, {'state': 'idle', 'last': last, 'timeout': RUN_TIMEOUT}


def start_run(username, root=None, popen=subprocess.Popen, runner=None, python=None):
    """(HTTP status, body): start one background run of his analyst, or 409 if one is already going."""
    root = Path(root or UI_RUNS)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if run_status(root)[1]['state'] == 'running':
        return 409, {'error': 'An analysis is already running. Wait for it to finish.'}
    marker = root / '.running.json'
    try:
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return 409, {'error': 'An analysis is already running. Wait for it to finish.'}
    started = time.time()
    with open(root / 'last-run.log', 'w') as log:
        proc = popen([python or PYTHON, str(runner or RUNNER), '--runs', str(root)], stdout=log,
                     stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True, close_fds=True)
    with os.fdopen(fd, 'w') as f:
        json.dump({'pid': proc.pid, 'started': started, 'by': _text(username, 64)}, f)
    return 200, {'state': 'running', 'started': started, 'by': username, 'seconds': 0, 'timeout': RUN_TIMEOUT}

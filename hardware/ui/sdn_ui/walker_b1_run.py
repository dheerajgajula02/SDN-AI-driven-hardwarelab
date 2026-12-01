"""Runs Walker's B1 analyst once for the AI Analyst page's "Run analysis" button.

Same as `python3 ai_analyst.py --label ui` in /home/sdn/walker/b1, except that the run folder and the call log
(runs/calls.jsonl) go to --runs (default /var/lib/sdn/ui/b1runs): sdn-ui runs with a read-only home folder, so it
cannot write his. His ai_analyst.py is imported, not copied or changed; only its RUNS_DIR is pointed elsewhere.
It is read-only toward the network (his analyst only reads the controller REST API) and makes the same bounded
LLM calls as a run by hand. Stops itself after 300 s. Writes <runs>/last-run.json when it ends.
"""
import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

WALKER = os.environ.get('SDN_WALKER_B1_DIR', '/home/sdn/walker/b1')
TIMEOUT = 300


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runs', default='/var/lib/sdn/ui/b1runs')
    args = parser.parse_args()
    runs = Path(args.runs)
    started = time.time()
    result = {'started': started, 'finished': None, 'exit_code': None, 'run': None, 'error': None}

    def timed_out(signum, frame):
        raise TimeoutError('analysis took longer than %d s' % TIMEOUT)

    signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(TIMEOUT)
    before = {p.name for p in runs.iterdir()} if runs.exists() else set()
    try:
        sys.dont_write_bytecode = True          # never leave a __pycache__ in his folder
        sys.path.insert(0, WALKER)
        import ai_analyst
        ai_analyst.RUNS_DIR = str(runs)          # runs/<time>-ui/ and calls.jsonl go to the writable folder
        sys.argv = ['ai_analyst.py', '--label', 'ui']
        result['exit_code'] = ai_analyst.main()
    except BaseException as exc:  # noqa: BLE001 - always record how the run ended
        result['exit_code'] = result['exit_code'] if result['exit_code'] is not None else 1
        result['error'] = '%s: %s' % (type(exc).__name__, str(exc)[:300])
    finally:
        signal.alarm(0)
        new = sorted(p.name for p in runs.iterdir() if p.name not in before and p.is_dir()) if runs.exists() else []
        result['run'] = new[-1] if new else None
        result['report'] = bool(result['run'] and (runs / result['run'] / 'report.json').is_file())
        result['finished'] = time.time()
        tmp = runs / 'last-run.json.tmp'
        tmp.write_text(json.dumps(result))
        tmp.replace(runs / 'last-run.json')
        try:
            (runs / '.running.json').unlink()
        except OSError:
            pass
    return 0 if result['exit_code'] == 0 and not result['error'] else 1


if __name__ == '__main__':
    sys.exit(main())

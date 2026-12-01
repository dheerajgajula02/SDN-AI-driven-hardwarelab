"""Autopilot B1 COLLECTOR: run Walker's analyst READ-ONLY with no LLM (--no-llm) and print
the snapshot JSON to stdout. Walker's ai_analyst.py is imported, never modified; only its
RUNS_DIR is pointed at a service-writable folder (his home is read-only under sdn-ui).
--no-llm makes no model call and only reads the controller REST API."""
import glob
import os
import shutil
import sys

WALKER = os.environ.get('SDN_WALKER_B1_DIR', '/home/sdn/walker/b1')
RUNS = os.environ.get('SDN_AUTOPILOT_B1_RUNS', '/var/lib/sdn/ui/autopilot/b1collect')


def main():
    os.makedirs(RUNS, exist_ok=True)
    try:  # keep only the few most recent collect dirs; never grow unbounded
        dirs = sorted((d for d in glob.glob(os.path.join(RUNS, '*')) if os.path.isdir(d)),
                      key=os.path.getmtime)
        for d in dirs[:-3]:
            shutil.rmtree(d, ignore_errors=True)
    except OSError:
        pass
    sys.dont_write_bytecode = True
    sys.path.insert(0, WALKER)
    import ai_analyst
    ai_analyst.RUNS_DIR = RUNS
    sys.argv = ['ai_analyst.py', '--no-llm']
    return ai_analyst.main()


if __name__ == '__main__':
    sys.exit(main() or 0)

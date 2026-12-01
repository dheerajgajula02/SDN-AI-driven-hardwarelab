"""CLI control for the SDN closed loop (one of the two control surfaces; the web
UI section is the other, and both read/write the same Store).

  python3 -m sdn_autopilot.run status
  python3 -m sdn_autopilot.run mode auto|hitl
  python3 -m sdn_autopilot.run hardware on|off      # the real-write gate (default off)
  python3 -m sdn_autopilot.run enable|disable|kill on|off
  python3 -m sdn_autopilot.run once  [--demo] [--gate]
  python3 -m sdn_autopilot.run run   [--interval N] [--duration S] [--demo] [--force] [--gate]
  python3 -m sdn_autopilot.run list  [--status S]
  python3 -m sdn_autopilot.run approve <id> | reject <id>
"""
import argparse
import json
import sys

from .store import Store
from . import loop as L


def _print(value):
    print(json.dumps(value, indent=2, default=str))


def main(argv=None):
    p = argparse.ArgumentParser(prog='sdn_autopilot')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('status')
    sub.add_parser('enable')
    sub.add_parser('disable')
    m = sub.add_parser('mode'); m.add_argument('value', choices=['hitl', 'auto'])
    hw = sub.add_parser('hardware'); hw.add_argument('value', choices=['on', 'off'])
    kl = sub.add_parser('kill'); kl.add_argument('value', choices=['on', 'off'])
    ls = sub.add_parser('list'); ls.add_argument('--status')
    ap = sub.add_parser('approve'); ap.add_argument('id'); ap.add_argument('--actor', default='cli')
    rj = sub.add_parser('reject'); rj.add_argument('id'); rj.add_argument('--actor', default='cli')
    for name in ('once', 'run'):
        sp = sub.add_parser(name)
        sp.add_argument('--demo', action='store_true', help='inject synthetic threats (attended demo)')
        sp.add_argument('--gate', action='store_true', help='in auto, run b4-gate validation (dry mode: gate-only)')
        if name == 'run':
            sp.add_argument('--interval', type=float, default=10)
            sp.add_argument('--duration', type=float, default=300)
            sp.add_argument('--force', action='store_true', help='run even if not enabled')
    args = p.parse_args(argv)
    s = Store()

    if args.cmd == 'status':
        _print(s.overview())
    elif args.cmd in ('enable', 'disable'):
        _print(s.configure('cli', enabled=(args.cmd == 'enable')))
    elif args.cmd == 'mode':
        _print(s.configure('cli', mode=args.value))
    elif args.cmd == 'hardware':
        on = args.value == 'on'
        if on:
            sys.stderr.write('WARNING: enabling real hardware writes (still gated by b4-gate + policy + read-back)\n')
        _print(s.configure('cli', allow_hardware=on))
    elif args.cmd == 'kill':
        s.kill(args.value == 'on')
        _print(s.settings())
    elif args.cmd == 'list':
        _print(s.list(status=args.status))
    elif args.cmd in ('approve', 'reject'):
        _print({'id': args.id, 'status': s.decide(args.id, args.cmd, args.actor)})
    elif args.cmd == 'once':
        nsot = L.load_nsot()
        L.tick(s, nsot, None, {'demo': args.demo, 'gate_in_auto': args.gate})
        _print(s.list(limit=20))
    elif args.cmd == 'run':
        n = L.run_loop(s, {'demo': args.demo, 'gate_in_auto': args.gate, 'force': args.force,
                           'interval': args.interval, 'duration': args.duration})
        _print({'ticks': n, 'overview': s.overview()})
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

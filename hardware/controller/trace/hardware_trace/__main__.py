"""Controller CLI: python -m hardware_trace --src ovs1 --dst 1.1.1.1."""
import argparse
import json
from pathlib import Path

from .collect import Collector
from .engine import PathEngine
from .flowcheck import crosscheck, packet_options


def main():
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nsot', default='/etc/sdn/nsot.json')
    parser.add_argument('--src')
    parser.add_argument('--dst')
    parser.add_argument('--snapshot', help='Use a saved snapshot; stale data remains unverified')
    parser.add_argument('--save-snapshot', help='Save newly collected evidence privately')
    parser.add_argument('--packet', help='Optional IPv4 packet fields as a JSON object for rule validation')
    args = parser.parse_args()
    nsot = json.loads(Path(args.nsot).read_text())
    packet_options(args.packet)
    snapshot = (json.loads(Path(args.snapshot).read_text()) if args.snapshot else
                Collector(nsot, project).collect(include_flows=True))
    if args.save_snapshot:
        path = Path(args.save_snapshot)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
        path.chmod(0o600)
        path.write_text(json.dumps(snapshot, indent=2) + '\n')
    if not args.src or not args.dst:
        if not args.save_snapshot:
            parser.error('--src/--dst or --save-snapshot are required')
        return
    result = PathEngine(nsot, snapshot).plan(args.src, args.dst)
    result['flow_validation'] = crosscheck(nsot, snapshot, result, args.packet)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()

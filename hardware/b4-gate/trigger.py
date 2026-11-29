#!/usr/bin/env python3
"""Queue sdn-hardware/flow-validation and wait for its verdict.

  python3 trigger.py --example bad-drop-all-ovs2
  python3 trigger.py --candidate my-change.json     # e.g. written by the AI analyst

Uses the Jenkins API token in /etc/netman/jenkins-api.env (read only).
Exit code 0 = gate PASS, 1 = FAIL/other.
"""
import argparse
import json
import sys
import time
from pathlib import Path

import requests

JOB = '/job/sdn-hardware/job/flow-validation'


def jenkins():
    env = {}
    for line in Path('/etc/netman/jenkins-api.env').read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            k, v = line.split('=', 1)
            env[k.strip()] = v.strip().strip('\'"')
    return env.get('JENKINS_URL', 'http://localhost:8080').rstrip('/'), (env['JENKINS_USER'], env['JENKINS_TOKEN'])


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument('--example', default='block-host1-icmp-to-gateway')
    g.add_argument('--candidate', help='candidate JSON file')
    ap.add_argument('--timeout', type=int, default=900)
    args = ap.parse_args()
    base, auth = jenkins()
    s = requests.Session()
    s.auth = auth
    info = s.get(base + JOB + '/api/json', params={'tree': 'nextBuildNumber,property[parameterDefinitions[name]]'},
                 timeout=15).json()
    number = info['nextBuildNumber']
    has_params = any(p.get('parameterDefinitions') for p in info.get('property', []))
    data = {'EXAMPLE': args.example, 'CANDIDATE_JSON': Path(args.candidate).read_text() if args.candidate else ''}
    r = s.post(base + JOB + ('/buildWithParameters' if has_params else '/build'),
               data=data if has_params else None, timeout=15)
    r.raise_for_status()
    print('queued build #%d (%s)' % (number, args.candidate or args.example), flush=True)
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        b = s.get('%s%s/%d/api/json' % (base, JOB, number), params={'tree': 'result,building,duration'}, timeout=15)
        if b.status_code == 200 and not b.json().get('building') and b.json().get('result'):
            result = b.json()['result']
            log = s.get('%s%s/%d/consoleText' % (base, JOB, number), timeout=15).text
            lines = [l for l in log.splitlines() if '[PASS]' in l or '[FAIL]' in l or 'VERDICT' in l
                     or 'GATE STOPPED' in l or 'destroyed b4' in l or 'Finished:' in l]
            print('\n'.join(lines))
            print('build #%d result %s (%.0fs)' % (number, result, b.json()['duration'] / 1000.0))
            return 0 if result == 'SUCCESS' else 1
        time.sleep(5)
    print('timed out waiting for build #%d' % number)
    return 1


if __name__ == '__main__':
    sys.exit(main())

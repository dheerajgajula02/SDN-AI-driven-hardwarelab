#!/usr/bin/env python3
"""REST front door for the SDN B4 gate (Jenkins sdn-hardware/flow-validation).

  POST /api/v1/validate[?wait=false]   body: candidate change JSON (see README)
  GET  /api/v1/builds/<number>         status/verdict of a gate build
  GET  /api/v1/builds[?limit=10]        recent runs + what is running now (UI snapshot)
  GET  /api/v1/health

POST queues the Jenkins pipeline with the candidate, waits for it (unless
wait=false) and returns whether it passed, every check, where it stopped and
links to the build on https://jenkins.dheerajgajula.com. Jenkins itself is
called on localhost with the user's API token (/etc/netman/jenkins-api.env).
"""
import argparse
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests

PUBLIC = 'https://jenkins.dheerajgajula.com'
JOB = '/job/sdn-hardware/job/flow-validation'
MAX_BODY = 64 * 1024
WAIT_TIMEOUT = 900
STAGES = ['validate', 'deploy', 'nsot', 'baseline', 'apply', 'verify']


def jenkins():
    env = {}
    for line in Path('/etc/netman/jenkins-api.env').read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            k, v = line.split('=', 1)
            env[k.strip()] = v.strip().strip('\'"')
    return 'http://127.0.0.1:8080', (env['JENKINS_USER'], env['JENKINS_TOKEN'])


BASE, AUTH = jenkins()
_local = threading.local()


def session():
    if not hasattr(_local, 's'):
        _local.s = requests.Session()
        _local.s.auth = AUTH
    return _local.s


def links(number):
    url = '%s%s/%d/' % (PUBLIC, JOB, number)
    return {'build': url, 'console': url + 'console', 'report': url + 'artifact/run/report.json',
            'tests': url + 'testReport/', 'job': '%s%s/' % (PUBLIC, JOB)}


def submit(candidate_text):
    r = session().post(BASE + JOB + '/buildWithParameters',
                       data={'EXAMPLE': 'block-host1-icmp-to-gateway', 'CANDIDATE_JSON': candidate_text}, timeout=15)
    r.raise_for_status()
    m = re.search(r'/queue/item/(\d+)', r.headers.get('Location', ''))
    if not m:
        raise RuntimeError('Jenkins did not return a queue item')
    item = m.group(1)
    for _ in range(120):
        q = session().get('%s/queue/item/%s/api/json' % (BASE, item), timeout=15).json()
        if q.get('cancelled'):
            raise RuntimeError('Jenkins cancelled the queued build')
        if q.get('executable'):
            return q['executable']['number']
        time.sleep(1)
    raise RuntimeError('build did not leave the Jenkins queue within 2 minutes')


def summary(number):
    s = session()
    b = s.get('%s%s/%d/api/json' % (BASE, JOB, number), params={'tree': 'result,building,duration,timestamp'}, timeout=15)
    if b.status_code == 404:
        return None
    b = b.json()
    out = {'build': number, 'links': links(number),
           'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(b['timestamp'] / 1000.0))}
    if b.get('building') or not b.get('result'):
        out.update(status='running', passed=None, current_stage=current_stage(number))
        return out
    out.update(status='finished', jenkins_result=b['result'], duration_s=round(b['duration'] / 1000.0, 1))
    rep = s.get('%s%s/%d/artifact/run/report.json' % (BASE, JOB, number), timeout=15)
    report = rep.json() if rep.status_code == 200 else None
    if report is None:
        out.update(passed=False, verdict='FAIL', reason='the pipeline ended before writing a gate report; see console')
        return out
    results = report.get('results', [])
    failed = [r for r in results if not r['ok']]
    reached = [s_ for s_ in STAGES if any(r['stage'] == s_ for r in results)]
    out.update(
        passed=report['verdict'] == 'PASS' and b['result'] == 'SUCCESS',
        verdict=report['verdict'], meaning=report.get('meaning'),
        stopped_at=failed[0]['stage'] if failed else (None if len(reached) == len(STAGES) else reached[-1] if reached else None),
        summary='%d check%s, %d failed' % (len(results), '' if len(results) == 1 else 's', len(failed)),
        failed_checks=[{'stage': r['stage'], 'check': r['name'], 'detail': r['detail']} for r in failed],
        checks=[{'stage': r['stage'], 'check': r['name'], 'ok': r['ok'], 'detail': r['detail']} for r in results],
        candidate={'name': (report.get('candidate') or {}).get('name'),
                   'flows': len((report.get('candidate') or {}).get('flows') or []),
                   'removes': len((report.get('candidate') or {}).get('remove') or []),
                   'intent': (report.get('candidate') or {}).get('intent')},
        identity=report.get('identity'), limits=report.get('limits'))
    return out


def current_stage(number):
    """Name of the Jenkins stage a running build is in (from its console; no stage-view plugin)."""
    try:
        text = session().get('%s%s/%d/consoleText' % (BASE, JOB, number), timeout=15).text
    except requests.RequestException:
        return None
    stages = re.findall(r'\[Pipeline\] \{ \((.+?)\)', text)
    return stages[-1] if stages else 'Waiting for an executor'


_finished = {}


def summary_cached(number):
    """Finished builds never change, so keep their summaries."""
    if number in _finished:
        return _finished[number]
    result = summary(number)
    if result and result['status'] == 'finished':
        _finished[number] = result
    return result


def recent(limit):
    job = session().get(BASE + JOB + '/api/json', params={'tree': 'inQueue,builds[number]{0,%d}' % limit},
                        timeout=15).json()
    runs = []
    for b in job.get('builds', []):
        result = summary_cached(b['number'])
        if result:
            runs.append({k: v for k, v in result.items() if k not in ('checks', 'identity', 'limits')})
    return {'job': '%s%s/' % (PUBLIC, JOB), 'in_queue': bool(job.get('inQueue')),
            'running': [r for r in runs if r['status'] == 'running'], 'runs': runs,
            'generated_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}


def wait(number, timeout=WAIT_TIMEOUT):
    deadline = time.time() + timeout
    while time.time() < deadline:
        result = summary(number)
        if result and result['status'] == 'finished':
            return result
        time.sleep(3)
    result = summary(number) or {'build': number, 'links': links(number)}
    result.update(status='running', note='still running; poll GET /api/v1/builds/%d' % number)
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = 'sdn-gate-api/1.0'

    def send(self, code, body):
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print('%s %s' % (self.address_string(), fmt % args), flush=True)

    def do_GET(self):
        path = urlparse(self.path).path.rstrip('/')
        if path in ('', '/api/v1', '/api/v1/health'):
            try:
                ok = session().get(BASE + JOB + '/api/json', params={'tree': 'name'}, timeout=5).status_code == 200
            except requests.RequestException:
                ok = False
            return self.send(200 if ok else 503, {
                'service': 'sdn-hardware B4 gate API', 'jenkins_job_reachable': ok, 'job': '%s%s/' % (PUBLIC, JOB),
                'usage': {'POST /api/v1/validate': 'body = candidate change JSON; ?wait=false returns immediately',
                          'GET /api/v1/builds/<n>': 'status/verdict of a gate build',
                          'GET /api/v1/builds?limit=10': 'recent runs and what is running now'}})
        if path == '/api/v1/builds':
            try:
                limit = max(1, min(30, int(parse_qs(urlparse(self.path).query).get('limit', ['10'])[0])))
            except ValueError:
                return self.send(400, {'error': 'limit must be a number'})
            try:
                return self.send(200, recent(limit))
            except (requests.RequestException, ValueError) as e:
                return self.send(502, {'error': 'Jenkins unavailable: %s' % e})
        m = re.fullmatch(r'/api/v1/builds/(\d+)', path)
        if m:
            try:
                result = summary_cached(int(m.group(1)))
            except requests.RequestException as e:
                return self.send(502, {'error': 'Jenkins unavailable: %s' % e})
            return self.send(200, result) if result else self.send(404, {'error': 'no such build'})
        self.send(404, {'error': 'not found'})

    def do_POST(self):
        url = urlparse(self.path)
        if url.path.rstrip('/') != '/api/v1/validate':
            return self.send(404, {'error': 'not found'})
        length = int(self.headers.get('Content-Length') or 0)
        if length <= 0:
            return self.send(400, {'error': 'send the candidate change as a JSON body'})
        if length > MAX_BODY:
            return self.send(413, {'error': 'body larger than %d bytes' % MAX_BODY})
        raw = self.rfile.read(length)
        try:
            candidate = json.loads(raw)
        except ValueError as e:
            return self.send(400, {'error': 'body is not valid JSON: %s' % e})
        if not isinstance(candidate, dict):
            return self.send(400, {'error': 'body must be a JSON object with name, flows and tests'})
        try:
            number = submit(json.dumps(candidate, indent=2))
        except (requests.RequestException, RuntimeError) as e:
            return self.send(502, {'error': 'could not queue the Jenkins pipeline: %s' % e})
        if parse_qs(url.query).get('wait', ['true'])[0].lower() in ('false', '0', 'no'):
            return self.send(202, {'build': number, 'status': 'queued', 'links': links(number),
                                   'poll': '/api/v1/builds/%d' % number})
        try:
            result = wait(number)
        except requests.RequestException as e:
            return self.send(502, {'build': number, 'links': links(number), 'error': 'Jenkins unavailable: %s' % e})
        self.send(200 if result['status'] == 'finished' else 202, result)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='0.0.0.0')
    ap.add_argument('--port', type=int, default=8787)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    print('sdn-gate-api listening on %s:%d' % (args.host, args.port), flush=True)
    httpd.serve_forever()


if __name__ == '__main__':
    main()

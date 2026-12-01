"""Authenticated private UI server; exposes only a fixed read-only subset of Ryu."""
import argparse
import fcntl
import hmac
import html
import json
import logging
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import FEATURES, VERSION, WORKSPACES
from .auth import AuthStore, SESSION_SECONDS

ROOT = Path(__file__).resolve().parent
RYU = 'http://10.200.0.70:8080'
API_PATHS = {'/api/status': '/lab9/trace/status', '/api/topology': '/lab9/trace/topology',
             '/api/dns/status': '/dj/dns/status'}
# DevOps pipeline snapshot: the B4 gate API on Boulder and the controller's NSOT feed (both NetBird, read-only).
GATE_RUNS = 'http://10.9.8.182:8787/api/v1/builds?limit=12'
NSOT_FEED = 'http://10.9.8.126:8810/health'
GATE_VALIDATE = 'http://10.9.8.182:8787/api/v1/validate'

def _autopilot_store():
    import sys
    if '/opt/sdn/b2-intent' not in sys.path:
        sys.path.insert(0, '/opt/sdn/b2-intent')
    from .autopilot.store import Store, Conflict
    return Store, Conflict


def _start_autopilot_loop():
    import sys
    import threading
    import logging
    if '/opt/sdn/b2-intent' not in sys.path:
        sys.path.insert(0, '/opt/sdn/b2-intent')
    try:
        from .autopilot.store import Store
        from .autopilot import loop as _ap_loop
        threading.Thread(target=_ap_loop.run_service, args=(Store(), {'interval': 120}),
                         name='autopilot-loop', daemon=True).start()
        logging.info('autopilot background loop started')
    except Exception:
        logging.exception('autopilot background loop failed to start')


def autopilot_state():
    Store, _ = _autopilot_store()
    state = Store().overview()
    try:
        from .autopilot import loop as _ap_loop
        state['loop'] = dict(_ap_loop.SERVICE_STATUS)
    except Exception:
        pass
    return 200, state


def autopilot_control(form):
    Store, Conflict = _autopilot_store()
    store = Store()
    g = lambda k: form.get(k, [''])[0]
    op = g('op')
    try:
        if op == 'mode' and g('value') in ('hitl', 'auto'):
            return 200, store.configure('web', mode=g('value'))
        if op == 'enabled':
            return 200, store.configure('web', enabled=(g('value') == 'true'))
        if op == 'hardware':
            return 200, store.configure('web', allow_hardware=(g('value') == 'true'))
        if op == 'kill':
            store.kill(g('value') == 'true')
            return 200, store.settings()
        if op == 'decision' and g('value') in ('approve', 'reject'):
            pid = g('id')
            if not (len(pid) == 32 and all(c in '0123456789abcdef' for c in pid)):
                return 400, {'error': 'bad proposal id'}
            return 200, {'status': store.decide(pid, g('value'), 'web')}
        if op == 'tick':
            import threading
            from .autopilot import loop as _loop
            demo = g('demo') == 'true'
            threading.Thread(
                target=lambda: _loop.tick(store, _loop.load_nsot(), None,
                                          {'demo': demo, 'force': demo, 'gate_in_auto': False}),
                name='autopilot-tick', daemon=True).start()
            return 200, {'ok': True, 'queued': True}
        return 400, {'error': 'Unknown autopilot operation'}
    except Conflict as exc:
        return 409, {'error': str(exc)}
    except Exception as exc:
        return 400, {'error': '%s: %s' % (type(exc).__name__, exc)}
# Change history written by the B2 intent runner (/opt/sdn/b2-intent); the UI only reads it.
CHANGES = '/var/lib/sdn/b2'
# The B2 intent runner: AI -> MCP flow JSON -> policy rules -> DevOps pipeline -> switches.
RUNNER = ['/usr/bin/python3', '-m', 'tools.intent_change']
RUNNER_DIR = '/opt/sdn/b2-intent'


def runner_alive(pid):
    """True when pid is a running intent runner (guards against a stale running.json)."""
    try:
        return b'tools.intent_change' in Path('/proc/%d/cmdline' % pid).read_bytes()
    except OSError:
        return False


LOG_CATEGORIES = {'false_positive': 'False positive (you rejected it)', 'contradictory': 'Contradictory rule',
                  'rule_broken': 'Rule broken', 'pipeline': 'DevOps pipeline failed', 'error': 'Error',
                  'ai_retry': 'AI first pick not accepted', 'ai_declined': 'AI made no change'}


def log_item(e, mark=None):
    """One change-history entry as a log row: which kinds of failure it shows and why. None if it shows none."""
    cats, reasons = [], []
    failed = [c for c in ((e.get('policy') or {}).get('checks') or []) if c.get('ok') is False]
    if any(c.get('check') == 'conflicts' for c in failed):
        cats.append('contradictory')
    if any(c.get('check') != 'conflicts' for c in failed):
        cats.append('rule_broken')
    reasons += ['%s: %s' % (c.get('title'), c.get('detail')) for c in failed]
    pipeline = e.get('pipeline') or {}
    if e.get('outcome') == 'blocked':
        cats.append('pipeline')
        reasons += ['Pipeline #%s %s: %s (%s)' % (pipeline.get('build'), f.get('stage'), f.get('check'), f.get('detail') or '')
                    for f in pipeline.get('failed_checks') or []] or [e.get('message') or '']
    if e.get('outcome') == 'error':
        cats.append('error')
        reasons.append(e.get('message') or '')
    ai = e.get('ai') or {}
    for a in ai.get('attempts') or []:
        if a.get('not_accepted'):
            if 'ai_retry' not in cats:
                cats.append('ai_retry')
            reasons.append('AI picked %s %s, not accepted: %s' % (a.get('tool') or 'no tool', json.dumps(a.get('arguments')),
                                                                  a['not_accepted']))
    if e.get('outcome') == 'no_change' and not ai.get('tool') and ai.get('model'):
        cats.append('ai_declined')
        reasons.append('AI replied: ' + (ai.get('text') or ''))
    if mark and mark.get('false_positive'):
        cats.insert(0, 'false_positive')
    if not cats:
        return None
    return {'id': e.get('id'), 'at': e.get('at'), 'request': e.get('request'), 'by': e.get('by'), 'outcome': e.get('outcome'),
            'message': e.get('message'), 'categories': cats, 'reasons': [r for r in reasons if r],
            'model': ai.get('resolved_model') or ai.get('model'), 'build': pipeline.get('build'),
            'jenkins_url': pipeline.get('jenkins_url'), 'false_positive': mark if mark and mark.get('false_positive') else None,
            'record': e}


class ChangeRunning(Exception):
    """The intent runner holds the change lock."""


def safe_return_path(value):
    if not isinstance(value, str) or len(value) > 1024 or any(c in value for c in ['\\', '\r', '\n']):
        return '/'
    split = urllib.parse.urlsplit(value)
    if not split.scheme and not split.netloc and (split.path == '/monitoring' or split.path.startswith('/monitoring/')):
        return value
    return '/'


def public_inventory(nsot):
    return {'schema_version': nsot['schema_version'], 'description': nsot['description'],
            'switches': nsot['switches'], 'links': nsot['links'], 'router': nsot['router'],
            'hosts': nsot['hosts'], 'controller': {k: v for k, v in nsot['controller'].items()
                                               if k in ['ip', 'openflow_port', 'rest_port', 'openflow_version']},
            'protected_flows': nsot['protected_flows'], 'default_flows': nsot['default_flows']}


class Application:
    def __init__(self, workspace, state, nsot, development=False, fetch=None, changes=CHANGES):
        self.changes_dir = Path(changes)
        self.workspace = workspace
        self.info = WORKSPACES[workspace]
        self.features = set(FEATURES[workspace])
        self.auth = AuthStore(Path(state) / 'auth.sqlite3')
        self.nsot = Path(nsot)
        self.development = development
        self.session_cookie = 'sdn_session' if development else '__Secure-sdn_session'
        self.login_cookie = 'sdn_login' if development else '__Host-sdn_login'
        self.cache = {}
        self.cache_lock = threading.Lock()
        self.cache_gates = {}
        self.fetch = fetch or self.ryu_fetch
        self.pipeline_fetch = self.http_json
        self.pipeline_lock = threading.Lock()
        self.state = Path(state)
        self._ai_workflow = None
        self.runner_command, self.runner_dir = list(RUNNER), RUNNER_DIR
        self.job = None
        self.job_lock = threading.Lock()

    def ai_workflow(self):
        if 'ai' not in self.features:
            raise ValueError('The AI workflow is not served on this site')
        if self._ai_workflow is None:
            from .ai import AIWorkflow
            self._ai_workflow = AIWorkflow(self.state)
        return self._ai_workflow

    def ryu_fetch(self, path):
        if path not in ['/lab9/trace/status', '/lab9/trace/topology', '/walker/dhcp/status', '/dj/dns/status', '/dj/gateway/status'] and not path.startswith('/lab9/trace?') and not re.fullmatch(r'/stats/flow/\d{1,20}', path):
            raise ValueError('Unsupported controller endpoint')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(RYU + path, timeout=18) as response:
            return json.load(response)

    @staticmethod
    def http_json(url):
        if url not in [GATE_RUNS, NSOT_FEED]:
            raise ValueError('Unsupported pipeline endpoint')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with opener.open(url, timeout=8) as response:
            return json.load(response)

    def pipeline(self):
        """Read-only snapshot of the DevOps gate; cached briefly, one collection at a time."""
        with self.pipeline_lock:
            previous = self.cache.get('pipeline')
            if previous and time.monotonic() - previous[0] < 5:
                return previous[1]
            result = {'gate': None, 'nsot': None, 'errors': {}, 'validate_api': GATE_VALIDATE}
            for key, url in [('gate', GATE_RUNS), ('nsot', NSOT_FEED)]:
                try:
                    result[key] = self.pipeline_fetch(url)
                except Exception as error:
                    logging.warning('Pipeline %s unavailable: %s', key, error)
                    result['errors'][key] = 'unreachable'
            self.cache['pipeline'] = (time.monotonic(), result)
            return result

    def changes(self):
        """Newest-first change history and the rules the runner currently has on the switches."""
        history = []
        path = self.changes_dir / 'history.jsonl'
        if path.exists():
            for line in path.read_text().splitlines()[-200:]:
                try:
                    history.append(json.loads(line))
                except ValueError:
                    logging.warning('Skipping an unreadable change-history line')
        active_path = self.changes_dir / 'active-flows.json'
        active = json.loads(active_path.read_text()) if active_path.exists() else {}
        return {'history': history[::-1], 'active': active, 'settings': self.change_settings(), 'feedback': self.feedback(),
                'running': self.running(), 'last_run': self.last_run(), 'pending': self.pending(),
                'how_to': 'On the controller: cd /opt/sdn/b2-intent && python3 -m tools.intent_change "<your request>", '
                          'then python3 -m tools.intent_change --apply <id> to confirm'}

    def pending(self):
        """The change that passed the pipeline and waits for Apply (written by the runner), or None."""
        try:
            value = json.loads((self.changes_dir / 'pending.json').read_text())
        except (OSError, ValueError):
            return None
        if not isinstance(value, dict) or not value.get('id'):
            return None
        keys = ('id', 'request', 'by', 'at', 'expires_at', 'flow_id', 'build', 'jenkins_url', 'switch_view', 'removes')
        shown = {k: value.get(k) for k in keys}
        shown['rules_to_add'], shown['rules_to_remove'] = len(value.get('flows') or []), len(value.get('remove') or [])
        shown['expired'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()) >= str(value.get('expires_at'))[:19] + 'Z'
        return shown

    def start_apply(self, change_id, username):
        """Apply: the runner re-reads the network and writes the change that waits for approval."""
        with self.job_lock:
            if self.running():
                raise ChangeRunning('A change is running right now. Try again when it finishes.')
            pending = self.pending()
            if not pending or pending['id'] != change_id:
                raise ValueError('That change is no longer waiting for approval.')
            self.changes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            log = open(os.open(self.changes_dir / 'web-run.log', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w')
            try:
                proc = subprocess.Popen(self.runner_command + ['--requested-by', username + ' (web)', '--apply', change_id],
                                        cwd=self.runner_dir, stdin=subprocess.DEVNULL, stdout=log,
                                        stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
            finally:
                log.close()
            self.job = {'proc': proc, 'request': pending['request'], 'by': username + ' (web)', 'apply': change_id,
                        'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
            threading.Thread(target=proc.wait, daemon=True).start()
        return self.running()

    def discard(self, change_id, username):
        """Discard: forget the waiting change. Nothing was written to the switches; the history says so."""
        self.changes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(self.changes_dir / '.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ChangeRunning('A change is running right now. Try again when it finishes.')
            pending = self.pending()
            if not pending or pending['id'] != change_id:
                raise ValueError('That change is no longer waiting for approval.')
            (self.changes_dir / 'pending.json').unlink()
            now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            record = {'id': time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-discard', 'at': now, 'kind': 'approval',
                      'outcome': 'discarded', 'of': change_id, 'request': pending['request'], 'by': username + ' (web)',
                      'message': 'Discarded; nothing was written to the switches.'}
            with open(os.open(self.changes_dir / 'history.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'a') as stream:
                stream.write(json.dumps(record) + '\n')
        return record

    def feedback(self):
        """Latest false-positive mark per change id (append-only file, last line wins)."""
        marks = {}
        path = self.changes_dir / 'feedback.jsonl'
        if path.exists():
            for line in path.read_text().splitlines():
                try:
                    mark = json.loads(line)
                    marks[mark['id']] = mark
                except (ValueError, KeyError, TypeError):
                    logging.warning('Skipping an unreadable feedback line')
        return marks

    def history_entries(self, limit=5000):
        path = self.changes_dir / 'history.jsonl'
        entries = []
        if path.exists():
            for line in path.read_text().splitlines()[-limit:]:
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    logging.warning('Skipping an unreadable change-history line')
        return entries

    def logs(self):
        """Newest first: every change you marked as a false positive, and every failure."""
        marks = self.feedback()
        items = [i for i in (log_item(e, marks.get(e.get('id'))) for e in self.history_entries() if not e.get('kind')) if i]
        items.reverse()
        counts = {key: sum(key in i['categories'] for i in items) for key in LOG_CATEGORIES}
        return {'entries': items, 'counts': counts, 'categories': LOG_CATEGORIES}

    def mark_false_positive(self, change_id, flag, note, username):
        """You reject a result (or take the rejection back). Kept in feedback.jsonl; the history itself is not edited."""
        note = ''.join(ch for ch in (note or '') if ch.isprintable()).strip()
        if len(note) > 300:
            raise ValueError('Keep the reason under 300 characters')
        if not any(e.get('id') == change_id and not e.get('kind') for e in self.history_entries()):
            raise ValueError('Unknown change')
        mark = {'id': change_id, 'false_positive': bool(flag), 'note': note, 'by': username,
                'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
        self.changes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(os.open(self.changes_dir / 'feedback.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'a') as stream:
            stream.write(json.dumps(mark) + '\n')
        return mark

    def running(self):
        """The change in progress (typed on this site or run from the controller CLI), or None."""
        try:
            info = json.loads((self.changes_dir / 'running.json').read_text())
        except (OSError, ValueError):
            info = None
        if not isinstance(info, dict):
            info = {}
        keys = ('id', 'request', 'by', 'started_at', 'step', 'step_at')
        job = self.job
        if job and job['proc'].poll() is None:
            current = {'request': job['request'], 'by': job['by'], 'started_at': job['started_at'], 'step': 'starting'}
            if info.get('pid') == job['proc'].pid:
                current.update({k: info.get(k) for k in keys})
            return current
        if isinstance(info.get('pid'), int) and info['pid'] > 0 and runner_alive(info['pid']):
            return {k: info.get(k) for k in keys}
        return None

    def last_run(self):
        job = self.job
        if not job:
            return None
        code = job['proc'].poll()
        return {'request': job['request'], 'by': job['by'], 'started_at': job['started_at'],
                'finished': code is not None, 'exit_code': code}

    def start_change(self, request, username):
        """Start the intent runner for a typed request; the page follows it through /api/changes."""
        request = ' '.join(''.join(c if c.isprintable() else ' ' for c in request).split())
        if not 1 <= len(request) <= 500:
            raise ValueError('Type a change (up to 500 characters).')
        with self.job_lock:
            if self.running():
                raise ChangeRunning('A change is already running. Wait for it to finish.')
            self.changes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            log = open(os.open(self.changes_dir / 'web-run.log', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w')
            try:
                # No shell: the request is one argument after '--'.
                proc = subprocess.Popen(self.runner_command + ['--requested-by', username + ' (web)', '--', request],
                                        cwd=self.runner_dir, stdin=subprocess.DEVNULL, stdout=log,
                                        stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
            finally:
                log.close()
            self.job = {'proc': proc, 'request': request, 'by': username + ' (web)',
                        'started_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
            threading.Thread(target=proc.wait, daemon=True).start()
        return self.running()

    RULE_LABELS = {'intent': 'Matches your request', 'nsot': "Validate against Walker's live snapshot",
                   'known': 'Rule 1 (unknown hosts or devices)', 'conflicts': 'Rule 2 (conflicts with existing policies)',
                   'protected': 'Rule 3 (protected flows)'}

    def change_settings(self):
        """The runner's UI flags. Anything unreadable means the safe default (every check on)."""
        try:
            value = json.loads((self.changes_dir / 'settings.json').read_text())
        except (OSError, ValueError):
            value = {}
        if not isinstance(value, dict):
            value = {}
        off = {r for r in value.get('rules_off') or [] if r in self.RULE_LABELS} if isinstance(value.get('rules_off'), list) else set()
        if value.get('allow_conflicts') is True:
            off.add('conflicts')
        return {'allow_conflicts': 'conflicts' in off, 'rules_off': [r for r in self.RULE_LABELS if r in off],
                'changed_by': value.get('changed_by'), 'changed_at': value.get('changed_at')}

    def set_allow_conflicts(self, allow, username):
        """Rule 2's switch (kept for the older form field)."""
        return self.set_rule('conflicts', not allow, username)

    def set_rule(self, rule, enabled, username):
        """Turn one policy rule on or off. Recorded in the change history."""
        if rule not in self.RULE_LABELS:
            raise ValueError('unknown rule')
        self.changes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with open(self.changes_dir / '.lock', 'a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ChangeRunning('A change is running right now. Try again when it finishes.')
            off = set(self.change_settings()['rules_off'])
            if (rule not in off) == enabled:
                return self.change_settings()
            off = off - {rule} if enabled else off | {rule}
            now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
            settings = {'allow_conflicts': 'conflicts' in off, 'rules_off': [r for r in self.RULE_LABELS if r in off],
                        'changed_by': username, 'changed_at': now}
            temporary = self.changes_dir / 'settings.json.tmp'
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as stream:
                json.dump(settings, stream)
            os.replace(temporary, self.changes_dir / 'settings.json')
            label = self.RULE_LABELS[rule]
            still_off = [self.RULE_LABELS[r] for r in self.RULE_LABELS if r in off]
            record = {'id': time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()) + '-setting', 'at': now, 'kind': 'setting',
                      'outcome': 'setting', 'by': username, 'settings': settings, 'rule': rule, 'enabled': enabled,
                      'request': '%s turned %s' % (label, 'back on' if enabled else 'off'),
                      'message': ('%s is checked again.' % label if enabled else '%s is no longer checked.' % label) +
                                 (' Turned off now: %s.' % ', '.join(still_off) if still_off else ' Every rule is on.') +
                                 ' The DevOps pipeline still runs.'}
            with open(os.open(self.changes_dir / 'history.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), 'a') as stream:
                stream.write(json.dumps(record) + '\n')
        return self.change_settings()

    def live_paths(self):
        """Live-path layer (read only): the gateway app's current path for every host, and the packets each host has
        sent through its own edge switch (gateway rules entering on the host's port), so the page can show which path
        is carrying traffic right now. Cached 0.8 s so several viewers do not multiply controller reads."""
        with self.cache_lock:
            previous = self.cache.get('live-paths')
            if previous and time.monotonic() - previous[0] < 0.8:
                return previous[1]
            gate = self.cache_gates.setdefault('live-paths', threading.Lock())
        with gate:
            with self.cache_lock:
                previous = self.cache.get('live-paths')
                if previous and time.monotonic() - previous[0] < 0.8:
                    return previous[1]
            status = self.fetch('/dj/gateway/status')
            hosts = [h for h in status.get('hosts') or [] if isinstance(h, dict) and h.get('ip')]
            tables = {}
            for dpid in sorted({h.get('dpid') for h in hosts if isinstance(h.get('dpid'), int)}):
                try:
                    tables[dpid] = self.fetch('/stats/flow/%d' % dpid).get(str(dpid)) or []
                except Exception:
                    tables[dpid] = None
            packets = {}
            for h in hosts:
                table = tables.get(h.get('dpid'))
                if table is None:
                    packets[h['ip']] = None
                    continue
                packets[h['ip']] = sum(
                    int(f.get('packet_count') or 0) for f in table
                    if int(f.get('cookie') or 0) >> 32 == 0x444A4757
                    and (f.get('match') or {}).get('in_port') == h.get('port')
                    and ((f.get('match') or {}).get('nw_src') or (f.get('match') or {}).get('ipv4_src')) == h['ip'])
            def brief(path):
                return path and {'switches': path.get('switches') or [], 'uses_standby_link': bool(path.get('uses_standby_link'))}
            reroutes = [{'at': r.get('at'), 'reason': r.get('reason'),
                         'changes': [{'host': c.get('host'), 'path': brief(c.get('path'))} for c in r.get('changes') or []]}
                        for r in (status.get('reroutes') or [])[-8:] if isinstance(r, dict)]
            result = {'at': time.time(),
                      'hosts': [{k: h.get(k) for k in ('ip', 'dpid', 'port')} for h in hosts],
                      'paths': {ip: brief(p) for ip, p in (status.get('paths') or {}).items()},
                      'packets': packets, 'reroutes': reroutes}
            with self.cache_lock:
                self.cache['live-paths'] = (time.monotonic(), result)
            return result

    def controller(self, path):
        # Only topology/status are cached; every trace explicitly requests current state.
        if '?' in path:
            return self.fetch(path)
        with self.cache_lock:
            previous = self.cache.get(path)
            if previous and time.monotonic() - previous[0] < 5:
                return previous[1]
            gate = self.cache_gates.setdefault(path, threading.Lock())
        # Never hold the global cache mutex over a network call: a stalled
        # topology request must not block independent controller status.
        with gate:
            with self.cache_lock:
                previous = self.cache.get(path)
                if previous and time.monotonic() - previous[0] < 5:
                    return previous[1]
            result = self.fetch(path)
            with self.cache_lock:
                self.cache[path] = (time.monotonic(), result)
            return result


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError('Unexpected controller redirect')


class Handler(BaseHTTPRequestHandler):
    server_version = 'SDN-UI'

    @property
    def app(self):
        return self.server.application

    def host_valid(self):
        host = self.headers.get('Host', '').split(':', 1)[0].lower()
        return host == self.app.info['host'] or self.app.development and host in ['localhost', '127.0.0.1']

    def cookie(self, name):
        try:
            parsed = cookies.SimpleCookie(self.headers.get('Cookie', ''))
            return parsed[name].value if name in parsed else None
        except cookies.CookieError:
            return None

    def set_cookie(self, name, value, max_age, shared=False):
        parts = [name + '=' + value, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=' + str(max_age)]
        if not self.app.development:
            parts.append('Secure')
            if shared:
                parts.append('Domain=dhcp.win')
        return '; '.join(parts)

    def respond(self, status, body=b'', content_type='application/json', headers=None):
        if isinstance(body, dict) or isinstance(body, list):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type + ('; charset=utf-8' if content_type.startswith('text/') else ''))
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; style-src 'self'; img-src 'self' data:; connect-src 'self' https://cloudflareinsights.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def login_page(self, error=None, status=200):
        nonce = secrets.token_urlsafe(32)
        template = (ROOT / 'templates/login.html').read_text()
        body = template.replace('{{NONCE}}', nonce).replace('{{ERROR}}', html.escape(error or ''))
        body = body.replace('{{WORKSPACE}}', html.escape(self.app.info['name']))
        next_path = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('next', ['/'])[0]
        body = body.replace('{{NEXT}}', html.escape(safe_return_path(next_path), quote=True))
        return self.respond(status, body, 'text/html', [('Set-Cookie', self.set_cookie(self.app.login_cookie, nonce, 1200))])

    def session(self):
        return self.app.auth.session(self.cookie(self.app.session_cookie))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == '/healthz':
            return self.respond(200, {'ok': True, 'workspace': self.app.workspace})
        if not self.host_valid():
            return self.respond(421, {'error': 'Unexpected hostname'})
        if path in ['/assets/app.js', '/assets/style.css', '/assets/mark.svg', '/assets/ai.js', '/assets/ai.css', '/assets/dhcp.js', '/assets/autopilot.js', '/assets/analyst.js', '/assets/livepaths.js', '/assets/livepaths.css']:
            asset = ROOT / 'static' / path.rsplit('/', 1)[1]
            content_type = 'text/javascript' if path.endswith('.js') else ('text/css' if path.endswith('.css') else 'image/svg+xml')
            return self.respond(200, asset.read_bytes(), content_type)
        session = self.session()
        if path == '/login':
            if session:
                next_path = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('next', ['/'])[0]
                return self.respond(303, headers=[('Location', safe_return_path(next_path))])
            return self.login_page()
        if not session:
            if path.startswith('/api/') or path.startswith('/monitoring/api/'):
                return self.respond(401, {'error': 'Sign in to continue'})
            redirect = '/login'
            if path == '/monitoring' or path.startswith('/monitoring/'):
                redirect += '?next=' + urllib.parse.quote(safe_return_path(self.path), safe='')
            return self.respond(303, headers=[('Location', redirect)])
        if 'monitoring' in self.app.features and (path == '/monitoring' or path.startswith('/monitoring/')):
            from .monitoring import proxy
            return proxy(self)
        if path == '/' or (path in ('/ai', '/autopilot', '/analyst') and 'ai' in self.app.features):
            config = {'workspace': self.app.workspace, 'info': self.app.info, 'workspaces': WORKSPACES,
                      'features': FEATURES[self.app.workspace],
                      'username': session['username'], 'csrf': session['csrf'], 'version': VERSION,
                      'development': self.app.development}
            value = json.dumps(config).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
            template = {'/ai': 'ai.html', '/autopilot': 'autopilot.html', '/analyst': 'analyst.html'}.get(path, 'index.html')
            body = (ROOT / ('templates/' + template)).read_text().replace('{{CONFIG}}', value)
            return self.respond(200, body, 'text/html')
        if path == '/api/session':
            return self.respond(200, {'username': session['username'], 'csrf': session['csrf'],
                                      'workspace': self.app.workspace, 'expires': session['expires']})
        if path == '/api/autopilot/state' and 'ai' in self.app.features:
            return self.respond(*autopilot_state())
        if path == '/api/ai/walker/run' and 'ai' in self.app.features:
            # AI Analyst page: is a page-started run of Walker's analyst going, and how did the last one end.
            from .walker_b1 import run_status
            return self.respond(*run_status())
        if path == '/api/ai/walker' and 'ai' in self.app.features:
            # Walker's B1 analyst: read-only view of his saved runs (sdn_ui/walker_b1.py).
            from .walker_b1 import report as walker_report
            run = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get('run', [''])[0]
            return self.respond(*walker_report(run[:128]))
        if 'pipeline' in self.app.features and path == '/api/pipeline/status':
            return self.respond(200, self.app.pipeline())
        if 'changes' in self.app.features and path == '/api/logs':
            try:
                return self.respond(200, self.app.logs())
            except (OSError, ValueError):
                logging.exception('Logs unavailable')
                return self.respond(503, {'error': 'The logs could not be read'})
        if 'changes' in self.app.features and path == '/api/changes':
            try:
                return self.respond(200, self.app.changes())
            except (OSError, ValueError):
                logging.exception('Change history unavailable')
                return self.respond(503, {'error': 'The change history could not be read. Try refreshing shortly.'})
        if 'dhcp' in self.app.features and path == '/api/dhcp/status':
            # DHCP app (Objective 4): one fixed read-only Ryu path.
            try:
                return self.respond(200, self.app.controller('/walker/dhcp/status'))
            except Exception:
                logging.exception('DHCP status collection failed')
                return self.respond(503, {'error': 'The DHCP app is unavailable. Try refreshing shortly.'})
        if 'trace' not in self.app.features:
            return self.respond(404, {'error': 'This workspace is ready for its application'})
        try:
            if path == '/api/ai/status':
                return self.respond(200, self.app.ai_workflow().status())
            if path == '/api/inventory':
                return self.respond(200, public_inventory(json.loads(self.app.nsot.read_text())))
            if path == '/api/paths':
                return self.respond(200, self.app.live_paths())
            if path in API_PATHS:
                return self.respond(200, self.app.controller(API_PATHS[path]))
            if path == '/api/trace':
                params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                values = {k: params.get(k, [''])[0].strip() for k in ['src', 'dst']}
                if any(not v or len(v) > 128 for v in values.values()):
                    return self.respond(400, {'error': 'Enter a source and destination'})
                if 'packet' in params:
                    value = params['packet'][0]
                    if len(value) > 2048:
                        return self.respond(400, {'error': 'Packet details are too large'})
                    values['packet'] = value
                target = '/lab9/trace?' + urllib.parse.urlencode(values)
                return self.respond(200, self.app.controller(target))
        except urllib.error.HTTPError as error:
            if error.code == 400:
                try:
                    return self.respond(400, json.loads(error.read()))
                except ValueError:
                    return self.respond(400, {'error': 'The controller rejected that trace input'})
            return self.respond(503, {'error': 'The controller is unavailable. Try refreshing shortly.'})
        except Exception:
            logging.exception('Read-only UI collection failed')
            return self.respond(503, {'error': 'Live data is unavailable. Try refreshing shortly.'})
        return self.respond(404, {'error': 'Not found'})

    def do_POST(self):
        if not self.host_valid():
            return self.respond(421, {'error': 'Unexpected hostname'})
        path = urllib.parse.urlsplit(self.path).path
        if 'monitoring' in self.app.features and path.startswith('/monitoring/'):
            if not self.session():
                return self.respond(401, {'error': 'Sign in to continue'})
            from .monitoring import proxy
            return proxy(self)
        origin = self.headers.get('Origin')
        if origin:
            expected = ('http://' if self.app.development else 'https://') + self.headers.get('Host', '')
            if origin != expected:
                return self.respond(403, {'error': 'Invalid request origin'})
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            return self.respond(400, {'error': 'Invalid request length'})
        if not 0 <= length <= 4096:
            return self.respond(413, {'error': 'Request is too large'})
        form = urllib.parse.parse_qs(self.rfile.read(length).decode(errors='replace'))
        path = urllib.parse.urlsplit(self.path).path
        if path == '/login':
            nonce = self.cookie(self.app.login_cookie) or ''
            supplied = form.get('csrf', [''])[0]
            if not nonce or not hmac.compare_digest(nonce.encode(), supplied.encode()):
                return self.login_page('The sign-in page expired. Please try again.', 403)
            username, password = form.get('username', [''])[0], form.get('password', [''])[0]
            # Only nginx on the named NetBird GCP peer may supply the original client IP.
            address = self.client_address[0]
            if address == '10.9.8.171':
                address = self.headers.get('X-Real-IP', address)
            token, error = self.app.auth.login(username, password, address)
            if not token:
                return self.login_page(error, 401)
            return self.respond(303, headers=[('Location', safe_return_path(form.get('next', ['/'])[0])), ('Set-Cookie', self.set_cookie(
                self.app.session_cookie, token, SESSION_SECONDS, shared=True)),
                ('Set-Cookie', self.set_cookie(self.app.login_cookie, '', 0))])
        if path == '/logout':
            session = self.session()
            csrf = self.headers.get('X-CSRF-Token') or form.get('csrf', [''])[0]
            if not session or not hmac.compare_digest(session['csrf'].encode(), csrf.encode()):
                return self.respond(403, {'error': 'Invalid sign-out request'})
            self.app.auth.logout(self.cookie(self.app.session_cookie))
            return self.respond(303, headers=[('Location', '/login'), ('Set-Cookie', self.set_cookie(
                self.app.session_cookie, '', 0, shared=True))])
        if path == '/api/ai/walker/run' and 'ai' in self.app.features:
            # AI Analyst page "Run analysis": one background run of Walker's B1 analyst (sdn_ui/walker_b1.py).
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            from .walker_b1 import start_run
            try:
                return self.respond(*start_run(session['username']))
            except OSError:
                logging.exception('Could not start the B1 analysis')
                return self.respond(503, {'error': 'The analysis could not be started'})
        if path.startswith('/api/ai/') and 'ai' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            csrf = self.headers.get('X-CSRF-Token', '')
            if not hmac.compare_digest(session['csrf'].encode(), csrf.encode()):
                return self.respond(403, {'error': 'Invalid AI request token'})
            try:
                return self.respond(200, self.app.ai_workflow().post(path, form, session['username']))
            except KeyError:
                return self.respond(404, {'error': 'Unknown proposal'})
            except ValueError as error:
                from .ai_store import Conflict
                return self.respond(409 if isinstance(error, Conflict) else 400, {'error': str(error)})
            except Exception:
                logging.exception('AI simulation request failed')
                return self.respond(503, {'error': 'The simulation worker could not complete the request'})
        if path == '/api/autopilot/control' and 'ai' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            return self.respond(*autopilot_control(form))
        if path in ('/api/changes/apply', '/api/changes/discard') and 'changes' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            change_id = form.get('id', [''])[0]
            try:
                if path.endswith('/apply'):
                    return self.respond(200, {'running': self.app.start_apply(change_id, session['username'])})
                return self.respond(200, self.app.discard(change_id, session['username']))
            except ChangeRunning as error:
                return self.respond(409, {'error': str(error)})
            except ValueError as error:
                return self.respond(400, {'error': str(error)})
            except OSError:
                logging.exception('Apply/discard failed')
                return self.respond(503, {'error': 'That did not work. Try again shortly.'})
        if path == '/api/changes/run' and 'changes' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            try:
                return self.respond(200, {'running': self.app.start_change(form.get('request', [''])[0], session['username'])})
            except ChangeRunning as error:
                return self.respond(409, {'error': str(error)})
            except ValueError as error:
                return self.respond(400, {'error': str(error)})
            except OSError:
                logging.exception('The intent runner could not be started')
                return self.respond(503, {'error': 'The change could not be started. Try again shortly.'})
        if path == '/api/logs/feedback' and 'changes' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            flag = form.get('false_positive', [''])[0]
            if flag not in ('true', 'false'):
                return self.respond(400, {'error': 'false_positive must be true or false'})
            try:
                return self.respond(200, self.app.mark_false_positive(form.get('id', [''])[0], flag == 'true',
                                                                       form.get('note', [''])[0], session['username']))
            except ValueError as error:
                return self.respond(400, {'error': str(error)})
            except OSError:
                logging.exception('Feedback could not be saved')
                return self.respond(503, {'error': 'The mark could not be saved. Try again shortly.'})
        if path == '/api/changes/settings' and 'changes' in self.app.features:
            session = self.session()
            if not session:
                return self.respond(401, {'error': 'Sign in to continue'})
            if not hmac.compare_digest(session['csrf'].encode(), self.headers.get('X-CSRF-Token', '').encode()):
                return self.respond(403, {'error': 'Invalid request token'})
            rule, value = form.get('rule', [''])[0], form.get('enabled', [''])[0]
            if not rule:  # the older rule 2 form field
                rule, value = 'conflicts', {'true': 'false', 'false': 'true'}.get(form.get('allow_conflicts', [''])[0], '')
            if rule not in self.app.RULE_LABELS or value not in ('true', 'false'):
                return self.respond(400, {'error': 'send rule (one of %s) and enabled=true|false' % ', '.join(self.app.RULE_LABELS)})
            try:
                return self.respond(200, self.app.set_rule(rule, value == 'true', session['username']))
            except ChangeRunning as error:
                return self.respond(409, {'error': str(error)})
            except OSError:
                logging.exception('Change settings could not be saved')
                return self.respond(503, {'error': 'The setting could not be saved. Try again shortly.'})
        return self.respond(405, {'error': 'This application exposes read-only controller operations'})

    def do_PUT(self):
        self.respond(405, {'error': 'Read-only application'})

    do_DELETE = do_PUT
    do_PATCH = do_PUT


def create_server(application, bind, port):
    server = ThreadingHTTPServer((bind, port), Handler)
    server.daemon_threads = True
    server.application = application
    if 'ai' in application.features:
        _start_autopilot_loop()
    return server


def main():
    project = ROOT.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', choices=WORKSPACES, default='hub')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int)
    parser.add_argument('--state', default=str(project / 'private'))
    parser.add_argument('--nsot', default=str(project / 'nsot.json'))
    parser.add_argument('--changes', default=CHANGES, help='Change history folder written by the B2 intent runner')
    parser.add_argument('--development', action='store_true')
    parser.add_argument('--initialize-from', help='Initialize the shared password hash from a private credentials file')
    args = parser.parse_args()
    if args.initialize_from:
        path = Path(args.initialize_from)
        if path.stat().st_mode & 0o077:
            raise ValueError('Credentials file must be private')
        data = dict(line.split(': ', 1) for line in path.read_text().splitlines() if ': ' in line)
        AuthStore(Path(args.state) / 'auth.sqlite3').initialize(data['Username'], data['Password'])
        print('Shared authentication initialized; no plaintext password stored')
        return
    app = Application(args.workspace, args.state, args.nsot, args.development, changes=args.changes)
    if not app.auth.path.exists():
        raise ValueError('Initialize authentication before starting a workspace')
    server = create_server(app, args.bind, args.port or app.info['port'])
    logging.info('Serving %s on %s:%s', args.workspace, args.bind, server.server_port)
    server.serve_forever()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    main()

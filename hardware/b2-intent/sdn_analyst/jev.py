"""Bounded TypeSafe Choice client. It selects IDs; it cannot execute actions."""
import hashlib
import json
import math
import os
from pathlib import Path
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .model import NoRedirect, dump, utc


def configuration(path):
    path = Path(path)
    if path.stat().st_mode & 0o077:
        raise ValueError('Jev configuration file must be private')
    values = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            values[k.strip()] = v.strip().strip('"').strip("'")
    key = values.get('jev-api-key')
    if not key:
        return None
    base = values.get('jev-base-url', 'https://api.typesafe.ai').rstrip('/')
    url = urllib.parse.urlsplit(base)
    if url.scheme != 'https' or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError('Jev base URL must be HTTPS without embedded authentication')
    if not base.endswith('/v1'):
        base += '/v1'
    return {'key': key, 'base_url': base, 'model': values.get('jev-model', 'jev-1.14.0'),
            'other_secret': values.get('api-key', '')}


def encode_exact(value):
    """Reversible transport tags for numbers that JSON services may round/reject."""
    if isinstance(value, dict):
        return {k: encode_exact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [encode_exact(v) for v in value]
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53:
        return {'encoding': 'exact_integer_decimal', 'value': str(value)}
    if isinstance(value, float) and not math.isfinite(value):
        return {'encoding': 'nonfinite_float', 'value': str(value)}
    return value


def validate_choice(response, options):
    if not isinstance(response, dict) or not isinstance(response.get('model'), str):
        raise ValueError('Jev response lacks resolved model identity')
    answers = response.get('answers')
    if not isinstance(answers, dict) or set(answers) != {'action'}:
        raise ValueError('Jev response question IDs do not match the request')
    answer = answers['action']
    if not isinstance(answer, dict) or answer.get('type') != 'choice':
        raise ValueError('Jev response is not a Choice')
    if answer.get('choice') not in options:
        raise ValueError('Jev chose an unoffered action ID')
    probabilities = answer.get('probabilities')
    if not isinstance(probabilities, dict) or set(probabilities) != set(options):
        raise ValueError('Jev probability IDs differ from the allowed candidates')
    def probability(v):
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 1
    if not all(probability(v) for v in probabilities.values()) or not probability(answer.get('confidence')):
        raise ValueError('Jev returned invalid probabilities/confidence')
    if not math.isclose(sum(probabilities.values()), 1, abs_tol=1e-5):
        raise ValueError('Jev probabilities do not sum to one')
    if probabilities[answer['choice']] + 1e-6 < max(probabilities.values()):
        raise ValueError('Jev selected an option other than the highest-probability one')
    return answer


INSTRUCTIONS = '''Select one supplied action bundle using observed evidence and NSOT.
You are an advisory action selector, not an executor and not a free-text author.
Each candidate is a complete target/parameter bundle built by application code.
Do not combine parts of different candidates. Never invent a target or command.
The finding is an unverified analyst claim; original observations take precedence.
Expected bootstrap forwarding drops, unused host ports and missing LIVE bits alone
are not unexpected link failures. State LINK_DOWN=1 and config PORT_DOWN=1 are
separate flags. Standby links should remain physically up even if unused by traffic.
Prefer inspect_evidence when facts are missing/conflicting or the cause is unknown.
No_change means no configuration update is justified; it does not erase a finding.
Keep DNS, DHCP and management protected. Do not suggest SNMP on management switch.
Raw records omitted from this bounded decision view remain preserved in the analyst
archive; metadata explicitly describes such omissions. Do not assume their values.
Confidence describes this choice, not permission to make a network change.
'''


class JevClient:
    def __init__(self, config, root, max_calls=512, timeout=45, stop=None, deadline=None):
        self._config = config
        self.root = Path(root)
        self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.max_calls, self.timeout = max_calls, timeout
        self.stop = stop or threading.Event()
        self.deadline = deadline
        self.calls = 0
        self.lock = threading.Lock()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    @property
    def model(self):
        return self._config['model']

    def stopped(self):
        return self.stop.is_set() or (self.root.parent / 'STOP').exists() or (
            self.deadline is not None and time.monotonic() >= self.deadline)

    def redact(self, value):
        text = str(value)
        for key in ['key', 'other_secret']:
            secret = self._config.get(key)
            if secret:
                text = text.replace(secret, '[REDACTED]')
        return text

    def append(self, entry):
        with self.lock:
            fd = os.open(self.root / 'api_calls.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a') as f:
                f.write(json.dumps(entry, allow_nan=False) + '\n')

    def choose(self, state, candidates, label):
        options = {c['candidate_id']: c['criteria'] for c in candidates}
        if not 2 <= len(options) <= 255 or len(options) != len(candidates):
            raise ValueError('Choice requires 2..255 distinct candidate IDs')
        payload = {'model': self.model, 'state': encode_exact(state), 'questions': {'action': {
            'type': 'choice', 'instructions': INSTRUCTIONS, 'criteria': options}}}
        raw = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        # Bound the entire decision view conservatively below default context limits.
        # A provider context-limit response remains an explicit failed decision.
        if len(raw) > 60000:
            raise ValueError('Decision context exceeds the configured 60000-byte bound')
        for key in ['key', 'other_secret']:
            secret = self._config.get(key)
            if secret and secret.encode() in raw:
                raise ValueError('Credential in Jev state; request blocked')
        last = None
        for attempt in range(2):
            with self.lock:
                if self.stopped() or self.calls >= self.max_calls:
                    raise RuntimeError('Jev stopped or call budget reached')
                self.calls += 1
                number = self.calls
            entry = {'at': utc(), 'provider': 'typesafe', 'call': number, 'label': label,
                'requested_model': self.model, 'attempt': attempt + 1,
                'request_sha256': hashlib.sha256(raw).hexdigest(), 'request_bytes': len(raw),
                'usage': None, 'cost': None, 'cost_status': 'not_reported'}
            dump(self.root / 'requests' / ('%04d.json' % number), payload)
            start = time.monotonic()
            retry = False
            try:
                request = urllib.request.Request(self._config['base_url'] + '/systemone', data=raw,
                    headers={'Authorization': 'Bearer ' + self._config['key'],
                             'User-Agent': 'sdn-hardware-jev/1.0', 'Content-Type': 'application/json'})
                timeout = self.timeout
                if self.deadline is not None:
                    timeout = min(timeout, max(.1, self.deadline - time.monotonic()))
                with self.opener.open(request, timeout=timeout) as response:
                    data = json.load(response)
                    entry['http_status'] = response.status
                # Response data must never expose configuration secrets to artifacts.
                text = self.redact(json.dumps(data, ensure_ascii=False))
                data = json.loads(text)
                dump(self.root / 'responses' / ('%04d.json' % number), data)
                entry['usage'] = data.get('usage')
                entry['resolved_model'] = data.get('model')
                answer = validate_choice(data, options)
                entry['outcome'] = 'validated_choice'
                return {'answer': answer, 'model': data['model'], 'call': number,
                        'response_file': str(self.root / 'responses' / ('%04d.json' % number)),
                        'request_sha256': entry['request_sha256']}
            except Exception as exc:
                last = exc
                entry.update(outcome='failed', error_type=type(exc).__name__, detail=self.redact(exc)[:600])
                if isinstance(exc, urllib.error.HTTPError):
                    entry['http_status'] = exc.code
                    body = self.redact(exc.read().decode(errors='replace'))
                    dump(self.root / 'responses' / ('%04d-error.json' % number), {'status': exc.code, 'body': body})
                    retry = exc.code in [408, 429, 500, 502, 503, 504, 529]
                    if exc.code in [401, 403]:
                        self.stop.set()
                else:
                    retry = isinstance(exc, (TimeoutError, urllib.error.URLError))
            finally:
                entry['seconds'] = round(time.monotonic() - start, 4)
                self.append(entry)
            if not retry or self.stopped() or attempt == 1:
                break
            self.stop.wait(1)
        raise RuntimeError('Jev did not return a validated choice: ' + self.redact(last))

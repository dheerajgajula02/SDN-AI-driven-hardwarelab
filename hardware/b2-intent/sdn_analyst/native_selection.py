"""Read-only native tool-selection comparator. No tool dispatcher exists here."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from jsonschema import Draft7Validator
from .jev import INSTRUCTIONS, encode_exact
from .model import NoRedirect, dump, utc


def fixed_schema(value):
    """A schema for a code-owned argument value; exact equality is checked too."""
    if isinstance(value, dict):
        return {'type': 'object', 'properties': {k: fixed_schema(v) for k, v in value.items()},
                'required': list(value), 'additionalProperties': False}
    if isinstance(value, list):
        variants = {json.dumps(v, sort_keys=True): fixed_schema(v) for v in value}
        item = {'anyOf': list(variants.values())} if variants else {'type': 'string'}
        return {'type': 'array', 'items': item, 'minItems': len(value), 'maxItems': len(value)}
    if value is None:
        return {'type': 'null'}
    if type(value) is bool:
        return {'type': 'boolean', 'enum': [value]}
    if type(value) is int:
        return {'type': 'integer', 'enum': [value]}
    if type(value) is float and math.isfinite(value):
        return {'type': 'number', 'enum': [value]}
    if isinstance(value, str):
        return {'type': 'string', 'enum': [value]}
    raise ValueError('Unsupported value in fixed native function arguments')


def native_tools(candidates):
    if not 2 <= len(candidates) <= 128:
        raise ValueError('Native comparison supports 2..128 complete candidate functions')
    names = [c['candidate_id'] for c in candidates]
    if len(set(names)) != len(names) or any(not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', name) for name in names):
        raise ValueError('Function names must be distinct valid candidate IDs of at most 64 characters')
    return [{'type': 'function', 'function': {
        'name': c['candidate_id'], 'description': c['criteria'], 'strict': True,
        'parameters': fixed_schema({'target': c['target'], 'parameters': c['parameters']})}}
        for c in candidates]


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON argument key')
        result[key] = value
    return result


def validate_native(response, candidates):
    if not isinstance(response, dict) or not isinstance(response.get('model'), str) or not response['model']:
        raise ValueError('Native response lacks resolved model identity')
    choices = response.get('choices')
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise ValueError('Native response must contain one completion')
    if choices[0].get('finish_reason') == 'length':
        raise ValueError('Native tool-call output was truncated')
    message = choices[0].get('message')
    calls = message.get('tool_calls') if isinstance(message, dict) else None
    if not isinstance(calls, list) or len(calls) != 1 or not isinstance(calls[0], dict):
        raise ValueError('Native response must request exactly one function')
    call = calls[0]
    function = call.get('function')
    if call.get('type') != 'function' or not isinstance(function, dict):
        raise ValueError('Native response is not a function call')
    candidate = next((c for c in candidates if c['candidate_id'] == function.get('name')), None)
    if candidate is None:
        raise ValueError('Native response selected an unoffered function')
    if not isinstance(function.get('arguments'), str):
        raise ValueError('Native function arguments must be a JSON string')
    arguments = json.loads(function['arguments'], object_pairs_hook=no_duplicates,
                           parse_constant=lambda value: (_ for _ in ()).throw(ValueError('Nonfinite JSON argument')))
    expected = {'target': candidate['target'], 'parameters': candidate['parameters']}
    Draft7Validator(fixed_schema(expected)).validate(arguments)
    if json.dumps(arguments, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError('Native function arguments differ from the exact offered bundle')
    return {'choice': candidate['candidate_id'], 'arguments': arguments,
            'tool_call_id': call.get('id'), 'confidence': None, 'probabilities': None}


class NativeClient:
    def __init__(self, config, root, max_calls=20, timeout=60, deadline=None, tool_choice='required'):
        self.config = config
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.max_calls, self.timeout, self.deadline = max_calls, timeout, deadline
        if tool_choice not in ['required', 'auto']:
            raise ValueError('Comparison tool_choice must be required or auto')
        self.tool_choice = tool_choice
        self.calls = 0
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.session = 'sdn-native-comparison-' + uuid.uuid4().hex
        base = urllib.parse.urlsplit(config['openai-base-url'])
        if base.scheme != 'https' or not base.hostname or base.username or base.query or base.fragment:
            raise ValueError('Native base URL must be HTTPS without embedded credentials')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def redact(self, value):
        text = str(value)
        for key in ['api-key', 'jev-api-key']:
            secret = self.config.get(key)
            if secret:
                text = text.replace(secret, '[REDACTED]')
        return text

    def append(self, entry):
        with self.lock:
            fd = os.open(self.root/'api_calls.jsonl', os.O_WRONLY|os.O_CREAT|os.O_APPEND, 0o600)
            with os.fdopen(fd, 'a') as stream:
                stream.write(json.dumps(entry, allow_nan=False)+'\n')

    def choose(self, state, candidates, label, model):
        tools = native_tools(candidates)
        payload = {'model': model, 'messages': [
            {'role': 'system', 'content': INSTRUCTIONS + '\nRequest exactly one supplied function with its exact offered target and parameters. This request is a recommendation only. No tool will execute. Return a native tool call, not text JSON.'},
            {'role': 'user', 'content': json.dumps(encode_exact(state), ensure_ascii=False, allow_nan=False)}],
            'tools': tools, 'tool_choice': self.tool_choice, 'parallel_tool_calls': False, 'max_tokens': 4096}
        return self.request_tool_choice(
            payload, label, model, lambda response: validate_native(response, candidates)
        )

    def request_tool_choice(self, payload, label, model, parse_response):
        """Send a bounded native tool-selection request and archive the actual result."""
        payload = dict(payload)
        if model.startswith('deepseek'):
            payload['thinking'] = {'type': 'disabled'}
        elif model.startswith('muse'):
            payload['reasoning_effort'] = 'low'
        raw = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        if len(raw) > 120000:
            raise ValueError('Native comparison request exceeds bounded context')
        for key in ['api-key', 'jev-api-key']:
            secret = self.config.get(key)
            if secret and secret.encode() in raw:
                raise ValueError('Credential in native request; request blocked')
        with self.lock:
            if self.stop.is_set() or (self.root.parent/'STOP').exists() or self.calls >= self.max_calls or (
                    self.deadline is not None and time.monotonic() >= self.deadline):
                raise RuntimeError('Native comparator stopped or budget reached')
            self.calls += 1
            number = self.calls
        dump(self.root/'requests'/('%04d.json'%number), payload)
        response_path = self.root/'responses'/('%04d.json'%number)
        entry = {'at': utc(), 'provider': 'configured_openai_gateway', 'call': number, 'label': label,
            'requested_model': model, 'request_sha256': hashlib.sha256(raw).hexdigest(),
            'tool_choice': self.tool_choice,
            'request_bytes': len(raw), 'usage': None, 'cost': None, 'cost_status': 'not_reported',
            'attempt': 1, 'execution_allowed': False, 'executed': False}
        start = time.monotonic()
        try:
            request = urllib.request.Request(self.config['openai-base-url'].rstrip('/')+'/chat/completions', data=raw,
                headers={'Authorization': 'Bearer '+self.config['api-key'], 'Content-Type': 'application/json',
                         'User-Agent': 'sdn-native-function-comparison/1.0', 'x-opencode-session': self.session})
            timeout = min(self.timeout, max(.1, self.deadline-time.monotonic())) if self.deadline is not None else self.timeout
            with self.opener.open(request, timeout=timeout) as response:
                data = json.loads(self.redact(response.read().decode()))
                entry['http_status'] = response.status
            dump(response_path, data)
            entry['usage'] = data.get('usage')
            entry['resolved_model'] = data.get('model')
            if isinstance(entry['usage'], dict) and entry['usage'].get('cost') is not None:
                entry.update(cost=entry['usage']['cost'], cost_status='provider_reported')
            answer = parse_response(data)
            entry['outcome'] = 'validated_function_choice'
            return {'answer': answer, 'model': data['model'], 'requested_model': model,
                'call': number, 'response_file': str(response_path), 'seconds': round(time.monotonic()-start,4),
                'usage': entry['usage'], 'request_sha256': entry['request_sha256']}
        except Exception as exc:
            entry.update(outcome='failed', error_type=type(exc).__name__, detail=self.redact(exc)[:1200])
            if isinstance(exc, urllib.error.HTTPError):
                entry['http_status'] = exc.code
                dump(self.root/'responses'/('%04d-error.json'%number),
                     {'status':exc.code, 'body': self.redact(exc.read().decode(errors='replace'))})
                if exc.code in [401,403]:
                    self.stop.set()
            raise RuntimeError('Native function selection failed: '+self.redact(exc)) from None
        finally:
            entry['seconds'] = round(time.monotonic()-start,4)
            self.append(entry)

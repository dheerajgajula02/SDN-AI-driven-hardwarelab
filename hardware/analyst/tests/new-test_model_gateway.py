"""Model-gateway handling added 2026-11-30: JSON syntax repair, retired/refused models, 429 backoff."""
import io
import json
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

from sdn_analyst.model import BadJSON, Client

GOOD = {'network_health': 'healthy', 'summary': 'ok', 'coverage_notes': [], 'findings': []}
CONFIG = {'api-key': 'unit-test-private-value', 'openai-base-url': 'https://gateway.invalid/v1', 'primary-model': 'deepseek-flash',
          'fallback-model': 'oc-free', 'last-resort-model': 'muse-spark-contributor'}


def http_error(code, body=''):
    return urllib.error.HTTPError('u', code, 'x', {}, io.BytesIO(body.encode()))


class ModelGatewayTests(unittest.TestCase):
    def test_json_syntax_error_gets_one_repair_with_the_broken_text(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(dict(CONFIG), d)
            broken = BadJSON(json.JSONDecodeError("Expecting ',' delimiter", '{"a": [1}', 8), '{"a": [1}')
            with patch.object(c, 'one', side_effect=[broken, (GOOD, {'call': 2})]) as one:
                result = c.analyze('x', 't', set(), set())
            self.assertEqual(result['role'], 'primary-model')
            self.assertEqual(one.call_count, 2)
            sent = one.call_args.args[1]
            self.assertEqual(sent[-2], {'role': 'assistant', 'content': '{"a": [1}'})
            self.assertIn('not valid JSON', sent[-1]['content'])

    def test_second_syntax_error_moves_to_the_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(dict(CONFIG), d)
            broken = BadJSON(json.JSONDecodeError('x', '{', 1), '{')
            with patch.object(c, 'one', side_effect=[broken, broken, (GOOD, {'call': 3})]) as one:
                result = c.analyze('x', 't', set(), set())
            self.assertEqual(result['role'], 'fallback-model')
            self.assertEqual(one.call_count, 3)

    def _refused(self, code, body=''):
        with tempfile.TemporaryDirectory() as d:
            c = Client(dict(CONFIG), d)
            with patch.object(c.opener, 'open', side_effect=http_error(code, body)):
                with self.assertRaises(urllib.error.HTTPError):
                    c.one('oc-free', [], 't', 'fallback-model')
            return c

    def test_retired_or_refused_model_is_skipped_for_the_rest_of_the_run(self):
        self.assertIn('oc-free', self._refused(410, 'ModelDeprecated').unavailable)
        self.assertIn('oc-free', self._refused(403).unavailable)
        self.assertIn('oc-free', self._refused(503, 'auth_unavailable: subscription required').unavailable)
        c = self._refused(503, 'upstream timeout')
        self.assertEqual(c.unavailable, set())
        self.assertFalse(c.stop.is_set())

    def test_refused_key_stops_the_run(self):
        self.assertTrue(self._refused(401).stop.is_set())

    def test_rate_limit_waits_and_retries_the_same_model(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(dict(CONFIG), d)
            with patch.object(c, 'one', side_effect=[http_error(429), (GOOD, {'call': 2})]) as one, \
                    patch('sdn_analyst.model.time.sleep') as sleep:
                c.one_with_backoff('deepseek-flash', [], 't', 'primary-model')
            self.assertEqual(one.call_count, 2)
            sleep.assert_called_once_with(5)


if __name__ == '__main__':
    unittest.main()

"""Run against real Ryu on the controller; skip where Ryu is not installed."""
import importlib.util
import types
import os
import pathlib
import unittest
os.environ.setdefault('SDN_NSOT', str(pathlib.Path(__file__).resolve().parents[3] / 'tests/fixtures/nsot.json'))
from unittest.mock import patch
import json


@unittest.skipUnless(importlib.util.find_spec('ryu'), 'Requires the controller Ryu environment')
class RyuIntegration(unittest.TestCase):
    def setUp(self):
        from trace_app import HardwareTrace

        class WSGI:
            def register(self, controller, data):
                self.controller = controller
                self.data = data

        self.wsgi = WSGI()
        self.app = HardwareTrace(wsgi=self.wsgi)

    def test_framework_queue_remains_functional(self):
        marker = object()
        self.app.events.put(marker)
        self.assertIs(self.app.events.get(timeout=1), marker)

    def test_port_status_keeps_framework_queue_and_records_message(self):
        queue = self.app.events
        message = types.SimpleNamespace(datapath=types.SimpleNamespace(id=31), reason=2,
                                        desc=types.SimpleNamespace(port_no=3, config=1, state=1))
        self.app.port_status(types.SimpleNamespace(msg=message))
        self.assertIs(self.app.events, queue)
        self.assertEqual(self.app.port_events[-1]['port'], 3)
        self.assertEqual(self.app.port_events[-1]['state'], 1)

    def test_wsgi_registered_against_the_actual_app(self):
        self.assertIs(self.wsgi.data['app'], self.app)

    def test_trace_endpoint_includes_flow_validation_and_keeps_the_bfs_path(self):
        from trace_app import TraceAPI
        from webob import Request
        from test_hardware_trace import snapshot
        data = snapshot()
        for switch in data['switches'].values():
            switch.update(flows=[], flows_observed_at=switch['observed_at'])
        api = TraceAPI(Request.blank('/'), None, {'app': self.app})
        with patch.object(self.app, 'collect', return_value=data) as collect:
            response = api.trace(Request.blank('/lab9/trace?src=ovs1&dst=1.1.1.1'))
        result = json.loads(response.body)
        self.assertEqual(response.status_int, 200)
        self.assertEqual(result['status'], 'boundary_reached')
        self.assertEqual(result['flow_validation']['status'], 'drop')
        self.assertFalse(result['forwarding_verified'])
        collect.assert_called_once_with(True)

    def test_bad_packet_details_are_rejected_before_collection(self):
        from trace_app import TraceAPI
        from webob import Request
        api = TraceAPI(Request.blank('/'), None, {'app': self.app})
        with patch.object(self.app, 'collect') as collect:
            response = api.trace(Request.blank('/lab9/trace?src=ovs1&dst=router&packet=bad'))
        self.assertEqual(response.status_int, 400)
        collect.assert_not_called()

    def test_overlapping_collections_share_one_native_collection(self):
        import eventlet
        calls = []
        def collect(flows):
            calls.append(flows)
            eventlet.sleep(.03)
            return {'router': {'raw': {'show': 'original'}}, 'switches': {}}
        with patch.object(self.app.collector, 'collect', side_effect=collect), patch(
                'trace_app.tpool.execute', side_effect=lambda fn, *a: fn(*a)):
            jobs = [eventlet.spawn(self.app.collect, True) for _ in range(3)]
            results = [job.wait() for job in jobs]
        self.assertEqual(calls, [True])
        results[0]['router'].pop('raw')
        self.assertIn('raw', results[1]['router'])

    def test_a_later_request_gets_fresh_data(self):
        with patch.object(self.app.collector, 'collect', return_value={'router': {}, 'switches': {}}) as collect, patch(
                'trace_app.tpool.execute', side_effect=lambda fn, *a: fn(*a)):
            self.app.collect(False)
            self.app.collect(False)
        self.assertEqual(collect.call_count, 2)


if __name__ == '__main__':
    unittest.main()

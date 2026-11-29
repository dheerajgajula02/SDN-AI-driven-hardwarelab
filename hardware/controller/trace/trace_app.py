"""Read-only physical path REST app, loaded alongside bootstrap and ofctl_rest."""
import copy
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from eventlet import tpool
from eventlet.semaphore import Semaphore
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from webob import Response

from hardware_trace import VERSION
from hardware_trace.collect import Collector
from hardware_trace.engine import PathEngine
from hardware_trace.flowcheck import crosscheck, packet_options


class HardwareTrace(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(HardwareTrace, self).__init__(*args, **kwargs)
        project = Path(__file__).resolve().parent
        self.nsot = json.loads(Path(os.environ.get('SDN_NSOT', '/etc/sdn/nsot.json')).read_text())
        self.collector = Collector(self.nsot, Path(os.environ.get('SDN_DEVICES', '/etc/sdn/devices')))
        self.port_events = []
        self._collection_gate = Semaphore(1)
        self._snapshot_cache = None
        self._topology_generation = 0
        kwargs['wsgi'].register(TraceAPI, {'app': self})
        self.logger.info('Hardware Trace %s: read-only BFS/router API registered', VERSION)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status(self, event):
        message = event.msg
        known = {int(s['dpid'], 16) for s in self.nsot['switches'].values()}
        if message.datapath.id not in known:
            return
        self.port_events.append({'observed_at': time.time(), 'dpid': message.datapath.id,
                            'port': message.desc.port_no, 'reason': message.reason,
                            'config': message.desc.config, 'state': message.desc.state})
        self.port_events = self.port_events[-64:]
        self._topology_generation += 1
        self._snapshot_cache = None

    def collect(self, include_flows=False):
        # Router SSH and HTTP collection run outside Ryu's OpenFlow event loop.
        # Coalesce overlapping requests before entering native threads. Concurrent
        # nested collectors can exhaust/stall Ryu's native worker pool. Calls
        # arriving after completion still request fresh observations.
        requested_at = time.monotonic()
        with self._collection_gate:
            cached = self._snapshot_cache
            if cached and cached[0] >= requested_at and (cached[2] or not include_flows):
                return copy.deepcopy(cached[1])
            generation = self._topology_generation
            snapshot = tpool.execute(self.collector.collect, include_flows)
            if generation == self._topology_generation:
                self._snapshot_cache = (time.monotonic(), snapshot, include_flows)
            else:
                self._snapshot_cache = None
            # The topology endpoint removes raw CLI fields from its response;
            # never let that alter a snapshot shared with concurrent traces.
            return copy.deepcopy(snapshot)


class TraceAPI(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(TraceAPI, self).__init__(req, link, data, **config)
        self.app = data['app']

    @staticmethod
    def response(value, status=200):
        return Response(status=status, content_type='application/json',
                        body=json.dumps(value, indent=2).encode('utf-8'))

    @route('hardware_trace', '/lab9/trace', methods=['GET'])
    def trace(self, req, **kwargs):
        source, destination = req.params.get('src'), req.params.get('dst')
        try:
            # Validate endpoints before performing a collection.
            engine = PathEngine(self.app.nsot, {})
            engine.resolve(source)
            engine.resolve(destination)
            supplied = req.params.get('packet')
            packet_options(supplied)
            snapshot = self.app.collect(True)
            result = PathEngine(self.app.nsot, snapshot).plan(source, destination)
            result['flow_validation'] = crosscheck(self.app.nsot, snapshot, result, supplied)
            return self.response(result)
        except ValueError as error:
            return self.response({'error': str(error)}, 400)
        except Exception as error:
            self.app.logger.exception('Read-only trace collection failed')
            return self.response({'error': 'Collection unavailable', 'type': type(error).__name__}, 503)

    @route('hardware_trace_status', '/lab9/trace/status', methods=['GET'])
    def status(self, req, **kwargs):
        return self.response({'application': 'hardware_trace', 'version': VERSION,
                              'mode': 'topology_prediction', 'read_only': True,
                              'project_directory': str(Path(__file__).resolve().parent),
                              'router': self.app.nsot['router']['name'],
                              'port_events': self.app.port_events,
                              'forwarding_verified': False})

    @route('hardware_trace_topology', '/lab9/trace/topology', methods=['GET'])
    def topology(self, req, **kwargs):
        try:
            snapshot = self.app.collect()
            engine = PathEngine(self.app.nsot, snapshot)
            # Raw CLI output is retained only in private evidence, not this endpoint.
            snapshot['router'].pop('raw', None)
            return self.response({'links': engine.edges, 'snapshot': snapshot})
        except Exception as error:
            return self.response({'error': 'Collection unavailable', 'type': type(error).__name__}, 503)

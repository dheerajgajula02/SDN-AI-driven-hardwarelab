import copy
import gzip
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

from sdn_analyst.evidence import (canonical, packets, pack_series, unpack_series, pack_record,
                                 plant_fixture, save_input, sources, collect, nsot_refs)
from sdn_analyst.model import Client, settings, validate, dump
from sdn_analyst.run import aggregate, score_fixture, analyze_cycle


def report(**changes):
    value = {'network_health': 'healthy', 'summary': 'No observed issue in this evidence.',
             'coverage_notes': [], 'findings': []}
    value.update(changes)
    return value


def finding(**changes):
    value = {'category': 'link_failure', 'severity': 'warning', 'device': 'arista1',
             'port': 19, 'evidence_refs': ['nsot'], 'observation': 'config=1, state=1',
             'explanation': 'An endpoint is administratively disabled.',
             'recommended_actions': ['Inspect the data link; do not change management.']}
    value.update(changes)
    return value


def evidence():
    nsot = {'switches': {
        name: {'dpid': str(i), 'openflow_ports': ports}
        for i, (name, ports) in enumerate([
            ('arista1', {'Ethernet18': 18, 'Ethernet19': 19}),
            ('arista2', {'Ethernet18': 18, 'Ethernet19': 19}),
            ('hp1', {'1': 1, '2': 2}), ('ovs1', {'eno2': 2, 'eno3': 3, 'eno4': 4}),
            ('ovs2', {'eno2': 2, 'eno3': 3, 'eno4': 4})], 1)}}
    dpids = [int(sw['dpid'], 16) for sw in nsot['switches'].values()]
    return {'project': 'sdn-hardware', 'captured_at': '2026-11-15T00:00:00Z', 'evaluation_time': 5,
        'nsot': nsot, 'collector': {
            'project': 'sdn-hardware', 'inventory': {k: {} for k in nsot['switches']},
            'records': {'connected': {'ok': True, 'body': json.dumps(dpids)},
                        'arista1:portdesc': {'ok': True, 'body': '{"1":[{"port_no":19,"state":4,"config":0}]}'},
                        'arista2:flow': {'ok': True, 'body': '{}'},
                        'ovs2:port': {'ok': True, 'body': '{}'},
                        'ovs2:node': {'ok': True, 'body': 'unchanged\n'},
                        'hp1:flow': {'ok': True, 'body': '{"byte_count":18446744073709551615}'},
                        'arista1:snmp': {'ok': True, 'body': 'a=0\nb=99\n'}},
            'latest_snmp': {'arista1:snmp': {'ok': True, 'body': 'a=0\nb=99\n'}}, 'latest_cli': {}},
        'prometheus': {'ok': True, 'data': {'status': 'success', 'data': {'resultType': 'vector', 'result': [
            {'metric': {'__name__': 'sdn_test', 'project': 'sdn-hardware', 'device': 'arista1'},
             'value': [123.1, '18446744073709551615']}]}}},
        'grafana': {'ok': True, 'data': {'results': {}}}, 'dashboard': {'ok': True, 'data': {}},
        'dashboard_expressions': [], 'raw_panel_view': {}}


class AnalystEvidenceTests(unittest.TestCase):
    def test_prometheus_pack_roundtrip_label_presence_and_numeric_strings(self):
        rows = [{'metric': {'__name__': 'sdn_x', 'device': 'a', 'x': '1'}, 'value': [1, 'NaN']},
                {'metric': {'__name__': 'sdn_x', 'device': 'a'}, 'value': [1, '+Inf']},
                {'metric': {'__name__': 'sdn_x', 'device': 'a', 'x': '2'}, 'value': [1, '9007199254740993']}]
        self.assertCountEqual([canonical(r) for r in rows], [canonical(r) for r in unpack_series(pack_series(rows))])

    def test_packets_reassemble_every_character_including_unicode(self):
        data = {'one': {'body': 'αβ\n' * 1000}, 'two': {'bytes': 18446744073709551615}}
        chunks = packets({'nsot': {}}, data, 1000)
        self.assertEqual(chunks[0]['fragments'], [])
        for name, value in data.items():
            text = ''.join(f['text'] for p in chunks for f in p['fragments'] if f['source_id'] == name)
            self.assertEqual(text, canonical(value))

    def test_json_columns_preserve_each_table_field_and_integer(self):
        original={'ok':True,'body':json.dumps({'12':[{'table_id':i,'byte_count':18446744073709551615} for i in range(4)]})}
        packed=pack_record(original)['body']['tables']['12']
        self.assertEqual([dict(zip(packed['columns'],row)) for row in packed['rows']],json.loads(original['body'])['12'])
        self.assertIsInstance(original['body'],str)

    def test_snmp_prefix_lines_reassemble_exactly(self):
        body='.1.3.6.1.2.1.2.2.1.1.1 = INTEGER: 2\r\n.1.3.6.1.2.1.2.2.1.1.2 = INTEGER: 0\n'
        packed=pack_record({'groups':{'interfaces':{'body':body}}})['groups']['interfaces']['body']
        self.assertEqual(''.join(packed['common_prefix']+line for line in packed['suffixes']),body)

    def test_every_continuation_has_its_decoding_headers(self):
        source={'constant_labels':{'device':'arista1'},'label_columns':['oid'],
                'sample_time':123,'rows':[[['.1.3.'+str(i)],str(i)] for i in range(300)]}
        chunks=packets({}, {'series':source},1000)
        fragments=[f for chunk in chunks for f in chunk['fragments']]
        self.assertGreater(len(fragments),1)
        for fragment in fragments:
            self.assertEqual(fragment['record_context']['label_columns'],['oid'])
            self.assertEqual(fragment['record_context']['sample_time'],123)

    def test_only_exact_duplicate_source_records_are_aliased(self):
        core, extra, aliases = sources(evidence())
        self.assertEqual(aliases['collector/latest_snmp/arista1:snmp'], 'collector/records/arista1:snmp')
        self.assertIn('18446744073709551615', canonical(core))
        self.assertIn('prometheus/series/0', extra)

    def test_original_timestamps_are_part_of_identity(self):
        data = evidence()
        data['collector']['latest_snmp']['arista1:snmp']['observed_at'] = 2
        self.assertEqual(sources(data)[2], {})

    def test_fixture_does_not_mutate_input_or_reveal_truth(self):
        before = evidence()
        saved = copy.deepcopy(before)
        after, truth = plant_fixture(before)
        self.assertEqual(before, saved)
        self.assertEqual(len(truth['faults']), 3)
        self.assertFalse(truth['network_mutated'])
        self.assertNotIn('standby_link', canonical(after))
        self.assertNotIn('protected_dns_drop', canonical(after))
        self.assertEqual(json.loads(after['collector']['records']['arista1:portdesc']['body'])['1'][0]['state'], 1)
        self.assertFalse(after['collector']['records']['ovs2:port']['ok'])
        self.assertEqual(after['collector']['records']['ovs2:node'], before['collector']['records']['ovs2:node'])

    def test_private_input_preserves_exact_values(self):
        with tempfile.TemporaryDirectory() as d:
            ref = save_input(d, evidence())
            self.assertEqual(json.loads(gzip.decompress(Path(ref['file']).read_bytes())), evidence())
            self.assertEqual(Path(ref['file']).stat().st_mode & 0o777, 0o600)

    def test_nested_nsot_citations_resolve_only_real_fields(self):
        refs = nsot_refs({'hosts': {'host1': {'ip': None}}})
        self.assertIn('nsot.hosts.host1', refs)
        self.assertNotIn('nsot.hosts.invented', refs)
        validate(report(network_health='degraded', findings=[finding(evidence_refs=['nsot.hosts.host1'])]),
                 {'arista1'}, refs)

    def test_observed_datapath_names_do_not_invent_missing_membership(self):
        changed, truth = plant_fixture(evidence())
        core,_,_ = sources(changed)
        self.assertNotIn('ovs2',core['capture/observed_datapaths']['names'])
        self.assertIn('ovs1',core['capture/observed_datapaths']['names'])

    def test_wrong_project_collector_never_calls_remote_sources(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            dump(p/'hardware-bootstrap/nsot.json', {})
            dump(p/'sdn-monitoring/raw/latest.json', {'project': 'traditional-lab'})
            with patch('sdn_analyst.evidence.http') as fetch:
                with self.assertRaises(ValueError): collect(p)
                fetch.assert_not_called()


class AnalystSchemaTests(unittest.TestCase):
    def checked(self, r):
        return validate(r, {'arista1'}, {'nsot'}, {'arista1': {18, 19}})

    def test_valid_advice_only(self):
        self.checked(report(network_health='degraded', findings=[finding()]))

    def test_unknown_device_rejected(self):
        with self.assertRaises(ValueError): self.checked(report(network_health='degraded', findings=[finding(device='invented')]))

    def test_unknown_evidence_rejected(self):
        with self.assertRaises(ValueError): self.checked(report(network_health='degraded', findings=[finding(evidence_refs=['not_sent'])]))

    def test_unknown_port_rejected(self):
        with self.assertRaises(ValueError): self.checked(report(network_health='degraded', findings=[finding(port=900)]))

    def test_boolean_is_not_port_number(self):
        with self.assertRaises(ValueError): self.checked(report(network_health='degraded', findings=[finding(port=True)]))

    def test_action_execution_fields_forbidden(self):
        with self.assertRaises(ValueError): self.checked(report(execute=True))

    def test_healthy_with_critical_finding_rejected(self):
        with self.assertRaises(ValueError): self.checked(report(findings=[finding(severity='critical')]))

    def test_missing_output_field_rejected(self):
        r = report(); del r['findings']
        with self.assertRaises(ValueError): self.checked(r)

    def test_null_attribution_allowed(self):
        self.checked(report(network_health='unknown', findings=[finding(device=None, port=None)]))


class AnalystClientTests(unittest.TestCase):
    def config(self):
        return {'api-key': 'unit-test-private-value', 'openai-base-url': 'https://example.invalid/v1',
                'primary-model': 'deepseek-chosen', 'fallback-model': 'muse-chosen'}

    def test_config_preserves_hyphenated_role_names(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'.env'; p.write_text('\n'.join(k+'='+v for k,v in self.config().items())); p.chmod(0o600)
            self.assertEqual(settings(p), self.config())
            p.chmod(0o644)
            with self.assertRaises(ValueError): settings(p)

    def test_primary_role_used_without_unneeded_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            with patch.object(c, 'one', return_value=(report(), {'call': 1})) as one:
                out = c.analyze('observations', 'test', {'arista1'}, {'nsot'})
            self.assertEqual(out['model'], 'deepseek-chosen'); self.assertEqual(one.call_count, 1)

    def test_invalid_primary_schema_uses_configured_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            with patch.object(c, 'one', side_effect=[({'wrong': 1}, {'call': 1}), ({'wrong': 1}, {'call': 2}), (report(), {'call': 3})]):
                out = c.analyze('observations', 'test', {'arista1'}, {'nsot'})
            self.assertEqual(out['role'], 'fallback-model'); self.assertEqual(out['model'], 'muse-chosen')

    def test_transport_failure_uses_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            with patch.object(c, 'one', side_effect=[TimeoutError(), (report(), {'call': 2})]):
                self.assertEqual(c.analyze('x', 't', set(), set())['role'], 'fallback-model')

    def test_both_models_fail_report_not_fabricated(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            with patch.object(c, 'one', side_effect=ValueError('invalid')) as one:
                out = c.analyze('x', 't', set(), set())
            self.assertIsNone(out['report']); self.assertEqual(one.call_count, 2)

    def test_primary_gets_one_bounded_schema_repair(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            with patch.object(c,'one',side_effect=[({'wrong':1},{'call':1}),(report(),{'call':2})]) as one:
                result=c.analyze('x','t',set(),set())
            self.assertEqual(one.call_count,2)
            self.assertEqual(result['role'],'primary-model')
            self.assertIn('Fix every error',one.call_args.args[1][-1]['content'])

    def test_stop_file_blocks_http(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d); (Path(d)/'STOP').touch()
            with patch.object(c.opener, 'open') as http:
                with self.assertRaises(RuntimeError): c.one('x', [], 't', 'primary-model')
                http.assert_not_called()

    def test_budget_blocks_http(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d, max_calls=1); c.calls=1
            with patch.object(c.opener, 'open') as http:
                with self.assertRaises(RuntimeError): c.one('x', [], 't', 'primary-model')
                http.assert_not_called()

    def test_real_request_shape_and_private_usage_log(self):
        with tempfile.TemporaryDirectory() as d:
            c = Client(self.config(), d)
            response=Mock(); response.status=200
            response.read.return_value=json.dumps({'choices':[{'message':{'content':json.dumps(report())},'finish_reason':'stop'}],
                                                   'usage':{'prompt_tokens':12,'completion_tokens':20,'cost':0.001}}).encode()
            context=Mock(); context.__enter__=Mock(return_value=response); context.__exit__=Mock(return_value=False)
            with patch.object(c.opener,'open',return_value=context) as http:
                r,entry=c.one('deepseek-chosen',[{'role':'user','content':'facts'}],'t','primary-model')
            req=http.call_args.args[0]
            self.assertTrue(req.full_url.endswith('/chat/completions'))
            self.assertEqual(req.method,'POST')
            self.assertEqual(r,report()); self.assertEqual(entry['cost_status'],'provider_reported')
            self.assertNotIn(self.config()['api-key'],(Path(d)/'api_calls.jsonl').read_text())


class AnalystRunTests(unittest.TestCase):
    def test_incomplete_coverage_cannot_be_healthy(self):
        out=aggregate([{'index':0,'result':{'report':report()}}],2)
        self.assertFalse(out['analysis_complete']); self.assertEqual(out['network_health'],'unknown')

    def test_failure_is_visible_without_hiding_valid_findings(self):
        out=aggregate([{'index':0,'result':{'report':report(network_health='critical',findings=[finding(severity='critical')])}},
                       {'index':1,'result':{'report':None,'error':'failed'}}],2)
        self.assertEqual(out['network_health'],'critical'); self.assertFalse(out['analysis_complete'])
        self.assertEqual(len(out['findings']),1); self.assertEqual(len(out['errors']),1)

    def test_cycle_reviews_every_source_without_actions(self):
        with tempfile.TemporaryDirectory() as d:
            client=Mock();client.stopped.return_value=False;client.calls=0
            client.analyze.return_value={'report':report(),'model':'test','role':'primary-model','call':1}
            out=analyze_cycle(evidence(),client,d,max_chars=1000)
            self.assertTrue(out['analysis_complete']);self.assertEqual(out['actions_executed'],[])
            self.assertEqual(client.analyze.call_count,len(out['chunks']))
            self.assertTrue(out['read_only'])

    def test_ground_truth_scoring_does_not_count_unrelated_findings(self):
        _,truth=plant_fixture(evidence())
        out=score_fixture({'findings':[finding()]},truth)
        self.assertEqual(out['found'],['standby_link']);self.assertEqual(len(out['missed']),2)
        self.assertFalse(out['hardware_fault_demonstration'])


if __name__ == '__main__':
    unittest.main()

import copy
import io
import json
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from sdn_analyst.actions import build_candidates, validate_bundle, select_actions, source_view
from sdn_analyst.jev import configuration, encode_exact, validate_choice, JevClient
from sdn_analyst.model import dump
from sdn_analyst.run import main
from test_analyst import evidence, finding


def snapshot():
    data = evidence()
    sw = data['nsot']['switches']['arista1']
    sw.update(mgmt_ip='10.200.0.64', management_interface='Management1',
              data_interfaces=['Ethernet18', 'Ethernet19'])
    data['nsot']['controller'] = {'ip': '10.200.0.70', 'openflow_port': 6653, 'openflow_version': '1.3'}
    data['nsot']['links'] = [{'a': 'arista1', 'a_interface': 'Ethernet19', 'b': 'hp1', 'b_interface': '1'}]
    data['collector']['records']['arista1:portdesc'].update(observed_at=5,
        body=json.dumps({'1': [{'port_no':19, 'config':1, 'state':1}]}))
    return data


def response(choice='yes', probabilities=None, confidence=.6):
    return {'model': 'jev-1.14.0', 'answers': {'action': {'type':'choice', 'choice':choice,
        'probabilities': probabilities or {'yes':.8, 'no':.2}, 'confidence':confidence}}}


class JevContractTests(unittest.TestCase):
    def test_valid_choice(self):
        self.assertEqual(validate_choice(response(), ['yes','no'])['choice'], 'yes')

    def test_invented_choice_rejected(self):
        with self.assertRaises(ValueError): validate_choice(response('invented'), ['yes','no'])

    def test_wrong_probability_ids_rejected(self):
        with self.assertRaises(ValueError): validate_choice(response(probabilities={'yes':1}), ['yes','no'])

    def test_invalid_probability_and_confidence_rejected(self):
        for bad in [True, -1, 2, float('nan'), float('inf'), None]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_choice(response(confidence=bad), ['yes','no'])

    def test_probability_sum_rejected(self):
        with self.assertRaises(ValueError): validate_choice(response(probabilities={'yes':.6,'no':.6}), ['yes','no'])

    def test_choice_must_have_maximum_probability(self):
        with self.assertRaises(ValueError): validate_choice(response('no'), ['yes','no'])

    def test_question_id_and_model_checked(self):
        for data in [{'answers':response()['answers']}, {'model':'jev', 'answers':{'other':{}}}]:
            with self.assertRaises(ValueError): validate_choice(data, ['yes','no'])

    def test_exact_numbers_preserved_in_transport(self):
        source = {'integer':18446744073709551615, 'flag':True, 'normal':4, 'x':float('inf')}
        encoded = encode_exact(source)
        self.assertEqual(encoded['integer']['value'], '18446744073709551615')
        self.assertIs(encoded['flag'], True)
        self.assertEqual(encoded['normal'],4)
        self.assertEqual(source['integer'],18446744073709551615)
        json.dumps(encoded,allow_nan=False)

    def test_private_configuration_and_roles(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'.env'
            path.write_text('api-key=existing-secret\njev-api-key=jev-secret\nprimary-model=DeepSeek\nfallback-model=Muse\n')
            path.chmod(0o600)
            cfg=configuration(path)
            self.assertEqual(cfg['model'],'jev-1.14.0')
            self.assertEqual(cfg['base_url'],'https://api.typesafe.ai/v1')
            self.assertIn('primary-model=DeepSeek',path.read_text())
            path.chmod(0o644)
            with self.assertRaises(ValueError): configuration(path)

    def test_without_jev_key_is_optional(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'.env'; p.write_text('api-key=other'); p.chmod(0o600)
            self.assertIsNone(configuration(p))

    def test_secrets_not_sent_and_budget_enforced(self):
        cfg={'key':'private-jev-key','other_secret':'primary-secret','model':'jev-1.14.0','base_url':'https://api.typesafe.ai/v1'}
        options=[{'candidate_id':'a','criteria':'Inspect'},{'candidate_id':'b','criteria':'No change'}]
        with tempfile.TemporaryDirectory() as d:
            client=JevClient(cfg,Path(d)/'jev',max_calls=0)
            with self.assertRaises(RuntimeError): client.choose({},options,'budget')
            with self.assertRaises(ValueError): client.choose({'bad':'primary-secret'},options,'secret')
            self.assertEqual(client.calls,0)
            self.assertFalse((Path(d)/'jev/api_calls.jsonl').exists())

    def test_stop_and_deadline(self):
        with tempfile.TemporaryDirectory() as d:
            client=JevClient({'model':'jev'},Path(d)/'jev',deadline=time.monotonic()-1)
            self.assertTrue(client.stopped())
            client.deadline=None
            (Path(d)/'STOP').touch()
            self.assertTrue(client.stopped())

    def test_provider_auth_failure_stops_without_retry(self):
        cfg={'key':'private-jev-key','model':'jev-1.14.0','base_url':'https://api.typesafe.ai/v1'}
        options=[{'candidate_id':'a','criteria':'Inspect'},{'candidate_id':'b','criteria':'No change'}]
        with tempfile.TemporaryDirectory() as d:
            client=JevClient(cfg,Path(d)/'jev')
            client.opener=Mock()
            client.opener.open.side_effect=urllib.error.HTTPError('https://api.typesafe.ai',401,'Unauthorized',{},io.BytesIO(b'bad credentials'))
            with self.assertRaises(RuntimeError): client.choose({},options,'auth')
            self.assertTrue(client.stop.is_set())
            self.assertEqual(client.calls,1)

    def test_successful_transport_uses_typed_endpoint_and_saves_usage(self):
        cfg={'key':'private-jev-key','model':'jev-1.14.0','base_url':'https://api.typesafe.ai/v1'}
        options=[{'candidate_id':'yes','criteria':'Inspect'},{'candidate_id':'no','criteria':'No change'}]
        with tempfile.TemporaryDirectory() as d:
            client=JevClient(cfg,Path(d)/'jev')
            data=response(); data['usage']={'input_tokens':11,'output_tokens':3}
            body=io.BytesIO(json.dumps(data).encode()); body.status=200
            client.opener=Mock(); client.opener.open.return_value=body
            result=client.choose({'raw_counter':18446744073709551615},options,'contract')
            self.assertEqual(result['answer']['choice'],'yes')
            request=client.opener.open.call_args.args[0]
            self.assertEqual(request.full_url,'https://api.typesafe.ai/v1/systemone')
            payload=json.loads(request.data)
            self.assertEqual(payload['questions']['action']['type'],'choice')
            self.assertEqual(payload['state']['raw_counter']['value'],'18446744073709551615')
            self.assertNotIn('private-jev-key',(Path(d)/'jev/requests/0001.json').read_text())
            log=json.loads((Path(d)/'jev/api_calls.jsonl').read_text())
            self.assertEqual(log['usage'],data['usage'])
            self.assertIsNone(log['cost'])


class CandidateTests(unittest.TestCase):
    def options(self, data=None, f=None):
        return build_candidates(data or snapshot(), f or finding())

    def admin(self, options):
        return [o for o in options if o['action_type']=='set_port_admin_state']

    def test_data_admin_down_maps_exact_known_bundle(self):
        option=self.admin(self.options())[0]
        self.assertEqual(option['target'],{'device':'arista1','interface':'Ethernet19','openflow_port':19})
        self.assertEqual(option['parameters'],{'admin_enabled':True})
        self.assertFalse(option['execution_allowed'])
        self.assertFalse(option['executed'])

    def test_management_and_unknown_ports_never_offered(self):
        data=snapshot(); sw=data['nsot']['switches']['arista1']
        sw['management_interface']='Ethernet19'
        self.assertFalse(self.admin(self.options(data)))
        self.assertFalse(self.admin(self.options(f=finding(port=123))))
        self.assertFalse(self.admin(self.options(f=finding(device='invented'))))

    def test_unmapped_and_outside_range_never_offered(self):
        data=snapshot(); data['nsot']['links']=[]
        self.assertFalse(self.admin(self.options(data)))
        data=snapshot(); data['nsot']['switches']['arista1']['mgmt_ip']='10.200.0.71'
        self.assertFalse(self.admin(self.options(data)))

    def test_stale_missing_or_failed_source_never_offered(self):
        for update in [{'observed_at':-1000},{'observed_at':None},{'ok':False},{'body':'bad json'}]:
            data=snapshot(); data['collector']['records']['arista1:portdesc'].update(update)
            self.assertFalse(self.admin(self.options(data)))

    def test_operational_down_is_not_admin_down(self):
        for state in [0,1,4]:
            data=snapshot(); data['collector']['records']['arista1:portdesc']['body']=json.dumps({'1':[{'port_no':19,'config':0,'state':state}]})
            self.assertFalse(self.admin(self.options(data)))

    def test_original_state_unchanged(self):
        data=snapshot(); before=copy.deepcopy(data)
        self.options(data)
        self.assertEqual(data,before)

    def test_disconnected_offers_inspection_only(self):
        data=snapshot(); data['collector']['records']['connected']['body']='[]'
        options=self.options(data,finding(category='switch_disconnected',port=None))
        self.assertIn('inspect_openflow_connection',[x['action_type'] for x in options])
        self.assertFalse(self.admin(options))

    def test_flow_inspection_exact_integer_and_duplicate_cookie(self):
        data=snapshot(); row={'table_id':0,'cookie':18446744073709551615,'priority':50000,'match':{'ip_proto':17}}
        data['collector']['records']['arista1:flow']={'ok':True,'body':json.dumps({'1':[row,dict(row,priority=3)]})}
        options=self.options(data,finding(category='flow_anomaly'))
        self.assertEqual(len(options),4)
        self.assertEqual(len({v['candidate_id'] for v in options}),4)
        self.assertEqual(options[2]['target']['cookie'],'18446744073709551615')
        self.assertEqual({v['action_type'] for v in options}, {'no_change','inspect_evidence','inspect_flow'})

    def test_selected_bundle_cannot_be_retargeted(self):
        options=self.options(); changed=copy.deepcopy(options[-1]); changed['target']['interface']='Management1'
        with self.assertRaises(ValueError): validate_bundle(changed,options)

    def test_execution_flag_always_false(self):
        option=self.options()[0]; option['executed']=True
        with self.assertRaises(ValueError): validate_bundle(option)

    def test_large_source_omission_disclosed_without_altering_original(self):
        original={'body':'x'*10000}
        view=source_view('raw',original,100)
        self.assertFalse(view['included']); self.assertTrue(view['original_preserved'])
        self.assertEqual(len(original['body']),10000)


class ActionStageTests(unittest.TestCase):
    def client(self, fail=False):
        class Fake:
            calls=0
            model='jev-test'
            def choose(self,state,options,label):
                self.calls+=1
                if fail: raise RuntimeError('unavailable')
                key=options[-1]['candidate_id']
                return {'model':self.model,'call':self.calls,'response_file':'saved.json','answer':{
                    'choice':key,'confidence':.5,'probabilities':{v['candidate_id']:float(v['candidate_id']==key) for v in options}}}
            def redact(self,x): return str(x)
        return Fake()

    def test_preserves_findings_and_emits_one_typed_action(self):
        report={'project':'sdn-hardware','analysis_complete':True,'findings':[finding()], 'read_only':True,'actions_executed':[]}
        before=copy.deepcopy(report)
        with tempfile.TemporaryDirectory() as d:
            result=select_actions(report,snapshot(),self.client(),d)
            self.assertEqual(report,before)
            self.assertEqual(result['findings'],before['findings'])
            self.assertEqual(len(result['structured_actions']),1)
            self.assertTrue(result['pipeline_complete'])
            self.assertFalse(result['structured_actions'][0]['executed'])
            self.assertTrue(result['structured_actions'][0]['current_live_revalidation_required'])

    def test_failure_explicit_and_does_not_fabricate_selection(self):
        report={'project':'sdn-hardware','analysis_complete':True,'findings':[finding()]}
        with tempfile.TemporaryDirectory() as d:
            result=select_actions(report,snapshot(),self.client(True),d)
            self.assertFalse(result['pipeline_complete'])
            self.assertEqual(result['structured_actions'][0]['status'],'not_selected')
            self.assertNotIn('action_type',result['structured_actions'][0])

    def test_live_loop_calls_jev_before_publishing_cycle(self):
        report={'project':'sdn-hardware','analysis_complete':True,'findings':[finding()],
                'mode':'live','network_health':'degraded','read_only':True,'actions_executed':[]}
        primary=Mock(calls=0,config={'api-key':'primary-secret'})
        primary.stopped.return_value=False
        jev=self.client()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch('sdn_analyst.run.settings',return_value={}), \
                 patch('sdn_analyst.run.Client',return_value=primary), \
                 patch('sdn_analyst.run.jev_configuration',return_value={'key':'private'}), \
                 patch('sdn_analyst.run.JevClient',return_value=jev), \
                 patch('sdn_analyst.run.collect',return_value=snapshot()), \
                 patch('sdn_analyst.run.analyze_cycle',return_value=report):
                result=main(['--project-root',d,'--output',str(root/'out'),'--cycles','2','--interval','0'])
            self.assertEqual(result,0)
            run=json.loads((root/'out/run.json').read_text())
            self.assertEqual(len(run['cycles']),2)
            self.assertTrue(all(x['pipeline_complete'] for x in run['cycles']))
            self.assertEqual(jev.calls,2)
            latest=json.loads((root/'out/latest.json').read_text())
            self.assertEqual(latest['structured_actions'][0]['action_type'],'set_port_admin_state')
            self.assertEqual(latest['actions_executed'],[])

    def test_unrelated_project_blocked(self):
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            select_actions({'project':'other','findings':[]},snapshot(),self.client(),d)


if __name__=='__main__': unittest.main()

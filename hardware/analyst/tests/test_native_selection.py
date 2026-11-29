import copy
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from sdn_analyst.native_selection import NativeClient, fixed_schema, native_tools, validate_native


def options():
    return [
        {'candidate_id':'no_change', 'criteria':'No change justified.',
         'target':{'device':'arista1'}, 'parameters':{}},
        {'candidate_id':'propose_admin_up_arista1_19', 'criteria':'Propose known disabled data port up.',
         'target':{'device':'arista1','interface':'Ethernet19','openflow_port':19},
         'parameters':{'admin_enabled':True}}]


def response(name='propose_admin_up_arista1_19', arguments=None):
    if arguments is None:
        c=next(c for c in options() if c['candidate_id']==name)
        arguments={'target':c['target'], 'parameters':c['parameters']}
    return {'model':'deepseek-v4.1-flash', 'choices':[{'finish_reason':'tool_calls','message':{
        'role':'assistant','content':None,'tool_calls':[{'id':'test-1','type':'function',
        'function':{'name':name,'arguments':json.dumps(arguments)}}]}}],
        'usage':{'prompt_tokens':50,'completion_tokens':10}}


class NativeSelectionTests(unittest.TestCase):
    def test_exact_function_and_arguments(self):
        answer=validate_native(response(),options())
        self.assertEqual(answer['choice'],'propose_admin_up_arista1_19')
        self.assertIsNone(answer['confidence'])

    def test_strict_complete_tools(self):
        tools=native_tools(options())
        schema=tools[1]['function']['parameters']
        self.assertTrue(tools[1]['function']['strict'])
        self.assertFalse(schema['additionalProperties'])
        self.assertCountEqual(schema['required'],['target','parameters'])
        self.assertEqual(schema['properties']['parameters']['properties']['admin_enabled']['enum'],[True])

    def test_invented_function_rejected(self):
        data=response();data['choices'][0]['message']['tool_calls'][0]['function']['name']='restart_everything'
        with self.assertRaises(ValueError):validate_native(data,options())

    def test_wrong_target_and_parameter_rejected(self):
        for target,param in [({'device':'arista1','interface':'Management1','openflow_port':19},{'admin_enabled':True}),
                             ({'device':'arista1','interface':'Ethernet19','openflow_port':19},{'admin_enabled':1})]:
            with self.subTest(param=param),self.assertRaises(Exception):
                validate_native(response(arguments={'target':target,'parameters':param}),options())

    def test_extra_arguments_rejected(self):
        data=response();f=data['choices'][0]['message']['tool_calls'][0]['function']
        a=json.loads(f['arguments']);a['shell']='anything';f['arguments']=json.dumps(a)
        with self.assertRaises(Exception):validate_native(data,options())

    def test_parallel_or_text_response_rejected(self):
        data=response();message=data['choices'][0]['message'];message['tool_calls']*=2
        with self.assertRaises(ValueError):validate_native(data,options())
        message.pop('tool_calls');message['content']='I choose admin up'
        with self.assertRaises(ValueError):validate_native(data,options())

    def test_duplicate_argument_key_rejected(self):
        data=response();data['choices'][0]['message']['tool_calls'][0]['function']['arguments']='{"target":{},"target":{},"parameters":{}}'
        with self.assertRaises(ValueError):validate_native(data,options())

    def test_bad_names_and_duplicate_candidates_rejected(self):
        for value in [options()+[options()[0]], [dict(options()[0],candidate_id='x'*65),options()[1]]]:
            with self.assertRaises(ValueError):native_tools(value)

    def test_array_schema_keeps_length(self):
        schema=fixed_schema(['a','b'])
        self.assertEqual(schema['minItems'],2)
        self.assertEqual(schema['maxItems'],2)

    def client(self,d,**kw):
        return NativeClient({'api-key':'primary-private-secret','jev-api-key':'jev-private-secret',
            'openai-base-url':'https://example.test/v1'},Path(d)/'native',**kw)

    def test_native_transport_and_private_artifacts(self):
        with tempfile.TemporaryDirectory() as d:
            client=self.client(d);body=io.BytesIO(json.dumps(response()).encode());body.status=200
            client.opener=Mock();client.opener.open.return_value=body
            result=client.choose({'counter':18446744073709551615},options(),'same-evidence','deepseek-v4.1-flash')
            req=client.opener.open.call_args.args[0];payload=json.loads(req.data)
            self.assertEqual(req.full_url,'https://example.test/v1/chat/completions')
            self.assertEqual(payload['tool_choice'],'required')
            self.assertFalse(payload['parallel_tool_calls'])
            self.assertEqual(payload['thinking'],{'type':'disabled'})
            state=json.loads(payload['messages'][1]['content'])
            self.assertEqual(state['counter']['value'],'18446744073709551615')
            self.assertEqual(result['usage']['prompt_tokens'],50)
            self.assertEqual((Path(d)/'native/requests/0001.json').stat().st_mode&0o777,0o600)
            for p in (Path(d)/'native').rglob('*.json*'):
                self.assertNotIn('primary-private-secret',p.read_text())
                self.assertNotIn('jev-private-secret',p.read_text())

    def test_secret_and_budget_block_without_transport(self):
        with tempfile.TemporaryDirectory() as d:
            client=self.client(d,max_calls=0);client.opener=Mock()
            with self.assertRaises(ValueError):client.choose({'bad':'jev-private-secret'},options(),'bad','muse')
            with self.assertRaises(RuntimeError):client.choose({},options(),'cap','muse')
            client.opener.open.assert_not_called()
            self.assertEqual(client.calls,0)

    def test_supported_auto_profile_still_requires_a_valid_function(self):
        with tempfile.TemporaryDirectory() as d:
            client=self.client(d,tool_choice='auto')
            body=io.BytesIO(json.dumps(response()).encode());body.status=200
            client.opener=Mock();client.opener.open.return_value=body
            client.choose({},options(),'auto-profile','muse-spark-1.3-contributor')
            payload=json.loads(client.opener.open.call_args.args[0].data)
            self.assertEqual(payload['tool_choice'],'auto')
            self.assertEqual(payload['reasoning_effort'],'low')
            self.assertFalse(payload['parallel_tool_calls'])
            self.assertEqual(json.loads((Path(d)/'native/api_calls.jsonl').read_text())['tool_choice'],'auto')

    def test_deadline_and_non_https_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            client=self.client(d,deadline=time.monotonic()-1)
            with self.assertRaises(RuntimeError):client.choose({},options(),'deadline','muse')
            with self.assertRaises(ValueError):
                NativeClient({'openai-base-url':'http://example.test'},Path(d)/'other')

    def test_failure_retained_without_retry_or_prose_downgrade(self):
        with tempfile.TemporaryDirectory() as d:
            client=self.client(d)
            data=response();data['choices'][0]['message']={'content':'I choose a function'}
            body=io.BytesIO(json.dumps(data).encode());body.status=200
            client.opener=Mock();client.opener.open.return_value=body
            with self.assertRaises(RuntimeError):client.choose({},options(),'no-native-call','muse-spark-1.3-contributor')
            self.assertEqual(client.calls,1)
            self.assertEqual(client.opener.open.call_count,1)
            row=json.loads((Path(d)/'native/api_calls.jsonl').read_text())
            self.assertEqual(row['outcome'],'failed')
            self.assertTrue((Path(d)/'native/responses/0001.json').exists())


if __name__=='__main__':unittest.main()

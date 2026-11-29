import concurrent.futures
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import urllib.parse

from sdn_ui.ai_store import ActionStore,Conflict,fingerprint
from sdn_ui.ai import AIWorkflow
from sdn_ui.auth import AuthStore
from sdn_ui.server import Application,create_server
from sdn_analyst.actions import candidate,validate_bundle
from sdn_analyst.mcp_simulation import MCPClient,ProtocolServer
from sdn_analyst.simulation import simulate


def catalog():
    return [candidate('no_change','no_change',{'device':'arista1'},{},'No update justified.'),
            candidate('inspect_evidence','inspect_evidence',{'device':'arista1'},
                {'source':'preserved_sdn_snapshot','evidence_refs':['nsot']},'Inspect the saved evidence.')]


class ModeGateTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.store=ActionStore(self.temp.name)

    def settings(self,mode,selector='jev'):
        return self.store.configure(mode,selector,self.store.settings()['revision'],'test')

    def selected(self,kind='b3'):
        job=self.store.start('case','user',kind)
        options=[validate_bundle(c) for c in catalog()]
        return self.store.selected(job['id'],options[1],options,'hash',{'name':'test'}, {'historical':True})

    def test_hitl_always_uses_jev_even_with_auto_mcp_preference(self):
        self.settings('hitl','mcp')
        self.assertEqual(self.store.settings()['effective_selector'],'jev')
        self.assertEqual(self.store.start('case','u')['selector'],'jev')

    def test_hitl_waits_without_dispatch(self):
        v=self.selected();self.assertEqual(v['status'],'pending_approval')
        with self.assertRaises(Conflict):self.store.claim(v['id'])

    def test_yes_binds_exact_plan_and_allows_one_simulation(self):
        v=self.selected();self.store.approve(v['id'],v['plan_sha256'],'user','approve')
        self.store.claim(v['id']);self.store.finish(v['id'],simulate(v['plan']))
        self.assertEqual(self.store.get(v['id'])['status'],'simulated')
        with self.assertRaises(Conflict):self.store.claim(v['id'])
        with self.assertRaises(Conflict):self.store.approve(v['id'],v['plan_sha256'],'user','approve')

    def test_wrong_plan_hash_rejected(self):
        v=self.selected()
        with self.assertRaises(Conflict):self.store.approve(v['id'],'wrong','user','approve')

    def test_reject_never_allows_dispatch(self):
        v=self.selected();self.store.approve(v['id'],v['plan_sha256'],'user','reject')
        with self.assertRaises(Conflict):self.store.claim(v['id'])

    def test_expired_approval_is_not_permission(self):
        job=self.store.start('case','u');options=[validate_bundle(c) for c in catalog()]
        v=self.store.selected(job['id'],options[0],options,'hash',{}, {},ttl=-1)
        self.assertEqual(self.store.get(v['id'])['status'],'expired')
        with self.assertRaises(Conflict):self.store.approve(v['id'],v['plan_sha256'],'u','approve')

    def test_mode_change_cancels_pending_instead_of_drain(self):
        v=self.selected();self.settings('auto','mcp')
        self.assertEqual(self.store.get(v['id'])['status'],'superseded')
        with self.assertRaises(Conflict):self.store.claim(v['id'])

    def test_mode_change_supersedes_inflight_selection(self):
        job=self.store.start('case','u');self.settings('auto','mcp');options=[validate_bundle(c) for c in catalog()]
        with self.assertRaises(Conflict):self.store.selected(job['id'],options[0],options,'hash',{}, {})

    def test_stale_settings_revision_cannot_override_new_choice(self):
        old=self.store.settings();self.settings('auto')
        with self.assertRaises(Conflict):self.store.configure('hitl','jev',old['revision'],'u')

    def test_auto_jev_and_auto_mcp_do_not_wait_for_human(self):
        for selector in ['jev','mcp']:
            self.settings('auto',selector);v=self.selected()
            self.assertEqual(v['selector'],selector);self.assertEqual(v['status'],'ready_auto')
            self.assertEqual(self.store.claim(v['id'])['status'],'simulating')
            self.store.finish(v['id'],simulate(v['plan']))

    def test_b2_still_needs_confirmation_even_in_auto_mcp(self):
        self.settings('auto','mcp');v=self.selected('b2')
        self.assertEqual(v['selector'],'jev');self.assertEqual(v['status'],'pending_approval')
        with self.assertRaises(Conflict):self.store.claim(v['id'])

    def test_duplicate_concurrent_claim_only_one_wins(self):
        self.settings('auto');v=self.selected()
        def claim():
            try:self.store.claim(v['id']);return True
            except Conflict:return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(lambda _:claim(),range(2))),1)

    def test_mode_change_waits_for_already_claimed_simulation(self):
        self.settings('auto');v=self.selected();self.store.claim(v['id'])
        with self.assertRaises(Conflict):self.settings('hitl')

    def test_live_receipts_and_modified_catalog_plan_refused(self):
        v=self.selected()
        with self.assertRaises(ValueError):self.store.finish(v['id'],{'simulation':False,'device_action_executed':True})
        job=self.store.start('other','user');options=[validate_bundle(c) for c in catalog()]
        changed=dict(options[0],executed=True)
        with self.assertRaises(ValueError):self.store.selected(job['id'],changed,options,'hash',{}, {})
        # Python equality considers True == 1; a complete JSON bundle must not.
        original=dict(options[1],target={'device':'arista1','openflow_port':1})
        changed=dict(original,target={'device':'arista1','openflow_port':True})
        with self.assertRaises(ValueError):self.store.selected(job['id'],changed,[original],'hash',{}, {})

    def test_invalid_mode_and_selector_refused(self):
        with self.assertRaises(ValueError):self.settings('autoo','jev')
        with self.assertRaises(ValueError):self.settings('auto','shell')

    def test_private_database_and_history(self):
        v=self.selected();self.assertEqual(self.store.path.stat().st_mode&0o777,0o600)
        events=self.store.overview()['events'];self.assertEqual(events[0]['event'],'action_selected')
        self.assertEqual(self.store.overview()['device_actions_executed'],0)


class MCPTests(unittest.TestCase):
    def test_requires_initialize_then_initialized(self):
        server=ProtocolServer(catalog())
        self.assertIn('error',server.handle({'jsonrpc':'2.0','id':1,'method':'tools/list'}))

    def test_real_stdio_list_and_simulation_call(self):
        with tempfile.TemporaryDirectory() as d:
            with MCPClient(catalog(),d) as client:
                tools=client.tools();self.assertEqual([t['name'] for t in tools],['no_change','inspect_evidence'])
                receipt=client.call(catalog()[1]);self.assertTrue(receipt['simulation']);self.assertFalse(receipt['device_action_executed'])
            rows=json.loads((Path(d)/'mcp-transcript.json').read_text())
            methods=[r['message']['method'] for r in rows if r['direction']=='client']
            self.assertEqual(methods,['initialize','notifications/initialized','tools/list','tools/call'])

    def test_wrong_or_invented_function_arguments_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with MCPClient(catalog(),d) as client:
                for name,args in [('shell',{}),('inspect_evidence',{'target':{'device':'management'},'parameters':{}})]:
                    with self.assertRaises(ValueError):client.request('tools/call',{'name':name,'arguments':args})


class AIHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.launches=[]
        root=Path(cls.temp.name);AuthStore(root/'auth.sqlite3').initialize('sdn','test-password')
        cls.app=Application('hub',root,Path(__file__).resolve().parents[2]/'tests/fixtures/nsot.json',development=True)
        cls.app._ai_workflow=AIWorkflow(root,launcher=lambda job,op:cls.launches.append((job,op)))
        cls.server=create_server(cls.app,'127.0.0.1',0);cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.token=cls.app.auth.login('sdn','test-password','test')[0];cls.csrf=cls.app.auth.session(cls.token)['csrf']

    @classmethod
    def tearDownClass(cls):cls.server.shutdown();cls.server.server_close();cls.temp.cleanup()

    def request(self,path,values=None,auth=True,csrf=True):
        c=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=5)
        headers={'Host':'127.0.0.1'}
        if auth:headers['Cookie']='sdn_session='+self.token
        if csrf:headers['X-CSRF-Token']=self.csrf
        body=urllib.parse.urlencode(values) if values is not None else None
        c.request('POST' if values is not None else 'GET',path,body=body,headers=headers)
        r=c.getresponse();result=(r.status,r.read());c.close();return result

    def test_auth_and_csrf_are_required(self):
        self.assertEqual(self.request('/api/ai/status',auth=False)[0],401)
        self.assertEqual(self.request('/api/ai/settings',{'mode':'auto','auto_selector':'mcp','revision':'1'},csrf=False)[0],403)

    def test_ai_page_and_status_shared_session(self):
        self.assertEqual(self.request('/ai')[0],200)
        status,raw=self.request('/api/ai/status');self.assertEqual(status,200)
        self.assertTrue(json.loads(raw)['simulation_only'])

    def test_cannot_supply_live_execution_or_arbitrary_commands(self):
        self.assertEqual(self.request('/api/ai/select',{'case':'missing_datapath','execution':'live'})[0],400)
        self.assertEqual(self.request('/api/ai/select',{'case':'shell-command'})[0],400)
        self.assertEqual(self.request('/stats/flowentry/add',{})[0],405)

    def test_get_and_assets_never_start_inference(self):
        before=len(self.launches)
        for p in ['/ai','/assets/ai.js','/assets/ai.css','/api/ai/status']:self.assertEqual(self.request(p)[0],200)
        self.assertEqual(len(self.launches),before)

if __name__=='__main__':unittest.main()

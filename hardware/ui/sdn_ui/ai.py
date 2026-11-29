"""Simulation UI facade for the AI workflow; model/MCP workers run in system Python."""
import os
from pathlib import Path
import subprocess

from .ai_store import ActionStore

SCENARIOS=[('admin_disabled_data_port','Disabled data port'),('missing_datapath','Missing OpenFlow connection'),
    ('extra_dns_drop','Unexpected DNS-drop rule'),('contradicted_admin_down_claim','Port is already up'),
    ('stale_admin_down_evidence','Stale port observation'),('expected_unplugged_host_port','Expected unplugged host')]


class AIWorkflow:
    def __init__(self,root,project=None,launcher=None):
        self.store=ActionStore(Path(root)/'ai')
        self.project=Path(project or '/opt/sdn')
        self.launcher=launcher or self.launch

    def launch(self,job,operation):
        folder=self.store.root/'jobs'/job;folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        cmd=['/usr/bin/python3',str(self.project/'analyst/tools/workflow_job.py'),
             '--state',str(self.store.root),'--job',job,'--operation',operation]
        with (folder/(operation+'.log')).open('w') as output:
            output_path=folder/(operation+'.log');output_path.chmod(0o600)
            subprocess.Popen(cmd,stdout=output,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,
                             start_new_session=True,cwd=str(self.project/'analyst'))

    def status(self):
        result=self.store.overview();result['scenarios']=[{'id':k,'name':v} for k,v in SCENARIOS]
        # Detailed source/catalogue remains private; action JSON and receipts are visible.
        for job in result['jobs']:job.pop('catalog',None)
        return result

    def post(self,route,form,actor):
        allowed={'/api/ai/settings':{'mode','auto_selector','revision'},'/api/ai/select':{'case'},
                 '/api/ai/decision':{'id','plan_sha256','decision'}}
        if route not in allowed:raise ValueError('Unknown AI operation')
        if set(form)!=allowed[route] or any(len(v)!=1 for v in form.values()):raise ValueError('Invalid AI request fields')
        values={k:v[0] for k,v in form.items()}
        if route=='/api/ai/settings':
            return self.store.configure(values['mode'],values['auto_selector'],int(values['revision']),actor)
        if route=='/api/ai/select':
            if values['case'] not in dict(SCENARIOS):raise ValueError('Choose a listed scenario')
            job=self.store.start(values['case'],actor)
            try:self.launcher(job['id'],'select')
            except Exception:self.store.fail(job['id'],'Worker could not start');raise
            return {'job_id':job['id'],'status':'selecting','simulation_only':True}
        value=self.store.approve(values['id'],values['plan_sha256'],actor,values['decision'])
        if values['decision']=='approve':
            try:self.launcher(value['id'],'execute')
            except Exception:self.store.fail(value['id'],'Simulation worker could not start');raise
        return {'job_id':value['id'],'status':value['status'],'simulation_only':True}

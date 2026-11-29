"""Persistent simulated action/approval gate. Standard library only; no device clients."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


class Conflict(ValueError): pass


class ActionStore:
    def __init__(self, root):
        self.root=Path(root);self.root.mkdir(mode=0o700,parents=True,exist_ok=True)
        self.path=self.root/'actions.sqlite3'
        fd=os.open(self.path,os.O_CREAT|os.O_WRONLY,0o600);os.close(fd);self.path.chmod(0o600)
        with self.db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT, auto_selector TEXT, revision INTEGER);
            INSERT OR IGNORE INTO settings VALUES(1,'hitl','jev',1);
            CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,status TEXT,created REAL,updated REAL,payload TEXT);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,at REAL,job TEXT,event TEXT,actor TEXT,detail TEXT);
            ''')

    @contextlib.contextmanager
    def db(self):
        db=sqlite3.connect(str(self.path),timeout=10);db.row_factory=sqlite3.Row
        try:
            db.execute('BEGIN IMMEDIATE');yield db;db.commit()
        except Exception:
            db.rollback();raise
        finally:db.close()

    def settings(self):
        with self.db() as db: value=dict(db.execute('SELECT mode,auto_selector,revision FROM settings WHERE id=1').fetchone())
        value.update(effective_selector='jev' if value['mode']=='hitl' else value['auto_selector'],
                     execution='simulation',real_device_actions_enabled=False)
        return value

    def event(self,db,job,event,actor,detail=None):
        db.execute('INSERT INTO events(at,job,event,actor,detail) VALUES(?,?,?,?,?)',
                   (time.time(),job,event,actor,canonical(detail or {})))

    def configure(self,mode,auto_selector,revision,actor):
        if mode not in ['hitl','auto'] or auto_selector not in ['jev','mcp']:
            raise ValueError('Choose HITL/AUTO and Jev/MCP')
        with self.db() as db:
            current=db.execute('SELECT * FROM settings WHERE id=1').fetchone()
            if db.execute("SELECT count(*) FROM jobs WHERE status='simulating'").fetchone()[0]:
                raise Conflict('A simulation is completing; change mode after it finishes')
            if type(revision) is not int or revision!=current['revision']: raise Conflict('Settings changed; refresh first')
            db.execute('UPDATE settings SET mode=?,auto_selector=?,revision=revision+1 WHERE id=1',(mode,auto_selector))
            # Old pending or selecting work never drains into a new mode/selector.
            db.execute("UPDATE jobs SET status='superseded',updated=? WHERE status IN ('selecting','pending_approval','ready_auto','approved')",(time.time(),))
            self.event(db,None,'mode_changed',actor,{'mode':mode,'auto_selector':auto_selector,'previous_revision':revision})
        return self.settings()

    def _row(self,db,job):
        row=db.execute('SELECT * FROM jobs WHERE id=?',(job,)).fetchone()
        if not row: raise KeyError('Unknown proposal')
        value=json.loads(row['payload']);value.update(id=row['id'],status=row['status'],created=row['created'],updated=row['updated'])
        return value

    def start(self,case,actor,request_kind='b3'):
        if request_kind not in ['b2','b3']:raise ValueError('Unsupported request kind')
        now=time.time();job=uuid.uuid4().hex
        with self.db() as db:
            if db.execute("SELECT count(*) FROM jobs WHERE status IN ('selecting','simulating') AND updated>?",(now-120,)).fetchone()[0]:
                raise Conflict('A selection is already running')
            s=dict(db.execute('SELECT mode,auto_selector,revision FROM settings WHERE id=1').fetchone())
            selector='jev' if s['mode']=='hitl' or request_kind=='b2' else s['auto_selector']
            payload={'case':case,'actor':actor,'request_kind':request_kind,'mode':s['mode'],'selector':selector,
                     'settings_revision':s['revision'],'execution':'simulation','device_action_executed':False,
                     'historical_scenario':True}
            db.execute('INSERT INTO jobs VALUES(?,?,?,?,?)',(job,'selecting',now,now,canonical(payload)))
            self.event(db,job,'selection_started',actor,{'case':case,'selector':selector,'mode':s['mode']})
        return self.get(job)

    def get(self,job):
        with self.db() as db:
            value=self._row(db,job)
            if value['status']=='pending_approval' and value.get('expires',0)<time.time():
                db.execute("UPDATE jobs SET status='expired',updated=? WHERE id=?",(time.time(),job));value['status']='expired'
                self.event(db,job,'approval_expired','system')
            return value

    def selected(self,job,plan,catalog,state_sha,model,source,ttl=600):
        # Plans are exact code-owned catalog bundles, never arbitrary commands.
        if canonical(plan) not in [canonical(c) for c in catalog] or plan.get('execution_allowed') is not False or plan.get('executed') is not False:
            raise ValueError('Plan must exactly match a disabled candidate')
        with self.db() as db:
            value=self._row(db,job);s=db.execute('SELECT revision FROM settings WHERE id=1').fetchone()
            if value['status']!='selecting' or value['settings_revision']!=s['revision']:raise Conflict('Selection superseded by a mode change')
            value.update(plan=plan,catalog=catalog,plan_sha256=fingerprint(plan),state_sha256=state_sha,
                         model=model,source=source,expires=time.time()+ttl)
            pending=value['mode']=='hitl' or value['request_kind']=='b2'
            status='pending_approval' if pending else 'ready_auto'
            db.execute('UPDATE jobs SET status=?,updated=?,payload=? WHERE id=?',(status,time.time(),canonical(value),job))
            self.event(db,job,'action_selected','model',{'selector':value['selector'],'candidate_id':plan['candidate_id'],'status':status})
        return self.get(job)

    def approve(self,job,plan_sha,actor,decision):
        with self.db() as db:
            v=self._row(db,job);s=db.execute('SELECT revision FROM settings WHERE id=1').fetchone()
            if v['status']!='pending_approval':raise Conflict('Proposal is no longer awaiting approval')
            if v.get('expires',0)<time.time():raise Conflict('Approval expired')
            if v['settings_revision']!=s['revision'] or plan_sha!=v['plan_sha256']:raise Conflict('Plan changed; refresh first')
            status='approved' if decision=='approve' else 'rejected'
            if decision not in ['approve','reject']:raise ValueError('Choose approve or reject')
            v.update(approved_by=actor if decision=='approve' else None)
            db.execute('UPDATE jobs SET status=?,updated=?,payload=? WHERE id=?',(status,time.time(),canonical(v),job))
            self.event(db,job,status,actor,{'plan_sha256':plan_sha})
        return self.get(job)

    def claim(self,job):
        with self.db() as db:
            v=self._row(db,job);s=db.execute('SELECT revision FROM settings WHERE id=1').fetchone()
            if v['status'] not in ['approved','ready_auto']:raise Conflict('Action is not permitted for simulation')
            if v['settings_revision']!=s['revision']:raise Conflict('Mode changed; select a new action')
            if v['expires']<time.time():raise Conflict('Proposal expired')
            if v['plan_sha256']!=fingerprint(v['plan']) or canonical(v['plan']) not in [canonical(c) for c in v['catalog']]:raise Conflict('Stored plan failed validation')
            if v['selector']=='mcp' and v['mode']!='auto':raise Conflict('HITL only uses Jev')
            if (v['mode']=='hitl' or v['request_kind']=='b2') and not v.get('approved_by'):raise Conflict('Human confirmation is required')
            db.execute("UPDATE jobs SET status='simulating',updated=? WHERE id=?",(time.time(),job))
            self.event(db,job,'simulation_started','system',{'transport':'mcp' if v['selector']=='mcp' else 'local'})
        return self.get(job)

    def finish(self,job,receipt):
        if receipt.get('simulation') is not True or receipt.get('device_action_executed') is not False:raise ValueError('Only simulation receipts are accepted')
        with self.db() as db:
            v=self._row(db,job)
            if v['status']!='simulating':raise Conflict('Action was already handled')
            v['receipt']=receipt
            db.execute("UPDATE jobs SET status='simulated',updated=?,payload=? WHERE id=?",(time.time(),canonical(v),job))
            self.event(db,job,'simulation_completed','system',receipt)
        return self.get(job)

    def fail(self,job,detail):
        with self.db() as db:
            v=self._row(db,job)
            if v['status'] in ['superseded','rejected','expired','simulated']:return
            v['error']=str(detail)[:800]
            db.execute("UPDATE jobs SET status='failed',updated=?,payload=? WHERE id=?",(time.time(),canonical(v),job))
            self.event(db,job,'failed','system',{'detail':v['error']})

    def overview(self):
        with self.db() as db:
            stalled=[r[0] for r in db.execute("SELECT id FROM jobs WHERE status IN ('selecting','simulating','approved','ready_auto') AND updated<?",(time.time()-150,))]
            for job in stalled:
                v=self._row(db,job);v['error']='Worker did not finish within the bounded trial time'
                db.execute("UPDATE jobs SET status='failed',updated=?,payload=? WHERE id=?",(time.time(),canonical(v),job))
                self.event(db,job,'worker_timeout','system')
            ids=[r[0] for r in db.execute('SELECT id FROM jobs ORDER BY created DESC LIMIT 30')]
            events=[dict(r) for r in db.execute('SELECT * FROM events ORDER BY id DESC LIMIT 60')]
        for event in events:event['detail']=json.loads(event['detail'])
        return {'settings':self.settings(),'jobs':[self.get(i) for i in ids],'events':events,
                'simulation_only':True,'device_actions_executed':0}

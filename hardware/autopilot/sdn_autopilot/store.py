"""Persistent control state + proposal/approval queue for the closed loop.

Single source of truth shared by the CLI and the web UI section: the loop mode
(hitl/auto), whether it is enabled, the hard allow-hardware gate, a kill switch,
rate caps, and every proposal with its approval/outcome. Standard library only.
Mirrors the shape of the B2 ai_store so the UI patterns carry over, but is a
separate DB so the existing simulation workflow is untouched.
"""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import time
import uuid

# The shared store must be writable by BOTH the normal CLI/loop processes AND the
# sandboxed sdn-ui service, whose unit has ProtectSystem=strict with
# ReadWritePaths=/var/lib/sdn/ui. So it lives under the UI's writable state dir.
ROOT = Path('/var/lib/sdn/ui/autopilot')
STOP_FILE = ROOT / 'STOP'            # kill switch: present => loop proposes/acts nothing

OPEN_STATES = ('pending_approval', 'approved')
TERMINAL = ('applied', 'failed', 'rejected', 'skipped', 'superseded', 'dry_run', 'gate_only')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


class Conflict(ValueError):
    pass


class Store:
    def __init__(self, root=ROOT):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.root / 'autopilot.sqlite3'
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
        with self.db() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS settings(
                id INTEGER PRIMARY KEY CHECK(id=1),
                enabled INTEGER, mode TEXT, allow_hardware INTEGER,
                max_per_hour INTEGER, cooldown_s INTEGER, revision INTEGER);
            INSERT OR IGNORE INTO settings VALUES(1,0,'hitl',0,12,300,1);
            CREATE TABLE IF NOT EXISTS proposals(
                id TEXT PRIMARY KEY, created REAL, updated REAL, threat TEXT, device TEXT,
                fingerprint TEXT, severity TEXT, detection TEXT, candidate TEXT,
                status TEXT, decided_by TEXT, decided_at REAL, result TEXT);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, at REAL, proposal TEXT, event TEXT, actor TEXT, detail TEXT);
            ''')

    @contextlib.contextmanager
    def db(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.row_factory = sqlite3.Row
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    # ---- settings -------------------------------------------------------- #
    def settings(self):
        with self.db() as db:
            row = dict(db.execute('SELECT * FROM settings WHERE id=1').fetchone())
        row['killed'] = STOP_FILE.exists()
        row['execution'] = 'hardware' if row['allow_hardware'] else 'dry_run_or_gate_only'
        return row

    def configure(self, actor, enabled=None, mode=None, allow_hardware=None,
                  max_per_hour=None, cooldown_s=None, revision=None):
        with self.db() as db:
            cur = dict(db.execute('SELECT * FROM settings WHERE id=1').fetchone())
            if revision is not None and int(revision) != cur['revision']:
                raise Conflict('Settings changed; refresh first')
            new = {
                'enabled': int(cur['enabled'] if enabled is None else bool(enabled)),
                'mode': cur['mode'] if mode is None else mode,
                'allow_hardware': int(cur['allow_hardware'] if allow_hardware is None else bool(allow_hardware)),
                'max_per_hour': cur['max_per_hour'] if max_per_hour is None else int(max_per_hour),
                'cooldown_s': cur['cooldown_s'] if cooldown_s is None else int(cooldown_s),
            }
            if new['mode'] not in ('hitl', 'auto'):
                raise ValueError('mode must be hitl or auto')
            db.execute('UPDATE settings SET enabled=?,mode=?,allow_hardware=?,max_per_hour=?,cooldown_s=?,revision=revision+1 WHERE id=1',
                       (new['enabled'], new['mode'], new['allow_hardware'], new['max_per_hour'], new['cooldown_s']))
            self._event(db, None, 'configure', actor, new)
        return self.settings()

    def kill(self, on=True):
        if on:
            STOP_FILE.write_text(str(time.time()))
            STOP_FILE.chmod(0o600)
        elif STOP_FILE.exists():
            STOP_FILE.unlink()

    # ---- proposals ------------------------------------------------------- #
    def _event(self, db, proposal, event, actor, detail=None):
        db.execute('INSERT INTO events(at,proposal,event,actor,detail) VALUES(?,?,?,?,?)',
                   (time.time(), proposal, event, actor, canonical(detail or {})))

    def recent_fingerprint(self, fingerprint, within_s):
        cutoff = time.time() - within_s
        with self.db() as db:
            row = db.execute(
                'SELECT id FROM proposals WHERE fingerprint=? AND updated>=? ORDER BY updated DESC LIMIT 1',
                (fingerprint, cutoff)).fetchone()
        return row['id'] if row else None

    def applied_last_hour(self):
        cutoff = time.time() - 3600
        with self.db() as db:
            return db.execute("SELECT count(*) FROM proposals WHERE status='applied' AND updated>=?",
                              (cutoff,)).fetchone()[0]

    def create(self, detection, candidate, status, actor='loop'):
        pid = uuid.uuid4().hex
        now = time.time()
        with self.db() as db:
            db.execute('INSERT INTO proposals(id,created,updated,threat,device,fingerprint,severity,detection,candidate,status,decided_by,decided_at,result)'
                       ' VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (pid, now, now, detection['threat'], detection.get('device'),
                        detection.get('fingerprint'), detection.get('severity'),
                        canonical(detection), canonical(candidate) if candidate else None,
                        status, None, None, None))
            self._event(db, pid, 'created', actor, {'status': status, 'threat': detection['threat']})
        return pid

    def decide(self, pid, decision, actor):
        if decision not in ('approve', 'reject'):
            raise ValueError('decision must be approve or reject')
        with self.db() as db:
            row = db.execute('SELECT * FROM proposals WHERE id=?', (pid,)).fetchone()
            if not row:
                raise ValueError('no such proposal')
            if row['status'] != 'pending_approval':
                raise Conflict('proposal is not awaiting approval (status=%s)' % row['status'])
            status = 'approved' if decision == 'approve' else 'rejected'
            db.execute('UPDATE proposals SET status=?,decided_by=?,decided_at=?,updated=? WHERE id=?',
                       (status, actor, time.time(), time.time(), pid))
            self._event(db, pid, decision, actor, {})
        return status

    def finish(self, pid, status, result):
        with self.db() as db:
            db.execute('UPDATE proposals SET status=?,result=?,updated=? WHERE id=?',
                       (status, canonical(result), time.time(), pid))
            self._event(db, pid, 'finished', 'loop', {'status': status})

    def get(self, pid):
        with self.db() as db:
            row = db.execute('SELECT * FROM proposals WHERE id=?', (pid,)).fetchone()
        return self._inflate(row) if row else None

    def list(self, limit=50, status=None):
        q = 'SELECT * FROM proposals'
        args = ()
        if status:
            q += ' WHERE status=?'
            args = (status,)
        q += ' ORDER BY created DESC LIMIT ?'
        args += (limit,)
        with self.db() as db:
            rows = db.execute(q, args).fetchall()
        return [self._inflate(r) for r in rows]

    def approved_pending_apply(self):
        with self.db() as db:
            rows = db.execute("SELECT * FROM proposals WHERE status='approved' ORDER BY created").fetchall()
        return [self._inflate(r) for r in rows]

    @staticmethod
    def _inflate(row):
        d = dict(row)
        for k in ('detection', 'candidate', 'result'):
            if d.get(k):
                try:
                    d[k] = json.loads(d[k])
                except (ValueError, TypeError):
                    pass
        return d

    def overview(self):
        s = self.settings()
        return {'settings': s, 'applied_last_hour': self.applied_last_hour(),
                'proposals': self.list(limit=50)}

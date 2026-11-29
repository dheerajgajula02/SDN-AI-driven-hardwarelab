"""One password hash and revocable sessions shared by the four workspaces."""
import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from pathlib import Path

SESSION_SECONDS = 8 * 60 * 60
ITERATIONS = 310000


class AuthStore:
    def __init__(self, path):
        self.path = Path(path)

    def connect(self):
        db = sqlite3.connect(str(self.path), timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def initialize(self, username, password):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.parent.chmod(0o700)
        if not self.path.exists():
            descriptor = os.open(str(self.path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(descriptor)
        self.path.chmod(0o600)
        salt = secrets.token_hex(24)
        digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), ITERATIONS).hex()
        with self.connect() as db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS account (username TEXT PRIMARY KEY, salt TEXT, digest TEXT);
              CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT, csrf TEXT, expires REAL);
              CREATE TABLE IF NOT EXISTS failures (address TEXT, at REAL);
              CREATE INDEX IF NOT EXISTS failure_address ON failures(address, at);
            ''')
            previous = db.execute('SELECT salt,digest FROM account WHERE username=?', (username,)).fetchone()
            changed = not previous or not hmac.compare_digest(previous['digest'], hashlib.pbkdf2_hmac(
                'sha256', password.encode(), bytes.fromhex(previous['salt']), ITERATIONS).hex())
            if changed:
                db.execute('DELETE FROM account')
                db.execute('DELETE FROM sessions')
                db.execute('INSERT INTO account VALUES (?,?,?)', (username, salt, digest))

    def login(self, username, password, address):
        now = time.time()
        with self.connect() as db:
            db.execute('DELETE FROM failures WHERE at<?', (now - 300,))
            if db.execute('SELECT COUNT(*) FROM failures WHERE address=?', (address,)).fetchone()[0] >= 10:
                return None, 'Too many sign-in attempts. Try again in five minutes.'
            account = db.execute('SELECT * FROM account LIMIT 1').fetchone()
            if not account:
                raise RuntimeError('Authentication has not been initialized')
            digest = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(account['salt']), ITERATIONS).hex()
            valid = hmac.compare_digest(username.encode(), account['username'].encode()) and hmac.compare_digest(digest, account['digest'])
            if not valid:
                db.execute('INSERT INTO failures VALUES (?,?)', (address, now))
                return None, 'The username or password is incorrect.'
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            db.execute('DELETE FROM failures WHERE address=?', (address,))
            db.execute('DELETE FROM sessions WHERE expires<?', (now,))
            db.execute('INSERT INTO sessions VALUES (?,?,?,?)',
                       (self.hash_token(token), username, csrf, now + SESSION_SECONDS))
            return token, None

    @staticmethod
    def hash_token(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def session(self, token):
        if not token or len(token) > 150:
            return None
        with self.connect() as db:
            row = db.execute('SELECT username,csrf,expires FROM sessions WHERE token_hash=? AND expires>?',
                             (self.hash_token(token), time.time())).fetchone()
            return dict(row) if row else None

    def logout(self, token):
        with self.connect() as db:
            db.execute('DELETE FROM sessions WHERE token_hash=?', (self.hash_token(token),))

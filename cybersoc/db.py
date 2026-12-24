import hashlib
import hmac
import secrets
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE,
 password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
 signature TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts(
 ip TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS login_ip_time ON login_attempts(ip,ts);
CREATE TABLE IF NOT EXISTS ingest_keys(
 id INTEGER PRIMARY KEY, label TEXT NOT NULL, signature TEXT UNIQUE NOT NULL,
 created_at TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events(
 id INTEGER PRIMARY KEY, external_id TEXT NOT NULL, source TEXT NOT NULL,
 timestamp TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL,
 ip TEXT, actor TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
 message TEXT NOT NULL DEFAULT '', received_at TEXT NOT NULL,
 UNIQUE(source,external_id));
CREATE INDEX IF NOT EXISTS events_ts ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS events_rule ON events(kind,ip,timestamp);
CREATE TABLE IF NOT EXISTS alerts(
 id INTEGER PRIMARY KEY, rule TEXT NOT NULL, entity TEXT NOT NULL,
 severity TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL,
 event_id INTEGER NOT NULL REFERENCES events(id), created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS alerts_match ON alerts(rule,entity,last_seen);
CREATE TABLE IF NOT EXISTS incidents(
 id INTEGER PRIMARY KEY, title TEXT NOT NULL, description TEXT NOT NULL,
 severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
 alert_id INTEGER REFERENCES alerts(id), owner INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_notes(
 id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id),
 user_id INTEGER NOT NULL REFERENCES users(id), note TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, detail TEXT NOT NULL);
"""

def utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def connect(path):
    c = sqlite3.connect(path, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=10000")
    return c

def init(path):
    c = connect(path)
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        c.commit()
    finally:
        c.close()

def hash_secret(secret):
    return hashlib.sha256(secret.encode()).hexdigest()

def hash_password(password):
    salt = secrets.token_hex(16)
    value = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),600000).hex()
    return f"pbkdf2_sha256$600000${salt}${value}"

def verify_password(password, encoded):
    try:
        _, rounds, salt, expected = encoded.split("$")
        actual = hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt),int(rounds)).hex()
        return hmac.compare_digest(actual,expected)
    except (ValueError, TypeError):
        return False

def audit(c, actor, action, detail):
    c.execute("INSERT INTO audit(timestamp,actor,action,detail) VALUES(?,?,?,?)",
              (utc(),actor,action,detail))

def rows(c, sql, args=()):
    return [dict(r) for r in c.execute(sql,args)]

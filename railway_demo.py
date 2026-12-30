"""Railway portfolio demo with real, privacy-minimized application self-monitoring."""
import os
import re
import threading
import logging
import uuid
from datetime import datetime, timezone, timedelta
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, unquote

from cybersoc.db import init, connect, hash_password, utc, audit
from cybersoc.server import create_handler, MAX_BODY
from cybersoc.rules import ingest, open_alert, SENSITIVE

DB = Path(os.environ.get("DEMO_DB_PATH", "/tmp/cybersoc-demo.db"))
LIVE_SOURCE = "cybersoc-live"
MONITOR_VERSION = "self-monitor-v1"
LOG = logging.getLogger("cybersoc.self_monitor")


def observe(kind, target, message, *, severity="info", throttle=False, rule=None):
    """Record only fixed server-generated metadata, outside the request transaction.
    Never capture credentials, session IDs, client IP headers, query strings or bodies.
    """
    c = None
    try:
        c = connect(DB)
        c.execute("BEGIN IMMEDIATE")
        now = utc()
        if throttle:
            cutoff = (datetime.now(timezone.utc)-timedelta(seconds=10)).isoformat(timespec="seconds")
            if c.execute("""SELECT 1 FROM events WHERE source=? AND kind=? AND target=?
                          AND timestamp>=? LIMIT 1""", (LIVE_SOURCE,kind,target,cutoff)).fetchone():
                c.rollback()
                return
        eid = uuid.uuid4().hex
        ingest(c,[{"external_id":eid,"source":LIVE_SOURCE,"timestamp":now,"kind":kind,
                   "severity":severity,"target":target,"message":message}])
        event = dict(c.execute("SELECT * FROM events WHERE source=? AND external_id=?",
                               (LIVE_SOURCE,eid)).fetchone())
        if kind == "auth_failure":
            cutoff = (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat(timespec="seconds")
            stats = c.execute("""SELECT count(*) n,min(timestamp) first FROM events
                WHERE source=? AND kind='auth_failure' AND timestamp>=?""",
                (LIVE_SOURCE,cutoff)).fetchone()
            if stats["n"] >= 3:
                open_alert(c,event,"self_auth_burst",LIVE_SOURCE,"high",
                           "Live: repeated sign-in failures (service-wide)",stats["n"],stats["first"])
        elif rule:
            code,level,title = rule
            cutoff = (datetime.now(timezone.utc)-timedelta(minutes=5)).isoformat(timespec="seconds")
            stats = c.execute("""SELECT count(*) n,min(timestamp) first FROM events
                WHERE source=? AND kind=? AND target=? AND timestamp>=?""",
                (LIVE_SOURCE,kind,target,cutoff)).fetchone()
            open_alert(c,event,code,LIVE_SOURCE+":"+target,level,title,stats["n"],stats["first"])
        c.commit()
    except Exception:
        if c is not None:
            c.rollback()
        LOG.exception("Self-monitoring write failed")
    finally:
        if c is not None:
            c.close()


def monitor_summary(c):
    since = (datetime.now(timezone.utc)-timedelta(hours=24)).isoformat(timespec="seconds")
    counts = {r["kind"]:r["n"] for r in c.execute(
        "SELECT kind,count(*) n FROM events WHERE source=? AND timestamp>=? GROUP BY kind",
        (LIVE_SOURCE,since))}
    latest = c.execute("SELECT max(timestamp) FROM events WHERE source=?",(LIVE_SOURCE,)).fetchone()[0]
    return {"version":MONITOR_VERSION,"source":LIVE_SOURCE,"events_24h":sum(counts.values()),
            "signins":counts.get("auth_success",0),"failed_signins":counts.get("auth_failure",0),
            "denials":counts.get("policy_violation",0),"latest":latest}



def initialize():
    password = os.environ.get("DEMO_ADMIN_PASSWORD", "")
    if not 20 <= len(password) <= 128:
        raise SystemExit("Set DEMO_ADMIN_PASSWORD to a unique random 20–128 character password.")
    DB.parent.mkdir(parents=True, exist_ok=True)
    init(DB)
    c = connect(DB)
    try:
        c.execute("BEGIN IMMEDIATE")
        if not c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",
                      ("admin", hash_password(password), "admin", utc()))
            audit(c, "admin", "initialize", "Portfolio demo initialized")
        c.commit()
    finally:
        c.close()


class BoundedServer(ThreadingHTTPServer):
    # Limit concurrent requests and bound slow client I/O.
    daemon_threads = True
    request_queue_size = 32
    slots = threading.BoundedSemaphore(12)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


def handler_for(domain):
    base = create_handler(DB)

    class RailwayHandler(base):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)
            self.observe_request = False

        def dispatch(self,c,path,query,method):
            result,headers = super().dispatch(c,path,query,method)
            if path == "/api/overview" and method == "GET":
                result["self_monitor"] = monitor_summary(c)
            return result,headers

        def observe_response(self,status):
            if not self.observe_request:
                return
            path = urlsplit(self.path).path
            method = self.command
            if path == "/api/login" and method == "POST":
                if status == 200:
                    observe("auth_success","sign-in","Live: successful sign-in")
                    return
                if status == 401:
                    observe("auth_failure","sign-in","Live: rejected sign-in",severity="medium")
                    return
                if status == 429:
                    observe("policy_violation","sign-in limit","Live: sign-in rate limit enforced",
                            severity="high",throttle=True,
                            rule=("self_rate_limit","high","Live: sign-in rate limit reached"))
                    return
            # Never record normal unauthenticated session probes on /api/me.
            if path.startswith("/api/") and path != "/api/me" and status in (401,403):
                # Fixed label; no user-provided URL paths, actor or query string.
                observe("policy_violation","protected API","Live: protected request denied",
                        severity="medium",throttle=True,
                        rule=("self_access_denied","medium","Live: access to protected API denied"))
                return
            if status == 404 and SENSITIVE.search(unquote(path)):
                observe("web_request","protected file path","Live: request to a sensitive web path",
                        severity="medium",throttle=True,
                        rule=("self_sensitive_path","medium","Live: sensitive path requested"))
                return
            if method == "POST" and status == 200:
                actions = {"/api/logout":("sign-out","Live: session ended"),
                           "/api/users":("user administration","Live: administrator created a user"),
                           "/api/keys":("ingestion key administration","Live: administrator created an ingestion key")}
                detail = actions.get(path)
                if re.fullmatch(r"/api/keys/\d+/revoke",path):
                    detail = ("ingestion key administration","Live: administrator revoked an ingestion key")
                if detail:
                    observe("system_event",detail[0],detail[1])

        def send(self, status, body, content_type="application/json; charset=utf-8", extra=None):
            try:
                self.observe_response(status)
            except Exception:
                LOG.exception("Self-monitoring response hook failed")
            extra = dict(extra or {})
            extra["Strict-Transport-Security"] = "max-age=86400"
            if "Set-Cookie" in extra:
                extra["Set-Cookie"] += "; Secure"
            super().send(status, body, content_type, extra)

        def local_host(self):
            if not domain:
                self.send(503, {"error": "Generate a Railway public domain and redeploy."})
                return False
            if self.headers.get_all("Host") != [domain]:
                self.send(403, {"error": "Invalid host"})
                return False
            if self.headers.get("X-Forwarded-Proto", "") != "https":
                self.send(403, {"error": "HTTPS required"})
                return False
            self.observe_request = True
            origins = self.headers.get_all("Origin") or []
            if origins and origins != ["https://" + domain]:
                self.send(403, {"error": "Invalid origin"})
                return False
            if self.command == "POST" and origins != ["https://" + domain]:
                self.send(403, {"error": "Browser origin required"})
                return False
            if self.headers.get("Transfer-Encoding") is not None:
                self.send(400, {"error": "Unsupported body encoding"})
                return False
            lengths = self.headers.get_all("Content-Length") or []
            if self.command == "POST":
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                    self.send(400, {"error": "Content-Length required"})
                    return False
                if not 0 < int(lengths[0]) <= MAX_BODY:
                    self.send(413, {"error": "Invalid request body size"})
                    return False
            elif lengths and lengths != ["0"]:
                self.send(400, {"error": "Unexpected body"})
                return False
            return True

        def login(self, c, data):
            # A shared rate-limit bucket avoids trusting supplied proxy IP headers.
            # This private, single-user demo can safely share the limit.
            self.client_address = ("railway-demo", 0)
            return super().login(c, data)

        def do_GET(self):
            if self.path == "/healthz":
                return self.send(200, {"ok": True, "self_monitor": MONITOR_VERSION})
            return super().do_GET()

        def do_POST(self):
            # External collector ingest is intentionally unavailable on this demo.
            if urlsplit(self.path).path == "/api/ingest":
                if not self.local_host():
                    return
                return self.send(403, {"error": "External ingestion disabled in demo mode"})
            return super().do_POST()

    return RailwayHandler


def main():
    initialize()
    domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "").strip().lower()
    if domain and not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.up\.railway\.app", domain):
        raise SystemExit("Use a Railway-generated public domain for this demo.")
    port = int(os.environ.get("PORT", "8080"))
    observe("system_event","service lifecycle","Live: self-monitoring service started")
    print("Portfolio demo started; application self-monitoring active.", flush=True)
    with BoundedServer(("0.0.0.0", port), handler_for(domain)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()

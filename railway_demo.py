"""Opt-in Railway portfolio demo; never use real security records or evidence."""
import os
import re
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from cybersoc.db import init, connect, hash_password, utc, audit
from cybersoc.server import create_handler, MAX_BODY

DB = Path(os.environ.get("DEMO_DB_PATH", "/tmp/cybersoc-demo.db"))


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

        def send(self, status, body, content_type="application/json; charset=utf-8", extra=None):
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
                return self.send(200, {"ok": True})
            return super().do_GET()

        def do_POST(self):
            # External collector ingest is intentionally unavailable on this demo.
            if urlsplit(self.path).path == "/api/ingest":
                return self.send(403, {"error": "External ingestion disabled in demo mode"})
            return super().do_POST()

    return RailwayHandler


def main():
    initialize()
    domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "").strip().lower()
    if domain and not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.up\.railway\.app", domain):
        raise SystemExit("Use a Railway-generated public domain for this demo.")
    port = int(os.environ.get("PORT", "8080"))
    print("Portfolio demo started; synthetic data only.", flush=True)
    with BoundedServer(("0.0.0.0", port), handler_for(domain)) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()

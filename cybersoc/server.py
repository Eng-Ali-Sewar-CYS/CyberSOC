"""Local HTTP application. See the deployment limitations in README."""
import json
import logging
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from .db import connect, utc, hash_password, verify_password, hash_secret, audit, rows
from .rules import SEVERITIES, KINDS, ingest, demo_events

STATIC = Path(__file__).parent / "static"
MAX_BODY = 256 * 1024
SESSION_SECONDS = 8 * 3600
DUMMY_HASH = hash_password(secrets.token_urlsafe(24))
USERNAME = re.compile(r"^[a-zA-Z0-9_.-]{3,40}$")
log = logging.getLogger("cybersoc")

class APIError(Exception):
    def __init__(self,status,message):
        self.status,self.message=status,message

def require(value,message,status=400):
    if not value:
        raise APIError(status,message)

def text(value,label,maximum,minimum=1):
    require(isinstance(value,str) and minimum<=len(value.strip())<=maximum,f"Invalid {label}")
    return value.strip()

def password_value(value):
    require(isinstance(value,str) and 12<=len(value)<=128,"Password must be 12–128 characters")
    return value

def user_list(c):
    return rows(c,"SELECT id,username,role,created_at FROM users ORDER BY username")

def dashboard(c):
    start=(datetime.now(timezone.utc)-timedelta(hours=24)).isoformat(timespec="seconds")
    week=(datetime.now(timezone.utc)-timedelta(days=6)).date().isoformat()
    count=lambda sql,args=(): c.execute(sql,args).fetchone()[0]
    return {
        "events_24h":count("SELECT COUNT(*) FROM events WHERE timestamp>=?",(start,)),
        "open_alerts":count("SELECT COUNT(*) FROM alerts WHERE status!='closed'"),
        "critical_alerts":count("SELECT COUNT(*) FROM alerts WHERE severity='critical' AND status!='closed'"),
        "active_incidents":count("SELECT COUNT(*) FROM incidents WHERE status!='resolved'"),
        "sources":count("SELECT COUNT(DISTINCT source) FROM events WHERE timestamp>=?",(start,)),
        "severity":rows(c,"SELECT severity,COUNT(*) AS total FROM alerts WHERE status!='closed' GROUP BY severity"),
        "trend":rows(c,"SELECT substr(timestamp,1,10) AS day,COUNT(*) AS total FROM events WHERE timestamp>=? GROUP BY day ORDER BY day",(week,)),
        "recent_alerts":rows(c,"SELECT * FROM alerts ORDER BY last_seen DESC,id DESC LIMIT 6"),
    }

def create_handler(db_path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberSOC"
        sys_version = ""

        def log_message(self,fmt,*args):
            pass

        def send(self,status,body,content_type="application/json; charset=utf-8",extra=None):
            if isinstance(body,dict) or isinstance(body,list):
                body=json.dumps(body,ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
            for k,v in (extra or {}).items():
                self.send_header(k,v)
            self.end_headers()
            self.wfile.write(body)

        def body(self):
            require(self.headers.get_content_type()=="application/json","JSON content type required",415)
            try:
                length=int(self.headers.get("Content-Length","0"))
            except ValueError:
                raise APIError(400,"Invalid Content-Length")
            require(0<length<=MAX_BODY,"Invalid request body size",413)
            try:
                data=json.loads(self.rfile.read(length))
            except (ValueError,UnicodeError):
                raise APIError(400,"Invalid JSON")
            require(isinstance(data,dict),"JSON object required")
            return data

        def session(self,c):
            try:
                jar=cookies.SimpleCookie()
                jar.load(self.headers.get("Cookie",""))
                session=jar["cybersoc_session"].value
            except (KeyError,cookies.CookieError):
                return None
            return c.execute("""SELECT u.id,u.username,u.role,s.csrf,s.signature
                FROM sessions s JOIN users u ON s.user_id=u.id
                WHERE s.signature=? AND s.expires>?""",(hash_secret(session),int(time.time()))).fetchone()

        def login(self,c,data):
            username=text(data.get("username"),"username",40)
            pw=data.get("password")
            require(isinstance(pw,str) and len(pw)<=128,"Invalid credentials",401)
            now=int(time.time())
            ip=self.client_address[0]
            c.execute("DELETE FROM login_attempts WHERE ts<?",(now-86400,))
            n=c.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND ts>?",(ip,now-600)).fetchone()[0]
            require(n<5,"Too many attempts. Try again later.",429)
            u=c.execute("SELECT * FROM users WHERE username=?",(username,)).fetchone()
            valid=verify_password(pw,u["password"] if u else DUMMY_HASH)
            if not u or not valid:
                c.execute("INSERT INTO login_attempts(ip,ts) VALUES(?,?)",(ip,now))
                audit(c,"anonymous","login_failed","Failed sign-in attempt")
                c.commit()
                raise APIError(401,"Invalid credentials")
            c.execute("DELETE FROM login_attempts WHERE ip=?",(ip,))
            c.execute("DELETE FROM sessions WHERE expires<=?",(now,))
            token=secrets.token_urlsafe(32)
            csrf=secrets.token_urlsafe(24)
            c.execute("INSERT INTO sessions(signature,user_id,csrf,expires) VALUES(?,?,?,?)",
                      (hash_secret(token),u["id"],csrf,now+SESSION_SECONDS))
            audit(c,u["username"],"login","Session created")
            return {"username":u["username"],"role":u["role"],"csrf":csrf}, {
                "Set-Cookie":f"cybersoc_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}"}

        def dispatch(self,c,path,query,method):
            if path=="/api/login" and method=="POST":
                return self.login(c,self.body())
            if path=="/api/ingest" and method=="POST":
                auth=self.headers.get("Authorization","")
                require(auth.startswith("Bearer "),"Ingest key required",401)
                token=auth[7:]
                require(len(token)<=128,"Invalid ingest key",401)
                key=c.execute("SELECT id,label FROM ingest_keys WHERE signature=? AND revoked=0",
                              (hash_secret(token),)).fetchone()
                require(key,"Invalid ingest key",401)
                result=ingest(c,self.body().get("events"))
                audit(c,"ingest:"+key["label"],"ingest",f"{result['inserted']} events, {result['duplicates']} duplicates")
                return result,{}
            u=self.session(c)
            require(u,"Sign-in required",401)
            if method=="POST":
                require(secrets.compare_digest(self.headers.get("X-CSRF-Token",""),u["csrf"]),
                        "Invalid CSRF token",403)
            if path=="/api/me" and method=="GET":
                return {k:u[k] for k in ("username","role","csrf")},{}
            if path=="/api/logout" and method=="POST":
                c.execute("DELETE FROM sessions WHERE signature=?",(u["signature"],))
                audit(c,u["username"],"logout","Session ended")
                return {"ok":True},{"Set-Cookie":"cybersoc_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"}
            if path=="/api/overview" and method=="GET":
                return dashboard(c),{}
            if path=="/api/events" and method=="GET":
                clauses,values=[],[]
                for field,allowed in (("severity",SEVERITIES),("kind",KINDS)):
                    val=query.get(field,[""])[0]
                    if val:
                        require(val in allowed,f"Invalid {field}")
                        clauses.append(field+"=?"); values.append(val)
                q=query.get("q",[""])[0][:120]
                if q:
                    clauses.append("(source LIKE ? OR message LIKE ? OR ip LIKE ? OR target LIKE ?)")
                    values.extend(["%"+q+"%"]*4)
                sql="SELECT * FROM events"+(" WHERE "+" AND ".join(clauses) if clauses else "")+" ORDER BY timestamp DESC,id DESC LIMIT 200"
                return rows(c,sql,values),{}
            if path=="/api/alerts" and method=="GET":
                status=query.get("status",[""])[0]
                if status:
                    require(status in ("open","acknowledged","closed"),"Invalid alert status")
                return rows(c,"SELECT * FROM alerts"+(" WHERE status=?" if status else "")+" ORDER BY last_seen DESC,id DESC LIMIT 200",(status,) if status else ()),{}
            if path=="/api/incidents" and method=="GET":
                return rows(c,"""SELECT i.*,u.username AS owner_name FROM incidents i
                      JOIN users u ON u.id=i.owner ORDER BY i.updated_at DESC LIMIT 200"""),{}
            match=re.fullmatch(r"/api/incidents/(\d+)",path)
            if match and method=="GET":
                iid=int(match.group(1))
                incident=c.execute("SELECT * FROM incidents WHERE id=?",(iid,)).fetchone()
                require(incident,"Incident not found",404)
                return {"incident":dict(incident),"notes":rows(c,
                    """SELECT n.*,u.username FROM incident_notes n JOIN users u ON u.id=n.user_id
                    WHERE incident_id=? ORDER BY n.id DESC""",(iid,))},{}
            if path=="/api/audit" and method=="GET":
                require(u["role"]=="admin","Admin required",403)
                return rows(c,"SELECT * FROM audit ORDER BY id DESC LIMIT 300"),{}
            if path=="/api/users" and method=="GET":
                require(u["role"]=="admin","Admin required",403)
                return user_list(c),{}
            if path=="/api/keys" and method=="GET":
                require(u["role"]=="admin","Admin required",403)
                return rows(c,"SELECT id,label,created_at,revoked FROM ingest_keys ORDER BY id DESC"),{}
            if method!="POST":
                raise APIError(404,"Not found")
            require(u["role"] in ("admin","analyst"),"Analyst or admin required",403)
            data=self.body()
            if path=="/api/demo":
                result=ingest(c,demo_events())
                audit(c,u["username"],"demo_ingest","Synthetic events added")
                return result,{}
            match=re.fullmatch(r"/api/alerts/(\d+)/status",path)
            if match:
                aid=int(match.group(1))
                status=data.get("status")
                require(status in ("open","acknowledged","closed"),"Invalid status")
                require(c.execute("UPDATE alerts SET status=? WHERE id=?",(status,aid)).rowcount,"Alert not found",404)
                audit(c,u["username"],"alert_status",f"Alert {aid} → {status}")
                return {"ok":True},{}
            if path=="/api/incidents":
                title=text(data.get("title"),"title",180)
                desc=text(data.get("description",""),"description",3000,0)
                severity=data.get("severity")
                require(severity in SEVERITIES,"Invalid severity")
                aid=data.get("alert_id")
                if aid is not None:
                    require(type(aid) is int and c.execute("SELECT id FROM alerts WHERE id=?",(aid,)).fetchone(),"Alert not found",404)
                now=utc()
                iid=c.execute("""INSERT INTO incidents(title,description,severity,alert_id,owner,created_at,updated_at)
                        VALUES(?,?,?,?,?,?,?)""",(title,desc,severity,aid,u["id"],now,now)).lastrowid
                audit(c,u["username"],"incident_create",f"Incident {iid}")
                return {"id":iid},{}
            match=re.fullmatch(r"/api/incidents/(\d+)/(status|notes)",path)
            if match:
                iid=int(match.group(1))
                require(c.execute("SELECT id FROM incidents WHERE id=?",(iid,)).fetchone(),"Incident not found",404)
                if match.group(2)=="status":
                    status=data.get("status")
                    require(status in ("open","investigating","resolved"),"Invalid status")
                    c.execute("UPDATE incidents SET status=?,updated_at=? WHERE id=?",(status,utc(),iid))
                    audit(c,u["username"],"incident_status",f"Incident {iid} → {status}")
                else:
                    note=text(data.get("note"),"note",2000)
                    c.execute("INSERT INTO incident_notes(incident_id,user_id,note,created_at) VALUES(?,?,?,?)",
                              (iid,u["id"],note,utc()))
                    c.execute("UPDATE incidents SET updated_at=? WHERE id=?",(utc(),iid))
                    audit(c,u["username"],"incident_note",f"Incident {iid}")
                return {"ok":True},{}
            require(u["role"]=="admin","Admin required",403)
            if path=="/api/users":
                username=text(data.get("username"),"username",40)
                require(USERNAME.fullmatch(username),"Use 3–40 letters, digits, . _ -")
                role=data.get("role")
                require(role in ("admin","analyst","viewer"),"Invalid role")
                pw=password_value(data.get("password"))
                c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",
                          (username,hash_password(pw),role,utc()))
                audit(c,u["username"],"user_create",f"Created {username} as {role}")
                return {"ok":True},{}
            if path=="/api/keys":
                label=text(data.get("label"),"label",80)
                token=secrets.token_urlsafe(32)
                key=c.execute("INSERT INTO ingest_keys(label,signature,created_at) VALUES(?,?,?)",
                              (label,hash_secret(token),utc())).lastrowid
                audit(c,u["username"],"ingest_key_create",f"Key {key}")
                return {"id":key,"token":token},{}
            match=re.fullmatch(r"/api/keys/(\d+)/revoke",path)
            if match:
                kid=int(match.group(1))
                require(c.execute("UPDATE ingest_keys SET revoked=1 WHERE id=?",(kid,)).rowcount,"Key not found",404)
                audit(c,u["username"],"ingest_key_revoke",f"Key {kid}")
                return {"ok":True},{}
            raise APIError(404,"Not found")

        def handle_api(self,method):
            parts=urlsplit(self.path)
            c=connect(db_path)
            try:
                # Serialize writes, including rule evaluation, to avoid inconsistent counts.
                if method=="POST":
                    c.execute("BEGIN IMMEDIATE")
                result,headers=self.dispatch(c,parts.path,parse_qs(parts.query),method)
                c.commit()
                self.send(200,result,extra=headers)
            except APIError as err:
                c.rollback()
                self.send(err.status,{"error":err.message})
            except ValueError as err:
                c.rollback()
                self.send(400,{"error":str(err)})
            except sqlite3.IntegrityError:
                c.rollback()
                self.send(409,{"error":"Record already exists or conflicts"})
            except Exception:
                c.rollback()
                log.exception("Request failed")
                self.send(500,{"error":"Internal server error"})
            finally:
                c.close()

        def local_host(self):
            # Prevent DNS rebinding against the loopback-only workspace.
            allowed = ("127.0.0.1", f"127.0.0.1:{self.server.server_port}")
            if self.headers.get("Host", "") not in allowed:
                self.send(403, {"error": "Use the loopback address 127.0.0.1"})
                return False
            origin = self.headers.get("Origin")
            if origin and origin != f"http://127.0.0.1:{self.server.server_port}":
                self.send(403, {"error": "Invalid origin"})
                return False
            return True

        def do_GET(self):
            if not self.local_host():
                return
            path=urlsplit(self.path).path
            if path.startswith("/api/"):
                return self.handle_api("GET")
            files={"/":("index.html","text/html; charset=utf-8"),
                   "/style.css":("style.css","text/css; charset=utf-8"),
                   "/app.js":("app.js","text/javascript; charset=utf-8")}
            if path not in files:
                return self.send(404,{"error":"Not found"})
            name,media=files[path]
            self.send(200,(STATIC/name).read_bytes(),media)

        def do_POST(self):
            if not self.local_host():
                return
            if not urlsplit(self.path).path.startswith("/api/"):
                return self.send(404,{"error":"Not found"})
            return self.handle_api("POST")
    return Handler

def make_server(path,port):
    return ThreadingHTTPServer(("127.0.0.1",port),create_handler(path))

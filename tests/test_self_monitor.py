import http.client, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

class SelfMonitorTest(unittest.TestCase):
    def test_live_monitor(self):
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as s:
                s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
            d="cybersoc-test.up.railway.app"
            password="LocalOnlyRandomTest_12345678"
            env={**os.environ,"DEMO_ADMIN_PASSWORD":password,"DEMO_DB_PATH":str(Path(tmp)/"test.db"),"PORT":str(port),"RAILWAY_PUBLIC_DOMAIN":d}
            p=subprocess.Popen([sys.executable,"railway_demo.py"],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                def req(path,method="GET",data=None,headers=None):
                    c=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
                    try:
                        h={"Host":d,"X-Forwarded-Proto":"https",**(headers or {})}
                        if data is not None:h.update({"Content-Type":"application/json"})
                        c.request(method,path,None if data is None else json.dumps(data),headers=h)
                        r=c.getresponse(); raw=r.read()
                        return r.status,dict(r.getheaders()),json.loads(raw) if "application/json" in r.getheader("Content-Type","") else raw
                    finally:c.close()
                for i in range(80):
                    try:
                        result=req("/healthz")
                        assert result[2]["self_monitor"]=="self-monitor-v1";break
                    except OSError:time.sleep(.1)
                else:raise RuntimeError("health failed")
                assert req("/")[0]==200
                assert req("/app.js")[0]==200
                assert req("/api/me")[0]==401
                assert req("/api/alerts")[0]==401
                assert req("/api/alerts")[0]==401
                assert req("/.env?secret=query_should_not_be_saved")[0]==404
                origin={"Origin":"https://"+d}
                for i in range(3):
                    assert req("/api/login","POST",{"username":"bad-user","password":"wrong-secret-do-not-store"},origin)[0]==401
                status,h,b=req("/api/login","POST",{"username":"admin","password":password},origin)
                assert status==200 and "Secure" in h["Set-Cookie"]
                auth={**origin,"Cookie":h["Set-Cookie"].split(";",1)[0],"X-CSRF-Token":b["csrf"]}
                status,_,b=req("/api/overview",headers=auth)
                assert status==200
                m=b["self_monitor"];print("Live counters:",m)
                assert m["events_24h"]==7, m
                assert m["signins"]==1 and m["failed_signins"]==3 and m["denials"]==1,m
                assert b["open_alerts"]==3,b
                status,_,events=req("/api/events?q=cybersoc-live",headers=auth)
                assert all(e["source"]=="cybersoc-live" for e in events)
                serialized=json.dumps(events)
                for secret in (password,"wrong-secret-do-not-store","bad-user","query_should_not_be_saved"):
                    assert secret not in serialized
                _,_,alerts=req("/api/alerts",headers=auth)
                assert {a["rule"] for a in alerts}=={"self_auth_burst","self_access_denied","self_sensitive_path"}
                assert req("/api/demo","POST",{},auth)[0]==200
                _,_,b=req("/api/overview",headers=auth)
                assert b["self_monitor"]["events_24h"]==7 and b["events_24h"]==19,b
                assert req("/api/logout","POST",{},auth)[0]==200
                assert req("/api/me",headers=auth)[0]==401
                print("PASS: real monitoring, alerts, data separation, privacy, CSRF and session handling.")
            finally:
                p.terminate()
                stdout, stderr = p.communicate(timeout=10)
                print(stdout.decode())
                err=stderr.decode()
                if err:print(err)

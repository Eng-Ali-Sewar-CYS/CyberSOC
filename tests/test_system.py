import http.client
import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from cybersoc.db import init,connect,hash_password,verify_password,utc
from cybersoc.rules import ingest,normalize
from cybersoc.server import make_server
from cybersoc.collector import parse_line

class ModelTests(unittest.TestCase):
    def test_password(self):
        p=hash_password("test-only-password")
        self.assertTrue(verify_password("test-only-password",p))
        self.assertFalse(verify_password("wrong",p))
        self.assertNotIn("test-only-password",p)
    def test_timezone(self):
        with self.assertRaises(ValueError):
            normalize({"timestamp":"2026-01-01T00:00:00","kind":"web_request","severity":"info"})
    def test_collector(self):
        s='203.0.113.20 - - [25/Dec/2025:00:01:00 +0000] "GET /.env?token=test HTTP/1.1" 403 0'
        item=parse_line(s,"test",2025,"http")
        self.assertEqual(item["target"],"/.env")
        self.assertEqual(item["kind"],"web_request")
        self.assertEqual(parse_line(s,"test",2025,"http")["external_id"],item["external_id"])
    def test_rules_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"test.db"
            init(path)
            c=connect(path)
            try:
                t=datetime.now(timezone.utc)-timedelta(minutes=3)
                data=[{"external_id":str(i),"source":"unit-test","kind":"auth_failure","severity":"medium",
                       "timestamp":(t+timedelta(seconds=i*15)).isoformat(),"ip":"192.0.2.10"} for i in range(6)]
                r=ingest(c,data)
                self.assertEqual(r,{"inserted":6,"duplicates":0,"new_alerts":1})
                self.assertEqual(ingest(c,data)["duplicates"],6)
                self.assertEqual(c.execute("SELECT count FROM alerts").fetchone()[0],6)
            finally:c.close()

class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.path=Path(cls.temp.name)/"integration.db"
        init(cls.path)
        c=connect(cls.path)
        for user,role in [("admin","admin"),("reader","viewer"),("analyst","analyst")]:
            c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",
                      (user,hash_password("test-only-password"),role,utc()))
        c.commit();c.close()
        cls.server=make_server(cls.path,0)
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join();cls.temp.cleanup()

    def request(self,method,path,body=None,headers=None):
        h=dict(headers or {})
        if body is not None:
            h["Content-Type"]="application/json"
            body=json.dumps(body)
        conn=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            conn.request(method,path,body,h)
            response=conn.getresponse()
            raw=response.read()
            data=json.loads(raw) if response.getheader("Content-Type","").startswith("application/json") else raw
            return response.status,data,dict(response.getheaders())
        finally:conn.close()

    def login(self,name="admin"):
        status,data,headers=self.request("POST","/api/login",{"username":name,"password":"test-only-password"})
        self.assertEqual(status,200)
        return {"Cookie":headers["Set-Cookie"].split(";",1)[0],"X-CSRF-Token":data["csrf"]}

    def test_authenticated_workflow(self):
        h=self.login()
        self.assertEqual(self.request("GET","/api/overview",headers=h)[0],200)
        self.assertEqual(self.request("POST","/api/demo",{},h)[0],200)
        status,alerts,_=self.request("GET","/api/alerts",headers=h)
        self.assertEqual(status,200);self.assertGreaterEqual(len(alerts),4)
        alert=alerts[0]["id"]
        self.assertEqual(self.request("POST",f"/api/alerts/{alert}/status",{"status":"acknowledged"},h)[0],200)
        status,data,_=self.request("POST","/api/incidents",{"title":"Review detection","description":"test","severity":"high","alert_id":alert},h)
        self.assertEqual(status,200);iid=data["id"]
        self.assertEqual(self.request("POST",f"/api/incidents/{iid}/notes",{"note":"Reviewed sample evidence"},h)[0],200)
        self.assertEqual(self.request("POST",f"/api/incidents/{iid}/status",{"status":"resolved"},h)[0],200)
        _,detail,_=self.request("GET",f"/api/incidents/{iid}",headers=h)
        self.assertEqual(detail["incident"]["status"],"resolved");self.assertEqual(len(detail["notes"]),1)

    def test_ingest_key_lifecycle(self):
        h=self.login()
        status,key,_=self.request("POST","/api/keys",{"label":"test collector"},h)
        self.assertEqual(status,200)
        auth={"Authorization":"Bearer "+key["token"]}
        event={"external_id":"ingest-test-1","source":"integration","timestamp":utc(),"kind":"system_event"}
        status,result,_=self.request("POST","/api/ingest",{"events":[event]},auth)
        self.assertEqual(status,200);self.assertEqual(result["inserted"],1)
        self.assertEqual(self.request("POST","/api/ingest",{"events":[event]},auth)[1]["duplicates"],1)
        self.assertEqual(self.request("GET","/api/keys",headers=auth)[0],401)
        self.assertEqual(self.request("POST",f"/api/keys/{key['id']}/revoke",{},h)[0],200)
        self.assertEqual(self.request("POST","/api/ingest",{"events":[event]},auth)[0],401)

    def test_access_and_csrf(self):
        self.assertEqual(self.request("GET","/api/events")[0],401)
        h=self.login("reader")
        self.assertEqual(self.request("GET","/api/events",headers=h)[0],200)
        self.assertEqual(self.request("POST","/api/demo",{},h)[0],403)
        self.assertEqual(self.request("GET","/api/audit",headers=h)[0],403)
        h=self.login("analyst")
        self.assertEqual(self.request("POST","/api/demo",{},{"Cookie":h["Cookie"]})[0],403)
        self.assertEqual(self.request("POST","/api/users",{"username":"other"},h)[0],403)
        self.assertEqual(self.request("POST","/api/logout",{},h)[0],200)
        self.assertEqual(self.request("GET","/api/me",headers=h)[0],401)

    def test_transaction_validation(self):
        h=self.login()
        _,key,_=self.request("POST","/api/keys",{"label":"validate"},h)
        event={"external_id":"validate-1","source":"validate","kind":"system_event","timestamp":utc()}
        invalid=dict(event,external_id="validate-2",ip="wrong")
        auth={"Authorization":"Bearer "+key["token"]}
        self.assertEqual(self.request("POST","/api/ingest",{"events":[event,invalid]},auth)[0],400)
        self.assertEqual(self.request("POST","/api/ingest",{"events":[event]},auth)[1]["inserted"],1)

    def test_loopback_host_and_origin(self):
        self.assertEqual(self.request("GET","/",headers={"Host":"example.org"})[0],403)
        self.assertEqual(self.request("POST","/api/login",{},{"Origin":"http://example.org"})[0],403)

    def test_static_security_headers(self):
        code,body,headers=self.request("GET","/")
        self.assertEqual(code,200);self.assertIn(b"CyberSOC",body)
        self.assertIn("Content-Security-Policy",headers)
        self.assertEqual(headers["X-Frame-Options"],"DENY")
        self.assertEqual(self.request("GET","/../db.py")[0],404)

if __name__=="__main__":
    unittest.main()

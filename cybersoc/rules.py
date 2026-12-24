import ipaddress
import re
import uuid
from datetime import datetime, timezone, timedelta
from .db import utc

SEVERITIES = ("critical","high","medium","low","info")
KINDS = ("auth_failure","auth_success","web_request","file_change","malware_detection",
         "policy_violation","network_event","system_event")
SENSITIVE = re.compile(r"(^|/)(?:\.env(?:[./]|$)|\.git(?:/|$)|wp-login\.php$|phpmyadmin(?:/|$))",re.I)

def clean(value, name, maximum, required=False):
    if not isinstance(value,str) or len(value)>maximum or (required and not value.strip()):
        raise ValueError(f"Invalid {name}")
    return value.strip()

def normalize(raw):
    if not isinstance(raw,dict):
        raise ValueError("Each event must be an object")
    category = clean(raw.get("kind",""),"kind",40,True)
    severity = clean(raw.get("severity","info"),"severity",12).lower()
    if category not in KINDS or severity not in SEVERITIES:
        raise ValueError("Unknown event kind or severity")
    try:
        t = datetime.fromisoformat(raw.get("timestamp","").replace("Z","+00:00"))
        if t.tzinfo is None:
            raise ValueError()
        t = t.astimezone(timezone.utc)
        if t > datetime.now(timezone.utc)+timedelta(minutes=5):
            raise ValueError()
    except (ValueError,AttributeError,TypeError):
        raise ValueError("timestamp must be ISO-8601 with timezone, not in the future")
    ip = raw.get("ip")
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ValueError("Invalid IP address")
    else:
        ip = None
    return (clean(raw.get("external_id",""),"external_id",128,True),
            clean(raw.get("source",""),"source",80,True),
            t.isoformat(timespec="seconds"),category,severity,ip,
            clean(raw.get("actor",""),"actor",120),
            clean(raw.get("target",""),"target",300).split("?",1)[0],
            clean(raw.get("message",""),"message",1000),utc())

def open_alert(c, e, rule, entity, severity, title, count=1, first=None):
    start = (datetime.fromisoformat(e["timestamp"])-timedelta(minutes=5)).isoformat(timespec="seconds")
    old = c.execute("""SELECT id, count FROM alerts WHERE rule=? AND entity=?
         AND status!='closed' AND last_seen>=? AND last_seen<=? ORDER BY last_seen DESC LIMIT 1""",
         (rule,entity,start,e["timestamp"])).fetchone()
    if old:
        c.execute("UPDATE alerts SET last_seen=?,count=?,event_id=? WHERE id=?",
                  (e["timestamp"],max(old["count"],count),e["id"],old["id"]))
        return False
    c.execute("""INSERT INTO alerts(rule,entity,severity,title,first_seen,last_seen,count,event_id,created_at)
                 VALUES(?,?,?,?,?,?,?,?,?)""",
              (rule,entity,severity,title,first or e["timestamp"],e["timestamp"],count,e["id"],utc()))
    return True

def evaluate(c,e):
    created=0
    if e["kind"]=="auth_failure" and e["ip"]:
        start=(datetime.fromisoformat(e["timestamp"])-timedelta(minutes=5)).isoformat(timespec="seconds")
        result=c.execute("""SELECT COUNT(*) AS n,MIN(timestamp) AS first FROM events
          WHERE kind='auth_failure' AND ip=? AND timestamp BETWEEN ? AND ?""",
          (e["ip"],start,e["timestamp"])).fetchone()
        if result["n"]>=5:
            created+=open_alert(c,e,"auth_burst",e["ip"],"high",
                                "Repeated authentication failures",result["n"],result["first"])
    if e["kind"]=="web_request" and SENSITIVE.search(e["target"]):
        created+=open_alert(c,e,"sensitive_path",e["ip"] or e["source"],"medium",
                            "Request to a sensitive path")
    if e["kind"]=="malware_detection":
        created+=open_alert(c,e,"malware_report",e["source"]+":"+e["target"],"critical",
                            "Malware detection reported by a source")
    if e["kind"]=="file_change" and e["severity"] in ("high","critical"):
        created+=open_alert(c,e,"file_integrity",e["source"]+":"+e["target"],"high",
                            "High-risk file integrity change reported")
    return created

def ingest(c, events):
    if not isinstance(events,list) or not 1<=len(events)<=200:
        raise ValueError("Send 1–200 events per request")
    valid=[normalize(e) for e in events]
    inserted=duplicates=alerts=0
    for v in sorted(valid,key=lambda row: row[2]):
        cur=c.execute("""INSERT INTO events(external_id,source,timestamp,kind,severity,ip,actor,target,message,received_at)
                        VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(source,external_id) DO NOTHING""",v)
        if not cur.rowcount:
            duplicates+=1
            continue
        inserted+=1
        e=dict(c.execute("SELECT * FROM events WHERE id=?",(cur.lastrowid,)).fetchone())
        alerts+=evaluate(c,e)
    return {"inserted":inserted,"duplicates":duplicates,"new_alerts":alerts}

def demo_events():
    now=datetime.now(timezone.utc)-timedelta(seconds=10)
    data=[]
    for i in range(7):
        data.append({"external_id":uuid.uuid4().hex,"source":"demo-ssh",
          "timestamp":(now-timedelta(seconds=(7-i)*15)).isoformat(),
          "kind":"auth_failure","severity":"medium","ip":"192.0.2.10","actor":"demo-user",
          "message":"Synthetic SSH authentication failure"})
    for kind,severity,source,ip,target,message in [
        ("web_request","medium","demo-web","203.0.113.20","/.env","Synthetic request for configuration"),
        ("file_change","high","demo-endpoint","198.51.100.12","/etc/demo.conf","Synthetic integrity change"),
        ("malware_detection","critical","demo-endpoint","198.51.100.12","sample.bin","Synthetic endpoint detection"),
        ("auth_success","info","demo-ssh","198.51.100.15","","Synthetic successful sign-in"),
        ("system_event","info","demo-monitor",None,"","Synthetic service health check")]:
        data.append({"external_id":uuid.uuid4().hex,"timestamp":now.isoformat(),"kind":kind,
          "severity":severity,"source":source,"ip":ip,"target":target,"message":message})
    return data

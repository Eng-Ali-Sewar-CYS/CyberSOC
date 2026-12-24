"""Import local SSH/HTTP log files into a running loopback CyberSOC instance."""
import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError

SSH=re.compile(r'^(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<result>Failed|Accepted) (?:password|publickey|keyboard-interactive) for (?:invalid user )?(?P<actor>\S+) from (?P<ip>\S+) port \d+')
HTTP=re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) [^"]+" (?P<status>\d{3}) (?:\d+|-)')

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def parse_line(line,source,year,fmt):
    try:
        if fmt in ("auto","ssh") and (m:=SSH.match(line)):
            g=m.groupdict()
            ts=datetime.strptime(str(year)+" "+g["time"],"%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            return {"source":source,"external_id":hashlib.sha256(line.encode()).hexdigest(),
                    "timestamp":ts.isoformat(),"kind":"auth_failure" if g["result"]=="Failed" else "auth_success",
                    "severity":"medium" if g["result"]=="Failed" else "info","actor":g["actor"],"ip":g["ip"],
                    "message":"SSH "+g["result"].lower()+" authentication"}
        if fmt in ("auto","http") and (m:=HTTP.match(line)):
            g=m.groupdict()
            ts=datetime.strptime(g["time"],"%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
            return {"source":source,"external_id":hashlib.sha256(line.encode()).hexdigest(),
                    "timestamp":ts.isoformat(),"kind":"web_request",
                    "severity":"low" if int(g["status"])>=400 else "info",
                    "target":g["path"].split("?",1)[0],"ip":g["ip"],
                    "message":g["method"]+" returned HTTP "+g["status"]}
    except (ValueError,OverflowError):
        pass
    return None

def send(events,port,token):
    payload=json.dumps({"events":events}).encode()
    request=Request(f"http://127.0.0.1:{port}/api/ingest",data=payload,
                    headers={"Content-Type":"application/json","Authorization":"Bearer "+token},method="POST")
    with build_opener(NoRedirect()).open(request,timeout=15) as r:
        return json.load(r)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("path",type=Path)
    p.add_argument("--format",choices=["auto","ssh","http","json"],default="auto")
    p.add_argument("--source",default="local-log")
    p.add_argument("--port",type=int,default=8080)
    p.add_argument("--year",type=int,default=datetime.now(timezone.utc).year)
    args=p.parse_args()
    key=os.environ.get("CYBERSOC_INGEST_KEY")
    if not key:
        p.error("Set CYBERSOC_INGEST_KEY using an administration-issued ingestion key")
    if not 1<=args.port<=65535:
        p.error("Invalid port")
    stats={"inserted":0,"duplicates":0,"new_alerts":0,"ignored":0}
    try:
        if args.format=="json":
            source=json.loads(args.path.read_text(encoding="utf-8"))
            if not isinstance(source,list):
                p.error("JSON input must be an array of normalized events")
        else:
            with args.path.open(encoding="utf-8",errors="replace") as f:
                source=[]
                for line in f:
                    event=parse_line(line.rstrip("\n"),args.source,args.year,args.format)
                    if event:
                        source.append(event)
                    elif line.strip():
                        stats["ignored"]+=1
        for i in range(0,len(source),100):
            result=send(source[i:i+100],args.port,key)
            for k in ("inserted","duplicates","new_alerts"):
                stats[k]+=result[k]
        print(json.dumps(stats,indent=2))
    except (OSError,ValueError,URLError,HTTPError) as err:
        p.exit(2,f"Import failed: {err}\n")

if __name__=="__main__":
    main()

import argparse
import getpass
import os
from pathlib import Path
from .db import init, connect, hash_password, utc, audit
from .server import make_server, USERNAME

def main():
    p=argparse.ArgumentParser(description="CyberSOC local security operations platform")
    p.add_argument("--db",type=Path,default=Path("data/cybersoc.db"))
    commands=p.add_subparsers(dest="command",required=True)
    first=commands.add_parser("init",help="Create database and first administrator")
    first.add_argument("--username",default="admin")
    serve=commands.add_parser("serve")
    serve.add_argument("--port",type=int,default=8080)
    a=p.parse_args()
    a.db.parent.mkdir(parents=True,exist_ok=True)
    init(a.db)
    if a.command=="init":
        if not USERNAME.fullmatch(a.username):
            p.error("Invalid username")
        c=connect(a.db)
        try:
            if c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
                p.error("Users already exist; use the admin interface")
            password=os.environ.get("CYBERSOC_ADMIN_PASSWORD") or getpass.getpass("New admin password: ")
            if not 12<=len(password)<=128:
                p.error("Password must be 12–128 characters")
            c.execute("INSERT INTO users(username,password,role,created_at) VALUES(?,?,?,?)",
                      (a.username,hash_password(password),"admin",utc()))
            audit(c,a.username,"initialize","First administrator created")
            c.commit()
        finally:
            c.close()
        print("CyberSOC initialized.")
    else:
        if not 1<=a.port<=65535:
            p.error("Invalid port")
        c=connect(a.db)
        try:
            if not c.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
                p.error("Run python -m cybersoc init first")
        finally:
            c.close()
        with make_server(a.db,a.port) as server:
            print(f"CyberSOC running at http://127.0.0.1:{a.port}",flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass

if __name__=="__main__":
    main()

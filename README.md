# CyberSOC

**Security Operations Center — local defensive monitoring and incident management**

CyberSOC is a self-contained defensive security operations application. It receives normalized security events, detects suspicious patterns, and provides a browser workspace for triage, investigation, and auditing. It is intended for local labs, training, portfolio demonstrations, and authorized log analysis.

## Capabilities

- Operational dashboard: last 24 hours of events, open and critical alerts, active incidents, event trends, source counts.
- Event ingestion API and command-line log importer: SSH syslog, Apache/Nginx combined access logs, and normalized JSON.
- Four rule-based detections, with deduplication and correlation windows.
- Searchable event records and severity/category filters.
- Alert triage, incident creation, analyst notes, and investigation/resolution workflow.
- Role-based access for administrators, analysts, and read-only viewers.
- Revocable ingestion keys, session authentication, CSRF protection, login throttling, and an audit trail.
- Responsive web interface and persistent SQLite storage; no external dependencies or cloud service required.

## Architecture

```mermaid
flowchart LR
  A[Authorized log files] --> B[CLI collector]
  C[Trusted normalized source] --> D[Authenticated ingestion API]
  B --> D
  D --> E[Validation and deduplication]
  E --> F[SQLite event store]
  F --> G[Detection engine]
  G --> H[Alert records]
  H --> I[Incident management]
  J[Browser console] --> K[Session and role checks]
  K --> F
  K --> H
  K --> I
  K --> L[Audit trail]
```

## Quick start

Requirements: Python 3.10+ and a modern web browser. No pip installation is needed.
Run the commands from the repository root (on Windows, use `py -3` in place of `python3` if necessary).

```bash
python3 -m cybersoc init --username admin
python3 -m cybersoc serve
```

Choose a new 12–128-character administrator password when prompted. Open **http://127.0.0.1:8080**. Sign in using the credentials you created. No default password is provided. For a quick walkthrough, click **Load demo events**; this adds 12 clearly labeled synthetic events and exercises the detection rules. The dashboard uses actual stored records, not hard-coded metrics.

To use an alternative port:

```bash
python3 -m cybersoc serve --port 8081
```

The database is stored in `data/cybersoc.db`; it is excluded from version control. To use another local database, place `--db PATH` before the subcommand.

## Import logs

1. Sign in as an administrator and open **Administration**.
2. Create an ingestion key. Store its displayed token securely; it is displayed only once.
3. Set the token locally and run the collector from a second terminal.

Bash:

```bash
read -rs CYBERSOC_INGEST_KEY
export CYBERSOC_INGEST_KEY
python3 -m cybersoc.collector examples/demo.log --source demo-import --year 2025
unset CYBERSOC_INGEST_KEY
```

PowerShell:

```powershell
$env:CYBERSOC_INGEST_KEY = Read-Host "Ingestion key"
py -3 -m cybersoc.collector examples/demo.log --source demo-import --year 2025
Remove-Item Env:CYBERSOC_INGEST_KEY
```

The bundled log contains synthetic historical events. Importing it should insert six events and produce two alerts on a fresh database. The old timestamps will not count toward the last-24-hour metric. Importing the identical file with the same source skips duplicate events.

For authorized real logs, use your local log path and a unique source name. Use `--format ssh` or `--format http` to select a parser. Traditional SSH timestamps lack a year and timezone: specify the correct year and supply UTC logs (the parser assumes UTC). JSON import accepts a list of normalized events; see [API reference](docs/API.md). Review logs for sensitive information before importing.

## Detection rules

| Rule | Condition | Alert severity |
|---|---|---|
| auth_burst | Five or more failed authentications from one IP within five minutes | High |
| sensitive_path | Web request matching a small set of sensitive paths | Medium |
| malware_report | A trusted source reports malware detection | Critical |
| file_integrity | A trusted source reports a high/critical file change | High |

Rules are deterministic indicators for analyst review, not evidence of a confirmed intrusion. Malware and integrity detections depend on external sources reporting those event types; CyberSOC is not itself an antivirus or endpoint agent. Similar open alerts may be grouped over a five-minute window.

## Permissions

| Action | Admin | Analyst | Viewer |
|---|---|---|---|
| View dashboard, events, alerts, incidents | Yes | Yes | Yes |
| Triage alerts, create incidents, add notes | Yes | Yes | No |
| Load demo events | Yes | Yes | No |
| Create users, issue/revoke keys, read audit trail | Yes | No | No |

Ingestion credentials are independent of browser sessions; they only authorize event submission.

## Automated checks

```bash
python3 -m unittest discover -s tests -v
```

The tests start an isolated HTTP server and temporary database, exercising ingestion, deduplication, rules, authentication, role restrictions, CSRF, key lifecycle, transactional validation, incident workflow, and local origin checks.

## Security and limitations

This is a functional **local lab release**, not a production-grade enterprise SIEM. It binds to IPv4 loopback only and uses HTTP. Do not expose it to the Internet or other hosts, or use production credentials. Production deployment would require a hardened application server, TLS, secure cookies, MFA/SSO, secrets and retention management, monitoring, security review, and load testing. Local database access grants access to data; filesystem permissions and encryption/backups are the operator's responsibility.

The audit trail is not tamper-evident. Detection rules are deliberately limited and can produce false positives or miss activity; late and out-of-order logs may affect correlation. Log collection is manual or API-driven, not a continuously running agent. The UI provides bounded recent records and manual refresh; it is not a distributed streaming platform. Never send secrets or unauthorized data.

## العربية

CyberSOC نظام دفاعي لإدارة العمليات الأمنية داخل بيئة محلية. يدعم استقبال سجلات الأنظمة، تصنيف الأحداث، إطلاق التنبيهات، إدارة الحوادث وملاحظات المحللين، وإدارة الصلاحيات ومفاتيح الاستقبال.

للتشغيل، ثبّت Python 3.10 أو أحدث، ثم نفّذ أوامر Quick start. افتح الرابط المحلي وسجّل الدخول بكلمة المرور التي اخترتها. زر Load demo events يولّد بيانات اختبار اصطناعية فقط، ويمكن استيراد سجلات مصرح لك بتحليلها من خلال المستورد.

النظام نسخة مختبرية قابلة للتشغيل، وليس منصة إنتاجية متكاملة لحماية المؤسسات دون تطوير إضافي واختبارات أمنية.

**Portfolio maintainer:** Eng-Ali-Sewar-CYS

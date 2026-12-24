# CyberSOC API reference

Base: `http://127.0.0.1:8080`. The server is local-only. JSON request bodies use `Content-Type: application/json`.

## Ingestion

`POST /api/ingest` requires an admin-issued `Authorization: Bearer TOKEN` header and a body containing 1–200 events (maximum 256 KiB). Example:

```json
{
  "events": [
    {
      "source": "lab-ssh",
      "external_id": "event-001",
      "timestamp": "2025-12-25T00:00:00+00:00",
      "kind": "auth_failure",
      "severity": "medium",
      "ip": "192.0.2.10",
      "actor": "demo-user",
      "target": "",
      "message": "Synthetic authentication failure"
    }
  ]
}
```

Required fields: source, external_id, timestamp (ISO 8601 with timezone), kind. Severity defaults to info. Remaining fields are optional. IP must be valid IPv4/IPv6. Timestamp must not be more than five minutes in the future.

Kinds: auth_failure, auth_success, web_request, file_change, malware_detection, policy_violation, network_event, system_event.

Severity: critical, high, medium, low, info.

Response example: `{"inserted":1,"duplicates":0,"new_alerts":0}`. Invalid batches are rejected atomically. The pair (source, external_id) identifies duplicates.

## Browser session API

Login with `POST /api/login` and JSON username/password. It returns user role and CSRF token; the browser receives an HttpOnly session cookie. All session POST endpoints other than login require the session cookie and `X-CSRF-Token` header. The ingestion endpoint uses a separate credential.

| Method | Path | Purpose |
|---|---|---|
| GET | /api/me | Current session |
| POST | /api/logout | End session |
| GET | /api/overview | Dashboard metrics |
| GET | /api/events | Recent events; optional severity, kind, q |
| GET | /api/alerts | Recent alerts |
| POST | /api/alerts/{id}/status | Set status: open, acknowledged, closed |
| GET | /api/incidents | Incident list |
| GET | /api/incidents/{id} | Incident and notes |
| POST | /api/incidents | Create: title, description, severity, optional alert_id |
| POST | /api/incidents/{id}/status | Set status: open, investigating, resolved |
| POST | /api/incidents/{id}/notes | Add note |
| POST | /api/demo | Insert synthetic demonstration events |
| GET | /api/users | Admin: list users |
| POST | /api/users | Admin: create with username, password, role |
| GET | /api/keys | Admin: list keys (never returns secret) |
| POST | /api/keys | Admin: issue key with label (returns token once) |
| POST | /api/keys/{id}/revoke | Admin: revoke key |
| GET | /api/audit | Admin: recent audit entries |

Successful operations return HTTP 200. Typical errors: 400 invalid data, 401 authentication required, 403 insufficient permission or invalid CSRF/origin, 404 missing resource, 409 conflict, 413 body too large, 415 incorrect content type, 429 login throttling. Error JSON contains an error message.

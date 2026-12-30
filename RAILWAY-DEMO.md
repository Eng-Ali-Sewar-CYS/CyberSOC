# CyberSOC — Railway portfolio demo

This opt-in launcher uses the same original app and SQLite backend, not a static mockup. The regular local commands and security limits remain unchanged.

## Deploy
1. In Railway select New → GitHub Repository and select Eng-Ali-Sewar-CYS/CyberSOC (branch main).
2. In the service's Variables tab, set DEMO_ADMIN_PASSWORD to a unique, randomly generated password of 20–128 characters. Do not commit it or use a real account password. Deploy.
3. In Settings → Networking → Public Networking choose Generate Domain. If needed, redeploy so RAILWAY_PUBLIC_DOMAIN is present in the running environment.
4. Open the resulting HTTPS URL and log in with username admin and your generated password.

The app listens on Railway's PORT; /healthz is the readiness route. Only the generated Railway public hostname is accepted, HTTPS is required, session cookies are Secure, and login attempts are rate-limited. Cross-origin and origin-less writes are rejected; external collector ingestion is disabled.

## Limitations
This is a single-user, password-protected demonstration, not production hosting. Use synthetic training data only. Do not upload actual personal information, logs, files, or forensic evidence. It is not independently security-audited or load-tested and does not provide MFA or enterprise isolation. Storage is ephemeral by default: redeployments/restarts can lose all demo records. Do not attach a paid volume or upgrade a plan unless you explicitly intend to incur the charges. Monitor trial credit and stop/delete only the demo service when finished.

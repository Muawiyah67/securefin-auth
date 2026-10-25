# SecureFin - Secure User Authentication & Authorisation (prototype)

Flask web prototype (Python, server-rendered pages, SQLite, HTTPS) for ITS68504 Assessment 2.
Component chosen: **User Authentication & Authorisation**.

## Setup (VS Code)
1. Install Python 3.10+ and the VS Code **Python** extension (Microsoft).
2. File > Open Folder > `securefin-auth`. Open a terminal (Ctrl+`) and run:
   ```
   python -m venv .venv
   # Windows:  .venv\Scripts\activate        macOS/Linux:  source .venv/bin/activate
   pip install -r requirements.txt
   ```
3. Ctrl+Shift+P > "Python: Select Interpreter" > choose the `.venv` one.

## Run
```
python create_admin.py     # once: creates the first administrator (command line only)
python main.py             # starts https://127.0.0.1:5000
```
Open https://127.0.0.1:5000 . The certificate is self-signed (generated automatically into `certs/`),
so the browser warns once: choose Advanced > Proceed. Register a customer, sign in and scan the QR code
with an authenticator app (Google Authenticator, Authy, Microsoft Authenticator) on first login.

## Tests
```
pytest -v          # 52 tests: service layer + HTTP layer, tagged with threat IDs T-01 ... T-08
```

## Security-relevant configuration
| Item | Where | Notes |
|---|---|---|
| TOTP-secret encryption key (AES-256-GCM) | `.env` -> `APP_ENCRYPTION_KEY` | Auto-generated, git-ignored. Production: secret manager / KMS |
| Flask cookie-signing / CSRF secret | `.env` -> `FLASK_SECRET_KEY` | Auto-generated, git-ignored |
| TLS certificate | `certs/` (git-ignored) | Self-signed for localhost. Production: CA-issued cert at a reverse proxy / WAF |
| Lockout | `MAX_FAILED_ATTEMPTS`, `LOCKOUT_MINUTES` | 5 attempts, 15 min |
| Rate limit (per IP, POST requests) | `RATE_LIMIT_ATTEMPTS`, `RATE_LIMIT_WINDOW_SECONDS` | 10 per 60 s, then HTTP 429 |
| Session timeouts | `SESSION_IDLE_MINUTES`, `SESSION_ABSOLUTE_HOURS` | 15 min idle, 8 h absolute |
| Argon2id | `app/config.py` | 19 MiB memory, 2 iterations, parallelism 1 |
| Password policy | `app/security.py` | 12-128 chars; blocks repeats (aaaa), sequences (abcd, 1234, qwer), common bases (password...) and the username; must rate at least "Okay" on the strength bar. No forced capital/symbol rules, following NIST SP 800-63B / OWASP ASVS V2.1 (a long passphrase is fine) |
| Database | `data/securefin.db` (git-ignored) | SQLite, every query parameterised |
| Bind address | `HOST` / `PORT` | 127.0.0.1:5000 (not exposed to the network) |

## Project layout
```
main.py                   starts the HTTPS server
create_admin.py           creates the first admin
app/config.py             settings + secret loading
app/database.py           SQLite schema, parameterised queries
app/security.py           Argon2id, validation, AES-GCM, TOTP
app/session.py            server-side sessions (hashed IDs, regeneration, timeouts)
app/auth_service.py       login, MFA, lockout, authorisation (complete mediation)
app/rbac.py               role -> permission map, deny by default
app/audit.py              hash-chained tamper-evident audit log
app/web/__init__.py       Flask factory: security headers, cookie flags, CSRF, error handlers
app/web/routes.py         routes (every protected route re-validates the session)
app/web/ratelimit.py      per-IP rate limiter
app/web/tls.py            self-signed certificate generator
app/web/templates|static  pages (auto-escaped), CSS, JS (no inline scripts/styles)
tests/                    pytest suites
docs/                     code walkthrough, Q&A practice, AI-use and contribution template
```

## Threat -> control -> code
| Threat | Control | Where |
|---|---|---|
| T-01 Brute force / credential guessing | Lockout, Argon2id, TOTP MFA, generic errors, password policy, per-IP rate limit | `auth_service._record_failure`, `security.py`, `web/ratelimit.py` |
| T-02 Privilege escalation | Deny-by-default RBAC on every request; role never taken from input | `rbac.py`, `auth_service._authorize`, `routes.guarded` |
| T-03 Login flooding | Per-IP rate limiting (HTTP 429), request-size limit | `web/ratelimit.py`, `MAX_CONTENT_LENGTH` |
| T-04 SQL injection | Parameterised queries, allow-list input validation | `database.py`, `security.validate_*` |
| T-05 Insider DB tampering | AES-GCM-encrypted TOTP secrets, MFA (production design: DB monitoring, backups) | `security.encrypt_secret` |
| T-06 Repudiation | Hash-chained audit log incl. client IP | `audit.py` |
| T-07 Session hijacking | 256-bit random IDs stored hashed, regenerated after MFA, HttpOnly/Secure/SameSite=Strict cookie, idle + absolute timeout | `session.py`, `routes._set_session_cookie` |
| T-08 Credentials in transit | TLS (HTTPS), HSTS header | `main.py`, `web/tls.py`, `web/__init__.py` |
| CSRF / XSS / clickjacking | CSRF tokens on every form, auto-escaping templates, CSP, X-Frame-Options | `Flask-WTF`, templates, `security_headers` |

## DAST with OWASP ZAP
Start the app, then in ZAP run an automated scan against `https://127.0.0.1:5000` (accept the self-signed
certificate). The login, register and MFA pages are reachable without authentication; protected pages need a
signed-in session including a TOTP code, so cover them with the manual abuse-case tests in `tests/`.

## Limitations (state these honestly in the report)
- `python main.py` uses Flask's development server. Production would run behind gunicorn/nginx or a WAF.
- WAF, DDoS protection, DB activity monitoring, off-site backups and a separate least-privilege DB account
  are production-design controls and are not implemented in the prototype.
- SQLite has no network boundary or DB users; production would use PostgreSQL with a restricted app account.
- The rate limiter is in-memory and per process, and keys on the connecting IP (behind a proxy you would
  configure trusted forwarded headers).
- Registration reveals when a username is taken (usability trade-off).
- The password check blocks patterns but has no dictionary or breached-password list; production would also check new
  passwords against a breached-password service (e.g. Have I Been Pwned range API, k-anonymity).
### macOS note
Port 5000 is used by AirPlay Receiver on macOS. Set PORT=5001 in .env, or switch AirPlay Receiver off,
and open https://127.0.0.1:5001.

### Key storage and rotation
APP_ENCRYPTION_KEY (encrypts TOTP secrets) and FLASK_SECRET_KEY (signs Flask cookies) are generated
automatically on first run and kept only in .env, which is excluded from Git. To rotate them, delete .env
and data/securefin.db and create the accounts again. Production would use a secret manager or KMS.
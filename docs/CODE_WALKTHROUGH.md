# Code walkthrough 

Read this before the presentation. Every team member should be able to explain the big picture and at least
one part in detail.

## The big picture

```
Browser  --HTTPS-->  app/web (Flask routes)  -->  app/auth_service.py (the rules)  -->  database / session / audit
```

- **app/web/** only deals with HTTP: forms, cookies, status codes, headers. It contains no security decisions
  about *who may do what*.
- **app/auth_service.py** is the brain. Every login, MFA check and permission check goes through it.
- **security.py, session.py, audit.py, rbac.py, database.py** are small helpers it calls.

Keeping the rules in one place (economy of mechanism) is why the same code is tested without a browser and
through the browser.

## What happens on each action

**Register** - `routes.register` -> `auth_service.register` -> checks username, email and password
(`security.validate_*`), hashes the password with Argon2id, inserts the user as a *customer*. The role is never
taken from the form.

**Sign in (step 1, password)** - `auth_service.login`:
1. Look the user up (parameterised query). Unknown user: do a dummy hash anyway (same timing) and give the
   generic error.
2. If the account is locked, refuse (even for the right password).
3. Wrong password: count a failure. The 5th failure locks the account for 15 minutes.
4. Right password: create a session that is **not yet fully signed in** (`mfa_verified = 0`).

**Sign in (step 2, authenticator code)** - `verify_mfa` / `confirm_totp_setup`: checks the 6-digit TOTP code. Wrong
codes also count towards the lockout. On success the old session ID is deleted and a **new** one is issued
(prevents session fixation).

**Open a protected page** - every route calls the service, which calls `_authorize`:
session exists? not expired? second factor done? role allowed (`rbac.py`)? Any doubt means *denied*.

**Sign out** - the session row is deleted on the server, so a copied cookie stops working.

## File by file

| File | Job | Key ideas |
|---|---|---|
| `config.py` | Settings and secrets | Reads `.env`; creates random keys on first run; nothing secret in source code |
| `database.py` | SQLite schema and connections | Only `?` placeholders (no string-built SQL); 30 s lock wait |
| `security.py` | Crypto and validation | Argon2id (19 MiB, 2 passes), AES-256-GCM for TOTP secrets, SHA-256 for session IDs, password policy |
| `session.py` | Sessions | 256-bit random ID, only its hash stored, idle 15 min / absolute 8 h, regeneration |
| `rbac.py` | Roles and permissions | Deny by default: unknown role or permission means no |
| `audit.py` | Audit log | Each row stores a hash of the previous row, so edits are detectable |
| `auth_service.py` | The rules | Registration, lockout, MFA, authorisation, admin actions |
| `web/__init__.py` | Flask setup | Security headers, cookie flags, CSRF, generic error pages |
| `web/routes.py` | HTTP routes | Session cookie handling, rate limiting decorator |
| `web/ratelimit.py` | Rate limiter | 10 POSTs per minute per IP, then HTTP 429 |
| `web/tls.py` | HTTPS certificate | Self-signed, for localhost only |
| `web/templates, static` | Pages | Auto-escaped templates, no inline scripts |
| `create_admin.py` | First admin | Command line only, never from the website |

## Threat -> where it is handled

| Threat | Handled in |
|---|---|
| T-01 brute force | `auth_service._record_failure`, `security.hash_password`, `verify_mfa`, `web/ratelimit.py` |
| T-02 privilege escalation | `rbac.py`, `auth_service._authorize` |
| T-03 flooding | `web/ratelimit.py`, request size limit in `web/__init__.py` |
| T-04 SQL injection | every query in `database.py`/services uses `?`, `security.validate_*` |
| T-05 insider tampering | AES-GCM-encrypted TOTP secrets (rest is production design) |
| T-06 repudiation | `audit.py` |
| T-07 session hijacking | `session.py`, cookie flags in `web/routes.py` |
| T-08 interception | HTTPS (`main.py`, `web/tls.py`), HSTS header |

## Tests

`pytest -v` runs 52 tests. `tests/test_auth.py` tests the rules directly. `tests/test_web.py` goes through
HTTP (headers, cookie flags, CSRF, 403/302 behaviour, rate limiting). Test names include the threat ID.

## Known limits (be upfront about these)

- SQLite and Flask's development server are for the prototype. Production: PostgreSQL with a restricted account,
  a real web server, a WAF and a CA-issued certificate.
- A password-only attacker can enrol their own authenticator if the owner has not finished setup yet.
- Lockout only applies to real usernames (so attackers can't use it to learn which names exist, but it can be
  abused to lock a known user out).
- No account recovery if the authenticator phone is lost.

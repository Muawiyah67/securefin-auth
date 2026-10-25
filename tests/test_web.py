"""HTTP-level security tests for the Flask layer (headers, cookies, CSRF, rate limiting, access control)."""
import re

import pyotp
import pytest

from app import audit, auth_service as svc, config
from app.web import create_app
from app.web.tls import ensure_cert

BASE = "https://localhost"
PW = "Correct-Horse-Battery-9"


@pytest.fixture
def client():
    return create_app().test_client()


def csrf_from(client, path):
    html = client.get(path, base_url=BASE).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def post(client, path, data=None, page=None):
    page = page or path
    body = {**(data or {}), "csrf_token": csrf_from(client, page)}
    return client.post(path, data=body, base_url=BASE, headers={"Referer": BASE + page})


def sign_in(client, name="alice", role="customer"):
    """Register (customer) or create (admin), then log in through the real HTTP flow incl. TOTP."""
    if role == "admin":
        svc.create_admin(name, f"{name}@example.com", PW)
    else:
        assert post(client, "/register", {"username": name, "email": f"{name}@example.com",
                                          "password": PW, "confirm": PW}).status_code == 302
    r = post(client, "/login", {"username": name, "password": PW})
    assert r.status_code == 302 and "/mfa/setup" in r.headers["Location"]
    client.get("/mfa/setup", base_url=BASE)
    with __import__("app.database", fromlist=["db"]).db() as c:
        uid = c.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()[0]
    secret = svc._load_secret(uid)
    r = post(client, "/mfa/setup", {"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    return r


# ------------------------------------------------------------------ headers / cookies / transport
def test_security_headers_present(client):
    h = client.get("/login", base_url=BASE).headers
    assert "default-src 'self'" in h["Content-Security-Policy"] and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert "max-age=" in h["Strict-Transport-Security"]
    assert h["Referrer-Policy"] == "same-origin"
    assert h["Cache-Control"] == "no-store"


def test_T07_session_cookie_has_httponly_secure_samesite(client):
    svc.register("alice", "alice@example.com", PW, PW)
    r = post(client, "/login", {"username": "alice", "password": PW})
    cookie = next(c for c in r.headers.getlist("Set-Cookie") if c.startswith(config.COOKIE_NAME + "="))
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie


def test_tls_certificate_is_generated(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "CERT_DIR", tmp_path / "certs")
    cert, key = ensure_cert()
    assert open(cert).read().startswith("-----BEGIN CERTIFICATE-----")
    assert ensure_cert() == (cert, key)      # second call reuses the same files


# ------------------------------------------------------------------ CSRF / input handling
def test_csrf_missing_token_rejected(client):
    r = client.post("/login", data={"username": "a", "password": "b"}, base_url=BASE,
                    headers={"Referer": BASE + "/login"})
    assert r.status_code == 400


def test_oversized_request_rejected(client):
    r = client.post("/login", data={"username": "x" * 20000}, base_url=BASE)
    assert r.status_code == 413


def test_unexpected_error_does_not_leak_internals(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret-internal-detail /etc/db/path")
    monkeypatch.setattr(svc, "login", boom)
    r = post(client, "/login", {"username": "a", "password": "b"})
    body = r.get_data(as_text=True)
    assert r.status_code == 500 and "secret-internal-detail" not in body and "Traceback" not in body


# ------------------------------------------------------------------ authentication / authorisation over HTTP
def test_T02_anonymous_user_redirected_from_protected_pages(client):
    for path in ("/dashboard", "/admin/users", "/admin/audit"):
        r = client.get(path, base_url=BASE)
        assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_full_web_login_flow_reaches_dashboard(client):
    sign_in(client)
    r = client.get("/dashboard", base_url=BASE)
    assert r.status_code == 200 and "alice" in r.get_data(as_text=True)


def test_T02_customer_gets_403_on_admin_pages_and_it_is_audited(client):
    sign_in(client)
    assert client.get("/admin/users", base_url=BASE).status_code == 403
    assert client.get("/admin/audit", base_url=BASE).status_code == 403
    assert any(r["event"] == "ACCESS_DENIED" for r in audit.recent())


def test_T02_admin_can_view_admin_pages(client):
    sign_in(client, "root", "admin")
    assert client.get("/admin/users", base_url=BASE).status_code == 200
    assert client.get("/admin/audit?verify=1", base_url=BASE).status_code == 200


def test_T07_logout_kills_session_even_if_cookie_is_replayed(client):
    sign_in(client)
    old = client.get_cookie(config.COOKIE_NAME, domain="localhost").value
    post(client, "/logout", page="/dashboard")
    client.set_cookie(config.COOKIE_NAME, old, domain="localhost")        # attacker replays the stolen cookie
    r = client.get("/dashboard", base_url=BASE)
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# ------------------------------------------------------------------ XSS / enumeration / rate limit
def test_output_encoding_blocks_stored_xss_in_audit_view(client):
    sign_in(client, "root", "admin")
    audit.log("XSS_TEST", None, None, "<script>alert(1)</script>")
    body = client.get("/admin/audit", base_url=BASE).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body and "&lt;script&gt;alert(1)&lt;/script&gt;" in body


def test_T01_login_error_is_generic_over_http(client):
    svc.register("alice", "alice@example.com", PW, PW)
    a = post(client, "/login", {"username": "alice", "password": "wrong-password-1"})
    b = post(client, "/login", {"username": "nobody", "password": "wrong-password-1"})
    assert a.status_code == b.status_code == 401
    assert svc.GENERIC_LOGIN_ERROR in a.get_data(as_text=True) and svc.GENERIC_LOGIN_ERROR in b.get_data(as_text=True)


def test_T03_rate_limit_returns_429_after_too_many_posts(client):
    codes = [post(client, "/login", {"username": "nobody", "password": "wrong-password-1"}).status_code
             for _ in range(config.RATE_LIMIT_ATTEMPTS + 2)]
    assert codes[:config.RATE_LIMIT_ATTEMPTS] == [401] * config.RATE_LIMIT_ATTEMPTS
    assert codes[-1] == 429
    assert any(r["event"] == "RATE_LIMITED" for r in audit.recent())


def test_weak_password_rejected_over_http(client):
    r = post(client, "/register", {"username": "bob", "email": "bob@example.com",
                                   "password": "aaaaaaaaaaaa", "confirm": "aaaaaaaaaaaa"})
    assert r.status_code == 400 and "repeat" in r.get_data(as_text=True).lower()

"""Security test cases. Each test is tagged with the threat it covers (T-xx) and the control (C-xx)."""
import pyotp
import pytest

from app import audit, auth_service as svc, config, security
from app.database import db

PW = "Correct-Horse-Battery-9"


def make_user(name="alice", role="customer"):
    if role == "admin":
        svc.create_admin(name, f"{name}@example.com", PW)
    else:
        svc.register(name, f"{name}@example.com", PW, PW)


def full_login(name="alice"):
    """Complete password + TOTP enrolment/verification, returning the final token and TOTP secret."""
    token = svc.login(name, PW)
    if svc.mfa_status(token) == "setup":
        secret, _ = svc.begin_totp_setup(token)
        token = svc.confirm_totp_setup(token, pyotp.TOTP(secret).now())
        return token, secret
    secret = security.decrypt_secret(_blob(name))
    return svc.verify_mfa(token, pyotp.TOTP(secret).now()), secret


def _blob(name):
    with db() as c:
        return c.execute("SELECT totp_secret_enc FROM users WHERE username = ?", (name,)).fetchone()[0]


# ---------------------------------------------------------------- positive cases
def test_register_login_mfa_happy_path():
    make_user()
    token, _ = full_login()
    assert svc.get_overview(token)["username"] == "alice"


def test_password_stored_as_argon2id_hash():                       # C-01 / T-05
    make_user()
    with db() as c:
        stored = c.execute("SELECT password_hash FROM users").fetchone()[0]
    assert stored.startswith("$argon2id$") and PW not in stored


def test_totp_secret_encrypted_at_rest():                           # AES-GCM
    make_user()
    token = svc.login("alice", PW)
    secret, _ = svc.begin_totp_setup(token)
    assert secret.encode() not in _blob("alice")


# ---------------------------------------------------------------- negative / abuse cases
def test_T01_brute_force_locks_account():
    make_user()
    for _ in range(config.MAX_FAILED_ATTEMPTS):
        with pytest.raises(svc.AuthError):
            svc.login("alice", "wrong-password-123")
    with pytest.raises(svc.AuthError) as e:                          # even the CORRECT password is refused
        svc.login("alice", PW)
    assert "locked" in str(e.value).lower()


def test_T01_generic_error_does_not_reveal_which_part_was_wrong():
    make_user()
    with pytest.raises(svc.AuthError) as unknown:
        svc.login("nobody", "whatever-password-1")
    with pytest.raises(svc.AuthError) as wrong_pw:
        svc.login("alice", "whatever-password-1")
    assert str(unknown.value) == str(wrong_pw.value) == svc.GENERIC_LOGIN_ERROR


def test_T01_mfa_guessing_also_locks_account():
    make_user()
    token = svc.login("alice", PW)
    secret, _ = svc.begin_totp_setup(token)
    token = svc.confirm_totp_setup(token, pyotp.TOTP(secret).now())
    svc.logout(token)
    token = svc.login("alice", PW)
    for _ in range(config.MAX_FAILED_ATTEMPTS):
        with pytest.raises(svc.AuthError):
            svc.verify_mfa(token, "000000")
    with pytest.raises(svc.AuthError) as e:                          # account is now locked
        svc.login("alice", PW)
    assert "locked" in str(e.value).lower()


def test_T04_sql_injection_in_login_is_harmless():
    make_user()
    for payload in ("' OR '1'='1", "alice'--", "'; DROP TABLE users;--"):
        with pytest.raises(svc.AuthError):
            svc.login(payload, payload)
    with db() as c:
        assert c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1   # table still exists


def test_T04_sql_injection_in_registration_rejected_by_validation():
    with pytest.raises(svc.ValidationError):
        svc.register("bob'; DROP TABLE users;--", "b@example.com", PW, PW)


def test_T02_customer_cannot_use_admin_functions():
    make_user()
    token, _ = full_login()
    with pytest.raises(svc.PermissionDenied):
        svc.list_users(token)
    with pytest.raises(svc.PermissionDenied):
        svc.read_audit(token)
    assert any(r["event"] == "ACCESS_DENIED" for r in audit.recent())


def test_T02_admin_can_use_admin_functions():
    make_user("root", "admin")
    token, _ = full_login("root")
    assert len(svc.list_users(token)) == 1


def test_T02_role_cannot_be_chosen_at_registration():
    make_user()
    with db() as c:
        assert c.execute("SELECT role FROM users").fetchone()[0] == "customer"


def test_T02_password_only_session_cannot_reach_protected_data():   # complete mediation
    make_user()
    token = svc.login("alice", PW)                                     # password OK, MFA not done
    with pytest.raises(svc.AuthError):
        svc.get_overview(token)


def test_T07_session_id_changes_after_mfa_and_old_one_is_dead():    # session fixation
    make_user()
    pre = svc.login("alice", PW)
    secret, _ = svc.begin_totp_setup(pre)
    post = svc.confirm_totp_setup(pre, pyotp.TOTP(secret).now())
    assert pre != post
    assert svc.peek_session(pre) is None


def test_T07_idle_timeout_expires_session():
    make_user()
    token, _ = full_login()
    with db() as c:
        c.execute("UPDATE sessions SET last_seen = '2000-01-01T00:00:00+00:00'")
    with pytest.raises(svc.AuthError):
        svc.get_overview(token)


def test_T07_logout_invalidates_session():
    make_user()
    token, _ = full_login()
    svc.logout(token)
    with pytest.raises(svc.AuthError):
        svc.get_overview(token)


def test_T07_forged_token_rejected():
    with pytest.raises(svc.AuthError):
        svc.get_overview("not-a-real-token")


def test_T06_audit_log_detects_tampering():
    make_user()
    full_login()
    assert audit.verify_chain() == (True, None)
    with db() as c:
        c.execute("UPDATE audit_log SET event = 'NOTHING_HAPPENED' WHERE id = 2")
    ok, broken_id = audit.verify_chain()
    assert not ok and broken_id == 2


def test_T06_log_injection_is_neutralised():
    audit.log("TEST", None, None, "line1\nFORGED_ENTRY line2")
    assert "\n" not in audit.recent(1)[0]["detail"]


def test_audit_log_never_contains_passwords():
    make_user()
    with pytest.raises(svc.AuthError):
        svc.login("alice", "My-Secret-Wrong-Pass-1")
    blob = " ".join(f"{r['event']} {r['detail']}" for r in audit.recent())
    assert "My-Secret-Wrong-Pass-1" not in blob and PW not in blob


# ---------------------------------------------------------------- input validation
@pytest.mark.parametrize("pw", ["short1!", "password123", "alice-is-my-name-1",
                                "aaaaaaaaaaaa", "abcdefghijkl", "passwordpassword", "qwertyuiopas",
                                "123456789012", "Password12345", "xxxx-Strong-9-xxxx"])
def test_weak_passwords_rejected(pw):
    with pytest.raises(svc.ValidationError):
        svc.register("alice", "a@example.com", pw, pw)


@pytest.mark.parametrize("name", ["", "a", "has space", "<script>alert(1)</script>", "x" * 31])
def test_bad_usernames_rejected(name):
    with pytest.raises(svc.ValidationError):
        svc.register(name, "a@example.com", PW, PW)


def test_passphrase_without_capitals_or_symbols_is_accepted():      # length over composition rules
    svc.register("alice", "a@example.com", "correct horse battery staple", "correct horse battery staple")


def test_strength_meter_and_server_rule_agree():
    for pw in ("aaaaaaaaaaaa", "abcdefghijkl", "passwordpassword", "qwertyuiopas", "short1!"):
        assert security.password_strength(pw)[1] == "Weak"
        assert security.validate_password(pw, "bob")           # rejected
    assert security.password_strength(PW)[1] == "Strong" and not security.validate_password(PW, "bob")


def test_T06_audit_chain_stays_intact_under_concurrent_writes():
    import threading
    threads = [threading.Thread(target=audit.log, args=("CONCURRENT", None, None, f"n={i}")) for i in range(40)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert audit.verify_chain() == (True, None)
    assert len(audit.recent(100)) == 40

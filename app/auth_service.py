
"""Handles authentication and permissions for the application.
The UI uses this module to access authentication-related functions.

Sessions and permissions are checked whenever protected actions
are called. If a check fails, access is denied.
"""

import sqlite3
from datetime import timedelta

from . import audit, config, rbac, security, session
from .database import db
from .session import SessionInfo
from .utils import from_iso, now, now_iso, to_iso

GENERIC_LOGIN_ERROR = "Invalid username or password."
LOCKED_ERROR = "This account is temporarily locked. Please try again later."
SESSION_ERROR = "Your session has expired. Please sign in again."


class AuthError(Exception):
    """Base exception for authentication errors."""


class ValidationError(AuthError):
    pass


class PermissionDenied(AuthError):
    pass


# Registration
def _create_user(username: str, email: str, password: str, role: str) -> int:
    """Check the details and create a new user account."""
    username = (username or "").strip()
    email = (email or "").strip()

    errors = (
        security.validate_username(username)
        + security.validate_email(email)
        + security.validate_password(password, username)
    )

    if errors:
        raise ValidationError(errors[0])

    try:
        with db() as conn:
            cursor = conn.execute(
                "INSERT INTO users (username, email, password_hash, role, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    username,
                    email,
                    security.hash_password(password),
                    role,
                    now_iso(),
                ),
            )
            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        raise ValidationError("That username is not available.")

    audit.log("USER_REGISTERED", user_id, None, f"role={role}")
    return user_id


def register(username: str, email: str, password: str, confirm: str) -> None:
    """Create a regular customer account."""
    if password != confirm:
        raise ValidationError("Passwords do not match.")

    _create_user(username, email, password, "customer")


def create_admin(username: str, email: str, password: str) -> None:
    """Create an admin account through the command-line script."""
    _create_user(username, email, password, "admin")


# Account lockout
def _is_locked(user) -> bool:
    """Check whether the account is still locked."""
    if not user["locked_until"]:
        return False

    if now() < from_iso(user["locked_until"]):
        return True

    # The lock has expired, so reset the counter.
    with db() as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user["id"],),
        )

    return False


def _record_failure(
    user_id: int,
    event: str,
    token_hash: str | None = None,
    ip: str = "",
) -> bool:
    """Record a failed attempt and lock the account when the limit is reached."""
    with db() as conn:
        row = conn.execute(
            "SELECT failed_attempts FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

        attempts = row["failed_attempts"] + 1
        locked_until = None

        if attempts >= config.MAX_FAILED_ATTEMPTS:
            locked_until = to_iso(
                now() + timedelta(minutes=config.LOCKOUT_MINUTES)
            )

        conn.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (attempts, locked_until, user_id),
        )

    audit.log(event, user_id, token_hash, f"failed attempt {attempts} ip={ip}")

    if locked_until:
        session.destroy_all_for_user(user_id)
        audit.log(
            "ACCOUNT_LOCKED",
            user_id,
            None,
            f"locked for {config.LOCKOUT_MINUTES} min",
        )
        return True

    return False


def _reset_failures(user_id: int) -> None:
    """Clear the failed login counter and any active lock."""
    with db() as conn:
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user_id,),
        )


# Login and MFA
def login(username: str, password: str, ip: str = "") -> str:
    """Check the password and create a session awaiting MFA verification."""
    username = (username or "").strip()
    password = password or ""

    if len(username) > 64 or len(password) > 128:
        security.burn_dummy_verify("x")
        raise AuthError(GENERIC_LOGIN_ERROR)

    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if user is None:
        security.burn_dummy_verify(password)
        audit.log("LOGIN_FAILED", None, None, f"unknown user ip={ip}")
        raise AuthError(GENERIC_LOGIN_ERROR)

    if _is_locked(user):
        audit.log(
            "LOGIN_BLOCKED",
            user["id"],
            None,
            f"account locked ip={ip}",
        )
        raise AuthError(LOCKED_ERROR)

    if not security.verify_password(user["password_hash"], password):
        if _record_failure(user["id"], "LOGIN_FAILED", None, ip):
            raise AuthError(LOCKED_ERROR)

        raise AuthError(GENERIC_LOGIN_ERROR)

    token = session.create(user["id"], mfa_verified=False)

    audit.log(
        "LOGIN_PASSWORD_OK",
        user["id"],
        security.hash_token(token),
        f"ip={ip}",
    )

    return token


def _pending_session(token: str) -> SessionInfo:
    """Return a valid session or raise an error if it has expired."""
    info = session.validate(token)

    if info is None:
        raise AuthError(SESSION_ERROR)

    return info


def mfa_status(token: str) -> str:
    """Check whether the user needs to set up or verify MFA."""
    info = _pending_session(token)
    return "verify" if info.totp_enabled else "setup"


def begin_totp_setup(token: str) -> tuple[str, str]:
    """Prepare the authenticator app setup for a user who has not enrolled."""
    info = _pending_session(token)

    if info.mfa_verified or info.totp_enabled:
        raise PermissionDenied("Two-factor authentication is already set up.")

    # Reuse the secret if the user reloads the setup page.
    secret = _load_secret(info.user_id)

    if secret is None:
        secret = security.new_totp_secret()

        with db() as conn:
            conn.execute(
                "UPDATE users SET totp_secret_enc = ?, totp_enabled = 0 WHERE id = ?",
                (security.encrypt_secret(secret), info.user_id),
            )

    return secret, security.totp_uri(secret, info.username)


def _load_secret(user_id: int) -> str | None:
    """Get the user's saved authenticator secret."""
    with db() as conn:
        row = conn.execute(
            "SELECT totp_secret_enc FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if row and row["totp_secret_enc"]:
        return security.decrypt_secret(row["totp_secret_enc"])

    return None


def _check_code(
    info: SessionInfo,
    code: str,
    event_fail: str,
    ip: str = "",
) -> None:
    """Check the MFA code and count incorrect attempts toward the lockout."""
    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (info.user_id,),
        ).fetchone()

    if _is_locked(user):
        session.destroy(info.token)
        raise AuthError(LOCKED_ERROR)

    secret = _load_secret(info.user_id)

    if not secret or not security.verify_totp(secret, code):
        if _record_failure(
            info.user_id,
            event_fail,
            security.hash_token(info.token),
            ip,
        ):
            raise AuthError(LOCKED_ERROR)

        raise AuthError("That code is not correct. Please try again.")


def confirm_totp_setup(token: str, code: str, ip: str = "") -> str:
    """Complete MFA setup and start a fully authenticated session."""
    info = _pending_session(token)

    if info.mfa_verified or info.totp_enabled:
        raise PermissionDenied("Two-factor authentication is already set up.")

    _check_code(info, code, "MFA_SETUP_FAILED", ip)

    with db() as conn:
        conn.execute(
            "UPDATE users SET totp_enabled = 1 WHERE id = ?",
            (info.user_id,),
        )

    _reset_failures(info.user_id)

    # Create a new session after enabling MFA.
    new_token = session.regenerate(token, mfa_verified=True)

    audit.log("MFA_ENABLED", info.user_id, security.hash_token(new_token))
    audit.log(
        "LOGIN_SUCCESS",
        info.user_id,
        security.hash_token(new_token),
        f"ip={ip}",
    )

    return new_token


def verify_mfa(token: str, code: str, ip: str = "") -> str:
    """Verify the authenticator code and finish signing in."""
    info = _pending_session(token)

    if info.mfa_verified or not info.totp_enabled:
        raise PermissionDenied("Not allowed.")

    _check_code(info, code, "MFA_FAILED", ip)
    _reset_failures(info.user_id)

    new_token = session.regenerate(token, mfa_verified=True)

    audit.log(
        "LOGIN_SUCCESS",
        info.user_id,
        security.hash_token(new_token),
        f"ip={ip}",
    )

    return new_token


def logout(token: str) -> None:
    """End the session so the old token can no longer be used."""
    info = session.validate(token, touch=False)
    session.destroy(token)

    if info:
        audit.log("LOGOUT", info.user_id, security.hash_token(token))


# Session helpers
def peek_session(token: str) -> SessionInfo | None:
    """Check the session without extending its idle timeout."""
    return session.validate(token, touch=False)


def touch(token: str) -> None:
    """Update the session activity time."""
    session.validate(token, touch=True)


# Access control
def _authorize(token: str, permission: str) -> SessionInfo:
    """Check the session and permissions before allowing an action."""
    info = session.validate(token)

    if info is None or not info.mfa_verified:
        audit.log(
            "ACCESS_DENIED",
            info.user_id if info else None,
            None,
            f"{permission}: not authenticated",
        )
        raise AuthError(SESSION_ERROR)

    if not rbac.is_allowed(info.role, permission):
        audit.log(
            "ACCESS_DENIED",
            info.user_id,
            security.hash_token(token),
            f"{permission}: role={info.role}",
        )
        raise PermissionDenied("You do not have permission to do that.")

    return info


def authorize(token: str | None, permission: str) -> SessionInfo:
    """Check whether the current session has the required permission."""
    return _authorize(token or "", permission)


def get_overview(token: str) -> dict:
    """Return dashboard information for a signed-in user."""
    info = _authorize(token, "view_dashboard")

    return {
        "username": info.username,
        "email": info.email,
        "role": info.role,
        "mfa_enabled": info.totp_enabled,
        "session_started": info.created_at,
        "idle_minutes": config.SESSION_IDLE_MINUTES,
        "absolute_expiry": info.absolute_expiry,
        "idle_deadline": info.idle_deadline,
    }


def list_users(token: str) -> list[dict]:
    """Return account details and lock status for an admin."""
    _authorize(token, "list_users")

    with db() as conn:
        rows = conn.execute(
            "SELECT id, username, email, role, totp_enabled, "
            "failed_attempts, locked_until "
            "FROM users ORDER BY id"
        ).fetchall()

    users = []

    for row in rows:
        user = dict(row)
        user["locked"] = (
            bool(row["locked_until"])
            and now() < from_iso(row["locked_until"])
        )
        users.append(user)

    return users


def unlock_user(token: str, user_id: int) -> None:
    """Remove a user's lock and record the admin who unlocked the account."""
    info = _authorize(token, "unlock_user")
    user_id = int(user_id)

    _reset_failures(user_id)

    audit.log(
        "USER_UNLOCKED",
        info.user_id,
        security.hash_token(token),
        f"target user id {user_id}",
    )


def read_audit(token: str, limit: int = 200) -> list[dict]:
    """Return recent audit log entries for an admin."""
    _authorize(token, "view_audit")
    return audit.recent(limit)


def verify_audit(token: str) -> tuple[bool, int | None]:
    """Check the audit log for changes or broken hash links."""
    _authorize(token, "view_audit")
    return audit.verify_chain()

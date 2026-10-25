
"""Manage server-side sessions, including expiry and session renewal."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from . import audit, config, security
from .database import db
from .utils import from_iso, now, to_iso


@dataclass
class SessionInfo:
    token: str
    user_id: int
    username: str
    email: str
    role: str
    mfa_verified: bool
    totp_enabled: bool
    created_at: str
    absolute_expiry: datetime
    idle_deadline: datetime


def create(user_id: int, mfa_verified: bool = False, expires_at=None) -> str:
    """Create a new session and save its token hash."""
    token = security.new_session_token()
    current_time = now()

    expiry = expires_at or (
        current_time + timedelta(hours=config.SESSION_ABSOLUTE_HOURS)
    )

    with db() as conn:
        conn.execute(
            """INSERT INTO sessions
               (token_hash, user_id, mfa_verified, created_at, last_seen, expires_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                security.hash_token(token),
                user_id,
                int(mfa_verified),
                to_iso(current_time),
                to_iso(current_time),
                to_iso(expiry),
            ),
        )

    return token


def validate(token: str | None, touch: bool = True) -> SessionInfo | None:
    """Check whether a session is valid and remove it if it has expired."""
    if not token:
        return None

    token_hash = security.hash_token(token)

    with db() as conn:
        row = conn.execute(
            """SELECT s.*, u.username, u.email, u.role, u.totp_enabled
               FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ?""",
            (token_hash,),
        ).fetchone()

        if row is None:
            return None

        current_time = now()
        absolute_expiry = from_iso(row["expires_at"])
        idle_deadline = from_iso(row["last_seen"]) + timedelta(
            minutes=config.SESSION_IDLE_MINUTES
        )

        if current_time >= absolute_expiry or current_time >= idle_deadline:
            conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (token_hash,),
            )
            expired = True
        else:
            expired = False

            if touch:
                conn.execute(
                    "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
                    (to_iso(current_time), token_hash),
                )

                idle_deadline = current_time + timedelta(
                    minutes=config.SESSION_IDLE_MINUTES
                )

    if expired:
        audit.log("SESSION_EXPIRED", row["user_id"], token_hash)
        return None

    return SessionInfo(
        token=token,
        user_id=row["user_id"],
        username=row["username"],
        email=row["email"],
        role=row["role"],
        mfa_verified=bool(row["mfa_verified"]),
        totp_enabled=bool(row["totp_enabled"]),
        created_at=row["created_at"],
        absolute_expiry=absolute_expiry,
        idle_deadline=idle_deadline,
    )


def regenerate(token: str, mfa_verified: bool) -> str:
    """Replace the current session token while keeping its original expiry."""
    token_hash = security.hash_token(token)

    with db() as conn:
        row = conn.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()

        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (token_hash,),
        )

    if row is None:
        raise ValueError("no such session")

    return create(
        row["user_id"],
        mfa_verified,
        from_iso(row["expires_at"]),
    )


def destroy(token: str) -> None:
    """Delete a session so its token can no longer be used."""
    with db() as conn:
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?",
            (security.hash_token(token),),
        )


def destroy_all_for_user(user_id: int) -> None:
    """End every active session belonging to a user."""
    with db() as conn:
        conn.execute(
            "DELETE FROM sessions WHERE user_id = ?",
            (user_id,),
        )

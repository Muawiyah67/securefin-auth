
"""Application settings and secrets loaded from the environment."""

import base64
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"


def _ensure_env_file() -> None:
    """Create missing application secrets on the first run."""
    values: dict[str, str] = {}

    if ENV_PATH.exists():
        for line in ENV_PATH.read_text().splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue

            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()

    changed = False

    if not values.get("APP_ENCRYPTION_KEY"):
        values["APP_ENCRYPTION_KEY"] = base64.b64encode(
            secrets.token_bytes(32)
        ).decode()
        changed = True

    if not values.get("FLASK_SECRET_KEY"):
        values["FLASK_SECRET_KEY"] = secrets.token_hex(32)
        changed = True

    if changed:
        ENV_PATH.write_text(
            "".join(f"{key}={value}\n" for key, value in values.items())
        )

        # Restrict access to the file where supported.
        try:
            os.chmod(ENV_PATH, 0o600)
        except OSError:
            pass


_ensure_env_file()
load_dotenv(ENV_PATH)


def _int(name: str, default: int) -> int:
    """Read an integer setting from the environment."""
    return int(os.getenv(name, str(default)))


# Application secrets
ENCRYPTION_KEY: bytes = base64.b64decode(
    os.environ["APP_ENCRYPTION_KEY"]
)

if len(ENCRYPTION_KEY) != 32:
    raise RuntimeError(
        "APP_ENCRYPTION_KEY must be 32 bytes, base64 encoded."
    )

FLASK_SECRET_KEY: str = os.environ["FLASK_SECRET_KEY"]


# Database
DB_PATH = Path(
    os.getenv("DB_PATH", str(BASE_DIR / "data" / "securefin.db"))
)


# Web server
HOST = os.getenv("HOST", "127.0.0.1")
PORT = _int("PORT", 5000)
CERT_DIR = BASE_DIR / "certs"
COOKIE_NAME = "sf_session"


# Login protection
MAX_FAILED_ATTEMPTS = _int("MAX_FAILED_ATTEMPTS", 5)
LOCKOUT_MINUTES = _int("LOCKOUT_MINUTES", 15)

RATE_LIMIT_ATTEMPTS = _int("RATE_LIMIT_ATTEMPTS", 10)
RATE_LIMIT_WINDOW_SECONDS = _int("RATE_LIMIT_WINDOW_SECONDS", 60)


# Session settings
SESSION_IDLE_MINUTES = _int("SESSION_IDLE_MINUTES", 15)
SESSION_ABSOLUTE_HOURS = _int("SESSION_ABSOLUTE_HOURS", 8)


# Password hashing (Argon2id)
ARGON2_MEMORY_KIB = 19456
ARGON2_TIME_COST = 2
ARGON2_PARALLELISM = 1

PASSWORD_MIN_LENGTH = 12
TOTP_ISSUER = "SecureFin"

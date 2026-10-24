
"""Security helpers for passwords, user input, sessions and MFA."""

import hashlib
import os
import re
import secrets

import pyotp
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config


# Password hashing
_ph = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_KIB,
    parallelism=config.ARGON2_PARALLELISM,
    type=Type.ID,
)

_DUMMY_HASH = _ph.hash("dummy-password-used-for-timing-only")


def hash_password(password: str) -> str:
    """Hash a password before saving it to the database."""
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Check whether a password matches its stored hash."""
    try:
        return _ph.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def burn_dummy_verify(password: str) -> None:
    """Run a dummy password check when the username does not exist."""
    verify_password(_DUMMY_HASH, password)


# Input validation
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,30}")
EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,}"
)

COMMON_FRAGMENTS = (
    "password", "passw0rd", "qwerty", "letmein", "iloveyou",
    "changeme", "trustno1", "welcome1", "admin12",
)

_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)

MIN_ACCEPTABLE_SCORE = 0.5


def _has_repeat(password: str) -> bool:
    """Check for four or more identical characters in a row."""
    return re.search(r"(.)\1{3,}", password) is not None


def _has_sequence(password: str, n: int = 4) -> bool:
    """Look for simple keyboard or character sequences."""
    password = password.lower()

    for sequence in _SEQUENCES:
        for pattern in (sequence, sequence[::-1]):
            for i in range(len(pattern) - n + 1):
                if pattern[i:i + n] in password:
                    return True

    return False


def _is_common(password: str) -> bool:
    """Check whether the password contains a common password pattern."""
    cleaned = re.sub(r"[^a-z0-9]", "", password.lower())
    return any(fragment in cleaned for fragment in COMMON_FRAGMENTS)


def validate_username(username: str) -> list[str]:
    """Check the username format."""
    if not USERNAME_RE.fullmatch(username or ""):
        return [
            "Username must be 3-30 characters: letters, numbers or underscore."
        ]

    return []


def validate_email(email: str) -> list[str]:
    """Check the email address format."""
    if not EMAIL_RE.fullmatch(email or ""):
        return ["Enter a valid email address."]

    return []


def validate_password(password: str, username: str = "") -> list[str]:
    """Check the password against the application's password rules."""
    password = password or ""
    errors = []

    if len(password) < config.PASSWORD_MIN_LENGTH:
        errors.append(
            f"Password must be at least {config.PASSWORD_MIN_LENGTH} characters."
        )

    if len(password) > 128:
        errors.append("Password must be at most 128 characters.")

    if _has_repeat(password):
        errors.append(
            "Password must not repeat the same character 4 or more times in a row."
        )

    if _has_sequence(password):
        errors.append(
            "Password must not contain simple sequences such as abcd, 1234 or qwer."
        )

    if _is_common(password):
        errors.append("That password is too common or easy to guess.")

    if username and username.lower() in password.lower():
        errors.append("Password must not contain your username.")

    if not errors and password_strength(password)[0] < MIN_ACCEPTABLE_SCORE:
        errors.append(
            "Password is too weak. Use a longer passphrase or mix letters, numbers and symbols."
        )

    return errors


def password_strength(password: str) -> tuple[float, str]:
    """Calculate the password score and return its strength label."""
    if not password:
        return 0.0, ""

    length = len(password)

    character_types = sum(
        bool(re.search(pattern, password))
        for pattern in (
            r"[a-z]",
            r"[A-Z]",
            r"\d",
            r"[^A-Za-z0-9]",
        )
    )

    unique_chars = len(set(password))

    score = (
        min(length / 20, 1) * 0.5
        + character_types / 4 * 0.3
        + min(unique_chars / 12, 1) * 0.2
    )

    if length < config.PASSWORD_MIN_LENGTH:
        score = min(score, 0.35)

    if (
        _has_repeat(password)
        or _has_sequence(password)
        or _is_common(password)
    ):
        score = min(score, 0.3)

    if score < 0.5:
        label = "Weak"
    elif score < 0.75:
        label = "Okay"
    else:
        label = "Strong"

    return score, label


# Session tokens
def new_session_token() -> str:
    """Generate a random token for a new session."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Hash a session token before storing or referencing it."""
    return hashlib.sha256(token.encode()).hexdigest()


# MFA and secret encryption
def encrypt_secret(plaintext: str) -> bytes:
    """Encrypt an authenticator secret before saving it."""
    nonce = os.urandom(12)

    ciphertext = AESGCM(config.ENCRYPTION_KEY).encrypt(
        nonce,
        plaintext.encode(),
        b"totp-secret",
    )

    return nonce + ciphertext


def decrypt_secret(blob: bytes) -> str:
    """Decrypt a saved authenticator secret."""
    nonce = blob[:12]
    ciphertext = blob[12:]

    return AESGCM(config.ENCRYPTION_KEY).decrypt(
        nonce,
        ciphertext,
        b"totp-secret",
    ).decode()


def new_totp_secret() -> str:
    """Generate a secret for an authenticator app."""
    return pyotp.random_base32()


def totp_uri(secret: str, username: str) -> str:
    """Create the URI used to configure an authenticator app."""
    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name=config.TOTP_ISSUER,
    )


def verify_totp(secret: str, code: str) -> bool:
    """Check whether the submitted six-digit MFA code is valid."""
    code = (code or "").strip()

    if not re.fullmatch(r"\d{6}", code):
        return False

    return pyotp.TOTP(secret).verify(code, valid_window=1)

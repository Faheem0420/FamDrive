"""Password hashing, session management, and single-use QR phone pairing."""
import hashlib
import hmac
import secrets
import time
from .db import Database

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def hash_secret(secret: str) -> str:
    """Hash a password or passcode with random salt + scrypt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return f"{salt.hex()}:{digest.hex()}"


def verify_secret(secret: str, stored: str | None) -> bool:
    """Constant-time verification against a stored scrypt hash."""
    if not stored or ":" not in stored:
        return False
    salt_hex, digest_hex = stored.split(":", 1)
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    actual = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )
    return hmac.compare_digest(actual, expected)


def is_setup_complete(db: Database) -> bool:
    return db.get_setting("admin_password_hash") is not None


def setup_password(db: Database, password: str) -> None:
    if is_setup_complete(db):
        raise ValueError("Password is already configured")
    if len(password) < 6:
        raise ValueError("Password must be at least 6 characters")
    db.set_setting("admin_password_hash", hash_secret(password))


def verify_login(db: Database, password: str) -> bool:
    stored = db.get_setting("admin_password_hash")
    return verify_secret(password, stored)


def create_session(db: Database, ttl_days: int = 7) -> str:
    now = time.time()
    token = secrets.token_urlsafe(32)
    db.execute(
        "INSERT INTO sessions(token, created_at, expires_at) VALUES(?, ?, ?)",
        (token, now, now + ttl_days * 86400),
    )
    return token


def validate_session(db: Database, token: str | None) -> bool:
    if not token:
        return False
    row = db.fetchone("SELECT expires_at FROM sessions WHERE token = ?", (token,))
    if row is None:
        return False
    if row["expires_at"] <= time.time():
        db.execute("DELETE FROM sessions WHERE token = ?", (token,))
        return False
    return True


def delete_session(db: Database, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token = ?", (token,))


def create_pair_token(db: Database, ttl_seconds: int = 300) -> str:
    now = time.time()
    token = secrets.token_urlsafe(18)
    db.execute("DELETE FROM pair_tokens WHERE expires_at <= ? OR used = 1", (now,))
    db.execute(
        "INSERT INTO pair_tokens(token, created_at, expires_at, used) VALUES(?, ?, ?, 0)",
        (token, now, now + ttl_seconds),
    )
    return token


def consume_pair_token(db: Database, token: str) -> bool:
    """Atomically mark a valid, unexpired single-use pairing token as used."""
    if not token:
        return False
    now = time.time()
    with db.lock:
        cur = db.conn.execute(
            "UPDATE pair_tokens SET used = 1 WHERE token = ? AND used = 0 AND expires_at > ?",
            (token, now),
        )
        db.conn.commit()
        return cur.rowcount == 1

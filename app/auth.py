"""Password hashing, hashed session tokens, rate limiting, and pairing tokens."""
from collections import deque
import hashlib
import hmac
import secrets
import threading
import time
from .db import Database

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


def hash_secret(secret: str) -> str:
    """Hash a password or passcode with random salt + scrypt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )
    return f"{salt.hex()}:{digest.hex()}"


def verify_secret(secret: str, stored: str | None) -> bool:
    """Constant-time verification against a stored scrypt hash."""
    if not stored or ":" not in stored or len(secret) > 1024:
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
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )
    return hmac.compare_digest(actual, expected)


def _hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_setup_complete(db: Database) -> bool:
    return db.get_setting("admin_password_hash") is not None


def setup_password(db: Database, password: str) -> None:
    if len(password) < 8 or len(password) > 1024:
        raise ValueError("Password must be between 8 and 1024 characters")
    pw_hash = hash_secret(password)
    with db.lock:
        cur = db.conn.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES('admin_password_hash', ?)",
            (pw_hash,),
        )
        db.conn.commit()
        if cur.rowcount != 1:
            raise ValueError("Password is already configured")


def verify_login(db: Database, password: str) -> bool:
    stored = db.get_setting("admin_password_hash")
    return verify_secret(password, stored)


def create_session(db: Database, ttl_days: int = 7) -> str:
    now = time.time()
    token = secrets.token_urlsafe(32)
    token_hash = _hash_session_token(token)
    db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    db.execute(
        "INSERT INTO sessions(token, created_at, expires_at) VALUES(?, ?, ?)",
        (token_hash, now, now + ttl_days * 86400),
    )
    return token


def validate_session(db: Database, token: str | None) -> bool:
    if not token:
        return False
    token_hash = _hash_session_token(token)
    row = db.fetchone("SELECT expires_at FROM sessions WHERE token = ?", (token_hash,))
    if row is None:
        return False
    if row["expires_at"] <= time.time():
        db.execute("DELETE FROM sessions WHERE token = ?", (token_hash,))
        return False
    return True


def delete_session(db: Database, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token = ?", (_hash_session_token(token),))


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


class RateLimiter:
    """Thread-safe sliding-window failure limiter against brute-force attacks."""

    def __init__(self, max_failures: int = 8, window_seconds: float = 60.0):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        dq = self._failures.get(key)
        if dq is None:
            return deque()
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if not dq:
            self._failures.pop(key, None)
        return dq

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            return len(dq) >= self.max_failures

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            dq.append(now)
            self._failures[key] = dq

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

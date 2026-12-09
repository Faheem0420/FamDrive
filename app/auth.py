"""Password hashing, hashed session/pairing tokens, bounded KDF semaphore, and atomic RateLimiter."""
from collections import OrderedDict, deque
import hashlib
import hmac
import ipaddress
import secrets
import threading
import time
from .db import Database

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
SCRYPT_SEM = threading.Semaphore(4)


def normalize_ip(raw_ip: str | None) -> str:
    """Normalize IPv4-mapped IPv6 addresses and bucket IPv6 addresses to /64 prefixes."""
    if not raw_ip:
        return "unknown"
    text = raw_ip.strip()
    if not text:
        return "unknown"
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        if addr.is_loopback:
            return "::1"
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


def hash_secret(secret: str) -> str:
    """Hash a password or passcode with random salt + scrypt under bounded RAM semaphore."""
    salt = secrets.token_bytes(16)
    with SCRYPT_SEM:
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
    with SCRYPT_SEM:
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
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES('admin_password_hash', ?)",
            (pw_hash,),
        )
        if cur.rowcount != 1:
            raise ValueError("Password is already configured")


def verify_login(db: Database, password: str) -> bool:
    stored = db.get_setting("admin_password_hash")
    return verify_secret(password, stored)


def create_session(db: Database, ttl_days: int = 7) -> str:
    now = time.time()
    token = secrets.token_urlsafe(32)
    token_hash = _hash_session_token(token)
    with db.transaction() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        conn.execute(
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


def is_session_hash_active(db: Database, session_hash: str) -> bool:
    """Return True if a hashed session token still exists and is unexpired."""
    if not session_hash:
        return False
    row = db.fetchone("SELECT expires_at FROM sessions WHERE token = ?", (session_hash,))
    if row is None:
        return False
    return row["expires_at"] > time.time()


def delete_session(db: Database, token: str | None) -> None:
    if token:
        db.execute("DELETE FROM sessions WHERE token = ?", (_hash_session_token(token),))


def delete_all_sessions(db: Database) -> None:
    """Revoke every active session and pending pairing token across all devices."""
    with db.transaction() as conn:
        conn.execute("DELETE FROM sessions")
        conn.execute("DELETE FROM pair_tokens")


def reset_password(db: Database) -> bool:
    """Clear admin login password and active sessions while keeping files, shares, and Vault intact."""
    with db.transaction() as conn:
        cur = conn.execute("DELETE FROM settings WHERE key = 'admin_password_hash'")
        conn.execute("DELETE FROM sessions")
        conn.execute("DELETE FROM pair_tokens")
        return cur.rowcount > 0


def create_pair_token(db: Database, ttl_seconds: int = 300, max_active: int = 3) -> str:
    now = time.time()
    token = secrets.token_urlsafe(18)
    token_hash = _hash_session_token(token)
    with db.transaction() as conn:
        conn.execute("DELETE FROM pair_tokens WHERE expires_at <= ? OR used = 1", (now,))
        conn.execute(
            "INSERT INTO pair_tokens(token, created_at, expires_at, used) VALUES(?, ?, ?, 0)",
            (token_hash, now, now + ttl_seconds),
        )
        if max_active > 0:
            conn.execute(
                "DELETE FROM pair_tokens WHERE used = 0 AND token NOT IN ("
                "SELECT token FROM pair_tokens WHERE used = 0 ORDER BY created_at DESC LIMIT ?"
                ")",
                (max_active,),
            )
    return token


def consume_pair_token(db: Database, token: str) -> bool:
    """Atomically mark a valid, unexpired single-use pairing token as used."""
    if not token:
        return False
    token_hash = _hash_session_token(token)
    now = time.time()
    with db.transaction() as conn:
        cur = conn.execute(
            "UPDATE pair_tokens SET used = 1 WHERE token = ? AND used = 0 AND expires_at > ?",
            (token_hash, now),
        )
        return cur.rowcount == 1


class RateLimiter:
    """Thread-safe atomic, bounded sliding-window failure limiter."""

    def __init__(self, max_failures: int = 8, window_seconds: float = 60.0, max_keys: int = 10_000):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._in_flight: dict[str, int] = {}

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

    def _evict_if_needed(self, now: float) -> None:
        if len(self._failures) < self.max_keys:
            return
        cutoff = now - self.window_seconds
        stale = [k for k, dq in self._failures.items() if not dq or dq[-1] <= cutoff]
        for k in stale:
            self._failures.pop(k, None)
        while len(self._failures) >= self.max_keys:
            self._failures.popitem(last=False)

    def try_acquire(self, key: str) -> bool:
        """Atomically reserve an in-flight verification slot if under the limit."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            active = self._in_flight.get(key, 0)
            if len(dq) + active >= self.max_failures:
                return False
            self._in_flight[key] = active + 1
            return True

    def release_slot(self, key: str) -> None:
        """Release an in-flight slot WITHOUT altering failure history."""
        with self._lock:
            active = self._in_flight.get(key, 0)
            if active <= 1:
                self._in_flight.pop(key, None)
            else:
                self._in_flight[key] = active - 1

    def finish(self, key: str, *, failed: bool) -> None:
        """Release an in-flight slot and record failure or reset key."""
        now = time.monotonic()
        with self._lock:
            active = self._in_flight.get(key, 0)
            if active <= 1:
                self._in_flight.pop(key, None)
            else:
                self._in_flight[key] = active - 1

            if failed:
                dq = self._prune(key, now)
                if key not in self._failures:
                    self._evict_if_needed(now)
                dq.append(now)
                self._failures[key] = dq
                self._failures.move_to_end(key)
            else:
                self._failures.pop(key, None)

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            return len(dq) + self._in_flight.get(key, 0) >= self.max_failures

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            dq = self._prune(key, now)
            if key not in self._failures:
                self._evict_if_needed(now)
            dq.append(now)
            self._failures[key] = dq
            self._failures.move_to_end(key)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

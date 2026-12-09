"""AES-256-GCM Locked Vault with envelope encryption and printable Emergency Recovery Key."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import struct
import threading
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .db import Database
from .files import sanitize_name

VAULT_MAGIC = b"FMV1"
VAULT_CHUNK_SIZE = 1024 * 1024
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def _derive_kek(secret: str, salt: bytes) -> bytes:
    return hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)


def _format_recovery_key(raw: bytes) -> str:
    b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(b32[i:i + 4] for i in range(0, len(b32), 4))


def _normalize_recovery_key(key: str) -> str:
    return key.strip().upper().replace(" ", "").replace("-", "")


def _chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    """Derive a unique 12-byte nonce per chunk by XORing the counter into the tail."""
    ctr = index.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, ctr))


class VaultError(Exception):
    """HTTP-mappable vault error."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class VaultManager:
    """Manages vault key wrapping, session auto-lock, and chunked AES-GCM file storage."""

    def __init__(self, db: Database, vault_dir: Path, idle_seconds: int = 900):
        self.db = db
        self.vault_dir = Path(vault_dir)
        self.idle_seconds = idle_seconds
        self.lock_mutex = threading.Lock()
        self._unlocked: dict[str, tuple[bytes, float]] = {}

    def is_initialized(self) -> bool:
        return self.db.get_setting("vault_pw_wrap") is not None

    def is_unlocked(self, session_token: str | None) -> bool:
        return self._get_vmk(session_token) is not None

    def _get_vmk(self, session_token: str | None) -> bytes | None:
        if not session_token:
            return None
        now = time.monotonic()
        with self.lock_mutex:
            entry = self._unlocked.get(session_token)
            if entry is None:
                return None
            vmk, last_used = entry
            if now - last_used > self.idle_seconds:
                self._unlocked.pop(session_token, None)
                return None
            self._unlocked[session_token] = (vmk, now)
            return vmk

    def _require_vmk(self, session_token: str | None) -> bytes:
        if not self.is_initialized():
            raise VaultError(400, "Vault is not set up yet")
        vmk = self._get_vmk(session_token)
        if vmk is None:
            raise VaultError(423, "Vault is locked")
        return vmk

    def setup_vault(self, passphrase: str, session_token: str) -> str:
        if self.is_initialized():
            raise VaultError(409, "Vault is already set up")
        if len(passphrase) < 6:
            raise VaultError(400, "Vault passphrase must be at least 6 characters")

        vmk = secrets.token_bytes(32)
        raw_recovery = secrets.token_bytes(20)
        recovery_key = _format_recovery_key(raw_recovery)
        norm_rk = _normalize_recovery_key(recovery_key)

        pw_salt = secrets.token_bytes(16)
        pw_nonce = secrets.token_bytes(12)
        pw_wrap = AESGCM(_derive_kek(passphrase, pw_salt)).encrypt(pw_nonce, vmk, b"famdrive-vault-pw")

        rk_salt = secrets.token_bytes(16)
        rk_nonce = secrets.token_bytes(12)
        rk_wrap = AESGCM(_derive_kek(norm_rk, rk_salt)).encrypt(rk_nonce, vmk, b"famdrive-vault-rk")

        self.db.set_setting(
            "vault_pw_wrap",
            json.dumps({"salt": pw_salt.hex(), "nonce": pw_nonce.hex(), "ct": pw_wrap.hex()}),
        )
        self.db.set_setting(
            "vault_rk_wrap",
            json.dumps({"salt": rk_salt.hex(), "nonce": rk_nonce.hex(), "ct": rk_wrap.hex()}),
        )

        with self.lock_mutex:
            self._unlocked[session_token] = (vmk, time.monotonic())
        return recovery_key

    def _unwrap_vmk(self, setting_key: str, secret: str, aad: bytes) -> bytes | None:
        raw = self.db.get_setting(setting_key)
        if not raw:
            return None
        blob = json.loads(raw)
        kek = _derive_kek(secret, bytes.fromhex(blob["salt"]))
        try:
            return AESGCM(kek).decrypt(bytes.fromhex(blob["nonce"]), bytes.fromhex(blob["ct"]), aad)
        except InvalidTag:
            return None

    def unlock(self, session_token: str, secret: str, use_recovery: bool = False) -> bool:
        if not self.is_initialized():
            raise VaultError(400, "Vault is not set up yet")
        if use_recovery:
            vmk = self._unwrap_vmk("vault_rk_wrap", _normalize_recovery_key(secret), b"famdrive-vault-rk")
        else:
            vmk = self._unwrap_vmk("vault_pw_wrap", secret, b"famdrive-vault-pw")
        if vmk is None:
            return False
        with self.lock_mutex:
            self._unlocked[session_token] = (vmk, time.monotonic())
        return True

    def reset_passphrase_with_recovery(self, recovery_key: str, new_passphrase: str, session_token: str) -> bool:
        if len(new_passphrase) < 6:
            raise VaultError(400, "New vault passphrase must be at least 6 characters")
        vmk = self._unwrap_vmk("vault_rk_wrap", _normalize_recovery_key(recovery_key), b"famdrive-vault-rk")
        if vmk is None:
            return False
        pw_salt = secrets.token_bytes(16)
        pw_nonce = secrets.token_bytes(12)
        pw_wrap = AESGCM(_derive_kek(new_passphrase, pw_salt)).encrypt(pw_nonce, vmk, b"famdrive-vault-pw")
        self.db.set_setting(
            "vault_pw_wrap",
            json.dumps({"salt": pw_salt.hex(), "nonce": pw_nonce.hex(), "ct": pw_wrap.hex()}),
        )
        with self.lock_mutex:
            self._unlocked[session_token] = (vmk, time.monotonic())
        return True

    def lock(self, session_token: str | None) -> None:
        if session_token:
            with self.lock_mutex:
                self._unlocked.pop(session_token, None)

    def lock_all(self) -> None:
        with self.lock_mutex:
            self._unlocked.clear()

    def encrypt_and_store(self, session_token: str | None, filename: str, mime: str, raw_bytes: bytes) -> dict:
        vmk = self._require_vmk(session_token)
        clean_name = sanitize_name(filename)
        item_id = secrets.token_hex(16)
        aes = AESGCM(vmk)

        meta_nonce = secrets.token_bytes(12)
        meta_plain = json.dumps({"name": clean_name, "mime": mime or "application/octet-stream"}).encode("utf-8")
        meta_ct = aes.encrypt(meta_nonce, meta_plain, item_id.encode("ascii"))

        base_nonce = secrets.token_bytes(12)
        fmv_path = self.vault_dir / f"{item_id}.fmv"
        tmp_path = self.vault_dir / f"{item_id}.fmv.tmp"
        total_size = len(raw_bytes)
        with tmp_path.open("wb") as out_f:
            out_f.write(VAULT_MAGIC)
            out_f.write(base_nonce)
            out_f.write(struct.pack(">Q", total_size))
            idx = 0
            for offset in range(0, total_size, VAULT_CHUNK_SIZE):
                chunk = raw_bytes[offset:offset + VAULT_CHUNK_SIZE]
                aad = f"{item_id}:{idx}".encode("ascii")
                ct = aes.encrypt(_chunk_nonce(base_nonce, idx), chunk, aad)
                out_f.write(struct.pack(">I", len(ct)))
                out_f.write(ct)
                idx += 1
        tmp_path.replace(fmv_path)

        now = time.time()
        self.db.execute(
            "INSERT INTO vault_items(id, meta_nonce, meta_ct, size_bytes, created_at) VALUES(?, ?, ?, ?, ?)",
            (item_id, meta_nonce, meta_ct, total_size, now),
        )
        return {
            "id": item_id,
            "name": clean_name,
            "mime": mime or "application/octet-stream",
            "size": total_size,
            "created_at": now,
        }

    def list_items(self, session_token: str | None) -> list[dict]:
        vmk = self._require_vmk(session_token)
        aes = AESGCM(vmk)
        rows = self.db.fetchall("SELECT id, meta_nonce, meta_ct, size_bytes, created_at FROM vault_items ORDER BY created_at DESC")
        items = []
        for row in rows:
            meta = json.loads(aes.decrypt(row["meta_nonce"], row["meta_ct"], row["id"].encode("ascii")).decode("utf-8"))
            items.append(
                {
                    "id": row["id"],
                    "name": meta["name"],
                    "mime": meta["mime"],
                    "size": row["size_bytes"],
                    "created_at": row["created_at"],
                }
            )
        return items

    def decrypt_item(self, session_token: str | None, item_id: str) -> tuple[str, str, bytes]:
        vmk = self._require_vmk(session_token)
        row = self.db.fetchone("SELECT id, meta_nonce, meta_ct, size_bytes FROM vault_items WHERE id = ?", (item_id,))
        if row is None:
            raise VaultError(404, "Vault item not found")
        fmv_path = self.vault_dir / f"{item_id}.fmv"
        if not fmv_path.exists():
            raise VaultError(404, "Encrypted vault blob missing on disk")

        aes = AESGCM(vmk)
        meta = json.loads(aes.decrypt(row["meta_nonce"], row["meta_ct"], item_id.encode("ascii")).decode("utf-8"))

        out = bytearray()
        with fmv_path.open("rb") as in_f:
            magic = in_f.read(4)
            if magic != VAULT_MAGIC:
                raise VaultError(500, "Corrupt vault file header")
            base_nonce = in_f.read(12)
            total_size = struct.unpack(">Q", in_f.read(8))[0]
            idx = 0
            while len(out) < total_size:
                len_bytes = in_f.read(4)
                if len(len_bytes) < 4:
                    raise VaultError(500, "Truncated encrypted vault file")
                ct_len = struct.unpack(">I", len_bytes)[0]
                ct = in_f.read(ct_len)
                aad = f"{item_id}:{idx}".encode("ascii")
                out.extend(aes.decrypt(_chunk_nonce(base_nonce, idx), ct, aad))
                idx += 1
        return meta["name"], meta["mime"], bytes(out)

    def delete_item(self, session_token: str | None, item_id: str) -> bool:
        self._require_vmk(session_token)
        deleted = self.db.execute("DELETE FROM vault_items WHERE id = ?", (item_id,)) > 0
        fmv_path = self.vault_dir / f"{item_id}.fmv"
        if fmv_path.exists():
            fmv_path.unlink()
        return deleted

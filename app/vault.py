"""AES-256-GCM Locked Vault (FMV2 STREAM AEAD + HKDF per-file keys, backward-compatible FMV1)."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import struct
import threading
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .db import Database
from .files import sanitize_name

VAULT_MAGIC_V1 = b"FMV1"
VAULT_MAGIC_V2 = b"FMV2"
VAULT_CHUNK_SIZE = 1024 * 1024
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024


def _derive_kek(secret: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=32,
    )


def _derive_file_dek(vmk: bytes, file_salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=file_salt,
        info=b"famdrive-vault-v2",
    ).derive(vmk)


def _format_recovery_key(raw: bytes) -> str:
    b32 = base64.b32encode(raw).decode("ascii").rstrip("=")
    return "-".join(b32[i:i + 4] for i in range(0, len(b32), 4))


def _normalize_recovery_key(key: str) -> str:
    return key.strip().upper().replace(" ", "").replace("-", "")


def _v1_chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    ctr = index.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, ctr))


def _v2_chunk_nonce(index: int, is_final: int) -> bytes:
    return struct.pack(">QBBH", index, is_final, 0, 0)


class VaultError(Exception):
    """HTTP-mappable vault error."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class VaultManager:
    """Manages vault key wrapping, session auto-lock, and STREAM AEAD file storage."""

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
            expired = [k for k, (_, ts) in self._unlocked.items() if now - ts > self.idle_seconds]
            for k in expired:
                self._unlocked.pop(k, None)
            entry = self._unlocked.get(session_token)
            if entry is None:
                return None
            vmk, _ = entry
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
        if len(passphrase) < 8 or len(passphrase) > 1024:
            raise VaultError(400, "Vault passphrase must be between 8 and 1024 characters")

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

        pw_json = json.dumps({"salt": pw_salt.hex(), "nonce": pw_nonce.hex(), "ct": pw_wrap.hex()})
        rk_json = json.dumps({"salt": rk_salt.hex(), "nonce": rk_nonce.hex(), "ct": rk_wrap.hex()})

        with self.lock_mutex:
            with self.db.lock:
                cur = self.db.conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES('vault_pw_wrap', ?)",
                    (pw_json,),
                )
                if cur.rowcount != 1:
                    self.db.conn.commit()
                    raise VaultError(409, "Vault is already set up")
                self.db.conn.execute(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES('vault_rk_wrap', ?)",
                    (rk_json,),
                )
                self.db.conn.commit()
            self._unlocked[session_token] = (vmk, time.monotonic())
        return recovery_key

    def _unwrap_vmk(self, setting_key: str, secret: str, aad: bytes) -> bytes | None:
        if len(secret) > 1024:
            return None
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
        if len(new_passphrase) < 8 or len(new_passphrase) > 1024:
            raise VaultError(400, "New vault passphrase must be between 8 and 1024 characters")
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
            self._unlocked.clear()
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
        total_size = len(raw_bytes)
        meta_aes = AESGCM(vmk)

        meta_nonce = secrets.token_bytes(12)
        meta_plain = json.dumps(
            {"name": clean_name, "mime": mime or "application/octet-stream", "size": total_size}
        ).encode("utf-8")
        meta_ct = meta_aes.encrypt(meta_nonce, meta_plain, item_id.encode("ascii"))

        file_salt = secrets.token_bytes(32)
        file_aes = AESGCM(_derive_file_dek(vmk, file_salt))
        chunks = [raw_bytes[i:i + VAULT_CHUNK_SIZE] for i in range(0, total_size, VAULT_CHUNK_SIZE)] or [b""]

        fmv_path = self.vault_dir / f"{item_id}.fmv"
        tmp_path = self.vault_dir / f"{item_id}.fmv.tmp"
        try:
            with tmp_path.open("wb") as out_f:
                out_f.write(VAULT_MAGIC_V2)
                out_f.write(file_salt)
                out_f.write(struct.pack(">Q", total_size))
                for idx, chunk in enumerate(chunks):
                    is_final = 1 if idx == len(chunks) - 1 else 0
                    aad = struct.pack(">16s32sQIB", bytes.fromhex(item_id), file_salt, total_size, idx, is_final)
                    ct = file_aes.encrypt(_v2_chunk_nonce(idx, is_final), chunk, aad)
                    out_f.write(struct.pack(">I", len(ct)))
                    out_f.write(ct)
            tmp_path.replace(fmv_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise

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
        rows = self.db.fetchall(
            "SELECT id, meta_nonce, meta_ct, size_bytes, created_at FROM vault_items ORDER BY created_at DESC"
        )
        items = []
        for row in rows:
            try:
                meta = json.loads(
                    aes.decrypt(row["meta_nonce"], row["meta_ct"], row["id"].encode("ascii")).decode("utf-8")
                )
            except (InvalidTag, json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise VaultError(500, "Vault metadata integrity check failed") from exc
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

        meta_aes = AESGCM(vmk)
        try:
            meta = json.loads(
                meta_aes.decrypt(row["meta_nonce"], row["meta_ct"], item_id.encode("ascii")).decode("utf-8")
            )
        except (InvalidTag, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise VaultError(500, "Vault metadata integrity check failed") from exc

        expected_size = row["size_bytes"]
        if "size" in meta and meta["size"] != expected_size:
            raise VaultError(500, "Vault metadata size mismatch")

        out = bytearray()
        max_ct_len = VAULT_CHUNK_SIZE + 16
        try:
            with fmv_path.open("rb") as in_f:
                magic = in_f.read(4)
                if magic == VAULT_MAGIC_V2:
                    file_salt = in_f.read(32)
                    size_raw = in_f.read(8)
                    if len(file_salt) != 32 or len(size_raw) != 8:
                        raise VaultError(500, "Corrupt vault file header")
                    total_size = struct.unpack(">Q", size_raw)[0]
                    if total_size != expected_size:
                        raise VaultError(500, "Vault size tampering detected")
                    file_aes = AESGCM(_derive_file_dek(vmk, file_salt))
                    idx = 0
                    while True:
                        len_bytes = in_f.read(4)
                        if len(len_bytes) == 0:
                            raise VaultError(500, "Truncated encrypted vault file")
                        if len(len_bytes) < 4:
                            raise VaultError(500, "Truncated vault chunk header")
                        ct_len = struct.unpack(">I", len_bytes)[0]
                        if ct_len > max_ct_len:
                            raise VaultError(500, "Vault chunk exceeds maximum size")
                        ct = in_f.read(ct_len)
                        if len(ct) != ct_len:
                            raise VaultError(500, "Truncated vault chunk payload")
                        is_final = 1 if (len(out) + VAULT_CHUNK_SIZE >= total_size) else 0
                        aad = struct.pack(">16s32sQIB", bytes.fromhex(item_id), file_salt, total_size, idx, is_final)
                        plain_chunk = file_aes.decrypt(_v2_chunk_nonce(idx, is_final), ct, aad)
                        out.extend(plain_chunk)
                        idx += 1
                        if is_final:
                            if in_f.read(1) != b"":
                                raise VaultError(500, "Unexpected trailing vault data")
                            break
                elif magic == VAULT_MAGIC_V1:
                    base_nonce = in_f.read(12)
                    size_raw = in_f.read(8)
                    if len(base_nonce) != 12 or len(size_raw) != 8:
                        raise VaultError(500, "Corrupt vault file header")
                    total_size = struct.unpack(">Q", size_raw)[0]
                    if total_size != expected_size:
                        raise VaultError(500, "Vault size tampering detected")
                    idx = 0
                    while len(out) < total_size:
                        len_bytes = in_f.read(4)
                        if len(len_bytes) < 4:
                            raise VaultError(500, "Truncated encrypted vault file")
                        ct_len = struct.unpack(">I", len_bytes)[0]
                        if ct_len > max_ct_len:
                            raise VaultError(500, "Vault chunk exceeds maximum size")
                        ct = in_f.read(ct_len)
                        if len(ct) != ct_len:
                            raise VaultError(500, "Truncated vault chunk payload")
                        aad = f"{item_id}:{idx}".encode("ascii")
                        out.extend(meta_aes.decrypt(_v1_chunk_nonce(base_nonce, idx), ct, aad))
                        idx += 1
                else:
                    raise VaultError(500, "Corrupt vault file header")
        except VaultError:
            raise
        except (InvalidTag, struct.error, ValueError) as exc:
            raise VaultError(500, "Vault integrity check failed") from exc

        if len(out) != expected_size:
            raise VaultError(500, "Vault decrypted size mismatch")
        return meta["name"], meta["mime"], bytes(out)

    def delete_item(self, session_token: str | None, item_id: str) -> bool:
        self._require_vmk(session_token)
        deleted = self.db.execute("DELETE FROM vault_items WHERE id = ?", (item_id,)) > 0
        fmv_path = self.vault_dir / f"{item_id}.fmv"
        if fmv_path.exists():
            fmv_path.unlink()
        return deleted

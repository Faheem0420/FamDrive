"""AES-256-GCM Locked Vault (O(1)-RAM STREAM AEAD, HKDF keys, atomic DB/disk ops)."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile
import threading
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import auth
from .db import Database
from .files import resolve_safe_path
from .fs_utils import retry_win_lock, sanitize_name

VAULT_MAGIC_V1 = b"FMV1"
VAULT_MAGIC_V2 = b"FMV2"
VAULT_CHUNK_SIZE = 1024 * 1024
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024
ITEM_ID_RE = re.compile(r"^[0-9a-f]{32}$")


def _derive_kek(secret: str, salt: bytes) -> bytes:
    with auth.SCRYPT_SEM:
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


def _derive_meta_key(vmk: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"famdrive-vault-meta-salt-v2",
        info=b"famdrive-vault-meta",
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


def _validate_item_id(item_id: str) -> str:
    if not isinstance(item_id, str) or not ITEM_ID_RE.match(item_id):
        raise VaultError(400, "Invalid vault item ID")
    return item_id


def _decrypt_meta(vmk: bytes, item_id: str, meta_nonce: bytes, meta_ct: bytes) -> dict:
    aad = item_id.encode("ascii")
    try:
        plain = AESGCM(_derive_meta_key(vmk)).decrypt(meta_nonce, meta_ct, aad)
    except InvalidTag:
        plain = AESGCM(vmk).decrypt(meta_nonce, meta_ct, aad)
    return json.loads(plain.decode("utf-8"))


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

    @staticmethod
    def _session_key(session_token: str) -> str:
        return auth._hash_session_token(session_token)

    def is_initialized(self) -> bool:
        return self.db.get_setting("vault_pw_wrap") is not None

    def is_unlocked(self, session_token: str | None) -> bool:
        return self._get_vmk(session_token) is not None

    def _get_vmk(self, session_token: str | None) -> bytes | None:
        if not session_token:
            return None
        skey = self._session_key(session_token)
        now = time.monotonic()
        with self.lock_mutex:
            expired = [k for k, (_, ts) in self._unlocked.items() if now - ts > self.idle_seconds]
            for k in expired:
                self._unlocked.pop(k, None)
            entry = self._unlocked.get(skey)
            if entry is None:
                return None
            vmk, _ = entry
            self._unlocked[skey] = (vmk, now)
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
            with self.db.transaction() as conn:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value) VALUES('vault_pw_wrap', ?)",
                    (pw_json,),
                )
                if cur.rowcount != 1:
                    raise VaultError(409, "Vault is already set up")
                conn.execute(
                    "INSERT OR REPLACE INTO settings(key, value) VALUES('vault_rk_wrap', ?)",
                    (rk_json,),
                )
            self._unlocked[self._session_key(session_token)] = (vmk, time.monotonic())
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
            self._unlocked[self._session_key(session_token)] = (vmk, time.monotonic())
        return True

    def reset_passphrase_with_recovery(
        self, recovery_key: str, new_passphrase: str, session_token: str
    ) -> str | None:
        """Verify current recovery key, rotate passphrase + recovery key atomically, and unlock session."""
        if len(new_passphrase) < 8 or len(new_passphrase) > 1024:
            raise VaultError(400, "New vault passphrase must be between 8 and 1024 characters")
        vmk = self._unwrap_vmk("vault_rk_wrap", _normalize_recovery_key(recovery_key), b"famdrive-vault-rk")
        if vmk is None:
            return None

        pw_salt = secrets.token_bytes(16)
        pw_nonce = secrets.token_bytes(12)
        pw_wrap = AESGCM(_derive_kek(new_passphrase, pw_salt)).encrypt(pw_nonce, vmk, b"famdrive-vault-pw")

        new_rk = _format_recovery_key(secrets.token_bytes(20))
        rk_salt = secrets.token_bytes(16)
        rk_nonce = secrets.token_bytes(12)
        rk_wrap = AESGCM(_derive_kek(_normalize_recovery_key(new_rk), rk_salt)).encrypt(
            rk_nonce, vmk, b"famdrive-vault-rk"
        )

        pw_json = json.dumps({"salt": pw_salt.hex(), "nonce": pw_nonce.hex(), "ct": pw_wrap.hex()})
        rk_json = json.dumps({"salt": rk_salt.hex(), "nonce": rk_nonce.hex(), "ct": rk_wrap.hex()})
        with self.lock_mutex:
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES('vault_pw_wrap', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (pw_json,),
                )
                conn.execute(
                    "INSERT INTO settings(key, value) VALUES('vault_rk_wrap', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (rk_json,),
                )
            self._unlocked.clear()
            self._unlocked[self._session_key(session_token)] = (vmk, time.monotonic())
        return new_rk

    def lock(self, session_token: str | None) -> None:
        if session_token:
            skey = self._session_key(session_token)
            with self.lock_mutex:
                self._unlocked.pop(skey, None)

    def lock_all(self) -> None:
        with self.lock_mutex:
            self._unlocked.clear()

    def _encrypt_chunks_to_disk(
        self, vmk: bytes, item_id: str, total_size: int, chunk_iter
    ) -> Path:
        file_salt = secrets.token_bytes(32)
        file_aes = AESGCM(_derive_file_dek(vmk, file_salt))
        fmv_path = self.vault_dir / f"{item_id}.fmv"
        fd, tmp_name = tempfile.mkstemp(dir=self.vault_dir, prefix=f".{item_id}_", suffix=".fmv.tmp")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            with tmp_path.open("wb") as out_f:
                out_f.write(VAULT_MAGIC_V2)
                out_f.write(file_salt)
                out_f.write(struct.pack(">Q", total_size))
                idx = 0
                bytes_done = 0
                if total_size == 0:
                    aad = struct.pack(">16s32sQIB", bytes.fromhex(item_id), file_salt, 0, 0, 1)
                    ct = file_aes.encrypt(_v2_chunk_nonce(0, 1), b"", aad)
                    out_f.write(struct.pack(">I", len(ct)))
                    out_f.write(ct)
                else:
                    for chunk in chunk_iter:
                        if not chunk:
                            continue
                        bytes_done += len(chunk)
                        is_final = 1 if bytes_done >= total_size else 0
                        aad = struct.pack(
                            ">16s32sQIB", bytes.fromhex(item_id), file_salt, total_size, idx, is_final
                        )
                        ct = file_aes.encrypt(_v2_chunk_nonce(idx, is_final), chunk, aad)
                        out_f.write(struct.pack(">I", len(ct)))
                        out_f.write(ct)
                        idx += 1
                    if bytes_done != total_size:
                        raise VaultError(400, "Vault upload byte count mismatch")
            tmp_path.replace(fmv_path)
            return fmv_path
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise

    def encrypt_and_store(self, session_token: str | None, filename: str, mime: str, raw_bytes: bytes) -> dict:
        vmk = self._require_vmk(session_token)
        clean_name = sanitize_name(filename)
        item_id = secrets.token_hex(16)
        total_size = len(raw_bytes)
        meta_aes = AESGCM(_derive_meta_key(vmk))

        meta_nonce = secrets.token_bytes(12)
        meta_plain = json.dumps(
            {"name": clean_name, "mime": mime or "application/octet-stream", "size": total_size}
        ).encode("utf-8")
        meta_ct = meta_aes.encrypt(meta_nonce, meta_plain, item_id.encode("ascii"))

        chunks = (raw_bytes[i:i + VAULT_CHUNK_SIZE] for i in range(0, total_size, VAULT_CHUNK_SIZE))
        fmv_path = self._encrypt_chunks_to_disk(vmk, item_id, total_size, chunks)

        now = time.time()
        try:
            self.db.execute(
                "INSERT INTO vault_items(id, meta_nonce, meta_ct, size_bytes, created_at) VALUES(?, ?, ?, ?, ?)",
                (item_id, meta_nonce, meta_ct, total_size, now),
            )
        except Exception:
            if fmv_path.exists():
                try:
                    fmv_path.unlink()
                except OSError:
                    pass
            raise
        return {
            "id": item_id,
            "name": clean_name,
            "mime": mime or "application/octet-stream",
            "size": total_size,
            "created_at": now,
        }

    def encrypt_and_store_from_file(
        self, session_token: str | None, filename: str, mime: str, src_path: Path, total_size: int
    ) -> dict:
        """Encrypt `src_path` in O(1) RAM chunks into Vault storage with DB/disk rollback."""
        vmk = self._require_vmk(session_token)
        clean_name = sanitize_name(filename)
        item_id = secrets.token_hex(16)
        meta_aes = AESGCM(_derive_meta_key(vmk))

        meta_nonce = secrets.token_bytes(12)
        meta_plain = json.dumps(
            {"name": clean_name, "mime": mime or "application/octet-stream", "size": total_size}
        ).encode("utf-8")
        meta_ct = meta_aes.encrypt(meta_nonce, meta_plain, item_id.encode("ascii"))

        def _read_chunks():
            with src_path.open("rb") as f:
                while True:
                    buf = f.read(VAULT_CHUNK_SIZE)
                    if not buf:
                        break
                    yield buf

        fmv_path = self._encrypt_chunks_to_disk(vmk, item_id, total_size, _read_chunks())

        now = time.time()
        try:
            self.db.execute(
                "INSERT INTO vault_items(id, meta_nonce, meta_ct, size_bytes, created_at) VALUES(?, ?, ?, ?, ?)",
                (item_id, meta_nonce, meta_ct, total_size, now),
            )
        except Exception:
            if fmv_path.exists():
                try:
                    fmv_path.unlink()
                except OSError:
                    pass
            raise
        return {
            "id": item_id,
            "name": clean_name,
            "mime": mime or "application/octet-stream",
            "size": total_size,
            "created_at": now,
        }

    def list_items(self, session_token: str | None) -> list[dict]:
        vmk = self._require_vmk(session_token)
        rows = self.db.fetchall(
            "SELECT id, meta_nonce, meta_ct, size_bytes, created_at FROM vault_items ORDER BY created_at DESC"
        )
        items = []
        for row in rows:
            try:
                meta = _decrypt_meta(vmk, row["id"], row["meta_nonce"], row["meta_ct"])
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

    def open_decrypt_stream(self, session_token: str | None, item_id: str):
        """Validate header/metadata upfront and return `(name, mime, expected_size, chunk_iter)` in O(1) RAM."""
        vmk = self._require_vmk(session_token)
        _validate_item_id(item_id)
        try:
            fmv_path = resolve_safe_path(self.vault_dir, f"{item_id}.fmv")
        except ValueError as exc:
            raise VaultError(400, "Invalid vault item ID") from exc

        row = self.db.fetchone("SELECT id, meta_nonce, meta_ct, size_bytes FROM vault_items WHERE id = ?", (item_id,))
        if row is None:
            raise VaultError(404, "Vault item not found")
        if not fmv_path.exists():
            raise VaultError(404, "Encrypted vault blob missing on disk")

        try:
            meta = _decrypt_meta(vmk, item_id, row["meta_nonce"], row["meta_ct"])
        except (InvalidTag, json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise VaultError(500, "Vault metadata integrity check failed") from exc

        expected_size = row["size_bytes"]
        if "size" in meta and meta["size"] != expected_size:
            raise VaultError(500, "Vault metadata size mismatch")

        in_f = fmv_path.open("rb")
        max_ct_len = VAULT_CHUNK_SIZE + 16
        try:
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
                base_nonce = b""
            elif magic == VAULT_MAGIC_V1:
                base_nonce = in_f.read(12)
                size_raw = in_f.read(8)
                if len(base_nonce) != 12 or len(size_raw) != 8:
                    raise VaultError(500, "Corrupt vault file header")
                total_size = struct.unpack(">Q", size_raw)[0]
                if total_size != expected_size:
                    raise VaultError(500, "Vault size tampering detected")
                file_salt = b""
                file_aes = AESGCM(vmk)
            else:
                raise VaultError(500, "Corrupt vault file header")
        except Exception:
            in_f.close()
            raise

        def _stream_chunks():
            emitted = 0
            idx = 0
            try:
                if magic == VAULT_MAGIC_V2:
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
                        is_final = 1 if (emitted + VAULT_CHUNK_SIZE >= total_size) else 0
                        aad = struct.pack(">16s32sQIB", bytes.fromhex(item_id), file_salt, total_size, idx, is_final)
                        plain_chunk = file_aes.decrypt(_v2_chunk_nonce(idx, is_final), ct, aad)
                        emitted += len(plain_chunk)
                        idx += 1
                        yield plain_chunk
                        if is_final:
                            if in_f.read(1) != b"":
                                raise VaultError(500, "Unexpected trailing vault data")
                            break
                else:
                    while True:
                        len_bytes = in_f.read(4)
                        if total_size == 0 and idx == 0 and len(len_bytes) == 0:
                            break
                        if len(len_bytes) < 4:
                            raise VaultError(500, "Truncated encrypted vault file")
                        ct_len = struct.unpack(">I", len_bytes)[0]
                        if ct_len > max_ct_len:
                            raise VaultError(500, "Vault chunk exceeds maximum size")
                        ct = in_f.read(ct_len)
                        if len(ct) != ct_len:
                            raise VaultError(500, "Truncated vault chunk payload")
                        aad = f"{item_id}:{idx}".encode("ascii")
                        plain_chunk = file_aes.decrypt(_v1_chunk_nonce(base_nonce, idx), ct, aad)
                        emitted += len(plain_chunk)
                        idx += 1
                        yield plain_chunk
                        if emitted >= total_size:
                            break
                    if in_f.read(1) != b"":
                        raise VaultError(500, "Unexpected trailing vault data")

                if emitted != expected_size:
                    raise VaultError(500, "Vault decrypted size mismatch")
            except VaultError:
                raise
            except (InvalidTag, struct.error, ValueError) as exc:
                raise VaultError(500, "Vault integrity check failed") from exc
            finally:
                in_f.close()

        return meta["name"], meta["mime"], expected_size, _stream_chunks()

    def decrypt_item(self, session_token: str | None, item_id: str) -> tuple[str, str, bytes]:
        name, mime, _, chunks = self.open_decrypt_stream(session_token, item_id)
        return name, mime, b"".join(chunks)

    def delete_item(self, session_token: str | None, item_id: str) -> bool:
        self._require_vmk(session_token)
        _validate_item_id(item_id)
        try:
            fmv_path = resolve_safe_path(self.vault_dir, f"{item_id}.fmv")
        except ValueError as exc:
            raise VaultError(400, "Invalid vault item ID") from exc

        row = self.db.fetchone("SELECT id FROM vault_items WHERE id = ?", (item_id,))
        if row is None:
            return False
        if fmv_path.exists():
            retry_win_lock(fmv_path.unlink)
        deleted = self.db.execute("DELETE FROM vault_items WHERE id = ?", (item_id,)) > 0
        return deleted

"""Public download links, burn-after-reading links, and upload-only Drop Links."""
import math
from pathlib import Path
import secrets
import time
from . import compress
from .auth import hash_secret, verify_secret
from .db import Database
from .files import (
    DEFAULT_MIN_FREE_BYTES,
    check_free_disk_space,
    resolve_existing_path,
    resolve_safe_path,
    sanitize_name,
)


class ShareError(Exception):
    """HTTP-mappable share access error."""

    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def create_share(
    db: Database,
    storage_dir: Path,
    kind: str,
    target_path: str,
    label: str = "",
    expires_hours: float | None = None,
    passcode: str | None = None,
    max_downloads: int | None = None,
) -> dict:
    if kind not in ("download", "drop"):
        raise ValueError("Share kind must be 'download' or 'drop'")
    resolved = resolve_existing_path(storage_dir, target_path)
    if not resolved.exists():
        raise FileNotFoundError("Target path not found")
    if kind == "download" and not resolved.is_file():
        raise ValueError("Download share target must be a file")
    if kind == "drop" and not resolved.is_dir():
        raise ValueError("Drop share target must be a folder")

    expires_at = None
    if expires_hours is not None:
        if not math.isfinite(expires_hours) or expires_hours <= 0:
            raise ValueError("expires_hours must be a positive number")
        expires_at = time.time() + float(expires_hours) * 3600.0

    if passcode:
        if len(passcode) > 1024:
            raise ValueError("Passcode too long")
        passcode_hash = hash_secret(passcode)
    else:
        passcode_hash = None

    if max_downloads is not None:
        max_downloads = max(1, int(max_downloads))

    share_id = secrets.token_urlsafe(10)
    now = time.time()
    clean_target = target_path.replace("\\", "/").strip("/")
    clean_label = label.strip() or (compress.logical_name(resolved) if clean_target else "Home Folder")

    db.execute(
        "INSERT INTO shares(id, kind, target_path, label, passcode_hash, max_downloads, download_count, created_at, expires_at) "
        "VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?)",
        (share_id, kind, clean_target, clean_label, passcode_hash, max_downloads, now, expires_at),
    )
    return db.fetchone(
        "SELECT id, kind, target_path, label, (passcode_hash IS NOT NULL) AS has_passcode, "
        "max_downloads, download_count, created_at, expires_at FROM shares WHERE id = ?",
        (share_id,),
    )


def list_shares(db: Database) -> list[dict]:
    rows = db.fetchall(
        "SELECT id, kind, target_path, label, (passcode_hash IS NOT NULL) AS has_passcode, "
        "max_downloads, download_count, created_at, expires_at FROM shares ORDER BY created_at DESC"
    )
    now = time.time()
    for row in rows:
        row["expired"] = bool(row["expires_at"] and row["expires_at"] <= now)
        row["exhausted"] = bool(row["max_downloads"] and row["download_count"] >= row["max_downloads"])
    return rows


def delete_share(db: Database, share_id: str) -> bool:
    return db.execute("DELETE FROM shares WHERE id = ?", (share_id,)) > 0


def get_public_share_meta(db: Database, storage_dir: Path, share_id: str) -> dict | None:
    row = db.fetchone("SELECT * FROM shares WHERE id = ?", (share_id,))
    if row is None:
        return None
    now = time.time()
    expired = bool(row["expires_at"] and row["expires_at"] <= now)
    exhausted = bool(row["max_downloads"] and row["download_count"] >= row["max_downloads"])
    try:
        target = resolve_existing_path(storage_dir, row["target_path"])
        exists = target.exists()
    except ValueError:
        exists = False

    status = "active"
    if not exists:
        status = "missing"
    elif expired:
        status = "expired"
    elif exhausted:
        status = "exhausted"

    downloads_left = None
    if row["max_downloads"] is not None:
        downloads_left = max(0, row["max_downloads"] - row["download_count"])

    needs_passcode = row["passcode_hash"] is not None
    public_label = (
        ("Protected Upload Drop" if row["kind"] == "drop" else "Protected Share")
        if needs_passcode
        else row["label"]
    )

    return {
        "id": row["id"],
        "kind": row["kind"],
        "label": public_label,
        "needs_passcode": needs_passcode,
        "status": status,
        "downloads_left": downloads_left,
        "expires_at": row["expires_at"],
    }


def _check_share_access(row: dict | None, passcode: str | None, *, verify_passcode: bool = True) -> dict:
    if row is None:
        raise ShareError(404, "Share link not found")
    if row["expires_at"] and row["expires_at"] <= time.time():
        raise ShareError(410, "This share link has expired")
    if row["max_downloads"] is not None and row["download_count"] >= row["max_downloads"]:
        label = "Upload limit reached" if row["kind"] == "drop" else "Download limit reached (burn-after-reading)"
        raise ShareError(410, label)
    if verify_passcode and row["passcode_hash"] is not None:
        if not passcode or not verify_secret(passcode, row["passcode_hash"]):
            raise ShareError(401, "Incorrect or missing passcode")
    return row


def verify_share_passcode(row: dict, passcode: str | None) -> None:
    if row["passcode_hash"] is not None:
        if not passcode or not verify_secret(passcode, row["passcode_hash"]):
            raise ShareError(401, "Incorrect or missing passcode")


def authorize_download(db: Database, storage_dir: Path, share_id: str, passcode: str | None = None) -> Path:
    row = db.fetchone("SELECT * FROM shares WHERE id = ?", (share_id,))
    _check_share_access(row, passcode)
    if row["kind"] != "download":
        raise ShareError(400, "This link is an upload drop link, not a download")
    target = resolve_existing_path(storage_dir, row["target_path"])
    if not target.exists() or not target.is_file():
        raise ShareError(404, "Shared file no longer exists")

    with db.lock:
        cur = db.conn.execute(
            "UPDATE shares SET download_count = download_count + 1 "
            "WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)",
            (share_id,),
        )
        db.conn.commit()
        if cur.rowcount != 1:
            raise ShareError(410, "Download limit reached (burn-after-reading)")
    return target


def precheck_drop_share(db: Database, storage_dir: Path, share_id: str) -> tuple[dict, Path]:
    """Fast pre-body drop validation (zero scrypt, rejects 404/400/410 before reading multipart)."""
    row = db.fetchone("SELECT * FROM shares WHERE id = ?", (share_id,))
    _check_share_access(row, None, verify_passcode=False)
    if row["kind"] != "drop":
        raise ShareError(400, "This link is a download link, not a drop link")
    target_dir = resolve_safe_path(storage_dir, row["target_path"])
    if not target_dir.exists() or not target_dir.is_dir():
        raise ShareError(404, "Drop folder no longer exists")
    return row, target_dir


def validate_drop_access(db: Database, storage_dir: Path, share_id: str, passcode: str | None) -> Path:
    row, target_dir = precheck_drop_share(db, storage_dir, share_id)
    verify_share_passcode(row, passcode)
    return target_dir


def save_drop_upload_from_file(
    db: Database,
    target_dir: Path,
    share_id: str,
    filename: str,
    src_tmp_path: Path,
    total_size: int,
    compress_enabled: bool = True,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> dict:
    """Validate filename & disk space BEFORE consuming quota, then commit upload in O(1) RAM."""
    clean_name = sanitize_name(filename)
    check_free_disk_space(target_dir, total_size, min_free_bytes)

    with db.lock:
        cur = db.conn.execute(
            "UPDATE shares SET download_count = download_count + 1 "
            "WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)",
            (share_id,),
        )
        db.conn.commit()
        if cur.rowcount != 1:
            raise ShareError(410, "Upload limit reached")

    dst = compress.write_maybe_compressed_from_file(
        target_dir,
        clean_name,
        src_tmp_path,
        total_size,
        enabled=compress_enabled,
        min_free_bytes=min_free_bytes,
    )
    return {"saved_as": compress.logical_name(dst), "size": total_size}


def save_drop_upload(
    db: Database,
    storage_dir: Path,
    share_id: str,
    passcode: str | None,
    filename: str,
    raw_bytes: bytes,
    compress_enabled: bool = True,
    *,
    already_validated: bool = False,
) -> dict:
    target_dir = (
        precheck_drop_share(db, storage_dir, share_id)[1]
        if already_validated
        else validate_drop_access(db, storage_dir, share_id, passcode)
    )
    clean_name = sanitize_name(filename)
    check_free_disk_space(target_dir, len(raw_bytes))

    with db.lock:
        cur = db.conn.execute(
            "UPDATE shares SET download_count = download_count + 1 "
            "WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)",
            (share_id,),
        )
        db.conn.commit()
        if cur.rowcount != 1:
            raise ShareError(410, "Upload limit reached")

    dst = compress.write_maybe_compressed(target_dir, clean_name, raw_bytes, enabled=compress_enabled)
    return {"saved_as": compress.logical_name(dst), "size": len(raw_bytes)}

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
    invalidate_storage_cache,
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
        max_downloads = int(max_downloads)
        if max_downloads < 1:
            raise ValueError("max_downloads must be at least 1")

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


def update_share_paths_on_rename(db: Database, old_rel: str, new_rel: str) -> None:
    """Keep share targets in sync when a shared file or folder is renamed or moved."""
    old_clean = old_rel.replace("\\", "/").strip("/")
    new_clean = new_rel.replace("\\", "/").strip("/")
    if not old_clean or old_clean == new_clean:
        return
    with db.transaction() as conn:
        rows = conn.execute(
            "SELECT id, target_path FROM shares WHERE target_path = ? OR target_path LIKE ?",
            (old_clean, old_clean + "/%"),
        ).fetchall()
        for row in rows:
            tp = row["target_path"]
            updated = new_clean if tp == old_clean else (new_clean + tp[len(old_clean):])
            conn.execute("UPDATE shares SET target_path = ? WHERE id = ?", (updated, row["id"]))


def delete_shares_for_path(db: Database, rel_path: str) -> None:
    """Remove shares pointing to a deleted file or inside a deleted folder."""
    clean = rel_path.replace("\\", "/").strip("/")
    if not clean:
        return
    db.execute(
        "DELETE FROM shares WHERE target_path = ? OR target_path LIKE ?",
        (clean, clean + "/%"),
    )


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
    # Quick header sanity check for compressed targets before consuming burn count
    if compress.is_fmc_path(target):
        try:
            compress.read_fmc_header(target)
        except ValueError as exc:
            raise ShareError(500, f"Shared file is corrupted: {exc}") from exc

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
    storage_dir: Path,
    target_dir: Path,
    share_id: str,
    filename: str,
    src_tmp_path: Path,
    total_size: int,
    compress_enabled: bool = True,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> dict:
    """Validate & save uploaded file FIRST, then consume quota atomically (never burns quota on failure)."""
    clean_name = sanitize_name(filename)
    check_free_disk_space(target_dir, total_size, min_free_bytes)

    row = db.fetchone("SELECT max_downloads, download_count FROM shares WHERE id = ?", (share_id,))
    if row is None:
        raise ShareError(404, "Share link not found")
    if row["max_downloads"] is not None and row["download_count"] >= row["max_downloads"]:
        raise ShareError(410, "Upload limit reached")

    dst = compress.write_maybe_compressed_from_file(
        target_dir,
        clean_name,
        src_tmp_path,
        total_size,
        enabled=compress_enabled,
        min_free_bytes=min_free_bytes,
    )

    with db.lock:
        cur = db.conn.execute(
            "UPDATE shares SET download_count = download_count + 1 "
            "WHERE id = ? AND (max_downloads IS NULL OR download_count < max_downloads)",
            (share_id,),
        )
        db.conn.commit()
        if cur.rowcount != 1:
            try:
                dst.unlink()
            except OSError:
                pass
            raise ShareError(410, "Upload limit reached")

    invalidate_storage_cache(storage_dir)
    return {"saved_as": compress.logical_name(dst), "size": total_size}

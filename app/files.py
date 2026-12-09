"""File operations, O(1)-RAM resumable chunked uploads, junction safety, search, and thumbnails."""
import hashlib
import io
import json
import math
import mimetypes
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import time
from PIL import Image, ImageOps

from . import compress

Image.MAX_IMAGE_PIXELS = 25_000_000

MAX_UPLOAD_BYTES = 50 * 1024**3  # 50 GiB cap
UPLOAD_TTL_SECONDS = 86400
DEFAULT_MIN_FREE_BYTES = 1024 * 1024 * 1024  # 1 GiB SSD safety floor
DEFAULT_MAX_PENDING_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB pending upload cap

PATH_RESERVE_LOCK = threading.Lock()

WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic", ".avif"}
VIDEO_EXTS = {".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"}
AUDIO_EXTS = {".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac"}
TEXT_EXTS = {".txt", ".md", ".json", ".csv", ".log", ".py", ".js", ".html", ".css", ".yml", ".yaml", ".xml"}

EXTRA_MIMES = {
    ".mp4": "video/mp4",
    ".mov": "video/quicktime",
    ".webm": "video/webm",
    ".mkv": "video/x-matroska",
    ".webp": "image/webp",
    ".m4a": "audio/mp4",
    ".md": "text/markdown",
}


def is_link_or_junction(path: Path) -> bool:
    """Return True if path is a symlink or Windows NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and is_junction():
            return True
        if sys.platform == "win32":
            st = os.lstat(path)
            return bool(getattr(st, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    except OSError:
        return False
    return False


def check_free_disk_space(
    target_dir: Path,
    required_bytes: int = 0,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> None:
    """Reject writes if SSD free space would drop below `min_free_bytes`."""
    probe = target_dir if target_dir.exists() else target_dir.parent
    du = shutil.disk_usage(probe)
    effective_floor = max(0, int(min_free_bytes))
    if du.free - max(0, int(required_bytes)) < effective_floor:
        raise ValueError("Insufficient free disk space on drive")


def resolve_safe_path(root: Path, rel_path: str = "") -> Path:
    """Resolve `rel_path` strictly within `root`, blocking traversal and symlink/junction escapes."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel_path):
        raise ValueError("Invalid path")
    clean = rel_path.replace("\\", "/").strip("/")
    root_resolved = root.resolve()
    if not clean:
        return root_resolved
    parts = [part for part in clean.split("/") if part]
    for part in parts:
        if part in (".", "..") or ":" in part:
            raise ValueError("Path traversal is not allowed")
    candidate = (root_resolved / Path(*parts)).resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise ValueError("Path escapes storage root")
    return candidate


def resolve_existing_path(storage_dir: Path, rel_path: str = "") -> Path:
    """Resolve a logical path, transparently mapping `file.ext` to `file.ext.fmc` if compressed."""
    target = resolve_safe_path(storage_dir, rel_path)
    if target.exists():
        return target
    if target != storage_dir.resolve() and not compress.is_fmc_path(target):
        fmc = target.with_name(target.name + compress.FMC_EXT)
        if fmc.exists():
            return fmc
    return target


def sanitize_name(name: str, strip_fmc: bool = True) -> str:
    """Validate a single file/folder name against traversal, control chars, .famtmp, and Windows traps."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError("Invalid control characters in file name")
    cleaned = Path(name.replace("\\", "/")).name.strip().rstrip(". ")
    if cleaned.lower().endswith(".famtmp"):
        raise ValueError("Temporary file suffix is not allowed")
    if strip_fmc:
        cleaned = compress.strip_fmc_suffixes(cleaned).rstrip(". ")
    if cleaned.lower().endswith(".famtmp"):
        raise ValueError("Temporary file suffix is not allowed")
    if not cleaned or cleaned in (".", "..") or "/" in cleaned or "\\" in cleaned or ":" in cleaned:
        raise ValueError("Invalid file or folder name")
    stem_upper = Path(cleaned).stem.upper()
    if cleaned.upper() in WINDOWS_RESERVED_NAMES or stem_upper in WINDOWS_RESERVED_NAMES:
        raise ValueError("Reserved file name is not allowed")
    return cleaned


def unique_path(directory: Path, filename: str) -> Path:
    """Return a non-colliding path inside `directory`, checking raw and .fmc names."""
    clean = sanitize_name(filename)
    candidate = directory / clean
    if not candidate.exists() and not candidate.with_name(candidate.name + compress.FMC_EXT).exists():
        return candidate
    stem = Path(clean).stem
    suffix = Path(clean).suffix
    idx = 1
    while True:
        alt = directory / f"{stem} ({idx}){suffix}"
        if not alt.exists() and not alt.with_name(alt.name + compress.FMC_EXT).exists():
            return alt
        idx += 1


def classify_file(path: Path) -> tuple[str, str]:
    ext = path.suffix.lower()
    mime = EXTRA_MIMES.get(ext) or mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    if ext in IMAGE_EXTS or mime.startswith("image/"):
        return mime, "image"
    if ext in VIDEO_EXTS or mime.startswith("video/"):
        return mime, "video"
    if ext in AUDIO_EXTS or mime.startswith("audio/"):
        return mime, "audio"
    if ext == ".pdf" or mime == "application/pdf":
        return "application/pdf", "pdf"
    if ext in TEXT_EXTS or mime.startswith("text/"):
        return mime, "text"
    return mime, "other"


def _item_info(storage_root: Path, entry: Path) -> dict:
    stat_res = entry.stat()
    root_res = storage_root.resolve()
    entry_res = entry.resolve()
    if entry_res != root_res and root_res not in entry_res.parents:
        raise ValueError("Path escapes storage root")
    rel = entry_res.relative_to(root_res).as_posix()
    if entry.is_dir():
        return {
            "name": entry.name,
            "path": rel,
            "is_dir": True,
            "size": 0,
            "disk_size": 0,
            "compressed": False,
            "algo": None,
            "saved_bytes": 0,
            "saved_pct": 0.0,
            "mtime": stat_res.st_mtime,
            "mime": "inode/directory",
            "kind": "folder",
        }

    if compress.is_fmc_path(entry):
        name = compress.logical_name(entry)
        logical_rel = rel[:-len(compress.FMC_EXT)]
        mime, kind = classify_file(Path(name))
        try:
            hdr = compress.read_fmc_header(entry)
            size = hdr["original_size"]
            disk_size = hdr["disk_size"]
            algo = hdr["algo"]
            saved_bytes = hdr["saved_bytes"]
            saved_pct = hdr["saved_pct"]
        except ValueError:
            size = stat_res.st_size
            disk_size = stat_res.st_size
            algo = "fmc"
            saved_bytes = 0
            saved_pct = 0.0
        return {
            "name": name,
            "path": logical_rel,
            "is_dir": False,
            "size": size,
            "disk_size": disk_size,
            "compressed": True,
            "algo": algo,
            "saved_bytes": saved_bytes,
            "saved_pct": saved_pct,
            "mtime": stat_res.st_mtime,
            "mime": mime,
            "kind": kind,
        }

    mime, kind = classify_file(entry)
    return {
        "name": entry.name,
        "path": rel,
        "is_dir": False,
        "size": stat_res.st_size,
        "disk_size": stat_res.st_size,
        "compressed": False,
        "algo": None,
        "saved_bytes": 0,
        "saved_pct": 0.0,
        "mtime": stat_res.st_mtime,
        "mime": mime,
        "kind": kind,
    }


def list_directory(storage_dir: Path, rel_path: str = "") -> list[dict]:
    target = resolve_safe_path(storage_dir, rel_path)
    if not target.exists() or not target.is_dir():
        raise FileNotFoundError("Folder not found")
    items = []
    for p in target.iterdir():
        if is_link_or_junction(p) or p.name.endswith(".famtmp"):
            continue
        try:
            items.append(_item_info(storage_dir, p))
        except (ValueError, OSError):
            continue
    items.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
    return items


def create_folder(storage_dir: Path, parent_rel: str, name: str) -> dict:
    parent = resolve_safe_path(storage_dir, parent_rel)
    if not parent.exists() or not parent.is_dir():
        raise FileNotFoundError("Parent folder not found")
    clean = sanitize_name(name)
    target = parent / clean
    fmc_collision = parent / (clean + compress.FMC_EXT)
    if target.exists() or fmc_collision.exists():
        raise FileExistsError("An item with that name already exists")
    target.mkdir(parents=False, exist_ok=False)
    return _item_info(storage_dir, target)


def rename_item(storage_dir: Path, rel_path: str, new_name: str) -> dict:
    src = resolve_existing_path(storage_dir, rel_path)
    if src == storage_dir.resolve() or not src.exists():
        raise FileNotFoundError("Item not found")
    clean = sanitize_name(new_name)
    dst_logical = src.parent / clean
    dst_fmc = src.parent / (clean + compress.FMC_EXT)
    if dst_logical.exists() or dst_fmc.exists():
        raise FileExistsError("Destination name already exists")
    dst = dst_fmc if (src.is_file() and compress.is_fmc_path(src)) else dst_logical
    src.rename(dst)
    return _item_info(storage_dir, dst)


def move_item(storage_dir: Path, src_rel: str, dst_folder_rel: str) -> dict:
    src = resolve_existing_path(storage_dir, src_rel)
    dst_dir = resolve_safe_path(storage_dir, dst_folder_rel)
    if src == storage_dir.resolve() or not src.exists():
        raise FileNotFoundError("Source item not found")
    if not dst_dir.exists() or not dst_dir.is_dir():
        raise FileNotFoundError("Destination folder not found")
    if src.is_dir() and (dst_dir == src or src in dst_dir.parents):
        raise ValueError("Cannot move a folder into itself")
    base_name = compress.logical_name(src) if src.is_file() else src.name
    if (dst_dir / base_name).exists() or (dst_dir / (base_name + compress.FMC_EXT)).exists():
        raise FileExistsError("An item with that name already exists in the destination folder")
    dst = dst_dir / src.name
    shutil.move(str(src), str(dst))
    return _item_info(storage_dir, dst)


def delete_item(storage_dir: Path, rel_path: str) -> None:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in rel_path):
        raise ValueError("Invalid path")
    clean = rel_path.replace("\\", "/").strip("/")
    parts = [p for p in clean.split("/") if p]
    for part in parts:
        if part in (".", "..") or ":" in part:
            raise ValueError("Path traversal is not allowed")
    raw_target = storage_dir.resolve().joinpath(*parts) if parts else storage_dir.resolve()
    if is_link_or_junction(raw_target):
        if raw_target.is_dir() and not raw_target.is_symlink():
            os.rmdir(raw_target)
        else:
            raw_target.unlink()
        return

    target = resolve_existing_path(storage_dir, rel_path)
    if target == storage_dir.resolve() or not target.exists():
        raise FileNotFoundError("Item not found")
    if target.is_dir():
        shutil.rmtree(target)
    else:
        target.unlink()


def search_files(storage_dir: Path, query: str, limit: int = 200) -> list[dict]:
    needle = query.strip().lower()
    if not needle:
        return []
    matches = []
    root = storage_dir.resolve()
    for p in root.rglob("*"):
        if is_link_or_junction(p) or p.name.endswith(".famtmp"):
            continue
        disp_name = compress.logical_name(p) if p.is_file() else p.name
        if needle in disp_name.lower():
            try:
                matches.append(_item_info(root, p))
            except (ValueError, OSError):
                continue
            if len(matches) >= limit:
                break
    matches.sort(key=lambda item: (not item["is_dir"], item["name"].lower()))
    return matches


def disk_usage(storage_dir: Path) -> dict:
    root = storage_dir.resolve()
    used_bytes = 0
    logical_bytes = 0
    compressed_files = 0
    for p in root.rglob("*"):
        if is_link_or_junction(p) or not p.is_file() or p.name.endswith(".famtmp"):
            continue
        sz = p.stat().st_size
        used_bytes += sz
        if compress.is_fmc_path(p):
            try:
                hdr = compress.read_fmc_header(p)
                logical_bytes += hdr["original_size"]
                compressed_files += 1
            except ValueError:
                logical_bytes += sz
        else:
            logical_bytes += sz
    du = shutil.disk_usage(root)
    return {
        "used_bytes": used_bytes,
        "logical_bytes": logical_bytes,
        "saved_bytes": max(0, logical_bytes - used_bytes),
        "compressed_files": compressed_files,
        "disk_free_bytes": du.free,
        "disk_total_bytes": du.total,
    }


# --- Resumable chunked uploads ---


def _prune_stale_uploads(uploads_dir: Path) -> None:
    cutoff = time.time() - UPLOAD_TTL_SECONDS
    for entry in uploads_dir.iterdir():
        if entry.is_dir():
            try:
                if entry.stat().st_mtime < cutoff:
                    shutil.rmtree(entry, ignore_errors=True)
            except OSError:
                pass


def _pending_upload_bytes(uploads_dir: Path) -> int:
    total = 0
    for entry in uploads_dir.rglob("*"):
        try:
            if entry.is_file() and (entry.name.endswith(".part") or entry.name.endswith(".tmp") or entry.name.endswith(".famtmp")):
                total += entry.stat().st_size
        except OSError:
            pass
    return total


def init_upload(
    uploads_dir: Path,
    folder: str,
    filename: str,
    total_size: int,
    chunk_size: int,
    session_scope: str = "",
    max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> dict:
    _prune_stale_uploads(uploads_dir)
    clean_name = sanitize_name(filename)
    clean_folder = folder.replace("\\", "/").strip("/")
    if total_size < 0 or total_size > MAX_UPLOAD_BYTES or chunk_size <= 0:
        raise ValueError("Invalid size or chunk_size")
    check_free_disk_space(uploads_dir, 0, min_free_bytes)
    if _pending_upload_bytes(uploads_dir) >= max_pending_bytes:
        raise ValueError("Pending upload storage quota exceeded")

    key_raw = f"{session_scope}\n{clean_folder}\n{clean_name}\n{total_size}\n{chunk_size}".encode("utf-8")
    upload_id = hashlib.sha256(key_raw).hexdigest()[:24]
    job_dir = uploads_dir / upload_id
    job_dir.mkdir(parents=True, exist_ok=True)
    total_chunks = math.ceil(total_size / chunk_size) if total_size > 0 else 0
    meta_path = job_dir / "meta.json"
    meta = {
        "upload_id": upload_id,
        "session_hash": session_scope,
        "folder": clean_folder,
        "filename": clean_name,
        "total_size": total_size,
        "chunk_size": chunk_size,
        "total_chunks": total_chunks,
    }
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    uploaded = []
    for part in job_dir.iterdir():
        if part.is_file() and part.name.endswith(".part"):
            try:
                idx = int(part.stem)
            except ValueError:
                continue
            if 0 <= idx < total_chunks:
                expected_len = chunk_size if idx < total_chunks - 1 else (total_size - idx * chunk_size)
                if part.stat().st_size == expected_len:
                    uploaded.append(idx)
    uploaded.sort()
    return {
        "upload_id": upload_id,
        "folder": clean_folder,
        "filename": clean_name,
        "total_size": total_size,
        "chunk_size": chunk_size,
        "total_chunks": total_chunks,
        "uploaded_chunks": uploaded,
    }


def verify_upload_chunk_target(uploads_dir: Path, upload_id: str, index: int, session_scope: str = "") -> dict:
    """Validate upload_id existence, session ownership, and chunk index before reading request body."""
    job_dir = resolve_safe_path(uploads_dir, upload_id)
    meta_path = job_dir / "meta.json"
    if not meta_path.exists():
        raise FileNotFoundError("Upload session not found")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    owner = meta.get("session_hash", "")
    if owner and owner != session_scope:
        raise PermissionError("Upload belongs to another session")
    if index < 0 or index >= meta["total_chunks"]:
        raise ValueError("Chunk index out of range")
    return meta


def save_chunk(
    uploads_dir: Path,
    upload_id: str,
    index: int,
    data: bytes,
    session_scope: str = "",
    max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> None:
    meta = verify_upload_chunk_target(uploads_dir, upload_id, index, session_scope)
    if len(data) > meta["chunk_size"]:
        raise ValueError("Chunk exceeds configured chunk_size")
    check_free_disk_space(uploads_dir, len(data), min_free_bytes)
    job_dir = resolve_safe_path(uploads_dir, upload_id)
    part_path = job_dir / f"{index}.part"
    existing_len = part_path.stat().st_size if part_path.exists() else 0
    if _pending_upload_bytes(uploads_dir) - existing_len + len(data) > max_pending_bytes:
        raise ValueError("Pending upload storage quota exceeded")

    fd, tmp_name = tempfile.mkstemp(dir=job_dir, prefix=f".{index}_", suffix=".tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.write_bytes(data)
        tmp_path.replace(part_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _iter_parts(job_dir: Path, total_chunks: int):
    for idx in range(total_chunks):
        yield (job_dir / f"{idx}.part").read_bytes()


def _probe_parts(job_dir: Path, total_chunks: int, total_size: int) -> bool:
    if total_chunks == 0:
        return False
    first = (job_dir / "0.part").read_bytes()
    if compress._looks_already_compressed(first[:32]):
        return False
    if total_size <= 128 * 1024:
        return True
    slices = [first[:32768]]
    if total_chunks > 1:
        mid_idx = total_chunks // 2
        slices.append((job_dir / f"{mid_idx}.part").read_bytes()[:32768])
        slices.append((job_dir / f"{total_chunks - 1}.part").read_bytes()[-32768:])
    return compress.probe_compressible_bytes(b"".join(slices))


def complete_upload(
    uploads_dir: Path,
    storage_dir: Path,
    upload_id: str,
    compress_enabled: bool = True,
    session_scope: str = "",
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
) -> dict:
    job_dir = resolve_safe_path(uploads_dir, upload_id)
    meta_path = job_dir / "meta.json"
    if not meta_path.exists():
        raise FileNotFoundError("Upload session not found")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    owner = meta.get("session_hash", "")
    if owner and owner != session_scope:
        raise PermissionError("Upload belongs to another session")

    dst_dir = resolve_safe_path(storage_dir, meta["folder"])
    if not dst_dir.exists() or not dst_dir.is_dir():
        raise FileNotFoundError("Target folder not found")

    total_chunks = meta["total_chunks"]
    for idx in range(total_chunks):
        if not (job_dir / f"{idx}.part").exists():
            raise ValueError(f"Missing chunk {idx}")

    check_free_disk_space(storage_dir, meta["total_size"], min_free_bytes)

    fd, tmp_name = tempfile.mkstemp(dir=dst_dir, prefix=".up_", suffix=".famtmp")
    os.close(fd)
    tmp_stage = Path(tmp_name)
    final_path = None
    is_compressed = False

    try:
        if compress_enabled and compress.should_try_compress(meta["filename"], meta["total_size"]):
            if compress._is_jpeg_name(meta["filename"]):
                raw = b"".join(_iter_parts(job_dir, total_chunks))
                if len(raw) != meta["total_size"]:
                    raise ValueError("Uploaded byte count mismatch")
                framed, did_compress, _ = compress.compress_bytes(raw, meta["filename"])
                tmp_stage.write_bytes(framed)
                is_compressed = did_compress
            elif _probe_parts(job_dir, total_chunks, meta["total_size"]):
                did_compress, info = compress.compress_stream_to_fmc(
                    _iter_parts(job_dir, total_chunks), meta["total_size"], tmp_stage, meta["filename"]
                )
                if info["original_size"] != meta["total_size"]:
                    raise ValueError("Uploaded byte count mismatch")
                is_compressed = did_compress

        if not is_compressed:
            written = 0
            with tmp_stage.open("wb") as out_f:
                for chunk_bytes in _iter_parts(job_dir, total_chunks):
                    out_f.write(chunk_bytes)
                    written += len(chunk_bytes)
            if written != meta["total_size"]:
                raise ValueError("Uploaded byte count mismatch")

        with PATH_RESERVE_LOCK:
            base_path = unique_path(dst_dir, meta["filename"])
            final_path = base_path.with_name(base_path.name + compress.FMC_EXT) if is_compressed else base_path
            tmp_stage.replace(final_path)
    except Exception:
        if tmp_stage.exists():
            tmp_stage.unlink()
        raise

    shutil.rmtree(job_dir, ignore_errors=True)
    return _item_info(storage_dir, final_path)


# --- Gallery & Thumbnails ---


def list_gallery(storage_dir: Path) -> list[dict]:
    root = storage_dir.resolve()
    items = []
    for p in root.rglob("*"):
        if not is_link_or_junction(p) and p.is_file() and not p.name.endswith(".famtmp"):
            try:
                info = _item_info(root, p)
            except (ValueError, OSError):
                continue
            if info["kind"] in ("image", "video"):
                items.append(info)
    items.sort(key=lambda item: item["mtime"], reverse=True)
    return items


def get_or_create_thumbnail(storage_dir: Path, thumbs_dir: Path, rel_path: str) -> Path:
    src = resolve_existing_path(storage_dir, rel_path)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError("File not found")
    logical_p = Path(compress.logical_name(src))
    if logical_p.suffix.lower() == ".svg":
        raise ValueError("Thumbnails are not generated for SVG images")
    _, kind = classify_file(logical_p)
    if kind != "image":
        raise ValueError("Thumbnails are only generated for images")

    stat_res = src.stat()
    key = hashlib.sha256(f"{rel_path}:{stat_res.st_mtime_ns}:{stat_res.st_size}".encode("utf-8")).hexdigest()[:32]
    thumb_path = thumbs_dir / f"{key}.jpg"
    if thumb_path.exists():
        return thumb_path

    fd, tmp_name = tempfile.mkstemp(dir=thumbs_dir, prefix=f".{key}_", suffix=".tmp.jpg")
    os.close(fd)
    tmp_thumb = Path(tmp_name)
    try:
        img_source = io.BytesIO(compress.decompress_file(src)) if compress.is_fmc_path(src) else src
        with Image.open(img_source) as img:
            if img.size[0] * img.size[1] > Image.MAX_IMAGE_PIXELS:
                raise ValueError("Image resolution exceeds thumbnail limit")
            img = ImageOps.exif_transpose(img)
            if img.mode != "RGB":
                img = img.convert("RGB")
            img.thumbnail((420, 420))
            img.save(tmp_thumb, format="JPEG", quality=82, optimize=True)
        tmp_thumb.replace(thumb_path)
    except (Image.DecompressionBombError, OSError, ValueError) as exc:
        if tmp_thumb.exists():
            tmp_thumb.unlink()
        raise ValueError("Invalid or unsupported image file") from exc
    return thumb_path

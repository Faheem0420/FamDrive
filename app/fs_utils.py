"""Shared filesystem validation, symlink/junction guards, locking, and Win32 retry helpers."""
import os
from pathlib import Path
import shutil
import stat
import sys
import threading
import time

FMC_EXT = ".fmc"
DEFAULT_MIN_FREE_BYTES = 1024 * 1024 * 1024  # 1 GiB SSD safety floor
MAX_COMPONENT_CHARS = 200

PATH_RESERVE_LOCK = threading.Lock()

WINDOWS_ILLEGAL_CHARS = set('<>"|?*')
WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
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


def strip_fmc_suffixes(name: str) -> str:
    cleaned = name.strip()
    while cleaned.lower().endswith(FMC_EXT):
        cleaned = cleaned[:-len(FMC_EXT)].strip()
    return cleaned or "file"


def sanitize_name(name: str, strip_fmc: bool = True) -> str:
    """Validate a single file/folder name against traversal, control chars, .famtmp, and Windows traps."""
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
        raise ValueError("Invalid control characters in file name")
    cleaned = Path(name.replace("\\", "/")).name.strip().rstrip(". ")
    if cleaned.lower().endswith(".famtmp"):
        raise ValueError("Temporary file suffix is not allowed")
    if strip_fmc:
        cleaned = strip_fmc_suffixes(cleaned).rstrip(". ")
    if cleaned.lower().endswith(".famtmp"):
        raise ValueError("Temporary file suffix is not allowed")
    if (
        not cleaned
        or len(cleaned) > MAX_COMPONENT_CHARS
        or cleaned in (".", "..")
        or "/" in cleaned
        or "\\" in cleaned
        or ":" in cleaned
        or any(ch in WINDOWS_ILLEGAL_CHARS for ch in cleaned)
    ):
        raise ValueError("Invalid file or folder name")
    stem_upper = Path(cleaned).stem.upper()
    if cleaned.upper() in WINDOWS_RESERVED_NAMES or stem_upper in WINDOWS_RESERVED_NAMES:
        raise ValueError("Reserved file name is not allowed")
    return cleaned


def retry_win_lock(fn, retries: int = 3, delay: float = 0.15):
    """Retry short-lived Windows file-sharing violations (WinError 32 / PermissionError)."""
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            return fn()
        except OSError as exc:
            last_exc = exc
            winerr = getattr(exc, "winerror", None)
            if winerr == 32 or (sys.platform == "win32" and isinstance(exc, PermissionError)):
                if attempt < retries - 1:
                    time.sleep(delay * (attempt + 1))
                    continue
            raise
    assert last_exc is not None
    raise last_exc

"""Configuration, centralized limits, and cached LAN IP detection for FamDrive."""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import socket
import threading
import time

_NET_LOCK = threading.Lock()
_LAN_CACHE: tuple[str, float] | None = None
_ADDRS_CACHE: tuple[set[str], float] | None = None
_CACHE_TTL_S = 30.0


def _is_usable_private_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback and not addr.is_link_local and addr.is_private


def get_local_ipv4_addrs() -> set[str]:
    """Return cached local IPv4 interface addresses (30s TTL) without blocking per-request."""
    global _ADDRS_CACHE
    now = time.monotonic()
    with _NET_LOCK:
        if _ADDRS_CACHE is not None and (now - _ADDRS_CACHE[1]) < _CACHE_TTL_S:
            return set(_ADDRS_CACHE[0])

    addrs: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("169.254."):
                addrs.add(ip.lower())
    except OSError:
        pass

    with _NET_LOCK:
        _ADDRS_CACHE = (addrs, now)
    return set(addrs)


def detect_lan_ip() -> str:
    """Return this machine's local Wi-Fi/LAN IPv4 address (cached 30s + offline fallback)."""
    global _LAN_CACHE
    override = (os.environ.get("FAMDRIVE_LAN_IP") or "").strip()
    if override:
        return override

    now = time.monotonic()
    with _NET_LOCK:
        if _LAN_CACHE is not None and (now - _LAN_CACHE[1]) < _CACHE_TTL_S:
            return _LAN_CACHE[0]

    ip = "127.0.0.1"
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        candidate = sock.getsockname()[0]
        if candidate and not candidate.startswith("169.254."):
            ip = candidate
    except OSError:
        pass
    finally:
        sock.close()

    if ip == "127.0.0.1":
        candidates = sorted(a for a in get_local_ipv4_addrs() if _is_usable_private_ipv4(a))
        preferred = [a for a in candidates if a.startswith("192.168.")] or [a for a in candidates if a.startswith("10.")] or candidates
        if preferred:
            ip = preferred[0]

    with _NET_LOCK:
        _LAN_CACHE = (ip, now)
    return ip


@dataclass(frozen=True)
class AppConfig:
    """Paths and runtime settings for a FamDrive instance."""

    base_dir: Path
    storage_dir: Path
    vault_dir: Path
    data_dir: Path
    thumbs_dir: Path
    uploads_dir: Path
    db_path: Path
    port: int = 8080
    chunk_size: int = 2 * 1024 * 1024
    vault_idle_seconds: int = 900
    min_free_disk_bytes: int = 1024 * 1024 * 1024
    max_pending_upload_bytes: int = 2 * 1024 * 1024 * 1024
    max_drop_bytes: int = 95 * 1024 * 1024  # Stays under Cloudflare's 100 MB request cap
    max_vault_bytes: int = 100 * 1024 * 1024
    max_thumbs: int = 500

    @classmethod
    def from_base_dir(cls, base_dir: Path | None = None, port: int | None = None) -> "AppConfig":
        root = Path(base_dir).resolve() if base_dir is not None else Path(__file__).resolve().parent.parent
        data_dir = root / "data"
        eff_port = int(port) if port is not None else int(os.environ.get("FAMDRIVE_PORT", "8080"))
        cfg = cls(
            base_dir=root,
            storage_dir=root / "storage",
            vault_dir=root / "vault_storage",
            data_dir=data_dir,
            thumbs_dir=data_dir / "thumbs",
            uploads_dir=data_dir / "uploads",
            db_path=data_dir / "famdrive.db",
            port=eff_port,
            min_free_disk_bytes=int(os.environ.get("FAMDRIVE_MIN_FREE_BYTES", str(1024 * 1024 * 1024))),
            max_pending_upload_bytes=int(os.environ.get("FAMDRIVE_MAX_PENDING_BYTES", str(2 * 1024 * 1024 * 1024))),
            max_drop_bytes=int(os.environ.get("FAMDRIVE_MAX_DROP_BYTES", str(95 * 1024 * 1024))),
            max_vault_bytes=int(os.environ.get("FAMDRIVE_MAX_VAULT_BYTES", str(100 * 1024 * 1024))),
            max_thumbs=int(os.environ.get("FAMDRIVE_MAX_THUMBS", "500")),
        )
        for directory in (cfg.storage_dir, cfg.vault_dir, cfg.data_dir, cfg.thumbs_dir, cfg.uploads_dir):
            directory.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
        return cfg

"""Configuration and LAN IP detection for FamDrive."""
from dataclasses import dataclass
import os
from pathlib import Path
import socket


def detect_lan_ip() -> str:
    """Return this machine's local Wi-Fi/LAN IP address without sending packets."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        return ip or "127.0.0.1"
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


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

    @classmethod
    def from_base_dir(cls, base_dir: Path | None = None) -> "AppConfig":
        root = Path(base_dir).resolve() if base_dir is not None else Path(__file__).resolve().parent.parent
        data_dir = root / "data"
        cfg = cls(
            base_dir=root,
            storage_dir=root / "storage",
            vault_dir=root / "vault_storage",
            data_dir=data_dir,
            thumbs_dir=data_dir / "thumbs",
            uploads_dir=data_dir / "uploads",
            db_path=data_dir / "famdrive.db",
            port=int(os.environ.get("FAMDRIVE_PORT", "8080")),
            min_free_disk_bytes=int(os.environ.get("FAMDRIVE_MIN_FREE_BYTES", str(1024 * 1024 * 1024))),
            max_pending_upload_bytes=int(os.environ.get("FAMDRIVE_MAX_PENDING_BYTES", str(2 * 1024 * 1024 * 1024))),
        )
        for directory in (cfg.storage_dir, cfg.vault_dir, cfg.data_dir, cfg.thumbs_dir, cfg.uploads_dir):
            directory.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(directory, 0o700)
                except OSError:
                    pass
        return cfg

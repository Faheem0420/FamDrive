"""Built-in Cloudflare Tunnel manager (hardened binary resolution, URL validation, env token)."""
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from urllib.parse import urlparse
import urllib.request

TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
_DOWNLOAD_LOCK = threading.Lock()


def validate_custom_url(raw_url: str | None) -> str | None:
    if raw_url is None:
        return None
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise ValueError("Invalid custom tunnel URL")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Custom URL must start with http:// or https://")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")


def cloudflared_download_url() -> tuple[str, bool]:
    """Return (download_url, is_tgz) for the current OS and CPU architecture."""
    base = "https://github.com/cloudflare/cloudflared/releases/latest/download"
    machine = platform.machine().lower()
    is_arm64 = machine in ("arm64", "aarch64")

    if sys.platform == "win32":
        return f"{base}/cloudflared-windows-amd64.exe", False
    if sys.platform == "darwin":
        arch = "arm64" if is_arm64 else "amd64"
        return f"{base}/cloudflared-darwin-{arch}.tgz", True
    if is_arm64:
        return f"{base}/cloudflared-linux-arm64", False
    if machine.startswith("arm"):
        return f"{base}/cloudflared-linux-arm", False
    return f"{base}/cloudflared-linux-amd64", False


def _local_binary_path(bin_dir: Path) -> Path:
    name = "cloudflared.exe" if sys.platform == "win32" else "cloudflared"
    return bin_dir / name


def _safe_system_path() -> str:
    """Return PATH filtered to absolute directories (prevents Windows CWD hijacking)."""
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p and Path(p).is_absolute()]
    return os.pathsep.join(parts)


def find_cloudflared(bin_dir: Path) -> Path | None:
    """Locate cloudflared in safe system PATH or FamDrive's local bin directory."""
    safe_path = _safe_system_path()
    if safe_path:
        on_path = shutil.which("cloudflared", path=safe_path)
        if on_path:
            return Path(on_path)
    local = _local_binary_path(bin_dir)
    return local if local.exists() and local.is_file() else None


def _verify_optional_sha256(path: Path) -> None:
    expected = (os.environ.get("FAMDRIVE_CLOUDFLARED_SHA256") or "").strip().lower()
    if not expected:
        return
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    if h.hexdigest() != expected:
        raise RuntimeError("cloudflared SHA-256 verification failed")


def ensure_cloudflared(bin_dir: Path) -> Path:
    """Return a ready cloudflared binary, downloading the official release atomically if needed."""
    with _DOWNLOAD_LOCK:
        existing = find_cloudflared(bin_dir)
        if existing is not None:
            return existing

        bin_dir.mkdir(parents=True, exist_ok=True)
        url, is_tgz = cloudflared_download_url()
        target = _local_binary_path(bin_dir)
        fd, tmp_name = tempfile.mkstemp(dir=bin_dir, prefix="cf_dl_")
        os.close(fd)
        tmp_dl = Path(tmp_name)

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "FamDrive/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp, tmp_dl.open("wb") as out_f:
                shutil.copyfileobj(resp, out_f)

            if is_tgz:
                with tarfile.open(tmp_dl, "r:gz") as tf:
                    member = next(
                        (m for m in tf.getmembers() if m.isreg() and Path(m.name).name == "cloudflared"),
                        None,
                    )
                    if member is None:
                        raise RuntimeError("cloudflared binary not found inside downloaded archive")
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        raise RuntimeError("Failed to extract cloudflared binary")
                    fd2, ex_name = tempfile.mkstemp(dir=bin_dir, prefix="cf_ex_")
                    os.close(fd2)
                    tmp_bin = Path(ex_name)
                    try:
                        with tmp_bin.open("wb") as out_f:
                            shutil.copyfileobj(extracted, out_f)
                        _verify_optional_sha256(tmp_bin)
                        tmp_bin.replace(target)
                    except Exception:
                        if tmp_bin.exists():
                            tmp_bin.unlink()
                        raise
            else:
                _verify_optional_sha256(tmp_dl)
                tmp_dl.replace(target)

            if sys.platform != "win32":
                target.chmod(0o755)
            return target
        finally:
            if tmp_dl.exists():
                tmp_dl.unlink()


class TunnelManager:
    """Manages a child cloudflared process and exposes live HTTPS tunnel status."""

    def __init__(self, bin_dir: Path, local_port: int, binary_override: list[str] | None = None):
        self.bin_dir = Path(bin_dir)
        self.local_port = int(local_port)
        self.binary_override = list(binary_override) if binary_override else None
        self.lock = threading.Lock()
        self.status = "stopped"
        self.public_url: str | None = None
        self.error: str | None = None
        self.mode: str | None = None
        self.proc: subprocess.Popen | None = None
        self._generation = 0

    def snapshot(self) -> dict:
        with self.lock:
            ready = bool(self.binary_override) or (find_cloudflared(self.bin_dir) is not None)
            return {
                "status": self.status,
                "public_url": self.public_url,
                "error": self.error,
                "mode": self.mode,
                "binary_ready": ready,
            }

    def start(self, token: str | None = None, custom_url: str | None = None) -> dict:
        eff_token = (token or os.environ.get("FAMDRIVE_TUNNEL_TOKEN") or "").strip() or None
        eff_url = validate_custom_url(custom_url or os.environ.get("FAMDRIVE_PUBLIC_URL"))

        with self.lock:
            if self.status in ("downloading", "starting", "running"):
                return {
                    "status": self.status,
                    "public_url": self.public_url,
                    "error": self.error,
                    "mode": self.mode,
                    "binary_ready": bool(self.binary_override) or (find_cloudflared(self.bin_dir) is not None),
                }
            self._generation += 1
            gen = self._generation
            self.error = None
            self.public_url = None
            self.mode = "named" if eff_token else "quick"
            self.status = "starting"

        threading.Thread(
            target=self._run_worker,
            args=(gen, eff_token, eff_url),
            daemon=True,
        ).start()
        return self.snapshot()

    def _run_worker(self, gen: int, token: str | None, custom_url: str | None) -> None:
        try:
            if self.binary_override:
                cmd_prefix = list(self.binary_override)
            else:
                binary = find_cloudflared(self.bin_dir)
                if binary is None:
                    with self.lock:
                        if gen != self._generation:
                            return
                        self.status = "downloading"
                    binary = ensure_cloudflared(self.bin_dir)
                cmd_prefix = [str(binary)]

            with self.lock:
                if gen != self._generation:
                    return
                self.status = "starting"

            env = dict(os.environ)
            if token:
                cmd = [*cmd_prefix, "tunnel", "--no-autoupdate", "run"]
                env["TUNNEL_TOKEN"] = token
            else:
                cmd = [*cmd_prefix, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{self.local_port}"]

            kwargs = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT,
                "text": True,
                "bufsize": 1,
                "env": env,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

            proc = subprocess.Popen(cmd, **kwargs)
            with self.lock:
                if gen != self._generation:
                    proc.terminate()
                    return
                self.proc = proc
                if token:
                    self.public_url = custom_url
                    self.status = "running"

            last_line = ""
            if proc.stdout is not None:
                for line in proc.stdout:
                    text = line.strip()
                    if text:
                        last_line = text
                    if not token:
                        match = TRYCLOUDFLARE_RE.search(text)
                        if match:
                            with self.lock:
                                if gen == self._generation:
                                    self.public_url = match.group(0)
                                    self.status = "running"

            rc = proc.wait()
            with self.lock:
                if gen == self._generation:
                    self.proc = None
                    was_running = self.status == "running"
                    self.public_url = None
                    self.status = "error"
                    self.error = (
                        f"Tunnel closed unexpectedly (code {rc})"
                        if was_running
                        else (last_line or f"cloudflared exited with code {rc}")
                    )
        except Exception as exc:
            with self.lock:
                if gen == self._generation:
                    self.proc = None
                    self.public_url = None
                    self.status = "error"
                    self.error = str(exc)

    def wait_until_ready(self, timeout_s: float = 30.0) -> str | None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            snap = self.snapshot()
            if snap["status"] == "running":
                return snap["public_url"]
            if snap["status"] in ("error", "stopped"):
                return None
            time.sleep(0.2)
        return None

    def stop(self) -> dict:
        with self.lock:
            self._generation += 1
            proc = self.proc
            self.proc = None
            self.status = "stopped"
            self.public_url = None
            self.error = None
            self.mode = None

        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

        return self.snapshot()

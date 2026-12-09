"""Built-in Cloudflare Tunnel manager (pinned SHA-256, safe binary lookup, strict URLs, minimal env)."""
import atexit
from collections import deque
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
import weakref

TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
_ERR_LINE_RE = re.compile(r"\b(ERR|FTL|failed|error|unable|timeout|timed out|x509)\b", re.IGNORECASE)
_DOWNLOAD_LOCK = threading.Lock()

CLOUDFLARED_VERSION = "2026.12.0"
CLOUDFLARED_SHA256 = {
    "cloudflared-windows-amd64.exe": "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba",
    "cloudflared-darwin-amd64.tgz": "0a36e20797f48bf8db09baa95a99a5f1293ebdc027b46ad9bc82b3166e0d791b",
    "cloudflared-darwin-arm64.tgz": "95b34a85e06aa1d11e3b62fc305fa41078f33db0774f9c6ef5a298f52b1ba9dc",
    "cloudflared-linux-amd64": "55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef",
    "cloudflared-linux-arm64": "113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373",
    "cloudflared-linux-arm": "df03c66aee487f6b4e51329ae170eb1179ccfd967bf0bca9e992966bc36a04a0",
}

_ALLOWED_ENV_KEYS = (
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


def validate_custom_url(raw_url: str | None) -> str | None:
    if raw_url is None:
        return None
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("Invalid custom tunnel URL")
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError("Custom URL must start with https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Custom URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("Custom URL must not contain query parameters or fragments")
    return f"https://{parsed.netloc}{parsed.path}".rstrip("/")


def cloudflared_download_url() -> tuple[str, bool, str]:
    """Return (download_url, is_tgz, asset_name) for pinned cloudflared release."""
    base = f"https://github.com/cloudflare/cloudflared/releases/download/{CLOUDFLARED_VERSION}"
    machine = platform.machine().lower()
    is_arm64 = machine in ("arm64", "aarch64")

    if sys.platform == "win32":
        asset = "cloudflared-windows-amd64.exe"
        return f"{base}/{asset}", False, asset
    if sys.platform == "darwin":
        arch = "arm64" if is_arm64 else "amd64"
        asset = f"cloudflared-darwin-{arch}.tgz"
        return f"{base}/{asset}", True, asset
    if is_arm64:
        asset = "cloudflared-linux-arm64"
        return f"{base}/{asset}", False, asset
    if machine.startswith("arm"):
        asset = "cloudflared-linux-arm"
        return f"{base}/{asset}", False, asset
    asset = "cloudflared-linux-amd64"
    return f"{base}/{asset}", False, asset


def _local_binary_path(bin_dir: Path) -> Path:
    name = "cloudflared.exe" if sys.platform == "win32" else "cloudflared"
    return bin_dir / name


def _trusted_os_dirs() -> list[Path]:
    dirs: list[Path] = []
    if sys.platform == "win32":
        for key in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)"):
            val = os.environ.get(key)
            if val:
                dirs.append(Path(val).resolve())
    else:
        for p in ("/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"):
            dirs.append(Path(p).resolve())
    return dirs


def _is_under_trusted_os_dir(path: Path, trusted_dirs: list[Path]) -> bool:
    return any(path == t or t in path.parents for t in trusted_dirs)


def _safe_system_dirs() -> list[Path]:
    """Return absolute PATH directories excluding untrusted CWD entries (prevents Windows hijack)."""
    try:
        cwd_res = Path.cwd().resolve()
    except OSError:
        cwd_res = None
    trusted = _trusted_os_dirs()
    result: list[Path] = []
    seen: set[Path] = set()
    for raw in os.environ.get("PATH", "").split(os.pathsep):
        if not raw:
            continue
        p = Path(raw)
        if not p.is_absolute():
            continue
        try:
            res = p.resolve()
        except OSError:
            continue
        if res in seen or not res.is_dir():
            continue
        if cwd_res is not None and res == cwd_res and not _is_under_trusted_os_dir(res, trusted):
            continue
        seen.add(res)
        result.append(res)
    return result


def _safe_system_path() -> str:
    """Return PATH string filtered to safe absolute directories."""
    return os.pathsep.join(str(d) for d in _safe_system_dirs())


def find_cloudflared(bin_dir: Path) -> Path | None:
    """Locate cloudflared safely in FamDrive's bin_dir first, then safe system directories."""
    local = _local_binary_path(bin_dir)
    if local.exists() and local.is_file():
        return local

    exe_name = "cloudflared.exe" if sys.platform == "win32" else "cloudflared"
    for directory in _safe_system_dirs():
        cand = directory / exe_name
        try:
            if not cand.is_file():
                continue
            if sys.platform != "win32" and not os.access(cand, os.X_OK):
                continue
            return cand
        except OSError:
            continue
    return None


def _verify_sha256(path: Path, asset_name: str) -> None:
    override = (os.environ.get("FAMDRIVE_CLOUDFLARED_SHA256") or "").strip().lower()
    expected = override or CLOUDFLARED_SHA256.get(asset_name, "").lower()
    if not expected:
        raise RuntimeError(f"No pinned SHA-256 checksum configured for {asset_name}")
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
    """Return a ready cloudflared binary, downloading and verifying the pinned official release."""
    with _DOWNLOAD_LOCK:
        existing = find_cloudflared(bin_dir)
        if existing is not None:
            return existing

        bin_dir.mkdir(parents=True, exist_ok=True)
        url, is_tgz, asset_name = cloudflared_download_url()
        target = _local_binary_path(bin_dir)
        fd, tmp_name = tempfile.mkstemp(dir=bin_dir, prefix="cf_dl_")
        os.close(fd)
        tmp_dl = Path(tmp_name)

        try:
            req = urllib.request.Request(url, headers={"User-Agent": "FamDrive/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp, tmp_dl.open("wb") as out_f:
                shutil.copyfileobj(resp, out_f)

            _verify_sha256(tmp_dl, asset_name)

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
                        tmp_bin.replace(target)
                    except Exception:
                        if tmp_bin.exists():
                            tmp_bin.unlink()
                        raise
            else:
                tmp_dl.replace(target)

            if sys.platform != "win32":
                target.chmod(0o755)
            return target
        finally:
            if tmp_dl.exists():
                tmp_dl.unlink()


def _build_cloudflared_env(token: str | None = None) -> dict[str, str]:
    """Build a minimal allowlisted environment for cloudflared (no FAMDRIVE_* leakage)."""
    env: dict[str, str] = {}
    for key in _ALLOWED_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    safe_path = _safe_system_path()
    if safe_path:
        env["PATH"] = safe_path
    if token:
        env["TUNNEL_TOKEN"] = token
    return env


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
        self._recent_logs: deque[str] = deque(maxlen=15)

        self_ref = weakref.ref(self)

        def _cleanup_on_exit() -> None:
            mgr = self_ref()
            if mgr is not None:
                mgr.stop()

        atexit.register(_cleanup_on_exit)

    def snapshot(self) -> dict:
        with self.lock:
            ready = bool(self.binary_override) or (find_cloudflared(self.bin_dir) is not None)
            return {
                "status": self.status,
                "public_url": self.public_url,
                "error": self.error,
                "mode": self.mode,
                "binary_ready": ready,
                "logs": list(self._recent_logs)[-6:],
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
                    "logs": list(self._recent_logs)[-6:],
                }
            self._generation += 1
            gen = self._generation
            self.error = None
            self.public_url = None
            self.mode = "named" if eff_token else "quick"
            self.status = "starting"
            self._recent_logs.clear()

        threading.Thread(
            target=self._run_worker,
            args=(gen, eff_token, eff_url),
            daemon=True,
        ).start()
        return self.snapshot()

    def _run_worker(self, gen: int, token: str | None, custom_url: str | None) -> None:
        proc: subprocess.Popen | None = None
        log_path = self.bin_dir.parent / "tunnel.log"
        try:
            if self.binary_override:
                cmd_prefix = list(self.binary_override)
                proto_args: list[str] = []
            else:
                binary = find_cloudflared(self.bin_dir)
                if binary is None:
                    with self.lock:
                        if gen != self._generation:
                            return
                        self.status = "downloading"
                    binary = ensure_cloudflared(self.bin_dir)
                cmd_prefix = [str(binary)]
                proto = (os.environ.get("FAMDRIVE_TUNNEL_PROTOCOL") or "http2").strip().lower()
                if proto not in ("http2", "quic", "auto"):
                    proto = "http2"
                proto_args = ["--protocol", proto]

            with self.lock:
                if gen != self._generation:
                    return
                self.status = "starting"

            env = _build_cloudflared_env(token)
            if token:
                cmd = [*cmd_prefix, "tunnel", "--no-autoupdate", *proto_args, "run"]
            else:
                cmd = [
                    *cmd_prefix,
                    "tunnel",
                    "--no-autoupdate",
                    *proto_args,
                    "--url",
                    f"http://127.0.0.1:{self.local_port}",
                ]

            kwargs = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.STDOUT,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "bufsize": 1,
                "env": env,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

            for attempt in range(4):
                try:
                    proc = subprocess.Popen(cmd, **kwargs)
                    break
                except OSError as exc:
                    winerr = getattr(exc, "winerror", None)
                    if isinstance(exc, PermissionError) or winerr in (5, 32):
                        if attempt < 3:
                            time.sleep(0.5)
                            continue
                    raise

            assert proc is not None
            with self.lock:
                if gen != self._generation:
                    proc.terminate()
                    return
                self.proc = proc
                if token:
                    self.public_url = custom_url
                    self.status = "running"

            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                log_file = log_path.open("w", encoding="utf-8", errors="replace")
            except OSError:
                log_file = None

            last_line = ""
            last_err_line = ""
            try:
                if proc.stdout is not None:
                    for line in proc.stdout:
                        text = line.strip()
                        if not text:
                            continue
                        last_line = text
                        if _ERR_LINE_RE.search(text):
                            last_err_line = text
                        with self.lock:
                            if gen == self._generation:
                                self._recent_logs.append(text)
                        if log_file is not None:
                            try:
                                log_file.write(text + "\n")
                                log_file.flush()
                            except OSError:
                                pass
                        if not token:
                            match = TRYCLOUDFLARE_RE.search(text)
                            if match:
                                with self.lock:
                                    if gen == self._generation:
                                        self.public_url = match.group(0)
                                        self.status = "running"
            finally:
                if log_file is not None:
                    try:
                        log_file.close()
                    except OSError:
                        pass
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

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
                        else (last_err_line or last_line or f"cloudflared exited with code {rc}")
                    )
                    print(f"  [!] Tunnel stopped: {self.error}")
        except Exception as exc:
            if proc is not None:
                try:
                    proc.terminate()
                except OSError:
                    pass
            with self.lock:
                if gen == self._generation:
                    self.proc = None
                    self.public_url = None
                    self.status = "error"
                    self.error = str(exc)
                    print(f"  [!] Tunnel error: {self.error}")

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

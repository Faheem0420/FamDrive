"""FastAPI application wiring auth, CSRF, rate limiting, streaming uploads, Range streaming, shares, and Vault."""
from contextlib import asynccontextmanager
import hmac
import html
import os
from pathlib import Path
import re
import secrets
import socket
import tempfile
from urllib.parse import quote, urlparse

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool

from . import auth, compress, files, qr, shares
from .auth import RateLimiter
from .config import AppConfig, detect_lan_ip
from .db import Database
from .shares import ShareError
from .tunnel import TunnelManager, validate_custom_url
from .vault import VaultError, VaultManager

SESSION_COOKIE = "famdrive_session"
PAIR_CSRF_COOKIE = "famdrive_pair_csrf"
MAX_DROP_BYTES = 100 * 1024 * 1024
MAX_VAULT_BYTES = 100 * 1024 * 1024
MAX_MULTIPART_OVERHEAD = 512 * 1024
LOOPBACK_HOST_RE = re.compile(r"^(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?$", re.IGNORECASE)
ACTIVE_INLINE_MIMES = {
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/xml",
    "application/xml",
    "text/javascript",
    "application/javascript",
}


class PasswordBody(BaseModel):
    password: str


class FolderBody(BaseModel):
    parent: str = ""
    name: str


class RenameBody(BaseModel):
    path: str
    new_name: str


class MoveBody(BaseModel):
    src: str
    dst_folder: str = ""


class UploadInitBody(BaseModel):
    folder: str = ""
    filename: str
    total_size: int


class ShareCreateBody(BaseModel):
    kind: str
    target_path: str = ""
    label: str = ""
    expires_hours: float | None = None
    passcode: str | None = None
    max_downloads: int | None = None


class ShareDownloadBody(BaseModel):
    passcode: str | None = None


class VaultSetupBody(BaseModel):
    passphrase: str


class VaultUnlockBody(BaseModel):
    passphrase: str


class VaultRecoverBody(BaseModel):
    recovery_key: str
    new_passphrase: str


class TunnelStartBody(BaseModel):
    token: str | None = None
    custom_url: str | None = None


class CompressionToggleBody(BaseModel):
    enabled: bool


def _extract_hostname(host_header: str) -> str:
    h = host_header.strip().lower()
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h
    if ":" in h:
        return h.rsplit(":", 1)[0]
    return h


def _content_disposition(filename: str, as_attachment: bool) -> str:
    disp_type = "attachment" if as_attachment else "inline"
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in ('"', "\\", ";") else "_" for ch in filename)
    ascii_fallback = ascii_fallback or "file"
    utf8_quoted = quote(filename, safe="")
    return f'{disp_type}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_quoted}'


async def _stream_multipart_upload(
    request: Request,
    tmp_dir: Path,
    max_file_bytes: int,
    max_fields: int = 8,
) -> tuple[dict[str, str], str, Path, int]:
    """Stream multipart/form-data to disk in O(1) RAM with hard byte caps."""
    max_raw_bytes = max_file_bytes + MAX_MULTIPART_OVERHEAD
    cl = request.headers.get("content-length")
    if cl is not None:
        if not cl.strip().isdigit() or int(cl.strip()) > max_raw_bytes:
            raise HTTPException(status_code=413, detail=f"File exceeds {max_file_bytes // (1024 * 1024)} MB limit")

    ctype_raw = request.headers.get("content-type", "")
    ctype, params = parse_options_header(ctype_raw)
    boundary = params.get(b"boundary")
    if ctype.lower() != b"multipart/form-data" or not boundary:
        raise HTTPException(status_code=400, detail="Expected multipart/form-data upload")

    fd, tmp_name = tempfile.mkstemp(dir=tmp_dir, prefix=".mp_", suffix=".famtmp")
    os.close(fd)
    tmp_path = Path(tmp_name)

    fields: dict[str, str] = {}
    uploaded_filename: str | None = None
    file_size = 0
    saw_file_part = False
    too_large_error: str | None = None
    parse_error: str | None = None

    part_state: dict = {
        "headers": {},
        "h_name": bytearray(),
        "h_val": bytearray(),
        "is_file": False,
        "field_name": "",
        "text_buf": bytearray(),
        "file_handle": None,
        "part_count": 0,
    }

    def on_part_begin():
        part_state["part_count"] += 1
        if part_state["part_count"] > max_fields:
            nonlocal parse_error
            parse_error = "Too many multipart form fields"
            return
        part_state["headers"] = {}
        part_state["h_name"].clear()
        part_state["h_val"].clear()
        part_state["is_file"] = False
        part_state["field_name"] = ""
        part_state["text_buf"].clear()
        part_state["file_handle"] = None

    def on_header_field(data: bytes, start: int, end: int):
        if len(part_state["h_name"]) < 256:
            part_state["h_name"].extend(data[start:end])

    def on_header_value(data: bytes, start: int, end: int):
        if len(part_state["h_val"]) < 2048:
            part_state["h_val"].extend(data[start:end])

    def on_header_end():
        name = bytes(part_state["h_name"]).lower()
        val = bytes(part_state["h_val"])
        part_state["headers"][name] = val
        part_state["h_name"].clear()
        part_state["h_val"].clear()

    def on_headers_finished():
        nonlocal uploaded_filename, saw_file_part
        disp_raw = part_state["headers"].get(b"content-disposition", b"")
        _, disp_params = parse_options_header(disp_raw)
        field_name = disp_params.get(b"name", b"").decode("utf-8", errors="replace")
        part_state["field_name"] = field_name
        fname_bytes = disp_params.get(b"filename")
        if fname_bytes is not None and not saw_file_part:
            saw_file_part = True
            part_state["is_file"] = True
            uploaded_filename = fname_bytes.decode("utf-8", errors="replace") or "upload.bin"
            part_state["file_handle"] = tmp_path.open("wb")

    def on_part_data(data: bytes, start: int, end: int):
        nonlocal file_size, too_large_error
        chunk = data[start:end]
        if part_state["is_file"]:
            if file_size + len(chunk) > max_file_bytes:
                too_large_error = f"File exceeds {max_file_bytes // (1024 * 1024)} MB limit"
                return
            fh = part_state["file_handle"]
            if fh is not None:
                fh.write(chunk)
                file_size += len(chunk)
        else:
            if len(part_state["text_buf"]) + len(chunk) <= 4096:
                part_state["text_buf"].extend(chunk)

    def on_part_end():
        fh = part_state["file_handle"]
        if fh is not None:
            fh.close()
            part_state["file_handle"] = None
        elif part_state["field_name"]:
            fields[part_state["field_name"]] = bytes(part_state["text_buf"]).decode("utf-8", errors="replace")

    callbacks = {
        "on_part_begin": on_part_begin,
        "on_header_field": on_header_field,
        "on_header_value": on_header_value,
        "on_header_end": on_header_end,
        "on_headers_finished": on_headers_finished,
        "on_part_data": on_part_data,
        "on_part_end": on_part_end,
    }
    parser = MultipartParser(boundary, callbacks, max_size=max_raw_bytes)

    total_raw = 0
    try:
        async for chunk in request.stream():
            if not chunk:
                continue
            total_raw += len(chunk)
            if total_raw > max_raw_bytes:
                raise HTTPException(
                    status_code=413, detail=f"File exceeds {max_file_bytes // (1024 * 1024)} MB limit"
                )
            parser.write(chunk)
            if too_large_error:
                raise HTTPException(status_code=413, detail=too_large_error)
            if parse_error:
                raise HTTPException(status_code=400, detail=parse_error)
        parser.finalize()
        if too_large_error:
            raise HTTPException(status_code=413, detail=too_large_error)
        if not saw_file_part:
            raise HTTPException(status_code=400, detail="Missing uploaded file field")
        return fields, uploaded_filename or "upload.bin", tmp_path, file_size
    except HTTPException:
        if part_state["file_handle"] is not None:
            part_state["file_handle"].close()
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    except Exception as exc:
        if part_state["file_handle"] is not None:
            part_state["file_handle"].close()
        if tmp_path.exists():
            tmp_path.unlink()
        raise HTTPException(status_code=400, detail="Malformed multipart upload") from exc


def create_app(base_dir: Path | None = None, *, testing: bool = False) -> FastAPI:
    cfg = AppConfig.from_base_dir(base_dir)
    db = Database(cfg.db_path)
    vault = VaultManager(db, cfg.vault_dir, idle_seconds=cfg.vault_idle_seconds)
    tunnel = TunnelManager(cfg.data_dir / "bin", cfg.port)
    static_dir = Path(__file__).resolve().parent.parent / "static"

    login_limiter = RateLimiter(max_failures=8, window_seconds=60.0)
    vault_limiter = RateLimiter(max_failures=8, window_seconds=60.0)
    share_limiter = RateLimiter(max_failures=10, window_seconds=60.0)

    global_login_limiter = RateLimiter(max_failures=24, window_seconds=60.0)
    global_vault_limiter = RateLimiter(max_failures=24, window_seconds=60.0)
    global_share_limiter = RateLimiter(max_failures=30, window_seconds=60.0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            tunnel.stop()
            vault.lock_all()
            db.close()

    app = FastAPI(
        title="FamDrive",
        version="1.2.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.cfg = cfg
    app.state.db = db
    app.state.vault = vault
    app.state.tunnel = tunnel
    app.state.bind_host = "0.0.0.0"

    def is_https_request(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        host = request.client.host if request.client else ""
        if (
            host in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
            and tunnel.snapshot()["status"] == "running"
            and request.headers.get("x-forwarded-proto") == "https"
        ):
            return True
        return False

    def _allowed_hostnames() -> set[str]:
        allowed = {"127.0.0.1", "localhost", "::1"}
        if testing:
            allowed.add("testserver")
        lan_ip = detect_lan_ip()
        if lan_ip:
            allowed.add(lan_ip.lower())
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                addr = info[4][0]
                if addr:
                    allowed.add(addr.lower())
        except OSError:
            pass
        pub_url = tunnel.snapshot().get("public_url") or os.environ.get("FAMDRIVE_PUBLIC_URL") or ""
        if pub_url:
            try:
                parsed = urlparse(pub_url)
                if parsed.hostname:
                    allowed.add(parsed.hostname.lower())
            except ValueError:
                pass
        return allowed

    def _is_allowed_host(host_header: str | None) -> bool:
        if not host_header:
            return testing
        hostname = _extract_hostname(host_header)
        return hostname in _allowed_hostnames()

    def _apply_security_headers(request: Request, response: Response) -> None:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        host_name = _extract_hostname(request.headers.get("host", ""))
        if is_https_request(request) and host_name not in ("127.0.0.1", "localhost", "::1", ""):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        ctype = response.headers.get("content-type", "")
        if ctype.startswith("text/html") and not request.url.path.startswith("/api/file"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                "style-src 'self'; script-src 'self'; "
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        if not _is_allowed_host(request.headers.get("host")):
            resp = JSONResponse({"detail": "Invalid Host header"}, status_code=400)
            _apply_security_headers(request, resp)
            return resp
        try:
            response = await call_next(request)
        except Exception:
            response = JSONResponse({"detail": "Internal server error"}, status_code=500)
        _apply_security_headers(request, response)
        return response

    def get_session_token(request: Request) -> str | None:
        return request.cookies.get(SESSION_COOKIE)

    def require_session(request: Request) -> str:
        token = get_session_token(request)
        if not auth.validate_session(db, token):
            vault.lock(token)
            raise HTTPException(status_code=401, detail="Authentication required")
        return token

    def require_csrf(request: Request) -> None:
        if request.headers.get("x-famdrive-csrf") != "1":
            raise HTTPException(status_code=403, detail="Missing CSRF header")

    def is_loopback_direct(request: Request) -> bool:
        if request.client is None:
            return False
        client_host = request.client.host
        allowed_clients = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "testclient") if testing else ("127.0.0.1", "::1", "::ffff:127.0.0.1")
        if client_host not in allowed_clients:
            return False
        for hdr in (
            "cf-connecting-ip",
            "x-forwarded-for",
            "forwarded",
            "x-real-ip",
            "true-client-ip",
            "cf-ray",
            "x-forwarded-proto",
            "x-forwarded-host",
        ):
            if request.headers.get(hdr):
                return False
        host_hdr = (request.headers.get("host") or "").strip()
        if testing and _extract_hostname(host_hdr) == "testserver":
            return True
        if not LOOPBACK_HOST_RE.match(host_hdr):
            return False
        return True

    def client_ip(request: Request) -> str:
        if request.client is None:
            return "unknown"
        raw_ip = auth.normalize_ip(request.client.host)
        snap = tunnel.snapshot()
        pub_url = snap.get("public_url") or ""
        pub_host = _extract_hostname(urlparse(pub_url).netloc) if pub_url else ""
        req_host = _extract_hostname(request.headers.get("host", ""))
        if (
            raw_ip in ("127.0.0.1", "::1")
            and snap["status"] == "running"
            and pub_host
            and req_host == pub_host
            and request.headers.get("cf-ray")
        ):
            cf_ip = request.headers.get("cf-connecting-ip")
            if cf_ip:
                return auth.normalize_ip(cf_ip)
        return raw_ip

    def set_session_cookie(request: Request, response: Response, token: str) -> None:
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
            max_age=7 * 86400,
            path="/",
        )

    def _handle_file_errors(fn):
        try:
            return fn()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    def resolve_base_url(_request: Request) -> str:
        snap = tunnel.snapshot()
        if snap["public_url"]:
            return snap["public_url"]
        env_pub = validate_custom_url(os.environ.get("FAMDRIVE_PUBLIC_URL"))
        if env_pub:
            return env_pub
        return f"http://{detect_lan_ip()}:{cfg.port}"

    def is_compression_enabled() -> bool:
        val = db.get_setting("compression_enabled")
        return True if val is None else (val == "1")

    def serve_logical_file(target: Path, request: Request, as_attachment: bool) -> Response:
        name = compress.logical_name(target)
        mime, _ = files.classify_file(Path(name))

        base_headers: dict[str, str] = {"X-Content-Type-Options": "nosniff"}
        if not as_attachment:
            if mime.lower() == "application/pdf":
                base_headers["X-Frame-Options"] = "SAMEORIGIN"
                base_headers["Content-Security-Policy"] = (
                    "default-src 'none'; object-src 'self'; frame-ancestors 'self'"
                )
            else:
                base_headers["Content-Security-Policy"] = (
                    "default-src 'none'; img-src 'self'; media-src 'self'; frame-ancestors 'none'; sandbox"
                )
            if mime.lower() in ACTIVE_INLINE_MIMES:
                mime = "text/plain; charset=utf-8"
                as_attachment = True

        if as_attachment:
            base_headers["Content-Disposition"] = _content_disposition(name, True)

        if compress.is_fmc_path(target):
            try:
                hdr = compress.read_fmc_header(target)
                orig_size = hdr["original_size"]
                if hdr["algo_id"] == compress.ALGO_ZSTD_SEEKABLE and orig_size > 0:
                    _, spans = compress.read_fmc_seek_table(target)
                    range_hdr = request.headers.get("range")
                    if range_hdr and not as_attachment:
                        m = re.match(r"^bytes=(\d+)-(\d*)$", range_hdr.strip())
                        if not m:
                            raise HTTPException(
                                status_code=416,
                                detail="Invalid Range header",
                                headers={"Content-Range": f"bytes */{orig_size}"},
                            )
                        start = int(m.group(1))
                        end = int(m.group(2)) if m.group(2) else orig_size - 1
                        if start >= orig_size or end < start:
                            raise HTTPException(
                                status_code=416,
                                detail="Range not satisfiable",
                                headers={"Content-Range": f"bytes */{orig_size}"},
                            )
                        end = min(end, orig_size - 1)
                        length = end - start + 1
                        headers = {
                            **base_headers,
                            "Accept-Ranges": "bytes",
                            "Content-Range": f"bytes {start}-{end}/{orig_size}",
                            "Content-Length": str(length),
                        }
                        return StreamingResponse(
                            compress.iter_fmc_range(target, start, end, spans=spans),
                            status_code=206,
                            media_type=mime,
                            headers=headers,
                        )
                    headers = {
                        **base_headers,
                        "Accept-Ranges": "bytes",
                        "Content-Length": str(orig_size),
                    }
                    return StreamingResponse(
                        compress.iter_fmc_range(target, 0, orig_size - 1, spans=spans),
                        media_type=mime,
                        headers=headers,
                    )
                plain = compress.decompress_file(target)
            except ValueError as exc:
                raise HTTPException(status_code=500, detail=str(exc))
            return Response(content=plain, media_type=mime, headers=base_headers)

        return FileResponse(
            target,
            media_type=mime,
            filename=name if as_attachment else None,
            headers=base_headers,
        )

    # --- Static Pages ---

    @app.get("/", include_in_schema=False)
    def serve_index():
        return FileResponse(static_dir / "index.html")

    @app.get("/s/{share_id}", include_in_schema=False)
    def serve_share_page(share_id: str):
        return FileResponse(static_dir / "share.html")

    # --- Auth & QR Pairing ---

    @app.get("/api/auth/status")
    def auth_status(request: Request):
        token = get_session_token(request)
        authed = auth.validate_session(db, token)
        if not authed and token:
            vault.lock(token)
        setup_done = auth.is_setup_complete(db)
        if not authed:
            return {"setup_complete": setup_done, "authenticated": False}
        tsnap = tunnel.snapshot()
        return {
            "setup_complete": setup_done,
            "authenticated": True,
            "lan_ip": detect_lan_ip(),
            "lan_reachable": getattr(app.state, "bind_host", "0.0.0.0") in ("0.0.0.0", "::"),
            "port": cfg.port,
            "vault_initialized": vault.is_initialized(),
            "vault_unlocked": vault.is_unlocked(token),
            "tunnel_active": tsnap["status"] == "running",
            "public_url": tsnap["public_url"],
        }

    @app.post("/api/auth/setup", dependencies=[Depends(require_csrf)])
    def auth_setup(body: PasswordBody, request: Request):
        if not is_loopback_direct(request):
            raise HTTPException(status_code=403, detail="Initial password setup is restricted to this computer (localhost)")
        try:
            auth.setup_password(db, body.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        token = auth.create_session(db)
        resp = JSONResponse({"ok": True})
        set_session_cookie(request, resp, token)
        return resp

    @app.post("/api/auth/login", dependencies=[Depends(require_csrf)])
    def auth_login(body: PasswordBody, request: Request):
        ip = client_ip(request)
        if not login_limiter.try_acquire(ip):
            raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again in a minute.")
        if not global_login_limiter.try_acquire("login"):
            login_limiter.finish(ip, failed=False)
            raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again in a minute.")

        failed = True
        try:
            if not auth.is_setup_complete(db):
                failed = False
                raise HTTPException(status_code=400, detail="Setup has not been completed")
            if not auth.verify_login(db, body.password):
                raise HTTPException(status_code=401, detail="Incorrect password")
            failed = False
            token = auth.create_session(db)
            resp = JSONResponse({"ok": True})
            set_session_cookie(request, resp, token)
            return resp
        finally:
            login_limiter.finish(ip, failed=failed)
            global_login_limiter.finish("login", failed=failed)

    @app.post("/api/auth/logout", dependencies=[Depends(require_csrf)])
    def auth_logout(request: Request):
        token = get_session_token(request)
        vault.lock(token)
        auth.delete_session(db, token)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(
            SESSION_COOKIE,
            path="/",
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
        )
        return resp

    @app.post("/api/auth/logout-all", dependencies=[Depends(require_csrf)])
    def auth_logout_all(request: Request, _session: str = Depends(require_session)):
        vault.lock_all()
        auth.delete_all_sessions(db)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(
            SESSION_COOKIE,
            path="/",
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
        )
        return resp

    @app.post("/api/auth/pair-token", dependencies=[Depends(require_csrf)])
    def auth_pair_token(request: Request, _session: str = Depends(require_session)):
        token = auth.create_pair_token(db, ttl_seconds=300)
        lan_base = f"http://{detect_lan_ip()}:{cfg.port}"
        base_url = resolve_base_url(request)
        pair_url = f"{base_url}/pair/{token}"
        return {
            "token": token,
            "url": pair_url,
            "lan_url": lan_base,
            "lan_reachable": getattr(app.state, "bind_host", "0.0.0.0") in ("0.0.0.0", "::"),
            "qr_svg": qr.make_qr_svg(pair_url),
            "expires_in": 300,
        }

    # --- Remote Access (Cloudflare Tunnel) ---

    @app.get("/api/tunnel/status")
    def api_tunnel_status(_session: str = Depends(require_session)):
        return tunnel.snapshot()

    @app.post("/api/tunnel/start", dependencies=[Depends(require_csrf)])
    def api_tunnel_start(request: Request, body: TunnelStartBody | None = None, _session: str = Depends(require_session)):
        token = body.token if body is not None else None
        custom_url = body.custom_url if body is not None else None
        if (token or custom_url) and not is_loopback_direct(request):
            raise HTTPException(
                status_code=403,
                detail="Custom tunnel token or URL overrides require direct localhost access",
            )
        try:
            validate_custom_url(custom_url)
            return tunnel.start(token=token, custom_url=custom_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/tunnel/stop", dependencies=[Depends(require_csrf)])
    def api_tunnel_stop(_session: str = Depends(require_session)):
        return tunnel.stop()

    @app.get("/pair/{token}", include_in_schema=False)
    def pair_confirm_page(token: str, request: Request):
        safe_token = html.escape(token, quote=True)
        pair_csrf = secrets.token_urlsafe(18)
        resp = HTMLResponse(
            "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Pair Device — FamDrive</title>"
            "<link rel='stylesheet' href='/static/style.css'></head>"
            "<body class='pair-page'>"
            "<div class='pair-card'>"
            "<h2 class='pair-title'>Connect to FamDrive</h2>"
            "<p class='pair-desc'>Tap below to sign this device into your personal cloud.</p>"
            f"<form method='POST' action='/pair/{safe_token}'>"
            f"<input type='hidden' name='csrf_token' value='{pair_csrf}'>"
            "<button type='submit' class='pair-btn'>Sign In</button>"
            "</form></div></body></html>"
        )
        resp.set_cookie(
            key=PAIR_CSRF_COOKIE,
            value=pair_csrf,
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
            max_age=300,
            path="/pair",
        )
        return resp

    @app.post("/pair/{token}", include_in_schema=False)
    def pair_device(token: str, request: Request, csrf_token: str = Form("")):
        cookie_csrf = request.cookies.get(PAIR_CSRF_COOKIE, "")
        if not cookie_csrf or not csrf_token or not hmac.compare_digest(csrf_token, cookie_csrf):
            return HTMLResponse(
                "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
                "<link rel='stylesheet' href='/static/style.css'></head>"
                "<body class='pair-page'><div class='pair-card'>"
                "<h2 class='pair-title'>Pairing Verification Failed</h2>"
                "<p class='pair-desc'>Open the pairing link directly from your QR code and try again.</p>"
                "</div></body></html>",
                status_code=403,
            )
        if not auth.consume_pair_token(db, token):
            return HTMLResponse(
                "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
                "<link rel='stylesheet' href='/static/style.css'></head>"
                "<body class='pair-page'><div class='pair-card'>"
                "<h2 class='pair-title'>QR Pairing Link Expired or Already Used</h2>"
                "<p class='pair-desc'>Generate a fresh QR code in FamDrive on your computer and scan again.</p>"
                "</div></body></html>",
                status_code=401,
            )
        session_token = auth.create_session(db)
        resp = RedirectResponse(url="/#drop", status_code=303)
        resp.delete_cookie(
            PAIR_CSRF_COOKIE,
            path="/pair",
            httponly=True,
            samesite="lax",
            secure=is_https_request(request),
        )
        set_session_cookie(request, resp, session_token)
        return resp

    # --- Files & Gallery ---

    @app.get("/api/files")
    def api_list_files(path: str = "", _session: str = Depends(require_session)):
        items = _handle_file_errors(lambda: files.list_directory(cfg.storage_dir, path))
        clean = path.replace("\\", "/").strip("/")
        return {"path": clean, "items": items}

    @app.post("/api/folders", dependencies=[Depends(require_csrf)])
    def api_create_folder(body: FolderBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.create_folder(cfg.storage_dir, body.parent, body.name))

    @app.post("/api/files/rename", dependencies=[Depends(require_csrf)])
    def api_rename_file(body: RenameBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.rename_item(cfg.storage_dir, body.path, body.new_name))

    @app.post("/api/files/move", dependencies=[Depends(require_csrf)])
    def api_move_file(body: MoveBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.move_item(cfg.storage_dir, body.src, body.dst_folder))

    @app.delete("/api/files", dependencies=[Depends(require_csrf)])
    def api_delete_file(path: str = Query(...), _session: str = Depends(require_session)):
        _handle_file_errors(lambda: files.delete_item(cfg.storage_dir, path))
        return {"ok": True}

    @app.get("/api/search")
    def api_search(q: str = "", _session: str = Depends(require_session)):
        return {"query": q, "items": files.search_files(cfg.storage_dir, q)}

    @app.get("/api/file")
    def api_serve_file(request: Request, path: str = Query(...), _session: str = Depends(require_session)):
        target = _handle_file_errors(lambda: files.resolve_existing_path(cfg.storage_dir, path))
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        return serve_logical_file(target, request, as_attachment=False)

    @app.get("/api/download")
    def api_download_file(request: Request, path: str = Query(...), _session: str = Depends(require_session)):
        target = _handle_file_errors(lambda: files.resolve_existing_path(cfg.storage_dir, path))
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        return serve_logical_file(target, request, as_attachment=True)

    @app.get("/api/gallery")
    def api_gallery(_session: str = Depends(require_session)):
        return {"items": files.list_gallery(cfg.storage_dir)}

    @app.get("/api/thumb")
    def api_thumb(path: str = Query(...), _session: str = Depends(require_session)):
        thumb_path = _handle_file_errors(
            lambda: files.get_or_create_thumbnail(cfg.storage_dir, cfg.thumbs_dir, path)
        )
        return FileResponse(thumb_path, media_type="image/jpeg")

    @app.get("/api/storage")
    def api_storage(_session: str = Depends(require_session)):
        return files.disk_usage(cfg.storage_dir)

    # --- Lossless Compression Engine ---

    @app.get("/api/compression/status")
    def api_compression_status(_session: str = Depends(require_session)):
        return {
            "enabled": is_compression_enabled(),
            "engine": compress.default_engine_name(),
            "stats": files.disk_usage(cfg.storage_dir),
        }

    @app.post("/api/compression/toggle", dependencies=[Depends(require_csrf)])
    def api_compression_toggle(body: CompressionToggleBody, _session: str = Depends(require_session)):
        db.set_setting("compression_enabled", "1" if body.enabled else "0")
        return {
            "enabled": is_compression_enabled(),
            "engine": compress.default_engine_name(),
            "stats": files.disk_usage(cfg.storage_dir),
        }

    @app.post("/api/compression/optimize", dependencies=[Depends(require_csrf)])
    def api_compression_optimize(_session: str = Depends(require_session)):
        summary = compress.compress_existing_files(cfg.storage_dir)
        return {**summary, "stats": files.disk_usage(cfg.storage_dir)}

    # --- Resumable Chunked Uploads ---

    @app.post("/api/upload/init", dependencies=[Depends(require_csrf)])
    def api_upload_init(body: UploadInitBody, session: str = Depends(require_session)):
        def _run():
            files.resolve_safe_path(cfg.storage_dir, body.folder)
            return files.init_upload(
                cfg.uploads_dir,
                body.folder,
                body.filename,
                body.total_size,
                cfg.chunk_size,
                session_scope=auth._hash_session_token(session),
                max_pending_bytes=cfg.max_pending_upload_bytes,
                min_free_bytes=cfg.min_free_disk_bytes,
            )

        return _handle_file_errors(_run)

    @app.put("/api/upload/chunk/{upload_id}/{index}", dependencies=[Depends(require_csrf)])
    async def api_upload_chunk(
        upload_id: str, index: int, request: Request, session: str = Depends(require_session)
    ):
        session_hash = auth._hash_session_token(session)
        await run_in_threadpool(
            lambda: _handle_file_errors(
                lambda: files.verify_upload_chunk_target(cfg.uploads_dir, upload_id, index, session_hash)
            )
        )

        cl = request.headers.get("content-length")
        if cl is not None and (not cl.strip().isdigit() or int(cl.strip()) > cfg.chunk_size):
            raise HTTPException(status_code=413, detail="Chunk exceeds maximum chunk size")

        buf = bytearray()
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(buf) + len(chunk) > cfg.chunk_size:
                raise HTTPException(status_code=413, detail="Chunk exceeds maximum chunk size")
            buf.extend(chunk)
        data = bytes(buf)

        await run_in_threadpool(
            lambda: _handle_file_errors(
                lambda: files.save_chunk(
                    cfg.uploads_dir,
                    upload_id,
                    index,
                    data,
                    session_scope=session_hash,
                    max_pending_bytes=cfg.max_pending_upload_bytes,
                    min_free_bytes=cfg.min_free_disk_bytes,
                )
            )
        )
        return {"ok": True, "index": index, "bytes": len(data)}

    @app.post("/api/upload/complete/{upload_id}", dependencies=[Depends(require_csrf)])
    async def api_upload_complete(upload_id: str, session: str = Depends(require_session)):
        enabled = is_compression_enabled()
        session_hash = auth._hash_session_token(session)
        return await run_in_threadpool(
            lambda: _handle_file_errors(
                lambda: files.complete_upload(
                    cfg.uploads_dir,
                    cfg.storage_dir,
                    upload_id,
                    compress_enabled=enabled,
                    session_scope=session_hash,
                    min_free_bytes=cfg.min_free_disk_bytes,
                )
            )
        )

    @app.post("/api/upload/simple", dependencies=[Depends(require_csrf)])
    async def api_upload_simple(request: Request, _session: str = Depends(require_session)):
        fields, filename, tmp_path, file_size = await _stream_multipart_upload(
            request, cfg.uploads_dir, MAX_DROP_BYTES
        )
        folder = fields.get("folder", "")
        enabled = is_compression_enabled()

        def _save():
            dst_dir = files.resolve_safe_path(cfg.storage_dir, folder)
            if not dst_dir.exists() or not dst_dir.is_dir():
                raise FileNotFoundError("Folder not found")
            dst = compress.write_maybe_compressed_from_file(
                dst_dir,
                filename,
                tmp_path,
                file_size,
                enabled=enabled,
                min_free_bytes=cfg.min_free_disk_bytes,
            )
            return files._item_info(cfg.storage_dir, dst)

        try:
            return await run_in_threadpool(lambda: _handle_file_errors(_save))
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    # --- Share Links & Drop Links ---

    @app.get("/api/shares")
    def api_list_shares(request: Request, _session: str = Depends(require_session)):
        base_url = resolve_base_url(request)
        rows = shares.list_shares(db)
        for row in rows:
            row["url"] = f"{base_url}/s/{row['id']}"
        return {"base_url": base_url, "shares": rows}

    @app.post("/api/shares", dependencies=[Depends(require_csrf)])
    def api_create_share(body: ShareCreateBody, request: Request, _session: str = Depends(require_session)):
        row = _handle_file_errors(
            lambda: shares.create_share(
                db,
                cfg.storage_dir,
                kind=body.kind,
                target_path=body.target_path,
                label=body.label,
                expires_hours=body.expires_hours,
                passcode=body.passcode,
                max_downloads=body.max_downloads,
            )
        )
        base_url = resolve_base_url(request)
        share_url = f"{base_url}/s/{row['id']}"
        row["url"] = share_url
        row["qr_svg"] = qr.make_qr_svg(share_url, scale=4)
        return row

    @app.delete("/api/shares/{share_id}", dependencies=[Depends(require_csrf)])
    def api_delete_share(share_id: str, _session: str = Depends(require_session)):
        if not shares.delete_share(db, share_id):
            raise HTTPException(status_code=404, detail="Share not found")
        return {"ok": True}

    @app.get("/api/public/share/{share_id}")
    def api_public_share_meta(share_id: str):
        meta = shares.get_public_share_meta(db, cfg.storage_dir, share_id)
        if meta is None:
            raise HTTPException(status_code=404, detail="Share link not found")
        return meta

    @app.post("/api/public/share/{share_id}/download", dependencies=[Depends(require_csrf)])
    def api_public_share_download(share_id: str, request: Request, body: ShareDownloadBody | None = None):
        ip = client_ip(request)
        limit_key = f"dl:{ip}:{share_id}"
        global_key = f"dl_global:{share_id}"
        if not share_limiter.try_acquire(limit_key):
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
        if not global_share_limiter.try_acquire(global_key):
            share_limiter.finish(limit_key, failed=False)
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")

        passcode = body.passcode if body is not None else None
        failed = False
        try:
            target = shares.authorize_download(db, cfg.storage_dir, share_id, passcode)
            return serve_logical_file(target, request, as_attachment=True)
        except ShareError as exc:
            failed = exc.status_code == 401
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        finally:
            share_limiter.finish(limit_key, failed=failed)
            global_share_limiter.finish(global_key, failed=failed)

    @app.post("/api/public/share/{share_id}/upload", dependencies=[Depends(require_csrf)])
    async def api_public_share_upload(share_id: str, request: Request):
        ip = client_ip(request)
        limit_key = f"up:{ip}:{share_id}"
        global_key = f"up_global:{share_id}"
        if share_limiter.is_limited(limit_key) or global_share_limiter.is_limited(global_key):
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")

        try:
            row, target_dir = await run_in_threadpool(shares.precheck_drop_share, db, cfg.storage_dir, share_id)
        except ShareError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

        async def _check_passcode(code: str | None) -> None:
            if not share_limiter.try_acquire(limit_key):
                raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
            if not global_share_limiter.try_acquire(global_key):
                share_limiter.finish(limit_key, failed=False)
                raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
            failed = False
            try:
                await run_in_threadpool(shares.verify_share_passcode, row, code)
            except ShareError as exc:
                failed = exc.status_code == 401
                raise HTTPException(status_code=exc.status_code, detail=exc.message)
            finally:
                share_limiter.finish(limit_key, failed=failed)
                global_share_limiter.finish(global_key, failed=failed)

        verified_passcode = False
        header_passcode = request.headers.get("x-share-passcode")
        if row["passcode_hash"] is not None and header_passcode is not None:
            await _check_passcode(header_passcode)
            verified_passcode = True

        fields, filename, tmp_path, file_size = await _stream_multipart_upload(
            request, cfg.uploads_dir, MAX_DROP_BYTES
        )
        try:
            if row["passcode_hash"] is not None and not verified_passcode:
                await _check_passcode(fields.get("passcode"))

            return await run_in_threadpool(
                lambda: shares.save_drop_upload_from_file(
                    db,
                    target_dir,
                    share_id,
                    filename,
                    tmp_path,
                    file_size,
                    compress_enabled=is_compression_enabled(),
                    min_free_bytes=cfg.min_free_disk_bytes,
                )
            )
        except ShareError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    # --- Locked Vault (AES-256-GCM) ---

    @app.get("/api/vault/status")
    def api_vault_status(session: str = Depends(require_session)):
        return {
            "initialized": vault.is_initialized(),
            "unlocked": vault.is_unlocked(session),
        }

    @app.post("/api/vault/setup", dependencies=[Depends(require_csrf)])
    def api_vault_setup(body: VaultSetupBody, session: str = Depends(require_session)):
        try:
            recovery_key = vault.setup_vault(body.passphrase, session)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        return {
            "ok": True,
            "recovery_key": recovery_key,
            "recovery_qr_svg": qr.make_qr_svg(recovery_key, scale=4),
        }

    @app.post("/api/vault/unlock", dependencies=[Depends(require_csrf)])
    def api_vault_unlock(body: VaultUnlockBody, request: Request, session: str = Depends(require_session)):
        ip = client_ip(request)
        if not vault_limiter.try_acquire(ip):
            raise HTTPException(status_code=429, detail="Too many vault unlock attempts. Try again in a minute.")
        if not global_vault_limiter.try_acquire("vault"):
            vault_limiter.finish(ip, failed=False)
            raise HTTPException(status_code=429, detail="Too many vault unlock attempts. Try again in a minute.")

        failed = True
        try:
            ok = vault.unlock(session, body.passphrase, use_recovery=False)
            if not ok:
                raise HTTPException(status_code=401, detail="Incorrect vault passphrase")
            failed = False
            return {"ok": True}
        except VaultError as exc:
            failed = False
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        finally:
            vault_limiter.finish(ip, failed=failed)
            global_vault_limiter.finish("vault", failed=failed)

    @app.post("/api/vault/recover", dependencies=[Depends(require_csrf)])
    def api_vault_recover(body: VaultRecoverBody, request: Request, session: str = Depends(require_session)):
        ip = client_ip(request)
        if not vault_limiter.try_acquire(ip):
            raise HTTPException(status_code=429, detail="Too many recovery attempts. Try again in a minute.")
        if not global_vault_limiter.try_acquire("vault"):
            vault_limiter.finish(ip, failed=False)
            raise HTTPException(status_code=429, detail="Too many recovery attempts. Try again in a minute.")

        failed = True
        try:
            new_rk = vault.reset_passphrase_with_recovery(body.recovery_key, body.new_passphrase, session)
            if new_rk is None:
                raise HTTPException(status_code=401, detail="Invalid recovery key")
            failed = False
            return {
                "ok": True,
                "recovery_key": new_rk,
                "recovery_qr_svg": qr.make_qr_svg(new_rk, scale=4),
            }
        except VaultError as exc:
            failed = False
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        finally:
            vault_limiter.finish(ip, failed=failed)
            global_vault_limiter.finish("vault", failed=failed)

    @app.post("/api/vault/lock", dependencies=[Depends(require_csrf)])
    def api_vault_lock(session: str = Depends(require_session)):
        vault.lock(session)
        return {"ok": True}

    @app.get("/api/vault/items")
    def api_vault_items(session: str = Depends(require_session)):
        try:
            return {"items": vault.list_items(session)}
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/api/vault/upload", dependencies=[Depends(require_csrf)])
    async def api_vault_upload(request: Request, session: str = Depends(require_session)):
        if not vault.is_initialized():
            raise HTTPException(status_code=400, detail="Vault is not set up yet")
        if not vault.is_unlocked(session):
            raise HTTPException(status_code=423, detail="Vault is locked")

        _, fname, tmp_path, file_size = await _stream_multipart_upload(
            request, cfg.uploads_dir, MAX_VAULT_BYTES
        )
        safe_mime, _ = files.classify_file(Path(fname))
        try:
            return await run_in_threadpool(
                vault.encrypt_and_store_from_file, session, fname, safe_mime, tmp_path, file_size
            )
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    @app.get("/api/vault/download/{item_id}")
    def api_vault_download(item_id: str, session: str = Depends(require_session)):
        try:
            filename, mime, plaintext = vault.decrypt_item(session, item_id)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        return Response(
            content=plaintext,
            media_type=mime,
            headers={
                "Content-Disposition": _content_disposition(filename, True),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.delete("/api/vault/items/{item_id}", dependencies=[Depends(require_csrf)])
    def api_vault_delete(item_id: str, session: str = Depends(require_session)):
        try:
            deleted = vault.delete_item(session, item_id)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        if not deleted:
            raise HTTPException(status_code=404, detail="Vault item not found")
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    return app

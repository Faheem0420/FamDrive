"""FastAPI application wiring auth, CSRF, rate limiting, Range streaming, shares, and Vault."""
from contextlib import asynccontextmanager
import html
from pathlib import Path
import re
from urllib.parse import quote
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, compress, files, qr, shares
from .auth import RateLimiter
from .config import AppConfig, detect_lan_ip
from .db import Database
from .shares import ShareError
from .tunnel import TunnelManager, validate_custom_url
from .vault import VaultError, VaultManager

SESSION_COOKIE = "famdrive_session"
MAX_DROP_BYTES = 100 * 1024 * 1024
MAX_VAULT_BYTES = 100 * 1024 * 1024
SAFE_HOST_RE = re.compile(r"^[0-9A-Za-z.\-]+(:\d{1,5})?$")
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


async def _read_bounded_upload(upload: UploadFile, max_bytes: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = await upload.read(1024 * 1024)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(status_code=413, detail=f"File exceeds {max_bytes // (1024 * 1024)} MB limit")
        buf.extend(chunk)
    return bytes(buf)


def _content_disposition(filename: str, as_attachment: bool) -> str:
    disp_type = "attachment" if as_attachment else "inline"
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in ('"', "\\", ";") else "_" for ch in filename)
    ascii_fallback = ascii_fallback or "file"
    utf8_quoted = quote(filename, safe="")
    return f'{disp_type}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_quoted}'


def create_app(base_dir: Path | None = None) -> FastAPI:
    cfg = AppConfig.from_base_dir(base_dir)
    db = Database(cfg.db_path)
    vault = VaultManager(db, cfg.vault_dir, idle_seconds=cfg.vault_idle_seconds)
    tunnel = TunnelManager(cfg.data_dir / "bin", cfg.port)
    static_dir = Path(__file__).resolve().parent.parent / "static"

    login_limiter = RateLimiter(max_failures=8, window_seconds=60.0)
    vault_limiter = RateLimiter(max_failures=8, window_seconds=60.0)
    share_limiter = RateLimiter(max_failures=10, window_seconds=60.0)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            tunnel.stop()
            vault.lock_all()
            db.close()

    app = FastAPI(title="FamDrive", version="1.1.0", lifespan=lifespan)
    app.state.cfg = cfg
    app.state.db = db
    app.state.vault = vault
    app.state.tunnel = tunnel

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        ctype = response.headers.get("content-type", "")
        if ctype.startswith("text/html") and not request.url.path.startswith("/api/file"):
            response.headers.setdefault(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )
        return response

    def get_session_token(request: Request) -> str | None:
        return request.cookies.get(SESSION_COOKIE)

    def require_session(request: Request) -> str:
        token = get_session_token(request)
        if not auth.validate_session(db, token):
            raise HTTPException(status_code=401, detail="Authentication required")
        return token

    def require_csrf(request: Request) -> None:
        if request.headers.get("x-famdrive-csrf") != "1":
            raise HTTPException(status_code=403, detail="Missing CSRF header")

    def is_loopback_direct(request: Request) -> bool:
        host = request.client.host if request.client else "127.0.0.1"
        if host not in ("127.0.0.1", "::1", "testclient"):
            return False
        if request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for"):
            return False
        return True

    def is_https_request(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        host = request.client.host if request.client else ""
        if host in ("127.0.0.1", "::1") and request.headers.get("x-forwarded-proto") == "https":
            return True
        return False

    def client_ip(request: Request) -> str:
        raw_ip = request.client.host if request.client else "127.0.0.1"
        if raw_ip in ("127.0.0.1", "::1") and tunnel.snapshot()["status"] == "running":
            cf_ip = request.headers.get("cf-connecting-ip")
            if cf_ip:
                return cf_ip.strip()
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
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc))

    def resolve_base_url(request: Request) -> str:
        snap = tunnel.snapshot()
        if snap["public_url"]:
            return snap["public_url"]
        req_host = request.headers.get("host", "").strip()
        if req_host and SAFE_HOST_RE.match(req_host) and not req_host.startswith(("127.0.0.1", "localhost", "testserver")):
            scheme = "https" if is_https_request(request) else request.url.scheme
            return f"{scheme}://{req_host}"
        return f"http://{detect_lan_ip()}:{cfg.port}"

    def is_compression_enabled() -> bool:
        val = db.get_setting("compression_enabled")
        return True if val is None else (val == "1")

    def serve_logical_file(target: Path, request: Request, as_attachment: bool) -> Response:
        name = compress.logical_name(target)
        mime, _ = files.classify_file(Path(name))

        base_headers: dict[str, str] = {"X-Content-Type-Options": "nosniff"}
        if not as_attachment:
            base_headers["Content-Security-Policy"] = (
                "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox"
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
                            raise HTTPException(status_code=416, detail="Invalid Range header")
                        start = int(m.group(1))
                        end = int(m.group(2)) if m.group(2) else orig_size - 1
                        if start >= orig_size or end < start:
                            raise HTTPException(status_code=416, detail="Range not satisfiable")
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
        setup_done = auth.is_setup_complete(db)
        if not authed:
            return {"setup_complete": setup_done, "authenticated": False}
        tsnap = tunnel.snapshot()
        return {
            "setup_complete": setup_done,
            "authenticated": True,
            "lan_ip": detect_lan_ip(),
            "port": cfg.port,
            "vault_initialized": vault.is_initialized(),
            "vault_unlocked": vault.is_unlocked(token),
            "tunnel_active": tsnap["status"] == "running",
            "public_url": tsnap["public_url"],
        }

    @app.post("/api/auth/setup")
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

    @app.post("/api/auth/login")
    def auth_login(body: PasswordBody, request: Request):
        ip = client_ip(request)
        if login_limiter.is_limited(ip):
            raise HTTPException(status_code=429, detail="Too many failed login attempts. Try again in a minute.")
        if not auth.is_setup_complete(db):
            raise HTTPException(status_code=400, detail="Setup has not been completed")
        if not auth.verify_login(db, body.password):
            login_limiter.record_failure(ip)
            raise HTTPException(status_code=401, detail="Incorrect password")
        login_limiter.reset(ip)
        token = auth.create_session(db)
        resp = JSONResponse({"ok": True})
        set_session_cookie(request, resp, token)
        return resp

    @app.post("/api/auth/logout", dependencies=[Depends(require_csrf)])
    def auth_logout(request: Request):
        token = get_session_token(request)
        vault.lock(token)
        auth.delete_session(db, token)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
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
            "qr_svg": qr.make_qr_svg(pair_url),
            "expires_in": 300,
        }

    # --- Remote Access (Cloudflare Tunnel) ---

    @app.get("/api/tunnel/status")
    def api_tunnel_status(_session: str = Depends(require_session)):
        return tunnel.snapshot()

    @app.post("/api/tunnel/start", dependencies=[Depends(require_csrf)])
    def api_tunnel_start(body: TunnelStartBody | None = None, _session: str = Depends(require_session)):
        token = body.token if body is not None else None
        custom_url = body.custom_url if body is not None else None
        try:
            validate_custom_url(custom_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return tunnel.start(token=token, custom_url=custom_url)

    @app.post("/api/tunnel/stop", dependencies=[Depends(require_csrf)])
    def api_tunnel_stop(_session: str = Depends(require_session)):
        return tunnel.stop()

    @app.get("/pair/{token}", include_in_schema=False)
    def pair_confirm_page(token: str):
        safe_token = html.escape(token, quote=True)
        return HTMLResponse(
            "<!DOCTYPE html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>Pair Device — FamDrive</title></head>"
            "<body style='font-family:sans-serif;display:flex;min-height:100vh;align-items:center;"
            "justify-content:center;background:#f6f7fb;margin:0'>"
            "<div style='background:#fff;padding:2rem;border-radius:14px;border:1px solid #e2e8f0;"
            "max-width:360px;text-align:center'>"
            "<h2 style='margin-top:0'>Connect to FamDrive</h2>"
            "<p style='color:#64748b;font-size:0.95rem'>Tap below to sign this device into your personal cloud.</p>"
            f"<form method='POST' action='/pair/{safe_token}'>"
            "<button type='submit' style='width:100%;padding:0.85rem;border:0;border-radius:8px;"
            "background:#4f46e5;color:#fff;font-weight:700;font-size:1rem;cursor:pointer'>Sign In</button>"
            "</form></div></body></html>"
        )

    @app.post("/pair/{token}", include_in_schema=False)
    def pair_device(token: str, request: Request):
        if not auth.consume_pair_token(db, token):
            return HTMLResponse(
                "<html><body style='font-family:sans-serif;text-align:center;padding:3rem'>"
                "<h2>QR Pairing Link Expired or Already Used</h2>"
                "<p>Generate a fresh QR code in FamDrive on your computer and scan again.</p>"
                "</body></html>",
                status_code=401,
            )
        session_token = auth.create_session(db)
        resp = RedirectResponse(url="/#drop", status_code=303)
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
            )

        return _handle_file_errors(_run)

    @app.put("/api/upload/chunk/{upload_id}/{index}", dependencies=[Depends(require_csrf)])
    async def api_upload_chunk(upload_id: str, index: int, request: Request, _session: str = Depends(require_session)):
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > cfg.chunk_size:
            raise HTTPException(status_code=413, detail="Chunk exceeds maximum chunk size")
        data = await request.body()
        _handle_file_errors(lambda: files.save_chunk(cfg.uploads_dir, upload_id, index, data))
        return {"ok": True, "index": index, "bytes": len(data)}

    @app.post("/api/upload/complete/{upload_id}", dependencies=[Depends(require_csrf)])
    def api_upload_complete(upload_id: str, _session: str = Depends(require_session)):
        enabled = is_compression_enabled()
        return _handle_file_errors(
            lambda: files.complete_upload(cfg.uploads_dir, cfg.storage_dir, upload_id, compress_enabled=enabled)
        )

    @app.post("/api/upload/simple", dependencies=[Depends(require_csrf)])
    async def api_upload_simple(
        folder: str = Form(""),
        file: UploadFile = File(...),
        _session: str = Depends(require_session),
    ):
        raw = await _read_bounded_upload(file, MAX_DROP_BYTES)
        enabled = is_compression_enabled()

        def _save():
            dst_dir = files.resolve_safe_path(cfg.storage_dir, folder)
            if not dst_dir.exists() or not dst_dir.is_dir():
                raise FileNotFoundError("Folder not found")
            dst = compress.write_maybe_compressed(
                dst_dir, file.filename or "upload.bin", raw, enabled=enabled
            )
            return files._item_info(cfg.storage_dir, dst)

        return _handle_file_errors(_save)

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

    @app.post("/api/public/share/{share_id}/download")
    def api_public_share_download(share_id: str, request: Request, body: ShareDownloadBody | None = None):
        limit_key = f"dl:{client_ip(request)}:{share_id}"
        if share_limiter.is_limited(limit_key):
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
        passcode = body.passcode if body is not None else None
        try:
            target = shares.authorize_download(db, cfg.storage_dir, share_id, passcode)
        except ShareError as exc:
            if exc.status_code == 401:
                share_limiter.record_failure(limit_key)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        share_limiter.reset(limit_key)
        return serve_logical_file(target, request, as_attachment=True)

    @app.post("/api/public/share/{share_id}/upload")
    async def api_public_share_upload(
        share_id: str,
        request: Request,
        passcode: str | None = Form(None),
        file: UploadFile = File(...),
    ):
        limit_key = f"up:{client_ip(request)}:{share_id}"
        if share_limiter.is_limited(limit_key):
            raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
        try:
            shares.validate_drop_access(db, cfg.storage_dir, share_id, passcode)
        except ShareError as exc:
            if exc.status_code == 401:
                share_limiter.record_failure(limit_key)
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        share_limiter.reset(limit_key)

        raw = await _read_bounded_upload(file, MAX_DROP_BYTES)
        try:
            return shares.save_drop_upload(
                db,
                cfg.storage_dir,
                share_id,
                passcode,
                file.filename or "drop.bin",
                raw,
                compress_enabled=is_compression_enabled(),
            )
        except ShareError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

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
        if vault_limiter.is_limited(ip):
            raise HTTPException(status_code=429, detail="Too many vault unlock attempts. Try again in a minute.")
        try:
            ok = vault.unlock(session, body.passphrase, use_recovery=False)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        if not ok:
            vault_limiter.record_failure(ip)
            raise HTTPException(status_code=401, detail="Incorrect vault passphrase")
        vault_limiter.reset(ip)
        return {"ok": True}

    @app.post("/api/vault/recover", dependencies=[Depends(require_csrf)])
    def api_vault_recover(body: VaultRecoverBody, request: Request, session: str = Depends(require_session)):
        ip = client_ip(request)
        if vault_limiter.is_limited(ip):
            raise HTTPException(status_code=429, detail="Too many recovery attempts. Try again in a minute.")
        try:
            ok = vault.reset_passphrase_with_recovery(body.recovery_key, body.new_passphrase, session)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        if not ok:
            vault_limiter.record_failure(ip)
            raise HTTPException(status_code=401, detail="Invalid recovery key")
        vault_limiter.reset(ip)
        return {"ok": True}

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
    async def api_vault_upload(
        file: UploadFile = File(...),
        session: str = Depends(require_session),
    ):
        raw = await _read_bounded_upload(file, MAX_VAULT_BYTES)
        fname = file.filename or "secret.bin"
        safe_mime, _ = files.classify_file(Path(fname))
        try:
            return vault.encrypt_and_store(session, fname, safe_mime, raw)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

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

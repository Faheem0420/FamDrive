"""FastAPI application wiring auth, files, resumable uploads, shares, QR, and Locked Vault."""
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import auth, compress, files, qr, shares
from .config import AppConfig, detect_lan_ip
from .db import Database
from .shares import ShareError
from .tunnel import TunnelManager
from .vault import VaultError, VaultManager

SESSION_COOKIE = "famdrive_session"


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


def create_app(base_dir: Path | None = None) -> FastAPI:
    cfg = AppConfig.from_base_dir(base_dir)
    db = Database(cfg.db_path)
    vault = VaultManager(db, cfg.vault_dir, idle_seconds=cfg.vault_idle_seconds)
    tunnel = TunnelManager(cfg.data_dir / "bin", cfg.port)
    static_dir = Path(__file__).resolve().parent.parent / "static"

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            tunnel.stop()
            vault.lock_all()
            db.close()

    app = FastAPI(title="FamDrive", version="1.0.0", lifespan=lifespan)
    app.state.cfg = cfg
    app.state.db = db
    app.state.vault = vault
    app.state.tunnel = tunnel

    def get_session_token(request: Request) -> str | None:
        return request.cookies.get(SESSION_COOKIE)

    def require_session(request: Request) -> str:
        token = get_session_token(request)
        if not auth.validate_session(db, token):
            raise HTTPException(status_code=401, detail="Authentication required")
        return token

    def set_session_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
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
        req_host = request.headers.get("host", "")
        if req_host and not req_host.startswith(("127.0.0.1", "localhost", "testserver")):
            return f"{request.url.scheme}://{req_host}"
        return f"http://{detect_lan_ip()}:{cfg.port}"

    def is_compression_enabled() -> bool:
        val = db.get_setting("compression_enabled")
        return True if val is None else (val == "1")

    def serve_logical_file(target: Path, as_attachment: bool) -> Response:
        name = compress.logical_name(target)
        mime, _ = files.classify_file(Path(name))
        if compress.is_fmc_path(target):
            try:
                plain = compress.decompress_file(target)
            except ValueError as exc:
                raise HTTPException(status_code=500, detail=str(exc))
            safe_name = name.replace('"', "_")
            headers = {"Content-Disposition": f'attachment; filename="{safe_name}"'} if as_attachment else {}
            return Response(content=plain, media_type=mime, headers=headers)
        return FileResponse(target, media_type=mime, filename=name if as_attachment else None)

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
        tsnap = tunnel.snapshot()
        return {
            "setup_complete": auth.is_setup_complete(db),
            "authenticated": authed,
            "lan_ip": detect_lan_ip(),
            "port": cfg.port,
            "vault_initialized": vault.is_initialized(),
            "vault_unlocked": vault.is_unlocked(token) if authed else False,
            "tunnel_active": tsnap["status"] == "running",
            "public_url": tsnap["public_url"],
        }

    @app.post("/api/auth/setup")
    def auth_setup(body: PasswordBody):
        try:
            auth.setup_password(db, body.password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        token = auth.create_session(db)
        resp = JSONResponse({"ok": True})
        set_session_cookie(resp, token)
        return resp

    @app.post("/api/auth/login")
    def auth_login(body: PasswordBody):
        if not auth.is_setup_complete(db):
            raise HTTPException(status_code=400, detail="Setup has not been completed")
        if not auth.verify_login(db, body.password):
            raise HTTPException(status_code=401, detail="Incorrect password")
        token = auth.create_session(db)
        resp = JSONResponse({"ok": True})
        set_session_cookie(resp, token)
        return resp

    @app.post("/api/auth/logout")
    def auth_logout(request: Request):
        token = get_session_token(request)
        vault.lock(token)
        auth.delete_session(db, token)
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.post("/api/auth/pair-token")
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

    @app.post("/api/tunnel/start")
    def api_tunnel_start(body: TunnelStartBody | None = None, _session: str = Depends(require_session)):
        token = body.token if body is not None else None
        custom_url = body.custom_url if body is not None else None
        return tunnel.start(token=token, custom_url=custom_url)

    @app.post("/api/tunnel/stop")
    def api_tunnel_stop(_session: str = Depends(require_session)):
        return tunnel.stop()

    @app.get("/pair/{token}", include_in_schema=False)
    def pair_device(token: str):
        if not auth.consume_pair_token(db, token):
            return HTMLResponse(
                "<html><body style='font-family:sans-serif;text-align:center;padding:3rem'>"
                "<h2>QR Pairing Link Expired or Already Used</h2>"
                "<p>Generate a fresh QR code in FamDrive on your computer and scan again.</p>"
                "</body></html>",
                status_code=401,
            )
        session_token = auth.create_session(db)
        resp = RedirectResponse(url="/#drop", status_code=302)
        set_session_cookie(resp, session_token)
        return resp

    # --- Files & Gallery ---

    @app.get("/api/files")
    def api_list_files(path: str = "", _session: str = Depends(require_session)):
        items = _handle_file_errors(lambda: files.list_directory(cfg.storage_dir, path))
        clean = path.replace("\\", "/").strip("/")
        return {"path": clean, "items": items}

    @app.post("/api/folders")
    def api_create_folder(body: FolderBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.create_folder(cfg.storage_dir, body.parent, body.name))

    @app.post("/api/files/rename")
    def api_rename_file(body: RenameBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.rename_item(cfg.storage_dir, body.path, body.new_name))

    @app.post("/api/files/move")
    def api_move_file(body: MoveBody, _session: str = Depends(require_session)):
        return _handle_file_errors(lambda: files.move_item(cfg.storage_dir, body.src, body.dst_folder))

    @app.delete("/api/files")
    def api_delete_file(path: str = Query(...), _session: str = Depends(require_session)):
        _handle_file_errors(lambda: files.delete_item(cfg.storage_dir, path))
        return {"ok": True}

    @app.get("/api/search")
    def api_search(q: str = "", _session: str = Depends(require_session)):
        return {"query": q, "items": files.search_files(cfg.storage_dir, q)}

    @app.get("/api/file")
    def api_serve_file(path: str = Query(...), _session: str = Depends(require_session)):
        target = _handle_file_errors(lambda: files.resolve_existing_path(cfg.storage_dir, path))
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        return serve_logical_file(target, as_attachment=False)

    @app.get("/api/download")
    def api_download_file(path: str = Query(...), _session: str = Depends(require_session)):
        target = _handle_file_errors(lambda: files.resolve_existing_path(cfg.storage_dir, path))
        if not target.exists() or not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        return serve_logical_file(target, as_attachment=True)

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

    @app.post("/api/compression/toggle")
    def api_compression_toggle(body: CompressionToggleBody, _session: str = Depends(require_session)):
        db.set_setting("compression_enabled", "1" if body.enabled else "0")
        return {
            "enabled": is_compression_enabled(),
            "engine": compress.default_engine_name(),
            "stats": files.disk_usage(cfg.storage_dir),
        }

    @app.post("/api/compression/optimize")
    def api_compression_optimize(_session: str = Depends(require_session)):
        summary = compress.compress_existing_files(cfg.storage_dir)
        return {**summary, "stats": files.disk_usage(cfg.storage_dir)}

    # --- Resumable Chunked Uploads ---

    @app.post("/api/upload/init")
    def api_upload_init(body: UploadInitBody, _session: str = Depends(require_session)):
        def _run():
            files.resolve_safe_path(cfg.storage_dir, body.folder)
            return files.init_upload(cfg.uploads_dir, body.folder, body.filename, body.total_size, cfg.chunk_size)

        return _handle_file_errors(_run)

    @app.put("/api/upload/chunk/{upload_id}/{index}")
    async def api_upload_chunk(upload_id: str, index: int, request: Request, _session: str = Depends(require_session)):
        data = await request.body()
        _handle_file_errors(lambda: files.save_chunk(cfg.uploads_dir, upload_id, index, data))
        return {"ok": True, "index": index, "bytes": len(data)}

    @app.post("/api/upload/complete/{upload_id}")
    def api_upload_complete(upload_id: str, _session: str = Depends(require_session)):
        enabled = is_compression_enabled()
        return _handle_file_errors(
            lambda: files.complete_upload(cfg.uploads_dir, cfg.storage_dir, upload_id, compress_enabled=enabled)
        )

    @app.post("/api/upload/simple")
    async def api_upload_simple(
        folder: str = Form(""),
        file: UploadFile = File(...),
        _session: str = Depends(require_session),
    ):
        raw = await file.read()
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

    @app.post("/api/shares")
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

    @app.delete("/api/shares/{share_id}")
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
    def api_public_share_download(share_id: str, body: ShareDownloadBody | None = None):
        passcode = body.passcode if body is not None else None
        try:
            target = shares.authorize_download(db, cfg.storage_dir, share_id, passcode)
        except ShareError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        return serve_logical_file(target, as_attachment=True)

    @app.post("/api/public/share/{share_id}/upload")
    async def api_public_share_upload(
        share_id: str,
        passcode: str | None = Form(None),
        file: UploadFile = File(...),
    ):
        raw = await file.read()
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

    @app.post("/api/vault/setup")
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

    @app.post("/api/vault/unlock")
    def api_vault_unlock(body: VaultUnlockBody, session: str = Depends(require_session)):
        try:
            ok = vault.unlock(session, body.passphrase, use_recovery=False)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        if not ok:
            raise HTTPException(status_code=401, detail="Incorrect vault passphrase")
        return {"ok": True}

    @app.post("/api/vault/recover")
    def api_vault_recover(body: VaultRecoverBody, session: str = Depends(require_session)):
        try:
            ok = vault.reset_passphrase_with_recovery(body.recovery_key, body.new_passphrase, session)
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid recovery key")
        return {"ok": True}

    @app.post("/api/vault/lock")
    def api_vault_lock(session: str = Depends(require_session)):
        vault.lock(session)
        return {"ok": True}

    @app.get("/api/vault/items")
    def api_vault_items(session: str = Depends(require_session)):
        try:
            return {"items": vault.list_items(session)}
        except VaultError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @app.post("/api/vault/upload")
    async def api_vault_upload(
        file: UploadFile = File(...),
        session: str = Depends(require_session),
    ):
        raw = await file.read()
        try:
            return vault.encrypt_and_store(
                session,
                file.filename or "secret.bin",
                file.content_type or "application/octet-stream",
                raw,
            )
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
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )

    @app.delete("/api/vault/items/{item_id}")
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

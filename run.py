"""One-command launcher for FamDrive (safe bind defaults, post-bind tunnel start, --remote guard)."""
import argparse
import os
from pathlib import Path
import threading
import uvicorn

from app import auth
from app.config import AppConfig, detect_lan_ip
from app.db import Database
from app.main import create_app
from app.qr import make_qr_terminal


class _FamDriveServer(uvicorn.Server):
    """Starts Cloudflare Tunnel only AFTER Uvicorn successfully binds the local port."""

    def __init__(self, config: uvicorn.Config, app, auto_tunnel: bool, lan_url: str):
        super().__init__(config)
        self._fam_app = app
        self._auto_tunnel = auto_tunnel
        self._lan_url = lan_url

    async def startup(self, sockets=None):
        await super().startup(sockets=sockets)
        if self.started and self._auto_tunnel:
            def _launch_tunnel():
                print("  Starting Cloudflare Tunnel (downloads pinned cloudflared on first run)...")
                self._fam_app.state.tunnel.start()
                public_url = self._fam_app.state.tunnel.wait_until_ready(timeout_s=45.0)
                if public_url:
                    print(f"  Remote  : {public_url}")
                    print("  Scan from your phone anywhere (cellular / uni Wi-Fi):")
                    print(make_qr_terminal(public_url), end="")
                else:
                    snap = self._fam_app.state.tunnel.snapshot()
                    print(f"  Remote  : failed ({snap.get('error') or 'timed out'}) — local server still running")

            threading.Thread(target=_launch_tunnel, daemon=True).start()


def main():
    parser = argparse.ArgumentParser(description="FamDrive personal cloud server")
    parser.add_argument("--remote", action="store_true", help="Start a Cloudflare Tunnel for HTTPS access anywhere")
    parser.add_argument("--lan", action="store_true", help="Bind 0.0.0.0 so devices on trusted home Wi-Fi can reach LAN IP (default)")
    parser.add_argument("--local-only", action="store_true", help="Bind 127.0.0.1 only (disables same-Wi-Fi LAN QR access)")
    parser.add_argument("--host", default=None, help="Explicit bind address (overrides --local-only / default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("FAMDRIVE_PORT", "8080")))
    parser.add_argument(
        "--reset-password",
        action="store_true",
        help="Reset the local drive login password (keeps files, shares, and Vault intact) and exit",
    )
    args = parser.parse_args()

    if args.reset_password:
        cfg = AppConfig.from_base_dir(Path(__file__).resolve().parent)
        db = Database(cfg.db_path)
        try:
            cleared = auth.reset_password(db)
        finally:
            db.close()
        if cleared:
            print("FamDrive login password cleared and all active sessions revoked.")
        else:
            print("No drive password was configured (sessions cleared).")
        print("Your files, share links, and Locked Vault were untouched.")
        print(f"Run `python run.py` and open http://127.0.0.1:{args.port} to set a new password.")
        return

    os.environ["FAMDRIVE_PORT"] = str(args.port)
    lan_ip = detect_lan_ip()
    local_url = f"http://127.0.0.1:{args.port}"
    lan_url = f"http://{lan_ip}:{args.port}"

    app = create_app(Path(__file__).resolve().parent)
    setup_done = auth.is_setup_complete(app.state.db)

    if args.host:
        bind_host = args.host
    elif args.local_only or args.remote:
        bind_host = "127.0.0.1"
    else:
        bind_host = "0.0.0.0"

    app.state.bind_host = bind_host

    print("=" * 56)
    print("  FamDrive — Your Laptop SSD, Your Private Cloud")
    print("=" * 56)
    print(f"  This PC : {local_url}")
    if bind_host in ("0.0.0.0", "::"):
        print(f"  Wi-Fi   : {lan_url}  (same-Wi-Fi QR; use only on trusted Wi-Fi)")
        print("  Firewall: If phone can't connect on Wi-Fi, allow Python on Private networks or use --remote")
    else:
        print(f"  Bind    : {bind_host}:{args.port} (local-only)")

    auto_tunnel = False
    if args.remote:
        if not setup_done:
            print("  [!] Remote tunnel paused: set your drive password first at")
            print(f"      {local_url} before exposing FamDrive publicly.")
        else:
            auto_tunnel = True
    elif bind_host in ("0.0.0.0", "::"):
        print("  Tip: pass --remote for encrypted HTTPS via Cloudflare Tunnel anywhere.")
        print("  Scan from your phone on the same Wi-Fi:")
        print(make_qr_terminal(lan_url), end="")

    print("=" * 56)
    config = uvicorn.Config(app, host=bind_host, port=args.port, log_level="warning")
    server = _FamDriveServer(config, app, auto_tunnel=auto_tunnel, lan_url=lan_url)
    try:
        server.run()
    finally:
        app.state.tunnel.stop()


if __name__ == "__main__":
    main()

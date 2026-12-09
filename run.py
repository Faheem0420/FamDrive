"""One-command launcher for FamDrive (with safe remote Cloudflare Tunnel guard)."""
import argparse
import os
from pathlib import Path
import uvicorn

from app import auth
from app.config import detect_lan_ip
from app.main import create_app
from app.qr import make_qr_terminal


def main():
    parser = argparse.ArgumentParser(description="FamDrive personal cloud server")
    parser.add_argument("--remote", action="store_true", help="Start a Cloudflare Tunnel for access anywhere")
    parser.add_argument("--port", type=int, default=int(os.environ.get("FAMDRIVE_PORT", "8080")))
    args = parser.parse_args()

    os.environ["FAMDRIVE_PORT"] = str(args.port)
    lan_ip = detect_lan_ip()
    local_url = f"http://127.0.0.1:{args.port}"
    lan_url = f"http://{lan_ip}:{args.port}"

    app = create_app(Path(__file__).resolve().parent)

    print("=" * 56)
    print("  FamDrive — Your Laptop SSD, Your Private Cloud")
    print("=" * 56)
    print(f"  This PC : {local_url}")
    print(f"  Wi-Fi   : {lan_url}")

    if args.remote:
        if not auth.is_setup_complete(app.state.db):
            print("  [!] Remote tunnel paused: set your drive password first at")
            print(f"      {local_url} before exposing FamDrive publicly.")
        else:
            print("  Starting Cloudflare Tunnel (downloads cloudflared on first run)...")
            app.state.tunnel.start()
            public_url = app.state.tunnel.wait_until_ready(timeout_s=45.0)
            if public_url:
                print(f"  Remote  : {public_url}")
                print("  Scan from your phone anywhere (cellular / uni Wi-Fi):")
                print(make_qr_terminal(public_url), end="")
            else:
                snap = app.state.tunnel.snapshot()
                print(f"  Remote  : failed ({snap.get('error') or 'timed out'}) — local Wi-Fi still running")
                print(make_qr_terminal(lan_url), end="")
    else:
        print("  Tip: run `python run.py --remote` or click Start Remote Tunnel in UI")
        print("  Scan from your phone on the same Wi-Fi:")
        print(make_qr_terminal(lan_url), end="")

    print("=" * 56)
    uvicorn.run(app, host="0.0.0.0", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()

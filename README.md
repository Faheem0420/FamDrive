# FamDrive

**Your laptop SSD, your private cloud.** Zero Docker, zero database setup, ~40 MB RAM, built-in remote HTTPS access, and your normal files stay real, readable folders on disk.

## Why FamDrive?

- **One-command setup:** No MariaDB, Redis, or Docker stacks. Just Python + `python run.py`.
- **Transparent Lossless Compression Engine (Zstd + SHA-256):** Automatically compresses compressible uploads (docs, CSVs, JSON, logs, PDFs, WAV, code) on your SSD using Zstandard (`.fmc`), skips already-compressed media (`.jpg`, `.mp4`, `.zip`), guarantees it never makes files bigger, and verifies SHA-256 bit-for-bit on retrieval.
- **Built-in Cloudflare Tunnel (works from 5G & uni Wi-Fi):** Click **Start Remote Tunnel** in the UI or run `python run.py --remote`. Automatically downloads the official `cloudflared` binary on first use and gives your laptop a live HTTPS URL—zero Cloudflare account required.
- **QR Phone Drop (no app needed):** Scan a single-use QR code to sign in on your phone and upload large photos/videos in **resumable 2 MB chunks** (survives flaky Wi-Fi, screen locks, and Cloudflare's 100 MB per-request cap).
- **Mobile Photo & Video Gallery:** Auto-generated cached thumbnails and fast in-browser media previews.
- **Smart Share & Drop Links:** Share files with optional expiry/passcode, **Burn-After-Reading** (1-time download), or **Upload-Only Drop Links** so friends can send you photos without seeing your drive.
- **Locked Vault (AES-256-GCM):** Keep sensitive documents encrypted on disk—unreadable even in Windows Explorer—with session auto-lock and a printable **Emergency Recovery Key**.

## Quick Start

```bash
pip install -r requirements.txt
python run.py
```

Or launch with remote HTTPS access enabled right away:

```bash
python run.py --remote
```

Open `http://127.0.0.1:8080` on your computer to create your password, or scan the QR code printed in your terminal (or inside **Phone & Remote** in the UI) from your phone.

## Optional: Permanent Custom Domain

If you want a permanent subdomain (instead of a fresh `*.trycloudflare.com` link on each run), set a Cloudflare Named Tunnel token before launching:

```bash
set FAMDRIVE_TUNNEL_TOKEN=your-tunnel-token
set FAMDRIVE_PUBLIC_URL=https://drive.yourdomain.com
python run.py --remote
```

## Roadmap (v2 — Friend-to-Friend Encrypted Backup)

Planned v2 research extension: swap erasure-coded, zero-knowledge encrypted backups with trusted friends via QR invite codes, using ephemeral dead-drop staging to handle sleeping laptops without paying for permanent cloud storage.

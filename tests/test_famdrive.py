"""End-to-end API & security tests for FamDrive (runs in isolated temporary directories)."""
import concurrent.futures
import io
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import time
import unittest
from fastapi.testclient import TestClient
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import auth, files, fs_utils, qr, tunnel
from app.main import create_app


class FamDriveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.app = create_app(self.base, testing=True)
        self.client_ctx = TestClient(self.app)
        self.client = self.client_ctx.__enter__()
        self.client.headers.update({"X-FamDrive-CSRF": "1"})

    def tearDown(self):
        self.client_ctx.__exit__(None, None, None)
        self.tmp.cleanup()

    def _setup_and_login(self, password="my-secret-password"):
        st = self.client.get("/api/auth/status").json()
        self.assertFalse(st["setup_complete"])
        self.assertFalse(st["authenticated"])
        res = self.client.post("/api/auth/setup", json={"password": password})
        self.assertEqual(res.status_code, 200)

    def test_auth_lifecycle_and_qr_pairing(self):
        self.assertEqual(self.client.get("/api/files").status_code, 401)
        self._setup_and_login("alpha123")
        self.assertEqual(self.client.get("/api/files").status_code, 200)

        # Generate up to 3 active QR pairing tokens without clobbering the previous one immediately
        t1 = self.client.post("/api/auth/pair-token").json()["token"]
        t2 = self.client.post("/api/auth/pair-token").json()["token"]
        t3 = self.client.post("/api/auth/pair-token").json()["token"]
        pair_data = self.client.post("/api/auth/pair-token").json()
        self.assertTrue(pair_data["lan_reachable"])
        token = pair_data["token"]
        # Oldest token beyond max_active=3 pruned; newest 3 active
        self.assertEqual(
            self.app.state.db.fetchone("SELECT COUNT(*) AS c FROM pair_tokens WHERE used = 0")["c"],
            3,
        )
        self.assertFalse(auth.consume_pair_token(self.app.state.db, t1))
        self.assertTrue(auth.consume_pair_token(self.app.state.db, t2))
        self.assertTrue(auth.consume_pair_token(self.app.state.db, t3))
        self.assertIn("<svg", pair_data["qr_svg"])
        stored_row = self.app.state.db.fetchone("SELECT token FROM pair_tokens WHERE used = 0")
        self.assertIsNotNone(stored_row)
        self.assertNotEqual(stored_row["token"], token)
        self.assertEqual(len(stored_row["token"]), 64)

        # lan_reachable reflects app.state.bind_host
        self.app.state.bind_host = "127.0.0.1"
        self.assertFalse(self.client.post("/api/auth/pair-token").json()["lan_reachable"])
        # Re-issue clean token and restore default bind_host
        self.app.state.bind_host = "0.0.0.0"
        token = self.client.post("/api/auth/pair-token").json()["token"]

        # Logout current client and verify unauthenticated
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/files").status_code, 401)

        # Wrong password rejected, right password succeeds
        self.assertEqual(self.client.post("/api/auth/login", json={"password": "wrong"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"password": "alpha123"}).status_code, 200)

        # Second client pairs via QR link: GET shows form w/ CSRF without consuming; POST without CSRF fails 403
        phone = TestClient(self.app)
        r_forged = phone.post(f"/pair/{token}", data={"csrf_token": "wrong"}, follow_redirects=False)
        self.assertEqual(r_forged.status_code, 403)

        r_get = phone.get(f"/pair/{token}", follow_redirects=False)
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(phone.get("/api/files").status_code, 401)
        m = re.search(r"name='csrf_token' value='([^']+)'", r_get.text)
        self.assertIsNotNone(m)
        pair_csrf = m.group(1)

        r1 = phone.post(f"/pair/{token}", data={"csrf_token": pair_csrf}, follow_redirects=False)
        self.assertEqual(r1.status_code, 303)
        self.assertEqual(phone.get("/api/files").status_code, 200)

        # Replay fails 401 even if another client gets a pair cookie
        attacker = TestClient(self.app)
        ag = attacker.get(f"/pair/{token}", follow_redirects=False)
        am = re.search(r"name='csrf_token' value='([^']+)'", ag.text)
        r2 = attacker.post(f"/pair/{token}", data={"csrf_token": am.group(1)}, follow_redirects=False)
        self.assertEqual(r2.status_code, 401)

        # Sign out all devices invalidates phone session too
        self.assertEqual(self.client.post("/api/auth/logout-all").status_code, 200)
        self.assertEqual(phone.get("/api/files").status_code, 401)

    def test_reset_password_preserves_files_shares_and_vault(self):
        self._setup_and_login("old-password-1")
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("keep.txt", b"do-not-lose-me", "text/plain")},
        )
        share = self.client.post(
            "/api/shares",
            json={"kind": "download", "target_path": "keep.txt", "label": "Keep"},
        ).json()
        self.client.post("/api/vault/setup", json={"passphrase": "vault-pass-1"})

        self.assertTrue(auth.reset_password(self.app.state.db))
        self.assertFalse(auth.reset_password(self.app.state.db))

        # Old session is invalidated and setup screen re-opens
        self.assertEqual(self.client.get("/api/files").status_code, 401)
        st = self.client.get("/api/auth/status").json()
        self.assertFalse(st["setup_complete"])
        self.assertFalse(st["authenticated"])

        # Re-setup with a new password preserves files, shares, and Vault
        self.assertEqual(
            self.client.post("/api/auth/setup", json={"password": "new-password-2"}).status_code,
            200,
        )
        dl = self.client.get("/api/download", params={"path": "keep.txt"})
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, b"do-not-lose-me")
        self.assertEqual(self.client.get(f"/api/public/share/{share['id']}").json()["status"], "active")
        self.assertTrue(self.app.state.vault.is_initialized())

    def test_files_resumable_upload_and_gallery_thumbs(self):
        self._setup_and_login()

        # Path traversal blocked
        self.assertEqual(self.client.get("/api/files", params={"path": "../secret"}).status_code, 400)
        self.assertEqual(self.client.delete("/api/files", params={"path": "../secret.txt"}).status_code, 400)

        # Create folders
        self.assertEqual(self.client.post("/api/folders", json={"parent": "", "name": "Trip"}).status_code, 200)
        self.assertEqual(self.client.post("/api/folders", json={"parent": "", "name": "Archive"}).status_code, 200)

        # Resumable chunked upload with simulated interruption
        payload = b"A" * (2 * 1024 * 1024) + b"B" * 500
        init1 = self.client.post(
            "/api/upload/init",
            json={"folder": "Trip", "filename": "big.bin", "total_size": len(payload)},
        ).json()
        self.assertEqual(init1["total_chunks"], 2)
        self.assertEqual(init1["uploaded_chunks"], [])

        c0 = payload[:init1["chunk_size"]]
        r = self.client.put(f"/api/upload/chunk/{init1['upload_id']}/0", content=c0)
        self.assertEqual(r.status_code, 200)

        init2 = self.client.post(
            "/api/upload/init",
            json={"folder": "Trip", "filename": "big.bin", "total_size": len(payload)},
        ).json()
        self.assertEqual(init2["upload_id"], init1["upload_id"])
        self.assertEqual(init2["uploaded_chunks"], [0])

        c1 = payload[init1["chunk_size"]:]
        self.assertEqual(self.client.put(f"/api/upload/chunk/{init2['upload_id']}/1", content=c1).status_code, 200)
        done = self.client.post(f"/api/upload/complete/{init2['upload_id']}").json()
        self.assertEqual(done["path"], "Trip/big.bin")
        self.assertEqual(done["size"], len(payload))

        renamed = self.client.post("/api/files/rename", json={"path": "Trip/big.bin", "new_name": "renamed.bin"}).json()
        self.assertEqual(renamed["path"], "Trip/renamed.bin")

        found = self.client.get("/api/search", params={"q": "renamed"}).json()["items"]
        self.assertEqual(len(found), 1)

        moved = self.client.post("/api/files/move", json={"src": "Trip/renamed.bin", "dst_folder": "Archive"}).json()
        self.assertEqual(moved["path"], "Archive/renamed.bin")

        dl = self.client.get("/api/download", params={"path": "Archive/renamed.bin"})
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, payload)

        # Upload real PNG image and verify gallery + JPEG thumbnail
        img_buf = io.BytesIO()
        Image.new("RGB", (800, 600), color=(40, 120, 220)).save(img_buf, format="PNG")
        up_img = self.client.post(
            "/api/upload/simple",
            data={"folder": "Trip"},
            files={"file": ("photo.png", img_buf.getvalue(), "image/png")},
        )
        self.assertEqual(up_img.status_code, 200)

        gallery = self.client.get("/api/gallery").json()["items"]
        self.assertEqual([g["name"] for g in gallery], ["photo.png"])

        thumb = self.client.get("/api/thumb", params={"path": "Trip/photo.png"})
        self.assertEqual(thumb.status_code, 200)
        self.assertEqual(thumb.headers["content-type"], "image/jpeg")
        self.assertTrue(thumb.content.startswith(b"\xff\xd8"))

        self.assertEqual(self.client.delete("/api/files", params={"path": "Archive/renamed.bin"}).status_code, 200)

    def test_shares_burn_and_drop_links(self):
        self._setup_and_login()
        self.client.post("/api/folders", json={"parent": "", "name": "Inbox"})
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("secret_note.txt", b"hello-share-world", "text/plain")},
        )

        # Burn-after-reading + passcode download link
        burn = self.client.post(
            "/api/shares",
            json={
                "kind": "download",
                "target_path": "secret_note.txt",
                "label": "One-Time Note",
                "passcode": "9911",
                "max_downloads": 1,
            },
        ).json()
        sid = burn["id"]

        guest = TestClient(self.app)
        guest.headers.update({"X-FamDrive-CSRF": "1"})
        meta = guest.get(f"/api/public/share/{sid}").json()
        self.assertEqual(meta["status"], "active")
        self.assertTrue(meta["needs_passcode"])
        # Protected share masks filename/label before passcode unlock
        self.assertEqual(meta["label"], "Protected Share")

        # Wrong passcode fails 401
        self.assertEqual(
            guest.post(f"/api/public/share/{sid}/download", json={"passcode": "0000"}).status_code,
            401,
        )
        # First valid download succeeds
        ok = guest.post(f"/api/public/share/{sid}/download", json={"passcode": "9911"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.content, b"hello-share-world")

        # Second download is burned (410 Gone even when passcode is wrong)
        burned = guest.post(f"/api/public/share/{sid}/download", json={"passcode": "0000"})
        self.assertEqual(burned.status_code, 410)

        # Upload-only Drop Link
        drop = self.client.post(
            "/api/shares",
            json={"kind": "drop", "target_path": "Inbox", "label": "Friend Photos", "max_downloads": 5},
        ).json()
        did = drop["id"]

        friend = TestClient(self.app)
        friend.headers.update({"X-FamDrive-CSRF": "1"})
        self.assertEqual(friend.post(f"/api/public/share/{did}/download", json={}).status_code, 400)
        self.assertEqual(friend.get("/api/files").status_code, 401)
        up = friend.post(
            f"/api/public/share/{did}/upload",
            files={"file": ("pic.jpg", b"jpeg-bytes", "image/jpeg")},
        )
        self.assertEqual(up.status_code, 200)
        self.assertEqual(up.json()["saved_as"], "pic.jpg")

        inbox_items = self.client.get("/api/files", params={"path": "Inbox"}).json()["items"]
        self.assertEqual([i["name"] for i in inbox_items], ["pic.jpg"])

    def test_locked_vault_encryption_and_recovery(self):
        self._setup_and_login()

        setup = self.client.post("/api/vault/setup", json={"passphrase": "vault-pass-1"}).json()
        recovery_key = setup["recovery_key"]
        self.assertIn("-", recovery_key)

        secret_bytes = b"TOP_SECRET_PASSPORT_DATA_" * 100
        up = self.client.post(
            "/api/vault/upload",
            files={"file": ("passport_scan.txt", secret_bytes, "text/plain")},
        )
        self.assertEqual(up.status_code, 200)
        item_id = up.json()["id"]

        fmv_files = list((self.base / "vault_storage").glob("*.fmv"))
        self.assertEqual(len(fmv_files), 1)
        raw_disk = fmv_files[0].read_bytes()
        self.assertTrue(raw_disk.startswith(b"FMV2"))
        self.assertNotIn(b"TOP_SECRET_PASSPORT_DATA", raw_disk)
        self.assertNotIn(b"passport_scan.txt", raw_disk)

        dl = self.client.get(f"/api/vault/download/{item_id}")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, secret_bytes)

        self.client.post("/api/vault/lock")
        self.assertEqual(self.client.get("/api/vault/items").status_code, 423)
        self.assertEqual(self.client.get(f"/api/vault/download/{item_id}").status_code, 423)

        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "nope"}).status_code, 401)
        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "vault-pass-1"}).status_code, 200)
        self.assertEqual(len(self.client.get("/api/vault/items").json()["items"]), 1)

        # Recover rotates passphrase AND recovery key
        self.client.post("/api/vault/lock")
        self.assertEqual(
            self.client.post(
                "/api/vault/recover",
                json={"recovery_key": "WRONG-KEY", "new_passphrase": "vault-pass-2"},
            ).status_code,
            401,
        )
        rec = self.client.post(
            "/api/vault/recover",
            json={"recovery_key": recovery_key, "new_passphrase": "vault-pass-2"},
        )
        self.assertEqual(rec.status_code, 200)
        new_rk = rec.json()["recovery_key"]
        self.assertNotEqual(new_rk, recovery_key)

        # Old recovery key no longer works; new recovery key works
        self.client.post("/api/vault/lock")
        self.assertEqual(
            self.client.post(
                "/api/vault/recover",
                json={"recovery_key": recovery_key, "new_passphrase": "vault-pass-3"},
            ).status_code,
            401,
        )
        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "vault-pass-1"}).status_code, 401)
        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "vault-pass-2"}).status_code, 200)
        self.assertEqual(self.client.get(f"/api/vault/download/{item_id}").content, secret_bytes)

    def test_tunnel_manager_and_url_switching(self):
        self._setup_and_login()
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("hello.txt", b"hi", "text/plain")},
        )

        mock_cf = self.base / "mock_cloudflared.py"
        mock_cf.write_text(
            "import sys, time\n"
            "sys.stderr.write('INF |  https://fam-demo-123.trycloudflare.com  |\\n')\n"
            "sys.stderr.flush()\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        self.app.state.tunnel.binary_override = [sys.executable, str(mock_cf)]

        start_res = self.client.post("/api/tunnel/start")
        self.assertEqual(start_res.status_code, 200)

        snap = None
        for _ in range(30):
            snap = self.client.get("/api/tunnel/status").json()
            if snap["status"] == "running":
                break
            time.sleep(0.1)
        self.assertEqual(snap["status"], "running")
        self.assertEqual(snap["public_url"], "https://fam-demo-123.trycloudflare.com")

        pair = self.client.post("/api/auth/pair-token").json()
        self.assertTrue(pair["url"].startswith("https://fam-demo-123.trycloudflare.com/pair/"))

        share = self.client.post(
            "/api/shares",
            json={"kind": "download", "target_path": "hello.txt", "label": "Hi"},
        ).json()
        self.assertTrue(share["url"].startswith("https://fam-demo-123.trycloudflare.com/s/"))

        stopped = self.client.post("/api/tunnel/stop").json()
        self.assertEqual(stopped["status"], "stopped")
        self.assertIsNone(stopped["public_url"])

        pair_local = self.client.post("/api/auth/pair-token").json()
        self.assertTrue(pair_local["url"].startswith("http://"))
        self.assertNotIn("trycloudflare.com", pair_local["url"])

        # Mock failing tunnel captures real ERR line even if followed by trailing INFO line
        fail_cf = self.base / "fail_cloudflared.py"
        fail_cf.write_text(
            "import sys\n"
            "sys.stderr.write('failed to request quick Tunnel: simulated firewall block\\n')\n"
            "sys.stderr.write('INF cleaning up state\\n')\n"
            "sys.stderr.flush()\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        self.app.state.tunnel.binary_override = [sys.executable, str(fail_cf)]
        self.client.post("/api/tunnel/start")
        err_snap = None
        for _ in range(30):
            err_snap = self.client.get("/api/tunnel/status").json()
            if err_snap["status"] == "error":
                break
            time.sleep(0.1)
        self.assertEqual(err_snap["status"], "error")
        self.assertIn("simulated firewall block", err_snap["error"])
        self.assertTrue(any("simulated firewall block" in line for line in err_snap["logs"]))

    def test_lossless_compression_engine(self):
        self._setup_and_login()
        self.client.post("/api/folders", json={"parent": "", "name": "Docs"})
        self.client.post("/api/folders", json={"parent": "", "name": "Moved"})

        csv_bytes = b"id,name,city,score\n1,Faheem,Dubai,99.5\n" * 1400
        up = self.client.post(
            "/api/upload/simple",
            data={"folder": "Docs"},
            files={"file": ("report.csv", csv_bytes, "text/csv")},
        )
        self.assertEqual(up.status_code, 200)
        info = up.json()
        self.assertEqual(info["name"], "report.csv")
        self.assertEqual(info["path"], "Docs/report.csv")
        self.assertTrue(info["compressed"])
        self.assertEqual(info["size"], len(csv_bytes))
        self.assertLess(info["disk_size"], len(csv_bytes) * 0.3)
        self.assertTrue((self.base / "storage" / "Docs" / "report.csv.fmc").exists())

        log_bytes = b"2026-12-09 INFO FamDrive heartbeat ok\n" * 400
        init = self.client.post(
            "/api/upload/init",
            json={"folder": "Docs", "filename": "server.log", "total_size": len(log_bytes)},
        ).json()
        self.client.put(f"/api/upload/chunk/{init['upload_id']}/0", content=log_bytes)
        done = self.client.post(f"/api/upload/complete/{init['upload_id']}").json()
        self.assertTrue(done["compressed"])
        self.assertEqual(done["size"], len(log_bytes))
        self.assertEqual(self.client.get("/api/download", params={"path": "Docs/server.log"}).content, log_bytes)

        rnd = os.urandom(8192)
        up_rnd = self.client.post(
            "/api/upload/simple",
            data={"folder": "Docs"},
            files={"file": ("random.bin", rnd, "application/octet-stream")},
        ).json()
        self.assertFalse(up_rnd["compressed"])
        self.assertTrue((self.base / "storage" / "Docs" / "random.bin").exists())

        img_buf = io.BytesIO()
        Image.new("RGB", (600, 400), color=(20, 180, 90)).save(img_buf, format="PNG")
        up_png = self.client.post(
            "/api/upload/simple",
            data={"folder": "Docs"},
            files={"file": ("pic.png", img_buf.getvalue(), "image/png")},
        ).json()
        self.assertFalse(up_png["compressed"])

        found = self.client.get("/api/search", params={"q": "report.csv"}).json()["items"]
        self.assertEqual([f["path"] for f in found], ["Docs/report.csv"])

        ren = self.client.post("/api/files/rename", json={"path": "Docs/report.csv", "new_name": "final.csv"}).json()
        self.assertEqual(ren["name"], "final.csv")
        self.assertTrue(ren["compressed"])

        mv = self.client.post("/api/files/move", json={"src": "Docs/final.csv", "dst_folder": "Moved"}).json()
        self.assertEqual(mv["path"], "Moved/final.csv")

        dl = self.client.get("/api/download", params={"path": "Moved/final.csv"})
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, csv_bytes)

        share = self.client.post(
            "/api/shares",
            json={"kind": "download", "target_path": "Moved/final.csv", "label": "Final CSV"},
        ).json()
        guest = TestClient(self.app)
        guest.headers.update({"X-FamDrive-CSRF": "1"})
        sdl = guest.post(f"/api/public/share/{share['id']}/download", json={})
        self.assertEqual(sdl.status_code, 200)
        self.assertEqual(sdl.content, csv_bytes)

        self.assertFalse(self.client.post("/api/compression/toggle", json={"enabled": False}).json()["enabled"])
        raw_up = self.client.post(
            "/api/upload/simple",
            data={"folder": "Docs"},
            files={"file": ("notes.txt", b"hello famdrive " * 500, "text/plain")},
        ).json()
        self.assertFalse(raw_up["compressed"])

        opt = self.client.post("/api/compression/optimize").json()
        self.assertEqual(opt["compressed"], 1)
        self.assertGreater(opt["saved_bytes"], 0)
        self.assertTrue((self.base / "storage" / "Docs" / "notes.txt.fmc").exists())
        self.assertGreater(self.client.get("/api/storage").json()["saved_bytes"], 0)

        rng = self.client.get(
            "/api/file",
            params={"path": "Moved/final.csv"},
            headers={"Range": "bytes=100-599"},
        )
        self.assertEqual(rng.status_code, 206)
        self.assertEqual(rng.headers.get("content-range"), f"bytes 100-599/{len(csv_bytes)}")
        self.assertEqual(rng.content, csv_bytes[100:600])

        # 416 Range not satisfiable includes Content-Range
        bad_rng = self.client.get(
            "/api/file",
            params={"path": "Moved/final.csv"},
            headers={"Range": f"bytes={len(csv_bytes) + 10}-"},
        )
        self.assertEqual(bad_rng.status_code, 416)
        self.assertEqual(bad_rng.headers.get("content-range"), f"bytes */{len(csv_bytes)}")

        fmc_path = self.base / "storage" / "Moved" / "final.csv.fmc"
        tampered = bytearray(fmc_path.read_bytes())
        tampered[-1] ^= 0xFF
        fmc_path.write_bytes(bytes(tampered))
        bad = self.client.get("/api/download", params={"path": "Moved/final.csv"})
        self.assertEqual(bad.status_code, 500)

    def test_security_hardening_suite(self):
        # 1. OpenAPI/docs disabled & HTML strict CSP (no 'unsafe-inline')
        self.assertEqual(self.client.get("/openapi.json").status_code, 404)
        self.assertEqual(self.client.get("/docs").status_code, 404)
        idx = self.client.get("/")
        self.assertEqual(idx.status_code, 200)
        csp = idx.headers.get("content-security-policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("'unsafe-inline'", csp)

        # 2. PRAGMA secure_delete=ON enabled
        sd = self.app.state.db.fetchone("PRAGMA secure_delete;")
        self.assertEqual(list(sd.values())[0], 1)

        # 3. Production app rejects DNS rebinding Host & testclient on setup
        with tempfile.TemporaryDirectory() as prod_tmp:
            prod_app = create_app(Path(prod_tmp), testing=False)
            with TestClient(prod_app) as prod_client:
                # Rebind Host header blocked by middleware (400)
                self.assertEqual(
                    prod_client.post(
                        "/api/auth/setup",
                        json={"password": "my-secret-password"},
                        headers={"Host": "rebind.attacker.example:8080", "X-FamDrive-CSRF": "1"},
                    ).status_code,
                    400,
                )
                # Even with localhost Host, testclient is rejected when testing=False (403)
                self.assertEqual(
                    prod_client.post(
                        "/api/auth/setup",
                        json={"password": "my-secret-password"},
                        headers={"Host": "127.0.0.1:8080", "X-FamDrive-CSRF": "1"},
                    ).status_code,
                    403,
                )

        # 4. Forwarded / proxy headers rejected on /api/auth/setup + CSRF required
        self.assertEqual(
            self.client.post(
                "/api/auth/setup",
                json={"password": "my-secret-password"},
                headers={"Forwarded": "for=1.2.3.4"},
            ).status_code,
            403,
        )
        no_csrf_setup = TestClient(self.app)
        self.assertEqual(
            no_csrf_setup.post("/api/auth/setup", json={"password": "my-secret-password"}).status_code,
            403,
        )

        # 5. Unauthenticated /api/auth/status hides sensitive details
        anon_st = self.client.get("/api/auth/status").json()
        self.assertFalse(anon_st["authenticated"])
        self.assertNotIn("lan_ip", anon_st)
        self.assertNotIn("public_url", anon_st)

        self._setup_and_login()

        # Verify Set-Cookie security attributes
        c2 = TestClient(self.app)
        login_r = c2.post(
            "/api/auth/login",
            json={"password": "my-secret-password"},
            headers={"X-FamDrive-CSRF": "1"},
        )
        set_cookie = login_r.headers.get("set-cookie", "").lower()
        self.assertIn("httponly", set_cookie)
        self.assertIn("samesite=lax", set_cookie)

        # 6. CSRF blocked on authenticated mutations and login/share routes
        no_csrf = TestClient(self.app)
        self.assertEqual(
            no_csrf.post("/api/auth/login", json={"password": "my-secret-password"}).status_code,
            403,
        )
        no_csrf.post(
            "/api/auth/login",
            json={"password": "my-secret-password"},
            headers={"X-FamDrive-CSRF": "1"},
        )
        self.assertEqual(no_csrf.post("/api/folders", json={"parent": "", "name": "Evil"}).status_code, 403)
        self.assertEqual(no_csrf.post("/api/tunnel/start").status_code, 403)

        # 7. Stored XSS defense on HTML & SVG inline, plus PDF SAMEORIGIN framing
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("evil.html", b"<script>alert(1)</script>", "text/html")},
        )
        r_html = self.client.get("/api/file", params={"path": "evil.html"})
        self.assertIn("text/plain", r_html.headers["content-type"])
        self.assertIn("sandbox", r_html.headers.get("content-security-policy", ""))
        self.assertIn("attachment", r_html.headers.get("content-disposition", ""))

        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("xss.svg", b"<svg onload=alert(1)></svg>", "image/svg+xml")},
        )
        r_svg = self.client.get("/api/file", params={"path": "xss.svg"})
        self.assertIn("text/plain", r_svg.headers["content-type"])
        self.assertIn("attachment", r_svg.headers.get("content-disposition", ""))

        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("doc.pdf", b"%PDF-1.4 sample", "application/pdf")},
        )
        r_pdf = self.client.get("/api/file", params={"path": "doc.pdf"})
        self.assertEqual(r_pdf.headers.get("x-frame-options"), "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", r_pdf.headers.get("content-security-policy", ""))

        # Corrupt thumbnail yields 400 with nosniff (not unhandled 500)
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("broken.png", b"not-a-real-png", "image/png")},
        )
        bad_thumb = self.client.get("/api/thumb", params={"path": "broken.png"})
        self.assertEqual(bad_thumb.status_code, 400)
        self.assertEqual(bad_thumb.headers.get("x-content-type-options"), "nosniff")

        # 8. Filename sanitization, .famtmp, .fmc collisions, & upload session ownership
        self.assertEqual(
            self.client.post(
                "/api/upload/simple",
                data={"folder": ""},
                files={"file": ("CON.txt", b"reserved", "text/plain")},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/api/upload/simple",
                data={"folder": ""},
                files={"file": ("hide.famtmp", b"hidden", "text/plain")},
            ).status_code,
            400,
        )
        csv_data = b"a,b,c\n1,2,3\n" * 400
        self.client.post(
            "/api/upload/simple",
            data={"folder": ""},
            files={"file": ("data.csv", csv_data, "text/csv")},
        )
        self.assertTrue((self.base / "storage" / "data.csv.fmc").exists())
        self.assertEqual(self.client.post("/api/folders", json={"parent": "", "name": "data.csv"}).status_code, 409)

        # Chunk pre-check rejects missing upload_id & cross-session uploads; oversized Content-Length -> 413
        self.assertEqual(self.client.put("/api/upload/chunk/nonexistent/0", content=b"abc").status_code, 404)
        up_init = self.client.post(
            "/api/upload/init",
            json={"folder": "", "filename": "own.bin", "total_size": 10},
        ).json()
        self.assertEqual(
            c2.put(
                f"/api/upload/chunk/{up_init['upload_id']}/0",
                content=b"hijack",
                headers={"X-FamDrive-CSRF": "1"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.put(
                f"/api/upload/chunk/{up_init['upload_id']}/0",
                content=b"x" * (self.app.state.cfg.chunk_size + 5),
            ).status_code,
            413,
        )

        # 9. Drop Links: pre-check nonexistent/exhausted before reading body, CSRF required, .fmc smuggling blocked
        self.client.post("/api/folders", json={"parent": "", "name": "Drop"})
        drop = self.client.post("/api/shares", json={"kind": "drop", "target_path": "Drop"}).json()
        guest = TestClient(self.app)
        self.assertEqual(
            guest.post(
                f"/api/public/share/{drop['id']}/upload",
                files={"file": ("nocsrf.txt", b"hello", "text/plain")},
            ).status_code,
            403,
        )
        guest.headers.update({"X-FamDrive-CSRF": "1"})
        self.assertEqual(
            guest.post(
                "/api/public/share/nonexistent-id/upload",
                files={"file": ("x.txt", b"hello", "text/plain")},
            ).status_code,
            404,
        )
        self.assertEqual(
            guest.post(
                f"/api/public/share/{drop['id']}/upload",
                headers={
                    "Content-Type": "multipart/form-data; boundary=xyz",
                    "Content-Length": str(200 * 1024 * 1024),
                },
                content=iter([b""]),
            ).status_code,
            413,
        )
        smuggle = guest.post(
            f"/api/public/share/{drop['id']}/upload",
            files={"file": ("bomb.png.fmc.fmc", b"FMC1fakebomb", "application/octet-stream")},
        )
        self.assertEqual(smuggle.status_code, 200)
        self.assertEqual(smuggle.json()["saved_as"], "bomb.png")

        # 10. Vault FMV2 tampering + Windows backslash DELETE traversal protection
        self.client.post("/api/vault/setup", json={"passphrase": "vault-pass-1"})
        v_up = self.client.post(
            "/api/vault/upload",
            files={"file": ("secret.txt", b"confidential-payload-" * 50, "text/plain")},
        ).json()
        fmv_path = self.base / "vault_storage" / f"{v_up['id']}.fmv"
        raw_fmv = bytearray(fmv_path.read_bytes())
        raw_fmv[36:44] = b"\x00" * 8
        fmv_path.write_bytes(bytes(raw_fmv))
        self.assertEqual(self.client.get(f"/api/vault/download/{v_up['id']}").status_code, 500)

        outside_fmv = self.base / "victim.fmv"
        outside_fmv.write_bytes(b"keep-me")
        del_trav = self.client.delete("/api/vault/items/..%5Cvictim")
        self.assertEqual(del_trav.status_code, 400)
        self.assertTrue(outside_fmv.exists())

        # 11. Tunnel validation: reject http://, userinfo@, \x7f; remote tunnel overrides blocked; pinned URL & SHA-256
        for bad_url in ("javascript:alert(1)", "http://example.com", "https://user:pass@evil.com", "https://ok.com\x7f"):
            with self.assertRaises(ValueError):
                tunnel.validate_custom_url(bad_url)
        self.assertIn(tunnel.CLOUDFLARED_VERSION, tunnel.cloudflared_download_url()[0])
        self.assertNotIn("releases/latest", tunnel.cloudflared_download_url()[0])

        # Verify default SHA-256 rejects tampered download
        bad_bin = self.base / "fake_cf.exe"
        bad_bin.write_bytes(b"trojan")
        with self.assertRaises(RuntimeError):
            tunnel._verify_sha256(bad_bin, "cloudflared-windows-amd64.exe")

        # Verify Windows CWD hijack protection in find_cloudflared()
        old_cwd = os.getcwd()
        hijack_dir = self.base / "cwd_hijack"
        hijack_dir.mkdir()
        (hijack_dir / "cloudflared.exe").write_bytes(b"evil")
        (hijack_dir / "cloudflared").write_bytes(b"evil")
        try:
            os.chdir(hijack_dir)
            empty_bin = self.base / "empty_bin"
            empty_bin.mkdir()
            found_cf = tunnel.find_cloudflared(empty_bin)
            if found_cf is not None:
                self.assertNotEqual(found_cf.resolve().parent, hijack_dir.resolve())
        finally:
            os.chdir(old_cwd)

        # Verify minimal child env strips FAMDRIVE_* secrets
        old_secret = os.environ.get("FAMDRIVE_TEST_SECRET")
        os.environ["FAMDRIVE_TEST_SECRET"] = "do-not-leak"
        try:
            cf_env = tunnel._build_cloudflared_env("tok-123")
            self.assertNotIn("FAMDRIVE_TEST_SECRET", cf_env)
            self.assertEqual(cf_env["TUNNEL_TOKEN"], "tok-123")
        finally:
            if old_secret is None:
                os.environ.pop("FAMDRIVE_TEST_SECRET", None)
            else:
                os.environ["FAMDRIVE_TEST_SECRET"] = old_secret

        # 12. RateLimiter: atomic TOCTOU reservation, IPv6 /64 normalization, & bounded max_keys eviction
        self.assertEqual(auth.normalize_ip("2001:db8:abcd:12::1"), auth.normalize_ip("2001:db8:abcd:12::99"))
        self.assertEqual(auth.normalize_ip("::ffff:127.0.0.1"), "127.0.0.1")

        rl = auth.RateLimiter(max_failures=3, window_seconds=60.0, max_keys=20)
        for i in range(50):
            rl.record_failure(f"k{i}")
        self.assertLessEqual(len(rl._failures), 20)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            acquired = list(pool.map(lambda _: rl.try_acquire("burst"), range(10)))
        self.assertEqual(sum(1 for a in acquired if a), 3)
        for a in acquired:
            if a:
                rl.finish("burst", failed=True)

        # Spoofed CF-Connecting-IP rejected/ignored in RateLimiter unless CF-Ray + active tunnel host
        brute = TestClient(self.app)
        brute.headers.update({"X-FamDrive-CSRF": "1"})
        for i in range(8):
            self.assertEqual(
                brute.post(
                    "/api/auth/login",
                    json={"password": "wrong-pass"},
                    headers={"CF-Connecting-IP": f"203.0.113.{i + 1}"},
                ).status_code,
                401,
            )
        self.assertEqual(
            brute.post(
                "/api/auth/login",
                json={"password": "wrong-pass"},
                headers={"CF-Connecting-IP": "203.0.113.99"},
            ).status_code,
            429,
        )

    def test_qr_viewbox_upload_cancel_and_quality_attributes(self):
        # 1. Tunnel QR SVG must use responsive viewBox (omitsize=True, border=4) with zero fixed px clipping
        long_tunnel_url = "https://absolutely-sat-institutional-cancelled.trycloudflare.com/pair/AbCdEf1234567890_XyZ1234"
        svg = qr.make_qr_svg(long_tunnel_url, scale=6)
        self.assertIn('viewBox="0 0 ', svg)
        self.assertNotIn('width="', svg)
        self.assertNotIn('height="', svg)
        self.assertIsInstance(qr.make_qr_terminal(long_tunnel_url), str)

        # 2. Health endpoint works unauthenticated
        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["status"], "ok")
        self.assertEqual(self.client.get("/api/health").status_code, 200)

        self._setup_and_login()

        # 3. Windows illegal chars < > " | ? * rejected cleanly with 400 (never WinError 123 500)
        for bad_name in ("bad<file>.txt", 'quote"name.txt', "pipe|file.txt", "wild*?.txt"):
            with self.assertRaises(ValueError):
                fs_utils.sanitize_name(bad_name)

        # 4. Upload lifecycle: init -> partial chunk -> GET status -> GET list -> logout/relogin resume -> DELETE cancel
        chunk_sz = self.app.state.cfg.chunk_size
        payload = b"Z" * (chunk_sz + 100)
        init = self.client.post(
            "/api/upload/init",
            json={"folder": "", "filename": "movie.bin", "total_size": len(payload)},
        ).json()
        uid = init["upload_id"]
        self.assertEqual(self.client.put(f"/api/upload/chunk/{uid}/0", content=payload[:chunk_sz]).status_code, 200)

        st = self.client.get(f"/api/upload/{uid}")
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.json()["uploaded_chunks"], [0])
        lst = self.client.get("/api/uploads").json()["uploads"]
        self.assertEqual(len(lst), 1)

        # Cross-session resume after logout + re-login preserves uploaded chunk 0
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.post("/api/auth/login", json={"password": "my-secret-password"}).status_code, 200)
        resumed = self.client.post(
            "/api/upload/init",
            json={"folder": "", "filename": "movie.bin", "total_size": len(payload)},
        ).json()
        self.assertEqual(resumed["upload_id"], uid)
        self.assertEqual(resumed["uploaded_chunks"], [0])

        # Cancel upload deletes temp job_dir and frees pending quota
        cancelled = self.client.delete(f"/api/upload/{uid}")
        self.assertEqual(cancelled.status_code, 200)
        self.assertTrue(cancelled.json()["cancelled"])
        self.assertFalse((self.base / "data" / "uploads" / uid).exists())
        self.assertEqual(self.client.get(f"/api/upload/{uid}").status_code, 404)

        # 5. Stale top-level .famtmp files are pruned on _prune_stale_uploads(force_tmp=True)
        leaked = self.base / "data" / "uploads" / ".mp_leaked.famtmp"
        leaked.write_bytes(b"stale-multipart-garbage")
        files._prune_stale_uploads(self.base / "data" / "uploads", force_tmp=True)
        self.assertFalse(leaked.exists())

        # 6. RateLimiter.release_slot preserves failure history
        rl = auth.RateLimiter(max_failures=3, window_seconds=60.0)
        rl.record_failure("ip1")
        self.assertTrue(rl.try_acquire("ip1"))
        rl.release_slot("ip1")
        self.assertEqual(len(rl._failures["ip1"]), 1)

        # 7. Share validation, no-burn on invalid filename, Cache-Control: no-store on /pair, & rename sync
        self.client.post("/api/folders", json={"parent": "", "name": "SyncDir"})
        self.client.post(
            "/api/upload/simple",
            data={"folder": "SyncDir"},
            files={"file": ("doc.txt", b"hello-sync", "text/plain")},
        )
        self.assertEqual(
            self.client.post(
                "/api/shares",
                json={"kind": "download", "target_path": "SyncDir/doc.txt", "max_downloads": 0},
            ).status_code,
            400,
        )
        sh = self.client.post(
            "/api/shares",
            json={"kind": "download", "target_path": "SyncDir/doc.txt", "label": "Synced"},
        ).json()
        self.assertEqual(
            self.client.post("/api/files/rename", json={"path": "SyncDir/doc.txt", "new_name": "doc2.txt"}).status_code,
            200,
        )
        updated_shares = {s["id"]: s for s in self.client.get("/api/shares").json()["shares"]}
        self.assertEqual(updated_shares[sh["id"]]["target_path"], "SyncDir/doc2.txt")

        pair_tok = self.client.post("/api/auth/pair-token").json()["token"]
        pair_page = TestClient(self.app).get(f"/pair/{pair_tok}")
        self.assertIn("no-store", pair_page.headers.get("cache-control", ""))

        # 8. FamCloud UI assets, self-hosted fonts, storage categories & folder child_count
        for asset_url in (
            "/favicon.ico",
            "/static/assets/logo-full.webp",
            "/static/assets/logo-mark.webp",
            "/static/fonts/PlusJakartaSans-Var.woff2",
            "/static/fx3d.js",
        ):
            self.assertEqual(self.client.get(asset_url).status_code, 200, asset_url)

        storage_snap = self.client.get("/api/storage").json()
        self.assertIn("categories", storage_snap)
        self.assertEqual(set(storage_snap["categories"].keys()), {"video", "image", "docs", "other"})
        root_items = self.client.get("/api/files").json()["items"]
        sync_folder = next(i for i in root_items if i["name"] == "SyncDir")
        self.assertTrue(sync_folder["is_dir"])
        self.assertEqual(sync_folder["child_count"], 1)


if __name__ == "__main__":
    unittest.main()

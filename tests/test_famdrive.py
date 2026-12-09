"""End-to-end API tests for FamDrive v1 (runs in an isolated temp directory)."""
import io
from pathlib import Path
import sys
import tempfile
import time
import unittest
from fastapi.testclient import TestClient
from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import create_app


class FamDriveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.app = create_app(self.base)
        self.client_ctx = TestClient(self.app)
        self.client = self.client_ctx.__enter__()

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

        # Generate single-use QR pairing token
        pair_data = self.client.post("/api/auth/pair-token").json()
        self.assertIn("<svg", pair_data["qr_svg"])
        token = pair_data["token"]

        # Logout current client and verify unauthenticated
        self.client.post("/api/auth/logout")
        self.assertEqual(self.client.get("/api/files").status_code, 401)

        # Wrong password rejected, right password succeeds
        self.assertEqual(self.client.post("/api/auth/login", json={"password": "wrong"}).status_code, 401)
        self.assertEqual(self.client.post("/api/auth/login", json={"password": "alpha123"}).status_code, 200)

        # Second client pairs via QR link once, fails on reuse
        phone = TestClient(self.app)
        r1 = phone.get(f"/pair/{token}", follow_redirects=False)
        self.assertEqual(r1.status_code, 302)
        self.assertEqual(phone.get("/api/files").status_code, 200)

        attacker = TestClient(self.app)
        r2 = attacker.get(f"/pair/{token}", follow_redirects=False)
        self.assertEqual(r2.status_code, 401)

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

        # Upload only chunk 0
        c0 = payload[:init1["chunk_size"]]
        r = self.client.put(f"/api/upload/chunk/{init1['upload_id']}/0", content=c0)
        self.assertEqual(r.status_code, 200)

        # Resume upload -> chunk 0 is already recorded!
        init2 = self.client.post(
            "/api/upload/init",
            json={"folder": "Trip", "filename": "big.bin", "total_size": len(payload)},
        ).json()
        self.assertEqual(init2["upload_id"], init1["upload_id"])
        self.assertEqual(init2["uploaded_chunks"], [0])

        # Upload chunk 1 and complete
        c1 = payload[init1["chunk_size"]:]
        self.assertEqual(self.client.put(f"/api/upload/chunk/{init2['upload_id']}/1", content=c1).status_code, 200)
        done = self.client.post(f"/api/upload/complete/{init2['upload_id']}").json()
        self.assertEqual(done["path"], "Trip/big.bin")
        self.assertEqual(done["size"], len(payload))

        # Rename, search, move, download, delete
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

        # Delete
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
        meta = guest.get(f"/api/public/share/{sid}").json()
        self.assertEqual(meta["status"], "active")
        self.assertTrue(meta["needs_passcode"])

        # Wrong passcode fails
        self.assertEqual(
            guest.post(f"/api/public/share/{sid}/download", json={"passcode": "0000"}).status_code,
            401,
        )
        # First valid download succeeds
        ok = guest.post(f"/api/public/share/{sid}/download", json={"passcode": "9911"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.content, b"hello-share-world")

        # Second download is burned (410 Gone)
        burned = guest.post(f"/api/public/share/{sid}/download", json={"passcode": "9911"})
        self.assertEqual(burned.status_code, 410)

        # Upload-only Drop Link
        drop = self.client.post(
            "/api/shares",
            json={"kind": "drop", "target_path": "Inbox", "label": "Friend Photos"},
        ).json()
        did = drop["id"]

        friend = TestClient(self.app)
        # Friend cannot download from a drop link or browse private drive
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

        # Setup vault -> returns one-time recovery key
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

        # Verify file on disk is actually encrypted (no plaintext or filename leakage)
        fmv_files = list((self.base / "vault_storage").glob("*.fmv"))
        self.assertEqual(len(fmv_files), 1)
        raw_disk = fmv_files[0].read_bytes()
        self.assertTrue(raw_disk.startswith(b"FMV1"))
        self.assertNotIn(b"TOP_SECRET_PASSPORT_DATA", raw_disk)
        self.assertNotIn(b"passport_scan.txt", raw_disk)

        # Decrypt & download returns exact original bytes
        dl = self.client.get(f"/api/vault/download/{item_id}")
        self.assertEqual(dl.status_code, 200)
        self.assertEqual(dl.content, secret_bytes)

        # Lock blocks listing & download (423 Locked)
        self.client.post("/api/vault/lock")
        self.assertEqual(self.client.get("/api/vault/items").status_code, 423)
        self.assertEqual(self.client.get(f"/api/vault/download/{item_id}").status_code, 423)

        # Wrong passphrase rejected; valid passphrase unlocks
        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "nope"}).status_code, 401)
        self.assertEqual(self.client.post("/api/vault/unlock", json={"passphrase": "vault-pass-1"}).status_code, 200)
        self.assertEqual(len(self.client.get("/api/vault/items").json()["items"]), 1)

        # Lock again, recover via Emergency Recovery Key & set new passphrase
        self.client.post("/api/vault/lock")
        self.assertEqual(
            self.client.post(
                "/api/vault/recover",
                json={"recovery_key": "WRONG-KEY", "new_passphrase": "vault-pass-2"},
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/api/vault/recover",
                json={"recovery_key": recovery_key, "new_passphrase": "vault-pass-2"},
            ).status_code,
            200,
        )

        # Old passphrase fails, new passphrase unlocks, decrypted bytes intact
        self.client.post("/api/vault/lock")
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


if __name__ == "__main__":
    unittest.main()

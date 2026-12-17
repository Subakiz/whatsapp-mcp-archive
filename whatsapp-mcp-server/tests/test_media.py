from __future__ import annotations

import base64
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from mcp.types import ImageContent, TextContent

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import archive_reader as ar  # noqa: E402
import local_main  # noqa: E402
import media_client as mc  # noqa: E402
import whatsapp as wa  # noqa: E402
from tests import fixtures as fx  # noqa: E402


class TestMediaClientAndTool(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="wa_m_")
        self.tmp_dir = Path(self._tmp.name)
        self.db_path, self.rel_path, self.blk_path, self.media_root = fx.build_v1_archive_fixture(
            self.tmp_dir
        )
        # Keep Unix socket path short for macOS AF_UNIX 104-byte limit
        self._sock_tmp = tempfile.TemporaryDirectory(dir="/tmp", prefix="wam_")
        self.sock_path = Path(self._sock_tmp.name) / "media.sock"

        self._orig_db = wa.MESSAGES_DB_PATH
        self._orig_rel = wa.RELEASED_PATH
        self._orig_blk = wa.BLOCKLIST_PATH
        self._orig_ar_db = ar.DEFAULT_DB_PATH
        self._orig_ar_blk = ar.DEFAULT_BLOCKLIST_PATH
        self._orig_sock = mc.DEFAULT_MEDIA_SOCK_PATH
        self._orig_root = mc.DEFAULT_MEDIA_ROOT_DIR

        wa.MESSAGES_DB_PATH = str(self.db_path)
        wa.RELEASED_PATH = str(self.rel_path)
        wa.BLOCKLIST_PATH = str(self.blk_path)
        ar.DEFAULT_DB_PATH = str(self.db_path)
        ar.DEFAULT_BLOCKLIST_PATH = str(self.blk_path)
        mc.DEFAULT_MEDIA_SOCK_PATH = str(self.sock_path)
        mc.DEFAULT_MEDIA_ROOT_DIR = str(self.media_root)

    def tearDown(self) -> None:
        wa.MESSAGES_DB_PATH = self._orig_db
        wa.RELEASED_PATH = self._orig_rel
        wa.BLOCKLIST_PATH = self._orig_blk
        ar.DEFAULT_DB_PATH = self._orig_ar_db
        ar.DEFAULT_BLOCKLIST_PATH = self._orig_ar_blk
        mc.DEFAULT_MEDIA_SOCK_PATH = self._orig_sock
        mc.DEFAULT_MEDIA_ROOT_DIR = self._orig_root
        self._sock_tmp.cleanup()
        self._tmp.cleanup()

    def test_metadata_mode_no_socket_needed(self) -> None:
        blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_png", output="metadata")
        self.assertEqual(len(blocks), 1)
        self.assertIsInstance(blocks[0], TextContent)
        data = json.loads(blocks[0].text)
        self.assertEqual(data["status"], "ready")
        self.assertEqual(data["media_kind"], "image")
        self.assertEqual(data["mime_type"], "image/png")
        self.assertNotIn("local_path", data)
        self.assertNotIn("local_rel_path", data)
        for secret in ("media_key", "direct_path", "url", "file_sha256", "file_enc_sha256"):
            self.assertNotIn(secret, data)

    def test_image_mode_valid_png_and_jpeg(self) -> None:
        # PNG
        blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_png", output="image")
        self.assertEqual(len(blocks), 2)
        self.assertIsInstance(blocks[0], TextContent)
        self.assertIsInstance(blocks[1], ImageContent)
        meta = json.loads(blocks[0].text)
        self.assertTrue(meta["inline_image"])
        self.assertEqual(meta["mime_type"], "image/png")
        self.assertTrue(os.path.isfile(meta["local_path"]))
        decoded = base64.b64decode(blocks[1].data)
        self.assertTrue(decoded.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(blocks[1].mimeType, "image/png")

        # JPEG
        blocks_jpg = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_jpg", output="image")
        self.assertEqual(len(blocks_jpg), 2)
        self.assertIsInstance(blocks_jpg[1], ImageContent)
        self.assertEqual(blocks_jpg[1].mimeType, "image/jpeg")
        self.assertTrue(base64.b64decode(blocks_jpg[1].data).startswith(b"\xff\xd8\xff"))

    def test_image_mode_rejects_oversized_and_non_raster(self) -> None:
        # Oversized > 4 MiB PNG returns metadata + path, NO ImageContent
        blocks_big = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_big", output="image")
        self.assertEqual(len(blocks_big), 1)
        meta_big = json.loads(blocks_big[0].text)
        self.assertFalse(meta_big["inline_image"])
        self.assertIn("4mib", meta_big["inline_error"])
        self.assertTrue(os.path.isfile(meta_big["local_path"]))

        # PDF document returns metadata + path, NO ImageContent
        blocks_pdf = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_pdf", output="image")
        self.assertEqual(len(blocks_pdf), 1)
        meta_pdf = json.loads(blocks_pdf[0].text)
        self.assertFalse(meta_pdf["inline_image"])
        self.assertEqual(meta_pdf["inline_error"], "not_a_supported_raster_image")
        self.assertTrue(os.path.isfile(meta_pdf["local_path"]))

    def test_on_demand_ensure_over_fake_unix_socket(self) -> None:
        # Prepare file that the fake bridge server will "download" on demand
        hist_rel = "ff/00/recovered.png"
        hist_abs = self.media_root / hist_rel
        hist_abs.parent.mkdir(parents=True, exist_ok=True)
        png_bytes = fx.make_minimal_png()
        import hashlib
        png_sha = hashlib.sha256(png_bytes).hexdigest()

        def handle(req: dict) -> tuple[int, dict]:
            hist_abs.write_bytes(png_bytes)
            # Update DB just like Go bridge does on completion
            c = sqlite3.connect(self.db_path)
            c.execute(
                "UPDATE media_attachments SET status='ready', local_rel_path=?, actual_bytes=?, actual_sha256=?, detected_mime='image/png' "
                "WHERE chat_jid=? AND message_id=? AND ordinal=?",
                (hist_rel, len(png_bytes), png_sha, req["chat_jid"], req["message_id"], req["index"]),
            )
            att_id = int(
                c.execute(
                    "SELECT attachment_id FROM media_attachments WHERE chat_jid=? AND message_id=? AND ordinal=?",
                    (req["chat_jid"], req["message_id"], req["index"]),
                ).fetchone()[0]
            )
            c.commit()
            c.close()
            return 200, {
                "status": "ready",
                "attachment_id": att_id,
                "revision_id": req.get("revision_id", 0),
                "index": req["index"],
                "media_kind": "image",
                "detected_mime": "image/png",
                "local_rel_path": hist_rel,
                "actual_bytes": len(png_bytes),
                "actual_sha256": png_sha,
            }

        srv = fx.FakeUnixMediaServer(self.sock_path, handle)
        srv.start()
        try:
            blocks = local_main.get_media(
                fx.UNRELEASED_DM_JID, "dm_hist", output="path", wait_seconds=5
            )
            self.assertEqual(len(srv.requests), 1)
            self.assertEqual(srv.requests[0]["chat_jid"], fx.UNRELEASED_DM_JID)
            self.assertEqual(srv.requests[0]["message_id"], "dm_hist")
            self.assertEqual(len(blocks), 1)
            meta = json.loads(blocks[0].text)
            self.assertEqual(meta["status"], "ready")
            self.assertEqual(os.path.realpath(meta["local_path"]), os.path.realpath(hist_abs))
        finally:
            srv.stop()

    def test_blocked_attachment_indistinguishable_from_missing_and_never_calls_socket(self) -> None:
        called = False

        def handle(req: dict) -> tuple[int, dict]:
            nonlocal called
            called = True
            return 200, {"status": "ready"}

        srv = fx.FakeUnixMediaServer(self.sock_path, handle)
        srv.start()
        try:
            blk_blocks = local_main.get_media(fx.GROUP_JID, "g_blocked_alias", output="path")
            miss_blocks = local_main.get_media(fx.GROUP_JID, "nonexistent_msg", output="path")
            self.assertFalse(called)
            self.assertEqual(len(blk_blocks), 1)
            self.assertEqual(len(miss_blocks), 1)
            self.assertEqual(blk_blocks[0].text, miss_blocks[0].text)
            data = json.loads(blk_blocks[0].text)
            self.assertEqual(data["status"], "unavailable")
            self.assertEqual(data["failure_code"], "not_found")
        finally:
            srv.stop()

    def test_symlink_and_traversal_path_rejection(self) -> None:
        outside = self.tmp_dir / "outside_secret.txt"
        outside.write_text("TOP_SECRET", encoding="utf-8")

        # Direct traversal & .partial rejections
        for bad_rel in ("../outside_secret.txt", "/etc/passwd", ".partial/abc.part", "aa\\bb\\c.png", ""):
            with self.assertRaises(mc.UnsafeMediaPathError):
                mc.resolve_safe_media_path(bad_rel, str(self.media_root))

        # Symlink file inside media root
        sym_rel = "aa/bb/evil_link.png"
        sym_abs = self.media_root / sym_rel
        os.symlink(outside, sym_abs)
        with self.assertRaises(mc.UnsafeMediaPathError):
            mc.resolve_safe_media_path(sym_rel, str(self.media_root))

        # Symlink directory inside media root
        sym_dir = self.media_root / "evil_dir"
        os.symlink(self.tmp_dir, sym_dir)
        with self.assertRaises(mc.UnsafeMediaPathError):
            mc.resolve_safe_media_path("evil_dir/outside_secret.txt", str(self.media_root))

        # Tampered DB local_rel_path pointing to symlink fails closed in get_media!
        c = sqlite3.connect(self.db_path)
        c.execute(
            "UPDATE media_attachments SET local_rel_path = ? WHERE chat_jid = ? AND message_id = ?",
            (sym_rel, fx.UNRELEASED_DM_JID, "dm_png"),
        )
        c.commit()
        c.close()

        blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_png", output="image")
        self.assertEqual(len(blocks), 1)
        data = json.loads(blocks[0].text)
        self.assertEqual(data["status"], "integrity_failed")
        self.assertEqual(data["failure_code"], "unsafe_path")
        self.assertNotIn("local_path", data)

    def test_bridge_down_graceful_status(self) -> None:
        # Socket does not exist -> graceful bridge_unreachable, zero exceptions/tracebacks
        blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_hist", output="path", wait_seconds=1)
        self.assertEqual(len(blocks), 1)
        data = json.loads(blocks[0].text)
        self.assertEqual(data["status"], "bridge_unreachable")
        self.assertEqual(data["failure_code"], "bridge_unreachable")
        self.assertNotIn("Traceback", blocks[0].text)

    def test_bridge_blocked_response_indistinguishable_from_missing_and_failed_is_retried(self) -> None:
        """Blocker 5 & Note 3: bridge failure_code=='blocked' returns exact not_found; status=='failed' retries via ensure_media."""
        # 1) Mark dm_hist as 'failed' -> Note 3 requires retrying via ensure_media instead of short-circuiting.
        c = sqlite3.connect(self.db_path)
        c.execute(
            "UPDATE media_attachments SET status='failed', failure_code='network_error' "
            "WHERE chat_jid=? AND message_id=?",
            (fx.UNRELEASED_DM_JID, "dm_hist"),
        )
        c.commit()
        c.close()

        def handle_blocked(req: dict) -> tuple[int, dict]:
            return 200, {"status": "unavailable", "failure_code": "blocked", "index": req["index"]}

        srv = fx.FakeUnixMediaServer(self.sock_path, handle_blocked)
        srv.start()
        try:
            blk_blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_hist", output="path", wait_seconds=1)
            miss_blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "nonexistent_msg", output="path", wait_seconds=1)
            self.assertEqual(len(srv.requests), 1)
            self.assertEqual(len(blk_blocks), 1)
            self.assertEqual(len(miss_blocks), 1)
            # Byte-for-byte indistinguishable from nonexistent attachment, zero metadata leaked!
            self.assertEqual(blk_blocks[0].text, miss_blocks[0].text)
            self.assertEqual(
                json.loads(blk_blocks[0].text),
                {"status": "unavailable", "failure_code": "not_found"},
            )
            self.assertNotIn("blocked", blk_blocks[0].text)
            self.assertNotIn("dm_hist", blk_blocks[0].text)
        finally:
            srv.stop()

    def test_blocker6_and_7_final_reauth_and_persisted_blocked_in_local_main(self) -> None:
        """Blocker 6 & 7: local_main.get_media reauthorizes immediately before returning content and hides persisted failure_code='blocked'."""
        # 1) Persisted failure_code='blocked' returns identical not_found across metadata, path, image
        c = sqlite3.connect(self.db_path)
        c.execute(
            "UPDATE media_attachments SET failure_code='blocked', status='unavailable' "
            "WHERE chat_jid=? AND message_id=?",
            (fx.UNRELEASED_DM_JID, "dm_jpg"),
        )
        c.commit()
        c.close()

        for mode in ("metadata", "path", "image"):
            blk = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_jpg", output=mode)
            nf = local_main.get_media(fx.UNRELEASED_DM_JID, "missing_id", output=mode)
            self.assertEqual(len(blk), 1)
            self.assertEqual(blk[0].text, nf[0].text)
            self.assertEqual(json.loads(blk[0].text), {"status": "unavailable", "failure_code": "not_found"})

        # 2) Mid-call blocklist mutation on cached ready image before final return discards ImageContent!
        orig_detect = mc.detect_raster_image_mime

        def mutate_then_detect(raw: bytes) -> str | None:
            self.blk_path.write_text(
                self.blk_path.read_text(encoding="utf-8") + f"{fx.UNRELEASED_DM_JID}\n",
                encoding="utf-8",
            )
            return orig_detect(raw)

        mc.detect_raster_image_mime = mutate_then_detect
        try:
            blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_png", output="image")
            self.assertEqual(len(blocks), 1)
            self.assertEqual(json.loads(blocks[0].text), {"status": "unavailable", "failure_code": "not_found"})
        finally:
            mc.detect_raster_image_mime = orig_detect

    def test_r2_blocker3_and_4_fallback_reauth_and_socket_db_path_agreement(self) -> None:
        """R2 Blockers 3 & 4: fallback image paths reauthorize before returning; socket path cannot override DB path."""
        # 1) R2 Blocker 3: oversized image fallback must call _final_reauthorize before returning local_path!
        big_rel = "dd/ee/big_img.png"
        big_file = self.media_root / big_rel
        big_file.parent.mkdir(parents=True, exist_ok=True)
        big_file.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * (local_main.MAX_INLINE_IMAGE_BYTES + 16))
        c = sqlite3.connect(self.db_path)
        c.execute(
            "UPDATE media_attachments SET local_rel_path=?, actual_bytes=? WHERE chat_jid=? AND message_id=?",
            (big_rel, big_file.stat().st_size, fx.UNRELEASED_DM_JID, "dm_png"),
        )
        c.commit()
        c.close()

        real_lstat = local_main.os.lstat
        orig_blk = self.blk_path.read_text(encoding="utf-8")

        def mutate_on_lstat(p):
            st = real_lstat(p)
            self.blk_path.write_text(orig_blk + f"{fx.UNRELEASED_DM_JID}\n", encoding="utf-8")
            return st

        local_main.os.lstat = mutate_on_lstat
        try:
            blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_png", output="image")
            self.assertEqual(len(blocks), 1)
            payload = json.loads(blocks[0].text)
            self.assertEqual(payload, {"status": "unavailable", "failure_code": "not_found"})
            self.assertNotIn("local_path", payload)
        finally:
            local_main.os.lstat = real_lstat
            self.blk_path.write_text(orig_blk, encoding="utf-8")

        # 2) R2 Blocker 4: socket returning a different local_rel_path than refreshed DB must fail closed!
        def handle_spoofed_path(req: dict) -> tuple[int, dict]:
            # Update DB to approved path while socket claims a completely different path!
            approved_rel = "aa/bb/approved.bin"
            (self.media_root / approved_rel).parent.mkdir(parents=True, exist_ok=True)
            (self.media_root / approved_rel).write_bytes(b"ok")
            (self.media_root / "aa/bb/different.bin").write_bytes(b"evil")
            cc = sqlite3.connect(self.db_path)
            cc.execute(
                "UPDATE media_attachments SET status='ready', local_rel_path=?, actual_bytes=2 "
                "WHERE chat_jid=? AND message_id=?",
                (approved_rel, fx.UNRELEASED_DM_JID, "dm_hist"),
            )
            cc.commit()
            cc.close()
            return 200, {
                "status": "ready",
                "local_rel_path": "aa/bb/different.bin",
                "index": req["index"],
            }

        srv = fx.FakeUnixMediaServer(self.sock_path, handle_spoofed_path)
        srv.start()
        try:
            blocks = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_hist", output="path", wait_seconds=1)
            payload = json.loads(blocks[0].text)
            self.assertEqual(payload["status"], "integrity_failed")
            self.assertEqual(payload["failure_code"], "socket_db_mismatch")
            self.assertNotIn("local_path", payload)
        finally:
            srv.stop()

        # 3) R3 Blocker 2: zero/malformed attachment_id, empty digest, or empty path on ready response fails closed (no ValueError)!
        import hashlib as _hl
        good_sha = _hl.sha256(b"ok").hexdigest()
        for bad_resp in (
            {"status": "ready", "attachment_id": 0, "local_rel_path": "aa/bb/approved.bin", "actual_sha256": good_sha},
            {"status": "ready", "attachment_id": "not-an-int", "local_rel_path": "aa/bb/approved.bin", "actual_sha256": good_sha},
            {"status": "ready", "attachment_id": True, "local_rel_path": "aa/bb/approved.bin", "actual_sha256": good_sha},
            {"status": "ready", "attachment_id": 999999, "local_rel_path": "", "actual_sha256": good_sha},
            {"status": "ready", "attachment_id": 999999, "local_rel_path": "aa/bb/approved.bin", "actual_sha256": ""},
        ):
            cc = sqlite3.connect(self.db_path)
            cc.execute(
                "UPDATE media_attachments SET status='pending', local_rel_path='', actual_sha256='' "
                "WHERE chat_jid=? AND message_id=?",
                (fx.UNRELEASED_DM_JID, "dm_hist"),
            )
            cc.commit()
            cc.close()

            def _mk_handler(resp_copy):
                def _h(req: dict) -> tuple[int, dict]:
                    ccc = sqlite3.connect(self.db_path)
                    ccc.execute(
                        "UPDATE media_attachments SET status='ready', local_rel_path='aa/bb/approved.bin', "
                        "actual_bytes=2, actual_sha256=? WHERE chat_jid=? AND message_id=?",
                        (good_sha, fx.UNRELEASED_DM_JID, "dm_hist"),
                    )
                    ccc.commit()
                    ccc.close()
                    return 200, dict(resp_copy, index=req["index"])
                return _h

            s2 = fx.FakeUnixMediaServer(self.sock_path, _mk_handler(bad_resp))
            s2.start()
            try:
                bl = local_main.get_media(fx.UNRELEASED_DM_JID, "dm_hist", output="path", wait_seconds=1)
                pl = json.loads(bl[0].text)
                self.assertEqual(pl["status"], "integrity_failed", bad_resp)
                self.assertEqual(pl["failure_code"], "socket_db_mismatch", bad_resp)
                self.assertNotIn("local_path", pl)
            finally:
                s2.stop()


if __name__ == "__main__":
    unittest.main()

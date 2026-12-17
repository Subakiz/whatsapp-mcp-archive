from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parents[1]
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import archive_reader as ar  # noqa: E402
import whatsapp as wa  # noqa: E402
from tests import fixtures as fx  # noqa: E402


class TestArchiveQueries(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path, self.rel_path, self.blk_path, self.media_root = fx.build_v1_archive_fixture(
            self.tmp_dir
        )
        self._orig_db = wa.MESSAGES_DB_PATH
        self._orig_rel = wa.RELEASED_PATH
        self._orig_blk = wa.BLOCKLIST_PATH
        self._orig_ar_db = ar.DEFAULT_DB_PATH
        self._orig_ar_blk = ar.DEFAULT_BLOCKLIST_PATH

        wa.MESSAGES_DB_PATH = str(self.db_path)
        wa.RELEASED_PATH = str(self.rel_path)
        wa.BLOCKLIST_PATH = str(self.blk_path)
        ar.DEFAULT_DB_PATH = str(self.db_path)
        ar.DEFAULT_BLOCKLIST_PATH = str(self.blk_path)

    def tearDown(self) -> None:
        wa.MESSAGES_DB_PATH = self._orig_db
        wa.RELEASED_PATH = self._orig_rel
        wa.BLOCKLIST_PATH = self._orig_blk
        ar.DEFAULT_DB_PATH = self._orig_ar_db
        ar.DEFAULT_BLOCKLIST_PATH = self._orig_ar_blk
        self._tmp.cleanup()

    def test_dms_and_include_dms_toggle_and_no_last_message(self) -> None:
        all_chats = ar.list_chats(limit=50, include_dms=True)
        jids_all = {c["jid"] for c in all_chats}
        self.assertIn(fx.UNRELEASED_DM_JID, jids_all)
        self.assertIn(fx.LID_DM_JID, jids_all)

        groups_only = ar.list_chats(limit=50, include_dms=False)
        self.assertTrue(all(c["is_group"] for c in groups_only))
        self.assertNotIn(fx.UNRELEASED_DM_JID, {c["jid"] for c in groups_only})

        # include_last_message=False must return NULL previews without SQL error
        no_last = ar.list_chats(limit=50, include_last_message=False)
        self.assertTrue(all(c["last_message"] is None and c["last_sender"] is None for c in no_last))
        one_no_last = ar.get_chat(fx.UNRELEASED_DM_JID, include_last_message=False)
        self.assertIsNotNone(one_no_last)
        self.assertIsNone(one_no_last["last_message"])

        # Same bug fix verified in whatsapp.py
        wa_no_last = wa.list_chats(limit=50, include_last_message=False)
        self.assertTrue(all(c.last_message is None and c.last_sender is None for c in wa_no_last))

    def test_pn_lid_alias_resolution_and_unresolved_lid(self) -> None:
        # Search by verified PN digits finds the LID chat and resolves phone_number + highest-confidence name!
        res = ar.search_contacts("15550003333")
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["phone_number"], "15550003333")
        self.assertEqual(res[0]["name"], "Charlie Verified")
        self.assertEqual(res[0]["lid_jid"], fx.LID_DM_JID)
        self.assertEqual(res[0]["pn_jid"], fx.LID_ALIAS_PN_JID)
        self.assertFalse(res[0]["is_unresolved_lid"])

        # Unresolved LID MUST NEVER populate phone_number!
        mystery = ar.search_contacts("Mystery")
        self.assertEqual(len(mystery), 1)
        self.assertEqual(mystery[0]["jid"], fx.UNRESOLVED_LID_JID)
        self.assertIsNone(mystery[0]["phone_number"])
        self.assertTrue(mystery[0]["is_unresolved_lid"])

        # get_direct_chat_by_contact resolves verified PN -> LID chat (with or without leading '+')
        dc = ar.get_direct_chat_by_contact("+15550003333")
        self.assertIsNotNone(dc)
        self.assertEqual(dc["jid"], fx.LID_DM_JID)
        self.assertEqual(dc["phone_number"], "15550003333")

        # Partial fuzzy digits MUST NOT match!
        self.assertIsNone(ar.get_direct_chat_by_contact("0003333"))

        # get_contact_chats & get_last_interaction resolve PN <-> LID aliases
        cchats = ar.get_contact_chats(fx.LID_ALIAS_PN_JID)
        self.assertIn(fx.LID_DM_JID, {c["jid"] for c in cchats})
        last_int = ar.get_last_interaction(fx.LID_ALIAS_PN_JID)
        self.assertIsNotNone(last_int)
        self.assertIn("Hello from Charlie LID", last_int)

    def test_list_messages_markers_and_filters(self) -> None:
        # Revoked + edited message shows both markers
        del_out = ar.list_messages(
            chat_jid=fx.GROUP_JID, deleted_only=True, include_context=False
        )
        self.assertIn("[DELETED 2026-01-01 12:05:00] [original preserved]", del_out)
        self.assertIn("[EDITED ×2]", del_out)
        self.assertIn("Second final edit text", del_out)
        self.assertIn("[DELETED 2026-01-01 12:06:00] [original unavailable]", del_out)
        self.assertNotIn("Normal group hello", del_out)

        # include_deleted=False hides revoked messages
        no_del = ar.list_messages(
            chat_jid=fx.GROUP_JID, include_deleted=False, include_context=False
        )
        self.assertIn("Normal group hello", no_del)
        self.assertNotIn("Second final edit text", no_del)
        self.assertNotIn("[original unavailable]", no_del)

        # edited_only=True returns only edited messages
        ed_only = ar.list_messages(
            chat_jid=fx.GROUP_JID, edited_only=True, include_context=False
        )
        self.assertIn("[EDITED ×2]", ed_only)
        self.assertNotIn("Normal group hello", ed_only)

        # Searching pre-edit original text still finds the message!
        pre_edit_hit = ar.list_messages(
            chat_jid=fx.GROUP_JID, query="Original secret draft", include_context=False
        )
        self.assertIn("g_ed_rev", pre_edit_hit)

        # Ephemeral + view-once + media markers
        ephem_out = ar.list_messages(
            chat_jid=fx.GROUP_JID, query="EXPIRED_EPHEMERAL", include_context=False
        )
        self.assertIn("[EPHEMERAL]", ephem_out)

        dm_out = ar.list_messages(chat_jid=fx.UNRELEASED_DM_JID, include_context=False)
        self.assertIn("[VIEW-ONCE]", dm_out)
        self.assertIn("[image: photo.png - ready]", dm_out)
        self.assertIn("[image: old.png - pending_historical]", dm_out)

        # include_dms=False excludes DM messages
        grp_only_msgs = ar.list_messages(
            query="View once photo", include_dms=False, include_context=False
        )
        self.assertEqual(grp_only_msgs, "No messages to display.")

    def test_get_message_revisions_paginated_and_safe(self) -> None:
        revs = ar.get_message_revisions(fx.GROUP_JID, "g_ed_rev", limit=2, page=0)
        self.assertTrue(revs["found"])
        self.assertTrue(revs["is_revoked"])
        self.assertTrue(revs["is_edited"])
        self.assertEqual(revs["edit_count"], 2)
        self.assertEqual(revs["total_revisions"], 4)
        self.assertEqual(len(revs["revisions"]), 2)
        self.assertEqual(revs["revisions"][0]["event_kind"], "original")
        self.assertEqual(revs["revisions"][0]["text"], "Original secret draft")
        self.assertEqual(revs["revisions"][1]["event_kind"], "edit")
        self.assertEqual(revs["revisions"][1]["text"], "First edit text")

        page2 = ar.get_message_revisions(fx.GROUP_JID, "g_ed_rev", limit=2, page=1)
        self.assertEqual(len(page2["revisions"]), 2)
        self.assertEqual(page2["revisions"][0]["text"], "Second final edit text")
        self.assertEqual(page2["revisions"][1]["event_kind"], "revoke")

        # Revision with attachment never exposes credentials or local_rel_path
        att_revs = ar.get_message_revisions(fx.UNRELEASED_DM_JID, "dm_png")
        blob = json.dumps(att_revs)
        for secret in ("media_key", "direct_path", "mmg.whatsapp.net", "local_rel_path", "secret-dp"):
            self.assertNotIn(secret, blob)

    def test_composite_message_context_disambiguation(self) -> None:
        # Both GROUP_JID and GROUP2_JID have message_id='dup_id'
        with self.assertRaises(ValueError) as ctx:
            ar.get_message_context("dup_id")
        self.assertIn("Ambiguous", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx_wa:
            wa.get_message_context("dup_id")
        self.assertIn("Ambiguous", str(ctx_wa.exception))

        # Specifying chat_jid resolves deterministically
        res1 = ar.get_message_context("dup_id", before=2, after=2, chat_jid=fx.GROUP_JID)
        self.assertEqual(res1["message"]["chat_jid"], fx.GROUP_JID)
        self.assertEqual(res1["message"]["content"], "Dup in family group")

        res2 = ar.get_message_context("dup_id", before=2, after=2, chat_jid=fx.GROUP2_JID)
        self.assertEqual(res2["message"]["chat_jid"], fx.GROUP2_JID)
        self.assertEqual(res2["message"]["content"], "Dup in study group")

        wa_res = wa.get_message_context("dup_id", before=1, after=1, chat_jid=fx.GROUP2_JID)
        self.assertEqual(wa_res.message.chat_jid, fx.GROUP2_JID)

    def test_get_archive_status_aggregate_zero_pii(self) -> None:
        st = ar.get_archive_status()
        self.assertEqual(st["schema_version"], 3)
        self.assertEqual(st["connection_state"], "connected")
        self.assertEqual(st["events_ingested_total"], 20)
        self.assertEqual(st["visible_groups_total"], 2)
        self.assertGreaterEqual(st["visible_dms_total"], 4)
        self.assertGreaterEqual(st["visible_revoked_total"], 2)

        blob = json.dumps(st)
        for pii in ("Family Group", "Private Bob", "SecretClub", "1555000", "@s.whatsapp.net", "@g.us"):
            self.assertNotIn(pii, blob)


if __name__ == "__main__":
    unittest.main()

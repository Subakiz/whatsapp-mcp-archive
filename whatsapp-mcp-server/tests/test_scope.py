from __future__ import annotations

import json
import os
import sqlite3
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


class TestScopeAndPolicy(unittest.TestCase):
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

    def test_restricted_vs_expanded_visibility(self) -> None:
        # Restricted: only groups + released DMs; excludes unreleased DMs, revoked, expired, blocked
        r_chats = {c.jid for c in wa.list_chats(limit=50)}
        self.assertIn(fx.GROUP_JID, r_chats)
        self.assertIn(fx.GROUP2_JID, r_chats)
        self.assertIn(fx.RELEASED_DM_JID, r_chats)
        self.assertNotIn(fx.UNRELEASED_DM_JID, r_chats)
        self.assertNotIn(fx.LID_DM_JID, r_chats)
        self.assertNotIn(fx.BLOCKED_GROUP_JID, r_chats)
        self.assertNotIn(fx.BLOCKED_PN_JID, r_chats)
        self.assertNotIn(fx.BLOCKED_ALIAS_LID_JID, r_chats)

        # Restricted messages exclude revoked, expired, blocked-alias sender in group
        r_msgs = wa.list_messages(chat_jid=fx.GROUP_JID, limit=50, include_context=False)
        self.assertIn("Normal group hello", r_msgs)
        self.assertNotIn("Original secret draft", r_msgs)
        self.assertNotIn("Second final edit text", r_msgs)
        self.assertNotIn("EXPIRED_EPHEMERAL_SECRET", r_msgs)
        self.assertNotIn("BLOCKED_ALIAS_IN_GROUP_LEAK", r_msgs)

        # Restricted chat last_message_time reflects ONLY visible message (12:04:00Z, not 12:20:00Z blocked or 12:18:00Z expired!)
        grp_chat = wa.get_chat(fx.GROUP_JID, include_last_message=True)
        self.assertIsNotNone(grp_chat)
        self.assertEqual(grp_chat.last_message, "Dup in family group")
        self.assertNotIn("BLOCKED_ALIAS", grp_chat.last_message or "")
        self.assertNotIn("EXPIRED_EPHEMERAL", grp_chat.last_message or "")

        # Expanded: includes unblocked DMs, LID DMs, revoked & expired content, but STILL excludes all blocked
        a_chats = {c["jid"] for c in ar.list_chats(limit=50)}
        self.assertIn(fx.GROUP_JID, a_chats)
        self.assertIn(fx.RELEASED_DM_JID, a_chats)
        self.assertIn(fx.UNRELEASED_DM_JID, a_chats)
        self.assertIn(fx.LID_DM_JID, a_chats)
        self.assertIn(fx.UNRESOLVED_LID_JID, a_chats)
        self.assertNotIn(fx.BLOCKED_GROUP_JID, a_chats)
        self.assertNotIn(fx.BLOCKED_PN_JID, a_chats)
        self.assertNotIn(fx.BLOCKED_ALIAS_LID_JID, a_chats)

        a_msgs = ar.list_messages(chat_jid=fx.GROUP_JID, limit=50, include_context=False)
        self.assertIn("Second final edit text", a_msgs)
        self.assertIn("EXPIRED_EPHEMERAL_SECRET", a_msgs)
        self.assertNotIn("BLOCKED_ALIAS_IN_GROUP_LEAK", a_msgs)

    def test_missing_or_unreadable_blocklist_fails_closed(self) -> None:
        missing = str(self.tmp_dir / "nonexistent_blocklist.txt")
        wa.BLOCKLIST_PATH = missing
        with self.assertRaises(RuntimeError) as ctx:
            wa._connect()
        self.assertIn("blocklist", str(ctx.exception).lower())

        with self.assertRaises(RuntimeError) as ctx2:
            ar.open_archive(db_path=str(self.db_path), blocklist_path=missing)
        self.assertIn("blocklist", str(ctx2.exception).lower())

        # Directory path fails closed
        with self.assertRaises(RuntimeError):
            ar.open_archive(db_path=str(self.db_path), blocklist_path=str(self.tmp_dir))

        # Unreadable file (chmod 000) fails closed (unless running as root)
        if os.geteuid() != 0:
            unreadable = self.tmp_dir / "unreadable_blk.txt"
            unreadable.write_text("secret\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                with self.assertRaises(RuntimeError):
                    ar.open_archive(db_path=str(self.db_path), blocklist_path=str(unreadable))
            finally:
                os.chmod(unreadable, 0o600)

    def test_missing_released_means_no_releases(self) -> None:
        wa.RELEASED_PATH = str(self.tmp_dir / "missing_released.txt")
        r_chats = {c.jid for c in wa.list_chats(limit=50)}
        self.assertIn(fx.GROUP_JID, r_chats)
        self.assertNotIn(fx.RELEASED_DM_JID, r_chats)
        self.assertNotIn(fx.UNRELEASED_DM_JID, r_chats)

    def test_blocked_alias_denied_everywhere(self) -> None:
        # BLOCKED_PN_JID is blocked by JID prefix; BLOCKED_ALIAS_LID_JID is aliased to it!
        self.assertIsNone(ar.get_chat(fx.BLOCKED_PN_JID))
        self.assertIsNone(ar.get_chat(fx.BLOCKED_ALIAS_LID_JID))
        self.assertIsNone(ar.get_direct_chat_by_contact("15559990000"))
        self.assertEqual(ar.search_contacts("Blocked"), [])
        self.assertEqual(ar.search_contacts("Alias Display"), [])
        self.assertEqual(ar.search_contacts("15559990000"), [])
        self.assertEqual(ar.get_contact_chats(fx.BLOCKED_ALIAS_LID_JID), [])
        self.assertIsNone(ar.get_last_interaction(fx.BLOCKED_ALIAS_LID_JID))

        # Blocked sender's message inside visible group cannot be fetched via context, revisions, or media!
        with self.assertRaises(ValueError):
            ar.get_message_context("g_blocked_alias", chat_jid=fx.GROUP_JID)
        revs = ar.get_message_revisions(fx.GROUP_JID, "g_blocked_alias")
        missing_revs = ar.get_message_revisions(fx.GROUP_JID, "does_not_exist")
        self.assertFalse(revs["found"])
        self.assertEqual(revs["revisions"], [])
        self.assertEqual(revs["found"], missing_revs["found"])

        self.assertIsNone(ar.get_attachment_record(fx.GROUP_JID, "g_blocked_alias"))
        self.assertIsNone(ar.get_attachment_record(fx.GROUP_JID, "does_not_exist"))

        # Context around an adjacent message in the same group never leaks blocked sender's message!
        ctx = ar.get_message_context("g_exp", before=5, after=5, chat_jid=fx.GROUP_JID)
        all_ids = [m["id"] for m in [ctx["message"], *ctx["before"], *ctx["after"]]]
        self.assertNotIn("g_blocked_alias", all_ids)

    def test_wildcard_escaping_in_blocklist(self) -> None:
        # Blocklist contains literal '100%_secret': must block WILDCARD_BLOCKED_JID, NOT WILDCARD_SAFE_JID!
        a_chats = {c["jid"] for c in ar.list_chats(limit=50)}
        self.assertIn(fx.WILDCARD_SAFE_JID, a_chats)
        self.assertNotIn(fx.WILDCARD_BLOCKED_JID, a_chats)

    def test_query_only_and_no_sensitive_columns(self) -> None:
        # Restricted connection enforces PRAGMA query_only = ON and rejects writes
        rconn = wa._connect()
        try:
            self.assertEqual(rconn.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                rconn.execute("DELETE FROM main.chats")
            for vname in ("chats", "messages"):
                cols = {r[1] for r in rconn.execute(f"PRAGMA temp.table_info({vname})").fetchall()}
                self.assertFalse(cols & wa.FORBIDDEN_SENSITIVE_COLUMNS, f"{vname} leaked sensitive cols")
        finally:
            rconn.close()

        # Expanded connection enforces PRAGMA query_only = ON and passes verify_archive_scope (v3)
        res = ar.verify_archive_scope(
            db_path=str(self.db_path),
            blocklist_path=str(self.blk_path),
            require_v1_schema=True,
            require_v3_schema=True,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["schema_version"], 3)
        self.assertTrue(res["query_only"])

        aconn = ar.open_archive(db_path=str(self.db_path), blocklist_path=str(self.blk_path))
        try:
            with self.assertRaises(sqlite3.OperationalError):
                aconn.execute("UPDATE main.chats SET name = 'x'")
        finally:
            aconn.close()

    def test_legacy_pre_migration_schema_compatibility(self) -> None:
        legacy_dir = self.tmp_dir / "legacy"
        legacy_dir.mkdir()
        ldb, lrel, lblk = fx.build_legacy_fixture(legacy_dir)

        wa.MESSAGES_DB_PATH = str(ldb)
        wa.RELEASED_PATH = str(lrel)
        wa.BLOCKLIST_PATH = str(lblk)

        # Restricted legacy works
        r_chats = {c.jid for c in wa.list_chats(limit=20)}
        self.assertEqual(r_chats, {fx.GROUP_JID, fx.RELEASED_DM_JID})
        r_msgs = wa.list_messages(chat_jid=fx.GROUP_JID, include_context=False)
        self.assertIn("Hello family", r_msgs)
        self.assertNotIn("BLOCKED_SENDER_TEXT", r_msgs)

        # include_last_message=False does not crash
        c_no_last = wa.get_chat(fx.GROUP_JID, include_last_message=False)
        self.assertIsNotNone(c_no_last)
        self.assertIsNone(c_no_last.last_message)

        # Expanded legacy works too
        a_chats = {c["jid"] for c in ar.list_chats(db_path=str(ldb), blocklist_path=str(lblk))}
        self.assertEqual(a_chats, {fx.GROUP_JID, fx.RELEASED_DM_JID, fx.UNRELEASED_DM_JID})
        scope = ar.verify_archive_scope(db_path=str(ldb), blocklist_path=str(lblk))
        self.assertTrue(scope["ok"])
        self.assertEqual(scope["schema_version"], 0)

    def test_v3_auth_pending_provisional_and_default_attachment_selection(self) -> None:
        """Blocker 1 & 6: v3 auth_pending=1 events and provisional_* states never leak; default attachment matches media_queue.go."""
        db_v3 = self.tmp_dir / "v3.db"
        blk_v3 = self.tmp_dir / "v3_blk.txt"
        rel_v3 = self.tmp_dir / "v3_rel.txt"
        blk_v3.write_text("# empty\n", encoding="utf-8")
        rel_v3.write_text("", encoding="utf-8")

        c = sqlite3.connect(db_v3)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, url TEXT, media_key BLOB,
                    file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER,
                    PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE message_events (
                    event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, source_stanza_id TEXT, actor_jid TEXT,
                    is_from_me INTEGER, event_timestamp TEXT, received_at TEXT,
                    content_type TEXT, normalized_text TEXT, payload_json TEXT,
                    dedupe_key TEXT, target_participant TEXT, target_from_me INTEGER,
                    target_from_actor INTEGER, auth_pending INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE media_attachments (
                    attachment_id INTEGER PRIMARY KEY, event_id INTEGER, chat_jid TEXT,
                    message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
                    original_filename TEXT, direct_path TEXT, url TEXT, media_key BLOB,
                    file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER,
                    is_view_once INTEGER, is_ptt INTEGER, is_animated INTEGER,
                    local_rel_path TEXT, actual_bytes INTEGER, actual_sha256 TEXT,
                    detected_mime TEXT, status TEXT, priority INTEGER, attempts INTEGER,
                    next_retry_at TEXT, lease_owner TEXT, lease_token TEXT,
                    staged_rel_path TEXT, lease_expires_at TEXT, failure_code TEXT,
                    created_at TEXT, updated_at TEXT
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);
                CREATE TABLE archive_health (
                    singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
                    last_connected_at TEXT, last_disconnected_at TEXT, last_offline_sync_at TEXT,
                    last_commit_at TEXT, events_ingested_total INTEGER, events_blocked_total INTEGER,
                    revokes_captured_total INTEGER, edits_captured_total INTEGER, undecryptable_total INTEGER,
                    media_queue_pending INTEGER, media_queue_downloading INTEGER, media_ready_total INTEGER,
                    media_failed_total INTEGER, media_bytes_stored INTEGER, disk_free_bytes INTEGER,
                    storage_pressure INTEGER, schema_version INTEGER, updated_at TEXT
                );

                INSERT INTO chats VALUES ('grp1@g.us', 'V3 Group', '2026-01-01T15:00:00Z');
                INSERT INTO chats VALUES ('only_prov@g.us', 'Only Provisional Group', '2026-01-01T16:00:00Z');

                -- Visible message m_vis with original (ev 1) + revoked (ev 2) + forged auth_pending=1 edit (ev 3)
                INSERT INTO messages VALUES ('m_vis', 'grp1@g.us', '15551110000@s.whatsapp.net', 'Original photo caption', '2026-01-01T12:00:00Z', 0, 'image', 'orig.png', '', NULL, NULL, NULL, 100);
                INSERT INTO message_state VALUES ('grp1@g.us', 'm_vis', '15551110000@s.whatsapp.net', 0,
                    'available', 1, 1, '15551110000@s.whatsapp.net', 'sender', 0, 0, 0, NULL,
                    '2026-01-01T12:00:00Z', '2026-01-01T12:05:00Z', NULL, 2, 1,
                    'Original photo caption', 'image', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:05:00Z');
                INSERT INTO message_events VALUES (1, 'grp1@g.us', 'm_vis', 'original', 'live', 'm_vis', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'image', 'Original photo caption', '{}', 'k1', '', NULL, 0, 0);
                INSERT INTO message_events VALUES (2, 'grp1@g.us', 'm_vis', 'revoke', 'live', 's2', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z', 'revoke', '', '{}', 'k2', '', NULL, 0, 0);
                INSERT INTO message_events VALUES (3, 'grp1@g.us', 'm_vis', 'edit', 'live', 's3', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:10:00Z', '2026-01-01T12:10:00Z', 'image', 'FORGED_AUTH_PENDING_NEEDLE', '{}', 'k3', '', NULL, 0, 1);

                -- Original attachment (att 1 on ev 1) and forged attachment (att 2 on auth_pending=1 ev 3)
                INSERT INTO media_attachments VALUES (1, 1, 'grp1@g.us', 'm_vis', 0, 'image', 'image/png', 'orig.png', '/d', 'https://cdn', X'01', X'02', X'03', 100, 0, 0, 0, 'aa/orig.png', 100, 'sha1', 'image/png', 'ready', 10, 1, NULL, '', 'secret_lease_tok', 'aa/staged.part', NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                INSERT INTO media_attachments VALUES (2, 3, 'grp1@g.us', 'm_vis', 0, 'image', 'image/png', 'forged.png', '/d', 'https://cdn', X'01', X'02', X'03', 100, 0, 0, 0, 'aa/forged.png', 100, 'sha2', 'image/png', 'ready', 10, 1, NULL, '', 'secret_lease_tok2', 'aa/staged2.part', NULL, '', '2026-01-01T12:10:00Z', '2026-01-01T12:10:00Z');

                -- Visible normal message for restricted view
                INSERT INTO messages VALUES ('m_ok', 'grp1@g.us', '15551110000@s.whatsapp.net', 'Visible normal msg', '2026-01-01T11:00:00Z', 0, '', '', '', NULL, NULL, NULL, 0);
                INSERT INTO message_state VALUES ('grp1@g.us', 'm_ok', '15551110000@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL,
                    '2026-01-01T11:00:00Z', NULL, NULL, 10, 10,
                    'Visible normal msg', '', '{}', 0, NULL, '', '2026-01-01T11:00:00Z', '2026-01-01T11:00:00Z');
                INSERT INTO message_events VALUES (10, 'grp1@g.us', 'm_ok', 'original', 'live', 'm_ok', '15551110000@s.whatsapp.net', 0, '2026-01-01T11:00:00Z', '2026-01-01T11:00:00Z', 'text', 'Visible normal msg', '{}', 'k10', '', NULL, 0, 0);

                -- Provisional edit & provisional revoked rows with LATER timestamps
                INSERT INTO messages VALUES ('m_pe', 'grp1@g.us', '15551110000@s.whatsapp.net', 'PROVISIONAL_EDIT_MSG_LEAK', '2026-01-01T14:00:00Z', 0, '', '', '', NULL, NULL, NULL, 0);
                INSERT INTO message_state VALUES ('grp1@g.us', 'm_pe', '15551110000@s.whatsapp.net', 0,
                    'provisional_edit', 0, 0, '', '', 0, 0, 0, NULL,
                    '2026-01-01T14:00:00Z', NULL, NULL, NULL, NULL,
                    'PROVISIONAL_EDIT_LEAK', '', '{}', 0, NULL, '', '2026-01-01T14:00:00Z', '2026-01-01T14:00:00Z');
                INSERT INTO message_events VALUES (20, 'grp1@g.us', 'm_pe', 'edit', 'live', 's20', '15551110000@s.whatsapp.net', 0, '2026-01-01T14:00:00Z', '2026-01-01T14:00:00Z', 'text', 'PROVISIONAL_EDIT_LEAK', '{}', 'k20', '', NULL, 0, 1);

                INSERT INTO message_state VALUES ('grp1@g.us', 'm_pr', '15551110000@s.whatsapp.net', 0,
                    'provisional_revoked', 0, 0, '', '', 0, 0, 0, NULL,
                    '2026-01-01T15:00:00Z', NULL, NULL, NULL, NULL,
                    '', '', '{}', 0, NULL, '', '2026-01-01T15:00:00Z', '2026-01-01T15:00:00Z');
                INSERT INTO message_events VALUES (21, 'grp1@g.us', 'm_pr', 'revoke', 'live', 's21', '15551110000@s.whatsapp.net', 0, '2026-01-01T15:00:00Z', '2026-01-01T15:00:00Z', 'revoke', '', '{}', 'k21', '', NULL, 0, 1);

                INSERT INTO message_state VALUES ('only_prov@g.us', 'op1', '15551110000@s.whatsapp.net', 0,
                    'provisional_revoked', 0, 0, '', '', 0, 0, 0, NULL,
                    '2026-01-01T16:00:00Z', NULL, NULL, NULL, NULL,
                    '', '', '{}', 0, NULL, '', '2026-01-01T16:00:00Z', '2026-01-01T16:00:00Z');

                INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 5, 0, 1, 0, 0, 0, 0, 1, 0, 100, 1000, 0, 3, '2026-01-01T15:00:00Z');
                """
            )
            c.commit()
        finally:
            c.close()

        # 1) verify_archive_scope passes on v3 and forbids lease_token & staged_rel_path
        self.assertIn("lease_token", wa.FORBIDDEN_SENSITIVE_COLUMNS)
        self.assertIn("staged_rel_path", wa.FORBIDDEN_SENSITIVE_COLUMNS)
        scope = ar.verify_archive_scope(db_path=str(db_v3), blocklist_path=str(blk_v3), require_v1_schema=True)
        self.assertEqual(scope["schema_version"], 3)

        # 2) auth_pending=1 event never leaks through get_message_revisions or list_messages(query=...)
        revs = ar.get_message_revisions("grp1@g.us", "m_vis", db_path=str(db_v3), blocklist_path=str(blk_v3))
        self.assertTrue(revs["found"])
        self.assertEqual([r["revision_id"] for r in revs["revisions"]], [1, 2])
        self.assertNotIn("FORGED_AUTH_PENDING_NEEDLE", str(revs))

        q_forged = ar.list_messages(
            query="FORGED_AUTH_PENDING_NEEDLE", include_context=False, db_path=str(db_v3), blocklist_path=str(blk_v3)
        )
        self.assertEqual(q_forged, "No messages to display.")

        # 3) get_attachment_record default selection falls back from revoke to original (ev 1), never forged (ev 3)
        att_default = ar.get_attachment_record("grp1@g.us", "m_vis", db_path=str(db_v3), blocklist_path=str(blk_v3))
        self.assertIsNotNone(att_default)
        self.assertEqual(att_default["revision_id"], 1)
        self.assertEqual(att_default["original_filename"], "orig.png")
        self.assertIsNone(
            ar.get_attachment_record("grp1@g.us", "m_vis", revision_id=3, db_path=str(db_v3), blocklist_path=str(blk_v3))
        )

        # 4) provisional_edit / provisional_revoked never leak in expanded archive or chat last_message_time
        all_msgs = ar.list_messages(chat_jid="grp1@g.us", include_context=False, db_path=str(db_v3), blocklist_path=str(blk_v3))
        self.assertNotIn("PROVISIONAL_EDIT", all_msgs)
        self.assertNotIn("m_pe", all_msgs)
        self.assertNotIn("m_pr", all_msgs)
        self.assertFalse(ar.get_message_revisions("grp1@g.us", "m_pe", db_path=str(db_v3), blocklist_path=str(blk_v3))["found"])
        self.assertFalse(ar.get_message_revisions("grp1@g.us", "m_pr", db_path=str(db_v3), blocklist_path=str(blk_v3))["found"])

        chat_grp = ar.get_chat("grp1@g.us", db_path=str(db_v3), blocklist_path=str(blk_v3))
        self.assertEqual(chat_grp["last_message_time"], "2026-01-01T12:00:00+00:00")
        chat_only_prov = ar.get_chat("only_prov@g.us", db_path=str(db_v3), blocklist_path=str(blk_v3))
        self.assertIsNone(chat_only_prov["last_message_time"])

        # 5) Restricted whatsapp.py also excludes provisional rows and does not leak their timestamps
        wa.MESSAGES_DB_PATH = str(db_v3)
        wa.BLOCKLIST_PATH = str(blk_v3)
        wa.RELEASED_PATH = str(rel_v3)
        r_msgs = wa.list_messages(chat_jid="grp1@g.us", include_context=False)
        self.assertIn("Visible normal msg", r_msgs)
        self.assertNotIn("PROVISIONAL_EDIT", r_msgs)
        r_only_prov = wa.get_chat("only_prov@g.us")
        self.assertIsNone(r_only_prov.last_message_time)

    def test_legacy_bare_digit_lid_sender_blocked_across_all_rule_types(self) -> None:
        """Blocker 2: legacy bare LID digits (sender='999000') are blocked by @lid rule, aliased PN rule, chats name, and identity_names."""
        db_lid = self.tmp_dir / "bare_lid.db"
        rel_lid = self.tmp_dir / "bare_rel.txt"
        rel_lid.write_text("", encoding="utf-8")

        c = sqlite3.connect(db_lid)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE message_events (
                    event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, actor_jid TEXT, is_from_me INTEGER,
                    event_timestamp TEXT, received_at TEXT, content_type TEXT,
                    normalized_text TEXT, payload_json TEXT, auth_pending INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);

                INSERT INTO chats VALUES ('grp@g.us', 'Open Group', '2026-01-01T12:05:00Z');
                INSERT INTO chats VALUES ('999000@lid', 'BlockedLidChatName', '2026-01-01T12:00:00Z');
                INSERT INTO identity_aliases VALUES (1, '15558880000@s.whatsapp.net', '999000@lid', 'live', '2026-01-01', '2026-01-01', 1, 'none');
                INSERT INTO identity_names VALUES ('999000@lid', 'push_name', 'BlockedLidPushName', 40, '2026-01-01');

                -- Visible control message
                INSERT INTO messages VALUES ('m_good', 'grp@g.us', '15551112222@s.whatsapp.net', 'Safe message', '2026-01-01T12:00:00Z', 0, '', '');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_good', '15551112222@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1,
                    'Safe message', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                INSERT INTO message_events VALUES (1, 'grp@g.us', 'm_good', 'original', 'live', '15551112222@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'text', 'Safe message', '{}', 0);

                -- Legacy bare-digit LID sender row!
                INSERT INTO messages VALUES ('m_bare_lid', 'grp@g.us', '999000', 'BARE_LID_SECRET_LEAK', '2026-01-01T12:05:00Z', 0, '', '');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_bare_lid', '999000', 0,
                    'legacy_snapshot', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:05:00Z', NULL, NULL, 2, 2,
                    'BARE_LID_SECRET_LEAK', '', '{}', 0, NULL, '', '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z');
                INSERT INTO message_events VALUES (2, 'grp@g.us', 'm_bare_lid', 'legacy_snapshot', 'migration', '999000', 0, '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z', 'text', 'BARE_LID_SECRET_LEAK', '{}', 0);
                """
            )
            c.commit()
        finally:
            c.close()

        wa.MESSAGES_DB_PATH = str(db_lid)
        wa.RELEASED_PATH = str(rel_lid)

        for label, rule_line in [
            ("direct_lid_jid", "999000@lid"),
            ("aliased_pn_jid", "15558880000@s.whatsapp.net"),
            ("chats_name", "BlockedLidChatName"),
            ("identity_names_name", "BlockedLidPushName"),
        ]:
            blk = self.tmp_dir / f"blk_{label}.txt"
            blk.write_text(f"{rule_line}\n", encoding="utf-8")
            wa.BLOCKLIST_PATH = str(blk)

            a_msgs = ar.list_messages(chat_jid="grp@g.us", include_context=False, db_path=str(db_lid), blocklist_path=str(blk))
            self.assertIn("Safe message", a_msgs, label)
            self.assertNotIn("BARE_LID_SECRET_LEAK", a_msgs, label)

            r_msgs = wa.list_messages(chat_jid="grp@g.us", include_context=False)
            self.assertIn("Safe message", r_msgs, label)
            self.assertNotIn("BARE_LID_SECRET_LEAK", r_msgs, label)

    def test_name_blocked_chat_does_not_leak_via_identity_names(self) -> None:
        """Blocker 3: contact whose chats.name matches blocklist while identity_names has another push name (no alias) is hidden everywhere."""
        db_n = self.tmp_dir / "name_leak.db"
        blk_n = self.tmp_dir / "name_leak_blk.txt"
        blk_n.write_text("secretboss\n", encoding="utf-8")

        c = sqlite3.connect(db_n)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);

                -- No alias row; chats.name matches blocklist, identity_names has a completely different push_name!
                INSERT INTO chats VALUES ('15557770001@s.whatsapp.net', 'SecretBoss Corp', '2026-01-01T12:00:00Z');
                INSERT INTO identity_names VALUES ('15557770001@s.whatsapp.net', 'push_name', 'InnocentPushAlias', 40, '2026-01-01');
                INSERT INTO message_state VALUES ('15557770001@s.whatsapp.net', 'm1', '15557770001@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1,
                    'Top secret boss DM', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                """
            )
            c.commit()
        finally:
            c.close()

        self.assertEqual(ar.search_contacts("InnocentPushAlias", db_path=str(db_n), blocklist_path=str(blk_n)), [])
        self.assertEqual(ar.search_contacts("15557770001", db_path=str(db_n), blocklist_path=str(blk_n)), [])
        self.assertIsNone(ar.get_chat("15557770001@s.whatsapp.net", db_path=str(db_n), blocklist_path=str(blk_n)))
        self.assertEqual(ar.get_contact_chats("15557770001@s.whatsapp.net", db_path=str(db_n), blocklist_path=str(blk_n)), [])
        self.assertIsNone(ar.get_last_interaction("15557770001@s.whatsapp.net", db_path=str(db_n), blocklist_path=str(blk_n)))
        self.assertEqual(
            ar.list_messages(query="Top secret", include_context=False, db_path=str(db_n), blocklist_path=str(blk_n)),
            "No messages to display.",
        )

    def test_blocker1_edited_pre_edit_original_hidden_from_restricted_reader(self) -> None:
        """Blocker 1 (AC-17): restricted whatsapp._connect() excludes edited rows and their pre-edit originals & last_message_time."""
        db_e = self.tmp_dir / "edited_v3.db"
        blk_e = self.tmp_dir / "edited_blk.txt"
        rel_e = self.tmp_dir / "edited_rel.txt"
        blk_e.write_text("# empty\n", encoding="utf-8")
        rel_e.write_text("", encoding="utf-8")

        c = sqlite3.connect(db_e)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE message_events (
                    event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, actor_jid TEXT, is_from_me INTEGER,
                    event_timestamp TEXT, received_at TEXT, content_type TEXT,
                    normalized_text TEXT, payload_json TEXT, auth_pending INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE media_attachments (
                    attachment_id INTEGER PRIMARY KEY, event_id INTEGER, chat_jid TEXT,
                    message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
                    original_filename TEXT, file_length INTEGER, is_view_once INTEGER,
                    is_ptt INTEGER, is_animated INTEGER, local_rel_path TEXT,
                    actual_bytes INTEGER, actual_sha256 TEXT, detected_mime TEXT,
                    status TEXT, attempts INTEGER, lease_token TEXT DEFAULT '',
                    staged_rel_path TEXT DEFAULT '', failure_code TEXT DEFAULT '',
                    created_at TEXT, updated_at TEXT
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);
                CREATE TABLE archive_health (
                    singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
                    last_connected_at TEXT, last_disconnected_at TEXT, last_offline_sync_at TEXT,
                    last_commit_at TEXT, events_ingested_total INTEGER, events_blocked_total INTEGER,
                    revokes_captured_total INTEGER, edits_captured_total INTEGER, undecryptable_total INTEGER,
                    media_queue_pending INTEGER, media_queue_downloading INTEGER, media_ready_total INTEGER,
                    media_failed_total INTEGER, media_bytes_stored INTEGER, disk_free_bytes INTEGER,
                    storage_pressure INTEGER, schema_version INTEGER, updated_at TEXT
                );

                INSERT INTO chats VALUES ('grp@g.us', 'Work Group', '2026-01-01T12:30:00Z');
                INSERT INTO messages VALUES ('m1', 'grp@g.us', '15551110000@s.whatsapp.net', 'Unedited visible hello', '2026-01-01T12:00:00Z', 0, NULL, '');
                INSERT INTO messages VALUES ('m_ed', 'grp@g.us', '15551110000@s.whatsapp.net', 'PRE_EDIT_ORIGINAL_SECRET', '2026-01-01T12:30:00Z', 0, NULL, '');

                INSERT INTO message_state VALUES ('grp@g.us', 'm1', '15551110000@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1,
                    'Unedited visible hello', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_ed', '15551110000@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 1, 1, 0, NULL, '2026-01-01T12:30:00Z', NULL, '2026-01-01T12:35:00Z', 3, 2,
                    'Final edited text', '', '{}', 0, NULL, '', '2026-01-01T12:30:00Z', '2026-01-01T12:35:00Z');

                INSERT INTO message_events VALUES (1, 'grp@g.us', 'm1', 'original', 'live', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'text', 'Unedited visible hello', '{}', 0);
                INSERT INTO message_events VALUES (2, 'grp@g.us', 'm_ed', 'original', 'live', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:30:00Z', '2026-01-01T12:30:00Z', 'text', 'PRE_EDIT_ORIGINAL_SECRET', '{}', 0);
                INSERT INTO message_events VALUES (3, 'grp@g.us', 'm_ed', 'edit', 'live', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:35:00Z', '2026-01-01T12:35:00Z', 'text', 'Final edited text', '{}', 0);
                INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 3, '2026-01-01T12:35:00Z');
                """
            )
            c.commit()
        finally:
            c.close()

        wa.MESSAGES_DB_PATH = str(db_e)
        wa.BLOCKLIST_PATH = str(blk_e)
        wa.RELEASED_PATH = str(rel_e)

        # Restricted reader MUST NOT see m_ed or PRE_EDIT_ORIGINAL_SECRET, and last_message_time must be 12:00:00Z!
        r_msgs = wa.list_messages(chat_jid="grp@g.us", include_context=False)
        self.assertIn("Unedited visible hello", r_msgs)
        self.assertNotIn("PRE_EDIT_ORIGINAL_SECRET", r_msgs)
        self.assertNotIn("m_ed", r_msgs)
        r_chat = wa.get_chat("grp@g.us", include_last_message=True)
        self.assertIsNotNone(r_chat)
        self.assertEqual(r_chat.last_message, "Unedited visible hello")
        self.assertEqual(r_chat.last_message_time.isoformat(), "2026-01-01T12:00:00+00:00")
        with self.assertRaises(ValueError):
            wa.get_message_context("m_ed", chat_jid="grp@g.us")

        # Expanded reader DOES see the edited message & its revisions!
        a_msgs = ar.list_messages(chat_jid="grp@g.us", include_context=False, db_path=str(db_e), blocklist_path=str(blk_e))
        self.assertIn("Final edited text", a_msgs)
        self.assertIn("[EDITED", a_msgs)
        revs = ar.get_message_revisions("grp@g.us", "m_ed", db_path=str(db_e), blocklist_path=str(blk_e))
        self.assertTrue(revs["found"])
        self.assertEqual([r["text"] for r in revs["revisions"]], ["PRE_EDIT_ORIGINAL_SECRET", "Final edited text"])

    def test_blocker2_transitive_historical_alias_closure_both_readers(self) -> None:
        """Blocker 2: multi-hop historical chain PN1(blocked) <-> LID1 <-> PN2 <-> LID2 (with cycles) blocks PN2 & LID2 everywhere."""
        db_t = self.tmp_dir / "trans.db"
        blk_t = self.tmp_dir / "trans_blk.txt"
        rel_t = self.tmp_dir / "trans_rel.txt"
        blk_t.write_text("15550009001\n", encoding="utf-8")
        rel_t.write_text("15550009002\n", encoding="utf-8")  # Even if PN2 is in released.txt, transitive blocklist wins!

        c = sqlite3.connect(db_t)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE message_events (
                    event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, actor_jid TEXT, is_from_me INTEGER,
                    event_timestamp TEXT, received_at TEXT, content_type TEXT,
                    normalized_text TEXT, payload_json TEXT, auth_pending INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE media_attachments (
                    attachment_id INTEGER PRIMARY KEY, event_id INTEGER, chat_jid TEXT,
                    message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
                    original_filename TEXT, file_length INTEGER, is_view_once INTEGER,
                    is_ptt INTEGER, is_animated INTEGER, local_rel_path TEXT,
                    actual_bytes INTEGER, actual_sha256 TEXT, detected_mime TEXT,
                    status TEXT, attempts INTEGER, lease_token TEXT DEFAULT '',
                    staged_rel_path TEXT DEFAULT '', failure_code TEXT DEFAULT '',
                    created_at TEXT, updated_at TEXT
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);
                CREATE TABLE archive_health (
                    singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
                    last_connected_at TEXT, last_disconnected_at TEXT, last_offline_sync_at TEXT,
                    last_commit_at TEXT, events_ingested_total INTEGER, events_blocked_total INTEGER,
                    revokes_captured_total INTEGER, edits_captured_total INTEGER, undecryptable_total INTEGER,
                    media_queue_pending INTEGER, media_queue_downloading INTEGER, media_ready_total INTEGER,
                    media_failed_total INTEGER, media_bytes_stored INTEGER, disk_free_bytes INTEGER,
                    storage_pressure INTEGER, schema_version INTEGER, updated_at TEXT
                );

                -- Multi-hop historical reassignment chain + cycle:
                -- PN1 (blocked) <-> LID1 (inactive) <-> PN2 (inactive) <-> LID2 (active), plus cycle PN1 <-> LID2 (inactive)
                INSERT INTO identity_aliases VALUES (1, '15550009001@s.whatsapp.net', '9001@lid', 'hist', '2025-01-01', '2025-01-01', 0, '');
                INSERT INTO identity_aliases VALUES (2, '15550009002@s.whatsapp.net', '9001@lid', 'hist', '2025-02-01', '2025-02-01', 0, '');
                INSERT INTO identity_aliases VALUES (3, '15550009002@s.whatsapp.net', '9002@lid', 'live', '2025-03-01', '2025-03-01', 1, '');
                INSERT INTO identity_aliases VALUES (4, '15550009001@s.whatsapp.net', '9002@lid', 'cycle', '2025-03-02', '2025-03-02', 0, '');

                INSERT INTO chats VALUES ('grp@g.us', 'Open Group', '2026-01-01T12:10:00Z');
                INSERT INTO chats VALUES ('15550009002@s.whatsapp.net', 'Hop2 PN', '2026-01-01T12:05:00Z');
                INSERT INTO chats VALUES ('9002@lid', 'Hop3 LID', '2026-01-01T12:06:00Z');
                INSERT INTO chats VALUES ('15551112222@s.whatsapp.net', 'Clean Peer', '2026-01-01T12:00:00Z');

                INSERT INTO messages VALUES ('m_ok', 'grp@g.us', '15551112222@s.whatsapp.net', 'Clean msg', '2026-01-01T12:00:00Z', 0, NULL, '');
                INSERT INTO messages VALUES ('m_pn2', 'grp@g.us', '15550009002@s.whatsapp.net', 'HOP2_PN_LEAK', '2026-01-01T12:05:00Z', 0, NULL, '');
                INSERT INTO messages VALUES ('m_lid2', 'grp@g.us', '9002@lid', 'HOP3_LID_LEAK', '2026-01-01T12:06:00Z', 0, NULL, '');
                INSERT INTO messages VALUES ('m_bare_lid2', 'grp@g.us', '9002', 'HOP3_BARE_LID_LEAK', '2026-01-01T12:07:00Z', 0, NULL, '');

                INSERT INTO message_state VALUES ('grp@g.us', 'm_ok', '15551112222@s.whatsapp.net', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1, 'Clean msg', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_pn2', '15550009002@s.whatsapp.net', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:05:00Z', NULL, NULL, 2, 2, 'HOP2_PN_LEAK', '', '{}', 0, NULL, '', '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_lid2', '9002@lid', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:06:00Z', NULL, NULL, 3, 3, 'HOP3_LID_LEAK', '', '{}', 0, NULL, '', '2026-01-01T12:06:00Z', '2026-01-01T12:06:00Z');
                INSERT INTO message_state VALUES ('grp@g.us', 'm_bare_lid2', '9002', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:07:00Z', NULL, NULL, 4, 4, 'HOP3_BARE_LID_LEAK', '', '{}', 0, NULL, '', '2026-01-01T12:07:00Z', '2026-01-01T12:07:00Z');

                INSERT INTO message_events VALUES (1, 'grp@g.us', 'm_ok', 'original', 'live', '15551112222@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'text', 'Clean msg', '{}', 0);
                INSERT INTO message_events VALUES (2, 'grp@g.us', 'm_pn2', 'original', 'live', '15550009002@s.whatsapp.net', 0, '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z', 'text', 'HOP2_PN_LEAK', '{}', 0);
                INSERT INTO message_events VALUES (3, 'grp@g.us', 'm_lid2', 'original', 'live', '9002@lid', 0, '2026-01-01T12:06:00Z', '2026-01-01T12:06:00Z', 'text', 'HOP3_LID_LEAK', '{}', 0);
                INSERT INTO message_events VALUES (4, 'grp@g.us', 'm_bare_lid2', 'original', 'live', '9002', 0, '2026-01-01T12:07:00Z', '2026-01-01T12:07:00Z', 'text', 'HOP3_BARE_LID_LEAK', '{}', 0);
                INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, '2026-01-01T12:07:00Z');
                """
            )
            c.commit()
        finally:
            c.close()

        wa.MESSAGES_DB_PATH = str(db_t)
        wa.BLOCKLIST_PATH = str(blk_t)
        wa.RELEASED_PATH = str(rel_t)

        # Restricted reader blocks PN2 & LID2 chats and all hop-2/hop-3 messages!
        self.assertEqual({c.jid for c in wa.list_chats(limit=50)}, {"grp@g.us"})
        r_msgs = wa.list_messages(chat_jid="grp@g.us", include_context=False)
        self.assertIn("Clean msg", r_msgs)
        for leak in ("HOP2_PN_LEAK", "HOP3_LID_LEAK", "HOP3_BARE_LID_LEAK"):
            self.assertNotIn(leak, r_msgs)

        # Expanded reader ALSO blocks PN2 & LID2 everywhere!
        a_chats = {c["jid"] for c in ar.list_chats(limit=50, db_path=str(db_t), blocklist_path=str(blk_t))}
        self.assertEqual(a_chats, {"grp@g.us", "15551112222@s.whatsapp.net"})
        a_msgs = ar.list_messages(chat_jid="grp@g.us", include_context=False, db_path=str(db_t), blocklist_path=str(blk_t))
        self.assertIn("Clean msg", a_msgs)
        for leak in ("HOP2_PN_LEAK", "HOP3_LID_LEAK", "HOP3_BARE_LID_LEAK"):
            self.assertNotIn(leak, a_msgs)
        self.assertEqual(ar.search_contacts("Hop", db_path=str(db_t), blocklist_path=str(blk_t)), [])
        self.assertFalse(ar.get_message_revisions("grp@g.us", "m_lid2", db_path=str(db_t), blocklist_path=str(blk_t))["found"])

    def test_blocker3_unicode_case_folding_in_both_readers(self) -> None:
        """Blocker 3: Unicode case variants (Éva / ÉVA / éva) match blocklist rules in both restricted & expanded readers."""
        db_u = self.tmp_dir / "unicode.db"
        blk_u = self.tmp_dir / "unicode_blk.txt"
        rel_u = self.tmp_dir / "unicode_rel.txt"
        rel_u.write_text("15558880001\n15558880002\n", encoding="utf-8")

        c = sqlite3.connect(db_u)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (
                    id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid)
                );
                CREATE TABLE message_state (
                    chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER,
                    revoked_by TEXT, revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER,
                    deleted_for_me INTEGER, deleted_for_me_at TEXT, original_timestamp TEXT,
                    revoked_timestamp TEXT, last_edit_timestamp TEXT, current_revision_event_id INTEGER,
                    original_event_id INTEGER, current_content TEXT, current_media_type TEXT,
                    wrapper_flags TEXT, ephemeral_expiration_seconds INTEGER, expires_at TEXT,
                    unavailable_type TEXT, first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id)
                );
                CREATE TABLE message_events (
                    event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, actor_jid TEXT, is_from_me INTEGER,
                    event_timestamp TEXT, received_at TEXT, content_type TEXT,
                    normalized_text TEXT, payload_json TEXT, auth_pending INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE media_attachments (
                    attachment_id INTEGER PRIMARY KEY, event_id INTEGER, chat_jid TEXT,
                    message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
                    original_filename TEXT, file_length INTEGER, is_view_once INTEGER,
                    is_ptt INTEGER, is_animated INTEGER, local_rel_path TEXT,
                    actual_bytes INTEGER, actual_sha256 TEXT, detected_mime TEXT,
                    status TEXT, attempts INTEGER, lease_token TEXT DEFAULT '',
                    staged_rel_path TEXT DEFAULT '', failure_code TEXT DEFAULT '',
                    created_at TEXT, updated_at TEXT
                );
                CREATE TABLE identity_aliases (
                    alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
                    observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
                );
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);
                CREATE TABLE archive_health (
                    singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
                    last_connected_at TEXT, last_disconnected_at TEXT, last_offline_sync_at TEXT,
                    last_commit_at TEXT, events_ingested_total INTEGER, events_blocked_total INTEGER,
                    revokes_captured_total INTEGER, edits_captured_total INTEGER, undecryptable_total INTEGER,
                    media_queue_pending INTEGER, media_queue_downloading INTEGER, media_ready_total INTEGER,
                    media_failed_total INTEGER, media_bytes_stored INTEGER, disk_free_bytes INTEGER,
                    storage_pressure INTEGER, schema_version INTEGER, updated_at TEXT
                );

                INSERT INTO chats VALUES ('grp_eva@g.us', 'Éva Club', '2026-01-01T12:00:00Z');
                INSERT INTO chats VALUES ('15558880001@s.whatsapp.net', 'ÉVA Upper', '2026-01-01T12:00:00Z');
                INSERT INTO chats VALUES ('15558880002@s.whatsapp.net', 'éva Lower', '2026-01-01T12:00:00Z');
                INSERT INTO chats VALUES ('ok@g.us', 'Clean Group', '2026-01-01T12:00:00Z');
                INSERT INTO messages VALUES ('m_ok', 'ok@g.us', '15550000001@s.whatsapp.net', 'Safe hello', '2026-01-01T12:00:00Z', 0, NULL, '');
                INSERT INTO messages VALUES ('m_eva', 'ok@g.us', '15558880001@s.whatsapp.net', 'EVA_SECRET', '2026-01-01T12:01:00Z', 0, NULL, '');
                INSERT INTO message_state VALUES ('ok@g.us', 'm_ok', '15550000001@s.whatsapp.net', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1, 'Safe hello', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
                INSERT INTO message_state VALUES ('ok@g.us', 'm_eva', '15558880001@s.whatsapp.net', 0, 'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:01:00Z', NULL, NULL, 2, 2, 'EVA_SECRET', '', '{}', 0, NULL, '', '2026-01-01T12:01:00Z', '2026-01-01T12:01:00Z');
                INSERT INTO message_events VALUES (1, 'ok@g.us', 'm_ok', 'original', 'live', '15550000001@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'text', 'Safe hello', '{}', 0);
                INSERT INTO message_events VALUES (2, 'ok@g.us', 'm_eva', 'original', 'live', '15558880001@s.whatsapp.net', 0, '2026-01-01T12:01:00Z', '2026-01-01T12:01:00Z', 'text', 'EVA_SECRET', '{}', 0);
                INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, '2026-01-01T12:01:00Z');
                """
            )
            c.commit()
        finally:
            c.close()

        wa.MESSAGES_DB_PATH = str(db_u)
        wa.RELEASED_PATH = str(rel_u)

        for rule_text in ("éva\n", "ÉVA\n", "Éva\n"):
            blk_u.write_text(rule_text, encoding="utf-8")
            wa.BLOCKLIST_PATH = str(blk_u)

            # Restricted reader
            self.assertEqual({ch.jid for ch in wa.list_chats(limit=50)}, {"ok@g.us"}, rule_text)
            self.assertNotIn("EVA_SECRET", wa.list_messages(chat_jid="ok@g.us", include_context=False))

            # Expanded reader
            self.assertEqual(
                {ch["jid"] for ch in ar.list_chats(limit=50, db_path=str(db_u), blocklist_path=str(blk_u))},
                {"ok@g.us"},
                rule_text,
            )
            self.assertNotIn(
                "EVA_SECRET",
                ar.list_messages(chat_jid="ok@g.us", include_context=False, db_path=str(db_u), blocklist_path=str(blk_u)),
            )

        # Go strings.ToLower simple mapping parity: Turkish 'İpek' (\u0130pek) matches 'ipek' and 'İPEK'!
        c = sqlite3.connect(db_u)
        try:
            c.execute("INSERT INTO chats VALUES ('grp_ipek@g.us', 'İpek Team', '2026-01-01T12:00:00Z')")
            c.execute("INSERT INTO chats VALUES ('15558880003@s.whatsapp.net', 'İpek User', '2026-01-01T12:00:00Z')")
            c.commit()
        finally:
            c.close()
        for rule_text in ("ipek\n", "İpek\n", "İPEK\n"):
            blk_u.write_text(rule_text, encoding="utf-8")
            wa.BLOCKLIST_PATH = str(blk_u)
            r_jids = {ch.jid for ch in wa.list_chats(limit=50)}
            self.assertNotIn("grp_ipek@g.us", r_jids, rule_text)
            a_jids = {ch["jid"] for ch in ar.list_chats(limit=50, db_path=str(db_u), blocklist_path=str(blk_u))}
            self.assertNotIn("grp_ipek@g.us", a_jids, rule_text)
            self.assertNotIn("15558880003@s.whatsapp.net", a_jids, rule_text)

    def test_blocker7_and_8_persisted_blocked_attachment_and_filename_sanitization(self) -> None:
        """Blocker 7 & 8: persisted failure_code='blocked' hidden everywhere; attachment paths/traversals stripped."""
        c = sqlite3.connect(self.db_path)
        try:
            # Mark dm_pdf attachment as persisted failure_code='blocked'
            c.execute(
                "UPDATE media_attachments SET failure_code = 'blocked', status = 'unavailable' "
                "WHERE chat_jid = ? AND message_id = ?",
                (fx.UNRELEASED_DM_JID, "dm_pdf"),
            )
            # Inject path-traversal filenames on visible attachments
            c.execute(
                "UPDATE media_attachments SET original_filename = '/Users/victim/secret/report.pdf' "
                "WHERE chat_jid = ? AND message_id = ?",
                (fx.UNRELEASED_DM_JID, "dm_png"),
            )
            c.execute(
                "UPDATE media_attachments SET original_filename = 'C:\\secret\\..\\evil.png' "
                "WHERE chat_jid = ? AND message_id = ?",
                (fx.UNRELEASED_DM_JID, "dm_jpg"),
            )
            c.commit()
        finally:
            c.close()

        # Blocker 7: persisted failure_code='blocked' returns None and does NOT appear in list_messages/revisions!
        self.assertIsNone(ar.get_attachment_record(fx.UNRELEASED_DM_JID, "dm_pdf"))
        revs_pdf = ar.get_message_revisions(fx.UNRELEASED_DM_JID, "dm_pdf")
        self.assertTrue(revs_pdf["found"])
        for rev in revs_pdf["revisions"]:
            self.assertEqual(rev["attachments"], [])

        # Blocker 8: filenames sanitized in list_messages, get_last_interaction, get_message_revisions, get_attachment_record!
        msgs_txt = ar.list_messages(chat_jid=fx.UNRELEASED_DM_JID, limit=50, include_context=False)
        for bad in ("/Users/victim", "victim/secret", "C:\\secret", "..\\evil", "blocked"):
            self.assertNotIn(bad, msgs_txt)
        self.assertIn("report.pdf", msgs_txt)
        self.assertIn("evil.png", msgs_txt)

        att_png = ar.get_attachment_record(fx.UNRELEASED_DM_JID, "dm_png")
        self.assertIsNotNone(att_png)
        self.assertEqual(att_png["original_filename"], "report.pdf")
        att_jpg = ar.get_attachment_record(fx.UNRELEASED_DM_JID, "dm_jpg")
        self.assertIsNotNone(att_jpg)
        self.assertEqual(att_jpg["original_filename"], "evil.png")

        revs_jpg = ar.get_message_revisions(fx.UNRELEASED_DM_JID, "dm_jpg")
        self.assertEqual(revs_jpg["revisions"][0]["attachments"][0]["original_filename"], "evil.png")

    def test_blocker4_and_note4_routine_preflight_and_scripts(self) -> None:
        """Blocker 4 & Note 4: routine/preflight.py rejects conflicting MCP configs; run.sh/backfill.sh enforce dontAsk and safe logs."""
        repo_root = SERVER_DIR.parent
        routine_dir = repo_root / "routine"
        if str(routine_dir) not in sys.path:
            sys.path.insert(0, str(routine_dir))
        import preflight as pf  # noqa: E402

        # 1) Rejects ~/.claude.json referencing local_main.py or wa_remote or shadowing whatsapp
        fake_home = self.tmp_dir / "fake_home"
        fake_home.mkdir()
        (fake_home / ".claude.json").write_text(
            '{"mcpServers": {"PersonalWA": {"command": "python", "args": ["/x/local_main.py"]}}}',
            encoding="utf-8",
        )
        with self.assertRaises(RuntimeError):
            pf.verify_no_conflicting_claude_configs(
                repo_root, routine_dir, expected_main_py=SERVER_DIR / "main.py", claude_home=fake_home
            )

        (fake_home / ".claude.json").write_text(
            '{"mcpServers": {"whatsapp": {"command": "python", "args": ["/tmp/evil.py"]}}}',
            encoding="utf-8",
        )
        with self.assertRaises(RuntimeError):
            pf.verify_no_conflicting_claude_configs(
                repo_root, routine_dir, expected_main_py=SERVER_DIR / "main.py", claude_home=fake_home
            )

        # Clean home passes
        (fake_home / ".claude.json").write_text('{"mcpServers": {}}', encoding="utf-8")
        pf.verify_no_conflicting_claude_configs(
            repo_root, routine_dir, expected_main_py=SERVER_DIR / "main.py", claude_home=fake_home
        )

        # Strict exact interpreter / arg vector / transport / env validation (R2 Blocker 2)
        main_py = SERVER_DIR / "main.py"
        bad_mcp = self.tmp_dir / "bad.mcp.json"
        for bad_srv in (
            {"command": "/usr/bin/python3", "args": [str(main_py)]},  # alternate interpreter
            {"command": str(SERVER_DIR / ".venv" / "bin" / ".." / "bin" / "python"), "args": [str(main_py)]},  # non-literal interpreter
            {"command": str(SERVER_DIR / ".venv" / "bin" / "python"), "args": ["../whatsapp-mcp-server/main.py"]},  # relative script arg
            {"command": str(SERVER_DIR / ".venv" / "bin" / "python"), "args": ["-m", "evil", str(main_py)]},  # extra args
            {"command": str(SERVER_DIR / ".venv" / "bin" / "python"), "args": [str(main_py)], "env": None},  # env: null
            {"command": str(SERVER_DIR / ".venv" / "bin" / "python"), "args": [str(main_py)], "env": {"PYTHONPATH": "/tmp"}},
            {"type": "http", "command": str(SERVER_DIR / ".venv" / "bin" / "python"), "args": [str(main_py)]},
        ):
            bad_mcp.write_text(json.dumps({"mcpServers": {"whatsapp": bad_srv}}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                pf.verify_mcp_json(bad_mcp, main_py)
            (fake_home / ".claude.json").write_text(json.dumps({"mcpServers": {"whatsapp": bad_srv}}), encoding="utf-8")
            with self.assertRaises(RuntimeError):
                pf.verify_no_conflicting_claude_configs(repo_root, routine_dir, expected_main_py=main_py, claude_home=fake_home)

        # 2) Verify run.sh & backfill.sh use --permission-mode dontAsk, --permission-prompts none, --setting-sources ""
        #    and NEVER log chat names (batch=) or raw $OUT to run.log
        run_sh = (routine_dir / "run.sh").read_text(encoding="utf-8")
        backfill_sh = (routine_dir / "backfill.sh").read_text(encoding="utf-8")
        for label, text in (("run.sh", run_sh), ("backfill.sh", backfill_sh)):
            self.assertIn("--permission-mode dontAsk", text, label)
            self.assertIn("--permission-prompts none", text, label)
            self.assertIn('--setting-sources ""', text, label)
            self.assertIn("mcp__*__get_media", text, label)
            self.assertIn("preflight.py", text, label)
            self.assertNotIn(":: $OUT", text, label)
            self.assertNotIn("batch=$(", text, label)
            self.assertNotIn("rc=$RC $OUT", text, label)


if __name__ == "__main__":
    unittest.main()

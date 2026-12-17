"""CP3B archive scope & isolation tests (AC-16, AC-17, AC-18, AC-19)."""
import ast
import json
import sqlite3
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from tests import fakedb
from tests.conftest import call, run
from wa_remote import tools

MAIN_PY = Path(tools.WHATSAPP_DIR) / "main.py"
LOCAL_MAIN_PY = Path(tools.WHATSAPP_DIR) / "local_main.py"


def _tool_names_in(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    return {
        n.name
        for n in tree.body
        if isinstance(n, ast.FunctionDef) and any("tool" in ast.dump(d) for d in n.decorator_list)
    }


# ---- AC-16: Tool surface counts -------------------------------------------------------------

def test_ac16_remote_and_local_11_tools_routine_8_tools(server):
    remote_tools = run(server.list_tools())
    remote_names = {t.name for t in remote_tools}
    local_names = _tool_names_in(LOCAL_MAIN_PY)
    routine_names = _tool_names_in(MAIN_PY)

    assert len(remote_names) == 11
    assert remote_names == local_names
    assert len(routine_names) == 8
    assert routine_names < remote_names
    assert remote_names - routine_names == {"get_message_revisions", "get_media", "get_archive_status"}
    assert all(t.annotations.read_only_hint is True and t.annotations.destructive_hint is False for t in remote_tools)


# ---- AC-17: Unreleased DM, edited, revoked, PN/LID available remotely, hidden from routine --

def test_ac17_expanded_archive_visible_remotely_hidden_from_restricted_reader(server, fake):
    async def go():
        # Unreleased DM visible remotely
        dm = await call(server, "get_chat", chat_jid=fakedb.HIDDEN_DM)
        assert dm is not None and dm["jid"] == fakedb.HIDDEN_DM
        dm_by_phone = await call(server, "get_direct_chat_by_contact", sender_phone_number="15559998888")
        assert dm_by_phone is not None and dm_by_phone["jid"] == fakedb.HIDDEN_DM

        # include_dms=False filters DMs cleanly
        groups_only = await call(server, "list_chats", include_dms=False, limit=50)
        assert all(c["jid"].endswith("@g.us") for c in groups_only)
        all_chats = await call(server, "list_chats", include_dms=True, limit=50)
        assert any(c["jid"] == fakedb.HIDDEN_DM for c in all_chats)

        # Edited message & pre-edit text searchable and visible via revisions
        ed_msgs = await call(server, "list_messages", edited_only=True, include_context=False)
        assert "final edited text" in ed_msgs and "[EDITED" in ed_msgs
        pre_search = await call(server, "list_messages", query="pre-edit draft", include_context=False)
        assert "w_ed" in pre_search
        revs = await call(server, "get_message_revisions", chat_jid=fakedb.GROUP2, message_id="w_ed")
        assert revs["found"] is True and revs["is_edited"] is True and revs["edit_count"] == 1
        assert [r["event_kind"] for r in revs["revisions"]] == ["original", "edit"]
        assert revs["revisions"][0]["text"] == "original pre-edit draft"
        assert revs["revisions"][1]["text"] == "final edited text"

        # Revoked message with preserved original visible remotely
        del_msgs = await call(server, "list_messages", deleted_only=True, include_context=False)
        assert "revoked original preserved" in del_msgs and "[DELETED" in del_msgs
        no_del = await call(server, "list_messages", chat_jid=fakedb.HIDDEN_DM, include_deleted=False, include_context=False)
        assert "h_rev" not in no_del
        rev_hist = await call(server, "get_message_revisions", chat_jid=fakedb.HIDDEN_DM, message_id="h_rev")
        assert rev_hist["found"] is True and rev_hist["is_revoked"] is True and rev_hist["original_available"] is True
        assert [r["event_kind"] for r in rev_hist["revisions"]] == ["original", "revoke"]

        # Verified PN <-> LID resolution + unresolved LID never masquerades as phone number
        by_pn = await call(server, "get_direct_chat_by_contact", sender_phone_number="15554443333")
        assert by_pn is not None and by_pn["jid"] == fakedb.ALIAS_LID
        contacts = await call(server, "search_contacts", query="Mystery")
        assert len(contacts) == 1
        assert contacts[0]["jid"] == fakedb.UNRESOLVED_LID
        assert contacts[0]["phone_number"] is None
        assert contacts[0]["is_unresolved_lid"] is True

        # Restricted reader (routine's whatsapp.py) CANNOT see unreleased DM, revoked original, edited pre-edit original, or blocked chats
        assert tools.wa.get_chat(fakedb.HIDDEN_DM) is None
        assert tools.wa.get_direct_chat_by_contact("15559998888") is None
        routine_msgs = tools.wa.list_messages(limit=50, include_context=False)
        assert "HIDDENSECRET" not in routine_msgs
        assert "revoked original preserved" not in routine_msgs
        assert "original pre-edit draft" not in routine_msgs
        assert "w_ed" not in routine_msgs
        grp2_routine = tools.wa.get_chat(fakedb.GROUP2, include_last_message=True)
        assert grp2_routine is not None
        assert grp2_routine.last_message == "work 2"
        assert grp2_routine.last_message_time == fakedb.BASE + __import__("datetime").timedelta(minutes=2)
    run(go())


# ---- AC-18: Blocked chats, senders, aliases, revisions, attachments denied everywhere -------

def test_ac18_blocked_entities_and_missing_policy_fail_closed(server, fake, monkeypatch):
    async def go():
        # Blocked group, blocked DM, blocked LID alias, and blocked sender in group
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_GROUP) is None
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_DM) is None
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_LID) is None
        assert await call(server, "get_direct_chat_by_contact", sender_phone_number="15557776666") is None
        assert await call(server, "get_contact_chats", jid=fakedb.BLOCKED_LID) == []
        assert await call(server, "get_last_interaction", jid=fakedb.BLOCKED_LID) == ""
        assert (await call(server, "get_message_revisions", chat_jid=fakedb.BLOCKED_LID, message_id="blid0"))["found"] is False
        assert (await call(server, "get_message_revisions", chat_jid=fakedb.GROUP, message_id="g_blk"))["found"] is False

        # Group messages must NOT include blocked sender's message
        grp_msgs = await call(server, "list_messages", chat_jid=fakedb.GROUP, limit=50, include_context=False)
        assert "BLOCKEDSENDER" not in grp_msgs and "g_blk" not in grp_msgs

        # Missing blocklist fails closed on every tool
        monkeypatch.setattr(tools.wa, "BLOCKLIST_PATH", str(fake.path / "missing_blocklist.txt"))
        for name, args in [
            ("list_chats", {}),
            ("list_messages", {}),
            ("search_contacts", {"query": "Rita"}),
            ("get_chat", {"chat_jid": fakedb.GROUP}),
            ("get_message_revisions", {"chat_jid": fakedb.GROUP2, "message_id": "w_ed"}),
            ("get_media", {"chat_jid": fakedb.GROUP, "message_id": "g0"}),
            ("get_archive_status", {}),
        ]:
            with pytest.raises(ToolError):
                await server.call_tool(name, args)
    run(go())


# ---- AC-19: Startup scope_selfcheck rejects unsafe connections/views/columns/policy ---------

def test_ac19_scope_selfcheck_rejects_writable_connection(fake, monkeypatch):
    real = tools.ar.open_archive

    def writable(**kw):
        conn = real(**kw)
        conn.execute("PRAGMA query_only = OFF")
        return conn

    monkeypatch.setattr(tools.ar, "open_archive", writable)
    with pytest.raises(RuntimeError, match="query_only"):
        tools.scope_selfcheck()


def test_ac19_scope_selfcheck_rejects_sensitive_and_unexpected_columns(fake, monkeypatch):
    def leaky_view(**_kw):
        c = sqlite3.connect(":memory:")
        c.executescript(
            """
            PRAGMA user_version = 3;
            CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
            CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                is_from_me BOOLEAN, media_type TEXT, filename TEXT, media_key BLOB);
            CREATE TABLE message_state (chat_jid TEXT, message_id TEXT, sender_jid TEXT, availability TEXT, original_event_id INT);
            CREATE TABLE message_events (event_id INT, chat_jid TEXT, message_id TEXT, auth_pending INT);
            CREATE TABLE media_attachments (attachment_id INT, event_id INT, chat_jid TEXT, message_id TEXT, lease_token TEXT, staged_rel_path TEXT, failure_code TEXT);
            CREATE TABLE identity_aliases (alias_id INT, pn_jid TEXT, lid_jid TEXT);
            CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT);
            CREATE TABLE archive_health (singleton_id INT);
            CREATE TEMP VIEW chats AS SELECT jid, name, last_message_time FROM main.chats;
            CREATE TEMP VIEW messages AS SELECT id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename, media_key
                FROM main.messages WHERE chat_jid IN (SELECT jid FROM temp.chats);
            CREATE TEMP VIEW message_state AS SELECT chat_jid, message_id, sender_jid, availability FROM main.message_state
                WHERE chat_jid IN (SELECT jid FROM temp.chats) AND availability NOT IN ('provisional_edit', 'provisional_revoked');
            CREATE TEMP VIEW message_events AS SELECT event_id, chat_jid, message_id FROM main.message_events
                WHERE EXISTS (SELECT 1 FROM temp.message_state) AND COALESCE(auth_pending, 0) = 0;
            CREATE TEMP VIEW media_attachments AS SELECT attachment_id, event_id, chat_jid, message_id FROM main.media_attachments
                WHERE event_id IN (SELECT event_id FROM temp.message_events) AND EXISTS (SELECT 1 FROM temp.message_state)
                AND COALESCE(failure_code, '') NOT IN ('blocked', 'forbidden');
            CREATE TEMP VIEW identity_aliases AS SELECT alias_id, pn_jid, lid_jid FROM main.identity_aliases;
            CREATE TEMP VIEW identity_names AS SELECT jid, source, name FROM main.identity_names;
            CREATE TEMP VIEW archive_health AS SELECT singleton_id FROM main.archive_health;
            PRAGMA query_only = ON;
            """
        )
        return c

    monkeypatch.setattr(tools.ar, "open_archive", leaky_view)
    with pytest.raises(RuntimeError, match="forbidden"):
        tools.scope_selfcheck()

    def unexpected_col(**_kw):
        c = sqlite3.connect(":memory:")
        c.executescript(
            """
            PRAGMA user_version = 3;
            CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP, secret_extra TEXT);
            CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                is_from_me BOOLEAN, media_type TEXT, filename TEXT);
            CREATE TABLE message_state (chat_jid TEXT, message_id TEXT, sender_jid TEXT, availability TEXT, original_event_id INT);
            CREATE TABLE message_events (event_id INT, chat_jid TEXT, message_id TEXT, auth_pending INT);
            CREATE TABLE media_attachments (attachment_id INT, event_id INT, chat_jid TEXT, message_id TEXT, lease_token TEXT, staged_rel_path TEXT, failure_code TEXT);
            CREATE TABLE identity_aliases (alias_id INT, pn_jid TEXT, lid_jid TEXT);
            CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT);
            CREATE TABLE archive_health (singleton_id INT);
            CREATE TEMP VIEW chats AS SELECT jid, name, last_message_time, secret_extra FROM main.chats;
            CREATE TEMP VIEW messages AS SELECT id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename
                FROM main.messages WHERE chat_jid IN (SELECT jid FROM temp.chats);
            CREATE TEMP VIEW message_state AS SELECT chat_jid, message_id, sender_jid, availability FROM main.message_state
                WHERE chat_jid IN (SELECT jid FROM temp.chats) AND availability NOT IN ('provisional_edit', 'provisional_revoked');
            CREATE TEMP VIEW message_events AS SELECT event_id, chat_jid, message_id FROM main.message_events
                WHERE EXISTS (SELECT 1 FROM temp.message_state) AND COALESCE(auth_pending, 0) = 0;
            CREATE TEMP VIEW media_attachments AS SELECT attachment_id, event_id, chat_jid, message_id FROM main.media_attachments
                WHERE event_id IN (SELECT event_id FROM temp.message_events) AND EXISTS (SELECT 1 FROM temp.message_state)
                AND COALESCE(failure_code, '') NOT IN ('blocked', 'forbidden');
            CREATE TEMP VIEW identity_aliases AS SELECT alias_id, pn_jid, lid_jid FROM main.identity_aliases;
            CREATE TEMP VIEW identity_names AS SELECT jid, source, name FROM main.identity_names;
            CREATE TEMP VIEW archive_health AS SELECT singleton_id FROM main.archive_health;
            PRAGMA query_only = ON;
            """
        )
        return c

    monkeypatch.setattr(tools.ar, "open_archive", unexpected_col)
    with pytest.raises(RuntimeError, match="unexpected"):
        tools.scope_selfcheck()


def test_ac19_scope_selfcheck_rejects_missing_v1_view_dependency(fake, monkeypatch):
    def untied_media(**_kw):
        c = sqlite3.connect(":memory:")
        c.executescript(
            """
            PRAGMA user_version = 3;
            CREATE TABLE chats (jid TEXT, name TEXT, last_message_time TEXT);
            CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TEXT, is_from_me INT, media_type TEXT, filename TEXT);
            CREATE TABLE message_state (chat_jid TEXT, message_id TEXT, sender_jid TEXT, availability TEXT, original_event_id INT);
            CREATE TABLE message_events (event_id INT, chat_jid TEXT, message_id TEXT, auth_pending INT);
            CREATE TABLE media_attachments (attachment_id INT, event_id INT, chat_jid TEXT, message_id TEXT, lease_token TEXT, staged_rel_path TEXT, failure_code TEXT);
            CREATE TABLE identity_aliases (alias_id INT, pn_jid TEXT, lid_jid TEXT);
            CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT);
            CREATE TABLE archive_health (singleton_id INT);
            CREATE TEMP VIEW chats AS SELECT jid, name, last_message_time FROM main.chats;
            CREATE TEMP VIEW messages AS SELECT id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename
                FROM main.messages WHERE chat_jid IN (SELECT jid FROM temp.chats);
            CREATE TEMP VIEW message_state AS SELECT chat_jid, message_id, sender_jid, availability FROM main.message_state
                WHERE chat_jid IN (SELECT jid FROM temp.chats) AND availability NOT IN ('provisional_edit', 'provisional_revoked');
            CREATE TEMP VIEW message_events AS SELECT event_id, chat_jid, message_id FROM main.message_events
                WHERE EXISTS (SELECT 1 FROM temp.message_state) AND COALESCE(auth_pending, 0) = 0;
            CREATE TEMP VIEW media_attachments AS SELECT attachment_id, event_id, chat_jid, message_id FROM main.media_attachments;
            CREATE TEMP VIEW identity_aliases AS SELECT alias_id, pn_jid, lid_jid FROM main.identity_aliases;
            CREATE TEMP VIEW identity_names AS SELECT jid, source, name FROM main.identity_names;
            CREATE TEMP VIEW archive_health AS SELECT singleton_id FROM main.archive_health;
            PRAGMA query_only = ON;
            """
        )
        return c

    monkeypatch.setattr(tools.ar, "open_archive", untied_media)
    with pytest.raises(RuntimeError, match="media_attachments"):
        tools.scope_selfcheck()


@pytest.mark.parametrize("bad_version", [0, 1, 2])
def test_blocker5_scope_selfcheck_rejects_legacy_non_v3_db(tmp_path, monkeypatch, bad_version):
    """Blocker 5: startup scope_selfcheck MUST reject v0, v1, and v2 DBs on the live connection."""
    db = tmp_path / f"v{bad_version}.db"
    blk = tmp_path / "blocklist.txt"
    blk.write_text("# empty\n", encoding="utf-8")

    c = sqlite3.connect(db)
    try:
        c.executescript(
            f"""
            PRAGMA user_version = {bad_version};
            CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
            CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                is_from_me BOOLEAN, media_type TEXT, filename TEXT, PRIMARY KEY (id, chat_jid));
            """
        )
        c.commit()
    finally:
        c.close()

    monkeypatch.setattr(tools.wa, "MESSAGES_DB_PATH", str(db))
    monkeypatch.setattr(tools.wa, "BLOCKLIST_PATH", str(blk))
    monkeypatch.setattr(tools.ar, "DEFAULT_DB_PATH", str(db))
    monkeypatch.setattr(tools.ar, "DEFAULT_BLOCKLIST_PATH", str(blk))

    with pytest.raises(RuntimeError, match="schema_version"):
        tools.scope_selfcheck()
    with pytest.raises(RuntimeError, match="schema_version"):
        tools.ar.verify_archive_scope(db_path=str(db), blocklist_path=str(blk), require_v3_schema=True)


def test_v3_auth_pending_and_provisional_never_leak_and_denylist_enforced(tmp_path, make_server, monkeypatch):
    """Blocker 1 & 6: v3 auth_pending=1 events & provisional_* states never leak remotely; lease_token/staged_rel_path denied."""
    db = tmp_path / "v3.db"
    blk = tmp_path / "blocklist.txt"
    blk.write_text("# empty\n", encoding="utf-8")

    c = sqlite3.connect(db)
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

            INSERT INTO chats VALUES ('grp@g.us', 'V3 Remote Group', '2026-01-01T15:00:00Z');
            INSERT INTO message_state VALUES ('grp@g.us', 'm_ok', '15551110000@s.whatsapp.net', 0,
                'available', 1, 0, '', '', 0, 0, 0, NULL, '2026-01-01T12:00:00Z', NULL, NULL, 1, 1,
                'hello v3', '', '{}', 0, NULL, '', '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z');
            INSERT INTO message_state VALUES ('grp@g.us', 'm_pe', '15551110000@s.whatsapp.net', 0,
                'provisional_edit', 0, 0, '', '', 0, 0, 0, NULL, '2026-01-01T14:00:00Z', NULL, NULL, NULL, NULL,
                'PROV_EDIT_LEAK', '', '{}', 0, NULL, '', '2026-01-01T14:00:00Z', '2026-01-01T14:00:00Z');
            INSERT INTO message_state VALUES ('grp@g.us', 'm_pr', '15551110000@s.whatsapp.net', 0,
                'provisional_revoked', 0, 0, '', '', 0, 0, 0, NULL, '2026-01-01T15:00:00Z', NULL, NULL, NULL, NULL,
                '', '', '{}', 0, NULL, '', '2026-01-01T15:00:00Z', '2026-01-01T15:00:00Z');

            INSERT INTO message_events VALUES (1, 'grp@g.us', 'm_ok', 'original', 'live', 'm_ok', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:00:00Z', '2026-01-01T12:00:00Z', 'text', 'hello v3', '{}', 'k1', '', NULL, 0, 0);
            INSERT INTO message_events VALUES (2, 'grp@g.us', 'm_ok', 'edit', 'live', 's2', '15551110000@s.whatsapp.net', 0, '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z', 'text', 'FORGED_PENDING_V3', '{}', 'k2', '', NULL, 0, 1);
            INSERT INTO message_events VALUES (3, 'grp@g.us', 'm_pe', 'edit', 'live', 's3', '15551110000@s.whatsapp.net', 0, '2026-01-01T14:00:00Z', '2026-01-01T14:00:00Z', 'text', 'PROV_EDIT_LEAK', '{}', 'k3', '', NULL, 0, 1);
            INSERT INTO media_attachments VALUES (1, 2, 'grp@g.us', 'm_ok', 0, 'image', 'image/png', 'forged.png', '/d', 'https://cdn', X'01', X'02', X'03', 10, 0, 0, 0, 'aa/forged.png', 10, 'abc', 'image/png', 'ready', 10, 1, NULL, '', 'tok_secret', 'staged_secret', NULL, '', '2026-01-01T12:05:00Z', '2026-01-01T12:05:00Z');
            INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, '2026-01-01T15:00:00Z');
            """
        )
        c.commit()
    finally:
        c.close()

    monkeypatch.setattr(tools.wa, "MESSAGES_DB_PATH", str(db))
    monkeypatch.setattr(tools.wa, "BLOCKLIST_PATH", str(blk))
    monkeypatch.setattr(tools.ar, "DEFAULT_DB_PATH", str(db))
    monkeypatch.setattr(tools.ar, "DEFAULT_BLOCKLIST_PATH", str(blk))

    # Startup self-check passes on v3 DB and exercises synthetic v3 fixture
    tools.scope_selfcheck()
    assert {"lease_token", "staged_rel_path"} <= tools._FORBIDDEN_OUTPUT_KEYS
    assert {"lease_token", "staged_rel_path"} <= tools.wa.FORBIDDEN_SENSITIVE_COLUMNS
    stripped = tools._ser({"ok": 1, "lease_token": "tok", "staged_rel_path": "p/x"}, 100)
    assert stripped == {"ok": 1}

    server = make_server()

    async def go():
        msgs = await call(server, "list_messages", chat_jid="grp@g.us", include_context=False)
        assert "hello v3" in msgs
        assert "FORGED_PENDING_V3" not in msgs
        assert "PROV_EDIT_LEAK" not in msgs
        assert "m_pe" not in msgs and "m_pr" not in msgs

        q_forged = await call(server, "list_messages", query="FORGED_PENDING_V3", include_context=False)
        assert q_forged == "No messages to display."

        revs = await call(server, "get_message_revisions", chat_jid="grp@g.us", message_id="m_ok")
        assert revs["found"] is True and [r["revision_id"] for r in revs["revisions"]] == [1]
        assert (await call(server, "get_message_revisions", chat_jid="grp@g.us", message_id="m_pe"))["found"] is False
        assert (await call(server, "get_message_revisions", chat_jid="grp@g.us", message_id="m_pr"))["found"] is False

        chat = await call(server, "get_chat", chat_jid="grp@g.us")
        assert chat["last_message_time"] == "2026-01-01T12:00:00+00:00"

        # Forged attachment on auth_pending=1 event is invisible to get_media!
        gm = await call(server, "get_media", chat_jid="grp@g.us", message_id="m_ok", output="metadata")
        assert json.loads(gm.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}

    run(go())

    # Negative check: scope_selfcheck rejects v3 views exposing lease_token or missing auth_pending/provisional filters
    def bad_v3_auth(**_kw):
        mc = sqlite3.connect(":memory:")
        mc.executescript(
            """
            PRAGMA user_version = 3;
            CREATE TABLE chats (jid TEXT, name TEXT, last_message_time TEXT);
            CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TEXT, is_from_me INT, media_type TEXT, filename TEXT);
            CREATE TABLE message_state (chat_jid TEXT, message_id TEXT, sender_jid TEXT, availability TEXT, original_event_id INT);
            CREATE TABLE message_events (event_id INT, chat_jid TEXT, message_id TEXT, auth_pending INT);
            CREATE TABLE media_attachments (attachment_id INT, event_id INT, chat_jid TEXT, message_id TEXT, lease_token TEXT, staged_rel_path TEXT, failure_code TEXT);
            CREATE TABLE identity_aliases (alias_id INT, pn_jid TEXT, lid_jid TEXT);
            CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT);
            CREATE TABLE archive_health (singleton_id INT);
            CREATE TEMP VIEW chats AS SELECT jid, name, last_message_time FROM main.chats;
            CREATE TEMP VIEW messages AS SELECT id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename
                FROM main.messages WHERE chat_jid IN (SELECT jid FROM temp.chats);
            CREATE TEMP VIEW message_state AS SELECT chat_jid, message_id, sender_jid, availability FROM main.message_state
                WHERE chat_jid IN (SELECT jid FROM temp.chats) AND availability NOT IN ('provisional_edit', 'provisional_revoked');
            CREATE TEMP VIEW message_events AS SELECT event_id, chat_jid, message_id FROM main.message_events
                WHERE EXISTS (SELECT 1 FROM temp.message_state);
            CREATE TEMP VIEW media_attachments AS SELECT attachment_id, event_id, chat_jid, message_id FROM main.media_attachments
                WHERE event_id IN (SELECT event_id FROM temp.message_events) AND EXISTS (SELECT 1 FROM temp.message_state)
                AND COALESCE(failure_code, '') NOT IN ('blocked', 'forbidden');
            CREATE TEMP VIEW identity_aliases AS SELECT alias_id, pn_jid, lid_jid FROM main.identity_aliases;
            CREATE TEMP VIEW identity_names AS SELECT jid, source, name FROM main.identity_names;
            CREATE TEMP VIEW archive_health AS SELECT singleton_id FROM main.archive_health;
            PRAGMA query_only = ON;
            """
        )
        return mc

    monkeypatch.setattr(tools.ar, "open_archive", bad_v3_auth)
    with pytest.raises(RuntimeError, match="auth_pending"):
        tools.scope_selfcheck()


def test_blocker2_3_and_8_remote_transitive_alias_unicode_and_filename_sanitization(fake, server):
    """Blockers 2, 3, 8: remote MCP tools block multi-hop aliases, Unicode case variants, and strip paths from filenames."""
    db = fake.path / "messages.db"
    blk = fake.path / "blocklist.txt"
    blk.write_text(blk.read_text(encoding="utf-8") + "éva\n", encoding="utf-8")

    c = sqlite3.connect(db)
    try:
        # Multi-hop historical alias chain from BLOCKED_DM (15557776666@s.whatsapp.net) -> BLOCKED_LID -> HOP2_PN -> HOP3_LID
        hop2_pn = "15556665555@s.whatsapp.net"
        hop3_lid = "666555@lid"
        c.execute(
            "INSERT INTO identity_aliases VALUES (10, ?, ?, 'hist', '2025-01-02', '2025-01-02', 0, '')",
            (hop2_pn, fakedb.BLOCKED_LID),
        )
        c.execute(
            "INSERT INTO identity_aliases VALUES (11, ?, ?, 'live', '2025-01-03', '2025-01-03', 1, '')",
            (hop2_pn, hop3_lid),
        )
        c.execute("INSERT INTO chats VALUES (?, 'Hop3 Disguised', '2025-01-01 14:00:00')", (hop3_lid,))
        c.execute("INSERT INTO chats VALUES ('eva_grp@g.us', 'Éva Secret Group', '2025-01-01 14:00:00')")

        # Attachment with path-traversal filenames on a visible chat (GROUP)
        ev1 = int(c.execute("SELECT COALESCE(MAX(event_id), 0) + 1 FROM message_events").fetchone()[0])
        c.execute(
            "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
            "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
            (ev1, fakedb.GROUP, "m_path_fn", "original", "live", fakedb.RELEASED_DM, 0, "2025-01-01 15:00:00", "2025-01-01 15:00:00", "document", "See attached", '{"filename": "/Users/victim/secret/report.pdf"}'),
        )
        c.execute(
            "INSERT INTO message_state (chat_jid, message_id, sender_jid, is_from_me, availability, original_available, "
            "is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me, deleted_for_me_at, "
            "original_timestamp, revoked_timestamp, last_edit_timestamp, current_revision_event_id, original_event_id, "
            "current_content, current_media_type, wrapper_flags, ephemeral_expiration_seconds, expires_at, "
            "unavailable_type, first_observed_at, last_observed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (fakedb.GROUP, "m_path_fn", fakedb.RELEASED_DM, 0, "available", 1, 0, "", "", 0, 0, 0, None,
             "2025-01-01 15:00:00", None, None, ev1, ev1, "See attached", "document", "{}", 0, None, "",
             "2025-01-01 15:00:00", "2025-01-01 15:00:00"),
        )
        c.execute(
            "INSERT INTO media_attachments (event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename, "
            "file_length, is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256, detected_mime, "
            "status, attempts, failure_code, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev1, fakedb.GROUP, "m_path_fn", 0, "document", "application/pdf", "/Users/victim/secret/report.pdf",
             100, 0, 0, 0, "", 0, "", "application/pdf", "pending", 0, "", "2025-01-01 15:00:00", "2025-01-01 15:00:00"),
        )
        c.execute(
            "INSERT INTO media_attachments (event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename, "
            "file_length, is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256, detected_mime, "
            "status, attempts, failure_code, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev1, fakedb.GROUP, "m_path_fn", 1, "image", "image/png", r"C:\secret\..\evil.png",
             100, 0, 0, 0, "", 0, "", "image/png", "pending", 0, "", "2025-01-01 15:00:00", "2025-01-01 15:00:00"),
        )
        c.commit()
    finally:
        c.close()

    async def go():
        # Blocker 2 & 3: Hop3 LID and Unicode Éva group are hidden!
        assert await call(server, "get_chat", chat_jid="666555@lid") is None
        assert await call(server, "get_chat", chat_jid="eva_grp@g.us") is None

        # Blocker 8: filenames sanitized in list_messages, get_last_interaction, get_message_revisions, get_media!
        msgs = await call(server, "list_messages", chat_jid=fakedb.GROUP, limit=5, include_context=False)
        last_int = await call(server, "get_last_interaction", jid=fakedb.RELEASED_DM)
        revs = await call(server, "get_message_revisions", chat_jid=fakedb.GROUP, message_id="m_path_fn")
        gm0 = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_path_fn", index=0, output="metadata")
        gm1 = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_path_fn", index=1, output="metadata")

        combined = msgs + "\n" + last_int + "\n" + json.dumps(revs) + "\n" + gm0.content[0].text + "\n" + gm1.content[0].text
        for bad in ("/Users/victim", "victim/secret", "C:\\secret", "C:\\\\secret", "..\\evil", "..\\\\evil"):
            assert bad not in combined, (bad, combined)
        assert "report.pdf" in msgs and "evil.png" in msgs
        assert "report.pdf" in last_int and "evil.png" in last_int
        assert json.loads(gm0.content[0].text)["filename"] == "report.pdf"
        assert json.loads(gm1.content[0].text)["filename"] == "evil.png"
    run(go())

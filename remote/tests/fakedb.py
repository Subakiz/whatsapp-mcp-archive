"""Fake v3 archive messages.db, released.txt, blocklist.txt, and media dir for tests."""
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

GROUP = "111111111-1@g.us"
GROUP2 = "222222222-2@g.us"
BLOCKED_GROUP = "333333333-3@g.us"         # name matches blocklist substring
RELEASED_DM = "15550001111@s.whatsapp.net"
HIDDEN_DM = "15559998888@s.whatsapp.net"   # unblocked DM (not in released.txt: hidden in routine, visible in archive)
BLOCKED_DM = "15557776666@s.whatsapp.net"  # explicitly in blocklist.txt
BLOCKED_LID = "777666@lid"                 # verified alias of BLOCKED_DM
ALIAS_PN = "15554443333@s.whatsapp.net"
ALIAS_LID = "444333@lid"                   # verified alias of ALIAS_PN
UNRESOLVED_LID = "888222@lid"              # unresolved LID (no PN)
BASE = datetime(2025, 1, 1, 12, 0, 0)


def build(dir_: Path, n_group_msgs=30, long_content=None):
    db = dir_ / "messages.db"
    db.unlink(missing_ok=True)
    media_root = dir_ / "media"
    media_root.mkdir(parents=True, exist_ok=True)

    c = sqlite3.connect(db)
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
            event_kind TEXT, source TEXT, source_stanza_id TEXT DEFAULT '',
            actor_jid TEXT, is_from_me INTEGER,
            event_timestamp TEXT, received_at TEXT, content_type TEXT,
            normalized_text TEXT, payload_json TEXT,
            dedupe_key TEXT DEFAULT '', target_participant TEXT DEFAULT '',
            target_from_me INTEGER, target_from_actor INTEGER DEFAULT 0,
            auth_pending INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE media_attachments (
            attachment_id INTEGER PRIMARY KEY, event_id INTEGER, chat_jid TEXT,
            message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
            original_filename TEXT, direct_path TEXT, url TEXT, media_key BLOB,
            file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER,
            is_view_once INTEGER, is_ptt INTEGER, is_animated INTEGER,
            local_rel_path TEXT, actual_bytes INTEGER, actual_sha256 TEXT,
            detected_mime TEXT, status TEXT, priority INTEGER DEFAULT 10,
            attempts INTEGER, next_retry_at TEXT, lease_owner TEXT,
            lease_token TEXT DEFAULT '', staged_rel_path TEXT DEFAULT '',
            lease_expires_at TEXT, failure_code TEXT, created_at TEXT, updated_at TEXT
        );
        CREATE TABLE identity_aliases (
            alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT, source TEXT,
            observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT
        );
        CREATE TABLE identity_names (
            jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT
        );
        CREATE TABLE archive_health (
            singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
            last_connected_at TEXT, last_disconnected_at TEXT,
            last_offline_sync_at TEXT, last_commit_at TEXT,
            events_ingested_total INTEGER, events_blocked_total INTEGER,
            revokes_captured_total INTEGER, edits_captured_total INTEGER,
            undecryptable_total INTEGER, media_queue_pending INTEGER,
            media_queue_downloading INTEGER, media_ready_total INTEGER,
            media_failed_total INTEGER, media_bytes_stored INTEGER,
            disk_free_bytes INTEGER, storage_pressure INTEGER,
            schema_version INTEGER, updated_at TEXT
        );
        """
    )

    chats = {
        GROUP: "Family Group",
        GROUP2: "Work Group",
        BLOCKED_GROUP: "SECRETCLUB group",
        RELEASED_DM: "Released Rita",
        HIDDEN_DM: "Hidden Hank",
        BLOCKED_DM: "Blocked Boris",
        BLOCKED_LID: "Boris LID",
        ALIAS_LID: "Aliased Alice",
        UNRESOLVED_LID: "Mystery Lid",
    }

    msgs = []
    for i in range(n_group_msgs):
        content = long_content if (long_content and i == n_group_msgs - 1) else f"group message {i} needle"
        msgs.append((f"g{i}", GROUP, "15550001111", content, BASE + timedelta(minutes=i), 0, None))
    # Blocked sender speaking inside an unblocked group (must be hidden everywhere!)
    msgs.append(("g_blk", GROUP, BLOCKED_DM, "BLOCKEDSENDER inside group", BASE + timedelta(minutes=n_group_msgs + 5), 0, None))
    msgs += [(f"w{i}", GROUP2, "15550002222", f"work {i}", BASE + timedelta(minutes=i), 0, None) for i in range(3)]
    msgs += [("b0", BLOCKED_GROUP, "15550003333", "BLOCKEDSECRET message", BASE, 0, None)]
    msgs += [
        (f"r{i}", RELEASED_DM, "15550001111", f"released dm {i}", BASE + timedelta(minutes=i), i % 2, None)
        for i in range(3)
    ]
    msgs += [
        ("h0", HIDDEN_DM, "15559998888", "HIDDENSECRET dm", BASE, 0, None),
        ("h1", HIDDEN_DM, "15559998888", "HIDDENSECRET dm two", BASE + timedelta(minutes=1), 0, None),
    ]
    msgs += [
        ("bdm0", BLOCKED_DM, BLOCKED_DM, "BLOCKEDDMSECRET text", BASE + timedelta(minutes=2), 0, None),
        ("blid0", BLOCKED_LID, BLOCKED_LID, "BLOCKEDLIDSECRET text", BASE + timedelta(minutes=3), 0, None),
        ("al0", ALIAS_LID, ALIAS_LID, "hello via lid", BASE + timedelta(minutes=4), 0, None),
        ("ul0", UNRESOLVED_LID, UNRESOLVED_LID, "unresolved lid hi", BASE + timedelta(minutes=5), 0, None),
    ]

    last = {}
    for m in msgs:
        last[m[1]] = max(last.get(m[1], m[4]), m[4])
    for jid, name in chats.items():
        c.execute("INSERT INTO chats VALUES (?,?,?)", (jid, name, last[jid].isoformat(" ")))

    ev_id = 0
    for mid, cjid, sender, content, ts, is_from_me, mtype in msgs:
        ts_str = ts.isoformat(" ")
        c.execute(
            "INSERT INTO messages VALUES (?,?,?,?,?,?,?, '', '', NULL, NULL, NULL, 0)",
            (mid, cjid, sender, content, ts_str, is_from_me, mtype),
        )
        ev_id += 1
        c.execute(
            "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
            "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
            (ev_id, cjid, mid, "original", "live", sender, is_from_me, ts_str, ts_str, "text", content, "{}"),
        )
        c.execute(
            "INSERT INTO message_state (chat_jid, message_id, sender_jid, is_from_me, availability, original_available, "
            "is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me, deleted_for_me_at, "
            "original_timestamp, revoked_timestamp, last_edit_timestamp, current_revision_event_id, original_event_id, "
            "current_content, current_media_type, wrapper_flags, ephemeral_expiration_seconds, expires_at, "
            "unavailable_type, first_observed_at, last_observed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                cjid, mid, sender, is_from_me, "available", 1, 0, "", "", 0, 0, 0, None,
                ts_str, None, None, ev_id, ev_id, content, mtype or "", "{}", 0, None, "", ts_str, ts_str,
            ),
        )

    # Add an edited message in GROUP2 (w_ed) with preserved pre-edit original in main.messages (Go v3 bridge behavior)
    ts_ed0 = (BASE + timedelta(minutes=10)).isoformat(" ")
    ts_ed1 = (BASE + timedelta(minutes=11)).isoformat(" ")
    ev_id += 1
    ev_orig = ev_id
    ev_id += 1
    ev_edit = ev_id
    c.execute(
        "INSERT INTO messages VALUES (?,?,?,?,?,?,?, '', '', NULL, NULL, NULL, 0)",
        ("w_ed", GROUP2, "15550002222", "original pre-edit draft", ts_ed0, 0, None),
    )
    c.execute(
        "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
        (ev_orig, GROUP2, "w_ed", "original", "live", "15550002222", 0, ts_ed0, ts_ed0, "text", "original pre-edit draft", "{}"),
    )
    c.execute(
        "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
        (ev_edit, GROUP2, "w_ed", "edit", "live", "15550002222", 0, ts_ed1, ts_ed1, "text", "final edited text", "{}"),
    )
    c.execute(
        "INSERT INTO message_state (chat_jid, message_id, sender_jid, is_from_me, availability, original_available, "
        "is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me, deleted_for_me_at, "
        "original_timestamp, revoked_timestamp, last_edit_timestamp, current_revision_event_id, original_event_id, "
        "current_content, current_media_type, wrapper_flags, ephemeral_expiration_seconds, expires_at, "
        "unavailable_type, first_observed_at, last_observed_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            GROUP2, "w_ed", "15550002222", 0, "available", 1, 0, "", "", 1, 1, 0, None,
            ts_ed0, None, ts_ed1, ev_edit, ev_orig, "final edited text", "", "{}", 0, None, "", ts_ed0, ts_ed1,
        ),
    )

    # Add a revoked message in HIDDEN_DM (h_rev) with preserved original
    ts_rev0 = (BASE + timedelta(minutes=12)).isoformat(" ")
    ts_rev1 = (BASE + timedelta(minutes=13)).isoformat(" ")
    ev_id += 1
    ev_r0 = ev_id
    ev_id += 1
    ev_r1 = ev_id
    c.execute(
        "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
        (ev_r0, HIDDEN_DM, "h_rev", "original", "live", HIDDEN_DM, 0, ts_rev0, ts_rev0, "text", "revoked original preserved", "{}"),
    )
    c.execute(
        "INSERT INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
        (ev_r1, HIDDEN_DM, "h_rev", "revoke", "live", HIDDEN_DM, 0, ts_rev1, ts_rev1, "revoke", "", json.dumps({"kind": "sender_revoke"})),
    )
    c.execute(
        "INSERT INTO message_state (chat_jid, message_id, sender_jid, is_from_me, availability, original_available, "
        "is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me, deleted_for_me_at, "
        "original_timestamp, revoked_timestamp, last_edit_timestamp, current_revision_event_id, original_event_id, "
        "current_content, current_media_type, wrapper_flags, ephemeral_expiration_seconds, expires_at, "
        "unavailable_type, first_observed_at, last_observed_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            HIDDEN_DM, "h_rev", HIDDEN_DM, 0, "revoked", 1, 1, HIDDEN_DM, "sender_revoke", 0, 0, 0, None,
            ts_rev0, ts_rev1, None, ev_r0, ev_r0, "revoked original preserved", "", "{}", 0, None, "", ts_rev0, ts_rev1,
        ),
    )

    # Verified aliases & identity names
    c.execute(
        "INSERT INTO identity_aliases VALUES (1, ?, ?, 'store', ?, ?, 1, '')",
        (BLOCKED_DM, BLOCKED_LID, BASE.isoformat(" "), BASE.isoformat(" ")),
    )
    c.execute(
        "INSERT INTO identity_aliases VALUES (2, ?, ?, 'store', ?, ?, 1, '')",
        (ALIAS_PN, ALIAS_LID, BASE.isoformat(" "), BASE.isoformat(" ")),
    )
    c.execute("INSERT INTO identity_names VALUES (?, 'contacts', 'Aliased Alice', 100, ?)", (ALIAS_PN, BASE.isoformat(" ")))
    c.execute("INSERT INTO identity_names VALUES (?, 'contacts', 'Blocked Boris', 100, ?)", (BLOCKED_DM, BASE.isoformat(" ")))

    # Archive health row
    c.execute(
        "INSERT INTO archive_health VALUES (1, 'connected', ?, NULL, ?, ?, 50, 3, 1, 1, 0, 0, 0, 0, 0, 0, 1000000000, 0, 3, ?)",
        (BASE.isoformat(" "), BASE.isoformat(" "), BASE.isoformat(" "), BASE.isoformat(" ")),
    )

    c.commit()
    c.close()

    rel = dir_ / "released.txt"
    rel.write_text("# released 1:1 chats\n" + RELEASED_DM.split("@")[0] + "\n")
    blk = dir_ / "blocklist.txt"
    blk.write_text("secretclub\n15557776666\n")
    return db, rel, blk

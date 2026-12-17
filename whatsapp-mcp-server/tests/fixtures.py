from __future__ import annotations

import http.server
import json
import os
import socketserver
import sqlite3
import struct
import threading
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

GROUP_JID = "111111111-1@g.us"
GROUP2_JID = "222222222-2@g.us"
BLOCKED_GROUP_JID = "333333333-3@g.us"
RELEASED_DM_JID = "15550001111@s.whatsapp.net"
UNRELEASED_DM_JID = "15550002222@s.whatsapp.net"
LID_DM_JID = "90000111222@lid"
LID_ALIAS_PN_JID = "15550003333@s.whatsapp.net"
UNRESOLVED_LID_JID = "8888777666@lid"
BLOCKED_PN_JID = "15559990000@s.whatsapp.net"
BLOCKED_ALIAS_LID_JID = "7777666555@lid"
WILDCARD_SAFE_JID = "100xx_ok@s.whatsapp.net"
WILDCARD_BLOCKED_JID = "100%_secret@s.whatsapp.net"


def make_minimal_png(width: int = 1, height: int = 1) -> bytes:
    """Create a valid minimal 1x1 RGB PNG image using stdlib only."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        c = ctype + data
        return struct.pack("!I", len(data)) + c + struct.pack("!I", zlib.crc32(c) & 0xFFFFFFFF)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanline = b"\x00\xff\x00\x00"  # filter=0, 1 red pixel
    idat = zlib.compress(raw_scanline)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def make_minimal_jpeg() -> bytes:
    """Create minimal JPEG bytes with valid SOI/APP0/EOI markers."""
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"


def build_legacy_fixture(tmp_dir: Path) -> Tuple[Path, Path, Path]:
    """Build a pre-migration legacy DB with only 3-col chats and 7-col messages."""
    db_path = tmp_dir / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP)")
    conn.execute(
        "CREATE TABLE messages ("
        "id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP, "
        "is_from_me BOOLEAN, media_type TEXT, PRIMARY KEY (id, chat_jid))"
    )
    conn.execute("INSERT INTO chats VALUES (?, ?, ?)", (GROUP_JID, "Family Group", "2025-01-01 12:05:00"))
    conn.execute("INSERT INTO chats VALUES (?, ?, ?)", (RELEASED_DM_JID, "Released Rita", "2025-01-01 12:02:00"))
    conn.execute("INSERT INTO chats VALUES (?, ?, ?)", (UNRELEASED_DM_JID, "Private Bob", "2025-01-01 12:03:00"))
    conn.execute("INSERT INTO chats VALUES (?, ?, ?)", (BLOCKED_GROUP_JID, "SecretClub Group", "2025-01-01 12:04:00"))

    msgs = [
        ("m1", GROUP_JID, "15550001111", "Hello family", "2025-01-01 12:00:00", 0, None),
        ("m2", GROUP_JID, "15559990000", "BLOCKED_SENDER_TEXT", "2025-01-01 12:05:00", 0, None),
        ("dup1", GROUP_JID, "15550001111", "Shared id in group", "2025-01-01 12:01:00", 0, None),
        ("dup1", RELEASED_DM_JID, "15550001111", "Shared id in released dm", "2025-01-01 12:02:00", 0, None),
        ("u1", UNRELEASED_DM_JID, "15550002222", "UNRELEASED_DM_SECRET", "2025-01-01 12:03:00", 0, None),
        ("b1", BLOCKED_GROUP_JID, "15550001111", "BLOCKED_GROUP_SECRET", "2025-01-01 12:04:00", 0, None),
    ]
    conn.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?,?)", msgs)
    conn.commit()
    conn.close()

    rel_path = tmp_dir / "released.txt"
    rel_path.write_text("# released\n15550001111\n", encoding="utf-8")
    blk_path = tmp_dir / "blocklist.txt"
    blk_path.write_text("# blocklist\nsecretclub\n15559990000\n", encoding="utf-8")
    return db_path, rel_path, blk_path


def build_v1_archive_fixture(tmp_dir: Path) -> Tuple[Path, Path, Path, Path]:
    """Build a full Go bridge v1 archive DB fixture + media dir + policy files."""
    db_path = tmp_dir / "messages.db"
    media_root = tmp_dir / "media"
    media_root.mkdir(parents=True, exist_ok=True)

    # Create sample ready media files
    png_rel = "aa/bb/sample_photo.png"
    png_abs = media_root / png_rel
    png_abs.parent.mkdir(parents=True, exist_ok=True)
    png_bytes = make_minimal_png()
    png_abs.write_bytes(png_bytes)

    jpg_rel = "aa/cc/sample_photo.jpg"
    jpg_abs = media_root / jpg_rel
    jpg_abs.parent.mkdir(parents=True, exist_ok=True)
    jpg_bytes = make_minimal_jpeg()
    jpg_abs.write_bytes(jpg_bytes)

    pdf_rel = "aa/dd/sample_doc.pdf"
    pdf_abs = media_root / pdf_rel
    pdf_abs.parent.mkdir(parents=True, exist_ok=True)
    pdf_bytes = b"%PDF-1.4\n%synthetic\n%%EOF\n"
    pdf_abs.write_bytes(pdf_bytes)

    big_rel = "aa/ee/oversized.png"
    big_abs = media_root / big_rel
    big_abs.parent.mkdir(parents=True, exist_ok=True)
    big_bytes = png_bytes + (b"\x00" * (4 * 1024 * 1024 + 1024))
    big_abs.write_bytes(big_bytes)

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.executescript(
        """
        CREATE TABLE chats (
            jid TEXT PRIMARY KEY,
            name TEXT,
            last_message_time TIMESTAMP
        );
        CREATE TABLE messages (
            id TEXT,
            chat_jid TEXT,
            sender TEXT,
            content TEXT,
            timestamp TIMESTAMP,
            is_from_me BOOLEAN,
            media_type TEXT,
            filename TEXT,
            url TEXT,
            media_key BLOB,
            file_sha256 BLOB,
            file_enc_sha256 BLOB,
            file_length INTEGER,
            PRIMARY KEY (id, chat_jid),
            FOREIGN KEY (chat_jid) REFERENCES chats(jid)
        );
        CREATE TABLE message_state (
            chat_jid TEXT NOT NULL,
            message_id TEXT NOT NULL,
            sender_jid TEXT NOT NULL DEFAULT '',
            is_from_me BOOLEAN NOT NULL DEFAULT 0,
            availability TEXT NOT NULL DEFAULT 'available',
            original_available BOOLEAN NOT NULL DEFAULT 1,
            is_revoked BOOLEAN NOT NULL DEFAULT 0,
            revoked_by TEXT NOT NULL DEFAULT '',
            revoked_kind TEXT NOT NULL DEFAULT '',
            is_edited BOOLEAN NOT NULL DEFAULT 0,
            edit_count INTEGER NOT NULL DEFAULT 0,
            deleted_for_me BOOLEAN NOT NULL DEFAULT 0,
            deleted_for_me_at TIMESTAMP,
            original_timestamp TIMESTAMP,
            revoked_timestamp TIMESTAMP,
            last_edit_timestamp TIMESTAMP,
            current_revision_event_id INTEGER,
            original_event_id INTEGER,
            current_content TEXT NOT NULL DEFAULT '',
            current_media_type TEXT NOT NULL DEFAULT '',
            wrapper_flags TEXT NOT NULL DEFAULT '{}',
            ephemeral_expiration_seconds INTEGER NOT NULL DEFAULT 0,
            expires_at TIMESTAMP,
            unavailable_type TEXT NOT NULL DEFAULT '',
            first_observed_at TIMESTAMP NOT NULL,
            last_observed_at TIMESTAMP NOT NULL,
            PRIMARY KEY (chat_jid, message_id),
            FOREIGN KEY (chat_jid) REFERENCES chats(jid)
        );
        CREATE TABLE message_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_jid TEXT NOT NULL,
            message_id TEXT NOT NULL,
            event_kind TEXT NOT NULL,
            source TEXT NOT NULL,
            source_stanza_id TEXT NOT NULL DEFAULT '',
            actor_jid TEXT NOT NULL DEFAULT '',
            is_from_me BOOLEAN NOT NULL DEFAULT 0,
            event_timestamp TIMESTAMP,
            received_at TIMESTAMP NOT NULL,
            content_type TEXT NOT NULL DEFAULT '',
            normalized_text TEXT NOT NULL DEFAULT '',
            payload_json TEXT NOT NULL DEFAULT '{}',
            dedupe_key TEXT NOT NULL UNIQUE,
            target_participant TEXT NOT NULL DEFAULT '',
            target_from_me BOOLEAN,
            target_from_actor BOOLEAN NOT NULL DEFAULT 0,
            auth_pending BOOLEAN NOT NULL DEFAULT 0,
            FOREIGN KEY (chat_jid, message_id) REFERENCES message_state(chat_jid, message_id)
        );
        CREATE TABLE media_attachments (
            attachment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER NOT NULL,
            chat_jid TEXT NOT NULL,
            message_id TEXT NOT NULL,
            ordinal INTEGER NOT NULL DEFAULT 0,
            media_kind TEXT NOT NULL,
            mime_type TEXT NOT NULL DEFAULT '',
            original_filename TEXT NOT NULL DEFAULT '',
            direct_path TEXT NOT NULL DEFAULT '',
            url TEXT NOT NULL DEFAULT '',
            media_key BLOB,
            file_sha256 BLOB,
            file_enc_sha256 BLOB,
            file_length INTEGER NOT NULL DEFAULT 0,
            is_view_once BOOLEAN NOT NULL DEFAULT 0,
            is_ptt BOOLEAN NOT NULL DEFAULT 0,
            is_animated BOOLEAN NOT NULL DEFAULT 0,
            local_rel_path TEXT NOT NULL DEFAULT '',
            actual_bytes INTEGER NOT NULL DEFAULT 0,
            actual_sha256 TEXT NOT NULL DEFAULT '',
            detected_mime TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            priority INTEGER NOT NULL DEFAULT 10,
            attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at TIMESTAMP,
            lease_owner TEXT NOT NULL DEFAULT '',
            lease_token TEXT NOT NULL DEFAULT '',
            staged_rel_path TEXT NOT NULL DEFAULT '',
            lease_expires_at TIMESTAMP,
            failure_code TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMP NOT NULL,
            updated_at TIMESTAMP NOT NULL,
            UNIQUE (event_id, ordinal),
            FOREIGN KEY (event_id) REFERENCES message_events(event_id)
        );
        CREATE TABLE identity_aliases (
            alias_id INTEGER PRIMARY KEY AUTOINCREMENT,
            pn_jid TEXT NOT NULL,
            lid_jid TEXT NOT NULL,
            source TEXT NOT NULL,
            observed_at TIMESTAMP NOT NULL,
            updated_at TIMESTAMP NOT NULL,
            is_active BOOLEAN NOT NULL DEFAULT 1,
            conflict_state TEXT NOT NULL DEFAULT 'none'
        );
        CREATE TABLE identity_names (
            jid TEXT NOT NULL,
            source TEXT NOT NULL,
            name TEXT NOT NULL,
            confidence INTEGER NOT NULL,
            updated_at TIMESTAMP NOT NULL,
            PRIMARY KEY (jid, source)
        );
        CREATE TABLE archive_health (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            connection_state TEXT NOT NULL DEFAULT 'disconnected',
            last_connected_at TIMESTAMP,
            last_disconnected_at TIMESTAMP,
            last_offline_sync_at TIMESTAMP,
            last_commit_at TIMESTAMP,
            events_ingested_total INTEGER NOT NULL DEFAULT 0,
            events_blocked_total INTEGER NOT NULL DEFAULT 0,
            revokes_captured_total INTEGER NOT NULL DEFAULT 0,
            edits_captured_total INTEGER NOT NULL DEFAULT 0,
            undecryptable_total INTEGER NOT NULL DEFAULT 0,
            media_queue_pending INTEGER NOT NULL DEFAULT 0,
            media_queue_downloading INTEGER NOT NULL DEFAULT 0,
            media_ready_total INTEGER NOT NULL DEFAULT 0,
            media_failed_total INTEGER NOT NULL DEFAULT 0,
            media_bytes_stored INTEGER NOT NULL DEFAULT 0,
            disk_free_bytes INTEGER NOT NULL DEFAULT 0,
            storage_pressure BOOLEAN NOT NULL DEFAULT 0,
            schema_version INTEGER NOT NULL DEFAULT 3,
            updated_at TIMESTAMP NOT NULL
        );
        PRAGMA user_version = 3;
        """
    )

    # Chats
    chats = [
        (GROUP_JID, "Family Group", "2026-01-01T12:20:00Z"),
        (GROUP2_JID, "Study Group", "2026-01-01T12:05:00Z"),
        (BLOCKED_GROUP_JID, "SecretClub Chat", "2026-01-01T12:10:00Z"),
        (RELEASED_DM_JID, "Released Rita", "2026-01-01T12:04:00Z"),
        (UNRELEASED_DM_JID, "Private Bob", "2026-01-01T12:15:00Z"),
        (LID_DM_JID, "Charlie LID", "2026-01-01T12:12:00Z"),
        (UNRESOLVED_LID_JID, "Mystery LID", "2026-01-01T12:06:00Z"),
        (BLOCKED_PN_JID, "Blocked Person", "2026-01-01T12:07:00Z"),
        (BLOCKED_ALIAS_LID_JID, "Alias Display", "2026-01-01T12:08:00Z"),
        (WILDCARD_SAFE_JID, "Wildcard Safe", "2026-01-01T12:01:00Z"),
        (WILDCARD_BLOCKED_JID, "Wildcard Blocked", "2026-01-01T12:02:00Z"),
    ]
    conn.executemany("INSERT INTO chats VALUES (?,?,?)", chats)

    # Aliases & names
    aliases = [
        (LID_ALIAS_PN_JID, LID_DM_JID, "history_mapping", "2026-01-01T10:00:00Z", "2026-01-01T10:00:00Z", 1, "none"),
        (BLOCKED_PN_JID, BLOCKED_ALIAS_LID_JID, "sender_alt", "2026-01-01T10:00:00Z", "2026-01-01T10:00:00Z", 1, "none"),
    ]
    conn.executemany(
        "INSERT INTO identity_aliases (pn_jid, lid_jid, source, observed_at, updated_at, is_active, conflict_state) "
        "VALUES (?,?,?,?,?,?,?)",
        aliases,
    )
    names = [
        (LID_ALIAS_PN_JID, "contact_full", "Charlie Verified", 100, "2026-01-01T10:00:00Z"),
        (LID_DM_JID, "push_name", "Chaz", 40, "2026-01-01T10:00:00Z"),
        (UNRESOLVED_LID_JID, "push_name", "Mystery User", 40, "2026-01-01T10:00:00Z"),
        (UNRELEASED_DM_JID, "contact_full", "Bob Private", 100, "2026-01-01T10:00:00Z"),
        (BLOCKED_PN_JID, "contact_full", "Blocked Alias Target", 100, "2026-01-01T10:00:00Z"),
    ]
    conn.executemany("INSERT INTO identity_names VALUES (?,?,?,?,?)", names)

    def add_msg(
        chat_jid: str,
        msg_id: str,
        sender: str,
        content: str,
        ts: str,
        *,
        is_from_me: int = 0,
        media_type: str = "",
        filename: str = "",
        availability: str = "available",
        orig_avail: int = 1,
        is_revoked: int = 0,
        revoked_ts: Optional[str] = None,
        is_edited: int = 0,
        edit_count: int = 0,
        deleted_for_me: int = 0,
        wrapper_flags: str = "{}",
        ephem_sec: int = 0,
        expires_at: Optional[str] = None,
        add_legacy: bool = True,
    ) -> int:
        if add_legacy:
            conn.execute(
                "INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    msg_id,
                    chat_jid,
                    sender,
                    content,
                    ts,
                    is_from_me,
                    media_type or None,
                    filename or None,
                    "https://mmg.whatsapp.net/secret-url",
                    b"K" * 32,
                    b"S" * 32,
                    b"E" * 32,
                    1234,
                ),
            )
        conn.execute(
            """
            INSERT INTO message_state (
                chat_jid, message_id, sender_jid, is_from_me,
                availability, original_available, is_revoked, revoked_by, revoked_kind,
                is_edited, edit_count, deleted_for_me,
                original_timestamp, revoked_timestamp, last_edit_timestamp,
                current_content, current_media_type, wrapper_flags,
                ephemeral_expiration_seconds, expires_at, unavailable_type,
                first_observed_at, last_observed_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                chat_jid,
                msg_id,
                sender,
                is_from_me,
                availability,
                orig_avail,
                is_revoked,
                sender if is_revoked else "",
                "sender_revoke" if is_revoked else "",
                is_edited,
                edit_count,
                deleted_for_me,
                ts if orig_avail else None,
                revoked_ts,
                ts if is_edited else None,
                content,
                media_type,
                wrapper_flags,
                ephem_sec,
                expires_at,
                "",
                ts,
                ts,
            ),
        )
        cur = conn.execute(
            """
            INSERT INTO message_events (
                chat_jid, message_id, event_kind, source, source_stanza_id,
                actor_jid, is_from_me, event_timestamp, received_at,
                content_type, normalized_text, payload_json, dedupe_key
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                chat_jid,
                msg_id,
                "original" if orig_avail else "revoke",
                "live",
                msg_id,
                sender,
                is_from_me,
                ts,
                ts,
                media_type or "text",
                content,
                "{}",
                f"ev|{chat_jid}|{msg_id}|init",
            ),
        )
        ev_id = int(cur.lastrowid)
        conn.execute(
            "UPDATE message_state SET current_revision_event_id = ? WHERE chat_jid = ? AND message_id = ?",
            (ev_id, chat_jid, msg_id),
        )
        return ev_id

    # 1. Normal group message
    add_msg(GROUP_JID, "g1", RELEASED_DM_JID, "Normal group hello", "2026-01-01T12:00:00Z")
    # 2. Edited + then revoked message in group (with 3 revisions: orig -> edit1 -> edit2 -> revoke)
    ev_orig = add_msg(
        GROUP_JID,
        "g_ed_rev",
        RELEASED_DM_JID,
        "Original secret draft",
        "2026-01-01T12:01:00Z",
        is_edited=1,
        edit_count=2,
        is_revoked=1,
        revoked_ts="2026-01-01T12:05:00Z",
    )
    conn.execute(
        "INSERT INTO message_events (chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, dedupe_key) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            GROUP_JID,
            "g_ed_rev",
            "edit",
            "live",
            RELEASED_DM_JID,
            0,
            "2026-01-01T12:02:00Z",
            "2026-01-01T12:02:00Z",
            "text",
            "First edit text",
            "{}",
            "ev|g_ed_rev|edit1",
        ),
    )
    ev_ed2 = conn.execute(
        "INSERT INTO message_events (chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, dedupe_key) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            GROUP_JID,
            "g_ed_rev",
            "edit",
            "live",
            RELEASED_DM_JID,
            0,
            "2026-01-01T12:03:00Z",
            "2026-01-01T12:03:00Z",
            "text",
            "Second final edit text",
            "{}",
            "ev|g_ed_rev|edit2",
        ),
    ).lastrowid
    conn.execute(
        "INSERT INTO message_events (chat_jid, message_id, event_kind, source, actor_jid, is_from_me, "
        "event_timestamp, received_at, content_type, normalized_text, payload_json, dedupe_key) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            GROUP_JID,
            "g_ed_rev",
            "revoke",
            "live",
            RELEASED_DM_JID,
            0,
            "2026-01-01T12:05:00Z",
            "2026-01-01T12:05:00Z",
            "protocol",
            "",
            '{"revoked_kind":"sender_revoke"}',
            "ev|g_ed_rev|revoke",
        ),
    )
    conn.execute(
        "UPDATE message_state SET current_revision_event_id = ?, current_content = ? "
        "WHERE chat_jid = ? AND message_id = ?",
        (ev_ed2, "Second final edit text", GROUP_JID, "g_ed_rev"),
    )

    # 3. Revoked tombstone (original unavailable)
    add_msg(
        GROUP_JID,
        "g_tomb",
        RELEASED_DM_JID,
        "",
        "2026-01-01T12:06:00Z",
        availability="revoked_tombstone",
        orig_avail=0,
        is_revoked=1,
        revoked_ts="2026-01-01T12:06:00Z",
        add_legacy=False,
    )

    # 4. Expired ephemeral message in group (should be hidden in restricted, visible in archive!)
    add_msg(
        GROUP_JID,
        "g_exp",
        RELEASED_DM_JID,
        "EXPIRED_EPHEMERAL_SECRET",
        "2026-01-01T12:18:00Z",
        wrapper_flags='{"is_ephemeral":true}',
        ephem_sec=60,
        expires_at="2020-01-01T00:00:00Z",
    )

    # 5. Blocked-alias sender posting inside visible group! (MUST be hidden everywhere!)
    ev_blk_grp = add_msg(
        GROUP_JID,
        "g_blocked_alias",
        BLOCKED_ALIAS_LID_JID,
        "BLOCKED_ALIAS_IN_GROUP_LEAK",
        "2026-01-01T12:20:00Z",
    )
    # Attachment on blocked-alias message (MUST be hidden / indistinguishable from missing!)
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_blk_grp,
            GROUP_JID,
            "g_blocked_alias",
            0,
            "image",
            "image/png",
            "blocked.png",
            "/v/secret",
            "https://mmg.whatsapp.net/blocked",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(png_bytes),
            0,
            0,
            0,
            png_rel,
            len(png_bytes),
            "deadbeef",
            "image/png",
            "ready",
            10,
            1,
            "",
            "2026-01-01T12:20:00Z",
            "2026-01-01T12:20:00Z",
        ),
    )

    # 6. Shared message_id across two visible chats (composite key disambiguation)
    add_msg(GROUP_JID, "dup_id", RELEASED_DM_JID, "Dup in family group", "2026-01-01T12:04:00Z")
    add_msg(GROUP2_JID, "dup_id", RELEASED_DM_JID, "Dup in study group", "2026-01-01T12:05:00Z")

    # 7. Unreleased DM with view-once ready PNG, JPEG, PDF, oversized PNG, pending_historical
    ev_png = add_msg(
        UNRELEASED_DM_JID,
        "dm_png",
        UNRELEASED_DM_JID,
        "View once photo caption",
        "2026-01-01T12:10:00Z",
        media_type="image",
        filename="photo.jpg",
        wrapper_flags='{"is_view_once":true}',
    )
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_png,
            UNRELEASED_DM_JID,
            "dm_png",
            0,
            "image",
            "image/png",
            "photo.png",
            "/v/secret-dp",
            "https://mmg.whatsapp.net/secret-url",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(png_bytes),
            1,
            0,
            0,
            png_rel,
            len(png_bytes),
            "abc123",
            "image/png",
            "ready",
            30,
            1,
            "",
            "2026-01-01T12:10:00Z",
            "2026-01-01T12:10:00Z",
        ),
    )

    ev_jpg = add_msg(
        UNRELEASED_DM_JID,
        "dm_jpg",
        UNRELEASED_DM_JID,
        "JPEG photo",
        "2026-01-01T12:11:00Z",
        media_type="image",
        filename="pic.jpg",
    )
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_jpg,
            UNRELEASED_DM_JID,
            "dm_jpg",
            0,
            "image",
            "image/jpeg",
            "pic.jpg",
            "/v/jpg",
            "https://mmg.whatsapp.net/jpg",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(jpg_bytes),
            0,
            0,
            0,
            jpg_rel,
            len(jpg_bytes),
            "def456",
            "image/jpeg",
            "ready",
            10,
            1,
            "",
            "2026-01-01T12:11:00Z",
            "2026-01-01T12:11:00Z",
        ),
    )

    ev_pdf = add_msg(
        UNRELEASED_DM_JID,
        "dm_pdf",
        UNRELEASED_DM_JID,
        "Attached PDF",
        "2026-01-01T12:12:00Z",
        media_type="document",
        filename="report.pdf",
    )
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_pdf,
            UNRELEASED_DM_JID,
            "dm_pdf",
            0,
            "document",
            "application/pdf",
            "report.pdf",
            "/v/pdf",
            "https://mmg.whatsapp.net/pdf",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(pdf_bytes),
            0,
            0,
            0,
            pdf_rel,
            len(pdf_bytes),
            "fed789",
            "application/pdf",
            "ready",
            10,
            1,
            "",
            "2026-01-01T12:12:00Z",
            "2026-01-01T12:12:00Z",
        ),
    )

    ev_big = add_msg(
        UNRELEASED_DM_JID,
        "dm_big",
        UNRELEASED_DM_JID,
        "Huge PNG",
        "2026-01-01T12:13:00Z",
        media_type="image",
        filename="huge.png",
    )
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_big,
            UNRELEASED_DM_JID,
            "dm_big",
            0,
            "image",
            "image/png",
            "huge.png",
            "/v/big",
            "https://mmg.whatsapp.net/big",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(big_bytes),
            0,
            0,
            0,
            big_rel,
            len(big_bytes),
            "big123",
            "image/png",
            "ready",
            10,
            1,
            "",
            "2026-01-01T12:13:00Z",
            "2026-01-01T12:13:00Z",
        ),
    )

    ev_hist = add_msg(
        UNRELEASED_DM_JID,
        "dm_hist",
        UNRELEASED_DM_JID,
        "Historical photo",
        "2026-01-01T12:14:00Z",
        media_type="image",
        filename="old.png",
    )
    conn.execute(
        """
        INSERT INTO media_attachments (
            event_id, chat_jid, message_id, ordinal, media_kind, mime_type, original_filename,
            direct_path, url, media_key, file_sha256, file_enc_sha256, file_length,
            is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256,
            detected_mime, status, priority, attempts, failure_code, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """,
        (
            ev_hist,
            UNRELEASED_DM_JID,
            "dm_hist",
            0,
            "image",
            "image/png",
            "old.png",
            "/v/hist",
            "https://mmg.whatsapp.net/hist",
            b"K" * 32,
            b"S" * 32,
            b"E" * 32,
            len(png_bytes),
            0,
            0,
            0,
            "",
            0,
            "",
            "",
            "pending_historical",
            10,
            0,
            "",
            "2026-01-01T12:14:00Z",
            "2026-01-01T12:14:00Z",
        ),
    )

    # 8. LID DM (verified alias to LID_ALIAS_PN_JID) & unresolved LID DM
    add_msg(LID_DM_JID, "lid1", LID_DM_JID, "Hello from Charlie LID", "2026-01-01T12:12:00Z")
    add_msg(UNRESOLVED_LID_JID, "ulid1", UNRESOLVED_LID_JID, "Hello from mystery LID", "2026-01-01T12:06:00Z")

    # 9. Released DM
    add_msg(RELEASED_DM_JID, "r1", RELEASED_DM_JID, "Hello released Rita", "2026-01-01T12:04:00Z")

    # 10. Blocked chats & wildcard test chats
    add_msg(BLOCKED_GROUP_JID, "bg1", RELEASED_DM_JID, "BLOCKED_GROUP_SECRET", "2026-01-01T12:10:00Z")
    add_msg(BLOCKED_PN_JID, "bp1", BLOCKED_PN_JID, "BLOCKED_PN_SECRET", "2026-01-01T12:07:00Z")
    add_msg(BLOCKED_ALIAS_LID_JID, "bal1", BLOCKED_ALIAS_LID_JID, "BLOCKED_ALIAS_DM_SECRET", "2026-01-01T12:08:00Z")
    add_msg(WILDCARD_SAFE_JID, "ws1", WILDCARD_SAFE_JID, "Wildcard safe msg", "2026-01-01T12:01:00Z")
    add_msg(WILDCARD_BLOCKED_JID, "wb1", WILDCARD_BLOCKED_JID, "WILDCARD_BLOCKED_SECRET", "2026-01-01T12:02:00Z")

    # Archive health singleton
    conn.execute(
        """
        INSERT INTO archive_health (
            singleton_id, connection_state, last_connected_at, last_commit_at,
            events_ingested_total, events_blocked_total,
            revokes_captured_total, edits_captured_total, undecryptable_total,
            media_queue_pending, media_queue_downloading,
            media_ready_total, media_failed_total,
            media_bytes_stored, disk_free_bytes, storage_pressure,
            schema_version, updated_at
        ) VALUES (1, 'connected', '2026-01-01T11:00:00Z', '2026-01-01T12:20:00Z',
                  20, 4, 2, 2, 0, 1, 0, 4, 0, 1048576, 50000000000, 0, 3, '2026-01-01T12:20:00Z')
        """
    )

    conn.commit()
    conn.close()

    rel_path = tmp_dir / "released.txt"
    rel_path.write_text("# released\n15550001111\n", encoding="utf-8")
    blk_path = tmp_dir / "blocklist.txt"
    blk_path.write_text(
        "# synthetic test blocklist\nsecretclub\n15559990000\n100%_secret\n",
        encoding="utf-8",
    )
    return db_path, rel_path, blk_path, media_root


class FakeUnixMediaServer:
    """Thread-backed fake HTTP-over-Unix-socket server matching Go media_socket.go."""

    def __init__(
        self,
        sock_path: Path,
        handler_fn: Callable[[Dict[str, Any]], Tuple[int, Dict[str, Any]]],
    ) -> None:
        self.sock_path = sock_path
        self.handler_fn = handler_fn
        self.requests: list[Dict[str, Any]] = []
        self._server: Optional[socketserver.UnixStreamServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        parent = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:
                if self.path != "/v1/media/ensure":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                req = json.loads(raw.decode("utf-8"))
                # Enforce Go DisallowUnknownFields contract in tests too!
                allowed_keys = {"chat_jid", "message_id", "revision_id", "index", "wait_seconds"}
                if not set(req.keys()).issubset(allowed_keys):
                    body = json.dumps({"error": "invalid_request_body"}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                parent.requests.append(req)
                code, resp_dict = parent.handler_fn(req)
                body = json.dumps(resp_dict).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _UnixServer(socketserver.UnixStreamServer):
            allow_reuse_address = True

            def server_bind(self) -> None:
                super().server_bind()
                self.server_name = "localhost"
                self.server_port = 0

        self._server = _UnixServer(str(self.sock_path), _Handler)
        os.chmod(self.sock_path, 0o600)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        if self.sock_path.exists():
            self.sock_path.unlink()

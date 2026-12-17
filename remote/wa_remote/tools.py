"""The 11 read-only WhatsApp archive tools backed by archive_reader.py and media.py."""
from __future__ import annotations

import dataclasses
import functools
import json
import os
import re
import sqlite3
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import anyio
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, ToolAnnotations

from . import media as media_mod
from .config import Config

WHATSAPP_DIR = str(Path(__file__).resolve().parents[2] / "whatsapp-mcp-server")
sys.dont_write_bytecode = True  # never write __pycache__ into the read-only stdio server dir
if WHATSAPP_DIR not in sys.path:
    sys.path.append(WHATSAPP_DIR)  # append: never shadow our own or stdlib modules
import archive_reader as ar  # noqa: E402
import media_client as mc  # noqa: E402
import whatsapp as wa  # noqa: E402

TOOL_TIMEOUT_S = 10
TRUNC_MARK = "[truncated]"
ANNOTATIONS = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_PHONE_RE = re.compile(r"^[+0-9]{1,32}$")
_SENDER_JID_RE = re.compile(r"^[0-9A-Za-z.:-]{1,64}@(s\.whatsapp\.net|lid)$")
_TEXT_FIELDS = frozenset({"content", "last_message", "current_content", "text"})
_FORBIDDEN_OUTPUT_KEYS = frozenset(
    {
        "local_rel_path",
        "local_path",
        "media_key",
        "url",
        "direct_path",
        "file_sha256",
        "file_enc_sha256",
        "lease_owner",
        "lease_expires_at",
        "lease_token",
        "staged_rel_path",
    }
)


def _check_archive_conn(conn: sqlite3.Connection, *, require_v3: bool = True, probe_write: bool = False) -> None:
    qo = conn.execute("PRAGMA query_only").fetchone()
    if not qo or qo[0] != 1:
        raise RuntimeError("archive connection missing PRAGMA query_only=1; refusing to serve")

    if probe_write:
        # Exercise write rejection strictly on disposable synthetic fixtures (never on the live DB).
        try:
            conn.execute("CREATE TABLE _wa_ro_probe(x INT)")
        except sqlite3.OperationalError:
            pass
        else:
            raise RuntimeError("archive connection allowed write; refusing to serve")

    uv = conn.execute("PRAGMA user_version").fetchone()
    schema_version = int(uv[0]) if uv else 0
    if require_v3 and schema_version != 3:
        raise RuntimeError(f"archive schema_version {schema_version} != 3 (v3 required); refusing to serve")

    main_tables = wa._main_tables(conn)
    views = dict(conn.execute("SELECT name, sql FROM sqlite_temp_master WHERE type='view'").fetchall())
    if "chats" not in views or "messages" not in views:
        raise RuntimeError("archive scope views chats/messages missing; refusing to serve")
    if "temp.chats" not in (views["messages"] or ""):
        raise RuntimeError("archive messages view not tied to temp.chats; refusing to serve")

    if require_v3:
        mandatory_v3_tables = (
            "chats",
            "messages",
            "message_state",
            "message_events",
            "media_attachments",
            "identity_aliases",
            "identity_names",
            "archive_health",
        )
        for tname in mandatory_v3_tables:
            if tname not in main_tables:
                raise RuntimeError(f"archive v3 table {tname!r} missing; refusing to serve")
        ms_cols = wa._main_columns(conn, "message_state")
        if "original_event_id" not in ms_cols or "availability" not in ms_cols:
            raise RuntimeError("archive v3 message_state missing required v3 columns; refusing to serve")
        me_cols = wa._main_columns(conn, "message_events")
        if "auth_pending" not in me_cols:
            raise RuntimeError("archive v3 message_events missing auth_pending column; refusing to serve")
        ma_cols = wa._main_columns(conn, "media_attachments")
        if not {"lease_token", "staged_rel_path", "failure_code"} <= ma_cols:
            raise RuntimeError("archive v3 media_attachments missing required v3 columns; refusing to serve")

    if "message_state" in main_tables or require_v3:
        required_views = (
            "message_state",
            "message_events",
            "media_attachments",
            "identity_aliases",
            "identity_names",
            "archive_health",
        )
        for vname in required_views:
            if (require_v3 or vname in main_tables) and vname not in views:
                raise RuntimeError(f"archive scope view {vname!r} missing; refusing to serve")
        if "temp.chats" not in (views.get("message_state") or ""):
            raise RuntimeError("archive message_state view not tied to temp.chats; refusing to serve")
        if "temp.message_state" not in (views.get("message_events") or ""):
            raise RuntimeError("archive message_events view not tied to temp.message_state; refusing to serve")
        if "temp.message_events" not in (views.get("media_attachments") or ""):
            raise RuntimeError("archive media_attachments view not tied to temp.message_events; refusing to serve")
        if "temp.message_state" not in (views.get("media_attachments") or ""):
            raise RuntimeError("archive media_attachments view not tied to temp.message_state; refusing to serve")
        ma_sql = views.get("media_attachments") or ""
        if "failure_code" not in ma_sql or "blocked" not in ma_sql:
            raise RuntimeError("archive media_attachments view missing blocked failure_code filter; refusing to serve")
        if require_v3 or ("message_state" in main_tables and "availability" in wa._main_columns(conn, "message_state")):
            ms_sql = views.get("message_state") or ""
            if "provisional_edit" not in ms_sql or "provisional_revoked" not in ms_sql:
                raise RuntimeError(
                    "archive message_state view missing provisional state exclusion; refusing to serve"
                )
        if require_v3 or ("message_events" in main_tables and "auth_pending" in wa._main_columns(conn, "message_events")):
            if "auth_pending" not in (views.get("message_events") or ""):
                raise RuntimeError("archive message_events view missing auth_pending filter; refusing to serve")

    allowed_views = {**ar.ARCHIVE_VIEW_ALLOWLISTS, **ar.ARCHIVE_INTERNAL_VIEW_ALLOWLISTS}
    for vname in views:
        if vname not in allowed_views:
            raise RuntimeError(f"unexpected archive temp view {vname!r}; refusing to serve")
        cols = {r[1] for r in conn.execute(f"PRAGMA temp.table_info({vname})").fetchall()}
        bad_sensitive = cols & wa.FORBIDDEN_SENSITIVE_COLUMNS
        if bad_sensitive:
            raise RuntimeError(f"archive view {vname!r} exposes forbidden columns; refusing to serve")
        unexpected = cols - allowed_views[vname]
        if unexpected:
            raise RuntimeError(f"archive view {vname!r} exposes unexpected columns; refusing to serve")


def _synthetic_policy_selfcheck() -> None:
    """Exercise fail-closed blocklist denial, alias blocking, v3 provisional/auth_pending filtering, and write rejection."""
    with tempfile.TemporaryDirectory(prefix="wa_selfcheck_") as td:
        db = os.path.join(td, "fixture.db")
        blk = os.path.join(td, "blocklist.txt")
        missing_blk = os.path.join(td, "missing_blocklist.txt")

        c = sqlite3.connect(db)
        try:
            c.executescript(
                """
                PRAGMA user_version = 3;
                CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP);
                CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP,
                    is_from_me BOOLEAN, media_type TEXT, filename TEXT, url TEXT, media_key BLOB,
                    file_sha256 BLOB, file_enc_sha256 BLOB, file_length INTEGER, PRIMARY KEY (id, chat_jid));
                CREATE TABLE message_state (chat_jid TEXT, message_id TEXT, sender_jid TEXT, is_from_me INTEGER,
                    availability TEXT, original_available INTEGER, is_revoked INTEGER, revoked_by TEXT,
                    revoked_kind TEXT, is_edited INTEGER, edit_count INTEGER, deleted_for_me INTEGER,
                    deleted_for_me_at TEXT, original_timestamp TEXT, revoked_timestamp TEXT,
                    last_edit_timestamp TEXT, current_revision_event_id INTEGER, original_event_id INTEGER,
                    current_content TEXT, current_media_type TEXT, wrapper_flags TEXT,
                    ephemeral_expiration_seconds INTEGER, expires_at TEXT, unavailable_type TEXT,
                    first_observed_at TEXT, last_observed_at TEXT,
                    PRIMARY KEY (chat_jid, message_id));
                CREATE TABLE message_events (event_id INTEGER PRIMARY KEY, chat_jid TEXT, message_id TEXT,
                    event_kind TEXT, source TEXT, source_stanza_id TEXT, actor_jid TEXT, is_from_me INTEGER,
                    event_timestamp TEXT, received_at TEXT, content_type TEXT, normalized_text TEXT,
                    payload_json TEXT, dedupe_key TEXT, target_participant TEXT, target_from_me INTEGER,
                    target_from_actor INTEGER, auth_pending INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE media_attachments (attachment_id INTEGER PRIMARY KEY, event_id INTEGER,
                    chat_jid TEXT, message_id TEXT, ordinal INTEGER, media_kind TEXT, mime_type TEXT,
                    original_filename TEXT, direct_path TEXT, url TEXT, media_key BLOB, file_sha256 BLOB,
                    file_enc_sha256 BLOB, file_length INTEGER, is_view_once INTEGER, is_ptt INTEGER,
                    is_animated INTEGER, local_rel_path TEXT, actual_bytes INTEGER, actual_sha256 TEXT,
                    detected_mime TEXT, status TEXT, priority INTEGER, attempts INTEGER, next_retry_at TEXT,
                    lease_owner TEXT, lease_token TEXT, staged_rel_path TEXT, lease_expires_at TEXT,
                    failure_code TEXT, created_at TEXT, updated_at TEXT);
                CREATE TABLE identity_aliases (alias_id INTEGER PRIMARY KEY, pn_jid TEXT, lid_jid TEXT,
                    source TEXT, observed_at TEXT, updated_at TEXT, is_active INTEGER, conflict_state TEXT);
                CREATE TABLE identity_names (jid TEXT, source TEXT, name TEXT, confidence INTEGER, updated_at TEXT);
                CREATE TABLE archive_health (singleton_id INTEGER PRIMARY KEY, connection_state TEXT,
                    last_connected_at TEXT, last_disconnected_at TEXT, last_offline_sync_at TEXT,
                    last_commit_at TEXT, events_ingested_total INTEGER, events_blocked_total INTEGER,
                    revokes_captured_total INTEGER, edits_captured_total INTEGER, undecryptable_total INTEGER,
                    media_queue_pending INTEGER, media_queue_downloading INTEGER, media_ready_total INTEGER,
                    media_failed_total INTEGER, media_bytes_stored INTEGER, disk_free_bytes INTEGER,
                    storage_pressure INTEGER, schema_version INTEGER, updated_at TEXT);
                CREATE TABLE chat_events (chat_event_id INTEGER PRIMARY KEY, chat_jid TEXT, event_kind TEXT,
                    source TEXT, event_timestamp TEXT, received_at TEXT, payload_json TEXT, dedupe_key TEXT);

                INSERT INTO chats VALUES ('15551110000@s.whatsapp.net', 'Allowed Alice', '2025-01-01T14:00:00');
                INSERT INTO chats VALUES ('15559990000@s.whatsapp.net', 'Blocked Bob', '2025-01-01T12:00:00');
                INSERT INTO chats VALUES ('999000@lid', 'Bob LID', '2025-01-01T12:00:00');
                INSERT INTO chats VALUES ('555-1@g.us', 'BlockedClub', '2025-01-01T12:00:00');
                INSERT INTO identity_aliases VALUES (1, '15559990000@s.whatsapp.net', '999000@lid', 'test', '2025-01-01', '2025-01-01', 1, '');

                INSERT INTO message_state VALUES ('15551110000@s.whatsapp.net', 'm_ok', '15551110000@s.whatsapp.net', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL, '2025-01-01T12:00:00', NULL, NULL, 1, 1, 'hello', '', '{}', 0, NULL, '', '2025-01-01T12:00:00', '2025-01-01T12:00:00');
                INSERT INTO message_state VALUES ('15551110000@s.whatsapp.net', 'm_prov_edit', '15551110000@s.whatsapp.net', 0,
                    'provisional_edit', 0, 0, '', '', 0, 0, 0, NULL, '2025-01-01T13:00:00', NULL, NULL, NULL, NULL, '', '', '{}', 0, NULL, '', '2025-01-01T13:00:00', '2025-01-01T13:00:00');
                INSERT INTO message_state VALUES ('15551110000@s.whatsapp.net', 'm_prov_rev', '15551110000@s.whatsapp.net', 0,
                    'provisional_revoked', 0, 0, '', '', 0, 0, 0, NULL, '2025-01-01T14:00:00', NULL, NULL, NULL, NULL, '', '', '{}', 0, NULL, '', '2025-01-01T14:00:00', '2025-01-01T14:00:00');
                INSERT INTO message_state VALUES ('999000@lid', 'm_blk', '999000@lid', 0,
                    'available', 1, 0, '', '', 0, 0, 0, NULL, '2025-01-01T12:00:00', NULL, NULL, 2, 2, 'secret', 'image', '{}', 0, NULL, '', '2025-01-01T12:00:00', '2025-01-01T12:00:00');

                INSERT INTO message_events VALUES (1, '15551110000@s.whatsapp.net', 'm_ok', 'original', 'live', 'm_ok', '15551110000@s.whatsapp.net', 0, '2025-01-01T12:00:00', '2025-01-01T12:00:00', 'text', 'hello', '{}', 'k1', '', NULL, 0, 0);
                INSERT INTO message_events VALUES (2, '999000@lid', 'm_blk', 'original', 'live', 'm_blk', '999000@lid', 0, '2025-01-01T12:00:00', '2025-01-01T12:00:00', 'image', 'secret', '{}', 'k2', '', NULL, 0, 0);
                INSERT INTO message_events VALUES (3, '15551110000@s.whatsapp.net', 'm_ok', 'edit', 'live', 's3', '15551110000@s.whatsapp.net', 0, '2025-01-01T12:05:00', '2025-01-01T12:05:00', 'text', 'FORGED_PENDING_EDIT', '{}', 'k3', '', NULL, 0, 1);
                INSERT INTO message_events VALUES (4, '15551110000@s.whatsapp.net', 'm_prov_edit', 'edit', 'live', 's4', '15551110000@s.whatsapp.net', 0, '2025-01-01T13:00:00', '2025-01-01T13:00:00', 'text', 'PROVISIONAL_EDIT_TEXT', '{}', 'k4', '', NULL, 0, 1);
                INSERT INTO message_events VALUES (5, '15551110000@s.whatsapp.net', 'm_prov_rev', 'revoke', 'live', 's5', '15551110000@s.whatsapp.net', 0, '2025-01-01T14:00:00', '2025-01-01T14:00:00', 'revoke', '', '{}', 'k5', '', NULL, 0, 1);

                INSERT INTO media_attachments VALUES (1, 2, '999000@lid', 'm_blk', 0, 'image', 'image/png', 's.png', '/d', 'https://cdn', X'01', X'02', X'03', 10, 0, 0, 0, 'aa/bb/x.png', 10, 'abc', 'image/png', 'ready', 10, 1, NULL, '', 'tok1', 'stage1', NULL, '', '2025-01-01', '2025-01-01');
                INSERT INTO media_attachments VALUES (2, 3, '15551110000@s.whatsapp.net', 'm_ok', 0, 'image', 'image/png', 'forged.png', '/d', 'https://cdn', X'01', X'02', X'03', 10, 0, 0, 0, 'aa/bb/forged.png', 10, 'abc', 'image/png', 'ready', 10, 1, NULL, '', 'tok2', 'stage2', NULL, '', '2025-01-01', '2025-01-01');
                INSERT INTO archive_health VALUES (1, 'connected', NULL, NULL, NULL, NULL, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, '2025-01-01');
                """
            )
            c.commit()
        finally:
            c.close()

        with open(blk, "w", encoding="utf-8") as f:
            f.write("15559990000\nblockedclub\n")

        # Missing blocklist MUST fail closed
        try:
            ar.open_archive(db_path=db, blocklist_path=missing_blk).close()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("archive_reader did not fail closed on missing blocklist")

        conn = ar.open_archive(db_path=db, blocklist_path=blk)
        try:
            _check_archive_conn(conn, require_v3=True, probe_write=True)
            vis_chats = {r[0]: r[1] for r in conn.execute("SELECT jid, last_message_time FROM chats").fetchall()}
            if set(vis_chats.keys()) != {"15551110000@s.whatsapp.net"}:
                raise RuntimeError("synthetic blocklist check failed on chats")
            if vis_chats["15551110000@s.whatsapp.net"] != "2025-01-01T12:00:00":
                raise RuntimeError("synthetic provisional check failed on chats.last_message_time")
            vis_msgs = {r[0] for r in conn.execute("SELECT message_id FROM message_state").fetchall()}
            if vis_msgs != {"m_ok"}:
                raise RuntimeError("synthetic policy/provisional check failed on message_state")
            vis_events = {r[0] for r in conn.execute("SELECT event_id FROM message_events").fetchall()}
            if vis_events != {1}:
                raise RuntimeError("synthetic auth_pending/provisional check failed on message_events")
            if conn.execute("SELECT COUNT(*) FROM media_attachments").fetchone()[0] != 0:
                raise RuntimeError("synthetic blocklist/auth_pending check failed on media_attachments")
        finally:
            conn.close()


def scope_selfcheck() -> None:
    """Fail closed unless archive_reader.open_archive enforces v3 schema, read-only, views, allowlists, and blocklist."""
    # Verify live blocklist is readable before opening
    wa.load_blocklist(wa.BLOCKLIST_PATH)
    conn = ar.open_archive(db_path=wa.MESSAGES_DB_PATH, blocklist_path=wa.BLOCKLIST_PATH)
    try:
        _check_archive_conn(conn, require_v3=True, probe_write=False)
    finally:
        conn.close()
    _synthetic_policy_selfcheck()


# ---- argument caps -------------------------------------------------------------------------

def _clamp(name: str, v: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, v))


def _text(name: str, v: str | None, max_len: int, required: bool = False) -> str | None:
    if v is None or v == "":
        if required:
            raise ToolError(f"{name}: required")
        return None
    if len(v) > max_len:
        raise ToolError(f"{name}: too long (max {max_len})")
    return v


def _date(name: str, v: str | None) -> str | None:
    v = _text(name, v, 64)
    if v is None:
        return None
    try:
        datetime.fromisoformat(v)
    except ValueError:
        raise ToolError(f"{name}: not an ISO-8601 date") from None
    return v


def _phone(name: str, v: str | None, required: bool = False) -> str | None:
    v = _text(name, v, 32, required)
    if v is not None and not _PHONE_RE.match(v):
        raise ToolError(f"{name}: only digits and + allowed (max 32)")
    return v


def _sender_filter(name: str, v: str | None) -> str | None:
    v = _text(name, v, 128)
    if v is None:
        return None
    if _PHONE_RE.match(v) or _SENDER_JID_RE.match(v):
        return v
    raise ToolError(f"{name}: must be a phone number (digits/+) or valid PN/LID JID")


# ---- result shaping ------------------------------------------------------------------------

def _size(x: Any) -> int:
    return len(json.dumps(x, ensure_ascii=False).encode("utf-8"))


def cap_str(s: str | None, max_bytes: int) -> str:
    """Cut a string to max_bytes of UTF-8 (valid), ending with a [truncated] line."""
    s = s or ""
    b = s.encode("utf-8")
    if len(b) <= max_bytes:
        return s
    tail = ("\n" + TRUNC_MARK).encode()
    return b[: max_bytes - len(tail)].decode("utf-8", "ignore") + "\n" + TRUNC_MARK


def _cut(v: Any, n: int) -> Any:
    return v[:n] if isinstance(v, str) and len(v) > n else v


def _ser(obj: Any, content_max: int) -> Any:
    """Serialize dataclasses/dicts safely: ISO datetimes, cut long text, strip sensitive keys."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        obj = {f.name: getattr(obj, f.name) for f in dataclasses.fields(obj)}
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in _FORBIDDEN_OUTPUT_KEYS:
                continue
            if k in ("original_filename", "filename"):
                out[k] = media_mod.sanitize_filename(v)
            elif k in _TEXT_FIELDS:
                out[k] = _cut(v, content_max)
            else:
                out[k] = _ser(v, content_max)
        return out
    if isinstance(obj, list):
        return [_ser(o, content_max) for o in obj]
    if isinstance(obj, datetime):
        return obj.isoformat()
    return obj


def cap_obj(d: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """Ensure a single object dict stays within max_bytes."""
    if _size(d) <= max_bytes:
        return d
    out = dict(d)
    out["truncated"] = True
    # Progressively shrink long string fields
    for limit in (512, 128, 32):
        for k, v in list(out.items()):
            if isinstance(v, str) and len(v.encode("utf-8")) > limit:
                out[k] = v.encode("utf-8")[:limit].decode("utf-8", "ignore")
                if _size(out) <= max_bytes:
                    return out
    # Drop nested lists if still over budget
    for k, v in list(out.items()):
        if isinstance(v, list) and v:
            out[k] = []
            if _size(out) <= max_bytes:
                return out
    if _size(out) > max_bytes:
        return {"truncated": True}
    return out


def cap_list(items: list, max_bytes: int) -> list:
    """Drop trailing items until it fits; a final {"truncated": true} item marks the cut."""
    if _size(items) <= max_bytes:
        return items
    marker = {"truncated": True}
    out = list(items)
    while out and _size(out + [marker]) > max_bytes:
        out.pop()
    return out + [marker]


def cap_context(d: dict, max_bytes: int) -> dict:
    while _size(d) > max_bytes and (d["after"] or d["before"]):
        (d["after"] or d["before"]).pop()
        d["truncated"] = True
    if _size(d) > max_bytes:  # the target message alone exceeds the cap
        d["truncated"] = True
        if isinstance(d.get("message"), dict):
            budget = max(64, max_bytes - 64)
            d["message"] = cap_obj(d["message"], budget)
    return d


def cap_revisions(d: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    out = dict(d)
    revs = list(out.get("revisions") or [])
    out["revisions"] = revs
    while _size(out) > max_bytes and revs:
        revs.pop()
        out["truncated"] = True
    if _size(out) > max_bytes:
        out = cap_obj(out, max_bytes)
    return out


async def _run(fn, *args, **kwargs):
    """Run a blocking archive_reader call in a worker thread with a timeout; never leak error text."""
    try:
        with anyio.fail_after(TOOL_TIMEOUT_S):
            return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs), abandon_on_cancel=True)
    except TimeoutError:
        raise ToolError("tool timed out") from None
    except Exception:
        raise ToolError("tool failed") from None


def register(mcp: MCPServer, cfg: Config) -> None:
    # The SDK sends every structured result twice (structuredContent plus a JSON text block), so the
    # wire size is about 2x what we cap. Halve the budget so the wire size stays near result_max_bytes.
    cm, rb = cfg.content_max_chars, cfg.result_max_bytes // 2
    media_sem = anyio.Semaphore(cfg.media_concurrency)

    def _paths() -> dict[str, str]:
        return {"db_path": wa.MESSAGES_DB_PATH, "blocklist_path": wa.BLOCKLIST_PATH}

    def lst(rows) -> list[dict[str, Any]]:
        return cap_list(_ser(rows if isinstance(rows, list) else [], cm), rb)

    def one(row) -> dict[str, Any] | None:
        return None if row is None else cap_obj(_ser(row, cm), rb)

    @mcp.tool(annotations=ANNOTATIONS)
    async def search_contacts(query: str) -> list[dict[str, Any]]:
        """Search unblocked WhatsApp contacts by name, phone number, or JID (with verified PN/LID resolution, max 50 results).

        Args:
            query: Search term to match against contact names, phone numbers, or JIDs (max 200 chars)
        """
        q = _text("query", query, 200, required=True)
        return lst(await _run(ar.search_contacts, q, **_paths()))

    @mcp.tool(annotations=ANNOTATIONS)
    async def list_messages(
        after: str | None = None,
        before: str | None = None,
        sender_phone_number: str | None = None,
        chat_jid: str | None = None,
        query: str | None = None,
        limit: int = 20,
        page: int = 0,
        include_context: bool = True,
        context_before: int = 1,
        context_after: int = 1,
        include_dms: bool = True,
        deleted_only: bool = False,
        edited_only: bool = False,
        include_deleted: bool = True,
    ) -> str:
        """Get WhatsApp archive messages matching specified criteria (groups, DMs, edits, retained deleted originals).

        Args:
            after: Optional ISO-8601 formatted string to only return messages after this date
            before: Optional ISO-8601 formatted string to only return messages before this date
            sender_phone_number: Optional phone number or PN/LID JID to filter messages by sender
            chat_jid: Optional chat JID to filter messages by chat (max 128 chars)
            query: Optional search term to filter messages by content including pre-edit text (max 200 chars)
            limit: Maximum number of messages to return (default 20, max 50)
            page: Page number for pagination (default 0, max 200)
            include_context: Whether to include messages before and after matches (default True)
            context_before: Number of messages to include before each match (default 1, max 5)
            context_after: Number of messages to include after each match (default 1, max 5)
            include_dms: Whether to include 1:1 direct messages (default True)
            deleted_only: Only return revoked / deleted messages (default False)
            edited_only: Only return edited messages (default False)
            include_deleted: Whether to include revoked / deleted messages (default True)
        """
        res = await _run(
            ar.list_messages,
            after=_date("after", after),
            before=_date("before", before),
            sender_phone_number=_sender_filter("sender_phone_number", sender_phone_number),
            chat_jid=_text("chat_jid", chat_jid, 128),
            query=_text("query", query, 200),
            limit=_clamp("limit", limit, 1, 50),
            page=_clamp("page", page, 0, 200),
            include_context=include_context,
            context_before=_clamp("context_before", context_before, 0, 5),
            context_after=_clamp("context_after", context_after, 0, 5),
            include_dms=include_dms,
            deleted_only=deleted_only,
            edited_only=edited_only,
            include_deleted=include_deleted,
            **_paths(),
        )
        return cap_str(res if isinstance(res, str) else "", rb)

    @mcp.tool(annotations=ANNOTATIONS)
    async def list_chats(
        query: str | None = None,
        limit: int = 20,
        page: int = 0,
        include_last_message: bool = True,
        sort_by: str = "last_active",
        include_dms: bool = True,
    ) -> list[dict[str, Any]]:
        """Get WhatsApp chats matching specified criteria (groups and unblocked DMs).

        Args:
            query: Optional search term to filter chats by name, phone number, or JID (max 200 chars)
            limit: Maximum number of chats to return (default 20, max 50)
            page: Page number for pagination (default 0, max 200)
            include_last_message: Whether to include the last message in each chat (default True)
            sort_by: Field to sort results by, either "last_active" or "name" (default "last_active")
            include_dms: Whether to include 1:1 direct message chats (default True)
        """
        if sort_by not in ("last_active", "name"):
            raise ToolError("sort_by: must be last_active or name")
        return lst(
            await _run(
                ar.list_chats,
                query=_text("query", query, 200),
                limit=_clamp("limit", limit, 1, 50),
                page=_clamp("page", page, 0, 200),
                include_last_message=include_last_message,
                sort_by=sort_by,
                include_dms=include_dms,
                **_paths(),
            )
        )

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_chat(chat_jid: str, include_last_message: bool = True) -> dict[str, Any] | None:
        """Get WhatsApp chat metadata by JID.

        Args:
            chat_jid: The JID of the chat to retrieve (max 128 chars)
            include_last_message: Whether to include the last message (default True)
        """
        return one(
            await _run(
                ar.get_chat,
                _text("chat_jid", chat_jid, 128, required=True),
                include_last_message,
                **_paths(),
            )
        )

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_direct_chat_by_contact(sender_phone_number: str) -> dict[str, Any] | None:
        """Get WhatsApp direct chat metadata by verified phone number (resolves verified PN/LID aliases).

        Args:
            sender_phone_number: The phone number to search for (digits and +, max 32 chars)
        """
        return one(
            await _run(
                ar.get_direct_chat_by_contact,
                _phone("sender_phone_number", sender_phone_number, required=True),
                **_paths(),
            )
        )

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> list[dict[str, Any]]:
        """Get all visible WhatsApp chats involving the contact (resolves verified PN/LID aliases).

        Args:
            jid: The contact's JID or phone number to search for (max 128 chars)
            limit: Maximum number of chats to return (default 20, max 50)
            page: Page number for pagination (default 0, max 200)
        """
        return lst(
            await _run(
                ar.get_contact_chats,
                _text("jid", jid, 128, required=True),
                _clamp("limit", limit, 1, 50),
                _clamp("page", page, 0, 200),
                **_paths(),
            )
        )

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_last_interaction(jid: str) -> str:
        """Get most recent visible WhatsApp message involving the contact (resolves verified PN/LID aliases).

        Args:
            jid: The JID or phone number of the contact to search for (max 128 chars)
        """
        res = await _run(ar.get_last_interaction, _text("jid", jid, 128, required=True), **_paths())
        return cap_str(res if isinstance(res, str) else "", rb)

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_message_context(
        message_id: str,
        before: int = 5,
        after: int = 5,
        chat_jid: str | None = None,
    ) -> dict[str, Any]:
        """Get context around a specific WhatsApp message.

        Args:
            message_id: The ID of the message to get context for (max 128 chars)
            before: Number of messages to include before the target message (default 5, max 20)
            after: Number of messages to include after the target message (default 5, max 20)
            chat_jid: Optional chat JID to disambiguate messages sharing an ID across chats (max 128 chars)
        """
        ctx = await _run(
            ar.get_message_context,
            _text("message_id", message_id, 128, required=True),
            _clamp("before", before, 0, 20),
            _clamp("after", after, 0, 20),
            _text("chat_jid", chat_jid, 128),
            **_paths(),
        )
        return cap_context(_ser(ctx, cm), rb)

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_message_revisions(
        chat_jid: str,
        message_id: str,
        limit: int = 20,
        page: int = 0,
    ) -> dict[str, Any]:
        """Get archived revision history (original, edits, revocations, safe attachment metadata) for a message.

        Args:
            chat_jid: Chat JID containing the message (max 128 chars)
            message_id: Target message ID (max 128 chars)
            limit: Maximum revision events to return (default 20, max 50)
            page: Page number for pagination (default 0, max 200)
        """
        revs = await _run(
            ar.get_message_revisions,
            _text("chat_jid", chat_jid, 128, required=True),
            _text("message_id", message_id, 128, required=True),
            _clamp("limit", limit, 1, 50),
            _clamp("page", page, 0, 200),
            **_paths(),
        )
        return cap_revisions(_ser(revs, cm), rb)

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_media(
        chat_jid: str,
        message_id: str,
        revision_id: str | None = None,
        index: int = 0,
        output: Literal["metadata", "image", "document", "file"] = "metadata",
        wait_seconds: int = 5,
        page: int = 0,
    ) -> CallToolResult:
        """Inspect or retrieve a bounded remote WhatsApp media attachment (never returns local paths).

        Args:
            chat_jid: Chat JID containing the message (max 128 chars)
            message_id: Target message ID (max 128 chars)
            revision_id: Optional specific revision ID (max 128 chars)
            index: Attachment ordinal index (0..31, default 0)
            output: "metadata", "image" (re-encoded raster), "document" (bounded extracted text), or "file" (bounded binary resource)
            wait_seconds: Seconds to wait for on-demand bridge download when needed (0..5, default 5)
            page: Page number for multi-page document extraction (0..63, default 0)
        """
        return await media_mod.handle_get_media(
            ar=ar,
            mc=mc,
            wa=wa,
            cfg=cfg,
            semaphore=media_sem,
            chat_jid=chat_jid,
            message_id=message_id,
            revision_id=revision_id,
            index=index,
            output=output,
            wait_seconds=wait_seconds,
            page=page,
        )

    # Reject unknown arguments on get_media (schema + runtime enforcement)
    media_tool = mcp._tool_manager.get_tool("get_media")
    if media_tool is not None:
        media_tool.fn_metadata.arg_model.model_config["extra"] = "forbid"
        media_tool.fn_metadata.arg_model.model_rebuild(force=True)
        media_tool.parameters = media_tool.fn_metadata.arg_model.model_json_schema(by_alias=True)

    @mcp.tool(annotations=ANNOTATIONS)
    async def get_archive_status() -> dict[str, Any]:
        """Get aggregate health, sync, and media queue counters for the WhatsApp archive (zero PII)."""
        return cap_obj(_ser(await _run(ar.get_archive_status, **_paths()), cm), rb)

from __future__ import annotations

import json
import os
import re
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

import whatsapp as wa

DEFAULT_DB_PATH = wa.MESSAGES_DB_PATH
DEFAULT_BLOCKLIST_PATH = wa.BLOCKLIST_PATH

_FILENAME_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_display_filename(name: Optional[str]) -> str:
    """Return a safe display basename only (strip '/' & '\\' paths, control chars, '.'/'..', cap 120 chars)."""
    if not name or not isinstance(name, str):
        return ""
    s = name.replace("\\", "/").rsplit("/", 1)[-1]
    s = _FILENAME_CTRL_RE.sub("", s).strip()
    if s in ("", ".", ".."):
        return ""
    return s[:120]


ARCHIVE_INTERNAL_VIEW_ALLOWLISTS: Dict[str, frozenset[str]] = {
    "_wa_blocked_jids": frozenset({"jid"}),
}

ARCHIVE_VIEW_ALLOWLISTS: Dict[str, frozenset[str]] = {
    "chats": frozenset({"jid", "name", "last_message_time"}),
    "messages": frozenset(
        {"id", "chat_jid", "sender", "content", "timestamp", "is_from_me", "media_type", "filename"}
    ),
    "message_state": frozenset(
        {
            "chat_jid",
            "message_id",
            "sender_jid",
            "is_from_me",
            "availability",
            "original_available",
            "is_revoked",
            "revoked_by",
            "revoked_kind",
            "is_edited",
            "edit_count",
            "deleted_for_me",
            "deleted_for_me_at",
            "original_timestamp",
            "revoked_timestamp",
            "last_edit_timestamp",
            "current_revision_event_id",
            "current_content",
            "current_media_type",
            "wrapper_flags",
            "ephemeral_expiration_seconds",
            "expires_at",
            "unavailable_type",
            "first_observed_at",
            "last_observed_at",
        }
    ),
    "message_events": frozenset(
        {
            "event_id",
            "chat_jid",
            "message_id",
            "event_kind",
            "source",
            "actor_jid",
            "is_from_me",
            "event_timestamp",
            "received_at",
            "content_type",
            "normalized_text",
            "payload_json",
        }
    ),
    "media_attachments": frozenset(
        {
            "attachment_id",
            "event_id",
            "chat_jid",
            "message_id",
            "ordinal",
            "media_kind",
            "mime_type",
            "original_filename",
            "file_length",
            "is_view_once",
            "is_ptt",
            "is_animated",
            "local_rel_path",
            "actual_bytes",
            "actual_sha256",
            "detected_mime",
            "status",
            "attempts",
            "failure_code",
            "created_at",
            "updated_at",
        }
    ),
    "identity_aliases": frozenset(
        {"alias_id", "pn_jid", "lid_jid", "source", "observed_at", "updated_at", "is_active", "conflict_state"}
    ),
    "identity_names": frozenset({"jid", "source", "name", "confidence", "updated_at"}),
    "archive_health": frozenset(
        {
            "singleton_id",
            "connection_state",
            "last_connected_at",
            "last_disconnected_at",
            "last_offline_sync_at",
            "last_commit_at",
            "events_ingested_total",
            "events_blocked_total",
            "revokes_captured_total",
            "edits_captured_total",
            "undecryptable_total",
            "media_queue_pending",
            "media_queue_downloading",
            "media_ready_total",
            "media_failed_total",
            "media_bytes_stored",
            "disk_free_bytes",
            "storage_pressure",
            "schema_version",
            "updated_at",
        }
    ),
}

_EFF_TS_EXPR = (
    "COALESCE(NULLIF(ms.original_timestamp, ''), NULLIF(ms.revoked_timestamp, ''), "
    "NULLIF(ms.last_edit_timestamp, ''), ms.first_observed_at)"
)


def _resolve_paths(
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Tuple[str, str]:
    return (
        db_path if db_path is not None else DEFAULT_DB_PATH,
        blocklist_path if blocklist_path is not None else DEFAULT_BLOCKLIST_PATH,
    )


def open_archive(
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> sqlite3.Connection:
    """Open the WhatsApp archive read-only with expanded (DMs + anti-delete + media) scoped temp views.

    Security invariants:
      - Fail-closed blocklist check on EVERY call (missing/unreadable blocklist raises RuntimeError)
      - Read-only SQLite URI (mode=ro), busy_timeout=5000, PRAGMA query_only=ON
      - Excludes blocked chats, blocked senders, blocked verified aliases, and blocked names everywhere
      - Explicit column projections only (zero media_key/url/direct_path/file_sha256/file_enc_sha256)
    """
    resolved_db, resolved_blk = _resolve_paths(db_path, blocklist_path)
    rules = wa.load_blocklist(resolved_blk)

    conn = sqlite3.connect(wa._sqlite_ro_uri(resolved_db), uri=True)
    try:
        conn.execute(f"PRAGMA busy_timeout = {wa.SQLITE_BUSY_TIMEOUT_MS}")
        wa._register_sqlite_helpers(conn)
        tables = wa._main_tables(conn)
        has_chats = "chats" in tables
        has_state = "message_state" in tables
        has_events = "message_events" in tables
        has_media = "media_attachments" in tables
        has_aliases = "identity_aliases" in tables
        has_names = "identity_names" in tables
        has_health = "archive_health" in tables

        wa._create_blocked_jids_view(
            conn,
            rules,
            has_chats=has_chats,
            has_aliases=has_aliases,
            has_names=has_names,
        )

        msg_cols = wa._main_columns(conn, "messages") if "messages" in tables else set()
        filename_expr = "main.messages.filename" if "filename" in msg_cols else "'' AS filename"
        ev_cols = wa._main_columns(conn, "message_events") if has_events else set()
        has_auth_pending = "auth_pending" in ev_cols

        chat_blocked = wa._sql_is_jid_blocked(
            "main.chats.jid",
            "main.chats.name",
            rules,
            has_aliases=has_aliases,
            has_names=has_names,
            allow_bare_pn=False,
        )
        chat_where = "1=1" if chat_blocked == "0" else f"NOT ({chat_blocked})"

        sender_blocked_m = wa._sql_is_jid_blocked(
            "main.messages.sender",
            None,
            rules,
            has_aliases=has_aliases,
            has_names=has_names,
            allow_bare_pn=True,
        )
        sender_filter_m = "" if sender_blocked_m == "0" else f" AND NOT ({sender_blocked_m})"

        # Compute chat last_message_time strictly from visible rows (never leaking blocked senders or provisional states)
        if has_state:
            vis_sender_ms = wa._sql_is_jid_blocked(
                "_vms.sender_jid",
                None,
                rules,
                has_aliases=has_aliases,
                has_names=has_names,
                allow_bare_pn=True,
            )
            vis_ms_cond = "" if vis_sender_ms == "0" else f" AND NOT ({vis_sender_ms})"
            ts_sub = (
                "COALESCE(NULLIF(_vms.original_timestamp, ''), NULLIF(_vms.revoked_timestamp, ''), "
                "NULLIF(_vms.last_edit_timestamp, ''), _vms.first_observed_at)"
            )
            last_time_expr = (
                "COALESCE("
                f"(SELECT {ts_sub} FROM main.message_state _vms "
                f"WHERE _vms.chat_jid = main.chats.jid "
                f"AND COALESCE(_vms.availability, '') NOT IN ('provisional_edit', 'provisional_revoked'){vis_ms_cond} "
                f"ORDER BY julianday({ts_sub}) DESC, {ts_sub} DESC, _vms.message_id DESC LIMIT 1), "
                "CASE WHEN NOT EXISTS (SELECT 1 FROM main.message_state _ams WHERE _ams.chat_jid = main.chats.jid) "
                "AND NOT EXISTS (SELECT 1 FROM main.messages _am WHERE _am.chat_jid = main.chats.jid) "
                "THEN main.chats.last_message_time ELSE NULL END)"
            )
        elif rules:
            vis_sender_m = wa._sql_is_jid_blocked(
                "_vm.sender",
                None,
                rules,
                has_aliases=has_aliases,
                has_names=has_names,
                allow_bare_pn=True,
            )
            vis_m_cond = "" if vis_sender_m == "0" else f" AND NOT ({vis_sender_m})"
            last_time_expr = (
                "COALESCE("
                "(SELECT _vm.timestamp FROM main.messages _vm "
                f"WHERE _vm.chat_jid = main.chats.jid{vis_m_cond} "
                "ORDER BY julianday(_vm.timestamp) DESC, _vm.timestamp DESC, _vm.id DESC LIMIT 1), "
                "CASE WHEN NOT EXISTS (SELECT 1 FROM main.messages _am WHERE _am.chat_jid = main.chats.jid) "
                "THEN main.chats.last_message_time ELSE NULL END)"
            )
        else:
            last_time_expr = "main.chats.last_message_time"

        conn.execute(
            f"CREATE TEMP VIEW chats AS "
            f"SELECT main.chats.jid AS jid, main.chats.name AS name, {last_time_expr} AS last_message_time "
            f"FROM main.chats WHERE {chat_where}"
        )

        msg_prov_exclude = (
            " AND NOT EXISTS ("
            "SELECT 1 FROM main.message_state _pms "
            "WHERE _pms.chat_jid = main.messages.chat_jid AND _pms.message_id = main.messages.id "
            "AND COALESCE(_pms.availability, '') IN ('provisional_edit', 'provisional_revoked')"
            ")"
            if has_state
            else ""
        )
        conn.execute(
            f"CREATE TEMP VIEW messages AS "
            f"SELECT main.messages.id AS id, main.messages.chat_jid AS chat_jid, "
            f"main.messages.sender AS sender, main.messages.content AS content, "
            f"main.messages.timestamp AS timestamp, main.messages.is_from_me AS is_from_me, "
            f"main.messages.media_type AS media_type, {filename_expr} "
            f"FROM main.messages "
            f"WHERE main.messages.chat_jid IN (SELECT jid FROM temp.chats){sender_filter_m}{msg_prov_exclude}"
        )

        if has_state:
            sender_blocked_ms = wa._sql_is_jid_blocked(
                "main.message_state.sender_jid",
                None,
                rules,
                has_aliases=has_aliases,
                has_names=has_names,
                allow_bare_pn=True,
            )
            ms_sender_cond = "" if sender_blocked_ms == "0" else f" AND NOT ({sender_blocked_ms})"
            conn.execute(
                "CREATE TEMP VIEW message_state AS "
                "SELECT chat_jid, message_id, sender_jid, is_from_me, "
                "availability, original_available, is_revoked, revoked_by, revoked_kind, "
                "is_edited, edit_count, deleted_for_me, deleted_for_me_at, "
                "original_timestamp, revoked_timestamp, last_edit_timestamp, "
                "current_revision_event_id, current_content, current_media_type, "
                "wrapper_flags, ephemeral_expiration_seconds, expires_at, "
                "unavailable_type, first_observed_at, last_observed_at "
                "FROM main.message_state "
                "WHERE chat_jid IN (SELECT jid FROM temp.chats) "
                "AND COALESCE(availability, '') NOT IN ('provisional_edit', 'provisional_revoked')"
                f"{ms_sender_cond}"
            )

        if has_events and has_state:
            actor_blocked_me = wa._sql_is_jid_blocked(
                "main.message_events.actor_jid",
                None,
                rules,
                has_aliases=has_aliases,
                has_names=has_names,
                allow_bare_pn=True,
            )
            me_actor_cond = "" if actor_blocked_me == "0" else f" AND NOT ({actor_blocked_me})"
            me_auth_cond = " AND COALESCE(main.message_events.auth_pending, 0) = 0" if has_auth_pending else ""
            conn.execute(
                "CREATE TEMP VIEW message_events AS "
                "SELECT event_id, chat_jid, message_id, event_kind, source, "
                "actor_jid, is_from_me, event_timestamp, received_at, "
                "content_type, normalized_text, payload_json "
                "FROM main.message_events "
                "WHERE EXISTS ("
                "SELECT 1 FROM temp.message_state _ms "
                "WHERE _ms.chat_jid = main.message_events.chat_jid "
                "AND _ms.message_id = main.message_events.message_id"
                f"){me_auth_cond}{me_actor_cond}"
            )

        if has_media and has_events and has_state:
            conn.execute(
                "CREATE TEMP VIEW media_attachments AS "
                "SELECT attachment_id, event_id, chat_jid, message_id, ordinal, "
                "media_kind, mime_type, original_filename, file_length, "
                "is_view_once, is_ptt, is_animated, "
                "local_rel_path, actual_bytes, actual_sha256, detected_mime, "
                "status, attempts, failure_code, created_at, updated_at "
                "FROM main.media_attachments "
                "WHERE chat_jid IN (SELECT jid FROM temp.chats) "
                "AND event_id IN (SELECT event_id FROM temp.message_events) "
                "AND wa_lower(COALESCE(failure_code, '')) NOT IN ('blocked', 'forbidden') "
                "AND wa_lower(COALESCE(status, '')) NOT IN ('blocked', 'forbidden') "
                "AND EXISTS ("
                "SELECT 1 FROM temp.message_state _ms "
                "WHERE _ms.chat_jid = main.media_attachments.chat_jid "
                "AND _ms.message_id = main.media_attachments.message_id"
                ")"
            )

        if has_aliases:
            pn_blocked = wa._sql_is_jid_blocked(
                "main.identity_aliases.pn_jid",
                None,
                rules,
                has_aliases=True,
                has_names=has_names,
                allow_bare_pn=False,
            )
            lid_blocked = wa._sql_is_jid_blocked(
                "main.identity_aliases.lid_jid",
                None,
                rules,
                has_aliases=True,
                has_names=has_names,
                allow_bare_pn=False,
            )
            al_filter = ""
            if pn_blocked != "0":
                al_filter += f" AND NOT ({pn_blocked})"
            if lid_blocked != "0":
                al_filter += f" AND NOT ({lid_blocked})"
            conn.execute(
                "CREATE TEMP VIEW identity_aliases AS "
                "SELECT alias_id, pn_jid, lid_jid, source, observed_at, updated_at, is_active, conflict_state "
                "FROM main.identity_aliases "
                f"WHERE is_active = 1{al_filter}"
            )

        if has_names:
            name_jid_blocked = wa._sql_is_jid_blocked(
                "main.identity_names.jid",
                "main.identity_names.name",
                rules,
                has_aliases=has_aliases,
                has_names=True,
                allow_bare_pn=False,
            )
            name_where = "1=1" if name_jid_blocked == "0" else f"NOT ({name_jid_blocked})"
            conn.execute(
                "CREATE TEMP VIEW identity_names AS "
                "SELECT jid, source, name, confidence, updated_at "
                "FROM main.identity_names "
                f"WHERE {name_where}"
            )

        if has_health:
            conn.execute(
                "CREATE TEMP VIEW archive_health AS "
                "SELECT singleton_id, connection_state, last_connected_at, last_disconnected_at, "
                "last_offline_sync_at, last_commit_at, "
                "events_ingested_total, events_blocked_total, "
                "revokes_captured_total, edits_captured_total, undecryptable_total, "
                "media_queue_pending, media_queue_downloading, "
                "media_ready_total, media_failed_total, "
                "media_bytes_stored, disk_free_bytes, storage_pressure, "
                "schema_version, updated_at "
                "FROM main.archive_health"
            )

        conn.execute("PRAGMA query_only = ON")
        return conn
    except Exception:
        conn.close()
        raise


def verify_archive_scope(
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
    *,
    require_v1_schema: bool = False,
    require_v3_schema: bool = False,
) -> Dict[str, Any]:
    """Verify read-only enforcement, temp view dependencies, and strict column allowlists."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        qo = conn.execute("PRAGMA query_only").fetchone()
        if not qo or qo[0] != 1:
            raise RuntimeError("archive connection missing PRAGMA query_only=1")

        uv = conn.execute("PRAGMA user_version").fetchone()
        schema_version = int(uv[0]) if uv else 0
        if require_v3_schema and schema_version != 3:
            raise RuntimeError(f"archive schema_version {schema_version} != 3 (v3 required)")
        if require_v1_schema and schema_version < 1:
            raise RuntimeError(f"archive schema_version {schema_version} < 1")

        main_tables = wa._main_tables(conn)
        views = dict(
            conn.execute("SELECT name, sql FROM sqlite_temp_master WHERE type='view'").fetchall()
        )

        if "chats" not in views or "messages" not in views:
            raise RuntimeError("archive scope views chats/messages missing")
        if "temp.chats" not in (views["messages"] or ""):
            raise RuntimeError("archive messages view not tied to temp.chats")

        if require_v3_schema:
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
                    raise RuntimeError(f"archive v3 table {tname!r} missing")
            ms_cols = wa._main_columns(conn, "message_state")
            if "original_event_id" not in ms_cols or "availability" not in ms_cols:
                raise RuntimeError("archive v3 message_state missing required v3 columns")
            me_cols = wa._main_columns(conn, "message_events")
            if "auth_pending" not in me_cols:
                raise RuntimeError("archive v3 message_events missing auth_pending column")
            ma_cols = wa._main_columns(conn, "media_attachments")
            if not {"lease_token", "staged_rel_path", "failure_code"} <= ma_cols:
                raise RuntimeError("archive v3 media_attachments missing required v3 columns")

        if "message_state" in main_tables or require_v3_schema:
            required_v1 = (
                "message_state",
                "message_events",
                "media_attachments",
                "identity_aliases",
                "identity_names",
                "archive_health",
            )
            for vname in required_v1:
                if (require_v3_schema or vname in main_tables) and vname not in views:
                    raise RuntimeError(f"archive scope view {vname!r} missing")
            if "temp.chats" not in (views.get("message_state") or ""):
                raise RuntimeError("archive message_state view not tied to temp.chats")
            if "temp.message_state" not in (views.get("message_events") or ""):
                raise RuntimeError("archive message_events view not tied to temp.message_state")
            if "temp.message_events" not in (views.get("media_attachments") or ""):
                raise RuntimeError("archive media_attachments view not tied to temp.message_events")
            if "temp.message_state" not in (views.get("media_attachments") or ""):
                raise RuntimeError("archive media_attachments view not tied to temp.message_state")
            ma_sql = views.get("media_attachments") or ""
            if "failure_code" not in ma_sql or "blocked" not in ma_sql:
                raise RuntimeError("archive media_attachments view missing blocked failure_code filter")
            ms_cols = wa._main_columns(conn, "message_state")
            if "availability" in ms_cols or require_v3_schema:
                ms_sql = views.get("message_state") or ""
                if "provisional_edit" not in ms_sql or "provisional_revoked" not in ms_sql:
                    raise RuntimeError("archive message_state view missing provisional state exclusion")
            if (
                require_v3_schema
                or ("message_events" in main_tables and "auth_pending" in wa._main_columns(conn, "message_events"))
            ):
                if "auth_pending" not in (views.get("message_events") or ""):
                    raise RuntimeError("archive message_events view missing auth_pending filter")

        allowed_views = {**ARCHIVE_VIEW_ALLOWLISTS, **ARCHIVE_INTERNAL_VIEW_ALLOWLISTS}
        for vname in views:
            if vname not in allowed_views:
                raise RuntimeError(f"unexpected archive temp view: {vname!r}")
            cols = {r[1] for r in conn.execute(f"PRAGMA temp.table_info({vname})").fetchall()}
            bad_sensitive = cols & wa.FORBIDDEN_SENSITIVE_COLUMNS
            if bad_sensitive:
                raise RuntimeError(
                    f"archive view {vname!r} exposes forbidden columns: {sorted(bad_sensitive)}"
                )
            unexpected = cols - allowed_views[vname]
            if unexpected:
                raise RuntimeError(
                    f"archive view {vname!r} exposes unexpected columns: {sorted(unexpected)}"
                )

        return {
            "ok": True,
            "schema_version": schema_version,
            "query_only": True,
            "views": sorted(v for v in views if v in ARCHIVE_VIEW_ALLOWLISTS),
        }
    finally:
        conn.close()


# ---- internal helpers ----------------------------------------------------------------------


def _temp_views(conn: sqlite3.Connection) -> set[str]:
    return {
        r[0] for r in conn.execute("SELECT name FROM sqlite_temp_master WHERE type='view'").fetchall()
    }


def _parse_json_obj(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def _is_view_once_flags(wrapper_flags: Dict[str, Any], att_view_once: bool = False) -> bool:
    return bool(
        att_view_once
        or wrapper_flags.get("is_view_once")
        or wrapper_flags.get("is_view_once_v2")
        or wrapper_flags.get("is_view_once_v2_ext")
    )


def _is_ephemeral_flags(wrapper_flags: Dict[str, Any], ephem_seconds: int = 0) -> bool:
    return bool(wrapper_flags.get("is_ephemeral") or (ephem_seconds and ephem_seconds > 0))


def _verified_phone_for_jid(conn: sqlite3.Connection, jid: str, tviews: set[str]) -> Optional[str]:
    direct = wa._verified_phone_from_jid(jid)
    if direct:
        return direct
    if jid and jid.endswith("@lid") and "identity_aliases" in tviews:
        row = conn.execute(
            "SELECT pn_jid FROM identity_aliases WHERE lid_jid = ? AND is_active = 1 LIMIT 1",
            (jid,),
        ).fetchone()
        if row and row[0]:
            return wa._verified_phone_from_jid(row[0])
    return None


def _best_display_name(
    conn: sqlite3.Connection,
    jid: str,
    fallback_name: Optional[str],
    tviews: set[str],
) -> Optional[str]:
    candidates = wa._expand_contact_candidates(conn, jid)
    if candidates and "identity_names" in tviews:
        placeholders = ",".join("?" for _ in candidates)
        row = conn.execute(
            f"SELECT name FROM identity_names "
            f"WHERE jid IN ({placeholders}) AND name IS NOT NULL AND trim(name) != '' "
            f"ORDER BY confidence DESC, updated_at DESC LIMIT 1",
            tuple(candidates),
        ).fetchone()
        if row and row[0]:
            return row[0]
    if fallback_name and fallback_name.strip():
        return fallback_name
    if candidates:
        placeholders = ",".join("?" for _ in candidates)
        row = conn.execute(
            f"SELECT name FROM chats "
            f"WHERE jid IN ({placeholders}) AND name IS NOT NULL AND trim(name) != '' "
            f"LIMIT 1",
            tuple(candidates),
        ).fetchone()
        if row and row[0]:
            return row[0]
    return fallback_name


def _format_ts_short(raw: Optional[str]) -> str:
    dt = wa._parse_ts(raw)
    if dt is None:
        return ""
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _attachments_for_event(
    conn: sqlite3.Connection,
    event_id: Optional[int],
    chat_jid: str,
    message_id: str,
    tviews: set[str],
) -> List[Dict[str, Any]]:
    if "media_attachments" not in tviews:
        return []
    if event_id is not None:
        rows = conn.execute(
            """
            SELECT attachment_id, event_id, ordinal, media_kind, mime_type, detected_mime,
                   original_filename, file_length, actual_bytes, status,
                   is_view_once, is_ptt, is_animated, failure_code
            FROM media_attachments
            WHERE event_id = ?
            ORDER BY ordinal ASC
            """,
            (event_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT attachment_id, event_id, ordinal, media_kind, mime_type, detected_mime,
                   original_filename, file_length, actual_bytes, status,
                   is_view_once, is_ptt, is_animated, failure_code
            FROM media_attachments
            WHERE chat_jid = ? AND message_id = ?
            ORDER BY event_id DESC, ordinal ASC
            """,
            (chat_jid, message_id),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for r in rows:
        fc = str(r[13] or "").strip().lower()
        st = str(r[9] or "").strip().lower()
        if fc in ("blocked", "forbidden") or st in ("blocked", "forbidden"):
            continue
        out.append(
            {
                "attachment_id": r[0],
                "revision_id": r[1],
                "index": r[2],
                "media_kind": r[3],
                "mime_type": r[5] or r[4] or "",
                "original_filename": sanitize_display_filename(r[6]),
                "file_length": int(r[7] or 0),
                "actual_bytes": int(r[8] or 0),
                "status": r[9] or "",
                "is_view_once": bool(r[10]),
                "is_ptt": bool(r[11]),
                "is_animated": bool(r[12]),
                "failure_code": r[13] or "",
            }
        )
    return out


def _build_archive_message_dict(
    conn: sqlite3.Connection,
    row: Tuple,
    tviews: set[str],
    sender_cache: Dict[str, str],
) -> Dict[str, Any]:
    """Convert a unified message_state + chats row into a structured safe dict."""
    (
        eff_ts,
        sender_jid,
        chat_name,
        content,
        is_from_me,
        chat_jid,
        message_id,
        media_type,
        availability,
        original_available,
        is_revoked,
        revoked_timestamp,
        is_edited,
        edit_count,
        deleted_for_me,
        wrapper_flags_raw,
        ephem_seconds,
        unavailable_type,
        current_rev_id,
    ) = row

    wflags = _parse_json_obj(wrapper_flags_raw)
    attachments = _attachments_for_event(conn, current_rev_id, chat_jid, message_id, tviews)
    if not attachments and current_rev_id is not None and "media_attachments" in tviews:
        # Fallback: original revision might hold the attachment even if latest edit had text only
        attachments = _attachments_for_event(conn, None, chat_jid, message_id, tviews)

    att_view_once = any(a["is_view_once"] for a in attachments)
    is_view_once = _is_view_once_flags(wflags, att_view_once)
    is_ephemeral = _is_ephemeral_flags(wflags, int(ephem_seconds or 0))

    if bool(is_from_me):
        sender_name = "Me"
    else:
        skey = sender_jid or ""
        if skey not in sender_cache:
            resolved = _best_display_name(conn, skey, None, tviews)
            sender_cache[skey] = resolved or skey
        sender_name = sender_cache[skey]

    parsed_ts = wa._parse_ts(eff_ts)
    ts_iso = parsed_ts.isoformat() if parsed_ts else (eff_ts or "")

    return {
        "id": message_id,
        "chat_jid": chat_jid,
        "chat_name": chat_name,
        "sender": sender_jid or "",
        "sender_name": sender_name,
        "is_from_me": bool(is_from_me),
        "timestamp": ts_iso,
        "content": content if content is not None else "",
        "media_type": media_type or None,
        "availability": availability or "available",
        "original_available": bool(original_available),
        "is_revoked": bool(is_revoked),
        "revoked_timestamp": revoked_timestamp or None,
        "is_edited": bool(is_edited),
        "edit_count": int(edit_count or 0),
        "deleted_for_me": bool(deleted_for_me),
        "is_view_once": is_view_once,
        "is_ephemeral": is_ephemeral,
        "ephemeral_expiration_seconds": int(ephem_seconds or 0),
        "unavailable_type": unavailable_type or "",
        "current_revision_id": current_rev_id,
        "attachments": attachments,
    }


def _format_archive_message_line(msg: Dict[str, Any], show_chat_info: bool = True) -> str:
    ts_disp = _format_ts_short(msg.get("timestamp")) or str(msg.get("timestamp") or "")
    header = f"[{ts_disp}] "
    if show_chat_info and msg.get("chat_name"):
        header += f"Chat: {msg['chat_name']} ({msg['chat_jid']}) "
    elif show_chat_info:
        header += f"Chat: {msg['chat_jid']} "
    header += f"[id: {msg['id']}] From: {msg['sender_name']}: "

    markers: List[str] = []
    if msg.get("is_revoked"):
        rev_ts = _format_ts_short(msg.get("revoked_timestamp"))
        del_tag = f"[DELETED {rev_ts}]" if rev_ts else "[DELETED]"
        has_preserved = bool(
            msg.get("original_available") or msg.get("content") or msg.get("attachments")
        )
        pres_tag = "[original preserved]" if has_preserved else "[original unavailable]"
        markers.append(f"{del_tag} {pres_tag}")
    elif msg.get("availability") in ("unavailable", "undecryptable"):
        utype = msg.get("unavailable_type") or msg.get("availability")
        markers.append(f"[UNAVAILABLE: {utype}]")

    if msg.get("deleted_for_me"):
        markers.append("[DELETED-FOR-ME]")

    if msg.get("is_edited") and int(msg.get("edit_count") or 0) > 0:
        markers.append(f"[EDITED ×{msg['edit_count']}]")

    if msg.get("is_view_once"):
        markers.append("[VIEW-ONCE]")

    if msg.get("is_ephemeral"):
        markers.append("[EPHEMERAL]")

    atts = msg.get("attachments") or []
    if atts:
        for att in atts:
            mkind = att.get("media_kind") or msg.get("media_type") or "media"
            fname = sanitize_display_filename(att.get("original_filename"))
            status = att.get("status") or "unknown"
            if fname:
                markers.append(f"[{mkind}: {fname} - {status}]")
            else:
                markers.append(f"[{mkind} - {status}]")
    elif msg.get("media_type"):
        markers.append(f"[{msg['media_type']}]")

    prefix = (" ".join(markers) + " ") if markers else ""
    body = msg.get("content") or ""
    return f"{header}{prefix}{body}\n"


def _build_chat_dict(
    conn: sqlite3.Connection,
    jid: str,
    raw_name: Optional[str],
    raw_last_ts: Optional[str],
    include_last_message: bool,
    tviews: set[str],
) -> Dict[str, Any]:
    name = _best_display_name(conn, jid, raw_name, tviews)
    is_group = jid.endswith("@g.us")
    phone = None if is_group else _verified_phone_for_jid(conn, jid, tviews)
    dt = wa._parse_ts(raw_last_ts)
    ts_iso = dt.isoformat() if dt else None

    last_message: Optional[str] = None
    last_sender: Optional[str] = None
    last_is_from_me: Optional[bool] = None

    if include_last_message:
        if "message_state" in tviews:
            row = conn.execute(
                f"""
                SELECT ms.current_content, ms.sender_jid, ms.is_from_me,
                       ms.is_revoked, ms.original_available, ms.is_edited, ms.edit_count,
                       ms.current_media_type
                FROM message_state ms
                WHERE ms.chat_jid = ?
                ORDER BY julianday({_EFF_TS_EXPR}) DESC, {_EFF_TS_EXPR} DESC, ms.message_id DESC
                LIMIT 1
                """,
                (jid,),
            ).fetchone()
            if row:
                content, sender_jid, is_from_me, is_rev, orig_avail, is_ed, ed_cnt, mtype = row
                tags: List[str] = []
                if is_rev:
                    tags.append("[DELETED]")
                if is_ed and ed_cnt:
                    tags.append(f"[EDITED ×{ed_cnt}]")
                if mtype and not content:
                    tags.append(f"[{mtype}]")
                preview = content or ""
                if tags:
                    preview = (" ".join(tags) + (" " + preview if preview else "")).strip()
                last_message = preview
                last_sender = sender_jid or ""
                last_is_from_me = bool(is_from_me)
        else:
            row = conn.execute(
                """
                SELECT content, sender, is_from_me
                FROM messages
                WHERE chat_jid = ?
                ORDER BY julianday(timestamp) DESC, timestamp DESC, id DESC
                LIMIT 1
                """,
                (jid,),
            ).fetchone()
            if row:
                last_message = row[0]
                last_sender = row[1]
                last_is_from_me = bool(row[2]) if row[2] is not None else None

    return {
        "jid": jid,
        "name": name,
        "is_group": is_group,
        "phone_number": phone,
        "last_message_time": ts_iso,
        "last_message": last_message,
        "last_sender": last_sender,
        "last_is_from_me": last_is_from_me,
    }


# ---- public archive query API --------------------------------------------------------------


def search_contacts(
    query: str,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Search unblocked contacts resolving verified PN/LID aliases.

    Unresolved LIDs NEVER populate phone_number.
    """
    q_clean = (query or "").strip()
    if not q_clean:
        return []
    q_digits = wa._normalize_phone_digits(q_clean)
    pat = f"%{_escape_like_local(q_clean)}%"
    digits_pat = f"%{_escape_like_local(q_digits)}%" if q_digits else pat

    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        has_aliases = "identity_aliases" in tviews
        has_names = "identity_names" in tviews

        matched_jids: set[str] = set()

        # 1. Direct chat matches (exclude groups, broadcasts, newsletters)
        rows = conn.execute(
            """
            SELECT jid FROM chats
            WHERE (LOWER(COALESCE(name, '')) LIKE LOWER(?) ESCAPE '\\'
                   OR LOWER(jid) LIKE LOWER(?) ESCAPE '\\'
                   OR LOWER(jid) LIKE LOWER(?) ESCAPE '\\')
              AND jid NOT LIKE '%@g.us'
              AND jid NOT LIKE '%@broadcast'
              AND jid NOT LIKE '%@newsletter'
            LIMIT 100
            """,
            (pat, pat, digits_pat),
        ).fetchall()
        for (jid,) in rows:
            matched_jids.add(jid)

        # 2. identity_names matches
        if has_names:
            rows = conn.execute(
                """
                SELECT DISTINCT jid FROM identity_names
                WHERE LOWER(name) LIKE LOWER(?) ESCAPE '\\'
                  AND jid NOT LIKE '%@g.us'
                  AND jid NOT LIKE '%@broadcast'
                  AND jid NOT LIKE '%@newsletter'
                LIMIT 100
                """,
                (pat,),
            ).fetchall()
            for (jid,) in rows:
                matched_jids.add(jid)

        # 3. identity_aliases matches (allows finding LID chat via PN digits or vice versa)
        if has_aliases:
            rows = conn.execute(
                """
                SELECT pn_jid, lid_jid FROM identity_aliases
                WHERE is_active = 1
                  AND (LOWER(pn_jid) LIKE LOWER(?) ESCAPE '\\'
                       OR LOWER(pn_jid) LIKE LOWER(?) ESCAPE '\\'
                       OR LOWER(lid_jid) LIKE LOWER(?) ESCAPE '\\')
                LIMIT 100
                """,
                (pat, digits_pat, pat),
            ).fetchall()
            for pn_jid, lid_jid in rows:
                if pn_jid:
                    matched_jids.add(pn_jid)
                if lid_jid:
                    matched_jids.add(lid_jid)

        if not matched_jids:
            return []

        # Deduplicate verified PN <-> LID alias pairs into single contact entries
        visible_chats = {
            r[0]: r[1]
            for r in conn.execute("SELECT jid, name FROM chats").fetchall()
        }
        pn_to_lid: Dict[str, str] = {}
        lid_to_pn: Dict[str, str] = {}
        if has_aliases:
            for pn_jid, lid_jid in conn.execute(
                "SELECT pn_jid, lid_jid FROM identity_aliases WHERE is_active = 1"
            ).fetchall():
                pn_to_lid[pn_jid] = lid_jid
                lid_to_pn[lid_jid] = pn_jid

        deduped: Dict[str, Dict[str, Any]] = {}
        for jid in sorted(matched_jids):
            if jid.endswith("@g.us") or jid.endswith("@broadcast") or jid.endswith("@newsletter"):
                continue
            pn_jid: Optional[str] = None
            lid_jid: Optional[str] = None
            if jid.endswith("@s.whatsapp.net"):
                pn_jid = jid
                lid_jid = pn_to_lid.get(jid)
            elif jid.endswith("@lid"):
                lid_jid = jid
                pn_jid = lid_to_pn.get(jid)

            # Canonical key groups PN+LID into one contact
            key = pn_jid or lid_jid or jid
            if key in deduped:
                continue

            # Prefer an existing chat JID if present (prefer PN chat, else LID chat, else jid)
            if pn_jid and pn_jid in visible_chats:
                canonical_jid = pn_jid
            elif lid_jid and lid_jid in visible_chats:
                canonical_jid = lid_jid
            else:
                canonical_jid = pn_jid or jid

            fallback_name = visible_chats.get(canonical_jid)
            if not fallback_name and pn_jid:
                fallback_name = visible_chats.get(pn_jid)
            if not fallback_name and lid_jid:
                fallback_name = visible_chats.get(lid_jid)

            best_name = _best_display_name(conn, canonical_jid, fallback_name, tviews)
            phone = wa._verified_phone_from_jid(pn_jid) if pn_jid else None
            is_unresolved_lid = bool(lid_jid and not pn_jid)

            deduped[key] = {
                "jid": canonical_jid,
                "name": best_name,
                "phone_number": phone,
                "pn_jid": pn_jid,
                "lid_jid": lid_jid,
                "is_unresolved_lid": is_unresolved_lid,
            }

        results = sorted(
            deduped.values(),
            key=lambda c: ((c["name"] or "").lower(), c["jid"]),
        )
        return results[:50]
    finally:
        conn.close()


def _escape_like_local(s: str) -> str:
    return wa._escape_like(s)


def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active",
    include_dms: bool = True,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """List visible chats (groups and optionally DMs) with optional last message preview."""
    if sort_by not in ("last_active", "name"):
        raise ValueError("sort_by must be 'last_active' or 'name'")

    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        has_aliases = "identity_aliases" in tviews
        has_names = "identity_names" in tviews

        where_clauses: List[str] = []
        params: List[Any] = []

        if not include_dms:
            where_clauses.append("chats.jid LIKE '%@g.us'")

        if query:
            pat = f"%{_escape_like_local(query)}%"
            q_parts = [
                "LOWER(COALESCE(chats.name, '')) LIKE LOWER(?) ESCAPE '\\'",
                "LOWER(chats.jid) LIKE LOWER(?) ESCAPE '\\'",
            ]
            params.extend([pat, pat])
            if has_names:
                q_parts.append(
                    "EXISTS (SELECT 1 FROM identity_names _in "
                    "WHERE _in.jid = chats.jid AND LOWER(_in.name) LIKE LOWER(?) ESCAPE '\\')"
                )
                params.append(pat)
            if has_aliases:
                q_parts.append(
                    "EXISTS (SELECT 1 FROM identity_aliases _ia "
                    "WHERE (_ia.pn_jid = chats.jid OR _ia.lid_jid = chats.jid) "
                    "AND (LOWER(_ia.pn_jid) LIKE LOWER(?) ESCAPE '\\' "
                    "OR LOWER(_ia.lid_jid) LIKE LOWER(?) ESCAPE '\\'))"
                )
                params.extend([pat, pat])
                if has_names:
                    q_parts.append(
                        "EXISTS (SELECT 1 FROM identity_aliases _ia2 "
                        "JOIN identity_names _in2 ON (_in2.jid = _ia2.pn_jid OR _in2.jid = _ia2.lid_jid) "
                        "WHERE (_ia2.pn_jid = chats.jid OR _ia2.lid_jid = chats.jid) "
                        "AND LOWER(_in2.name) LIKE LOWER(?) ESCAPE '\\')"
                    )
                    params.append(pat)
            where_clauses.append("(" + " OR ".join(q_parts) + ")")

        sql_parts = ["SELECT chats.jid, chats.name, chats.last_message_time FROM chats"]
        if where_clauses:
            sql_parts.append("WHERE " + " AND ".join(where_clauses))

        if sort_by == "last_active":
            sql_parts.append(
                "ORDER BY (chats.last_message_time IS NULL) ASC, "
                "julianday(chats.last_message_time) DESC, chats.last_message_time DESC, chats.jid ASC"
            )
        else:
            sql_parts.append("ORDER BY LOWER(COALESCE(chats.name, '')) ASC, chats.jid ASC")

        offset = max(0, page) * max(0, limit)
        sql_parts.append("LIMIT ? OFFSET ?")
        params.extend([limit, offset])

        rows = conn.execute(" ".join(sql_parts), tuple(params)).fetchall()
        return [
            _build_chat_dict(conn, r[0], r[1], r[2], include_last_message, tviews)
            for r in rows
        ]
    finally:
        conn.close()


def get_chat(
    chat_jid: str,
    include_last_message: bool = True,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Get chat metadata by JID."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        row = conn.execute(
            "SELECT jid, name, last_message_time FROM chats WHERE jid = ? LIMIT 1",
            (chat_jid,),
        ).fetchone()
        if not row:
            return None
        return _build_chat_dict(conn, row[0], row[1], row[2], include_last_message, tviews)
    finally:
        conn.close()


def get_direct_chat_by_contact(
    sender_phone_number: str,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Get direct chat by verified phone number (supporting verified PN <-> LID alias resolution)."""
    digits = wa._normalize_phone_digits(sender_phone_number)
    if not digits:
        return None
    pn_jid = f"{digits}@s.whatsapp.net"

    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        candidates = wa._expand_contact_candidates(conn, pn_jid)
        chat_candidates = [c for c in candidates if "@" in c and not c.endswith("@g.us")]
        if not chat_candidates:
            return None
        placeholders = ",".join("?" for _ in chat_candidates)
        row = conn.execute(
            f"""
            SELECT jid, name, last_message_time
            FROM chats
            WHERE jid IN ({placeholders})
              AND jid NOT LIKE '%@g.us'
            ORDER BY (last_message_time IS NULL) ASC,
                     julianday(last_message_time) DESC,
                     (jid LIKE '%@s.whatsapp.net') DESC,
                     jid ASC
            LIMIT 1
            """,
            tuple(chat_candidates),
        ).fetchone()
        if not row:
            return None
        return _build_chat_dict(conn, row[0], row[1], row[2], True, tviews)
    finally:
        conn.close()


def get_contact_chats(
    jid: str,
    limit: int = 20,
    page: int = 0,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Get all visible chats involving a contact (resolving verified PN/LID aliases)."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        candidates = wa._expand_contact_candidates(conn, jid)
        if not candidates:
            return []
        placeholders = ",".join("?" for _ in candidates)
        offset = max(0, page) * max(0, limit)

        if "message_state" in tviews:
            msg_exists = (
                f"EXISTS (SELECT 1 FROM message_state ms "
                f"WHERE ms.chat_jid = chats.jid AND ms.sender_jid IN ({placeholders}))"
            )
        else:
            msg_exists = (
                f"EXISTS (SELECT 1 FROM messages m "
                f"WHERE m.chat_jid = chats.jid AND m.sender IN ({placeholders}))"
            )

        rows = conn.execute(
            f"""
            SELECT chats.jid, chats.name, chats.last_message_time
            FROM chats
            WHERE chats.jid IN ({placeholders}) OR {msg_exists}
            ORDER BY (chats.last_message_time IS NULL) ASC,
                     julianday(chats.last_message_time) DESC,
                     chats.last_message_time DESC,
                     chats.jid ASC
            LIMIT ? OFFSET ?
            """,
            tuple(candidates) + tuple(candidates) + (limit, offset),
        ).fetchall()
        return [_build_chat_dict(conn, r[0], r[1], r[2], True, tviews) for r in rows]
    finally:
        conn.close()


def _select_state_message_columns() -> str:
    return (
        f"{_EFF_TS_EXPR} AS eff_ts, ms.sender_jid, c.name, ms.current_content, "
        "ms.is_from_me, c.jid, ms.message_id, ms.current_media_type, "
        "ms.availability, ms.original_available, ms.is_revoked, ms.revoked_timestamp, "
        "ms.is_edited, ms.edit_count, ms.deleted_for_me, ms.wrapper_flags, "
        "ms.ephemeral_expiration_seconds, ms.unavailable_type, ms.current_revision_event_id"
    )


def _get_message_context_on_archive_conn(
    conn: sqlite3.Connection,
    message_id: str,
    before: int,
    after: int,
    chat_jid: Optional[str],
    tviews: set[str],
    sender_cache: Dict[str, str],
) -> Dict[str, Any]:
    if "message_state" not in tviews:
        ctx = wa._get_message_context_on_conn(conn, message_id, before=before, after=after, chat_jid=chat_jid)

        def _legacy_to_dict(m: wa.Message) -> Dict[str, Any]:
            sname = "Me" if m.is_from_me else (
                sender_cache.setdefault(m.sender, _best_display_name(conn, m.sender, None, tviews) or m.sender)
            )
            return {
                "id": m.id,
                "chat_jid": m.chat_jid,
                "chat_name": m.chat_name,
                "sender": m.sender,
                "sender_name": sname,
                "is_from_me": m.is_from_me,
                "timestamp": m.timestamp.isoformat(),
                "content": m.content,
                "media_type": m.media_type,
                "availability": "legacy_snapshot",
                "original_available": True,
                "is_revoked": False,
                "revoked_timestamp": None,
                "is_edited": False,
                "edit_count": 0,
                "deleted_for_me": False,
                "is_view_once": False,
                "is_ephemeral": False,
                "ephemeral_expiration_seconds": 0,
                "unavailable_type": "",
                "current_revision_id": None,
                "attachments": [],
            }

        return {
            "message": _legacy_to_dict(ctx.message),
            "before": [_legacy_to_dict(m) for m in ctx.before],
            "after": [_legacy_to_dict(m) for m in ctx.after],
        }

    cols = _select_state_message_columns()
    if chat_jid:
        rows = conn.execute(
            f"SELECT {cols} FROM message_state ms JOIN chats c ON ms.chat_jid = c.jid "
            "WHERE ms.chat_jid = ? AND ms.message_id = ? LIMIT 1",
            (chat_jid, message_id),
        ).fetchall()
    else:
        rows = conn.execute(
            f"SELECT {cols} FROM message_state ms JOIN chats c ON ms.chat_jid = c.jid "
            "WHERE ms.message_id = ? LIMIT 2",
            (message_id,),
        ).fetchall()

    if not rows:
        raise ValueError(f"Message with ID {message_id} not found")
    if len(rows) > 1:
        raise ValueError(f"Ambiguous message_id {message_id!r} found in multiple chats; specify chat_jid")

    target_row = rows[0]
    target_ts_raw = target_row[0]
    target_chat = target_row[5]
    target_id = target_row[6]
    target_msg = _build_archive_message_dict(conn, target_row, tviews, sender_cache)

    before_msgs: List[Dict[str, Any]] = []
    if before > 0:
        b_rows = conn.execute(
            f"""
            SELECT {cols}
            FROM message_state ms
            JOIN chats c ON ms.chat_jid = c.jid
            WHERE ms.chat_jid = ?
              AND (
                  julianday({_EFF_TS_EXPR}) < julianday(?)
                  OR (julianday({_EFF_TS_EXPR}) = julianday(?) AND ({_EFF_TS_EXPR} < ? OR ({_EFF_TS_EXPR} = ? AND ms.message_id < ?)))
              )
            ORDER BY julianday({_EFF_TS_EXPR}) DESC, {_EFF_TS_EXPR} DESC, ms.message_id DESC
            LIMIT ?
            """,
            (target_chat, target_ts_raw, target_ts_raw, target_ts_raw, target_ts_raw, target_id, before),
        ).fetchall()
        before_msgs = [_build_archive_message_dict(conn, r, tviews, sender_cache) for r in reversed(b_rows)]

    after_msgs: List[Dict[str, Any]] = []
    if after > 0:
        a_rows = conn.execute(
            f"""
            SELECT {cols}
            FROM message_state ms
            JOIN chats c ON ms.chat_jid = c.jid
            WHERE ms.chat_jid = ?
              AND (
                  julianday({_EFF_TS_EXPR}) > julianday(?)
                  OR (julianday({_EFF_TS_EXPR}) = julianday(?) AND ({_EFF_TS_EXPR} > ? OR ({_EFF_TS_EXPR} = ? AND ms.message_id > ?)))
              )
            ORDER BY julianday({_EFF_TS_EXPR}) ASC, {_EFF_TS_EXPR} ASC, ms.message_id ASC
            LIMIT ?
            """,
            (target_chat, target_ts_raw, target_ts_raw, target_ts_raw, target_ts_raw, target_id, after),
        ).fetchall()
        after_msgs = [_build_archive_message_dict(conn, r, tviews, sender_cache) for r in a_rows]

    return {"message": target_msg, "before": before_msgs, "after": after_msgs}


def get_message_context(
    message_id: str,
    before: int = 5,
    after: int = 5,
    chat_jid: Optional[str] = None,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Get surrounding message context using composite (chat_jid, message_id) lookup."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        return _get_message_context_on_archive_conn(
            conn, message_id, before=before, after=after, chat_jid=chat_jid, tviews=tviews, sender_cache={}
        )
    finally:
        conn.close()


def list_messages(
    after: Optional[str] = None,
    before: Optional[str] = None,
    sender_phone_number: Optional[str] = None,
    chat_jid: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_context: bool = True,
    context_before: int = 1,
    context_after: int = 1,
    include_dms: bool = True,
    deleted_only: bool = False,
    edited_only: bool = False,
    include_deleted: bool = True,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> str:
    """List archive messages with DM, anti-delete, edit, view-once, ephemeral, and media markers."""
    after_iso: Optional[str] = None
    if after:
        try:
            after_iso = datetime.fromisoformat(after).isoformat()
        except ValueError:
            raise ValueError(
                f"Invalid date format for 'after': {after}. Please use ISO-8601 format."
            ) from None

    before_iso: Optional[str] = None
    if before:
        try:
            before_iso = datetime.fromisoformat(before).isoformat()
        except ValueError:
            raise ValueError(
                f"Invalid date format for 'before': {before}. Please use ISO-8601 format."
            ) from None

    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        sender_cache: Dict[str, str] = {}

        if "message_state" not in tviews:
            # Legacy schema fallback
            if deleted_only or edited_only:
                return "No messages to display."
            where_clauses: List[str] = []
            params: List[Any] = []
            if not include_dms:
                where_clauses.append("messages.chat_jid LIKE '%@g.us'")
            if after_iso:
                where_clauses.append("julianday(messages.timestamp) > julianday(?)")
                params.append(after_iso)
            if before_iso:
                where_clauses.append("julianday(messages.timestamp) < julianday(?)")
                params.append(before_iso)
            if sender_phone_number:
                cands = wa._expand_contact_candidates(conn, sender_phone_number)
                if not cands:
                    return "No messages to display."
                ph = ",".join("?" for _ in cands)
                where_clauses.append(f"messages.sender IN ({ph})")
                params.extend(cands)
            if chat_jid:
                where_clauses.append("messages.chat_jid = ?")
                params.append(chat_jid)
            if query:
                where_clauses.append("LOWER(COALESCE(messages.content, '')) LIKE LOWER(?) ESCAPE '\\'")
                params.append(f"%{_escape_like_local(query)}%")

            sql_parts = [
                "SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
                "messages.is_from_me, chats.jid, messages.id, messages.media_type "
                "FROM messages JOIN chats ON messages.chat_jid = chats.jid"
            ]
            if where_clauses:
                sql_parts.append("WHERE " + " AND ".join(where_clauses))
            offset = max(0, page) * max(0, limit)
            sql_parts.append("ORDER BY julianday(messages.timestamp) DESC, messages.timestamp DESC, messages.id DESC")
            sql_parts.append("LIMIT ? OFFSET ?")
            params.extend([limit, offset])

            rows = conn.execute(" ".join(sql_parts), tuple(params)).fetchall()
            if not rows:
                return "No messages to display."
            out_lines: List[str] = []
            for r in rows:
                if include_context:
                    ctx = _get_message_context_on_archive_conn(
                        conn, r[6], context_before, context_after, r[5], tviews, sender_cache
                    )
                    for item in [*ctx["before"], ctx["message"], *ctx["after"]]:
                        out_lines.append(_format_archive_message_line(item, show_chat_info=True))
                else:
                    m = wa._row_to_message(r)
                    sname = "Me" if m.is_from_me else (
                        sender_cache.setdefault(m.sender, _best_display_name(conn, m.sender, None, tviews) or m.sender)
                    )
                    item = {
                        "id": m.id,
                        "chat_jid": m.chat_jid,
                        "chat_name": m.chat_name,
                        "sender": m.sender,
                        "sender_name": sname,
                        "is_from_me": m.is_from_me,
                        "timestamp": m.timestamp.isoformat(),
                        "content": m.content,
                        "media_type": m.media_type,
                        "attachments": [],
                    }
                    out_lines.append(_format_archive_message_line(item, show_chat_info=True))
            return "".join(out_lines)

        where_clauses = []
        params = []

        if not include_dms:
            where_clauses.append("ms.chat_jid LIKE '%@g.us'")

        if deleted_only:
            where_clauses.append("(ms.is_revoked = 1 OR ms.deleted_for_me = 1)")
        elif not include_deleted:
            where_clauses.append("(ms.is_revoked = 0 AND ms.deleted_for_me = 0)")

        if edited_only:
            where_clauses.append("ms.is_edited = 1")

        if after_iso:
            where_clauses.append(f"julianday({_EFF_TS_EXPR}) > julianday(?)")
            params.append(after_iso)

        if before_iso:
            where_clauses.append(f"julianday({_EFF_TS_EXPR}) < julianday(?)")
            params.append(before_iso)

        if sender_phone_number:
            cands = wa._expand_contact_candidates(conn, sender_phone_number)
            if not cands:
                return "No messages to display."
            ph = ",".join("?" for _ in cands)
            where_clauses.append(f"ms.sender_jid IN ({ph})")
            params.extend(cands)

        if chat_jid:
            where_clauses.append("ms.chat_jid = ?")
            params.append(chat_jid)

        if query:
            pat = f"%{_escape_like_local(query)}%"
            if "message_events" in tviews:
                where_clauses.append(
                    "(LOWER(COALESCE(ms.current_content, '')) LIKE LOWER(?) ESCAPE '\\' "
                    "OR EXISTS (SELECT 1 FROM message_events me "
                    "WHERE me.chat_jid = ms.chat_jid AND me.message_id = ms.message_id "
                    "AND LOWER(COALESCE(me.normalized_text, '')) LIKE LOWER(?) ESCAPE '\\'))"
                )
                params.extend([pat, pat])
            else:
                where_clauses.append("LOWER(COALESCE(ms.current_content, '')) LIKE LOWER(?) ESCAPE '\\'")
                params.append(pat)

        cols = _select_state_message_columns()
        sql_parts = [f"SELECT {cols} FROM message_state ms JOIN chats c ON ms.chat_jid = c.jid"]
        if where_clauses:
            sql_parts.append("WHERE " + " AND ".join(where_clauses))
        offset = max(0, page) * max(0, limit)
        sql_parts.append(f"ORDER BY julianday({_EFF_TS_EXPR}) DESC, {_EFF_TS_EXPR} DESC, ms.message_id DESC")
        sql_parts.append("LIMIT ? OFFSET ?")
        params.extend([limit, offset])

        rows = conn.execute(" ".join(sql_parts), tuple(params)).fetchall()
        if not rows:
            return "No messages to display."

        msgs = [_build_archive_message_dict(conn, r, tviews, sender_cache) for r in rows]
        if include_context:
            lines: List[str] = []
            for m in msgs:
                ctx = _get_message_context_on_archive_conn(
                    conn, m["id"], context_before, context_after, m["chat_jid"], tviews, sender_cache
                )
                for item in [*ctx["before"], ctx["message"], *ctx["after"]]:
                    lines.append(_format_archive_message_line(item, show_chat_info=True))
            return "".join(lines)

        return "".join(_format_archive_message_line(m, show_chat_info=True) for m in msgs)
    finally:
        conn.close()


def get_last_interaction(
    jid: str,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Optional[str]:
    """Get most recent visible message involving the contact (resolving verified PN/LID aliases)."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        candidates = wa._expand_contact_candidates(conn, jid)
        if not candidates:
            return None
        ph = ",".join("?" for _ in candidates)
        sender_cache: Dict[str, str] = {}

        if "message_state" in tviews:
            cols = _select_state_message_columns()
            row = conn.execute(
                f"""
                SELECT {cols}
                FROM message_state ms
                JOIN chats c ON ms.chat_jid = c.jid
                WHERE ms.sender_jid IN ({ph}) OR c.jid IN ({ph})
                ORDER BY julianday({_EFF_TS_EXPR}) DESC, {_EFF_TS_EXPR} DESC, ms.message_id DESC
                LIMIT 1
                """,
                tuple(candidates) + tuple(candidates),
            ).fetchone()
            if not row:
                return None
            msg = _build_archive_message_dict(conn, row, tviews, sender_cache)
            return _format_archive_message_line(msg, show_chat_info=True)

        row = conn.execute(
            f"""
            SELECT m.timestamp, m.sender, c.name, m.content, m.is_from_me, c.jid, m.id, m.media_type
            FROM messages m
            JOIN chats c ON m.chat_jid = c.jid
            WHERE m.sender IN ({ph}) OR c.jid IN ({ph})
            ORDER BY julianday(m.timestamp) DESC, m.timestamp DESC, m.id DESC
            LIMIT 1
            """,
            tuple(candidates) + tuple(candidates),
        ).fetchone()
        if not row:
            return None
        m = wa._row_to_message(row)
        sname = "Me" if m.is_from_me else (_best_display_name(conn, m.sender, None, tviews) or m.sender)
        return wa.format_message(m, show_chat_info=True, sender_name_override=sname)
    finally:
        conn.close()


def get_message_revisions(
    chat_jid: str,
    message_id: str,
    limit: int = 20,
    page: int = 0,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Return paginated revision history (original, edits, revokes, safe attachment metadata)."""
    not_found = {
        "found": False,
        "chat_jid": chat_jid,
        "message_id": message_id,
        "total_revisions": 0,
        "limit": limit,
        "page": page,
        "revisions": [],
    }
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        if "message_state" not in tviews or "message_events" not in tviews:
            return not_found

        row = conn.execute(
            """
            SELECT ms.chat_jid, c.name, ms.message_id, ms.sender_jid, ms.is_from_me,
                   ms.availability, ms.original_available,
                   ms.is_revoked, ms.revoked_kind, ms.revoked_timestamp,
                   ms.is_edited, ms.edit_count, ms.deleted_for_me,
                   ms.wrapper_flags, ms.ephemeral_expiration_seconds,
                   ms.current_revision_event_id, ms.current_content, ms.current_media_type
            FROM message_state ms
            JOIN chats c ON ms.chat_jid = c.jid
            WHERE ms.chat_jid = ? AND ms.message_id = ?
            LIMIT 1
            """,
            (chat_jid, message_id),
        ).fetchone()
        if not row:
            return not_found

        (
            r_chat_jid,
            r_chat_name,
            r_msg_id,
            r_sender_jid,
            r_is_from_me,
            r_avail,
            r_orig_avail,
            r_is_rev,
            r_rev_kind,
            r_rev_ts,
            r_is_ed,
            r_ed_cnt,
            r_del_me,
            r_wflags_raw,
            r_ephem_sec,
            r_cur_rev_id,
            r_cur_content,
            r_cur_mtype,
        ) = row

        total = int(
            conn.execute(
                "SELECT COUNT(*) FROM message_events WHERE chat_jid = ? AND message_id = ?",
                (chat_jid, message_id),
            ).fetchone()[0]
        )

        offset = max(0, page) * max(0, limit)
        ev_rows = conn.execute(
            """
            SELECT event_id, event_kind, source, actor_jid, is_from_me,
                   event_timestamp, received_at, content_type, normalized_text, payload_json
            FROM message_events
            WHERE chat_jid = ? AND message_id = ?
            ORDER BY julianday(COALESCE(NULLIF(event_timestamp, ''), received_at)) ASC, event_id ASC
            LIMIT ? OFFSET ?
            """,
            (chat_jid, message_id, limit, offset),
        ).fetchall()

        actor_cache: Dict[str, str] = {}

        def _actor_name(ajid: str, from_me: bool) -> str:
            if from_me:
                return "Me"
            if not ajid:
                return ""
            if ajid not in actor_cache:
                actor_cache[ajid] = _best_display_name(conn, ajid, None, tviews) or ajid
            return actor_cache[ajid]

        revisions: List[Dict[str, Any]] = []
        any_att_view_once = False
        for ev in ev_rows:
            ev_id = ev[0]
            atts = _attachments_for_event(conn, ev_id, chat_jid, message_id, tviews)
            if any(a["is_view_once"] for a in atts):
                any_att_view_once = True
            payload_obj = _parse_json_obj(ev[9])
            for fn_key in ("filename", "original_filename"):
                if fn_key in payload_obj and isinstance(payload_obj[fn_key], str):
                    payload_obj[fn_key] = sanitize_display_filename(payload_obj[fn_key])
            revisions.append(
                {
                    "revision_id": ev_id,
                    "event_kind": ev[1],
                    "source": ev[2],
                    "actor_jid": ev[3] or "",
                    "actor_name": _actor_name(ev[3] or "", bool(ev[4])),
                    "is_from_me": bool(ev[4]),
                    "event_timestamp": ev[5] or None,
                    "received_at": ev[6] or None,
                    "content_type": ev[7] or "",
                    "text": ev[8] or "",
                    "payload": payload_obj,
                    "attachments": atts,
                }
            )

        wflags = _parse_json_obj(r_wflags_raw)
        return {
            "found": True,
            "chat_jid": r_chat_jid,
            "chat_name": _best_display_name(conn, r_chat_jid, r_chat_name, tviews),
            "message_id": r_msg_id,
            "sender_jid": r_sender_jid or "",
            "sender_name": _actor_name(r_sender_jid or "", bool(r_is_from_me)),
            "is_from_me": bool(r_is_from_me),
            "availability": r_avail,
            "original_available": bool(r_orig_avail),
            "is_revoked": bool(r_is_rev),
            "revoked_kind": r_rev_kind or "",
            "revoked_timestamp": r_rev_ts or None,
            "is_edited": bool(r_is_ed),
            "edit_count": int(r_ed_cnt or 0),
            "deleted_for_me": bool(r_del_me),
            "is_view_once": _is_view_once_flags(wflags, any_att_view_once),
            "is_ephemeral": _is_ephemeral_flags(wflags, int(r_ephem_sec or 0)),
            "ephemeral_expiration_seconds": int(r_ephem_sec or 0),
            "current_revision_id": r_cur_rev_id,
            "current_content": r_cur_content or "",
            "current_media_type": r_cur_mtype or None,
            "total_revisions": total,
            "limit": limit,
            "page": page,
            "revisions": revisions,
        }
    finally:
        conn.close()


def get_attachment_record(
    chat_jid: str,
    message_id: str,
    revision_id: Optional[int | str] = None,
    index: int = 0,
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Authorize and fetch safe attachment metadata + relative path through scoped views.

    Blocked and nonexistent attachments return identical None.
    """
    if not chat_jid or not message_id or index < 0:
        return None
    parsed_rev_id: Optional[int] = None
    if revision_id is not None and str(revision_id).strip() != "":
        try:
            parsed_rev_id = int(revision_id)
        except (ValueError, TypeError):
            return None
        if parsed_rev_id <= 0:
            return None

    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        if "media_attachments" not in tviews:
            return None

        if parsed_rev_id is not None:
            row = conn.execute(
                """
                SELECT ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id, ma.ordinal,
                       ma.media_kind, ma.mime_type, ma.detected_mime, ma.original_filename,
                       ma.file_length, ma.actual_bytes, ma.actual_sha256,
                       ma.is_view_once, ma.is_ptt, ma.is_animated,
                       ma.local_rel_path, ma.status, ma.attempts, ma.failure_code,
                       ma.created_at, ma.updated_at
                FROM media_attachments ma
                WHERE ma.chat_jid = ? AND ma.message_id = ? AND ma.event_id = ? AND ma.ordinal = ?
                LIMIT 1
                """,
                (chat_jid, message_id, parsed_rev_id, index),
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT ma.attachment_id, ma.event_id, ma.chat_jid, ma.message_id, ma.ordinal,
                       ma.media_kind, ma.mime_type, ma.detected_mime, ma.original_filename,
                       ma.file_length, ma.actual_bytes, ma.actual_sha256,
                       ma.is_view_once, ma.is_ptt, ma.is_animated,
                       ma.local_rel_path, ma.status, ma.attempts, ma.failure_code,
                       ma.created_at, ma.updated_at
                FROM media_attachments ma
                JOIN message_events me
                  ON me.event_id = ma.event_id
                JOIN message_state ms
                  ON ms.chat_jid = ma.chat_jid AND ms.message_id = ma.message_id
                WHERE ma.chat_jid = ? AND ma.message_id = ? AND ma.ordinal = ?
                  AND (ma.event_id = ms.current_revision_event_id
                       OR me.event_kind IN ('original', 'edit', 'legacy_snapshot'))
                ORDER BY COALESCE(ma.event_id = ms.current_revision_event_id, 0) DESC,
                         (me.event_kind != 'legacy_snapshot') DESC,
                         julianday(me.event_timestamp) DESC,
                         ma.event_id DESC
                LIMIT 1
                """,
                (chat_jid, message_id, index),
            ).fetchone()

        if not row:
            return None

        fc_norm = str(row[18] or "").strip().lower()
        st_norm = str(row[16] or "").strip().lower()
        if fc_norm in ("blocked", "forbidden") or st_norm in ("blocked", "forbidden"):
            return None

        return {
            "attachment_id": row[0],
            "revision_id": row[1],
            "chat_jid": row[2],
            "message_id": row[3],
            "index": row[4],
            "media_kind": row[5] or "",
            "mime_type": row[6] or "",
            "detected_mime": row[7] or "",
            "original_filename": sanitize_display_filename(row[8]),
            "file_length": int(row[9] or 0),
            "actual_bytes": int(row[10] or 0),
            "actual_sha256": row[11] or "",
            "is_view_once": bool(row[12]),
            "is_ptt": bool(row[13]),
            "is_animated": bool(row[14]),
            "local_rel_path": row[15] or "",
            "status": row[16] or "",
            "attempts": int(row[17] or 0),
            "failure_code": row[18] or "",
            "created_at": row[19] or None,
            "updated_at": row[20] or None,
        }
    finally:
        conn.close()


def get_archive_status(
    *,
    db_path: Optional[str] = None,
    blocklist_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Return aggregate archive health and visible scope counters (zero PII)."""
    conn = open_archive(db_path=db_path, blocklist_path=blocklist_path)
    try:
        tviews = _temp_views(conn)
        uv = conn.execute("PRAGMA user_version").fetchone()
        jm = conn.execute("PRAGMA journal_mode").fetchone()

        visible_chats = int(conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0])
        visible_groups = int(
            conn.execute("SELECT COUNT(*) FROM chats WHERE jid LIKE '%@g.us'").fetchone()[0]
        )
        visible_dms = max(0, visible_chats - visible_groups)

        if "message_state" in tviews:
            visible_messages = int(conn.execute("SELECT COUNT(*) FROM message_state").fetchone()[0])
            visible_revoked = int(
                conn.execute("SELECT COUNT(*) FROM message_state WHERE is_revoked = 1").fetchone()[0]
            )
            visible_edited = int(
                conn.execute("SELECT COUNT(*) FROM message_state WHERE is_edited = 1").fetchone()[0]
            )
        else:
            visible_messages = int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
            visible_revoked = 0
            visible_edited = 0

        media_by_status: Dict[str, int] = {}
        if "media_attachments" in tviews:
            for st, cnt in conn.execute(
                "SELECT status, COUNT(*) FROM media_attachments GROUP BY status"
            ).fetchall():
                media_by_status[str(st)] = int(cnt)

        status: Dict[str, Any] = {
            "schema_version": int(uv[0]) if uv else 0,
            "journal_mode": str(jm[0]) if jm else "",
            "connection_state": "unknown",
            "last_connected_at": None,
            "last_disconnected_at": None,
            "last_offline_sync_at": None,
            "last_commit_at": None,
            "events_ingested_total": 0,
            "events_blocked_total": 0,
            "revokes_captured_total": 0,
            "edits_captured_total": 0,
            "undecryptable_total": 0,
            "visible_chats_total": visible_chats,
            "visible_groups_total": visible_groups,
            "visible_dms_total": visible_dms,
            "visible_messages_total": visible_messages,
            "visible_revoked_total": visible_revoked,
            "visible_edited_total": visible_edited,
            "media_counts_by_status": media_by_status,
            "media_queue_pending": media_by_status.get("pending", 0),
            "media_queue_downloading": media_by_status.get("downloading", 0),
            "media_ready_total": media_by_status.get("ready", 0),
            "media_failed_total": media_by_status.get("failed", 0),
            "media_bytes_stored": 0,
            "disk_free_bytes": 0,
            "storage_pressure": False,
            "updated_at": None,
        }

        if "archive_health" in tviews:
            hrow = conn.execute(
                """
                SELECT connection_state, last_connected_at, last_disconnected_at,
                       last_offline_sync_at, last_commit_at,
                       events_ingested_total, events_blocked_total,
                       revokes_captured_total, edits_captured_total, undecryptable_total,
                       media_queue_pending, media_queue_downloading,
                       media_ready_total, media_failed_total,
                       media_bytes_stored, disk_free_bytes, storage_pressure,
                       schema_version, updated_at
                FROM archive_health
                WHERE singleton_id = 1
                LIMIT 1
                """
            ).fetchone()
            if hrow:
                status.update(
                    {
                        "connection_state": hrow[0],
                        "last_connected_at": hrow[1],
                        "last_disconnected_at": hrow[2],
                        "last_offline_sync_at": hrow[3],
                        "last_commit_at": hrow[4],
                        "events_ingested_total": int(hrow[5] or 0),
                        "events_blocked_total": int(hrow[6] or 0),
                        "revokes_captured_total": int(hrow[7] or 0),
                        "edits_captured_total": int(hrow[8] or 0),
                        "undecryptable_total": int(hrow[9] or 0),
                        "media_queue_pending": int(hrow[10] or 0),
                        "media_queue_downloading": int(hrow[11] or 0),
                        "media_ready_total": int(hrow[12] or 0),
                        "media_failed_total": int(hrow[13] or 0),
                        "media_bytes_stored": int(hrow[14] or 0),
                        "disk_free_bytes": int(hrow[15] or 0),
                        "storage_pressure": bool(hrow[16]),
                        "schema_version": int(hrow[17] or status["schema_version"]),
                        "updated_at": hrow[18],
                    }
                )
        return status
    finally:
        conn.close()

from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, List, Optional, Sequence, Tuple
from urllib.parse import quote

MESSAGES_DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "whatsapp-bridge", "store", "messages.db"
)
RELEASED_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "released.txt")
BLOCKLIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "whatsapp-bridge", "blocklist.txt"
)

SQLITE_BUSY_TIMEOUT_MS = 5000

FORBIDDEN_SENSITIVE_COLUMNS = frozenset(
    {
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


@dataclass(frozen=True)
class BlockRule:
    raw: str
    lower: str
    is_jid_prefix: bool


@dataclass
class Message:
    timestamp: datetime
    sender: str
    content: str
    is_from_me: bool
    chat_jid: str
    id: str
    chat_name: Optional[str] = None
    media_type: Optional[str] = None


@dataclass
class Chat:
    jid: str
    name: Optional[str]
    last_message_time: Optional[datetime]
    last_message: Optional[str] = None
    last_sender: Optional[str] = None
    last_is_from_me: Optional[bool] = None

    @property
    def is_group(self) -> bool:
        """Determine if chat is a group based on JID pattern."""
        return self.jid.endswith("@g.us")


@dataclass
class Contact:
    phone_number: Optional[str]
    name: Optional[str]
    jid: str


@dataclass
class MessageContext:
    message: Message
    before: List[Message]
    after: List[Message]


# ---- policy loading & SQL helpers ----------------------------------------------------------


def _q(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _is_jid_prefix_entry(lower_entry: str) -> bool:
    if not lower_entry:
        return False
    return ("@" in lower_entry) or ("0" <= lower_entry[0] <= "9")


_GO_LOWER_OVERRIDES: dict[int, str] = {
    0x0130: "i",  # Go unicode.ToLower('İ') == 'i' (simple mapping, no combining dot)
    0x1C89: "\u1c89",
    0xA7CB: "\ua7cb",
    0xA7CC: "\ua7cc",
    0xA7DA: "\ua7da",
    0xA7DC: "\ua7dc",
    **{cp: chr(cp) for cp in range(0x10D50, 0x10D66)},
}
_GO_LOWER_SKIP = frozenset(_GO_LOWER_OVERRIDES)


def go_lower(s: str) -> str:
    """Unicode simple lowercase matching Go 1.26 strings.ToLower across all Unicode code points."""
    if s.isascii():
        return s.lower()
    out: list[str] = []
    for ch in s:
        cp = ord(ch)
        if cp in _GO_LOWER_SKIP:
            out.append(_GO_LOWER_OVERRIDES[cp])
        else:
            out.append(ch.lower())
    return "".join(out)


def load_blocklist(path: str) -> List[BlockRule]:
    """Fail-closed blocklist loader matching Go blocklist.go semantics."""
    if not path or not isinstance(path, str) or not path.strip():
        raise RuntimeError("blocklist unreadable: empty path")
    if os.path.isdir(path):
        raise RuntimeError("blocklist unreadable: path is a directory")
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_lines = f.readlines()
    except OSError as exc:
        raise RuntimeError(f"blocklist unreadable: {type(exc).__name__}") from None

    rules: List[BlockRule] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lower = go_lower(stripped)
        rules.append(BlockRule(raw=stripped, lower=lower, is_jid_prefix=_is_jid_prefix_entry(lower)))
    return rules


def load_released(path: str) -> List[str]:
    """Load released 1:1 JID prefixes. Missing or unreadable file means no releases."""
    if not path or not isinstance(path, str) or not path.strip():
        return []
    if os.path.isdir(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_lines = f.readlines()
    except OSError:
        return []

    out: List[str] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lower = go_lower(stripped)
        if _is_jid_prefix_entry(lower):
            out.append(lower)
    return out


def _lines(path: str) -> List[str]:
    """Backward-compatible helper for reading non-comment lines (never used for fail-open blocklist)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [go_lower(line.strip()) for line in f if line.strip() and not line.strip().startswith("#")]
    except OSError:
        return []


def _sqlite_ro_uri(db_path: str) -> str:
    abs_path = os.path.abspath(db_path)
    return f"file:{quote(abs_path, safe='/')}?mode=ro"


def _main_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM main.sqlite_master WHERE type='table'").fetchall()
    return {r[0] for r in rows}


def _main_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA main.table_info({table_name})").fetchall()
    return {r[1] for r in rows}


def _register_sqlite_helpers(conn: sqlite3.Connection) -> None:
    """Register deterministic Unicode-aware helpers matching Go strings.ToLower semantics."""
    conn.create_function(
        "wa_lower",
        1,
        lambda s: go_lower(s) if isinstance(s, str) else s,
        deterministic=True,
    )


def _sql_norm_jid(col: str) -> str:
    """Normalize a JID column to Unicode lowercase with any :device suffix stripped."""
    return (
        f"(CASE WHEN instr(substr(wa_lower(COALESCE({col}, '')), 1, instr(wa_lower(COALESCE({col}, '')), '@')), ':') > 0 "
        f"THEN substr(wa_lower(COALESCE({col}, '')), 1, instr(wa_lower(COALESCE({col}, '')), ':') - 1) || "
        f"substr(wa_lower(COALESCE({col}, '')), instr(wa_lower(COALESCE({col}, '')), '@')) "
        f"ELSE wa_lower(COALESCE({col}, '')) END)"
    )


def _sql_jid_matches_rules(col: str, jid_rules: Sequence[BlockRule], allow_bare_pn: bool = True) -> str:
    if not jid_rules:
        return "0"
    norm = _sql_norm_jid(col)
    clauses: List[str] = []
    for rule in jid_rules:
        pat = _q(_escape_like(rule.lower) + "%")
        if allow_bare_pn and ("@" in rule.lower):
            clauses.append(
                f"({norm} LIKE {pat} ESCAPE '\\' OR "
                f"(instr(COALESCE({col}, ''), '@') = 0 AND COALESCE({col}, '') != '' "
                f"AND ((wa_lower({col}) || '@s.whatsapp.net') LIKE {pat} ESCAPE '\\' "
                f"OR (wa_lower({col}) || '@lid') LIKE {pat} ESCAPE '\\')))"
            )
        else:
            clauses.append(f"({norm} LIKE {pat} ESCAPE '\\')")
    return "(" + " OR ".join(clauses) + ")"


def _sql_name_matches_rules(col: str, name_rules: Sequence[BlockRule]) -> str:
    if not name_rules:
        return "0"
    clauses = [
        f"(wa_lower(COALESCE({col}, '')) LIKE {_q('%' + _escape_like(rule.lower) + '%')} ESCAPE '\\')"
        for rule in name_rules
    ]
    return "(" + " OR ".join(clauses) + ")"


def _create_blocked_jids_view(
    conn: sqlite3.Connection,
    rules: Sequence[BlockRule],
    *,
    has_chats: bool,
    has_aliases: bool,
    has_names: bool,
) -> None:
    """Create temp._wa_blocked_jids computing full transitive historical alias denial closure."""
    if not rules:
        conn.execute("CREATE TEMP VIEW _wa_blocked_jids AS SELECT '' AS jid WHERE 0")
        return

    jid_rules = [r for r in rules if r.is_jid_prefix]
    name_rules = [r for r in rules if not r.is_jid_prefix]

    seeds: List[str] = []
    if has_chats:
        chat_preds: List[str] = []
        if jid_rules:
            chat_preds.append(_sql_jid_matches_rules("main.chats.jid", jid_rules, allow_bare_pn=True))
        if name_rules:
            chat_preds.append(_sql_name_matches_rules("main.chats.name", name_rules))
        if chat_preds:
            seeds.append(
                f"SELECT {_sql_norm_jid('main.chats.jid')} AS jid "
                f"FROM main.chats WHERE ({' OR '.join(chat_preds)})"
            )

    if has_names:
        name_preds: List[str] = []
        if jid_rules:
            name_preds.append(_sql_jid_matches_rules("main.identity_names.jid", jid_rules, allow_bare_pn=True))
        if name_rules:
            name_preds.append(_sql_name_matches_rules("main.identity_names.name", name_rules))
        if name_preds:
            seeds.append(
                f"SELECT {_sql_norm_jid('main.identity_names.jid')} AS jid "
                f"FROM main.identity_names WHERE ({' OR '.join(name_preds)})"
            )

    if has_aliases and jid_rules:
        seeds.append(
            f"SELECT {_sql_norm_jid('main.identity_aliases.pn_jid')} AS jid "
            f"FROM main.identity_aliases "
            f"WHERE {_sql_jid_matches_rules('main.identity_aliases.pn_jid', jid_rules, allow_bare_pn=False)}"
        )
        seeds.append(
            f"SELECT {_sql_norm_jid('main.identity_aliases.lid_jid')} AS jid "
            f"FROM main.identity_aliases "
            f"WHERE {_sql_jid_matches_rules('main.identity_aliases.lid_jid', jid_rules, allow_bare_pn=False)}"
        )

    if not seeds:
        conn.execute("CREATE TEMP VIEW _wa_blocked_jids AS SELECT '' AS jid WHERE 0")
        return

    base_sql = " UNION ".join(seeds)
    if has_aliases:
        norm_pn = _sql_norm_jid("_ia.pn_jid")
        norm_lid = _sql_norm_jid("_ia.lid_jid")
        # Traverse ALL historical aliases (both active and inactive) transitively; UNION guarantees cycle termination.
        cte_sql = (
            "CREATE TEMP VIEW _wa_blocked_jids AS "
            "WITH RECURSIVE _blk(jid) AS ("
            f"{base_sql} "
            "UNION "
            f"SELECT CASE WHEN {norm_pn} = _blk.jid THEN {norm_lid} ELSE {norm_pn} END "
            "FROM main.identity_aliases _ia "
            f"JOIN _blk ON ({norm_pn} = _blk.jid OR {norm_lid} = _blk.jid) "
            "WHERE COALESCE(_ia.pn_jid, '') != '' AND COALESCE(_ia.lid_jid, '') != ''"
            ") "
            "SELECT jid FROM _blk WHERE jid != ''"
        )
    else:
        cte_sql = (
            "CREATE TEMP VIEW _wa_blocked_jids AS "
            f"SELECT jid FROM ({base_sql}) WHERE jid != ''"
        )
    conn.execute(cte_sql)


def _sql_is_jid_blocked(
    jid_col: str,
    name_col: Optional[str],
    rules: Sequence[BlockRule],
    *,
    has_aliases: bool,
    has_names: bool,
    allow_bare_pn: bool = True,
    use_blocked_view: bool = True,
) -> str:
    """Build SQL boolean predicate that is TRUE when jid_col (or any transitive alias/name) is blocked."""
    if not rules:
        return "0"

    jid_rules = [r for r in rules if r.is_jid_prefix]
    name_rules = [r for r in rules if not r.is_jid_prefix]
    norm = _sql_norm_jid(jid_col)

    parts: List[str] = []
    if jid_rules:
        parts.append(_sql_jid_matches_rules(jid_col, jid_rules, allow_bare_pn=allow_bare_pn))

    if name_rules and name_col is not None:
        parts.append(_sql_name_matches_rules(name_col, name_rules))

    if use_blocked_view:
        if allow_bare_pn:
            parts.append(
                f"({norm} IN (SELECT jid FROM temp._wa_blocked_jids) OR "
                f"(instr(COALESCE({jid_col}, ''), '@') = 0 AND COALESCE({jid_col}, '') != '' "
                f"AND ((wa_lower({jid_col}) || '@s.whatsapp.net') IN (SELECT jid FROM temp._wa_blocked_jids) "
                f"OR (wa_lower({jid_col}) || '@lid') IN (SELECT jid FROM temp._wa_blocked_jids))))"
            )
        else:
            parts.append(f"({norm} IN (SELECT jid FROM temp._wa_blocked_jids))")

    if not parts:
        return "0"
    return "(" + " OR ".join(parts) + ")"


def _parse_ts(val: object) -> Optional[datetime]:
    if val is None or val == "":
        return None
    if isinstance(val, datetime):
        return val
    s = str(val).strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        if s.endswith("Z"):
            try:
                return datetime.fromisoformat(s[:-1] + "+00:00")
            except ValueError:
                return None
        return None


def _normalize_phone_digits(raw: str) -> str:
    s = (raw or "").strip()
    if "@" in s:
        user, server = s.split("@", 1)
        if server.lower() != "s.whatsapp.net":
            return ""
        s = user
    if ":" in s:
        s = s.split(":", 1)[0]
    if s.startswith("+"):
        s = s[1:]
    return s if s and s.isdigit() else ""


def _verified_phone_from_jid(jid: str) -> Optional[str]:
    if not jid or "@" not in jid:
        return None
    user, server = jid.split("@", 1)
    if server.lower() != "s.whatsapp.net":
        return None
    user = user.split(":", 1)[0]
    return user if user else None


def _expand_contact_candidates(
    conn: sqlite3.Connection,
    jid_or_phone: str,
    *,
    include_bare_phone: bool = False,
) -> List[str]:
    """Expand a JID or phone number into exact candidate JIDs/senders via verified aliases."""
    raw = (jid_or_phone or "").strip()
    if not raw:
        return []

    seen: set[str] = set()
    out: List[str] = []

    def add(v: str) -> None:
        v = v.strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)

    add(raw)
    if "@" not in raw:
        digits = _normalize_phone_digits(raw)
        if digits:
            add(digits)
            add(f"{digits}@s.whatsapp.net")
    else:
        user, server = raw.split("@", 1)
        base_user = user.split(":", 1)[0]
        if base_user:
            add(f"{base_user}@{server}")
            if include_bare_phone and server.lower() == "s.whatsapp.net":
                add(base_user)

    # Expand through scoped temp.identity_aliases if present (in archive mode)
    temp_views = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_temp_master WHERE type='view'").fetchall()
    }
    if "identity_aliases" in temp_views:
        placeholders = ",".join("?" for _ in out)
        rows = conn.execute(
            f"SELECT pn_jid, lid_jid FROM identity_aliases "
            f"WHERE is_active = 1 AND (pn_jid IN ({placeholders}) OR lid_jid IN ({placeholders}))",
            tuple(out) + tuple(out),
        ).fetchall()
        for pn_jid, lid_jid in rows:
            if pn_jid:
                add(pn_jid)
                if include_bare_phone or "@" not in raw:
                    pn_digits = _verified_phone_from_jid(pn_jid)
                    if pn_digits:
                        add(pn_digits)
            if lid_jid:
                add(lid_jid)
    return out


# ---- restricted zero-argument connection factory -------------------------------------------


def _connect() -> sqlite3.Connection:
    """Restricted, fail-closed, read-only connection factory for routine/legacy callers.

    Visibility:
      - Group chats (@g.us) plus 1:1 chats explicitly listed in released.txt
      - Never chats, senders, aliases, or names matched by blocklist.txt
      - Excludes archive-only / revoked / deleted-for-me / expired messages when message_state exists
      - Explicit column projections only (zero media credentials or raw payloads)
      - PRAGMA query_only = ON enforced after temp views are installed
    """
    rules = load_blocklist(BLOCKLIST_PATH)
    released = load_released(RELEASED_PATH)

    conn = sqlite3.connect(_sqlite_ro_uri(MESSAGES_DB_PATH), uri=True)
    try:
        conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
        _register_sqlite_helpers(conn)
        tables = _main_tables(conn)
        has_chats = "chats" in tables
        has_state = "message_state" in tables
        has_aliases = "identity_aliases" in tables
        has_names = "identity_names" in tables

        _create_blocked_jids_view(
            conn,
            rules,
            has_chats=has_chats,
            has_aliases=has_aliases,
            has_names=has_names,
        )

        msg_cols = _main_columns(conn, "messages") if "messages" in tables else set()
        filename_expr = "main.messages.filename" if "filename" in msg_cols else "'' AS filename"

        rel_clauses = [
            f"wa_lower(main.chats.jid) LIKE {_q(_escape_like(r) + '%')} ESCAPE '\\'" for r in released
        ]
        allow_cond = f"(main.chats.jid LIKE '%@g.us'{' OR ' + ' OR '.join(rel_clauses) if rel_clauses else ''})"
        chat_blocked = _sql_is_jid_blocked(
            "main.chats.jid",
            "main.chats.name",
            rules,
            has_aliases=has_aliases,
            has_names=has_names,
            allow_bare_pn=False,
        )
        chat_where = allow_cond if chat_blocked == "0" else f"{allow_cond} AND NOT ({chat_blocked})"

        sender_blocked_m = _sql_is_jid_blocked(
            "main.messages.sender",
            None,
            rules,
            has_aliases=has_aliases,
            has_names=has_names,
            allow_bare_pn=True,
        )
        sender_filter_m = "" if sender_blocked_m == "0" else f" AND NOT ({sender_blocked_m})"

        if has_state:
            # Exclude revoked, edited (preserved pre-edit originals), deleted_for_me,
            # archive-only/provisional/unavailable, and expired messages
            state_exclude = (
                " AND NOT EXISTS ("
                "SELECT 1 FROM main.message_state _ms "
                "WHERE _ms.chat_jid = main.messages.chat_jid AND _ms.message_id = main.messages.id "
                "AND (_ms.is_revoked = 1 "
                "OR COALESCE(_ms.is_edited, 0) != 0 "
                "OR _ms.deleted_for_me = 1 "
                "OR COALESCE(_ms.availability, '') NOT IN ('available', 'legacy_snapshot') "
                "OR (_ms.expires_at IS NOT NULL AND _ms.expires_at != '' AND julianday(_ms.expires_at) <= julianday('now'))"
                "))"
            )
            # Compute last_message_time strictly from visible rows (never leaking revoked/edited/provisional/expired/blocked activity)
            vis_msg_sender_blocked = _sql_is_jid_blocked(
                "_vm.sender",
                None,
                rules,
                has_aliases=has_aliases,
                has_names=has_names,
                allow_bare_pn=True,
            )
            vis_sender_cond = "" if vis_msg_sender_blocked == "0" else f" AND NOT ({vis_msg_sender_blocked})"
            last_time_expr = (
                "COALESCE("
                "(SELECT _vm.timestamp FROM main.messages _vm "
                "WHERE _vm.chat_jid = main.chats.jid"
                f"{vis_sender_cond}"
                " AND NOT EXISTS ("
                "SELECT 1 FROM main.message_state _vms "
                "WHERE _vms.chat_jid = _vm.chat_jid AND _vms.message_id = _vm.id "
                "AND (_vms.is_revoked = 1 OR COALESCE(_vms.is_edited, 0) != 0 OR _vms.deleted_for_me = 1 "
                "OR COALESCE(_vms.availability, '') NOT IN ('available', 'legacy_snapshot') "
                "OR (_vms.expires_at IS NOT NULL AND _vms.expires_at != '' AND julianday(_vms.expires_at) <= julianday('now')))"
                ") ORDER BY julianday(_vm.timestamp) DESC, _vm.timestamp DESC, _vm.id DESC LIMIT 1), "
                "CASE WHEN NOT EXISTS (SELECT 1 FROM main.messages _am WHERE _am.chat_jid = main.chats.jid) "
                "AND NOT EXISTS (SELECT 1 FROM main.message_state _ams WHERE _ams.chat_jid = main.chats.jid) "
                "THEN main.chats.last_message_time ELSE NULL END)"
            )
        else:
            state_exclude = ""
            if rules:
                vis_msg_sender_blocked = _sql_is_jid_blocked(
                    "_vm.sender",
                    None,
                    rules,
                    has_aliases=has_aliases,
                    has_names=has_names,
                    allow_bare_pn=True,
                )
                vis_sender_cond = "" if vis_msg_sender_blocked == "0" else f" AND NOT ({vis_msg_sender_blocked})"
                last_time_expr = (
                    "COALESCE("
                    "(SELECT _vm.timestamp FROM main.messages _vm "
                    "WHERE _vm.chat_jid = main.chats.jid"
                    f"{vis_sender_cond}"
                    " ORDER BY julianday(_vm.timestamp) DESC, _vm.timestamp DESC, _vm.id DESC LIMIT 1), "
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
        conn.execute(
            f"CREATE TEMP VIEW messages AS "
            f"SELECT main.messages.id AS id, main.messages.chat_jid AS chat_jid, "
            f"main.messages.sender AS sender, main.messages.content AS content, "
            f"main.messages.timestamp AS timestamp, main.messages.is_from_me AS is_from_me, "
            f"main.messages.media_type AS media_type, {filename_expr} "
            f"FROM main.messages "
            f"WHERE main.messages.chat_jid IN (SELECT jid FROM temp.chats)"
            f"{sender_filter_m}{state_exclude}"
        )
        conn.execute("PRAGMA query_only = ON")
        return conn
    except Exception:
        conn.close()
        raise


# ---- shared query helpers (accepting injected conn_factory) --------------------------------


def _resolve_sender_name(conn: sqlite3.Connection, sender_jid: str) -> str:
    if not sender_jid:
        return ""
    candidates = _expand_contact_candidates(conn, sender_jid)
    if not candidates:
        return sender_jid

    temp_views = {
        r[0] for r in conn.execute("SELECT name FROM sqlite_temp_master WHERE type='view'").fetchall()
    }
    placeholders = ",".join("?" for _ in candidates)

    if "identity_names" in temp_views:
        row = conn.execute(
            f"SELECT name FROM identity_names "
            f"WHERE jid IN ({placeholders}) AND name IS NOT NULL AND trim(name) != '' "
            f"ORDER BY confidence DESC, updated_at DESC LIMIT 1",
            tuple(candidates),
        ).fetchone()
        if row and row[0]:
            return row[0]

    row = conn.execute(
        f"SELECT name FROM chats "
        f"WHERE jid IN ({placeholders}) AND name IS NOT NULL AND trim(name) != '' "
        f"LIMIT 1",
        tuple(candidates),
    ).fetchone()
    if row and row[0]:
        return row[0]
    return sender_jid


def get_sender_name(sender_jid: str, *, conn_factory: Callable[[], sqlite3.Connection] = _connect) -> str:
    conn = None
    try:
        conn = conn_factory()
        return _resolve_sender_name(conn, sender_jid)
    except sqlite3.Error:
        return sender_jid
    finally:
        if conn is not None:
            conn.close()


def format_message(
    message: Message,
    show_chat_info: bool = True,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
    sender_name_override: Optional[str] = None,
) -> str:
    """Format a single message with consistent formatting."""
    output = ""
    if show_chat_info and message.chat_name:
        output += f"[{message.timestamp:%Y-%m-%d %H:%M:%S}] Chat: {message.chat_name} "
    else:
        output += f"[{message.timestamp:%Y-%m-%d %H:%M:%S}] "

    content_prefix = ""
    if getattr(message, "media_type", None):
        content_prefix = f"[{message.media_type} - Message ID: {message.id} - Chat JID: {message.chat_jid}] "

    if message.is_from_me:
        sender_name = "Me"
    elif sender_name_override is not None:
        sender_name = sender_name_override
    else:
        sender_name = get_sender_name(message.sender, conn_factory=conn_factory)

    output += f"From: {sender_name}: {content_prefix}{message.content or ''}\n"
    return output


def format_messages_list(
    messages: List[Message],
    show_chat_info: bool = True,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> str:
    if not messages:
        return "No messages to display."
    parts: List[str] = []
    conn = None
    try:
        conn = conn_factory()
        cache: dict[str, str] = {}
        for message in messages:
            if message.is_from_me:
                sname = "Me"
            else:
                if message.sender not in cache:
                    cache[message.sender] = _resolve_sender_name(conn, message.sender)
                sname = cache[message.sender]
            parts.append(format_message(message, show_chat_info=show_chat_info, sender_name_override=sname))
    except sqlite3.Error:
        for message in messages:
            parts.append(
                format_message(
                    message,
                    show_chat_info=show_chat_info,
                    sender_name_override=("Me" if message.is_from_me else message.sender),
                )
            )
    finally:
        if conn is not None:
            conn.close()
    return "".join(parts)


def _row_to_message(row: Tuple) -> Message:
    ts = _parse_ts(row[0]) or datetime.min
    return Message(
        timestamp=ts,
        sender=row[1] or "",
        chat_name=row[2],
        content=row[3] if row[3] is not None else "",
        is_from_me=bool(row[4]),
        chat_jid=row[5],
        id=row[6],
        media_type=row[7] or None,
    )


def _get_message_context_on_conn(
    conn: sqlite3.Connection,
    message_id: str,
    before: int = 5,
    after: int = 5,
    chat_jid: Optional[str] = None,
) -> MessageContext:
    cursor = conn.cursor()
    if chat_jid:
        cursor.execute(
            """
            SELECT messages.timestamp, messages.sender, chats.name, messages.content,
                   messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.chat_jid = ? AND messages.id = ?
            LIMIT 1
            """,
            (chat_jid, message_id),
        )
        rows = cursor.fetchall()
    else:
        cursor.execute(
            """
            SELECT messages.timestamp, messages.sender, chats.name, messages.content,
                   messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.id = ?
            LIMIT 2
            """,
            (message_id,),
        )
        rows = cursor.fetchall()

    if not rows:
        raise ValueError(f"Message with ID {message_id} not found")
    if len(rows) > 1:
        raise ValueError(f"Ambiguous message_id {message_id!r} found in multiple chats; specify chat_jid")

    msg_data = rows[0]
    target_message = _row_to_message(msg_data)
    target_ts_raw = msg_data[0]
    target_chat = msg_data[5]
    target_id = msg_data[6]

    before_messages: List[Message] = []
    if before > 0:
        cursor.execute(
            """
            SELECT messages.timestamp, messages.sender, chats.name, messages.content,
                   messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.chat_jid = ?
              AND (
                  julianday(messages.timestamp) < julianday(?)
                  OR (julianday(messages.timestamp) = julianday(?) AND (messages.timestamp < ? OR (messages.timestamp = ? AND messages.id < ?)))
              )
            ORDER BY julianday(messages.timestamp) DESC, messages.timestamp DESC, messages.id DESC
            LIMIT ?
            """,
            (target_chat, target_ts_raw, target_ts_raw, target_ts_raw, target_ts_raw, target_id, before),
        )
        before_messages = [_row_to_message(r) for r in cursor.fetchall()]
        before_messages.reverse()

    after_messages: List[Message] = []
    if after > 0:
        cursor.execute(
            """
            SELECT messages.timestamp, messages.sender, chats.name, messages.content,
                   messages.is_from_me, chats.jid, messages.id, messages.media_type
            FROM messages
            JOIN chats ON messages.chat_jid = chats.jid
            WHERE messages.chat_jid = ?
              AND (
                  julianday(messages.timestamp) > julianday(?)
                  OR (julianday(messages.timestamp) = julianday(?) AND (messages.timestamp > ? OR (messages.timestamp = ? AND messages.id > ?)))
              )
            ORDER BY julianday(messages.timestamp) ASC, messages.timestamp ASC, messages.id ASC
            LIMIT ?
            """,
            (target_chat, target_ts_raw, target_ts_raw, target_ts_raw, target_ts_raw, target_id, after),
        )
        after_messages = [_row_to_message(r) for r in cursor.fetchall()]

    return MessageContext(message=target_message, before=before_messages, after=after_messages)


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
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> str:
    """Get messages matching the specified criteria with optional context."""
    conn = None
    try:
        conn = conn_factory()
        cursor = conn.cursor()

        query_parts = [
            "SELECT messages.timestamp, messages.sender, chats.name, messages.content, "
            "messages.is_from_me, chats.jid, messages.id, messages.media_type "
            "FROM messages JOIN chats ON messages.chat_jid = chats.jid"
        ]
        where_clauses: List[str] = []
        params: List[object] = []

        if after:
            try:
                after_dt = datetime.fromisoformat(after)
            except ValueError:
                raise ValueError(
                    f"Invalid date format for 'after': {after}. Please use ISO-8601 format."
                ) from None
            where_clauses.append("julianday(messages.timestamp) > julianday(?)")
            params.append(after_dt.isoformat())

        if before:
            try:
                before_dt = datetime.fromisoformat(before)
            except ValueError:
                raise ValueError(
                    f"Invalid date format for 'before': {before}. Please use ISO-8601 format."
                ) from None
            where_clauses.append("julianday(messages.timestamp) < julianday(?)")
            params.append(before_dt.isoformat())

        if sender_phone_number:
            candidates = _expand_contact_candidates(conn, sender_phone_number)
            if not candidates:
                return format_messages_list([], show_chat_info=True, conn_factory=conn_factory)
            placeholders = ",".join("?" for _ in candidates)
            where_clauses.append(f"messages.sender IN ({placeholders})")
            params.extend(candidates)

        if chat_jid:
            where_clauses.append("messages.chat_jid = ?")
            params.append(chat_jid)

        if query:
            where_clauses.append("LOWER(COALESCE(messages.content, '')) LIKE LOWER(?) ESCAPE '\\'")
            params.append(f"%{_escape_like(query)}%")

        if where_clauses:
            query_parts.append("WHERE " + " AND ".join(where_clauses))

        offset = max(0, page) * max(0, limit)
        query_parts.append("ORDER BY julianday(messages.timestamp) DESC, messages.timestamp DESC, messages.id DESC")
        query_parts.append("LIMIT ? OFFSET ?")
        params.extend([limit, offset])

        cursor.execute(" ".join(query_parts), tuple(params))
        rows = cursor.fetchall()
        result = [_row_to_message(r) for r in rows]

        if include_context and result:
            messages_with_context: List[Message] = []
            for msg in result:
                ctx = _get_message_context_on_conn(
                    conn, msg.id, before=context_before, after=context_after, chat_jid=msg.chat_jid
                )
                messages_with_context.extend(ctx.before)
                messages_with_context.append(ctx.message)
                messages_with_context.extend(ctx.after)
            return format_messages_list(messages_with_context, show_chat_info=True, conn_factory=conn_factory)

        return format_messages_list(result, show_chat_info=True, conn_factory=conn_factory)
    except sqlite3.Error:
        return ""
    finally:
        if conn is not None:
            conn.close()


def get_message_context(
    message_id: str,
    before: int = 5,
    after: int = 5,
    chat_jid: Optional[str] = None,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> MessageContext:
    """Get context around a specific message (composite (chat_jid, message_id) supported)."""
    conn = None
    try:
        conn = conn_factory()
        return _get_message_context_on_conn(conn, message_id, before=before, after=after, chat_jid=chat_jid)
    finally:
        if conn is not None:
            conn.close()


_LAST_MESSAGE_SELECT = """
    (SELECT m.content FROM messages m WHERE m.chat_jid = chats.jid
     ORDER BY julianday(m.timestamp) DESC, m.timestamp DESC, m.id DESC LIMIT 1) AS last_message,
    (SELECT m.sender FROM messages m WHERE m.chat_jid = chats.jid
     ORDER BY julianday(m.timestamp) DESC, m.timestamp DESC, m.id DESC LIMIT 1) AS last_sender,
    (SELECT m.is_from_me FROM messages m WHERE m.chat_jid = chats.jid
     ORDER BY julianday(m.timestamp) DESC, m.timestamp DESC, m.id DESC LIMIT 1) AS last_is_from_me
"""


def _row_to_chat(row: Tuple) -> Chat:
    return Chat(
        jid=row[0],
        name=row[1],
        last_message_time=_parse_ts(row[2]),
        last_message=row[3],
        last_sender=row[4],
        last_is_from_me=(bool(row[5]) if row[5] is not None else None),
    )


def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active",
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> List[Chat]:
    """Get chats matching the specified criteria."""
    if sort_by not in ("last_active", "name"):
        raise ValueError("sort_by must be 'last_active' or 'name'")
    conn = None
    try:
        conn = conn_factory()
        cursor = conn.cursor()

        if include_last_message:
            select_sql = f"SELECT chats.jid, chats.name, chats.last_message_time, {_LAST_MESSAGE_SELECT} FROM chats"
        else:
            select_sql = (
                "SELECT chats.jid, chats.name, chats.last_message_time, "
                "NULL AS last_message, NULL AS last_sender, NULL AS last_is_from_me FROM chats"
            )

        where_clauses: List[str] = []
        params: List[object] = []

        if query:
            pat = f"%{_escape_like(query)}%"
            where_clauses.append(
                "(LOWER(COALESCE(chats.name, '')) LIKE LOWER(?) ESCAPE '\\' "
                "OR LOWER(chats.jid) LIKE LOWER(?) ESCAPE '\\')"
            )
            params.extend([pat, pat])

        sql_parts = [select_sql]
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

        cursor.execute(" ".join(sql_parts), tuple(params))
        return [_row_to_chat(r) for r in cursor.fetchall()]
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()


def search_contacts(
    query: str,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> List[Contact]:
    """Search contacts by name or phone number (never labeling unresolved LIDs as phone numbers)."""
    conn = None
    try:
        conn = conn_factory()
        cursor = conn.cursor()

        search_pattern = f"%{_escape_like(query)}%"
        cursor.execute(
            """
            SELECT DISTINCT jid, name
            FROM chats
            WHERE (LOWER(COALESCE(name, '')) LIKE LOWER(?) ESCAPE '\\'
                   OR LOWER(jid) LIKE LOWER(?) ESCAPE '\\')
              AND jid NOT LIKE '%@g.us'
              AND jid NOT LIKE '%@broadcast'
              AND jid NOT LIKE '%@newsletter'
            ORDER BY LOWER(COALESCE(name, '')) ASC, jid ASC
            LIMIT 50
            """,
            (search_pattern, search_pattern),
        )
        rows = cursor.fetchall()
        result: List[Contact] = []
        for jid, name in rows:
            phone = _verified_phone_from_jid(jid)
            result.append(Contact(phone_number=phone, name=name, jid=jid))
        return result
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()


def get_contact_chats(
    jid: str,
    limit: int = 20,
    page: int = 0,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> List[Chat]:
    """Get all visible chats involving the contact (distinct chats, deterministic ordering)."""
    conn = None
    try:
        conn = conn_factory()
        candidates = _expand_contact_candidates(conn, jid)
        if not candidates:
            return []
        placeholders = ",".join("?" for _ in candidates)
        offset = max(0, page) * max(0, limit)
        rows = conn.execute(
            f"""
            SELECT chats.jid, chats.name, chats.last_message_time, {_LAST_MESSAGE_SELECT}
            FROM chats
            WHERE chats.jid IN ({placeholders})
               OR EXISTS (
                   SELECT 1 FROM messages m2
                   WHERE m2.chat_jid = chats.jid AND m2.sender IN ({placeholders})
               )
            ORDER BY (chats.last_message_time IS NULL) ASC,
                     julianday(chats.last_message_time) DESC,
                     chats.last_message_time DESC,
                     chats.jid ASC
            LIMIT ? OFFSET ?
            """,
            tuple(candidates) + tuple(candidates) + (limit, offset),
        ).fetchall()
        return [_row_to_chat(r) for r in rows]
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()


def get_last_interaction(
    jid: str,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> Optional[str]:
    """Get most recent visible message involving the contact."""
    conn = None
    try:
        conn = conn_factory()
        candidates = _expand_contact_candidates(conn, jid)
        if not candidates:
            return None
        placeholders = ",".join("?" for _ in candidates)
        row = conn.execute(
            f"""
            SELECT m.timestamp, m.sender, c.name, m.content, m.is_from_me, c.jid, m.id, m.media_type
            FROM messages m
            JOIN chats c ON m.chat_jid = c.jid
            WHERE m.sender IN ({placeholders}) OR c.jid IN ({placeholders})
            ORDER BY julianday(m.timestamp) DESC, m.timestamp DESC, m.id DESC
            LIMIT 1
            """,
            tuple(candidates) + tuple(candidates),
        ).fetchone()
        if not row:
            return None
        msg = _row_to_message(row)
        sname = "Me" if msg.is_from_me else _resolve_sender_name(conn, msg.sender)
        return format_message(msg, show_chat_info=True, sender_name_override=sname)
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()


def get_chat(
    chat_jid: str,
    include_last_message: bool = True,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> Optional[Chat]:
    """Get chat metadata by JID."""
    conn = None
    try:
        conn = conn_factory()
        if include_last_message:
            sql = (
                f"SELECT chats.jid, chats.name, chats.last_message_time, {_LAST_MESSAGE_SELECT} "
                f"FROM chats WHERE chats.jid = ? LIMIT 1"
            )
        else:
            sql = (
                "SELECT chats.jid, chats.name, chats.last_message_time, "
                "NULL AS last_message, NULL AS last_sender, NULL AS last_is_from_me "
                "FROM chats WHERE chats.jid = ? LIMIT 1"
            )
        row = conn.execute(sql, (chat_jid,)).fetchone()
        return _row_to_chat(row) if row else None
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()


def get_direct_chat_by_contact(
    sender_phone_number: str,
    *,
    conn_factory: Callable[[], sqlite3.Connection] = _connect,
) -> Optional[Chat]:
    """Get direct chat metadata by verified phone number (exact PN match, no fuzzy substring)."""
    digits = _normalize_phone_digits(sender_phone_number)
    if not digits:
        return None
    pn_jid = f"{digits}@s.whatsapp.net"
    conn = None
    try:
        conn = conn_factory()
        candidates = _expand_contact_candidates(conn, pn_jid)
        chat_candidates = [c for c in candidates if "@" in c and not c.endswith("@g.us")]
        if not chat_candidates:
            return None
        placeholders = ",".join("?" for _ in chat_candidates)
        row = conn.execute(
            f"""
            SELECT chats.jid, chats.name, chats.last_message_time, {_LAST_MESSAGE_SELECT}
            FROM chats
            WHERE chats.jid IN ({placeholders})
              AND chats.jid NOT LIKE '%@g.us'
            ORDER BY (chats.last_message_time IS NULL) ASC,
                     julianday(chats.last_message_time) DESC,
                     (chats.jid LIKE '%@s.whatsapp.net') DESC,
                     chats.jid ASC
            LIMIT 1
            """,
            tuple(chat_candidates),
        ).fetchone()
        return _row_to_chat(row) if row else None
    except sqlite3.Error:
        return None
    finally:
        if conn is not None:
            conn.close()

#!/usr/bin/env python3
"""Aggregate-only post-rollout verification for the upgraded WhatsApp MCP archive.

Prints ONLY aggregate counts, schema pragmas, file permissions, and fixed error codes.
Never prints phone numbers, JIDs, contact names, message contents, raw SQLite error strings, or credentials.
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BRIDGE_STORE = ROOT / "whatsapp-bridge" / "store"
DB_PATH = BRIDGE_STORE / "messages.db"
SOCK_PATH = BRIDGE_STORE / "media.sock"
MEDIA_DIR = BRIDGE_STORE / "media"
SERVER_DIR = ROOT / "whatsapp-mcp-server"


def check_mode_private(path: Path, *, expect_kind: str) -> tuple[dict, list[str]]:
    errors: list[str] = []
    if not path.exists() and not path.is_symlink():
        return {"exists": False, "owner_only": False}, [f"missing_{path.name}"]
    st = os.lstat(path)
    is_link = stat.S_ISLNK(st.st_mode)
    mode = stat.S_IMODE(st.st_mode)
    kind_ok = (
        stat.S_ISDIR(st.st_mode)
        if expect_kind == "dir"
        else stat.S_ISSOCK(st.st_mode)
        if expect_kind == "socket"
        else stat.S_ISREG(st.st_mode)
    )
    owner_ok = (st.st_uid == os.getuid()) and ((mode & 0o077) == 0) and not is_link
    if is_link:
        errors.append(f"symlink_not_allowed_{path.name}")
    if not kind_ok:
        errors.append(f"wrong_file_type_{path.name}")
    if not owner_ok:
        errors.append(f"unsafe_permissions_{path.name}")
    return {
        "exists": True,
        "is_symlink": is_link,
        "kind_ok": kind_ok,
        "mode_octal": oct(mode),
        "owner_only": owner_ok,
    }, errors


def main() -> int:
    report: dict = {"ok": True, "errors": []}

    # 1. File permissions & layout (fatal on missing, wrong type, symlink, or non-0700/0600 permissions)
    report["paths"] = {}
    for label, p, kind in (
        ("store_dir", BRIDGE_STORE, "dir"),
        ("messages_db", DB_PATH, "file"),
        ("media_dir", MEDIA_DIR, "dir"),
        ("media_sock", SOCK_PATH, "socket"),
    ):
        info, errs = check_mode_private(p, expect_kind=kind)
        report["paths"][label] = info
        report["errors"].extend(errs)

    if report["errors"]:
        report["ok"] = False
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1

    # 2. Direct SQLite read-only schema & integrity check (aggregate counts and fixed error codes only)
    try:
        conn = sqlite3.connect(f"file:{DB_PATH.resolve()}?mode=ro", uri=True)
    except sqlite3.Error:
        report["errors"].append("sqlite_open_failed")
        report["ok"] = False
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA query_only=ON")
        journal = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
        user_ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
        quick = str(conn.execute("PRAGMA quick_check").fetchone()[0])
        fk_count = len(conn.execute("PRAGMA foreign_key_check").fetchall())
        counts = {
            "chats": int(conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0]),
            "messages": int(conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]),
            "message_state": int(conn.execute("SELECT COUNT(*) FROM message_state").fetchone()[0]),
            "message_events": int(conn.execute("SELECT COUNT(*) FROM message_events").fetchone()[0]),
            "media_attachments": int(conn.execute("SELECT COUNT(*) FROM media_attachments").fetchone()[0]),
            "identity_aliases": int(conn.execute("SELECT COUNT(*) FROM identity_aliases").fetchone()[0]),
            "identity_names": int(conn.execute("SELECT COUNT(*) FROM identity_names").fetchone()[0]),
        }
        report["sqlite"] = {
            "journal_mode": journal,
            "user_version": user_ver,
            "quick_check_ok": quick == "ok",
            "foreign_key_violations": fk_count,
            "counts": counts,
        }
        if journal != "wal":
            report["errors"].append("sqlite_not_wal")
        if user_ver != 3:
            report["errors"].append("sqlite_unexpected_schema_version")
        if quick != "ok":
            report["errors"].append("sqlite_quick_check_failed")
        if fk_count != 0:
            report["errors"].append("sqlite_foreign_key_violations")
    except sqlite3.Error:
        report["errors"].append("sqlite_query_failed")
    finally:
        conn.close()

    # 3. Verify restricted vs expanded reader scopes (aggregate counts only)
    sys.path.insert(0, str(SERVER_DIR))
    import archive_reader as ar  # noqa: E402
    import whatsapp as wa  # noqa: E402

    try:
        r_conn = wa._connect()
        try:
            r_chats = int(r_conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0])
            r_non_group = int(r_conn.execute("SELECT COUNT(*) FROM chats WHERE jid NOT LIKE '%@g.us'").fetchone()[0])
            r_msgs = int(r_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
            r_qo = int(r_conn.execute("PRAGMA query_only").fetchone()[0])
        finally:
            r_conn.close()

        e_conn = ar.open_archive()
        try:
            e_chats = int(e_conn.execute("SELECT COUNT(*) FROM chats").fetchone()[0])
            e_dms = int(
                e_conn.execute(
                    "SELECT COUNT(*) FROM chats WHERE jid LIKE '%@s.whatsapp.net' OR jid LIKE '%@lid'"
                ).fetchone()[0]
            )
            e_msgs = int(e_conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0])
            e_qo = int(e_conn.execute("PRAGMA query_only").fetchone()[0])
        finally:
            e_conn.close()

        ar.verify_archive_scope()
        status = ar.get_archive_status()
        report["readers"] = {
            "restricted": {
                "query_only": r_qo,
                "visible_chats": r_chats,
                "visible_non_group_chats": r_non_group,
                "visible_messages": r_msgs,
            },
            "expanded": {
                "query_only": e_qo,
                "visible_chats": e_chats,
                "visible_dm_chats": e_dms,
                "visible_messages": e_msgs,
                "scope_verified": True,
            },
            "archive_status": status,
        }
        if r_qo != 1 or e_qo != 1:
            report["errors"].append("reader_not_query_only")
        if e_chats < r_chats:
            report["errors"].append("expanded_fewer_chats_than_restricted")
    except Exception:
        report["errors"].append("reader_scope_verification_failed")

    if report["errors"]:
        report["ok"] = False
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

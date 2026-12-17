from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, List, Literal, Optional, Union

from mcp.server.fastmcp import FastMCP
from mcp.types import ImageContent, TextContent

import archive_reader as ar
import media_client as mc

MAX_INLINE_IMAGE_BYTES = 4 * 1024 * 1024  # 4 MiB cap for inline ImageContent
_TERMINAL_MEDIA_STATUSES = frozenset(
    {
        "expired",
        "missing_metadata",
        "unavailable",
        "too_large",
        "quota_exceeded",
        "integrity_failed",
    }
)

mcp = FastMCP("whatsapp")


def _safe_media_meta(record: Dict[str, Any]) -> Dict[str, Any]:
    mime = record.get("detected_mime") or record.get("mime_type") or ""
    return {
        "status": record.get("status") or "unknown",
        "chat_jid": record.get("chat_jid") or "",
        "message_id": record.get("message_id") or "",
        "revision_id": record.get("revision_id"),
        "index": int(record.get("index", 0)),
        "media_kind": record.get("media_kind") or "",
        "mime_type": mime,
        "original_filename": ar.sanitize_display_filename(record.get("original_filename")),
        "file_length": int(record.get("file_length") or 0),
        "actual_bytes": int(record.get("actual_bytes") or 0),
        "actual_sha256": record.get("actual_sha256") or "",
        "is_view_once": bool(record.get("is_view_once")),
        "is_ptt": bool(record.get("is_ptt")),
        "is_animated": bool(record.get("is_animated")),
        "failure_code": record.get("failure_code") or "",
    }


def _is_blocked_record(record: Optional[Dict[str, Any]]) -> bool:
    if record is None:
        return True
    fc = str(record.get("failure_code") or "").strip().lower()
    st = str(record.get("status") or "").strip().lower()
    return fc in ("blocked", "forbidden") or st in ("blocked", "forbidden")


def _final_reauthorize(
    chat_jid: str,
    message_id: str,
    expected: Dict[str, Any],
    index: int,
) -> bool:
    latest = ar.get_attachment_record(
        chat_jid,
        message_id,
        revision_id=expected.get("revision_id"),
        index=index,
    )
    if _is_blocked_record(latest):
        return False
    assert latest is not None
    return (
        latest.get("attachment_id") == expected.get("attachment_id")
        and latest.get("actual_sha256") == expected.get("actual_sha256")
        and latest.get("local_rel_path") == expected.get("local_rel_path")
        and latest.get("failure_code") == expected.get("failure_code")
    )


def _text_block(payload: Dict[str, Any]) -> TextContent:
    return TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))


@mcp.tool()
def search_contacts(query: str) -> List[Dict[str, Any]]:
    """Search unblocked WhatsApp contacts by name, phone number, or JID (with verified PN/LID resolution).

    Args:
        query: Search term to match against contact names, phone numbers, or JIDs
    """
    return ar.search_contacts(query)


@mcp.tool()
def list_chats(
    query: Optional[str] = None,
    limit: int = 20,
    page: int = 0,
    include_last_message: bool = True,
    sort_by: str = "last_active",
    include_dms: bool = True,
) -> List[Dict[str, Any]]:
    """Get WhatsApp chats matching specified criteria (groups and unblocked DMs).

    Args:
        query: Optional search term to filter chats by name, phone number, or JID
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
        include_last_message: Whether to include the last message preview in each chat (default True)
        sort_by: Field to sort results by, either "last_active" or "name" (default "last_active")
        include_dms: Whether to include 1:1 direct message chats (default True)
    """
    return ar.list_chats(
        query=query,
        limit=limit,
        page=page,
        include_last_message=include_last_message,
        sort_by=sort_by,
        include_dms=include_dms,
    )


@mcp.tool()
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
) -> str:
    """Get WhatsApp messages matching specified criteria with archive markers and optional context.

    Args:
        after: Optional ISO-8601 formatted string to only return messages after this date
        before: Optional ISO-8601 formatted string to only return messages before this date
        sender_phone_number: Optional phone number or JID to filter messages by sender (resolves verified PN/LID aliases)
        chat_jid: Optional chat JID to filter messages by chat
        query: Optional search term to filter messages by content (including preserved pre-edit text)
        limit: Maximum number of messages to return (default 20)
        page: Page number for pagination (default 0)
        include_context: Whether to include messages before and after matches (default True)
        context_before: Number of messages to include before each match (default 1)
        context_after: Number of messages to include after each match (default 1)
        include_dms: Whether to include 1:1 direct messages (default True)
        deleted_only: Only return revoked / deleted messages (default False)
        edited_only: Only return edited messages (default False)
        include_deleted: Whether to include revoked / deleted messages (default True)
    """
    return ar.list_messages(
        after=after,
        before=before,
        sender_phone_number=sender_phone_number,
        chat_jid=chat_jid,
        query=query,
        limit=limit,
        page=page,
        include_context=include_context,
        context_before=context_before,
        context_after=context_after,
        include_dms=include_dms,
        deleted_only=deleted_only,
        edited_only=edited_only,
        include_deleted=include_deleted,
    )


@mcp.tool()
def get_chat(chat_jid: str, include_last_message: bool = True) -> Optional[Dict[str, Any]]:
    """Get WhatsApp chat metadata by JID.

    Args:
        chat_jid: The JID of the chat to retrieve
        include_last_message: Whether to include the last message preview (default True)
    """
    return ar.get_chat(chat_jid, include_last_message=include_last_message)


@mcp.tool()
def get_direct_chat_by_contact(sender_phone_number: str) -> Optional[Dict[str, Any]]:
    """Get WhatsApp direct chat metadata by verified phone number (resolves verified PN/LID aliases).

    Args:
        sender_phone_number: The phone number to search for
    """
    return ar.get_direct_chat_by_contact(sender_phone_number)


@mcp.tool()
def get_contact_chats(jid: str, limit: int = 20, page: int = 0) -> List[Dict[str, Any]]:
    """Get all visible WhatsApp chats involving the contact (resolves verified PN/LID aliases).

    Args:
        jid: The contact's JID or phone number to search for
        limit: Maximum number of chats to return (default 20)
        page: Page number for pagination (default 0)
    """
    return ar.get_contact_chats(jid, limit=limit, page=page)


@mcp.tool()
def get_last_interaction(jid: str) -> Optional[str]:
    """Get most recent visible WhatsApp message involving the contact (resolves verified PN/LID aliases).

    Args:
        jid: The JID or phone number of the contact to search for
    """
    return ar.get_last_interaction(jid)


@mcp.tool()
def get_message_context(
    message_id: str,
    before: int = 5,
    after: int = 5,
    chat_jid: Optional[str] = None,
) -> Dict[str, Any]:
    """Get context around a specific WhatsApp message.

    Args:
        message_id: The ID of the message to get context for
        before: Number of messages to include before the target message (default 5)
        after: Number of messages to include after the target message (default 5)
        chat_jid: Optional chat JID to disambiguate messages sharing an ID across chats
    """
    return ar.get_message_context(message_id, before=before, after=after, chat_jid=chat_jid)


@mcp.tool()
def get_message_revisions(
    chat_jid: str,
    message_id: str,
    limit: int = 20,
    page: int = 0,
) -> Dict[str, Any]:
    """Get full archived revision history (original, edits, revocations, attachment metadata) for a message.

    Args:
        chat_jid: Chat JID containing the message
        message_id: Target message ID
        limit: Maximum revision events to return (default 20)
        page: Page number for pagination (default 0)
    """
    return ar.get_message_revisions(chat_jid, message_id, limit=limit, page=page)


@mcp.tool()
def get_media(
    chat_jid: str,
    message_id: str,
    revision_id: Optional[int] = None,
    index: int = 0,
    output: Literal["metadata", "path", "image"] = "metadata",
    wait_seconds: int = 5,
) -> List[Union[TextContent, ImageContent]]:
    """Inspect or retrieve an archived WhatsApp media attachment.

    Args:
        chat_jid: Chat JID containing the message
        message_id: Target message ID
        revision_id: Optional specific revision event_id (defaults to current/latest attachment revision)
        index: Attachment ordinal index (default 0)
        output: "metadata" (metadata only, no download), "path" (ensure download & return validated local path),
                or "image" (ensure download & return bounded inline ImageContent <= 4 MiB for validated raster images)
        wait_seconds: Seconds to wait for on-demand bridge download when needed (0-5, default 5)
    """
    if output not in ("metadata", "path", "image"):
        return [_text_block({"status": "unavailable", "failure_code": "invalid_output_mode"})]
    if index < 0:
        return [_text_block({"status": "unavailable", "failure_code": "invalid_index"})]
    wait_seconds = max(0, min(mc.MAX_WAIT_SECONDS, int(wait_seconds)))

    # Step 1: Authorize through scoped archive views BEFORE touching socket or disk.
    record = ar.get_attachment_record(chat_jid, message_id, revision_id=revision_id, index=index)
    if _is_blocked_record(record):
        return [_text_block({"status": "unavailable", "failure_code": "not_found"})]
    assert record is not None

    auth_record = record
    meta = _safe_media_meta(record)
    if output == "metadata":
        return [_text_block(meta)]

    # Step 2: Resolve existing file or ask bridge socket to ensure download on demand.
    abs_path: Optional[str] = None
    needs_ensure = False

    if record.get("status") == "ready" and record.get("local_rel_path"):
        rel = record["local_rel_path"]
        try:
            abs_path = mc.resolve_safe_media_path(rel)
        except mc.UnsafeMediaPathError as exc:
            if "does not exist" in str(exc):
                # File vanished on disk; ask bridge to re-download if possible.
                needs_ensure = True
            else:
                meta["status"] = "integrity_failed"
                meta["failure_code"] = "unsafe_path"
                return [_text_block(meta)]
    elif record.get("status") in _TERMINAL_MEDIA_STATUSES:
        return [_text_block(meta)]
    else:
        needs_ensure = True

    if needs_ensure:
        ensure_resp = mc.ensure_media(
            chat_jid=chat_jid,
            message_id=message_id,
            revision_id=record.get("revision_id"),
            index=index,
            wait_seconds=wait_seconds,
        )
        ens_status = str(ensure_resp.get("status") or "")
        ens_fc = str(ensure_resp.get("failure_code") or "").strip().lower()
        if ens_fc in ("blocked", "forbidden") or ens_status.strip().lower() in ("blocked", "forbidden"):
            return [_text_block({"status": "unavailable", "failure_code": "not_found"})]

        # Re-authorize immediately after ensure completes!
        refreshed = ar.get_attachment_record(
            chat_jid, message_id, revision_id=record.get("revision_id"), index=index
        )
        if _is_blocked_record(refreshed):
            return [_text_block({"status": "unavailable", "failure_code": "not_found"})]
        assert refreshed is not None

        auth_record = refreshed
        meta = _safe_media_meta(refreshed)
        ens_rel = str(ensure_resp.get("local_rel_path") or "")

        if ens_status == "bridge_unreachable":
            meta["status"] = "bridge_unreachable"
            meta["failure_code"] = str(ensure_resp.get("failure_code") or "bridge_unreachable")
            if ensure_resp.get("message"):
                meta["message"] = str(ensure_resp["message"])
            return [_text_block(meta)]

        # Socket and refreshed DB record MUST agree on complete, typed identity, path, and digest!
        db_rel = refreshed.get("local_rel_path")
        db_att_id = refreshed.get("attachment_id")
        db_sha = refreshed.get("actual_sha256")
        ens_att_id = ensure_resp.get("attachment_id")
        ens_rel_raw = ensure_resp.get("local_rel_path")
        ens_sha_raw = ensure_resp.get("actual_sha256")

        final_status = str(refreshed.get("status") or ens_status or meta["status"])
        if ens_status and ens_status != "ready":
            final_status = ens_status
        if ensure_resp.get("failure_code") and final_status != "ready":
            meta["failure_code"] = str(ensure_resp["failure_code"])
        meta["status"] = final_status

        if final_status != "ready":
            return [_text_block(meta)]

        id_ok = (
            isinstance(ens_att_id, int)
            and not isinstance(ens_att_id, bool)
            and ens_att_id > 0
            and isinstance(db_att_id, int)
            and not isinstance(db_att_id, bool)
            and db_att_id > 0
            and ens_att_id == db_att_id
        )
        rel_ok = (
            isinstance(ens_rel_raw, str)
            and bool(ens_rel_raw)
            and isinstance(db_rel, str)
            and bool(db_rel)
            and ens_rel_raw == db_rel
        )
        sha_ok = (
            isinstance(ens_sha_raw, str)
            and bool(ens_sha_raw.strip())
            and isinstance(db_sha, str)
            and bool(db_sha.strip())
            and ens_sha_raw.strip().lower() == db_sha.strip().lower()
        )
        if not (id_ok and rel_ok and sha_ok):
            meta["status"] = "integrity_failed"
            meta["failure_code"] = "socket_db_mismatch"
            return [_text_block(meta)]

        final_rel = db_rel  # Never allow socket path to override freshly authorized DB path

        try:
            abs_path = mc.resolve_safe_media_path(final_rel)
        except mc.UnsafeMediaPathError:
            meta["status"] = "integrity_failed"
            meta["failure_code"] = "unsafe_path"
            return [_text_block(meta)]

    if not abs_path:
        return [_text_block(meta)]

    meta["local_path"] = abs_path
    if output == "path":
        if not _final_reauthorize(chat_jid, message_id, auth_record, index):
            return [_text_block({"status": "unavailable", "failure_code": "not_found"})]
        return [_text_block(meta)]

    def _reauthorized_fallback(fallback_meta: Dict[str, Any]) -> List[Union[TextContent, ImageContent]]:
        if not _final_reauthorize(chat_jid, message_id, auth_record, index):
            return [_text_block({"status": "unavailable", "failure_code": "not_found"})]
        return [_text_block(fallback_meta)]

    # output == "image": validate size <= 4 MiB and raster magic bytes.
    try:
        st = os.lstat(abs_path)
    except OSError:
        meta["status"] = "unavailable"
        meta["failure_code"] = "file_unreadable"
        meta.pop("local_path", None)
        return _reauthorized_fallback(meta)

    if st.st_size <= 0:
        meta["inline_image"] = False
        meta["inline_error"] = "empty_media_file"
        return _reauthorized_fallback(meta)

    if st.st_size > MAX_INLINE_IMAGE_BYTES:
        meta["inline_image"] = False
        meta["inline_error"] = "image_exceeds_4mib_inline_limit"
        return _reauthorized_fallback(meta)

    try:
        with open(abs_path, "rb") as f:
            raw = f.read(MAX_INLINE_IMAGE_BYTES + 1)
    except OSError:
        meta["status"] = "unavailable"
        meta["failure_code"] = "file_unreadable"
        meta.pop("local_path", None)
        return _reauthorized_fallback(meta)

    if len(raw) > MAX_INLINE_IMAGE_BYTES:
        meta["inline_image"] = False
        meta["inline_error"] = "image_exceeds_4mib_inline_limit"
        return _reauthorized_fallback(meta)

    sniffed_mime = mc.detect_raster_image_mime(raw)
    if not sniffed_mime:
        meta["inline_image"] = False
        meta["inline_error"] = "not_a_supported_raster_image"
        return _reauthorized_fallback(meta)

    # Final reauthorization immediately BEFORE returning image content!
    if not _final_reauthorize(chat_jid, message_id, auth_record, index):
        return [_text_block({"status": "unavailable", "failure_code": "not_found"})]

    meta["mime_type"] = sniffed_mime
    meta["inline_image"] = True
    b64 = base64.b64encode(raw).decode("ascii")
    return [
        _text_block(meta),
        ImageContent(type="image", data=b64, mimeType=sniffed_mime),
    ]


@mcp.tool()
def get_archive_status() -> Dict[str, Any]:
    """Get aggregate health, sync, and media queue counters for the local WhatsApp archive (zero PII)."""
    return ar.get_archive_status()


if __name__ == "__main__":
    mcp.run(transport="stdio")

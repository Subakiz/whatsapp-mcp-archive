"""Remote media policy, Pillow image re-encoding, magic-byte MIME checks, and wire-size caps."""
from __future__ import annotations

import base64
import functools
import hashlib
import io
import json
import os
import re
import stat
import tempfile
import uuid
from contextvars import ContextVar
from typing import Any

import anyio
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import BlobResourceContents, CallToolResult, EmbeddedResource, ImageContent, TextContent
from PIL import Image, ImageOps

from . import extract
from .config import Config

# Request-local audit stats populated by get_media so guard.py can log safe counters without capturing body bytes.
MEDIA_AUDIT_CTX: ContextVar[dict[str, Any] | None] = ContextVar("wa_remote_media_audit", default=None)

MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_EDGE = 1600
WIRE_ENVELOPE_MARGIN = 256  # reserve bytes for JSON-RPC outer envelope

VALID_OUTPUTS = frozenset({"metadata", "image", "document", "file"})
IMAGE_MIMES = frozenset({"image/jpeg", "image/png", "image/webp"})
AUDIO_VIDEO_MIMES = frozenset(
    {
        "audio/ogg",
        "audio/mpeg",
        "audio/mp4",
        "audio/wav",
        "audio/webm",
        "video/mp4",
        "video/webm",
    }
)
ALLOWED_FILE_MIMES = IMAGE_MIMES | extract.SUPPORTED_DOC_MIMES | AUDIO_VIDEO_MIMES
DANGEROUS_MIMES = frozenset(
    {
        "image/svg+xml",
        "text/html",
        "application/xhtml+xml",
        "application/javascript",
        "text/javascript",
        "application/x-executable",
        "application/x-mach-binary",
        "application/x-msdownload",
        "application/x-dosexec",
        "application/x-sh",
        "application/zip",
        "application/x-tar",
        "application/gzip",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/octet-stream",
    }
)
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
_SAFE_KINDS = frozenset({"image", "document", "audio", "video", "sticker", "unknown"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _record_audit(
    *,
    output: str,
    kind: str = "unknown",
    status: str = "unknown",
    is_error: bool = False,
    truncated: bool = False,
) -> None:
    box = MEDIA_AUDIT_CTX.get()
    if box is None:
        return
    box["media_output"] = output if output in VALID_OUTPUTS else "unknown"
    box["media_kind"] = kind if kind in _SAFE_KINDS else "unknown"
    box["media_status"] = re.sub(r"[^a-z0-9_]", "_", status.lower())[:40] or "unknown"
    box["is_error"] = bool(is_error)
    if truncated:
        box["truncated"] = True


def sanitize_filename(raw: str | None) -> str:
    """Return a safe basename only (never any directory components, paths, or control characters)."""
    if not raw or not isinstance(raw, str):
        return ""
    s = raw.replace("\\", "/").rsplit("/", 1)[-1]
    s = _CTRL_RE.sub("", s).strip()
    if s in ("", ".", ".."):
        return ""
    return s[:120]


def _is_blocked_record(record: dict[str, Any] | None) -> bool:
    if record is None:
        return True
    fc = str(record.get("failure_code") or "").strip().lower()
    st = str(record.get("status") or "").strip().lower()
    return fc in ("blocked", "forbidden") or st in ("blocked", "forbidden")


def _normalize_mime(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    return raw.split(";", 1)[0].strip().lower()


def _safe_remote_meta(record: dict[str, Any]) -> dict[str, Any]:
    """Build safe remote attachment metadata. Never includes local paths, URLs, keys, or hashes."""
    mime = _normalize_mime(record.get("detected_mime") or record.get("mime_type"))
    actual = int(record.get("actual_bytes") or 0)
    declared = int(record.get("file_length") or 0)
    meta: dict[str, Any] = {
        "status": str(record.get("status") or "unknown"),
        "chat_jid": str(record.get("chat_jid") or ""),
        "message_id": str(record.get("message_id") or ""),
        "revision_id": record.get("revision_id"),
        "index": int(record.get("index", 0)),
        "media_kind": str(record.get("media_kind") or "unknown"),
        "mime_type": mime,
        "filename": sanitize_filename(record.get("original_filename")),
        "byte_length": actual if actual > 0 else declared,
        "is_view_once": bool(record.get("is_view_once")),
        "is_ptt": bool(record.get("is_ptt")),
        "is_animated": bool(record.get("is_animated")),
    }
    fc = str(record.get("failure_code") or "").strip()
    if fc:
        meta["failure_code"] = fc
    return meta


def _meta_result(meta: dict[str, Any], *, output: str, is_error: bool = False) -> CallToolResult:
    _record_audit(
        output=output,
        kind=str(meta.get("media_kind") or "unknown"),
        status=str(meta.get("status") or "unknown"),
        is_error=is_error,
        truncated=bool(meta.get("truncated", False)),
    )
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(meta, ensure_ascii=False))],
        is_error=is_error,
    )


def _not_found_result(output: str) -> CallToolResult:
    """Identical response for both blocked and nonexistent attachments."""
    _record_audit(output=output, kind="unknown", status="not_found", is_error=False)
    return CallToolResult(
        content=[
            TextContent(
                type="text",
                text=json.dumps({"status": "unavailable", "failure_code": "not_found"}),
            )
        ],
        is_error=False,
    )


def _wire_size(result: CallToolResult) -> int:
    return len(result.model_dump_json(by_alias=True).encode("utf-8"))


def _looks_like_dangerous_payload(head: bytes) -> bool:
    if not head:
        return True
    # Executables / scripts: ELF, Mach-O (32/64/fat), PE/MZ, shebang
    if head.startswith((b"\x7fELF", b"MZ", b"#!")):
        return True
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    ):
        return True
    # Generic tar/gzip/7z/rar archives
    if head.startswith((b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")):
        return True
    if len(head) >= 265 and head[257:262] == b"ustar":
        return True
    # HTML / SVG sniffing (case-insensitive after stripping BOM/whitespace)
    sample = head.lstrip(b"\xef\xbb\xbf \t\r\n")[:512].lower()
    if sample.startswith((b"<!doctype html", b"<html", b"<svg", b"<script")):
        return True
    if sample.startswith(b"<?xml") and b"<svg" in sample:
        return True
    return False


def _sniff_magic_mime(head: bytes, declared_mime: str) -> str | None:
    """Verify real content MIME from file header magic bytes. Returns None on mismatch or unsupported."""
    decl = _normalize_mime(declared_mime)
    if decl in DANGEROUS_MIMES:
        return None
    if _looks_like_dangerous_payload(head):
        return None

    # Raster images
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg" if decl in ("", "image/jpeg", "image/jpg") else None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png" if decl in ("", "image/png") else None
    if len(head) >= 12 and head[0:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp" if decl in ("", "image/webp") else None
    if head.startswith((b"GIF87a", b"GIF89a")):
        return None

    # PDF
    if head.startswith(b"%PDF-"):
        return "application/pdf" if decl in ("", "application/pdf") else None

    # ZIP container: ONLY allowed when explicitly declared as DOCX
    if head.startswith(b"PK\x03\x04"):
        if decl == extract.DOCX_MIME:
            return extract.DOCX_MIME
        return None

    # Audio / video
    if head.startswith(b"OggS"):
        return "audio/ogg" if decl in ("", "audio/ogg", "audio/opus") else None
    if head.startswith(b"ID3") or (len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0):
        return "audio/mpeg" if decl in ("", "audio/mpeg", "audio/mp3") else None
    if len(head) >= 12 and head[0:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav" if decl in ("", "audio/wav", "audio/x-wav") else None
    if len(head) >= 12 and head[4:8] == b"ftyp":
        if decl in ("audio/mp4", "audio/m4a", "audio/x-m4a"):
            return "audio/mp4"
        if decl in ("", "video/mp4"):
            return "video/mp4"
        return None
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        if decl == "audio/webm":
            return "audio/webm"
        if decl in ("", "video/webm"):
            return "video/webm"
        return None

    # Plain text family (requires declared text/csv/markdown/json MIME, no NUL bytes, valid UTF-8 prefix)
    if decl in extract.TEXT_MIMES:
        if b"\x00" in head:
            return None
        try:
            # Allow incomplete trailing multi-byte char on the 4096-byte sample boundary
            import codecs
            codecs.getincrementaldecoder("utf-8")("strict").decode(head, final=False)
        except UnicodeDecodeError:
            return None
        return decl

    return None


def _validate_raster_image_bytes(
    raw: bytes,
    verified_mime: str,
) -> tuple[str | None, str | None]:
    """Validate raster image safety on an immutable byte snapshot (magic match, non-animated, <= 16 MP, decodable)."""
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    expected_fmt = {"image/jpeg": "JPEG", "image/png": "PNG", "image/webp": "WEBP"}[verified_mime]
    try:
        with Image.open(io.BytesIO(raw)) as img:
            if (img.format or "").upper() != expected_fmt:
                return "unsupported_media_type", "mime_mismatch"
            w, h = img.size
            if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
                return "too_large", "image_pixels_exceed_limit"
            if getattr(img, "is_animated", False) or getattr(img, "n_frames", 1) > 1:
                return "unsupported_media_type", "animated_image_unsupported"
            img.load()
        return None, None
    except Image.DecompressionBombError:
        return "too_large", "image_pixels_exceed_limit"
    except Exception:
        return "integrity_failed", "malformed_image"


def _validate_raster_image_file(
    abs_path: str,
    verified_mime: str,
) -> tuple[str | None, str | None]:
    """Validate raster image safety (magic format match, non-animated, <= 16 MP, decodable) for file delivery."""
    try:
        with open(abs_path, "rb") as f:
            raw = f.read()
    except OSError:
        return "unavailable", "file_unreadable"
    return _validate_raster_image_bytes(raw, verified_mime)


def _reencode_raster_image(
    abs_path: str,
    verified_mime: str,
    *,
    raw_max_bytes: int,
    result_max_bytes: int,
    meta_base: dict[str, Any],
) -> tuple[dict[str, Any], bytes | None, str | None]:
    """Decode, validate, strip metadata, downscale, and re-encode a raster image within budgets."""
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    expected_fmt = {"image/jpeg": "JPEG", "image/png": "PNG", "image/webp": "WEBP"}[verified_mime]
    meta = dict(meta_base)

    try:
        with open(abs_path, "rb") as f:
            with Image.open(f) as img:
                if (img.format or "").upper() != expected_fmt:
                    meta["status"] = "unsupported_media_type"
                    meta["failure_code"] = "mime_mismatch"
                    return meta, None, None
                w, h = img.size
                if w <= 0 or h <= 0 or (w * h) > MAX_IMAGE_PIXELS:
                    meta["status"] = "too_large"
                    meta["failure_code"] = "image_pixels_exceed_limit"
                    return meta, None, None
                if getattr(img, "is_animated", False) or getattr(img, "n_frames", 1) > 1:
                    meta["status"] = "unsupported_media_type"
                    meta["failure_code"] = "animated_image_unsupported"
                    return meta, None, None
                img.load()
                work = ImageOps.exif_transpose(img)
                # Construct a brand-new pixel-only Image so ZERO metadata (EXIF, ICC profile, PNG tEXt/iTXt/zTXt) survives.
                has_alpha = work.mode in ("RGBA", "LA") or (work.mode == "P" and "transparency" in work.info)
                converted = work.convert("RGBA" if has_alpha else "RGB")
                clean = Image.frombytes(converted.mode, converted.size, converted.tobytes())
    except Image.DecompressionBombError:
        meta["status"] = "too_large"
        meta["failure_code"] = "image_pixels_exceed_limit"
        return meta, None, None
    except Exception:
        meta["status"] = "integrity_failed"
        meta["failure_code"] = "malformed_image"
        return meta, None, None

    # Downscale longest edge to <= MAX_IMAGE_EDGE
    if max(clean.size) > MAX_IMAGE_EDGE:
        clean.thumbnail((MAX_IMAGE_EDGE, MAX_IMAGE_EDGE), Image.Resampling.LANCZOS)

    def _encode(im: Image.Image, fmt: str, quality: int | None = None) -> bytes:
        buf = io.BytesIO()
        if fmt == "PNG":
            im.save(buf, format="PNG", optimize=True, pnginfo=None)
        else:
            rgb = im if im.mode == "RGB" else Image.frombytes("RGB", im.size, im.convert("RGB").tobytes())
            rgb.save(buf, format="JPEG", quality=quality or 85, optimize=True)
        return buf.getvalue()

    def _fits(encoded: bytes, out_mime: str, width: int, height: int) -> bool:
        if len(encoded) > raw_max_bytes:
            return False
        probe_meta = {**meta, "status": "ready", "mime_type": out_mime, "byte_length": len(encoded),
                      "width": width, "height": height}
        probe = CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(probe_meta, ensure_ascii=False)),
                ImageContent(type="image", data=base64.b64encode(encoded).decode("ascii"), mime_type=out_mime),
            ],
            is_error=False,
        )
        return _wire_size(probe) <= result_max_bytes - WIRE_ENVELOPE_MARGIN

    # First attempt: PNG for alpha images, JPEG(85) for opaque images
    candidates: list[tuple[int, str, int | None]] = []
    if clean.mode == "RGBA":
        candidates.append((MAX_IMAGE_EDGE, "PNG", None))
    for edge in (MAX_IMAGE_EDGE, 1200, 800, 600):
        for q in (85, 75, 60, 45):
            candidates.append((edge, "JPEG", q))

    for edge, fmt, q in candidates:
        im = clean
        if max(im.size) > edge:
            im = clean.copy()
            im.thumbnail((edge, edge), Image.Resampling.LANCZOS)
        encoded = _encode(im, fmt, q)
        out_mime = "image/png" if fmt == "PNG" else "image/jpeg"
        if _fits(encoded, out_mime, im.size[0], im.size[1]):
            meta["status"] = "ready"
            meta["mime_type"] = out_mime
            meta["byte_length"] = len(encoded)
            meta["width"], meta["height"] = im.size
            meta.pop("failure_code", None)
            return meta, encoded, out_mime

    meta["status"] = "inline_too_large"
    meta["failure_code"] = "inline_too_large"
    return meta, None, None


async def handle_get_media(
    *,
    ar,
    mc,
    wa,
    cfg: Config,
    semaphore: anyio.Semaphore,
    chat_jid: str,
    message_id: str,
    revision_id: str | None = None,
    index: int = 0,
    output: str = "metadata",
    wait_seconds: int = 5,
    page: int = 0,
) -> CallToolResult:
    """Authorize, retrieve, validate, transform, and return bounded remote media content."""
    # Strict argument bounds
    if not isinstance(chat_jid, str) or not chat_jid or len(chat_jid) > 128:
        raise ToolError("chat_jid: required (max 128)")
    if not isinstance(message_id, str) or not message_id or len(message_id) > 128:
        raise ToolError("message_id: required (max 128)")
    if revision_id is not None:
        if not isinstance(revision_id, str) or len(revision_id) > 128:
            raise ToolError("revision_id: max 128 chars")
    if isinstance(index, bool) or not isinstance(index, int) or not (0 <= index <= 31):
        raise ToolError("index: must be 0..31")
    if output not in VALID_OUTPUTS:
        raise ToolError("output: must be metadata, image, document, or file")
    if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, int) or not (0 <= wait_seconds <= 5):
        raise ToolError("wait_seconds: must be 0..5")
    if isinstance(page, bool) or not isinstance(page, int) or not (0 <= page <= 63):
        raise ToolError("page: must be 0..63")

    db_path = wa.MESSAGES_DB_PATH
    blocklist_path = wa.BLOCKLIST_PATH

    async def _run_sync_timeout(timeout_s: float, fn, *args, **kwargs):
        try:
            with anyio.fail_after(timeout_s):
                return await anyio.to_thread.run_sync(
                    functools.partial(fn, *args, **kwargs), abandon_on_cancel=True
                )
        except TimeoutError:
            raise ToolError("tool timed out") from None
        except Exception:
            raise ToolError("tool failed") from None

    async def _run_sync(fn, *args, **kwargs):
        return await _run_sync_timeout(10.0, fn, *args, **kwargs)

    async def _final_reauthorize(expected_record: dict[str, Any]) -> bool:
        """Freshly reauthorize the exact attachment identity immediately before returning content."""
        latest = await _run_sync(
            ar.get_attachment_record,
            chat_jid,
            message_id,
            revision_id=expected_record.get("revision_id"),
            index=index,
            db_path=db_path,
            blocklist_path=blocklist_path,
        )
        if _is_blocked_record(latest):
            return False
        assert latest is not None
        return (
            latest.get("attachment_id") == expected_record.get("attachment_id")
            and latest.get("actual_sha256") == expected_record.get("actual_sha256")
            and latest.get("local_rel_path") == expected_record.get("local_rel_path")
            and latest.get("failure_code") == expected_record.get("failure_code")
        )

    # Step 1: Pre-ensure authorization through scoped archive views (never touch socket/disk before this)
    record = await _run_sync(
        ar.get_attachment_record,
        chat_jid,
        message_id,
        revision_id=revision_id,
        index=index,
        db_path=db_path,
        blocklist_path=blocklist_path,
    )
    if _is_blocked_record(record):
        return _not_found_result(output)
    assert record is not None

    auth_record = record
    meta = _safe_remote_meta(record)
    if output == "metadata":
        return _meta_result(meta, output=output)

    # Step 2: Resolve cached file or request bridge on-demand ensure
    abs_path: str | None = None
    needs_ensure = False

    if record.get("status") == "ready" and record.get("local_rel_path"):
        try:
            abs_path = mc.resolve_safe_media_path(record["local_rel_path"])
        except mc.UnsafeMediaPathError as exc:
            if "does not exist" in str(exc):
                needs_ensure = True
            else:
                meta["status"] = "integrity_failed"
                meta["failure_code"] = "unsafe_media"
                return _meta_result(meta, output=output)
    elif record.get("status") in _TERMINAL_MEDIA_STATUSES:
        return _meta_result(meta, output=output)
    else:
        needs_ensure = True

    if needs_ensure:
        ensure_timeout_s = max(10.0, float(wait_seconds) + 7.0)
        ensure_resp = await _run_sync_timeout(
            ensure_timeout_s,
            mc.ensure_media,
            chat_jid,
            message_id,
            revision_id=record.get("revision_id"),
            index=index,
            wait_seconds=wait_seconds,
        )
        ens_status = str(ensure_resp.get("status") or "")
        ens_fc = str(ensure_resp.get("failure_code") or "").strip().lower()
        if ens_fc in ("blocked", "forbidden") or ens_status.strip().lower() in ("blocked", "forbidden"):
            return _not_found_result(output)

        # Step 3: Post-ensure re-authorization BEFORE touching the file or returning anything!
        refreshed = await _run_sync(
            ar.get_attachment_record,
            chat_jid,
            message_id,
            revision_id=record.get("revision_id"),
            index=index,
            db_path=db_path,
            blocklist_path=blocklist_path,
        )
        if _is_blocked_record(refreshed):
            return _not_found_result(output)
        assert refreshed is not None

        auth_record = refreshed
        meta = _safe_remote_meta(refreshed)
        ens_rel = str(ensure_resp.get("local_rel_path") or "")

        if ens_status == "bridge_unreachable":
            meta["status"] = "bridge_unreachable"
            meta["failure_code"] = "bridge_unreachable"
            return _meta_result(meta, output=output)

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
            meta["failure_code"] = str(ensure_resp["failure_code"])[:64]
        meta["status"] = final_status

        if final_status != "ready":
            return _meta_result(meta, output=output)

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
            return _meta_result(meta, output=output)

        final_rel = db_rel  # Never allow socket path to override freshly authorized DB path

        try:
            abs_path = mc.resolve_safe_media_path(final_rel)
        except mc.UnsafeMediaPathError:
            meta["status"] = "integrity_failed"
            meta["failure_code"] = "unsafe_media"
            return _meta_result(meta, output=output)

    if not abs_path:
        return _meta_result(meta, output=output)

    # Step 4: Verify file stat, size <= media_input_max_bytes, and magic-byte MIME match
    try:
        st = os.lstat(abs_path)
    except OSError:
        meta["status"] = "unavailable"
        meta["failure_code"] = "file_unreadable"
        return _meta_result(meta, output=output)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        meta["status"] = "integrity_failed"
        meta["failure_code"] = "unsafe_media"
        return _meta_result(meta, output=output)
    if st.st_size <= 0:
        meta["status"] = "unavailable"
        meta["failure_code"] = "empty_media_file"
        return _meta_result(meta, output=output)
    if st.st_size > cfg.media_input_max_bytes:
        meta["status"] = "too_large"
        meta["failure_code"] = "input_exceeds_limit"
        meta["byte_length"] = st.st_size
        return _meta_result(meta, output=output)

    try:
        with open(abs_path, "rb") as f:
            head = f.read(4096)
    except OSError:
        meta["status"] = "unavailable"
        meta["failure_code"] = "file_unreadable"
        return _meta_result(meta, output=output)

    declared_mime = meta.get("mime_type") or ""
    verified_mime = _sniff_magic_mime(head, declared_mime)
    if not verified_mime:
        meta["status"] = "unsupported_media_type"
        meta["failure_code"] = "unsupported_or_mismatched_mime"
        return _meta_result(meta, output=output)
    meta["mime_type"] = verified_mime
    meta["byte_length"] = st.st_size

    # Step 5: Mode-specific processing (concurrency-bounded by semaphore)
    if output == "image":
        if verified_mime not in IMAGE_MIMES:
            meta["status"] = "unsupported_media_type"
            meta["failure_code"] = "not_a_supported_raster_image"
            return _meta_result(meta, output=output)
        async with semaphore:
            meta2, encoded, out_mime = await _run_sync(
                _reencode_raster_image,
                abs_path,
                verified_mime,
                raw_max_bytes=cfg.media_raw_max_bytes,
                result_max_bytes=cfg.media_result_max_bytes,
                meta_base=meta,
            )
        if not encoded or not out_mime:
            if not await _final_reauthorize(auth_record):
                return _not_found_result(output)
            return _meta_result(meta2, output=output)
        res = CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(meta2, ensure_ascii=False)),
                ImageContent(type="image", data=base64.b64encode(encoded).decode("ascii"), mime_type=out_mime),
            ],
            is_error=False,
        )
        if _wire_size(res) > cfg.media_result_max_bytes - WIRE_ENVELOPE_MARGIN:
            meta2["status"] = "inline_too_large"
            meta2["failure_code"] = "exceeds_result_max_bytes"
            return _meta_result(meta2, output=output)
        # Step 6: Final reauthorization immediately BEFORE returning encoded image content!
        if not await _final_reauthorize(auth_record):
            return _not_found_result(output)
        _record_audit(output=output, kind=str(meta2.get("media_kind") or "image"), status="ready")
        return res

    if output == "document":
        if verified_mime not in extract.SUPPORTED_DOC_MIMES:
            meta["status"] = "unsupported_media_type"
            meta["failure_code"] = "unsupported_document_type"
            return _meta_result(meta, output=output)
        ext = await extract.extract_document(
            abs_path,
            verified_mime,
            max_bytes=cfg.document_text_max_bytes,
            max_input_bytes=cfg.media_input_max_bytes,
            page=page,
            timeout_s=5.0,
            semaphore=semaphore,
        )
        meta["extraction_status"] = ext["status"]
        meta["page"] = ext["page"]
        if ext["total_pages"] is not None:
            meta["total_pages"] = ext["total_pages"]
        meta["truncated"] = bool(ext["truncated"])
        if ext["error_code"]:
            meta["failure_code"] = ext["error_code"]
        else:
            meta.pop("failure_code", None)
        if ext["status"] != "ok" or not ext["text"]:
            if not await _final_reauthorize(auth_record):
                return _not_found_result(output)
            meta["status"] = ext["status"]
            return _meta_result(meta, output=output)
        meta["status"] = "ready"
        res = CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps(meta, ensure_ascii=False)),
                TextContent(type="text", text=ext["text"]),
            ],
            is_error=False,
        )
        if _wire_size(res) > cfg.media_result_max_bytes - WIRE_ENVELOPE_MARGIN:
            meta["status"] = "inline_too_large"
            meta["failure_code"] = "exceeds_result_max_bytes"
            return _meta_result(meta, output=output)
        # Step 6: Final reauthorization immediately BEFORE returning extracted document text!
        if not await _final_reauthorize(auth_record):
            return _not_found_result(output)
        _record_audit(
            output=output,
            kind=str(meta.get("media_kind") or "document"),
            status="ready",
            truncated=bool(meta.get("truncated", False)),
        )
        return res

    # output == "file"
    if verified_mime not in ALLOWED_FILE_MIMES:
        meta["status"] = "unsupported_media_type"
        meta["failure_code"] = "unsupported_media_type"
        return _meta_result(meta, output=output)
    if st.st_size > cfg.media_raw_max_bytes:
        meta["status"] = "inline_too_large"
        meta["failure_code"] = "exceeds_raw_max_bytes"
        return _meta_result(meta, output=output)

    # Read ONE immutable byte snapshot, verify its SHA-256 against the authorized record,
    # validate THAT EXACT snapshot, and deliver THAT EXACT snapshot!
    async with semaphore:
        def _read_snapshot() -> bytes:
            with open(abs_path, "rb") as f:
                return f.read(cfg.media_raw_max_bytes + 1)

        try:
            raw = await _run_sync(_read_snapshot)
        except ToolError:
            meta["status"] = "unavailable"
            meta["failure_code"] = "file_unreadable"
            return _meta_result(meta, output=output)

    if len(raw) == 0:
        meta["status"] = "unavailable"
        meta["failure_code"] = "empty_media_file"
        return _meta_result(meta, output=output)
    if len(raw) > cfg.media_raw_max_bytes:
        meta["status"] = "inline_too_large"
        meta["failure_code"] = "exceeds_raw_max_bytes"
        return _meta_result(meta, output=output)

    expected_sha = str(auth_record.get("actual_sha256") or "").strip().lower()
    actual_sha = hashlib.sha256(raw).hexdigest().lower()
    if not expected_sha or actual_sha != expected_sha:
        if not await _final_reauthorize(auth_record):
            return _not_found_result(output)
        meta["status"] = "integrity_failed"
        meta["failure_code"] = "digest_mismatch"
        return _meta_result(meta, output=output)

    # Re-verify magic bytes against the exact snapshot being validated and delivered
    snap_mime = _sniff_magic_mime(raw[:4096], declared_mime)
    if not snap_mime or snap_mime != verified_mime:
        if not await _final_reauthorize(auth_record):
            return _not_found_result(output)
        meta["status"] = "integrity_failed"
        meta["failure_code"] = "mime_mismatch"
        return _meta_result(meta, output=output)

    # Validate document / image safety on the immutable snapshot BEFORE returning binary blob!
    if verified_mime in extract.SUPPORTED_DOC_MIMES:
        with tempfile.TemporaryDirectory(prefix="wa-snap-") as snap_dir:
            os.chmod(snap_dir, 0o700)
            snap_path = os.path.join(snap_dir, "payload.bin")
            fd = os.open(snap_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                sf = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
            with sf:
                sf.write(raw)
            val = await extract.validate_document(
                snap_path,
                verified_mime,
                max_input_bytes=cfg.media_raw_max_bytes,
                timeout_s=5.0,
                semaphore=semaphore,
            )
        if val["status"] != "ok":
            if not await _final_reauthorize(auth_record):
                return _not_found_result(output)
            meta["status"] = "timeout" if val["status"] == "timeout" else "unsafe_document"
            meta["failure_code"] = val["error_code"] or "unsafe_document"
            return _meta_result(meta, output=output)
    elif verified_mime in IMAGE_MIMES:
        async with semaphore:
            err_st, err_fc = await _run_sync(_validate_raster_image_bytes, raw, verified_mime)
        if err_st is not None:
            if not await _final_reauthorize(auth_record):
                return _not_found_result(output)
            meta["status"] = err_st
            meta["failure_code"] = err_fc or "malformed_image"
            return _meta_result(meta, output=output)

    meta["status"] = "ready"
    meta["byte_length"] = len(raw)
    meta.pop("failure_code", None)
    blob = BlobResourceContents(
        uri=f"urn:uuid:{uuid.uuid4()}",
        mime_type=verified_mime,
        blob=base64.b64encode(raw).decode("ascii"),
    )
    res = CallToolResult(
        content=[
            TextContent(type="text", text=json.dumps(meta, ensure_ascii=False)),
            EmbeddedResource(type="resource", resource=blob),
        ],
        is_error=False,
    )
    if _wire_size(res) > cfg.media_result_max_bytes - WIRE_ENVELOPE_MARGIN:
        meta["status"] = "inline_too_large"
        meta["failure_code"] = "exceeds_result_max_bytes"
        return _meta_result(meta, output=output)
    # Step 6: Final reauthorization immediately BEFORE returning binary resource!
    if not await _final_reauthorize(auth_record):
        return _not_found_result(output)
    _record_audit(output=output, kind=str(meta.get("media_kind") or "unknown"), status="ready")
    return res

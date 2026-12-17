"""Isolated subprocess worker for bounded remote document text extraction.

Runs as a standalone isolated script (`python -I -B .../extract.py`) with stripped env,
disabled networking, OS resource limits, strict UTF-8 / PDF / DOCX security checks,
and a hard wall timeout enforced by the parent caller.
"""
from __future__ import annotations

import asyncio
import codecs
import json
import os
import resource
import socket
import stat
import sys
import zipfile
from pathlib import Path
from typing import Any

import anyio

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
TEXT_MIMES = frozenset({"text/plain", "text/csv", "text/markdown", "application/json"})
SUPPORTED_DOC_MIMES = TEXT_MIMES | frozenset({"application/pdf", DOCX_MIME})

PDF_MAX_PAGES = 64
DOCX_MAX_ENTRIES = 1000
DOCX_MAX_UNCOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB
DOCX_MAX_DOC_XML_BYTES = 8 * 1024 * 1024        # 8 MiB single XML cap
DOCX_MAX_RELS_BYTES = 1 * 1024 * 1024           # 1 MiB cumulative .rels cap
DOCX_MAX_COMPRESSION_RATIO = 100.0
DEFAULT_TIMEOUT_S = 5.0
_WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, bool]:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    dec = codecs.getincrementaldecoder("utf-8")(errors="strict")
    out = dec.decode(raw[:max_bytes], final=False)
    return out, True


def _err(code: str, page: int = 0, total_pages: int | None = None, status: str = "error") -> dict[str, Any]:
    return {
        "status": status,
        "text": "",
        "page": page,
        "total_pages": total_pages,
        "truncated": False,
        "error_code": code,
    }


def _open_regular_file(path: str, max_input_bytes: int):
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("not_regular_file")
    if st.st_size <= 0:
        raise ValueError("empty_file")
    if st.st_size > max_input_bytes:
        raise ValueError("input_exceeds_limit")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > max_input_bytes:
            raise ValueError("input_exceeds_limit")
        return os.fdopen(fd, "rb"), fst.st_size
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _extract_text(
    path: str,
    max_bytes: int,
    max_input_bytes: int,
    *,
    validate_only: bool = False,
) -> dict[str, Any]:
    try:
        f, size = _open_regular_file(path, max_input_bytes)
    except ValueError as e:
        return _err(str(e), page=0)
    except OSError:
        return _err("file_unreadable", page=0)

    if validate_only:
        with f:
            dec = codecs.getincrementaldecoder("utf-8")(errors="strict")
            try:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    if b"\x00" in chunk:
                        return _err("binary_content", page=0)
                    dec.decode(chunk, final=False)
                dec.decode(b"", final=True)
            except UnicodeDecodeError:
                return _err("invalid_utf8", page=0)
        return {
            "status": "ok",
            "text": "",
            "page": 0,
            "total_pages": 1,
            "truncated": False,
            "error_code": "",
        }

    with f:
        chunk = f.read(max_bytes + 4)

    if b"\x00" in chunk:
        return _err("binary_content", page=0)

    truncated = size > max_bytes or len(chunk) > max_bytes
    dec = codecs.getincrementaldecoder("utf-8")(errors="strict")
    try:
        if truncated:
            text = dec.decode(chunk[:max_bytes], final=False)
        else:
            text = dec.decode(chunk, final=True)
    except UnicodeDecodeError:
        return _err("invalid_utf8", page=0)

    return {
        "status": "ok",
        "text": text,
        "page": 0,
        "total_pages": 1,
        "truncated": truncated,
        "error_code": "",
    }


def _extract_pdf(
    path: str,
    page: int,
    max_bytes: int,
    max_input_bytes: int,
    *,
    validate_only: bool = False,
) -> dict[str, Any]:
    if not validate_only and not (0 <= page < PDF_MAX_PAGES):
        return _err("page_out_of_range", page=page)
    try:
        f, _ = _open_regular_file(path, max_input_bytes)
    except ValueError as e:
        return _err(str(e), page=page)
    except OSError:
        return _err("file_unreadable", page=page)

    with f:
        head = f.read(8)
        if not head.startswith(b"%PDF-"):
            return _err("invalid_pdf", page=page)
        f.seek(0)
        import pypdf

        try:
            reader = pypdf.PdfReader(f, strict=False)
        except Exception:
            return _err("malformed_pdf", page=page)

        if getattr(reader, "is_encrypted", False):
            return _err("encrypted_pdf", page=page)

        try:
            total_pages = len(reader.pages)
        except Exception:
            return _err("malformed_pdf", page=page)

        if total_pages <= 0:
            if validate_only:
                return _err("invalid_pdf", page=0, total_pages=0)
            return _err("no_text_layer", page=page, total_pages=0, status="no_text_layer")
        if total_pages > PDF_MAX_PAGES:
            return _err("pdf_too_many_pages", page=page, total_pages=total_pages)
        if validate_only:
            return {
                "status": "ok",
                "text": "",
                "page": 0,
                "total_pages": total_pages,
                "truncated": False,
                "error_code": "",
            }
        if page >= total_pages:
            return _err("page_out_of_range", page=page, total_pages=total_pages)

        try:
            raw_text = reader.pages[page].extract_text() or ""
        except Exception:
            return _err("pdf_extract_failed", page=page, total_pages=total_pages)

    if not raw_text.strip():
        return {
            "status": "no_text_layer",
            "text": "",
            "page": page,
            "total_pages": total_pages,
            "truncated": False,
            "error_code": "no_text_layer",
        }
    text, truncated = _truncate_utf8(raw_text, max_bytes)
    return {
        "status": "ok",
        "text": text,
        "page": page,
        "total_pages": total_pages,
        "truncated": truncated,
        "error_code": "",
    }


def _read_zip_member_bounded(zf: zipfile.ZipFile, zi: zipfile.ZipInfo, limit: int) -> bytes:
    buf = bytearray()
    with zf.open(zi, "r") as mf:
        while True:
            chunk = mf.read(65536)
            if not chunk:
                break
            if len(buf) + len(chunk) > limit:
                raise ValueError("docx_bomb_size")
            buf.extend(chunk)
    actual = len(buf)
    if actual > 1024:
        comp = zi.compress_size
        if comp <= 0 or (actual / comp) > DOCX_MAX_COMPRESSION_RATIO:
            raise ValueError("docx_bomb_ratio")
    return bytes(buf)


def _extract_docx(
    path: str,
    max_bytes: int,
    max_input_bytes: int,
    *,
    validate_only: bool = False,
) -> dict[str, Any]:
    try:
        f, _ = _open_regular_file(path, max_input_bytes)
    except ValueError as e:
        return _err(str(e), page=0)
    except OSError:
        return _err("file_unreadable", page=0)

    from defusedxml import ElementTree as DefusedET
    from defusedxml.common import DefusedXmlException

    with f:
        head = f.read(4)
        if head != b"PK\x03\x04":
            return _err("invalid_docx", page=0)
        f.seek(0)
        try:
            zf = zipfile.ZipFile(f, "r")
        except (zipfile.BadZipFile, OSError):
            return _err("invalid_docx", page=0)

        with zf:
            infos = zf.infolist()
            if not infos:
                return _err("invalid_docx", page=0)
            if len(infos) > DOCX_MAX_ENTRIES:
                return _err("docx_too_many_entries", page=0)

            total_declared = 0
            doc_info: zipfile.ZipInfo | None = None
            content_types_info: zipfile.ZipInfo | None = None
            rels_infos: list[zipfile.ZipInfo] = []
            seen_entries: set[str] = set()

            for zi in infos:
                name = zi.filename
                if "\x00" in name or "\\" in name or name.startswith("/") or ".." in name.split("/"):
                    return _err("unsafe_docx_entry", page=0)
                if zi.flag_bits & 0x1:
                    return _err("encrypted_docx", page=0)
                low = name.lower()
                if low in seen_entries:
                    return _err("duplicate_docx_entry", page=0)
                seen_entries.add(low)
                if low.endswith("vbaproject.bin") or "/vba" in low or low.startswith("vba"):
                    return _err("docx_macros_forbidden", page=0)
                if zi.file_size < 0:
                    return _err("invalid_docx", page=0)
                total_declared += zi.file_size
                if total_declared > DOCX_MAX_UNCOMPRESSED_BYTES:
                    return _err("docx_bomb_size", page=0)
                if zi.file_size > 1024:
                    if zi.compress_size <= 0 or (zi.file_size / zi.compress_size) > DOCX_MAX_COMPRESSION_RATIO:
                        return _err("docx_bomb_ratio", page=0)
                if name == "word/document.xml":
                    doc_info = zi
                elif low == "[content_types].xml":
                    content_types_info = zi
                elif low.endswith(".rels"):
                    rels_infos.append(zi)

            if doc_info is None or content_types_info is None:
                return _err("invalid_docx", page=0)

            rels_budget = DOCX_MAX_RELS_BYTES

            # Inspect the single required [Content_Types].xml for macro-enabled / VBA / OLE / ActiveX content types.
            _FORBIDDEN_CT_TOKENS = (
                "macroenabled",
                "vbaproject",
                "ms-office.vba",
                "vba",
                "oleobject",
                "activex",
            )
            try:
                raw_ct = _read_zip_member_bounded(zf, content_types_info, rels_budget)
            except ValueError as e:
                return _err(str(e), page=0)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                return _err("invalid_docx", page=0)
            rels_budget -= len(raw_ct)
            try:
                ct_root = DefusedET.fromstring(raw_ct)
            except (DefusedXmlException, Exception):
                return _err("unsafe_docx_xml", page=0)
            for elem in ct_root.iter():
                tag = elem.tag.rsplit("}", 1)[-1]
                if tag in ("Override", "Default"):
                    ctype = (elem.attrib.get("ContentType") or "").strip().lower()
                    if any(tok in ctype for tok in _FORBIDDEN_CT_TOKENS):
                        return _err("docx_macros_forbidden", page=0)

            # Inspect all relationship files for external references, VBA/macro/OLE/ActiveX types, or XXE.
            _FORBIDDEN_REL_TOKENS = (
                "vbaproject",
                "vba",
                "macro",
                "oleobject",
                "activex",
                "attachedtemplate",
            )
            for rinfo in rels_infos:
                try:
                    raw_rels = _read_zip_member_bounded(zf, rinfo, rels_budget)
                except ValueError as e:
                    return _err(str(e), page=0)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    return _err("invalid_docx", page=0)
                rels_budget -= len(raw_rels)
                try:
                    root = DefusedET.fromstring(raw_rels)
                except (DefusedXmlException, Exception):
                    return _err("unsafe_docx_xml", page=0)
                for elem in root.iter():
                    tag = elem.tag.rsplit("}", 1)[-1]
                    if tag == "Relationship":
                        rtype = (elem.attrib.get("Type") or "").strip().lower()
                        if any(tok in rtype for tok in _FORBIDDEN_REL_TOKENS):
                            return _err("docx_macros_forbidden", page=0)
                        tmode = (elem.attrib.get("TargetMode") or "").strip().lower()
                        target = (elem.attrib.get("Target") or "").strip().lower()
                        if tmode == "external" or target.startswith(("http://", "https://", "file://", "ftp://", "\\\\")):
                            return _err("docx_external_relationship", page=0)

            try:
                raw_doc = _read_zip_member_bounded(zf, doc_info, DOCX_MAX_DOC_XML_BYTES)
            except ValueError as e:
                return _err(str(e), page=0)
            except (RuntimeError, zipfile.BadZipFile, OSError):
                return _err("invalid_docx", page=0)

    try:
        root = DefusedET.fromstring(raw_doc)
    except (DefusedXmlException, Exception):
        return _err("unsafe_docx_xml", page=0)

    if validate_only:
        return {
            "status": "ok",
            "text": "",
            "page": 0,
            "total_pages": 1,
            "truncated": False,
            "error_code": "",
        }

    paragraphs: list[str] = []
    for p_elem in root.iter(f"{_WORD_NS}p"):
        parts: list[str] = []
        for elem in p_elem.iter():
            if elem.tag == f"{_WORD_NS}t" and elem.text:
                parts.append(elem.text)
            elif elem.tag == f"{_WORD_NS}tab":
                parts.append("\t")
            elif elem.tag in (f"{_WORD_NS}br", f"{_WORD_NS}cr"):
                parts.append("\n")
        line = "".join(parts)
        if line:
            paragraphs.append(line)

    full_text = "\n".join(paragraphs)
    if not full_text.strip():
        return {
            "status": "no_text_layer",
            "text": "",
            "page": 0,
            "total_pages": 1,
            "truncated": False,
            "error_code": "no_text_layer",
        }
    text, truncated = _truncate_utf8(full_text, max_bytes)
    return {
        "status": "ok",
        "text": text,
        "page": 0,
        "total_pages": 1,
        "truncated": truncated,
        "error_code": "",
    }


def _apply_worker_limits(timeout_s: float) -> None:
    """Apply defense-in-depth limits inside the isolated extraction subprocess."""
    def _no_network(*_a, **_k):
        raise PermissionError("network disabled in extract worker")

    socket.socket = _no_network  # type: ignore[assignment]
    socket.create_connection = _no_network  # type: ignore[assignment]

    cpu_s = max(1, int(timeout_s) + 1)
    for lim, vals in (
        (resource.RLIMIT_CPU, (cpu_s, cpu_s)),
        (resource.RLIMIT_FSIZE, (0, 0)),
        (resource.RLIMIT_CORE, (0, 0)),
    ):
        try:
            resource.setrlimit(lim, vals)
        except (ValueError, OSError):
            pass
    # Soft memory limit (best-effort; macOS ARM64 may reject RLIMIT_AS).
    for lim_name in ("RLIMIT_AS", "RLIMIT_DATA"):
        lim = getattr(resource, lim_name, None)
        if lim is not None:
            try:
                cur_soft, cur_hard = resource.getrlimit(lim)
                cap = 512 * 1024 * 1024
                if cur_hard != resource.RLIM_INFINITY:
                    cap = min(cap, cur_hard)
                if cur_soft == resource.RLIM_INFINITY or cur_soft > cap:
                    resource.setrlimit(lim, (cap, cur_hard))
            except (ValueError, OSError):
                pass


def _worker_run(req: dict[str, Any]) -> dict[str, Any]:
    path = str(req.get("path") or "")
    mime = str(req.get("mime_type") or "")
    max_bytes = int(req.get("max_bytes") or 16384)
    max_input_bytes = int(req.get("max_input_bytes") or 8388608)
    page = int(req.get("page") or 0)
    validate_only = bool(req.get("validate_only", False))
    if mime in TEXT_MIMES:
        return _extract_text(path, max_bytes, max_input_bytes, validate_only=validate_only)
    if mime == "application/pdf":
        return _extract_pdf(path, page, max_bytes, max_input_bytes, validate_only=validate_only)
    if mime == DOCX_MIME:
        return _extract_docx(path, max_bytes, max_input_bytes, validate_only=validate_only)
    return _err("unsupported_document_type", page=page)


def _worker_main() -> int:
    try:
        raw_in = sys.stdin.buffer.read(65536)
        req = json.loads(raw_in.decode("utf-8"))
        _apply_worker_limits(float(req.get("timeout_s") or DEFAULT_TIMEOUT_S))
        res = _worker_run(req)
    except Exception:
        res = _err("extraction_failed")
    sys.stdout.buffer.write(json.dumps(res, ensure_ascii=False).encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    """Shielded kill & reap so task cancellation never orphans a worker subprocess."""
    if proc.returncode is not None:
        return
    with anyio.CancelScope(shield=True):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            with anyio.fail_after(2.0):
                await proc.wait()
        except Exception:
            pass


async def _run_isolated_subprocess(
    payload: bytes,
    timeout_s: float,
    max_stdout: int,
    page: int,
) -> dict[str, Any]:
    script_path = str(Path(__file__).resolve())
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8"}
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-B",
        script_path,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env=env,
    )
    try:
        if proc.stdin is not None:
            proc.stdin.write(payload)
            await proc.stdin.drain()
            proc.stdin.close()

        async def _collect() -> bytes:
            assert proc.stdout is not None
            buf = bytearray()
            while True:
                chunk = await proc.stdout.read(16384)
                if not chunk:
                    break
                if len(buf) + len(chunk) > max_stdout:
                    raise ValueError("worker_output_too_large")
                buf.extend(chunk)
            await proc.wait()
            return bytes(buf)

        raw_out = await asyncio.wait_for(_collect(), timeout=timeout_s)
    except asyncio.TimeoutError:
        await _terminate_proc(proc)
        return _err("extraction_timeout", page=page, status="timeout")
    except ValueError as e:
        await _terminate_proc(proc)
        return _err(str(e), page=page)
    except Exception:
        await _terminate_proc(proc)
        return _err("extraction_failed", page=page)
    except BaseException:
        await _terminate_proc(proc)
        raise

    if proc.returncode != 0 or not raw_out:
        return _err("extraction_failed", page=page)
    try:
        data = json.loads(raw_out.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _err("extraction_failed", page=page)
    if not isinstance(data, dict):
        return _err("extraction_failed", page=page)
    return {
        "status": str(data.get("status") or "error"),
        "text": str(data.get("text") or ""),
        "page": int(data.get("page", page)),
        "total_pages": data.get("total_pages") if isinstance(data.get("total_pages"), int) else None,
        "truncated": bool(data.get("truncated", False)),
        "error_code": str(data.get("error_code") or ""),
    }


async def extract_document(
    file_path: str,
    mime_type: str,
    *,
    max_bytes: int,
    max_input_bytes: int,
    page: int = 0,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    semaphore: anyio.Semaphore | None = None,
) -> dict[str, Any]:
    """Run bounded document extraction in an isolated subprocess worker."""
    if mime_type not in SUPPORTED_DOC_MIMES:
        return _err("unsupported_document_type", page=page)
    payload = json.dumps(
        {
            "path": file_path,
            "mime_type": mime_type,
            "max_bytes": int(max_bytes),
            "max_input_bytes": int(max_input_bytes),
            "page": int(page),
            "timeout_s": float(timeout_s),
            "validate_only": False,
        }
    ).encode("utf-8")
    max_stdout = max(65536, int(max_bytes) * 4 + 16384)
    if semaphore is not None:
        async with semaphore:
            return await _run_isolated_subprocess(payload, timeout_s, max_stdout, page)
    return await _run_isolated_subprocess(payload, timeout_s, max_stdout, page)


async def validate_document(
    file_path: str,
    mime_type: str,
    *,
    max_input_bytes: int,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    semaphore: anyio.Semaphore | None = None,
) -> dict[str, Any]:
    """Validate document safety (DOCX zip/macro/rels/XML, PDF encryption/pages, text UTF-8) in an isolated subprocess."""
    if mime_type not in SUPPORTED_DOC_MIMES:
        return _err("unsupported_document_type", page=0)
    payload = json.dumps(
        {
            "path": file_path,
            "mime_type": mime_type,
            "max_bytes": 1024,
            "max_input_bytes": int(max_input_bytes),
            "page": 0,
            "timeout_s": float(timeout_s),
            "validate_only": True,
        }
    ).encode("utf-8")
    if semaphore is not None:
        async with semaphore:
            return await _run_isolated_subprocess(payload, timeout_s, 65536, 0)
    return await _run_isolated_subprocess(payload, timeout_s, 65536, 0)


if __name__ == "__main__":
    sys.exit(_worker_main())

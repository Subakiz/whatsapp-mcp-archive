"""CP3B remote media, document extraction, wire-size, and guard tests (AC-20, AC-21, AC-22, AC-23)."""
import asyncio
import base64
import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError
from PIL import Image
from pypdf import PdfWriter

from tests import fakedb
from tests.conftest import call, run
from tests.cp2_helpers import BASE, HOST, H
from wa_remote import extract, guard, tools
from wa_remote import config as config_mod

ANTHROPIC_IP = "160.79.104.10"


def _add_attachment(
    db_path: Path,
    media_root: Path,
    *,
    chat_jid: str,
    message_id: str,
    rel_path: str,
    content: bytes | None,
    media_kind: str,
    mime_type: str,
    original_filename: str = "sample.bin",
    status: str = "ready",
    sender: str | None = None,
    failure_code: str = "",
):
    if content is not None and rel_path:
        target = media_root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        actual_bytes = len(content)
        actual_sha = hashlib.sha256(content).hexdigest()
    else:
        actual_bytes = 0
        actual_sha = ""

    c = sqlite3.connect(db_path)
    try:
        ev_id = int(c.execute("SELECT COALESCE(MAX(event_id), 0) + 1 FROM message_events").fetchone()[0])
        att_id = int(c.execute("SELECT COALESCE(MAX(attachment_id), 0) + 1 FROM media_attachments").fetchone()[0])
        snd = sender or chat_jid
        ts = "2025-01-01 13:00:00"
        c.execute(
            "INSERT OR REPLACE INTO message_events (event_id, chat_jid, message_id, event_kind, source, actor_jid, "
            "is_from_me, event_timestamp, received_at, content_type, normalized_text, payload_json, auth_pending) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
            (ev_id, chat_jid, message_id, "original", "live", snd, 0, ts, ts, media_kind, "", "{}"),
        )
        c.execute(
            "INSERT OR REPLACE INTO message_state (chat_jid, message_id, sender_jid, is_from_me, availability, "
            "original_available, is_revoked, revoked_by, revoked_kind, is_edited, edit_count, deleted_for_me, "
            "deleted_for_me_at, original_timestamp, revoked_timestamp, last_edit_timestamp, current_revision_event_id, "
            "original_event_id, current_content, current_media_type, wrapper_flags, ephemeral_expiration_seconds, "
            "expires_at, unavailable_type, first_observed_at, last_observed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                chat_jid, message_id, snd, 0, "available", 1, 0, "", "", 0, 0, 0, None,
                ts, None, None, ev_id, ev_id, "", media_kind, "{}", 0, None, "", ts, ts,
            ),
        )
        c.execute(
            "INSERT INTO media_attachments (attachment_id, event_id, chat_jid, message_id, ordinal, media_kind, "
            "mime_type, original_filename, direct_path, url, media_key, file_sha256, file_enc_sha256, file_length, "
            "is_view_once, is_ptt, is_animated, local_rel_path, actual_bytes, actual_sha256, detected_mime, status, "
            "attempts, failure_code, lease_owner, lease_expires_at, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                att_id, ev_id, chat_jid, message_id, 0, media_kind, mime_type, original_filename,
                "/v/t62.12345-secret-direct-path", "https://mmg.whatsapp.net/secret-cdn-url?token=XYZ",
                b"SUPERSECRETMEDIAKEY32BYTES123456", b"sha256", b"encsha", actual_bytes,
                0, 0, 0, rel_path, actual_bytes, actual_sha, mime_type, status, 1, failure_code, "", None, ts, ts,
            ),
        )
        c.commit()
        return ev_id
    finally:
        c.close()


def _make_jpeg_with_exif(width=2000, height=1000) -> bytes:
    img = Image.new("RGB", (width, height), color=(120, 180, 200))
    exif = Image.Exif()
    exif[0x010F] = "SecretCameraMake"
    exif[0x010E] = "EXIF_SECRET_DESCRIPTION"
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif, quality=90)
    return buf.getvalue()


def _make_text_pdf(pages: list[str], *, encrypt_password: str | None = None) -> bytes:
    """Create a real multi-page PDF with Helvetica text streams using pypdf."""
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = PdfWriter()
    for text in pages:
        page = writer.add_blank_page(width=612, height=792)
        if text:
            font = DictionaryObject(
                {
                    NameObject("/Type"): NameObject("/Font"),
                    NameObject("/Subtype"): NameObject("/Type1"),
                    NameObject("/BaseFont"): NameObject("/Helvetica"),
                }
            )
            font_ref = writer._add_object(font)
            page[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
            )
            esc = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            stream = DecodedStreamObject()
            stream.set_data(f"BT /F1 12 Tf 72 720 Td ({esc}) Tj ET".encode("latin-1"))
            page[NameObject("/Contents")] = writer._add_object(stream)
    if encrypt_password:
        writer.encrypt(encrypt_password)
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def _make_docx(paragraphs: list[str], extra_entries: dict[str, bytes] | None = None, *, include_content_types: bool = True) -> bytes:
    body = "".join(
        f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs
    )
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    ).encode("utf-8")
    ct_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    ).encode("utf-8")
    buf = io.BytesIO()
    extras = dict(extra_entries or {})
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if include_content_types and "[Content_Types].xml" not in extras:
            zf.writestr("[Content_Types].xml", ct_xml)
        zf.writestr("word/document.xml", doc_xml)
        for name, data in extras.items():
            zf.writestr(name, data)
    return buf.getvalue()


# ---- AC-20: Zero path/credential/exception leaks & pre/post authorization -------------------

def test_ac20_no_paths_or_credentials_leaked_and_blocked_indistinguishable(fake, server, monkeypatch):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    jpeg = _make_jpeg_with_exif(400, 300)
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.GROUP, message_id="m_img", rel_path="aa/bb/photo.jpg",
        content=jpeg, media_kind="image", mime_type="image/jpeg",
        original_filename="/Users/secret/path/../../my_photo.jpg",
    )
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.BLOCKED_DM, message_id="m_blk", rel_path="cc/dd/secret.jpg",
        content=jpeg, media_kind="image", mime_type="image/jpeg",
        status="pending",
    )

    ensure_called = []
    monkeypatch.setattr(tools.mc, "ensure_media", lambda *a, **k: ensure_called.append((a, k)) or {"status": "ready"})

    async def go():
        # Blocked attachment vs nonexistent attachment: byte-for-byte identical, never calls ensure_media
        blk = await call(server, "get_media", chat_jid=fakedb.BLOCKED_DM, message_id="m_blk", output="image")
        nf = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="does_not_exist", output="image")
        assert blk.model_dump_json(by_alias=True) == nf.model_dump_json(by_alias=True)
        assert not ensure_called

        # Metadata & image responses never leak paths, credentials, CDN URLs, or structuredContent
        for mode in ("metadata", "image", "file"):
            res = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_img", output=mode)
            assert res.structured_content is None
            raw = res.model_dump_json(by_alias=True)
            for forbidden in (
                str(fake.path), "aa/bb/photo.jpg", "file://", "mmg.whatsapp.net",
                "secret-direct-path", "SUPERSECRETMEDIAKEY", "media.sock", "/Users/secret",
            ):
                assert forbidden not in raw, (mode, forbidden)
            meta = json.loads(res.content[0].text)
            assert meta["filename"] == "my_photo.jpg"
    run(go())


def test_ac20_post_ensure_reauthorization_blocks_newly_blocked_chat(fake, server, monkeypatch):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    jpeg = _make_jpeg_with_exif(300, 200)
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.HIDDEN_DM, message_id="m_race", rel_path="ee/ff/race.jpg",
        content=jpeg, media_kind="image", mime_type="image/jpeg",
        status="pending",
    )

    def fake_ensure(*_a, **_k):
        # Chat gets added to blocklist WHILE download is in flight!
        blk = fake.path / "blocklist.txt"
        blk.write_text(blk.read_text() + f"{fakedb.HIDDEN_DM}\n")
        return {"status": "ready", "local_rel_path": "ee/ff/race.jpg", "detected_mime": "image/jpeg"}

    monkeypatch.setattr(tools.mc, "ensure_media", fake_ensure)

    async def go():
        res = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="m_race", output="image")
        assert len(res.content) == 1
        assert json.loads(res.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}
    run(go())


# ---- AC-21: Image re-encoding, EXIF strip, downscale, rejections ----------------------------

def test_ac21_image_reencode_strips_exif_and_downscales(fake, server):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    jpeg = _make_jpeg_with_exif(2400, 1200)
    assert b"EXIF_SECRET_DESCRIPTION" in jpeg
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.GROUP, message_id="m_big_img", rel_path="11/22/big.jpg",
        content=jpeg, media_kind="image", mime_type="image/jpeg",
    )

    async def go():
        res = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_big_img", output="image")
        assert len(res.content) == 2 and res.content[1].type == "image"
        meta = json.loads(res.content[0].text)
        assert meta["status"] == "ready" and max(meta["width"], meta["height"]) <= 1600
        decoded = base64.b64decode(res.content[1].data)
        assert b"EXIF_SECRET_DESCRIPTION" not in decoded and b"SecretCameraMake" not in decoded
        with Image.open(io.BytesIO(decoded)) as out_img:
            assert max(out_img.size) <= 1600
            assert not out_img.getexif()
    run(go())


def test_ac21_rejects_malformed_animated_mismatched_and_dangerous_types(fake, server):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"

    # Malformed JPEG
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_badjpg",
        rel_path="a/bad.jpg", content=b"\xff\xd8\xff\xe0CORRUPTDATA", media_kind="image", mime_type="image/jpeg",
    )
    # Animated WebP
    buf = io.BytesIO()
    f1 = Image.new("RGB", (64, 64), (255, 0, 0))
    f2 = Image.new("RGB", (64, 64), (0, 255, 0))
    f1.save(buf, format="WEBP", save_all=True, append_images=[f2], duration=100)
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_anim",
        rel_path="a/anim.webp", content=buf.getvalue(), media_kind="image", mime_type="image/webp",
    )
    # SVG disguised as image/svg+xml and disguised as image/png
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_svg",
        rel_path="a/x.svg", content=svg, media_kind="image", mime_type="image/svg+xml",
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_html_as_png",
        rel_path="a/fake.png", content=b"<!doctype html><html><body>hi</body></html>",
        media_kind="image", mime_type="image/png",
    )
    # ELF executable disguised as text/plain
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_elf",
        rel_path="a/bin.txt", content=b"\x7fELF\x02\x01\x01\x00",
        media_kind="document", mime_type="text/plain",
    )
    # Generic ZIP archive
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("hello.txt", b"hello")
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_zip",
        rel_path="a/a.zip", content=zbuf.getvalue(), media_kind="document", mime_type="application/zip",
    )

    async def go():
        r_bad = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_badjpg", output="image")
        assert len(r_bad.content) == 1 and json.loads(r_bad.content[0].text)["failure_code"] == "malformed_image"

        r_anim = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_anim", output="image")
        assert len(r_anim.content) == 1 and json.loads(r_anim.content[0].text)["failure_code"] == "animated_image_unsupported"

        for mid, mode in [
            ("m_svg", "image"), ("m_svg", "file"),
            ("m_html_as_png", "image"), ("m_html_as_png", "file"),
            ("m_elf", "document"), ("m_elf", "file"),
            ("m_zip", "document"), ("m_zip", "file"),
        ]:
            r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id=mid, output=mode)
            assert len(r.content) == 1, (mid, mode)
            assert json.loads(r.content[0].text)["status"] == "unsupported_media_type"
    run(go())


# ---- AC-22: Document extraction (text/CSV/MD/JSON, PDF, DOCX, bombs, encrypted, timeout) ----

def test_ac22_text_pdf_and_docx_extraction_and_security(fake, make_server):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    server = make_server(document_text_max_bytes=512)

    # Plain text + truncation with multibyte UTF-8
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_txt",
        rel_path="d/notes.txt", content=("héllo world\n" * 100).encode("utf-8"),
        media_kind="document", mime_type="text/plain", original_filename="notes.txt",
    )
    # CSV & JSON & Markdown
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_json",
        rel_path="d/data.json", content=b'{"k":"v"}',
        media_kind="document", mime_type="application/json", original_filename="data.json",
    )
    # Multi-page PDF
    pdf = _make_text_pdf(["Alpha Page Zero", "Beta Page One"])
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_pdf",
        rel_path="d/report.pdf", content=pdf, media_kind="document", mime_type="application/pdf",
    )
    # Scanned / empty text layer PDF
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_pdf_empty",
        rel_path="d/scan.pdf", content=_make_text_pdf([""]), media_kind="document", mime_type="application/pdf",
    )
    # Encrypted PDF
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_pdf_enc",
        rel_path="d/enc.pdf", content=_make_text_pdf(["secret"], encrypt_password="pw"),
        media_kind="document", mime_type="application/pdf",
    )
    # > 64 page PDF
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_pdf_huge",
        rel_path="d/huge.pdf", content=_make_text_pdf(["x"] * 65),
        media_kind="document", mime_type="application/pdf",
    )
    # Valid DOCX
    docx_mime = extract.DOCX_MIME
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx",
        rel_path="d/doc.docx", content=_make_docx(["First paragraph", "Second paragraph"]),
        media_kind="document", mime_type=docx_mime,
    )
    # DOCX with VBA macro
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_macro",
        rel_path="d/macro.docx", content=_make_docx(["hi"], {"word/vbaProject.bin": b"macro"}),
        media_kind="document", mime_type=docx_mime,
    )
    # DOCX with external relationship
    ext_rels = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
        b'Target="https://evil.example/leak" TargetMode="External"/></Relationships>'
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_ext",
        rel_path="d/ext.docx", content=_make_docx(["hi"], {"word/_rels/document.xml.rels": ext_rels}),
        media_kind="document", mime_type=docx_mime,
    )
    # DOCX XXE / DTD bomb
    xxe_xml = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        b'<w:body><w:p><w:r><w:t>&xxe;</w:t></w:r></w:p></w:body></w:document>'
    )
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        zf.writestr("word/document.xml", xxe_xml)
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_xxe",
        rel_path="d/xxe.docx", content=zbuf.getvalue(), media_kind="document", mime_type=docx_mime,
    )
    # DOCX zip bomb (>100:1 compression ratio)
    bomb_buf = io.BytesIO()
    with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            + b"A" * 500_000
            + b"</w:document>",
        )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_bomb",
        rel_path="d/bomb.docx", content=bomb_buf.getvalue(), media_kind="document", mime_type=docx_mime,
    )

    async def go():
        r_txt = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_txt", output="document")
        assert len(r_txt.content) == 2
        m_txt = json.loads(r_txt.content[0].text)
        assert m_txt["truncated"] is True and len(r_txt.content[1].text.encode("utf-8")) <= 512

        r_json = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_json", output="document")
        assert r_json.content[1].text == '{"k":"v"}'

        r_p0 = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_pdf", output="document", page=0)
        assert "Alpha Page Zero" in r_p0.content[1].text
        assert json.loads(r_p0.content[0].text)["total_pages"] == 2
        r_p1 = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_pdf", output="document", page=1)
        assert "Beta Page One" in r_p1.content[1].text

        r_empty = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_pdf_empty", output="document")
        assert len(r_empty.content) == 1 and json.loads(r_empty.content[0].text)["status"] == "no_text_layer"

        r_enc = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_pdf_enc", output="document")
        assert len(r_enc.content) == 1 and json.loads(r_enc.content[0].text)["failure_code"] == "encrypted_pdf"

        r_huge = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_pdf_huge", output="document")
        assert len(r_huge.content) == 1 and json.loads(r_huge.content[0].text)["failure_code"] == "pdf_too_many_pages"

        r_docx = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_docx", output="document")
        assert "First paragraph" in r_docx.content[1].text and "Second paragraph" in r_docx.content[1].text

        for mid, expected_code in [
            ("m_docx_macro", "docx_macros_forbidden"),
            ("m_docx_ext", "docx_external_relationship"),
            ("m_docx_xxe", "unsafe_docx_xml"),
            ("m_docx_bomb", "docx_bomb_ratio"),
        ]:
            r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id=mid, output="document")
            assert len(r.content) == 1, mid
            assert json.loads(r.content[0].text)["failure_code"] == expected_code, (mid, r.content[0].text)
    run(go())


def test_ac22_extraction_timeout_kills_worker_cleanly(tmp_path):
    p = tmp_path / "f.txt"
    p.write_text("hello")
    res = run(
        extract.extract_document(
            str(p), "text/plain", max_bytes=1024, max_input_bytes=4096, page=0, timeout_s=0.0001
        )
    )
    assert res["status"] == "timeout" and res["error_code"] == "extraction_timeout"


# ---- AC-23: Wire size, file mode, single-chunk guard overflow, audit redaction, concurrency -

def test_ac23_file_mode_urn_uuid_and_size_caps(fake, make_server):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    server = make_server(media_raw_max_bytes=2048, media_result_max_bytes=4096, document_text_max_bytes=1024)

    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_small_pdf",
        rel_path="f/small.pdf", content=_make_text_pdf(["hi"]),
        media_kind="document", mime_type="application/pdf",
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_big_txt",
        rel_path="f/big.txt", content=b"x" * 3000,
        media_kind="document", mime_type="text/plain",
    )

    async def go():
        r_ok = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_small_pdf", output="file")
        assert len(r_ok.content) == 2 and r_ok.content[1].type == "resource"
        assert str(r_ok.content[1].resource.uri).startswith("urn:uuid:")
        assert r_ok.content[1].resource.mime_type == "application/pdf"
        assert len(r_ok.model_dump_json(by_alias=True).encode("utf-8")) <= 4096

        r_big = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_big_txt", output="file")
        assert len(r_big.content) == 1
        assert json.loads(r_big.content[0].text)["status"] == "inline_too_large"
    run(go())


def test_ac23_guard_single_chunk_overflow_and_media_audit_redaction(tmp_path, fake):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_audit_doc",
        rel_path="z/secret_doc.txt", content=b"SUPER_SENSITIVE_EXTRACTED_TEXT",
        media_kind="document", mime_type="text/plain", original_filename="SECRET_FILENAME_99.txt",
    )

    # 1) Single-chunk overflow check directly on Guard._secure
    cfg = config_mod.from_dict({"public_host": HOST, "state_dir": str(tmp_path / "gstate"), "openai_ip_file": None})
    big_chunk = b"A" * (guard.CAPTURE_MAX + 5000)

    async def big_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": big_chunk})

    g = guard.wrap(big_app, cfg)
    box = {"status": 0, "bytes": 0, "capture": [], "overflow": False}
    sent = []

    async def sink(m):
        sent.append(m)

    wrapped_send = g._secure(sink, "/mcp", box)
    run(wrapped_send({"type": "http.response.start", "status": 200, "headers": []}))
    run(wrapped_send({"type": "http.response.body", "body": big_chunk}))
    assert box["capture"] is None and box["overflow"] is True and box["bytes"] == len(big_chunk)
    hdrs = dict(sent[0]["headers"])
    assert hdrs[b"cache-control"] == b"no-store"

    # 2) Full-stack get_media call: audit logs safe stats, zero extracted text / filenames / paths / base64
    async def go():
        async with H(tmp_path / "e2e", full=True, ip=ANTHROPIC_IP) as h:
            cid, sec = h.new_client()
            t = await h.flow(cid, sec)
            req = {
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {
                    "name": "get_media",
                    "arguments": {"chat_jid": fakedb.GROUP, "message_id": "m_audit_doc", "output": "document"},
                },
            }
            r = await h.http.post(
                "/mcp", json=req,
                headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                         "Authorization": f"Bearer {t['access_token']}"},
            )
            assert r.status_code == 200
            assert "no-store" in r.headers["cache-control"]
            assert "SUPER_SENSITIVE_EXTRACTED_TEXT" in r.text
            audit_text = (h.cfg.state_path / "audit.log").read_text()
            for forbidden in ("SUPER_SENSITIVE_EXTRACTED_TEXT", "SECRET_FILENAME_99", "m_audit_doc", str(fake.path)):
                assert forbidden not in audit_text, forbidden
            recs = [json.loads(line) for line in audit_text.splitlines()]
            mc_rec = [x for x in recs if x.get("event") == "tool_call" and x.get("tool") == "get_media"][-1]
            assert mc_rec["media_output"] == "document" and mc_rec["media_status"] == "ready"
            assert mc_rec["bytes"] > 0
    run(go())


def test_ac23_concurrent_media_bounded_by_semaphore(fake, make_server):
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    server = make_server(media_concurrency=2)
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_conc",
        rel_path="c/c.txt", content=b"concurrent ok",
        media_kind="document", mime_type="text/plain",
    )

    async def go():
        results = await asyncio.gather(
            *[call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_conc", output="document") for _ in range(4)]
        )
        assert all(r.content[1].text == "concurrent ok" for r in results)
    run(go())


def test_blocker5_bridge_blocked_indistinguishable_and_note3_failed_retried(fake, server, monkeypatch):
    """Blocker 5 & Note 3: bridge failure_code=='blocked' returns exact not_found; status=='failed' retries via ensure_media."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root, chat_jid=fakedb.HIDDEN_DM, message_id="m_blk_bridge",
        rel_path="zz/blk.txt", content=None, media_kind="document", mime_type="text/plain",
        original_filename="secret_private_doc.txt", status="failed",
    )

    calls = []

    def fake_ensure_blocked(*a, **k):
        calls.append((a, k))
        return {"status": "unavailable", "failure_code": "blocked", "index": 0}

    monkeypatch.setattr(tools.mc, "ensure_media", fake_ensure_blocked)

    async def go():
        blk = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="m_blk_bridge", output="document")
        nf = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="nonexistent_id", output="document")
        # Note 3: status=='failed' MUST call ensure_media
        assert len(calls) == 1
        # Blocker 5: byte-for-byte identical to nonexistent attachment, zero metadata leaked!
        assert blk.model_dump_json(by_alias=True) == nf.model_dump_json(by_alias=True)
        assert json.loads(blk.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}
        assert "blocked" not in blk.content[0].text
        assert "secret_private_doc" not in blk.content[0].text

    run(go())


def test_note2_ensure_media_timeout_headroom_returns_structured_timeout(fake, server, monkeypatch):
    """Note 2: ensure_media worker timeout exceeds wait_seconds + 5s socket timeout so structured timeout returns cleanly."""
    import anyio
    from wa_remote import media as media_mod

    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_slow",
        rel_path="zz/slow.txt", content=None, media_kind="document", mime_type="text/plain",
        status="pending",
    )

    observed_timeouts: list[float] = []
    real_fail_after = anyio.fail_after

    def spy_fail_after(delay, *args, **kwargs):
        observed_timeouts.append(delay)
        return real_fail_after(delay, *args, **kwargs)

    monkeypatch.setattr(media_mod.anyio, "fail_after", spy_fail_after)
    monkeypatch.setattr(
        tools.mc, "ensure_media",
        lambda *_a, **_k: {"status": "pending", "failure_code": "timeout", "index": 0},
    )

    async def go():
        res = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_slow", output="document", wait_seconds=5)
        meta = json.loads(res.content[0].text)
        assert meta["status"] == "pending" and meta["failure_code"] == "timeout"
        # wait_seconds=5 -> socket timeout is 10s, so worker timeout MUST be >= 12s!
        assert any(t >= 12.0 for t in observed_timeouts), observed_timeouts

    run(go())


def test_blocker6_final_reauthorization_blocks_mid_call_blocklist_mutation(fake, server, monkeypatch):
    """Blocker 6: mutating blocklist.txt mid-call (cached image, document extraction, file mode) returns not_found with zero content."""
    from wa_remote import media as media_mod

    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    jpeg = _make_jpeg_with_exif(300, 200)
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.HIDDEN_DM, message_id="m_cached_img", rel_path="reauth/img.jpg",
        content=jpeg, media_kind="image", mime_type="image/jpeg",
    )
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.HIDDEN_DM, message_id="m_cached_doc", rel_path="reauth/doc.txt",
        content=b"SENSITIVE_CACHED_DOC_TEXT", media_kind="document", mime_type="text/plain",
    )

    blk = fake.path / "blocklist.txt"
    orig_blk_text = blk.read_text(encoding="utf-8")

    # 1) Cached ready image: blocklist mutated DURING Pillow re-encoding!
    real_reencode = media_mod._reencode_raster_image

    def mutate_during_reencode(*args, **kwargs):
        blk.write_text(orig_blk_text + f"{fakedb.HIDDEN_DM}\n", encoding="utf-8")
        return real_reencode(*args, **kwargs)

    monkeypatch.setattr(media_mod, "_reencode_raster_image", mutate_during_reencode)

    async def go_img():
        res = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="m_cached_img", output="image")
        assert len(res.content) == 1
        assert json.loads(res.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}

    run(go_img())
    monkeypatch.setattr(media_mod, "_reencode_raster_image", real_reencode)
    blk.write_text(orig_blk_text, encoding="utf-8")

    # 2) Cached ready document: blocklist mutated DURING subprocess extraction!
    real_extract = extract.extract_document

    async def mutate_during_extract(*args, **kwargs):
        out = await real_extract(*args, **kwargs)
        blk.write_text(orig_blk_text + f"{fakedb.HIDDEN_DM}\n", encoding="utf-8")
        return out

    monkeypatch.setattr(extract, "extract_document", mutate_during_extract)

    async def go_doc():
        res = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="m_cached_doc", output="document")
        assert len(res.content) == 1
        assert json.loads(res.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}
        assert "SENSITIVE_CACHED_DOC_TEXT" not in res.content[0].text

    run(go_doc())
    monkeypatch.setattr(extract, "extract_document", real_extract)
    blk.write_text(orig_blk_text, encoding="utf-8")

    # 3) Cached ready file: attachment actual_sha256 mutated in DB mid-call!
    real_validate = extract.validate_document

    async def mutate_sha_during_validate(*args, **kwargs):
        out = await real_validate(*args, **kwargs)
        c = sqlite3.connect(db)
        c.execute("UPDATE media_attachments SET actual_sha256 = 'changed_sha' WHERE message_id = 'm_cached_doc'")
        c.commit()
        c.close()
        return out

    monkeypatch.setattr(extract, "validate_document", mutate_sha_during_validate)

    async def go_file():
        res = await call(server, "get_media", chat_jid=fakedb.HIDDEN_DM, message_id="m_cached_doc", output="file")
        assert len(res.content) == 1
        assert json.loads(res.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}

    run(go_file())


def test_blocker7_persisted_failure_code_blocked_indistinguishable_across_all_outputs(fake, server):
    """Blocker 7: persisted media_attachments.failure_code='blocked' returns identical not_found across all modes & revisions."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root,
        chat_jid=fakedb.GROUP, message_id="m_persisted_blk", rel_path="pblk/secret.pdf",
        content=_make_text_pdf(["secret"]), media_kind="document", mime_type="application/pdf",
        original_filename="TOP_SECRET_BLOCKED_FILE.pdf", status="unavailable", failure_code="blocked",
    )

    async def go():
        for mode in ("metadata", "image", "document", "file"):
            blk = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_persisted_blk", output=mode)
            nf = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="nonexistent_999", output=mode)
            assert blk.model_dump_json(by_alias=True) == nf.model_dump_json(by_alias=True), mode
            assert json.loads(blk.content[0].text) == {"status": "unavailable", "failure_code": "not_found"}
            assert "TOP_SECRET_BLOCKED_FILE" not in blk.content[0].text

        revs = await call(server, "get_message_revisions", chat_jid=fakedb.GROUP, message_id="m_persisted_blk")
        assert revs["found"] is True
        assert all(r["attachments"] == [] for r in revs["revisions"])
        msgs = await call(server, "list_messages", chat_jid=fakedb.GROUP, limit=50, include_context=False)
        assert "TOP_SECRET_BLOCKED_FILE" not in msgs

    run(go())


def test_blocker9_file_mode_validates_docx_pdf_text_and_image_safety_before_blob_delivery(fake, server):
    """Blocker 9: output='file' rejects unsafe DOCX (VBA macros, external rels), encrypted PDF, invalid UTF-8, and animated WebP without returning EmbeddedResource."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    docx_mime = extract.DOCX_MIME

    # 1) DOCX with VBA macro
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="f_docx_macro",
        rel_path="fm/macro.docx", content=_make_docx(["hello"], {"word/vbaProject.bin": b"VBA_PAYLOAD"}),
        media_kind="document", mime_type=docx_mime, original_filename="macro.docx",
    )
    # 2) Encrypted PDF
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="f_pdf_enc",
        rel_path="fm/enc.pdf", content=_make_text_pdf(["secret"], encrypt_password="pw"),
        media_kind="document", mime_type="application/pdf", original_filename="enc.pdf",
    )
    # 3) Text file with invalid UTF-8 past the first 4096 bytes
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="f_bad_utf8",
        rel_path="fm/bad.txt", content=(b"A" * 5000) + b"\xff\xfe",
        media_kind="document", mime_type="text/plain", original_filename="bad.txt",
    )
    # 4) Animated WebP
    abuf = io.BytesIO()
    Image.new("RGB", (32, 32), (255, 0, 0)).save(
        abuf, format="WEBP", save_all=True, append_images=[Image.new("RGB", (32, 32), (0, 255, 0))], duration=100
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="f_anim_webp",
        rel_path="fm/anim.webp", content=abuf.getvalue(),
        media_kind="image", mime_type="image/webp", original_filename="anim.webp",
    )
    # 5) Safe DOCX (should SUCCEED in output='file')
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="f_docx_ok",
        rel_path="fm/ok.docx", content=_make_docx(["Clean paragraph"]),
        media_kind="document", mime_type=docx_mime, original_filename="ok.docx",
    )

    async def go():
        for mid, expected_fc in [
            ("f_docx_macro", "docx_macros_forbidden"),
            ("f_pdf_enc", "encrypted_pdf"),
            ("f_bad_utf8", "invalid_utf8"),
            ("f_anim_webp", "animated_image_unsupported"),
        ]:
            r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id=mid, output="file")
            assert len(r.content) == 1, (mid, r.content)
            assert all(c.type != "resource" for c in r.content), mid
            meta = json.loads(r.content[0].text)
            assert meta["failure_code"] == expected_fc, (mid, meta)

        r_ok = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="f_docx_ok", output="file")
        assert len(r_ok.content) == 2 and r_ok.content[1].type == "resource"

    run(go())


def test_note_a_alpha_png_strips_icc_profile_and_text_chunks(fake, server):
    """Note A: re-encoding an alpha PNG with ICC profile and tEXt/iTXt/zTXt chunks produces a clean PNG with zero metadata."""
    from PIL import PngImagePlugin

    db = fake.path / "messages.db"
    media_root = fake.path / "media"

    # Build a synthetic RGBA PNG carrying an ICC profile + tEXt/iTXt/zTXt chunks
    src = Image.new("RGBA", (64, 64), (10, 20, 30, 128))
    pnginfo = PngImagePlugin.PngInfo()
    pnginfo.add_text("Author", "SECRET_PNG_AUTHOR")
    pnginfo.add_text("Comment", "SECRET_PNG_ZTXT_COMMENT", zip=True)
    pnginfo.add_itxt("Description", "SECRET_PNG_ITXT_DESC")
    fake_icc = b"SECRET_ICC_PROFILE_BYTES_" + (b"\x00" * 64)
    buf = io.BytesIO()
    src.save(buf, format="PNG", pnginfo=pnginfo, icc_profile=fake_icc)
    raw_png = buf.getvalue()
    assert b"SECRET_PNG_AUTHOR" in raw_png and b"iCCP" in raw_png

    _add_attachment(
        db, media_root,
        chat_jid=fakedb.GROUP, message_id="m_alpha_png", rel_path="meta/alpha.png",
        content=raw_png, media_kind="image", mime_type="image/png", original_filename="alpha.png",
    )

    async def go():
        res = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_alpha_png", output="image")
        assert len(res.content) == 2 and res.content[1].type == "image"
        assert res.content[1].mime_type == "image/png"
        out_bytes = base64.b64decode(res.content[1].data)
        for leak in (b"SECRET_PNG_AUTHOR", b"SECRET_PNG_ZTXT_COMMENT", b"SECRET_PNG_ITXT_DESC", b"SECRET_ICC_PROFILE_BYTES", b"iCCP", b"tEXt", b"iTXt", b"zTXt"):
            assert leak not in out_bytes, leak
        with Image.open(io.BytesIO(out_bytes)) as out_img:
            assert out_img.format == "PNG"
            assert "icc_profile" not in out_img.info
            assert not getattr(out_img, "text", {})

    run(go())


def test_note_b_extract_subprocess_killed_and_reaped_on_cancellation(tmp_path, monkeypatch):
    """Note B: cancelling an in-flight extract_document() kills & reaps the worker subprocess cleanly."""
    import os

    p = tmp_path / "slow.txt"
    p.write_text("hello", encoding="utf-8")

    spawned: list[asyncio.subprocess.Process] = []
    real_exec = asyncio.create_subprocess_exec

    async def spy_exec(*_args, **kwargs):
        # Launch a sleeping subprocess so we can deterministically cancel while it is running
        proc = await real_exec(
            __import__("sys").executable, "-c", "import time; time.sleep(30)",
            stdin=kwargs.get("stdin"),
            stdout=kwargs.get("stdout"),
            stderr=kwargs.get("stderr"),
            env=kwargs.get("env"),
        )
        spawned.append(proc)
        return proc

    monkeypatch.setattr(extract.asyncio, "create_subprocess_exec", spy_exec)

    async def go():
        task = asyncio.create_task(
            extract.extract_document(str(p), "text/plain", max_bytes=1024, max_input_bytes=4096, timeout_s=10.0)
        )
        while not spawned:
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(spawned) == 1
        proc = spawned[0]
        assert proc.returncode is not None
        with pytest.raises(ProcessLookupError):
            os.kill(proc.pid, 0)

    run(go())


def test_r2_blocker4_socket_db_path_mismatch_rejected(fake, server, monkeypatch):
    """R2 Blocker 4: socket local_rel_path disagreeing with freshly authorized DB path fails closed."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_sock_mm",
        rel_path="", content=None, media_kind="document", mime_type="text/plain", status="pending",
    )

    def fake_ensure(*_a, **_k):
        approved = media_root / "mm/approved.txt"
        approved.parent.mkdir(parents=True, exist_ok=True)
        approved.write_bytes(b"approved")
        (media_root / "mm/evil.txt").write_bytes(b"EVIL_SPOOFED_PATH")
        c = sqlite3.connect(db)
        c.execute(
            "UPDATE media_attachments SET status='ready', local_rel_path='mm/approved.txt', "
            "actual_bytes=8, actual_sha256=? WHERE message_id='m_sock_mm'",
            (hashlib.sha256(b"approved").hexdigest(),),
        )
        c.commit()
        c.close()
        return {"status": "ready", "local_rel_path": "mm/evil.txt", "index": 0}

    monkeypatch.setattr(tools.mc, "ensure_media", fake_ensure)

    async def go():
        r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_sock_mm", output="document")
        assert len(r.content) == 1
        meta = json.loads(r.content[0].text)
        assert meta["status"] == "integrity_failed" and meta["failure_code"] == "socket_db_mismatch"
        assert "EVIL_SPOOFED_PATH" not in r.content[0].text

    run(go())


def test_r2_blocker5_file_mode_immutable_snapshot_and_digest_verification(fake, server, monkeypatch):
    """R2 Blocker 5: output='file' checks SHA-256 against DB and delivers the exact validated immutable snapshot."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_snap_ok",
        rel_path="snap/a.txt", content=b"hello", media_kind="document", mime_type="text/plain",
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_snap_bad",
        rel_path="snap/b.txt", content=b"hello", media_kind="document", mime_type="text/plain",
    )
    # Tamper disk file for m_snap_bad after DB recorded sha256("hello")
    (media_root / "snap/b.txt").write_bytes(b"world")

    # Simulate TOCTOU replacement on m_snap_ok DURING validate_document -> must STILL deliver validated 'hello'!
    real_val = extract.validate_document

    async def swap_disk_during_validate(*args, **kwargs):
        out = await real_val(*args, **kwargs)
        (media_root / "snap/a.txt").write_bytes(b"world")
        return out

    monkeypatch.setattr(extract, "validate_document", swap_disk_during_validate)

    async def go():
        r_bad = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_snap_bad", output="file")
        assert len(r_bad.content) == 1
        meta_bad = json.loads(r_bad.content[0].text)
        assert meta_bad["status"] == "integrity_failed" and meta_bad["failure_code"] == "digest_mismatch"

        r_ok = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_snap_ok", output="file")
        assert len(r_ok.content) == 2 and r_ok.content[1].type == "resource"
        assert base64.b64decode(r_ok.content[1].resource.blob) == b"hello"

    run(go())


def test_r2_blocker6_docx_macro_rejected_by_content_type_and_relationship_regardless_of_filename(fake, server):
    """R2 Blocker 6: DOCX declaring VBA content type or VBA relationship under innocuous part name is rejected."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"

    # 1) Innocuous filename 'word/innocent.bin' with macroEnabled / vbaProject content type in [Content_Types].xml
    ct_buf = io.BytesIO()
    with zipfile.ZipFile(ct_buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>'
            '<Override PartName="/word/innocent.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
            "</Types>",
        )
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Clean text</w:t></w:r></w:p></w:body></w:document>",
        )
        zf.writestr("word/innocent.bin", b"opaque")

    # 2) Innocuous filename 'word/data.bin' referenced by a VBA relationship type in word/_rels/document.xml.rels
    rel_buf = io.BytesIO()
    with zipfile.ZipFile(rel_buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Clean text</w:t></w:r></w:p></w:body></w:document>",
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="data.bin"/>'
            "</Relationships>",
        )
        zf.writestr("word/data.bin", b"opaque")

    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_ct_vba",
        rel_path="vba/ct.docx", content=ct_buf.getvalue(),
        media_kind="document", mime_type=extract.DOCX_MIME, original_filename="ct.docx",
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_rel_vba",
        rel_path="vba/rel.docx", content=rel_buf.getvalue(),
        media_kind="document", mime_type=extract.DOCX_MIME, original_filename="rel.docx",
    )

    async def go():
        for mid in ("m_docx_ct_vba", "m_docx_rel_vba"):
            for mode in ("document", "file"):
                r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id=mid, output=mode)
                assert len(r.content) == 1, (mid, mode, r.content)
                meta = json.loads(r.content[0].text)
                assert meta["failure_code"] == "docx_macros_forbidden", (mid, mode, meta)

    run(go())


def test_r3_blocker2_and_3_socket_incomplete_identity_and_docx_manifest_enforcement(fake, server, monkeypatch):
    """R3 Blockers 2 & 3: incomplete/malformed socket identity fails closed; missing or duplicate [Content_Types].xml rejected."""
    db = fake.path / "messages.db"
    media_root = fake.path / "media"

    # 1) R3 Blocker 2: incomplete/malformed socket fields on ready response
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_sock_bad_id",
        rel_path="", content=None, media_kind="document", mime_type="text/plain", status="pending",
    )
    good_sha = hashlib.sha256(b"approved").hexdigest()
    approved = media_root / "mm2/approved.txt"
    approved.parent.mkdir(parents=True, exist_ok=True)
    approved.write_bytes(b"approved")

    for bad_resp in (
        {"status": "ready", "attachment_id": 0, "local_rel_path": "mm2/approved.txt", "actual_sha256": good_sha},
        {"status": "ready", "attachment_id": "bad", "local_rel_path": "mm2/approved.txt", "actual_sha256": good_sha},
        {"status": "ready", "attachment_id": True, "local_rel_path": "mm2/approved.txt", "actual_sha256": good_sha},
        {"status": "ready", "attachment_id": 1, "local_rel_path": "", "actual_sha256": good_sha},
        {"status": "ready", "attachment_id": 1, "local_rel_path": "mm2/approved.txt", "actual_sha256": ""},
    ):
        c = sqlite3.connect(db)
        c.execute(
            "UPDATE media_attachments SET status='pending', local_rel_path='', actual_sha256='' "
            "WHERE message_id='m_sock_bad_id'"
        )
        c.commit()
        c.close()

        def _fake_ensure(*_a, _br=bad_resp, **_k):
            cc = sqlite3.connect(db)
            cc.execute(
                "UPDATE media_attachments SET status='ready', local_rel_path='mm2/approved.txt', "
                "actual_bytes=8, actual_sha256=? WHERE message_id='m_sock_bad_id'",
                (good_sha,),
            )
            cc.commit()
            cc.close()
            return dict(_br, index=0)

        monkeypatch.setattr(tools.mc, "ensure_media", _fake_ensure)

        async def _check():
            r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="m_sock_bad_id", output="document")
            assert len(r.content) == 1
            meta = json.loads(r.content[0].text)
            assert meta["status"] == "integrity_failed" and meta["failure_code"] == "socket_db_mismatch", (_br, meta)

        run(_check())

    # 2) R3 Blocker 3: missing [Content_Types].xml AND duplicate [Content_Types].xml (first declaring VBA, second clean)
    no_ct = _make_docx(["Clean text"], include_content_types=False)
    dup_buf = io.BytesIO()
    with zipfile.ZipFile(dup_buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Override PartName="/word/innocent.bin" ContentType="application/vnd.ms-office.vbaProject"/>'
            "</Types>",
        )
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Clean text</w:t></w:r></w:p></w:body></w:document>",
        )

    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_no_ct",
        rel_path="vba/no_ct.docx", content=no_ct,
        media_kind="document", mime_type=extract.DOCX_MIME, original_filename="no_ct.docx",
    )
    _add_attachment(
        db, media_root, chat_jid=fakedb.GROUP, message_id="m_docx_dup_ct",
        rel_path="vba/dup_ct.docx", content=dup_buf.getvalue(),
        media_kind="document", mime_type=extract.DOCX_MIME, original_filename="dup_ct.docx",
    )

    async def go_docx():
        for mid, expected_fc in (("m_docx_no_ct", "invalid_docx"), ("m_docx_dup_ct", "duplicate_docx_entry")):
            for mode in ("document", "file"):
                r = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id=mid, output=mode)
                assert len(r.content) == 1, (mid, mode, r.content)
                meta = json.loads(r.content[0].text)
                assert meta["failure_code"] == expected_fc, (mid, mode, meta)

    run(go_docx())

"""CP1/CP3B core tool & config acceptance tests."""
import ast
import json
import sqlite3
from datetime import datetime
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from tests import fakedb
from tests.conftest import call, run
from wa_remote import app as app_mod
from wa_remote import config as config_mod
from wa_remote import tools

MAIN_PY = Path(tools.WHATSAPP_DIR) / "main.py"
LOCAL_MAIN_PY = Path(tools.WHATSAPP_DIR) / "local_main.py"
ROUTINE_TOOLS = {
    "search_contacts", "list_messages", "list_chats", "get_chat",
    "get_direct_chat_by_contact", "get_contact_chats", "get_last_interaction", "get_message_context",
}
ALL_TOOLS = ROUTINE_TOOLS | {"get_message_revisions", "get_media", "get_archive_status"}
REPLACEMENT_CHAR = chr(0xFFFD)


def py_tool_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text())
    return {n.name for n in tree.body if isinstance(n, ast.FunctionDef)
            and any("tool" in ast.dump(d) for d in n.decorator_list)}


# ---- AC-01 / AC-16 --------------------------------------------------------------------------

def test_ac01_tools_list_matches_expanded_archive(server):
    listed = run(server.list_tools())
    assert {t.name for t in listed} == py_tool_names(LOCAL_MAIN_PY) == ALL_TOOLS
    assert py_tool_names(MAIN_PY) == ROUTINE_TOOLS
    assert len(listed) == 11
    for t in listed:
        a = t.annotations
        assert a.read_only_hint is True and a.destructive_hint is False
        assert a.idempotent_hint is True and a.open_world_hint is False


def test_ac01_param_names_match_contract(server):
    expected = {
        "search_contacts": ["query"],
        "list_messages": [
            "after", "before", "sender_phone_number", "chat_jid", "query", "limit", "page",
            "include_context", "context_before", "context_after",
            "include_dms", "deleted_only", "edited_only", "include_deleted",
        ],
        "list_chats": ["query", "limit", "page", "include_last_message", "sort_by", "include_dms"],
        "get_chat": ["chat_jid", "include_last_message"],
        "get_direct_chat_by_contact": ["sender_phone_number"],
        "get_contact_chats": ["jid", "limit", "page"],
        "get_last_interaction": ["jid"],
        "get_message_context": ["message_id", "before", "after", "chat_jid"],
        "get_message_revisions": ["chat_jid", "message_id", "limit", "page"],
        "get_media": ["chat_jid", "message_id", "revision_id", "index", "output", "wait_seconds", "page"],
        "get_archive_status": [],
    }
    got = {t.name: list(t.input_schema["properties"]) for t in run(server.list_tools())}
    assert got == expected


# ---- AC-02 ----------------------------------------------------------------------------------

def test_ac02_shapes(server):
    async def go():
        lm = await call(server, "list_messages", limit=5)
        assert isinstance(lm, str) and "group message" in lm
        li = await call(server, "get_last_interaction", jid=fakedb.RELEASED_DM)
        assert isinstance(li, str) and "released dm" in li
        chats = await call(server, "list_chats")
        assert isinstance(chats, list) and chats and all(isinstance(c, dict) for c in chats)
        assert {"jid", "name", "last_message_time", "last_message"} <= set(chats[0])
        cc = await call(server, "get_contact_chats", jid=fakedb.RELEASED_DM)
        assert isinstance(cc, list) and cc and isinstance(cc[0], dict)
        sc = await call(server, "search_contacts", query="Rita")
        assert len(sc) == 1 and sc[0]["phone_number"] == "15550001111" and sc[0]["jid"] == fakedb.RELEASED_DM
        chat = await call(server, "get_chat", chat_jid=fakedb.GROUP)
        assert isinstance(chat, dict) and chat["name"] == "Family Group"
        assert isinstance(chat["last_message_time"], str)
        datetime.fromisoformat(chat["last_message_time"])
        assert await call(server, "get_chat", chat_jid="nope@g.us") is None
        d = await call(server, "get_direct_chat_by_contact", sender_phone_number="15550001111")
        assert isinstance(d, dict) and d["jid"] == fakedb.RELEASED_DM
        assert await call(server, "get_direct_chat_by_contact", sender_phone_number="123456") is None
        ctx = await call(server, "get_message_context", message_id="g5", before=2, after=2, chat_jid=fakedb.GROUP)
        assert set(ctx) == {"message", "before", "after"}
        assert ctx["message"]["id"] == "g5" and len(ctx["before"]) == 2 and len(ctx["after"]) == 2
        assert isinstance(ctx["message"]["timestamp"], str)
        datetime.fromisoformat(ctx["message"]["timestamp"])
        revs = await call(server, "get_message_revisions", chat_jid=fakedb.GROUP2, message_id="w_ed")
        assert revs["found"] is True and revs["is_edited"] is True and len(revs["revisions"]) == 2
        st = await call(server, "get_archive_status")
        assert st["schema_version"] == 3 and st["visible_chats_total"] >= 4
        gm = await call(server, "get_media", chat_jid=fakedb.GROUP, message_id="g0", output="metadata")
        assert gm.structured_content is None and json.loads(gm.content[0].text)["failure_code"] == "not_found"
        json.dumps(ctx)
    run(go())


def test_ac02_db_error_gives_generic_error_without_leaks(server, fake, monkeypatch):
    monkeypatch.setattr(tools.wa, "MESSAGES_DB_PATH", str(fake.path / "does-not-exist.db"))

    async def go():
        for name, args in [
            ("list_messages", {}),
            ("get_last_interaction", {"jid": "x"}),
            ("list_chats", {}),
            ("search_contacts", {"query": "a"}),
            ("get_contact_chats", {"jid": "x"}),
            ("get_chat", {"chat_jid": "x"}),
            ("get_direct_chat_by_contact", {"sender_phone_number": "1"}),
            ("get_message_context", {"message_id": "g1"}),
            ("get_message_revisions", {"chat_jid": "x", "message_id": "g1"}),
            ("get_media", {"chat_jid": "x", "message_id": "g1"}),
            ("get_archive_status", {}),
        ]:
            with pytest.raises(ToolError) as ei:
                await server.call_tool(name, args)
            msg = str(ei.value)
            assert "unable to open" not in msg and "does-not-exist" not in msg and "sqlite" not in msg.lower()
            assert str(fake.path) not in msg
    run(go())


# ---- AC-03 / AC-18 (negative: blocklist scope) ----------------------------------------------

FORBIDDEN = [
    "BLOCKEDSECRET", "SECRETCLUB", fakedb.BLOCKED_GROUP,
    "BLOCKEDDMSECRET", "Blocked Boris", "15557776666", fakedb.BLOCKED_DM,
    "BLOCKEDLIDSECRET", "Boris LID", fakedb.BLOCKED_LID,
    "BLOCKEDSENDER",
]


def test_ac03_blocked_chats_and_senders_never_appear(server):
    seen = []

    async def go():
        for args in (
            {}, {"chat_jid": fakedb.BLOCKED_GROUP}, {"chat_jid": fakedb.BLOCKED_DM}, {"chat_jid": fakedb.BLOCKED_LID},
            {"query": "BLOCKEDSECRET"}, {"query": "BLOCKEDDMSECRET"}, {"query": "BLOCKEDSENDER"},
            {"sender_phone_number": "15557776666"}, {"sender_phone_number": fakedb.BLOCKED_LID},
            {"limit": 50, "include_context": False}, {"limit": 50, "context_before": 5, "context_after": 5},
        ):
            seen.append(await call(server, "list_messages", **args))
        seen.append(await call(server, "list_chats", limit=50))
        seen.append(await call(server, "list_chats", query="SECRETCLUB"))
        seen.append(await call(server, "list_chats", query="Boris"))
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_GROUP) is None
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_DM) is None
        assert await call(server, "get_chat", chat_jid=fakedb.BLOCKED_LID) is None
        assert await call(server, "get_direct_chat_by_contact", sender_phone_number="15557776666") is None
        for q in ("SECRETCLUB", "Boris", "15557776666", "777666"):
            assert await call(server, "search_contacts", query=q) == []
        for j in (fakedb.BLOCKED_GROUP, fakedb.BLOCKED_DM, fakedb.BLOCKED_LID, "15557776666"):
            assert await call(server, "get_contact_chats", jid=j) == []
            assert await call(server, "get_last_interaction", jid=j) == ""
        for mid in ("b0", "bdm0", "blid0", "g_blk"):
            with pytest.raises(ToolError):
                await server.call_tool("get_message_context", {"message_id": mid})
        assert (await call(server, "get_message_revisions", chat_jid=fakedb.BLOCKED_DM, message_id="bdm0"))["found"] is False
        # control: unblocked groups, released DM, and unblocked unreleased DM are visible in archive
        all_chats = json.dumps(await call(server, "list_chats", limit=50))
        assert fakedb.RELEASED_DM in all_chats
        assert fakedb.HIDDEN_DM in all_chats
        assert fakedb.GROUP2 in all_chats
    run(go())
    blob = json.dumps(seen)
    for f in FORBIDDEN:
        assert f not in blob, f


def test_ac03_scope_selfcheck(fake, monkeypatch):
    tools.scope_selfcheck()  # real open_archive: views, query_only, allowlists, synthetic check pass

    def plain(**_kw):
        c = sqlite3.connect(":memory:")
        c.execute("PRAGMA query_only = ON")
        return c
    monkeypatch.setattr(tools.ar, "open_archive", plain)
    with pytest.raises(RuntimeError):
        tools.scope_selfcheck()


def test_ac03_scope_selfcheck_missing_blocklist_raises(fake, monkeypatch):
    monkeypatch.setattr(tools.wa, "BLOCKLIST_PATH", str(fake.path / "nope.txt"))
    with pytest.raises(RuntimeError, match="blocklist"):
        tools.scope_selfcheck()


def test_ac03_scope_selfcheck_messages_view_must_use_temp_chats(fake, monkeypatch):
    def bad(**_kw):
        c = sqlite3.connect(":memory:")
        c.execute("PRAGMA user_version = 3")
        c.execute("CREATE TABLE chats (jid TEXT PRIMARY KEY, name TEXT, last_message_time TIMESTAMP)")
        c.execute("CREATE TABLE messages (id TEXT, chat_jid TEXT, sender TEXT, content TEXT, timestamp TIMESTAMP, is_from_me BOOLEAN, media_type TEXT, filename TEXT)")
        c.execute("CREATE TEMP VIEW chats AS SELECT jid, name, last_message_time FROM main.chats")
        c.execute("CREATE TEMP VIEW messages AS SELECT id, chat_jid, sender, content, timestamp, is_from_me, media_type, filename FROM main.messages")
        c.execute("PRAGMA query_only = ON")
        return c
    monkeypatch.setattr(tools.ar, "open_archive", bad)
    with pytest.raises(RuntimeError, match="temp.chats"):
        tools.scope_selfcheck()


# ---- AC-04 (negative: argument caps) ---------------------------------------------------------

def test_ac04_limit_clamped_to_50(fake, make_server):
    fake(n_group_msgs=80)
    server = make_server()

    async def go():
        out = await call(server, "list_messages", limit=500, include_context=False)
        assert len([l for l in out.splitlines() if l.startswith("[")]) == 50
        out = await call(server, "list_messages", limit=-5, include_context=False)
        assert len([l for l in out.splitlines() if l.startswith("[")]) == 1
    run(go())


def test_ac04_context_clamped_to_5(fake, make_server):
    fake(n_group_msgs=80)
    server = make_server()

    async def go():
        out = await call(server, "list_messages", query="message 40 needle", limit=1,
                         context_before=99, context_after=99)
        assert len([l for l in out.splitlines() if l.startswith("[")]) == 11  # 5 + 1 + 5
        ctx = await call(server, "get_message_context", message_id="g40", before=99, after=99)
        assert len(ctx["before"]) == 20 and len(ctx["after"]) == 20
    run(go())


def test_ac04_clamps_reach_archive_reader(server, monkeypatch):
    seen = {}

    def spy(**kw):
        seen.update(kw)
        return ""
    monkeypatch.setattr(tools.ar, "list_messages", spy)
    run(call(server, "list_messages", limit=500, page=99999, context_before=99, context_after=99))
    assert (seen["limit"], seen["page"], seen["context_before"], seen["context_after"]) == (50, 200, 5, 5)


def test_ac04_rejections(server):
    async def rej(name, **args):
        with pytest.raises(ToolError):
            await server.call_tool(name, args)

    async def go():
        await rej("list_messages", query="a" * 1000)
        await rej("list_chats", query="a" * 1000)
        await rej("search_contacts", query="a" * 1000)
        await rej("search_contacts", query="")
        await rej("list_messages", after="not-a-date")
        await rej("list_messages", before="2025-13-45")
        await rej("list_messages", chat_jid="j" * 129)
        await rej("list_messages", sender_phone_number="55%")
        await rej("list_messages", sender_phone_number="55_5")
        await rej("get_direct_chat_by_contact", sender_phone_number="%")
        await rej("get_direct_chat_by_contact", sender_phone_number="1_2")
        await rej("get_direct_chat_by_contact", sender_phone_number="1" * 33)
        await rej("get_direct_chat_by_contact", sender_phone_number="")
        await rej("list_chats", sort_by="jid; drop table chats")
        await rej("get_chat", chat_jid="j" * 129)
        await rej("get_contact_chats", jid="j" * 129)
        await rej("get_last_interaction", jid="")
        await rej("get_message_context", message_id="m" * 129)
        await rej("get_message_revisions", chat_jid="", message_id="m1")
        await rej("get_media", chat_jid=fakedb.GROUP, message_id="g0", output="path")
        await rej("get_media", chat_jid=fakedb.GROUP, message_id="g0", index=32)
        await rej("get_media", chat_jid=fakedb.GROUP, message_id="g0", wait_seconds=6)
        await rej("get_media", chat_jid=fakedb.GROUP, message_id="g0", page=64)
        await rej("get_media", chat_jid=fakedb.GROUP, message_id="g0", unknown_extra=1)
        # valid ones still pass
        await call(server, "list_messages", after="2025-01-01T00:00:00", before="2030-01-01")
        await call(server, "get_direct_chat_by_contact", sender_phone_number="+15550001111")
    run(go())


# ---- AC-05 (byte and content caps) -----------------------------------------------------------

def test_ac05_string_cut_by_bytes_utf8(fake, make_server):
    fake(long_content="é" * 3000)
    for cap in (2000, 2002, 2004):  # effective budget is cap // 2
        server = make_server(result_max_bytes=cap)
        out = run(call(server, "list_messages", limit=50, include_context=False))
        raw = out.encode("utf-8")
        assert len(raw) <= cap // 2
        assert out.endswith("[truncated]")
        assert REPLACEMENT_CHAR not in out
        raw.decode("utf-8")  # strict decode must succeed


def test_ac05_cap_str_unit():
    assert tools.cap_str("short", 100) == "short"
    s = "é" * 100  # 200 bytes
    for cap in range(20, 60):
        r = tools.cap_str(s, cap)
        assert len(r.encode()) <= cap and r.endswith("[truncated]")
        r.encode("utf-8").decode("utf-8")


def test_ac05_last_interaction_cap(fake, make_server):
    fake(long_content="x" * 5000)
    server = make_server(result_max_bytes=800)
    out = run(call(server, "get_last_interaction", jid=fakedb.GROUP))
    assert len(out.encode()) <= 400 and out.endswith("[truncated]")


def test_ac05_structured_drops_items_and_flags(server, make_server):
    full = run(call(server, "list_chats", limit=50))
    assert not any(c.get("truncated") for c in full)
    small = make_server(result_max_bytes=800)  # effective 400
    out = run(call(small, "list_chats", limit=50))
    assert out[-1] == {"truncated": True}
    assert len(out) < len(full) + 1
    assert len(json.dumps(out, ensure_ascii=False).encode()) <= 400


def test_ac05_content_cut(fake, make_server):
    fake(long_content="y" * 5000)
    server = make_server(content_max_chars=50)
    chats = run(call(server, "list_chats"))
    fam = next(c for c in chats if c["jid"] == fakedb.GROUP)
    assert len(fam["last_message"]) == 50
    ctx = run(call(server, "get_message_context", message_id="g28", after=5))
    assert all(len(m["content"]) <= 50 for m in [ctx["message"], *ctx["before"], *ctx["after"]])
    assert any(len(m["content"]) == 50 for m in ctx["after"])


def test_ac05_single_object_capped(fake, make_server):
    fake(long_content="w" * 5000)
    small = make_server(result_max_bytes=400, content_max_chars=1000)  # effective 200
    chat = run(call(small, "get_chat", chat_jid=fakedb.GROUP))
    assert chat["truncated"] is True
    assert len(json.dumps(chat, ensure_ascii=False).encode("utf-8")) <= 200


def test_ac05_context_dict_truncation(server, make_server):
    small = make_server(result_max_bytes=1600)  # effective 800
    ctx = run(call(small, "get_message_context", message_id="g15", before=20, after=20))
    assert ctx["truncated"] is True
    assert ctx["message"]["id"] == "g15"
    assert len(json.dumps(ctx, ensure_ascii=False).encode()) <= 800


def test_ac05_context_single_message_over_cap_sets_truncated():
    d = {"message": {"content": "z" * 500}, "before": [], "after": []}
    out = tools.cap_context(d, 100)
    assert out["truncated"] is True
    assert len(json.dumps(out, ensure_ascii=False).encode()) <= 100
    d = {"message": {"content": "z"}, "before": [], "after": []}
    assert "truncated" not in tools.cap_context(d, 1000)


# ---- config and app (CP1/CP3B support) -------------------------------------------------------

def test_cfg_defaults_and_derived():
    c = config_mod.from_dict({"public_host": "mac.tail1234.ts.net"})
    assert c.issuer_url == "https://mac.tail1234.ts.net" and c.resource_url == "https://mac.tail1234.ts.net/mcp"
    assert c.allowed_hosts == ("mac.tail1234.ts.net", "mac.tail1234.ts.net:443")
    assert c.allowed_origins == ("https://mac.tail1234.ts.net", "https://claude.ai", "https://chatgpt.com")
    assert c.allowed_redirect_uris == (
        "https://claude.ai/api/mcp/auth_callback",
        "https://chatgpt.com/connector_platform_oauth_redirect",
    )
    assert c.openai_ip_file == "openai-connectors.json"
    assert c.media_raw_max_bytes == 524288 and c.media_result_max_bytes == 786432
    assert c.document_text_max_bytes == 16384 and c.media_input_max_bytes == 8388608 and c.media_concurrency == 2
    assert c.port == 8765 and c.access_ttl_s == 900 and c.result_max_bytes == 100000


@pytest.mark.parametrize("bad", [
    {"public_host": "https://x.ts.net"}, {"public_host": "x.ts.net:443"}, {"port": 0}, {"port": "80"},
    {"ip_mode": "maybe"}, {"ip_allowlist": ["not-a-cidr"]}, {"nonsense_key": 1},
    {"allowed_redirect_uris": ["http://claude.ai/cb"]}, {"max_clients": 0},
    {"ip_allowlist": ["0.0.0.0/0"]}, {"ip_allowlist": ["::/0"]}, {"ip_allowlist": ["0.0.0.0/7"]},
    {"result_max_bytes": 255},
    {"allowed_origins": ["http://localhost.evil.com"]}, {"allowed_origins": ["http://127.0.0.1.evil.com"]},
    {"allowed_redirect_uris": ["https:///cb"]}, {"allowed_redirect_uris": ["https://"]},
    {"access_ttl_s": 700000}, {"code_ttl_s": 901},
    {"openai_ip_file": "../evil.json"}, {"openai_ip_file": "/etc/passwd"}, {"openai_ip_file": "a/b.json"},
    {"media_raw_max_bytes": 0}, {"media_result_max_bytes": 524288},
    {"media_input_max_bytes": 1000}, {"document_text_max_bytes": 0}, {"media_concurrency": 0},
])
def test_cfg_rejects_bad(bad):
    with pytest.raises(config_mod.ConfigError):
        config_mod.from_dict(bad)


def test_cfg_toml_and_env(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text('public_host = "a.b.ts.net"\nport = 9000\n')
    c = config_mod.load(p, env={})
    assert c.port == 9000 and c.public_host == "a.b.ts.net"
    c = config_mod.load(p, env={"WA_PORT": "9100", "WA_IP_ALLOWLIST": '["10.0.0.0/8"]', "WA_REQUIRE_RESOURCE": "false"})
    assert c.port == 9100 and c.ip_allowlist == ("10.0.0.0/8",) and c.require_resource is False
    c2 = config_mod.load(p, env={"WA_OPENAI_IP_FILE": ""})
    assert c2.openai_ip_file is None
    with pytest.raises(config_mod.ConfigError):
        config_mod.load(p, env={"WA_REQUIRE_RESOURCE": "maybe"})
    with pytest.raises(config_mod.ConfigError):
        config_mod.load(tmp_path / "missing.toml", env={})
    with pytest.raises(config_mod.ConfigError):
        config_mod.load(None, env={"WA_REMOTE_CONFIG": str(tmp_path / "missing.toml")})
    assert config_mod.from_dict({"ip_allowlist": ["10.0.0.0/8"], "result_max_bytes": 256})
    assert config_mod.from_dict({"allowed_origins": ["http://localhost:3000", "https://claude.ai"]})


def test_app_refuses_without_dev_flag_or_with_public_host():
    with pytest.raises(SystemExit):
        app_mod.build_app(config_mod.from_dict({}), env={})
    with pytest.raises(SystemExit):
        app_mod.build_app(config_mod.from_dict({"public_host": "a.b.ts.net"}), env={"WA_DEV_NOAUTH": "1"})
    with pytest.raises(SystemExit):
        app_mod.main(host="0.0.0.0")


def test_app_serves_tools_list_over_http(fake):
    import httpx

    app = app_mod.build_app(config_mod.from_dict({"openai_ip_file": None}), env={"WA_DEV_NOAUTH": "1"})
    hdrs = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    async def go():
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765") as c:
                init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
                r = await c.post("/mcp", json=init, headers=hdrs)
                assert r.status_code == 200, r.text
                r = await c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=hdrs)
                names = {t["name"] for t in r.json()["result"]["tools"]}
                assert names == ALL_TOOLS
                r = await c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                                 headers={**hdrs, "Host": "evil.example"})
                assert r.status_code == 421
    run(go())

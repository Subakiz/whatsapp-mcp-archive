"""CP4 end-to-end: guard + SDK + provider + consent + tools through one ASGI stack (app.build_full_app, the same
function main() serves), driven by a scripted OAuth client over httpx.ASGITransport. Test ids are AC ids.

Nothing here touches the real Keychain, tailscale, launchctl, messages.db or state dir (AC-62): the TOTP secret is
injected, the data is the fake DB from the "fake" fixture, state lives in tmp_path.
"""
import hashlib
import http.client
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from tests import fakedb
from tests.conftest import run
from tests.cp2_helpers import BASE, HOST, MCP_HDRS, REDIRECT, RESOURCE, SECRET, H
from wa_remote import admin, consent, guard, tools
from wa_remote import app as app_mod
from wa_remote import config as config_mod
from wa_remote.store import Store

ANTHROPIC_IP = "160.79.104.10"
OUTSIDE_IP = "8.8.8.8"
SERVER_DIR = Path(__file__).resolve().parents[2] / "whatsapp-mcp-server"
DEFAULT_STATE = Path(os.path.expanduser(config_mod.DEFAULT_STATE_DIR))
TOOLS = {
    "search_contacts", "list_messages", "list_chats", "get_chat", "get_direct_chat_by_contact",
    "get_contact_chats", "get_last_interaction", "get_message_context",
    "get_message_revisions", "get_media", "get_archive_status",
}
LEAKS = ["BLOCKEDSECRET", "SECRETCLUB", "BLOCKEDDMSECRET", "BLOCKEDLIDSECRET", "BLOCKEDSENDER"]
INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}


# ---- AC-62: nothing outside tmp_path is touched ------------------------------------------------

def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and ".venv" not in p.parts and "__pycache__" not in p.parts:
            h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes())
    return h.hexdigest()


@pytest.fixture(autouse=True, scope="module")
def _stdio_server_untouched():  # AC-62
    before, state_before = _tree_hash(SERVER_DIR), DEFAULT_STATE.exists()
    yield
    assert _tree_hash(SERVER_DIR) == before, "whatsapp-mcp-server/ was modified"
    assert DEFAULT_STATE.exists() == state_before, "the real state dir was created or removed"


@pytest.fixture(autouse=True)
def _no_system_tools(monkeypatch):  # AC-62: any attempt to run these binaries fails the test
    real = subprocess.run

    def guarded(argv, *a, **k):
        exe = os.path.basename(str(argv[0] if isinstance(argv, (list, tuple)) else argv))
        assert exe not in {"security", "tailscale", "launchctl", "cloudflared"}, f"tests must not run {exe}"
        return real(argv, *a, **k)
    monkeypatch.setattr(subprocess, "run", guarded)


class E(H):
    """H with the guard outermost and an X-Forwarded-For (default: inside Anthropic's range) on every request."""

    def __init__(self, tmp_path, ip=ANTHROPIC_IP, **cfg_over):
        super().__init__(tmp_path, full=True, ip=ip, **cfg_over)
        assert str(self.cfg.state_path).startswith(str(tmp_path))  # AC-62
        assert tools.wa.MESSAGES_DB_PATH.startswith(str(tmp_path))  # fake DB only (needs the fake fixture)

    def set_ip(self, ip):
        if ip is None:
            self.http.headers.pop("X-Forwarded-For", None)
        else:
            self.http.headers["X-Forwarded-For"] = ip

    def auth(self, access):
        return {**MCP_HDRS, "Authorization": f"Bearer {access}"} if access else dict(MCP_HDRS)

    async def rpc(self, access, method, params=None, id_=2):
        body = {"jsonrpc": "2.0", "id": id_, "method": method}
        if params is not None:
            body["params"] = params
        return await self.http.post("/mcp", json=body, headers=self.auth(access))

    async def tool(self, access, name, **args):
        r = await self.rpc(access, "tools/call", {"name": name, "arguments": args})
        assert r.status_code == 200, (name, r.status_code, r.text)
        res = r.json()["result"]
        assert not res.get("isError"), (name, res)
        sc = res.get("structuredContent")
        if sc is None:
            return res
        return sc["result"] if isinstance(sc, dict) and set(sc) == {"result"} else sc

    async def static_client(self, **kw):
        out = []
        assert admin.main(["add-client", *[x for k, v in kw.items() for x in (f"--{k.replace('_', '-')}", v)]],
                          cfg=self.cfg, store=self.store, out=out.append) == 0
        text = "\n".join(out)
        return re.search(r"client_id: (\S+)", text).group(1), re.search(r"client_secret: (\S+)", text).group(1)

    def audit_records(self):
        return [json.loads(x) for x in (self.cfg.state_path / "audit.log").read_text().splitlines()]


def err(r):
    return r.json().get("error")


# ---- AC-50: the full scripted flow --------------------------------------------------------------

def test_ac50_static_client_full_flow(tmp_path, fake):  # AC-50
    async def go():
        async with E(tmp_path) as h:
            # 401 discovery -> protected resource metadata -> authorization server metadata
            r = await h.http.post("/mcp", json=INIT, headers=MCP_HDRS)
            assert r.status_code == 401
            prm_url = re.search(r'resource_metadata="([^"]+)"', r.headers["www-authenticate"]).group(1)
            assert prm_url == f"{BASE}/.well-known/oauth-protected-resource/mcp"
            prm = (await h.http.get(urlparse(prm_url).path)).json()
            assert prm["resource"] == RESOURCE and prm["authorization_servers"] == [BASE]
            meta = (await h.http.get("/.well-known/oauth-authorization-server")).json()
            assert meta["issuer"] == BASE == prm["authorization_servers"][0]
            assert meta["authorization_response_iss_parameter_supported"] is True
            assert meta["authorization_endpoint"] == f"{BASE}/authorize" and meta["token_endpoint"] == f"{BASE}/token"
            assert meta["code_challenge_methods_supported"] == ["S256"]
            # static client (admin add-client), authorize, consent page, TOTP approve
            cid, sec = await h.static_client(name="claude.ai")
            s = await h.start(cid, state="xyz")
            assert s["resp"].status_code == 302 and s["req"]
            page = await h.page(s["req"])
            assert page.status_code == 200 and "claude.ai" in page.text and "static" in page.text
            assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
            r = await h.post_consent(s["req"], h.csrf_of(page.text), h.code())
            assert r.status_code == 303
            q = parse_qs(urlparse(r.headers["location"]).query)
            assert r.headers["location"].startswith(REDIRECT) and q["state"] == ["xyz"] and q["iss"] == [BASE]
            # code -> tokens with PKCE
            r = await h.token(cid, sec, q["code"][0], s["verifier"])
            assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
            tok = r.json()
            assert tok["expires_in"] == 900 and tok["token_type"].lower() == "bearer" and tok["refresh_token"]
            access = tok["access_token"]
            # initialize, tools/list, every tool
            assert (await h.rpc(access, "initialize", INIT["params"], 1)).status_code == 200
            tl = (await h.rpc(access, "tools/list")).json()["result"]["tools"]
            assert {t["name"] for t in tl} == TOOLS and all(t["annotations"]["readOnlyHint"] for t in tl)
            res = {
                "search_contacts": await h.tool(access, "search_contacts", query="Rita"),
                "list_messages": await h.tool(access, "list_messages", query="needle", limit=3),
                "list_chats": await h.tool(access, "list_chats", limit=10),
                "get_chat": await h.tool(access, "get_chat", chat_jid=fakedb.GROUP),
                "get_direct_chat_by_contact": await h.tool(access, "get_direct_chat_by_contact",
                                                           sender_phone_number="15550001111"),
                "get_contact_chats": await h.tool(access, "get_contact_chats", jid=fakedb.RELEASED_DM),
                "get_last_interaction": await h.tool(access, "get_last_interaction", jid=fakedb.RELEASED_DM),
                "get_message_context": await h.tool(access, "get_message_context", message_id="g5", before=1, after=1),
                "get_message_revisions": await h.tool(access, "get_message_revisions", chat_jid=fakedb.GROUP2, message_id="w_ed"),
                "get_media": await h.tool(access, "get_media", chat_jid=fakedb.GROUP, message_id="g0", output="metadata"),
                "get_archive_status": await h.tool(access, "get_archive_status"),
            }
            assert isinstance(res["list_messages"], str) and "needle" in res["list_messages"]
            assert isinstance(res["list_chats"], list) and res["list_chats"]
            assert isinstance(res["search_contacts"], list) and isinstance(res["get_contact_chats"], list)
            assert res["get_chat"]["jid"] == fakedb.GROUP and isinstance(res["get_last_interaction"], str)
            assert set(res["get_message_context"]) >= {"message", "before", "after"}
            blob = json.dumps(res)
            assert not [x for x in LEAKS if x in blob]  # the data scope holds through the whole stack
            # audit: every tool call recorded with the Anthropic-range IP and no content
            recs = h.audit_records()
            calls = [r for r in recs if r["event"] == "tool_call"]
            assert {r["tool"] for r in calls} == TOOLS and all(r["ip"] == ANTHROPIC_IP for r in calls)
            text = (h.cfg.state_path / "audit.log").read_text()
            for secret in ["needle", "Family Group", "Released Rita", "15550001111", access, tok["refresh_token"], sec, "wat_", "wrt_"]:
                assert secret not in text, secret
            # refresh: new pair, previous access token dead
            r = await h.refresh(cid, sec, tok["refresh_token"])
            assert r.status_code == 200
            tok2 = r.json()
            assert tok2["refresh_token"] != tok["refresh_token"]
            assert (await h.rpc(access, "tools/list")).status_code == 401
            assert (await h.rpc(tok2["access_token"], "tools/list")).status_code == 200
            # revoke -> 401 and the refresh token is dead too
            hdr, form = h.creds(cid, sec)
            r = await h.http.post("/revoke", data={**form, "token": tok2["refresh_token"]}, headers=hdr)
            assert r.status_code == 200
            assert (await h.rpc(tok2["access_token"], "tools/list")).status_code == 401
            assert err(await h.refresh(cid, sec, tok2["refresh_token"])) == "invalid_grant"
    run(go())


def test_ac50_basic_auth_client_variant(tmp_path, fake):  # AC-50
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client(auth_method="client_secret_basic")
            t = await h.flow(cid, sec, method="client_secret_basic")
            assert (await h.rpc(t["access_token"], "tools/list")).status_code == 200
            r = await h.refresh(cid, sec, t["refresh_token"], method="client_secret_basic")
            assert r.status_code == 200
    run(go())


def test_ac50_batch_requests_rejected_on_mcp(tmp_path, fake):  # AC-50 (N): SDK 2.x refuses JSON-RPC batches
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            t = await h.flow(cid, sec)
            batch = [{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
            r = await h.http.post("/mcp", json=batch, headers=h.auth(t["access_token"]))
            assert r.status_code == 400, (r.status_code, r.text)  # validation error (-32602), nothing executed
            assert "error" in r.json() and "result" not in r.json()
            single = await h.rpc(t["access_token"], "tools/list")  # control: the same call alone works
            assert single.status_code == 200
    run(go())


# ---- AC-51: DCR fallback -------------------------------------------------------------------------

def test_ac51_dcr_variant_succeeds_once_then_closes(tmp_path, fake):  # AC-51
    async def go():
        async with E(tmp_path) as h:
            assert (await h.register()).status_code == 400  # closed by default
            h.open_dcr(10)
            r = await h.register()
            assert r.status_code == 201
            d = r.json()
            s = await h.start(d["client_id"])
            page = await h.page(s["req"])
            assert "dynamic registration" in page.text and "registered" in page.text
            r = await h.post_consent(s["req"], h.csrf_of(page.text), h.code())
            assert r.status_code == 303
            code = parse_qs(urlparse(r.headers["location"]).query)["code"][0]
            r = await h.token(d["client_id"], d["client_secret"], code, s["verifier"])
            assert r.status_code == 200
            assert (await h.rpc(r.json()["access_token"], "tools/list")).status_code == 200
            assert (await h.register()).status_code == 400  # closed by the first consent
            assert [x["event"] for x in h.audit_records() if x["event"] in ("dcr_opened", "dcr_closed")] == [
                "dcr_opened", "dcr_closed"]
            h.open_dcr(10)  # a registered DCR client with a bad redirect is still refused
            assert (await h.register(redirect_uris=["https://evil.example/cb"])).status_code == 400
    run(go())


# ---- AC-52..AC-60: negatives through the whole stack ---------------------------------------------

def test_ac52_bad_pkce_burns_code(tmp_path, fake):  # AC-52 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            code, _, s = await h.approve(cid)
            r = await h.token(cid, sec, code, "x" * 60)
            assert r.status_code == 400 and err(r) == "invalid_grant"
            r = await h.token(cid, sec, code, s["verifier"])  # right verifier, but the code is burned
            assert r.status_code == 400 and err(r) == "invalid_grant"
            assert "access_token" not in r.text
    run(go())


def test_ac53_wrong_redirect(tmp_path, fake):  # AC-53 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            s = await h.start(cid, redirect="https://evil.example/cb")
            assert s["resp"].status_code == 400 and "location" not in s["resp"].headers  # never redirected
            s = await h.start(cid, redirect=REDIRECT + "/other")
            assert s["resp"].status_code == 400 and "location" not in s["resp"].headers
            code, _, s = await h.approve(cid)
            r = await h.token(cid, sec, code, s["verifier"], redirect=REDIRECT + "/other")
            assert r.status_code == 400 and err(r) == "invalid_request"
            h.open_dcr(10)
            assert (await h.register(redirect_uris=["https://evil.example/cb"])).status_code == 400
            assert (await h.register(redirect_uris=[REDIRECT, "https://evil.example/cb"])).status_code == 400
    run(go())


def test_ac54_replayed_code_revokes_first_tokens(tmp_path, fake):  # AC-54 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            code, _, s = await h.approve(cid)
            first = (await h.token(cid, sec, code, s["verifier"])).json()
            assert (await h.rpc(first["access_token"], "tools/list")).status_code == 200
            r = await h.token(cid, sec, code, s["verifier"])
            assert r.status_code == 400 and err(r) == "invalid_grant"
            assert (await h.rpc(first["access_token"], "tools/list")).status_code == 401
            assert err(await h.refresh(cid, sec, first["refresh_token"])) == "invalid_grant"
    run(go())


def test_ac55_replayed_refresh_revokes_family(tmp_path, fake):  # AC-55 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            t = await h.flow(cid, sec)
            t2 = (await h.refresh(cid, sec, t["refresh_token"])).json()
            h.clock.advance(h.cfg.refresh_grace_s + 1)  # outside the grace window: the old token is a stolen copy
            r = await h.refresh(cid, sec, t["refresh_token"])
            assert r.status_code == 400 and err(r) == "invalid_grant"
            assert (await h.rpc(t2["access_token"], "tools/list")).status_code == 401
            assert err(await h.refresh(cid, sec, t2["refresh_token"])) == "invalid_grant"
    run(go())


def test_ac56_wrong_or_missing_resource(tmp_path, fake):  # AC-56 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            for res in ("https://evil.example/mcp", BASE, BASE + "/other", None):
                s = await h.start(cid, resource=res, state="s9")
                assert s["resp"].status_code == 302 and s["req"] is None, res
                q = parse_qs(urlparse(s["loc"]).query)
                assert q["error"] == ["invalid_target"] and q["state"] == ["s9"] and "code" not in q
            t = await h.flow(cid, sec)  # control, then alter the token's stored resource
            h.store.run("UPDATE tokens SET resource='https://evil.example/mcp'")
            assert (await h.rpc(t["access_token"], "tools/list")).status_code == 401
    run(go())


def test_ac57_bad_host_everywhere(tmp_path, fake):  # AC-57 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            t = await h.flow(cid, sec)
            bad = {"Host": "evil.example"}
            for method, path in [("POST", "/mcp"), ("POST", "/token"), ("POST", "/register"), ("POST", "/revoke"),
                                 ("GET", "/authorize"), ("GET", "/consent"), ("POST", "/consent"),
                                 ("GET", "/.well-known/oauth-authorization-server"),
                                 ("GET", "/.well-known/oauth-protected-resource/mcp")]:
                r = await h.http.request(method, path, headers={**h.auth(t["access_token"]), **bad})
                assert r.status_code == 421, (method, path, r.status_code)
            assert (await h.rpc(t["access_token"], "tools/list")).status_code == 200  # control
            assert [r["event"] for r in h.audit_records()].count("host_denied") == 9
    run(go())


def test_ac58_non_allowlisted_ip(tmp_path, fake):  # AC-58 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            t = await h.flow(cid, sec)
            h.open_dcr(10)
            for ip in (OUTSIDE_IP, None, f"{ANTHROPIC_IP}, {OUTSIDE_IP}", "::ffff:" + ANTHROPIC_IP, "2001:db8::1"):
                h.set_ip(ip)
                tag = ip or "no header"
                assert (await h.rpc(t["access_token"], "tools/list")).status_code == 403, tag  # valid token, wrong IP
                hdr, form = h.creds(cid, sec)
                assert (await h.http.post("/token", data={**form, "grant_type": "refresh_token",
                                                          "refresh_token": t["refresh_token"]}, headers=hdr)).status_code == 403
                assert (await h.register()).status_code == 403
                assert (await h.http.post("/revoke", data={**form, "token": t["refresh_token"]}, headers=hdr)).status_code == 403
                assert (await h.http.get("/.well-known/oauth-authorization-server")).status_code == 403
                assert (await h.http.get("/.well-known/oauth-protected-resource/mcp")).status_code == 403
            h.set_ip(OUTSIDE_IP)  # the owner's browser steps are not IP gated (AC-33)
            s = await h.start(cid)
            assert s["resp"].status_code == 302 and s["req"]
            assert (await h.page(s["req"])).status_code == 200
            h.set_ip(ANTHROPIC_IP)  # nothing was consumed or revoked by the blocked attempts
            assert (await h.rpc(t["access_token"], "tools/list")).status_code == 200
            assert h.store.client_count() == 1
            assert [r["event"] for r in h.audit_records()].count("ip_denied") == 30
    run(go())


def test_ac59_expired_access_token(tmp_path, fake):  # AC-59 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, sec = await h.static_client()
            t = await h.flow(cid, sec)
            assert (await h.rpc(t["access_token"], "tools/list")).status_code == 200
            h.clock.advance(h.cfg.access_ttl_s + 1)
            r = await h.rpc(t["access_token"], "tools/list")
            assert r.status_code == 401 and "resource_metadata=" in r.headers["www-authenticate"]
            r = await h.refresh(cid, sec, t["refresh_token"])  # the refresh token still works: a new access token
            assert r.status_code == 200
            assert (await h.rpc(r.json()["access_token"], "tools/list")).status_code == 200
    run(go())


def test_ac60_totp_brute_force_through_full_stack(tmp_path, fake):  # AC-60 (N)
    async def go():
        async with E(tmp_path) as h:
            h.clock.to_day_offset(3600)
            cid, sec = await h.static_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            for i in range(5):
                r = await h.post_consent(s["req"], csrf, h.bad_code())
                assert r.status_code == 200 and "location" not in r.headers
                assert ("Invalid code" in r.text) == (i < 4) and ("locked" in r.text.lower()) == (i == 4)  # 5th fail locks
                csrf = h.csrf_of(r.text) if "name=csrf" in r.text else csrf
            r = await h.post_consent(s["req"], csrf, h.code())  # correct code, but locked
            assert r.status_code == 200 and "locked" in r.text.lower() and "location" not in r.headers
            assert h.store.one("select count(*) n from codes")["n"] == 0
            h.clock.advance(h.cfg.lock_s + 1)  # lock expires (the old pending request has expired too: start again)
            assert (await h.page(s["req"])).status_code == 400
            s = await h.start(cid)
            page = await h.page(s["req"])
            r = await h.post_consent(s["req"], h.csrf_of(page.text), h.code())
            assert r.status_code == 303 and "code=" in r.headers["location"]
            assert [x["event"] for x in h.audit_records()].count("totp_fail") == 5
    run(go())


def test_ac60_consent_post_rate_limit_caps_guesses(tmp_path, fake):  # AC-60 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, _ = await h.static_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            codes = []
            for _ in range(h.cfg.consent_post_per_ip_per_min + 2):
                r = await h.post_consent(s["req"], csrf, h.bad_code())
                codes.append(r.status_code)
                if "name=csrf" in r.text:
                    csrf = h.csrf_of(r.text)
            assert codes[:10] == [200] * 10 and codes[10:] == [429, 429]
            assert int(r.headers["retry-after"]) >= 1
            assert h.store.one("select day_fails d from totp_state")["d"] == 5  # locked attempts are not extra guesses
    run(go())


def test_ac60_csrf_and_origin_through_full_stack(tmp_path, fake):  # AC-60 (N)
    async def go():
        async with E(tmp_path) as h:
            cid, _ = await h.static_client()
            s = await h.start(cid)
            csrf = h.csrf_of((await h.page(s["req"])).text)
            for hdr in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
                assert (await h.post_consent(s["req"], csrf, h.code(), headers=hdr)).status_code == 403
            assert (await h.post_consent(s["req"], "wrong", h.code())).status_code == 403
            assert h.store.one("select count(*) n from codes")["n"] == 0
    run(go())


def test_ac36_odd_paths_through_full_stack(tmp_path, fake):  # AC-36 (N)
    async def go():
        async with E(tmp_path) as h:
            for path in ("/MCP", "/mcp/", "/mcp%2f", "/mcp%2F", "/Token", "/", "/admin", "/.well-known/other"):
                assert (await h.http.get(path)).status_code == 404, path
            assert (await h.http.options("/mcp")).status_code == 404
            assert (await h.http.put("/mcp")).status_code == 404
    run(go())


# ---- main() / build path includes the guard -------------------------------------------------------

def test_build_full_app_wraps_guard_outermost(tmp_path, fake):  # AC-50 wiring
    cfg = config_mod.from_dict({"public_host": HOST, "state_dir": str(tmp_path / "state"), "openai_ip_file": None})
    app = app_mod.build_full_app(cfg, env={}, store=Store(cfg.state_path / "auth.db"), totp_secret=SECRET)
    assert isinstance(app, guard.Guard)
    # the SDK app inside is what the guard protects; hitting it through the guard enforces the guard's rules
    async def go():
        import httpx
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 1)), base_url=BASE) as c:
            assert (await c.get("/.well-known/oauth-authorization-server")).status_code == 403  # no X-Forwarded-For
    run(go())


def test_dev_noauth_mode_is_not_guarded(tmp_path, fake):
    cfg = config_mod.from_dict({})
    app = app_mod.build_full_app(cfg, env={"WA_DEV_NOAUTH": "1"})
    assert not isinstance(app, guard.Guard)
    with pytest.raises(SystemExit, match="public_host"):  # no dev flag and no public_host: refused
        app_mod.build_full_app(cfg, env={})


def _main_env(tmp_path, monkeypatch, **extra):
    state = tmp_path / "state"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    ip_file = state / "openai-connectors.json"
    ip_file.write_text('{"prefixes": [{"ipv4Prefix": "23.98.142.176/28"}]}\n')
    ip_file.chmod(0o600)
    conf = tmp_path / "config.toml"
    conf.write_text(f'public_host = "{HOST}"\nstate_dir = "{state}"\nport = 18765\n')
    monkeypatch.setenv("WA_REMOTE_CONFIG", str(conf))
    for k in ("WA_DEV_NOAUTH", "WA_PUBLIC_HOST", "WA_STATE_DIR"):
        monkeypatch.delenv(k, raising=False)
    got = {}
    import uvicorn
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: got.update(app=app, **kw))
    reads = []
    monkeypatch.setattr(consent, "load_totp_secret", lambda svc: reads.append(svc) or SECRET)
    return state, got, reads


def test_main_wires_logging_checks_prune_guard_and_loopback_bind(tmp_path, fake, monkeypatch):  # AC-50 wiring, AC-40
    state, got, reads = _main_env(tmp_path, monkeypatch)
    pruned = []
    real_prune = Store.prune
    monkeypatch.setattr(Store, "prune", lambda self, ttl: (pruned.append(ttl), real_prune(self, ttl))[1])
    app_mod.main()
    assert isinstance(got["app"], guard.Guard)
    assert got["host"] == "127.0.0.1" and got["port"] == 18765 and got["proxy_headers"] is False
    assert got["server_header"] is False and got["access_log"] is False and got["limit_concurrency"] == 32
    assert pruned == [600]                                   # store pruned at startup
    assert reads == ["whatsapp-mcp-remote-totp"]             # one Keychain read feeds check and consent page
    recs = [json.loads(x) for x in (state / "audit.log").read_text().splitlines()]
    assert recs[0]["event"] == "startup" and "ts" in recs[0]  # setup_logging + startup_checks ran
    assert oct(os.stat(state).st_mode & 0o777) == "0o700"


def test_main_refuses_non_loopback_bind_missing_totp_and_honours_kill_file(tmp_path, fake, monkeypatch):  # AC-40, AC-39
    state, got, reads = _main_env(tmp_path, monkeypatch)
    with pytest.raises(SystemExit, match="refusing to bind"):
        app_mod.main(host="0.0.0.0")
    assert not got
    monkeypatch.setattr(consent, "load_totp_secret", lambda svc: (_ for _ in ()).throw(RuntimeError("no item")))
    with pytest.raises(SystemExit, match="TOTP"):
        app_mod.main()
    assert not got
    (state / "DISABLED").touch()
    monkeypatch.setattr(consent, "load_totp_secret", lambda svc: pytest.fail("must not read the Keychain when disabled"))
    with pytest.raises(SystemExit) as e:
        app_mod.main()
    assert e.value.code == 0 and not got


# ---- AC-61: real socket ----------------------------------------------------------------------------

def test_ac61_real_socket_listens_on_loopback_only(tmp_path, fake):  # AC-61
    import uvicorn
    cfg = config_mod.from_dict({"public_host": HOST, "state_dir": str(tmp_path / "state"), "openai_ip_file": None})
    guard.setup_logging(cfg)
    app = app_mod.build_full_app(cfg, env={}, store=Store(cfg.state_path / "auth.db"), totp_secret=SECRET)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, **app_mod.UVICORN_KW))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.1)
        assert server.started
        socks = [s for srv in server.servers for s in srv.sockets]
        assert socks and all(s.getsockname()[0] == "127.0.0.1" for s in socks)
        port = socks[0].getsockname()[1]
        if shutil.which("lsof"):
            out = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True).stdout
            if "LISTEN" in out:  # lsof may be unable to see sockets in some sandboxes; the getsockname check stands
                assert f"127.0.0.1:{port}" in out and f"*:{port}" not in out and f"[::" not in out, out

        def get(path, headers):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", path, headers=headers)
            r = c.getresponse()
            body = r.read()
            c.close()
            return r.status, body
        p = "/.well-known/oauth-authorization-server"
        status, body = get(p, {"Host": HOST, "X-Forwarded-For": ANTHROPIC_IP})
        assert status == 200 and json.loads(body)["issuer"].rstrip("/") == BASE
        assert get(p, {"Host": HOST})[0] == 403                                       # no forwarded client IP
        assert get(p, {"Host": HOST, "X-Forwarded-For": OUTSIDE_IP})[0] == 403
        assert get(p, {"Host": "evil.example", "X-Forwarded-For": ANTHROPIC_IP})[0] == 421
        assert get("/mcp", {"Host": HOST, "X-Forwarded-For": ANTHROPIC_IP})[0] == 401
    finally:
        server.should_exit = True
        th.join(15)
    assert not th.is_alive()

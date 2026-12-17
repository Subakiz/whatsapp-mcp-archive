"""CP3B ChatGPT & Claude OAuth tests: RFC 9207, Basic auth, resource validation, scope upgrade, atomic max_clients (AC-24, AC-25, AC-26, AC-28)."""
import base64
import json
import threading
from urllib.parse import parse_qs, urlparse

import pytest

from tests import fakedb
from tests.conftest import run
from tests.cp2_helpers import BASE, CHATGPT_REDIRECT, REDIRECT, RESOURCE, H
from wa_remote import admin
from wa_remote.store import SCOPE, ClientLimitError, Provider, h as sha256_hex

ANTHROPIC_IP = "160.79.104.10"
OPENAI_IP = "23.98.142.180"


def _q(resp):
    return parse_qs(urlparse(resp.headers["location"]).query)


def _setup_openai_ip_file(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    f = state / "openai-connectors.json"
    f.write_text(json.dumps({"prefixes": [{"ipv4Prefix": "23.98.142.176/28"}]}))
    f.chmod(0o600)
    return "openai-connectors.json"


# ---- AC-24: Both Claude and ChatGPT full E2E with distinct credentials & cross-provider block

def test_ac24_claude_and_chatgpt_full_flows_and_cross_provider_rejection(tmp_path, fake):
    ip_file = _setup_openai_ip_file(tmp_path)

    async def go():
        async with H(tmp_path, full=True, ip=ANTHROPIC_IP, openai_ip_file=ip_file) as h:
            # Create distinct static clients for Claude (post) and ChatGPT (basic)
            claude_cid, claude_sec = h.new_client(method="client_secret_post", provider="claude")
            gpt_cid, gpt_sec = h.new_client(method="client_secret_basic", provider="chatgpt")

            # Cross-provider redirects MUST fail with 400 (no redirect!)
            bad1 = await h.start(claude_cid, redirect=CHATGPT_REDIRECT)
            assert bad1["resp"].status_code == 400 and "location" not in bad1["resp"].headers
            bad2 = await h.start(gpt_cid, redirect=REDIRECT)
            assert bad2["resp"].status_code == 400 and "location" not in bad2["resp"].headers

            # 1) Claude flow from Anthropic IP
            s_c = await h.start(claude_cid, redirect=REDIRECT, state="c-st")
            page_c = await h.page(s_c["req"])
            assert "Claude" in page_c.text and "whatsapp.archive.read" in page_c.text
            csp_c = page_c.headers["content-security-policy"]
            assert "form-action 'self' https://claude.ai;" in csp_c and "chatgpt.com" not in csp_c
            r_c = await h.post_consent(s_c["req"], h.csrf_of(page_c.text), h.code())
            assert r_c.status_code == 303 and _q(r_c)["iss"] == [BASE] and _q(r_c)["state"] == ["c-st"]
            tok_c = (await h.token(claude_cid, claude_sec, _q(r_c)["code"][0], s_c["verifier"], redirect=REDIRECT)).json()
            assert tok_c["scope"] == SCOPE
            assert (await h.mcp(tok_c["access_token"])).status_code == 200

            # 2) ChatGPT flow from OpenAI IP using client_secret_basic WITHOUT duplicate client_id in body!
            h.http.headers["X-Forwarded-For"] = OPENAI_IP
            s_g = await h.start(gpt_cid, redirect=CHATGPT_REDIRECT, state="g-st")
            page_g = await h.page(s_g["req"])
            assert "ChatGPT" in page_g.text and "private direct messages" in page_g.text
            csp_g = page_g.headers["content-security-policy"]
            assert "form-action 'self' https://chatgpt.com;" in csp_g and "claude.ai" not in csp_g
            r_g = await h.post_consent(s_g["req"], h.csrf_of(page_g.text), h.code())
            assert r_g.status_code == 303 and r_g.headers["location"].startswith(CHATGPT_REDIRECT)
            assert _q(r_g)["iss"] == [BASE] and _q(r_g)["state"] == ["g-st"]

            # Verify Basic auth works with ZERO client_id in form body
            basic_hdr = {"Authorization": "Basic " + base64.b64encode(f"{gpt_cid}:{gpt_sec}".encode()).decode()}
            r_tok = await h.http.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": _q(r_g)["code"][0],
                    "code_verifier": s_g["verifier"],
                    "redirect_uri": CHATGPT_REDIRECT,
                    "resource": RESOURCE,
                },
                headers=basic_hdr,
            )
            assert r_tok.status_code == 200, r_tok.text
            tok_g = r_tok.json()
            assert tok_g["scope"] == SCOPE
            assert (await h.mcp(tok_g["access_token"])).status_code == 200

            # Refresh omitting resource (inherits bound resource) using Basic auth without body client_id
            r_ref = await h.http.post(
                "/token",
                data={"grant_type": "refresh_token", "refresh_token": tok_g["refresh_token"]},
                headers=basic_hdr,
            )
            assert r_ref.status_code == 200, r_ref.text
            tok_g2 = r_ref.json()
            assert (await h.mcp(tok_g2["access_token"])).status_code == 200

            # Revoke using Basic auth without body client_id
            r_rev = await h.http.post(
                "/revoke",
                data={"token": tok_g2["refresh_token"]},
                headers=basic_hdr,
            )
            assert r_rev.status_code == 200
            assert (await h.mcp(tok_g2["access_token"])).status_code == 401
    run(go())


# ---- AC-25: RFC 9207 iss on all redirects, exact issuer equality, /token resource validation

def test_ac25_rfc9207_metadata_and_redirects_and_token_resource(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            meta = (await h.http.get("/.well-known/oauth-authorization-server")).json()
            prm = (await h.http.get("/.well-known/oauth-protected-resource/mcp")).json()
            assert meta["authorization_response_iss_parameter_supported"] is True
            assert meta["issuer"] == BASE
            assert prm["authorization_servers"] == [BASE]
            assert meta["issuer"] == prm["authorization_servers"][0]

            cid, sec = h.new_client(provider="chatgpt", method="client_secret_basic")

            # Authorize error redirects (provider AuthorizeError + SDK validation error) carry exact iss
            s_bad_res = await h.start(cid, redirect=CHATGPT_REDIRECT, resource="https://evil.example/mcp", state="e1")
            assert s_bad_res["resp"].status_code == 302
            assert _q(s_bad_res["resp"])["error"] == ["invalid_target"]
            assert _q(s_bad_res["resp"])["iss"] == [BASE]

            # SDK-generated error (bad response_type) with valid client & redirect_uri carries exact iss
            r_sdk_err = await h.http.get(
                "/authorize",
                params={
                    "client_id": cid, "redirect_uri": CHATGPT_REDIRECT,
                    "response_type": "token", "code_challenge": "abc", "state": "e2",
                },
            )
            assert r_sdk_err.status_code == 302
            assert _q(r_sdk_err)["error"] == ["unsupported_response_type"]
            assert _q(r_sdk_err)["iss"] == [BASE]

            # Invalid client_id or redirect_uri NEVER redirects
            r_bad_client = await h.http.get(
                "/authorize",
                params={"client_id": "nonexistent", "redirect_uri": CHATGPT_REDIRECT, "response_type": "code", "code_challenge": "abc"},
            )
            assert r_bad_client.status_code == 400 and "location" not in r_bad_client.headers

            # Consent deny redirect carries exact iss
            s_deny = await h.start(cid, redirect=CHATGPT_REDIRECT, state="d1")
            csrf_d = h.csrf_of((await h.page(s_deny["req"])).text)
            r_deny = await h.post_consent(s_deny["req"], csrf_d, "", action="deny")
            assert r_deny.status_code == 303
            assert _q(r_deny)["error"] == ["access_denied"] and _q(r_deny)["iss"] == [BASE]

            # /token resource validation: missing, wrong, duplicate rejected BEFORE consuming code!
            code, _, s = await h.approve(cid, redirect=CHATGPT_REDIRECT)
            r_miss = await h.token(cid, sec, code, s["verifier"], redirect=CHATGPT_REDIRECT, method="client_secret_basic", resource=None)
            assert r_miss.status_code == 400 and r_miss.json()["error"] == "invalid_target"

            r_wrong = await h.token(cid, sec, code, s["verifier"], redirect=CHATGPT_REDIRECT, method="client_secret_basic", resource="https://evil.example/mcp")
            assert r_wrong.status_code == 400 and r_wrong.json()["error"] == "invalid_target"

            # Duplicate resource params rejected
            basic_hdr = {"Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()}
            r_dup = await h.http.post(
                "/token",
                content=(
                    f"grant_type=authorization_code&code={code}&code_verifier={s['verifier']}"
                    f"&redirect_uri={CHATGPT_REDIRECT}&resource={RESOURCE}&resource={RESOURCE}"
                ),
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_dup.status_code == 400 and r_dup.json()["error"] == "invalid_target"

            # Valid resource succeeds (proving prior bad resource attempts did not burn the code)
            r_ok = await h.token(cid, sec, code, s["verifier"], redirect=CHATGPT_REDIRECT, method="client_secret_basic", resource=RESOURCE)
            assert r_ok.status_code == 200
            tok = r_ok.json()

            # Refresh with wrong resource rejected; refresh with matching or omitted resource succeeds
            r_ref_bad = await h.refresh(cid, sec, tok["refresh_token"], method="client_secret_basic", resource="https://evil.example/mcp")
            assert r_ref_bad.status_code == 400 and r_ref_bad.json()["error"] == "invalid_target"

            r_ref_ok = await h.refresh(cid, sec, tok["refresh_token"], method="client_secret_basic", resource=RESOURCE)
            assert r_ref_ok.status_code == 200
    run(go())


# ---- AC-26: Legacy whatsapp.read scope rejected everywhere ----------------------------------

def test_ac26_legacy_whatsapp_read_scope_rejected_everywhere(tmp_path):
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client()
            # Requesting legacy scope at /authorize fails with invalid_scope + iss
            s = await h.start(cid, scope="whatsapp.read", state="leg1")
            assert s["resp"].status_code == 302
            assert _q(s["resp"])["error"] == ["invalid_scope"] and _q(s["resp"])["iss"] == [BASE]

            # Seeded legacy access token and refresh token in auth.db are rejected
            now = h.store.now()
            h.store.run("INSERT INTO families(family_id,client_id,created_at,max_expires_at) VALUES('fleg',?,?,?)",
                        (cid, now, now + 86400))
            legacy_at = "wat_legacy_token_12345"
            legacy_rt = "wrt_legacy_refresh_12345"
            h.store.run(
                "INSERT INTO tokens(token_hash,kind,family_id,client_id,scopes,resource,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (sha256_hex(legacy_at), "access", "fleg", cid, "whatsapp.read", RESOURCE, now + 900, now),
            )
            h.store.run(
                "INSERT INTO tokens(token_hash,kind,family_id,client_id,scopes,resource,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (sha256_hex(legacy_rt), "refresh", "fleg", cid, "whatsapp.read", RESOURCE, now + 86400, now),
            )
            assert (await h.mcp(legacy_at)).status_code == 401
            assert (await h.refresh(cid, sec, legacy_rt)).status_code == 400

            # Seeded legacy client with scope="whatsapp.read" cannot authorize even when omitting scope param
            old_info = json.dumps({
                "client_id": "legacy-client", "client_secret": "s" * 64, "client_secret_expires_at": 0,
                "client_name": "old", "redirect_uris": [REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post", "scope": "whatsapp.read",
            })
            h.store.run("INSERT INTO clients(client_id,info_json,source,created_at) VALUES('legacy-client',?,'static',?)",
                        (old_info, now))
            s_old = await h.start("legacy-client", scope=None)
            assert s_old["resp"].status_code == 302 and _q(s_old["resp"])["error"] == ["invalid_scope"]
    run(go())


# ---- AC-28: Provider-scoped DCR & atomic max_clients across static + dynamic ----------------

def test_ac28_provider_scoped_dcr_and_atomic_max_clients(tmp_path):
    async def go():
        async with H(tmp_path, max_clients=3) as h:
            # Closed by default
            assert (await h.register(redirect_uris=[CHATGPT_REDIRECT])).status_code == 400

            # Open DCR specifically for chatgpt -> refuses claude redirect URI!
            h.open_dcr(minutes=10, provider="chatgpt")
            assert (await h.register(redirect_uris=[REDIRECT])).status_code == 400
            r_gpt = await h.register(redirect_uris=[CHATGPT_REDIRECT], client_name="ChatGPT DCR")
            assert r_gpt.status_code == 201
            d = r_gpt.json()

            # Consent closes DCR automatically
            code, _, s = await h.approve(d["client_id"], redirect=CHATGPT_REDIRECT)
            assert (await h.token(d["client_id"], d["client_secret"], code, s["verifier"], redirect=CHATGPT_REDIRECT)).status_code == 200
            assert (await h.register(redirect_uris=[CHATGPT_REDIRECT])).status_code == 400

            # Static + dynamic share max_clients=3 atomically
            h.new_client(provider="claude")
            h.new_client(provider="chatgpt")
            assert h.store.client_count() == 3
            with pytest.raises(ClientLimitError):
                h.new_client(provider="claude")
            h.open_dcr(minutes=10, provider="claude")
            assert (await h.register(redirect_uris=[REDIRECT])).status_code == 400
    run(go())


def test_ac28_atomic_max_clients_under_thread_contention(tmp_path):
    import asyncio
    from mcp.shared.auth import OAuthClientInformationFull

    async def go():
        async with H(tmp_path, max_clients=2) as h:
            h.open_dcr(minutes=10, provider="claude")
            prov = Provider(h.store, h.cfg)
            n = 10
            barrier = threading.Barrier(n)
            ok = []

            def worker(i: int):
                barrier.wait()
                try:
                    if i % 2 == 0:
                        h.new_client(provider="claude")
                        ok.append(i)
                    else:
                        info = OAuthClientInformationFull(
                            client_id=f"dcr-{i}", client_secret="s" * 32,
                            redirect_uris=[REDIRECT], token_endpoint_auth_method="client_secret_post",
                            grant_types=["authorization_code", "refresh_token"], response_types=["code"],
                            scope=SCOPE,
                        )
                        asyncio.run(prov.register_client(info))
                        ok.append(i)
                except Exception:
                    pass

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
            assert len(ok) == 2 and h.store.client_count() == 2
    run(go())


def test_blocker4_token_content_type_duplicate_grant_and_empty_resource_bypasses(tmp_path):
    """Blocker 4: reject multipart/form-data, duplicate grant_type, and empty resource= on /token & /revoke."""
    async def go():
        async with H(tmp_path) as h:
            cid, sec = h.new_client(provider="chatgpt", method="client_secret_basic")
            basic_hdr = {"Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()}
            code, _, s = await h.approve(cid, redirect=CHATGPT_REDIRECT)

            # (a) multipart/form-data POST /token MUST be rejected with 400 invalid_request (without consuming code)
            r_multi = await h.http.post(
                "/token",
                files={
                    "grant_type": (None, "authorization_code"),
                    "code": (None, code),
                    "code_verifier": (None, s["verifier"]),
                    "redirect_uri": (None, CHATGPT_REDIRECT),
                    "resource": (None, "https://evil.example/mcp"),
                },
                headers=basic_hdr,
            )
            assert r_multi.status_code == 400
            assert r_multi.json()["error"] == "invalid_request"
            assert "application/x-www-form-urlencoded" in r_multi.json()["error_description"]

            # Missing Content-Type and application/json on /token & /revoke also rejected with 400
            r_json = await h.http.post(
                "/token",
                content=json.dumps({"grant_type": "authorization_code", "code": code}),
                headers={**basic_hdr, "Content-Type": "application/json"},
            )
            assert r_json.status_code == 400 and r_json.json()["error"] == "invalid_request"

            r_rev_multi = await h.http.post(
                "/revoke",
                files={"token": (None, "wrt_dummy")},
                headers=basic_hdr,
            )
            assert r_rev_multi.status_code == 400 and r_rev_multi.json()["error"] == "invalid_request"

            # (b) Duplicate grant_type=bogus&grant_type=authorization_code rejected with 400 invalid_request
            r_dup_gt = await h.http.post(
                "/token",
                content=(
                    f"grant_type=bogus&grant_type=authorization_code&code={code}"
                    f"&code_verifier={s['verifier']}&redirect_uri={CHATGPT_REDIRECT}"
                    f"&resource=https://evil.example/mcp"
                ),
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_dup_gt.status_code == 400 and r_dup_gt.json()["error"] == "invalid_request"

            # Missing grant_type rejected with 400 invalid_request
            r_no_gt = await h.http.post(
                "/token",
                content=f"code={code}&resource={RESOURCE}",
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_no_gt.status_code == 400 and r_no_gt.json()["error"] == "invalid_request"

            # (c) Empty resource= rejected with 400 invalid_target (regardless of grant_type)
            r_empty_res = await h.http.post(
                "/token",
                content=(
                    f"grant_type=authorization_code&code={code}&code_verifier={s['verifier']}"
                    f"&redirect_uri={CHATGPT_REDIRECT}&resource="
                ),
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_empty_res.status_code == 400 and r_empty_res.json()["error"] == "invalid_target"

            r_unknown_gt_bad_res = await h.http.post(
                "/token",
                content="grant_type=client_credentials&resource=",
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_unknown_gt_bad_res.status_code == 400 and r_unknown_gt_bad_res.json()["error"] == "invalid_target"

            # Valid request with charset parameter on Content-Type succeeds (and proves auth code was NOT burned!)
            r_ok = await h.http.post(
                "/token",
                content=(
                    f"grant_type=authorization_code&code={code}&code_verifier={s['verifier']}"
                    f"&redirect_uri={CHATGPT_REDIRECT}&resource={RESOURCE}"
                ),
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
            )
            assert r_ok.status_code == 200, r_ok.text
            tok = r_ok.json()

            # Empty resource= on refresh_token also rejected with 400 invalid_target
            r_ref_empty = await h.http.post(
                "/token",
                content=f"grant_type=refresh_token&refresh_token={tok['refresh_token']}&resource=",
                headers={**basic_hdr, "Content-Type": "application/x-www-form-urlencoded"},
            )
            assert r_ref_empty.status_code == 400 and r_ref_empty.json()["error"] == "invalid_target"
    run(go())


def test_blocker10_revoke_validates_resource_and_preserves_token_family_on_error(tmp_path):
    """Blocker 10: /revoke with empty, duplicate, or mismatched resource returns 400 invalid_target and keeps token family active for both Claude and ChatGPT."""
    async def go():
        async with H(tmp_path) as h:
            # Test both Claude (client_secret_post) and ChatGPT (client_secret_basic)
            claude_cid, claude_sec = h.new_client(provider="claude", method="client_secret_post")
            gpt_cid, gpt_sec = h.new_client(provider="chatgpt", method="client_secret_basic")

            # Issue live token families for both clients
            c_code, _, c_s = await h.approve(claude_cid, redirect=REDIRECT)
            c_tok = (await h.token(claude_cid, claude_sec, c_code, c_s["verifier"], redirect=REDIRECT)).json()

            g_code, _, g_s = await h.approve(gpt_cid, redirect=CHATGPT_REDIRECT)
            g_tok = (
                await h.token(
                    gpt_cid, gpt_sec, g_code, g_s["verifier"], redirect=CHATGPT_REDIRECT, method="client_secret_basic"
                )
            ).json()

            gpt_basic = {"Authorization": "Basic " + base64.b64encode(f"{gpt_cid}:{gpt_sec}".encode()).decode()}

            # 1) Claude client: empty, duplicate, and mismatched resource on /revoke -> 400 invalid_target, token stays ACTIVE!
            for bad_body in (
                f"client_id={claude_cid}&client_secret={claude_sec}&token={c_tok['refresh_token']}&resource=",
                f"client_id={claude_cid}&client_secret={claude_sec}&token={c_tok['refresh_token']}&resource={RESOURCE}&resource={RESOURCE}",
                f"client_id={claude_cid}&client_secret={claude_sec}&token={c_tok['refresh_token']}&resource=https://evil.example/mcp",
            ):
                r = await h.http.post(
                    "/revoke",
                    content=bad_body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                assert r.status_code == 400 and r.json()["error"] == "invalid_target", (bad_body, r.status_code, r.text)
                assert (await h.mcp(c_tok["access_token"])).status_code == 200

            # 2) ChatGPT client (Basic auth): empty, duplicate, and mismatched resource on /revoke -> 400 invalid_target, token stays ACTIVE!
            for bad_body in (
                f"token={g_tok['refresh_token']}&resource=",
                f"token={g_tok['refresh_token']}&resource={RESOURCE}&resource={RESOURCE}",
                f"token={g_tok['refresh_token']}&resource=https://evil.example/mcp",
            ):
                r = await h.http.post(
                    "/revoke",
                    content=bad_body,
                    headers={**gpt_basic, "Content-Type": "application/x-www-form-urlencoded"},
                )
                assert r.status_code == 400 and r.json()["error"] == "invalid_target", (bad_body, r.status_code, r.text)
                assert (await h.mcp(g_tok["access_token"])).status_code == 200

            # 3) Valid resource on /revoke succeeds and revokes the family; omitted resource also succeeds!
            r_c_ok = await h.http.post(
                "/revoke",
                data={"client_id": claude_cid, "client_secret": claude_sec, "token": c_tok["refresh_token"], "resource": RESOURCE},
            )
            assert r_c_ok.status_code == 200
            assert (await h.mcp(c_tok["access_token"])).status_code == 401

            r_g_ok = await h.http.post(
                "/revoke",
                data={"token": g_tok["refresh_token"]},
                headers=gpt_basic,
            )
            assert r_g_ok.status_code == 200
            assert (await h.mcp(g_tok["access_token"])).status_code == 401
    run(go())
